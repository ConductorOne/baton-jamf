package connector

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	sitePhaseUser      = "user"
	sitePhaseUserGroup = "userGroup"
	sitePhaseAdmins    = "admins"
)

type siteBuilder struct {
	resourceType     *v2.ResourceType
	client           *client.Client
	syncUsers        bool
	syncUserGroups   bool
	syncUserAccounts bool
}

func (s *siteBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return s.resourceType
}

// siteResource creates a new connector resource for a Jamf site.
func siteResource(site *client.Site, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	ret, err := rs.NewResource(
		site.Name,
		siteResourceType,
		site.ID,
	)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func (s *siteBuilder) List(ctx context.Context, parentId *v2.ResourceId, attrs rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	sites, annos, err := s.client.GetSites(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: failed to list sites: %w", err)
	}

	var rv []*v2.Resource
	for _, site := range *sites {
		ur, err := siteResource(&site, parentId)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build site resource: %w", err)
		}
		rv = append(rv, ur)
	}

	return rv, &rs.SyncOpResults{Annotations: annos}, nil
}

// Entitlements is unused: StaticEntitlements declares the member entitlement.
func (s *siteBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

func (s *siteBuilder) StaticEntitlements(_ context.Context, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	// Only a user's site membership is multi-valued; for the other principal types
	// site is single-valued, so provisioning is user-only.
	return []*v2.Entitlement{
		ent.NewAssignmentEntitlement(nil, memberEntitlement,
			ent.WithDisplayName("Member"),
			ent.WithDescription("Member of the Jamf site"),
			ent.WithGrantableTo(userResourceType),
		),
	}, nil, nil
}

// Grants emits the site's members in one phase per synced principal type: users, user groups and admin accounts.
func (s *siteBuilder) Grants(ctx context.Context, resource *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	siteID, err := strconv.Atoi(resource.Id.Resource)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: invalid site id %q: %w", resource.Id.Resource, err)
	}

	bag := &pagination.Bag{}
	if err := bag.Unmarshal(attrs.PageToken.Token); err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: parse site %s grants page token: %w", resource.Id.Resource, err)
	}
	if bag.Current() == nil {
		// Each phase grants one principal type, so a type the sync leaves out is not read.
		if s.syncUserAccounts {
			bag.Push(pagination.PageState{ResourceTypeID: sitePhaseAdmins})
		}
		if s.syncUserGroups {
			bag.Push(pagination.PageState{ResourceTypeID: sitePhaseUserGroup})
		}
		if s.syncUsers {
			bag.Push(pagination.PageState{ResourceTypeID: sitePhaseUser})
		}
	}

	phase := bag.Current()
	if phase == nil {
		return nil, &rs.SyncOpResults{}, nil
	}
	var grants []*v2.Grant
	var nextPage string
	var annos annotations.Annotations
	switch phase.ResourceTypeID {
	case sitePhaseUser:
		grants, nextPage, annos, err = s.siteObjectGrants(ctx, resource, siteID, "User", userResourceType, phase.Token)
	case sitePhaseUserGroup:
		grants, nextPage, annos, err = s.siteObjectGrants(ctx, resource, siteID, "User Group", userGroupResourceType, phase.Token)
	case sitePhaseAdmins:
		grants, nextPage, annos, err = s.adminGrants(ctx, resource, siteID, phase.Token)
	default:
		err = fmt.Errorf("unknown phase %q", phase.ResourceTypeID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list site %s %s grants: %w", resource.Id.Resource, phase.ResourceTypeID, err)
	}

	nextToken, err := bag.NextToken(nextPage)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: build site %s grants page token: %w", resource.Id.Resource, err)
	}
	return grants, &rs.SyncOpResults{NextPageToken: nextToken, Annotations: annos}, nil
}

// siteObjectGrants grants the site's objects of objectType on one page.
func (s *siteBuilder) siteObjectGrants(
	ctx context.Context,
	site *v2.Resource,
	siteID int,
	objectType string,
	principalType *v2.ResourceType,
	page string,
) ([]*v2.Grant, string, annotations.Annotations, error) {
	objects, nextPage, annos, err := s.client.GetSiteObjects(ctx, siteID, objectType, page)
	if err != nil {
		return nil, "", nil, err
	}

	grants := make([]*v2.Grant, 0, len(objects))
	for _, object := range objects {
		principal := &v2.ResourceId{ResourceType: principalType.Id, Resource: strconv.Itoa(object.ObjectID)}
		grants = append(grants, grant.NewGrant(site, memberEntitlement, principal))
	}
	return grants, nextPage, annos, nil
}

// adminGrants grants the admin accounts assigned to the site on one page. Groups assigned to it come from the group Grants.
func (s *siteBuilder) adminGrants(ctx context.Context, site *v2.Resource, siteID int, page string) ([]*v2.Grant, string, annotations.Annotations, error) {
	accounts, nextPage, annos, err := s.client.GetProAccounts(ctx, fmt.Sprintf("siteId==%d", siteID), page, client.AccountsPageSize)
	if err != nil {
		return nil, "", nil, err
	}

	grants := make([]*v2.Grant, 0, len(accounts))
	for _, account := range accounts {
		principal := &v2.ResourceId{ResourceType: userAccountResourceType.Id, Resource: strconv.Itoa(account.ID)}
		grants = append(grants, grant.NewGrant(site, memberEntitlement, principal))
	}
	return grants, nextPage, annos, nil
}

// Grant adds principal (a Jamf user) to the multi-valued <sites> list of the
// site backing entitlement's resource. The principal-type guard is defense-
// in-depth: site grants are emitted for four principal types, but only
// user is genuinely multi-valued/grantable — see the WithGrantableTo note in
// StaticEntitlements above.
func (s *siteBuilder) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	siteID, userID, err := membershipIDs("grant site member", userResourceType, entitlement.Resource.Id, principal.Id)
	if err != nil {
		return nil, nil, err
	}

	user, annos, err := s.client.GetUserDetails(ctx, userID)
	if err != nil {
		if client.IsNotFoundError(err) {
			return nil, nil, status.Errorf(codes.NotFound, "baton-jamf: grant site member: user %d not found", userID)
		}
		return nil, nil, fmt.Errorf("baton-jamf: grant site member: %w", err)
	}
	if slices.ContainsFunc(user.Sites, func(s client.BaseType) bool { return s.ID == siteID }) {
		annos.Update(&v2.GrantAlreadyExists{})
		return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
	}

	newSites := append(append(client.UserSites{}, user.Sites...), client.BaseType{ID: siteID})
	annos, err = s.client.UpdateUserSites(ctx, userID, newSites)
	if err != nil {
		return nil, nil, membershipWriteError("grant site member", "the user or site", err)
	}
	return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
}

// Revoke removes gr's principal (a Jamf user) from the <sites> list of the
// site backing gr's entitlement resource. See Grant for the principal-type
// guard rationale.
func (s *siteBuilder) Revoke(ctx context.Context, gr *v2.Grant) (annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	siteID, userID, err := membershipIDs("revoke site member", userResourceType, gr.Entitlement.Resource.Id, gr.Principal.Id)
	if err != nil {
		return nil, err
	}

	user, annos, err := s.client.GetUserDetails(ctx, userID)
	if err != nil {
		if client.IsNotFoundError(err) {
			// The user has been deleted — a deleted user trivially has no
			// site membership left to revoke.
			return annotations.New(&v2.GrantAlreadyRevoked{}), nil
		}
		return nil, fmt.Errorf("baton-jamf: revoke site member: %w", err)
	}

	remaining := make(client.UserSites, 0, len(user.Sites))
	found := false
	for _, s := range user.Sites {
		if s.ID == siteID {
			found = true
			continue
		}
		remaining = append(remaining, s)
	}
	if !found {
		annos.Update(&v2.GrantAlreadyRevoked{})
		return annos, nil
	}

	annos, err = s.client.UpdateUserSites(ctx, userID, remaining)
	if err != nil {
		return nil, membershipWriteError("revoke site member", "the user or site", err)
	}
	return annos, nil
}

func newSiteBuilder(jamfClient *client.Client, syncUsers, syncUserGroups, syncUserAccounts bool) *siteBuilder {
	return &siteBuilder{
		resourceType:     siteResourceType,
		client:           jamfClient,
		syncUsers:        syncUsers,
		syncUserGroups:   syncUserGroups,
		syncUserAccounts: syncUserAccounts,
	}
}
