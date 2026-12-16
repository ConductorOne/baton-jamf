package connector

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const memberEntitlement = "member"

type groupBuilder struct {
	resourceType    *v2.ResourceType
	client          *client.Client
	syncRoles       bool
	syncPrivileges  bool
	syncSites       bool
	splitPrivileges bool
}

func (g *groupBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return g.resourceType
}

// groupResource creates a new connector resource for a Jamf group.
func groupResource(group *client.Group, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	profile := map[string]interface{}{
		"group_id":   group.ID,
		"group_name": group.Name,
	}

	ret, err := rs.NewGroupResource(
		group.Name,
		groupResourceType,
		group.ID,
		nil,
		rs.WithParentResourceID(parentResourceID),
		rs.WithResourceProfile(profile),
	)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func (g *groupBuilder) List(ctx context.Context, parentId *v2.ResourceId, attrs rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	accounts, annos, err := g.client.GetBaseAccounts(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: failed to list accounts: %w", err)
	}

	var rv []*v2.Resource
	for _, group := range accounts.Groups {
		resource, err := groupResource(&group, parentId)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build group resource: %w", err)
		}
		rv = append(rv, resource)
	}
	return rv, &rs.SyncOpResults{Annotations: annos}, nil
}

// Entitlements is unused: StaticEntitlements declares the member entitlement.
func (g *groupBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

func (g *groupBuilder) StaticEntitlements(_ context.Context, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return []*v2.Entitlement{
		ent.NewAssignmentEntitlement(nil, memberEntitlement,
			ent.WithDisplayName("Member"),
			ent.WithDescription("Member of the Jamf account group"),
			ent.WithGrantableTo(userAccountResourceType),
		),
	}, nil, nil
}

// Grants emits the group's members, the role (privilege set) and privileges it holds and its site, paged by grant ID.
func (g *groupBuilder) Grants(ctx context.Context, resource *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	groupId, err := strconv.Atoi(resource.Id.Resource)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: invalid group id %q: %w", resource.Id.Resource, err)
	}

	page, nextCursor, annos, err := g.grantsPage(ctx, attrs.Session, resource, groupId, attrs.PageToken.Token)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list group %d grants: %w", groupId, err)
	}
	return page, &rs.SyncOpResults{NextPageToken: nextCursor, Annotations: annos}, nil
}

// grantsPage returns the group's grants page after cursor, a grant id. Classic returns the whole group at once,
// so a read from Jamf stores the group when it has later pages; a group missing from the store is read again.
func (g *groupBuilder) grantsPage(ctx context.Context, store sessions.SessionStore, resource *v2.Resource, groupId int, cursor string) ([]*v2.Grant, string, annotations.Annotations, error) {
	if cursor != "" {
		stored, found, err := cachedGroupDetails(ctx, store, groupId)
		if err != nil {
			return nil, "", nil, err
		}
		if found {
			return g.groupGrants(ctx, store, resource, &stored, cursor)
		}
	}

	group, annos, err := g.client.GetGroupDetails(ctx, groupId)
	if err != nil {
		return nil, "", nil, err
	}
	page, nextCursor, catalogAnnos, err := g.groupGrants(ctx, store, resource, group, cursor)
	if err != nil {
		return nil, "", nil, err
	}
	// A catalog read comes after the group read.
	if catalogAnnos != nil {
		annos = catalogAnnos
	}
	if nextCursor != "" {
		if err := cacheGroupDetails(ctx, store, groupId, group); err != nil {
			return nil, "", nil, err
		}
	}
	return page, nextCursor, annos, nil
}

// groupGrants returns the page after cursor of one group's grants: its members, then the role (privilege set),
// privileges and site it holds. The annotations are the privilege catalog read's, when it read the catalog.
func (g *groupBuilder) groupGrants(
	ctx context.Context,
	store sessions.SessionStore,
	resource *v2.Resource,
	group *client.Group,
	cursor string,
) ([]*v2.Grant, string, annotations.Annotations, error) {
	grants := make([]*v2.Grant, 0, len(group.Members))
	for _, member := range group.Members {
		account := &v2.ResourceId{ResourceType: userAccountResourceType.Id, Resource: strconv.Itoa(member.ID)}
		grants = append(grants, grant.NewGrant(resource, memberEntitlement, account))
	}

	if held := heldPrivilegeSet(group.PrivilegeSet, &group.Privileges, g.splitPrivileges); g.syncRoles && held != "" {
		grants = append(grants, roleGrant(held, resource.Id))
	}

	var annos annotations.Annotations
	if g.syncPrivileges {
		catalog, catalogAnnos, err := privilegeCatalogSet(ctx, store, g.client)
		if err != nil {
			return nil, "", nil, err
		}
		annos = catalogAnnos
		grants = append(grants, principalPrivilegeGrants(resource.Id, group.PrivilegeSet, &group.Privileges, catalog, g.splitPrivileges)...)
	}

	// Jamf reports a site id of -1 for none.
	if g.syncSites && group.Site.ID > 0 {
		siteID := &v2.ResourceId{ResourceType: siteResourceType.Id, Resource: strconv.Itoa(group.Site.ID)}
		grants = append(grants, grant.NewGrant(&v2.Resource{Id: siteID}, memberEntitlement, resource.Id))
	}
	page, nextCursor, err := pageGrants(grants, cursor)
	if err != nil {
		return nil, "", nil, err
	}
	return page, nextCursor, annos, nil
}

// Grant adds principal (a Jamf admin account) to the static admin account
// group backing entitlement's resource. The write replaces the whole member list.
func (g *groupBuilder) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	groupID, userID, err := membershipIDs("grant group member", userAccountResourceType, entitlement.Resource.Id, principal.Id)
	if err != nil {
		return nil, nil, err
	}

	current, annos, err := g.readGroupMembers(ctx, groupID)
	if err != nil {
		if client.IsNotFoundError(err) {
			return nil, nil, status.Errorf(codes.NotFound, "baton-jamf: grant group member: group %d not found", groupID)
		}
		return nil, nil, fmt.Errorf("baton-jamf: grant group member: %w", err)
	}

	if slices.ContainsFunc(current.Members, func(m client.BaseType) bool { return m.ID == userID }) {
		annos.Update(&v2.GrantAlreadyExists{})
		return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
	}

	// Membership only grants anything to a Group Access account — a Full or
	// Site Access account's rights come from its own privilege_set, so
	// adding it to a group would silently do nothing. Fetched fresh, right
	// before the write, so this reflects the account's current access level.
	// The write below supplies the annotations.
	account, _, err := g.client.GetUserAccountDetails(ctx, userID)
	if err != nil {
		if client.IsNotFoundError(err) {
			return nil, nil, status.Errorf(codes.NotFound, "baton-jamf: grant group member: account %d not found", userID)
		}
		return nil, nil, fmt.Errorf("baton-jamf: grant group member: %w", err)
	}
	if account.AccessLevel != accessLevelGroupAccess {
		return nil, nil, status.Errorf(codes.FailedPrecondition,
			"baton-jamf: account %q has Full or Site access, so belonging to a group grants it nothing; change its access to Group Access in Jamf first.", account.Name)
	}

	newMembers := append(append([]client.BaseType{}, current.Members...), client.BaseType{ID: userID})
	annos, err = g.client.UpdateGroupMembers(ctx, groupID, current.Name, newMembers)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: grant group member: %w", err)
	}

	return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
}

// Revoke removes gr's principal (a Jamf admin account) from the static
// admin account group backing gr's entitlement resource.
func (g *groupBuilder) Revoke(ctx context.Context, gr *v2.Grant) (annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	groupID, userID, err := membershipIDs("revoke group member", userAccountResourceType, gr.Entitlement.Resource.Id, gr.Principal.Id)
	if err != nil {
		return nil, err
	}

	current, annos, err := g.readGroupMembers(ctx, groupID)
	if err != nil {
		if client.IsNotFoundError(err) {
			// The group has been deleted — a deleted group trivially has no
			// membership left to revoke.
			return annotations.New(&v2.GrantAlreadyRevoked{}), nil
		}
		return nil, fmt.Errorf("baton-jamf: revoke group member: %w", err)
	}

	remaining := make([]client.BaseType, 0, len(current.Members))
	found := false
	for _, member := range current.Members {
		if member.ID == userID {
			found = true
			continue
		}
		remaining = append(remaining, member)
	}
	if !found {
		annos.Update(&v2.GrantAlreadyRevoked{})
		return annos, nil
	}

	annos, err = g.client.UpdateGroupMembers(ctx, groupID, current.Name, remaining)
	if err != nil {
		return nil, fmt.Errorf("baton-jamf: revoke group member: %w", err)
	}

	return annos, nil
}

// readGroupMembers reads a group's members for Grant/Revoke, whose write replaces the whole list, from the
// Jamf Pro API: the Classic read can return the list from before a write made seconds earlier.
func (g *groupBuilder) readGroupMembers(ctx context.Context, groupID int) (*client.Group, annotations.Annotations, error) {
	proGroup, annos, err := g.client.GetProAccountGroup(ctx, groupID)
	if err != nil {
		if status.Code(err) == codes.PermissionDenied {
			return nil, nil, fmt.Errorf("read the members of group %d, which needs the Read Account Groups privilege: %w", groupID, err)
		}
		return nil, nil, err
	}

	// The write replaces the whole list, so a response without one must not read as an empty group.
	if proGroup.Members == nil {
		return nil, nil, status.Errorf(codes.Unavailable, "read the members of group %d: Jamf returned no member list", groupID)
	}

	members := make([]client.BaseType, 0, len(*proGroup.Members))
	for _, member := range *proGroup.Members {
		members = append(members, client.BaseType{ID: member.ID, Name: member.Username})
	}
	return &client.Group{BaseType: client.BaseType{ID: groupID, Name: proGroup.Name}, Members: members}, annos, nil
}

func newGroupBuilder(jamfClient *client.Client, syncRoles, syncPrivileges, syncSites, splitPrivileges bool) *groupBuilder {
	return &groupBuilder{
		resourceType:    groupResourceType,
		client:          jamfClient,
		syncRoles:       syncRoles,
		syncPrivileges:  syncPrivileges,
		syncSites:       syncSites,
		splitPrivileges: splitPrivileges,
	}
}
