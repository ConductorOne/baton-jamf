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

type userGroupBuilder struct {
	resourceType *v2.ResourceType
	client       *client.Client
}

func (ug *userGroupBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return ug.resourceType
}

// userGroupResource creates a new connector resource for a Jamf user group.
func userGroupResource(group *client.UserGroup, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	profile := map[string]interface{}{
		"group_id":   group.ID,
		"group_name": group.Name,
	}

	ret, err := rs.NewGroupResource(
		group.Name,
		userGroupResourceType,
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

func (ug *userGroupBuilder) List(ctx context.Context, parentId *v2.ResourceId, attrs rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	userGroups, annos, err := ug.client.GetBaseUserGroups(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: failed to list user groups: %w", err)
	}

	var rv []*v2.Resource
	for _, userGroup := range userGroups {
		resource, err := userGroupResource(&userGroup, parentId)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build user group resource: %w", err)
		}
		rv = append(rv, resource)
	}

	return rv, &rs.SyncOpResults{Annotations: annos}, nil
}

// Entitlements is unused: StaticEntitlements declares the member entitlement.
func (ug *userGroupBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

func (ug *userGroupBuilder) StaticEntitlements(_ context.Context, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return []*v2.Entitlement{
		ent.NewAssignmentEntitlement(nil, memberEntitlement,
			ent.WithDisplayName("Member"),
			ent.WithDescription("Member of the Jamf user group"),
			ent.WithGrantableTo(userResourceType),
		),
	}, nil, nil
}

func (ug *userGroupBuilder) Grants(ctx context.Context, resource *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	userGroupId, err := strconv.Atoi(resource.Id.Resource)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: invalid user group id %q: %w", resource.Id.Resource, err)
	}
	cursor := 0
	if attrs.PageToken.Token != "" {
		cursor, err = strconv.Atoi(attrs.PageToken.Token)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: invalid user group %d grants page token %q: %w", userGroupId, attrs.PageToken.Token, err)
		}
	}

	members, annos, err := ug.memberPage(ctx, attrs.Session, userGroupId, cursor)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list user group %d grants: %w", userGroupId, err)
	}

	grants := make([]*v2.Grant, 0, len(members.UserIDs))
	for _, userID := range members.UserIDs {
		principal := &v2.ResourceId{ResourceType: userResourceType.Id, Resource: strconv.Itoa(userID)}
		grants = append(grants, grant.NewGrant(resource, memberEntitlement, principal))
	}

	var nextPage string
	if !members.Last {
		nextPage = strconv.Itoa(members.UserIDs[len(members.UserIDs)-1])
	}
	return grants, &rs.SyncOpResults{NextPageToken: nextPage, Annotations: annos}, nil
}

// memberPage returns the grants page of the user group's members after cursor, a user id. Classic returns every
// member at once, so a read from Jamf stores the later pages by cursor; a page missing from the store is read again.
func (ug *userGroupBuilder) memberPage(ctx context.Context, store sessions.SessionStore, userGroupId, cursor int) (userGroupMemberPage, annotations.Annotations, error) {
	if cursor > 0 {
		stored, found, err := cachedUserGroupMemberPage(ctx, store, userGroupId, cursor)
		if err != nil {
			return userGroupMemberPage{}, nil, err
		}
		if found {
			return stored, nil, nil
		}
	}

	group, annos, err := ug.client.GetUserGroupDetails(ctx, userGroupId)
	if err != nil {
		return userGroupMemberPage{}, nil, err
	}
	pages := memberPages(group.Users, cursor)
	if len(pages) == 0 {
		return userGroupMemberPage{Last: true}, annos, nil
	}
	if err := cacheUserGroupMemberPages(ctx, store, userGroupId, pages); err != nil {
		return userGroupMemberPage{}, nil, err
	}
	return pages[0], annos, nil
}

// memberPages splits the members after cursor into grants pages of sorted user ids; the last one is marked.
func memberPages(users []client.User, cursor int) []userGroupMemberPage {
	userIDs := make([]int, 0, len(users))
	for _, user := range users {
		if user.ID > cursor {
			userIDs = append(userIDs, user.ID)
		}
	}
	slices.Sort(userIDs)

	var pages []userGroupMemberPage
	for pageIDs := range slices.Chunk(userIDs, grantsPageSize) {
		pages = append(pages, userGroupMemberPage{UserIDs: pageIDs})
	}
	if len(pages) > 0 {
		pages[len(pages)-1].Last = true
	}
	return pages
}

// isUserGroupMember reports whether userID is in users, the membership list
// returned on a Jamf user group's details.
func isUserGroupMember(users []client.User, userID int) bool {
	return slices.ContainsFunc(users, func(u client.User) bool { return u.ID == userID })
}

// Grant adds principal (a Jamf user) to the static user group backing
// entitlement's resource. Smart groups are rejected — their membership is
// computed from criteria, not assignable.
func (ug *userGroupBuilder) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	groupID, userID, err := membershipIDs("grant user group member", userResourceType, entitlement.Resource.Id, principal.Id)
	if err != nil {
		return nil, nil, err
	}

	group, annos, err := ug.client.GetUserGroupDetails(ctx, groupID)
	if err != nil {
		if client.IsNotFoundError(err) {
			return nil, nil, status.Errorf(codes.NotFound, "baton-jamf: grant user group member: group %d not found", groupID)
		}
		return nil, nil, fmt.Errorf("baton-jamf: grant user group member: %w", err)
	}
	if group.IsSmart {
		return nil, nil, status.Errorf(codes.FailedPrecondition, "baton-jamf: cannot grant membership on smart user group %d — membership is computed from criteria, not assignable", groupID)
	}
	if isUserGroupMember(group.Users, userID) {
		annos.Update(&v2.GrantAlreadyExists{})
		return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
	}

	annos, err = ug.client.AddUserGroupMembers(ctx, groupID, []int{userID})
	if err != nil {
		if client.IsNotFoundError(err) {
			return nil, nil, status.Errorf(codes.NotFound, "baton-jamf: grant user group member: group %d not found", groupID)
		}
		return nil, nil, membershipWriteError("grant user group member", "the user or group", err)
	}

	return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
}

// Revoke removes gr's principal (a Jamf user) from the static user group
// backing gr's entitlement resource. Smart groups are rejected, same as
// Grant.
func (ug *userGroupBuilder) Revoke(ctx context.Context, gr *v2.Grant) (annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	groupID, userID, err := membershipIDs("revoke user group member", userResourceType, gr.Entitlement.Resource.Id, gr.Principal.Id)
	if err != nil {
		return nil, err
	}

	group, annos, err := ug.client.GetUserGroupDetails(ctx, groupID)
	if err != nil {
		// A 404 here means the group itself has been deleted. A deleted
		// group trivially has no membership left to revoke.
		if client.IsNotFoundError(err) {
			return annotations.New(&v2.GrantAlreadyRevoked{}), nil
		}
		return nil, fmt.Errorf("baton-jamf: revoke user group member: %w", err)
	}
	if group.IsSmart {
		return nil, status.Errorf(codes.FailedPrecondition, "baton-jamf: cannot revoke membership on smart user group %d", groupID)
	}
	if !isUserGroupMember(group.Users, userID) {
		annos.Update(&v2.GrantAlreadyRevoked{})
		return annos, nil
	}

	writeAnnos, err := ug.client.RemoveUserGroupMembers(ctx, groupID, []int{userID})
	if err != nil {
		// A 404 here means the group was deleted between the GET and this
		// PUT — same as the GET 404 case above.
		if client.IsNotFoundError(err) {
			annos.Update(&v2.GrantAlreadyRevoked{})
			return annos, nil
		}
		return nil, membershipWriteError("revoke user group member", "the user or group", err)
	}
	return writeAnnos, nil
}

func newUserGroupBuilder(jamfClient *client.Client) *userGroupBuilder {
	return &userGroupBuilder{
		resourceType: userGroupResourceType,
		client:       jamfClient,
	}
}
