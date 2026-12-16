package connector

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// grantsPageSize keeps a Grants response under gRPC's 4 MiB receive limit.
const grantsPageSize = 1000

// pageGrants returns the page of grants after cursor and the cursor of the next page, "" on the last one.
// The cursor is a grant ID and a page starts strictly after it, so the cursor always advances.
func pageGrants(grants []*v2.Grant, cursor string) ([]*v2.Grant, string, error) {
	slices.SortFunc(grants, func(left, right *v2.Grant) int { return strings.Compare(left.GetId(), right.GetId()) })

	start := 0
	if cursor != "" {
		start = sort.Search(len(grants), func(index int) bool { return grants[index].GetId() > cursor })
	}

	end := min(start+grantsPageSize, len(grants))
	page := grants[start:end]
	if end == len(grants) {
		return page, "", nil
	}

	nextCursor := page[len(page)-1].GetId()
	if nextCursor == "" {
		return nil, "", errors.New("grants page has more items but an empty cursor")
	}
	return page, nextCursor, nil
}

// requirePrincipalType rejects principalType unless it matches want, naming
// noun/verb in the InvalidArgument message (e.g. "group membership" /
// "granted to user accounts").
func requirePrincipalType(principalType string, want *v2.ResourceType, noun, verb string) error {
	if principalType != want.Id {
		return status.Errorf(codes.InvalidArgument, "baton-jamf: %s can only be %s, got resource type %q", noun, verb, principalType)
	}
	return nil
}

// parseResourceID parses idStr as a Jamf numeric id. prefix is the message
// up to (not including) the id value, e.g.
// "baton-jamf: grant group member: invalid group id".
func parseResourceID(idStr, prefix string) (int, error) {
	id, err := strconv.Atoi(idStr)
	if err != nil {
		return 0, status.Errorf(codes.InvalidArgument, "%s %q: %s", prefix, idStr, err)
	}
	return id, nil
}

// membershipIDs validates principal's resource type against want and parses
// container's and principal's numeric ids — the shared preamble every
// Grant/Revoke in group.go, user_group.go and site.go repeats. op is the
// action prefix used in every error message here, e.g. "grant group member".
func membershipIDs(op string, want *v2.ResourceType, container, principal *v2.ResourceId) (int, int, error) {
	if principal.ResourceType != want.Id {
		return 0, 0, status.Errorf(codes.InvalidArgument, "baton-jamf: %s: principal must be resource type %q, got %q", op, want.Id, principal.ResourceType)
	}
	containerID, err := parseResourceID(container.Resource, fmt.Sprintf("baton-jamf: %s: invalid container id", op))
	if err != nil {
		return 0, 0, err
	}
	principalID, err := parseResourceID(principal.Resource, fmt.Sprintf("baton-jamf: %s: invalid principal id", op))
	if err != nil {
		return 0, 0, err
	}
	return containerID, principalID, nil
}

// membershipWriteError wraps a failed membership write for op. Jamf answers a
// 409 (mapped to AlreadyExists by the client package) for writes it rejects, e.g.
// one naming a user deleted since the pre-write read; that read already ruled
// out an existing membership, so a 409 is reported as FailedPrecondition.
// subject names what may have disappeared, e.g. "the user or group".
func membershipWriteError(op, subject string, err error) error {
	if client.IsAlreadyExistsError(err) {
		return status.Errorf(codes.FailedPrecondition, "baton-jamf: %s: Jamf rejected the change with 409 Conflict (%s may no longer exist): %v", op, subject, err)
	}
	return fmt.Errorf("baton-jamf: %s: %w", op, err)
}

// rolePrincipal is the account or group being changed, as last read from Jamf.
type rolePrincipal struct {
	resourceType string // userAccountResourceType.Id or groupResourceType.Id
	id           int
	name         string
	privilegeSet string
	privileges   client.Privileges
}

// getRolePrincipal bypasses the cache and rejects Group Access accounts (their rights come from their groups);
// wrapped errors keep their gRPC code, so NotFound means the principal is gone.
func getRolePrincipal(ctx context.Context, jamfClient *client.Client, rid *v2.ResourceId) (*rolePrincipal, annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)
	switch rid.ResourceType {
	case userAccountResourceType.Id:
		id, err := parseResourceID(rid.Resource, "baton-jamf: invalid user account id")
		if err != nil {
			return nil, nil, err
		}
		account, annos, err := jamfClient.GetUserAccountDetails(ctx, id)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: read account %d: %w", id, err)
		}
		if account.AccessLevel == accessLevelGroupAccess {
			return nil, nil, status.Errorf(codes.FailedPrecondition,
				"baton-jamf: account %q has Group Access, so its rights come from its groups; change them on the group instead.", account.Name)
		}
		return &rolePrincipal{
			resourceType: rid.ResourceType,
			id:           id,
			name:         account.Name,
			privilegeSet: account.PrivilegeSet,
			privileges:   account.Privileges,
		}, annos, nil
	case groupResourceType.Id:
		id, err := parseResourceID(rid.Resource, "baton-jamf: invalid group id")
		if err != nil {
			return nil, nil, err
		}
		group, annos, err := jamfClient.GetGroupDetails(ctx, id)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: read group %d: %w", id, err)
		}
		return &rolePrincipal{
			resourceType: rid.ResourceType,
			id:           id,
			name:         group.Name,
			privilegeSet: group.PrivilegeSet,
			privileges:   group.Privileges,
		}, annos, nil
	default:
		return nil, nil, status.Errorf(codes.InvalidArgument, "baton-jamf: roles and privileges can only be granted/revoked for a user account or group, got resource type %q", rid.ResourceType)
	}
}

// A nil privileges omits the <privileges> element; a non-nil one, even empty, sends it.
func updateRolePrincipal(ctx context.Context, jamfClient *client.Client, jamfPrincipal *rolePrincipal, privilegeSet string, privileges *client.Privileges) (annotations.Annotations, error) {
	if jamfPrincipal.resourceType == userAccountResourceType.Id {
		return jamfClient.UpdateAccountPrivileges(ctx, jamfPrincipal.id, jamfPrincipal.name, privilegeSet, privileges)
	}
	return jamfClient.UpdateGroupPrivileges(ctx, jamfPrincipal.id, jamfPrincipal.name, privilegeSet, privileges)
}

// heldPrivilegeSet returns the built-in set, Custom if splitPrivileges is on and it holds more than Read License Information,
// or "" (no set to show).
func heldPrivilegeSet(privilegeSet string, privileges *client.Privileges, splitPrivileges bool) string {
	switch {
	case slices.Contains(privilegeSets, privilegeSet):
		return privilegeSet
	case splitPrivileges && privilegeSet == privilegeSetCustom &&
		slices.ContainsFunc(privileges.All(), func(privilege string) bool { return privilege != privilegeReadLicenseInformation }):
		return privilegeSetCustom
	default:
		return ""
	}
}

// roleGrant is principal's member grant on a privilege set.
func roleGrant(privilegeSet string, principal *v2.ResourceId) *v2.Grant {
	roleID := &v2.ResourceId{ResourceType: roleResourceType.Id, Resource: privilegeSet}
	return grant.NewGrant(&v2.Resource{Id: roleID}, memberEntitlement, principal)
}

// Jamf returns a built-in set's privileges expanded and locked (Jamf Pro 11.34); only a set change removes them.
func principalPrivilegeGrants(principal *v2.ResourceId, privilegeSet string, privileges *client.Privileges, catalog map[string]struct{}, splitPrivileges bool) []*v2.Grant {
	privilegeType := roleResourceType
	if splitPrivileges {
		privilegeType = privilegeResourceType
	}
	var grants []*v2.Grant
	var privilegeOptions []grant.GrantOption
	if slices.Contains(privilegeSets, privilegeSet) {
		privilegeOptions = append(privilegeOptions, grant.WithAnnotation(&v2.GrantImmutable{}))
	}
	for _, privilege := range dedupeStrings(privileges.All()) {
		if _, inCatalog := catalog[privilege]; inCatalog {
			privilegeID := &v2.ResourceId{ResourceType: privilegeType.Id, Resource: privilege}
			grants = append(grants, grant.NewGrant(&v2.Resource{Id: privilegeID}, memberEntitlement, principal, privilegeOptions...))
		}
	}
	return grants
}

// privilegeResources lists the privilege catalog as resources of resourceType.
// Also stores the catalog the grants read, so Jamf is asked once per sync.
func privilegeResources(
	ctx context.Context, store sessions.SessionStore, jamfClient *client.Client, parentId *v2.ResourceId, resourceType *v2.ResourceType,
) ([]*v2.Resource, annotations.Annotations, error) {
	privileges, annos, err := privilegeCatalog(ctx, store, jamfClient)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list privileges: %w", err)
	}

	resources := make([]*v2.Resource, 0, len(privileges))
	for _, privilege := range privileges {
		privilegeRes, err := privilegeResource(privilege, parentId, resourceType)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build %s resource: %w", resourceType.Id, err)
		}
		resources = append(resources, privilegeRes)
	}
	return resources, annos, nil
}

// Jamf's GET can repeat a privilege in a category; re-sending it would grow the list on every write.
func dedupeStrings(privileges []string) []string {
	if len(privileges) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(privileges))
	deduped := make([]string, 0, len(privileges))
	for _, privilege := range privileges {
		if seen[privilege] {
			continue
		}
		seen[privilege] = true
		deduped = append(deduped, privilege)
	}
	return deduped
}
