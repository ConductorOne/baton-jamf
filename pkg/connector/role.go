package connector

import (
	"context"
	"fmt"
	"slices"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	"github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type roleBuilder struct {
	resourceType    *v2.ResourceType
	client          *client.Client
	splitPrivileges bool
}

func (r *roleBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return r.resourceType
}

// privilegeSets are the built-in sets, whose privileges Jamf fixes and locks. Custom's are hand-picked.
var privilegeSets = []string{privilegeSetAdministrator, privilegeSetAuditor, privilegeSetEnrollmentOnly}

// knownPrivilegeSets are the role resources with splitPrivileges: the built-in sets and Custom.
var knownPrivilegeSets = append(slices.Clone(privilegeSets), privilegeSetCustom)

// Jamf keeps this privilege on every Custom set and ignores requests to remove it.
const privilegeReadLicenseInformation = "Read License Information"

// roleResource creates a new connector resource for a Jamf privilege set.
func roleResource(privilegeSet string, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	profile := map[string]interface{}{
		"role_name": privilegeSet,
		"role_id":   privilegeSet,
	}

	description := fmt.Sprintf(
		"Privilege set of %s — granting this overwrites the principal's current privilege set; revoking moves the principal to %q with only the %q privilege",
		privilegeSet, privilegeSetCustom, privilegeReadLicenseInformation,
	)
	if privilegeSet == privilegeSetCustom {
		description = fmt.Sprintf(
			"Individual privileges picked one by one — a principal gets this when its role is revoked and individual privileges are granted; revoking removes all of them except %q",
			privilegeReadLicenseInformation,
		)
	}

	return resource.NewRoleResource(
		privilegeSet,
		roleResourceType,
		privilegeSet,
		nil,
		resource.WithParentResourceID(parentResourceID),
		resource.WithResourceProfile(profile),
		resource.WithDescription(description),
	)
}

func (r *roleBuilder) List(ctx context.Context, parentId *v2.ResourceId, attrs resource.SyncOpAttrs) ([]*v2.Resource, *resource.SyncOpResults, error) {
	listedSets := privilegeSets
	if r.splitPrivileges {
		listedSets = knownPrivilegeSets
	}
	resources := make([]*v2.Resource, 0, len(listedSets))
	for _, privilegeSet := range listedSets {
		setResource, err := roleResource(privilegeSet, parentId)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build role resource: %w", err)
		}
		resources = append(resources, setResource)
	}
	if r.splitPrivileges {
		return resources, nil, nil
	}

	privileges, annos, err := privilegeResources(ctx, attrs.Session, r.client, parentId, roleResourceType)
	if err != nil {
		return nil, nil, err
	}
	return append(resources, privileges...), &resource.SyncOpResults{Annotations: annos}, nil
}

// Entitlements is unused: StaticEntitlements declares the member entitlement.
func (r *roleBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ resource.SyncOpAttrs) ([]*v2.Entitlement, *resource.SyncOpResults, error) {
	return nil, nil, nil
}

// Grantable to both even where Jamf refuses the grant, so Grant answers with an actionable error.
func (r *roleBuilder) StaticEntitlements(_ context.Context, _ resource.SyncOpAttrs) ([]*v2.Entitlement, *resource.SyncOpResults, error) {
	return []*v2.Entitlement{
		ent.NewPermissionEntitlement(nil, memberEntitlement,
			ent.WithDisplayName("Member"),
			ent.WithGrantableTo(userAccountResourceType, groupResourceType),
		),
	}, nil, nil
}

// Grants is unused: userAccount's GrantsForResourceType and the group Grants emit the role grants.
func (r *roleBuilder) Grants(_ context.Context, _ *v2.Resource, _ resource.SyncOpAttrs) ([]*v2.Grant, *resource.SyncOpResults, error) {
	return nil, nil, nil
}

// Grant replaces the principal's privilege set with a built-in one; Custom can't be granted directly. role:<privilege> goes to the privilege rules.
func (r *roleBuilder) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	target := entitlement.Resource.Id.Resource
	if target == privilegeSetCustom {
		jamfPrincipal, annos, err := getRolePrincipal(ctx, r.client, principal.Id)
		if err != nil {
			return nil, nil, err
		}
		if heldPrivilegeSet(jamfPrincipal.privilegeSet, &jamfPrincipal.privileges, true) == privilegeSetCustom {
			annos.Update(&v2.GrantAlreadyExists{})
			return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
		}
		return nil, nil, status.Errorf(codes.InvalidArgument,
			"baton-jamf: %q can't be granted directly; revoke the principal's current role, then grant the individual privileges", privilegeSetCustom)
	}
	// role:<privilege>: the default model, or a grant synced before the field was on.
	if !slices.Contains(privilegeSets, target) {
		return newPrivilegeBuilder(r.client, r.splitPrivileges).Grant(ctx, principal, entitlement)
	}

	jamfPrincipal, annos, err := getRolePrincipal(ctx, r.client, principal.Id)
	if err != nil {
		return nil, nil, err
	}
	if jamfPrincipal.privilegeSet == target {
		// Skip the PUT: re-sending the same set only churns Jamf's audit log.
		annos.Update(&v2.GrantAlreadyExists{})
		return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
	}

	if jamfPrincipal.privilegeSet == privilegeSetCustom {
		ctxzap.Extract(ctx).Debug("baton-jamf: grant role: displacing a Custom privilege set discards its individual privileges",
			zap.String("principal", jamfPrincipal.name))
	}
	// Replaces whatever set the principal holds, Custom included.
	annos, err = updateRolePrincipal(ctx, r.client, jamfPrincipal, target, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: grant role: %w", err)
	}

	// GrantReplaced names only the old set's grant; the old set's privilege grants drop on the next sync.
	if previous := heldPrivilegeSet(jamfPrincipal.privilegeSet, &jamfPrincipal.privileges, r.splitPrivileges); previous != "" {
		annos.Update(&v2.GrantReplaced{ReplacedGrantId: roleGrant(previous, principal.Id).GetId()})
	}
	return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
}

// Revoke moves the principal from the revoked role to Custom with no individual privileges. role:<privilege> goes to the privilege rules.
func (r *roleBuilder) Revoke(ctx context.Context, gr *v2.Grant) (annotations.Annotations, error) {
	target := gr.Entitlement.Resource.Id.Resource
	// role:<privilege>: the default model, or a grant synced before the field was on.
	if !slices.Contains(knownPrivilegeSets, target) {
		return newPrivilegeBuilder(r.client, r.splitPrivileges).Revoke(ctx, gr)
	}

	jamfPrincipal, annos, err := getRolePrincipal(ctx, r.client, gr.Principal.Id)
	if client.IsNotFoundError(err) {
		// A deleted account or group has nothing left to revoke.
		return annotations.New(&v2.GrantAlreadyRevoked{}), nil
	}
	if err != nil {
		return nil, err
	}
	// Skipped when it no longer holds target, so a stale grant doesn't wipe the set it holds now.
	// A role:Custom grant synced while the field was on still revokes after it's turned off.
	if heldPrivilegeSet(jamfPrincipal.privilegeSet, &jamfPrincipal.privileges, true) != target {
		annos.Update(&v2.GrantAlreadyRevoked{})
		return annos, nil
	}

	// Jamf has no privilege set without access.
	annos, err = updateRolePrincipal(ctx, r.client, jamfPrincipal, privilegeSetCustom, &client.Privileges{})
	if err != nil {
		return nil, fmt.Errorf("baton-jamf: revoke role: %w", err)
	}
	return annos, nil
}

func newRoleBuilder(jamfClient *client.Client, splitPrivileges bool) *roleBuilder {
	return &roleBuilder{
		resourceType:    roleResourceType,
		client:          jamfClient,
		splitPrivileges: splitPrivileges,
	}
}
