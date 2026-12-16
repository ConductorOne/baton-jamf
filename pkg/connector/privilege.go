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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type privilegeBuilder struct {
	resourceType    *v2.ResourceType
	client          *client.Client
	splitPrivileges bool
}

func (p *privilegeBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return p.resourceType
}

// privilegeResource creates a new connector resource for a Jamf individual privilege.
func privilegeResource(privilege string, parentResourceID *v2.ResourceId, resourceType *v2.ResourceType) (*v2.Resource, error) {
	profile := map[string]interface{}{
		"role_name": privilege,
		"role_id":   privilege,
	}

	return resource.NewRoleResource(
		privilege,
		resourceType,
		privilege,
		nil,
		resource.WithParentResourceID(parentResourceID),
		resource.WithResourceProfile(profile),
		resource.WithDescription(fmt.Sprintf("Individual privilege %q — only grantable while the principal's privilege set is %q", privilege, privilegeSetCustom)),
	)
}

func (p *privilegeBuilder) List(ctx context.Context, parentId *v2.ResourceId, attrs resource.SyncOpAttrs) ([]*v2.Resource, *resource.SyncOpResults, error) {
	// Without splitPrivileges the role List returns the privileges.
	if !p.splitPrivileges {
		return nil, nil, nil
	}

	resources, annos, err := privilegeResources(ctx, attrs.Session, p.client, parentId, p.resourceType)
	if err != nil {
		return nil, nil, err
	}
	return resources, &resource.SyncOpResults{Annotations: annos}, nil
}

// Entitlements is unused: StaticEntitlements declares the member entitlement.
func (p *privilegeBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ resource.SyncOpAttrs) ([]*v2.Entitlement, *resource.SyncOpResults, error) {
	return nil, nil, nil
}

// Grantable to both even where Jamf refuses the grant, so Grant answers with an actionable error.
func (p *privilegeBuilder) StaticEntitlements(_ context.Context, _ resource.SyncOpAttrs) ([]*v2.Entitlement, *resource.SyncOpResults, error) {
	return []*v2.Entitlement{
		ent.NewPermissionEntitlement(nil, memberEntitlement,
			ent.WithDisplayName("Member"),
			ent.WithGrantableTo(userAccountResourceType, groupResourceType),
		),
	}, nil, nil
}

// Grants is unused: userAccount's GrantsForResourceType and the group Grants emit the privilege grants.
func (p *privilegeBuilder) Grants(_ context.Context, _ *v2.Resource, _ resource.SyncOpAttrs) ([]*v2.Grant, *resource.SyncOpResults, error) {
	return nil, nil, nil
}

// Grant adds an individual privilege to a Custom principal.
func (p *privilegeBuilder) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	target := entitlement.Resource.Id.Resource
	jamfPrincipal, annos, err := getRolePrincipal(ctx, p.client, principal.Id)
	if err != nil {
		return nil, nil, err
	}
	if jamfPrincipal.privileges.Contains(target) {
		annos.Update(&v2.GrantAlreadyExists{})
		return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
	}

	// Never moves a principal to Custom: Jamf would copy the old set's privileges (see client.privilegesUpdateBody).
	if jamfPrincipal.privilegeSet != privilegeSetCustom {
		return nil, nil, status.Errorf(codes.FailedPrecondition,
			"baton-jamf: %q does not have a Custom privilege set, so individual privileges cannot be granted; "+
				"revoke its current privilege set first (this moves it to Custom) and then grant the privileges.", jamfPrincipal.name)
	}

	// JSSObjects works for any privilege: Jamf files each one under its own category.
	updated := jamfPrincipal.privileges.Map(dedupeStrings)
	updated.JSSObjects = append(updated.JSSObjects, target)
	annos, err = updateRolePrincipal(ctx, p.client, jamfPrincipal, privilegeSetCustom, &updated)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: grant privilege: %w", err)
	}
	return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principal.Id)}, annos, nil
}

// Revoke removes an individual privilege from a Custom principal.
func (p *privilegeBuilder) Revoke(ctx context.Context, gr *v2.Grant) (annotations.Annotations, error) {
	target := gr.Entitlement.Resource.Id.Resource
	jamfPrincipal, annos, err := getRolePrincipal(ctx, p.client, gr.Principal.Id)
	if client.IsNotFoundError(err) {
		// A deleted account or group has nothing left to revoke.
		return annotations.New(&v2.GrantAlreadyRevoked{}), nil
	}
	if err != nil {
		return nil, err
	}
	if !jamfPrincipal.privileges.Contains(target) {
		annos.Update(&v2.GrantAlreadyRevoked{})
		return annos, nil
	}
	if jamfPrincipal.privilegeSet != privilegeSetCustom {
		return nil, status.Errorf(codes.FailedPrecondition,
			"baton-jamf: cannot revoke privilege %q from %q: its privilege set includes it; change the privilege set instead", target, jamfPrincipal.name)
	}
	// Read License Information is refused: Jamf keeps it on every Custom set, so the revoke would silently not happen.
	if target == privilegeReadLicenseInformation {
		return nil, status.Errorf(codes.FailedPrecondition, "baton-jamf: cannot revoke privilege %q from %q: Jamf requires it on every Custom privilege set", target, jamfPrincipal.name)
	}

	updated := jamfPrincipal.privileges.Map(func(category []string) []string {
		return slices.DeleteFunc(dedupeStrings(category), func(privilege string) bool { return privilege == target })
	})
	annos, err = updateRolePrincipal(ctx, p.client, jamfPrincipal, privilegeSetCustom, &updated)
	if err != nil {
		return nil, fmt.Errorf("baton-jamf: revoke privilege: %w", err)
	}
	return annos, nil
}

func newPrivilegeBuilder(jamfClient *client.Client, splitPrivileges bool) *privilegeBuilder {
	return &privilegeBuilder{
		resourceType:    privilegeResourceType,
		client:          jamfClient,
		splitPrivileges: splitPrivileges,
	}
}
