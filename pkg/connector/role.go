package connector

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	"github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type roleBuilder struct {
	resourceType     *v2.ResourceType
	client           *client.Client
	syncUserAccounts bool
}

var _ connectorbuilder.TypeScopedGrantsSyncer = (*roleBuilder)(nil)

func (r *roleBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return r.resourceType
}

// privilegeSets are the built-in sets; privilegeSetCustom is deliberately
// excluded — a Custom account's access is described by its individual
// privileges, not by "Custom" being a role someone holds.
var privilegeSets = []string{privilegeSetAdministrator, privilegeSetAuditor, privilegeSetEnrollmentOnly}

// privilegeReadLicenseInformation is the one privilege Jamf always keeps on
// every Custom privilege set and never lets a client remove — see Revoke's
// individual-privilege path.
const privilegeReadLicenseInformation = "Read License Information"

// roleResource creates a new connector resource for a Jamf role.
func roleResource(ctx context.Context, role string, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	profile := map[string]interface{}{
		"role_name": role,
		"role_id":   role,
	}

	description := fmt.Sprintf("Individual privilege %q — only grantable while the principal's privilege set is %q", role, privilegeSetCustom)
	if slices.Contains(privilegeSets, role) {
		description = fmt.Sprintf(
			"Privilege set of %s — granting this overwrites the principal's current privilege set; revoking moves the principal to %q with only the %q privilege",
			role, privilegeSetCustom, privilegeReadLicenseInformation,
		)
	}

	ret, err := resource.NewRoleResource(
		role,
		roleResourceType,
		role,
		nil,
		resource.WithParentResourceID(parentResourceID),
		resource.WithResourceProfile(profile),
		resource.WithDescription(description),
	)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func (r *roleBuilder) List(ctx context.Context, parentId *v2.ResourceId, attrs resource.SyncOpAttrs) ([]*v2.Resource, *resource.SyncOpResults, error) {
	var rv []*v2.Resource
	for _, privilegeSet := range privilegeSets {
		rr, err := roleResource(ctx, privilegeSet, parentId)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build role resource: %w", err)
		}
		rv = append(rv, rr)
	}

	// Also stores the catalog the grants read, so Jamf is asked once per sync.
	privileges, annos, err := privilegeCatalog(ctx, attrs.Session, r.client)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list privileges: %w", err)
	}

	for _, privilege := range privileges {
		rr, err := roleResource(ctx, privilege, parentId)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build role resource: %w", err)
		}
		rv = append(rv, rr)
	}

	return rv, &resource.SyncOpResults{Annotations: annos}, nil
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

// Grants is unused: GrantsForResourceType emits the accounts' role grants; the group Grants emits the groups'.
func (r *roleBuilder) Grants(_ context.Context, _ *v2.Resource, _ resource.SyncOpAttrs) ([]*v2.Grant, *resource.SyncOpResults, error) {
	return nil, nil, nil
}

// accountRolesPageSize keeps a page of accounts holding every privilege (10 × ~528 grants of ~270 bytes,
// about 1.5 MB) well under gRPC's 4 MiB response limit.
const accountRolesPageSize = 10

// GrantsForResourceType grants each account on the page its built-in privilege set and the individual privileges it
// holds. Groups' role grants come from the group Grants.
func (r *roleBuilder) GrantsForResourceType(ctx context.Context, _ string, attrs resource.SyncOpAttrs) ([]*v2.Grant, *resource.SyncOpResults, error) {
	// Role grants only name accounts.
	if !r.syncUserAccounts {
		return nil, nil, nil
	}

	// The accounts and detail reads below supply the annotations.
	catalog, _, err := privilegeCatalogSet(ctx, attrs.Session, r.client)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list role grants: %w", err)
	}
	accounts, nextPage, annos, err := r.client.GetProAccounts(ctx, "", attrs.PageToken.Token, accountRolesPageSize)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list role grants: %w", err)
	}

	var grants []*v2.Grant
	for _, account := range accounts {
		// The accounts list has no privileges; only the account detail does.
		detail, detailAnnos, err := r.client.GetUserAccountDetails(ctx, account.ID)
		if client.IsNotFoundError(err) {
			ctxzap.Extract(ctx).Debug("baton-jamf: account deleted since it was listed; skipping its privileges",
				zap.Int("account_id", account.ID))
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: read account %d detail: %w", account.ID, err)
		}
		annos = detailAnnos
		accountID := &v2.ResourceId{ResourceType: userAccountResourceType.Id, Resource: strconv.Itoa(account.ID)}
		grants = append(grants, principalRoleGrants(accountID, detail.PrivilegeSet, &detail.Privileges, catalog)...)
	}
	return grants, &resource.SyncOpResults{NextPageToken: nextPage, Annotations: annos}, nil
}

// principalRoleGrants returns a principal's grants on its built-in set and its catalog privileges. Jamf lists a
// built-in set's privileges expanded (checked on Jamf Pro 11.34) and locks them; only a set change removes them.
func principalRoleGrants(principal *v2.ResourceId, privilegeSet string, privileges *client.Privileges, catalog map[string]struct{}) []*v2.Grant {
	var grants []*v2.Grant
	var privilegeOptions []grant.GrantOption
	if slices.Contains(privilegeSets, privilegeSet) {
		grants = append(grants, roleGrant(privilegeSet, principal))
		privilegeOptions = append(privilegeOptions, grant.WithAnnotation(&v2.GrantImmutable{}))
	}
	for _, privilege := range dedupeStrings(privileges.All()) {
		if _, inCatalog := catalog[privilege]; inCatalog {
			grants = append(grants, roleGrant(privilege, principal, privilegeOptions...))
		}
	}
	return grants
}

// roleGrant is principal's member grant on a role.
func roleGrant(role string, principal *v2.ResourceId, options ...grant.GrantOption) *v2.Grant {
	roleID := &v2.ResourceId{ResourceType: roleResourceType.Id, Resource: role}
	return grant.NewGrant(&v2.Resource{Id: roleID}, memberEntitlement, principal, options...)
}

// rolePrincipal is the account or group whose role is being changed, as last
// read from Jamf.
type rolePrincipal struct {
	resourceType string // userAccountResourceType.Id or groupResourceType.Id
	id           int
	name         string
	privilegeSet string
	privileges   client.Privileges
	accessLevel  string // empty for groups
}

// rolePrincipalID parses rid's numeric id, rejecting any principal resource
// type other than userAccount/group with InvalidArgument — shared by
// getRolePrincipal.
func rolePrincipalID(rid *v2.ResourceId) (int, error) {
	switch rid.ResourceType {
	case userAccountResourceType.Id:
		return parseResourceID(rid.Resource, "baton-jamf: invalid user account id")
	case groupResourceType.Id:
		return parseResourceID(rid.Resource, "baton-jamf: invalid group id")
	default:
		return 0, status.Errorf(codes.InvalidArgument, "baton-jamf: role can only be granted/revoked for a user account or group, got resource type %q", rid.ResourceType)
	}
}

// requireDirectPrivileges reports a FailedPrecondition error unless p holds
// its own privilege_set directly — i.e. p is not a Group Access account,
// whose rights come from its groups instead. verb names the caller's
// corrective action (e.g. "assign the role to the group instead" for Grant).
func (p *rolePrincipal) requireDirectPrivileges(verb string) error {
	if p.resourceType == userAccountResourceType.Id && p.accessLevel == accessLevelGroupAccess {
		return status.Errorf(codes.FailedPrecondition,
			"baton-jamf: account %q has Group Access, so its rights come from its groups; %s.", p.name, verb)
	}
	return nil
}

// getRolePrincipal reads the account/group backing rid. Client errors are
// returned unwrapped so callers can check client.IsNotFoundError.
func (r *roleBuilder) getRolePrincipal(ctx context.Context, rid *v2.ResourceId) (*rolePrincipal, annotations.Annotations, error) {
	id, err := rolePrincipalID(rid)
	if err != nil {
		return nil, nil, err
	}

	if rid.ResourceType == userAccountResourceType.Id {
		account, annos, err := r.client.GetUserAccountDetails(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		return &rolePrincipal{
			resourceType: rid.ResourceType,
			id:           id,
			name:         account.Name,
			privilegeSet: account.PrivilegeSet,
			privileges:   account.Privileges,
			accessLevel:  account.AccessLevel,
		}, annos, nil
	}

	group, annos, err := r.client.GetGroupDetails(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	return &rolePrincipal{
		resourceType: rid.ResourceType,
		id:           id,
		name:         group.Name,
		privilegeSet: group.PrivilegeSet,
		privileges:   group.Privileges,
	}, annos, nil
}

// updateRolePrincipal sends the minimal privilege-only PUT for p. A nil
// privileges omits the <privileges> element entirely; a non-nil pointer — even
// to an all-empty Privileges — forces an explicit element.
func (r *roleBuilder) updateRolePrincipal(ctx context.Context, p *rolePrincipal, privilegeSet string, privileges *client.Privileges) (annotations.Annotations, error) {
	if p.resourceType == userAccountResourceType.Id {
		return r.client.UpdateAccountPrivileges(ctx, p.id, p.name, privilegeSet, privileges)
	}
	return r.client.UpdateGroupPrivileges(ctx, p.id, p.name, privilegeSet, privileges)
}

// Grant sets principal (a userAccount or group) to hold the Role resource
// backing entitlement — either one of the three built-in privilege sets
// (Administrator, Auditor, Enrollment Only) or an individual privilege. See
// grantPrivilegeSet and grantIndividualPrivilege for the respective rules.
func (r *roleBuilder) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	p, annos, err := r.getRolePrincipal(ctx, principal.Id)
	if err != nil {
		if status.Code(err) == codes.InvalidArgument {
			return nil, nil, err
		}
		if client.IsNotFoundError(err) {
			return nil, nil, status.Errorf(codes.NotFound, "baton-jamf: grant role: %s %q not found", principal.Id.ResourceType, principal.Id.Resource)
		}
		return nil, nil, fmt.Errorf("baton-jamf: grant role: %w", err)
	}

	if err := p.requireDirectPrivileges("assign the role to the group instead"); err != nil {
		return nil, nil, err
	}

	target := entitlement.Resource.Id.Resource

	if slices.Contains(privilegeSets, target) {
		return r.grantPrivilegeSet(ctx, p, annos, target, principal.Id, entitlement)
	}
	return r.grantIndividualPrivilege(ctx, p, annos, target, principal.Id, entitlement)
}

// grantPrivilegeSet handles Grant of a built-in privilege set. Single-valued
// and never gated on the principal's current privilege_set: granting
// displaces whatever privilege_set (including Custom) the principal
// previously held.
func (r *roleBuilder) grantPrivilegeSet(
	ctx context.Context,
	p *rolePrincipal,
	annos annotations.Annotations,
	target string,
	principalID *v2.ResourceId,
	entitlement *v2.Entitlement,
) ([]*v2.Grant, annotations.Annotations, error) {
	if p.privilegeSet == target {
		// Already holds this exact privilege set — nothing would be
		// displaced, and re-sending the same PUT would only churn Jamf's
		// audit log.
		annos.Update(&v2.GrantAlreadyExists{})
		return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principalID)}, annos, nil
	}

	if p.privilegeSet == privilegeSetCustom {
		ctxzap.Extract(ctx).Debug("baton-jamf: grant role: displacing a Custom privilege set discards its individual privileges",
			zap.String("principal", p.name))
	}

	annos, err := r.updateRolePrincipal(ctx, p, target, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: grant role: %w", err)
	}

	newGrant := grant.NewGrant(entitlement.Resource, memberEntitlement, principalID)
	// GrantReplaced names only the old set's grant; the old set's privilege grants drop on the next sync.
	replaced := replacedPrivilegeSetAnnotation(ctx, p.privilegeSet, target, principalID, entitlement)
	annos.Merge(replaced...)
	return []*v2.Grant{newGrant}, annos, nil
}

// grantIndividualPrivilege never moves a principal to Custom: Jamf would copy the previous set's whole privilege list
// (see client.privilegesUpdateBody).
func (r *roleBuilder) grantIndividualPrivilege(
	ctx context.Context,
	p *rolePrincipal,
	annos annotations.Annotations,
	target string,
	principalID *v2.ResourceId,
	entitlement *v2.Entitlement,
) ([]*v2.Grant, annotations.Annotations, error) {
	if p.privileges.Contains(target) {
		annos.Update(&v2.GrantAlreadyExists{})
		return []*v2.Grant{grant.NewGrant(entitlement.Resource, memberEntitlement, principalID)}, annos, nil
	}

	if p.privilegeSet != privilegeSetCustom {
		return nil, nil, status.Errorf(codes.FailedPrecondition,
			"baton-jamf: %q does not have a Custom privilege set, so individual privileges cannot be granted; "+
				"revoke its current privilege set first (this moves it to Custom) and then grant the privileges.", p.name)
	}

	updated := addPrivilege(p.privileges, target)
	annos, err := r.updateRolePrincipal(ctx, p, privilegeSetCustom, &updated)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: grant role: %w", err)
	}

	newGrant := grant.NewGrant(entitlement.Resource, memberEntitlement, principalID)
	return []*v2.Grant{newGrant}, annos, nil
}

// addPrivilege returns a deduped copy of current with target added under the
// JSSObjects category — Jamf files every privilege name under its correct
// category regardless of which category element it was sent under, so where
// a newly granted privilege is placed in the request body doesn't affect
// which category it ends up stored in.
func addPrivilege(current client.Privileges, target string) client.Privileges {
	updated := dedupePrivileges(current)
	if !slices.Contains(updated.JSSObjects, target) {
		updated.JSSObjects = append(updated.JSSObjects, target)
	}
	return updated
}

// removePrivilege returns a deduped copy of current with target removed from
// whichever category(ies) it appears in.
func removePrivilege(current client.Privileges, target string) client.Privileges {
	return dedupePrivileges(current).Map(func(s []string) []string { return removeString(s, target) })
}

// dedupePrivileges returns a copy of p with each category's duplicate
// entries removed — Jamf's GET response can contain duplicates within a
// category, and re-sending them verbatim would only grow the list on every
// write.
func dedupePrivileges(p client.Privileges) client.Privileges {
	return p.Map(dedupeStrings)
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func removeString(in []string, target string) []string {
	return slices.DeleteFunc(slices.Clone(in), func(s string) bool { return s == target })
}

// replacedPrivilegeSetAnnotation reports a GrantReplaced annotation naming the
// grant that Grant's write just displaced. previousPrivilegeSet is the
// principal's privilege_set as read BEFORE the write. Returns nil — and the
// annotation is skipped — when previousPrivilegeSet is empty/unset, Custom
// (individual privileges have no single Role-resource grant to name as
// displaced; grantPrivilegeSet logs that case separately), already the
// target set (nothing was displaced), or when building the previous
// resource fails: the write already succeeded by this point, so a failure
// here is logged at Debug rather than failing an otherwise-successful Grant.
func replacedPrivilegeSetAnnotation(
	ctx context.Context,
	previousPrivilegeSet, targetPrivilegeSet string,
	principalID *v2.ResourceId,
	entitlement *v2.Entitlement,
) annotations.Annotations {
	if previousPrivilegeSet == targetPrivilegeSet || !slices.Contains(privilegeSets, previousPrivilegeSet) {
		return nil
	}

	oldRoleResource, err := roleResource(ctx, previousPrivilegeSet, entitlement.Resource.ParentResourceId)
	if err != nil {
		ctxzap.Extract(ctx).Debug("baton-jamf: grant role: failed to build previous privilege set resource for GrantReplaced",
			zap.Error(err))
		return nil
	}
	oldEntitlement := ent.NewPermissionEntitlement(oldRoleResource, memberEntitlement)
	replacedGrantID := grant.NewGrantID(principalID, oldEntitlement)

	return annotations.New(&v2.GrantReplaced{ReplacedGrantId: replacedGrantID})
}

// Revoke revokes gr's Role grant (either a built-in privilege set or an
// individual privilege) from gr's principal (a userAccount or group). See
// revokePrivilegeSet and revokeIndividualPrivilege for the respective rules.
// If the account/group backing the grant has itself been deleted,
// GetUserAccountDetails/GetGroupDetails 404s, which is mapped to
// GrantAlreadyRevoked — a deleted principal trivially has nothing left to
// revoke.
func (r *roleBuilder) Revoke(ctx context.Context, gr *v2.Grant) (annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	p, annos, err := r.getRolePrincipal(ctx, gr.Principal.Id)
	if err != nil {
		if status.Code(err) == codes.InvalidArgument {
			return nil, err
		}
		if client.IsNotFoundError(err) {
			return annotations.New(&v2.GrantAlreadyRevoked{}), nil
		}
		return nil, fmt.Errorf("baton-jamf: revoke role: %w", err)
	}

	if err := p.requireDirectPrivileges("revoke the role from the group instead"); err != nil {
		return nil, err
	}

	target := gr.Entitlement.Resource.Id.Resource
	if slices.Contains(privilegeSets, target) {
		return r.revokePrivilegeSet(ctx, p, annos, target)
	}
	return r.revokeIndividualPrivilege(ctx, p, annos, target)
}

// revokePrivilegeSet handles Revoke of a built-in privilege set. There is no
// neutral/no-access privilege_set in Jamf's enum, so revoking a set moves the
// principal to Custom with an explicit empty <privileges> block — the lowest
// access Jamf allows (it always re-adds "Read License Information" and never
// lets a client remove it). Revoke only does this if the principal STILL
// holds the specific set gr's entitlement names: a Grant for a different set
// may have displaced this grant's privilege_set already (see Grant's
// GrantReplaced annotation), and downgrading here would then wipe out
// whatever the principal currently, legitimately holds.
func (r *roleBuilder) revokePrivilegeSet(ctx context.Context, p *rolePrincipal, annos annotations.Annotations, target string) (annotations.Annotations, error) {
	if p.privilegeSet != target {
		annos.Update(&v2.GrantAlreadyRevoked{})
		return annos, nil
	}

	empty := client.Privileges{}
	annos, err := r.updateRolePrincipal(ctx, p, privilegeSetCustom, &empty)
	if err != nil {
		return nil, fmt.Errorf("baton-jamf: revoke role: %w", err)
	}

	return annos, nil
}

// revokeIndividualPrivilege handles Revoke of a single named privilege.
// A privilege held through a built-in set is rejected: only a set change removes it.
// "Read License Information" is rejected outright — Jamf requires it on
// every Custom privilege set and silently keeps it even if asked to remove
// it, so reporting success here would be a lie.
func (r *roleBuilder) revokeIndividualPrivilege(ctx context.Context, p *rolePrincipal, annos annotations.Annotations, target string) (annotations.Annotations, error) {
	if !p.privileges.Contains(target) {
		annos.Update(&v2.GrantAlreadyRevoked{})
		return annos, nil
	}

	if p.privilegeSet != privilegeSetCustom {
		return nil, status.Errorf(codes.FailedPrecondition,
			"baton-jamf: cannot revoke privilege %q from %q: its privilege set includes it; change the privilege set instead", target, p.name)
	}

	if target == privilegeReadLicenseInformation {
		return nil, status.Errorf(codes.FailedPrecondition, "baton-jamf: cannot revoke privilege %q from %q: Jamf requires it on every Custom privilege set", target, p.name)
	}

	updated := removePrivilege(p.privileges, target)
	annos, err := r.updateRolePrincipal(ctx, p, privilegeSetCustom, &updated)
	if err != nil {
		return nil, fmt.Errorf("baton-jamf: revoke role: %w", err)
	}

	return annos, nil
}

func newRoleBuilder(jamfClient *client.Client, syncUserAccounts bool) *roleBuilder {
	return &roleBuilder{
		resourceType:     roleResourceType,
		client:           jamfClient,
		syncUserAccounts: syncUserAccounts,
	}
}
