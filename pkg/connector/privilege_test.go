package connector

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func privilegeEntitlement(t *testing.T, privilege string) *v2.Entitlement {
	t.Helper()
	resource, err := privilegeResource(privilege, nil, privilegeResourceType)
	if err != nil {
		t.Fatalf("privilegeResource: %v", err)
	}
	return ent.NewPermissionEntitlement(resource, memberEntitlement, ent.WithGrantableTo(userAccountResourceType, groupResourceType))
}

// ── Grant: individual privileges ─────────────────────────────────────────

func TestPrivilegeGrant_IndividualPrivilege_Success(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User", "Update User"}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	grants, annos, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), privilegeEntitlement(t, "Update User"))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	got := string(putBodies[0])
	if !strings.Contains(got, "<privilege_set>Custom</privilege_set>") {
		t.Errorf("expected PUT body to set privilege_set to Custom, got: %s", got)
	}
	if !strings.Contains(got, "<privileges>") || !strings.Contains(got, "Update User") || !strings.Contains(got, "Read User") {
		t.Errorf("expected PUT body to carry the existing privilege plus the new one, got: %s", got)
	}
	if len(grants) != 1 {
		t.Fatalf("want 1 grant, got %d", len(grants))
	}
	if hasMarkerAnnotation(annos) {
		t.Errorf("expected no marker annotations on a fresh individual-privilege grant, got %v", annos)
	}
}

func TestPrivilegeGrant_IndividualPrivilege_Group_Success(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupRoleHandler(t, 7, "Test Group", []client.Group{
		{PrivilegeSet: privilegeSetCustom},
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	grants, _, err := builder.Grant(context.Background(), groupPrincipal(t, 7), privilegeEntitlement(t, "Read User"))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	got := string(putBodies[0])
	for _, unwanted := range []string{"members", "<site>"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("group Role write must never send %q, got: %s", unwanted, got)
		}
	}
	if len(grants) != 1 {
		t.Fatalf("want 1 grant, got %d", len(grants))
	}
}

func TestPrivilegeGrant_IndividualPrivilege_AlreadyHeld_MapsToGrantAlreadyExists(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	grants, annos, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), privilegeEntitlement(t, "Read User"))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the privilege is already held")
	}
	if len(grants) != 1 || grants[0].GetPrincipal().GetId().GetResource() != "42" {
		t.Errorf("expected the existing grant returned on the already-exists path, got %v", grants)
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyExists{}); !ok {
		t.Errorf("expected a GrantAlreadyExists annotation, got %v", annos)
	}
}

// An Administrator whose detail lists the privilege already holds it, so the Grant is a no-op, not a FailedPrecondition.
func TestPrivilegeGrant_IndividualPrivilege_HeldThroughSet_MapsToGrantAlreadyExists(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	_, annos, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), privilegeEntitlement(t, "Read User"))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the privilege is already held")
	}
	if !annos.Contains(&v2.GrantAlreadyExists{}) {
		t.Errorf("expected a GrantAlreadyExists annotation, got %v", annos)
	}
}

func TestPrivilegeGrant_IndividualPrivilege_NotCustom_Rejected(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAuditor},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	_, _, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), privilegeEntitlement(t, "Read User"))
	if err == nil {
		t.Fatal("expected an error granting an individual privilege to a non-Custom principal")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT for a rejected individual-privilege grant")
	}
}

func TestPrivilegeGrant_IndividualPrivilege_GroupAccessAccount_Rejected(t *testing.T) {
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, AccessLevel: accessLevelGroupAccess},
	}, &[][]byte{}))
	builder := newPrivilegeBuilder(jamfClient, true)

	_, _, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), privilegeEntitlement(t, "Read User"))
	if err == nil {
		t.Fatal("expected an error granting an individual privilege to a Group Access account")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
}

// ── Revoke: individual privileges ────────────────────────────────────────

func TestPrivilegeRevoke_IndividualPrivilege_Success(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User", "Update User"}}},
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	privilegeGrant := grant.NewGrant(privilegeEntitlement(t, "Update User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	annos, err := builder.Revoke(context.Background(), privilegeGrant)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	got := string(putBodies[0])
	if strings.Contains(got, "Update User") {
		t.Errorf("expected the revoked privilege to be gone from the PUT body, got: %s", got)
	}
	if !strings.Contains(got, "Read User") {
		t.Errorf("expected the remaining privilege to still be present, got: %s", got)
	}
	if hasMarkerAnnotation(annos) {
		t.Errorf("expected no marker annotations on a fresh individual-privilege revoke, got %v", annos)
	}
}

// Removing the last privilege sends an explicit empty <privileges> block; omitting it leaves Jamf's stored privileges unchanged.
func TestPrivilegeRevoke_IndividualPrivilege_LastOne_ExplicitEmptyBlock(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
		{PrivilegeSet: privilegeSetCustom},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	privilegeGrant := grant.NewGrant(privilegeEntitlement(t, "Read User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	if _, err := builder.Revoke(context.Background(), privilegeGrant); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	want := "<account><name>jappleseed</name><privilege_set>Custom</privilege_set><privileges></privileges></account>"
	if got := string(putBodies[0]); got != want {
		t.Errorf("PUT body = %s, want %s", got, want)
	}
}

func TestPrivilegeRevoke_IndividualPrivilege_NotHeld_MapsToGrantAlreadyRevoked(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	privilegeGrant := grant.NewGrant(privilegeEntitlement(t, "Update User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	annos, err := builder.Revoke(context.Background(), privilegeGrant)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the privilege isn't held")
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
		t.Errorf("expected a GrantAlreadyRevoked annotation, got %v", annos)
	}
}

// A privilege grant left over from a set change (Administrator → Enrollment Only) is already revoked, not blocked
// by the new set.
func TestPrivilegeRevoke_IndividualPrivilege_NotHeldThroughSet_MapsToGrantAlreadyRevoked(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetEnrollmentOnly, Privileges: client.Privileges{JSSObjects: []string{"Read Computers"}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	staleGrant := grant.NewGrant(privilegeEntitlement(t, "Read User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	annos, err := builder.Revoke(context.Background(), staleGrant)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the privilege isn't held")
	}
	if !annos.Contains(&v2.GrantAlreadyRevoked{}) {
		t.Errorf("expected a GrantAlreadyRevoked annotation, got %v", annos)
	}
}

// A privilege held through a built-in set can't be revoked alone; reporting it revoked would be a lie.
func TestPrivilegeRevoke_IndividualPrivilege_HeldThroughSet_FailedPrecondition(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	privilegeGrant := grant.NewGrant(privilegeEntitlement(t, "Read User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	_, err := builder.Revoke(context.Background(), privilegeGrant)
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the privilege comes from a built-in set")
	}
}

func TestPrivilegeRevoke_ReadLicenseInformation_Rejected(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{privilegeReadLicenseInformation}}},
	}, &putBodies))
	builder := newPrivilegeBuilder(jamfClient, true)

	privilegeGrant := grant.NewGrant(privilegeEntitlement(t, privilegeReadLicenseInformation).Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	_, err := builder.Revoke(context.Background(), privilegeGrant)
	if err == nil {
		t.Fatal("expected an error revoking Read License Information")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if !strings.Contains(err.Error(), privilegeReadLicenseInformation) || !strings.Contains(err.Error(), "jappleseed") {
		t.Errorf("expected error to name both the privilege and the principal, got %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT revoking Read License Information")
	}
}

// The single privilege entitlement is grantable to exactly userAccount and group.
func TestPrivilegeEntitlements_AllGrantableToBothPrincipalTypes(t *testing.T) {
	entitlements, _, err := newPrivilegeBuilder(nil, true).StaticEntitlements(context.Background(), rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("StaticEntitlements: %v", err)
	}
	if len(entitlements) != 1 || entitlements[0].GetSlug() != memberEntitlement {
		t.Fatalf("entitlements = %v, want one %q entitlement", entitlements, memberEntitlement)
	}

	var got []string
	for _, resourceType := range entitlements[0].GetGrantableTo() {
		got = append(got, resourceType.GetId())
	}
	slices.Sort(got)
	if want := []string{groupResourceType.Id, userAccountResourceType.Id}; !slices.Equal(got, want) {
		t.Errorf("grantable to %v, want %v", got, want)
	}
}

// The role List owns the privileges unless splitPrivileges is on.
func TestPrivilegeList_SplitPrivilegesOnAndOff(t *testing.T) {
	testCases := []struct {
		name            string
		splitPrivileges bool
		wantIDs         []string
	}{
		{"on", true, []string{"privilege:Delete Users", "privilege:Read Computers", "privilege:Read Users"}},
		{"off", false, nil},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newAdminFixture(t, nil, nil)
			fixture.catalog = []string{"Delete Users", "Read Computers", "Read Users"}
			builder := newPrivilegeBuilder(fixture.client(), testCase.splitPrivileges)

			resources, _, err := builder.List(context.Background(), nil, rs.SyncOpAttrs{Session: newMemorySessionStore()})
			if err != nil {
				t.Fatalf("List: %v", err)
			}

			var gotIDs []string
			for _, listed := range resources {
				gotIDs = append(gotIDs, listed.Id.ResourceType+":"+listed.Id.Resource)
			}
			if !slices.Equal(gotIDs, testCase.wantIDs) {
				t.Errorf("List IDs = %v, want %v", gotIDs, testCase.wantIDs)
			}
		})
	}
}
