package connector

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func roleEntitlement(t *testing.T, privilegeSet string) *v2.Entitlement {
	t.Helper()
	resource, err := roleResource(context.Background(), privilegeSet, nil)
	if err != nil {
		t.Fatalf("roleResource: %v", err)
	}
	return ent.NewPermissionEntitlement(resource, memberEntitlement, ent.WithGrantableTo(userAccountResourceType, groupResourceType))
}

func userAccountPrincipal(t *testing.T, id int) *v2.Resource {
	t.Helper()
	r, err := userAccountResource(&client.UserAccount{BaseType: client.BaseType{ID: id, Name: "jappleseed"}}, nil)
	if err != nil {
		t.Fatalf("userAccountResource: %v", err)
	}
	return r
}

func groupPrincipal(t *testing.T, id int) *v2.Resource {
	t.Helper()
	r, err := groupResource(&client.Group{BaseType: client.BaseType{ID: id, Name: "Test Group"}}, nil)
	if err != nil {
		t.Fatalf("groupResource: %v", err)
	}
	return r
}

// accountRoleHandler serves GET /JSSResource/accounts/userid/{id} returning
// the n-th entry of snapshots on the n-th GET (clamped to the last entry
// once exhausted). Every PUT body received is appended to putBodies.
func accountRoleHandler(t *testing.T, id int, name string, snapshots []client.UserAccount, putBodies *[][]byte) http.HandlerFunc {
	t.Helper()
	getCount := 0
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			idx := getCount
			if idx >= len(snapshots) {
				idx = len(snapshots) - 1
			}
			getCount++
			snap := snapshots[idx]
			snap.ID = id
			snap.Name = name
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(client.UserAccountResponse{UserAccount: snap})
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read PUT body: %v", err)
			}
			*putBodies = append(*putBodies, body)
			w.WriteHeader(http.StatusCreated)
		default:
			t.Fatalf("unexpected method %s", r.Method)
		}
	}
}

// groupRoleHandler is accountRoleHandler's group counterpart, for
// /JSSResource/accounts/groupid/{id}.
func groupRoleHandler(t *testing.T, id int, name string, snapshots []client.Group, putBodies *[][]byte) http.HandlerFunc {
	t.Helper()
	getCount := 0
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			idx := getCount
			if idx >= len(snapshots) {
				idx = len(snapshots) - 1
			}
			getCount++
			snap := snapshots[idx]
			snap.ID = id
			snap.Name = name
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(client.GroupResponse{Group: snap})
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read PUT body: %v", err)
			}
			*putBodies = append(*putBodies, body)
			w.WriteHeader(http.StatusCreated)
		default:
			t.Fatalf("unexpected method %s", r.Method)
		}
	}
}

// ── Grant: privilege sets ────────────────────────────────────────────────

func TestRoleGrant_UserAccount_SetsPrivilegeSet(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAuditor},
		{PrivilegeSet: privilegeSetAdministrator},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	grants, annos, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, privilegeSetAdministrator))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	if !strings.Contains(string(putBodies[0]), "<privilege_set>Administrator</privilege_set>") {
		t.Errorf("expected PUT body to set privilege_set to Administrator, got: %s", putBodies[0])
	}
	if strings.Contains(string(putBodies[0]), "<privileges>") || strings.Contains(string(putBodies[0]), "<site>") {
		t.Errorf("expected no privileges/site element when granting a built-in set, got: %s", putBodies[0])
	}
	if len(grants) != 1 {
		t.Fatalf("want 1 grant, got %d", len(grants))
	}
	replaced := &v2.GrantReplaced{}
	ok, err := annos.Pick(replaced)
	if err != nil {
		t.Fatalf("annos.Pick: %v", err)
	}
	if !ok {
		t.Fatalf("expected a GrantReplaced annotation displacing the previous Auditor grant, got %v", annos)
	}

	oldResource, err := roleResource(context.Background(), privilegeSetAuditor, nil)
	if err != nil {
		t.Fatalf("roleResource: %v", err)
	}
	oldEntitlement := ent.NewPermissionEntitlement(oldResource, memberEntitlement)
	wantReplacedID := grant.NewGrantID(userAccountPrincipal(t, 42).Id, oldEntitlement)
	if replaced.GetReplacedGrantId() != wantReplacedID {
		t.Errorf("GrantReplaced.ReplacedGrantId = %q, want %q", replaced.GetReplacedGrantId(), wantReplacedID)
	}
}

func TestRoleGrant_Group_SetsPrivilegeSet(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupRoleHandler(t, 7, "Test Group", []client.Group{
		{PrivilegeSet: privilegeSetAuditor},
		{PrivilegeSet: privilegeSetAdministrator},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	grants, annos, err := r.Grant(context.Background(), groupPrincipal(t, 7), roleEntitlement(t, privilegeSetAdministrator))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	got := string(putBodies[0])
	if !strings.Contains(got, "<privilege_set>Administrator</privilege_set>") {
		t.Errorf("expected PUT body to set privilege_set to Administrator, got: %s", got)
	}
	for _, unwanted := range []string{"members", "<site>"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("group Role write must never send %q, got: %s", unwanted, got)
		}
	}
	if len(grants) != 1 {
		t.Fatalf("want 1 grant, got %d", len(grants))
	}
	if ok, _ := annos.Pick(&v2.GrantReplaced{}); !ok {
		t.Errorf("expected a GrantReplaced annotation displacing the previous Auditor grant, got %v", annos)
	}
}

// TestRoleGrant_EnrollmentOnly_IsGrantable covers the design change from the
// old fixed-floor model: Enrollment Only is now an independently grantable
// set like any other, not a dead end.
func TestRoleGrant_EnrollmentOnly_IsGrantable(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator},
		{PrivilegeSet: privilegeSetEnrollmentOnly},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	grants, _, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, privilegeSetEnrollmentOnly))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	if len(grants) != 1 {
		t.Fatalf("want 1 grant, got %d", len(grants))
	}
}

func TestRoleGrant_NoGrantReplaced_WhenPreviouslyCustomOrUnassigned(t *testing.T) {
	for _, previous := range []string{privilegeSetCustom, ""} {
		t.Run(previous, func(t *testing.T) {
			var putBodies [][]byte
			jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
				{PrivilegeSet: previous},
				{PrivilegeSet: privilegeSetAdministrator},
			}, &putBodies))
			r := newRoleBuilder(jamfClient, false)

			grants, annos, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, privilegeSetAdministrator))
			if err != nil {
				t.Fatalf("Grant: %v", err)
			}
			if len(putBodies) != 1 {
				t.Error("expected a PUT to set the new privilege_set")
			}
			if len(grants) != 1 {
				t.Fatalf("want 1 grant, got %d", len(grants))
			}
			if hasMarkerAnnotation(annos) {
				t.Errorf("expected no marker annotations when the previous privilege_set was %q, got %v", previous, annos)
			}
		})
	}
}

func TestRoleGrant_AlreadyHasPrivilegeSet_MapsToGrantAlreadyExists(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	grants, annos, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, privilegeSetAdministrator))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the principal already holds this privilege set")
	}
	if len(grants) != 1 || grants[0].GetPrincipal().GetId().GetResource() != "42" {
		t.Errorf("expected the existing grant returned on the already-exists path, got %v", grants)
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyExists{}); !ok {
		t.Errorf("expected a GrantAlreadyExists annotation, got %v", annos)
	}
}

func TestRoleGrant_Deleted404_MapsToNotFound(t *testing.T) {
	for _, tc := range []struct {
		name      string
		principal *v2.Resource
	}{
		{"userAccount", userAccountPrincipal(t, 42)},
		{"group", groupPrincipal(t, 7)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRoleBuilder(newTestJamfClient(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet {
					t.Fatalf("unexpected method %s", req.Method)
				}
				w.WriteHeader(http.StatusNotFound)
			}), false)

			_, _, err := r.Grant(context.Background(), tc.principal, roleEntitlement(t, privilegeSetAdministrator))
			if err == nil {
				t.Fatal("expected an error for a missing principal")
			}
			if status.Code(err) != codes.NotFound {
				t.Errorf("expected NotFound, got %v", err)
			}
		})
	}
}

func TestRoleGrant_GroupAccessAccount_Rejected(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAuditor, AccessLevel: accessLevelGroupAccess},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	_, _, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, privilegeSetAdministrator))
	if err == nil {
		t.Fatal("expected an error granting a role to a Group Access account")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT for a Group Access account")
	}
}

func TestRoleGrant_NonUserAccountOrGroupPrincipal_Rejected(t *testing.T) {
	r := newRoleBuilder(newTestJamfClient(t, failOnCallHandler(t)), false)
	_, _, err := r.Grant(context.Background(), userPrincipal(t, 42), roleEntitlement(t, privilegeSetAdministrator))
	if err == nil {
		t.Fatal("expected an error granting a role to a non-userAccount/group principal")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", err)
	}
}

// ── Grant: individual privileges ─────────────────────────────────────────

func TestRoleGrant_IndividualPrivilege_Success(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User", "Update User"}}},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	grants, annos, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, "Update User"))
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

func TestRoleGrant_IndividualPrivilege_Group_Success(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupRoleHandler(t, 7, "Test Group", []client.Group{
		{PrivilegeSet: privilegeSetCustom},
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	grants, _, err := r.Grant(context.Background(), groupPrincipal(t, 7), roleEntitlement(t, "Read User"))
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

func TestRoleGrant_IndividualPrivilege_AlreadyHeld_MapsToGrantAlreadyExists(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	grants, annos, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, "Read User"))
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
func TestRoleGrant_IndividualPrivilege_HeldThroughSet_MapsToGrantAlreadyExists(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newRoleBuilder(jamfClient, false)

	_, annos, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, "Read User"))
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

func TestRoleGrant_IndividualPrivilege_NotCustom_Rejected(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAuditor},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	_, _, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, "Read User"))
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

func TestRoleGrant_IndividualPrivilege_GroupAccessAccount_Rejected(t *testing.T) {
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, AccessLevel: accessLevelGroupAccess},
	}, &[][]byte{}))
	r := newRoleBuilder(jamfClient, false)

	_, _, err := r.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, "Read User"))
	if err == nil {
		t.Fatal("expected an error granting an individual privilege to a Group Access account")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
}

// ── Revoke: privilege sets ───────────────────────────────────────────────

func TestRoleRevoke_UserAccount_MovesToCustomWithExplicitEmptyBlock(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator},
		{PrivilegeSet: privilegeSetCustom},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, privilegeSetAdministrator).Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	annos, err := r.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	got := string(putBodies[0])
	want := "<account><name>jappleseed</name><privilege_set>Custom</privilege_set><privileges></privileges></account>"
	if got != want {
		t.Errorf("PUT body = %s, want %s", got, want)
	}
	if hasMarkerAnnotation(annos) {
		t.Errorf("expected no marker annotations on a plain revoke, got %v", annos)
	}
}

func TestRoleRevoke_Group_MovesToCustomWithExplicitEmptyBlock(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupRoleHandler(t, 7, "Test Group", []client.Group{
		{PrivilegeSet: privilegeSetAdministrator},
		{PrivilegeSet: privilegeSetCustom},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, privilegeSetAdministrator).Resource, memberEntitlement, groupPrincipal(t, 7).Id)
	annos, err := r.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	got := string(putBodies[0])
	want := "<group><name>Test Group</name><privilege_set>Custom</privilege_set><privileges></privileges></group>"
	if got != want {
		t.Errorf("PUT body = %s, want %s", got, want)
	}
	if hasMarkerAnnotation(annos) {
		t.Errorf("expected no marker annotations on a plain revoke, got %v", annos)
	}
}

func TestRoleRevoke_EnrollmentOnly_IsRevocable(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetEnrollmentOnly},
		{PrivilegeSet: privilegeSetCustom},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, privilegeSetEnrollmentOnly).Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	if _, err := r.Revoke(context.Background(), gr); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
}

func TestRoleRevoke_StalePrivilegeSet_NoWrite(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAuditor},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, privilegeSetAdministrator).Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	annos, err := r.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the account has since moved to a different privilege set")
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
		t.Errorf("expected a GrantAlreadyRevoked annotation, got %v", annos)
	}
}

func TestRoleRevoke_Deleted404_MapsToGrantAlreadyRevoked(t *testing.T) {
	for _, tc := range []struct {
		name      string
		principal *v2.Resource
	}{
		{"userAccount", userAccountPrincipal(t, 42)},
		{"group", groupPrincipal(t, 7)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRoleBuilder(newTestJamfClient(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet {
					t.Fatalf("unexpected method %s", req.Method)
				}
				w.WriteHeader(http.StatusNotFound)
			}), false)

			gr := grant.NewGrant(roleEntitlement(t, privilegeSetAdministrator).Resource, memberEntitlement, tc.principal.Id)
			annos, err := r.Revoke(context.Background(), gr)
			if err != nil {
				t.Fatalf("Revoke: %v", err)
			}
			if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
				t.Errorf("expected a GrantAlreadyRevoked annotation when the principal has been deleted, got %v", annos)
			}
		})
	}
}

func TestRoleRevoke_GroupAccessAccount_Rejected(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator, AccessLevel: accessLevelGroupAccess},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, privilegeSetAdministrator).Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	_, err := r.Revoke(context.Background(), gr)
	if err == nil {
		t.Fatal("expected an error revoking a role from a Group Access account")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT for a Group Access account")
	}
}

func TestRoleRevoke_NonUserAccountOrGroupPrincipal_Rejected(t *testing.T) {
	r := newRoleBuilder(newTestJamfClient(t, failOnCallHandler(t)), false)
	gr := grant.NewGrant(roleEntitlement(t, privilegeSetAdministrator).Resource, memberEntitlement, userPrincipal(t, 42).Id)
	_, err := r.Revoke(context.Background(), gr)
	if err == nil {
		t.Fatal("expected an error revoking a role from a non-userAccount/group principal")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", err)
	}
}

// ── Revoke: individual privileges ────────────────────────────────────────

func TestRoleRevoke_IndividualPrivilege_Success(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User", "Update User"}}},
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, "Update User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	annos, err := r.Revoke(context.Background(), gr)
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

// TestRoleRevoke_IndividualPrivilege_LastOne_ExplicitEmptyBlock covers
// removing the last remaining individual privilege: the PUT body must still
// carry an explicit, empty <privileges> block rather than omitting the
// element (which would leave Jamf's stored privileges untouched instead of
// clearing them).
func TestRoleRevoke_IndividualPrivilege_LastOne_ExplicitEmptyBlock(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
		{PrivilegeSet: privilegeSetCustom},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, "Read User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	if _, err := r.Revoke(context.Background(), gr); err != nil {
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

func TestRoleRevoke_IndividualPrivilege_NotHeld_MapsToGrantAlreadyRevoked(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, "Update User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	annos, err := r.Revoke(context.Background(), gr)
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
func TestRoleRevoke_IndividualPrivilege_NotHeldThroughSet_MapsToGrantAlreadyRevoked(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetEnrollmentOnly, Privileges: client.Privileges{JSSObjects: []string{"Read Computers"}}},
	}, &putBodies))
	builder := newRoleBuilder(jamfClient, false)

	staleGrant := grant.NewGrant(roleEntitlement(t, "Read User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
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
func TestRoleRevoke_IndividualPrivilege_HeldThroughSet_FailedPrecondition(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newRoleBuilder(jamfClient, false)

	privilegeGrant := grant.NewGrant(roleEntitlement(t, "Read User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	_, err := builder.Revoke(context.Background(), privilegeGrant)
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the privilege comes from a built-in set")
	}
}

func TestRoleRevoke_ReadLicenseInformation_Rejected(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{privilegeReadLicenseInformation}}},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, false)

	gr := grant.NewGrant(roleEntitlement(t, privilegeReadLicenseInformation).Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	_, err := r.Revoke(context.Background(), gr)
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

// ── Entitlements ──────────────────────────────────────────────────────────

// The single role entitlement is grantable to exactly userAccount and group.
func TestRoleEntitlements_AllGrantableToBothPrincipalTypes(t *testing.T) {
	entitlements, _, err := newRoleBuilder(nil, false).StaticEntitlements(context.Background(), rs.SyncOpAttrs{})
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

// Each account gets its built-in set grant, if any, and its catalog privileges, 10 accounts per page; only a
// built-in set's privileges are immutable.
func TestRoleGrantsForResourceType_EmitsAccountRoles(t *testing.T) {
	// Jamf lists an Administrator's privileges already expanded.
	adminAccount := testAccount(1, privilegeSetAdministrator)
	adminAccount.Privileges = client.Privileges{JSSObjects: []string{"Delete Users", "Read Computers", "Read Users"}}
	accounts := []client.UserAccount{
		adminAccount,
		testAccount(2, privilegeSetAuditor),
		testAccount(3, privilegeSetEnrollmentOnly),
	}
	// Account 4 holds Read Users in two categories and a privilege outside the catalog; each yields at most one grant.
	multiCategoryAccount := testAccount(4, privilegeSetCustom)
	multiCategoryAccount.Privileges = client.Privileges{
		JSSObjects:  []string{"Read Computers", "Read Users"},
		JSSSettings: []string{"Read Users", "Not In Catalog"},
	}
	accounts = append(accounts, multiCategoryAccount)
	// Accounts 1-15 span two pages of 10.
	for id := 5; id <= 15; id++ {
		customAccount := testAccount(id, privilegeSetCustom)
		customAccount.Privileges = client.Privileges{JSSObjects: []string{"Read Computers"}}
		accounts = append(accounts, customAccount)
	}

	fixture := newAdminFixture(t, accounts, nil)
	fixture.catalog = []string{"Delete Users", "Read Computers", "Read Users"}
	fixture.deletedAccountIDs = []int{9} // deleted after it was listed
	builder := newRoleBuilder(fixture.client(), true)
	roleGrants := func(ctx context.Context, _ *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
		return builder.GrantsForResourceType(ctx, roleResourceType.Id, attrs)
	}

	grants, _ := collectGrants(t, roleGrants, nil, newMemorySessionStore())

	got := make([]string, 0, len(grants))
	var immutable []string
	for _, memberGrant := range grants {
		got = append(got, memberGrant.GetId())
		grantAnnos := annotations.Annotations(memberGrant.GetAnnotations())
		if grantAnnos.Contains(&v2.GrantImmutable{}) {
			immutable = append(immutable, memberGrant.GetId())
		}
	}
	slices.Sort(got)
	slices.Sort(immutable)
	want := []string{
		"role:Administrator:member:userAccount:1",
		"role:Auditor:member:userAccount:2",
		"role:Delete Users:member:userAccount:1",
		"role:Enrollment Only:member:userAccount:3",
		"role:Read Computers:member:userAccount:1",
		"role:Read Computers:member:userAccount:10",
		"role:Read Computers:member:userAccount:11",
		"role:Read Computers:member:userAccount:12",
		"role:Read Computers:member:userAccount:13",
		"role:Read Computers:member:userAccount:14",
		"role:Read Computers:member:userAccount:15",
		"role:Read Computers:member:userAccount:4",
		"role:Read Computers:member:userAccount:5",
		"role:Read Computers:member:userAccount:6",
		"role:Read Computers:member:userAccount:7",
		"role:Read Computers:member:userAccount:8",
		"role:Read Users:member:userAccount:1",
		"role:Read Users:member:userAccount:4",
	}
	if !slices.Equal(got, want) {
		t.Errorf("grant IDs = %v, want %v", got, want)
	}
	wantImmutable := []string{
		"role:Delete Users:member:userAccount:1",
		"role:Read Computers:member:userAccount:1",
		"role:Read Users:member:userAccount:1",
	}
	if !slices.Equal(immutable, wantImmutable) {
		t.Errorf("immutable grant IDs = %v, want %v", immutable, wantImmutable)
	}

	var pageSizes []int
	for _, request := range fixture.accountsRequestsSeen() {
		pageSizes = append(pageSizes, request.pageSize)
	}
	if want := []int{10, 10}; !slices.Equal(pageSizes, want) {
		t.Errorf("accounts page sizes = %v, want %v", pageSizes, want)
	}
}
