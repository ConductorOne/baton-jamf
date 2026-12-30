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
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func roleEntitlement(t *testing.T, privilegeSet string) *v2.Entitlement {
	t.Helper()
	resource, err := roleResource(privilegeSet, nil)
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
	r := newRoleBuilder(jamfClient, true)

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

	oldResource, err := roleResource(privilegeSetAuditor, nil)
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
	r := newRoleBuilder(jamfClient, true)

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
	r := newRoleBuilder(jamfClient, true)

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

func TestRoleGrant_GrantReplacedOnlyWhenARoleWasHeld(t *testing.T) {
	for _, testCase := range []struct {
		name            string
		previous        client.UserAccount
		wantReplaced    string
		splitPrivileges bool
	}{
		{"no privilege set", client.UserAccount{PrivilegeSet: ""}, "", true},
		{"Custom without access", client.UserAccount{PrivilegeSet: privilegeSetCustom}, "", true},
		{"Custom with privileges", client.UserAccount{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}}, "role:Custom:member:userAccount:42", true},
		{"Custom with privileges, field off", client.UserAccount{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}}, "", false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var putBodies [][]byte
			jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
				testCase.previous,
				{PrivilegeSet: privilegeSetAdministrator},
			}, &putBodies))
			builder := newRoleBuilder(jamfClient, testCase.splitPrivileges)

			grants, annos, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, privilegeSetAdministrator))
			if err != nil {
				t.Fatalf("Grant: %v", err)
			}
			if len(putBodies) != 1 {
				t.Fatalf("want 1 PUT, got %d", len(putBodies))
			}
			if len(grants) != 1 {
				t.Fatalf("want 1 grant, got %d", len(grants))
			}
			if testCase.wantReplaced == "" {
				if hasMarkerAnnotation(annos) {
					t.Errorf("expected no marker annotations, got %v", annos)
				}
				return
			}
			replaced := &v2.GrantReplaced{}
			found, err := annos.Pick(replaced)
			if err != nil {
				t.Fatalf("annos.Pick: %v", err)
			}
			if !found || replaced.GetReplacedGrantId() != testCase.wantReplaced {
				t.Errorf("GrantReplaced = %q (found %t), want %q", replaced.GetReplacedGrantId(), found, testCase.wantReplaced)
			}
		})
	}
}

func TestRoleGrant_AlreadyHasPrivilegeSet_MapsToGrantAlreadyExists(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, true)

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
			}), true)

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
	r := newRoleBuilder(jamfClient, true)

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
	r := newRoleBuilder(newTestJamfClient(t, failOnCallHandler(t)), true)
	_, _, err := r.Grant(context.Background(), userPrincipal(t, 42), roleEntitlement(t, privilegeSetAdministrator))
	if err == nil {
		t.Fatal("expected an error granting a role to a non-userAccount/group principal")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", err)
	}
}

// ── Revoke: privilege sets ───────────────────────────────────────────────

func TestRoleRevoke_UserAccount_MovesToCustomWithExplicitEmptyBlock(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetAdministrator},
		{PrivilegeSet: privilegeSetCustom},
	}, &putBodies))
	r := newRoleBuilder(jamfClient, true)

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
	r := newRoleBuilder(jamfClient, true)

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
	r := newRoleBuilder(jamfClient, true)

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
	r := newRoleBuilder(jamfClient, true)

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
			}), true)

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
	r := newRoleBuilder(jamfClient, true)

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
	r := newRoleBuilder(newTestJamfClient(t, failOnCallHandler(t)), true)
	gr := grant.NewGrant(roleEntitlement(t, privilegeSetAdministrator).Resource, memberEntitlement, userPrincipal(t, 42).Id)
	_, err := r.Revoke(context.Background(), gr)
	if err == nil {
		t.Fatal("expected an error revoking a role from a non-userAccount/group principal")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", err)
	}
}

// Custom can't be granted; a principal that already holds it reports the grant as existing.
func TestRoleGrant_Custom(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		account    client.UserAccount
		wantExists bool
	}{
		{"already holds Custom", client.UserAccount{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{
			JSSObjects: []string{"Read User"}, JSSSettings: []string{privilegeReadLicenseInformation},
		}}, true},
		{"only Read License Information", client.UserAccount{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{
			JSSSettings: []string{privilegeReadLicenseInformation},
		}}, false},
		{"built-in set", client.UserAccount{PrivilegeSet: privilegeSetAuditor}, false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var putBodies [][]byte
			jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{testCase.account}, &putBodies))
			builder := newRoleBuilder(jamfClient, true)

			grants, annos, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, privilegeSetCustom))
			if len(putBodies) != 0 {
				t.Errorf("PUTs = %d, want 0", len(putBodies))
			}
			if !testCase.wantExists {
				if status.Code(err) != codes.InvalidArgument {
					t.Errorf("expected InvalidArgument, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Grant: %v", err)
			}
			if !annos.Contains(&v2.GrantAlreadyExists{}) {
				t.Errorf("expected GrantAlreadyExists, got %v", annos)
			}
			wantID := grant.NewGrant(roleEntitlement(t, privilegeSetCustom).Resource, memberEntitlement, userAccountPrincipal(t, 42).Id).GetId()
			if len(grants) != 1 || grants[0].GetId() != wantID {
				t.Errorf("grants = %v, want one grant with id %s", grants, wantID)
			}
		})
	}
}

// Revoking Custom removes the hand-picked privileges; a principal with none, or no longer Custom, has it revoked already.
func TestRoleRevoke_Custom(t *testing.T) {
	for _, testCase := range []struct {
		name            string
		account         client.UserAccount
		wantPuts        int
		splitPrivileges bool
	}{
		{"hand-picked privileges", client.UserAccount{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{
			JSSObjects: []string{"Read User"}, JSSSettings: []string{privilegeReadLicenseInformation},
		}}, 1, true},
		// A role:Custom grant synced while the field was on still revokes after it's turned off.
		{"hand-picked privileges, field off", client.UserAccount{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{
			JSSObjects: []string{"Read User"}, JSSSettings: []string{privilegeReadLicenseInformation},
		}}, 1, false},
		{"only Read License Information", client.UserAccount{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{
			JSSSettings: []string{privilegeReadLicenseInformation},
		}}, 0, true},
		{"no longer Custom", client.UserAccount{PrivilegeSet: privilegeSetAuditor, Privileges: client.Privileges{
			JSSObjects: []string{"Read User"},
		}}, 0, true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var putBodies [][]byte
			jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{testCase.account}, &putBodies))
			builder := newRoleBuilder(jamfClient, testCase.splitPrivileges)

			customGrant := grant.NewGrant(roleEntitlement(t, privilegeSetCustom).Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
			annos, err := builder.Revoke(context.Background(), customGrant)
			if err != nil {
				t.Fatalf("Revoke: %v", err)
			}
			if len(putBodies) != testCase.wantPuts {
				t.Fatalf("PUTs = %d, want %d", len(putBodies), testCase.wantPuts)
			}
			if testCase.wantPuts == 0 {
				if !annos.Contains(&v2.GrantAlreadyRevoked{}) {
					t.Errorf("expected GrantAlreadyRevoked, got %v", annos)
				}
				return
			}
			want := "<account><name>jappleseed</name><privilege_set>Custom</privilege_set><privileges></privileges></account>"
			if got := string(putBodies[0]); got != want {
				t.Errorf("PUT body = %s, want %s", got, want)
			}
		})
	}
}

// A role grant on an individual privilege, synced before privileges had their own resource type, still revokes the
// privilege instead of reporting it already revoked.
func TestRoleRevoke_PrivilegeSyncedAsRole_RemovesPrivilege(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User", "Update User"}}},
	}, &putBodies))
	builder := newRoleBuilder(jamfClient, true)

	legacyGrant := grant.NewGrant(roleEntitlement(t, "Update User").Resource, memberEntitlement, userAccountPrincipal(t, 42).Id)
	annos, err := builder.Revoke(context.Background(), legacyGrant)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if annos.Contains(&v2.GrantAlreadyRevoked{}) {
		t.Error("expected the privilege to be revoked, got GrantAlreadyRevoked")
	}
	if len(putBodies) != 1 || strings.Contains(string(putBodies[0]), "Update User") || !strings.Contains(string(putBodies[0]), "Read User") {
		t.Errorf("PUT bodies = %q, want one without Update User", putBodies)
	}
}

// A role grant on an individual privilege, synced before privileges had their own type, still grants the privilege.
func TestRoleGrant_PrivilegeSyncedAsRole_AddsPrivilege(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, accountRoleHandler(t, 42, "jappleseed", []client.UserAccount{
		{PrivilegeSet: privilegeSetCustom, Privileges: client.Privileges{JSSObjects: []string{"Read User"}}},
	}, &putBodies))
	builder := newRoleBuilder(jamfClient, true)

	_, annos, err := builder.Grant(context.Background(), userAccountPrincipal(t, 42), roleEntitlement(t, "Update User"))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if annos.Contains(&v2.GrantAlreadyExists{}) {
		t.Error("expected the privilege to be granted, got GrantAlreadyExists")
	}
	if len(putBodies) != 1 || !strings.Contains(string(putBodies[0]), "<privilege_set>Custom</privilege_set>") ||
		!strings.Contains(string(putBodies[0]), "Update User") || !strings.Contains(string(putBodies[0]), "Read User") {
		t.Errorf("PUT bodies = %q, want one Custom body with Read User and Update User", putBodies)
	}
}

// With splitPrivileges the role resources are the built-in sets and Custom; without it, the built-in sets and every catalog privilege.
func TestRoleList_SplitPrivilegesOnAndOff(t *testing.T) {
	for _, testCase := range []struct {
		name            string
		splitPrivileges bool
		wantIDs         []string
	}{
		{"on", true, []string{"Administrator", "Auditor", "Enrollment Only", "Custom"}},
		{"off", false, []string{"Administrator", "Auditor", "Enrollment Only", "Delete Users", "Read Computers", "Read Users"}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newAdminFixture(t, nil, nil)
			fixture.catalog = []string{"Delete Users", "Read Computers", "Read Users"}
			builder := newRoleBuilder(fixture.client(), testCase.splitPrivileges)

			resources, _, err := builder.List(context.Background(), nil, rs.SyncOpAttrs{Session: newMemorySessionStore()})
			if err != nil {
				t.Fatalf("List: %v", err)
			}

			var gotIDs []string
			for _, listed := range resources {
				if listed.Id.ResourceType != roleResourceType.Id {
					t.Errorf("%s has resource type %q, want %q", listed.Id.Resource, listed.Id.ResourceType, roleResourceType.Id)
				}
				gotIDs = append(gotIDs, listed.Id.Resource)
			}
			if !slices.Equal(gotIDs, testCase.wantIDs) {
				t.Errorf("List IDs = %v, want %v", gotIDs, testCase.wantIDs)
			}
		})
	}
}
