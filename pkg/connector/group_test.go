package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
)

func groupEntitlement(t *testing.T, groupID int) *v2.Entitlement {
	t.Helper()
	resource, err := groupResource(&client.Group{BaseType: client.BaseType{ID: groupID, Name: "Test Group"}}, nil)
	if err != nil {
		t.Fatalf("groupResource: %v", err)
	}
	return ent.NewAssignmentEntitlement(resource, memberEntitlement, ent.WithGrantableTo(userAccountResourceType))
}

// groupDetailsResponse builds the GET /JSSResource/accounts/groupid/{id}
// JSON body groupHandler serves, with members built from memberIDs.
func groupDetailsResponse(id int, name string, memberIDs []int) map[string]any {
	members := make([]map[string]any, 0, len(memberIDs))
	for _, m := range memberIDs {
		members = append(members, map[string]any{"id": m, "name": fmt.Sprintf("user%d", m)})
	}
	return map[string]any{
		"group": map[string]any{"id": id, "name": name, "members": members},
	}
}

// proGroupResponse is the GET /api/v1/account-groups/{id} body for a group with memberIDs.
func proGroupResponse(id int, name string, memberIDs []int) map[string]any {
	members := make([]map[string]any, 0, len(memberIDs))
	for _, memberID := range memberIDs {
		members = append(members, map[string]any{"id": strconv.Itoa(memberID), "username": fmt.Sprintf("user%d", memberID)})
	}
	return map[string]any{"id": strconv.Itoa(id), "name": name, "members": members}
}

// groupHandler serves GET /JSSResource/accounts/groupid/{id} and the Pro
// GET /api/v1/account-groups/{id}, returning the n-th entry of
// getMemberSnapshots on the n-th GET of either (clamped to the last entry
// once exhausted). Every PUT body received is appended to putBodies.
// The account GET Grant's Group Access guard also issues
// (/JSSResource/accounts/userid/{id}) is routed to a Group Access account by
// default — see accountAccessLevelHandler and routeByPath for tests that
// need a different access level or a 404.
func groupHandler(t *testing.T, groupID int, groupName string, getMemberSnapshots [][]int, putBodies *[][]byte) http.HandlerFunc {
	t.Helper()
	return routeByPath(
		rawGroupHandler(t, groupID, groupName, getMemberSnapshots, putBodies),
		accountAccessLevelHandler(accessLevelGroupAccess),
	)
}

// rawGroupHandler is groupHandler without the account-endpoint routing, for
// tests that need to supply their own account handler (or none at all).
func rawGroupHandler(t *testing.T, groupID int, groupName string, getMemberSnapshots [][]int, putBodies *[][]byte) http.HandlerFunc {
	t.Helper()
	getCount := 0
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			idx := getCount
			if idx >= len(getMemberSnapshots) {
				idx = len(getMemberSnapshots) - 1
			}
			getCount++
			w.Header().Set("Content-Type", "application/json")
			if strings.HasPrefix(r.URL.Path, "/api/v1/account-groups/") {
				encodeJSON(t, w, proGroupResponse(groupID, groupName, getMemberSnapshots[idx]))
				return
			}
			_ = json.NewEncoder(w).Encode(groupDetailsResponse(groupID, groupName, getMemberSnapshots[idx]))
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

// accountAccessLevelHandler serves GET /JSSResource/accounts/userid/{id}
// with the given access_level — used to satisfy or deliberately fail Group
// Grant's Group Access guard.
func accountAccessLevelHandler(accessLevel string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"account": map[string]any{"id": 42, "name": "jappleseed", "access_level": accessLevel},
		})
	}
}

// accountNotFoundHandler serves a bare 404 for GET
// /JSSResource/accounts/userid/{id} — used to exercise Group Grant's
// account-not-found guard path.
func accountNotFoundHandler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method %s", r.Method)
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

// routeByPath dispatches to accountH for the account endpoint and groupH for
// everything else — Group Grant now issues a GET against both endpoints.
func routeByPath(groupH, accountH http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/accounts/userid/") {
			accountH(w, r)
			return
		}
		groupH(w, r)
	}
}

// groupNotFoundHandler serves a bare 404 for GET, failing the test on any
// write — used by the group-deleted test cases, which must never PUT.
func groupNotFoundHandler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method %s, expected no write for a 404'd group", r.Method)
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/account-groups/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			encodeJSON(t, w, map[string]any{"httpStatus": 404, "errors": []map[string]any{{"code": "INVALID_ID", "description": "Unable to find account group with ID 7"}}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

// failOnCallHandler fails the test if the client ever makes a request —
// used to assert Grant/Revoke rejects an invalid principal type before
// touching the API at all.
func failOnCallHandler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected request %s %s; principal-type guard should reject before any API call", r.Method, r.URL.Path)
	}
}

func TestGroupGrant_Success(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupHandler(t, 7, "Test Group", [][]int{{10}, {10, 42}}, &putBodies))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	grants, annos, err := g.Grant(context.Background(), userAccountPrincipal(t, 42), groupEntitlement(t, 7))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	if !strings.Contains(string(putBodies[0]), "<members><user><id>10</id>") || !strings.Contains(string(putBodies[0]), "<id>42</id>") {
		t.Errorf("expected PUT body to carry the existing member plus the new one, got: %s", putBodies[0])
	}
	if len(grants) != 1 {
		t.Fatalf("want 1 grant, got %d", len(grants))
	}
	if annos != nil {
		if ok, _ := annos.Pick(&v2.GrantAlreadyExists{}); ok {
			t.Error("fresh grant must not carry GrantAlreadyExists")
		}
	}
}

func TestGroupGrant_AlreadyMember_MapsToGrantAlreadyExists(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupHandler(t, 7, "Test Group", [][]int{{10, 42}}, &putBodies))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	grants, annos, err := g.Grant(context.Background(), userAccountPrincipal(t, 42), groupEntitlement(t, 7))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if len(putBodies) != 0 {
		t.Errorf("expected no PUT when the principal is already a member, got %d", len(putBodies))
	}
	if len(grants) != 1 || grants[0].GetPrincipal().GetId().GetResource() != "42" {
		t.Errorf("expected the existing grant returned on the already-member path, got %v", grants)
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyExists{}); !ok {
		t.Errorf("expected GrantAlreadyExists, got %v", annos)
	}
}

// proMissingMemberList makes proAccountGroupHandler answer 200 with no members key.
const proMissingMemberList = -1

// proAccountGroupHandler answers GET /api/v1/account-groups/{id} with proMemberIDs when proStatus is 200, and with
// Jamf's 403 (missing privilege) or route-level 404 (no such endpoint) otherwise; every other request goes to next.
func proAccountGroupHandler(t *testing.T, proStatus int, proMemberIDs []int, next http.HandlerFunc) http.HandlerFunc {
	t.Helper()
	return func(writer http.ResponseWriter, request *http.Request) {
		if !strings.HasPrefix(request.URL.Path, "/api/v1/account-groups/") {
			next(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		switch proStatus {
		case http.StatusOK:
			encodeJSON(t, writer, proGroupResponse(7, "Test Group", proMemberIDs))
		case proMissingMemberList:
			encodeJSON(t, writer, map[string]any{"id": "7", "name": "Test Group"})
		case http.StatusForbidden:
			writer.WriteHeader(http.StatusForbidden)
			encodeJSON(t, writer, map[string]any{"httpStatus": 403, "errors": []map[string]any{{"code": "INVALID_PRIVILEGE", "description": "Forbidden"}}})
		default:
			writer.WriteHeader(proStatus)
			encodeJSON(t, writer, map[string]any{"httpStatus": proStatus, "errors": []map[string]any{}})
		}
	}
}

// putMemberIDs lists the member ids a group PUT body sends.
func putMemberIDs(body []byte) []string {
	var ids []string
	for _, match := range regexp.MustCompile(`<id>(\d+)</id>`).FindAllSubmatch(body, -1) {
		ids = append(ids, string(match[1]))
	}
	return ids
}

// The Classic read can return the member list from before a write made seconds earlier, and the PUT saves the
// whole list, so Grant must build it from the Jamf Pro API.
func TestGroupGrant_ReadsMembersFromProAPI(t *testing.T) {
	testCases := []struct {
		name           string
		proStatus      int
		proMemberIDs   []int
		classicMembers []int
		wantCode       codes.Code
		wantPut        []string
	}{
		{name: "a member the Classic read missed is kept", proStatus: http.StatusOK, proMemberIDs: []int{10, 20}, classicMembers: []int{10}, wantPut: []string{"10", "20", "42"}},
		{name: "an empty group gets its first member", proStatus: http.StatusOK, classicMembers: []int{10}, wantPut: []string{"42"}},
		{name: "without Read Account Groups nothing is written", proStatus: http.StatusForbidden, classicMembers: []int{10}, wantCode: codes.PermissionDenied},
		{name: "a response without the member list writes nothing", proStatus: proMissingMemberList, classicMembers: []int{10}, wantCode: codes.Unavailable},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			var putBodies [][]byte
			classic := groupHandler(t, 7, "Test Group", [][]int{testCase.classicMembers}, &putBodies)
			jamfClient := newTestJamfClient(t, proAccountGroupHandler(t, testCase.proStatus, testCase.proMemberIDs, classic))
			g := newGroupBuilder(jamfClient, false, false, false, true)

			_, _, err := g.Grant(context.Background(), userAccountPrincipal(t, 42), groupEntitlement(t, 7))
			if status.Code(err) != testCase.wantCode {
				t.Fatalf("expected %v, got %v", testCase.wantCode, err)
			}
			if testCase.wantPut == nil {
				if len(putBodies) != 0 {
					t.Fatalf("expected no PUT, got %s", putBodies[0])
				}
				return
			}
			if len(putBodies) != 1 || !slices.Equal(putMemberIDs(putBodies[0]), testCase.wantPut) {
				t.Fatalf("expected one PUT with members %v, got %q", testCase.wantPut, putBodies)
			}
		})
	}
}

func TestGroupGrant_Group404_MapsToNotFound(t *testing.T) {
	jamfClient := newTestJamfClient(t, groupNotFoundHandler(t))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	_, _, err := g.Grant(context.Background(), userAccountPrincipal(t, 42), groupEntitlement(t, 7))
	if err == nil {
		t.Fatal("expected an error for a missing group")
	}
	if status.Code(err) != codes.NotFound {
		t.Errorf("expected NotFound, got %v", err)
	}
}

// TestGroupGrant_AccountFullAccess_Rejected covers the Group Access guard:
// a Full/Site Access account gains nothing from group membership, so Grant
// must reject it with FailedPrecondition before writing.
func TestGroupGrant_AccountFullAccess_Rejected(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, routeByPath(
		rawGroupHandler(t, 7, "Test Group", [][]int{{10}}, &putBodies),
		accountAccessLevelHandler("Full Access"),
	))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	_, _, err := g.Grant(context.Background(), userAccountPrincipal(t, 42), groupEntitlement(t, 7))
	if err == nil {
		t.Fatal("expected an error granting group membership to a Full Access account")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT for a Full Access account")
	}
}

// TestGroupGrant_AccountNotFound_MapsToNotFound covers the guard's own
// account lookup 404ing.
func TestGroupGrant_AccountNotFound_MapsToNotFound(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, routeByPath(
		rawGroupHandler(t, 7, "Test Group", [][]int{{10}}, &putBodies),
		accountNotFoundHandler(t),
	))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	_, _, err := g.Grant(context.Background(), userAccountPrincipal(t, 42), groupEntitlement(t, 7))
	if err == nil {
		t.Fatal("expected an error when the account backing the guard's lookup is missing")
	}
	if status.Code(err) != codes.NotFound {
		t.Errorf("expected NotFound, got %v", err)
	}
	if len(putBodies) != 0 {
		t.Error("expected no PUT when the account is missing")
	}
}

func TestGroupGrant_NonUserAccountPrincipal_Rejected(t *testing.T) {
	jamfClient := newTestJamfClient(t, failOnCallHandler(t))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	_, _, err := g.Grant(context.Background(), groupPrincipal(t, 99), groupEntitlement(t, 7))
	if err == nil {
		t.Fatal("expected an error for a non-userAccount principal")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", err)
	}
}

func TestGroupRevoke_Success(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupHandler(t, 7, "Test Group", [][]int{{10, 42}}, &putBodies))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	gr := groupRevokeGrant(t, 7, 42)
	annos, err := g.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	got := string(putBodies[0])
	if strings.Contains(got, "<id>42</id>") {
		t.Errorf("expected the revoked member to be gone from the PUT body, got: %s", got)
	}
	if !strings.Contains(got, "<id>10</id>") {
		t.Errorf("expected the remaining member to still be present, got: %s", got)
	}
	if annos != nil {
		if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); ok {
			t.Error("a fresh revoke must not carry GrantAlreadyRevoked")
		}
	}
}

func TestGroupRevoke_LastMember_ExplicitEmptyMembersElement(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupHandler(t, 7, "Test Group", [][]int{{42}}, &putBodies))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	gr := groupRevokeGrant(t, 7, 42)
	if _, err := g.Revoke(context.Background(), gr); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 1 {
		t.Fatalf("want 1 PUT, got %d", len(putBodies))
	}
	if want := "<members></members>"; !strings.Contains(string(putBodies[0]), want) {
		t.Errorf("expected an explicit empty <members> element when removing the last member, got: %s", putBodies[0])
	}
}

func TestGroupRevoke_NotAMember_MapsToGrantAlreadyRevoked(t *testing.T) {
	var putBodies [][]byte
	jamfClient := newTestJamfClient(t, groupHandler(t, 7, "Test Group", [][]int{{10}}, &putBodies))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	gr := groupRevokeGrant(t, 7, 42)
	annos, err := g.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(putBodies) != 0 {
		t.Errorf("expected no PUT when the principal is not a member, got %d", len(putBodies))
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
		t.Errorf("expected GrantAlreadyRevoked, got %v", annos)
	}
}

// A stale Classic list can still hold a member revoked seconds earlier, and saving it would give that access back.
func TestGroupRevoke_ReadsMembersFromProAPI(t *testing.T) {
	testCases := []struct {
		name               string
		proStatus          int
		proMemberIDs       []int
		classicMembers     []int
		wantCode           codes.Code
		wantPut            []string
		wantAlreadyRevoked bool
	}{
		{name: "a member the Classic read still lists stays removed", proStatus: http.StatusOK, proMemberIDs: []int{10, 42}, classicMembers: []int{10, 30, 42}, wantPut: []string{"10"}},
		{name: "an empty group is already revoked", proStatus: http.StatusOK, classicMembers: []int{42}, wantAlreadyRevoked: true},
		{name: "a Jamf Pro without the endpoint is not read as a deleted group", proStatus: http.StatusNotFound, classicMembers: []int{42}, wantCode: codes.FailedPrecondition},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			var putBodies [][]byte
			classic := groupHandler(t, 7, "Test Group", [][]int{testCase.classicMembers}, &putBodies)
			jamfClient := newTestJamfClient(t, proAccountGroupHandler(t, testCase.proStatus, testCase.proMemberIDs, classic))
			g := newGroupBuilder(jamfClient, false, false, false, true)

			annos, err := g.Revoke(context.Background(), groupRevokeGrant(t, 7, 42))
			if status.Code(err) != testCase.wantCode {
				t.Fatalf("expected %v, got %v", testCase.wantCode, err)
			}
			if alreadyRevoked, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); alreadyRevoked != testCase.wantAlreadyRevoked {
				t.Errorf("expected GrantAlreadyRevoked=%v, got %v", testCase.wantAlreadyRevoked, annos)
			}
			if testCase.wantPut == nil {
				if len(putBodies) != 0 {
					t.Fatalf("expected no PUT, got %s", putBodies[0])
				}
				return
			}
			if len(putBodies) != 1 || !slices.Equal(putMemberIDs(putBodies[0]), testCase.wantPut) {
				t.Fatalf("expected one PUT with members %v, got %q", testCase.wantPut, putBodies)
			}
		})
	}
}

func TestGroupRevoke_Group404_MapsToGrantAlreadyRevoked(t *testing.T) {
	jamfClient := newTestJamfClient(t, groupNotFoundHandler(t))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	gr := groupRevokeGrant(t, 7, 42)
	annos, err := g.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
		t.Errorf("expected GrantAlreadyRevoked for a deleted group, got %v", annos)
	}
}

func TestGroupRevoke_NonUserAccountPrincipal_Rejected(t *testing.T) {
	jamfClient := newTestJamfClient(t, failOnCallHandler(t))
	g := newGroupBuilder(jamfClient, false, false, false, true)

	gr := groupRevokeGrantForPrincipal(t, 7, groupPrincipal(t, 99))
	_, err := g.Revoke(context.Background(), gr)
	if err == nil {
		t.Fatal("expected an error for a non-userAccount principal")
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", err)
	}
}

// groupRevokeGrant builds a *v2.Grant naming groupID's member entitlement and
// userID as a userAccount principal, as role.go/user_group.go's own tests do.
func groupRevokeGrant(t *testing.T, groupID int, userID int) *v2.Grant {
	t.Helper()
	return groupRevokeGrantForPrincipal(t, groupID, userAccountPrincipal(t, userID))
}

func groupRevokeGrantForPrincipal(t *testing.T, groupID int, principal *v2.Resource) *v2.Grant {
	t.Helper()
	return grant.NewGrant(groupEntitlement(t, groupID).Resource, memberEntitlement, principal.Id)
}

// Member grants come from one group read, and the session store serves the later pages; any per-member account
// read would 404 and fail the sync.
func TestGroupGrants_PagesPastOneThousandMembers(t *testing.T) {
	const memberCount = 1500
	members := make([]client.BaseType, 0, memberCount)
	for _, id := range idRange(1, memberCount) {
		members = append(members, client.BaseType{ID: id})
	}
	fixture := newAdminFixture(t, nil, []client.Group{{BaseType: client.BaseType{ID: 5, Name: "Test Group"}, Members: members}})
	builder := newGroupBuilder(fixture.client(), false, false, false, true)
	resource := groupPrincipal(t, 5)
	// Fresh reads keep the HTTP cache from hiding the Jamf reads this test counts.
	freshGrants := func(ctx context.Context, resource *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
		return builder.Grants(client.WithFreshReads(ctx), resource, attrs)
	}
	const groupReads = "/JSSResource/accounts/groupid/"

	grants, calls := collectGrants(t, freshGrants, resource, newMemorySessionStore())

	if calls != 2 {
		t.Errorf("Grants calls = %d, want 2", calls)
	}
	if got := len(grantPrincipals(t, grants)); got != memberCount {
		t.Errorf("unique principals = %d, want %d", got, memberCount)
	}
	if reads := fixture.requestCount(groupReads); reads != 1 {
		t.Errorf("Jamf reads = %d, want 1: the session store serves page 1", reads)
	}

	// A page missing from the store is read from Jamf again.
	_, firstResults, err := freshGrants(context.Background(), resource, rs.SyncOpAttrs{Session: newMemorySessionStore()})
	if err != nil {
		t.Fatalf("Grants page 0: %v", err)
	}
	secondPage, results, err := freshGrants(context.Background(), resource, rs.SyncOpAttrs{
		Session:   newMemorySessionStore(),
		PageToken: pagination.Token{Token: firstResults.NextPageToken},
	})
	if err != nil {
		t.Fatalf("Grants page 1 on a store miss: %v", err)
	}
	if len(secondPage) != memberCount-grantsPageSize || results.NextPageToken != "" {
		t.Errorf("page 1 = %d grants, next token %q; want %d grants and no token", len(secondPage), results.NextPageToken, memberCount-grantsPageSize)
	}
	if reads := fixture.requestCount(groupReads); reads != 3 {
		t.Errorf("Jamf reads after the store miss = %d, want 3", reads)
	}
}

// A Custom group with a site: its member, role, privilege and site grants all come from one group read.
func TestGroupGrants_EmitsRoleAndSiteGrantsFromTheSameRead(t *testing.T) {
	customGroup := client.Group{
		BaseType:     client.BaseType{ID: 30, Name: "group30"},
		PrivilegeSet: privilegeSetCustom,
		Privileges: client.Privileges{
			JSSObjects: []string{"Read Users", "Not In Catalog"},
			Recon:      []string{"Read Computers", "Read Users"},
		},
		Site:    client.BaseType{ID: 3},
		Members: []client.BaseType{{ID: 10}, {ID: 11}},
	}
	fixture := newAdminFixture(t, nil, []client.Group{customGroup})
	fixture.catalog = []string{"Delete Users", "Read Computers", "Read Users"}
	builder := newGroupBuilder(fixture.client(), true, true, true, true)

	grants, _ := collectGrants(t, builder.Grants, groupPrincipal(t, customGroup.ID), newMemorySessionStore())

	// Each grant as "<target type>:<target id>|<principal type>:<principal id>".
	got := make([]string, 0, len(grants))
	for _, memberGrant := range grants {
		target := memberGrant.GetEntitlement().GetResource().GetId()
		principal := memberGrant.GetPrincipal().GetId()
		got = append(got, fmt.Sprintf("%s:%s|%s:%s", target.GetResourceType(), target.GetResource(), principal.GetResourceType(), principal.GetResource()))
	}
	slices.Sort(got)
	want := []string{"group:30|userAccount:10", "group:30|userAccount:11", "privilege:Read Computers|group:30", "privilege:Read Users|group:30", "role:Custom|group:30", "site:3|group:30"}
	if !slices.Equal(got, want) {
		t.Errorf("grants = %v, want %v", got, want)
	}
	if reads := fixture.requestCount("/JSSResource/accounts/groupid/"); reads != 1 {
		t.Errorf("group reads = %d, want 1", reads)
	}
}

// With roles synced and privileges not, a group gets its role grant, no privilege grants, and the catalog is never read.
func TestGroupGrants_RolesWithoutPrivileges(t *testing.T) {
	customGroup := client.Group{
		BaseType:     client.BaseType{ID: 30, Name: "group30"},
		PrivilegeSet: privilegeSetCustom,
		Privileges:   client.Privileges{JSSObjects: []string{"Read Users"}},
		Members:      []client.BaseType{{ID: 10}},
	}
	fixture := newAdminFixture(t, nil, []client.Group{customGroup})
	fixture.catalog = []string{"Read Users"}
	builder := newGroupBuilder(fixture.client(), true, false, false, true)

	grants, _ := collectGrants(t, builder.Grants, groupPrincipal(t, customGroup.ID), newMemorySessionStore())

	var got []string
	for _, groupGrant := range grants {
		got = append(got, groupGrant.GetId())
	}
	slices.Sort(got)
	want := []string{"group:30:member:userAccount:10", "role:Custom:member:group:30"}
	if !slices.Equal(got, want) {
		t.Errorf("grant IDs = %v, want %v", got, want)
	}
	if reads := fixture.requestCount("/api/v1/api-role-privileges"); reads != 0 {
		t.Errorf("catalog reads = %d, want 0", reads)
	}
}

// An Administrator group gets its role grant and each catalog privilege Jamf lists for it; only the privileges are immutable.
func TestGroupGrants_BuiltInSetEmitsImmutablePrivileges(t *testing.T) {
	adminGroup := client.Group{
		BaseType:     client.BaseType{ID: 31, Name: "group31"},
		PrivilegeSet: privilegeSetAdministrator,
		Privileges: client.Privileges{
			JSSObjects: []string{"Read Users", "Not In Catalog"},
			Recon:      []string{"Read Computers"},
		},
	}
	fixture := newAdminFixture(t, nil, []client.Group{adminGroup})
	fixture.catalog = []string{"Delete Users", "Read Computers", "Read Users"}
	builder := newGroupBuilder(fixture.client(), true, true, false, true)

	grants, _ := collectGrants(t, builder.Grants, groupPrincipal(t, adminGroup.ID), newMemorySessionStore())

	// Each grant as "<type>:<target> immutable=<bool>".
	got := make([]string, 0, len(grants))
	for _, memberGrant := range grants {
		grantAnnos := annotations.Annotations(memberGrant.GetAnnotations())
		target := memberGrant.GetEntitlement().GetResource().GetId()
		got = append(got, fmt.Sprintf("%s:%s immutable=%t", target.GetResourceType(), target.GetResource(), grantAnnos.Contains(&v2.GrantImmutable{})))
	}
	slices.Sort(got)
	want := []string{"privilege:Read Computers immutable=true", "privilege:Read Users immutable=true", "role:Administrator immutable=false"}
	if !slices.Equal(got, want) {
		t.Errorf("grants = %v, want %v", got, want)
	}
}

// With splitPrivileges off, a group's privileges are role grants and Custom isn't a role.
func TestGroupGrants_SplitPrivilegesOffEmitsPrivilegesAsRoles(t *testing.T) {
	testCases := []struct {
		name  string
		group client.Group
		want  []string
	}{
		{
			name: "built-in set",
			group: client.Group{
				BaseType:     client.BaseType{ID: 31, Name: "group31"},
				PrivilegeSet: privilegeSetAdministrator,
				Privileges:   client.Privileges{JSSObjects: []string{"Read Users", "Not In Catalog"}, Recon: []string{"Read Computers"}},
			},
			want: []string{"role:Administrator|group:31", "role:Read Computers|group:31", "role:Read Users|group:31"},
		},
		{
			name: "Custom set",
			group: client.Group{
				BaseType:     client.BaseType{ID: 30, Name: "group30"},
				PrivilegeSet: privilegeSetCustom,
				Privileges:   client.Privileges{JSSObjects: []string{"Read Users", "Not In Catalog"}, Recon: []string{"Read Computers"}},
				Site:         client.BaseType{ID: 3},
				Members:      []client.BaseType{{ID: 10}},
			},
			want: []string{"group:30|userAccount:10", "role:Read Computers|group:30", "role:Read Users|group:30", "site:3|group:30"},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newAdminFixture(t, nil, []client.Group{testCase.group})
			fixture.catalog = []string{"Delete Users", "Read Computers", "Read Users"}
			builder := newGroupBuilder(fixture.client(), true, true, true, false)

			grants, _ := collectGrants(t, builder.Grants, groupPrincipal(t, testCase.group.ID), newMemorySessionStore())

			// Each grant as "<target type>:<target id>|<principal type>:<principal id>".
			got := make([]string, 0, len(grants))
			for _, groupGrant := range grants {
				target := groupGrant.GetEntitlement().GetResource().GetId()
				principal := groupGrant.GetPrincipal().GetId()
				got = append(got, fmt.Sprintf("%s:%s|%s:%s", target.GetResourceType(), target.GetResource(), principal.GetResourceType(), principal.GetResource()))
			}
			slices.Sort(got)
			if !slices.Equal(got, testCase.want) {
				t.Errorf("grants = %v, want %v", got, testCase.want)
			}
		})
	}
}
