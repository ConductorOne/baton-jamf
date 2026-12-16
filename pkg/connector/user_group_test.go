package connector

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func userGroupEntitlement(t *testing.T, groupID int) *v2.Entitlement {
	t.Helper()
	resource, err := userGroupResource(&client.UserGroup{BaseType: client.BaseType{ID: groupID, Name: "Test Group"}}, nil)
	if err != nil {
		t.Fatalf("userGroupResource: %v", err)
	}
	return ent.NewAssignmentEntitlement(resource, memberEntitlement, ent.WithGrantableTo(userResourceType))
}

func userPrincipal(t *testing.T, userID int) *v2.Resource {
	t.Helper()
	r, err := userResource(&client.User{BaseType: client.BaseType{ID: userID, Name: "jappleseed"}}, nil)
	if err != nil {
		t.Fatalf("userResource: %v", err)
	}
	return r
}

// jamfUserGroupHandler serves GET /JSSResource/usergroups/id/{id} returning
// is_smart, and PUT to the same path recording whether it was called. It
// returns putStatus for the PUT so tests can force a write failure (409) as
// well as the happy path.
func jamfUserGroupHandler(t *testing.T, isSmart bool, putStatus int, putCalled *bool) http.HandlerFunc {
	t.Helper()
	return jamfUserGroupHandlerWithMembers(t, isSmart, putStatus, nil, putCalled)
}

// jamfUserGroupHandlerWithMembers is jamfUserGroupHandler with control over
// the group's current membership (as returned by every GetUserGroupDetails
// GET), so tests can exercise Grant/Revoke's pre-write membership check.
func jamfUserGroupHandlerWithMembers(t *testing.T, isSmart bool, putStatus int, memberIDs []int, putCalled *bool) http.HandlerFunc {
	t.Helper()
	return jamfUserGroupStatefulHandler(t, isSmart, putStatus, memberIDs, memberIDs, putCalled)
}

// jamfUserGroupStatefulHandler serves GET /JSSResource/usergroups/id/{id},
// reporting membersBeforePut on the first GET and membersAfterPut on every
// GET thereafter. PUT records that it was called and returns putStatus.
func jamfUserGroupStatefulHandler(t *testing.T, isSmart bool, putStatus int, membersBeforePut, membersAfterPut []int, putCalled *bool) http.HandlerFunc {
	t.Helper()
	getCalls := 0
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls++
			members := membersBeforePut
			if getCalls > 1 {
				members = membersAfterPut
			}
			users := make([]map[string]any, 0, len(members))
			for _, id := range members {
				users = append(users, map[string]any{"id": id, "name": "jappleseed"})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user_group": map[string]any{"id": 5, "name": "Test Group", "is_smart": isSmart, "users": users},
			})
		case http.MethodPut:
			*putCalled = true
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read PUT body: %v", err)
			}
			var mutation client.UserGroupMemberMutation
			if err := xml.Unmarshal(body, &mutation); err != nil {
				t.Fatalf("unmarshal PUT body: %v", err)
			}
			w.WriteHeader(putStatus)
		default:
			t.Fatalf("unexpected method %s", r.Method)
		}
	}
}

func TestUserGroupGrant_StaticGroup_Succeeds(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandler(t, false, http.StatusCreated, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	grants, annos, err := g.Grant(context.Background(), userPrincipal(t, 1938), userGroupEntitlement(t, 5))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if !putCalled {
		t.Error("expected PUT to be called for a static group")
	}
	if len(grants) != 1 {
		t.Fatalf("want 1 grant, got %d", len(grants))
	}
	if hasMarkerAnnotation(annos) {
		t.Errorf("expected no marker annotations on a plain success, got %v", annos)
	}
}

func TestUserGroupGrant_SmartGroup_RejectedWithoutCallingAPI(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandler(t, true, http.StatusCreated, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	_, _, err := g.Grant(context.Background(), userPrincipal(t, 1938), userGroupEntitlement(t, 5))
	if err == nil {
		t.Fatal("expected an error granting membership on a smart group")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if putCalled {
		t.Error("expected no mutating PUT call against a smart group")
	}
}

func TestUserGroupRevoke_SmartGroup_RejectedWithoutCallingAPI(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandler(t, true, http.StatusCreated, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	gr := grant.NewGrant(userGroupEntitlement(t, 5).Resource, memberEntitlement, userPrincipal(t, 1938).Id)
	_, err := g.Revoke(context.Background(), gr)
	if err == nil {
		t.Fatal("expected an error revoking membership on a smart group")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if putCalled {
		t.Error("expected no mutating PUT call against a smart group")
	}
}

func TestUserGroupRevoke_StaticGroup_Succeeds(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandlerWithMembers(t, false, http.StatusOK, []int{1938}, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	gr := grant.NewGrant(userGroupEntitlement(t, 5).Resource, memberEntitlement, userPrincipal(t, 1938).Id)
	annos, err := g.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !putCalled {
		t.Error("expected PUT to be called for a static group")
	}
	if hasMarkerAnnotation(annos) {
		t.Errorf("expected no marker annotations on a plain success, got %v", annos)
	}
}

// TestUserGroupRevoke_NotAMember_MapsToGrantAlreadyRevokedWithoutCallingAPI
// exercises Revoke's pre-write membership check: if the fresh GET already
// shows the principal isn't a member, Revoke reports GrantAlreadyRevoked
// without ever issuing the PUT.
func TestUserGroupRevoke_NotAMember_MapsToGrantAlreadyRevokedWithoutCallingAPI(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandler(t, false, http.StatusConflict, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	gr := grant.NewGrant(userGroupEntitlement(t, 5).Resource, memberEntitlement, userPrincipal(t, 1938).Id)
	annos, err := g.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if putCalled {
		t.Error("expected no PUT when the pre-write check already shows the principal isn't a member")
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
		t.Error("expected a GrantAlreadyRevoked annotation")
	}
}

// TestUserGroupRevoke_Conflict_ReturnsFailedPrecondition covers a 409 on the
// write: the pre-write read already ruled out "not a member", so Revoke
// surfaces the 409 as FailedPrecondition instead of assuming success.
func TestUserGroupRevoke_Conflict_ReturnsFailedPrecondition(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandlerWithMembers(t, false, http.StatusConflict, []int{1938}, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	gr := grant.NewGrant(userGroupEntitlement(t, 5).Resource, memberEntitlement, userPrincipal(t, 1938).Id)
	_, err := g.Revoke(context.Background(), gr)
	if err == nil {
		t.Fatal("expected an error for a 409 on the write")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition for a 409 on the write, got %v", err)
	}
	if !putCalled {
		t.Error("expected the PUT to be attempted since the pre-write check shows a member")
	}
}

// TestUserGroupGrant_AlreadyMember_MapsToGrantAlreadyExistsWithoutCallingAPI
// exercises Grant's pre-write membership check: if the fresh GET already
// shows the principal as a member, Grant reports GrantAlreadyExists without
// ever issuing the PUT.
func TestUserGroupGrant_AlreadyMember_MapsToGrantAlreadyExistsWithoutCallingAPI(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandlerWithMembers(t, false, http.StatusConflict, []int{1938}, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	grants, annos, err := g.Grant(context.Background(), userPrincipal(t, 1938), userGroupEntitlement(t, 5))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if putCalled {
		t.Error("expected no PUT when the pre-write check already shows the principal as a member")
	}
	if len(grants) != 1 || grants[0].GetPrincipal().GetId().GetResource() != "1938" {
		t.Errorf("expected the existing grant returned on the already-exists path, got %v", grants)
	}
	got := annos
	if ok, _ := got.Pick(&v2.GrantAlreadyExists{}); !ok {
		t.Error("expected a GrantAlreadyExists annotation")
	}
}

// TestUserGroupGrant_Conflict_ReturnsFailedPrecondition covers a 409 on the
// write (e.g. a user deleted since the pre-write read): the read already
// ruled out "already a member", so Grant surfaces the 409 as
// FailedPrecondition instead of AlreadyExists or success.
func TestUserGroupGrant_Conflict_ReturnsFailedPrecondition(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandler(t, false, http.StatusConflict, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	grants, annos, err := g.Grant(context.Background(), userPrincipal(t, 1938), userGroupEntitlement(t, 5))
	if err == nil {
		t.Fatal("expected an error for a 409 on the write")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition for a 409 on the write, got %v", err)
	}
	if !putCalled {
		t.Error("expected the PUT to be attempted since the pre-write check shows no member")
	}
	if grants != nil {
		t.Errorf("expected no grants returned, got %v", grants)
	}
	if annos != nil {
		t.Errorf("expected no annotations on a write failure, got %v", annos)
	}
}

func TestUserGroupGrant_NonUserPrincipal_RejectedWithoutCallingAPI(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandler(t, false, http.StatusCreated, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	_, _, err := g.Grant(context.Background(), userGroupPrincipal(t, 7), userGroupEntitlement(t, 5))
	if err == nil {
		t.Fatal("expected an error granting user group membership to a non-user principal")
	}
	if putCalled {
		t.Error("expected no API call for a non-user principal")
	}
}

func TestUserGroupRevoke_NonUserPrincipal_RejectedWithoutCallingAPI(t *testing.T) {
	putCalled := false
	jamfClient := newTestJamfClient(t, jamfUserGroupHandler(t, false, http.StatusOK, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	gr := grant.NewGrant(userGroupEntitlement(t, 5).Resource, memberEntitlement, userGroupPrincipal(t, 7).Id)
	_, err := g.Revoke(context.Background(), gr)
	if err == nil {
		t.Fatal("expected an error revoking user group membership from a non-user principal")
	}
	if putCalled {
		t.Error("expected no API call for a non-user principal")
	}
}

// TestUserGroupRevoke_DeletedGroup_MapsToGrantAlreadyRevoked exercises the
// pre-write GET 404 path: the group backing the grant was deleted, so
// GetUserGroupDetails 404s before RemoveUserGroupMembers is ever called.
func TestUserGroupRevoke_DeletedGroup_MapsToGrantAlreadyRevoked(t *testing.T) {
	jamfClient := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	g := newUserGroupBuilder(jamfClient)

	gr := grant.NewGrant(userGroupEntitlement(t, 5).Resource, memberEntitlement, userPrincipal(t, 1938).Id)
	annos, err := g.Revoke(context.Background(), gr)
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if ok, _ := annos.Pick(&v2.GrantAlreadyRevoked{}); !ok {
		t.Errorf("expected a GrantAlreadyRevoked annotation for a deleted group, got %v", annos)
	}
}

// TestUserGroupGrant_DeletedGroup_ReturnsNotFound exercises the pre-write
// GET 404 path on Grant: the group backing the entitlement was deleted, so
// GetUserGroupDetails 404s before AddUserGroupMembers is ever called.
func TestUserGroupGrant_DeletedGroup_ReturnsNotFound(t *testing.T) {
	jamfClient := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	g := newUserGroupBuilder(jamfClient)

	_, _, err := g.Grant(context.Background(), userPrincipal(t, 1938), userGroupEntitlement(t, 5))
	if err == nil {
		t.Fatal("expected an error granting membership on a deleted group")
	}
	if status.Code(err) != codes.NotFound {
		t.Errorf("expected NotFound, got %v", err)
	}
}

func TestUserGroupGrant_InvalidGroupID_Errors(t *testing.T) {
	g := newUserGroupBuilder(nil)
	badEntitlement := ent.NewAssignmentEntitlement(&v2.Resource{Id: &v2.ResourceId{ResourceType: "userGroup", Resource: "not-a-number"}}, memberEntitlement)
	_, _, err := g.Grant(context.Background(), userPrincipal(t, 1938), badEntitlement)
	if err == nil {
		t.Fatal("expected an error for a non-numeric group id")
	}
}

// jamfUserGroupFlippingHandler serves GET /JSSResource/usergroups/id/{id},
// reporting is_smart=false on the first real server hit and is_smart=true on
// every hit after that — so a test can tell a cache-served GET (still sees
// the first, stale response) apart from one that actually reached the
// server again.
func jamfUserGroupFlippingHandler(t *testing.T, putCalled *int) http.HandlerFunc {
	t.Helper()
	hits := 0
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			hits++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user_group": map[string]any{"id": 5, "name": "Test Group", "is_smart": hits > 1, "users": []map[string]any{}},
			})
		case http.MethodPut:
			*putCalled++
			w.WriteHeader(http.StatusCreated)
		default:
			t.Fatalf("unexpected method %s", r.Method)
		}
	}
}

// TestUserGroupGrant_SecondCall_SeesServerSideIsSmartChange proves Grant's
// smart-group check reads live server state on every independent call
// rather than a cached GET, now that ctx is wrapped with client.WithFreshReads:
// the group starts non-smart (first Grant succeeds and PUTs), then the mock
// server reports it as smart from the second GET onward — a second,
// independent Grant call must observe that and reject. Before the fix, the
// second call's GET would have been served from the HTTP cache with the
// first (stale, non-smart) response, and Grant would have incorrectly
// succeeded again.
func TestUserGroupGrant_SecondCall_SeesServerSideIsSmartChange(t *testing.T) {
	var putCalled int
	jamfClient := newTestJamfClient(t, jamfUserGroupFlippingHandler(t, &putCalled))
	g := newUserGroupBuilder(jamfClient)

	if _, _, err := g.Grant(context.Background(), userPrincipal(t, 42), userGroupEntitlement(t, 5)); err != nil {
		t.Fatalf("first Grant: %v", err)
	}
	if putCalled != 1 {
		t.Fatalf("want 1 PUT after the first Grant, got %d", putCalled)
	}

	_, _, err := g.Grant(context.Background(), userPrincipal(t, 43), userGroupEntitlement(t, 5))
	if err == nil {
		t.Fatal("expected the second Grant to reject once the group is smart server-side")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", err)
	}
	if putCalled != 1 {
		t.Errorf("expected no additional PUT once the group is smart, got %d total", putCalled)
	}
}

// TestUserGroupGrants_SingleRead_BuildsPrincipalIDsFromMembers covers the
// sync Grants() path: it must emit a grant per member built directly from
// the group's own GetUserGroupDetails response, with a single GET and no
// member-by-member re-fetch.
func TestUserGroupGrants_SingleRead_BuildsPrincipalIDsFromMembers(t *testing.T) {
	var getCalls int
	jamfClient := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method %s", r.Method)
		}
		getCalls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"user_group": map[string]any{"id": 5, "name": "Test Group", "is_smart": false, "users": []map[string]any{
				{"id": 10, "name": "jsmith"},
				{"id": 11, "name": "jdoe"},
			}},
		})
	})
	g := newUserGroupBuilder(jamfClient)

	resource, err := userGroupResource(&client.UserGroup{BaseType: client.BaseType{ID: 5, Name: "Test Group"}}, nil)
	if err != nil {
		t.Fatalf("userGroupResource: %v", err)
	}

	grants, _, err := g.Grants(context.Background(), resource, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("Grants: %v", err)
	}
	if len(grants) != 2 {
		t.Fatalf("want 2 grants, got %d", len(grants))
	}
	for i, wantID := range []string{"10", "11"} {
		p := grants[i].GetPrincipal().GetId()
		if p.GetResourceType() != userResourceType.Id || p.GetResource() != wantID {
			t.Errorf("grant %d principal = %s:%s, want %s:%s", i, p.GetResourceType(), p.GetResource(), userResourceType.Id, wantID)
		}
	}
	if getCalls != 1 {
		t.Errorf("want exactly 1 GET, got %d", getCalls)
	}
}

// A group of 1500 members spans two Grants pages, each member a distinct user principal.
func TestUserGroupGrants_PagesPastOneThousandMembers(t *testing.T) {
	const memberCount = 1500
	users := make([]map[string]any, 0, memberCount)
	for _, id := range idRange(1, memberCount) {
		users = append(users, map[string]any{"id": id, "name": fmt.Sprintf("user%d", id)})
	}
	var jamfReads atomic.Int32
	jamfClient := newTestJamfClient(t, func(w http.ResponseWriter, _ *http.Request) {
		jamfReads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		encodeJSON(t, w, map[string]any{"user_group": map[string]any{"id": 5, "name": "Test Group", "users": users}})
	})
	builder := newUserGroupBuilder(jamfClient)
	resource, err := userGroupResource(&client.UserGroup{BaseType: client.BaseType{ID: 5, Name: "Test Group"}}, nil)
	if err != nil {
		t.Fatalf("userGroupResource: %v", err)
	}

	// Fresh reads keep the HTTP cache from hiding the Jamf reads this test counts.
	freshGrants := func(ctx context.Context, resource *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
		return builder.Grants(client.WithFreshReads(ctx), resource, attrs)
	}

	grants, calls := collectGrants(t, freshGrants, resource, newMemorySessionStore())

	if calls != 2 {
		t.Errorf("Grants calls = %d, want 2", calls)
	}
	principals := grantPrincipals(t, grants)
	if len(principals) != memberCount || !strings.HasPrefix(principals[0], userResourceType.Id+":") {
		t.Errorf("principals = %d, want %d unique %s principals", len(principals), memberCount, userResourceType.Id)
	}
	if reads := jamfReads.Load(); reads != 1 {
		t.Errorf("Jamf reads = %d, want 1: the session store serves page 1", reads)
	}

	// A page missing from the store is read from Jamf again and still starts after the cursor,
	// even when a member with a lower id left in between.
	users = users[1:]
	secondPage, results, err := freshGrants(context.Background(), resource, rs.SyncOpAttrs{
		Session:   newMemorySessionStore(),
		PageToken: pagination.Token{Token: "1000"},
	})
	if err != nil {
		t.Fatalf("Grants page 1 on a store miss: %v", err)
	}
	if len(secondPage) != memberCount-grantsPageSize || results.NextPageToken != "" || secondPage[0].GetPrincipal().GetId().GetResource() != "1001" {
		t.Errorf("page 1 = %d grants from user %s, next token %q; want %d grants from user 1001 and no token",
			len(secondPage), secondPage[0].GetPrincipal().GetId().GetResource(), results.NextPageToken, memberCount-grantsPageSize)
	}
	if reads := jamfReads.Load(); reads != 2 {
		t.Errorf("Jamf reads after the store miss = %d, want 2", reads)
	}
}

// mutableUserGroupServer is a loopback Jamf holding one static user group's members in memory: a GET of the group
// reports the current members and a PUT applies its additions or deletions, as Jamf does. It counts the requests that
// reach it per route, so a test can tell a read Jamf answered from one the HTTP cache answered.
type mutableUserGroupServer struct {
	t          *testing.T
	mu         sync.Mutex
	groupID    int
	members    map[int]bool
	failReads  bool
	detailGETs int
	listGETs   int
	puts       int
}

func newMutableUserGroupServer(t *testing.T, groupID int, memberIDs []int) *mutableUserGroupServer {
	t.Helper()
	members := make(map[int]bool, len(memberIDs))
	for _, id := range memberIDs {
		members[id] = true
	}
	return &mutableUserGroupServer{t: t, groupID: groupID, members: members}
}

func (s *mutableUserGroupServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	detailPath := fmt.Sprintf("/JSSResource/usergroups/id/%d", s.groupID)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/JSSResource/usergroups":
		s.listGETs++
		w.Header().Set("Content-Type", "application/json")
		encodeJSON(s.t, w, map[string]any{"user_groups": []map[string]any{{"id": s.groupID, "name": "Test Group"}}})
	case r.Method == http.MethodGet && r.URL.Path == detailPath:
		s.detailGETs++
		if s.failReads {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		users := make([]map[string]any, 0, len(s.members))
		for _, id := range s.memberIDs() {
			users = append(users, map[string]any{"id": id, "name": fmt.Sprintf("user%d", id)})
		}
		w.Header().Set("Content-Type", "application/json")
		encodeJSON(s.t, w, map[string]any{"user_group": map[string]any{"id": s.groupID, "name": "Test Group", "is_smart": false, "users": users}})
	case r.Method == http.MethodPut && r.URL.Path == detailPath:
		s.puts++
		var mutation client.UserGroupMemberMutation
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = xml.Unmarshal(body, &mutation)
		}
		if err != nil {
			s.t.Errorf("read PUT body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if mutation.Additions != nil {
			for _, user := range mutation.Additions.Users {
				s.members[user.ID] = true
			}
		}
		if mutation.Deletions != nil {
			for _, user := range mutation.Deletions.Users {
				delete(s.members, user.ID)
			}
		}
		w.WriteHeader(http.StatusCreated)
	default:
		s.t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

// memberIDs returns the group's current member ids, sorted; the caller holds s.mu.
func (s *mutableUserGroupServer) memberIDs() []int {
	ids := make([]int, 0, len(s.members))
	for id := range s.members {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// memberPrincipals returns the "<resourceType>:<id>" of each member Jamf holds now, sorted like grantPrincipals.
func (s *mutableUserGroupServer) memberPrincipals() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return userPrincipalIDs(s.memberIDs()...)
}

// counts returns how many group detail GETs, group list GETs and PUTs reached the server.
func (s *mutableUserGroupServer) counts() (int, int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.detailGETs, s.listGETs, s.puts
}

// userPrincipalIDs returns the "<resourceType>:<id>" of each user id, sorted like grantPrincipals.
func userPrincipalIDs(ids ...int) []string {
	principals := make([]string, 0, len(ids))
	for _, id := range ids {
		principals = append(principals, fmt.Sprintf("%s:%d", userResourceType.Id, id))
	}
	slices.Sort(principals)
	return principals
}

// enableHTTPCache keeps the uhttp response cache on, as in a deployed connector, whatever the environment says.
func enableHTTPCache(t *testing.T) {
	t.Helper()
	t.Setenv("BATON_DISABLE_HTTP_CACHE", "false")
	t.Setenv("BATON_HTTP_CACHE_BACKEND", "memory")
	t.Setenv("BATON_HTTP_CACHE_TTL", "3600")
}

// syncUserGroupMembers runs a user group's Grants as one sync does, with its own session store, and returns the
// member principals.
func syncUserGroupMembers(t *testing.T, g *userGroupBuilder, resource *v2.Resource) []string {
	t.Helper()
	grants, _ := collectGrants(t, g.Grants, resource, newMemorySessionStore())
	return grantPrincipals(t, grants)
}

// The next sync after a Grant or Revoke, by the same connector process and with the HTTP cache on, reports the members
// Jamf holds after the write, whether or not an earlier sync had already read the group. Every sync read reaches Jamf;
// the group listing, which no write touches, stays cached.
func TestUserGroupGrants_AfterGrantOrRevoke_ReportCurrentMembers(t *testing.T) {
	grantUser12 := func(ctx context.Context, g *userGroupBuilder, resource *v2.Resource) error {
		entitlement := ent.NewAssignmentEntitlement(resource, memberEntitlement, ent.WithGrantableTo(userResourceType))
		_, _, err := g.Grant(ctx, userPrincipal(t, 12), entitlement)
		return err
	}
	revokeUser11 := func(ctx context.Context, g *userGroupBuilder, resource *v2.Resource) error {
		_, err := g.Revoke(ctx, grant.NewGrant(resource, memberEntitlement, userPrincipal(t, 11).Id))
		return err
	}
	tests := []struct {
		name        string
		warm        bool
		write       func(context.Context, *userGroupBuilder, *v2.Resource) error
		wantMembers []string
	}{
		{name: "grant, cold cache", write: grantUser12, wantMembers: userPrincipalIDs(10, 11, 12)},
		{name: "grant, warm cache", warm: true, write: grantUser12, wantMembers: userPrincipalIDs(10, 11, 12)},
		{name: "revoke, cold cache", write: revokeUser11, wantMembers: userPrincipalIDs(10)},
		{name: "revoke, warm cache", warm: true, write: revokeUser11, wantMembers: userPrincipalIDs(10)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enableHTTPCache(t)
			server := newMutableUserGroupServer(t, 5, []int{10, 11})
			g := newUserGroupBuilder(newTestJamfClient(t, server.ServeHTTP))
			resource := userGroupEntitlement(t, 5).Resource
			ctx := context.Background()

			// The pre-write read and the next sync each reach Jamf once, plus the earlier sync on a warm cache.
			wantDetailGETs := 2
			if tt.warm {
				if got := syncUserGroupMembers(t, g, resource); !slices.Equal(got, userPrincipalIDs(10, 11)) {
					t.Fatalf("earlier sync members = %v, want %v", got, userPrincipalIDs(10, 11))
				}
				wantDetailGETs = 3
			}

			if err := tt.write(ctx, g, resource); err != nil {
				t.Fatalf("write: %v", err)
			}
			if got := server.memberPrincipals(); !slices.Equal(got, tt.wantMembers) {
				t.Fatalf("Jamf members after the write = %v, want %v", got, tt.wantMembers)
			}

			if got := syncUserGroupMembers(t, g, resource); !slices.Equal(got, tt.wantMembers) {
				t.Errorf("next sync members = %v, want %v as Jamf holds them after the write", got, tt.wantMembers)
			}

			for range 2 {
				if _, _, err := g.List(ctx, nil, rs.SyncOpAttrs{}); err != nil {
					t.Fatalf("List: %v", err)
				}
			}
			detailGETs, listGETs, puts := server.counts()
			if detailGETs != wantDetailGETs {
				t.Errorf("group detail reads that reached Jamf = %d, want %d", detailGETs, wantDetailGETs)
			}
			if puts != 1 {
				t.Errorf("PUTs = %d, want 1", puts)
			}
			if listGETs != 1 {
				t.Errorf("group list reads that reached Jamf = %d, want 1: the cache still serves the second List", listGETs)
			}
		})
	}
}

// The control for the test above: with no write in between, two syncs by the same process report the same members.
func TestUserGroupGrants_WithoutWrite_RepeatedSyncsReportSameMembers(t *testing.T) {
	enableHTTPCache(t)
	server := newMutableUserGroupServer(t, 5, []int{10, 11})
	g := newUserGroupBuilder(newTestJamfClient(t, server.ServeHTTP))
	resource := userGroupEntitlement(t, 5).Resource

	for i := range 2 {
		if got := syncUserGroupMembers(t, g, resource); !slices.Equal(got, userPrincipalIDs(10, 11)) {
			t.Errorf("sync %d members = %v, want %v", i+1, got, userPrincipalIDs(10, 11))
		}
	}
	if _, _, puts := server.counts(); puts != 0 {
		t.Errorf("PUTs = %d, want 0", puts)
	}
}

// A sync whose group read fails returns the error instead of members an earlier read left in the HTTP cache.
func TestUserGroupGrants_FailedReadAfterEarlierSync_ReturnsError(t *testing.T) {
	enableHTTPCache(t)
	server := newMutableUserGroupServer(t, 5, []int{10, 11})
	g := newUserGroupBuilder(newTestJamfClient(t, server.ServeHTTP))
	resource := userGroupEntitlement(t, 5).Resource
	syncUserGroupMembers(t, g, resource)

	server.mu.Lock()
	server.failReads = true
	server.mu.Unlock()
	grants, _, err := g.Grants(context.Background(), resource, rs.SyncOpAttrs{Session: newMemorySessionStore()})
	if err == nil {
		t.Fatalf("Grants returned %d grants and no error, want the failed Jamf read's error", len(grants))
	}
}

// After a Grant on a group spanning two Grants pages, the next sync reports the new member, and its second page still
// comes from the sync's session store rather than another Jamf read.
func TestUserGroupGrants_AfterGrant_PagesFromSessionStore(t *testing.T) {
	enableHTTPCache(t)
	const memberCount = 1500
	server := newMutableUserGroupServer(t, 5, idRange(1, memberCount))
	g := newUserGroupBuilder(newTestJamfClient(t, server.ServeHTTP))
	entitlement := userGroupEntitlement(t, 5)

	if grants, calls := collectGrants(t, g.Grants, entitlement.Resource, newMemorySessionStore()); calls != 2 || len(grants) != memberCount {
		t.Fatalf("earlier sync = %d grants in %d calls, want %d in 2", len(grants), calls, memberCount)
	}
	if _, _, err := g.Grant(context.Background(), userPrincipal(t, memberCount+1), entitlement); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	grants, calls := collectGrants(t, g.Grants, entitlement.Resource, newMemorySessionStore())
	if calls != 2 {
		t.Errorf("next sync Grants calls = %d, want 2", calls)
	}
	if got, want := grantPrincipals(t, grants), server.memberPrincipals(); !slices.Equal(got, want) {
		t.Errorf("next sync reported %d members, want the %d Jamf holds after the Grant", len(got), len(want))
	}
	// The earlier sync, the Grant's pre-write read and the next sync's first page.
	if detailGETs, _, _ := server.counts(); detailGETs != 3 {
		t.Errorf("group detail reads that reached Jamf = %d, want 3", detailGETs)
	}
}
