package connector

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Deleting the account the connector authenticates with would cut its own access, so Delete refuses it.
func TestUserAccountDelete_RefusesTheConnectorsOwnAccount(t *testing.T) {
	var deletes []string
	jamfClient := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			w.Header().Set("Content-Type", "application/json")
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
		case r.Method == http.MethodDelete:
			deletes = append(deletes, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})
	builder := newUserAccountBuilder(jamfClient, false, false, true)

	_, err := builder.Delete(context.Background(), &v2.ResourceId{ResourceType: userAccountResourceType.Id, Resource: "7"}, nil)

	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("Delete own account err = %v, want FailedPrecondition", err)
	}
	if len(deletes) != 0 {
		t.Fatalf("want no DELETE for the connector's own account, got %v", deletes)
	}
}

// With only role synced, each account gets its privilege set from its detail and the privilege catalog is never read.
func TestUserAccountGrantsForResourceType_EmitsRoles(t *testing.T) {
	customAccount := testAccount(4, privilegeSetCustom)
	customAccount.Privileges = client.Privileges{JSSObjects: []string{"Read Computers"}}
	noAccessAccount := testAccount(5, privilegeSetCustom)
	noAccessAccount.Privileges = client.Privileges{JSSSettings: []string{privilegeReadLicenseInformation}}
	accounts := []client.UserAccount{
		testAccount(1, privilegeSetAdministrator),
		testAccount(2, privilegeSetAuditor),
		testAccount(3, privilegeSetEnrollmentOnly),
		customAccount,
		noAccessAccount,
		testAccount(6, privilegeSetAuditor),
	}
	fixture := newAdminFixture(t, accounts, nil)
	fixture.catalog = []string{"Read Computers"}
	fixture.deletedAccountIDs = []int{6} // deleted after it was listed
	builder := newUserAccountBuilder(fixture.client(), true, false, true)
	accountGrants := func(ctx context.Context, _ *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
		return builder.GrantsForResourceType(ctx, userAccountResourceType.Id, attrs)
	}

	grants, _ := collectGrants(t, accountGrants, nil, newMemorySessionStore())

	var got []string
	for _, accountGrant := range grants {
		got = append(got, accountGrant.GetId())
	}
	slices.Sort(got)
	want := []string{
		"role:Administrator:member:userAccount:1",
		"role:Auditor:member:userAccount:2",
		"role:Custom:member:userAccount:4",
		"role:Enrollment Only:member:userAccount:3",
	}
	if !slices.Equal(got, want) {
		t.Errorf("grant IDs = %v, want %v", got, want)
	}
	if reads := fixture.requestCount("/api/v1/api-role-privileges"); reads != 0 {
		t.Errorf("catalog reads = %d, want 0", reads)
	}
}

// With role and privilege both synced (the default), each account's set and catalog privileges come from one detail read, 10 accounts per page.
// Only a built-in set's privileges are immutable, and Read License Information is not in the catalog, so it yields no grant.
func TestUserAccountGrantsForResourceType_EmitsRolesAndPrivileges(t *testing.T) {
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
	noAccessAccount := testAccount(16, privilegeSetCustom)
	noAccessAccount.Privileges = client.Privileges{JSSSettings: []string{privilegeReadLicenseInformation}}
	accounts = append(accounts, noAccessAccount)

	fixture := newAdminFixture(t, accounts, nil)
	fixture.catalog = []string{"Delete Users", "Read Computers", "Read Users"}
	fixture.deletedAccountIDs = []int{9} // deleted after it was listed
	builder := newUserAccountBuilder(fixture.client(), true, true, true)
	accountGrants := func(ctx context.Context, _ *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
		return builder.GrantsForResourceType(ctx, userAccountResourceType.Id, attrs)
	}

	grants, _ := collectGrants(t, accountGrants, nil, newMemorySessionStore())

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
		"privilege:Delete Users:member:userAccount:1",
		"privilege:Read Computers:member:userAccount:1",
		"privilege:Read Computers:member:userAccount:10",
		"privilege:Read Computers:member:userAccount:11",
		"privilege:Read Computers:member:userAccount:12",
		"privilege:Read Computers:member:userAccount:13",
		"privilege:Read Computers:member:userAccount:14",
		"privilege:Read Computers:member:userAccount:15",
		"privilege:Read Computers:member:userAccount:4",
		"privilege:Read Computers:member:userAccount:5",
		"privilege:Read Computers:member:userAccount:6",
		"privilege:Read Computers:member:userAccount:7",
		"privilege:Read Computers:member:userAccount:8",
		"privilege:Read Users:member:userAccount:1",
		"privilege:Read Users:member:userAccount:4",
		"role:Administrator:member:userAccount:1",
		"role:Auditor:member:userAccount:2",
		"role:Custom:member:userAccount:10",
		"role:Custom:member:userAccount:11",
		"role:Custom:member:userAccount:12",
		"role:Custom:member:userAccount:13",
		"role:Custom:member:userAccount:14",
		"role:Custom:member:userAccount:15",
		"role:Custom:member:userAccount:4",
		"role:Custom:member:userAccount:5",
		"role:Custom:member:userAccount:6",
		"role:Custom:member:userAccount:7",
		"role:Custom:member:userAccount:8",
		"role:Enrollment Only:member:userAccount:3",
	}
	if !slices.Equal(got, want) {
		t.Errorf("grant IDs = %v, want %v", got, want)
	}
	wantImmutable := []string{
		"privilege:Delete Users:member:userAccount:1",
		"privilege:Read Computers:member:userAccount:1",
		"privilege:Read Users:member:userAccount:1",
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

// Without splitPrivileges the privileges are grants on role resources and Custom is no role: an account yields only
// role:<set> and role:<privilege> grants, and only a built-in set's privileges are immutable.
func TestUserAccountGrantsForResourceType_SplitPrivilegesOff(t *testing.T) {
	adminAccount := testAccount(1, privilegeSetAdministrator)
	adminAccount.Privileges = client.Privileges{JSSObjects: []string{"Delete Users", "Read Computers", "Read Users"}}
	customAccount := testAccount(2, privilegeSetCustom)
	customAccount.Privileges = client.Privileges{JSSObjects: []string{"Read Computers", "Read Users"}}
	fixture := newAdminFixture(t, []client.UserAccount{adminAccount, customAccount}, nil)
	fixture.catalog = []string{"Delete Users", "Read Computers", "Read Users"}
	builder := newUserAccountBuilder(fixture.client(), true, true, false)
	accountGrants := func(ctx context.Context, _ *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
		return builder.GrantsForResourceType(ctx, userAccountResourceType.Id, attrs)
	}

	grants, _ := collectGrants(t, accountGrants, nil, newMemorySessionStore())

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
		"role:Delete Users:member:userAccount:1",
		"role:Read Computers:member:userAccount:1",
		"role:Read Computers:member:userAccount:2",
		"role:Read Users:member:userAccount:1",
		"role:Read Users:member:userAccount:2",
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
}
