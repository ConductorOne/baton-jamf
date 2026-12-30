package connector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
	cfg "github.com/conductorone/baton-jamf/pkg/config"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The server has no username/password token endpoint, so Validate fails if New ignores the selected API client.
func TestNew_UsesSelectedAPIClient(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/oauth/token", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if _, err := writer.Write([]byte(`{"access_token":"api-client-token","token_type":"Bearer","expires_in":1200}`)); err != nil {
			t.Errorf("write token response: %v", err)
		}
	})
	mux.HandleFunc("/api/v1/auth", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if _, err := writer.Write([]byte(`{"authenticationType":"OAUTH"}`)); err != nil {
			t.Errorf("write token details: %v", err)
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	jamfConfig := &cfg.Jamf{InstanceUrl: server.URL, JamfClientId: "client-id", JamfClientSecret: "client-secret"}
	jamfConnector, _, err := New(context.Background(), jamfConfig, &cli.ConnectorOpts{SelectedAuthMethod: cfg.APIClientGroup})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := jamfConnector.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// With the field on, a sync that includes role but not privilege would drop every individual privilege, so Validate stops it.
func TestValidate_SplitPrivilegesOnRequiresPrivilegeWhenRoleIsSynced(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/oauth/token", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if _, err := writer.Write([]byte(`{"access_token":"api-client-token","token_type":"Bearer","expires_in":1200}`)); err != nil {
			t.Errorf("write token response: %v", err)
		}
	})
	mux.HandleFunc("/api/v1/auth", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if _, err := writer.Write([]byte(`{"authenticationType":"OAUTH"}`)); err != nil {
			t.Errorf("write token details: %v", err)
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	testCases := []struct {
		name                string
		splitPrivileges     bool
		syncResourceTypeIDs []string
		wantCode            codes.Code
	}{
		{"on, role without privilege", true, []string{roleResourceType.Id}, codes.InvalidArgument},
		{"on, role and privilege", true, []string{roleResourceType.Id, privilegeResourceType.Id}, codes.OK},
		{"on, no selection", true, nil, codes.OK},
		{"off, role without privilege", false, []string{roleResourceType.Id}, codes.OK},
		{"on, neither role nor privilege", true, []string{userResourceType.Id}, codes.OK},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			jamfConfig := &cfg.Jamf{
				InstanceUrl:         server.URL,
				JamfClientId:        "client-id",
				JamfClientSecret:    "client-secret",
				JamfSplitPrivileges: testCase.splitPrivileges,
			}
			opts := &cli.ConnectorOpts{SelectedAuthMethod: cfg.APIClientGroup, SyncResourceTypeIDs: testCase.syncResourceTypeIDs}
			jamfConnector, _, err := New(context.Background(), jamfConfig, opts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = jamfConnector.Validate(context.Background())
			if gotCode := status.Code(err); gotCode != testCase.wantCode {
				t.Fatalf("Validate code = %v (err: %v), want %v", gotCode, err, testCase.wantCode)
			}
		})
	}
}

// New wires the selection and the field into the builders: individual privilege grants must follow them.
func TestNew_PrivilegeGrantsFollowSplitPrivileges(t *testing.T) {
	account := testAccount(1, privilegeSetCustom)
	account.Privileges = client.Privileges{JSSObjects: []string{"Read Computers"}, JSSSettings: []string{privilegeReadLicenseInformation}}
	group := client.Group{BaseType: client.BaseType{ID: 2, Name: "Test Group"}, PrivilegeSet: privilegeSetCustom, Privileges: account.Privileges}
	fixture := newAdminFixture(t, []client.UserAccount{account}, []client.Group{group})
	fixture.catalog = []string{"Read Computers"}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/oauth/token", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		encodeJSON(t, writer, map[string]any{"access_token": "api-client-token", "token_type": "Bearer", "expires_in": 1200})
	})
	mux.Handle("/", fixture)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	selection := []string{userAccountResourceType.Id, groupResourceType.Id, roleResourceType.Id}
	testCases := []struct {
		name                string
		splitPrivileges     bool
		syncResourceTypeIDs []string
		privilegeType       string
	}{
		{"off, privilege not selected", false, selection, roleResourceType.Id},
		{"on, privilege selected", true, append(slices.Clone(selection), privilegeResourceType.Id), privilegeResourceType.Id},
		{"on, role not selected", true, []string{userAccountResourceType.Id, groupResourceType.Id, privilegeResourceType.Id}, privilegeResourceType.Id},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			jamfConfig := &cfg.Jamf{
				InstanceUrl:         server.URL,
				JamfClientId:        "client-id",
				JamfClientSecret:    "client-secret",
				JamfSplitPrivileges: testCase.splitPrivileges,
			}
			opts := &cli.ConnectorOpts{SelectedAuthMethod: cfg.APIClientGroup, SyncResourceTypeIDs: testCase.syncResourceTypeIDs}
			jamfConnector, _, err := New(context.Background(), jamfConfig, opts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			syncers := make(map[string]connectorbuilder.ResourceSyncerV2)
			for _, syncer := range jamfConnector.ResourceSyncers(context.Background()) {
				syncers[syncer.ResourceType(context.Background()).GetId()] = syncer
			}

			accountSyncer, ok := syncers[userAccountResourceType.Id].(connectorbuilder.TypeScopedGrantsSyncer)
			if !ok {
				t.Fatal("userAccount syncer has no type-scoped grants")
			}
			accountGrants := func(ctx context.Context, _ *v2.Resource, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
				return accountSyncer.GrantsForResourceType(ctx, userAccountResourceType.Id, attrs)
			}
			jamfGroupResource, err := groupResource(&group, nil)
			if err != nil {
				t.Fatalf("groupResource: %v", err)
			}
			fromAccounts, _ := collectGrants(t, accountGrants, nil, newMemorySessionStore())
			fromGroup, _ := collectGrants(t, syncers[groupResourceType.Id].Grants, jamfGroupResource, newMemorySessionStore())

			var got []string
			for _, privilegeGrant := range append(fromAccounts, fromGroup...) {
				got = append(got, privilegeGrant.GetId())
			}
			for _, want := range []string{
				testCase.privilegeType + ":Read Computers:member:userAccount:1",
				testCase.privilegeType + ":Read Computers:member:group:2",
			} {
				if !slices.Contains(got, want) {
					t.Errorf("grant IDs = %v, want %s", got, want)
				}
			}

			roles, _, err := syncers[roleResourceType.Id].List(context.Background(), nil, rs.SyncOpAttrs{Session: newMemorySessionStore()})
			if err != nil {
				t.Fatalf("role List: %v", err)
			}
			hasCustom := slices.ContainsFunc(roles, func(role *v2.Resource) bool { return role.GetId().GetResource() == privilegeSetCustom })
			if hasCustom != testCase.splitPrivileges {
				t.Errorf("role List has Custom = %v, want %v", hasCustom, testCase.splitPrivileges)
			}

			privileges, _, err := syncers[privilegeResourceType.Id].List(context.Background(), nil, rs.SyncOpAttrs{Session: newMemorySessionStore()})
			if err != nil {
				t.Fatalf("privilege List: %v", err)
			}
			listsPrivilege := slices.ContainsFunc(privileges, func(privilege *v2.Resource) bool { return privilege.GetId().GetResource() == "Read Computers" })
			if listsPrivilege != testCase.splitPrivileges {
				t.Errorf("privilege List has Read Computers = %v, want %v", listsPrivilege, testCase.splitPrivileges)
			}
		})
	}
}

func TestManagedDeviceResourceTypeIsOptIn(t *testing.T) {
	annos := annotations.Annotations(managedDeviceResourceType.GetAnnotations())
	if !annos.Contains(&v2.OptInRequired{}) {
		t.Fatal("managedDevice resource type must carry the OptInRequired annotation")
	}
}

func TestResourceSyncersIncludeManagedDevice(t *testing.T) {
	j := &Connector{}
	ids := make(map[string]bool)
	for _, rb := range j.ResourceSyncers(context.Background()) {
		ids[rb.ResourceType(context.Background()).GetId()] = true
	}
	for _, id := range []string{
		userResourceType.Id,
		groupResourceType.Id,
		userAccountResourceType.Id,
		userGroupResourceType.Id,
		roleResourceType.Id,
		privilegeResourceType.Id,
		siteResourceType.Id,
		managedDeviceResourceType.Id,
	} {
		if !ids[id] {
			t.Fatalf("expected %q to be registered as a resource syncer", id)
		}
	}
}
