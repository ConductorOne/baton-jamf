package connector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	cfg "github.com/conductorone/baton-jamf/pkg/config"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/cli"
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
