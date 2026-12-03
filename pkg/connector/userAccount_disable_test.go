package connector

import (
	"context"
	"net/http"
	"strings"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/actions"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// disableAccountArgs builds the action args carrying the target userAccount
// resource id, mirroring what the SDK dispatch passes to handlers.
func disableAccountArgs(t *testing.T, resourceID string) *structpb.Struct {
	t.Helper()
	args, err := structpb.NewStruct(map[string]any{
		"resource_id": map[string]any{
			"resource_type_id": resourceTypeUserAccount.Id,
			"resource_id":      resourceID,
		},
	})
	if err != nil {
		t.Fatalf("build args: %v", err)
	}
	return args
}

// TestDisableAccount_Success disables an enabled account: pre-read shows
// Enabled, one PUT is issued, the read-back shows Disabled, and the
// response reports the final state.
func TestDisableAccount_Success(t *testing.T) {
	puts := 0
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
		case r.Method == http.MethodGet && r.URL.Path == "/JSSResource/accounts/userid/42":
			// The first GET is the pre-read (Enabled); the second is the
			// post-write read-back (Disabled).
			enabled := "Enabled"
			if puts > 0 {
				enabled = "Disabled"
			}
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": 42, "name": "jamf-admin", "enabled": enabled}})
		case r.Method == http.MethodPut && r.URL.Path == "/JSSResource/accounts/userid/42":
			puts++
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})

	resp, _, err := userAccountBuilder(client).disableAccount(context.Background(), disableAccountArgs(t, "42"))
	if err != nil {
		t.Fatalf("disableAccount: %v", err)
	}
	if got := resp.Fields["enabled"].GetStringValue(); got != "Disabled" {
		t.Errorf("response enabled = %q, want Disabled", got)
	}
	if puts != 1 {
		t.Errorf("observed %d PUTs, want exactly 1", puts)
	}
}

// TestDisableAccount_AlreadyDisabledNoWrite covers idempotency: a pre-read
// showing a not-enabled account returns the current state with zero PUTs.
func TestDisableAccount_AlreadyDisabledNoWrite(t *testing.T) {
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
		case r.Method == http.MethodGet && r.URL.Path == "/JSSResource/accounts/userid/42":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": 42, "name": "jamf-admin", "enabled": "Disabled"}})
		case r.Method == http.MethodPut:
			t.Fatalf("unexpected PUT %s — already-disabled must not write", r.URL.Path)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})

	resp, _, err := userAccountBuilder(client).disableAccount(context.Background(), disableAccountArgs(t, "42"))
	if err != nil {
		t.Fatalf("disableAccount: %v", err)
	}
	if got := resp.Fields["enabled"].GetStringValue(); got != "Disabled" {
		t.Errorf("response enabled = %q, want Disabled", got)
	}
}

// TestDisableAccount_MissingAccountIsNotFound verifies a missing account
// is unreachable, not already-achieved, so it must be a NotFound error
// with zero PUTs.
func TestDisableAccount_MissingAccountIsNotFound(t *testing.T) {
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
		case r.Method == http.MethodGet && r.URL.Path == "/JSSResource/accounts/userid/42":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut:
			t.Fatalf("unexpected PUT %s — a missing account must not be written", r.URL.Path)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})

	_, _, err := userAccountBuilder(client).disableAccount(context.Background(), disableAccountArgs(t, "42"))
	if status.Code(err) != codes.NotFound {
		t.Fatalf("expected NotFound, got %v", err)
	}
	if !strings.Contains(status.Convert(err).Message(), "does not exist") {
		t.Errorf("error text %q must contain \"does not exist\"", status.Convert(err).Message())
	}
}

// TestDisableAccount_SelfGuard covers the self-lockout guard: disabling
// the account the connector authenticates as is refused with
// FailedPrecondition and zero account reads/PUTs after the token read.
func TestDisableAccount_SelfGuard(t *testing.T) {
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "42", "username": "connector"}})
		default:
			t.Fatalf("unexpected request %s %s — self-disable must not touch the account", r.Method, r.URL.Path)
		}
	})

	_, _, err := userAccountBuilder(client).disableAccount(context.Background(), disableAccountArgs(t, "42"))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition, got %v", err)
	}
}

// TestDisableAccount_StateUnchangedIsError verifies that if the account
// still reports enabled after the PUT, that is an error naming the
// observed state, never a fake success.
func TestDisableAccount_StateUnchangedIsError(t *testing.T) {
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
		case r.Method == http.MethodGet && r.URL.Path == "/JSSResource/accounts/userid/42":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": 42, "name": "jamf-admin", "enabled": "Enabled"}})
		case r.Method == http.MethodPut && r.URL.Path == "/JSSResource/accounts/userid/42":
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})

	_, _, err := userAccountBuilder(client).disableAccount(context.Background(), disableAccountArgs(t, "42"))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition, got %v", err)
	}
	if !strings.Contains(status.Convert(err).Message(), "reports enabled state") {
		t.Errorf("error text %q must name the observed state", status.Convert(err).Message())
	}
}

// TestDisableAccount_EmptyReadBackIsError covers the strict post-write
// read-back check: an empty string read back after the PUT (a missing or
// renamed field) is not exactly "Disabled", so it must be a
// FailedPrecondition error naming the observed state with zero further
// PUTs.
func TestDisableAccount_EmptyReadBackIsError(t *testing.T) {
	reads := 0
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
		case r.Method == http.MethodGet && r.URL.Path == "/JSSResource/accounts/userid/42":
			reads++
			if reads == 1 {
				encodeJSON(t, w, map[string]any{"account": map[string]any{"id": 42, "name": "jamf-admin", "enabled": "Enabled"}})
			} else {
				encodeJSON(t, w, map[string]any{"account": map[string]any{"id": 42, "name": "jamf-admin", "enabled": ""}})
			}
		case r.Method == http.MethodPut && r.URL.Path == "/JSSResource/accounts/userid/42":
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})

	_, _, err := userAccountBuilder(client).disableAccount(context.Background(), disableAccountArgs(t, "42"))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition, got %v", err)
	}
	if !strings.Contains(status.Convert(err).Message(), `reports enabled state ""`) {
		t.Errorf("error text %q must name the observed empty state", status.Convert(err).Message())
	}
	if reads != 2 {
		t.Errorf("expected exactly 2 account reads (pre-read and read-back), got %d", reads)
	}
}

// TestDisableAccount_PermissionDenied verifies a 403 on the write maps
// to PermissionDenied naming the required Jamf privilege.
func TestDisableAccount_PermissionDenied(t *testing.T) {
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
		case r.Method == http.MethodGet && r.URL.Path == "/JSSResource/accounts/userid/42":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": 42, "name": "jamf-admin", "enabled": "Enabled"}})
		case r.Method == http.MethodPut && r.URL.Path == "/JSSResource/accounts/userid/42":
			w.WriteHeader(http.StatusForbidden)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})

	_, _, err := userAccountBuilder(client).disableAccount(context.Background(), disableAccountArgs(t, "42"))
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
	if !strings.Contains(status.Convert(err).Message(), "Update Accounts") {
		t.Errorf("error text %q must name the Update Accounts privilege", status.Convert(err).Message())
	}
}

// TestDisableAccount_Registered proves the schema registers cleanly: the
// bare ActionManager accepts the disable-account schema for userAccount
// and reports its ACCOUNT_DISABLE action type and required resource_id
// argument. Registration performs no HTTP.
func TestDisableAccount_Registered(t *testing.T) {
	ctx := context.Background()
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
	})

	am := actions.NewActionManager(ctx)
	typeReg, err := am.GetTypeRegistry(ctx, resourceTypeUserAccount.Id)
	if err != nil {
		t.Fatalf("GetTypeRegistry: %v", err)
	}
	if err := userAccountBuilder(client).ResourceActions(ctx, typeReg); err != nil {
		t.Fatalf("ResourceActions: %v", err)
	}

	registered, _, err := am.ListActionSchemas(ctx, resourceTypeUserAccount.Id)
	if err != nil {
		t.Fatalf("ListActionSchemas: %v", err)
	}
	var schema *v2.BatonActionSchema
	for _, candidate := range registered {
		if candidate.GetName() == "disable-account" {
			schema = candidate
			break
		}
	}
	if schema == nil {
		t.Fatalf("disable-account schema not registered for %s", resourceTypeUserAccount.Id)
	}
	if len(schema.ActionType) != 1 || schema.ActionType[0] != v2.ActionType_ACTION_TYPE_ACCOUNT_DISABLE {
		t.Errorf("ActionType = %v, want [ACCOUNT_DISABLE]", schema.ActionType)
	}
	if len(schema.Arguments) != 1 || schema.Arguments[0].GetName() != "resource_id" {
		t.Errorf("Arguments = %v, want a single resource_id field", schema.Arguments)
	}
	if len(schema.ReturnTypes) != 1 || schema.ReturnTypes[0].GetName() != "enabled" {
		t.Errorf("ReturnTypes = %v, want a single enabled field", schema.ReturnTypes)
	}
}

// TestDisableAccount_UnexpectedStateIsError covers the bot-suggested guard:
// a pre-read reporting neither "Enabled" nor "Disabled" (e.g. an empty
// string from a missing or renamed field) must be an error, not silent
// idempotent success, and must issue zero PUTs.
func TestDisableAccount_UnexpectedStateIsError(t *testing.T) {
	client := newTestJamfClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
		case r.Method == http.MethodGet && r.URL.Path == "/JSSResource/accounts/userid/42":
			encodeJSON(t, w, map[string]any{"account": map[string]any{"id": 42, "name": "jamf-admin"}})
		case r.Method == http.MethodPut:
			t.Fatalf("unexpected PUT %s — unexpected state must not write", r.URL.Path)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})

	_, _, err := userAccountBuilder(client).disableAccount(context.Background(), disableAccountArgs(t, "42"))
	if err == nil {
		t.Fatalf("disableAccount: want error for unexpected enabled state, got nil")
	}
	if !strings.Contains(err.Error(), `unexpected enabled state ""`) {
		t.Errorf("error = %v, want it to name the unexpected state", err)
	}
}
