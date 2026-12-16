package connector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// writeClassicStatusPage answers like the Classic API does on an error: an HTML page whose reason is in "<p>Error: ...</p>".
func writeClassicStatusPage(t *testing.T, writer http.ResponseWriter, statusCode int, title, message string) {
	t.Helper()
	writer.Header().Set("Content-Type", "text/html;charset=utf-8")
	writer.WriteHeader(statusCode)
	page := "<html>\n<head>\n   <title>Status page</title>\n</head>\n<body style=\"font-family: sans-serif;\">\n" +
		"<p style=\"font-size: 1.2em;font-weight: bold;margin: 1em 0px;\">" + title + "</p>\n" +
		"<p>" + message + "</p>\n" +
		"<p>You can get technical details <a href=\"http://www.w3.org/Protocols/rfc2616/rfc2616-sec10.html\">here</a>.<br>\n" +
		"Please continue your visit at our <a href=\"/\">home page</a>.\n</p>\n</body>\n</html>\n"
	if _, err := io.WriteString(writer, page); err != nil {
		t.Errorf("write status page: %v", err)
	}
}

func createAccountRequest(t *testing.T, profile map[string]any) (*v2.AccountInfo, *v2.LocalCredentialOptions) {
	t.Helper()
	profileStruct, err := structpb.NewStruct(profile)
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	credentialOptions := v2.LocalCredentialOptions_builder{
		RandomPassword: v2.LocalCredentialOptions_RandomPassword_builder{Length: 12}.Build(),
	}.Build()
	return v2.AccountInfo_builder{Login: "jdoe", Profile: profileStruct}.Build(), credentialOptions
}

// Jamf answers 409 both for a taken name and for a create it rejects; only the lookup tells them apart.
func TestCreateAccount_ConflictIsCheckedAgainstTheLookup(t *testing.T) {
	accountTypes := []struct {
		name       string
		createPath string
		lookupPath string
		lookupBody map[string]any
		create     func(t *testing.T, handler http.HandlerFunc) (connectorbuilder.CreateAccountResponse, error)
	}{
		{
			name:       "userAccount",
			createPath: "/JSSResource/accounts/userid/0",
			lookupPath: "/JSSResource/accounts/username/jdoe",
			lookupBody: map[string]any{"account": map[string]any{"id": 42, "name": "jdoe"}},
			create: func(t *testing.T, handler http.HandlerFunc) (connectorbuilder.CreateAccountResponse, error) {
				creator := &provisionableUserAccountBuilder{newUserAccountBuilder(newTestJamfClient(t, handler), false, false, true)}
				accountInfo, credentialOptions := createAccountRequest(t, map[string]any{profileFieldAccessLevel: accessLevelFullAccess})
				response, _, _, err := creator.CreateAccount(context.Background(), accountInfo, credentialOptions)
				return response, err
			},
		},
		{
			name:       "user",
			createPath: "/JSSResource/users/id/0",
			lookupPath: "/JSSResource/users/name/jdoe",
			lookupBody: map[string]any{"user": map[string]any{"id": 42, "name": "jdoe"}},
			create: func(t *testing.T, handler http.HandlerFunc) (connectorbuilder.CreateAccountResponse, error) {
				creator := &provisionableUserBuilder{newUserBuilder(newTestJamfClient(t, handler), false)}
				accountInfo, credentialOptions := createAccountRequest(t, map[string]any{})
				response, _, _, err := creator.CreateAccount(context.Background(), accountInfo, credentialOptions)
				return response, err
			},
		},
	}

	for _, accountType := range accountTypes {
		t.Run(accountType.name+"/rejected create returns the Jamf reason", func(t *testing.T) {
			_, err := accountType.create(t, func(writer http.ResponseWriter, request *http.Request) {
				switch {
				case request.Method == http.MethodPost && request.URL.Path == accountType.createPath:
					writeClassicStatusPage(t, writer, http.StatusConflict, "Conflict", "Error: Only an administrator can assign the AUDITOR privilege level")
				case request.Method == http.MethodGet && request.URL.Path == accountType.lookupPath:
					writeClassicStatusPage(t, writer, http.StatusNotFound, "Not Found", "The server has not found anything matching the request URI")
				default:
					t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
				}
			})
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("expected FailedPrecondition, got %v", err)
			}
			if !strings.Contains(err.Error(), "Only an administrator can assign the AUDITOR privilege level") {
				t.Fatalf("expected the Jamf reason in the error, got %v", err)
			}
		})

		t.Run(accountType.name+"/duplicate name returns the existing account", func(t *testing.T) {
			response, err := accountType.create(t, func(writer http.ResponseWriter, request *http.Request) {
				switch {
				case request.Method == http.MethodPost && request.URL.Path == accountType.createPath:
					writeClassicStatusPage(t, writer, http.StatusConflict, "Conflict", "Error: Duplicate name")
				case request.Method == http.MethodGet && request.URL.Path == accountType.lookupPath:
					writer.Header().Set("Content-Type", "application/json")
					encodeJSON(t, writer, accountType.lookupBody)
				default:
					t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
				}
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			result, ok := response.(*v2.CreateAccountResponse_AlreadyExistsResult)
			if !ok || result.GetResource().GetId().GetResource() != "42" {
				t.Fatalf("expected AlreadyExistsResult for account 42, got %#v", response)
			}
		})
	}
}

func TestUserAccountCreateAccount_SendsTheFormFields(t *testing.T) {
	var createBody string
	jamfClient := newTestJamfClient(t, func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodPost && request.URL.Path == "/JSSResource/accounts/userid/0":
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Errorf("read create body: %v", err)
			}
			createBody = string(body)
			writer.Header().Set("Content-Type", "text/xml")
			writer.WriteHeader(http.StatusCreated)
			if _, err := io.WriteString(writer, "<account><id>42</id></account>"); err != nil {
				t.Errorf("write create response: %v", err)
			}
		case request.Method == http.MethodGet && request.URL.Path == "/JSSResource/accounts/username/jdoe":
			writer.Header().Set("Content-Type", "application/json")
			encodeJSON(t, writer, map[string]any{"account": map[string]any{"id": 42, "name": "jdoe"}})
		default:
			t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
		}
	})
	creator := &provisionableUserAccountBuilder{newUserAccountBuilder(jamfClient, false, false, true)}
	accountInfo, credentialOptions := createAccountRequest(t, map[string]any{
		profileFieldAccessLevel: accessLevelGroupAccess,
		profileFieldFullName:    "Jane Doe",
		profileFieldEmail:       "jane.doe@example.com",
	})

	response, plaintextData, _, err := creator.CreateAccount(context.Background(), accountInfo, credentialOptions)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, wantField := range []string{
		"<access_level>Group Access</access_level>",
		"<full_name>Jane Doe</full_name>",
		"<email>jane.doe@example.com</email>",
		"<enabled>Enabled</enabled>",
	} {
		if !strings.Contains(createBody, wantField) {
			t.Errorf("expected %s in the create body, got %s", wantField, createBody)
		}
	}
	for _, unwantedField := range []string{"<privilege_set>", "<privileges>"} {
		if strings.Contains(createBody, unwantedField) {
			t.Errorf("unexpected %s in the create body: %s", unwantedField, createBody)
		}
	}
	result, ok := response.(*v2.CreateAccountResponse_SuccessResult)
	if !ok || result.GetResource().GetId().GetResource() != "42" {
		t.Fatalf("expected SuccessResult for account 42, got %#v", response)
	}
	if len(plaintextData) != 1 || plaintextData[0].GetName() != "password" || len(plaintextData[0].GetBytes()) == 0 {
		t.Fatalf("expected one non-empty password, got %v", plaintextData)
	}
}

// A missing access level, and one Jamf accepts but does not apply as asked, are rejected before any request.
func TestUserAccountCreateAccount_RejectsAccessJamfWouldNotApply(t *testing.T) {
	testCases := []struct {
		name    string
		profile map[string]any
	}{
		{
			name:    "missing access level",
			profile: map[string]any{},
		},
		{
			name:    "site access without a site is stored as full access",
			profile: map[string]any{profileFieldAccessLevel: "Site Access"},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			jamfClient := newTestJamfClient(t, func(writer http.ResponseWriter, request *http.Request) {
				t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
			})
			creator := &provisionableUserAccountBuilder{newUserAccountBuilder(jamfClient, false, false, true)}
			accountInfo, credentialOptions := createAccountRequest(t, testCase.profile)
			_, _, _, err := creator.CreateAccount(context.Background(), accountInfo, credentialOptions)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("expected InvalidArgument, got %v", err)
			}
		})
	}
}
