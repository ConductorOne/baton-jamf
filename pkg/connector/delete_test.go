package connector

import (
	"context"
	"net/http"
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Only the vendor's own not-found code proves a delete was already done; a bare 404 means the endpoint is missing.
func TestDelete_NotFoundIsAlreadyDeletedOnlyWithTheVendorCode(t *testing.T) {
	deleteTypes := []struct {
		name       string
		deletePath string
		vendorCode string
		delete     func(jamfClient *client.Client) error
	}{
		{
			name:       "userAccount",
			deletePath: "/api/v1/accounts/42",
			vendorCode: "INVALID_ID",
			delete: func(jamfClient *client.Client) error {
				_, err := newUserAccountBuilder(jamfClient, false, false, true).Delete(context.Background(), &v2.ResourceId{ResourceType: userAccountResourceType.Id, Resource: "42"}, nil)
				return err
			},
		},
		{
			name:       "user",
			deletePath: "/api/v1/users/42",
			vendorCode: "NOT_FOUND",
			delete: func(jamfClient *client.Client) error {
				_, err := newUserBuilder(jamfClient, false).Delete(context.Background(), &v2.ResourceId{ResourceType: userResourceType.Id, Resource: "42"}, nil)
				return err
			},
		},
	}

	for _, deleteType := range deleteTypes {
		testCases := []struct {
			name       string
			errorsBody []map[string]string
			wantCode   codes.Code
		}{
			{
				name:       "404 with the vendor code is already deleted",
				errorsBody: []map[string]string{{"code": deleteType.vendorCode, "description": "does not exist"}},
				wantCode:   codes.OK,
			},
			{
				name:       "404 without a code is a missing endpoint",
				errorsBody: []map[string]string{},
				wantCode:   codes.FailedPrecondition,
			},
			{
				name:       "404 whose description mentions the code but carries another code is a missing endpoint",
				errorsBody: []map[string]string{{"code": "OTHER_CODE", "description": "mentions " + deleteType.vendorCode}},
				wantCode:   codes.FailedPrecondition,
			},
		}
		for _, testCase := range testCases {
			t.Run(deleteType.name+"/"+testCase.name, func(t *testing.T) {
				jamfClient := newTestJamfClient(t, func(writer http.ResponseWriter, request *http.Request) {
					writer.Header().Set("Content-Type", "application/json")
					switch {
					case request.Method == http.MethodGet && request.URL.Path == "/api/v1/auth":
						encodeJSON(t, writer, map[string]any{"account": map[string]any{"id": "7", "username": "connector"}})
					case request.Method == http.MethodDelete && request.URL.Path == deleteType.deletePath:
						writer.WriteHeader(http.StatusNotFound)
						encodeJSON(t, writer, map[string]any{"httpStatus": http.StatusNotFound, "errors": testCase.errorsBody})
					default:
						t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
					}
				})

				err := deleteType.delete(jamfClient)

				if status.Code(err) != testCase.wantCode {
					t.Fatalf("expected %v, got %v", testCase.wantCode, err)
				}
			})
		}
	}
}
