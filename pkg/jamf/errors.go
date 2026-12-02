package jamf

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// classicErrorReason matches the reason line of a Classic API HTML error page.
var classicErrorReason = regexp.MustCompile(`<p>Error: ([^<]+)</p>`)

// proAPIError carries the codes of a Jamf Pro API error body and unwraps to the status error uhttp builds from it.
type proAPIError struct {
	codes []string
	err   error
}

func (e *proAPIError) Error() string { return e.err.Error() }
func (e *proAPIError) Unwrap() error { return e.err }

// withErrorResponse decodes Pro API JSON errors and keeps the reason of a Classic API
// HTML error page, which uhttp would omit as markup.
func withErrorResponse() uhttp.DoOption {
	return func(response *uhttp.WrapperResponse) error {
		if response.StatusCode >= http.StatusMultipleChoices && strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") {
			if match := classicErrorReason.FindSubmatch(response.Body); match != nil {
				return status.Errorf(uhttp.GrpcCodeFromHTTPStatus(response.StatusCode), "Request failed with status %d: %s",
					response.StatusCode, html.UnescapeString(strings.TrimSpace(string(match[1]))))
			}
		}
		var errorResponse ErrorResponse
		decodeJSON := uhttp.WithErrorResponse(&errorResponse)
		err := decodeJSON(response)
		if err == nil || len(errorResponse.Errors) == 0 {
			return err
		}
		apiCodes := make([]string, 0, len(errorResponse.Errors))
		for _, apiError := range errorResponse.Errors {
			apiCodes = append(apiCodes, apiError.Code)
		}
		return &proAPIError{codes: apiCodes, err: err}
	}
}

// IsNotFoundError reports whether err carries the gRPC NotFound code, which
// this package maps from an HTTP 404, e.g. deleting a user/account that no
// longer exists.
func IsNotFoundError(err error) bool {
	return status.Code(err) == codes.NotFound
}

// IsAlreadyExistsError reports whether err carries the gRPC AlreadyExists
// code, which this package maps from an HTTP 409, e.g. creating a user/account
// with a name that's already taken. Jamf also returns 409 for plain
// validation failures (malformed fields, invalid references), so a 409 is not
// proof the resource already exists — only treat it that way where the
// operation's semantics make "already exists" the sole realistic cause.
func IsAlreadyExistsError(err error) bool {
	return status.Code(err) == codes.AlreadyExists
}

// proEndpointError turns a 404 from a Jamf Pro API endpoint into FailedPrecondition: the instance lacks the endpoint,
// and NotFound would read as a skipped sync action or an already-deleted object.
func proEndpointError(path string, err error) error {
	if IsNotFoundError(err) {
		return uhttp.WrapErrors(codes.FailedPrecondition, fmt.Sprintf("jamf pro api %s is not available on this Jamf Pro version", path), err)
	}
	return err
}

// proObjectError keeps a Jamf Pro 404 that carries Jamf's code for a missing object as NotFound; any other 404 means the endpoint is missing.
func proObjectError(path, missingObjectCode string, err error) error {
	var apiError *proAPIError
	if IsNotFoundError(err) && errors.As(err, &apiError) && slices.Contains(apiError.codes, missingObjectCode) {
		return err
	}
	return proEndpointError(path, err)
}

// classicListError turns a 404 from a Classic API list endpoint into FailedPrecondition: Jamf answers an empty list with 200
// and a missing privilege with 401, and NotFound would make the SDK skip the sync action.
func classicListError(path string, err error) error {
	if IsNotFoundError(err) {
		return uhttp.WrapErrors(codes.FailedPrecondition, fmt.Sprintf("jamf classic api GET %s answered HTTP 404 instead of the list", path), err)
	}
	return err
}
