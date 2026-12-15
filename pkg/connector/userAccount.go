package connector

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/conductorone/baton-jamf/pkg/jamf"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/crypto"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type userAccountResourceType struct {
	resourceType *v2.ResourceType
	client       *jamf.Client
}

// Valid values Jamf accepts for an admin account's privilege_set.
const (
	privilegeSetAdministrator  = "Administrator"
	privilegeSetAuditor        = "Auditor"
	privilegeSetEnrollmentOnly = "Enrollment Only"
	privilegeSetCustom         = "Custom"
)

const (
	// enabledValue is the Jamf Classic API's string representation of an
	// enabled account (as opposed to "Disabled").
	enabledValue = "Enabled"

	// accessLevelGroupAccess is the Jamf Classic API access_level value
	// meaning an account's rights come entirely from the groups it belongs
	// to — its own privilege_set is not evaluated. See role.go's Grant/Revoke
	// guard and group.go's Grant guard, both of which reject provisioning
	// that would be misleading for an account in this state.
	accessLevelGroupAccess = "Group Access"
	accessLevelFullAccess  = "Full Access"
)

// knownAccessLevels leaves out Site Access: without a site, which the schema does not collect, Jamf stores Full Access.
var knownAccessLevels = []string{accessLevelFullAccess, accessLevelGroupAccess}

func (o *userAccountResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

// userAccountResource creates a new connector resource for a Jamf user account.
func userAccountResource(account *jamf.UserAccount, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	// first_name and last_name keep the username split they shipped with; the real name is full_name.
	firstName, lastName := rs.SplitFullName(account.Name)
	profile := map[string]interface{}{
		"first_name":         firstName,
		"last_name":          lastName,
		"login":              account.Email,
		"user_id":            fmt.Sprintf("account:%d", account.ID),
		profileFieldFullName: account.FullName,
	}

	displayName := account.FullName
	if displayName == "" {
		displayName = account.Name
	}

	var resourceStatus v2.Status_ResourceStatus
	if account.Enabled == enabledValue {
		resourceStatus = v2.Status_RESOURCE_STATUS_ENABLED
	} else {
		resourceStatus = v2.Status_RESOURCE_STATUS_DISABLED
	}

	userTraitOptions := []rs.UserTraitOption{
		rs.WithEmail(account.Email, true),
	}

	ret, err := rs.NewUserResource(
		displayName,
		resourceTypeUserAccount,
		account.ID,
		userTraitOptions,
		rs.WithParentResourceID(parentResourceID),
		rs.WithResourceProfile(profile),
		rs.WithResourceStatus(resourceStatus, ""),
	)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func (o *userAccountResourceType) List(ctx context.Context, parentId *v2.ResourceId, attrs rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	accounts, nextToken, annos, err := o.client.GetProAccounts(ctx, "", attrs.PageToken.Token, jamf.AccountsPageSize)
	if err != nil {
		return nil, nil, fmt.Errorf("jamf-connector: list accounts: %w", err)
	}

	var rv []*v2.Resource
	for _, account := range accounts {
		resource, err := userAccountResource(account.UserAccount(), parentId)
		if err != nil {
			return nil, nil, err
		}
		rv = append(rv, resource)
	}

	return rv, &rs.SyncOpResults{NextPageToken: nextToken, Annotations: annos}, nil
}

func (o *userAccountResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

func (o *userAccountResourceType) Grants(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

// userAccountCreationSchema declares the C1 UI form fields for creating a
// Jamf Pro console admin account. The username comes from AccountInfo.Login,
// which C1 sets from the user's username or email, not from this profile map.
// CreateAccount generates the password. Access is granted afterwards through
// the role and group entitlements.
func userAccountCreationSchema() *v2.ConnectorAccountCreationSchema {
	return &v2.ConnectorAccountCreationSchema{FieldMap: map[string]*v2.ConnectorAccountCreationSchema_Field{
		profileFieldFullName: {
			DisplayName: "Full Name",
			Required:    false,
			Description: "The admin's full name.",
			Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
				StringField: &v2.ConnectorAccountCreationSchema_StringField{},
			},
			Placeholder: "Jane Doe",
			Order:       1,
		},
		profileFieldEmail: {
			DisplayName: "Email",
			Required:    false,
			Description: "The admin's email address.",
			Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
				StringField: &v2.ConnectorAccountCreationSchema_StringField{},
			},
			Placeholder: "jane.doe@example.com",
			Order:       2,
		},
		profileFieldAccessLevel: {
			DisplayName: "Access Level",
			Required:    true,
			Description: fmt.Sprintf("The admin's access level: %q for accounts that get access from Jamf admin groups, %q for accounts that get roles or privileges. "+
				`To choose it from what was requested, map it to requested_entitlement.app_resource_type == "group" ? %q : %q. A fixed value keeps its quotes.`,
				accessLevelGroupAccess, accessLevelFullAccess, accessLevelGroupAccess, accessLevelFullAccess),
			Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
				StringField: &v2.ConnectorAccountCreationSchema_StringField{},
			},
			Order: 3,
		},
	}}
}

// provisionableUserAccountType adds account-creation capability on top of
// userAccountResourceType. It is only constructed — and therefore only
// satisfies the SDK's AccountManagerLimited interface — when the connector is
// configured with create-account-resource-type=userAccount (see
// Jamf.userAccountSyncer). See provisionableUserType for why this matters:
// registering CreateAccount unconditionally on both resource types would make
// the SDK see two account managers and default ambiguous CreateAccount calls
// to "user" regardless of config.
type provisionableUserAccountType struct {
	*userAccountResourceType
}

// CreateAccountCapabilityDetails is required alongside CreateAccount and
// Delete for the SDK to detect AccountManagerV2. Jamf console admin accounts
// require a password, so CreateAccount generates one and the SDK encrypts it for C1.
func (o *provisionableUserAccountType) CreateAccountCapabilityDetails(_ context.Context) (*v2.CredentialDetailsAccountProvisioning, annotations.Annotations, error) {
	return &v2.CredentialDetailsAccountProvisioning{
		SupportedCredentialOptions: []v2.CapabilityDetailCredentialOption{
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_RANDOM_PASSWORD,
		},
		PreferredCredentialOption: v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_RANDOM_PASSWORD,
	}, nil, nil
}

// CreateAccount creates a new Jamf Pro console admin account.
func (o *provisionableUserAccountType) CreateAccount(
	ctx context.Context,
	accountInfo *v2.AccountInfo,
	credentialOptions *v2.LocalCredentialOptions,
) (connectorbuilder.CreateAccountResponse, []*v2.PlaintextData, annotations.Annotations, error) {
	ctx = jamf.WithFreshReads(ctx)

	name, err := requireLogin(accountInfo)
	if err != nil {
		return nil, nil, nil, err
	}

	profileMap := accountInfo.GetProfile().AsMap()
	fullName, _ := profileMap[profileFieldFullName].(string)
	email, _ := profileMap[profileFieldEmail].(string)

	// C1 sends no profile for a Default Behavior policy and only nil-checks required fields; the CLI can omit it.
	accessLevel, _ := profileMap[profileFieldAccessLevel].(string)
	if !slices.Contains(knownAccessLevels, accessLevel) {
		return nil, nil, nil, status.Errorf(codes.InvalidArgument, "jamf-connector: access_level must be one of %v, got %q", knownAccessLevels, accessLevel)
	}

	password, err := crypto.GeneratePassword(ctx, credentialOptions)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("jamf-connector: failed to generate random password: %w", err)
	}

	writeAnnos, createErr := o.client.CreateUserAccount(ctx, jamf.UserAccountCreateBody{
		Name:        name,
		Password:    password,
		FullName:    fullName,
		Email:       email,
		Enabled:     enabledValue,
		AccessLevel: accessLevel,
	})
	alreadyExists := createErr != nil && jamf.IsAlreadyExistsError(createErr)
	if createErr != nil && !alreadyExists {
		return nil, nil, nil, fmt.Errorf("jamf-connector: create account %s: %w", name, createErr)
	}

	// Fetch the account, whether just created or already existing.
	fetched, annos, err := o.client.GetUserAccountByName(ctx, name)
	if err != nil {
		if alreadyExists && jamf.IsNotFoundError(err) {
			// Jamf also answers 409 for creates it rejects, not only for a taken name.
			return nil, nil, nil, uhttp.WrapErrors(codes.FailedPrecondition,
				fmt.Sprintf("jamf-connector: create account %s: Jamf rejected it with 409 Conflict and no account with that name exists", name), createErr)
		}
		return nil, nil, nil, fmt.Errorf("jamf-connector: create account %s: fetch failed: %w", name, err)
	}

	resource, err := userAccountResource(fetched, nil)
	if err != nil {
		return nil, nil, nil, err
	}

	if alreadyExists {
		return &v2.CreateAccountResponse_AlreadyExistsResult{Resource: resource}, nil, annos, nil
	}

	plaintextData := []*v2.PlaintextData{
		{
			Name:  "password",
			Bytes: []byte(password),
		},
	}
	return &v2.CreateAccountResponse_SuccessResult{Resource: resource}, plaintextData, writeAnnos, nil
}

// Delete removes a Jamf console admin account. Not gated by
// create-account-resource-type — deprovisioning works for both account types
// regardless of which one is configured for creation.
func (o *userAccountResourceType) Delete(ctx context.Context, resourceID *v2.ResourceId, _ *v2.ResourceId) (annotations.Annotations, error) {
	ctx = jamf.WithFreshReads(ctx)

	id, err := parseResourceID(resourceID.Resource, "jamf-connector: delete userAccount: invalid resource id")
	if err != nil {
		return nil, err
	}

	tokenDetails, annos, err := o.client.GetTokenDetails(ctx)
	if err != nil {
		return nil, fmt.Errorf("jamf-connector: delete userAccount %d: read token details: %w", id, err)
	}
	if tokenDetails.Account.ID == strconv.Itoa(id) {
		return nil, status.Errorf(codes.FailedPrecondition,
			"jamf-connector: refusing to delete userAccount %d: it is the account the connector authenticates with", id)
	}

	writeAnnos, err := o.client.DeleteUserAccount(ctx, id)
	if err != nil {
		if jamf.IsNotFoundError(err) {
			return annos, nil
		}
		return nil, fmt.Errorf("jamf-connector: delete userAccount %d: %w", id, err)
	}
	return writeAnnos, nil
}

func userAccountBuilder(client *jamf.Client) *userAccountResourceType {
	return &userAccountResourceType{
		resourceType: resourceTypeUserAccount,
		client:       client,
	}
}
