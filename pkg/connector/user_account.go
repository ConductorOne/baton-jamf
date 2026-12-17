package connector

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/crypto"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type userAccountBuilder struct {
	resourceType    *v2.ResourceType
	client          *client.Client
	syncRoles       bool
	syncPrivileges  bool
	splitPrivileges bool
}

var _ connectorbuilder.TypeScopedGrantsSyncer = (*userAccountBuilder)(nil)

// accountRolesPageSize keeps a page of accounts holding every privilege (10 × ~528 grants of ~270 bytes,
// about 1.5 MB) well under gRPC's 4 MiB response limit.
const accountRolesPageSize = 10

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

	// accessLevelGroupAccess accounts get their rights from their groups, not their own privilege_set;
	// getRolePrincipal rejects role and privilege provisioning for them.
	accessLevelGroupAccess = "Group Access"
	accessLevelFullAccess  = "Full Access"
)

// knownAccessLevels leaves out Site Access: without a site, which the schema does not collect, Jamf stores Full Access.
var knownAccessLevels = []string{accessLevelFullAccess, accessLevelGroupAccess}

func (ua *userAccountBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return ua.resourceType
}

// userAccountResource creates a new connector resource for a Jamf user account.
func userAccountResource(account *client.UserAccount, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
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
		userAccountResourceType,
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

func (ua *userAccountBuilder) List(ctx context.Context, parentId *v2.ResourceId, attrs rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	accounts, nextToken, annos, err := ua.client.GetProAccounts(ctx, "", attrs.PageToken.Token, client.AccountsPageSize)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list accounts: %w", err)
	}

	var rv []*v2.Resource
	for _, account := range accounts {
		resource, err := userAccountResource(account.UserAccount(), parentId)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build user account resource: %w", err)
		}
		rv = append(rv, resource)
	}

	return rv, &rs.SyncOpResults{NextPageToken: nextToken, Annotations: annos}, nil
}

func (ua *userAccountBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

// Grants is unused: GrantsForResourceType emits the accounts' role and privilege grants.
func (ua *userAccountBuilder) Grants(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

// GrantsForResourceType emits each account's privilege set and individual privileges from its detail; groups' come
// from the group Grants.
func (ua *userAccountBuilder) GrantsForResourceType(ctx context.Context, _ string, attrs rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	if !ua.syncRoles && !ua.syncPrivileges {
		return nil, nil, nil
	}

	// The accounts and detail reads below supply the annotations.
	var catalog map[string]struct{}
	if ua.syncPrivileges {
		var err error
		catalog, _, err = privilegeCatalogSet(ctx, attrs.Session, ua.client)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: list account grants: %w", err)
		}
	}
	accounts, nextPage, annos, err := ua.client.GetProAccounts(ctx, "", attrs.PageToken.Token, accountRolesPageSize)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list account grants: %w", err)
	}

	var grants []*v2.Grant
	for _, account := range accounts {
		// The accounts list has no privileges; only the account detail does.
		detail, detailAnnos, err := ua.client.GetUserAccountDetails(ctx, account.ID)
		if client.IsNotFoundError(err) {
			ctxzap.Extract(ctx).Debug("baton-jamf: account deleted since it was listed; skipping its privileges",
				zap.Int("account_id", account.ID))
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: read account %d detail: %w", account.ID, err)
		}
		annos = detailAnnos
		accountID := &v2.ResourceId{ResourceType: userAccountResourceType.Id, Resource: strconv.Itoa(account.ID)}
		if held := heldPrivilegeSet(detail.PrivilegeSet, &detail.Privileges, ua.splitPrivileges); ua.syncRoles && held != "" {
			grants = append(grants, roleGrant(held, accountID))
		}
		if ua.syncPrivileges {
			grants = append(grants, principalPrivilegeGrants(accountID, detail.PrivilegeSet, &detail.Privileges, catalog, ua.splitPrivileges)...)
		}
	}
	return grants, &rs.SyncOpResults{NextPageToken: nextPage, Annotations: annos}, nil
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

// provisionableUserAccountBuilder adds account-creation capability on top of
// userAccountBuilder. It is only constructed — and therefore only
// satisfies the SDK's AccountManagerLimited interface — when the connector is
// configured with create-account-resource-type=userAccount (see
// Connector.userAccountSyncer). See provisionableUserBuilder for why this matters:
// registering CreateAccount unconditionally on both resource types would make
// the SDK see two account managers and default ambiguous CreateAccount calls
// to "user" regardless of config.
type provisionableUserAccountBuilder struct {
	*userAccountBuilder
}

// CreateAccountCapabilityDetails is required alongside CreateAccount and
// Delete for the SDK to detect AccountManagerV2. Jamf console admin accounts
// require a password, so CreateAccount generates one and the SDK encrypts it for C1.
func (p *provisionableUserAccountBuilder) CreateAccountCapabilityDetails(_ context.Context) (*v2.CredentialDetailsAccountProvisioning, annotations.Annotations, error) {
	return &v2.CredentialDetailsAccountProvisioning{
		SupportedCredentialOptions: []v2.CapabilityDetailCredentialOption{
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_RANDOM_PASSWORD,
		},
		PreferredCredentialOption: v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_RANDOM_PASSWORD,
	}, nil, nil
}

// CreateAccount creates a new Jamf Pro console admin account.
func (p *provisionableUserAccountBuilder) CreateAccount(
	ctx context.Context,
	accountInfo *v2.AccountInfo,
	credentialOptions *v2.LocalCredentialOptions,
) (connectorbuilder.CreateAccountResponse, []*v2.PlaintextData, annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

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
		return nil, nil, nil, status.Errorf(codes.InvalidArgument, "baton-jamf: access_level must be one of %v, got %q", knownAccessLevels, accessLevel)
	}

	password, err := crypto.GeneratePassword(ctx, credentialOptions)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("baton-jamf: failed to generate random password: %w", err)
	}

	writeAnnos, createErr := p.client.CreateUserAccount(ctx, client.UserAccountCreateBody{
		Name:        name,
		Password:    password,
		FullName:    fullName,
		Email:       email,
		Enabled:     enabledValue,
		AccessLevel: accessLevel,
	})
	alreadyExists := createErr != nil && client.IsAlreadyExistsError(createErr)
	if createErr != nil && !alreadyExists {
		return nil, nil, nil, fmt.Errorf("baton-jamf: create account %s: %w", name, createErr)
	}

	// Fetch the account, whether just created or already existing.
	fetched, annos, err := p.client.GetUserAccountByName(ctx, name)
	if err != nil {
		if alreadyExists && client.IsNotFoundError(err) {
			// Jamf also answers 409 for creates it rejects, not only for a taken name.
			return nil, nil, nil, uhttp.WrapErrors(codes.FailedPrecondition,
				fmt.Sprintf("baton-jamf: create account %s: Jamf rejected it with 409 Conflict and no account with that name exists", name), createErr)
		}
		return nil, nil, nil, fmt.Errorf("baton-jamf: create account %s: fetch failed: %w", name, err)
	}

	resource, err := userAccountResource(fetched, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("baton-jamf: create account %s: build user account resource: %w", name, err)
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
func (ua *userAccountBuilder) Delete(ctx context.Context, resourceID *v2.ResourceId, _ *v2.ResourceId) (annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	id, err := parseResourceID(resourceID.Resource, "baton-jamf: delete userAccount: invalid resource id")
	if err != nil {
		return nil, err
	}

	tokenDetails, annos, err := ua.client.GetTokenDetails(ctx)
	if err != nil {
		return nil, fmt.Errorf("baton-jamf: delete userAccount %d: read token details: %w", id, err)
	}
	if tokenDetails.Account.ID == strconv.Itoa(id) {
		return nil, status.Errorf(codes.FailedPrecondition,
			"baton-jamf: refusing to delete userAccount %d: it is the account the connector authenticates with", id)
	}

	writeAnnos, err := ua.client.DeleteUserAccount(ctx, id)
	if err != nil {
		if client.IsNotFoundError(err) {
			return annos, nil
		}
		return nil, fmt.Errorf("baton-jamf: delete userAccount %d: %w", id, err)
	}
	return writeAnnos, nil
}

func newUserAccountBuilder(jamfClient *client.Client, syncRoles, syncPrivileges, splitPrivileges bool) *userAccountBuilder {
	return &userAccountBuilder{
		resourceType:    userAccountResourceType,
		client:          jamfClient,
		syncRoles:       syncRoles,
		syncPrivileges:  syncPrivileges,
		splitPrivileges: splitPrivileges,
	}
}
