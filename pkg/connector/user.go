package connector

import (
	"context"
	"fmt"

	"github.com/conductorone/baton-jamf/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type userBuilder struct {
	resourceType       *v2.ResourceType
	client             *client.Client
	syncManagedDevices bool
}

// Account-creation profile field names, shared between the "user" and
// "userAccount" creation schemas.
const (
	profileFieldFullName    = "full_name"
	profileFieldEmail       = "email"
	profileFieldAccessLevel = "access_level"
)

func (u *userBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return u.resourceType
}

// requireLogin returns AccountInfo.Login, or an error if it's empty. Shared
// between provisionableUserBuilder.CreateAccount and provisionableUserAccountBuilder.CreateAccount.
func requireLogin(accountInfo *v2.AccountInfo) (string, error) {
	name := accountInfo.GetLogin()
	if name == "" {
		return "", status.Errorf(codes.InvalidArgument, "baton-jamf: create account: login is required")
	}
	return name, nil
}

// userResource creates a new connector resource for a Jamf user.
func userResource(user *client.User, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	firstName, lastName := rs.SplitFullName(user.FullName)
	profile := map[string]interface{}{
		"first_name":         firstName,
		"last_name":          lastName,
		"login":              user.Email,
		"user_id":            fmt.Sprintf("user:%d", user.ID),
		"name":               user.Name,
		profileFieldFullName: user.FullName,
	}

	userTraitOptions := []rs.UserTraitOption{
		rs.WithEmail(user.Email, true),
	}

	// Jamf users may have no full name; fall back to the username, then the email.
	displayName := user.FullName
	if displayName == "" {
		displayName = user.Name
	}
	if displayName == "" {
		displayName = user.Email
	}

	ret, err := rs.NewUserResource(
		displayName,
		userResourceType,
		user.ID,
		userTraitOptions,
		rs.WithParentResourceID(parentResourceID),
		rs.WithResourceProfile(profile),
		rs.WithResourceStatus(v2.Status_RESOURCE_STATUS_ENABLED, ""),
	)
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func (u *userBuilder) List(ctx context.Context, parentId *v2.ResourceId, attrs rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	users, nextToken, annos, err := u.client.GetProUsers(ctx, attrs.PageToken.Token, client.UsersPageSize)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: list users: %w", err)
	}

	var rv []*v2.Resource
	for _, user := range users {
		resource, err := userResource(user.User(), parentId)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: build user resource: %w", err)
		}
		rv = append(rv, resource)
	}

	// The device Grants resolve each owner from this cache.
	if u.syncManagedDevices {
		if err := cacheUserIDs(ctx, attrs.Session, users); err != nil {
			return nil, nil, fmt.Errorf("baton-jamf: list users: %w", err)
		}
	}

	return rv, &rs.SyncOpResults{NextPageToken: nextToken, Annotations: annos}, nil
}

func (u *userBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

func (u *userBuilder) Grants(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

// userCreationSchema declares the C1 UI form fields for creating a Jamf
// directory user. The username comes from AccountInfo.Login, which C1 sets
// from the user's username or email, not from this profile map.
func userCreationSchema() *v2.ConnectorAccountCreationSchema {
	return &v2.ConnectorAccountCreationSchema{
		FieldMap: map[string]*v2.ConnectorAccountCreationSchema_Field{
			profileFieldFullName: {
				DisplayName: "Full Name",
				Required:    false,
				Description: "The user's full name.",
				Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
					StringField: &v2.ConnectorAccountCreationSchema_StringField{},
				},
				Placeholder: "Jane Doe",
				Order:       1,
			},
			profileFieldEmail: {
				DisplayName: "Email",
				Required:    false,
				Description: "The user's email address.",
				Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
					StringField: &v2.ConnectorAccountCreationSchema_StringField{},
				},
				Placeholder: "jane.doe@example.com",
				Order:       2,
			},
		},
	}
}

// provisionableUserBuilder adds account-creation capability on top of
// userBuilder. It is only constructed — and therefore only satisfies the
// SDK's AccountManagerLimited interface — when the connector is configured
// with create-account-resource-type=user (see Connector.userSyncer). Registering
// CreateAccount unconditionally on both "user" and "userAccount" would make
// the SDK see two account managers at once; when a CreateAccount request
// omits resource_type_id, the SDK then defaults to "user" regardless of
// config, and getCredentialDetails picks an arbitrary one of the two
// registered managers' credential options. Only ever registering the
// currently-active target as an account manager avoids both.
type provisionableUserBuilder struct {
	*userBuilder
}

// CreateAccountCapabilityDetails is required alongside CreateAccount and
// Delete for the SDK to detect AccountManagerV2. Jamf directory users have no
// login credential of their own (they're directory metadata, not console
// logins), so no password option applies.
func (p *provisionableUserBuilder) CreateAccountCapabilityDetails(_ context.Context) (*v2.CredentialDetailsAccountProvisioning, annotations.Annotations, error) {
	return &v2.CredentialDetailsAccountProvisioning{
		SupportedCredentialOptions: []v2.CapabilityDetailCredentialOption{
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_NO_PASSWORD,
		},
		PreferredCredentialOption: v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_NO_PASSWORD,
	}, nil, nil
}

// CreateAccount creates a new Jamf directory user.
func (p *provisionableUserBuilder) CreateAccount(
	ctx context.Context,
	accountInfo *v2.AccountInfo,
	_ *v2.LocalCredentialOptions,
) (connectorbuilder.CreateAccountResponse, []*v2.PlaintextData, annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	name, err := requireLogin(accountInfo)
	if err != nil {
		return nil, nil, nil, err
	}

	profileMap := accountInfo.GetProfile().AsMap()
	fullName, _ := profileMap[profileFieldFullName].(string)
	email, _ := profileMap[profileFieldEmail].(string)

	writeAnnos, createErr := p.client.CreateUser(ctx, name, fullName, email)
	alreadyExists := createErr != nil && client.IsAlreadyExistsError(createErr)
	if createErr != nil && !alreadyExists {
		return nil, nil, nil, fmt.Errorf("baton-jamf: create account %s: %w", name, createErr)
	}

	// Fetch the user, whether just created or already existing.
	fetched, annos, err := p.client.GetUserByName(ctx, name)
	if err != nil {
		if alreadyExists && client.IsNotFoundError(err) {
			// Jamf also answers 409 for creates it rejects, not only for a taken name.
			return nil, nil, nil, uhttp.WrapErrors(codes.FailedPrecondition,
				fmt.Sprintf("baton-jamf: create account %s: Jamf rejected it with 409 Conflict and no user with that name exists", name), createErr)
		}
		return nil, nil, nil, fmt.Errorf("baton-jamf: create account %s: fetch failed: %w", name, err)
	}

	resource, err := userResource(fetched, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("baton-jamf: create account %s: build user resource: %w", name, err)
	}

	if alreadyExists {
		return &v2.CreateAccountResponse_AlreadyExistsResult{Resource: resource}, nil, annos, nil
	}
	return &v2.CreateAccountResponse_SuccessResult{Resource: resource}, nil, writeAnnos, nil
}

// Delete removes a Jamf directory user. Not gated by create-account-resource-type —
// deprovisioning works for both account types regardless of which one is
// configured for creation.
func (u *userBuilder) Delete(ctx context.Context, resourceID *v2.ResourceId, _ *v2.ResourceId) (annotations.Annotations, error) {
	ctx = client.WithFreshReads(ctx)

	id, err := parseResourceID(resourceID.Resource, "baton-jamf: delete user: invalid resource id")
	if err != nil {
		return nil, err
	}

	annos, err := u.client.DeleteUser(ctx, id)
	if err != nil {
		if client.IsNotFoundError(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("baton-jamf: delete user %d: %w", id, err)
	}
	return annos, nil
}

func newUserBuilder(jamfClient *client.Client, syncManagedDevices bool) *userBuilder {
	return &userBuilder{
		resourceType:       userResourceType,
		client:             jamfClient,
		syncManagedDevices: syncManagedDevices,
	}
}
