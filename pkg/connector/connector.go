package connector

import (
	"context"
	"fmt"
	"reflect"

	"github.com/conductorone/baton-jamf/pkg/client"
	cfg "github.com/conductorone/baton-jamf/pkg/config"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Connector struct {
	client *client.Client

	// accountProvisioningTarget is the resource type ID ("user" or
	// "userAccount") that CreateAccount is allowed to create for this
	// connector instance. C1 only supports one creatable account type per
	// connector instance; Delete is not gated by this and works for both
	// types regardless of the configured target.
	accountProvisioningTarget string

	splitPrivileges bool

	// Whether the sync includes each type: the grants that point at it, and the reads they need, depend on that.
	// syncPrivileges covers the privilege grants: the privilege type with splitPrivileges, otherwise role.
	syncUsers          bool
	syncUserGroups     bool
	syncRoles          bool
	syncPrivileges     bool
	syncSites          bool
	syncUserAccounts   bool
	syncManagedDevices bool
}

// userProvisioningActive treats an empty accountProvisioningTarget as "user"
// (the documented default), so the zero-value *Connector{} used for capabilities
// generation (main.go, bypassing New()) resolves the same default New()
// would apply from an empty config value.
func (c *Connector) userProvisioningActive() bool {
	return c.accountProvisioningTarget == "" || c.accountProvisioningTarget == userResourceType.Id
}

func (c *Connector) userAccountProvisioningActive() bool {
	return c.accountProvisioningTarget == userAccountResourceType.Id
}

func New(ctx context.Context, cc *cfg.Jamf, opts *cli.ConnectorOpts) (connectorbuilder.ConnectorBuilderV2, []connectorbuilder.Opt, error) {
	httpClient, err := uhttp.NewClient(ctx, uhttp.WithLogger(true, ctxzap.Extract(ctx)))
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: failed to create uhttp client: %w", err)
	}

	wrapper, err := uhttp.NewBaseHttpClientWithContext(ctx, httpClient)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: failed to create HTTP client: %w", err)
	}

	var tokenSource *client.TokenSource
	switch opts.SelectedAuthMethod {
	case cfg.APIClientGroup:
		tokenSource, err = client.NewAPIClientTokenSource(wrapper, cc.InstanceUrl, cc.JamfClientId, cc.JamfClientSecret)
	default:
		tokenSource, err = client.NewBasicTokenSource(wrapper, cc.InstanceUrl, cc.Username, cc.Password)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: failed to create token source: %w", err)
	}

	jamfClient, err := client.NewClient(wrapper, cc.InstanceUrl, tokenSource)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-jamf: failed to create client: %w", err)
	}
	accountProvisioningTarget := cc.CreateAccountResourceType
	if accountProvisioningTarget == "" {
		accountProvisioningTarget = userResourceType.Id
	}
	syncPrivileges := opts.WillSyncResourceType(roleResourceType.Id)
	if cc.JamfSplitPrivileges {
		syncPrivileges = opts.WillSyncResourceType(privilegeResourceType.Id)
	}

	return &Connector{
		client:                    jamfClient,
		accountProvisioningTarget: accountProvisioningTarget,
		splitPrivileges:           cc.JamfSplitPrivileges,
		syncUsers:                 opts.WillSyncResourceType(userResourceType.Id),
		syncUserGroups:            opts.WillSyncResourceType(userGroupResourceType.Id),
		syncRoles:                 opts.WillSyncResourceType(roleResourceType.Id),
		syncPrivileges:            syncPrivileges,
		syncSites:                 opts.WillSyncResourceType(siteResourceType.Id),
		syncUserAccounts:          opts.WillSyncResourceType(userAccountResourceType.Id),
		syncManagedDevices:        opts.WillSyncResourceType(managedDeviceResourceType.Id),
	}, nil, nil
}

func (c *Connector) Metadata(ctx context.Context) (*v2.ConnectorMetadata, error) {
	return &v2.ConnectorMetadata{
		DisplayName: "Jamf",
		Description: "Connector syncing groups, users, user accounts, user groups, sites, roles, privileges, and managed devices from Jamf Pro to Baton, " +
			"with Grant/Revoke for groups, user groups, roles, privileges, sites and managed devices, and account provisioning (create/delete) for users and user accounts",
		AccountCreationSchema: c.accountCreationSchema(),
	}, nil
}

func (c *Connector) Validate(ctx context.Context) (annotations.Annotations, error) {
	// With the field on, a sync of role without privilege would drop every individual privilege.
	if c.splitPrivileges && c.syncRoles && !c.syncPrivileges {
		return nil, status.Error(codes.InvalidArgument,
			"baton-jamf: \"Split privilege sets and privileges\" is on but the Privilege resource type isn't selected, "+
				"so this sync would remove every individual privilege; "+
				"select Privilege in the connector's sync configuration, or turn \"Split privilege sets and privileges\" off")
	}

	tokenDetails, annos, err := c.client.GetTokenDetails(ctx)
	if err != nil {
		return nil, fmt.Errorf("baton-jamf: error fetching token details: %w", err)
	}

	if reflect.ValueOf(tokenDetails).IsZero() {
		return nil, fmt.Errorf("baton-jamf: missing token details")
	}
	return annos, nil
}

func (c *Connector) ResourceSyncers(ctx context.Context) []connectorbuilder.ResourceSyncerV2 {
	return []connectorbuilder.ResourceSyncerV2{
		c.userSyncer(),
		newGroupBuilder(c.client, c.syncRoles, c.syncPrivileges, c.syncSites, c.splitPrivileges),
		c.userAccountSyncer(),
		newUserGroupBuilder(c.client),
		newSiteBuilder(c.client, c.syncUsers, c.syncUserGroups, c.syncUserAccounts),
		newRoleBuilder(c.client, c.splitPrivileges),
		newPrivilegeBuilder(c.client, c.splitPrivileges),
		newManagedDeviceBuilder(c.client, c.syncUsers),
	}
}

// accountCreationSchema declares the C1 UI form fields for whichever account
// type is currently configured for creation (see accountProvisioningTarget).
func (c *Connector) accountCreationSchema() *v2.ConnectorAccountCreationSchema {
	if c.userAccountProvisioningActive() {
		return userAccountCreationSchema()
	}
	return userCreationSchema()
}

// userSyncer returns the "user" resource syncer, wrapped with account-creation
// capability only when create-account-resource-type targets "user". See
// provisionableUserBuilder for why only ever registering one target as an
// AccountManagerV2 matters.
func (c *Connector) userSyncer() connectorbuilder.ResourceSyncerV2 {
	base := newUserBuilder(c.client, c.syncManagedDevices)
	if c.userProvisioningActive() {
		return &provisionableUserBuilder{base}
	}
	return base
}

// userAccountSyncer returns the "userAccount" resource syncer, wrapped with
// account-creation capability only when create-account-resource-type targets
// "userAccount". See provisionableUserBuilder for why only ever registering one
// target as an AccountManagerV2 matters.
func (c *Connector) userAccountSyncer() connectorbuilder.ResourceSyncerV2 {
	base := newUserAccountBuilder(c.client, c.syncRoles, c.syncPrivileges, c.splitPrivileges)
	if c.userAccountProvisioningActive() {
		return &provisionableUserAccountBuilder{base}
	}
	return base
}
