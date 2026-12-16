package config

import (
	"github.com/conductorone/baton-sdk/pkg/field"
)

const (
	UsernamePasswordGroup = "username-password"
	APIClientGroup        = "api-client"
)

var (
	UsernameField = field.StringField(
		"username",
		field.WithDisplayName("Username"),
		field.WithDescription("Username for your Jamf Pro instance"),
		field.WithRequired(true),
	)
	PasswordField = field.StringField(
		"password",
		field.WithDisplayName("Password"),
		field.WithDescription("Password for your Jamf Pro instance"),
		field.WithIsSecret(true),
		field.WithRequired(true),
	)
	InstanceUrlField = field.StringField(
		"instance-url",
		field.WithDisplayName("Instance URL"),
		field.WithDescription("Base URL of your Jamf Pro instance, including https:// (for example https://yourcompany.jamfcloud.com)"),
		field.WithRequired(true),
	)

	// The SDK already owns client-id and client-secret for ConductorOne credentials.
	ClientIDField = field.StringField(
		"jamf-client-id",
		field.WithDisplayName("API Client ID"),
		field.WithDescription("Client ID of a Jamf Pro API client"),
		field.WithRequired(true),
	)
	ClientSecretField = field.StringField(
		"jamf-client-secret",
		field.WithDisplayName("API Client Secret"),
		field.WithDescription("Client secret of a Jamf Pro API client"),
		field.WithIsSecret(true),
		field.WithRequired(true),
	)

	// CreateAccountResourceTypeField picks which of the two Jamf account types
	// C1 is allowed to create/delete accounts for. Jamf has two distinct
	// account types (directory "user" resources and Jamf Pro console admin
	// "userAccount" resources) and the platform only supports configuring one
	// creatable type per connector instance. Both types still sync for
	// visibility regardless of this setting, and deletion isn't limited by
	// it — only creation is gated.
	CreateAccountResourceTypeField = field.SelectField(
		"create-account-resource-type",
		[]string{"user", "userAccount"},
		field.WithDisplayName("Account Provisioning Target"),
		field.WithDescription(
			"Which Jamf account type C1 should create when provisioning accounts. "+
				"'user' (default) creates directory users; 'userAccount' creates Jamf Pro console admin accounts. "+
				"Only one type can be created at a time per connector instance.",
		),
		field.WithDefaultValue("user"),
	).ExportAs(field.ExportTargetGUI)

	SplitPrivilegesField = field.BoolField(
		"jamf-split-privileges",
		field.WithDisplayName("Split privilege sets and privileges"),
		field.WithDescription(
			"Changes the resource model: individual privileges move from Role to their own Privilege resource type, "+
				"and C1 replaces their entitlements and grants after you confirm the sync's data drop. "+
				"Select the Privilege resource type before turning this on, otherwise syncs that include Role fail.",
		),
		field.WithSuggestedValue(true),
	)

	// ConfigurationFields defines the external configuration required for the
	// connector to run.
	ConfigurationFields = []field.SchemaField{
		UsernameField,
		PasswordField,
		InstanceUrlField,
		CreateAccountResourceTypeField,
		SplitPrivilegesField,
		ClientIDField,
		ClientSecretField,
	}

	// FieldRelationships defines relationships between the fields listed in
	// ConfigurationFields that can be automatically validated.
	FieldRelationships = []field.SchemaFieldRelationship{}
)

//go:generate go run ./gen
var Config = field.NewConfiguration(
	ConfigurationFields,
	field.WithConstraints(FieldRelationships...),
	field.WithConnectorDisplayName("Jamf"),
	field.WithHelpUrl("/docs/baton/jamf"),
	field.WithIconUrl("/static/app-icons/jamf.svg"),
	field.WithFieldGroups([]field.SchemaFieldGroup{
		{
			Name:        UsernamePasswordGroup,
			DisplayName: "Username and password",
			HelpText:    "Authenticate as a local Jamf Pro account.",
			Fields:      []field.SchemaField{UsernameField, PasswordField, InstanceUrlField, CreateAccountResourceTypeField, SplitPrivilegesField},
			Default:     true,
		},
		{
			Name:        APIClientGroup,
			DisplayName: "API client",
			HelpText:    "Authenticate with a Jamf Pro API client and the API roles assigned to it.",
			Fields:      []field.SchemaField{ClientIDField, ClientSecretField, InstanceUrlField, CreateAccountResourceTypeField, SplitPrivilegesField},
		},
	}),
)
