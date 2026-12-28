# baton-jamf

`baton-jamf` is a connector for Jamf built using the [Baton SDK](https://github.com/conductorone/baton-sdk). It communicates with the Jamf API to sync data about users, user accounts, groups, user groups, roles, privileges, sites, and managed devices, and can provision Jamf accounts (create/delete) and grant/revoke access to groups, user groups, roles, privileges, sites, and managed devices.

Check out [Baton](https://github.com/conductorone/baton-sdk) to learn more the project in general.

## Capabilities

| Capability | Status |
|------------|--------|
| Sync | Yes |
| Account Creation (Users, User Accounts) | Yes — one type per connector instance, see `create-account-resource-type` below |
| Account Deletion (Users, User Accounts) | Yes — except the user account the connector authenticates with |
| Provisioning (Grant/Revoke) | Yes — Groups (`userAccount` principal only, Group Access accounts only), User Groups (static groups only), Sites (`user` principal only), Managed Devices (`assigned`, `user` principal only, opt-in — see Data Model below), Roles (the built-in privilege sets, plus individual privileges unless `--jamf-split-privileges` is on) and Privileges (individual privileges, only with `--jamf-split-privileges` on), `userAccount`/`group` principal, see below. |

Account creation/deletion and Grant/Revoke all require `-p`/`$BATON_PROVISIONING` to be set; without it the connector only syncs.

Requires Jamf Pro 11.26.0 or later (`GET /api/v1/users` was added in 11.26.0). Managed Devices, which are opt-in, use the Jamf Pro API v4 computers-inventory endpoints, added in 11.30.0, and the v2 mobile-devices endpoints.

## Authentication

Pick one method with `--auth-method`:

- `username-password` (default): a local Jamf Pro account, set with `--username` and `--password`. The connector exchanges them for a short-lived bearer token and requests a new one shortly before it expires.
- `api-client`: a Jamf Pro API client, set with `--jamf-client-id` and `--jamf-client-secret`. Assign the client API roles that carry the privileges below. An API client can't hold the Administrator privilege set, even with every privilege, so it can't grant the `Administrator`, `Auditor` or `Enrollment Only` roles or add members to admin groups that use them; use `username-password` with an Administrator account for those.

Each method's flags are required only when that method is selected.

## Required Jamf privileges

The Administrator privilege set covers everything. For least privilege, grant:

| Task | Privilege |
|---|---|
| Startup, config validation, token refresh | None — any enabled local Jamf Pro account or API client (every `Custom` set also keeps `Read License Information`) |
| Sync users | `Read User` |
| Sync user accounts and groups | `Read Accounts` |
| Sync user groups | `Read Static User Groups`, `Read Smart User Groups` (Smart is only needed when smart groups exist — it's checked per group) |
| Sync sites | `Read Sites`, `Read Accounts` |
| Sync roles | `Read Accounts`, plus `Read API Roles` unless `--jamf-split-privileges` is on |
| Sync privileges (only with `--jamf-split-privileges` on) | `Read API Roles`, `Read Accounts` |
| Sync managed devices (opt-in) | `Read Computers`, `Read Mobile Devices` |
| Create/delete users | `Create User` and `Read User` (the connector reads the user back after creating); `Delete User` |
| Create/delete user accounts | `Create Accounts` and `Read Accounts`; `Delete Accounts` |
| Group Grant/Revoke (`userAccount` principal) | `Read Accounts`, `Update Accounts`, `Read Account Groups` |
| Role and privilege Grant/Revoke (`userAccount`/`group` principal) | `Read Accounts`, `Update Accounts` (`Read API Roles` is not needed for writes) |
| User Group Grant/Revoke (static group) | `Read Static User Groups`, `Update Static User Groups` |
| Site Grant/Revoke (`user` principal) | `Read User`, `Update User` |
| Managed Device Grant/Revoke | Computers: `Read Computers`, `Update Computers`, `Read User`. Mobile devices: `Read Mobile Devices`, `Update Mobile Devices`, `Read User`, plus `Assign Users to Mobile Devices` to Grant (clearing the assignee on Revoke doesn't need it) |

`Read Accounts`/`Create Accounts`/`Update Accounts`/`Delete Accounts` cover both admin user accounts and admin groups; reading a group's members for Group Grant/Revoke needs `Read Account Groups`. Every write path reads the object first, so each `Update` privilege above needs its `Read` counterpart too.

Without the Administrator privilege set, Jamf only lets an account or API client hand out privileges it holds itself:

- Granting or revoking an `Administrator`, `Auditor` or `Enrollment Only` role, and adding or removing a member of a group that has one of them, need the Administrator privilege set, which an API client can't hold.
- Changing a `Custom` account or group, including adding or removing a group member, needs every privilege it holds, including `Read License Information`, which every `Custom` set keeps.
- Deleting an account needs neither.

A missing privilege fails the sync or the operation with a permission error.

A self-hosted connector running as a service doesn't see which resource types
are selected in C1, so syncing user accounts or groups also reads their roles and
privileges, which needs `Read API Roles`. To skip those reads, set
`--sync-resource-types` (`$BATON_SYNC_RESOURCE_TYPES`) to the resource types
selected in C1.

Group Grant/Revoke adds or removes a `userAccount` from an admin account
group's member list. Only Group Access accounts can usefully be granted
membership — a Full or Site Access account's rights come from its own
`privilege_set`, not its groups, so Grant rejects adding one (membership grants
it nothing). For accounts C1 creates, set the `access_level` profile field to
`Group Access` (see account creation below). Do not use Grant/Revoke on
directory (LDAP) groups: their membership is managed by the directory and the
connector does not detect them.

Smart User Groups cannot be granted/revoked: Grant fails with
`cannot grant membership on smart user group <id> — membership is computed from
criteria, not assignable` and Revoke with `cannot revoke membership on smart
user group <id>`. Site Grant/Revoke is only provisionable for the `user` principal;
`userGroup`/`userAccount`/`group` site membership remains sync-only (single-
valued/exclusive, not a true membership list). Managed Device `assigned` is
single-valued — granting it to a new user displaces whichever user was
previously assigned. Every device has the `assigned` entitlement, so Grant
also assigns a previously-unassigned device to a user. Computers use the Jamf
Pro v4 computers-inventory API.
Granting a computer overwrites the assignee's username, name, email,
position and phone with the new user's values (Jamf never fills these in on
its own for computers); Revoke clears all five. Mobile devices only ever
have their username set directly — Jamf derives the assignee's name, email
and phone from the directory automatically, and Revoke clears all of them
together by clearing the username.

Role and privilege Grant/Revoke set or clear a `userAccount` or `group`'s
access. A principal shows its built-in set and, with `--jamf-split-privileges`
on, `Custom` when it holds individual privileges besides
`Read License Information`. Granting a built-in set displaces whichever role
the principal previously held. Revoking a built-in set moves the principal to
`Custom` with only the `Read License Information` privilege, which can't be
revoked itself. Revoking an individual privilege removes only that privilege.
Individual privileges can only be granted while the principal's
`privilege_set` is already `Custom`: Revoke the current role first (which moves
it to Custom), then Grant the individual privileges — granting a built-in set
again later leaves Custom and discards those individual privileges. With
`--jamf-split-privileges` on, revoking `Custom` works the same way, and
granting `Custom` to a principal that doesn't hold it fails with
`"Custom" can't be granted directly; revoke the principal's current role, then
grant the individual privileges`. A principal
with a built-in set already holds each of its privileges: granting one succeeds
without a change, and revoking one fails with `its privilege set includes it;
change the privilege set instead`. Changing the role or privileges of a Group
Access account fails with `has Group Access, so its rights come from its
groups; change them on the group instead.` Changing a Full or Site Access
account's role or privileges removes it from any admin group it belonged to. A write rejected for the connector's own Jamf
account is reported as a permission error.

`--jamf-split-privileges` (`$BATON_JAMF_SPLIT_PRIVILEGES`, "Split privilege
sets and privileges" in C1) changes the resource model. Turning it on moves
every individual privilege from the `role` resource type to its own `privilege`
resource type: C1 deletes their `role` entitlements and grants and creates new
`privilege` ones, and the entitlements' settings and grant history don't carry
over. Turning it off moves them back to `role`; don't count on their earlier
settings or grant history coming back. C1 holds the first sync after turning
it on, or after turning it off while `privilege` is still selected, behind a
"drop detected" banner and applies it only after someone clicks **Confirm
changes** there.

It's off by default. On a new connector, turn it on before the first sync,
when there's nothing to replace yet. To turn it on, select the `privilege`
resource type in the connector's sync configuration, then turn the field on.
Selecting
`privilege` while the field is off changes nothing. If the field is on while
`role` is synced and `privilege` isn't, the sync fails in Validate with
`InvalidArgument`:
`"Split privilege sets and privileges" is on but the Privilege resource type isn't selected`.
A self-hosted connector running as a service doesn't show this error: select
`privilege` before turning the field on, or the sync removes every individual
privilege and who holds it, and nothing replaces them. A run not connected to C1
that sets `--sync-resource-types` must include `privilege` when it includes
`role`.

## Sync cost

Requests per full sync:

| Resource type | Requests |
|---|---|
| `user` | max(1, ⌈users / 1000⌉) |
| `userAccount` | max(1, ⌈accounts / 100⌉), plus max(1, ⌈accounts / 10⌉) and one read per account when `role` is synced, or `privilege` with `--jamf-split-privileges` on; a self-hosted service makes these reads unless `--sync-resource-types` leaves out `role` and `privilege` |
| `group` | 1, plus one read per group |
| `userGroup` | 1, plus one read per user group |
| `site` | 1, plus per site ⌈users / 1000⌉ + 1, ⌈user groups / 1000⌉ + 1 and max(1, ⌈accounts / 100⌉), each only when `user`, `userGroup` or `userAccount` is synced |
| `privilege` | 1 when `--jamf-split-privileges` is on, otherwise none |
| `role` | 1 when `--jamf-split-privileges` is off, otherwise none |
| `managedDevice` | max(1, ⌈computers / 100⌉) + max(1, ⌈mobile devices / 100⌉) for the device list, plus max(1, ⌈computers / 1000⌉) + max(1, ⌈mobile devices / 1000⌉) for the grants |

Validation adds one request, plus one token request per new process (each Lambda container) and each time the token expires. Most SDK calls make one request; the largest is a `userAccount` grants page, which reads each account's details (up to 11). A group or user group detail comes back whole, so that read grows with the size of the group. For example, 50,000 users, 1,000 accounts, 50 groups, 200 user groups, 20 sites holding the users and 20,000 devices come to roughly 1,800 requests; sync time is about that count times the instance's API response time.

## Account creation

`--create-account-resource-type` (`$BATON_CREATE_ACCOUNT_RESOURCE_TYPE`) picks
the account type C1 creates: `user` (default, directory users) or
`userAccount` (Jamf Pro console admins). New accounts are enabled. A
`userAccount` gets a random password; a `user` has no password.

The login is required (C1 sets it automatically), and so is `access_level` for a `userAccount`. All other profile fields are optional:

| Field | Account type | Values | If empty |
| :--- | :--- | :--- | :--- |
| `full_name` | Both | Any text | Not set |
| `email` | Both | An email address | Not set |
| `access_level` | `userAccount` | `"Full Access"` or `"Group Access"` | Required |

- `access_level` decides which grants work once the account exists: `Group Access`
  for an account that gets access from Jamf admin groups (grant the Group
  entitlement), `Full Access` for an account that gets roles or privileges (grant
  the Role or Privilege entitlement).
- C1 mappings are CEL expressions. To choose `access_level` from what was requested,
  map it to
  `requested_entitlement.app_resource_type == "group" ? "Group Access" : "Full Access"`
  (`app_resource_type` is the requested resource type's name in lowercase). A fixed
  value keeps its quotes, for example `"Group Access"`.
- `access_level` is case-sensitive, and a missing or unknown value fails the request
  before it reaches Jamf.

The privileges these need are in [Required Jamf privileges](#required-jamf-privileges).
If Jamf rejects a request, the error carries Jamf's reason.

# Getting Started

## Prerequisites

1. Jamf Pro instance

## brew

```
brew install conductorone/baton/baton conductorone/baton/baton-jamf
baton-jamf
baton resources
```

## docker

```
docker run --rm -v $(pwd):/out -e BATON_USERNAME=jamfUsername -e BATON_PASSWORD=jamfPassword -e BATON_INSTANCE_URL=https://jamfProServerUrl.example.com public.ecr.aws/conductorone/baton-jamf:latest -f "/out/sync.c1z"
```

## source

```
git clone --depth 1 https://github.com/ConductorOne/baton-sdk && (cd baton-sdk && go install ./cmd/baton)
go install github.com/conductorone/baton-jamf/cmd/baton-jamf@main

BATON_USERNAME=jamfUsername BATON_PASSWORD=jamfPassword BATON_INSTANCE_URL=https://jamfProServerUrl.example.com baton-jamf
baton resources
```

# Data Model

`baton-jamf` pulls down information about the following Jamf resources:
- Users
- Groups
- User Accounts
- User Groups
- Roles (the built-in privilege sets, plus individual privileges with `--jamf-split-privileges` off, or `Custom` with it on)
- Privileges (only with `--jamf-split-privileges` on)
- Sites
- Managed Devices — opt-in in C1, for cloud-hosted and self-hosted connectors
  alike. A run not connected to C1 syncs it unless `--sync-resource-types`/`$BATON_SYNC_RESOURCE_TYPES` leaves
  it out (e.g. `user,userAccount,group,userGroup,role,privilege,site`).
  Provisioning for devices is only available when `managedDevice` is
  included in the sync.

Account creation/deletion and Grant/Revoke (see Capabilities above) all
require `-p`/`$BATON_PROVISIONING`.

# Contributing, Support, and Issues

We started Baton because we were tired of taking screenshots and manually building spreadsheets. We welcome contributions, and ideas, no matter how small -- our goal is to make identity and permissions sprawl less painful for everyone. If you have questions, problems, or ideas: Please open a Github Issue!

See [CONTRIBUTING.md](https://github.com/ConductorOne/baton/blob/main/CONTRIBUTING.md) for more details.

# `baton-jamf` Command Line Usage

```
baton-jamf

Usage:
  baton-jamf [flags]
  baton-jamf [command]

Available Commands:
  capabilities       Get connector capabilities
  check-update       Check whether a newer stable connector release is available
  completion         Generate the autocompletion script for the specified shell
  config             Get the connector config schema
  health-check       Check the health of a running connector
  help               Help about any command

Flags:
      --auth-method string                  ($BATON_AUTH_METHOD)
      --client-id string                    The client ID used to authenticate with ConductorOne ($BATON_CLIENT_ID)
      --client-secret string                The client secret used to authenticate with ConductorOne ($BATON_CLIENT_SECRET)
      --create-account-resource-type string Which Jamf account type C1 should create when provisioning accounts. 'user' (default) creates directory users; 'userAccount' creates Jamf Pro console admin accounts. Only one type can be created at a time per connector instance. ($BATON_CREATE_ACCOUNT_RESOURCE_TYPE) (default "user")
  -f, --file string                         The path to the c1z file to sync with ($BATON_FILE) (default "sync.c1z")
  -h, --help                                help for baton-jamf
      --instance-url string                 required: Base URL of your Jamf Pro instance, including https:// (for example https://yourcompany.jamfcloud.com) ($BATON_INSTANCE_URL)
      --jamf-client-id string               required: Client ID of a Jamf Pro API client ($BATON_JAMF_CLIENT_ID)
      --jamf-client-secret string           required: Client secret of a Jamf Pro API client ($BATON_JAMF_CLIENT_SECRET)
      --jamf-split-privileges               Changes the resource model: individual privileges move from Role to their own Privilege resource type, and C1 replaces their entitlements and grants. Select the Privilege resource type before turning this on. ($BATON_JAMF_SPLIT_PRIVILEGES)
      --log-format string                   The output format for logs: json, console ($BATON_LOG_FORMAT) (default "json")
      --log-level string                    The log level: debug, info, warn, error ($BATON_LOG_LEVEL) (default "info")
      --password string                     required: Password for your Jamf Pro instance ($BATON_PASSWORD)
  -p, --provisioning                        This must be set in order for provisioning actions to be enabled ($BATON_PROVISIONING)
      --skip-entitlements-and-grants         This must be set to skip syncing of entitlements and grants ($BATON_SKIP_ENTITLEMENTS_AND_GRANTS)
      --skip-full-sync                      This must be set to skip a full sync ($BATON_SKIP_FULL_SYNC)
      --sync-resource-types strings         The resource type IDs to sync ($BATON_SYNC_RESOURCE_TYPES)
      --sync-resources strings              The resource IDs to sync ($BATON_SYNC_RESOURCES)
      --ticketing                           This must be set to enable ticketing support ($BATON_TICKETING)
      --username string                     required: Username for your Jamf Pro instance ($BATON_USERNAME)
  -v, --version                             version for baton-jamf

Use "baton-jamf [command] --help" for more information about a command.
```

See `--help` for the full, up-to-date list of flags (this trims flags shared by every Baton connector that are rarely needed, e.g. OpenTelemetry and worker-tuning options).
