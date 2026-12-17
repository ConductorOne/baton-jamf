# Baton Jamf - Connector Documentation

This document provides information needed to set up and use the connector.

## Connector Capabilities

### 1. What resources does the connector sync?

| Resource | Description |
|----------|-------------|
| **User** | Jamf Pro directory user — metadata about an end user, not a console login. |
| **User Account** | Jamf Pro console admin account — can log in to the Jamf Pro web console. |
| **Group** | Admin account group (site-scoped access level + privilege set), with membership. |
| **User Group** | Directory user group (static or smart), with membership. |
| **Role** | The three built-in privilege sets (Administrator, Auditor, Enrollment Only) and every individual privilege; with `jamf-split-privileges` on, the individual privileges move to Privilege and Custom is added. Membership reflects which groups/accounts hold each; Custom only when they hold individual privileges besides Read License Information. |
| **Privilege** | Individual privileges from the Jamf API privileges catalog, only with `jamf-split-privileges` on (otherwise they are Role resources). Membership reflects which groups/accounts hold each privilege. |
| **Site** | Jamf Pro site. Membership reflects which users, user groups, accounts, and groups are scoped to that site. |
| **Managed Device** | Computers and mobile devices from Jamf Pro inventory. **Opt-in** in C1 — off until the Managed Device resource type is selected in the sync configuration. Requires the **Read Computers** and **Read Mobile Devices** Jamf API privileges when enabled. |

### 2. Can the connector provision any resources? If so, which ones?

Yes — account creation/deletion for **User** and **User Account**, plus Grant/Revoke for **Group** (`userAccount` principal, Group Access accounts only), **User Group** (static groups only), **Site** (`user` principal only), **Role** (`userAccount`/`group` principal; built-in sets; individual privileges unless `jamf-split-privileges` is on; Custom, only with it on, is revoke-only) and **Privilege** (`userAccount`/`group` principal), and **Managed Device** (`assigned` entitlement, `user` principal, opt-in). All provisioning requires `-p`/`$BATON_PROVISIONING`; without it the connector only syncs.

| Resource | Grant | Revoke | Create | Delete |
|----------|-------|--------|--------|--------|
| **User** | - | - | ✅ Creates a Jamf directory user (`POST /JSSResource/users/id/0`) | ✅ Deletes a Jamf directory user (`DELETE /api/v1/users/{id}`) |
| **User Account** | - | - | ✅ Creates a Jamf Pro console admin account (`POST /JSSResource/accounts/userid/0`), with a random password the connector generates, returned encrypted to C1 | ✅ Deletes a Jamf Pro console admin account (`DELETE /api/v1/accounts/{id}`), except the one the connector authenticates with |
| **Group** | ✅ `userAccount`, Group Access only | ✅ | - | - |
| **User Group** | ✅ `user`, static groups only | ✅ | - | - |
| **Role** | ✅ `userAccount`/`group` (built-in sets; individual privileges unless `jamf-split-privileges` is on) | ✅ | - | - |
| **Privilege** | ✅ `userAccount`/`group` | ✅ | - | - |
| **Site** | ✅ `user` only | ✅ | - | - |
| **Managed Device** | ✅ `user` (`assigned`), opt-in | ✅ | - | - |

**Important:** Jamf has two distinct, unrelated account types that both map to the `user` trait — directory Users and console admin User Accounts. C1 supports creating only **one** of the two types per connector instance, controlled by the `create-account-resource-type` config field (`user` default, or `userAccount`). Deletion is **not** gated by this setting — both types can always be deleted regardless of which one is configured for creation.

Only the configured target advertises account creation; Delete works for both types.

### 3. Managed Devices is opt-in

Managed Devices is off by default in C1 so existing connectors keep working after upgrading. Self-hosted connectors follow the same C1 selection, because C1 sends the resource types with each sync. A run not connected to C1 syncs it with every other type; to skip it, set `BATON_SYNC_RESOURCE_TYPES` (or `--sync-resource-types`) to `user,userAccount,group,userGroup,role,privilege,site`. Provisioning for devices is only available when `managedDevice` is included in the sync.

## Connector Credentials

### 1. What credentials or information are needed to set up the connector?

| Credential | Required | Description |
|------------|----------|-------------|
| **Username** | With `username-password` (default) | Username of a Jamf Pro user (or service account) with sufficient privileges. |
| **Password** | With `username-password` (default) | Password for the above username. Exchanged for a short-lived Bearer token (`POST /api/v1/auth/token`); the connector keeps the username and password in memory for the life of the process and requests a new token shortly before the current one expires. |
| **API Client ID** | With `api-client` | Client ID of a Jamf Pro API client. |
| **API Client Secret** | With `api-client` | Client secret of the above API client. Exchanged for a short-lived access token (`POST /api/v1/oauth/token`), renewed the same way. |
| **Instance URL** | Yes | Base URL of the Jamf Pro instance (e.g. `https://your-org.jamfcloud.com`). |
| **Account Provisioning Target** | No | `user` (default) or `userAccount` — which account type `CreateAccount` is allowed to create. See the provisioning note above. |
| **Split privilege sets and privileges** | No | Changes the resource model: individual privileges move from Role to their own Privilege resource type, and C1 replaces their entitlements and grants after you confirm the sync's data drop. Select the Privilege resource type before turning this on, otherwise syncs that include Role fail. |

### 2. How are these credentials obtained?

For `username-password`, create (or designate) a Jamf Pro user account with the **Administrator** privilege set and **Full Access** access level. See [Creating a Jamf Pro User Account](https://learn.jamf.com/bundle/jamf-pro-documentation-current/page/Jamf_Pro_User_Accounts_and_Groups.html#ariaid-title3).

For `api-client`, create an API role with the required privileges and an API client that holds it under **Settings** > **System** > **API roles and clients**, then generate its client secret. See [API Roles and Clients](https://learn.jamf.com/bundle/jamf-pro-documentation-current/page/API_Roles_and_Clients.html).

### 3. Authentication

The connector signs in either as a local Jamf Pro user account (`username-password`, the default) or as a Jamf Pro API client (`api-client`), selected with `--auth-method`. A local account can still authenticate to the API even when SSO is enabled for the Jamf Pro server; an API client needs no user account.

See "Required Jamf privileges" in the README or "Jamf account privileges" on the connector docs page for the least-privilege Jamf privileges required per capability.

## Additional Notes

### Jamf Plan Requirements

None identified — every endpoint below is part of standard Jamf Pro, not gated behind a separate add-on or tier. The connector uses both the Classic API (`/JSSResource/*`) and the Jamf Pro API (`/api/*`):

- Classic API: `/JSSResource/users`, `/JSSResource/accounts`, `/JSSResource/usergroups`, `/JSSResource/sites` (and their `/id/{id}` and create/update variants) — see the links below.
- Jamf Pro API: `POST /api/v1/auth/token` or `POST /api/v1/oauth/token` (authentication), `GET /api/v1/auth` (validation and the delete self-check), `GET /api/v1/api-role-privileges` (Role sync, or Privilege sync with `jamf-split-privileges` on), `GET /api/v1/users` (User sync and managed device owner lookup), `GET /api/v1/accounts` (User Account sync, Role, Privilege and Site grants), `DELETE /api/v1/users/{id}` and `DELETE /api/v1/accounts/{id}` (User and User Account Delete), `GET /api/v1/account-groups/{id}` (Group Grant/Revoke), `GET /api/v1/sites/{id}/objects` (Site grants), `GET /api/v4/computers-inventory` and `GET`/`PATCH /api/v4/computers-inventory-detail/{id}` (Managed Device computers), `GET /api/v2/mobile-devices`, `GET /api/v2/mobile-devices/{id}/detail` and `PATCH /api/v2/mobile-devices/{id}` (Managed Device mobile devices).

Version requirements: Jamf Pro 11.26.0 or later. `GET /api/v1/users` was added in [11.26.0](https://developer.jamf.com/jamf-pro/changelog/11260-additions), `GET /api/v1/accounts` in [11.20.0](https://developer.jamf.com/jamf-pro/changelog/11200-additions), `GET /api/v1/sites/{id}/objects` in [11.2.0](https://developer.jamf.com/jamf-pro/changelog/1120-additions) and `GET /api/v1/api-role-privileges` in [10.49.0](https://developer.jamf.com/jamf-pro/changelog/10490-additions) (Jamf Pro API changelog); an older instance fails the sync with `FailedPrecondition` naming the missing endpoint. Managed Devices (opt-in) need [11.30.0](https://developer.jamf.com/jamf-pro/changelog/11300-additions) for `/api/v4/computers-inventory`.

### Classic API content-type contract

The Jamf Pro Classic API only accepts **XML** for POST/PUT request bodies — JSON is supported for GET responses only. This is easy to get wrong (the SDK's default HTTP helper sends JSON); the client explicitly uses `uhttp.WithXMLBody` for `CreateUser`/`CreateUserAccount`. See https://developer.jamf.com/jamf-pro/docs/getting-started-2.

### API Documentation Links

- [Jamf Pro Classic API overview](https://developer.jamf.com/jamf-pro/docs/getting-started-2)
- [Create User by ID](https://developer.jamf.com/jamf-pro/reference/createuserbyid)
- [Create Account by ID](https://developer.jamf.com/jamf-pro/reference/createaccountbyid)
- [Create bearer token](https://developer.jamf.com/jamf-pro/reference/post_v1-auth-token)
- [Obtain an access token using an API client](https://developer.jamf.com/jamf-pro/reference/postoauthtoken)
- [API role privileges catalog](https://developer.jamf.com/jamf-pro/reference/get_v1-api-role-privileges)
- [Users (v1)](https://developer.jamf.com/jamf-pro/reference/get_v1-users)
- [Accounts (v1)](https://developer.jamf.com/jamf-pro/reference/get_v1-accounts)
- [Site objects (v1)](https://developer.jamf.com/jamf-pro/reference/get_v1-sites-id-objects)
- [Computers inventory (v4)](https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory)
- [Computers inventory detail PATCH (v4)](https://developer.jamf.com/jamf-pro/reference/patch_v4-computers-inventory-detail-id)
- [Mobile devices (v2)](https://developer.jamf.com/jamf-pro/reference/get_v2-mobile-devices)
- [Mobile device PATCH (v2)](https://developer.jamf.com/jamf-pro/reference/patch_v2-mobile-devices-id)
