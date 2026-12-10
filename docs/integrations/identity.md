# Directory and identity integration

Palisade's management server integrates with organisational identity (#204):

- **OIDC** and **SAML 2.0** single sign-on for the web console;
- **SCIM 2.0** provisioning of console users and groups;
- **LDAP / Active Directory** connection settings, synced users, groups and
  computers (keyed by SID) for role mapping, and a privileged-account feed;
- ordered **group-to-role mapping** rules with a preview tool;
- **step-up** re-authentication through the IdP for sensitive actions.

Agents never talk to a directory. The server is the only directory client,
and a failed sync keeps the last good data. Synced directory data drives
server-side role mapping only; endpoint directory-group policy scopes use
the groups the agent resolves on the device (see "Not yet included").

## Secrets

Connections reference secrets by name; the values are never stored in
configuration, returned by the API or written to the audit log. Values are
read at use time, so rotating the environment value or file takes effect
without changing the connection.

A reference resolves only inside the owning tenant's identity namespace for
that credential type, never to another tenant's secret or a server secret
such as the database password. The operator provisions each value as

```text
PALISADE_IDP_<TENANT>_<PURPOSE>_<NAME>_FILE   (preferred)
PALISADE_IDP_<TENANT>_<PURPOSE>_<NAME>
```

where `<TENANT>` is the tenant ID in uppercase without hyphens, `<PURPOSE>`
comes from the table below, and `<NAME>` is the reference name. Set exactly
one of the two variables: if both are set, the secret is rejected as
ambiguous and sign-in fails. For example, tenant
`0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b` with
`"client_secret_ref": { "name": "CORP" }` reads
`PALISADE_IDP_0190A1B2C3D47E5F8A9B0C1D2E3F4A5B_OIDC_CLIENT_CORP_FILE`.

| Connection | Secret reference | `<PURPOSE>` | Holds |
|---|---|---|---|
| OIDC (`client_secret_basic`) | `client_secret_ref` | `OIDC_CLIENT` | client secret |
| OIDC (`private_key_jwt`) | `client_secret_ref` | `OIDC_KEY` | ECDSA P-256 PKCS#8 key (PEM or DER) |
| SAML | `sp_decryption_key_ref` | `SAML_SP_KEY` | RSA 2048- to 8192-bit SP key (PKCS#8 or PKCS#1, PEM or DER) |
| LDAP (simple bind) | `bind.password_ref` | `LDAP_BIND` | service-account password |

SCIM bearer tokens are issued by the server
(`POST /api/v1/identity/connections/{id}/scim-token`), shown once, and stored
only as a SHA-256 hash.

## Admin API

All admin routes are RBAC-gated, audited and listed in
`/api/v1/openapi.json`. Every change, including directory-sync ingest, needs
a recent step-up (for session users; API tokens are exempt, as elsewhere).
If the audit write for a change fails, the change is rolled back and the
request returns an error.

| Route | Permission |
|---|---|
| `GET/POST /api/v1/identity/connections`, `GET/PUT/DELETE /api/v1/identity/connections/{id}` | `idp.view` / `idp.manage` (creating, changing or deleting an LDAP connection also needs `directory_connector.manage`; a SCIM connection, `scim.manage`) |
| `POST /api/v1/identity/connections/{id}/scim-token` | `scim.manage` |
| `GET/POST /api/v1/identity/connections/{id}/directory-sync` | `idp.view` / `directory_connector.manage` |
| `GET /api/v1/identity/connections/{id}/privileged-accounts` | `idp.view` |
| `GET/PUT /api/v1/identity/role-mappings`, `POST /api/v1/identity/role-mappings/preview` | `idp.view` / `role_binding.manage` + `idp.manage` |
| `GET/PUT /api/v1/identity/sso-policy` | `idp.view` / `idp.manage` |

### OIDC connection

```json
{
  "name": "Corporate IdP",
  "kind": "oidc",
  "jit_provisioning": true,
  "issuer": "https://idp.example.test/realms/palisade",
  "client_id": "palisade",
  "client_auth": "client_secret_basic",
  "client_secret_ref": { "name": "OIDC_CORP_SECRET" },
  "redirect_uri": "https://palisade.example.test/api/v1/sso/oidc/<connection-id>/callback",
  "groups_claim": "groups",
  "step_up_acr_values": []
}
```

The server assigns `<connection-id>` when the connection is created. Create
the connection with a placeholder URL, read the `id` from the response, then
`PUT` the full settings with the real `redirect_uri` before registering it
with the IdP. The same applies to the SAML `acs_url`.

`groups_claim` (and the other claim settings) may name a flat claim whose
name contains dots, such as `https://idp.example.test/groups`; an exact
top-level claim name wins. Otherwise a dotted path such as
`realm_access.roles` walks nested objects.

Changing the `issuer` drops the connection's links between IdP subjects and
console accounts, so a subject from the new provider is never matched to an
account linked under the old one. Accounts are matched again at the next
sign-in. The same applies to the SAML `idp_entity_id`.

- Authorization code flow with PKCE (`S256`), `state` and `nonce`; the flow is
  also bound to the starting browser by a short-lived `__Host-` cookie, so a
  callback cannot be replayed in another browser.
- Discovery (`/.well-known/openid-configuration`) must return the configured
  issuer exactly (issuer pinning), and every endpoint must be HTTPS on the
  issuer's domain.
- ID tokens: only asymmetric algorithms (`RS*`, `PS*`, `ES256/384`); `none`,
  `HS*`, `jku`/`jwk`/`x5u` header keys and `crit` are refused. `iss`, `aud`,
  `azp`, `exp`, `iat`, `nbf`, `nonce`, `auth_time`/`max_age` and `acr` are
  checked with 60 s clock skew. An `email_verified: false` address is never
  used to identify or create an account.

### SAML connection

```json
{
  "name": "SAML IdP",
  "kind": "saml",
  "idp_entity_id": "https://idp.example.test/saml",
  "idp_sso_url": "https://idp.example.test/saml/sso",
  "idp_signing_certs": ["MIIC..."],
  "sp_entity_id": "https://palisade.example.test/sp",
  "acs_url": "https://palisade.example.test/api/v1/sso/saml/<connection-id>/acs",
  "sp_decryption_key_ref": { "name": "SAML_SP_KEY" },
  "require_encrypted_assertions": true,
  "allow_idp_initiated": false
}
```

SP metadata for the IdP administrator is served at
`GET /api/v1/sso/saml/{id}/metadata`.

The browser-binding cookie for a SAML flow is `SameSite=None` (still
`Secure`, `HttpOnly` and `__Host-`), because the IdP returns with a
cross-site HTTP-POST in which browsers drop `SameSite=Lax` cookies. The ACS
still checks the cookie's hash and the request ID. OIDC keeps `Lax`.

During certificate rollover, list both certificates. At sign-in, a
certificate outside its validity period is skipped, so an old certificate
that has expired does not block the new one. Saving the connection still
requires every listed certificate to be valid. RSA keys must be 2048 to
8192 bits.

Assertion validation is deliberately narrow:

- strict XML: no DTDs or entities, no processing instructions, bounded size,
  depth and element count; comments are removed before values are read, so
  comment injection cannot truncate a signed value;
- exactly one assertion in the response, as a direct child; it must carry its
  own enveloped signature whose single reference names that element's `ID`;
  all IDs must be unique; values are read from that element only (defends
  against XML signature wrapping);
- XML-DSig profile: Exclusive C14N, enveloped-signature transform, RSA or
  ECDSA with SHA-256/384/512 (SHA-1 refused), keys from configured
  certificates only (`KeyInfo` in the message is ignored);
- encrypted assertions: RSA-OAEP key transport and AES-GCM content
  encryption only (PKCS#1 v1.5 and CBC are refused);
- `Destination`, `Issuer`, `Audience`, bearer `Recipient`, `InResponseTo`,
  `NotBefore`/`NotOnOrAfter` (60 s skew) and a 5-minute maximum age;
- a replay cache of assertion IDs, each held until the assertion can no
  longer validate (`IssueInstant` plus the maximum age and skew);
  IdP-initiated SSO is off by default.

### SCIM 2.0

Point the IdP's SCIM client at `https://<server>/scim/v2` with the issued
bearer token. Supported: `/Users`, `/Groups`, `/ServiceProviderConfig`,
`/ResourceTypes`, `/Schemas`; filters `eq`, `co`, `sw` joined with
`and`/`or` (attribute names case-insensitive, optionally schema-qualified;
values use JSON string syntax including `\uXXXX` escapes); PATCH
`add`/`replace`/`remove`. Setting `active=false` disables the account and
revokes its sessions immediately. Concurrent group updates are detected:
the losing request gets `409` and should retry. SCIM groups can be used in
role mapping (`scim_group`).

SCIM groups as approval-routing approver groups are not yet available: the
approval flow does not consult SCIM group membership.

SCIM and SSO never take over local password accounts, break-glass accounts
or instance-operator accounts.

### LDAP / Active Directory

The connection stores server URLs (`ldaps://` preferred; `ldap://` needs
`start_tls`, or `allow_plaintext_lab` for lab use only), bind settings,
search bases, filters, page size (default 500) and the sync interval
(default 60 minutes). Sync batches (full or delta, with the `uSNChanged`
watermark) are posted to `/directory-sync`; every object must carry its
`objectSid`. A full batch without a watermark clears the stored one; a delta
without one keeps it. Nested group membership is expanded server-side,
cycle-safe.

LDAP-sourced role-mapping rules match a group's SID (exactly) or its
distinguished name (case-insensitively), for example
`CN=Admins,OU=Groups,DC=example,DC=test`. A bare display name such as
`Admins` does not match.

Synced data feeds role mapping only. It is not used for endpoint policy:
directory-group scopes in endpoint policy use the groups the agent resolves
on the device. A sync does not recompute existing bindings. A user removed
from an LDAP group keeps the mapped roles until their next sign-in, so revoke
access promptly by ending their sessions or through SCIM.

`GET /privileged-accounts` reports enabled `adminCount=1` accounts with mail
set, no expiry, no logon in 45 days, or no password reset in 12 months
(ISM-1647, ISM-1648 evidence).

## Role mapping

Rules are evaluated in order; every matching rule applies (union) until a
matching rule marked `exclusive` stops processing.

```json
{
  "rules": [
    { "source": "ldap_group", "match": { "value": "S-1-5-21-...-512" }, "roles": ["Super Admin"], "exclusive": true },
    { "source": "oidc_claim", "match": { "claim": "groups", "value": "helpdesk" }, "roles": ["Helpdesk"] },
    { "source": "saml_attribute", "match": { "claim": "email", "op": "ends_with", "value": "@example.test" }, "roles": ["Auditor"] },
    { "source": "scim_group", "match": { "value": "Approvers" }, "roles": ["Auditor"], "scope": { "scope_kind": "tenant_only" } }
  ]
}
```

SIDs match exactly; group names and DNs case-insensitively; claim values
exactly. A rule with a `connection_id` matches only facts that came from
that connection. Roles are stored by canonical ID. Mapped roles are stored
as bindings: `scim_group` rules under source `scim` (recomputed on every
SCIM membership or group-name change), all other rules under source `idp`
(recomputed at sign-in). Manual bindings are never touched. A caller cannot
map a role holding permissions they lack, or a scope wider than their own
bindings.
`POST /role-mappings/preview` answers "what roles would user X get?" for a
user ID, a claim set, or a draft rule list.

## SSO policy and step-up

`PUT /api/v1/identity/sso-policy` sets `sso_required` (local logins disabled
except break-glass accounts), allowed email domains, idle and absolute
session timeouts, session binding to the client IP, and whether local
accounts need TOTP. It needs at least one enabled OIDC or SAML connection
before `sso_required` can be turned on, and while it is on, the last enabled
OIDC or SAML connection cannot be disabled or deleted.

Step-up: `GET /api/v1/sso/{id}/login?step_up=1` re-authenticates the current
session (`prompt=login` and `max_age=0` for OIDC, `ForceAuthn` for SAML) and
refreshes the session's authentication time without minting a new session.
If the session expired while the user was at the IdP, step-up fails and the
user signs in again.

## Events

`admin.login.success`, `admin.login.failure`, `admin.step_up.success`,
`admin.session.revoked`, `identity.sync.completed`, `identity.sync.failed`,
`identity.role_mapping.changed`, `identity.connection.*`,
`identity.scim.*` and `identity.sso_policy.changed` go to the hash-chained
admin audit log.

## Not yet included

- The LDAP wire client (bind, paged search, `LDAP_MATCHING_RULE_IN_CHAIN`
  queries) and its scheduler: sync data is ingested through the
  `/directory-sync` API today.
- Endpoint policy targeting from synced directory SIDs (nested-group SID
  targeting on a domain-joined endpoint), and recomputing bindings when a
  sync changes group membership.
- SCIM groups as approver groups in approval routing.
- Encrypted `NameID` and encrypted attributes in SAML assertions (refused).
- Signed `AuthnRequest`s and SAML single logout.
- Persistence of identity configuration to Postgres (in memory, like other
  M3 stores that are not yet hydrated).
