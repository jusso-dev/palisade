# Directory and identity integration

Palisade's management server integrates with organisational identity (#204):

- **OIDC** and **SAML 2.0** single sign-on for the web console;
- **SCIM 2.0** provisioning of console users and groups;
- **LDAP / Active Directory** connection settings, synced users, groups and
  computers for SID-based policy targeting, and a privileged-account feed;
- ordered **group-to-role mapping** rules with a preview tool;
- **step-up** re-authentication through the IdP for sensitive actions.

Agents never talk to a directory. The server is the only directory client,
and an unreachable directory never blocks endpoint decisions: synced data is
cached and the last good sync is kept when a sync fails.

## Secrets

Connections reference secrets by name; the values are never stored in
configuration, returned by the API or written to the audit log. A reference
named `OIDC_CORP_SECRET` is read at use time from `PALISADE_OIDC_CORP_SECRET_FILE`
(preferred) or `PALISADE_OIDC_CORP_SECRET`, through the same resolver as the
server's other secrets.

| Connection | Secret reference | Holds |
|---|---|---|
| OIDC (`client_secret_basic`) | `client_secret_ref` | client secret |
| OIDC (`private_key_jwt`) | `client_secret_ref` | ECDSA P-256 PKCS#8 key (PEM or DER) |
| SAML | `sp_decryption_key_ref` | RSA ≥ 2048-bit SP key (PKCS#8 or PKCS#1, PEM or DER) |
| LDAP (simple bind) | `bind.password_ref` | service-account password |

SCIM bearer tokens are issued by the server
(`POST /api/v1/identity/connections/{id}/scim-token`), shown once, and stored
only as a SHA-256 hash.

## Admin API

All admin routes are RBAC-gated, audited and listed in
`/api/v1/openapi.json`. Changes need a recent step-up.

| Route | Permission |
|---|---|
| `GET/POST /api/v1/identity/connections`, `GET/PUT/DELETE /api/v1/identity/connections/{id}` | `idp.view` / `idp.manage` (LDAP also needs `directory_connector.manage`, SCIM `scim.manage`) |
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
- a replay cache of assertion IDs; IdP-initiated SSO is off by default.

### SCIM 2.0

Point the IdP's SCIM client at `https://<server>/scim/v2` with the issued
bearer token. Supported: `/Users`, `/Groups`, `/ServiceProviderConfig`,
`/ResourceTypes`, `/Schemas`; filters `eq`, `co`, `sw` joined with
`and`/`or`; PATCH `add`/`replace`/`remove`. Setting `active=false` disables
the account and revokes its sessions immediately. SCIM groups can be used in
role mapping (`scim_group`) and as approver groups.

SCIM and SSO never take over local password accounts, break-glass accounts
or instance-operator accounts.

### LDAP / Active Directory

The connection stores server URLs (`ldaps://` preferred; `ldap://` needs
`start_tls`, or `allow_plaintext_lab` for lab use only), bind settings,
search bases, filters, page size (default 500) and the sync interval
(default 60 minutes). Sync batches (full or delta, with the `uSNChanged`
watermark) are posted to `/directory-sync`; every object must carry its
`objectSid`. Targeting is by SID only; names are for display. Nested group
membership is expanded server-side, cycle-safe.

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
exactly. Mapped roles are stored as bindings with source `idp` or `scim` and
recomputed at every sign-in or group change; manual bindings are never
touched. A caller cannot map a role holding permissions they lack.
`POST /role-mappings/preview` answers "what roles would user X get?" for a
user ID, a claim set, or a draft rule list.

## SSO policy and step-up

`PUT /api/v1/identity/sso-policy` sets `sso_required` (local logins disabled
except break-glass accounts), allowed email domains, idle and absolute
session timeouts, session binding to the client IP, and whether local
accounts need TOTP. It needs at least one enabled OIDC or SAML connection
before `sso_required` can be turned on.

Step-up: `GET /api/v1/sso/{id}/login?step_up=1` re-authenticates the current
session (`prompt=login` and `max_age=0` for OIDC, `ForceAuthn` for SAML) and
refreshes the session's authentication time without minting a new session.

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
- Encrypted `NameID` and encrypted attributes in SAML assertions (refused).
- Signed `AuthnRequest`s and SAML single logout.
- Persistence of identity configuration to Postgres (in memory, like other
  M3 stores that are not yet hydrated).
