# Palisade on Microsoft Azure — Threat Model and Least-Privilege Analysis

This document presents the STRIDE threat model, trust boundary analysis (`TB-1`–`TB-8`), least-privilege Azure RBAC matrix, network least-privilege matrix, and IRAP / PROTECTED hardening checklist for self-hosting Palisade on Microsoft Azure via `deploy/azure/main.bicep`.

## 1. Threat model diagram and trust boundaries

![Palisade on Microsoft Azure STRIDE threat model and trust boundaries](diagrams/export/07-threat-model.png)

Editable draw.io source: [diagrams/palisade-azure.drawio](diagrams/palisade-azure.drawio) (Page 7: *07 STRIDE Threat Model*).

### Trust boundaries

| Boundary ID | Name | Assets / Components | Crossing Controls |
|---|---|---|---|
| **TB-1** | External / Untrusted Network | Admin browsers, `pal` CLI / GitOps CI runners, Windows endpoint fleet, public/corporate WAN | TLS 1.2/1.3 only (`rustls` allowlist), optional Front Door Premium WAF v2 (OWASP DRS 2.1 Prevention) + L4 Standard LB |
| **TB-2** | Edge / Ingress Boundary | Admin HTTPS edge (`:8443`, `allowInsecure: false`, optional `adminAllowedIpCidrs` / internal VNet ILB) & Agent L4 TCP passthrough (`:8444`) | Zero plaintext listeners; strict CSP (zero-inline), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `16 MiB` admin / `8 MiB` agent body caps, `30 s` request timeout, end-to-end mTLS passthrough on `:8444` |
| **TB-3** | Split-Surface Compute (`10.70.0.0/23`) | `palisade-<env>-admin` (Console/API/Enrolment) vs `palisade-<env>-agent` (mTLS check-in/ingest) | Distroless non-root UID `65532:65532`; `secret-mode-init` writes `0600` files to `EmptyDir`; runtime memory zeroised (`Secret<T>`); redacting JSON logger; `palisade_owner` password excluded from runtime pods when `autoMigrate = false` |
| **TB-4** | Private Database Subnet (`10.70.2.0/24`) | Azure Database for PostgreSQL Flexible Server v16 (`palisade-<env>-pg-<hash>`) | Delegated subnet protected by `palisade-<env>-pg-nsg` (TCP `5432` from `10.70.0.0/23` ONLY, `DenyOtherVnetInbound`), `publicNetworkAccess: Disabled`, `require_secure_transport: ON`, `TLSv1.2+`, `FORCE ROW LEVEL SECURITY`, `palisade_app` (`NOSUPERUSER NOBYPASSRLS`) |
| **TB-5** | Private Endpoint Subnet (`10.70.3.0/24`) | Storage Blob Private Endpoint and Key Vault Private Endpoint NICs | `privateEndpointNetworkPolicies: Enabled`; `palisade-<env>-pe-nsg` allows TCP `443` strictly from `10.70.0.0/23` and drops all other VNet inbound |
| **TB-6** | Private Update & Audit Storage | Storage Account `pal<env>st<hash>` (`palisade-updates`, `palisade-audit-archive`) | `allowSharedKeyAccess: false`, `allowBlobPublicAccess: false`, `allowCrossTenantReplication: false`, `defaultAction: Deny`, 14d soft delete, versioning, container-scoped `storage-mi` RBAC |
| **TB-7** | Cryptographic Key Vault Boundary | Companion Azure Key Vault Premium (`deploy/azure/key-vault.bicep`) | RBAC-only (`enableRbacAuthorization: true`), 90d soft delete, purge protection, `AuditEvent` logs to Log Analytics, optional Private Endpoint, `kv-secrets` MI (`Key Vault Secrets User` only) |
| **TB-8** | Supply Chain & Container Registry | Private Azure Container Registry (`deploy/azure/acr.bicep`) | `adminUserEnabled: false`, `anonymousPullEnabled: false`, immutable `@sha256` digest gate in `deploy.sh` / `Deploy-PalisadeAzure.ps1`, dedicated `acr-pull` MI (`AcrPull` only) |

---

## 2. STRIDE threat register

Each threat ID (`T1`–`T11`) maps directly to the red badges in the diagram above.

| ID | STRIDE | Threat Scenario | Existing Azure + Palisade Controls | Residual Risk & Assumptions | Verification |
|---|---|---|---|---|---|
| **T1** | **S, D** | External attacker spoofs console sessions, injects XSS/clickjacking, or floods oversized HTTP bodies. | TLS 1.2+ (`allowInsecure: false`); zero-inline CSP (`console.rs`), `X-Frame-Options: DENY`, `nosniff`, `__Host-palisade_session` HttpOnly + `__Host-palisade_csrf` double-submit cookies; `16 MiB` body cap, `30 s` head/request timeout, `4096` connection cap; optional Front Door WAF v2 + `internalIngressOnly = true`. | **Low** (Medium for L7 volumetric DDoS without Front Door/App Gateway WAF). | `verify.sh` checks `allowInsecure=false`; `crates/palisade-server/src/http.rs` & `console.rs` tests. |
| **T2** | **S, E** | Credential stuffing, phishing, or password brute-forcing against console logins. | Entra ID OIDC/SAML SSO with Conditional Access + phishing-resistant FIDO2 MFA; `tenant.settings.sso_only` restricts local login to designated break-glass accounts; Argon2id (`64 MiB, t=3, p=1`), 14-char minimum, breached-password rejection, RFC 6238 TOTP MFA, exponential IP + user lockout up to 4 hours. | **Low** once Entra ID SSO + MFA + `sso_only` are enabled. | `crates/palisade-server/src/mgmt/auth.rs` tests; [entra-authentication.md](entra-authentication.md). |
| **T3** | **E, I** | Authenticated operator escalates privileges or reads another tenant's policies or device inventory (IDOR / tenant leak). | Server-side RBAC (`mgmt/rbac.rs`), dual-review guardrails (`G001`–`G019`) for rule approval, and database-enforced PostgreSQL `FORCE ROW LEVEL SECURITY` (`tenant_id = ANY (palisade.current_tenant_ids())`) scoped per transaction via `Database::tenant_tx(scope)` (`SET LOCAL`). | **Low** against application bugs; note ADR 0006/0016 that a compromised server process holding `palisade_app` can choose its own transaction scope (threat model AC-08). | `palisade-server migrate verify`; Postgres RLS integration tests. |
| **T4** | **I, T, R** | Direct internet or lateral VNet attack on PostgreSQL, credential sniffing, or tampering with audit/schema tables. | `publicNetworkAccess: Disabled`, delegated `/24` subnet + `pg-nsg` (`AllowAppsToPostgresTls` + `DenyOtherVnetInbound`), `require_secure_transport: ON`, `ssl_min_protocol_version: TLSv1.2`, `database.tls = "verify-full"`, runtime `palisade_app` owns zero tables/functions (`NOSUPERUSER NOBYPASSRLS`), startup & 5 s health check fails closed with `database_role_unsafe`. | **Low** when `autoMigrate = false` and `palisade_owner` credentials remain outside runtime pods. | `verify.sh` checks #1–#4; `palisade-server migrate verify`. |
| **T5** | **S, T** | Rogue host impersonates an enrolled Windows endpoint, replays events, or bypasses agent tamper protection. | Mandatory X.509 mTLS on `:8444` (`client_ca_file` enforced by `rustls`, preserved via ACA `transport: 'tcp'`); enrolment secrets sealed via machine-scope DPAPI; signed policy bundles verified against `SignedTrustSet`; stop/downgrade/uninstall require per-device signed break-glass `UNLOCK_TOKEN`. | **Low** when Issuing CA keys are stored in Key Vault Premium and enrolment codes are short-lived/single-use. | `verify.sh` check #12; `openssl s_client` negative test without client cert. |
| **T6** | **T, I** | Unauthorized access to TUF update bundles or audit archive blobs, or leaked storage account shared key. | `allowSharedKeyAccess: false`, `allowBlobPublicAccess: false`, `allowCrossTenantReplication: false`, `networkAcls.defaultAction: Deny`, 14d blob/container soft delete, blob versioning, container-scoped `storage-mi` RBAC, Blob Read/Write/Delete diagnostic logs. Add Storage WORM immutability for legal hold. | **Low** (enable `enablePrivateEndpoints = true` in PROTECTED mode to eliminate public storage endpoint). | `verify.sh` checks #6–#8. |
| **T7** | **T, E** | Compromise of runtime container exposes TLS private key, PolicySigning key, or Unlock signing key. | TLS key & DB passwords read exclusively from `0600` regular files into zeroising `Secret<Vec<u8>>` buffers; ambient `PG*` env vars rejected; Key Vault Premium (`enablePurgeProtection: true`, RBAC-only, `AuditEvent` logs) isolates master keys; offline/HSM signing recommended for `PolicySigning` & `Unlock` keys. | **Low** for key leakage in logs/config; **Low–Medium** for active TLS leaf key in container memory (mitigated by short-lived certs and non-root distroless). | `secret.rs` unit tests; Key Vault `AuditEvent` KQL queries. |
| **T8** | **R** | Attacker or insider deletes local logs or alters administrative history to hide policy weakening. | Append-only admin audit records chained by SHA-256 (`palisade-server audit verify`); out-of-band JSON logs, PostgreSQL logs, Blob R/W/D logs, and Key Vault `AuditEvent` streamed continuously to Log Analytics (`90`–`730` days hot + 7-year ISM archive) and Microsoft Sentinel. | **Low** when `logRetentionInDays >= 365`, `CanNotDelete` locks are placed on Log Analytics, and `audit verify` runs on a schedule. | `palisade-server audit verify`; Log Analytics diagnostic settings. |
| **T9** | **T, E** | Floating `:latest` or poisoned container image deployed, or ACR admin credentials leaked. | `deploy.sh` and `Deploy-PalisadeAzure.ps1` fail closed unless image ends with `@sha256:<64-hex>`; `acr.bicep` enforces `adminUserEnabled: false` and `anonymousPullEnabled: false`; dedicated `acr-pull` MI holds `AcrPull` only; Rust builds run with `cargo build --locked`. | **Low** (pair with Defender for Containers image scanning and ACR manifest lock). | `verify.sh` checks #9–#10. |
| **T10** | **I, E** | Secret leaked into TOML config, environment variables, error responses, or container stdout logs. | `palisade-server` rejects secret literals in TOML; `Secret<T>` formats as `[REDACTED]`; `redact.rs` strips `password`, `token`, `secret`, `authorization`, `Bearer`, `Basic`, `pal_*`, and PEM blocks on every log line; RFC 9457 error handler strips internal bodies on 4xx/5xx. | **Low**. | `crates/palisade-server/src/redact.rs` & `http.rs` test suites. |
| **T11** | **E** | Unauthorized actor hijacks initial admin setup on a freshly deployed instance. | Palisade has **no public self-registration endpoint**; the first break-glass Super Admin is created by the setup job inside the private network, before the console is reachable, with a random password that `deploy.sh` writes to a `0600` file. The job is deleted when it ends. | **Low** (needs rights to deploy to the resource group). | [first-run-admin-bootstrap.md](first-run-admin-bootstrap.md). |

---

## 3. Least-privilege Azure RBAC matrix

### Runtime Managed Identities (created by `deploy/azure/main.bicep`)

| Identity | Type | Attached To | Azure Role | Role Definition ID | Exact Scope | Forbidden Roles |
|---|---|---|---|---|---|---|
| `palisade-<env>-acr-pull` | User-Assigned MI | `admin`, `agent` | **AcrPull** | `7f951dda-4ed3-4680-a7ca-43fe172d538d` | Single ACR (`acrName`) | Never `AcrPush`, `AcrDelete`, `Contributor`, or `Owner` |
| `palisade-<env>-kv-secrets` | User-Assigned MI | `admin`, `agent` | **Key Vault Secrets User** | `4633458b-17de-408a-b874-0445c86b69e6` | Single Key Vault (`keyVaultName`) | Never `Key Vault Administrator`, `Secrets Officer`, or `Crypto Officer` |
| `palisade-<env>-storage-mi` | User-Assigned MI | `admin`, `agent` | **Storage Blob Data Contributor** | `ba92f5b4-2d11-453d-a403-e96b0029c9fe` | Strictly `palisade-updates` and `palisade-audit-archive` containers | Never storage-account-level `Contributor` or `Storage Account Key Operator` |

### Deployment-time operator roles (never held at runtime)

- **Contributor + Role Based Access Control Administrator** (or **Owner**) on the target resource group once at deployment time to create the three scoped data-plane role assignments above.

---

## 4. Network least-privilege matrix

| Source | Destination | Port / Protocol | Enforcement Control |
|---|---|---|---|
| Agency Admins / CI (or Front Door WAF) | `palisade-<env>-admin` | TCP `8443` (HTTPS TLS 1.2/1.3) | `allowInsecure: false`, optional `adminAllowedIpCidrs`, `internalIngressOnly = true` for Hub WAF |
| Windows Endpoint Fleet (or Hub Standard LB) | `palisade-<env>-agent` | TCP `8444` (mTLS passthrough) | ACA `transport: 'tcp'`; `rustls` mandatory client cert verification against `agent-ca.crt` |
| `apps-subnet` (`10.70.0.0/23`) | `postgres-subnet` (`10.70.2.0/24`) | TCP `5432` (PostgreSQL TLS `verify-full`) | `palisade-<env>-pg-nsg` rule `AllowAppsToPostgresTls` (P100) + `DenyOtherVnetInbound` (P4000) |
| `apps-subnet` (`10.70.0.0/23`) | `private-endpoints-subnet` (`10.70.3.0/24`) | TCP `443` (Blob PE + Key Vault PE) | `palisade-<env>-pe-nsg` rule `AllowAppsToPrivateEndpointsHttps` (P100) + `DenyOtherVnetInbound` (P4000) |
| `apps-subnet` (`10.70.0.0/23`) | Configured NTP servers | UDP `123` (SNTP clock check) | Egress Firewall UDR allow-list (ISM-0988) |
| `apps-subnet` (`10.70.0.0/23`) | Microsoft Entra ID JWKS / OIDC | TCP `443` (HTTPS) | Egress Firewall UDR allow-list |

---

## 5. Additional hardening checklist for PROTECTED / IRAP assessments

1. Deploy with `--protected` (`internalIngressOnly = true`, `zoneRedundantContainerApps = true`, `enablePrivateEndpoints = true`, `tlsProfile = 'asd-strict'`, `Standard_D2ds_v4` `ZoneRedundant` PostgreSQL 16 with 35-day geo-redundant backups).
2. Front `palisade-<env>-admin` with **Azure Front Door Premium (Private Link)** or **Application Gateway WAF v2 (OWASP DRS 2.1 Prevention)** and front `palisade-<env>-agent` with an **Azure Standard Load Balancer** doing L4 TCP `8444` passthrough.
3. Route `0.0.0.0/0` egress from `apps-subnet` through **Azure Firewall Premium** allowing only Entra ID metadata, corporate NTP, and OCSP/CRL endpoints.
4. Keep `autoMigrate = false`. The apps then never hold the schema owner's password: only the setup job gets it, and `deploy.sh` deletes the job when it ends. Run `deploy.sh` during approved change windows.
5. Enable **7-year ISM log retention** (`logRetentionInDays = 365` + Log Analytics `totalRetentionInDays = 2555` archive), apply `CanNotDelete` resource locks to Log Analytics, Key Vault, and PostgreSQL, and onboard **Microsoft Sentinel** analytics rules.
6. Enable **Storage Container Immutability (time-based WORM)** on `palisade-audit-archive` and schedule monthly `palisade-server audit verify` + PostgreSQL PITR restore drills.
