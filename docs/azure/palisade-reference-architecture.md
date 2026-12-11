# Palisade Azure Reference Architecture

Palisade runs as a self-hosted, single-subscription **Azure Container Apps (Workload Profiles)** stack deployed via Bicep (`deploy/azure/main.bicep`) or Terraform (`deploy/terraform/azure/`). Unlike multi-service web platforms that require an external message broker or cache, `palisade-server` is a single compiled Rust binary (`axum` + `rustls` + `sqlx`) backed directly by **Azure Database for PostgreSQL Flexible Server v16** with enforced two-role Row-Level Security (RLS). Every component—compute, database, private update/audit storage, cryptographic keys, container registry, and diagnostics—remains inside the customer's own Azure subscription and chosen Australian region (`australiaeast` or `australiasoutheast`).

All architecture figures below are generated deterministically from [diagrams/build_drawio.py](diagrams/build_drawio.py) into an editable 7-page draw.io workbook ([diagrams/palisade-azure.drawio](diagrams/palisade-azure.drawio)) using official Microsoft Azure 2 icons and styled in the Kelpie documentation palette.

---

## 1. Logical architecture

![Palisade on Microsoft Azure logical architecture](diagrams/export/01-logical-architecture.png)

### Dual-surface design (`admin` vs `agent`)

`palisade-server` enforces strict separation between its **Admin listener** (`:8443`, TLS 1.2/1.3 for the server-rendered `palisade-console` web UI, REST API `/api/v1/*`, and initial enrolment) and its **Agent listener** (`:8444`, mandatory X.509 mutual TLS verified against `listen.agent.client_ca_file`). Every listener is TLS-only—there is no plaintext HTTP mode.

To preserve end-to-end mTLS client-certificate verification on Azure Container Apps without an L7 TLS-terminating proxy stripping client certificates, `deploy/azure/main.bicep` deploys **two Container Apps** running the exact same immutable `@sha256` container image inside one VNet-integrated Workload Profiles environment:

- **`palisade-<env>-admin`**: Exposes port `8443` (`allowInsecure: false`, optional IP allow-list or internal VNet ILB behind Azure Front Door Premium / Application Gateway WAF v2).
- **`palisade-<env>-agent`**: Exposes port `8444` via **TCP passthrough ingress (`transport: 'tcp'`)** so Windows agent TLS handshakes and X.509 client certificates terminate directly inside `palisade-server`'s `rustls` engine.

### Core Azure components

| Azure Service | Resource Name Pattern | Purpose | Minimum Production Sizing |
|---|---|---|---|
| **Azure Container Apps Environment** | `palisade-<env>-apps` | VNet-integrated Workload Profiles environment (`Consumption`) | 1 environment per deployment (`zoneRedundant: true` for PROTECTED) |
| **Container App: Admin** | `palisade-<env>-admin` | Web Console (`palisade-console`), REST API, RBAC, Approvals, Enrolment (`:8443`) | `1.0 vCPU / 2 GiB`, 1–5 replicas (`2.0 vCPU / 4 GiB` enterprise) |
| **Container App: Agent** | `palisade-<env>-agent` | Windows Agent mTLS check-in, policy fetch, event & inventory upload (`:8444` TCP) | `1.0 vCPU / 2 GiB`, 1–10 replicas (`2.0 vCPU / 4 GiB` enterprise) |
| **Azure Database for PostgreSQL Flexible Server** | `palisade-<env>-pg-<hash>` | Multi-tenant database (PostgreSQL 16, private VNet-integrated, `verify-full` TLS, `FORCE RLS`) | `Standard_B2s` (small prod); `Standard_D2ds_v4` + `ZoneRedundant` HA (enterprise/PROTECTED) |
| **Azure Key Vault (Companion)** | `pal-<env>-kv-<hash>` | RBAC-only, purge-protected vault for TLS private key, Agent Issuing CA, PolicySigning & Unlock keys, DB credentials | `Premium` (FIPS 140-3 Level 3 HSM-backed keys) recommended |
| **Azure Storage Account (Blob)** | `pal<env>st<hash>` | Private containers `palisade-updates` (TUF bundles) and `palisade-audit-archive` (`allowSharedKeyAccess: false`, 14d soft delete, versioning) | `Standard_ZRS` (prod); `Standard_GZRS` + Private Endpoint (PROTECTED) |
| **Azure Container Registry (Companion)** | `palisade<env>acr<hash>` | Hosts pinned `linux/amd64` distroless images (`@sha256:...`), pulled via `AcrPull` Managed Identity (`adminUserEnabled: false`) | `Basic` (dev/small); `Premium` + Private Link (PROTECTED) |
| **Log Analytics Workspace** | `palisade-<env>-logs` | Central JSON container logs, PostgreSQL logs, Storage Read/Write/Delete logs, Key Vault `AuditEvent` logs | `PerGB2018`, 90d prod (365d+ hot + 7-year archive for ISM) |
| **Application Insights** | `palisade-<env>-ai` | Workspace-backed readiness, latency, and alert telemetry | Workspace-backed on `palisade-<env>-logs` |
| **Microsoft Entra ID** | Customer tenant | Enterprise SSO (OIDC / SAML 2.0), Conditional Access, phishing-resistant MFA, PIM JIT | Existing customer tenant |

All globally unique resource names append a deterministic 6-character suffix derived from `uniqueString(resourceGroup().id)` so environments and idempotent re-deployments never collide.

---

## 2. Network topology and data flows

![Palisade on Microsoft Azure VNet isolation and network data flows](diagrams/export/02-network-data-flows.png)

### VNet and subnet layout (default `10.70.0.0/16`)

| Subnet | Default CIDR | Delegation / NSG / Endpoints | Purpose |
|---|---|---|---|
| `palisade-<env>-apps-subnet` | `10.70.0.0/23` | Delegated to `Microsoft.App/environments`; Service Endpoints `Microsoft.Storage`, `Microsoft.KeyVault` | Hosts the Container Apps Workload Profiles environment (`admin` and `agent` apps) |
| `palisade-<env>-postgres-subnet` | `10.70.2.0/24` | Delegated to `Microsoft.DBforPostgreSQL/flexibleServers`; NSG `palisade-<env>-pg-nsg` | Hosts PostgreSQL 16 privately (`publicNetworkAccess: Disabled`, TCP `5432` from `apps-subnet` only) |
| `palisade-<env>-private-endpoints-subnet` | `10.70.3.0/24` | `privateEndpointNetworkPolicies: Enabled`; NSG `palisade-<env>-pe-nsg` | Hosts Blob Storage and Key Vault Private Endpoint NICs (TCP `443` from `apps-subnet` only) |

### Network security invariants

1. **Zero public database access:** PostgreSQL Flexible Server sets `publicNetworkAccess: 'Disabled'` with zero firewall rules, `require_secure_transport = ON`, and `ssl_min_protocol_version = TLSv1.2`. `pg-nsg` explicitly drops all lateral VNet inbound traffic (`DenyOtherVnetInbound`).
2. **End-to-end mTLS preservation:** `palisade-<env>-agent` uses TCP passthrough (`transport: 'tcp'`), guaranteeing that Windows endpoint client certificates reach `palisade-server`'s `rustls` verifier directly rather than being terminated at an edge proxy.
3. **Storage firewall deny-by-default:** `allowSharedKeyAccess: false`, `allowBlobPublicAccess: false`, `allowCrossTenantReplication: false`, `minimumTlsVersion: 'TLS1_2'`, and `networkAcls.defaultAction: 'Deny'`. Setting `enablePrivateEndpoints = true` removes public storage access completely.
4. **Loopback-only detailed metrics:** `[listen.metrics]` binds strictly to `127.0.0.1:9464` so full readiness indicators (`database_role_unsafe`, `clock_offset`, etc.) are never exposed on Admin or Agent ingress.

---

## 3. Identity, authentication, and secret separation

![Palisade on Microsoft Azure identity, authentication and secret separation](diagrams/export/03-identity-access.png)

- **Three plane-separated Managed Identities:**
  - `palisade-<env>-acr-pull`: holds **only** `AcrPull` on the single ACR.
  - `palisade-<env>-kv-secrets`: holds **only** `Key Vault Secrets User` on the single Key Vault.
  - `palisade-<env>-storage-mi`: holds **only** `Storage Blob Data Contributor` scoped strictly to the two containers `palisade-updates` and `palisade-audit-archive`.
- **Fail-closed `0600` secret-file bridge:** `palisade-server` refuses to start if any secret file (`tls.key_file`, `database.password_file`, `database.migration.password_file`) grants group or other Unix permissions (`mode & 0o077 != 0`), and rejects ambient `PGPASSWORD`/`PGOPTIONS`/`PGSSL*` environment variables. Each Container App runs an ephemeral `secret-mode-init` initContainer that installs mounted secrets into an in-memory `EmptyDir` volume with `install -m 0600` before `palisade-server` starts.
- **PostgreSQL two-role RLS isolation (ADR 0006 / ADR 0016):** `palisade_owner` owns the database/schema and is used solely by `palisade-server migrate up`. Steady-state runtime containers connect as `palisade_app` (member of `palisade_runtime`, `NOSUPERUSER NOBYPASSRLS`, owns zero objects), continuously validated by `serve` and `migrate verify`.

---

## 4. High-assurance / PROTECTED target topology

![Palisade on Microsoft Azure high-assurance PROTECTED target topology](diagrams/export/04-protected-network.png)

For Australian Government **PROTECTED** (ISM / Essential Eight ML3) or APRA CPS 234 deployments, deploy `deploy/azure/main.bicep` with `--protected` inside a hub-and-spoke landing zone:

| Control | Bicep Parameter / Azure Service |
|---|---|
| Internal-only Container Apps (no public IP) | `internalIngressOnly = true`, `zoneRedundantContainerApps = true` |
| Edge WAF & L4 mTLS Passthrough | Hub Azure Front Door Premium (Private Link) or Application Gateway WAF v2 for Admin `:8443`; Hub Azure Standard Load Balancer TCP passthrough for Agent `:8444` |
| ASD-Strict Cryptography | `tlsProfile = 'asd-strict'` (`TLS 1.2/1.3`, `AES-256-GCM-SHA384`, `ECDHE` P-384 only) |
| Private PaaS Data Plane | `enablePrivateEndpoints = true` (Blob PE + Key Vault PE; ACR Premium Private Link) |
| Zone-Redundant PostgreSQL 16 | `postgresSkuTier = 'GeneralPurpose'`, `postgresSkuName = 'Standard_D2ds_v4'`, `postgresHighAvailabilityMode = 'ZoneRedundant'`, `postgresBackupRetentionDays = 35`, `postgresGeoRedundantBackup = 'Enabled'` |
| Controlled Egress & Operator Access | Hub Azure Firewall UDR (`0.0.0.0/0`) allow-listing Entra JWKS/NTP/OCSP only; Azure Bastion + Entra PIM JIT jump host for private `psql` / `migrate up` |
| Long-Term ISM Audit Retention | `logRetentionInDays = 365` + Log Analytics 7-year archive (`2555` days) + Microsoft Sentinel + AMPLS |

---

## 5. Build, Bicep IaC, and safe upgrade pipeline

![Palisade on Microsoft Azure build, Bicep IaC and safe upgrade pipeline](diagrams/export/05-deployment-pipeline.png)

- **Native BuildKit in Azure:** `az acr run --file deploy/azure/acr-build.yaml` compiles `palisade-server` (`cargo build --locked --release`) into the `distroless` target (`UID 65532:65532`) natively on `linux/amd64` without a local Docker daemon.
- **Immutable `@sha256` digest gate:** Both `deploy.sh` and `Deploy-PalisadeAzure.ps1` resolve and pin the exact `@sha256:<64-hex>` digest and fail closed if `:latest` or a mutable tag is supplied.
- **Controlled forward-only migrations:** `autoMigrate` defaults to `false`. During release windows, operators run `palisade-server migrate up` using `palisade_owner` (verified by SHA-384 checksums in `palisade._sqlx_migrations`), then roll out the new immutable Container Apps revision.

---

## 6. Cryptographic, runtime, and tamper-protection controls

![Palisade on Microsoft Azure cryptographic, runtime and tamper-protection controls](diagrams/export/06-security-controls.png)

- **Explicit `rustls` allowlist (ADR 0008):** Excludes ChaCha20 and legacy TLS 1.0/1.1; enforces extended master secret on TLS 1.2 and ALPN protocol pinning (`h2` or `http/1.1`).
- **Tamper-evident admin audit chain:** Administrative actions are linked into a cryptographic SHA-256 hash chain verified via `palisade-server audit verify`, complemented by out-of-band JSON logs in Log Analytics.
- **Windows endpoint tamper protection:** Enrolled agents seal secrets with machine-scope DPAPI and require a signed, time-limited per-device `UNLOCK_TOKEN` for stop, downgrade, or uninstall.

---

## 7. Sizing tiers and estimated Azure cost range

Indicative **Australia East** pay-as-you-go monthly estimates (excluding customer Entra ID P1/P2 and hub landing-zone shared services). Because Palisade requires **no Redis cluster**, base infrastructure costs are significantly lower than broker-backed stacks.

| Tier | Fleet Scale | Compute (Admin + Agent ACA) | PostgreSQL 16 Flexible Server | Storage + ACR + KV + Logs | Estimated Monthly (AUD) |
|---|---|---|---|---|---|
| **Dev / Evaluation** | Up to 100 endpoints | Admin 1× `0.5 vCPU / 1 GiB`, Agent 1× `0.5 vCPU / 1 GiB` | Burstable `Standard_B1ms` (32 GiB, 7d backup) | `Standard_LRS` + Basic ACR + 30d Logs | ~$110 – $180 / mo |
| **Small Production** | 100 – 2,500 endpoints | Admin 1–3× `1.0 vCPU / 2 GiB`, Agent 1–4× `1.0 vCPU / 2 GiB` | Burstable `Standard_B2s` (64 GiB, 14d backup) | `Standard_ZRS` + Basic ACR + Standard KV + 90d Logs | ~$320 – $540 / mo |
| **Enterprise / PROTECTED** | 2,500 – 25,000+ endpoints | Admin 2–5× `2.0 vCPU / 4 GiB`, Agent 2–10× `2.0 vCPU / 4 GiB` (`zoneRedundant`) | GeneralPurpose `Standard_D2ds_v4` `ZoneRedundant` (128 GiB, 35d geo-backup) | `Standard_GZRS` + Blob/KV/ACR PEs + Premium KV HSM + Premium ACR + 365d Logs (+ hub WAF/Firewall/Bastion/Sentinel) | ~$1,850 – $3,400 / mo |

---

## 8. AKS alternative for existing Kubernetes landing zones

Organisations already operating **Azure Kubernetes Service (AKS)** with the **Azure Key Vault Provider for Secrets Store CSI Driver** and an internal Azure Load Balancer can deploy `deploy/kubernetes/base/` directly on AKS while keeping the exact same private PostgreSQL 16 Flexible Server, private ACR (`AcrPull` Workload Identity), and private Storage Account design. Ensure the Agent Kubernetes Service (`palisade-agent :8444`) uses an L4 LoadBalancer or Envoy Gateway `TLSRoute` passthrough so mTLS client certificates are never terminated before reaching `palisade-server`.
