# Palisade on Microsoft Azure

Complete reference architecture, Bicep and Terraform Infrastructure as Code, editable official-Azure-icon architecture diagrams (Kelpie brand palette), STRIDE threat model, and day-2 operations documentation for self-hosting Palisade inside a customer-owned Microsoft Azure subscription.

## Documentation index

| Document | Purpose |
|---|---|
| [Reference Architecture](palisade-reference-architecture.md) | Logical, VNet isolation, identity & RLS, PROTECTED hub-and-spoke, deployment pipeline, and cryptographic security control architectures with official Microsoft Azure icon diagrams, sizing tiers, and AUD cost estimates |
| [Deployment Guide](deployment-guide.md) | End-to-end administrator guide: prerequisites, Azure RBAC roles, the container image, PKI & PostgreSQL two-role bootstrap, Bicep deployment, PROTECTED switches, 14-point verification, upgrades, full parameter reference, and troubleshooting |
| [Threat Model & Least Privilege](threat-model.md) | STRIDE threat register (`T1`–`T11`), trust boundaries (`TB-1`–`TB-8`), real-icon threat model diagram, plane-separated Managed Identity RBAC matrix, network matrix, and IRAP / PROTECTED hardening checklist |
| [Operations Runbook](operations-runbook.md) | Day-2 operations: Log Analytics KQL queries, TLS / Issuing CA / DB password rotation, private PostgreSQL maintenance via Azure Bastion, `migrate verify` & `audit verify` hash-chain checks, scaling, restore drills, and teardown |
| [Microsoft Entra ID Authentication](entra-authentication.md) | Enterprise SSO (OIDC / SAML 2.0) integration blueprint, Conditional Access, phishing-resistant MFA, break-glass local Super Admin (`create-admin`), and group-to-RBAC role mapping |
| [First-Run Admin Bootstrap](first-run-admin-bootstrap.md) | PostgreSQL `bootstrap.sql` two-role creation, `migrate up`, `create-admin` break-glass setup, initial tenant/group seeding, Windows agent enrolment hygiene, and lock-down verification |
| [Windows VM walkthrough](windows-vm-walkthrough.md) | `palisade-server` on a Windows Server 2025 VM, used from a second one, with screenshots of a run: set-up, a policy, a killed server, and what survives |
| [Architecture Diagrams](diagrams/README.md) | Editable 7-page `.drawio` source (`palisade-azure.drawio`), deterministic Python generator (`build_drawio.py`), and exported SVG / 2x PNG figures |

Branded PDF and editable Word editions (styled in the Kelpie documentation design system) can be regenerated at any time with:

```bash
./tools/docs/build-doc.sh docs/azure Palisade-Azure-Hosting-Guide \
  palisade-reference-architecture.md deployment-guide.md threat-model.md \
  operations-runbook.md entra-authentication.md first-run-admin-bootstrap.md
```

## Infrastructure as Code and automation

| Path | Purpose |
|---|---|
| `deploy/container/Containerfile` | Multi-stage BuildKit OCI build (`distroless` for Azure / Tanzu, `ubi9` for RHEL 9 / FIPS) |
| `deploy/azure/main.bicep` | **Primary hardened Bicep template:** VNet `10.70.0.0/16`, NSGs (`pg-nsg`, `pe-nsg`), dual Container Apps (`palisade-<env>-admin :8443` + `palisade-<env>-agent :8444` TCP mTLS passthrough) with `0600` secret-mode initContainers, private PostgreSQL 16 Flexible Server, private Storage Account (`allowSharedKeyAccess: false`), optional Private Endpoints, 3 plane-separated Managed Identities, Log Analytics + App Insights + diagnostics |
| `deploy/azure/acr.bicep` | Companion private Azure Container Registry (`adminUserEnabled: false`) |
| `deploy/azure/key-vault.bicep` | Companion RBAC-only, purge-protected Azure Key Vault Premium with `AuditEvent` diagnostics |
| `deploy/azure/acr-build.yaml` | ACR task that packages a built Linux x64 `palisade-server` into the image |
| `deploy/azure/main.bicepparam` | Environment-driven Bicep parameter file |
| `deploy/azure/main.parameters.json` | ARM / Bicep JSON parameter template (PROTECTED baseline) |
| `deploy/azure/deploy.sh` | Idempotent Bash deployment script (preflight, provider registration, image build in ACR from a built server, `@sha256` digest gate, `--protected`, `--what-if`, Bicep deploy with the database setup job, 14-point verification) |
| `deploy/azure/verify.sh` | 14-point post-deployment posture verification script |
| `deploy/azure/destroy.sh` | Safe resource group teardown script with purge-protection warnings |
| `deploy/azure/Deploy-PalisadeAzure.ps1` | PowerShell 7.3+ equivalent of `deploy.sh` |
| `deploy/azure/Test-PalisadeAzure.ps1` | PowerShell 7.3+ equivalent of `verify.sh` |
| `deploy/terraform/azure/` | Baseline Terraform equivalent (`versions.tf`, `variables.tf`, `main.tf`, `outputs.tf`) |
| `deploy/scripts/bootstrap-pki.sh` | Runs `palisade-server init`: root and issuing CA, server certificate, trust set, signing keys and `0600` secret files |
| `deploy/scripts/bootstrap-postgres.sh` | Idempotently provisions `palisade_runtime`, `palisade_owner`, and `palisade_app` (`NOSUPERUSER NOBYPASSRLS`) |

## Quick start

```bash
# 1. Sign in to your Azure tenant and select the target subscription
az login --tenant <tenant-guid>
az account set --subscription <subscription-guid>

# 2. Generate lab/staging PKI & 0600 secret files (or supply enterprise PKI certs)
./deploy/scripts/bootstrap-pki.sh \
  --out-dir ./palisade-secrets \
  --admin-host palisade-admin.corp.example \
  --agent-host palisade-agent.corp.example

# 3. Build the server on Linux x64, or take it from a release
cargo xtask dist --target x86_64-unknown-linux-gnu --out target/dist/linux-x64

# 4. Package it in a private registry, set up the database, deploy the VNet-isolated stack, and verify
./deploy/azure/deploy.sh \
  --resource-group rg-palisade-prod \
  --location australiaeast \
  --environment prod \
  --admin-host palisade-admin.corp.example \
  --agent-host palisade-agent.corp.example \
  --secrets-dir ./palisade-secrets \
  --server-binary target/dist/linux-x64/palisade-server
```

For Australian Government **PROTECTED** / IRAP deployments, add `--protected` (enables `internalIngressOnly`, `zoneRedundantContainerApps`, `enablePrivateEndpoints`, `tlsProfile=asd-strict`, `Standard_D2ds_v4` `ZoneRedundant` PostgreSQL 16 with 35-day geo-redundant backups, Key Vault Premium, and 365-day Log Analytics retention).
