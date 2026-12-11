# Palisade on Microsoft Azure — Architecture Diagrams

Editable multi-page draw.io workbook (`palisade-azure.drawio`), deterministic Python generator (`build_drawio.py`), and exported SVG / 2x PNG figures styled in the Kelpie documentation palette (`#0f172a` navy, `#1d4ed8` action blue, `#b45309` warm amber) using official Microsoft Azure 2 icons (`img/lib/azure2/...`).

## Diagram catalogue

| Page | File | Title |
|---|---|---|
| 1 | `export/01-logical-architecture.{svg,png}` | Logical Architecture (Dual Admin/Agent Container Apps, Private PostgreSQL 16, Key Vault, Storage, ACR, Diagnostics) |
| 2 | `export/02-network-data-flows.{svg,png}` | VNet Isolation & Network Data Flows (`10.70.0.0/16`, `pg-nsg`, `pe-nsg`, TCP `8444` mTLS passthrough) |
| 3 | `export/03-identity-access.{svg,png}` | Identity, Authentication & Secret Separation (Entra ID, Break-Glass Admin, 3 MIs, PostgreSQL Two-Role RLS) |
| 4 | `export/04-protected-network.{svg,png}` | High-Assurance / PROTECTED Hub-and-Spoke Target Topology (WAF v2, L4 LB, Azure Firewall, Bastion, Sentinel) |
| 5 | `export/05-deployment-pipeline.{svg,png}` | Build, Bicep IaC & Safe Upgrade Pipeline (ACR BuildKit, `@sha256` pin, Bicep What-If, `migrate up`, `verify.sh`) |
| 6 | `export/06-security-controls.{svg,png}` | Cryptographic, Runtime & Tamper-Protection Controls (`rustls` `asd-strict`, Key Vault HSM, DPAPI, Audit Chain) |
| 7 | `export/07-threat-model.{svg,png}` | STRIDE Threat Model & Trust Boundaries (`TB-1`–`TB-8`, `T1`–`T11`) |

## Regenerating diagrams

Requires Python 3 (standard library only) and draw.io desktop (`brew install --cask drawio` on macOS):

```bash
./docs/azure/diagrams/export.sh
```

Or on Windows PowerShell 7:

```powershell
./docs/azure/diagrams/export.ps1
```
