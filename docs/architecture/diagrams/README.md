# Palisade Architecture and Threat Model Diagrams

Editable multi-page draw.io workbook (`palisade-architecture.drawio`), deterministic Python generator (`build_drawio.py`), and exported SVG / 2x PNG figures styled in the Palisade Kelpie documentation palette (`#0f172a` navy, `#1d4ed8` action blue, `#b45309` warm amber, `#0f766e` teal, `#7c3aed` violet, `#dc2626` threat red).

## Diagram catalogue

| Page | File | Title |
|---|---|---|
| 1 | `export/01-system-architecture.{svg,png}` | End-to-End System Architecture (Operator Plane, Dual-Listener Control Plane, Windows Endpoint Fleet, Shared Core Crates) |
| 2 | `export/02-enforcement-and-containment.{svg,png}` | Pre-Execution Enforcement, Script Control and Application Containment Pipeline |
| 3 | `export/03-elevation-and-developer-trust.{svg,png}` | Least-Privilege Elevation Broker and Trusted Developer Workstation Architecture |
| 4 | `export/04-policy-as-code-and-gitops.{svg,png}` | Policy-as-Code, Static Analysis (52 `PALxxxx` Rules), Corpus Simulation and Staged Ring Rollout |
| 5 | `export/05-stride-threat-model.{svg,png}` | STRIDE Threat Model and Trust Boundaries (`TB-01`–`TB-14`, mapped to `T-driver`, `T-agent`, `T-cache`, `T-api`, `T-console`, `T-db`, `T-signer`, `T-integ`, `T-ci`) |
| 6 | `export/06-bypass-attack-trees.{svg,png}` | Representative Application Control Bypass Attack Trees (`AT-01`–`AT-19` selection; full catalogue in `docs/security/threat-model.md`) |

## Regenerating diagrams

Requires Python 3 (standard library only) and draw.io desktop (`brew install --cask drawio` on macOS):

```bash
./docs/architecture/diagrams/export.sh
```
