# Palisade On-Premises — Architecture Diagrams

Editable multi-page draw.io workbook (`palisade-on-prem.drawio`), deterministic Python generator (`build_drawio.py`), and exported SVG / 2x PNG figures styled in the Kelpie documentation palette (`#0f172a` navy, `#1d4ed8` action blue, `#b45309` warm amber).

## Diagram catalogue

| Page | File | Title |
|---|---|---|
| 1 | `export/01-rhel-podman-architecture.{svg,png}` | RHEL 9 Rootless Podman & systemd Quadlet Architecture (SELinux Enforcing, `firewalld`, UBI 9 Minimal, Podman secrets `0400`, PostgreSQL 16) |
| 2 | `export/02-vmware-tanzu-architecture.{svg,png}` | VMware Tanzu Kubernetes Grid (TKG / vSphere with Tanzu) Architecture (Contour TLS Passthrough, Antrea NetworkPolicies, `cert-manager`, Harbor, vSphere CNS, Velero) |

## Regenerating diagrams

```bash
./docs/on-prem/diagrams/export.sh
```
