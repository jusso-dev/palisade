# Palisade On-Premises Hosting

Complete reference architectures, hardened container & Kubernetes manifests, editable Kelpie-branded architecture diagrams, and Day-2 operations guides for self-hosting Palisade inside customer-owned data centres, private clouds, and air-gapped networks.

## Topology comparison matrix

| Platform | Target Environment | IaC Path | Ingress / mTLS | Storage & HA | Recommended Fleet Scale |
|---|---|---|---|---|---|
| **RHEL 9 Rootless Podman + systemd Quadlet** | Hardened Linux VM / bare-metal, SELinux Enforcing, FIPS 140-3, air-gapped | `deploy/on-prem/rhel-podman/` | Direct `firewalld` TCP `8443` + `8444` (`rustls` native) | Local XFS/SAN + `pg_dump` / `pgBackRest` | 50 – 5,000 endpoints |
| **VMware Tanzu Kubernetes Grid (TKG / vSphere with Tanzu)** | Enterprise SDDC, vSphere HA, NSX-T / Antrea CNI, Harbor, Velero | `deploy/on-prem/vmware-tanzu/` | Contour `HTTPProxy` with `tls.passthrough: true` (`:8443` & `:8444`) | vSphere CNS (`vsphere-csi-sc`) / VMware DSM PostgreSQL 16 + Velero | 500 – 50,000+ endpoints |
| **Generic Hardened Kubernetes (OpenShift / Rancher / k3s / AKS)** | Standard CNCF Kubernetes 1.29+ (`restricted` Pod Security) | `deploy/kubernetes/base/` | L4 Service / Envoy Gateway `TLSRoute` passthrough | CSI StorageClass + HA PostgreSQL 16 | 250 – 50,000+ endpoints |
| **Docker Compose / Air-Gapped Bundle** | Small branch site, lab, or completely disconnected enclave | `deploy/on-prem/compose/` | Direct TLS `8443` + `8444` or internal HAProxy TCP passthrough | Named Docker volume + offline `airgap-bundle.sh` | 1 – 1,000 endpoints |

## Documentation index

| Document | Purpose |
|---|---|
| [RHEL 9 Containers (Podman Quadlet & SELinux)](rhel-containers.md) | End-to-end Red Hat Enterprise Linux 9 guide: UBI 9 Minimal build, FIPS 140-3 host checks, SELinux `:Z` relabelling, `firewalld`, rootless Podman secrets (`mode=0400`), systemd Quadlet units, `chronyd` NTP, journald -> SIEM, backup/restore, and upgrades |
| [VMware Tanzu (TKG / vSphere with Tanzu)](vmware-tanzu.md) | End-to-end VMware Tanzu guide: Contour `HTTPProxy` TLS passthrough for Admin & Agent mTLS, Antrea CNI NetworkPolicies, `cert-manager` P-384 certificates, Harbor digest pinning, vSphere CNS storage, PostgreSQL 16 / DSM, Velero backups, Pinniped OIDC, and Day-2 operations |
| [Docker Compose & Air-Gapped Enclaves](air-gapped-and-compose.md) | Single-site Compose deployment, offline OCI bundle creation (`airgap-bundle.sh`), SHA-256 media verification, and completely disconnected Windows agent enforcement (`SKIP_ENROLL=1`, signed `CONFIGFILE` & `POLICY_BUNDLE`) |
| [On-Premises Diagrams](diagrams/README.md) | Editable 2-page `.drawio` source (`palisade-on-prem.drawio`), deterministic Python generator, and exported SVG / 2x PNG figures |

Generate the Kelpie-branded PDF and editable Word guide for on-premises hosting at any time:

```bash
./tools/docs/build-doc.sh docs/on-prem Palisade-On-Premises-Hosting-Guide \
  rhel-containers.md vmware-tanzu.md air-gapped-and-compose.md
```

## Non-negotiable on-premises invariants

Across every on-premises topology, four architectural invariants remain identical to the Azure reference design:

1. **Zero plaintext listeners:** `palisade-server` speaks TLS 1.2/1.3 only (`default` or `asd-strict` P-384 + AES-256-GCM-SHA384).
2. **End-to-end Agent mTLS on `:8444`:** Any load balancer or ingress controller in front of port `8444` **must** use L4 TCP / SNI TLS passthrough so Windows agent client certificates reach `palisade-server` unmodified.
3. **Strict `0600`/`0400` secret files:** Every private key and database password must be mounted as a regular file with no group or world permission bits (`mode & 0o077 == 0`), never embedded in TOML or ambient `PG*` environment variables.
4. **PostgreSQL 16 two-role RLS:** Steady-state containers connect as `palisade_app` (`NOSUPERUSER NOBYPASSRLS`, member of `palisade_runtime`, owns zero objects), while `palisade_owner` is reserved strictly for gated `migrate up` runs.
