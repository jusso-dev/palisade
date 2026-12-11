# Palisade on VMware Tanzu Kubernetes Grid (TKG / vSphere with Tanzu)

Kustomize overlay adapting `deploy/kubernetes/base/` for VMware vSphere with Tanzu
and Tanzu Kubernetes Grid (TKG) clusters:
- **Contour `HTTPProxy`** with `tls.passthrough: true` for both Admin (`:8443`) and
  Windows Agent mTLS (`:8444`) — preserving end-to-end `rustls` TLS and client-certificate verification.
- **Antrea CNI `NetworkPolicy`** isolating PostgreSQL (`:5432`) strictly to `palisade-server` pods
  and limiting ingress to `tanzu-system-ingress` Envoy pods.
- **`cert-manager` Tanzu Package** issuing P-384 ECDSA server certificates (`asd-strict` compatible).
- **vSphere CNS (`vsphere-csi-sc`)** persistent storage for PostgreSQL 16.
- **Velero** daily backup schedule with pre-snapshot PostgreSQL `CHECKPOINT` hook.
- **Harbor** private registry pull secret + immutable `@sha256` digest pinning.

See [`docs/on-prem/vmware-tanzu.md`](../../../docs/on-prem/vmware-tanzu.md) for the full
architecture diagram, sizing guide, migration job pattern, and Day-2 operations runbook.
