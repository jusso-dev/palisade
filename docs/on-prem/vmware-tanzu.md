# Palisade on VMware Tanzu (TKG / vSphere with Tanzu)

This guide covers deploying and operating high-availability Palisade on **VMware vSphere with Tanzu** and **Tanzu Kubernetes Grid (TKG)** using the Kustomize overlay in `deploy/on-prem/vmware-tanzu/` layered over `deploy/kubernetes/base/`.

![Palisade on VMware Tanzu Kubernetes Grid TKG architecture](diagrams/export/02-vmware-tanzu-architecture.png)

---

## 1. Tanzu architecture and package mapping

| Layer | VMware Tanzu Component | Manifest (`deploy/on-prem/vmware-tanzu/`) | Security & HA Role |
|---|---|---|---|
| **Ingress & L4/SNI Routing** | **NSX Advanced Load Balancer (Avi)** + **Contour** (`tanzu-system-ingress`) | `contour-httpproxy.yaml` | Two `HTTPProxy` objects using `tls.passthrough: true` — routes Admin (`:8443`) and Agent mTLS (`:8444`) by SNI directly to `palisade-server` without terminating TLS at Envoy |
| **CNI Micro-Segmentation** | **Antrea CNI** (TKG default) | `antrea-networkpolicy.yaml` | Drops all PostgreSQL `:5432` ingress except from `palisade-server` pods; restricts `palisade-server` ingress strictly to `tanzu-system-ingress` Envoy pods |
| **Pod Security & Compute** | TKG Workload Cluster (`restricted` Pod Security Standard) | `../../kubernetes/base/deployment.yaml` | 2+ replicas spread across ESXi hosts, `UID 65532`, `readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`, `drop: ["ALL"]`, `PodDisruptionBudget (minAvailable: 1)` |
| **Certificate Automation** | **`cert-manager`** Tanzu Package | `cert-manager-certificates.yaml` | Issues ECDSA P-384 (`asd-strict` compatible) server TLS certificates with Admin + Agent SANs from Enterprise Vault / AD CS |
| **Container Registry** | **Harbor** Private Registry | `kustomization.yaml` (`harbor-registry-pull`) | Trivy CVE scanning, Cosign verification, immutable `@sha256` digest pinning |
| **Database & Storage** | **vSphere CNS (`vsphere-csi-sc`)** + PostgreSQL 16 (or **VMware Data Services Manager**) | `vsphere-postgres-statefulset.yaml` | Encrypted vSAN datastore PVC, TLS `ssl_min_protocol_version=TLSv1.2`, two-role RLS (`palisade_owner` + `palisade_app`) |
| **Backup & DR** | **Tanzu Data Protection / Velero** | `velero-backup-schedule.yaml` | Daily `02:00` backup with pre-snapshot PostgreSQL `CHECKPOINT` hook to on-prem S3/MinIO (30d TTL) |
| **Identity & Logging** | **Pinniped** (OIDC/LDAP) + **Fluent Bit** | Tanzu Supervisor / Packages | Cluster RBAC via Pinniped; structured JSON logs shipped to corporate SIEM |

---

## 2. Why Contour `tls.passthrough: true` is mandatory

`palisade-server` enforces:
- An explicit `rustls` cipher allowlist (`default` or `asd-strict` P-384/AES-256-GCM-SHA384).
- Mandatory X.509 **mutual TLS (mTLS)** client-certificate authentication on the Agent listener (`:8444`).

Standard Kubernetes `Ingress` objects terminate TLS at Envoy/NGINX, which strips the Windows agent's client certificate before traffic reaches `palisade-server`. Tanzu's **Contour `HTTPProxy`** solves this cleanly with `tls.passthrough: true`:

```yaml
apiVersion: projectcontour.io/v1
kind: HTTPProxy
metadata:
  name: palisade-agent-mtls-proxy
  namespace: palisade
spec:
  virtualhost:
    fqdn: palisade-agent.corp.example
    tls:
      passthrough: true
  tcpproxy:
    services:
      - name: palisade-agent
        port: 8444
```

Envoy inspects only the TLS ClientHello SNI header and tunnels raw encrypted bytes directly to `palisade-agent:8444`, preserving end-to-end mTLS and ASD-strict cipher negotiation.

---

## 3. Prerequisites and Tanzu package verification

Confirm the required Tanzu Packages are reconciled in your workload cluster:

```bash
tanzu package installed list -A
# Expected: antrea, vsphere-cpi, vsphere-csi, contour, cert-manager, fluent-bit, velero

kubectl get storageclass vsphere-csi-sc
kubectl get clusterissuer corp-enterprise-ca
```

---

## 4. Step-by-step deployment on Tanzu TKG

### Step 1: Build, scan, and pin the image in Harbor

```bash
docker buildx build \
  --platform linux/amd64 \
  --target distroless \
  -f deploy/container/Containerfile \
  -t harbor.corp.example/palisade/palisade-server:0.1.0 \
  --push .

# Inspect immutable digest after Harbor Trivy scan passes
DIGEST=$(crane digest harbor.corp.example/palisade/palisade-server:0.1.0)
echo "harbor.corp.example/palisade/palisade-server@${DIGEST}"
```

Update the image digest in `deploy/on-prem/vmware-tanzu/kustomization.yaml` (using a `images:` digest pin) and replace `palisade-admin.corp.example` / `palisade-agent.corp.example` with your enterprise DNS names.

### Step 2: Provision namespace secrets and CA bundles

Kubernetes projected secret volumes default to mode `0644`, which `palisade-server` **rejects fail-closed**. Notice `deploy/kubernetes/base/deployment.yaml` mounts secrets via a `projected` volume with **`defaultMode: 0400`** and `fsGroup: 65532` so every secret file passes `secret.rs` permission checks automatically.

```bash
kubectl create namespace palisade

# Harbor pull secret (robot account with pull-only permissions)
kubectl -n palisade create secret docker-registry harbor-registry-pull \
  --docker-server=harbor.corp.example \
  --docker-username='robot$palisade-pull' \
  --docker-password-file=./harbor-robot.token

# PostgreSQL runtime & bootstrap passwords (read from 0600 files)
kubectl -n palisade create secret generic palisade-db-runtime \
  --from-file=password=./palisade-secrets/secrets/db-runtime.password
# Encrypts the secrets in stored management state. Back this key up.
kubectl -n palisade create secret generic palisade-management-kek \
  --from-file=key=./palisade-secrets/secrets/management-kek.key
kubectl -n palisade create secret generic palisade-db-admin \
  --from-file=admin-password=./palisade-secrets/secrets/pg-bootstrap-admin.password

# Agent enrolment and policy signing
kubectl -n palisade create secret generic palisade-enrol \
  --from-file=./palisade-secrets/tls/agent-ca.key \
  --from-file=./palisade-secrets/secrets/enrol-pepper.key \
  --from-file=./palisade-secrets/secrets/policy-signing.key \
  --from-file=./palisade-secrets/secrets/unlock-signing.key \
  --from-file=./palisade-secrets/secrets/escrow-kek.key

# Public files: the CAs, and the signed list of keys that agents trust
kubectl -n palisade create configmap palisade-ca-bundles \
  --from-file=./palisade-secrets/tls/root-ca.crt \
  --from-file=./palisade-secrets/tls/trust-set.bin \
  --from-file=agent-ca.crt=./palisade-secrets/tls/agent-ca.crt \
  --from-file=db-ca.crt=./palisade-secrets/tls/root-ca.crt
```

> **Agents check the server against a pinned root CA**, the one in `root-ca.crt`. A server certificate from
> another CA works for browsers, but agents refuse it. So create `palisade-server-tls` from the
> generated files, and replace it before its 397 days end
> ([how](../../crates/palisade-server/README.md#setting-up)):
>
> ```bash
> kubectl -n palisade create secret tls palisade-server-tls \
>   --cert=./palisade-secrets/tls/server.crt --key=./palisade-secrets/tls/server.key
> ```
>
> For a console that no agent uses, cert-manager can issue it: add `cert-manager-certificates.yaml` to
> the overlay's resources.

### Step 3: Apply the Tanzu Kustomize overlay

```bash
kubectl apply -k deploy/on-prem/vmware-tanzu/
kubectl -n palisade rollout status deployment/palisade-server --timeout=180s
```

### Step 4: Bootstrap two-role PostgreSQL, run migration Job, and create first admin

Run a one-shot gated migration Job (with `palisade_owner` mounted strictly to that Job—never to the steady-state `palisade-server` Deployment!):

```bash
# 1. Bootstrap palisade_runtime, palisade_owner, and palisade_app
kubectl -n palisade exec -i palisade-postgres-0 -- \
  psql -U postgres -v ON_ERROR_STOP=1 \
  -v owner=palisade_owner -v runtime_user=palisade_app -v database=palisade \
  < crates/palisade-server/sql/bootstrap.sql

# 2. Apply migrations & verify RLS invariants using a temporary Job with palisade_owner secret
#    (palisade-server migrate up --config /etc/palisade/server.toml && migrate verify)

# 3. Verify Contour HTTPProxy status & pod readiness
kubectl -n palisade get httpproxy,pods,pdb,antreanetworkpolicy
```

---

## 5. High-availability PostgreSQL and Day-2 operations on Tanzu

- **Enterprise HA database:** For multi-host HA production fleets (`> 1,000` endpoints), replace the single-replica `vsphere-postgres-statefulset.yaml` with **VMware Data Services Manager (DSM)** PostgreSQL 16 (automated synchronous streaming replication + PITR) or **CloudNativePG** backed by `vsphere-csi-sc`.
- **Velero backup & restore verification:** Inspect nightly schedules with `velero schedule describe palisade-daily-backup` and perform quarterly restores into a scratch namespace (`velero restore create --from-backup <name> --namespace-mappings palisade:palisade-drill`) followed by `palisade-server migrate verify` and `palisade-server audit verify`.
- **Zero-downtime rolling upgrades:** Update the pinned `@sha256` digest in GitOps (Flux / Argo CD / Tanzu Mission Control), run the gated `migrate up` Job, and let the `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`) + HTTPS `/readyz` probes drain and rotate pods cleanly across ESXi hosts.
- **vSphere / NSX firewall rules:** Allow only Admin workstations -> Contour VIP (`443`/`8443`) and Windows agent subnets -> Contour VIP (`8444`). Deny all direct ESXi/VM network access to PostgreSQL pods.
