# Docker Compose and Air-Gapped Enclave Hosting

For smaller branch offices, lab environments, or **completely disconnected / air-gapped networks** (zero internet connectivity), Palisade supports both single-host Compose hosting (`deploy/on-prem/compose/`) and fully offline Windows agent enforcement.

## 1. Single-site Docker Compose deployment

```bash
# 1. Generate PKI & 0600 secret files
./deploy/scripts/bootstrap-pki.sh \
  --out-dir deploy/on-prem/compose/palisade-secrets \
  --admin-host palisade-admin.corp.example \
  --agent-host palisade-agent.corp.example \
  --extra-san postgres

# The configuration for these container paths. Set your names in it.
cp deploy/on-prem/compose/server.toml.example \
   deploy/on-prem/compose/palisade-secrets/server.toml

# 2. Generate bootstrap PostgreSQL password
umask 077
openssl rand -base64 32 | tr -d '\n' > deploy/on-prem/compose/palisade-secrets/secrets/pg-bootstrap-admin.password
chmod 0600 deploy/on-prem/compose/palisade-secrets/secrets/pg-bootstrap-admin.password

# 3. Start PostgreSQL, bootstrap two-role RLS, run migrations, then start palisade-server
cd deploy/on-prem/compose
docker compose up -d postgres
# Bootstrap roles via crates/palisade-server/sql/bootstrap.sql, run `migrate up`, then:
docker compose up -d palisade-server
```

Notice `deploy/on-prem/compose/compose.yaml` mounts all private keys and database passwords via Docker `secrets:` with `uid: "65532"`, `gid: "65532"`, `mode: 0400` and runs `palisade-server` with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.

---

## 2. Building and verifying an air-gapped transfer bundle

On an internet-connected staging workstation, export the pinned OCI images, manifests, and SHA-256 checksums for controlled media transfer across the air gap:

```bash
# Build the server image (distroless or ubi9)
docker buildx build --platform linux/amd64 --target distroless \
  -f deploy/container/Containerfile -t palisade-server:0.1.0 .

# Package OCI tarballs + manifests + SHA256SUMS
./deploy/on-prem/compose/airgap-bundle.sh \
  --server-image palisade-server:0.1.0 \
  --postgres-image postgres:16.6-alpine \
  --out-dir ./palisade-airgap-0.1.0
```

Inside the disconnected enclave:

```bash
# 1. Verify media transfer integrity before loading any image
cd palisade-airgap-0.1.0
sha256sum -c SHA256SUMS

# 2. Load images into local Podman / Docker or push to enclave Harbor / Quay
podman load -i images/palisade-server.tar
podman load -i images/postgres-16.tar
```

---

## 3. Offline Windows endpoint deployment (zero server reachability)

For air-gapped endpoints that never connect to a management server—or need immediate enforcement before joining an enclave server—combine `SKIP_ENROLL=1` with a cryptographically signed `CONFIGFILE` and `POLICY_BUNDLE` (see [docs/deployment.md](../deployment.md)):

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
  /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  SKIP_ENROLL=1 ^
  MODE=enforce ^
  CONFIGFILE="C:\airgap\agent.signed.toml" ^
  POLICY_BUNDLE="C:\airgap\baseline.policy.bundle"
```

Subsequent signed policy updates, offline software catalogues (`palisade.catalogue.v1`), and signed TUF update bundles are imported via removable media using `pal policy import <bundle>` and verified offline against the agent's pinned `SignedTrustSet`.
