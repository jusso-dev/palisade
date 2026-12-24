# Palisade on RHEL 9 — Rootless Podman and systemd Quadlet

This guide details how to build, harden, deploy, monitor, and operate self-hosted Palisade on **Red Hat Enterprise Linux 9** using **rootless Podman**, **systemd Quadlet**, **Red Hat Universal Base Image 9 Minimal (UBI 9)**, **SELinux Enforcing**, and **`firewalld`**.

![Palisade on RHEL 9 rootless Podman and systemd Quadlet architecture](diagrams/export/01-rhel-podman-architecture.png)

All unit files, firewall definitions, and automation scripts live under `deploy/on-prem/rhel-podman/`.

---

## 1. Host prerequisites and RHEL 9 hardening baseline

| Requirement | Minimum Specification | Verification Command |
|---|---|---|
| Operating System | RHEL 9.4+ (x86_64 or aarch64) with active subscription / local mirror | `cat /etc/redhat-release` |
| Compute & Disk | 4 vCPU, 8 GiB RAM, 100 GiB XFS volume on `/home/palisade` or `/var/lib/palisade` | `lscpu && free -h && df -h` |
| SELinux | **Enforcing** (`targeted` policy) — never set Permissive or Disabled | `getenforce` -> `Enforcing` |
| FIPS 140-3 (Optional / ISM) | Host crypto-policies in `FIPS` mode (`fips-mode-setup --check`) | `update-crypto-policies --show` |
| Container Runtime | Podman `4.9+` (includes native Quadlet generator in `/usr/lib/systemd/user-generators/podman-system-generator`) | `podman --version` |
| Time Sync | `chronyd` synchronised to internal stratum-1/2 NTP sources (ISM-0988) | `chronyc tracking` |

### Create the dedicated non-root service account and open `firewalld`

Run once as root (`sudo`):

```bash
# 1. Install Podman & PostgreSQL client tools
sudo dnf install -y podman container-tools postgresql openssl firewalld

# 2. Create dedicated rootless service user with subuid/subgid ranges and linger
sudo useradd --create-home --shell /bin/bash palisade
sudo loginctl enable-linger palisade

# 3. Verify rootless user namespace mappings exist
grep '^palisade:' /etc/subuid /etc/subgid

# 4. Install and enable the Palisade firewalld service (8443/tcp Admin + 8444/tcp Agent ONLY)
sudo cp deploy/on-prem/rhel-podman/firewalld-palisade.xml /etc/firewalld/services/palisade.xml
sudo firewall-cmd --reload
sudo firewall-cmd --permanent --add-service=palisade
sudo firewall-cmd --reload
sudo firewall-cmd --list-services
```

Notice that PostgreSQL (`5432/tcp`) and detailed metrics (`9464/tcp`) are **never** exposed through `firewalld` or published on external interfaces.

---

## 2. Building the UBI 9 Minimal container image

Build the Red Hat UBI 9 Minimal target (`--target ubi9`) from `deploy/container/Containerfile` and push it to your internal Red Hat Quay / Harbor registry (or load directly on air-gapped hosts):

```bash
podman build \
  --target ubi9 \
  --platform linux/amd64 \
  -f deploy/container/Containerfile \
  -t quay.corp.example/security/palisade-server:0.1.0-ubi9 \
  .

# Push and record the immutable @sha256 digest
podman push quay.corp.example/security/palisade-server:0.1.0-ubi9
DIGEST=$(podman inspect --format '{{index .RepoDigests 0}}' quay.corp.example/security/palisade-server:0.1.0-ubi9)
echo "Pin in palisade-server.container: Image=${DIGEST}"
```

The `ubi9` image runs strictly as `UID 65532:65532`, sets `ReadOnly=true`, drops every Linux capability (`DropCapability=ALL`), sets `NoNewPrivileges=true`, and mounts a bounded `noexec,nosuid` `/tmp` tmpfs.

---

## 3. Deploying PKI, Podman secrets, and Quadlet units

Switch to the `palisade` user (`sudo -iu palisade`) and provision PKI + Quadlet units:

```bash
# 1. Generate lab/internal PKI & 0600 secrets (or place Enterprise AD CS / Vault certs in ./palisade-secrets)
./deploy/scripts/bootstrap-pki.sh \
  --out-dir ~/palisade-secrets \
  --admin-host palisade-admin.corp.example \
  --agent-host palisade-agent.corp.example

# 2. Install Podman secrets (mode=0400,uid=65532), server.toml, and systemd Quadlet units
./deploy/on-prem/rhel-podman/setup-rhel-podman.sh \
  --secrets-dir ~/palisade-secrets \
  --admin-host palisade-admin.corp.example \
  --agent-host palisade-agent.corp.example \
  --image "${DIGEST}"
```

### How Podman secrets satisfy `palisade-server`'s strict `0600` check

In `deploy/on-prem/rhel-podman/palisade-server.container`:

```ini
Secret=palisade_tls_key,mode=0400,uid=65532,gid=65532,target=/run/secrets/server.key
Secret=palisade_db_runtime_pw,mode=0400,uid=65532,gid=65532,target=/run/secrets/db-runtime.password
Secret=palisade_db_owner_pw,mode=0400,uid=65532,gid=65532,target=/run/secrets/db-owner.password
Secret=palisade_management_kek,mode=0400,uid=65532,gid=65532,target=/run/secrets/management-kek.key
```

Podman mounts each secret into memory inside the container with owner `65532:65532` and mode `0400`. `palisade-server` validates `mode & 0o077 == 0` at startup, loads the bytes into a zeroising `Secret<Vec<u8>>` buffer, and never logs or echoes them. Once initial provisioning finishes, delete plaintext copies from `~/palisade-secrets/secrets/` and store master backups in your offline vault.

---

## 4. Bootstrapping PostgreSQL 16 two-role RLS and first admin

```bash
# 1. Bootstrap palisade_runtime, palisade_owner, and palisade_app inside palisade-postgres
podman cp deploy/scripts/bootstrap-postgres.sh palisade-postgres:/tmp/
podman exec -i palisade-postgres psql -U postgres -v ON_ERROR_STOP=1 \
  -v owner=palisade_owner -v runtime_user=palisade_app -v database=palisade \
  < crates/palisade-server/sql/bootstrap.sql

# Set role passwords interactively (never on CLI arguments)
podman exec -it palisade-postgres psql -U postgres -c "\password palisade_owner"
podman exec -it palisade-postgres psql -U postgres -c "\password palisade_app"

# 2. Validate configuration, apply migrations, and verify RLS invariants
podman run --rm --network palisade-net --user 65532:65532 \
  -v ~/palisade/config/server.toml:/etc/palisade/server.toml:ro,Z \
  -v ~/palisade/tls:/etc/palisade/tls:ro,Z \
  --secret palisade_tls_key,mode=0400,uid=65532,gid=65532,target=/run/secrets/server.key \
  --secret palisade_db_runtime_pw,mode=0400,uid=65532,gid=65532,target=/run/secrets/db-runtime.password \
  --secret palisade_db_owner_pw,mode=0400,uid=65532,gid=65532,target=/run/secrets/db-owner.password \
  --secret palisade_management_kek,mode=0400,uid=65532,gid=65532,target=/run/secrets/management-kek.key \
  --secret palisade_issuing_key,mode=0400,uid=65532,gid=65532,target=/run/secrets/agent-ca.key \
  --secret palisade_enrol_pepper,mode=0400,uid=65532,gid=65532,target=/run/secrets/enrol-pepper.key \
  --secret palisade_policy_key,mode=0400,uid=65532,gid=65532,target=/run/secrets/policy-signing.key \
  --secret palisade_unlock_key,mode=0400,uid=65532,gid=65532,target=/run/secrets/unlock-signing.key \
  --secret palisade_escrow_kek,mode=0400,uid=65532,gid=65532,target=/run/secrets/escrow-kek.key \
  "${DIGEST}" check-config --config /etc/palisade/server.toml

podman run --rm --network palisade-net --user 65532:65532 \
  -v ~/palisade/config/server.toml:/etc/palisade/server.toml:ro,Z \
  -v ~/palisade/tls:/etc/palisade/tls:ro,Z \
  --secret palisade_tls_key,mode=0400,uid=65532,gid=65532,target=/run/secrets/server.key \
  --secret palisade_db_runtime_pw,mode=0400,uid=65532,gid=65532,target=/run/secrets/db-runtime.password \
  --secret palisade_db_owner_pw,mode=0400,uid=65532,gid=65532,target=/run/secrets/db-owner.password \
  "${DIGEST}" migrate up --config /etc/palisade/server.toml

# 3. Start palisade-server under systemd user manager
systemctl --user enable --now palisade-server.service
systemctl --user status palisade-server.service

# 4. Verify detailed readiness on loopback metrics listener
curl --cacert ~/palisade/tls/db-ca.crt https://127.0.0.1:9464/readyz
```

For maximum least privilege in steady state, remove the `Secret=palisade_db_owner_pw,...` line and `[database.migration]` block from `palisade-server.container` / `server.toml` after running `migrate up`, re-attaching them only during controlled upgrade windows.

---

## 5. SELinux, journald SIEM shipping, and Day-2 operations

### SELinux volume labelling

Every bind-mounted directory in the Quadlet units uses `:Z` (or `:ro,Z`) so Podman applies a private MCS `container_file_t` label unique to that container. Never disable SELinux; inspect any AVC denials with:

```bash
sudo ausearch -m avc -ts recent | audit2why
```

### Shipping structured JSON logs from `journald` to SIEM

`palisade-server.container` sets `LogDriver=journald`. Forward the unit's JSON stream to your corporate SIEM (rsyslog RELP/TLS, Vector, or OpenTelemetry Collector):

```bash
journalctl --user -u palisade-server.service -o cat -f
```

### Backups, upgrades, and audit verification

- **Nightly encrypted PostgreSQL backup:** Run `podman exec palisade-postgres pg_dump -U palisade_owner -Fc palisade | gpg --encrypt ...` to an off-host SAN/NFS/S3 target and test restores quarterly.
- **Weekly audit hash-chain check:** Run `podman exec palisade-server palisade-server audit verify --config /etc/palisade/server.toml`.
- **Zero-guesswork upgrades:** Update `Image=<new-sha256-digest>` in `~/.config/containers/systemd/palisade-server.container`, run `migrate up` + `migrate verify` with the new image, then run `systemctl --user daemon-reload && systemctl --user restart palisade-server.service`.
