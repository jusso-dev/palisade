# Palisade on RHEL 9 — Rootless Podman & systemd Quadlet

Production-ready container deployment for Red Hat Enterprise Linux 9 using:
- Red Hat UBI 9 Minimal (`deploy/container/Containerfile --target ubi9`, FIPS-aligned)
- Rootless Podman managed natively by systemd Quadlet (`~/.config/containers/systemd/`)
- SELinux Enforcing (`:Z` / `:ro,Z` relabelling) and `firewalld` service definition
- Podman secrets mounted at `mode=0400,uid=65532,gid=65532` (satisfying `palisade-server`'s strict secret-file permission check)

See [`docs/on-prem/rhel-containers.md`](../../../docs/on-prem/rhel-containers.md) for the complete architecture diagram, FIPS hardening, SELinux troubleshooting, backup/restore, and upgrade procedures.
