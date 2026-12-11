#!/usr/bin/env python3
"""Generates docs/on-prem/diagrams/palisade-on-prem.drawio:
  Page 1: RHEL 9 Rootless Podman Quadlet, SELinux & PostgreSQL 16 Architecture
  Page 2: VMware Tanzu Kubernetes Grid (TKG / vSphere with Tanzu) Architecture

Styled in the Kelpie brand palette (#0f172a navy, #1d4ed8 action blue,
#b45309 warm amber, #f1f5f9 slate). Export to SVG and 2x PNG via export.sh.
"""
import os
from html import escape
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "palisade-on-prem.drawio")

INK = "#0f172a"
MUTED = "#475569"
BRAND = "#1d4ed8"
BRAND_DEEP = "#1e3a8a"
AMBER = "#b45309"
PAPER = "#f1f5f9"
RULE = "#cbd5e1"

SYNC = BRAND
MTLS = "#0f766e"
PKI = AMBER
SEC = "#7c3aed"
TELE = "#64748b"
OK = "#15803d"
RHEL_RED = "#991b1b"

FONT = "Helvetica"

Z_EXT = ("#ffffff", "#94a3b8")
Z_HOST = ("#eff6ff", "#1d4ed8")
Z_POD = ("#f8fafc", "#3b82f6")
Z_DATA = ("#f0fdfa", "#14b8a6")
Z_PKI = ("#fffbeb", "#d97706")
Z_SEC = ("#f5f3ff", "#8b5cf6")
Z_NET = ("#f1f5f9", "#cbd5e1")
Z_RHEL = ("#fef2f2", "#dc2626")

AZ = "img/lib/azure2/"
ICON = {
    "browser": AZ + "general/Browser.svg",
    "vm": AZ + "compute/Virtual_Machine.svg",
    "k8s": AZ + "containers/Kubernetes_Services.svg",
    "acr": AZ + "containers/Container_Registries.svg",
    "worker": AZ + "other/Worker_Container_App.svg",
    "postgres": AZ + "databases/Azure_Database_PostgreSQL_Server.svg",
    "storage": AZ + "storage/Storage_Accounts.svg",
    "keyvault": AZ + "security/Key_Vaults.svg",
    "keys": AZ + "security/Keys.svg",
    "firewall": AZ + "networking/Firewalls.svg",
    "lb": AZ + "networking/Load_Balancers.svg",
    "vnet": AZ + "networking/Virtual_Networks.svg",
    "subnet": AZ + "networking/Subnet.svg",
    "users": AZ + "identity/Users.svg",
    "entra": AZ + "identity/Azure_Active_Directory.svg",
    "backup": AZ + "management_governance/Recovery_Services_Vaults.svg",
    "monitor": AZ + "management_governance/Monitor.svg",
    "loganalytics": AZ + "analytics/Log_Analytics_Workspaces.svg",
    "policy": AZ + "management_governance/Policy.svg",
}


def icon_style(key):
    return f"image;aspect=fixed;html=1;image={ICON[key]};"


def esc(s):
    return escape(s, quote=False)


class Page:
    def __init__(self, pid, name, w, h):
        self.pid, self.name, self.w, self.h = pid, name, w, h
        self.cells, self.n = [], 0

    def _id(self):
        self.n += 1
        return f"{self.pid}-{self.n:03d}"

    def vertex(self, x, y, w, h, value, style, parent="1"):
        cid = self._id()
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(value)} style={quoteattr(style)} vertex="1" parent="{parent}">'
            f'<mxGeometry x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" as="geometry"/></mxCell>'
        )
        return cid

    def edge(self, src, tgt, value="", style="", points=(), pos=0.0, off=(0, 0), parent="1"):
        cid = self._id()
        pts = "".join(f'<mxPoint x="{x:g}" y="{y:g}"/>' for x, y in points)
        arr = f'<Array as="points">{pts}</Array>' if points else ""
        offset = f'<mxPoint x="{off[0]:g}" y="{off[1]:g}" as="offset"/>' if off != (0, 0) else ""
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(value)} style={quoteattr(style)} edge="1" parent="{parent}" '
            f'source="{src}" target="{tgt}"><mxGeometry x="{pos:g}" relative="1" as="geometry">{arr}{offset}'
            f"</mxGeometry></mxCell>"
        )
        return cid

    def xml(self):
        return (
            f'<diagram id="{self.pid}" name={quoteattr(self.name)}>'
            f'<mxGraphModel dx="0" dy="0" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
            f'fold="1" page="1" pageScale="1" pageWidth="{self.w}" pageHeight="{self.h}" background="#ffffff" '
            f'math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
            + "".join(self.cells)
            + "</root></mxGraphModel></diagram>"
        )

    def header_bar(self, text, sub):
        self.vertex(0, 0, self.w * 0.62, 6, "", f"shape=rectangle;fillColor={INK};strokeColor=none;")
        self.vertex(self.w * 0.62, 0, self.w * 0.26, 6, "", f"shape=rectangle;fillColor={BRAND};strokeColor=none;")
        self.vertex(self.w * 0.88, 0, self.w * 0.12, 6, "", f"shape=rectangle;fillColor={AMBER};strokeColor=none;")
        self.vertex(
            24, 16, self.w - 48, 28, f"<b>{esc(text)}</b>",
            f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=21;fontColor={INK};",
        )
        self.vertex(
            24, 44, self.w - 48, 20, esc(sub),
            f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=12.5;fontColor={MUTED};",
        )

    def zone(self, x, y, w, h, title, sub="", colours=Z_NET, dashed=False, title_colour=INK, fs=13.5, icon=None):
        fill, stroke = colours
        pad_left = 44 if icon else 12
        value = f"<b>{esc(title)}</b>" + (
            f'<br><font style="font-size:{fs - 2.5:g}px" color="{MUTED}">{esc(sub)}</font>' if sub else ""
        )
        style = (
            f"rounded=1;absoluteArcSize=1;arcSize=14;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.5;align=left;verticalAlign=top;spacingLeft={pad_left};spacingTop=7;fontFamily={FONT};"
            f"fontSize={fs};fontColor={title_colour};" + ("dashed=1;dashPattern=8 4;" if dashed else "")
        )
        cid = self.vertex(x, y, w, h, value, style)
        if icon:
            self.vertex(x + 10, y + 8, 26, 26, "", icon_style(icon))
        return cid

    def card(self, x, y, w, h, icon, title, lines=(), fill="#ffffff", stroke=RULE, isz=36, fs=12):
        value = f'<font color="{INK}"><b>{esc(title)}</b></font>' + "".join(
            f'<br><font color="{MUTED}" style="font-size:{fs - 1.5:g}px">{esc(line)}</font>' for line in lines
        )
        style = (
            f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.2;align=left;verticalAlign=middle;spacingLeft={(isz + 16) if icon else 10};spacingRight=8;"
            f"fontFamily={FONT};fontSize={fs};fontColor={INK};"
        )
        cid = self.vertex(x, y, w, h, value, style)
        if icon:
            self.vertex(x + 10, y + (h - isz) / 2, isz, isz, "", icon_style(icon))
        return cid

    def pill(self, x, y, w, h, text, fill=BRAND, colour="#ffffff", fs=10.5):
        arc = "absoluteArcSize=1;arcSize=14;" if h > 42 else "arcSize=50;"
        return self.vertex(
            x, y, w, h, f"<b>{esc(text)}</b>",
            f"rounded=1;{arc}html=1;whiteSpace=wrap;spacing=8;fillColor={fill};strokeColor=none;fontColor={colour};"
            f"fontFamily={FONT};fontSize={fs};align=center;verticalAlign=middle;",
        )

    def flow(self, src, tgt, label="", colour=SYNC, kind="solid", exit=None, entry=None, points=(), width=2, fs=10.5, straight=False):
        style = (
            f"html=1;rounded=1;strokeColor={colour};strokeWidth={width};endArrow=block;endFill=1;endSize=7;"
            f"fontFamily={FONT};fontSize={fs};fontColor={INK};labelBackgroundColor=#ffffff;align=center;verticalAlign=middle;"
        )
        if not straight:
            style += "edgeStyle=orthogonalEdgeStyle;"
        if kind == "dashed":
            style += "dashed=1;dashPattern=8 5;"
        elif kind == "dotted":
            style += "dashed=1;dashPattern=2 4;"
        if exit:
            style += f"exitX={exit[0]};exitY={exit[1]};exitDx=0;exitDy=0;"
        if entry:
            style += f"entryX={entry[0]};entryY={entry[1]};entryDx=0;entryDy=0;"
        val = f'<font color="{colour}"><b>{esc(label)}</b></font>' if label else ""
        return self.edge(src, tgt, val, style, points=points)

    def legend(self, y, items):
        self.vertex(24, y, self.w - 48, 36, "", f"rounded=1;arcSize=12;fillColor={PAPER};strokeColor={RULE};strokeWidth=1;")
        x = 38
        for colour, label in items:
            self.vertex(x, y + 12, 22, 10, "", f"rounded=1;fillColor={colour};strokeColor=none;")
            w = max(95, len(label) * 6.4)
            self.vertex(x + 28, y + 7, w, 22, esc(label), f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=11;fontColor={INK};")
            x += w + 42


def page_rhel_podman():
    p = Page("op1", "01 RHEL 9 Rootless Podman Quadlet", 1420, 800)
    p.header_bar(
        "Palisade On-Premises — RHEL 9 Rootless Podman & systemd Quadlet Architecture",
        "Red Hat UBI 9 Minimal (FIPS-aligned) · SELinux Enforcing · firewalld · Podman Secrets (0400) · PostgreSQL 16 Two-Role RLS",
    )

    p.zone(24, 80, 264, 646, "Enterprise Network", "On-premises & air-gapped clients", Z_EXT)
    admins = p.card(40, 140, 232, 88, "browser", "Security Administrators", ("Web Console + REST API", "pal CLI over TLS :8443"))
    fleet = p.card(40, 256, 232, 106, "vm", "Windows Endpoint Fleet", ("GPO MST / MDM MSI deploy", "palisade-agent (Windows svc)", "mTLS client cert on :8444"))
    adcs = p.card(40, 390, 232, 92, "keyvault", "Enterprise PKI / AD CS", ("Issues Server TLS leaf cert", "Signs Agent Issuing CA"))
    ntp = p.card(40, 508, 232, 82, "monitor", "Internal NTP (chronyd)", ("UDP 123 time sync", "SNTP health check"))
    siem = p.card(40, 614, 232, 88, "loganalytics", "On-Prem SIEM / Syslog", ("journald -> rsyslog / OTLP", "Essential Eight retention"))

    p.zone(320, 80, 1076, 646, "RHEL 9 Host (SELinux Enforcing · FIPS 140-3 Mode · firewalld · Dedicated `palisade` Service User)", "loginctl enable-linger palisade · ~/.config/containers/systemd/*.container", Z_HOST, icon="vm")

    # Host Firewall & SELinux Perimeter
    p.zone(342, 142, 234, 558, "Host Perimeter Controls", "RHEL 9 Kernel & OS Layer", Z_RHEL, title_colour=RHEL_RED)
    fw = p.card(358, 206, 202, 118, "firewall", "firewalld Service", ("firewalld-palisade.xml", "Allow TCP 8443 (Admin)", "Allow TCP 8444 (Agent)", "Deny 5432 & 9464 ext."), stroke=RHEL_RED)
    p.card(358, 344, 202, 112, "policy", "SELinux Enforcing", ("Private volume relabel :Z", "container_file_t isolation", "Zero host root escape"), stroke=RHEL_RED)
    p.card(358, 476, 202, 102, "keys", "Podman Secret Store", ("mode=0400,uid=65532", "tls_key · db_runtime_pw", "db_owner_pw · pg_admin"), stroke=AMBER)
    p.pill(358, 598, 202, 82, "systemd User Manager\nAuto-start on boot\nWatchdog restart\njournald JSON logs", fill=INK, fs=10.5)

    # Podman Isolated Network
    p.zone(604, 142, 768, 408, "Rootless Podman Network: palisade-net (10.89.40.0/24 · DNS Enabled)", "deploy/on-prem/rhel-podman/palisade-net.network", Z_POD, icon="vnet")

    srv = p.card(626, 210, 348, 174, "worker", "palisade-server.container (UBI 9 Minimal)", (
        "Image: palisade-server:ubi9 (@sha256 pinned)",
        "User 65532:65532 · ReadOnly=true · DropCap=ALL",
        "Admin :8443 (TLS 1.2/1.3 · default / asd-strict)",
        "Agent :8444 (mTLS · client_ca_file verified)",
        "Metrics 127.0.0.1:9464 (loopback only)",
        "Exec: serve --config /etc/palisade/server.toml",
    ), stroke=BRAND)

    pg = p.card(1008, 210, 340, 174, "postgres", "palisade-postgres.container (RHEL 9 PG 16)", (
        "Image: registry.redhat.io/rhel9/postgresql-16",
        "Volume: ~/palisade/pgdata -> :Z (SELinux)",
        "TLS enabled (ssl=on, verify-full from server)",
        "Two-role split: palisade_owner + palisade_app",
        "FORCE ROW LEVEL SECURITY on all tables",
        "Not published on any host port",
    ), stroke=MTLS)

    p.card(626, 408, 348, 118, "keys", "Mounted Config & Secrets (Read-Only)", (
        "/etc/palisade/server.toml (:ro,Z)",
        "/etc/palisade/tls/{server.crt,agent-ca.crt,db-ca.crt}",
        "/run/secrets/{server.key,db-runtime.password} (0400)",
    ), fill="#fffbeb", stroke=AMBER, isz=30, fs=11)

    p.card(1008, 408, 340, 118, "backup", "Backup & Air-Gap Operations", (
        "pg_dump / pgBackRest -> encrypted off-box SAN",
        "airgap-bundle.sh OCI tarball + SHA256SUMS",
        "Offline `pal policy import` + `migrate verify`",
    ), fill="#f0fdfa", stroke=OK, isz=30, fs=11)

    # Bottom Ops bar inside host
    p.zone(604, 568, 768, 132, "Host-Local Diagnostics, Audit & Lifecycle", "Zero external cloud dependencies — 100% air-gap capable", Z_NET)
    p.card(626, 616, 348, 68, "monitor", "Local Metrics & Health Probes", ("https://127.0.0.1:9464/readyz (full indicators)", "palisade-server audit verify (SHA-256 chain)"), isz=28, fs=11)
    p.card(1008, 616, 340, 68, "acr", "Local / Air-Gapped Registry", ("Red Hat Quay / Harbor / podman load -i", "Signed digest upgrades via Quadlet reload"), isz=28, fs=11)

    p.flow(admins, fw, "HTTPS :8443", SYNC, exit=(1, 0.5), entry=(0, 0.25))
    p.flow(fleet, fw, "mTLS :8444", MTLS, exit=(1, 0.5), entry=(0, 0.7))
    p.flow(fw, srv, "8443 / 8444", SYNC, straight=True)
    p.flow(srv, pg, "TLS :5432", MTLS, straight=True)
    p.flow(adcs, srv, "Certs / CA", PKI, kind="dashed", exit=(1, 0.5), entry=(0, 0.8), points=[(302, 436), (302, 710), (590, 710), (590, 348)])
    p.flow(srv, ntp, "SNTP :123", TELE, kind="dotted", exit=(0.25, 1), entry=(1, 0.5), points=[(713, 558), (308, 558), (308, 549)])
    p.flow(srv, siem, "journald -> SIEM", TELE, kind="dashed", exit=(0.1, 1), entry=(1, 0.5), points=[(660, 718), (302, 718), (302, 658)])

    p.legend(744, [
        (SYNC, "Admin HTTPS :8443"),
        (MTLS, "Agent mTLS :8444 & PG TLS :5432"),
        (RHEL_RED, "RHEL firewalld & SELinux Enforcing"),
        (PKI, "Enterprise PKI & 0400 Podman Secrets"),
        (TELE, "journald -> SIEM & chronyd NTP"),
    ])
    return p


def page_vmware_tanzu():
    p = Page("op2", "02 VMware Tanzu TKG Architecture", 1420, 800)
    p.header_bar(
        "Palisade On-Premises — VMware Tanzu Kubernetes Grid (TKG / vSphere with Tanzu)",
        "Contour HTTPProxy TLS Passthrough (:8443 & :8444 mTLS) · Antrea NetworkPolicies · cert-manager · Harbor · vSphere CNS · Velero",
    )

    p.zone(24, 80, 256, 646, "Enterprise Edge & IAM", "On-premises network & PKI", Z_EXT)
    admins = p.card(40, 138, 224, 86, "browser", "Security Administrators", ("Web Console + REST API", "HTTPS :8443 via Contour"))
    fleet = p.card(40, 252, 224, 98, "vm", "Windows Endpoint Fleet", ("GPO / MDM deployed agents", "End-to-end mTLS :8444", "Client cert -> Agent CA"))
    pinniped = p.card(40, 376, 224, 90, "entra", "Enterprise IdP / Pinniped", ("OIDC / LDAP / AD FS", "Cluster & Console SSO"))
    harbor = p.card(40, 492, 224, 92, "acr", "Harbor Private Registry", ("Trivy vulnerability scan", "Cosign + @sha256 pinning"))
    s3 = p.card(40, 610, 224, 88, "storage", "On-Prem S3 / MinIO", ("Velero backup target", "Immutable audit archive"))

    p.zone(308, 80, 1088, 646, "VMware vSphere with Tanzu / TKG Workload Cluster (Antrea CNI · Restricted Pod Security)", "Kustomize overlay: deploy/on-prem/vmware-tanzu/", Z_HOST, icon="k8s")

    # Ingress tier: NSX ALB / Contour
    p.zone(330, 140, 272, 412, "Tanzu Ingress (tanzu-system-ingress)", "NSX Advanced LB (Avi) + Contour Envoy", Z_PKI, icon="lb")
    c_adm_p = p.card(346, 206, 240, 106, "lb", "HTTPProxy: palisade-admin", ("FQDN: palisade-admin.corp...", "tls.passthrough: true", "SNI -> palisade-admin:8443"), stroke=BRAND)
    c_agt_p = p.card(346, 330, 240, 112, "lb", "HTTPProxy: palisade-agent", ("FQDN: palisade-agent.corp...", "tls.passthrough: true", "SNI -> palisade-agent:8444", "mTLS never terminated at Envoy"), stroke=MTLS)
    p.pill(346, 462, 240, 70, "Why TLS Passthrough?\nPreserves rustls asd-strict P-384\nand mandatory client certs.", fill=INK, fs=10)

    # Namespace: palisade
    p.zone(626, 140, 746, 412, "Namespace: palisade (pod-security.kubernetes.io/enforce: restricted)", "Antrea CNI NetworkPolicies · PodDisruptionBudget (minAvailable: 1)", Z_POD, icon="subnet")

    pods = p.card(646, 204, 344, 174, "worker", "Deployment: palisade-server (2+ Replicas)", (
        "UID 65532 · readOnlyRootFilesystem: true",
        "seccompProfile: RuntimeDefault · drop ALL",
        "Projected Secret volume defaultMode: 0400",
        "Topology spread across ESXi worker hosts",
        "HTTPS probes: /healthz & /readyz (:8443)",
        "Separate Services: :8443, :8444, :9464",
    ), stroke=BRAND)

    pg = p.card(1018, 204, 334, 174, "postgres", "PostgreSQL 16 (vSphere CNS / DSM)", (
        "StatefulSet / VMware Data Services Manager",
        "StorageClass: vsphere-csi-sc (100Gi+)",
        "TLS ssl_min_protocol_version=TLSv1.2",
        "Antrea Policy: TCP 5432 from server ONLY",
        "palisade_app (NOBYPASSRLS) + FORCE RLS",
        "Migrations via gated K8s Job (palisade_owner)",
    ), stroke=MTLS)

    cm = p.card(646, 400, 344, 130, "keys", "cert-manager (Tanzu Package)", (
        "Certificate: palisade-server-tls (ECDSA P-384)",
        "SANs: admin + agent FQDNs · 90d rotation",
        "ClusterIssuer: Enterprise Vault / AD CS",
    ), fill="#fffbeb", stroke=AMBER, isz=32, fs=11)

    antrea = p.card(1018, 400, 334, 130, "policy", "Antrea CNI & Tanzu Data Protection", (
        "Antrea NetworkPolicy drops lateral PG traffic",
        "Velero Schedule: daily 02:00 + PG CHECKPOINT",
        "vSphere CSI volume snapshots -> S3/MinIO",
    ), fill="#f0fdfa", stroke=OK, isz=32, fs=11)

    # Bottom vSphere Infrastructure Layer
    p.zone(330, 568, 1042, 134, "VMware vSphere / SDDC Foundation", "ESXi HA Cluster · vSAN / CNS Storage · NSX-T Micro-Segmentation · Fluent Bit -> SIEM", Z_NET)
    p.card(348, 616, 318, 70, "storage", "vSphere CNS & vSAN", ("Encrypted datastore PVCs", "CSI snapshots for Velero"), isz=28, fs=11)
    p.card(692, 616, 320, 70, "loganalytics", "Fluent Bit / Tanzu Observability", ("JSON stderr logs -> SIEM / syslog", "Metrics scrape on :9464"), isz=28, fs=11)
    p.card(1038, 616, 316, 70, "backup", "Velero Restore & DR", ("30-day retention · tested restore drills", "Namespace + PVC atomic recovery"), isz=28, fs=11)

    p.flow(admins, c_adm_p, "HTTPS :443/8443", SYNC, straight=True)
    p.flow(fleet, c_agt_p, "mTLS :8444", MTLS, straight=True)
    p.flow(c_adm_p, pods, "TLS Pass :8443", SYNC, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(c_agt_p, pods, "mTLS Pass :8444", MTLS, exit=(1, 0.5), entry=(0, 0.7))
    p.flow(pods, pg, "TLS :5432", MTLS, straight=True)
    p.flow(cm, pods, "0400 TLS Secret", PKI, kind="dashed", straight=True)
    p.flow(harbor, pods, "Image Pull", SYNC, kind="dashed", exit=(1, 0.5), entry=(0, 0.9), points=[(292, 538), (292, 558), (610, 558), (610, 360)])
    p.flow(antrea, s3, "Velero Backup", OK, kind="dashed", exit=(1, 0.5), entry=(1, 0.5), points=[(1384, 465), (1384, 718), (288, 718), (288, 654)])
    p.flow(pinniped, pods, "OIDC", SEC, kind="dotted", exit=(1, 0.5), entry=(0, 0.8), points=[(298, 421), (298, 550), (606, 550), (606, 344)])

    p.legend(744, [
        (SYNC, "Admin TLS Passthrough & Harbor Pull"),
        (MTLS, "Agent mTLS Passthrough & PG TLS :5432"),
        (PKI, "cert-manager P-384 & Contour"),
        (OK, "Antrea Policy & Velero Backup"),
        (SEC, "Pinniped / Enterprise OIDC"),
    ])
    return p


def main():
    pages = [page_rhel_podman(), page_vmware_tanzu()]
    xml = '<mxfile host="app.diagrams.net" modified="2026-12-10T00:00:00.000Z" agent="palisade-drawio" version="24.0.0">'
    xml += "".join(p.xml() for p in pages)
    xml += "</mxfile>\n"
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(xml)
    print(f"Wrote {OUT} ({len(pages)} pages)")


if __name__ == "__main__":
    main()
