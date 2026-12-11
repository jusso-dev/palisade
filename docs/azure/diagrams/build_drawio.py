#!/usr/bin/env python3
"""Generates docs/azure/diagrams/palisade-azure.drawio: the Palisade on Microsoft
Azure reference architecture, network, identity, PROTECTED, pipeline, security
controls, and STRIDE threat model diagrams (7 pages), styled in the Kelpie
brand palette with official Microsoft Azure 2 icons.

Python 3 standard library only. Output is deterministic (sequential ids, no
timestamps), so the .drawio file diffs cleanly and opens for editing in
draw.io desktop or diagrams.net. Export to SVG and 2x PNG via export.sh.

Icons: official Microsoft Azure icons from draw.io's built-in Azure 2 library
(img/lib/azure2/...). Product names appear beside every icon.

Usage: python3 docs/azure/diagrams/build_drawio.py
"""
import os
from html import escape
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "palisade-azure.drawio")

# Kelpie-aligned brand palette (matching docs/design/style.css)
INK = "#0f172a"        # Deep operational navy
MUTED = "#475569"      # Slate muted text
BRAND = "#1d4ed8"      # Kelpie action blue
BRAND_DEEP = "#1e3a8a" # Deep royal navy
AMBER = "#b45309"      # Kelpie warm tan/amber accent
PAPER = "#f1f5f9"      # Cool slate tint
RULE = "#cbd5e1"       # Subtle border rule

# Semantic flow colours
SYNC = BRAND           # Admin HTTPS (:8443) / control flow
MTLS = "#0f766e"       # Windows Agent mTLS (:8444) / private DB TLS (:5432)
PKI = AMBER            # Key Vault PKI / policy signing / break-glass unlock
SEC = "#7c3aed"        # Entra ID / Managed Identity / RBAC
TELE = "#64748b"       # Log Analytics / App Insights / Sentinel
OK = "#15803d"         # Verified / pass
THREAT = "#dc2626"     # STRIDE threat vector badge

FONT = "Helvetica"

# Zone fills (Kelpie-harmonised trust boundaries)
Z_EXT = ("#ffffff", "#94a3b8")
Z_AZ = ("#eff6ff", "#3b82f6")
Z_VNET = ("#f8fafc", "#1d4ed8")
Z_SUBNET = ("#ffffff", "#93c5fd")
Z_PKI = ("#fffbeb", "#d97706")
Z_DATA = ("#f0fdfa", "#14b8a6")
Z_SEC = ("#f5f3ff", "#8b5cf6")
Z_NET = ("#f1f5f9", "#cbd5e1")
Z_WARN = ("#fef2f2", "#ef4444")

AZ = "img/lib/azure2/"
ICON = {
    "users": AZ + "identity/Users.svg",
    "entra": AZ + "identity/Azure_Active_Directory.svg",
    "appreg": AZ + "identity/App_Registrations.svg",
    "mi": AZ + "identity/Managed_Identities.svg",
    "ca": AZ + "security/Conditional_Access.svg",
    "mfa": AZ + "security/Multifactor_Authentication.svg",
    "aca_env": AZ + "other/Container_App_Environments.svg",
    "worker": AZ + "other/Worker_Container_App.svg",
    "acr": AZ + "containers/Container_Registries.svg",
    "postgres": AZ + "databases/Azure_Database_PostgreSQL_Server.svg",
    "storage": AZ + "storage/Storage_Accounts.svg",
    "container": AZ + "general/Storage_Container.svg",
    "keyvault": AZ + "security/Key_Vaults.svg",
    "keys": AZ + "security/Keys.svg",
    "defender": AZ + "security/Azure_Defender.svg",
    "sentinel": AZ + "security/Azure_Sentinel.svg",
    "appinsights": AZ + "devops/Application_Insights.svg",
    "loganalytics": AZ + "analytics/Log_Analytics_Workspaces.svg",
    "monitor": AZ + "management_governance/Monitor.svg",
    "vnet": AZ + "networking/Virtual_Networks.svg",
    "subnet": AZ + "networking/Subnet.svg",
    "pe": AZ + "networking/Private_Endpoint.svg",
    "dns": AZ + "networking/DNS_Zones.svg",
    "frontdoor": AZ + "networking/Front_Doors.svg",
    "waf": AZ + "networking/Web_Application_Firewall_Policies_WAF.svg",
    "appgw": AZ + "networking/Application_Gateways.svg",
    "firewall": AZ + "networking/Firewalls.svg",
    "nat": AZ + "networking/NAT.svg",
    "bastion": AZ + "networking/Bastions.svg",
    "lb": AZ + "networking/Load_Balancers.svg",
    "vm": AZ + "compute/Virtual_Machine.svg",
    "browser": AZ + "general/Browser.svg",
    "devops": AZ + "devops/Azure_DevOps.svg",
    "backup": AZ + "management_governance/Recovery_Services_Vaults.svg",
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
        # Kelpie-inspired top accent rule: deep navy -> action blue -> warm amber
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

    def card(
        self, x, y, w, h, icon, title, lines=(), fill="#ffffff", stroke=RULE,
        dashed=False, isz=36, fs=12, title_colour=INK
    ):
        value = f'<font color="{title_colour}"><b>{esc(title)}</b></font>' + "".join(
            f'<br><font color="{MUTED}" style="font-size:{fs - 1.5:g}px">{esc(line)}</font>' for line in lines
        )
        style = (
            f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.2;align=left;verticalAlign=middle;spacingLeft={(isz + 16) if icon else 10};spacingRight=8;"
            f"fontFamily={FONT};fontSize={fs};fontColor={INK};" + ("dashed=1;dashPattern=6 4;" if dashed else "")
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

    def badge(self, x, y, label, colour=THREAT, d=24, fs=10.5):
        return self.vertex(
            x, y, d, d, f"<b>{esc(label)}</b>",
            f"ellipse;html=1;fillColor={colour};strokeColor=#ffffff;strokeWidth=1.5;fontColor=#ffffff;"
            f"fontFamily={FONT};fontSize={fs};align=center;verticalAlign=middle;",
        )

    def flow(
        self, src, tgt, label="", colour=SYNC, kind="solid", exit=None, entry=None,
        points=(), pos=0.0, off=(0, 0), width=2, fs=10.5, straight=False, both=False
    ):
        style = (
            f"html=1;rounded=1;strokeColor={colour};strokeWidth={width};endArrow=block;endFill=1;endSize=7;"
            f"fontFamily={FONT};fontSize={fs};fontColor={INK};labelBackgroundColor=#ffffff;align=center;"
            f"verticalAlign=middle;"
        )
        if both:
            style += "startArrow=block;startFill=1;startSize=7;"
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
        return self.edge(src, tgt, val, style, points=points, pos=pos, off=off)

    def legend(self, y, items):
        self.vertex(
            24, y, self.w - 48, 36, "",
            f"rounded=1;arcSize=12;fillColor={PAPER};strokeColor={RULE};strokeWidth=1;",
        )
        x = 38
        for colour, label in items:
            self.vertex(x, y + 12, 22, 10, "", f"rounded=1;fillColor={colour};strokeColor=none;")
            w = max(95, len(label) * 6.4)
            self.vertex(
                x + 28, y + 7, w, 22, esc(label),
                f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=11;fontColor={INK};",
            )
            x += w + 42


# ---------------------------------------------------------------------------
# Page 1: Logical Architecture
# ---------------------------------------------------------------------------
def page_logical():
    p = Page("p1", "01 Logical Architecture", 1420, 820)
    p.header_bar(
        "Palisade on Microsoft Azure — Logical Architecture",
        "Dual-surface Rust server (Admin HTTPS :8443 + Agent mTLS :8444) · Private PostgreSQL 16 (Two-Role RLS) · Managed Identity RBAC",
    )

    # Left external column
    p.zone(24, 80, 260, 665, "Clients & Identity", "Customer endpoints & Entra ID", Z_EXT)
    admins = p.card(40, 134, 228, 86, "browser", "Security Administrators", ("Web Console + REST API", "pal CLI / GitOps CI/CD"))
    entra = p.card(40, 240, 228, 92, "entra", "Microsoft Entra ID", ("OIDC / SAML 2.0 SSO", "Conditional Access + MFA"))
    fleet = p.card(40, 358, 228, 104, "vm", "Windows Endpoint Fleet", ("palisade-agent (Windows svc)", "ETW + native CI compiler", "Client X.509 mTLS + DPAPI"))
    siem = p.card(40, 490, 228, 90, "sentinel", "Microsoft Sentinel / SIEM", ("Syslog / CEF / OTLP export", "Essential Eight evidence"))
    devops = p.card(40, 608, 228, 86, "devops", "CI/CD & Bicep Operator", ("az acr run (BuildKit)", "Immutable @sha256 deploy"))

    # Azure Subscription boundary
    p.zone(312, 80, 1084, 665, "Customer Azure Subscription (australiaeast / australiasoutheast)", "Resource Group: rg-palisade-<env> · deploy/azure/main.bicep", Z_AZ)

    # VNet Compute & Data
    p.zone(332, 136, 710, 444, "Virtual Network: palisade-<env>-vnet (10.70.0.0/16)", "Zero public database access · NSG micro-segmentation", Z_VNET, icon="vnet")

    # Apps subnet
    p.zone(352, 192, 336, 368, "apps-subnet (10.70.0.0/23)", "Container Apps Workload Profiles", Z_SUBNET, icon="aca_env")
    admin_app = p.card(368, 250, 304, 102, "worker", "palisade-<env>-admin", ("Rust axum + rustls (:8443 TLS)", "Console, REST API, Enrolment", "1.0 vCPU / 2 GiB · 1–5 replicas"), stroke=BRAND)
    agent_app = p.card(368, 372, 304, 104, "worker", "palisade-<env>-agent", ("Rust axum + rustls (:8444 mTLS)", "TCP passthrough · client cert auth", "1.0 vCPU / 2 GiB · 1–10 replicas"), stroke=MTLS)
    p.pill(368, 494, 304, 28, "InitContainer: chmod 0600 secrets -> emptyDir", fill=INK)
    p.pill(368, 526, 304, 24, "Same @sha256 image · UID 65532 · distroless", fill=PAPER, colour=INK, fs=10)

    # Data & Private Endpoints subnets
    p.zone(712, 192, 310, 174, "postgres-subnet (10.70.2.0/24)", "Delegated · pg-nsg (TCP 5432 only)", Z_DATA, icon="subnet")
    pg = p.card(728, 250, 278, 100, "postgres", "Azure Database for PostgreSQL 16", ("publicNetworkAccess: Disabled", "TLS verify-full · FORCE RLS", "palisade_app / palisade_owner"), stroke=MTLS)

    p.zone(712, 384, 310, 176, "private-endpoints-subnet (/24)", "pe-nsg (TCP 443 only)", Z_PKI, icon="pe")
    pe_blob = p.card(728, 440, 278, 52, "pe", "Blob Private Endpoint", ("privatelink.blob.core...",), isz=28, fs=11.5)
    pe_kv = p.card(728, 500, 278, 50, "pe", "Key Vault Private Endpoint", ("privatelink.vaultcore...",), isz=28, fs=11.5)

    # Right column inside subscription: Platform Services
    p.zone(1060, 136, 316, 444, "Managed Security & Storage", "Least-privilege Managed Identities", Z_PKI)
    kv = p.card(1076, 192, 284, 96, "keyvault", "Azure Key Vault Premium", ("RBAC-only · Purge Protection", "TLS, Issuing CA, Policy & Unlock", "MI: palisade-<env>-kv-secrets"), stroke=AMBER)
    st = p.card(1076, 306, 284, 96, "storage", "Azure Storage Account", ("Shared key disabled · Deny FW", "palisade-updates (TUF)", "palisade-audit-archive (14d SD)"), stroke=AMBER)
    acr = p.card(1076, 420, 284, 90, "acr", "Azure Container Registry", ("adminUserEnabled: false", "MI: palisade-<env>-acr-pull", "Pinned @sha256 digests"), stroke=BRAND)
    mi = p.card(1076, 520, 284, 48, "mi", "3 Plane-Separated MIs", ("acr-pull · kv-secrets · storage-mi",), isz=26, fs=11)

    # Bottom Observability strip inside subscription
    p.zone(332, 594, 1044, 134, "Observability & Diagnostics", "Out-of-band tamper-resistant audit & platform telemetry", Z_NET)
    la = p.card(352, 644, 320, 70, "loganalytics", "Log Analytics Workspace", ("palisade-<env>-logs (90–730d)", "JSON stdout, PG, Blob, KV AuditEvent"))
    ai = p.card(700, 644, 310, 70, "appinsights", "Application Insights", ("Workspace-backed telemetry", "Readiness & latency dashboards"))
    mon = p.card(1038, 644, 318, 70, "monitor", "Azure Monitor & Alerts", ("Clock skew, 5xx, RLS role alerts", "Export to Sentinel / SIEM"))

    # Flows
    p.flow(admins, admin_app, "HTTPS :8443", SYNC, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(entra, admin_app, "OIDC / SAML", SEC, kind="dashed", exit=(1, 0.5), entry=(0, 0.65))
    p.flow(fleet, agent_app, "mTLS :8444 (TCP)", MTLS, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(admin_app, pg, "TLS :5432", MTLS, exit=(1, 0.35), entry=(0, 0.35))
    p.flow(agent_app, pg, "TLS :5432", MTLS, exit=(1, 0.25), entry=(0, 0.72), points=[(694, 398), (694, 322)])
    p.flow(admin_app, pe_blob, "HTTPS :443", PKI, kind="dashed", exit=(1, 0.8), entry=(0, 0.5), points=[(698, 332), (698, 466)])
    p.flow(pe_blob, st, "Private Link", PKI, exit=(1, 0.5), entry=(0, 0.5), points=[(1040, 466), (1040, 354)])
    p.flow(pe_kv, kv, "Private Link", PKI, exit=(1, 0.5), entry=(0, 0.5), points=[(1048, 525), (1048, 240)])
    p.flow(devops, acr, "ACR BuildKit", SYNC, kind="dashed", exit=(1, 0.5), entry=(1, 0.5), points=[(296, 651), (296, 740), (1388, 740), (1388, 465)])
    p.flow(la, siem, "Audit / Telemetry", TELE, kind="dashed", exit=(0, 0.5), entry=(1, 0.5), points=[(306, 679), (306, 535)])
    p.flow(la, ai, "", TELE, straight=True)
    p.flow(ai, mon, "", TELE, straight=True)

    p.legend(762, [
        (SYNC, "Admin HTTPS :8443 / Build"),
        (MTLS, "Agent mTLS :8444 & PG TLS :5432"),
        (PKI, "Key Vault / Private Link Storage"),
        (SEC, "Entra ID / Managed Identity"),
        (TELE, "Diagnostics & SIEM"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 2: Network Topology & Data Flows
# ---------------------------------------------------------------------------
def page_network():
    p = Page("p2", "02 Network & Data Flows", 1420, 820)
    p.header_bar(
        "Palisade on Microsoft Azure — VNet Isolation & Network Data Flows",
        "Strict subnet delegation · NSG micro-segmentation (pg-nsg, pe-nsg) · TCP passthrough mTLS · Zero public DB exposure",
    )

    p.zone(24, 80, 260, 650, "Ingress & External Flows", "Zero plaintext listeners", Z_EXT)
    admin_src = p.card(40, 140, 228, 86, "browser", "Admin Workstations / CI", ("TLS 1.2 / 1.3 (rustls)", "Optional IP allow-list"))
    agent_src = p.card(40, 286, 228, 96, "vm", "Windows Agent Fleet", ("TCP 8444 end-to-end mTLS", "Client cert -> Agent CA", "No L7 TLS termination"))
    ntp = p.card(40, 444, 228, 84, "monitor", "NTP Time Sources", ("UDP 123 SNTP check", "ISM-0988 clock health"))
    idp = p.card(40, 580, 228, 86, "entra", "Entra ID / OIDC JWKS", ("Outbound HTTPS :443", "Token & metadata sync"))

    p.zone(316, 80, 1080, 650, "VNet: palisade-<env>-vnet (10.70.0.0/16)", "Private DNS Zones linked to VNet · No public IP on data tier", Z_VNET, icon="vnet")

    # Subnet 1: Apps
    p.zone(340, 140, 340, 420, "palisade-<env>-apps-subnet", "10.70.0.0/23 · Delegated Microsoft.App/environments", Z_SUBNET, icon="subnet")
    s_admin = p.card(356, 204, 308, 104, "worker", "palisade-<env>-admin", ("Bind 0.0.0.0:8443 (TLS)", "allowInsecure: false", "Metrics loopback 127.0.0.1:9464"), stroke=BRAND)
    s_agent = p.card(356, 326, 308, 104, "worker", "palisade-<env>-agent", ("Bind 0.0.0.0:8444 (mTLS)", "ACA transport: tcp", "End-to-end client cert verify"), stroke=MTLS)
    p.card(356, 448, 308, 94, "aca_env", "Service Endpoints Enabled", ("Microsoft.Storage", "Microsoft.KeyVault", "Private DNS resolution"), isz=30, fs=11.5)

    # Subnet 2: Postgres
    p.zone(720, 140, 320, 240, "palisade-<env>-postgres-subnet", "10.70.2.0/24 · NSG: palisade-<env>-pg-nsg", Z_DATA, icon="subnet")
    p.pill(736, 200, 288, 26, "P100 Allow TCP 5432 from 10.70.0.0/23", fill=OK, fs=10)
    p.pill(736, 232, 288, 26, "P4000 Deny VirtualNetwork Inbound (*)", fill=THREAT, fs=10)
    s_pg = p.card(736, 270, 288, 94, "postgres", "PostgreSQL 16 Flexible Server", ("publicNetworkAccess: Disabled", "require_secure_transport: ON", "ssl_min_protocol_version: TLSv1.2"), stroke=MTLS)

    # Subnet 3: Private Endpoints
    p.zone(720, 400, 320, 230, "palisade-<env>-private-endpoints", "10.70.3.0/24 · NSG: palisade-<env>-pe-nsg", Z_PKI, icon="pe")
    p.pill(736, 460, 288, 26, "P100 Allow TCP 443 from 10.70.0.0/23", fill=OK, fs=10)
    p.pill(736, 492, 288, 26, "P4000 Deny VirtualNetwork Inbound (*)", fill=THREAT, fs=10)
    s_pe = p.card(736, 530, 288, 84, "pe", "Private Endpoint NICs", ("Blob PE + Key Vault PE", "privateEndpointNetworkPolicies: On"), stroke=AMBER)

    # Private DNS + PaaS targets column
    p.zone(1076, 140, 298, 490, "Private DNS & PaaS Targets", "No public data-plane endpoints", Z_NET, icon="dns")
    dns1 = p.card(1092, 204, 266, 76, "dns", "privatelink.postgres...", ("database.azure.com", "Auto-linked to workload VNet"), isz=30, fs=11.5)
    dns2 = p.card(1092, 294, 266, 76, "dns", "privatelink.blob...", ("core.windows.net", "Storage FW defaultAction: Deny"), isz=30, fs=11.5)
    dns3 = p.card(1092, 384, 266, 76, "dns", "privatelink.vaultcore...", ("azure.net", "Key Vault RBAC + AuditEvent"), isz=30, fs=11.5)
    s_la = p.card(1092, 476, 266, 134, "loganalytics", "Platform Diagnostics", ("ContainerAppConsoleLogs", "PostgreSQLLogs", "StorageRead/Write/Delete", "Key Vault AuditEvent"), isz=32, fs=11.5)

    # Bottom summary bar
    p.pill(340, 658, 1034, 48, "Network Invariant: Zero public port 5432 · Zero shared storage keys · End-to-end TLS 1.2+ on every hop · mTLS preserved on TCP 8444", fill=INK, fs=11.5)

    p.flow(admin_src, s_admin, "TCP 8443 TLS", SYNC, exit=(1, 0.5), entry=(0, 0.45))
    p.flow(agent_src, s_agent, "TCP 8444 mTLS", MTLS, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s_admin, ntp, "UDP 123 SNTP", TELE, kind="dashed", exit=(0, 0.8), entry=(1, 0.5), points=[(302, 287), (302, 486)])
    p.flow(s_admin, idp, "TCP 443 HTTPS", SEC, kind="dashed", exit=(0.2, 1), entry=(1, 0.5), points=[(417, 623)])
    p.flow(s_admin, s_pg, "TCP 5432 TLS", MTLS, exit=(1, 0.5), entry=(0, 0.4))
    p.flow(s_agent, s_pg, "TCP 5432 TLS", MTLS, exit=(1, 0.4), entry=(0, 0.7), points=[(700, 368), (700, 336)])
    p.flow(s_admin, s_pe, "TCP 443", PKI, kind="dashed", exit=(1, 0.8), entry=(0, 0.4), points=[(694, 287), (694, 564)])
    p.flow(s_pg, dns1, "A record", TELE, kind="dotted", straight=True)
    p.flow(s_pe, dns2, "Private Link", PKI, kind="dotted", exit=(1, 0.3), entry=(0, 0.5))
    p.flow(s_pe, dns3, "Private Link", PKI, kind="dotted", exit=(1, 0.7), entry=(0, 0.5))

    p.legend(756, [
        (SYNC, "Admin HTTPS (:8443)"),
        (MTLS, "Agent mTLS (:8444) & PG TLS (:5432)"),
        (PKI, "Private Endpoints (:443)"),
        (OK, "Explicit NSG Allow Rule"),
        (THREAT, "Explicit NSG Deny Lateral"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 3: Identity, Authentication & Secret Separation
# ---------------------------------------------------------------------------
def page_identity():
    p = Page("p3", "03 Identity & Access", 1420, 820)
    p.header_bar(
        "Palisade on Microsoft Azure — Identity, Authentication & Secret Separation",
        "Entra ID SSO + Break-Glass Argon2id/TOTP · Agent X.509 mTLS · 3 Plane-Separated Managed Identities · PostgreSQL Two-Role RLS",
    )

    # Human & Agent Identities
    p.zone(24, 80, 330, 650, "1. Human & Device Principals", "Zero shared admin passwords", Z_SEC)
    entra = p.card(42, 138, 294, 96, "entra", "Microsoft Entra ID", ("OIDC / SAML 2.0 SSO", "Group claims -> Palisade RBAC", "tenant.settings.sso_only"), stroke=SEC)
    ca = p.card(42, 250, 294, 86, "ca", "Conditional Access + MFA", ("Phishing-resistant FIDO2", "Compliant admin devices"), stroke=SEC)
    bg = p.card(42, 352, 294, 96, "users", "Break-Glass Local Admin", ("palisade-server create-admin", "Argon2id (64 MiB) + RFC 6238 TOTP", "14-char min · __Host- cookies"), stroke=AMBER)
    agent = p.card(42, 466, 294, 114, "vm", "Enrolled Windows Agents", ("One-time registration code", "Issued X.509 device cert (enrol)", "Sealed DPAPI token & key store", "mTLS required on :8444"), stroke=MTLS)
    p.pill(42, 602, 294, 48, "Every write recorded in tamper-evident\nSHA-256 hash-chained admin audit log", fill=INK, fs=10.5)

    # Azure Workload Plane Separation
    p.zone(384, 80, 500, 650, "2. Azure Managed Identity Plane Separation", "Dedicated User-Assigned MIs — zero Contributor/Owner at runtime", Z_AZ)
    mi_acr = p.card(404, 144, 460, 102, "mi", "MI 1: palisade-<env>-acr-pull", ("Role: AcrPull (7f951dda-4ed3-4680-a7ca-43fe172d538d)", "Scope: Single ACR only · ACR adminUserEnabled = false", "Forbidden: AcrPush, AcrDelete, Contributor"), stroke=BRAND)
    mi_kv = p.card(404, 266, 460, 112, "mi", "MI 2: palisade-<env>-kv-secrets", ("Role: Key Vault Secrets User (4633458b-...)", "Scope: Single Purge-Protected Key Vault", "Materialised via initContainer -> 0600 files in emptyDir", "Secrets held in zeroizing Secret<Vec<u8>> buffers"), stroke=AMBER)
    mi_st = p.card(404, 398, 460, 112, "mi", "MI 3: palisade-<env>-storage-mi", ("Role: Storage Blob Data Contributor (ba92f5b4-...)", "Scope: ONLY palisade-updates & palisade-audit-archive", "Storage allowSharedKeyAccess = false", "Zero account-level or ARM control-plane grants"), stroke=MTLS)
    p.card(404, 534, 460, 174, "keys", "Fail-Closed Secret Hygiene (secret.rs)", (
        "1. Secrets accepted ONLY as file paths (*_file), never TOML literals",
        "2. Unix mode 0600/0400 enforced before bind (0644 refused fail-closed)",
        "3. PGPASSWORD / PGOPTIONS / PGSSL* env vars refused at startup",
        "4. Redacting logger masks tokens, Bearer, PEM keys automatically",
        "5. Zeroize-on-drop memory buffers prevent post-free leakage",
    ), fill="#fffbeb", stroke=AMBER, isz=34, fs=11.5)

    # PostgreSQL Two-Role RLS Boundary
    p.zone(914, 80, 482, 650, "3. PostgreSQL 16 Two-Role RLS Isolation", "ADR 0006 & ADR 0016 · Verified by `migrate verify`", Z_DATA)
    r_owner = p.card(934, 144, 442, 128, "postgres", "Migration Role: palisade_owner", (
        "NOSUPERUSER · NOBYPASSRLS · NOCREATEDB · NOCREATEROLE",
        "Owns database, `palisade` schema, and all tables",
        "Used ONLY by `palisade-server migrate up` during change windows",
        "Password NOT mounted on steady-state runtime pods (autoMigrate=false)",
    ), stroke=AMBER)
    r_app = p.card(934, 294, 442, 134, "postgres", "Runtime Role: palisade_app", (
        "Member of NOLOGIN group `palisade_runtime`",
        "Owns ZERO objects · cannot DISABLE or NO FORCE RLS",
        "Verified at startup & every 5s (else `database_role_unsafe` 503)",
        "Cannot alter `palisade.current_tenant_ids()` helper function",
    ), stroke=MTLS)
    r_rls = p.card(934, 450, 442, 144, "policy", "FORCE ROW LEVEL SECURITY Enforcement", (
        "Every tenant table: `tenant_id uuid NOT NULL` + `FORCE RLS`",
        "Policy: `tenant_id = ANY (palisade.current_tenant_ids())`",
        "Scope set via `Database::tenant_tx(scope)` -> `set_config(..., true)`",
        "Empty/unset scope returns 0 rows (fail-closed across pooled conns)",
        "Composite foreign keys include `tenant_id` (no cross-tenant FKs)",
    ), fill="#f0fdfa", stroke=MTLS, isz=34, fs=11.5)
    p.pill(934, 616, 442, 86, "Defence in Depth:\nEven an application-layer handler bug (missing WHERE)\ncannot read or mutate another tenant's policies or events.", fill=INK, fs=11.5)

    p.flow(entra, ca, "", SEC, straight=True)
    p.flow(entra, mi_acr, "", SEC, kind="dotted", exit=(1, 0.5), entry=(0, 0.5))
    p.flow(mi_kv, r_owner, "Migration Job Only", PKI, kind="dashed", exit=(1, 0.35), entry=(0, 0.5))
    p.flow(mi_kv, r_app, "Runtime Pool (TLS)", MTLS, exit=(1, 0.7), entry=(0, 0.5))
    p.flow(r_app, r_rls, "SET LOCAL tenant_ids", MTLS, straight=True)

    p.legend(756, [
        (SEC, "Entra ID / Conditional Access / MFA"),
        (BRAND, "ACR Pull Plane"),
        (PKI, "Key Vault & Migration Owner Plane"),
        (MTLS, "Runtime Agent mTLS & Postgres RLS"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 4: High-Assurance / PROTECTED Target Topology
# ---------------------------------------------------------------------------
def page_protected():
    p = Page("p4", "04 PROTECTED Hub-Spoke Topology", 1420, 820)
    p.header_bar(
        "Palisade on Microsoft Azure — High-Assurance / PROTECTED Target Topology",
        "Australian Government ISM / Essential Eight ML3 · Hub-and-Spoke Landing Zone · Internal ILB · WAF v2 · Azure Firewall · Sentinel",
    )

    # Edge / Internet
    p.zone(24, 80, 230, 650, "Untrusted / Branch", "Managed endpoints & ops", Z_EXT)
    ops = p.card(38, 138, 202, 88, "browser", "Agency Admins", ("Entra PIM + FIDO2 MFA", "HTTPS TLS 1.3 only"))
    win = p.card(38, 276, 202, 98, "vm", "Windows Fleet", ("Corporate WAN / VPN /", "ExpressRoute / Internet", "mTLS P-384 client cert"))
    breakglass = p.card(38, 434, 202, 94, "users", "Database Operators", ("Entra PIM JIT elevation", "Zero direct port 5432"))
    p.pill(38, 560, 202, 132, "PROTECTED Switches:\ninternalIngressOnly=true\nzoneRedundant=true\nenablePrivateEndpoints=true\ntlsProfile=asd-strict\nlogRetention=365+", fill=INK, fs=10.5)

    # Hub VNet
    p.zone(278, 80, 322, 650, "Customer Hub Landing Zone", "Central ingress, WAF, egress & Bastion", Z_PKI, icon="vnet")
    afd = p.card(294, 136, 290, 84, "frontdoor", "Front Door Premium / App GW", ("WAF v2 OWASP DRS 2.1 Prevention", "Private Link -> Internal ILB :8443"), stroke=BRAND)
    lb = p.card(294, 240, 290, 84, "lb", "Azure Standard LB (L4)", ("TCP 8444 passthrough to Agent", "Preserves rustls mTLS + P-384"), stroke=MTLS)
    fw = p.card(294, 344, 290, 86, "firewall", "Azure Firewall Premium", ("UDR 0.0.0.0/0 egress allow-list", "Entra JWKS, NTP, OCSP/CRL only"), stroke=AMBER)
    bastion = p.card(294, 450, 290, 82, "bastion", "Azure Bastion + Jump VM", ("Private psql / migrate up", "Session recording enabled"), stroke=SEC)
    sent = p.card(294, 554, 290, 152, "sentinel", "Microsoft Sentinel & AMPLS", (
        "Azure Monitor Private Link Scope",
        "365d hot + 7-year (2555d) archive",
        "ISM-0580 / Essential Eight audit",
        "CanNotDelete resource locks",
    ), stroke=TELE)

    # Spoke VNet
    p.zone(626, 80, 770, 650, "Palisade Workload Spoke VNet (10.70.0.0/16 — Peered to Hub)", "Zero public IPs · Zone-redundant across 3 Availability Zones (australiaeast)", Z_AZ, icon="vnet")

    p.zone(646, 138, 360, 316, "apps-subnet (10.70.0.0/23)", "Internal ILB · Zone-Redundant ACA", Z_SUBNET, icon="aca_env")
    p_adm = p.card(662, 198, 328, 96, "worker", "palisade-prod-admin (ILB)", ("2–5× 2.0 vCPU / 4 GiB", "tls.profile = asd-strict (P-384)", "AES-256-GCM-SHA384 only"), stroke=BRAND)
    p_agt = p.card(662, 314, 328, 120, "worker", "palisade-prod-agent (ILB)", ("2–10× 2.0 vCPU / 4 GiB", "TCP 8444 mTLS passthrough", "Mandatory client cert pinning", "Enforced non-root UID 65532"), stroke=MTLS)

    p.zone(1030, 138, 346, 200, "postgres-subnet (10.70.2.0/24)", "pg-nsg · GeneralPurpose ZoneRedundant", Z_DATA, icon="subnet")
    p_pg = p.card(1046, 198, 314, 122, "postgres", "PostgreSQL 16 ZoneRedundant HA", ("Standard_D2ds_v4 · 128 GiB", "35-day geo-redundant PITR", "Active standby in AZ2", "FORCE RLS + two-role split"), stroke=MTLS)

    p.zone(1030, 356, 346, 354, "private-endpoints-subnet (/24)", "pe-nsg · All PaaS public access Disabled", Z_PKI, icon="pe")
    p_kv = p.card(1046, 414, 314, 86, "keyvault", "Key Vault Premium (HSM PE)", ("FIPS 140-3 Level 3 HSM keys", "Purge protection + AuditEvent"), stroke=AMBER)
    p_st = p.card(1046, 514, 314, 86, "storage", "Storage ZRS / GZRS (Blob PE)", ("Immutable WORM audit archive", "Signed TUF update bundles"), stroke=AMBER)
    p_acr = p.card(1046, 612, 314, 82, "acr", "ACR Premium (Private Link)", ("Defender for Containers scan", "Immutable @sha256 tag lock"), stroke=BRAND)

    p.zone(646, 474, 360, 236, "Compliance & Assurance Controls", "ISM / Essential Eight ML3 alignment", Z_NET)
    p.card(662, 526, 328, 168, "policy", "Azure Policy & Defender Guardrails", (
        "• Require TLS 1.2+ & disallow public Storage/PG",
        "• Defender for Containers runtime & image scan",
        "• Monthly restore drills (docs/azure/operations-runbook.md)",
        "• Break-glass unlock tokens signed by offline/HSM key",
        "• Periodic `palisade-server audit verify` hash check",
    ), isz=30, fs=11)

    p.flow(ops, afd, "HTTPS", SYNC, straight=True)
    p.flow(win, lb, "mTLS :8444", MTLS, straight=True)
    p.flow(breakglass, bastion, "Bastion", SEC, straight=True)
    p.flow(afd, p_adm, "Private Link", SYNC, exit=(1, 0.5), entry=(0, 0.45))
    p.flow(lb, p_agt, "TCP :8444", MTLS, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(p_adm, fw, "Egress UDR", PKI, kind="dashed", exit=(0, 0.8), entry=(1, 0.5), points=[(610, 275), (610, 387)])
    p.flow(bastion, p_pg, "psql :5432", SEC, kind="dashed", exit=(1, 0.5), entry=(0, 0.85), points=[(616, 491), (616, 464), (1018, 464), (1018, 302)])
    p.flow(p_adm, p_pg, "TLS :5432", MTLS, exit=(1, 0.5), entry=(0, 0.4))
    p.flow(p_agt, p_pg, "TLS :5432", MTLS, exit=(1, 0.35), entry=(0, 0.7), points=[(1016, 356), (1016, 283)])
    p.flow(p_adm, p_kv, "PE :443", PKI, kind="dashed", exit=(1, 0.85), entry=(0, 0.5), points=[(1012, 280), (1012, 457)])

    p.legend(756, [
        (SYNC, "WAF v2 -> Internal Admin ILB"),
        (MTLS, "L4 TCP Passthrough mTLS (:8444) & HA PG"),
        (PKI, "Private Endpoints & Firewall UDR"),
        (SEC, "Bastion JIT Admin"),
        (TELE, "AMPLS & Sentinel 7-yr"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 5: Build, Bicep IaC & Safe Upgrade Pipeline
# ---------------------------------------------------------------------------
def page_pipeline():
    p = Page("p5", "05 Deployment Pipeline", 1420, 740)
    p.header_bar(
        "Palisade on Microsoft Azure — Build, Bicep IaC & Safe Upgrade Pipeline",
        "Zero local Docker · ACR Tasks BuildKit (linux/amd64) · Immutable @sha256 pinning · Controlled forward-only sqlx migrations",
    )

    p.zone(24, 84, 1372, 250, "Stage 1 — Reproducible Build, Digest Pinning & Preflight", "deploy/azure/deploy.sh & Deploy-PalisadeAzure.ps1", Z_AZ)
    s1 = p.card(46, 148, 236, 154, "devops", "1. Source & Cargo Lock", ("Pinned rust-toolchain.toml", "cargo build --locked --release", "deploy/container/Containerfile", "Target: distroless (nonroot)"), stroke=BRAND)
    s2 = p.card(318, 148, 246, 154, "acr", "2. ACR Tasks BuildKit", ("az acr run --platform linux/amd64", "deploy/azure/acr-build.yaml", "DOCKER_BUILDKIT=1 in Azure", "adminUserEnabled: false"), stroke=BRAND)
    s3 = p.card(600, 148, 246, 154, "defender", "3. Digest Pin & Scan", ("Resolve @sha256:<64-hex>", "Reject floating :latest tags", "Defender / Trivy CVE scan", "SBOM attestation (xtask)"), stroke=AMBER)
    s4 = p.card(882, 148, 236, 154, "policy", "4. Bicep What-If Gate", ("az deployment group what-if", "Zero-warning main.bicep", "Validates NSGs & RBAC diff", "Operator approval gate"), stroke=SEC)
    s5 = p.card(1154, 148, 220, 154, "keyvault", "5. Secrets & PKI Check", ("SANs cover admin & agent", "0600 file mode verified", "PG runtime != owner role", "Zero secrets in CLI/TOML"), stroke=AMBER)

    p.zone(24, 366, 1372, 272, "Stage 2 — Controlled Schema Migration, Zero-Downtime Rollout & Verification", "Forward-only sqlx migrations · Dual-surface revision cutover", Z_DATA)
    r1 = p.card(46, 434, 246, 174, "postgres", "6. Bootstrap & Migrate Up", ("bootstrap-postgres.sh (once)", "palisade-server migrate up", "Runs as palisade_owner role", "SHA-384 migration checksums", "palisade-server migrate verify"), stroke=MTLS)
    r2 = p.card(330, 434, 254, 174, "worker", "7. InitContainer + Admin App", ("initContainer: chmod 0600", "Renders runtime server.toml", "New ACA revision on :8443", "Startup /healthz + /readyz", "Traffic shifts only if Ready"), stroke=BRAND)
    r3 = p.card(622, 434, 254, 174, "worker", "8. Agent mTLS Rollout", ("Same @sha256 digest", "New ACA revision on :8444", "TCP passthrough preserved", "Graceful drain (30s GOAWAY)", "Zero dropped check-ins"), stroke=MTLS)
    r4 = p.card(914, 434, 236, 174, "monitor", "9. 14-Point verify.sh", ("PG publicAccess=Disabled", "pg-nsg + pe-nsg verified", "Storage sharedKey=false", "Digest pin & Running status", "Test-PalisadeAzure.ps1"), stroke=OK)
    r5 = p.card(1188, 434, 188, 174, "backup", "10. Rollback Safety", ("Previous ACA revision kept", "Expand/contract migrations", "35d PITR PostgreSQL backup", "Instant digest re-pin"), stroke=TELE)

    p.flow(s1, s2, "", SYNC, straight=True)
    p.flow(s2, s3, "", SYNC, straight=True)
    p.flow(s3, s4, "", PKI, straight=True)
    p.flow(s4, s5, "", SEC, straight=True)
    p.flow(s5, r1, "Approved", OK, exit=(0.5, 1), entry=(0.5, 0), points=[(1264, 350), (169, 350)])
    p.flow(r1, r2, "Schema OK", MTLS, straight=True)
    p.flow(r2, r3, "Admin Ready", SYNC, straight=True)
    p.flow(r3, r4, "Agent Ready", MTLS, straight=True)
    p.flow(r4, r5, "14/14 Pass", OK, straight=True)

    p.legend(676, [
        (SYNC, "Build & Admin Cutover"),
        (PKI, "Supply Chain & Secret Gates"),
        (MTLS, "Database Migration & Agent mTLS"),
        (OK, "Automated Verification Pass"),
        (TELE, "Rollback & PITR"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 6: Security Controls, Cryptography & Audit Chain
# ---------------------------------------------------------------------------
def page_security():
    p = Page("p6", "06 Security & Crypto Controls", 1420, 780)
    p.header_bar(
        "Palisade on Microsoft Azure — Cryptographic, Runtime & Tamper-Protection Controls",
        "rustls ASD-strict P-384 · Signed policy bundles · Break-glass OTP unlock · Append-only SHA-256 audit chain",
    )

    p.zone(24, 84, 430, 610, "Transport & Endpoint Cryptography", "End-to-end verification — zero plaintext", Z_AZ)
    c1 = p.card(42, 144, 394, 118, "keys", "rustls Explicit Cipher Allowlist (ADR 0008)", (
        "• default: AES-256/128-GCM, X25519/P-256/P-384",
        "• asd-strict: TLS 1.2/1.3 AES-256-GCM-SHA384 + P-384 only",
        "• ChaCha20 excluded; TLS 1.0/1.1 non-existent in rustls",
        "• ALPN h2 / http/1.1 pinned per connection",
    ), stroke=BRAND)
    c2 = p.card(42, 282, 394, 126, "vm", "Windows Agent Endpoint Hardening", (
        "• Enrolment & proxy secrets sealed via machine DPAPI",
        "• Signed policy bundles verified against SignedTrustSet",
        "• Break-glass stop/uninstall requires signed UNLOCK_TOKEN",
        "• Custom directory DACL (SYSTEM + Admins only)",
    ), stroke=MTLS)
    c3 = p.card(42, 428, 394, 118, "monitor", "SNTP Clock Integrity (ISM-0988)", (
        "• Polls configured NTP servers every 64s",
        "• Reports clock_offset (>1000ms) on metrics /readyz",
        "• Protects TOTP MFA, cert validity, & audit timestamps",
    ), stroke=TELE)
    p.pill(42, 568, 394, 102, "HTTP Hardening Stack (http.rs & console.rs):\nCSP zero-inline · X-Frame-Options: DENY · nosniff\nRFC 9457 Problem Details (no stack leaks)\nBody caps (16 MiB admin / 8 MiB agent) · Panic guard", fill=INK, fs=10.5)

    p.zone(486, 84, 444, 610, "Key Vault HSM & Signing Lifecycle", "Separation of signing keys from runtime exposure", Z_PKI)
    k1 = p.card(504, 144, 408, 124, "keyvault", "Azure Key Vault Premium (Purge-Protected)", (
        "• RBAC-only authorization (no legacy access policies)",
        "• Soft-delete 90d + irreversible purge protection",
        "• AuditEvent diagnostic logs streamed to Log Analytics",
        "• Private Endpoint removes all public vault exposure",
    ), stroke=AMBER)
    k2 = p.card(504, 288, 408, 126, "keys", "Palisade Key Domains (Domain Separation)", (
        "• Server TLS Identity (P-384 leaf covering admin+agent SANs)",
        "• Agent Issuing CA (issues device mTLS certs on enrol)",
        "• PolicySigning key (signs policy bundles & CONFIGFILE)",
        "• Unlock key (signs time-limited per-device break-glass OTP)",
    ), stroke=AMBER)
    k3 = p.card(504, 434, 408, 120, "storage", "Signed Updates & Evidence Archive", (
        "• Private Blob container: palisade-updates (TUF ADR 0020)",
        "• Private Blob container: palisade-audit-archive (14d SD)",
        "• allowSharedKeyAccess: false · allowBlobPublicAccess: false",
        "• Container-scoped MI RBAC (zero account keys)",
    ), stroke=AMBER)
    p.pill(504, 576, 408, 94, "Zeroize-on-Drop Memory Safety:\nAll key bytes loaded from 0600 files into Secret<Vec<u8>>.\nDebug/Display always emit [REDACTED]; log redactor strips\nBearer, Basic, pal_ tokens & PEM blocks on stderr.", fill=AMBER, fs=10.5)

    p.zone(962, 84, 434, 610, "Data Isolation & Tamper-Evident Audit", "PostgreSQL 16 FORCE RLS + SHA-256 Hash Chain", Z_DATA)
    d1 = p.card(980, 144, 398, 132, "postgres", "Multi-Tenant Row-Level Security (RLS)", (
        "• Shared schema with mandatory `tenant_id uuid NOT NULL`",
        "• `FORCE ROW LEVEL SECURITY` applies even to table owner",
        "• Runtime `palisade_app` is NOSUPERUSER NOBYPASSRLS",
        "• `migrate verify` continuously checks every table & FK",
    ), stroke=MTLS)
    d2 = p.card(980, 296, 398, 126, "loganalytics", "Tamper-Evident Admin Audit Chain", (
        "• Append-only audit records with cryptographic SHA-256 chain",
        "• Verified offline/scheduled via `palisade-server audit verify`",
        "• Dual-review guardrails (G001–G019) for rule approval",
        "• Out-of-band JSON logs shipped to Log Analytics / Sentinel",
    ), stroke=TELE)
    d3 = p.card(980, 442, 398, 114, "backup", "Backup, Retention & Recovery", (
        "• PostgreSQL 7–35d automated PITR (+ geo-redundant HA)",
        "• Log Analytics 365d hot + 7-year ISM archive tier",
        "• Regular restore drills documented in operations-runbook.md",
    ), stroke=OK)
    p.pill(980, 576, 398, 94, "Australian Essential Eight (ML1–ML3) Alignment:\nApplication allowlisting policy compilation, signed updates,\n12-month+ searchable event retention, dual-control approvals,\nand ISM-0988 / ISM-1471 / ISM-1582 / ISM-1660 guardrails.", fill=BRAND_DEEP, fs=10.5)

    p.flow(c1, k1, "0600 key load", PKI, kind="dashed", straight=True)
    p.flow(k2, c2, "Signed bundles", PKI, kind="dashed", exit=(0, 0.5), entry=(1, 0.5))
    p.flow(k1, d1, "DB creds (TLS)", MTLS, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(d1, d2, "Hash chain", TELE, straight=True)

    p.legend(718, [
        (BRAND, "TLS / HTTP Controls"),
        (AMBER, "Key Vault HSM & Signing"),
        (MTLS, "Agent mTLS & Postgres RLS"),
        (TELE, "Audit Chain & SIEM"),
        (OK, "PITR & Restore Drills"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 7: STRIDE Threat Model & Trust Boundaries
# ---------------------------------------------------------------------------
def page_threat():
    p = Page("p7", "07 STRIDE Threat Model", 1420, 820)
    p.header_bar(
        "Palisade on Microsoft Azure — STRIDE Threat Model & Trust Boundaries",
        "Trust boundaries TB-1 to TB-8 · Threat vectors T1–T11 mapped to Azure & palisade-server mitigations (see docs/azure/threat-model.md)",
    )

    # TB-1 External
    p.zone(24, 84, 224, 640, "TB-1: Untrusted Edge", "Internet / Branch / CI", Z_WARN, dashed=True, title_colour=THREAT)
    e1 = p.card(38, 146, 196, 86, "browser", "Admin / Browser", ("Session, CSRF, XSS", "DDoS / body flood"), isz=30, fs=11)
    p.badge(216, 138, "T1")
    e2 = p.card(38, 256, 196, 86, "entra", "Entra ID / Auth", ("Phishing / replay", "Bootstrap hijack"), isz=30, fs=11)
    p.badge(216, 248, "T2")
    p.badge(188, 248, "T11")
    e3 = p.card(38, 366, 196, 94, "vm", "Windows Endpoints", ("Rogue agent spoof", "Cert theft / tamper"), isz=30, fs=11)
    p.badge(216, 358, "T5")
    e4 = p.card(38, 488, 196, 94, "devops", "Build & Registry", ("Poisoned image", "Floating :latest tag"), isz=30, fs=11)
    p.badge(216, 480, "T9")

    # TB-2 Ingress
    p.zone(274, 84, 214, 640, "TB-2: Edge / Ingress", "WAF v2 + L4 TCP", Z_AZ, dashed=True, title_colour=BRAND)
    i1 = p.card(288, 152, 186, 108, "waf", "Admin TLS Edge", ("WAF OWASP DRS 2.1", "allowInsecure: false", "IP allow-list / ILB"), isz=30, fs=11)
    i2 = p.card(288, 366, 186, 114, "lb", "Agent TCP Edge", ("TCP 8444 passthrough", "Zero L7 TLS strip", "rustls mTLS check"), isz=30, fs=11)
    p.pill(288, 530, 186, 162, "TB-2 Mitigations:\n• TLS 1.2+ / asd-strict\n• 16 MiB / 8 MiB caps\n• Strict CSP + DENY\n• __Host- cookies\n• Trusted proxy CIDRs", fill=BRAND_DEEP, fs=10)

    # TB-3 Split-Surface Compute
    p.zone(514, 84, 294, 404, "TB-3: Split Compute (/23)", "UID 65532 · distroless · ReadOnly", Z_SUBNET, dashed=True, title_colour=INK)
    c_adm = p.card(530, 146, 262, 114, "worker", "palisade-<env>-admin", ("RBAC + tenant isolation", "Argon2id + TOTP MFA", "Zero DB owner password"), isz=32, fs=11, stroke=BRAND)
    p.badge(774, 138, "T3")
    c_agt = p.card(530, 286, 262, 114, "worker", "palisade-<env>-agent", ("Mandatory client cert", "Zero admin routes exposed", "0600 secrets in emptyDir"), isz=32, fs=11, stroke=MTLS)
    p.badge(774, 278, "T10")
    p.pill(530, 418, 262, 54, "Zeroize Secret<T> + Redacting JSON Logger", fill=INK, fs=10.5)

    # TB-8 Supply Chain under TB-3
    p.zone(514, 504, 294, 220, "TB-8: Supply Chain", "Private ACR (No Admin User)", Z_NET, dashed=True)
    c_acr = p.card(530, 560, 262, 142, "acr", "Private ACR + AcrPull MI", ("adminUserEnabled: false", "Immutable @sha256 only", "BuildKit in Azure", "Defender container scan"), isz=32, fs=11, stroke=BRAND)

    # TB-4 Private Database
    p.zone(834, 84, 268, 290, "TB-4: Private DB (/24)", "pg-nsg · No Public IP", Z_DATA, dashed=True, title_colour=MTLS)
    d_pg = p.card(848, 146, 240, 208, "postgres", "PostgreSQL 16 (RLS)", (
        "publicNetworkAccess: Off",
        "pg-nsg: 5432 apps only",
        "palisade_app NOBYPASSRLS",
        "FORCE RLS on all tables",
        "SHA-256 audit hash chain",
        "TLS verify-full",
    ), isz=32, fs=11, stroke=MTLS)
    p.badge(1070, 138, "T4")

    # TB-5 Private Endpoints
    p.zone(834, 394, 268, 160, "TB-5: Private Endpoints", "pe-nsg (TCP 443 only)", Z_PKI, dashed=True, title_colour=AMBER)
    d_pe = p.card(848, 452, 240, 86, "pe", "Blob & Key Vault PEs", ("DenyOtherVnetInbound", "Private DNS resolution"), isz=30, fs=11, stroke=AMBER)

    # TB-6 Storage & TB-7 Key Vault
    p.zone(1126, 84, 270, 290, "TB-7: HSM Key Vault", "RBAC-Only · Purge Protected", Z_PKI, dashed=True, title_colour=AMBER)
    d_kv = p.card(1140, 146, 242, 208, "keyvault", "Azure Key Vault Premium", (
        "HSM-backed signing keys",
        "Policy & Unlock isolation",
        "KV Secrets User MI only",
        "AuditEvent -> Log Analytics",
        "90d soft-delete + purge lock",
    ), isz=32, fs=11, stroke=AMBER)
    p.badge(1364, 138, "T7")

    p.zone(1126, 394, 270, 160, "TB-6: Private Storage", "Shared Key Disabled", Z_PKI, dashed=True, title_colour=AMBER)
    d_st = p.card(1140, 452, 242, 86, "storage", "TUF & Audit Archive", ("Container-scoped MI RBAC", "14d soft delete · WORM"), isz=30, fs=11, stroke=AMBER)
    p.badge(1364, 444, "T6")

    # Out-of-band Logging
    p.zone(834, 574, 562, 150, "Out-of-Band Audit & Telemetry (Repudiation Mitigation)", "Log Analytics + Application Insights + Sentinel", Z_NET, dashed=True)
    d_la = p.card(850, 628, 530, 80, "loganalytics", "Immutable External Log Sink (90–730d + 7-yr Archive)", ("Container JSON logs, PG logs, Storage R/W/D, Key Vault AuditEvent · CanNotDelete locks",), isz=34, fs=11)
    p.badge(1364, 620, "T8")

    # Flows
    p.flow(e1, i1, "HTTPS", SYNC, straight=True)
    p.flow(e2, i1, "OIDC/SAML", SEC, kind="dashed", exit=(1, 0.5), entry=(0, 0.8))
    p.flow(e3, i2, "mTLS", MTLS, straight=True)
    p.flow(e4, c_acr, "BuildKit", SYNC, kind="dashed", exit=(1, 0.5), entry=(0, 0.5), points=[(260, 535), (260, 712), (502, 712), (502, 631)])
    p.flow(i1, c_adm, ":8443", SYNC, straight=True)
    p.flow(i2, c_agt, ":8444", MTLS, straight=True)
    p.flow(c_adm, d_pg, "TLS :5432", MTLS, exit=(1, 0.4), entry=(0, 0.35))
    p.flow(c_agt, d_pg, "TLS :5432", MTLS, exit=(1, 0.4), entry=(0, 0.7), points=[(820, 331), (820, 290)])
    p.flow(c_adm, d_pe, "PE :443", PKI, kind="dashed", exit=(1, 0.8), entry=(0, 0.5), points=[(816, 237), (816, 495)])
    p.flow(d_pe, d_kv, "", PKI, exit=(1, 0.3), entry=(0, 0.8))
    p.flow(d_pe, d_st, "", PKI, straight=True)
    p.flow(d_pg, d_la, "Logs", TELE, kind="dotted", exit=(0.5, 1), entry=(0.25, 0), points=[(968, 382), (826, 382), (826, 600), (982, 600)])

    p.legend(756, [
        (THREAT, "T1–T11 STRIDE Threat Vector Badge"),
        (SYNC, "Admin / Supply Chain Flow"),
        (MTLS, "mTLS & Private DB TLS"),
        (PKI, "Key Vault & Private Link"),
        (TELE, "Out-of-Band Audit Sink"),
    ])
    return p


def main():
    pages = [
        page_logical(),
        page_network(),
        page_identity(),
        page_protected(),
        page_pipeline(),
        page_security(),
        page_threat(),
    ]
    xml = '<mxfile host="app.diagrams.net" modified="2026-12-10T00:00:00.000Z" agent="palisade-drawio" version="24.0.0">'
    xml += "".join(p.xml() for p in pages)
    xml += "</mxfile>\n"
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(xml)
    print(f"Wrote {OUT} ({len(pages)} pages)")


if __name__ == "__main__":
    main()
