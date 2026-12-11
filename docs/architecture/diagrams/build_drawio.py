#!/usr/bin/env python3
"""Generates docs/architecture/diagrams/palisade-architecture.drawio:
  Page 1: 01-system-architecture        — End-to-End Palisade System Architecture
  Page 2: 02-enforcement-and-containment — Pre-Execution Enforcement, Script Control & Containment Pipeline
  Page 3: 03-elevation-and-developer-trust — Privilege Elevation Broker & Trusted Developer Workstations
  Page 4: 04-policy-as-code-and-gitops   — Policy-as-Code, Static Lint, Simulation & GitOps Rollout
  Page 5: 05-stride-threat-model         — STRIDE Threat Model & Trust Boundaries (TB-1..TB-7)
  Page 6: 06-bypass-attack-trees         — Application Control Bypass Attack Trees & Mitigations

Python 3 standard library only. Output is deterministic (sequential IDs, no
timestamps), so the .drawio workbook diffs cleanly and opens for editing in
draw.io desktop or diagrams.net. Export to SVG and 2x PNG via export.sh.

Styled in the Palisade Kelpie documentation palette (#0f172a navy, #1d4ed8
action blue, #b45309 warm amber, #0f766e teal, #7c3aed violet, #dc2626 threat).
"""
import os
from html import escape
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "palisade-architecture.drawio")

# Kelpie documentation palette
INK = "#0f172a"        # Deep operational navy
MUTED = "#475569"      # Slate muted text
BRAND = "#1d4ed8"      # Kelpie action blue
BRAND_DEEP = "#1e3a8a" # Deep royal navy
AMBER = "#b45309"      # Warm amber / PKI / signing
PAPER = "#f1f5f9"      # Cool slate tint
RULE = "#cbd5e1"       # Subtle border rule

# Semantic flow colours
SYNC = BRAND           # Admin HTTPS (:8443) / control plane / policy flow
MTLS = "#0f766e"       # Agent mTLS (:8444) / DB TLS (:5432) / kernel IPC
PKI = AMBER            # Cryptographic signing / PKI / offline C-R / TUF
SEC = "#7c3aed"        # Identity / RBAC / MFA / elevation broker
TELE = "#64748b"       # Telemetry / SIEM / OTLP / audit logs
OK = "#15803d"         # Verified / enforced / mitigation
THREAT = "#dc2626"     # STRIDE threat vector / attack tree root

FONT = "Helvetica"

# Trust-boundary & zone fills (fill, stroke)
Z_EXT = ("#ffffff", "#94a3b8")
Z_BLUE = ("#eff6ff", "#3b82f6")
Z_NAVY = ("#f8fafc", "#1d4ed8")
Z_TEAL = ("#f0fdfa", "#0f766e")
Z_AMBER = ("#fffbeb", "#d97706")
Z_VIOLET = ("#f5f3ff", "#7c3aed")
Z_SLATE = ("#f1f5f9", "#cbd5e1")
Z_RED = ("#fef2f2", "#dc2626")
Z_GREEN = ("#f0fdf4", "#15803d")


def esc(s: str) -> str:
    return escape(s, quote=False)


class Page:
    def __init__(self, pid: str, name: str, w: int, h: int):
        self.pid, self.name, self.w, self.h = pid, name, w, h
        self.cells: list[str] = []
        self.n = 0

    def _id(self) -> str:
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

    def xml(self) -> str:
        return (
            f'<diagram id="{self.pid}" name={quoteattr(self.name)}>'
            f'<mxGraphModel dx="0" dy="0" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
            f'fold="1" page="1" pageScale="1" pageWidth="{self.w}" pageHeight="{self.h}" background="#ffffff" '
            f'math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
            + "".join(self.cells)
            + "</root></mxGraphModel></diagram>"
        )

    def header_bar(self, title: str, sub: str):
        self.vertex(0, 0, self.w * 0.62, 6, "", f"shape=rectangle;fillColor={INK};strokeColor=none;")
        self.vertex(self.w * 0.62, 0, self.w * 0.26, 6, "", f"shape=rectangle;fillColor={BRAND};strokeColor=none;")
        self.vertex(self.w * 0.88, 0, self.w * 0.12, 6, "", f"shape=rectangle;fillColor={AMBER};strokeColor=none;")
        self.vertex(
            24, 16, self.w - 48, 28, f"<b>{esc(title)}</b>",
            f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=21;fontColor={INK};",
        )
        self.vertex(
            24, 44, self.w - 48, 20, esc(sub),
            f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=12.5;fontColor={MUTED};",
        )

    def zone(self, x, y, w, h, title, sub="", colours=Z_SLATE, dashed=False, title_colour=INK, fs=13.5, tag=None, tag_colour=INK):
        fill, stroke = colours
        value = f"<b>{esc(title)}</b>" + (
            f'<br><font style="font-size:{fs - 2.5:g}px" color="{MUTED}">{esc(sub)}</font>' if sub else ""
        )
        style = (
            f"rounded=1;absoluteArcSize=1;arcSize=14;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.6;align=left;verticalAlign=top;spacingLeft=12;spacingTop=8;fontFamily={FONT};"
            f"fontSize={fs};fontColor={title_colour};" + ("dashed=1;dashPattern=8 4;" if dashed else "")
        )
        cid = self.vertex(x, y, w, h, value, style)
        if tag:
            tw = max(56, len(tag) * 7.2 + 16)
            self.vertex(
                x + w - tw - 10, y + 8, tw, 20, f"<b>{esc(tag)}</b>",
                f"rounded=1;arcSize=50;html=1;fillColor={tag_colour};strokeColor=none;fontColor=#ffffff;"
                f"fontFamily={FONT};fontSize=9.5;align=center;verticalAlign=middle;",
            )
        return cid

    def card(
        self, x, y, w, h, title, lines=(), accent=BRAND, fill="#ffffff", stroke=RULE,
        dashed=False, fs=11.5, title_colour=INK, tag=None
    ):
        value = f'<font color="{title_colour}"><b>{esc(title)}</b></font>' + "".join(
            f'<br><font color="{MUTED}" style="font-size:{fs - 1.5:g}px">{esc(line)}</font>' for line in lines
        )
        style = (
            f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.2;align=left;verticalAlign=middle;spacingLeft=14;spacingRight=8;"
            f"fontFamily={FONT};fontSize={fs};fontColor={INK};" + ("dashed=1;dashPattern=6 4;" if dashed else "")
        )
        cid = self.vertex(x, y, w, h, value, style)
        if accent:
            self.vertex(
                x + 2, y + 8, 4, max(12, h - 16), "",
                f"rounded=1;arcSize=50;fillColor={accent};strokeColor=none;",
            )
        if tag:
            tw = max(46, len(tag) * 6.5 + 12)
            self.vertex(
                x + w - tw - 6, y + 6, tw, 17, f"<b>{esc(tag)}</b>",
                f"rounded=1;arcSize=50;html=1;fillColor={accent or INK};strokeColor=none;fontColor=#ffffff;"
                f"fontFamily={FONT};fontSize=9;align=center;verticalAlign=middle;",
            )
        return cid

    def pill(self, x, y, w, h, text, fill=BRAND, colour="#ffffff", fs=10.5):
        arc = "absoluteArcSize=1;arcSize=14;" if h > 42 else "arcSize=50;"
        return self.vertex(
            x, y, w, h, f"<b>{esc(text)}</b>",
            f"rounded=1;{arc}html=1;whiteSpace=wrap;spacing=6;fillColor={fill};strokeColor=none;fontColor={colour};"
            f"fontFamily={FONT};fontSize={fs};align=center;verticalAlign=middle;",
        )

    def badge(self, x, y, label, colour=THREAT, w=58, h=20, fs=9.5):
        return self.vertex(
            x, y, w, h, f"<b>{esc(label)}</b>",
            f"rounded=1;arcSize=50;html=1;fillColor={colour};strokeColor=#ffffff;strokeWidth=1.2;fontColor=#ffffff;"
            f"fontFamily={FONT};fontSize={fs};align=center;verticalAlign=middle;",
        )

    def flow(
        self, src, tgt, label="", colour=SYNC, kind="solid", exit=None, entry=None,
        points=(), pos=0.0, off=(0, 0), width=1.8, fs=10, straight=False, both=False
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
            style += "dashed=1;dashPattern=7 4;"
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
            self.vertex(x, y + 13, 20, 10, "", f"rounded=1;fillColor={colour};strokeColor=none;")
            w = max(92, len(label) * 6.2)
            self.vertex(
                x + 26, y + 7, w, 22, esc(label),
                f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=10.8;fontColor={INK};",
            )
            x += w + 36


# ---------------------------------------------------------------------------
# Page 1: End-to-End System Architecture
# ---------------------------------------------------------------------------
def page_system_architecture() -> Page:
    p = Page("p1", "01 System Architecture", 1480, 860)
    p.header_bar(
        "Palisade — End-to-End System Architecture",
        "Pure-Rust Windows Application Control · OS-Native Enforcement First + Optional Minifilter · Dual-Listener Central Server · Policy-as-Code & Essential Eight Evidence",
    )

    # Column 1: Operator & Automation Plane
    p.zone(24, 80, 260, 708, "Operator & Automation Plane", "Human operators, CLI & GitOps CI", Z_EXT, tag="ADMIN")
    console_ui = p.card(40, 144, 228, 92, "Web Console (palisade-console)", (
        "Pure-Rust SSR HTML + hashed assets",
        "Strict CSP (zero inline) · CSRF · MFA",
        "Dashboard, Policies, Approvals, E8 Reports",
    ), accent=BRAND)
    pal_cli = p.card(40, 254, 228, 86, "pal CLI (palisade-cli)", (
        "Policy lint, simulate, diff & deploy",
        "Offline PKI ceremony & C/R codes",
        "Local agent diagnostics & explain",
    ), accent=BRAND)
    ps_mod = p.card(40, 358, 228, 82, "PowerShell Module (Palisade)", (
        "Admin cmdlets + pipeline objects",
        "Policy, device, approval & audit",
    ), accent=BRAND)
    gitops = p.card(40, 458, 228, 90, "GitOps & CI/CD Gates", (
        "52 static lint rules (SARIF 2.1.0)",
        "Corpus & EVTX replay · PR diffs",
        "Signed bundle promotion & pull sync",
    ), accent=SEC)
    idp = p.card(40, 566, 228, 86, "Identity Provider (IdP)", (
        "OIDC / SAML 2.0 SSO + SCIM v2",
        "Directory sync & RBAC role mapping",
    ), accent=SEC)
    osq_ext = p.card(40, 670, 228, 92, "Osquery Companion", (
        "Server-side TLS fleet endpoints",
        "Live read-only SQL & saved packs",
        "Never bundled inside agent (ADR 0022)",
    ), accent=TELE)

    # Column 2: Central Control Plane (palisade-server)
    p.zone(344, 80, 504, 708, "Central Control Plane (palisade-server)", "Rust axum + rustls (asd-strict) · Separate Admin & Agent TLS surfaces", Z_BLUE, tag="SERVER", tag_colour=BRAND)

    admin_ep = p.card(362, 146, 226, 130, "Admin Listener (HTTPS :8443)", (
        "REST API v1 (OpenAPI 3.1 + ETags)",
        "SSR Console + SSE Live Stream",
        "Argon2id + TOTP MFA + OAuth2/PAT",
        "~200 RBAC permissions + SoD",
        "Enrolment & registration codes",
    ), accent=BRAND, stroke=BRAND)
    agent_ep = p.card(604, 146, 226, 130, "Agent Listener (mTLS :8444)", (
        "Mandatory X.509 client cert auth",
        "Signed policy bundle delivery",
        "Heartbeat, inventory & push nudge",
        "Batched event ingest + backpressure",
        "Zero unauthenticated routes",
    ), accent=MTLS, stroke=MTLS)

    core_svc = p.card(362, 294, 468, 122, "Control Plane Engines (In-Process Rust Modules)", (
        "• Policy Lifecycle: drafts, check-out locks, 2-person review, immutable revisions, canary/rings",
        "• Approvals & Self-Service: queue, multi-channel (email/chat/mobile), app catalogue, JIT elevation",
        "• Developer Trust: audited dev-mode sessions, internal Signing CA, CI OIDC ring promotion, E17 register",
        "• Governance & Compliance: Essential Eight ML1–ML3 posture, ISM catalogue, assessor evidence packs",
    ), accent=BRAND_DEEP)

    # Data & PKI sub-zones inside Control Plane
    pg_zone = p.zone(362, 444, 226, 162, "PostgreSQL 16 (Two-Role RLS)", "TLS verify-full · FORCE RLS", Z_TEAL, fs=12)
    pg_card = p.card(374, 496, 202, 98, "Tenant-Isolated Data Store", (
        "palisade_owner: migrations only",
        "palisade_app: runtime CRUD + RLS",
        "RFC 8785 SHA-256 audit hash chain",
        "Partitioned events + legal holds",
    ), accent=MTLS)

    pki_zone = p.zone(604, 444, 226, 162, "PKI, Signer & TUF Updates", "ADR 0008 · Offline Root", Z_AMBER, fs=12)
    pki_card = p.card(616, 496, 202, 98, "Cryptographic Trust Plane", (
        "Offline Root CA -> Issuing CA",
        "Ed25519 / ECDSA-P384 Signer trait",
        "Signed Policy, Unlock & TrustSet",
        "TUF-style agent release metadata",
    ), accent=PKI)

    out_int = p.card(362, 628, 468, 136, "Outbound Integrations & Detection Pipeline", (
        "• SIEM & Telemetry: RFC 5424 Syslog/CEF (mTLS), HTTP/DCR/S3 push, checkpoint pull, OTLP",
        "• Alert & Response Rules: threat scoring, automated isolation/lockdown, incident grouping",
        "• Webhooks & ITSM: HMAC-SHA256 signed deliveries, generic REST ITSM ticketing & ticket gates",
        "• SSRF Guard: private-IP/link-local denial, secret-ref-only credentials, bounded retry queues",
    ), accent=TELE)

    # Column 3: Windows Endpoint Fleet
    p.zone(884, 80, 572, 708, "Windows Endpoint Plane (x64 & ARM64)", "Decisions never wait for network (ADR 0009) · Native CI keeps enforcing if agent stops (ADR 0002)", Z_TEAL, tag="ENDPOINT", tag_colour=MTLS)

    # User-mode agent services
    p.zone(902, 142, 268, 344, "Privileged Services (LocalSystem)", "Tamper-protected · PPL-ready", Z_NAVY, fs=12)
    agent_svc = p.card(916, 196, 240, 108, "PalisadeAgent (palisade-agent)", (
        "Shared palisade-policy + fileid engine",
        "ETW / CodeIntegrity + AMSI adapters",
        "Privilege elevation broker & UAC",
        "Dev-folder, toolchain & FIM monitors",
    ), accent=MTLS, stroke=MTLS)
    local_store = p.card(916, 326, 240, 68, "Protected Local Store (DPAPI)", (
        "%ProgramData%\\Palisade (SYSTEM ACL)",
        "Signed policy cache, anti-rollback, queue",
    ), accent=PKI)
    health_svc = p.card(916, 406, 240, 68, "PalisadeHealth Watchdog", (
        "Mutual health & self-healing guard",
        "Unlock-token gated uninstall/stop",
    ), accent=OK)

    # Kernel & OS Enforcement Layer
    p.zone(1186, 142, 252, 344, "OS & Kernel Enforcement", "Enforces even without agent", Z_AMBER, fs=12)
    native_ci = p.card(1200, 196, 224, 106, "OS-Native Code Integrity", (
        "Compiled signed CI & rule-collection",
        "Kernel-enforced baseline allowlist",
        "Zero-dependency boot protection",
        "Recommended driver/LOLBin blocklist",
    ), accent=OK, stroke=OK)
    minifilter = p.card(1200, 318, 224, 104, "palisade-driver (Optional)", (
        "FS Minifilter (ActivityMonitor)",
        "Pre-exec section-sync blocking",
        "Containment, write/read protect, FIM",
        "\\PalisadePort ALPC · HVCI/ELAM",
    ), accent=AMBER, stroke=AMBER)
    p.pill(1200, 434, 224, 38, "Fail-Safe: Native CI stays active on crash", fill=INK, fs=9.8)

    # Interactive User Space & Local Controls
    p.zone(902, 502, 536, 134, "Interactive User Session (Medium Integrity) & Host Controls", "Strict IPC privilege boundary", Z_EXT, fs=12)
    tray = p.card(916, 554, 164, 68, "palisade-tray", (
        "Block toast & explain UI",
        "Self-service request & OTP",
    ), accent=BRAND, fs=10.8)
    elev_ui = p.card(1090, 554, 164, 68, "Elevation & UAC UX", (
        "Justification, MFA, C/R",
        "On-demand shell verb",
    ), accent=SEC, fs=10.8)
    host_fw = p.card(1264, 554, 160, 68, "Host Firewall & Sysctl", (
        "Dynamic ACLs & isolation",
        "Service/EventLog/Group guard",
    ), accent=THREAT, fs=10.8)

    # Shared Core Libraries strip inside Endpoint
    p.zone(902, 650, 536, 120, "Shared Pure-Rust Crates (Zero Unsafe Core — ADR 0003 / 0011)", "Used identically by Agent, Server, CLI & Simulator", Z_SLATE, fs=12)
    p.card(916, 702, 122, 54, "palisade-core", ("no_std primitives", "tokens, C/R"), accent=INK, fs=10.5)
    p.card(1046, 702, 122, 54, "palisade-fileid", ("PE/Authenticode", "PageHash, ACL"), accent=INK, fs=10.5)
    p.card(1176, 702, 122, 54, "palisade-policy", ("Rule engine", "Lint, CI compiler"), accent=INK, fs=10.5)
    p.card(1306, 702, 118, 54, "palisade-proto", ("Wire CBOR/gRPC", "Events, PKI"), accent=INK, fs=10.5)

    # Flows (routed cleanly through gutters)
    p.flow(console_ui, admin_ep, "HTTPS :8443", SYNC, exit=(1, 0.5), entry=(0, 0.22))
    p.flow(pal_cli, admin_ep, "REST", SYNC, exit=(1, 0.5), entry=(0, 0.45), points=[(312, 297), (312, 205)])
    p.flow(ps_mod, admin_ep, "PAT", SYNC, exit=(1, 0.5), entry=(0, 0.62), points=[(322, 399), (322, 227)])
    p.flow(gitops, admin_ep, "GitOps", SEC, kind="dashed", exit=(1, 0.5), entry=(0, 0.78), points=[(330, 503), (330, 248)])
    p.flow(idp, admin_ep, "OIDC", SEC, kind="dashed", exit=(1, 0.5), entry=(0, 0.92), points=[(300, 609), (300, 266)])
    p.flow(osq_ext, core_svc, "TLS SQL", TELE, kind="dashed", exit=(1, 0.5), entry=(0, 0.75), points=[(316, 716), (316, 386)])

    p.flow(admin_ep, core_svc, "", SYNC, straight=True)
    p.flow(agent_ep, core_svc, "", MTLS, straight=True)
    p.flow(core_svc, pg_zone, "SQL + RLS", MTLS, exit=(0.24, 1), entry=(0.5, 0))
    p.flow(core_svc, pki_zone, "Sign Bundles", PKI, exit=(0.76, 1), entry=(0.5, 0))
    p.flow(core_svc, out_int, "Events / Alerts", TELE, exit=(0.5, 1), entry=(0.5, 0), points=[(596, 416), (596, 628)])

    p.flow(agent_ep, agent_svc, "mTLS :8444", MTLS, both=True, exit=(1, 0.5), entry=(0, 0.35), points=[(866, 211), (866, 234)])
    p.flow(agent_svc, native_ci, "Deploy CI", OK, exit=(1, 0.3), entry=(0, 0.45))
    p.flow(agent_svc, minifilter, "\\PalisadePort", PKI, both=True, exit=(1, 0.78), entry=(0, 0.45), points=[(1176, 280), (1176, 365)])
    p.flow(agent_svc, local_store, "DPAPI", PKI, straight=True)
    p.flow(tray, agent_svc, "IPC", SYNC, kind="dashed", exit=(0, 0.5), entry=(0, 0.78), points=[(892, 588), (892, 280)])

    p.legend(806, [
        (SYNC, "Admin HTTPS :8443 / Policy Control"),
        (MTLS, "Agent mTLS :8444 / Postgres TLS"),
        (PKI, "Signed Artefacts / PKI / Driver IPC"),
        (SEC, "Identity / GitOps / Elevation"),
        (OK, "OS-Native Enforcement & Watchdog"),
        (TELE, "SIEM / OTLP / Osquery Telemetry"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 2: Pre-Execution Enforcement, Script Control & Containment Pipeline
# ---------------------------------------------------------------------------
def page_enforcement() -> Page:
    p = Page("p2", "02 Enforcement & Containment", 1480, 820)
    p.header_bar(
        "Pre-Execution Enforcement, Script Control & Application Containment Pipeline",
        "Zero-network-wait local evaluation · Authenticode + PageHash + ACL + Reparse-point hygiene · Explainable decision traces",
    )

    # Stage 1: Interception Sources
    p.zone(24, 82, 270, 650, "1. Interception Surfaces", "Kernel, OS-Native & Script Hosts", Z_AMBER, tag="HOOKS", tag_colour=AMBER)
    s_ci = p.card(40, 146, 238, 102, "OS-Native Code Integrity", (
        "Compiled native CI & rule-collection",
        "Blocks untrusted PE, DLL, SYS, MSI",
        "Enforces before user-mode starts",
    ), accent=OK)
    s_drv = p.card(40, 266, 238, 114, "palisade-driver (Minifilter)", (
        "Pre-exec section-sync callback",
        "Synchronous verdict (<2ms budget)",
        "File write/read protect & FIM hooks",
        "Anti-TOCTOU file-object binding",
    ), accent=AMBER)
    s_scr = p.card(40, 398, 238, 112, "Script & Macro Adapters", (
        "PowerShell CLM + AMSI provider",
        "JS/VBS/HTA/CMD/Python/.NET guards",
        "Office macro + Trusted Location ACL",
        "LOLBin argument & parent checks",
    ), accent=SEC)
    s_etw = p.card(40, 528, 238, 96, "ETW / CodeIntegrity Stream", (
        "Audit & learning event capture",
        "Process lineage & parent tracking",
        "DLL & driver load visibility",
    ), accent=TELE)
    p.pill(40, 644, 238, 66, "Invariant (ADR 0009):\nVerdict path NEVER waits on server", fill=INK, fs=10.5)

    # Stage 2: File Identity & Hygiene
    p.zone(324, 82, 310, 650, "2. File Identity & Hygiene", "palisade-fileid (pure Rust)", Z_BLUE, tag="FILEID", tag_colour=BRAND)
    f_pe = p.card(340, 146, 278, 108, "PE / Authenticode / PageHash", (
        "SHA-256 flat hash & Authenticode digest",
        "RFC 3161 timestamp & cert chain EKU",
        "Publisher CN, Product, FileVersion",
        "Catalog signature lookup & revocations",
    ), accent=BRAND)
    f_path = p.card(340, 272, 278, 112, "Path, ACL & Reparse Hygiene", (
        "Canonical NT -> Win32 normalisation",
        "Junction / symlink / mount rejection",
        "Alternate Data Stream (ADS) detection",
        "User-writable folder audit (ISM-1487)",
    ), accent=THREAT)
    f_orig = p.card(340, 402, 278, 102, "Origin, Taint & Metadata", (
        "Mark-of-the-Web (Zone.Identifier)",
        "Builder taint & ephemeral build trust",
        "Package/Appx & MSI installer metadata",
    ), accent=AMBER)
    f_cache = p.card(340, 522, 278, 104, "Content-Keyed Verdict Cache", (
        "Keyed by (FileId, USN, PolicyRev)",
        "Invalidated on write, rename or policy",
        "Sub-millisecond hot-path lookup",
    ), accent=OK)
    p.pill(340, 646, 278, 64, "All parsers fuzz-tested (5 cargo-fuzz targets)\nZero unsafe in palisade-fileid core", fill=PAPER, colour=INK, fs=10)

    # Stage 3: Policy Evaluation Engine
    p.zone(664, 82, 368, 650, "3. Policy Evaluation Engine", "palisade-policy (deterministic, explainable)", Z_TEAL, tag="ENGINE", tag_colour=MTLS)
    e_prec = p.card(680, 146, 336, 126, "Precedence & Scope Resolution (ADR 0004)", (
        "1. Emergency Lockdown / Recommended Blocklists",
        "2. Explicit Deny rules (hash > signer > path > attr)",
        "3. Scoped Allow rules (hash > publisher > updater > path)",
        "4. Active Exceptions, Maintenance Windows & OTP",
        "5. Default Deny (Enforce) or Would-Block (Audit)",
    ), accent=MTLS, stroke=MTLS)
    e_ctx = p.card(680, 290, 336, 114, "Contextual & Lineage Evaluators", (
        "Parent-process & ancestor chain constraints",
        "Network location profile (Corp / VPN / Public)",
        "User / AD group / session & schedule windows",
        "Trusted installer / updater & golden baseline",
    ), accent=BRAND)
    e_cont = p.card(680, 422, 336, 112, "Application Containment & Sandbox", (
        "Contained apps (browsers, Office, PDF, scripts)",
        "File-write, registry, child-process & net limits",
        "Memory protection & credential-store guards",
        "Host firewall dynamic ACLs & network isolation",
    ), accent=SEC)
    e_trace = p.card(680, 552, 336, 158, "Explainable Decision Trace", (
        "Every Allow / Deny / Would-Block records:",
        "• Matched rule ID, policy revision & precedence tier",
        "• Evaluated criteria (hash, signer, path, parent, MoTW)",
        "• Exception / OTP / dev-mode provenance if applied",
        "• Inspectable via `pal agent explain` & Console UI",
    ), accent=OK)

    # Stage 4: Outcomes, Recovery & Audit
    p.zone(1062, 82, 394, 650, "4. Verdict Actions, UX & Audit", "Fail-safe defaults + tamper-evident evidence", Z_SLATE, tag="ACTION", tag_colour=INK)
    o_allow = p.card(1078, 146, 362, 90, "ALLOW (or ALLOW + CONTAIN)", (
        "Permit image map / script run",
        "Attach containment profile or elevation token",
        "Emit structured allow/elevated telemetry",
    ), accent=OK, stroke=OK)
    o_deny = p.card(1078, 254, 362, 112, "DENY / BLOCK (STATUS_ACCESS_DENIED)", (
        "Terminate pre-execution before code runs",
        "Show branded tray block dialog + explanation",
        "Offer Self-Service Request or Offline OTP override",
        "Trigger Second-Look / alert rules on high risk",
    ), accent=THREAT, stroke=THREAT)
    o_audit = p.card(1078, 384, 362, 92, "WOULD-BLOCK (Audit / Learning Mode)", (
        "Log full decision trace without interrupting user",
        "Feed Readiness Report & rule recommendation engine",
        "Time-boxed mode auto-transitions back to Enforce",
    ), accent=AMBER, stroke=AMBER)
    o_fail = p.card(1078, 494, 362, 102, "Fail-Closed vs Fail-Open (ADR 0012 / 0018)", (
        "Unknown/corrupt signature -> Fail-Closed (Deny)",
        "Kernel timeout / port disconnect -> configurable per tier",
        "Native CI baseline stays enforced regardless of agent",
    ), accent=INK)
    o_buf = p.card(1078, 614, 362, 100, "Signed Local Event Queue & Forwarding", (
        "Bounded disk queue + OS Event Log channel",
        "Batched mTLS upload -> Server PQL & SIEM/OTLP",
        "Essential Eight ML1–ML3 evidence correlation",
    ), accent=TELE)

    # Flows
    p.flow(s_ci, f_pe, "Image / DLL", OK, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(s_drv, f_path, "Pre-exec", PKI, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s_scr, f_orig, "Script / Host", SEC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s_etw, f_cache, "Lineage", TELE, kind="dashed", exit=(1, 0.5), entry=(0, 0.5))

    p.flow(f_pe, e_prec, "Identity", SYNC, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(f_path, e_ctx, "Path / ACL", THREAT, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(f_orig, e_cont, "Origin / Taint", PKI, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(f_cache, e_trace, "Hit / Miss", OK, kind="dashed", exit=(1, 0.5), entry=(0, 0.5))

    p.flow(e_prec, o_allow, "Allow", OK, exit=(1, 0.25), entry=(0, 0.5))
    p.flow(e_prec, o_deny, "Deny", THREAT, exit=(1, 0.65), entry=(0, 0.45))
    p.flow(e_ctx, o_audit, "Audit", PKI, exit=(1, 0.6), entry=(0, 0.45))
    p.flow(e_cont, o_fail, "Guard", INK, kind="dashed", exit=(1, 0.5), entry=(0, 0.4))
    p.flow(e_trace, o_buf, "Trace", TELE, exit=(1, 0.65), entry=(0, 0.5))

    p.legend(756, [
        (OK, "Native CI / Allow / Verified"),
        (PKI, "Minifilter Pre-Exec / Origin / Audit"),
        (SYNC, "File Identity / Policy Context"),
        (SEC, "Script Control / Containment"),
        (THREAT, "Hygiene Reject / Deny Verdict"),
        (TELE, "ETW / Decision Trace / SIEM"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 3: Privilege Elevation & Trusted Developer Workstations
# ---------------------------------------------------------------------------
def page_elevation_and_dev() -> Page:
    p = Page("p3", "03 Elevation & Developer Trust", 1480, 820)
    p.header_bar(
        "Least-Privilege Elevation Broker & Trusted Developer Workstation Architecture",
        "Eliminate standing local admin (E8 ISM-1175) · Per-process scoped tokens · Audited developer mode, ephemeral build trust & CI signing",
    )

    # Left half: Privilege Elevation & Self-Service
    p.zone(24, 82, 704, 650, "A. Least-Privilege Elevation & Self-Service", "Zero standing local admin · Per-process scoped tokens (#149–#162)", Z_VIOLET, tag="ELEVATION", tag_colour=SEC)

    el_ux = p.card(42, 144, 318, 108, "UAC Replacement & On-Demand Verb", (
        "Intercepts UAC consent & right-click verb",
        "Prompts: confirm, justification, re-auth, MFA",
        "Designated authoriser & OIDC/RADIUS/TOTP",
        "Self-service approved application catalogue",
    ), accent=SEC)
    el_risk = p.card(390, 144, 320, 108, "Pre-Elevation Risk Checks & Hooks", (
        "Signature, reputation & LOLBin deny list",
        "Device posture (HVCI, Disk Encryption, tamper)",
        "ITSM ticket validation & high-risk auto-revoke",
        "Custom pre-elevation decision webhooks",
    ), accent=THREAT)

    el_broker = p.card(42, 274, 318, 126, "Elevation Broker & Token Profiles", (
        "Built-in: reduced_admin, installer, network, support",
        "Custom token profiles (explicit SID/privilege sets)",
        "Strips SeDebugPrivilege & SeLoadDriverPrivilege",
        "Child-process inheritance & elevated hardening",
        "Brokered service control & file content rules",
    ), accent=BRAND, stroke=BRAND)
    el_jit = p.card(390, 274, 320, 126, "JIT Grants & Offline Challenge/Response", (
        "Per-process JIT grants (Pending -> Armed -> Used)",
        "Opt-in session-admin compatibility (time-boxed)",
        "Offline C/R codes: Modes S / L / P / T (HMAC)",
        "Default reduced_admin only; full_admin opt-in",
        "Post-reconnection grant reconciliation",
    ), accent=AMBER, stroke=AMBER)

    el_disc = p.card(42, 422, 318, 126, "Privilege Discovery & Admin Hygiene", (
        "Discovers apps requesting elevation in audit mode",
        "Local Administrators inventory & drift removal",
        "Generates least-privilege draft elevation rules",
        "Break-glass recovery account protection",
    ), accent=MTLS)
    el_audit = p.card(390, 422, 320, 126, "Hash-Chained Elevation Audit & Analytics", (
        "RFC 8785 SHA-256 chain on elevation.* events",
        "Privileged access summary & E8 ML2/ML3 evidence",
        "Multi-channel approvals (Email / Mobile / Chat)",
        "Draft-rule promotion from recurring requests",
    ), accent=OK)

    p.pill(42, 570, 668, 52, "Security Property: Elevated processes never inherit full Local Admin unless explicitly opted-in;\nstripped privileges + child-process isolation prevent elevation pivoting into arbitrary shells.", fill=INK, fs=10.5)
    p.pill(42, 636, 668, 76, "Controls: #145 Self-Service Catalogue · #149 Elevation Broker · #150 Token Profiles · #151 Rules · #153 Brokered Access\n#154 Child-Process Hardening · #155 UAC Consent · #156 MFA Prompts · #157 Risk Hooks · #158 JIT · #159 Offline C/R · #160 Discovery · #162 Audit", fill=PAPER, colour=INK, fs=9.8)

    # Right half: Trusted Developer Workstations
    p.zone(752, 82, 704, 650, "B. Trusted Developer Workstations", "Keep strict allowlisting without blocking local builds (#163–#172)", Z_TEAL, tag="DEV TRUST", tag_colour=MTLS)

    dv_mode = p.card(770, 144, 318, 114, "Developer Profiles & Audited Dev Mode", (
        "Device posture check (HVCI, Disk Encryption)",
        "Time-boxed Dev Mode sessions (approval + renew)",
        "Automatic expiry & risk-triggered suspension",
        "Versioned Dev Templates (Rust, .NET, Node, AI/MCP)",
    ), accent=MTLS, stroke=MTLS)
    dv_fold = p.card(1118, 144, 320, 114, "Scoped Dev Folders & Toolchain Taint", (
        "Per-user ACL verified folders (no world-write)",
        "Rejects Mark-of-the-Web & Downloads/Temp",
        "Verified compilers/build engines (builder taint)",
        "Blocks shell/interpreter escapes from build dir",
    ), accent=BRAND, stroke=BRAND)

    dv_eph = p.card(770, 278, 318, 122, "Ephemeral Trust for Local Build Output", (
        "Auto-trusts compiler-emitted EXE/DLL in build dir",
        "Sliding TTL (default 12h, max 168h) + 1 GiB cap",
        "Same-path & hash-pinned; never leaves workstation",
        "Container, WSL, Hyper-V & VM subsystem policies",
    ), accent=AMBER)
    dv_ca = p.card(1118, 278, 320, 122, "Internal Signing CA & CI Build Trust", (
        "Short-lived code-signing certs + RFC 3161 TSA",
        "OIDC workload identity claim mapping (GitHub/CI)",
        "Signed artefact submission & ring promotion",
        "Instant CRL revocation & release kill-switch",
    ), accent=OK, stroke=OK)

    dv_reg = p.card(770, 422, 668, 126, "Developer Risk Trade-Offs, Exception Register & Essential Eight Evidence (#172)", (
        "• Complete 12-category Risk Table (Dev Folders, Toolchains, Ephemeral Trust, WSL/Containers, AI/MCP, Test-Signing, etc.)",
        "• Time-bound Developer Exceptions with compensating controls, two-person approval & automated expiry sweeps",
        "• Periodic attestation campaigns & unused-exception scanner (ISM-1582 / E17 assessor evidence pack export)",
        "• Hard boundaries: BlocklistConflict & TestSigning default to ExpiryAction::Disable (fail-closed)",
    ), accent=THREAT)

    p.pill(770, 570, 668, 52, "Security Property: Downloaded internet files (Mark-of-the-Web) are NEVER trusted inside a dev folder;\nephemeral build hashes expire automatically and only CI-signed artefacts promote across rings.", fill=INK, fs=10.5)
    p.pill(770, 636, 668, 76, "Controls: #163 Dev Mode · #164 Scoped Dev Folders · #165 Toolchain Taint · #167 CI Signing & Rings · #168 Ephemeral Trust\n#170 Containers/WSL/VMs · #171 Dev Templates & AI/MCP Tooling · #172 Risk Trade-Offs & E17 Exception Register", fill=PAPER, colour=INK, fs=9.8)

    # Internal flows
    p.flow(el_ux, el_risk, "Check", THREAT, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(el_risk, el_jit, "Approve/JIT", PKI, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(el_jit, el_broker, "Mint Token", SYNC, exit=(0, 0.5), entry=(1, 0.5))
    p.flow(el_broker, el_audit, "Audit", OK, exit=(0.7, 1), entry=(0.2, 0))
    p.flow(el_disc, el_broker, "Draft Rules", MTLS, kind="dashed", exit=(0.5, 0), entry=(0.5, 1))

    p.flow(dv_mode, dv_fold, "Enable", MTLS, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(dv_fold, dv_eph, "Build Output", PKI, exit=(0.3, 1), entry=(0.7, 0))
    p.flow(dv_fold, dv_ca, "CI Signed", OK, exit=(0.75, 1), entry=(0.5, 0))
    p.flow(dv_eph, dv_reg, "Register", THREAT, kind="dashed", exit=(0.5, 1), entry=(0.25, 0))
    p.flow(dv_ca, dv_reg, "Evidence", OK, kind="dashed", exit=(0.5, 1), entry=(0.75, 0))

    p.legend(756, [
        (SEC, "UAC / MFA / Self-Service UX"),
        (SYNC, "Token Broker / Scoped Dev Folders"),
        (PKI, "JIT Grants / Offline C-R / Ephemeral Trust"),
        (MTLS, "Privilege Discovery / Audited Dev Mode"),
        (OK, "CI Signing CA / Hash-Chained Audit"),
        (THREAT, "Risk Hooks / Exception Governance"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 4: Policy-as-Code, Static Lint, Simulation & GitOps Pipeline
# ---------------------------------------------------------------------------
def page_policy_as_code() -> Page:
    p = Page("p4", "04 Policy-as-Code & GitOps", 1480, 760)
    p.header_bar(
        "Policy-as-Code, Static Analysis, Corpus Simulation & Staged GitOps Rollout",
        "Treat application control policy like production code · 52 static lint checks · Zero-surprise dry-run simulation · Signed ring promotion",
    )

    # 5 horizontal pipeline stages
    p.zone(24, 86, 258, 578, "1. Author in Git", "Declarative YAML / JSON", Z_EXT, tag="REPO")
    g_pol = p.card(40, 148, 226, 118, "Policy Repository", (
        "Versioned policy YAML + rule groups",
        "Reusable developer & E8 templates",
        "Rule metadata: owner, ticket, review_by",
        "Schema-validated (JSON Schema)",
    ), accent=BRAND)
    g_tst = p.card(40, 286, 226, 108, "Policy Unit Tests", (
        "*.palisade-test.yaml assertions",
        "Expected Allow / Deny / Rule ID",
        "Regression tests for every bypass",
    ), accent=OK)
    g_ev = p.card(40, 414, 226, 106, "Recorded Event Corpus", (
        "Fleet NDJSON / Windows EVTX logs",
        "Golden-image & baseline snapshots",
        "Real workload impact replay",
    ), accent=TELE)
    p.pill(40, 540, 226, 102, "Local Developer Loop:\npal policy lint\npal policy test\npal policy diff", fill=INK, fs=10.5)

    p.zone(306, 86, 272, 578, "2. CI Static Analysis & Sim", "Zero regressions before merge", Z_VIOLET, tag="CI GATE", tag_colour=SEC)
    c_lint = p.card(322, 148, 240, 134, "Static Lint (52 PALxxxx Rules)", (
        "Detects wildcard/writable path holes",
        "Flags missing owner / ticket / review_by",
        "Finds shadowed or contradictory rules",
        "Checks LOLBin & E8 ML1–ML3 gaps",
        "Outputs SARIF 2.1.0 + JSON + Markdown",
    ), accent=SEC, stroke=SEC)
    c_sim = p.card(322, 300, 240, 134, "Corpus & What-If Simulator", (
        "Replays current vs candidate policy",
        "Computes newly-blocked / newly-allowed",
        "Identifies impacted hosts & users",
        "Fails CI if block-delta exceeds budget",
    ), accent=BRAND, stroke=BRAND)
    c_pr = p.card(322, 452, 240, 114, "PR Diff & Two-Person Review", (
        "Semantic rule-ID Markdown PR comment",
        "Separation-of-duties approval gate",
        "Blocks direct force-push to main",
    ), accent=OK)
    p.pill(322, 584, 240, 58, "API Equivalents:\nPOST /api/v1/lint · /api/v1/simulations", fill=PAPER, colour=INK, fs=9.8)

    p.zone(602, 86, 274, 578, "3. GitOps Sync & Signing", "Cryptographic integrity", Z_AMBER, tag="SIGNING", tag_colour=AMBER)
    s_sync = p.card(618, 148, 242, 126, "GitOps Plan / Apply & Pull Sync", (
        "Declarative plan diff vs live tenant",
        "Signed commit / branch verification",
        "Drift detection + suggested patches",
        "Break-glass pause with auto-expiry",
    ), accent=AMBER, stroke=AMBER)
    s_rev = p.card(618, 292, 242, 120, "Immutable Content-Addressed Rev", (
        "RFC 8785 canonical JSON SHA-256",
        "Monotonic revision counter (anti-rollback)",
        "Forward-only rollback (never rewrites)",
    ), accent=BRAND)
    s_sig = p.card(618, 430, 242, 134, "Bundle Signing & CI Compilation", (
        "Ed25519 / ECDSA-P384 Signer (HSM/KMS)",
        "Compiles OS-native CI policy artefacts",
        "Signed TrustSet & policy manifest",
        "Logged to hash-chained admin audit",
    ), accent=PKI, stroke=PKI)
    p.pill(618, 584, 242, 58, "Zero unsigned policies ever accepted\nby palisade-agent (ADR 0008)", fill=INK, fs=10)

    p.zone(900, 86, 272, 578, "4. Staged Ring Rollout", "Health & block-delta gates", Z_BLUE, tag="ROLLOUT", tag_colour=BRAND)
    r_can = p.card(916, 148, 240, 108, "Ring 0: Deterministic Canary", (
        "1–5% pilot endpoints",
        "Fast 15–60s check-in convergence",
        "Auto-halt on unexpected block spike",
    ), accent=BRAND)
    r_it = p.card(916, 274, 240, 108, "Ring 1: IT & Early Adopters", (
        "10–25% of fleet + dev workstations",
        "Health & crash-rate evaluation gates",
        "Operator advance or automatic soak",
    ), accent=MTLS)
    r_all = p.card(916, 400, 240, 108, "Ring 2: Fleet-Wide Enforce", (
        "100% production workstations & servers",
        "Continuous convergence telemetry",
        "Emergency Lockdown / Restore switch",
    ), accent=OK)
    r_rb = p.card(916, 526, 240, 116, "Auto-Rollback & Recovery", (
        "Triggers if error/block threshold trips",
        "Issues forward-only known-good revision",
        "Preserves full rollback audit trail",
    ), accent=THREAT)

    p.zone(1196, 86, 260, 578, "5. Fleet Convergence", "Continuous evidence", Z_TEAL, tag="FLEET", tag_colour=MTLS)
    f_agt = p.card(1212, 148, 228, 122, "Agent Verification", (
        "Verifies signature against pinned TrustSet",
        "Enforces monotonic revision >= stored",
        "Applies native CI + driver rules atomically",
    ), accent=MTLS, stroke=MTLS)
    f_rpt = p.card(1212, 288, 228, 126, "Readiness & E8 Evidence", (
        "Live Executive, Readiness & Agents views",
        "Essential Eight ML1–ML3 posture grid",
        "Signed assessor evidence packs",
    ), accent=OK)
    f_gov = p.card(1212, 432, 228, 126, "Ruleset Governance (#211)", (
        "Annual ISM-1582 rule review campaigns",
        "Stale & unused rule detection",
        "Signed governance attestations",
    ), accent=SEC)
    p.pill(1212, 576, 228, 66, "Feedback Loop:\nFleet events feed back into\nStage 1 corpus & recommendations", fill=PAPER, colour=INK, fs=9.8)

    # Flows
    p.flow(g_pol, c_lint, "YAML", SEC, exit=(1, 0.5), entry=(0, 0.4))
    p.flow(g_tst, c_sim, "Tests", OK, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(g_ev, c_sim, "Replay", TELE, exit=(1, 0.5), entry=(0, 0.7))
    p.flow(c_lint, c_pr, "SARIF", SEC, exit=(1, 0.5), entry=(1, 0.35), points=[(572, 215), (572, 492)])
    p.flow(c_sim, c_pr, "Delta", SYNC, straight=True)
    p.flow(c_pr, s_sync, "Merged", OK, exit=(1, 0.5), entry=(0, 0.5), points=[(590, 509), (590, 211)])
    p.flow(s_sync, s_rev, "Commit", PKI, straight=True)
    p.flow(s_rev, s_sig, "Hash", SYNC, straight=True)
    p.flow(s_sig, r_can, "Signed", PKI, exit=(1, 0.5), entry=(0, 0.5), points=[(888, 497), (888, 202)])
    p.flow(r_can, r_it, "Gate OK", OK, straight=True)
    p.flow(r_it, r_all, "Gate OK", OK, straight=True)
    p.flow(r_it, r_rb, "Spike!", THREAT, kind="dashed", exit=(1, 0.8), entry=(1, 0.3), points=[(1166, 360), (1166, 560)])
    p.flow(r_all, f_agt, "mTLS Push", MTLS, exit=(1, 0.5), entry=(0, 0.5), points=[(1184, 454), (1184, 209)])
    p.flow(f_agt, f_rpt, "Status", OK, straight=True)
    p.flow(f_rpt, f_gov, "Audit", SEC, straight=True)

    p.legend(692, [
        (SYNC, "Policy Authoring / Simulation / Canary"),
        (SEC, "Static Lint (52 Rules) / Governance"),
        (PKI, "GitOps Sync / Cryptographic Signing"),
        (OK, "Verified Gate / Ring Promotion / Evidence"),
        (MTLS, "Agent mTLS Delivery & Convergence"),
        (THREAT, "Block-Delta Auto-Rollback"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 5: STRIDE Threat Model & Trust Boundaries
# ---------------------------------------------------------------------------
def page_stride_threat_model() -> Page:
    p = Page("p5", "05 STRIDE Threat Model", 1520, 900)
    p.header_bar(
        "Palisade — STRIDE Threat Model & Trust Boundaries (TB-01 to TB-14)",
        "Mapped to docs/security/threat-model.md threat tables (T-driver, T-agent, T-cache, T-api, T-console, T-db, T-signer, T-integ, T-ci)",
    )

    # Top-left: TB-01 & TB-02 Endpoint Trust Boundaries (canonical threat-model IDs)
    p.zone(24, 80, 456, 392, "TB-01 & TB-02: Endpoint Trust Boundaries", "User/Admin vs LocalSystem Agent (TB-02) & Kernel Boundary (TB-01)", Z_RED, dashed=True, title_colour=THREAT, tag="TB-01 / TB-02", tag_colour=THREAT)

    u_actor = p.card(42, 160, 198, 124, "Endpoint Actor (Untrusted)", (
        "Standard user OR compromised",
        "local administrator trying to:",
        "• Run unsigned payload / LOLBin",
        "• Tamper store / rollback clock",
        "• Kill/debug agent or spoof IPC",
    ), accent=THREAT, fill="#fff5f5", stroke=THREAT)

    agt_box = p.card(262, 160, 202, 124, "PalisadeAgent + Store", (
        "LocalSystem + Watchdog + PPL",
        "DPAPI-protected store + ACLs",
        "Monotonic revision + anchor clock",
        "Signed unlock token for uninstall",
        "Caller SID/token check on IPC",
    ), accent=MTLS, stroke=MTLS)

    krn_box = p.card(42, 318, 422, 138, "TB-01: Kernel Boundary (OS-Native CI + Optional palisade-driver)", (
        "• OS-Native CI enforces baseline allowlist even if PalisadeAgent stops or crashes",
        "• \\PalisadePort ALPC enforces SYSTEM-only ACL + bounded message framing",
        "• Anti-TOCTOU section-sync handle verification + canonical NT path & reparse checks",
        "• HVCI-compatible, signed ELAM/Minifilter, zero kernel network parsing",
    ), accent=AMBER, stroke=AMBER)

    # Threat badges matching exact docs/security/threat-model.md prefixes
    p.badge(42, 134, "T-agent-01..08", THREAT, w=98)
    p.badge(148, 134, "T-cache-01..05", THREAT, w=98)
    p.badge(362, 294, "T-driver-01..06", THREAT, w=102)

    # Center: TB-04 & TB-05 Network & Server Control Plane
    p.zone(504, 80, 520, 392, "TB-04 & TB-05: Network & Server Control Plane", "Agent mTLS (:8444) · Admin HTTPS (:8443) · Dual-Surface Isolation", Z_BLUE, dashed=True, title_colour=BRAND_DEEP, tag="TB-04 / TB-05", tag_colour=BRAND)

    srv_agt = p.card(522, 160, 232, 134, "Agent mTLS Surface (:8444)", (
        "rustls asd-strict TLS 1.3 only",
        "Per-device X.509 client cert",
        "Pinned TrustSet CA verification",
        "Rate limits + bounded body sizes",
        "Zero admin routes reachable here",
    ), accent=MTLS, stroke=MTLS)

    srv_adm = p.card(774, 160, 232, 134, "Admin HTTPS & Console (:8443)", (
        "Argon2id + TOTP MFA + OIDC/SAML",
        "__Host- Secure HttpOnly cookies",
        "Double-submit CSRF + strict CSP",
        "Granular RBAC + 2-person SoD",
        "Step-up auth for destructive ops",
    ), accent=BRAND, stroke=BRAND)

    srv_eng = p.card(522, 318, 484, 138, "Server Ingest, Policy & Multi-Tenant Guardrails", (
        "• Tenant scope derived strictly from verified principal/cert — never client headers",
        "• ETag / If-Match optimistic concurrency + 24h Idempotency-Key replay safety",
        "• RFC 8785 canonical JSON SHA-256 hash-chained admin & elevation audit logs",
        "• Strict PQL parameterised SQL compilation (zero raw SQL interpolation)",
    ), accent=SEC, stroke=SEC)

    p.badge(522, 134, "T-api-01..15", THREAT, w=90)
    p.badge(774, 134, "T-console-01..06", THREAT, w=110)

    # Right: TB-06, TB-07 & TB-09..14 Data, PKI & Release Supply Chain
    p.zone(1048, 80, 448, 392, "TB-06, TB-07 & TB-11..13: Data, PKI & Supply Chain", "Database Isolation · Offline Root CA · TUF Releases", Z_AMBER, dashed=True, title_colour=AMBER, tag="TB-06..13", tag_colour=AMBER)

    db_box = p.card(1066, 160, 200, 134, "TB-06: PostgreSQL 16", (
        "TLS verify-full (private net)",
        "Two-role split: owner vs app",
        "FORCE ROW LEVEL SECURITY",
        "SET LOCAL tenant_ids per tx",
        "Legal holds block premature purge",
    ), accent=MTLS, stroke=MTLS)

    pki_box = p.card(1280, 160, 198, 134, "TB-07: Offline Root & Signer", (
        "Air-gapped Root CA ceremony",
        "Online Issuing CA (short-lived)",
        "Separate Policy & Unlock keys",
        "PKCS#11 / HSM / KMS Signer",
        "Key-compromise rotation runbook",
    ), accent=PKI, stroke=PKI)

    ci_box = p.card(1066, 318, 412, 138, "TB-11..13: CI & TUF Release Pipeline (GitHub-Hosted Only)", (
        "• cargo-deny + cargo-audit + cargo-vet supply-chain lockfile verification",
        "• Zero unsafe core policy + 5 fuzz targets + gitleaks secret scanning",
        "• TUF-style signed release metadata (root -> targets -> snapshot -> timestamp)",
        "• Agent update client verifies signature + monotonic version before staging",
    ), accent=OK, stroke=OK)

    p.badge(1066, 134, "T-db-01..05", THREAT, w=86)
    p.badge(1280, 134, "T-signer-01..05", THREAT, w=104)
    p.badge(1392, 294, "T-ci-01..05", THREAT, w=86)

    # Bottom row: TB-08..10 External Integrations & Privacy + STRIDE Summary Matrix
    p.zone(24, 492, 456, 338, "TB-08 & TB-09: Outbound Integrations & Privacy", "SSRF, credential leakage & untrusted downstream (incl. TB-14)", Z_VIOLET, dashed=True, title_colour=SEC, tag="TB-08 / TB-09", tag_colour=SEC)
    ext_box = p.card(42, 566, 422, 120, "SIEM, OTLP, Webhooks, ITSM, IdP & GitOps Egress", (
        "• Strict SSRF guard blocks loopback, RFC 1918, link-local & cloud metadata IPs",
        "• Outbound secrets referenced by Vault/KMS secret-ref only (never plaintext logs)",
        "• HMAC-SHA256 webhook signatures + timestamp anti-replay windows",
        "• Strict TLS root verification (no insecure skip-verify); mTLS for RFC 5424 syslog",
    ), accent=SEC, stroke=SEC)
    priv_box = p.card(42, 698, 422, 118, "Privacy & Data Minimisation (LINDDUN-lite)", (
        "• Zero background telemetry to project maintainer (PRIVACY.md)",
        "• RBAC field-level redaction (command lines, usernames, IPs) per role",
        "• Privacy export/delete APIs with legal-hold lock & audit trail",
        "• No secrets in URLs, CLI args, crash dumps or fleet evidence bundles",
    ), accent=MTLS, stroke=MTLS)
    p.badge(42, 540, "T-integ-01..06", THREAT, w=98)

    # STRIDE Matrix table card on bottom right
    p.zone(504, 492, 992, 338, "STRIDE Control Coverage Summary (Per Threat Category)", "Every threat ID in docs/security/threat-model.md maps to code mitigations (`// threat: T-*`) and automated tests", Z_SLATE, tag="STRIDE", tag_colour=INK)

    stride_rows = [
        ("S — Spoofing", THREAT, (
            "• Agent: X.509 mTLS + TrustSet pin",
            "• Admin: Argon2id + MFA + OIDC/SAML",
            "• Files: Authenticode + PageHash",
            "• Webhooks/C-R: HMAC-SHA256",
        )),
        ("T — Tampering", AMBER, (
            "• Policies/Updates: Ed25519/P-384 sigs",
            "• Local Store: SYSTEM ACL + DPAPI",
            "• Audit Logs: RFC 8785 SHA-256 chain",
            "• Anti-TOCTOU: Section-sync + USN",
        )),
        ("R — Repudiation", BRAND, (
            "• Tamper-evident Admin & Elevation logs",
            "• Verify endpoint (/api/v1/audit/verify)",
            "• Two-person review & ticket refs",
            "• Signed E8 & governance attestations",
        )),
        ("I — Info Disclosure", SEC, (
            "• Postgres FORCE RLS + Two-Role split",
            "• Zero-inline CSP + HttpOnly cookies",
            "• RBAC field redaction & SSRF guard",
            "• Zeroize Secret<T> + gitleaks CI",
        )),
        ("D — Denial of Service", MTLS, (
            "• Zero network wait on local decisions",
            "• Native CI stays active if agent dies",
            "• Bounded queues, rate limits & timeouts",
            "• Watchdog healing & safe-mode guard",
        )),
        ("E — Elevation of Priv", OK, (
            "• Stripped elevation tokens (no SeDebug)",
            "• Child-process & UAC hardening",
            "• Grant-ceiling RBAC + step-up auth",
            "• Least-priv distroless server (UID 65532)",
        )),
    ]
    for idx, (stitle, col, slines) in enumerate(stride_rows):
        col_i = idx % 3
        row_i = idx // 3
        cx = 522 + col_i * 322
        cy = 554 + row_i * 134
        p.card(cx, cy, 308, 120, stitle, slines, accent=col, stroke=col, fs=11)

    # Cross-boundary flows
    p.flow(u_actor, agt_box, "IPC", THREAT, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(agt_box, krn_box, "ALPC / CI", PKI, both=True, exit=(0.25, 1), entry=(0.64, 0))
    p.flow(agt_box, srv_agt, "TB-04 mTLS", MTLS, both=True, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(srv_agt, srv_eng, "", MTLS, straight=True)
    p.flow(srv_adm, srv_eng, "", SYNC, straight=True)
    p.flow(srv_eng, db_box, "TB-06 RLS", MTLS, exit=(1, 0.3), entry=(0, 0.5), points=[(1036, 359), (1036, 227)])
    p.flow(pki_box, srv_eng, "Signed", PKI, kind="dashed", exit=(0.5, 1), entry=(0.88, 0), points=[(1379, 306), (948, 306)])
    p.flow(srv_eng, ext_box, "TB-08 Egress", SEC, kind="dashed", exit=(0.12, 1), entry=(1, 0.35), points=[(580, 480), (492, 480), (492, 608)])

    p.legend(848, [
        (THREAT, "TB-02 Endpoint / Threat IDs"),
        (MTLS, "TB-04 mTLS / TB-06 Postgres RLS"),
        (SYNC, "TB-05 Admin HTTPS / Console Security"),
        (PKI, "TB-01 Kernel IPC / TB-07 PKI & Signing"),
        (SEC, "TB-08/09 Outbound SSRF & Privacy"),
        (OK, "TB-11..13 Supply Chain & Hardening"),
    ])
    return p


# ---------------------------------------------------------------------------
# Page 6: Application Control Bypass Attack Trees & Mitigations
# ---------------------------------------------------------------------------
def page_attack_trees() -> Page:
    p = Page("p6", "06 Bypass Attack Trees", 1500, 860)
    p.header_bar(
        "Application Control Bypass Attack Trees & Palisade Mitigations",
        "Representative attack trees from AT-01 through AT-19 in docs/security/threat-model.md (see full doc for AT-11 Safe Mode & AT-19 Trust-Source Abuse)",
    )

    # Root goal banner
    root = p.pill(
        450, 82, 600, 44,
        "ATTACKER GOAL: Execute Unapproved Code or Disable Enforcement on Managed Windows Endpoint",
        fill=THREAT, fs=12,
    )

    trees = [
        (
            "AT-01 / AT-18: LOLBins & Script Abuse",
            "MITRE T1218 / T1059",
            THREAT,
            (
                "• Signed OS proxy (mshta, regsvr32, rundll32)",
                "• PowerShell FullLanguage / -EncodedCommand",
                "• Unsigned JS/VBS/HTA/Python/Office macro",
            ),
            (
                "Mitigations:",
                "• Recommended LOLBin blocklist + arg rules",
                "• PowerShell CLM + AMSI + signed scripts",
                "• Office macro + Trusted Location ACL check",
            ),
        ),
        (
            "AT-02: DLL & Driver Side-Loading / BYOVD",
            "MITRE T1574 / T1068",
            AMBER,
            (
                "• Drop unsigned DLL beside signed EXE",
                "• Load vulnerable signed kernel driver (AT-12)",
                "• Abuse user-writable PATH / search order",
            ),
            (
                "Mitigations:",
                "• Native CI DLL + kernel driver enforcement",
                "• Vulnerable-driver blocklist + HVCI posture",
                "• Reject DLLs in user-writable / Temp folders",
            ),
        ),
        (
            "AT-03 / AT-04 / AT-05: FS Tricks & TOCTOU",
            "MITRE T1036 / T1202",
            BRAND,
            (
                "• Write into user-writable subfolder of allow path",
                "• NTFS junction / symlink / ADS / 8.3 short name",
                "• Swap file bytes between check and execution",
            ),
            (
                "Mitigations:",
                "• ACL audit rejects user-writable path targets",
                "• Reparse-point & ADS rejection in fileid",
                "• Minifilter pre-exec section-sync handle lock",
            ),
        ),
        (
            "AT-06 / AT-07 / AT-08: Policy & Clock Rollback",
            "MITRE T1562.001",
            SEC,
            (
                "• Replay older permissive signed policy bundle",
                "• Wind system clock backward to revive expiry",
                "• Corrupt local policy cache to force fail-open",
            ),
            (
                "Mitigations:",
                "• Monotonic policy revision persisted in store",
                "• Authenticated server/SNTP clock anchor",
                "• Signature verify + fail-closed on corruption",
            ),
        ),
        (
            "AT-09 / AT-10 / AT-14: Agent & Driver Tamper",
            "MITRE T1562 / T1489",
            MTLS,
            (
                "• Stop, kill, suspend or debug PalisadeAgent",
                "• Unload minifilter or alter filter altitude",
                "• Uninstall via Settings / msiexec without auth",
            ),
            (
                "Mitigations:",
                "• Native CI keeps enforcing even if agent stops",
                "• PalisadeHealth mutual watchdog + PPL ready",
                "• Single-use signed unlock token for stop/remove",
            ),
        ),
        (
            "AT-13..17: Control & Token Abuse",
            "MITRE T1134 / T1195",
            OK,
            (
                "• Impersonate user/token on agent IPC or UAC",
                "• Malicious admin pushes allow-all policy",
                "• Hijack enrolment or agent update channel",
            ),
            (
                "Mitigations:",
                "• Stripped elevation tokens + caller SID check",
                "• Two-person review + static lint + audit chain",
                "• Scoped reg codes + TUF signed updates",
            ),
        ),
    ]

    gutter_x = [14, 504, 996]
    for idx, (title, attack_id, col, vectors, mitigations) in enumerate(trees):
        col_i = idx % 3
        row_i = idx // 3
        x = 32 + col_i * 488
        y = 166 + row_i * 324

        # Branch container (no duplicate subtitle since MITRE pill carries it)
        branch = p.zone(x, y, 458, 296, title, "", Z_EXT, title_colour=col, fs=12.5, tag=attack_id, tag_colour=col)
        v_card = p.card(x + 14, y + 48, 430, 106, "Attack Vectors (OR)", vectors, accent=THREAT, fill="#fff5f5", stroke=THREAT, fs=11)
        m_card = p.card(x + 14, y + 174, 430, 108, "Palisade Defence-in-Depth", mitigations, accent=OK, fill="#f0fdf4", stroke=OK, fs=11)
        p.flow(v_card, m_card, "Blocked / Mitigated", OK, straight=True)

        if row_i == 0:
            p.flow(root, branch, "", THREAT, exit=(0.2 + col_i * 0.3, 1), entry=(0.5, 0))
        else:
            gx = gutter_x[col_i]
            p.flow(
                root, branch, "", THREAT, kind="dashed",
                exit=(0.15 + col_i * 0.35, 1), entry=(0, 0.12),
                points=[(450 + (0.15 + col_i * 0.35) * 600, 146), (gx, 146), (gx, y + 36)],
            )

    p.legend(806, [
        (THREAT, "Attacker Goal & Bypass Vectors (OR)"),
        (OK, "Enforced Palisade Mitigations & Controls"),
        (SYNC, "FS Hygiene & Pre-Exec Anti-TOCTOU"),
        (SEC, "Anti-Rollback & Clock-Anchor Integrity"),
        (MTLS, "Native CI Persistence & Tamper Watchdog"),
        (AMBER, "DLL / Kernel Driver & BYOVD Protection"),
    ])
    return p


def main() -> None:
    pages = [
        page_system_architecture(),
        page_enforcement(),
        page_elevation_and_dev(),
        page_policy_as_code(),
        page_stride_threat_model(),
        page_attack_trees(),
    ]
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mxfile host="app.diagrams.net" modified="2026-12-11T00:00:00.000Z" '
        'agent="palisade-build-drawio" version="24.0.0" type="device">\n'
        + "\n".join(pg.xml() for pg in pages)
        + "\n</mxfile>\n"
    )
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(xml)
    print(f"Wrote {OUT} ({len(pages)} pages)")


if __name__ == "__main__":
    main()
