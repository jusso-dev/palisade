//! Machine-readable Essential Eight risk trade-off table for developer
//! workstation mechanisms (#172).
//!
//! Each [`DevExceptionCategory`] has an entry in [`RISK_TABLE`] documenting
//! what the mechanism allows, the threat it opens, likelihood factors, default
//! compensating controls, affected E8/ISM controls, recommended alternatives,
//! and default expiry action.

#![forbid(unsafe_code)]

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Category of a developer workstation exception (#172).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DevExceptionCategory {
    /// Developer build-output folder allowance.
    DevFolder,
    /// Build toolchain with chained trust beyond `run_only`.
    Toolchain,
    /// Time-boxed ephemeral trust for locally built binaries.
    EphemeralTrust,
    /// Standing developer mode (`dev_mode.entry = always`).
    DevModeStanding,
    /// Recommended-blocklist tool allowed on developer workstations (ISM-1544).
    BlocklistConflict,
    /// Guest subsystem or virtualised execution environment.
    Subsystem,
    /// Process debugging privilege (`SeDebugPrivilege`) profile.
    DebugPrivilege,
    /// Test-signing or kernel-debugging enablement.
    TestSigning,
    /// Autonomous or interactive AI coding tooling allowance.
    AiTooling,
    /// Performance telemetry exclusion (such as `ignore_container_io`).
    PerfExclusion,
    /// Broad trust on an internal corporate certificate authority.
    InternalCaBroadTrust,
    /// Other governed developer workstation deviation.
    Other,
}

impl DevExceptionCategory {
    /// Every developer exception category in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::DevFolder,
        Self::Toolchain,
        Self::EphemeralTrust,
        Self::DevModeStanding,
        Self::BlocklistConflict,
        Self::Subsystem,
        Self::DebugPrivilege,
        Self::TestSigning,
        Self::AiTooling,
        Self::PerfExclusion,
        Self::InternalCaBroadTrust,
        Self::Other,
    ];

    /// Canonical `snake_case` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DevFolder => "dev_folder",
            Self::Toolchain => "toolchain",
            Self::EphemeralTrust => "ephemeral_trust",
            Self::DevModeStanding => "dev_mode_standing",
            Self::BlocklistConflict => "blocklist_conflict",
            Self::Subsystem => "subsystem",
            Self::DebugPrivilege => "debug_privilege",
            Self::TestSigning => "test_signing",
            Self::AiTooling => "ai_tooling",
            Self::PerfExclusion => "perf_exclusion",
            Self::InternalCaBroadTrust => "internal_ca_broad_trust",
            Self::Other => "other",
        }
    }

    /// Human-readable display label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::DevFolder => "Dev folders",
            Self::Toolchain => "Toolchain chained trust",
            Self::EphemeralTrust => "Ephemeral build trust",
            Self::DevModeStanding => "Developer mode standing",
            Self::BlocklistConflict => "Recommended-blocklist conflicts",
            Self::Subsystem => "Subsystems and VMs",
            Self::DebugPrivilege => "Debug privilege",
            Self::TestSigning => "Test signing and kernel debug",
            Self::AiTooling => "AI tooling",
            Self::PerfExclusion => "Perf exclusions",
            Self::InternalCaBroadTrust => "Broad internal-CA trust",
            Self::Other => "Other developer exception",
        }
    }

    /// Parses a `snake_case` category name (case-insensitive, trimmed).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        Self::ALL.iter().copied().find(|c| c.as_str() == norm)
    }

    /// Default action applied to linked allowances when `review_by` expires.
    ///
    /// `BlocklistConflict` and `TestSigning` default to [`ExpiryAction::Disable`];
    /// all other categories default to [`ExpiryAction::Audit`].
    #[must_use]
    pub const fn default_expiry_action(self) -> ExpiryAction {
        match self {
            Self::BlocklistConflict | Self::TestSigning => ExpiryAction::Disable,
            Self::DevFolder
            | Self::Toolchain
            | Self::EphemeralTrust
            | Self::DevModeStanding
            | Self::Subsystem
            | Self::DebugPrivilege
            | Self::AiTooling
            | Self::PerfExclusion
            | Self::InternalCaBroadTrust
            | Self::Other => ExpiryAction::Audit,
        }
    }
}

impl fmt::Display for DevExceptionCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Action taken on linked allowances when a developer exception expires.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryAction {
    /// Downgrade linked allowances to audit mode.
    Audit,
    /// Disable linked allowances completely.
    Disable,
}

impl ExpiryAction {
    /// Canonical `snake_case` label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Disable => "disable",
        }
    }
}

impl fmt::Display for ExpiryAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Concrete developer mechanism that triggers automatic draft exception
/// creation when enabled (#172).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeveloperMechanism {
    /// Enabling a developer build-output folder.
    DevFolder,
    /// Enabling a toolchain with `trust_mode != run_only`.
    ToolchainChainedTrust,
    /// Enabling ephemeral local build trust.
    EphemeralTrust,
    /// Enabling standing developer mode (`dev_mode.entry = always`).
    DevModeStanding,
    /// Enabling a recommended-blocklist conflict entry.
    BlocklistConflict,
    /// Enabling a guest subsystem or VM allowance.
    Subsystem,
    /// Enabling a debug or kernel diagnostic profile.
    DebugPrivilege,
    /// Enabling test signing or kernel debugging.
    TestSigning,
    /// Enabling AI coding assistant tooling exceptions.
    AiTooling,
    /// Enabling a container I/O performance exclusion (`ignore_container_io`).
    IgnoreContainerIo,
    /// Enabling a broad internal corporate CA trust rule.
    InternalCaBroadTrust,
    /// Enabling another custom developer exception mechanism.
    Other,
}

impl DeveloperMechanism {
    /// Every mechanism variant in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::DevFolder,
        Self::ToolchainChainedTrust,
        Self::EphemeralTrust,
        Self::DevModeStanding,
        Self::BlocklistConflict,
        Self::Subsystem,
        Self::DebugPrivilege,
        Self::TestSigning,
        Self::AiTooling,
        Self::IgnoreContainerIo,
        Self::InternalCaBroadTrust,
        Self::Other,
    ];

    /// Maps the mechanism to its [`DevExceptionCategory`].
    #[must_use]
    pub const fn category(self) -> DevExceptionCategory {
        match self {
            Self::DevFolder => DevExceptionCategory::DevFolder,
            Self::ToolchainChainedTrust => DevExceptionCategory::Toolchain,
            Self::EphemeralTrust => DevExceptionCategory::EphemeralTrust,
            Self::DevModeStanding => DevExceptionCategory::DevModeStanding,
            Self::BlocklistConflict => DevExceptionCategory::BlocklistConflict,
            Self::Subsystem => DevExceptionCategory::Subsystem,
            Self::DebugPrivilege => DevExceptionCategory::DebugPrivilege,
            Self::TestSigning => DevExceptionCategory::TestSigning,
            Self::AiTooling => DevExceptionCategory::AiTooling,
            Self::IgnoreContainerIo => DevExceptionCategory::PerfExclusion,
            Self::InternalCaBroadTrust => DevExceptionCategory::InternalCaBroadTrust,
            Self::Other => DevExceptionCategory::Other,
        }
    }

    /// Canonical `snake_case` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DevFolder => "dev_folder",
            Self::ToolchainChainedTrust => "toolchain_chained_trust",
            Self::EphemeralTrust => "ephemeral_trust",
            Self::DevModeStanding => "dev_mode_standing",
            Self::BlocklistConflict => "blocklist_conflict",
            Self::Subsystem => "subsystem",
            Self::DebugPrivilege => "debug_privilege",
            Self::TestSigning => "test_signing",
            Self::AiTooling => "ai_tooling",
            Self::IgnoreContainerIo => "ignore_container_io",
            Self::InternalCaBroadTrust => "internal_ca_broad_trust",
            Self::Other => "other",
        }
    }
}

/// One row of the machine-readable developer risk trade-off table (#172).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RiskEntry {
    /// Exception category covered by this entry.
    pub category: DevExceptionCategory,
    /// Human-readable mechanism title.
    pub mechanism_name: &'static str,
    /// Summary of what the mechanism allows on the endpoint.
    pub what_it_allows: &'static str,
    /// Primary security threat opened by the allowance.
    pub threat_opened: &'static str,
    /// Factors that raise or lower exploitation likelihood.
    pub likelihood_factors: &'static [&'static str],
    /// Recommended default compensating controls pre-filled into draft exceptions.
    pub default_compensating_controls: &'static [&'static str],
    /// Essential Eight and ISM controls affected by this deviation.
    pub affected_controls: &'static [&'static str],
    /// Safer architectural alternative to prefer where feasible.
    pub recommended_alternative: &'static str,
    /// Default action taken on linked allowances when `review_by` passes.
    pub default_expiry_action: ExpiryAction,
    /// Default unmitigated `(likelihood, impact)` score (1-5 each).
    pub default_risk_before: (u8, u8),
    /// Default residual `(likelihood, impact)` score with compensations (1-5 each).
    pub default_risk_after: (u8, u8),
    /// Default caveats pre-filled into draft exceptions.
    pub default_caveats: &'static str,
}

/// Authoritative machine-readable risk trade-off table covering every
/// [`DevExceptionCategory`].
pub const RISK_TABLE: &[RiskEntry] = &[
    RiskEntry {
        category: DevExceptionCategory::DevFolder,
        mechanism_name: "Dev folders",
        what_it_allows: "Execution of unsigned build outputs inside designated developer project directories.",
        threat_opened: "A user-dropped or malware-dropped binary executes if it masquerades as toolchain output.",
        likelihood_factors: &[
            "User-writable directory exposure to browser downloads or untrusted archives",
            "Missing provenance check linking file creation to an approved compiler process",
            "Overbroad folder path encompassing non-build directories",
        ],
        default_compensating_controls: &[
            "Require created_by approved toolchain provenance",
            "Enforce strict NTFS ACL validation restricting write access to the assigned developer",
            "Gate execution behind active developer-mode sessions",
            "Enable full allow-event logging with file hash and parent lineage",
        ],
        affected_controls: &["ISM-1870", "ISM-1392", "ISM-0846"],
        recommended_alternative: "Ephemeral build trust or automated code signing in the build pipeline.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (4, 4),
        default_risk_after: (2, 3),
        default_caveats: "Scoped strictly to named developer workstation groups and validated build output folders.",
    },
    RiskEntry {
        category: DevExceptionCategory::Toolchain,
        mechanism_name: "Toolchain chained trust",
        what_it_allows: "Build tools and package managers with trust_mode beyond run_only to pass trust to spawned tools or generated outputs.",
        threat_opened: "Supply-chain code such as package install scripts or prebuilt native binaries inherits execution trust.",
        likelihood_factors: &[
            "Use of public package registries without hash pinning or internal mirroring",
            "Post-install lifecycle scripts executing arbitrary shell commands",
            "Unbounded process inheritance depth from the trusted toolchain",
        ],
        default_compensating_controls: &[
            "Set install_scripts to contain to restrict lifecycle script actions",
            "Set trust_fetched_binaries to signed_only",
            "Pin package fetches to an internal vetted registry mirror",
            "Enforce a strict child-process inheritance depth limit",
        ],
        affected_controls: &["ISM-1657", "ISM-0846"],
        recommended_alternative: "Run toolchains in run_only mode with pre-signed internal packages or isolated build runners.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (4, 4),
        default_risk_after: (2, 3),
        default_caveats: "Applies only to enumerated build toolchains on designated developer profiles.",
    },
    RiskEntry {
        category: DevExceptionCategory::EphemeralTrust,
        mechanism_name: "Ephemeral build trust",
        what_it_allows: "Short-lived hash-based execution trust for freshly compiled local binaries on a single workstation.",
        threat_opened: "A compromised build script produces a trusted binary that can execute for up to 12 hours on that device.",
        likelihood_factors: &[
            "Long trust TTL extending beyond active edit-compile-test cycles",
            "Build tasks permitted to fetch remote executables during compilation",
            "Shared workstation usage without per-user scoping",
        ],
        default_compensating_controls: &[
            "Scope ephemeral hashes strictly to the initiating user and single device",
            "Enforce a short TTL (maximum 12 hours) with automatic revocation",
            "Enable network-fetch guard blocking downloaded executables from gaining build trust",
            "Emit full allow and creation telemetry for every ephemeral hash",
        ],
        affected_controls: &["ISM-0955"],
        recommended_alternative: "CI-backed Authenticode signing for shared or long-lived test artefacts.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (3, 3),
        default_risk_after: (2, 2),
        default_caveats: "Remains hash-based per ISM-0955 and never propagates across devices.",
    },
    RiskEntry {
        category: DevExceptionCategory::DevModeStanding,
        mechanism_name: "Developer mode standing",
        what_it_allows: "Continuous developer-profile policy relaxation (dev_mode.entry = always) without per-session activation.",
        threat_opened: "Permanent looser application control posture persists during non-development browsing and email activity.",
        likelihood_factors: &[
            "Same workstation used for general internet browsing and corporate email",
            "Absence of time-boxed session boundaries or periodic re-authentication",
            "Broad group assignment extending beyond active engineering staff",
        ],
        default_compensating_controls: &[
            "Restrict standing mode to explicit device and user pairs",
            "Log all developer-profile allow decisions for continuous SIEM monitoring",
            "Require quarterly or annual review attestation with usage validation",
        ],
        affected_controls: &["ISM-0846"],
        recommended_alternative: "Time-boxed on-demand developer mode sessions with automatic expiry.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (4, 4),
        default_risk_after: (3, 3),
        default_caveats: "Does not exempt the user from application control; mandatory blocklists remain enforced.",
    },
    RiskEntry {
        category: DevExceptionCategory::BlocklistConflict,
        mechanism_name: "Recommended-blocklist conflicts",
        what_it_allows: "Execution of developer tools listed on the recommended application blocklist (build engines, interactive compilers and REPLs, managed runtime hosts, subsystem launchers, debuggers).",
        threat_opened: "Well-known living-off-the-land binary (LOLBin) abuse to bypass application control or execute arbitrary payloads.",
        likelihood_factors: &[
            "Unrestricted command-line arguments allowing arbitrary script or project execution",
            "Execution permitted outside developer profiles or by non-developer users",
            "Lack of process containment restricting network and credential-store access",
        ],
        default_compensating_controls: &[
            "Restrict allowance strictly to developer workstation profiles",
            "Apply application containment restricting sensitive file, registry, and network access",
            "Enforce strict command-line argument and parent-process allow rules",
            "Record explicit ISM-1544 alternate-control attestation and allow logging",
        ],
        affected_controls: &["ISM-1544"],
        recommended_alternative: "Remove the conflicting tool from workstations and execute builds in hardened remote CI runners.",
        default_expiry_action: ExpiryAction::Disable,
        default_risk_before: (5, 4),
        default_risk_after: (3, 3),
        default_caveats: "Direct deviation from ISM-1544; evidence packs label affected devices as Alternate control at best and disable automatically on expiry.",
    },
    RiskEntry {
        category: DevExceptionCategory::Subsystem,
        mechanism_name: "Subsystems and VMs",
        what_it_allows: "Execution inside a local guest operating system subsystem, container runtime, or workstation virtual machine.",
        threat_opened: "An unmanaged execution environment operates outside host-level application control enforcement.",
        likelihood_factors: &[
            "Bidirectional host-guest filesystem mounts exposing host user profiles and credentials",
            "Host interoperability allowing guest processes to launch host binaries",
            "Unpatched or unmonitored guest images with unrestricted outbound internet access",
        ],
        default_compensating_controls: &[
            "Apply guest-side application control or immutable container image verification",
            "Disable or restrict host-guest binary interop bridges",
            "Enforce credential-path protection preventing guest access to host tokens and keys",
        ],
        affected_controls: &["ISM-1871"],
        recommended_alternative: "Managed remote development environments with centralised policy enforcement.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (4, 4),
        default_risk_after: (2, 3),
        default_caveats: "Guest environments are recorded as unmanaged execution environments in E17 evidence unless guest controls are verified.",
    },
    RiskEntry {
        category: DevExceptionCategory::DebugPrivilege,
        mechanism_name: "Debug privilege",
        what_it_allows: "Granting process debugging rights (SeDebugPrivilege) or elevated debugger attachment on developer workstations.",
        threat_opened: "Arbitrary memory read or injection into other processes, leading to credential exposure or control bypass.",
        likelihood_factors: &[
            "Unrestricted debugger binary allowlist permitting arbitrary process inspection",
            "High-integrity debugger sessions able to inspect system or credential processes",
            "Absence of LSA protection or credential isolation on the host",
        ],
        default_compensating_controls: &[
            "Permit only named, publisher-verified debugger binaries",
            "Restrict debugging to medium-integrity developer-owned target processes",
            "Verify LSA protection (RunAsPPL) and credential guard are enabled",
        ],
        affected_controls: &["ISM-1508", "ISM-1861"],
        recommended_alternative: "User-mode debugging of child processes owned by the developer without SeDebugPrivilege.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (4, 5),
        default_risk_after: (2, 3),
        default_caveats: "Never permitted against protected security subsystems or privileged host services.",
    },
    RiskEntry {
        category: DevExceptionCategory::TestSigning,
        mechanism_name: "Test signing and kernel debug",
        what_it_allows: "Enabling OS test-signing boot mode or kernel debugging to load locally signed kernel drivers.",
        threat_opened: "Arbitrary unsigned or self-signed kernel driver loading and weakened hypervisor-enforced code integrity protections.",
        likelihood_factors: &[
            "Persistent test-signing boot configuration left enabled after driver testing",
            "Non-isolated workstation connected to corporate production networks",
            "Weak protection of the test-signing private key",
        ],
        default_compensating_controls: &[
            "Restrict eligibility strictly to the dedicated driver_dev device group",
            "Require MFA and explicit two-person approval prior to activation",
            "Enforce automatic boot-configuration revert after the approved test window",
            "Raise device risk score and isolate network access while test signing is active",
        ],
        affected_controls: &["ISM-1658", "ISM-1659", "ISM-1896"],
        recommended_alternative: "Isolated hardware test lab or virtualised kernel-debugging VM excluded from corporate network trust.",
        default_expiry_action: ExpiryAction::Disable,
        default_risk_before: (4, 5),
        default_risk_after: (2, 4),
        default_caveats: "Disables automatically on expiry; device is non-compliant with kernel code-integrity controls while active.",
    },
    RiskEntry {
        category: DevExceptionCategory::AiTooling,
        mechanism_name: "AI tooling",
        what_it_allows: "Execution of autonomous or interactive AI coding agents and model-driven tool runners on developer workstations.",
        threat_opened: "Prompt-injected or unintended autonomous command execution, credential access, and source or secret exfiltration.",
        likelihood_factors: &[
            "Unattended command execution against untrusted repositories or external inputs",
            "Broad filesystem read access including local credential stores and SSH keys",
            "Unrestricted outbound network egress to arbitrary endpoints",
        ],
        default_compensating_controls: &[
            "Run AI tooling inside strict application containment profiles",
            "Enforce never-elevate policy blocking administrative privilege acquisition",
            "Apply command-policy allowlists and destructive-command blocks",
            "Restrict network egress to approved model API endpoints via allowlist",
        ],
        affected_controls: &["ISM-1491", "ISM-1870"],
        recommended_alternative: "Sandboxed remote workspace or read-only suggestion mode without autonomous local shell execution.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (4, 4),
        default_risk_after: (2, 3),
        default_caveats: "Requires active command-policy governance and credential-path containment.",
    },
    RiskEntry {
        category: DevExceptionCategory::PerfExclusion,
        mechanism_name: "Perf exclusions",
        what_it_allows: "Skipping high-volume telemetry or container I/O tracking (such as ignore_container_io) to reduce build latency.",
        threat_opened: "Reduced forensic visibility and telemetry granularity for excluded build I/O paths, without relaxing execution enforcement.",
        likelihood_factors: &[
            "Exclusions scoped too broadly beyond ephemeral build cache directories",
            "Lack of aggregated health or summary counters for excluded paths",
        ],
        default_compensating_controls: &[
            "Keep application control execution enforcement unchanged on excluded paths",
            "Retain aggregated execution and volume statistics for anomaly detection",
        ],
        affected_controls: &["ISM-0585"],
        recommended_alternative: "Tune file-identity cache sizes and path-specific telemetry budgets instead of excluding telemetry.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (2, 2),
        default_risk_after: (1, 2),
        default_caveats: "Minimal Essential Eight enforcement impact; must never disable execution evaluation.",
    },
    RiskEntry {
        category: DevExceptionCategory::InternalCaBroadTrust,
        mechanism_name: "Broad internal-CA trust",
        what_it_allows: "Trusting executables signed by an internal corporate certificate authority without product-level or EKU scoping.",
        threat_opened: "Any binary signed by the corporate CA executes fleet-wide; a compromised signing key or pipeline grants universal trust.",
        likelihood_factors: &[
            "Developer workstations holding direct access to code-signing private keys",
            "Signing service lacking automated build-provenance and review gates",
            "Absence of product-name, leaf-certificate, or EKU constraints in publisher rules",
        ],
        default_compensating_controls: &[
            "Narrow trust rules to product-scoped publisher criteria where supported",
            "Store CA and code-signing keys exclusively in hardware security modules (HSM)",
            "Enforce signing-service policy checks and CI build-provenance verification",
            "Maintain signed-artefact transparency logs and revocation monitoring",
        ],
        affected_controls: &["ISM-1471"],
        recommended_alternative: "Product-scoped publisher rules backed by dedicated per-pipeline signing certificates.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (3, 5),
        default_risk_after: (2, 3),
        default_caveats: "Requires documented key-custody controls and rapid certificate revocation procedures.",
    },
    RiskEntry {
        category: DevExceptionCategory::Other,
        mechanism_name: "Other developer exception",
        what_it_allows: "Custom developer workstation deviation not covered by a specialised built-in mechanism.",
        threat_opened: "Unclassified relaxation of application control increases the risk of unauthorised code execution.",
        likelihood_factors: &[
            "Bespoke rule scope lacking standard automated guardrails",
            "Potential overlap with user-writable paths or unverified binaries",
        ],
        default_compensating_controls: &[
            "Restrict scope to named devices and users with explicit justification",
            "Enable full allow-event telemetry and SIEM review",
            "Require security-authority residual risk sign-off and annual review",
        ],
        affected_controls: &["ISM-0846", "ISM-1582"],
        recommended_alternative: "Adopt a publisher-signed or hash-pinned standard policy rule without custom deviation.",
        default_expiry_action: ExpiryAction::Audit,
        default_risk_before: (4, 4),
        default_risk_after: (2, 3),
        default_caveats: "Must include bespoke compensating controls and explicit authority approval before enforcement.",
    },
];

/// Returns the complete machine-readable risk trade-off table.
#[must_use]
pub const fn risk_table() -> &'static [RiskEntry] {
    RISK_TABLE
}

/// Looks up the [`RiskEntry`] for a given [`DevExceptionCategory`].
///
/// Every [`DevExceptionCategory`] variant is guaranteed to exist in
/// [`RISK_TABLE`].
#[must_use]
pub const fn lookup_risk(category: DevExceptionCategory) -> &'static RiskEntry {
    let idx = match category {
        DevExceptionCategory::DevFolder => 0,
        DevExceptionCategory::Toolchain => 1,
        DevExceptionCategory::EphemeralTrust => 2,
        DevExceptionCategory::DevModeStanding => 3,
        DevExceptionCategory::BlocklistConflict => 4,
        DevExceptionCategory::Subsystem => 5,
        DevExceptionCategory::DebugPrivilege => 6,
        DevExceptionCategory::TestSigning => 7,
        DevExceptionCategory::AiTooling => 8,
        DevExceptionCategory::PerfExclusion => 9,
        DevExceptionCategory::InternalCaBroadTrust => 10,
        DevExceptionCategory::Other => 11,
    };
    &RISK_TABLE[idx]
}

/// Renders [`RISK_TABLE`] as a Markdown summary table for documentation or UI
/// consumption.
#[must_use]
pub fn render_markdown_table() -> String {
    use core::fmt::Write as _;

    let mut out = String::from(
        "| Category | Mechanism | What it allows | Threat opened | Default compensating controls | Affected E8/ISM | Recommended alternative | Default expiry |\n\
         |---|---|---|---|---|---|---|---|\n",
    );
    for entry in RISK_TABLE {
        let controls = entry.default_compensating_controls.join("; ");
        let ism = entry.affected_controls.join(", ");
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} | {} | `{}` |",
            entry.category.as_str(),
            entry.mechanism_name,
            entry.what_it_allows,
            entry.threat_opened,
            controls,
            ism,
            entry.recommended_alternative,
            entry.default_expiry_action.as_str(),
        );
    }
    out
}
