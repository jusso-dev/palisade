//! Static lint registry for Palisade policy analysis (#191).
//!
//! Every lint has a stable forever ID (`PAL1001`–`PAL6003`), kebab-case name,
//! category, default severity, description, rationale, fix hint, and ISM
//! control references.

#![forbid(unsafe_code)]

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Category of a static policy lint (#191).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LintCategory {
    /// Logic, structure, conflict, and reference defects (`PAL1xxx`).
    Correctness,
    /// Weaknesses that allow execution-control bypass (`PAL2xxx`).
    Security,
    /// Ownership, justification, review, and exception hygiene (`PAL3xxx`).
    Governance,
    /// Essential Eight maturity-profile compliance gaps (`PAL4xxx`).
    Compliance,
    /// OS-native compilation target incompatibilities (`PAL5xxx`).
    Compat,
    /// Scale and matcher performance recommendations (`PAL6001`–`PAL6002`).
    Performance,
    /// Formatting and canonical representation (`PAL6003`).
    Style,
}

impl LintCategory {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Correctness => "correctness",
            Self::Security => "security",
            Self::Governance => "governance",
            Self::Compliance => "compliance",
            Self::Compat => "compat",
            Self::Performance => "performance",
            Self::Style => "style",
        }
    }
}

impl fmt::Display for LintCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Severity of a static policy lint diagnostic (#191).
///
/// Ordered from least severe (`Hint`) to most severe (`Error`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Style or optional improvement hint.
    Hint,
    /// Informational finding or advisory note.
    Info,
    /// Likely mistake, security weakness, or governance gap.
    Warning,
    /// Blocking defect or mandatory compliance failure.
    Error,
}

impl LintSeverity {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hint => "hint",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    /// SARIF 2.1.0 `level` string (`error`, `warning`, or `note`).
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info | Self::Hint => "note",
        }
    }

    /// Parses a case-insensitive severity name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warning" | "warn" => Some(Self::Warning),
            "info" => Some(Self::Info),
            "hint" => Some(Self::Hint),
            _ => None,
        }
    }
}

impl fmt::Display for LintSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Immutable specification for a registered static lint (#191).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LintSpec {
    /// Stable forever identifier (`PAL1001`, ...).
    pub id: &'static str,
    /// Stable kebab-case rule name.
    pub name: &'static str,
    /// Functional category.
    pub category: LintCategory,
    /// Default severity in the `default` profile.
    pub default_severity: LintSeverity,
    /// Short one-line description.
    pub description: &'static str,
    /// Security, correctness, or compliance rationale.
    pub rationale: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
    /// Applicable ASD ISM control identifiers.
    pub ism_refs: &'static [&'static str],
}

/// Authoritative, append-only registry of every static policy lint (#191).
///
/// IDs are stable forever and must never be renumbered or reused.
pub const LINT_REGISTRY: &[LintSpec] = &[
    // ---- Correctness (PAL1001–PAL1011) -------------------------------------
    LintSpec {
        id: "PAL1001",
        name: "duplicate-rule",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Warning,
        description: "Duplicate rule with identical match criteria and action in the same scope.",
        rationale: "Redundant rules bloat policy bundles, complicate audits, and risk drift when only one copy is later edited.",
        fix_hint: "Remove the duplicate rule or consolidate its metadata into the primary rule.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1002",
        name: "contradictory-rules",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Error,
        description: "Two active rules have the same match criteria with opposite actions.",
        rationale: "Contradictory allow and deny rules produce confusing enforcement behaviour that depends solely on precedence tie-breaking.",
        fix_hint: "Remove the obsolete rule or narrow one rule's scope or criteria so the intent is explicit.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1003",
        name: "shadowed-rule",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Warning,
        description: "Rule is shadowed by an earlier or higher-precedence rule that fully covers it.",
        rationale: "A shadowed rule can never decide an evaluation outcome, masking operator intent and leaving dead policy behind.",
        fix_hint: "Reorder rules, narrow the covering rule, or remove the unreachable rule.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1004",
        name: "unreachable-after-catch-all",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Error,
        description: "Rule appears after a match-everything catch-all rule.",
        rationale: "Under ordered evaluation, any rule after a catch-all is dead code and will never be reached.",
        fix_hint: "Move the catch-all rule to the end of the rule set or assign it the highest order value.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1005",
        name: "unresolved-reference",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Error,
        description: "Policy or rule references a missing rule set, library fragment, template, or computer group.",
        rationale: "Unresolved references fail bundle compilation or leave rules silently ineffective at runtime.",
        fix_hint: "Define the referenced object or update the identifier to match an existing resource.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1006",
        name: "empty-rule-group",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Warning,
        description: "Rule set contains no rules or policy assigns no rule sets.",
        rationale: "Empty assignments often indicate an incomplete draft or accidental removal of baseline rules.",
        fix_hint: "Populate the rule set with rules or remove the empty reference from the policy.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1007",
        name: "invalid-version-range",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Error,
        description: "Version criterion has min > max or a malformed four-part version string.",
        rationale: "Malformed version strings or inverted bounds never match intended binaries and fail strict validation.",
        fix_hint: "Use valid numeric dotted versions (e.g. `1.2.3.4`) with minimum <= maximum.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1008",
        name: "regex-invalid-or-catastrophic",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Error,
        description: "Regular expression is syntactically invalid or contains nested quantifiers prone to catastrophic backtracking.",
        rationale: "While Palisade's evaluator is linear-time, invalid expressions fail to compile and backtracking patterns can stall external compile targets.",
        fix_hint: "Fix the regular expression syntax and eliminate nested unbounded quantifiers such as `(a+)+`.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1009",
        name: "expired-rule-still-present",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Warning,
        description: "Rule has an `expires_at` timestamp in the past and is still present in the policy.",
        rationale: "Expired rules clutter policy bundles and obscure the active trust surface during reviews.",
        fix_hint: "Remove the expired rule or renew it with a new review and expiry date if still required.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL1010",
        name: "duplicate-rule-id",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Error,
        description: "Duplicate rule ID across the policy or duplicate rule name within a rule set.",
        rationale: "Rule IDs must remain globally unique for audit attribution, diffs, and hit-counter correlation.",
        fix_hint: "Assign a fresh UUIDv7 rule ID and distinct display name to each rule.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL1011",
        name: "conflicting-mode",
        category: LintCategory::Correctness,
        default_severity: LintSeverity::Error,
        description: "Supplemental policy or overlay attempts to change enforcement mode where the base policy controls it.",
        rationale: "Supplemental policies extend trust only and cannot weaken or override the base policy's enforcement posture.",
        fix_hint: "Remove the conflicting mode override from the supplemental policy or rule set.",
        ism_refs: &[],
    },
    // ---- Security (PAL2001–PAL2014) ----------------------------------------
    LintSpec {
        id: "PAL2001",
        name: "user-writable-path-rule",
        category: LintCategory::Security,
        default_severity: LintSeverity::Error,
        description: "Allow path rule targets a user-writable directory or known writable Windows subfolder.",
        rationale: "Unprivileged users can drop arbitrary binaries into user-writable folders, completely bypassing path-based application control.",
        fix_hint: "Replace the path allow rule with a publisher+product signer rule or SHA-256 hash rule, or harden directory ACLs.",
        ism_refs: &["ISM-1392", "ISM-1746"],
    },
    LintSpec {
        id: "PAL2002",
        name: "overly-broad-wildcard",
        category: LintCategory::Security,
        default_severity: LintSeverity::Error,
        description: "Wildcard pattern spans drive roots, all executables, user-controlled path segments, or trusts a bare root CA.",
        rationale: "Overly broad wildcards and root-CA-only trust silently authorise untrusted executables across the system.",
        fix_hint: "Restrict paths to specific admin-protected subdirectories and pair signers with leaf publisher and product constraints.",
        ism_refs: &["ISM-1392", "ISM-1471"],
    },
    LintSpec {
        id: "PAL2003",
        name: "filename-only-rule",
        category: LintCategory::Security,
        default_severity: LintSeverity::Error,
        description: "Allow rule relies solely on mutable file name or unsigned version-resource metadata.",
        rationale: "Attackers can trivially rename or spoof PE version resources to match filename-only allow rules.",
        fix_hint: "Anchor the allow rule with a SHA-256 hash or a verified Authenticode publisher and product name.",
        ism_refs: &["ISM-0955", "ISM-1471"],
    },
    LintSpec {
        id: "PAL2004",
        name: "publisher-without-product",
        category: LintCategory::Security,
        default_severity: LintSeverity::Warning,
        description: "Signer allow rule matches a publisher without constraining the product name.",
        rationale: "Trusting an entire publisher allows every binary signed by that vendor, including dual-use or deprecated tools.",
        fix_hint: "Add a `meta.product_name`, `msi.product_name`, or `package.family_name` criterion alongside the signer.",
        ism_refs: &["ISM-1471"],
    },
    LintSpec {
        id: "PAL2005",
        name: "signer-expired-or-revoked",
        category: LintCategory::Security,
        default_severity: LintSeverity::Error,
        description: "Signer certificate is expired or revoked according to the fleet file catalogue.",
        rationale: "Revoked certificates may indicate compromised signing keys; expired certificates without valid timestamps fail trust checks.",
        fix_hint: "Remove the revoked signer rule or migrate to the vendor's current replacement signing certificate.",
        ism_refs: &["ISM-1471"],
    },
    LintSpec {
        id: "PAL2006",
        name: "weak-hash-only",
        category: LintCategory::Security,
        default_severity: LintSeverity::Error,
        description: "Allow rule uses SHA-1 or MD5 as its sole cryptographic hash.",
        rationale: "SHA-1 and MD5 are collision-prone and unsuitable as standalone application control trust anchors.",
        fix_hint: "Replace the weak hash with `hash.sha256` or `hash.authenticode_sha256`.",
        ism_refs: &["ISM-0955"],
    },
    LintSpec {
        id: "PAL2007",
        name: "allow-lolbin",
        category: LintCategory::Security,
        default_severity: LintSeverity::Warning,
        description: "Allow rule explicitly permits a binary listed on the recommended application blocklist.",
        rationale: "Living-off-the-land binaries can proxy arbitrary unsigned code execution and bypass application control.",
        fix_hint: "Remove the allow rule or subscribe to the mandatory recommended application blocklist and scope any exception narrowly.",
        ism_refs: &["ISM-1544"],
    },
    LintSpec {
        id: "PAL2008",
        name: "interpreter-allow-without-args-control",
        category: LintCategory::Security,
        default_severity: LintSeverity::Warning,
        description: "Allow rule broadly permits a script or command interpreter for unprivileged users without argument controls.",
        rationale: "Unrestricted access to `powershell.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `wmic.exe`, or `pwsh.exe` enables trivial bypass.",
        fix_hint: "Restrict interpreter allows to administrators or add explicit command-line and argument constraints.",
        ism_refs: &["ISM-1491"],
    },
    LintSpec {
        id: "PAL2009",
        name: "default-allow-policy",
        category: LintCategory::Security,
        default_severity: LintSeverity::Error,
        description: "Policy defaults to allowing unknown objects or contains a catch-all allow rule.",
        rationale: "Application control must fail closed (default deny); default allow defeats execution control completely.",
        fix_hint: "Set `unknown.default` to `block` (or `detect` during staged rollout) and remove catch-all allow rules.",
        ism_refs: &["ISM-0843"],
    },
    LintSpec {
        id: "PAL2010",
        name: "trusted-installer-chained-broad",
        category: LintCategory::Security,
        default_severity: LintSeverity::Error,
        description: "Chained trust-source rule scopes writes into user-writable or overly broad locations.",
        rationale: "Chained trust propagates execution trust to child processes; allowing writes into user-writable folders enables privilege and control bypass.",
        fix_hint: "Restrict `trust_source` `scope_paths` to administrator-protected installation directories or switch to `direct` mode.",
        ism_refs: &["ISM-1392", "ISM-1746"],
    },
    LintSpec {
        id: "PAL2011",
        name: "logging-disabled-on-deny",
        category: LintCategory::Security,
        default_severity: LintSeverity::Error,
        description: "Deny rule disables per-decision event logging.",
        rationale: "Blocked execution attempts are primary security telemetry and must always generate an event.",
        fix_hint: "Set `effects.log` to `always` (or omit it to use the deny default).",
        ism_refs: &["ISM-1660"],
    },
    LintSpec {
        id: "PAL2012",
        name: "self-approval-enabled",
        category: LintCategory::Security,
        default_severity: LintSeverity::Warning,
        description: "End-user self-approval or local allow prompt options are enabled.",
        rationale: "Allowing unprivileged users to approve blocked executables undermines enforcement and Essential Eight controls.",
        fix_hint: "Disable self-approval and remove `allow_once` and `allow_always_local` prompt options.",
        ism_refs: &["ISM-0846"],
    },
    LintSpec {
        id: "PAL2013",
        name: "audit-mode-in-production",
        category: LintCategory::Security,
        default_severity: LintSeverity::Warning,
        description: "Policy labelled for production (`env: prod`) is configured in audit or learning mode.",
        rationale: "Audit and learning modes do not block unauthorised execution in production environments.",
        fix_hint: "Transition the production policy to `enforce` mode once baseline readiness is confirmed.",
        ism_refs: &["ISM-0843"],
    },
    LintSpec {
        id: "PAL2014",
        name: "long-maintenance-window",
        category: LintCategory::Security,
        default_severity: LintSeverity::Warning,
        description: "Maintenance window, time-boxed mode relaxation, or override duration exceeds 24 hours.",
        rationale: "Extended relaxation windows leave endpoints exposed to unauthorised execution far longer than necessary.",
        fix_hint: "Keep maintenance windows and override slots at or under 24 hours (1440 minutes).",
        ism_refs: &["ISM-0846"],
    },
    // ---- Governance (PAL3001–PAL3009) --------------------------------------
    LintSpec {
        id: "PAL3001",
        name: "missing-owner",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Warning,
        description: "Allow, trust, or exception rule does not specify a governance owner.",
        rationale: "Every trust rule needs an accountable owner for annual attestation and incident response.",
        fix_hint: "Set `metadata.owner` to the owning team or principal.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL3002",
        name: "missing-justification",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Warning,
        description: "Allow, trust, or exception rule does not include a business justification.",
        rationale: "Undocumented rules cannot be validated during Essential Eight annual ruleset reviews.",
        fix_hint: "Record why the rule is required in `metadata.justification`.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL3003",
        name: "missing-ticket",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Warning,
        description: "Allow, trust, or exception rule is missing a change or ticket reference.",
        rationale: "Linking each policy change to an approved ticket provides a verifiable change-control audit trail.",
        fix_hint: "Set `metadata.ticket_ref` to the originating change or request identifier.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL3004",
        name: "missing-review-date",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Warning,
        description: "Allow, trust, or exception rule does not define a `review_by` date.",
        rationale: "Application control rulesets must be validated at least annually under ISM-1582.",
        fix_hint: "Set `metadata.review_by` to a UTC date within 12 months of approval.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL3005",
        name: "review-overdue",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Warning,
        description: "Rule `review_by` date is in the past.",
        rationale: "Overdue rules have exceeded their attestation window and may permit obsolete or unapproved software.",
        fix_hint: "Review the rule, update `metadata.last_reviewed_at`, and set a new `review_by` date within 12 months.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL3006",
        name: "review-too-far",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Warning,
        description: "Rule `review_by` date is more than one year (365 days) after approval or creation.",
        rationale: "ISM-1582 requires ruleset validation at least annually.",
        fix_hint: "Shorten `metadata.review_by` so it falls within 365 days of approval.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL3007",
        name: "exception-missing-fields",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Error,
        description: "Exception rule is missing required governance fields (scope, compensating controls, risk rating, approver, or expiry <= 1 year).",
        rationale: "Security exceptions must document scope, compensating controls, residual risk, authority approval, and a bounded expiry <= 365 days.",
        fix_hint: "Populate `scope`, `metadata.compensating_controls`, `metadata.risk_rating`, `metadata.approved_by`, and `expires_at` within 365 days.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL3008",
        name: "stale-rule",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Info,
        description: "Rule has recorded zero execution hits within the staleness threshold window.",
        rationale: "Unused allow rules expand the attack surface unnecessarily and should be retired.",
        fix_hint: "Confirm with the rule owner whether the software is still in use and remove the rule if obsolete.",
        ism_refs: &["ISM-1582"],
    },
    LintSpec {
        id: "PAL3009",
        name: "suppression-invalid",
        category: LintCategory::Governance,
        default_severity: LintSeverity::Error,
        description: "Inline `x-lint-ignore` suppression is missing a reason, has an invalid expiry date, or has expired.",
        rationale: "Silencing static checks without documented justification or past an agreed expiry date hides active risk.",
        fix_hint: "Provide a non-empty `reason` and a valid future `until` date (YYYY-MM-DD), or fix the underlying lint.",
        ism_refs: &["ISM-1582"],
    },
    // ---- Compliance (PAL4001–PAL4009) --------------------------------------
    LintSpec {
        id: "PAL4001",
        name: "no-recommended-app-blocklist",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Error,
        description: "Policy does not include or subscribe to the recommended application blocklist.",
        rationale: "Essential Eight Maturity Level 2+ mandates blocking known application control bypass binaries (ISM-1544).",
        fix_hint: "Attach the mandatory recommended application blocklist rule set to the policy.",
        ism_refs: &["ISM-1544"],
    },
    LintSpec {
        id: "PAL4002",
        name: "no-vulnerable-driver-blocklist",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Error,
        description: "Policy does not include or subscribe to the recommended vulnerable driver blocklist.",
        rationale: "Essential Eight Maturity Level 3 requires blocking known vulnerable signed kernel drivers (ISM-1659).",
        fix_hint: "Attach the mandatory vulnerable driver blocklist rule set to the policy.",
        ism_refs: &["ISM-1659"],
    },
    LintSpec {
        id: "PAL4003",
        name: "drivers-not-controlled",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Error,
        description: "Kernel drivers are not enforced by application control.",
        rationale: "Essential Eight Maturity Level 3 requires enforcing application control on drivers (ISM-1658).",
        fix_hint: "Set `settings.driver_control` to `enforce` and ensure `unknown.by_type[driver]` is `block`.",
        ism_refs: &["ISM-1658"],
    },
    LintSpec {
        id: "PAL4004",
        name: "file-type-coverage-gap",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Error,
        description: "Policy disables or omits enforcement for one or more of the 16 Essential Eight file types.",
        rationale: "ISM-1657 requires coverage across exe, com, dll, ocx, ps1, bat, cmd, vbs, js, wsf, msi, msp, mst, chm, hta, and cpl.",
        fix_hint: "Enable `enforce` control for executables, libraries, scripts, installers, CHM, HTA, and CPL and remove them from exclusion lists.",
        ism_refs: &["ISM-1657"],
    },
    LintSpec {
        id: "PAL4005",
        name: "allowed-events-not-logged",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Error,
        description: "Allowed execution events are disabled or summary-only without an off-host log forwarder configured.",
        rationale: "ISM-1660 requires centralised logging of allowed and blocked application control events at ML2+.",
        fix_hint: "Enable `settings.events.allowed_mode` (`complete` or `first_seen`) and configure an off-host event forwarder.",
        ism_refs: &["ISM-1660"],
    },
    LintSpec {
        id: "PAL4006",
        name: "audit-mode-counts-as-not-effective",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Error,
        description: "Policy or object-type assignment runs in audit or learning mode under an Essential Eight maturity profile.",
        rationale: "Audit-only deployments do not block unauthorised execution and are assessed as not effective.",
        fix_hint: "Set `policy.mode` and all `mode_options.mode_by_type` entries to `enforce`.",
        ism_refs: &["ISM-0843"],
    },
    LintSpec {
        id: "PAL4007",
        name: "servers-unassigned",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Error,
        description: "One or more in-scope server groups have no enforcing application control policy assigned.",
        rationale: "Essential Eight ML2 covers internet-facing servers (ISM-1490) and ML3 covers all servers (ISM-1656).",
        fix_hint: "Assign an enforcing application control policy to every in-scope server group.",
        ism_refs: &["ISM-1490", "ISM-1656"],
    },
    LintSpec {
        id: "PAL4008",
        name: "powershell-clm-not-enforced",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Info,
        description: "PowerShell Constrained Language Mode (CLM) is not enforced for untrusted scripts.",
        rationale: "Enforcing Constrained Language Mode limits untrusted PowerShell sessions from invoking arbitrary .NET APIs.",
        fix_hint: "Configure `settings.scripts.powershell.language_mode` to `constrained_for_untrusted` or `constrained_always`.",
        ism_refs: &["ISM-1622"],
    },
    LintSpec {
        id: "PAL4009",
        name: "self-approval-or-user-bypass",
        category: LintCategory::Compliance,
        default_severity: LintSeverity::Error,
        description: "Policy permits end-user self-approval, local pre-existing approval, or default allow bypass.",
        rationale: "Users must not be able to bypass application control without administrative authorisation (ISM-0846).",
        fix_hint: "Disable self-approval, remove local prompt approvals, and use `baseline_only` for pre-existing files.",
        ism_refs: &["ISM-0846"],
    },
    // ---- Compatibility (PAL5001–PAL5006) -----------------------------------
    LintSpec {
        id: "PAL5001",
        name: "unsupported-in-os-native-ci",
        category: LintCategory::Compat,
        default_severity: LintSeverity::Warning,
        description: "Rule or policy uses conditions or actions that the OS-native code integrity format cannot express.",
        rationale: "OS-native code integrity policies cannot represent user/group conditions, time windows, parent-process rules, command-line rules, owner-based trust, containment, or prompts.",
        fix_hint: "Target `palisade-agent` for these rules or rewrite them using hash, signer, or path criteria.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL5002",
        name: "unsupported-in-os-native-legacy",
        category: LintCategory::Compat,
        default_severity: LintSeverity::Warning,
        description: "Rule uses constructs unsupported by OS-native legacy rule-collection policies.",
        rationale: "OS-native legacy rule collections cannot enforce kernel driver rules, page hashes, or signer EKU constraints.",
        fix_hint: "Migrate to `palisade-agent` or `os-native-ci`, or remove legacy-incompatible criteria.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL5003",
        name: "path-rule-runtime-protection",
        category: LintCategory::Compat,
        default_severity: LintSeverity::Warning,
        description: "OS-native code integrity path rule targets a user-writable folder that runtime path protection ignores.",
        rationale: "With runtime file-path rule protection enabled, the OS ignores path rules covering non-admin-writable folders.",
        fix_hint: "Replace the path rule with a signer or hash rule, or move executables to an admin-protected directory.",
        ism_refs: &["ISM-1392"],
    },
    LintSpec {
        id: "PAL5004",
        name: "supplemental-option-invalid",
        category: LintCategory::Compat,
        default_severity: LintSeverity::Error,
        description: "Supplemental OS-native code integrity policy declares an option reserved for base policies.",
        rationale: "The OS rejects or ignores base-only policy options when placed inside a supplemental policy.",
        fix_hint: "Move base-only options into the base policy and remove them from the supplemental policy.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL5005",
        name: "policy-size-near-limit",
        category: LintCategory::Compat,
        default_severity: LintSeverity::Warning,
        description: "Compiled OS-native binary size exceeds 300 KB and approaches the 350 KB MDM payload limit.",
        rationale: "Policies exceeding the 350 KB MDM payload ceiling fail deployment through standard device management channels.",
        fix_hint: "Consolidate hash rules into signer rules or split the policy into base plus supplemental policies.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL5006",
        name: "too-many-active-policies",
        category: LintCategory::Compat,
        default_severity: LintSeverity::Warning,
        description: "Active OS-native policy count exceeds the 32-policy limit for older OS builds.",
        rationale: "Windows builds prior to 24H2 enforce a hard cap of 32 active code integrity policies per host.",
        fix_hint: "Merge related supplemental policies so the active total stays at or below 32.",
        ism_refs: &[],
    },
    // ---- Performance / Style (PAL6001–PAL6003) -----------------------------
    LintSpec {
        id: "PAL6001",
        name: "large-hash-list-prefer-signer",
        category: LintCategory::Performance,
        default_severity: LintSeverity::Info,
        description: "Many hash rules share the same signer and product and can be consolidated into a signer rule.",
        rationale: "Large per-file hash lists increase maintenance churn on every software patch and bloat policy size.",
        fix_hint: "Replace the hash cluster with a publisher+product signer rule (with optional minimum version).",
        ism_refs: &["ISM-1471"],
    },
    LintSpec {
        id: "PAL6002",
        name: "regex-where-glob-suffices",
        category: LintCategory::Performance,
        default_severity: LintSeverity::Info,
        description: "Regular expression uses only simple literal/wildcard constructs where a `wildcard` operator suffices.",
        rationale: "Wildcard matchers are simpler to read, faster to index, and portable across compile targets.",
        fix_hint: "Switch the operator from `regex`/`not_regex` to `wildcard`/`not_wildcard`.",
        ism_refs: &[],
    },
    LintSpec {
        id: "PAL6003",
        name: "not-canonically-formatted",
        category: LintCategory::Style,
        default_severity: LintSeverity::Hint,
        description: "Policy YAML source does not match Palisade's canonical formatted representation.",
        rationale: "Canonical formatting keeps Git diffs minimal and prevents noisy formatting churn across teams.",
        fix_hint: "Run `pal fmt` (or apply the provided canonical YAML autofix).",
        ism_refs: &[],
    },
];

/// Looks up a registered lint specification by stable ID (e.g. `"PAL2001"`).
#[must_use]
pub fn lookup_lint(id: &str) -> Option<&'static LintSpec> {
    LINT_REGISTRY.iter().find(|spec| spec.id == id)
}

/// Looks up a registered lint specification by kebab-case name (e.g. `"duplicate-rule"`).
#[must_use]
pub fn lookup_lint_by_name(name: &str) -> Option<&'static LintSpec> {
    LINT_REGISTRY.iter().find(|spec| spec.name == name)
}

/// Looks up a registered lint specification by either ID or kebab-case name.
#[must_use]
pub fn resolve_lint_spec(id_or_name: &str) -> Option<&'static LintSpec> {
    let trimmed = id_or_name.trim();
    lookup_lint(trimmed).or_else(|| lookup_lint_by_name(trimmed))
}

/// Returns every registered lint belonging to `category`.
#[must_use]
pub fn lints_in_category(category: LintCategory) -> Vec<&'static LintSpec> {
    LINT_REGISTRY
        .iter()
        .filter(|spec| spec.category == category)
        .collect()
}
