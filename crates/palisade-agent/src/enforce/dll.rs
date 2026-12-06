//! DLL / library load control: host-scoped rules, allow-inheritance, elevated
//! hijack ACL guard, search-order hijack detection, and allow-event deduplication
//! (#104, ISM-1657, ISM-1392).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::driver_abi::VerdictAction;
use serde::{Deserialize, Serialize};

/// Default allow-event deduplication window in seconds (24 hours, #104).
pub const ALLOW_DEDUP_WINDOW_SECS: i64 = 86_400;

/// Built-in Windows KnownDLLs and high-value `%SYSTEM32%` libraries commonly
/// targeted by DLL search-order hijacking (T-native-08, #104).
pub const DEFAULT_SHADOW_TARGETS: &[&str] = &[
    "advapi32.dll",
    "combase.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "crypt32.dll",
    "cryptbase.dll",
    "dbghelp.dll",
    "dwmapi.dll",
    "gdi32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "mpr.dll",
    "netapi32.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "propsys.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "user32.dll",
    "userenv.dll",
    "uxtheme.dll",
    "version.dll",
    "winhttp.dll",
    "wininet.dll",
    "winmm.dll",
    "wintrust.dll",
    "ws2_32.dll",
    "wtsapi32.dll",
];

/// How an approved host executable propagates library trust (#104).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryInheritanceMode {
    /// No automatic library trust inheritance.
    Off,
    /// Allow libraries in the host's install directory signed by the exact same verified signer.
    #[default]
    SameSignerSameDir,
    /// Allow libraries written by the same trusted installer origin session (#114/#115).
    InstallerOrigin,
}

/// Host process matcher for host-scoped DLL rules (#104).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostMatcher {
    /// Applies to every host process.
    Any,
    /// Matches host image path via case-insensitive `*`/`?` glob.
    PathGlob {
        /// Pattern (e.g. `*\erp.exe` or `C:\Apps\ERP\erp.exe`).
        pattern: String,
    },
    /// Matches host primary image by whole-file SHA-256.
    Sha256 {
        /// 32-byte SHA-256 digest.
        digest: [u8; 32],
    },
    /// Matches host primary image by verified leaf publisher subject.
    Publisher {
        /// Case-insensitive publisher subject.
        subject: String,
    },
}

impl HostMatcher {
    /// Returns `true` when `host` satisfies this matcher.
    #[must_use]
    pub fn matches(&self, host: &HostProcessInfo) -> bool {
        match self {
            Self::Any => true,
            Self::PathGlob { pattern } => glob_match_ci(pattern, &host.image_path),
            Self::Sha256 { digest } => host.sha256 == Some(*digest),
            Self::Publisher { subject } => host
                .publisher
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(subject)),
        }
    }
}

/// Library matcher for [`HostScopedDllRule`] (#104).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LibraryMatcher {
    /// Matches by whole-file SHA-256.
    Sha256 {
        /// 32-byte SHA-256 digest.
        digest: [u8; 32],
    },
    /// Matches by verified leaf publisher and optional product name.
    Publisher {
        /// Verified publisher subject.
        subject: String,
        /// Optional version-resource product name.
        product: Option<String>,
    },
    /// Matches by case-insensitive path prefix or glob.
    PathGlob {
        /// Pattern (e.g. `C:\Program Files\ERP\*`).
        pattern: String,
    },
    /// Matches by case-insensitive base file name (for deny/blocklist rules).
    FileName {
        /// File name (e.g. `evil.dll`).
        name: String,
    },
}

impl LibraryMatcher {
    /// Returns `true` when `req` satisfies this matcher.
    #[must_use]
    pub fn matches(&self, req: &LibraryLoadRequest) -> bool {
        match self {
            Self::Sha256 { digest } => req.sha256 == Some(*digest),
            Self::Publisher { subject, product } => {
                let pub_ok = req
                    .publisher
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(subject));
                let prod_ok = match product {
                    Some(want) => req
                        .product_name
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(want)),
                    None => true,
                };
                pub_ok && prod_ok
            }
            Self::PathGlob { pattern } => glob_match_ci(pattern, &req.path),
            Self::FileName { name } => basename(&req.path).eq_ignore_ascii_case(name),
        }
    }
}

/// Host-scoped DLL allow or deny rule (#104).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostScopedDllRule {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Decision action (`Allow` or `Deny`).
    pub action: VerdictAction,
    /// Whether this rule belongs to the non-overridable blocklist tier (#125).
    pub is_blocklist: bool,
    /// Optional per-rule exemption from the elevated-process hijack ACL check (#104).
    pub exempt_from_elevated_hijack_check: bool,
    /// Host process scope.
    pub host: HostMatcher,
    /// Target library matcher.
    pub library: LibraryMatcher,
}

/// Configuration for [`DllEvaluator`] (#104).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DllPolicyConfig {
    /// Allow-inheritance mode from approved host executables.
    pub inheritance_mode: LibraryInheritanceMode,
    /// Block user-writable libraries loaded into elevated/SYSTEM processes (default `true`, ISM-1392).
    pub elevated_hijack_protection: bool,
    /// Block (rather than audit-only) DLL search-order hijacks shadowing system DLLs (default `false`).
    pub block_search_order_hijack: bool,
    /// Permit session-scoped auto-allow for libraries loaded by a self-authorized/approved app session.
    pub allow_self_authorized_session_dlls: bool,
    /// KnownDLL / `%SYSTEM32%` names watched for search-order hijacking (lowercase).
    pub shadow_targets: BTreeSet<String>,
    /// Ordered host-scoped DLL rules.
    pub rules: Vec<HostScopedDllRule>,
}

impl Default for DllPolicyConfig {
    fn default() -> Self {
        Self {
            inheritance_mode: LibraryInheritanceMode::SameSignerSameDir,
            elevated_hijack_protection: true,
            block_search_order_hijack: false,
            allow_self_authorized_session_dlls: false,
            shadow_targets: DEFAULT_SHADOW_TARGETS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            rules: Vec::new(),
        }
    }
}

/// Context describing the host process loading a library (#104).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProcessInfo {
    /// Host process ID.
    pub pid: u32,
    /// Canonical host executable path.
    pub image_path: String,
    /// Host primary image SHA-256 digest, if computed.
    pub sha256: Option<[u8; 32]>,
    /// Verified leaf signer subject of the host executable, if signed.
    pub publisher: Option<String>,
    /// Whether the host runs elevated (High integrity / full admin token).
    pub is_elevated: bool,
    /// Whether the host runs as `NT AUTHORITY\SYSTEM`.
    pub is_system: bool,
    /// Whether the host executable was approved by hash or verified publisher.
    pub approved_by_strong_identity: bool,
    /// Installer origin session ID that wrote the host executable, if tracked (#115).
    pub origin_installer_id: Option<String>,
    /// Active one-off/self-authorized approval session ID for this host, if any.
    pub approved_session_id: Option<String>,
}

/// One library image-load request presented to [`DllEvaluator`] (#104).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryLoadRequest {
    /// Canonical path of the loaded library (extension irrelevant; PE content-based).
    pub path: String,
    /// Whole-file SHA-256 digest, if computed.
    pub sha256: Option<[u8; 32]>,
    /// Verified leaf signer subject, if signed.
    pub publisher: Option<String>,
    /// Version-resource `ProductName`, if present.
    pub product_name: Option<String>,
    /// Whether this load is resource-only (`LOAD_LIBRARY_AS_DATAFILE` / `LOAD_LIBRARY_AS_IMAGE_RESOURCE`).
    pub is_resource_only: bool,
    /// Whether a non-administrator principal can write to this file or any parent directory.
    ///
    /// `None` is treated fail-closed as writable for elevated-process hijack protection (ISM-1392).
    pub non_admin_writable: Option<bool>,
    /// Installer origin session ID that wrote this library, if tracked (#115).
    pub origin_installer_id: Option<String>,
    /// Whether the loader resolved this library from the application directory or current working directory.
    pub loaded_from_cwd_or_app_dir: bool,
}

/// Security audit finding raised during library load evaluation (#104).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DllAuditFinding {
    /// Library shadows a KnownDLL or `%SYSTEM32%` library from an application or working directory.
    SearchOrderHijack {
        /// Shadowed library filename.
        library_name: String,
        /// Loaded non-system path.
        loaded_path: String,
    },
    /// Elevated or SYSTEM process attempted to load a library writable by a non-administrator.
    ElevatedWritableLibrary {
        /// Path of the writable or ACL-unknown library.
        loaded_path: String,
    },
}

/// Reason explaining a [`DllDecision`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DllDecisionReason {
    /// Resource-only load creates no executable section; skipped from execution enforcement.
    ResourceOnlySkipped,
    /// Matched a mandatory blocklist deny rule (cannot be overridden).
    BlocklistDeny,
    /// Blocked by elevated-process DLL hijack ACL guard (ISM-1392).
    ElevatedHijackBlocked,
    /// Blocked by DLL search-order hijack protection (T-native-08).
    SearchOrderHijackBlocked,
    /// Matched an explicit host-scoped deny rule.
    ExplicitDeny,
    /// Matched an explicit host-scoped allow rule.
    ExplicitAllow,
    /// Inherited allow via `same_signer_same_dir` from an approved host executable.
    InheritedSameSignerSameDir,
    /// Inherited allow via `installer_origin` from the same trusted installer session.
    InheritedInstallerOrigin,
    /// Auto-allowed for the duration of an approved/self-authorized app session.
    SessionAutoAllowed,
    /// No rule or inheritance path allowed the library (implicit deny).
    ImplicitDeny,
}

/// Evaluation outcome returned by [`DllEvaluator::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DllDecision {
    /// Resulting enforcement action.
    pub verdict: VerdictAction,
    /// Matching rule identifier, if an explicit rule decided.
    pub rule_id: Option<String>,
    /// Machine-readable reason.
    pub reason: DllDecisionReason,
    /// Audit findings emitted alongside the decision (e.g. search-order hijack).
    pub audit_findings: Vec<DllAuditFinding>,
}

impl DllDecision {
    /// Returns the canonical event label corresponding to [`Self::verdict`].
    #[must_use]
    pub const fn event_label(&self) -> &'static str {
        match self.verdict {
            VerdictAction::Allow => "library.allowed",
            VerdictAction::Deny => "library.blocked",
            VerdictAction::AuditAllow => "library.audited",
        }
    }
}

/// User-mode DLL / library policy evaluator (#104).
#[derive(Clone, Debug, Default)]
pub struct DllEvaluator {
    config: DllPolicyConfig,
}

impl DllEvaluator {
    /// Creates an evaluator from `config`.
    #[must_use]
    pub const fn new(config: DllPolicyConfig) -> Self {
        Self { config }
    }

    /// Returns the `palisade-fileid` identity tiers required on host executables to
    /// evaluate this DLL policy (independent of the main policy's own tier demands).
    #[must_use]
    pub fn required_host_tiers(
        &self,
        host_approved_by_strong_identity: bool,
    ) -> palisade_fileid::identity::Tiers {
        use palisade_fileid::identity::{Tier, Tiers};

        let mut tiers = Tiers::EMPTY;
        for rule in &self.config.rules {
            match &rule.host {
                HostMatcher::Sha256 { .. } => {
                    tiers.insert(Tier::Hash);
                }
                HostMatcher::Publisher { .. } => {
                    tiers.insert(Tier::Classify);
                    tiers.insert(Tier::Hash);
                    tiers.insert(Tier::Trust);
                }
                HostMatcher::Any | HostMatcher::PathGlob { .. } => {}
            }
        }
        if host_approved_by_strong_identity
            && self.config.inheritance_mode == LibraryInheritanceMode::SameSignerSameDir
        {
            tiers.insert(Tier::Classify);
            tiers.insert(Tier::Hash);
            tiers.insert(Tier::Trust);
        }
        tiers
    }

    /// Returns the `palisade-fileid` identity tiers required on loaded libraries to
    /// evaluate this DLL policy (hash, signer, metadata, and ACL checks).
    ///
    /// Inheritance-only `Classify | Hash | Trust` tiers for [`LibraryInheritanceMode::SameSignerSameDir`]
    /// are requested only when `host_approved_by_strong_identity` is `true` so unapproved
    /// hosts do not incur unnecessary signature verification. Explicit DLL rule tiers and
    /// elevated hijack ACL tiers are always preserved.
    #[must_use]
    pub fn required_library_tiers(
        &self,
        host_is_elevated_or_system: bool,
        host_approved_by_strong_identity: bool,
    ) -> palisade_fileid::identity::Tiers {
        use palisade_fileid::identity::{Tier, Tiers};

        let mut tiers = Tiers::EMPTY;
        for rule in &self.config.rules {
            match &rule.library {
                LibraryMatcher::Sha256 { .. } => {
                    tiers.insert(Tier::Hash);
                }
                LibraryMatcher::Publisher { product, .. } => {
                    tiers.insert(Tier::Classify);
                    tiers.insert(Tier::Hash);
                    tiers.insert(Tier::Trust);
                    if product.is_some() {
                        tiers.insert(Tier::Deep);
                    }
                }
                LibraryMatcher::PathGlob { .. } | LibraryMatcher::FileName { .. } => {}
            }
        }
        if host_approved_by_strong_identity
            && self.config.inheritance_mode == LibraryInheritanceMode::SameSignerSameDir
        {
            tiers.insert(Tier::Classify);
            tiers.insert(Tier::Hash);
            tiers.insert(Tier::Trust);
        }
        if self.config.elevated_hijack_protection && host_is_elevated_or_system {
            tiers.insert(Tier::Context);
        }
        tiers
    }

    /// Evaluates a library load request inside `host` (#104).
    // threat: T-native-08
    #[must_use]
    pub fn evaluate(&self, host: &HostProcessInfo, req: &LibraryLoadRequest) -> DllDecision {
        // Resource-only loads never create executable sections (#104).
        if req.is_resource_only {
            return DllDecision {
                verdict: VerdictAction::Allow,
                rule_id: None,
                reason: DllDecisionReason::ResourceOnlySkipped,
                audit_findings: Vec::new(),
            };
        }

        let mut audit_findings = Vec::new();

        // Stage 0: Blocklist deny rules ALWAYS win (#125).
        if let Some(rule) = self.config.rules.iter().find(|r| {
            r.is_blocklist
                && r.action == VerdictAction::Deny
                && r.host.matches(host)
                && r.library.matches(req)
        }) {
            return DllDecision {
                verdict: VerdictAction::Deny,
                rule_id: Some(rule.rule_id.clone()),
                reason: DllDecisionReason::BlocklistDeny,
                audit_findings,
            };
        }

        // Search-order hijack detector: flags app-dir / CWD loads shadowing system DLLs.
        if self.is_search_order_hijack(req) {
            audit_findings.push(DllAuditFinding::SearchOrderHijack {
                library_name: basename(&req.path).to_ascii_lowercase(),
                loaded_path: req.path.clone(),
            });
            if self.config.block_search_order_hijack {
                return DllDecision {
                    verdict: VerdictAction::Deny,
                    rule_id: None,
                    reason: DllDecisionReason::SearchOrderHijackBlocked,
                    audit_findings,
                };
            }
        }

        // Explicit host-scoped deny rules beat allow rules (ADR 0004 deny-wins).
        if let Some(rule) = self.config.rules.iter().find(|r| {
            !r.is_blocklist
                && r.action == VerdictAction::Deny
                && r.host.matches(host)
                && r.library.matches(req)
        }) {
            return DllDecision {
                verdict: VerdictAction::Deny,
                rule_id: Some(rule.rule_id.clone()),
                reason: DllDecisionReason::ExplicitDeny,
                audit_findings,
            };
        }

        let explicit_allow = self.config.rules.iter().find(|r| {
            r.action == VerdictAction::Allow && r.host.matches(host) && r.library.matches(req)
        });

        // Elevated-process DLL hijack ACL guard (ISM-1392): fail-closed if writability
        // is true or unknown (`None`), unless an explicit allow rule opts out.
        if self.config.elevated_hijack_protection && (host.is_elevated || host.is_system) {
            let is_safe_acl = req.non_admin_writable == Some(false);
            let exempted = explicit_allow.is_some_and(|r| r.exempt_from_elevated_hijack_check);
            if !is_safe_acl && !exempted {
                audit_findings.push(DllAuditFinding::ElevatedWritableLibrary {
                    loaded_path: req.path.clone(),
                });
                return DllDecision {
                    verdict: VerdictAction::Deny,
                    rule_id: None,
                    reason: DllDecisionReason::ElevatedHijackBlocked,
                    audit_findings,
                };
            }
        }

        if let Some(rule) = explicit_allow {
            return DllDecision {
                verdict: VerdictAction::Allow,
                rule_id: Some(rule.rule_id.clone()),
                reason: DllDecisionReason::ExplicitAllow,
                audit_findings,
            };
        }

        // Library allow-inheritance from approved host executable (#104).
        if host.approved_by_strong_identity {
            match self.config.inheritance_mode {
                LibraryInheritanceMode::Off => {}
                LibraryInheritanceMode::SameSignerSameDir => {
                    if same_signer_same_dir(host, req) {
                        return DllDecision {
                            verdict: VerdictAction::Allow,
                            rule_id: None,
                            reason: DllDecisionReason::InheritedSameSignerSameDir,
                            audit_findings,
                        };
                    }
                }
                LibraryInheritanceMode::InstallerOrigin => {
                    if let (Some(h_orig), Some(l_orig)) =
                        (&host.origin_installer_id, &req.origin_installer_id)
                        && !h_orig.is_empty()
                        && h_orig == l_orig
                    {
                        return DllDecision {
                            verdict: VerdictAction::Allow,
                            rule_id: None,
                            reason: DllDecisionReason::InheritedInstallerOrigin,
                            audit_findings,
                        };
                    }
                }
            }
        }

        if self.config.allow_self_authorized_session_dlls && host.approved_session_id.is_some() {
            return DllDecision {
                verdict: VerdictAction::Allow,
                rule_id: None,
                reason: DllDecisionReason::SessionAutoAllowed,
                audit_findings,
            };
        }

        DllDecision {
            verdict: VerdictAction::Deny,
            rule_id: None,
            reason: DllDecisionReason::ImplicitDeny,
            audit_findings,
        }
    }

    fn is_search_order_hijack(&self, req: &LibraryLoadRequest) -> bool {
        if !req.loaded_from_cwd_or_app_dir || is_in_system_dir(&req.path) {
            return false;
        }
        let name = basename(&req.path).to_ascii_lowercase();
        self.config.shadow_targets.contains(&name)
    }
}

/// Per-`(host_hash, library_hash, user_sid)` 24-hour allow-event deduplicator (#104).
#[derive(Clone, Debug, Default)]
pub struct DllAllowDeduplicator {
    window_secs: i64,
    last_emitted: BTreeMap<([u8; 32], [u8; 32], String), i64>,
}

impl DllAllowDeduplicator {
    /// Creates a deduplicator with a custom window in seconds (default [`ALLOW_DEDUP_WINDOW_SECS`]).
    #[must_use]
    pub const fn new(window_secs: i64) -> Self {
        Self {
            window_secs,
            last_emitted: BTreeMap::new(),
        }
    }

    /// Returns `true` if the allow event should be emitted (first observation in the
    /// window), or `false` if it is deduplicated within the window.
    pub fn should_emit(
        &mut self,
        host_sha256: [u8; 32],
        library_sha256: [u8; 32],
        user_sid: &str,
        now_unix_secs: i64,
    ) -> bool {
        let key = (host_sha256, library_sha256, user_sid.to_owned());
        if let Some(&prev) = self.last_emitted.get(&key)
            && now_unix_secs.saturating_sub(prev) < self.window_secs
        {
            return false;
        }
        self.last_emitted.insert(key, now_unix_secs);
        true
    }
}

/// Telemetry counters exported for library enforcement performance budgets (#104).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DllCounters {
    /// Total library evaluations (`dll_checks_total`).
    pub checks_total: u64,
    /// Evaluations served from the verdict cache.
    pub cache_hits: u64,
    /// User-mode round trips (`dll_usermode_roundtrips_total`).
    pub usermode_roundtrips_total: u64,
    /// Verdict timeouts (`dll_timeouts_total`).
    pub timeouts_total: u64,
}

impl DllCounters {
    /// Cache hit ratio in `[0.0, 1.0]` (`dll_cache_hit_ratio`).
    #[must_use]
    pub fn cache_hit_ratio(&self) -> f64 {
        if self.checks_total == 0 {
            0.0
        } else {
            let hits = u32::try_from(self.cache_hits).map_or(self.cache_hits as f64, f64::from);
            let total =
                u32::try_from(self.checks_total).map_or(self.checks_total as f64, f64::from);
            hits / total
        }
    }
}

fn same_signer_same_dir(host: &HostProcessInfo, req: &LibraryLoadRequest) -> bool {
    let (Some(h_pub), Some(l_pub)) = (host.publisher.as_deref(), req.publisher.as_deref()) else {
        return false;
    };
    if h_pub.trim().is_empty() || !h_pub.eq_ignore_ascii_case(l_pub) {
        return false;
    }
    let h_dir = parent_dir(&host.image_path);
    let l_dir = parent_dir(&req.path);
    !h_dir.is_empty() && h_dir.eq_ignore_ascii_case(&l_dir)
}

fn is_in_system_dir(path: &str) -> bool {
    let norm = path.replace('/', "\\").to_ascii_lowercase();
    norm.starts_with(r"c:\windows\system32\")
        || norm.starts_with(r"c:\windows\syswow64\")
        || norm.starts_with(r"\systemroot\system32\")
        || norm.starts_with(r"\systemroot\syswow64\")
}

fn parent_dir(path: &str) -> String {
    let norm = path.replace('/', "\\");
    match norm.rsplit_once('\\') {
        Some((dir, _)) => dir.to_owned(),
        None => String::new(),
    }
}

fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Simple iterative ASCII case-insensitive `*`/`?` glob matcher.
#[must_use]
pub(crate) fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let pat: Vec<u8> = pattern
        .replace('/', "\\")
        .bytes()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    let txt: Vec<u8> = text
        .replace('/', "\\")
        .bytes()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while t < txt.len() {
        if let (Some(&pc), Some(&tc)) = (pat.get(p), txt.get(t)) {
            if pc == b'?' || pc == tc {
                p += 1;
                t += 1;
                continue;
            }
            if pc == b'*' {
                star_p = Some(p);
                star_t = t;
                p += 1;
                continue;
            }
        }
        if let Some(sp) = star_p {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while pat.get(p) == Some(&b'*') {
        p += 1;
    }
    p == pat.len()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn host_erp(elevated: bool) -> HostProcessInfo {
        HostProcessInfo {
            pid: 4000,
            image_path: r"C:\Program Files\AcmeERP\erp.exe".into(),
            sha256: Some([0x10; 32]),
            publisher: Some("CN=Acme Corp".into()),
            is_elevated: elevated,
            is_system: false,
            approved_by_strong_identity: true,
            origin_installer_id: Some("inst-001".into()),
            approved_session_id: None,
        }
    }

    #[test]
    fn host_scoped_rule_allows_in_host_a_and_denies_in_host_b() {
        let cfg = DllPolicyConfig {
            inheritance_mode: LibraryInheritanceMode::Off,
            rules: vec![HostScopedDllRule {
                rule_id: "allow-plugin-in-erp".into(),
                action: VerdictAction::Allow,
                is_blocklist: false,
                exempt_from_elevated_hijack_check: false,
                host: HostMatcher::PathGlob {
                    pattern: r"*\erp.exe".into(),
                },
                library: LibraryMatcher::Sha256 { digest: [0x22; 32] },
            }],
            ..Default::default()
        };
        let eval = DllEvaluator::new(cfg);
        let req = LibraryLoadRequest {
            path: r"C:\Program Files\AcmeERP\plugin.dll".into(),
            sha256: Some([0x22; 32]),
            publisher: None,
            product_name: None,
            is_resource_only: false,
            non_admin_writable: Some(false),
            origin_installer_id: None,
            loaded_from_cwd_or_app_dir: true,
        };

        let d_erp = eval.evaluate(&host_erp(false), &req);
        assert_eq!(d_erp.verdict, VerdictAction::Allow);
        assert_eq!(d_erp.reason, DllDecisionReason::ExplicitAllow);

        let mut other_host = host_erp(false);
        other_host.image_path = r"C:\Program Files\Browser\browser.exe".into();
        let d_other = eval.evaluate(&other_host, &req);
        assert_eq!(d_other.verdict, VerdictAction::Deny);
        assert_eq!(d_other.reason, DllDecisionReason::ImplicitDeny);
    }

    #[test]
    fn inheritance_same_signer_same_dir_and_installer_origin() {
        let host = host_erp(false);
        let lib = LibraryLoadRequest {
            path: r"C:\Program Files\AcmeERP\helper.dll".into(),
            sha256: Some([0x33; 32]),
            publisher: Some("CN=Acme Corp".into()),
            product_name: None,
            is_resource_only: false,
            non_admin_writable: Some(false),
            origin_installer_id: Some("inst-001".into()),
            loaded_from_cwd_or_app_dir: true,
        };

        let eval_same = DllEvaluator::new(DllPolicyConfig::default());
        let d1 = eval_same.evaluate(&host, &lib);
        assert_eq!(d1.verdict, VerdictAction::Allow);
        assert_eq!(d1.reason, DllDecisionReason::InheritedSameSignerSameDir);

        // Different signer fails same_signer_same_dir.
        let mut wrong_signer = lib.clone();
        wrong_signer.publisher = Some("CN=Attacker".into());
        assert_eq!(
            eval_same.evaluate(&host, &wrong_signer).verdict,
            VerdictAction::Deny
        );

        // Installer origin inheritance allows same installer session even without matching signer.
        let eval_origin = DllEvaluator::new(DllPolicyConfig {
            inheritance_mode: LibraryInheritanceMode::InstallerOrigin,
            ..Default::default()
        });
        let d2 = eval_origin.evaluate(&host, &wrong_signer);
        assert_eq!(d2.verdict, VerdictAction::Allow);
        assert_eq!(d2.reason, DllDecisionReason::InheritedInstallerOrigin);
    }

    #[test]
    fn elevated_hijack_guard_blocks_user_writable_and_unknown_acl_libraries() {
        let eval = DllEvaluator::new(DllPolicyConfig::default());
        let host = host_erp(true);
        let mut writable_lib = LibraryLoadRequest {
            path: r"C:\Program Files\AcmeERP\helper.dll".into(),
            sha256: Some([0x44; 32]),
            publisher: Some("CN=Acme Corp".into()),
            product_name: None,
            is_resource_only: false,
            non_admin_writable: Some(true),
            origin_installer_id: None,
            loaded_from_cwd_or_app_dir: true,
        };
        let d = eval.evaluate(&host, &writable_lib);
        assert_eq!(d.verdict, VerdictAction::Deny);
        assert_eq!(d.reason, DllDecisionReason::ElevatedHijackBlocked);
        assert_eq!(d.audit_findings.len(), 1);

        // Unknown ACL (`None`) also fails closed for elevated processes.
        writable_lib.non_admin_writable = None;
        assert_eq!(
            eval.evaluate(&host, &writable_lib).reason,
            DllDecisionReason::ElevatedHijackBlocked
        );
    }

    #[test]
    fn search_order_hijack_detector_audits_and_optionally_blocks() {
        let host = host_erp(false);
        let shadow_dll = LibraryLoadRequest {
            path: r"C:\Users\alice\Downloads\version.dll".into(),
            sha256: Some([0x55; 32]),
            publisher: None,
            product_name: None,
            is_resource_only: false,
            non_admin_writable: Some(true),
            origin_installer_id: None,
            loaded_from_cwd_or_app_dir: true,
        };
        let audit_eval = DllEvaluator::new(DllPolicyConfig::default());
        let d_audit = audit_eval.evaluate(&host, &shadow_dll);
        assert!(matches!(
            d_audit.audit_findings.as_slice(),
            [DllAuditFinding::SearchOrderHijack { library_name, .. }] if library_name == "version.dll"
        ));

        let block_eval = DllEvaluator::new(DllPolicyConfig {
            block_search_order_hijack: true,
            ..Default::default()
        });
        let d_block = block_eval.evaluate(&host, &shadow_dll);
        assert_eq!(d_block.verdict, VerdictAction::Deny);
        assert_eq!(d_block.reason, DllDecisionReason::SearchOrderHijackBlocked);
    }

    #[test]
    fn blocklist_beats_inheritance_and_resource_only_is_skipped() {
        let eval = DllEvaluator::new(DllPolicyConfig {
            rules: vec![HostScopedDllRule {
                rule_id: "ban-lib".into(),
                action: VerdictAction::Deny,
                is_blocklist: true,
                exempt_from_elevated_hijack_check: false,
                host: HostMatcher::Any,
                library: LibraryMatcher::FileName {
                    name: "helper.dll".into(),
                },
            }],
            ..Default::default()
        });
        let host = host_erp(false);
        let lib = LibraryLoadRequest {
            path: r"C:\Program Files\AcmeERP\helper.dll".into(),
            sha256: Some([0x33; 32]),
            publisher: Some("CN=Acme Corp".into()),
            product_name: None,
            is_resource_only: false,
            non_admin_writable: Some(false),
            origin_installer_id: None,
            loaded_from_cwd_or_app_dir: true,
        };
        let denied = eval.evaluate(&host, &lib);
        assert_eq!(denied.verdict, VerdictAction::Deny);
        assert_eq!(denied.reason, DllDecisionReason::BlocklistDeny);

        let mut res_only = lib;
        res_only.is_resource_only = true;
        let skipped = eval.evaluate(&host, &res_only);
        assert_eq!(skipped.verdict, VerdictAction::Allow);
        assert_eq!(skipped.reason, DllDecisionReason::ResourceOnlySkipped);
    }

    #[test]
    fn allow_event_deduplicator_respects_24h_window() {
        let mut dedup = DllAllowDeduplicator::new(ALLOW_DEDUP_WINDOW_SECS);
        assert!(dedup.should_emit([1; 32], [2; 32], "S-1-5-21-1", 10_000));
        assert!(!dedup.should_emit([1; 32], [2; 32], "S-1-5-21-1", 10_000 + 3600));
        assert!(dedup.should_emit(
            [1; 32],
            [2; 32],
            "S-1-5-21-1",
            10_000 + ALLOW_DEDUP_WINDOW_SECS
        ));
    }

    #[test]
    fn required_library_tiers_gates_inheritance_on_host_approval() {
        use palisade_fileid::identity::{Tier, Tiers};

        // Default SameSignerSameDir with no explicit rules: unapproved non-elevated
        // host needs no extra tiers; approved host requests Classify|Hash|Trust;
        // elevated unapproved host still requests Context for hijack ACL protection.
        let default_eval = DllEvaluator::new(DllPolicyConfig::default());
        assert_eq!(
            default_eval.required_library_tiers(false, false),
            Tiers::EMPTY
        );
        let elevated_only = default_eval.required_library_tiers(true, false);
        assert!(elevated_only.contains(Tier::Context));
        assert!(!elevated_only.contains(Tier::Trust));
        let approved = default_eval.required_library_tiers(false, true);
        assert!(approved.contains(Tier::Classify));
        assert!(approved.contains(Tier::Hash));
        assert!(approved.contains(Tier::Trust));
        assert!(!approved.contains(Tier::Context));

        // Explicit publisher+product rule still requests Classify|Hash|Trust|Deep even
        // when host is unapproved.
        let explicit_eval = DllEvaluator::new(DllPolicyConfig {
            rules: vec![HostScopedDllRule {
                rule_id: "r1".into(),
                action: VerdictAction::Deny,
                is_blocklist: false,
                exempt_from_elevated_hijack_check: false,
                host: HostMatcher::Any,
                library: LibraryMatcher::Publisher {
                    subject: "CN=Acme".into(),
                    product: Some("Suite".into()),
                },
            }],
            ..Default::default()
        });
        let explicit_tiers = explicit_eval.required_library_tiers(false, false);
        assert!(explicit_tiers.contains(Tier::Classify));
        assert!(explicit_tiers.contains(Tier::Hash));
        assert!(explicit_tiers.contains(Tier::Trust));
        assert!(explicit_tiers.contains(Tier::Deep));
    }
}
