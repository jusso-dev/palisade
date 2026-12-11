//! Memory protection and exploit-mitigation policy (#108).
//!
//! A [`MemoryProtectionSettings`] section holds one [`FeatureMode`] per
//! [`MemoryFeature`], per-process overrides, compatibility exclusions and the
//! kill-on-ban settings. Everything here is pure: the agent supplies what it
//! observed about a process, and this module decides what to apply.
//!
//! - [`flags`]: the OS process-mitigation bit layout and the feature mapping.
//! - [`plan`]: the per-process and per-image planner, and compliance checks.
//! - [`bypass`]: expiring bypass rules through the exception register (E09),
//!   which self-approval (E11) can never create.
//! - [`detect`]: shellcode API-call origin and image-hijack checks.
//! - [`events`]: the `memory.*` events and the OS mitigation audit mapping.

#![forbid(unsafe_code)]

pub mod bypass;
pub mod detect;
pub mod events;
pub mod flags;
pub mod plan;

#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use bypass::{BypassError, BypassOrigin, MemoryBypass, TriageBypassAudit, TriageBypassRequest};
pub use detect::{
    ApiCallOrigin, CallerRegion, ChildImageObservation, HijackIndicator, PageProtection,
    SensitiveApi, ShellcodeFinding, classify_api_call, detect_image_hijack,
};
pub use events::{MemoryEvent, OsMitigationAudit, OsMitigationKind};
pub use flags::{Mechanism, MitigationMask};
pub use plan::{
    ComplianceReport, DecisionReason, EffectiveMode, FeatureDecision, ImageRef, MemoryCapabilities,
    ProcessMitigationPlan, ProcessTarget, RegistryImagePlan, check_compliance, plan_process,
    plan_registry_images,
};

/// Most process overrides, compatibility entries or matchers in one list.
pub const MAX_LIST_ENTRIES: usize = 1000;

/// One memory-protection feature (#108).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MemoryFeature {
    /// Data pages (stack and heap) cannot execute.
    NxEnforce,
    /// Rebase images that opted out of address randomisation, and refuse
    /// images without relocations.
    ForceRelocateImages,
    /// Randomise stack and heap bases.
    BottomUpRandomisation,
    /// High-entropy (64-bit) randomisation of stack and heap bases.
    HighEntropy,
    /// Control-flow integrity checks on indirect calls.
    ControlFlowGuard,
    /// Block sensitive API calls from private executable memory.
    ShellcodeApiGuard,
    /// Block creation of new executable memory. Opt-in per process: it
    /// breaks just-in-time compilers.
    DynamicCodeProhibit,
    /// Only images signed by the OS vendor or its app store may load.
    /// Opt-in per process.
    SignedImagesOnly,
    /// Images may not load from remote (network) locations.
    BlockRemoteImages,
    /// Images with a low mandatory integrity label may not load.
    BlockLowIntegrityImages,
    /// The process may not create children. Opt-in per process.
    ChildProcessBlock,
    /// Verify a listed parent's child maps the image it asked for.
    ImageHijackDetect,
    /// Terminate processes running, or that loaded, a newly banned image.
    KillOnBan,
}

impl MemoryFeature {
    /// Every feature, in policy order.
    pub const ALL: [Self; 13] = [
        Self::NxEnforce,
        Self::ForceRelocateImages,
        Self::BottomUpRandomisation,
        Self::HighEntropy,
        Self::ControlFlowGuard,
        Self::ShellcodeApiGuard,
        Self::DynamicCodeProhibit,
        Self::SignedImagesOnly,
        Self::BlockRemoteImages,
        Self::BlockLowIntegrityImages,
        Self::ChildProcessBlock,
        Self::ImageHijackDetect,
        Self::KillOnBan,
    ];

    /// The policy name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NxEnforce => "nx_enforce",
            Self::ForceRelocateImages => "force_relocate_images",
            Self::BottomUpRandomisation => "bottom_up_randomisation",
            Self::HighEntropy => "high_entropy",
            Self::ControlFlowGuard => "control_flow_guard",
            Self::ShellcodeApiGuard => "shellcode_api_guard",
            Self::DynamicCodeProhibit => "dynamic_code_prohibit",
            Self::SignedImagesOnly => "signed_images_only",
            Self::BlockRemoteImages => "block_remote_images",
            Self::BlockLowIntegrityImages => "block_low_integrity_images",
            Self::ChildProcessBlock => "child_process_block",
            Self::ImageHijackDetect => "image_hijack_detect",
            Self::KillOnBan => "kill_on_ban",
        }
    }

    /// Parses a policy name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        Self::ALL.into_iter().find(|f| f.as_str() == s)
    }

    /// Whether the feature breaks common software when on globally, so it
    /// should only be turned on per process.
    #[must_use]
    pub const fn opt_in_per_process(self) -> bool {
        matches!(
            self,
            Self::DynamicCodeProhibit | Self::SignedImagesOnly | Self::ChildProcessBlock
        )
    }

    /// Whether the feature needs Palisade's driver to enforce (#113). Without
    /// it these degrade to audit through ETW.
    #[must_use]
    pub const fn needs_driver(self) -> bool {
        matches!(
            flags::mechanism(self),
            Mechanism::Driver | Mechanism::ChildProcessAttribute
        )
    }
}

impl fmt::Display for MemoryFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a feature runs (#108).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FeatureMode {
    /// Not applied.
    #[default]
    Off,
    /// Violations are reported, nothing is blocked or terminated. For
    /// `kill_on_ban` this is report-only.
    Audit,
    /// Violations are blocked, or the process is terminated.
    Enforce,
}

impl FeatureMode {
    /// The policy name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

/// Identifies a process image for overrides, compatibility entries,
/// bypasses and the never-kill list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ImageMatcher {
    /// The image file name, case-insensitive (`browser.exe`). This is the
    /// only matcher the per-image registry fallback can apply, because the
    /// OS keys that configuration by file name.
    FileName {
        /// File name without a directory.
        name: String,
    },
    /// The full image path, case-insensitive, with `*` and `?` wildcards.
    PathGlob {
        /// Path pattern (`C:\Program Files\App\*.exe`).
        pattern: String,
    },
    /// The whole-file SHA-256 of the image, as hex.
    Sha256 {
        /// 64 hex digits, either case.
        digest: String,
    },
    /// A verified publisher, and optionally its product name.
    Publisher {
        /// Leaf certificate subject publisher, case-insensitive.
        subject: String,
        /// Version-resource product name, case-insensitive.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        product: Option<String>,
    },
}

impl ImageMatcher {
    /// Whether `image` satisfies this matcher.
    #[must_use]
    pub fn matches(&self, image: &ImageRef) -> bool {
        match self {
            Self::FileName { name } => {
                let fname = file_name(&image.path);
                palisade_core::upcase::fold(fname) == palisade_core::upcase::fold(name.trim())
            }
            Self::PathGlob { pattern } => {
                crate::exceptions::windows::wildcard_fold_match(pattern, &image.path)
            }
            Self::Sha256 { digest } => image
                .sha256
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(digest.trim())),
            Self::Publisher { subject, product } => {
                image
                    .publisher
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(subject.trim()))
                    && product.as_deref().is_none_or(|want| {
                        image
                            .product
                            .as_deref()
                            .is_some_and(|p| p.eq_ignore_ascii_case(want.trim()))
                    })
            }
        }
    }

    /// Whether the matcher names an image only by its location. Such a
    /// matcher is weak for a bypass, because anyone who can write there
    /// inherits it.
    #[must_use]
    pub const fn is_location_only(&self) -> bool {
        matches!(self, Self::FileName { .. } | Self::PathGlob { .. })
    }

    fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::FileName { name } => {
                let n = name.trim();
                if n.is_empty() || n.contains(['\\', '/']) {
                    return Err("`file_name` needs a file name without a directory");
                }
            }
            Self::PathGlob { pattern } if pattern.trim().is_empty() => {
                return Err("`path_glob` needs a pattern");
            }
            Self::Sha256 { digest } => {
                let d = digest.trim();
                if d.len() != 64 || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("`sha256` needs 64 hex digits");
                }
            }
            Self::Publisher { subject, product } => {
                if subject.trim().is_empty() {
                    return Err("`publisher` needs a subject");
                }
                if product.as_deref().is_some_and(|p| p.trim().is_empty()) {
                    return Err("`publisher.product`, when present, must not be empty");
                }
            }
            Self::PathGlob { .. } => {}
        }
        Ok(())
    }
}

/// The file-name part of a Windows or POSIX path.
pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Per-process feature modes (#108). The first matching override wins for
/// each feature it lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessOverride {
    /// Stable ID, for traces and events.
    pub id: String,
    /// Which processes it applies to.
    pub matcher: ImageMatcher,
    /// The modes it sets.
    pub features: BTreeMap<MemoryFeature, FeatureMode>,
}

/// A compatibility exclusion: a known sandboxed or JIT application that a
/// feature must not touch (#108).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityEntry {
    /// Stable ID, for traces and events.
    pub id: String,
    /// Hash- or publisher-based identity of the application.
    pub matcher: ImageMatcher,
    /// The features it is excluded from. Empty excludes every feature
    /// except `kill_on_ban`, which never takes compatibility exclusions.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub features: BTreeSet<MemoryFeature>,
    /// Why it is excluded.
    pub reason: String,
}

impl CompatibilityEntry {
    /// Whether this entry excludes `feature`.
    #[must_use]
    pub fn covers(&self, feature: MemoryFeature) -> bool {
        feature != MemoryFeature::KillOnBan
            && (self.features.is_empty() || self.features.contains(&feature))
    }
}

/// The `MemoryProtection` policy section (#108).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MemoryProtectionSettings {
    /// The fleet-wide mode of each feature. A missing feature is `off`;
    /// `kill_on_ban` is always off in a new policy.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub features: BTreeMap<MemoryFeature, FeatureMode>,
    /// Per-process overrides, in order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<ProcessOverride>,
    /// Compatibility exclusions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub compatibility: Vec<CompatibilityEntry>,
    /// Parents whose children `image_hijack_detect` verifies. Empty
    /// verifies every child while the feature is on.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hijack_parents: Vec<ImageMatcher>,
    /// The API calls `shellcode_api_guard` checks. Empty means the
    /// low-false-positive default: process and remote-thread creation.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub shellcode_apis: BTreeSet<SensitiveApi>,
    /// Images `kill_on_ban` never terminates, on top of the agent's own
    /// never-kill list. A match raises an alert instead.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub never_kill: Vec<ImageMatcher>,
}

/// A finding from [`MemoryProtectionSettings::validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsFinding {
    /// Whether the settings must be rejected.
    pub error: bool,
    /// JSON pointer relative to the section.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl MemoryProtectionSettings {
    /// A recommended starting point: the OS mitigations that rarely break
    /// software enforced, the driver detections in audit, and the opt-in
    /// and terminating features off.
    #[must_use]
    pub fn recommended() -> Self {
        let mut features = BTreeMap::new();
        for f in [
            MemoryFeature::NxEnforce,
            MemoryFeature::ForceRelocateImages,
            MemoryFeature::BottomUpRandomisation,
            MemoryFeature::HighEntropy,
            MemoryFeature::ControlFlowGuard,
            MemoryFeature::BlockRemoteImages,
            MemoryFeature::BlockLowIntegrityImages,
        ] {
            features.insert(f, FeatureMode::Enforce);
        }
        features.insert(MemoryFeature::ShellcodeApiGuard, FeatureMode::Audit);
        features.insert(MemoryFeature::ImageHijackDetect, FeatureMode::Audit);
        Self {
            features,
            ..Self::default()
        }
    }

    /// The fleet-wide mode of `feature`.
    #[must_use]
    pub fn mode(&self, feature: MemoryFeature) -> FeatureMode {
        self.features.get(&feature).copied().unwrap_or_default()
    }

    /// Turns `kill_on_ban` on in report-only mode, the default when it is
    /// first enabled (#108). Enforcing needs a separate, explicit change.
    pub fn enable_kill_on_ban(&mut self) {
        let entry = self
            .features
            .entry(MemoryFeature::KillOnBan)
            .or_insert(FeatureMode::Audit);
        if *entry == FeatureMode::Off {
            *entry = FeatureMode::Audit;
        }
    }

    /// The API calls `shellcode_api_guard` checks.
    #[must_use]
    pub fn effective_shellcode_apis(&self) -> BTreeSet<SensitiveApi> {
        if self.shellcode_apis.is_empty() {
            SensitiveApi::LOW_FALSE_POSITIVE.into_iter().collect()
        } else {
            self.shellcode_apis.clone()
        }
    }

    /// Whether `image_hijack_detect` verifies children of `parent`.
    #[must_use]
    pub fn verifies_children_of(&self, parent: &ImageRef) -> bool {
        self.hijack_parents.is_empty() || self.hijack_parents.iter().any(|m| m.matches(parent))
    }

    /// Checks the section. Errors reject the policy; warnings do not.
    #[must_use]
    pub fn validate(&self) -> Vec<SettingsFinding> {
        let mut out = Vec::new();
        let mut push = |error: bool, path: String, message: String| {
            out.push(SettingsFinding {
                error,
                path,
                message,
            });
        };
        for (feature, mode) in &self.features {
            if feature.opt_in_per_process() && *mode != FeatureMode::Off {
                push(
                    false,
                    format!("/features/{feature}"),
                    format!(
                        "`{feature}` breaks common software fleet-wide; turn it on per process in `overrides`"
                    ),
                );
            }
        }
        for (name, len) in [
            ("overrides", self.overrides.len()),
            ("compatibility", self.compatibility.len()),
            ("hijack_parents", self.hijack_parents.len()),
            ("never_kill", self.never_kill.len()),
        ] {
            if len > MAX_LIST_ENTRIES {
                push(
                    true,
                    format!("/{name}"),
                    format!("`{name}` has {len} entries; at most {MAX_LIST_ENTRIES}"),
                );
            }
        }
        let mut ids = BTreeSet::new();
        for (i, o) in self.overrides.iter().enumerate() {
            let base = format!("/overrides/{i}");
            if o.id.trim().is_empty() || !ids.insert(o.id.as_str()) {
                push(
                    true,
                    format!("{base}/id"),
                    "override IDs must be non-empty and unique".into(),
                );
            }
            if let Err(e) = o.matcher.validate() {
                push(true, format!("{base}/matcher"), e.into());
            }
            if o.features.is_empty() {
                push(
                    true,
                    format!("{base}/features"),
                    "an override must set at least one feature".into(),
                );
            }
            if o.features.contains_key(&MemoryFeature::KillOnBan) {
                push(
                    true,
                    format!("{base}/features/kill_on_ban"),
                    "`kill_on_ban` is fleet-wide; exempt processes with `never_kill`".into(),
                );
            }
        }
        let mut ids = BTreeSet::new();
        for (i, c) in self.compatibility.iter().enumerate() {
            let base = format!("/compatibility/{i}");
            if c.id.trim().is_empty() || !ids.insert(c.id.as_str()) {
                push(
                    true,
                    format!("{base}/id"),
                    "compatibility IDs must be non-empty and unique".into(),
                );
            }
            if let Err(e) = c.matcher.validate() {
                push(true, format!("{base}/matcher"), e.into());
            }
            if c.matcher.is_location_only() {
                push(
                    true,
                    format!("{base}/matcher"),
                    "compatibility entries must be hash- or publisher-based".into(),
                );
            }
            if c.reason.trim().is_empty() {
                push(
                    true,
                    format!("{base}/reason"),
                    "a compatibility entry needs a reason".into(),
                );
            }
        }
        for (list, entries) in [
            ("hijack_parents", &self.hijack_parents),
            ("never_kill", &self.never_kill),
        ] {
            for (i, m) in entries.iter().enumerate() {
                if let Err(e) = m.validate() {
                    push(true, format!("/{list}/{i}"), e.into());
                }
            }
        }
        if self.mode(MemoryFeature::KillOnBan) == FeatureMode::Enforce
            && self.mode(MemoryFeature::ImageHijackDetect) == FeatureMode::Off
            && self.never_kill.is_empty()
        {
            push(
                false,
                "/features/kill_on_ban".into(),
                "`kill_on_ban: enforce` terminates processes; review `never_kill` before enforcing"
                    .into(),
            );
        }
        out
    }
}
