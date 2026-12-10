//! The `memory.*` events and the OS mitigation audit mapping (#108).

use serde::{Deserialize, Serialize};

use super::detect::{CallerRegion, HijackIndicator, PageProtection, SensitiveApi};
use super::flags::MitigationMask;
use super::{FeatureMode, MemoryFeature};

/// Why a process was terminated, or would have been.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    /// Its main image was banned.
    BannedImage,
    /// It loaded a banned module.
    BannedModule,
    /// Its image was hijacked (`image_hijack_detect`).
    ImageHijack,
    /// It called a sensitive API from shellcode (`shellcode_api_guard`).
    ShellcodeApiCall,
    /// It executed from a data page (`nx_enforce`).
    NxViolation,
}

impl TerminationReason {
    /// The event name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BannedImage => "banned_image",
            Self::BannedModule => "banned_module",
            Self::ImageHijack => "image_hijack",
            Self::ShellcodeApiCall => "shellcode_api_call",
            Self::NxViolation => "nx_violation",
        }
    }
}

/// A memory-protection event (#108).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum MemoryEvent {
    /// Code ran from a data page.
    #[serde(rename = "memory.nx_violation")]
    NxViolation {
        /// The process image.
        image: String,
        /// Whether the process was stopped (`enforce`) or only reported.
        mode: FeatureMode,
    },
    /// An image that cannot be relocated was refused or would have been.
    #[serde(rename = "memory.relocation_violation")]
    RelocationViolation {
        /// The process image.
        image: String,
        /// The library, if not the main image.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        library: Option<String>,
        /// The mode.
        mode: FeatureMode,
    },
    /// A sensitive API call came from memory no image backs.
    #[serde(rename = "memory.shellcode_api_call")]
    ShellcodeApiCall {
        /// The process image.
        image: String,
        /// The call.
        api: SensitiveApi,
        /// The region it came from.
        caller_region: CallerRegion,
        /// The region's protection.
        protection: PageProtection,
        /// The mode.
        mode: FeatureMode,
    },
    /// A child's mapped image is not the image its parent requested.
    #[serde(rename = "memory.image_hijack")]
    ImageHijack {
        /// The parent image.
        parent: String,
        /// The image the parent asked for.
        requested_image: String,
        /// The image actually mapped.
        actual_image: String,
        /// What gave it away.
        indicators: Vec<HijackIndicator>,
        /// The mode.
        mode: FeatureMode,
    },
    /// A process was terminated, or would have been in report-only mode,
    /// or was spared because it may never be terminated.
    #[serde(rename = "memory.process_terminated")]
    ProcessTerminated {
        /// Process ID.
        pid: u32,
        /// The process image.
        image: String,
        /// The process user's SID, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        /// The modules involved.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        modules: Vec<String>,
        /// The rule that caused it.
        rule: String,
        /// Why.
        reason: TerminationReason,
        /// `false` for report-only, or when the process is protected.
        terminated: bool,
        /// Set when the process was spared: why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spared: Option<String>,
    },
    /// Mitigations were applied to a process or image.
    #[serde(rename = "memory.mitigation_applied")]
    MitigationApplied {
        /// The process image, or the image file name for the registry.
        image: String,
        /// The enforce words.
        flags: MitigationMask,
        /// The audit words.
        audit_flags: MitigationMask,
        /// The features covered.
        features: Vec<MemoryFeature>,
    },
}

impl MemoryEvent {
    /// The event type name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::NxViolation { .. } => "memory.nx_violation",
            Self::RelocationViolation { .. } => "memory.relocation_violation",
            Self::ShellcodeApiCall { .. } => "memory.shellcode_api_call",
            Self::ImageHijack { .. } => "memory.image_hijack",
            Self::ProcessTerminated { .. } => "memory.process_terminated",
            Self::MitigationApplied { .. } => "memory.mitigation_applied",
        }
    }

    /// Every event type name.
    pub const NAMES: [&'static str; 6] = [
        "memory.nx_violation",
        "memory.relocation_violation",
        "memory.shellcode_api_call",
        "memory.image_hijack",
        "memory.process_terminated",
        "memory.mitigation_applied",
    ];
}

/// The mitigation an OS security-mitigations ETW event reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsMitigationKind {
    /// Dynamic code was created or made executable.
    DynamicCode,
    /// A child process was created.
    ChildProcess,
    /// A low-integrity-label image was loaded.
    LowIntegrityImage,
    /// A remote image was loaded.
    RemoteImage,
    /// An image not signed by the OS vendor or store was loaded.
    UnsignedImage,
    /// Data execution was attempted.
    DataExecution,
    /// An image that cannot be relocated was loaded.
    Relocation,
}

impl OsMitigationKind {
    /// The kind and whether it was enforced, for an event ID of the OS
    /// security-mitigations provider's kernel-mode and user-mode channels.
    /// Odd IDs are audits, even IDs blocks, in pairs from 1 to 12.
    #[must_use]
    pub const fn from_event_id(id: u16) -> Option<(Self, bool)> {
        let kind = match id {
            1 | 2 => Self::DynamicCode,
            3 | 4 => Self::ChildProcess,
            5 | 6 => Self::LowIntegrityImage,
            7 | 8 => Self::RemoteImage,
            11 | 12 => Self::UnsignedImage,
            _ => return None,
        };
        Some((kind, id.is_multiple_of(2)))
    }

    /// The Palisade feature it belongs to.
    #[must_use]
    pub const fn feature(self) -> MemoryFeature {
        match self {
            Self::DynamicCode => MemoryFeature::DynamicCodeProhibit,
            Self::ChildProcess => MemoryFeature::ChildProcessBlock,
            Self::LowIntegrityImage => MemoryFeature::BlockLowIntegrityImages,
            Self::RemoteImage => MemoryFeature::BlockRemoteImages,
            Self::UnsignedImage => MemoryFeature::SignedImagesOnly,
            Self::DataExecution => MemoryFeature::NxEnforce,
            Self::Relocation => MemoryFeature::ForceRelocateImages,
        }
    }
}

/// One OS mitigation audit or block, as read from ETW.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsMitigationAudit {
    /// What it reports.
    pub kind: OsMitigationKind,
    /// Whether the OS blocked (`true`) or only audited.
    pub enforced: bool,
    /// The process image.
    pub image: String,
    /// The module or child involved, if any.
    pub target: Option<String>,
}

/// The `memory.*` event an OS mitigation report maps to. Data-execution and
/// relocation reports have their own types. Image-load, child-process and
/// dynamic-code reports have no dedicated `memory.*` type, so they map to
/// `memory.mitigation_applied` with the one feature and the bit the OS acted
/// on: in the enforce words for a block, in the audit words for an audit.
#[must_use]
pub fn map_os_audit(audit: &OsMitigationAudit) -> MemoryEvent {
    let mode = if audit.enforced {
        FeatureMode::Enforce
    } else {
        FeatureMode::Audit
    };
    match audit.kind {
        OsMitigationKind::DataExecution => MemoryEvent::NxViolation {
            image: audit.image.clone(),
            mode,
        },
        OsMitigationKind::Relocation => MemoryEvent::RelocationViolation {
            image: audit.image.clone(),
            library: audit.target.clone(),
            mode,
        },
        kind => {
            let bits = match super::flags::mechanism(kind.feature()) {
                super::flags::Mechanism::OsMitigation { enforce, audit: a } => {
                    if audit.enforced {
                        (enforce, MitigationMask::EMPTY)
                    } else {
                        (MitigationMask::EMPTY, a.unwrap_or(MitigationMask::EMPTY))
                    }
                }
                _ => (MitigationMask::EMPTY, MitigationMask::EMPTY),
            };
            MemoryEvent::MitigationApplied {
                image: audit.image.clone(),
                flags: bits.0,
                audit_flags: bits.1,
                features: vec![kind.feature()],
            }
        }
    }
}
