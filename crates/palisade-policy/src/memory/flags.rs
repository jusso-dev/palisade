//! OS process-mitigation flag mapping (#108).
//!
//! The OS reads per-process mitigation policies as two 64-bit words, both at
//! process creation (the process-thread mitigation attribute) and from the
//! per-image `MitigationOptions` / `MitigationAuditOptions` registry values.
//! Each mitigation owns a 4-bit field in one of the words; `1` in a field
//! means "always on". The audit value uses the same layout.
//!
//! This module only maps Palisade features to those bits. Writing them is
//! the agent's job (`palisade_agent::enforce::memory`).

use core::fmt;

use serde::{Deserialize, Serialize};

use super::MemoryFeature;

/// Data execution prevention: data pages cannot execute.
pub const DEP_ENABLE: u64 = 0x0000_0000_0000_0001;
/// Forced relocation of images that opted out of address randomisation.
pub const FORCE_RELOCATE_IMAGES_ALWAYS_ON: u64 = 0x1 << 8;
/// Forced relocation, and images without a relocation section are refused
/// (`DisallowStrippedImages`).
pub const FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS: u64 = 0x3 << 8;
/// The 4-bit field of the forced-relocation policy.
pub const FORCE_RELOCATE_IMAGES_MASK: u64 = 0xF << 8;
/// Bottom-up randomisation of stack and heap bases.
pub const BOTTOM_UP_ASLR_ALWAYS_ON: u64 = 0x1 << 16;
/// High-entropy (64-bit) bottom-up randomisation.
pub const HIGH_ENTROPY_ASLR_ALWAYS_ON: u64 = 0x1 << 20;
/// No new executable memory, and no executable memory made writable.
pub const PROHIBIT_DYNAMIC_CODE_ALWAYS_ON: u64 = 0x1 << 36;
/// Control-flow integrity checks on indirect calls.
pub const CONTROL_FLOW_GUARD_ALWAYS_ON: u64 = 0x1 << 40;
/// Only images signed by the OS vendor or its app store may load.
pub const SIGNED_IMAGES_OS_OR_STORE: u64 = 0x3 << 44;
/// The 4-bit field of the image-signature policy.
pub const SIGNED_IMAGES_MASK: u64 = 0xF << 44;
/// Images may not load from remote (network) locations.
pub const IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 0x1 << 52;
/// Images with a low mandatory integrity label may not load.
pub const IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 0x1 << 56;

/// The audit bit of a field: the OS uses the same layout, so audit options
/// set the "always on" value of the field in the audit word.
const AUDIT_ON: u64 = 0x1;

/// The two 64-bit mitigation words the OS reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MitigationMask {
    /// First mitigation word.
    pub policy1: u64,
    /// Second mitigation word. Palisade sets nothing here today; it is kept
    /// so values read from the OS round-trip unchanged.
    pub policy2: u64,
}

impl MitigationMask {
    /// No mitigations.
    pub const EMPTY: Self = Self {
        policy1: 0,
        policy2: 0,
    };

    /// A mask with only `policy1` bits.
    #[must_use]
    pub const fn from_policy1(policy1: u64) -> Self {
        Self {
            policy1,
            policy2: 0,
        }
    }

    /// Whether no bit is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.policy1 == 0 && self.policy2 == 0
    }

    /// The union of two masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            policy1: self.policy1 | other.policy1,
            policy2: self.policy2 | other.policy2,
        }
    }

    /// Whether every bit of `other` is set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.policy1 & other.policy1 == other.policy1
            && self.policy2 & other.policy2 == other.policy2
    }

    /// The 16-byte little-endian form the per-image registry values hold.
    #[must_use]
    pub fn to_registry_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.policy1.to_le_bytes());
        out[8..].copy_from_slice(&self.policy2.to_le_bytes());
        out
    }

    /// Parses a registry value. The OS accepts 8- or 16-byte values (a
    /// missing second word is zero); longer values keep their first 16
    /// bytes. Returns `None` for any other length.
    #[must_use]
    pub fn from_registry_bytes(bytes: &[u8]) -> Option<Self> {
        let word = |s: &[u8]| -> Option<u64> { Some(u64::from_le_bytes(s.try_into().ok()?)) };
        match bytes.len() {
            8 => Some(Self::from_policy1(word(bytes)?)),
            n if n >= 16 => Some(Self {
                policy1: word(bytes.get(..8)?)?,
                policy2: word(bytes.get(8..16)?)?,
            }),
            _ => None,
        }
    }
}

impl fmt::Display for MitigationMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#018x}:{:#018x}", self.policy1, self.policy2)
    }
}

/// How the OS can carry out one Palisade feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    /// An OS process mitigation with these "always on" bits.
    OsMitigation {
        /// The enforce bits.
        enforce: MitigationMask,
        /// The audit bits, if the OS can audit this mitigation.
        audit: Option<MitigationMask>,
    },
    /// The OS child-process attribute at creation, plus the Palisade
    /// process-create rule otherwise.
    ChildProcessAttribute,
    /// Palisade's driver callbacks (#111), or ETW in audit only.
    Driver,
}

/// The OS mechanism behind `feature`.
#[must_use]
pub const fn mechanism(feature: MemoryFeature) -> Mechanism {
    const fn os(bits: u64, audit: bool) -> Mechanism {
        Mechanism::OsMitigation {
            enforce: MitigationMask::from_policy1(bits),
            audit: if audit {
                Some(MitigationMask::from_policy1(audit_bits(bits)))
            } else {
                None
            },
        }
    }
    match feature {
        MemoryFeature::NxEnforce => os(DEP_ENABLE, false),
        MemoryFeature::ForceRelocateImages => os(FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS, false),
        MemoryFeature::BottomUpRandomisation => os(BOTTOM_UP_ASLR_ALWAYS_ON, false),
        MemoryFeature::HighEntropy => os(HIGH_ENTROPY_ASLR_ALWAYS_ON, false),
        MemoryFeature::ControlFlowGuard => os(CONTROL_FLOW_GUARD_ALWAYS_ON, false),
        MemoryFeature::DynamicCodeProhibit => os(PROHIBIT_DYNAMIC_CODE_ALWAYS_ON, true),
        MemoryFeature::SignedImagesOnly => os(SIGNED_IMAGES_OS_OR_STORE, true),
        MemoryFeature::BlockRemoteImages => os(IMAGE_LOAD_NO_REMOTE_ALWAYS_ON, true),
        MemoryFeature::BlockLowIntegrityImages => os(IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON, true),
        MemoryFeature::ChildProcessBlock => Mechanism::ChildProcessAttribute,
        MemoryFeature::ShellcodeApiGuard
        | MemoryFeature::ImageHijackDetect
        | MemoryFeature::KillOnBan => Mechanism::Driver,
    }
}

/// The audit form of a set of "always on" bits: every non-zero 4-bit field
/// becomes the audit value of that field.
#[must_use]
pub const fn audit_bits(bits: u64) -> u64 {
    let mut out = 0u64;
    let mut shift = 0u32;
    while shift < 64 {
        if (bits >> shift) & 0xF != 0 {
            out |= AUDIT_ON << shift;
        }
        shift += 4;
    }
    out
}

/// The mitigation features whose field is on in `mask`.
#[must_use]
pub fn features_in(mask: MitigationMask) -> Vec<MemoryFeature> {
    MemoryFeature::ALL
        .iter()
        .copied()
        .filter(|&f| match mechanism(f) {
            Mechanism::OsMitigation { enforce, .. } => field_on(mask, enforce),
            Mechanism::ChildProcessAttribute | Mechanism::Driver => false,
        })
        .collect()
}

/// Whether the 4-bit field that `bits` occupies is on in `mask`.
///
/// The lowest field holds independent flags, so the data-execution bit is
/// tested on its own. Every other field holds a small value: `1` always on,
/// `2` always off, `3` on with an extra requirement (relocations required,
/// or the app store also trusted). `0` defers to the system default, which
/// is not counted as on.
#[must_use]
pub fn field_on(mask: MitigationMask, bits: MitigationMask) -> bool {
    let check = |have: u64, want: u64| -> bool {
        if want == 0 {
            return true;
        }
        let shift = want.trailing_zeros() / 4 * 4;
        if shift == 0 {
            return have & want == want;
        }
        matches!((have >> shift) & 0xF, 0x1 | 0x3)
    };
    check(mask.policy1, bits.policy1) && check(mask.policy2, bits.policy2)
}
