//! Offline local reputation scoring (0–10) for elevation risk checks (#157).
//!
//! Computes a deterministic, offline reputation score from local signals:
//! signature status, file source/origin, installer identity and an optional
//! OS reputation extended-attribute verdict (skipped when absent).
//!
//! Per ASD E8-IAC guidance, reputation never grants execution or elevation on
//! its own; it may only restrict or inform an approver.

#![forbid(unsafe_code)]

use core::fmt;

use serde::{Deserialize, Serialize};

/// Local signature signal contributing to the offline reputation score.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSignatureSignal {
    /// Signed with a valid chain by a known, trusted publisher.
    KnownPublisher,
    /// Signed with a valid chain by an unknown publisher.
    UnknownValidPublisher,
    /// Unsigned, broken, or untrusted signature.
    #[default]
    UnsignedOrInvalid,
}

impl LocalSignatureSignal {
    /// Score contribution of this signature signal.
    #[must_use]
    pub const fn points(self) -> i8 {
        match self {
            Self::KnownPublisher => 4,
            Self::UnknownValidPublisher => 2,
            Self::UnsignedOrInvalid => 0,
        }
    }
}

/// Source or origin of the target binary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSourceKind {
    /// Shipped as part of the operating system image.
    OsImage,
    /// Installed by an authorised enterprise software distributor.
    Distributor,
    /// Installed by a trusted software updater.
    TrustedUpdater,
    /// Installed locally from a fixed volume.
    LocalInstall,
    /// Pre-existing file present before policy baseline.
    PreExisting,
    /// Located on or copied from a network share.
    NetworkShare,
    /// Downloaded from the internet.
    Internet,
    /// Located on or copied from removable media.
    Removable,
    /// Source could not be determined.
    #[default]
    Unknown,
}

impl LocalSourceKind {
    /// Score contribution of this source classification.
    #[must_use]
    pub const fn points(self) -> i8 {
        match self {
            Self::OsImage => 4,
            Self::Distributor | Self::TrustedUpdater => 3,
            Self::LocalInstall | Self::PreExisting => 2,
            Self::NetworkShare | Self::Unknown => 1,
            Self::Internet | Self::Removable => 0,
        }
    }
}

/// Identity of the installer that placed the target binary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerTrust {
    /// Placed by a trusted administrator or managed deployment account.
    TrustedAdmin,
    /// Placed by a standard user.
    StandardUser,
    /// Installer identity is unknown.
    #[default]
    Unknown,
}

impl InstallerTrust {
    /// Score contribution of the installer identity.
    #[must_use]
    pub const fn points(self) -> i8 {
        match self {
            Self::TrustedAdmin => 2,
            Self::StandardUser | Self::Unknown => 0,
        }
    }
}

/// Optional OS download-reputation extended-attribute verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsReputationVerdict {
    /// OS download-reputation check marked the binary trusted.
    Trusted,
    /// OS download-reputation verdict is unknown or neutral.
    Unknown,
    /// OS download-reputation check flagged the binary untrusted.
    Untrusted,
}

impl OsReputationVerdict {
    /// Score adjustment from the OS reputation verdict.
    #[must_use]
    pub const fn points(self) -> i8 {
        match self {
            Self::Trusted => 1,
            Self::Unknown => 0,
            Self::Untrusted => -3,
        }
    }
}

/// Inputs used to compute an offline local reputation score.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalReputationSignals {
    /// Signature status of the target binary.
    #[serde(default)]
    pub signature: LocalSignatureSignal,
    /// Origin / source of the target binary.
    #[serde(default)]
    pub source: LocalSourceKind,
    /// Trust level of the installer that placed the file.
    #[serde(default)]
    pub installer: InstallerTrust,
    /// Optional OS reputation extended-attribute verdict; `None` is skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_reputation: Option<OsReputationVerdict>,
}

/// Reputation band derived from a 0–10 local reputation score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalReputationBand {
    /// Low local reputation (score 0–4).
    Low,
    /// Medium local reputation (score 5–6).
    Medium,
    /// High local reputation (score 7–10).
    High,
}

impl LocalReputationBand {
    /// Maps a 0–10 score to its band: `7..=10` high, `5..=6` medium, `0..=4` low.
    #[must_use]
    pub const fn from_score(score: u8) -> Self {
        match score {
            7..=10 => Self::High,
            5..=6 => Self::Medium,
            _ => Self::Low,
        }
    }

    /// Stable snake_case label for events and annotations.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for LocalReputationBand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of computing the offline 0–10 local reputation score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalReputationScore {
    /// Total clamped score in `0..=10`.
    pub score: u8,
    /// Band derived from `score`.
    pub band: LocalReputationBand,
    /// Points contributed by the signature signal.
    pub signature_points: i8,
    /// Points contributed by the source classification.
    pub source_points: i8,
    /// Points contributed by the installer identity.
    pub installer_points: i8,
    /// Points contributed by the optional OS reputation EA (`0` when absent).
    pub os_reputation_points: i8,
}

impl LocalReputationScore {
    /// Computes the offline 0–10 local reputation score from `signals`.
    #[must_use]
    pub fn compute(signals: LocalReputationSignals) -> Self {
        let signature_points = signals.signature.points();
        let source_points = signals.source.points();
        let installer_points = signals.installer.points();
        let os_reputation_points = signals.os_reputation.map_or(0, OsReputationVerdict::points);

        let raw = i16::from(signature_points)
            + i16::from(source_points)
            + i16::from(installer_points)
            + i16::from(os_reputation_points);
        let clamped = raw.clamp(0, 10);
        // `clamped` is guaranteed to lie in `0..=10`, so `u8::try_from` always succeeds.
        let score = u8::try_from(clamped).unwrap_or(0);
        let band = LocalReputationBand::from_score(score);

        Self {
            score,
            band,
            signature_points,
            source_points,
            installer_points,
            os_reputation_points,
        }
    }

    /// Formats a concise breakdown suitable for decision traces and approver queues.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "score={}/10 band={} (sig={} src={} inst={} os_rep={})",
            self.score,
            self.band,
            self.signature_points,
            self.source_points,
            self.installer_points,
            self.os_reputation_points
        )
    }
}
