//! OS code integrity and rule-collection event-log records (#58, #73).
//!
//! The pure, portable steps that read untrusted event-log data. The agent
//! runs them on records its subscription renders (#58); the server runs
//! them on records read from an imported `.evtx` file (#73). Both see the
//! same [`decode::Record`](crate::mapping::Record)s and map them through
//! the same files in [`crate::mapping`], so an imported event means what
//! the agent's would.
//!
//! - [`decode`] turns rendered event XML into a mapping `Record`.
//! - [`correlate`] groups each decision with its per-signature records,
//!   behind a token-bucket rate limit.
//! - [`evtx`] reads an exported event-log file: its chunks and records,
//!   each record's binary XML rendered as the XML [`decode`] reads.
//!
//! Nothing here has `unsafe` code or calls the OS, and every step is
//! fuzzed (`eventlog_records` in the agent's fuzz project, `evtx_file`
//! here).

#![forbid(unsafe_code)]

pub mod correlate;
pub mod decode;
pub mod evtx;
pub mod os_ids;
pub mod script_block;

/// The channels the agent reads (and an import accepts), by the suffix of
/// their resolved name (#58, #207). The OS vendor prefix is resolved at run
/// time by enumerating the channels, so it is not written here.
pub const CHANNEL_SUFFIXES: &[ChannelSpec] = &[
    ChannelSpec {
        suffix: "-Windows-CodeIntegrity/Operational",
        source: Source::CodeIntegrity,
        optional: false,
    },
    ChannelSpec {
        suffix: "-Windows-CodeIntegrity/Verbose",
        source: Source::CodeIntegrity,
        optional: true,
    },
    ChannelSpec {
        suffix: "/EXE and DLL",
        source: Source::RuleCollection,
        optional: false,
    },
    ChannelSpec {
        suffix: "/MSI and Script",
        source: Source::RuleCollection,
        // Absent on Server Core.
        optional: true,
    },
    ChannelSpec {
        suffix: "/Packaged app-Deployment",
        source: Source::RuleCollection,
        optional: true,
    },
    ChannelSpec {
        suffix: "/Packaged app-Execution",
        source: Source::RuleCollection,
        optional: true,
    },
    ChannelSpec {
        suffix: "-Windows-PowerShell/Operational",
        source: Source::PowerShell,
        optional: true,
    },
    ChannelSpec {
        suffix: "PowerShell/Operational",
        source: Source::PowerShell,
        optional: true,
    },
    ChannelSpec {
        suffix: "PowerShellCore/Analytic",
        source: Source::PowerShell,
        optional: true,
    },
    ChannelSpec {
        suffix: "Security",
        source: Source::Security,
        optional: false,
    },
    ChannelSpec {
        suffix: "System",
        source: Source::System,
        optional: false,
    },
];

/// Which mapping a channel's records go through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The OS code integrity log.
    CodeIntegrity,
    /// The legacy rule-collection logs.
    RuleCollection,
    /// The PowerShell logs.
    PowerShell,
    /// The OS Security log (4688, 4689, 4624/4625/4648/4672, account/group management, 4719, 1102; #207).
    Security,
    /// The OS System log (104 log cleared, 7045 service installed, 7040 start type changed; #207).
    System,
}

/// One channel the agent reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelSpec {
    /// The end of the channel's full name (or exact name for `"Security"` / `"System"`).
    pub suffix: &'static str,
    /// Its records' source.
    pub source: Source,
    /// Whether the agent starts without it (absent, or off by policy).
    pub optional: bool,
}

/// The channel spec whose suffix `channel` ends with, ASCII
/// case-insensitively. For `"Security"` and `"System"`, matches the exact
/// channel name so unrelated channels ending in those words are not misclassified.
#[must_use]
pub fn spec_for(channel: &str) -> Option<&'static ChannelSpec> {
    let lower = channel.to_ascii_lowercase();
    CHANNEL_SUFFIXES.iter().find(|s| {
        let suf = s.suffix.to_ascii_lowercase();
        if matches!(s.source, Source::Security | Source::System) {
            lower == suf
        } else {
            lower.ends_with(&suf)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_resolve_by_suffix() {
        assert_eq!(
            spec_for("X-Windows-CodeIntegrity/Operational").map(|s| s.source),
            Some(Source::CodeIntegrity)
        );
        assert!(
            spec_for("X-Windows-RuleCollections/MSI AND SCRIPT")
                .unwrap()
                .optional
        );
        assert!(
            !spec_for("X-Windows-RuleCollections/EXE and DLL")
                .unwrap()
                .optional
        );
        assert_eq!(
            spec_for("PowerShellCore/Analytic").map(|s| s.source),
            Some(Source::PowerShell)
        );
        assert_eq!(
            spec_for("X-Windows-PowerShell/Operational").map(|s| s.source),
            Some(Source::PowerShell)
        );
        assert_eq!(
            spec_for("Security").map(|s| s.source),
            Some(Source::Security)
        );
        assert_eq!(spec_for("CustomSecurity"), None);
        assert_eq!(spec_for("Application"), None);
    }
}
