//! OS code integrity and rule-collection event-log ingestion (#58).
//!
//! The event log is the source of truth for what OS-native enforcement
//! allowed, audited and blocked, and for which OS-native policies are
//! active. Everything that reads the untrusted record text is portable,
//! has no `unsafe` code, and is tested (and fuzzed) on every OS:
//!
//! - [`decode`] turns rendered event XML into a mapping `Record`.
//! - [`correlate`] groups each decision with its per-signature records,
//!   behind a token-bucket rate limit.
//! - [`ingest`] runs the chain: decode, rate limit, correlate, map through
//!   `palisade_proto::mapping`, add the process from the #59 process tree,
//!   keep the policy inventory, and emit into a sink.
//! - [`inventory`] is the per-device table of active OS-native policies
//!   from policy activation events (3099).
//!
//! [`decode`], [`correlate`] and [`os_ids`] live in
//! `palisade_proto::eventlog` and are re-exported here: the server's EVTX
//! import (#73) runs the same decoders on the same records, so they sit
//! below both binaries (ADR 0003).
//!
//! The Windows subscription (`EvtSubscribe` with persisted bookmarks)
//! commits rendered records and channel bookmarks together before projection.

#![forbid(unsafe_code)]

pub use palisade_proto::eventlog::{
    CHANNEL_SUFFIXES, ChannelSpec, Source, correlate, decode, os_ids, script_block, spec_for,
};
pub mod audit_check;
pub mod channel_mgmt;
pub mod enrich;
pub mod ingest;
pub mod inventory;

#[cfg(any(windows, test))]
pub(crate) mod journal;
#[cfg(windows)]
pub(crate) mod windows;

/// Resolve the installed capture channels for `config`. Duplicate matches are a
/// configuration fault: selecting an arbitrary provider would misattribute it.
///
/// When `config.ci_verbose` is enabled, the optional Code Integrity Verbose
/// channel is also included.
#[cfg(any(windows, test))]
fn capture_channels_for<'a>(
    names: &'a [String],
    config: &crate::config::EventLogConfig,
) -> (Vec<&'a str>, Vec<String>) {
    let mut found = Vec::new();
    let mut issues = Vec::new();
    for spec in CHANNEL_SUFFIXES.iter().filter(|s| {
        // Windows `EvtSubscribe` explicitly rejects Analytic/Debug channels
        // (such as `PowerShellCore/Analytic`), so only Operational/Admin/Classic
        // channels are subscribed here; Analytic channels require an ETW or
        // file-query path and are intentionally excluded from `EvtSubscribe`.
        s.source == Source::RuleCollection
            || (config.powershell_operational
                && s.source == Source::PowerShell
                && s.suffix.ends_with("/Operational"))
            || (config.security_log && s.source == Source::Security)
            || (config.system_log && s.source == Source::System)
            || (s.source == Source::CodeIntegrity && (!s.optional || config.ci_verbose))
    }) {
        let mut matches = names.iter().filter(|n| spec_for(n) == Some(spec));
        match (matches.next(), matches.next()) {
            (Some(name), None) => found.push(name.as_str()),
            (Some(_), Some(_)) => issues.push(format!("ambiguous native channel {}", spec.suffix)),
            (None, _) if !spec.optional => {
                issues.push(format!("missing native channel {}", spec.suffix))
            }
            _ => {}
        }
    }
    (found, issues)
}

/// Resolve the installed default capture channels. Duplicate matches are a
/// configuration fault: selecting an arbitrary provider would misattribute it.
#[cfg(test)]
fn capture_channels(names: &[String]) -> (Vec<&str>, Vec<String>) {
    capture_channels_for(names, &crate::config::EventLogConfig::default())
}

#[cfg(test)]
mod tests {
    #[test]
    fn powershell_operational_capture_requires_opt_in() {
        let installed = [
            "X-Windows-PowerShell/Operational".to_string(),
            "PowerShellCore/Operational".to_string(),
            "PowerShellCore/Analytic".to_string(),
            "Security".to_string(),
            "System".to_string(),
        ];
        assert!(super::capture_channels(&installed).0.is_empty());
        let config =
            crate::config::AgentConfig::from_toml("[eventlog]\npowershell_operational=true")
                .unwrap();
        let (active, _) = super::capture_channels_for(&installed, &config.eventlog);
        assert_eq!(active, [&installed[0], &installed[1]]);

        let opt_in = crate::config::AgentConfig::from_toml(
            "[eventlog]\npowershell_analytic=true\nsecurity_log=true\nsystem_log=true\nkeep_os_duplicates=true",
        )
        .unwrap();
        assert!(opt_in.eventlog.keep_os_duplicates);
        assert!(opt_in.eventlog.powershell_analytic);
        let (all_opt_in, _) = super::capture_channels_for(&installed, &opt_in.eventlog);
        // `PowerShellCore/Analytic` is excluded from `EvtSubscribe` selection
        // because Windows `EvtSubscribe` rejects Analytic channels; Security
        // and System remain subscribed via the standard Event Log path.
        assert_eq!(all_opt_in, [&installed[3], &installed[4]]);
    }

    #[test]
    fn startup_accepts_installed_server_channels_and_reports_missing_required_ones() {
        let names = vec![
            "X-Windows-CodeIntegrity/Operational".into(),
            "X-Windows-Rules/EXE and DLL".into(),
            "System".into(),
        ];
        let (active, issues) = super::capture_channels(&names);
        assert_eq!(active, [&names[0], &names[1]]);
        assert!(issues.is_empty());
        let (_, issues) = super::capture_channels(&names[1..]);
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("CodeIntegrity/Operational"));
        let config = crate::config::AgentConfig::from_toml("[eventlog]\nbackfill_days=0").unwrap();
        assert_eq!(config.eventlog.backfill_days, 0);
        assert_eq!(
            crate::config::AgentConfig::default().eventlog.backfill_days,
            7
        );
        // Enabling ci_verbose selects the optional Code Integrity Verbose channel.
        let with_verbose = vec![
            "X-Windows-CodeIntegrity/Operational".into(),
            "X-Windows-CodeIntegrity/Verbose".into(),
            "X-Windows-Rules/EXE and DLL".into(),
        ];
        let (default_active, _) = super::capture_channels(&with_verbose);
        assert_eq!(default_active, [&with_verbose[0], &with_verbose[2]]);
        let verbose_cfg = crate::config::EventLogConfig {
            ci_verbose: true,
            ..Default::default()
        };
        let (verbose_active, verbose_issues) =
            super::capture_channels_for(&with_verbose, &verbose_cfg);
        assert_eq!(
            verbose_active,
            [&with_verbose[0], &with_verbose[1], &with_verbose[2]]
        );
        assert!(verbose_issues.is_empty());
    }
}

#[cfg(any(windows, test))]
pub(crate) mod reconcile;
