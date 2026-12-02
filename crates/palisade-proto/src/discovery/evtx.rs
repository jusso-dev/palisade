//! EVTX import (#73): an exported OS code integrity or rule-collection log.
//!
//! The file is read by [`crate::eventlog::evtx`]; each record is decoded
//! by the same [`decode`](crate::eventlog::decode) the agent uses, the
//! decisions are paired with their signature records by activity ID
//! ([`Correlator`]: 3076/3077 with 3089, 8028/8029 with 8038), and every
//! group is mapped through the shipped mapping files, as the agent maps
//! live records (#58). A mapped file decision (execution, library, driver,
//! script, installer) becomes a [`DiscoveryItem`]; other events (policy
//! activations and the like) are counted as skipped.
//!
//! An exported log has no wall-clock gaps to wait on, so the correlator
//! is driven by each record's own time, with the agent's two-second
//! window: a decision whose signature records are further apart than that
//! in the file is still imported, without them. The rate limiter is not
//! used: the file size is the bound.

use super::{
    Action, DiscoveryItem, DiscoverySource, ImportError, Limits, Outcome, ReportedSigner,
    check_size,
};
use crate::eventlog::correlate::{CODE_INTEGRITY, Correlator, DEFAULT_WAIT, Group, SCRIPT_HOSTS};
use crate::eventlog::evtx::{self as reader, RecordError};
use crate::eventlog::{Source, spec_for};
use crate::events::{
    Event, EventType, Host, HostId, Labels, Outcome as EventOutcome, SourceKind, TenantId, Uuid7,
};
use crate::mapping::{Envelope, MapError, MappingSet, Record};

/// The field the record's computer name travels in.
const COMPUTER: &str = "Palisade.Computer";

/// The placeholder envelope mapping needs. Its IDs never leave this
/// module: an item carries none of them.
fn envelope() -> Option<Envelope> {
    let mut b = [0_u8; 16];
    b[6] = 0x70;
    b[8] = 0x80;
    let id = Uuid7::from_bytes(b)?;
    Some(Envelope {
        event_id: id,
        tenant_id: TenantId(id),
        host: Host {
            id: HostId(id),
            name: None,
            fqdn: None,
            domain: None,
            os: None,
            os_build: None,
            arch: None,
            agent_version: None,
            ips: crate::events::BoundedVec::default(),
            groups: crate::events::BoundedVec::default(),
        },
        seq: 0,
        prev_hash: None,
        clock_synced: true,
        ts_agent_monotonic: None,
        clock_skew_ms: None,
        labels: Labels::default(),
    })
}

/// The pairing and source kind for a record's channel, or by provider
/// when the channel is not one the agent reads.
fn source_of(channel: Option<&str>, provider: &str, event_id: u32) -> Option<Source> {
    if let Some(s) = channel.and_then(spec_for) {
        return Some(s.source);
    }
    let p = provider.to_ascii_lowercase();
    if p.ends_with("-codeintegrity") {
        return Some(Source::CodeIntegrity);
    }
    // Rule-collection event IDs are 8000 to 8099.
    if (8000..8100).contains(&event_id) {
        return Some(Source::RuleCollection);
    }
    None
}

const fn kind_of(s: Source) -> SourceKind {
    match s {
        Source::CodeIntegrity => SourceKind::OsCodeIntegrity,
        Source::RuleCollection => SourceKind::OsLegacyRuleCollection,
        Source::PowerShell => SourceKind::OsPowershell,
        Source::Security => SourceKind::OsSecurity,
        Source::System => SourceKind::OsSystem,
    }
}

/// The item a mapped event records, if it is a file decision.
fn item(e: &Event, device_name: Option<&str>) -> Option<DiscoveryItem> {
    if !matches!(
        e.event_type,
        EventType::ExecDecision
            | EventType::LibraryDecision
            | EventType::DriverDecision
            | EventType::ScriptDecision
            | EventType::InstallerDecision
    ) {
        return None;
    }
    let action = match e.outcome {
        EventOutcome::Allowed => Action::Allowed,
        EventOutcome::Audited => Action::Audited,
        EventOutcome::Blocked => Action::Blocked,
        _ => return None,
    };
    let f = e.file.as_ref()?;
    let mut it = DiscoveryItem::new(DiscoverySource::Evtx, action);
    it.time = Some(e.ts);
    it.device_name = device_name.map(str::to_owned);
    it.path = f.path.as_ref().map(|p| p.as_str().to_owned());
    it.sha256 = f.hashes.sha256;
    it.authenticode_sha256 = f.hashes.authenticode_sha256;
    it.sha1 = f.hashes.sha1;
    it.authenticode_sha1 = f.hashes.authenticode_sha1;
    if let Some(s) = f.signers.as_slice().first() {
        it.signer = ReportedSigner {
            publisher: s.publisher.as_ref().map(|n| n.as_str().to_owned()),
            issuer: s.issuer.as_ref().map(|n| n.as_str().to_owned()),
            publisher_tbs: s.tbs_hash.as_ref().map(ToString::to_string),
            issuer_tbs: s.issuer_tbs_hash.as_ref().map(ToString::to_string),
        };
    }
    if let Some(n) = e.native.as_ref() {
        it.policy_id = n
            .policy_id
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .or_else(|| n.policy_guid.map(|g| g.to_string()));
        it.policy_name = n.policy_name.as_ref().map(|p| p.as_str().to_owned());
    }
    it.user = e
        .user
        .as_ref()
        .and_then(|u| u.sid.as_ref())
        .map(|s| s.as_str().to_owned());
    it.process_path = e
        .process
        .as_ref()
        .and_then(|p| p.image_path.as_ref())
        .map(|p| p.as_str().to_owned());
    let v = &f.version_info;
    it.product_name = v.product_name.as_ref().map(|n| n.as_str().to_owned());
    it.file_version = v.file_version.as_ref().map(|n| n.as_str().to_owned());
    it.original_file_name = v.original_filename.as_ref().map(|n| n.as_str().to_owned());
    Some(it)
}

struct State<'a> {
    mappings: &'a MappingSet,
    envelope: Envelope,
    limits: Limits,
    out: Outcome,
}

impl State<'_> {
    fn correlate(
        &mut self,
        correlator: &mut Correlator,
        record: Record,
        record_id: u64,
        now: u64,
    ) -> Vec<Group> {
        let before = correlator.stats();
        let groups = correlator.push(record, now);
        let after = correlator.stats();
        // A malformed companion is a rejected input even when its decision can be kept.
        if after.invalid_signatures > before.invalid_signatures {
            self.out.reject(
                &self.limits,
                record_id,
                "invalid signature companion count or index",
            );
        } else if after.excess_signatures > before.excess_signatures {
            self.out.reject(
                &self.limits,
                record_id,
                "signature companion count exceeds the limit",
            );
        }
        groups
    }

    fn emit(&mut self, kind: SourceKind, g: &Group, device: Option<&str>) {
        if self.out.truncated {
            return;
        }
        let at = g.record.record_id.unwrap_or(0);
        let mapped = match self
            .mappings
            .map(kind, &g.record, &g.signatures, &self.envelope)
        {
            Ok(m) => m,
            Err(MapError::Unmapped { .. }) => {
                self.out.skipped = self.out.skipped.saturating_add(1);
                return;
            }
            Err(e) => {
                self.out.reject(&self.limits, at, e.to_string());
                return;
            }
        };
        match item(&mapped.event, device) {
            Some(it) if it.key().is_none() => {
                self.out
                    .reject(&self.limits, at, "the event names no SHA-256 of the file");
            }
            Some(it) => {
                self.out.keep(&self.limits, it);
            }
            None => self.out.skipped = self.out.skipped.saturating_add(1),
        }
    }
}

/// Imports an exported event-log file.
///
/// # Errors
///
/// [`ImportError`] when the file is too large or not an event-log file.
pub fn import(data: &[u8], mappings: &MappingSet, limits: Limits) -> Result<Outcome, ImportError> {
    check_size(data, &limits)?;
    let records = reader::open(
        data,
        reader::Limits {
            max_file: limits.max_bytes,
            ..reader::Limits::DEFAULT
        },
    )
    .map_err(|e| ImportError::Format(e.to_string()))?;
    let envelope =
        envelope().ok_or_else(|| ImportError::Format("no placeholder envelope".into()))?;
    let mut s = State {
        mappings,
        envelope,
        limits,
        out: Outcome::default(),
    };
    let mut ci = Correlator::new(CODE_INTEGRITY, DEFAULT_WAIT);
    let mut scripts = Correlator::new(SCRIPT_HOSTS, DEFAULT_WAIT);
    let mut records = records;
    for r in records.by_ref() {
        if s.out.truncated {
            break;
        }
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                let at = match &e {
                    RecordError::Render(id, _) | RecordError::Decode(id, _) => *id,
                    RecordError::Chunk(i, _) | RecordError::Layout(i, _) => {
                        u64::try_from(*i).unwrap_or(u64::MAX)
                    }
                };
                s.out.reject(&limits, at, e.to_string());
                continue;
            }
        };
        let d = r.decoded;
        let Some(source) = source_of(d.record.channel.as_deref(), &d.provider, d.record.event_id)
        else {
            s.out.skipped = s.out.skipped.saturating_add(1);
            continue;
        };
        // Monotonic time for the correlator: the record's own time.
        let now = u64::try_from(d.record.time_created.unix_micros()).unwrap_or(0);
        let mut record = d.record;
        if let Some(c) = d.computer {
            // Groups are released after later records, so the computer
            // that wrote the decision travels with it, in a field no
            // mapping reads.
            record.fields.insert(COMPUTER.to_owned(), c);
        }
        let groups = match source {
            Source::CodeIntegrity => s.correlate(&mut ci, record, r.record_id, now),
            Source::RuleCollection => s.correlate(&mut scripts, record, r.record_id, now),
            Source::PowerShell | Source::Security | Source::System => vec![Group {
                record,
                signatures: Vec::new(),
                incomplete: false,
            }],
        };
        for g in groups {
            let device = g.record.fields.get(COMPUTER).cloned();
            s.emit(kind_of(source), &g, device.as_deref());
        }
    }
    for (kind, mut correlator) in [
        (SourceKind::OsCodeIntegrity, ci),
        (SourceKind::OsLegacyRuleCollection, scripts),
    ] {
        for g in correlator.flush() {
            let device = g.record.fields.get(COMPUTER).cloned();
            s.emit(kind, &g, device.as_deref());
        }
        let stats = correlator.stats();
        s.out.skipped = s
            .out
            .skipped
            .saturating_add(stats.orphan_signatures)
            .saturating_add(stats.duplicate_signatures);
    }
    s.out.truncated |= records.truncated();
    Ok(s.out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;
    use crate::eventlog::evtx::fixture::{self, Value};

    fn import_all(data: &[u8]) -> Outcome {
        import(data, &MappingSet::builtin().unwrap(), Limits::DEFAULT).unwrap()
    }

    #[test]
    fn replayed_and_oversized_companions_use_the_import_report() {
        let [decision, signature] = fixture::audit_pair(1, 1_764_000_000, [0xab; 32], "file.exe");
        let mut replay = signature.clone();
        replay.record_id = 3;
        let mut oversized = signature.clone();
        oversized.record_id = 4;
        let count = oversized
            .data
            .iter_mut()
            .find(|(k, _)| k == "TotalSignatureCount")
            .unwrap();
        count.1 = Value::U32(65);

        let out = import_all(&fixture::file(&[signature, replay, oversized, decision]));
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.skipped, 1);
        assert_eq!(out.rejected_total, 1);
        assert_eq!(out.rejected[0].at, 4);
        assert!(out.rejected[0].reason.contains("exceeds the limit"));
    }

    #[test]
    fn an_audit_event_and_its_signature_become_one_item() {
        let pair = fixture::audit_pair(7, 1_764_000_000, [0xab; 32], "C:\\Tools\\tool.exe");
        let out = import_all(&fixture::file(&pair));
        assert!(out.rejected.is_empty(), "{:?}", out.rejected);
        assert_eq!(out.items.len(), 1);
        let it = &out.items[0];
        assert_eq!(it.source, DiscoverySource::Evtx);
        assert_eq!(it.action, Action::Audited);
        assert_eq!(it.device_name.as_deref(), Some("host-1.example.test"));
        assert_eq!(it.path.as_deref(), Some("C:\\Tools\\tool.exe"));
        assert_eq!(it.sha256.unwrap().to_string(), "ab".repeat(32));
        assert_eq!(it.authenticode_sha256.unwrap().to_string(), "22".repeat(32));
        assert_eq!(it.sha1.unwrap().to_string(), "33".repeat(20));
        assert_eq!(it.signer.publisher.as_deref(), Some("Example Publisher"));
        assert_eq!(it.signer.issuer.as_deref(), Some("Example Issuing CA"));
        assert_eq!(it.signer.publisher_tbs.as_deref(), Some(&*"44".repeat(32)));
        assert_eq!(it.signer.issuer_tbs.as_deref(), Some(&*"55".repeat(32)));
        assert_eq!(it.policy_name.as_deref(), Some("Audit base"));
        assert_eq!(it.user.as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(it.product_name.as_deref(), Some("Example Tool"));
        assert!(it.identity_partial);
    }

    #[test]
    fn a_decision_without_its_signature_still_imports() {
        let mut pair = fixture::audit_pair(7, 1_764_000_000, [0xab; 32], "C:\\t\\a.exe");
        // The signature record is 10 s later: past the wait.
        pair[1].filetime = fixture::filetime(1_764_000_010);
        let out = import_all(&fixture::file(&pair));
        assert_eq!(out.items.len(), 1);
        assert!(out.items[0].signer.is_empty());
    }

    #[test]
    fn non_file_events_are_skipped_and_hashless_ones_rejected() {
        let mut pair = fixture::audit_pair(7, 1_764_000_000, [0xab; 32], "C:\\t\\a.exe");
        let mut other = pair[0].clone();
        other.event_id = 3099;
        other.record_id = 20;
        other.data = vec![("PolicyNameBuffer".into(), Value::Str("Base".into()))];
        pair[0]
            .data
            .retain(|(k, _)| !k.contains("SHA256") && k != "TotalSignatureCount");
        let out = import_all(&fixture::file(&[pair[0].clone(), other]));
        assert_eq!(out.items.len(), 0);
        assert_eq!(out.skipped, 1);
        assert_eq!(out.rejected_total, 1);
        assert!(out.rejected[0].reason.contains("SHA-256"));
    }

    #[test]
    fn a_non_evtx_upload_is_refused() {
        let e = import(
            b"not a log",
            &MappingSet::builtin().unwrap(),
            Limits::DEFAULT,
        );
        assert!(matches!(e, Err(ImportError::Format(_))));
        let big = fixture::file(&fixture::audit_pair(1, 1, [1; 32], "a"));
        let e = import(
            &big,
            &MappingSet::builtin().unwrap(),
            Limits {
                max_bytes: 10,
                ..Limits::DEFAULT
            },
        );
        assert_eq!(e, Err(ImportError::TooLarge(big.len())));
    }

    #[test]
    fn the_item_limit_truncates() {
        let mut records = Vec::new();
        for i in 0..3_u64 {
            records.extend(fixture::audit_pair(
                i * 2 + 1,
                1_764_000_000 + i,
                [u8::try_from(i).unwrap() + 1; 32],
                "C:\\t\\a.exe",
            ));
        }
        let out = import(
            &fixture::file(&records),
            &MappingSet::builtin().unwrap(),
            Limits {
                max_items: 2,
                ..Limits::DEFAULT
            },
        )
        .unwrap();
        assert_eq!(out.items.len(), 2);
        assert!(out.truncated);
    }

    #[test]
    fn sources_resolve_by_channel_then_provider() {
        assert_eq!(
            source_of(Some("X-Windows-CodeIntegrity/Operational"), "", 1),
            Some(Source::CodeIntegrity)
        );
        assert_eq!(
            source_of(None, "X-Windows-CodeIntegrity", 3076),
            Some(Source::CodeIntegrity)
        );
        assert_eq!(source_of(None, "x", 8004), Some(Source::RuleCollection));
        assert_eq!(
            source_of(Some("Security"), "x", 4688),
            Some(Source::Security)
        );
        assert_eq!(source_of(Some("Application"), "x", 1000), None);
    }
}
