//! EVTX import (#73): an exported OS code integrity or rule-collection log.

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

const COMPUTER: &str = "Palisade.Computer";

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

fn source_of(channel: Option<&str>, provider: &str, event_id: u32) -> Option<Source> {
    if let Some(s) = channel.and_then(spec_for) {
        return Some(s.source);
    }
    if provider.to_ascii_lowercase().ends_with("-codeintegrity") {
        Some(Source::CodeIntegrity)
    } else if (8000..8100).contains(&event_id) {
        Some(Source::RuleCollection)
    } else {
        None
    }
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
        let discarded = correlator.take_discarded_signatures();
        if !discarded.is_empty() {
            for sig in discarded {
                self.out.reject(
                    &self.limits,
                    sig.record_id.unwrap_or(0),
                    "signature companion count disagreed with decision",
                );
            }
        } else if after.invalid_signatures > before.invalid_signatures {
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
            Err(e) => return self.out.reject(&self.limits, at, e.to_string()),
        };
        match item(&mapped.event, device) {
            Some(it) if it.key().is_none() => {
                self.out
                    .reject(&self.limits, at, "the event names no SHA-256 of the file")
            }
            Some(it) => {
                self.out.keep(&self.limits, it);
            }
            None => self.out.skipped = self.out.skipped.saturating_add(1),
        }
    }
}

/// Imports an exported event-log file.
pub fn import(data: &[u8], mappings: &MappingSet, limits: Limits) -> Result<Outcome, ImportError> {
    check_size(data, &limits)?;
    let mut records = reader::open(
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
        let now = u64::try_from(d.record.time_created.unix_micros()).unwrap_or(0);
        let mut record = d.record;
        if let Some(c) = d.computer {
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
    fn companions_audit_pair_and_late_signature() {
        let [dec, sig] = fixture::audit_pair(1, 1_764_000_000, [0xab; 32], "file.exe");
        let (mut replay, mut oversized) = (sig.clone(), sig.clone());
        replay.record_id = 3;
        oversized.record_id = 4;
        oversized
            .data
            .iter_mut()
            .find(|(k, _)| k == "TotalSignatureCount")
            .unwrap()
            .1 = Value::U32(65);
        let out = import_all(&fixture::file(&[sig, replay, oversized, dec]));
        assert_eq!(
            (
                out.items.len(),
                out.skipped,
                out.rejected_total,
                out.rejected[0].at
            ),
            (1, 1, 1, 4)
        );
        assert!(out.rejected[0].reason.contains("exceeds the limit"));

        let pair = fixture::audit_pair(7, 1_764_000_000, [0xab; 32], "C:\\Tools\\tool.exe");
        let out = import_all(&fixture::file(&pair));
        assert!(out.rejected.is_empty() && out.items.len() == 1);
        let it = &out.items[0];
        assert_eq!(
            (it.source, it.action, it.identity_partial),
            (DiscoverySource::Evtx, Action::Audited, true)
        );
        assert_eq!(
            (it.device_name.as_deref(), it.path.as_deref()),
            (Some("host-1.example.test"), Some("C:\\Tools\\tool.exe"))
        );
        assert_eq!(
            (
                it.sha256.unwrap().to_string(),
                it.authenticode_sha256.unwrap().to_string(),
                it.sha1.unwrap().to_string()
            ),
            ("ab".repeat(32), "22".repeat(32), "33".repeat(20))
        );
        assert_eq!(
            (it.signer.publisher.as_deref(), it.signer.issuer.as_deref()),
            (Some("Example Publisher"), Some("Example Issuing CA"))
        );
        assert_eq!(
            (
                it.signer.publisher_tbs.as_deref(),
                it.signer.issuer_tbs.as_deref()
            ),
            (Some(&*"44".repeat(32)), Some(&*"55".repeat(32)))
        );
        assert_eq!(
            (
                it.policy_name.as_deref(),
                it.user.as_deref(),
                it.product_name.as_deref()
            ),
            (
                Some("Audit base"),
                Some("S-1-5-21-1-2-3-1001"),
                Some("Example Tool")
            )
        );

        let mut late = fixture::audit_pair(7, 1_764_000_000, [0xab; 32], "C:\\t\\a.exe");
        late[1].filetime = fixture::filetime(1_764_000_010);
        let out = import_all(&fixture::file(&late));
        assert!(out.items.len() == 1 && out.items[0].signer.is_empty());

        // Companion-first mismatch: companions 10 & 11 announce count=2, decision 30
        // announces count=3 and later completes with valid companions 31, 32, 33.
        // Only the discarded companions (10, 11) must appear in `rejected`, and
        // decision 30 must be imported cleanly.
        let [mut dec30, base_sig] =
            fixture::audit_pair(30, 1_764_000_000, [0xcd; 32], "C:\\Tools\\app.exe");
        let set_u32 = |rec: &mut fixture::Record, key: &str, val: u32| {
            rec.data.iter_mut().find(|(k, _)| k == key).unwrap().1 = Value::U32(val);
        };
        set_u32(&mut dec30, "TotalSignatureCount", 3);
        let make_sig = |id: u64, idx: u32, total: u32| {
            let mut s = base_sig.clone();
            s.record_id = id;
            set_u32(&mut s, "Signature", idx);
            set_u32(&mut s, "TotalSignatureCount", total);
            s
        };
        let records = [
            make_sig(10, 0, 2),
            make_sig(11, 1, 2),
            dec30,
            make_sig(31, 0, 3),
            make_sig(32, 1, 3),
            make_sig(33, 2, 3),
        ];
        let out = import_all(&fixture::file(&records));
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.rejected_total, 2);
        let rejected_ids: Vec<u64> = out.rejected.iter().map(|r| r.at).collect();
        assert_eq!(rejected_ids, vec![10, 11]);
    }

    #[test]
    fn skipping_rejection_limits_and_source_resolution() {
        let mut pair = fixture::audit_pair(7, 1_764_000_000, [0xab; 32], "C:\\t\\a.exe");
        let mut other = pair[0].clone();
        other.event_id = 3099;
        other.record_id = 20;
        other.data = vec![("PolicyNameBuffer".into(), Value::Str("Base".into()))];
        pair[0]
            .data
            .retain(|(k, _)| !k.contains("SHA256") && k != "TotalSignatureCount");
        let out = import_all(&fixture::file(&[pair[0].clone(), other]));
        assert_eq!(
            (out.items.len(), out.skipped, out.rejected_total),
            (0, 1, 1)
        );
        assert!(out.rejected[0].reason.contains("SHA-256"));

        let map = MappingSet::builtin().unwrap();
        assert!(matches!(
            import(b"not a log", &map, Limits::DEFAULT),
            Err(ImportError::Format(_))
        ));
        let big = fixture::file(&fixture::audit_pair(1, 1, [1; 32], "a"));
        assert_eq!(
            import(
                &big,
                &map,
                Limits {
                    max_bytes: 10,
                    ..Limits::DEFAULT
                }
            ),
            Err(ImportError::TooLarge(big.len()))
        );

        let records: Vec<_> = (0..3_u64)
            .flat_map(|i| {
                fixture::audit_pair(
                    i * 2 + 1,
                    1_764_000_000 + i,
                    [u8::try_from(i).unwrap() + 1; 32],
                    "C:\\t\\a.exe",
                )
            })
            .collect();
        let cap = import(
            &fixture::file(&records),
            &map,
            Limits {
                max_items: 2,
                ..Limits::DEFAULT
            },
        )
        .unwrap();
        assert!(cap.items.len() == 2 && cap.truncated);

        for (ch, prov, id, exp) in [
            (
                Some("X-Windows-CodeIntegrity/Operational"),
                "",
                1,
                Some(Source::CodeIntegrity),
            ),
            (
                None,
                "X-Windows-CodeIntegrity",
                3076,
                Some(Source::CodeIntegrity),
            ),
            (None, "x", 8004, Some(Source::RuleCollection)),
            (Some("Security"), "x", 4688, Some(Source::Security)),
            (Some("Application"), "x", 1000, None),
        ] {
            assert_eq!(source_of(ch, prov, id), exp);
        }
    }
}
