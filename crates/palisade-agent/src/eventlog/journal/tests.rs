use super::*;
use crate::eventlog::os_ids::EVENT_NS;
use crate::pipeline::{
    chain,
    core::{Identity, PipelineSettings},
    intake,
    segment::Class,
    spool::{SegmentSpool, SpoolLimits},
    storage::{FileStorage, MemoryStorage},
};
use crate::policy_cache::MemoryProtector;

const CHANNEL: &str = "X-Windows-RuleCollections/EXE and DLL";
struct Files {
    root: std::path::PathBuf,
    key: Arc<dyn Protector>,
}
impl Files {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "palisade-eventlog-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        Self {
            root,
            key: Arc::new(MemoryProtector::new().unwrap()),
        }
    }
    fn journal(&self) -> Journal {
        Journal::open(&self.root.join("eventlog.db"), Arc::clone(&self.key)).unwrap()
    }
    fn pipeline(&self) -> Pipeline {
        let (spool, recovery) = SegmentSpool::open(
            FileStorage::open(self.root.join("segments")).unwrap(),
            SpoolLimits::default(),
        )
        .unwrap();
        Pipeline::new(
            Identity::unenrolled(),
            PipelineSettings::default(),
            Box::new(spool),
            &recovery,
            [1; 4],
        )
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

// The repository's rendered RuleAndFileData fixture shape. Repeated records
// exercise crash points with deterministic source IDs; this is a portable test.
fn xml(id: u32) -> String {
    format!(
        r#"<Event xmlns="{EVENT_NS}"><System><EventID>8004</EventID><EventRecordID>{id}</EventRecordID><Channel>{CHANNEL}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/></System><UserData><RuleAndFileData><PolicyName>EXE</PolicyName><FilePath>C:\sample.exe</FilePath></RuleAndFileData></UserData></Event>"#
    )
}
fn frame<'a>(xml: &'a str, mark: &'a str, owner: EventOwner) -> Observation<'a> {
    Observation {
        channel: CHANNEL,
        bookmark: mark,
        xml: Ok(xml),
        owner,
        received: palisade_proto::events::Timestamp::parse_utc("2026-11-24T03:15:22Z")
            .unwrap()
            .unix_micros()
            + 200,
        owner_since: 0,
    }
}
fn owner(n: u8) -> EventOwner {
    EventOwner {
        tenant: TenantId(crate::pipeline::fixed_uuid(n)),
        device: HostId(crate::pipeline::fixed_uuid(n + 1)),
    }
}
fn run(journal: &mut Journal, pipeline: &mut Pipeline) -> io::Result<()> {
    let mut ingest = Ingest::new().unwrap();
    let (mut envelopes, _) = intake::channel(1, 1);
    journal.pump(pipeline, &mut ingest, &mut envelopes, i64::MAX, 250, || {
        false
    })
}
fn rows(j: &Journal, table: &str) -> i64 {
    j.db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn bookmark_and_loss_commit_with_the_record_or_roll_back_together() {
    let files = Files::new();
    let mut j = files.journal();
    j.capture(&frame(&xml(41), "m41", owner(1))).unwrap();
    j.db.execute_batch("CREATE TRIGGER fail_mark BEFORE UPDATE ON marks BEGIN SELECT RAISE(ABORT,'injected bookmark fault'); END;").unwrap();
    assert!(j.capture(&frame(&xml(45), "m45", owner(1))).is_err());
    assert_eq!(j.bookmark(CHANNEL).unwrap().as_deref(), Some("m41"));
    assert_eq!(rows(&j, "raw"), 1);
    assert!(j.losses().unwrap().is_empty());
    j.db.execute_batch("DROP TRIGGER fail_mark").unwrap();
    drop(j);
    let mut j = files.journal();
    j.capture(&frame(&xml(45), "m45", owner(1))).unwrap();
    j.stale(CHANNEL).unwrap();
    j.loss("native subscription interruptions", 1).unwrap();
    assert_eq!(j.bookmark(CHANNEL).unwrap(), None);
    j.capture(&frame(&xml(41), "m41", owner(1))).unwrap();
    j.capture(&frame(&xml(45), "m45", owner(1))).unwrap();
    j.capture(&frame(&xml(46), "m46", owner(1))).unwrap();
    let mut unrendered = frame("", "m47", owner(1));
    unrendered.xml = Err("native XML render failures");
    j.capture(&unrendered).unwrap();
    drop(j);
    let j = files.journal();
    assert_eq!(j.bookmark(CHANNEL).unwrap().as_deref(), Some("m47"));
    assert_eq!(rows(&j, "raw"), 3);
    assert_eq!(
        j.losses().unwrap(),
        [
            ("native XML render failures".into(), 1),
            ("native subscription interruptions".into(), 1),
            ("stale channel bookmarks".into(), 1),
            ("unobserved channel record IDs".into(), 3)
        ]
    );
}

#[test]
fn restart_after_segment_sync_replays_one_copy_of_each_original_owner_and_chain() {
    let files = Files::new();
    let mut j = files.journal();
    let mut pipe = files.pipeline();
    for id in 1..=100 {
        let xml = xml(id);
        // Historical records supplied after the credential changes retain the
        // unenrolled pair. Never backdate them to the new tenant.
        let binding = if id < 50 { owner(1) } else { owner(3) };
        let mark = format!("m{id}");
        let mut observation = frame(&xml, &mark, binding);
        if (50..75).contains(&id) {
            observation.owner_since = observation.received;
        }
        j.capture(&observation).unwrap();
    }
    // Stop between projection and append. Cursor, remaining raw records and
    // the already projected outbox row must all survive reopening.
    let steps = std::cell::Cell::new(0);
    let (mut envelopes, _) = intake::channel(1, 1);
    j.pump(
        &mut pipe,
        &mut Ingest::new().unwrap(),
        &mut envelopes,
        i64::MAX,
        250,
        || steps.replace(steps.get() + 1) >= 1,
    )
    .unwrap();
    assert_eq!((rows(&j, "raw"), rows(&j, "outbox")), (99, 1));
    drop(j);
    let mut j = files.journal();
    assert_eq!(j.bookmark(CHANNEL).unwrap().as_deref(), Some("m100"));
    j.db.execute_batch("CREATE TRIGGER fail_consume BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT,'injected crash after segment sync'); END;").unwrap();
    assert!(run(&mut j, &mut pipe).is_err());
    let first = pipe
        .spool_mut()
        .pending(Class::Blocked, None, 1, usize::MAX)
        .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(rows(&j, "outbox"), 1);
    j.db.execute_batch("DROP TRIGGER fail_consume").unwrap();
    drop(j);
    drop(pipe);
    let mut j = files.journal();
    let mut pipe = files.pipeline();
    for _ in 0..6 {
        run(&mut j, &mut pipe).unwrap();
    }
    assert_eq!((rows(&j, "raw"), rows(&j, "outbox")), (0, 0));
    let all = pipe
        .spool_mut()
        .pending(Class::Blocked, None, 200, usize::MAX)
        .unwrap();
    assert_eq!(all.len(), 100);
    assert_eq!(all[0], first[0]);
    let events = all
        .iter()
        .map(|r| Event::from_json(std::str::from_utf8(&r.payload).unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert!(chain::verify(None, &events));
    assert!(events[..49].iter().all(|e| EventOwner::of(e) == owner(1)));
    assert!(
        events[49..74]
            .iter()
            .all(|e| EventOwner::of(e) == EventOwner::UNENROLLED)
    );
    assert!(events[74..].iter().all(|e| EventOwner::of(e) == owner(3)));
    assert_eq!(j.bookmark(CHANNEL).unwrap().as_deref(), Some("m100"));
}

/// The pipeline adds events of its own, such as the chain reset at enrolment,
/// so one can follow a record the journal could not yet forget.
#[test]
fn an_event_after_a_stored_record_does_not_block_the_journal() {
    let files = Files::new();
    let mut j = files.journal();
    let mut pipe = files.pipeline();
    let stored = |pipe: &mut Pipeline| {
        let mut events = Class::ALL
            .iter()
            .flat_map(|c| pipe.spool_mut().pending(*c, None, 200, usize::MAX).unwrap())
            .map(|r| Event::from_json(std::str::from_utf8(&r.payload).unwrap()).unwrap())
            .collect::<Vec<_>>();
        events.sort_by_key(|e| e.seq);
        assert!(chain::verify(None, &events));
        events
            .iter()
            .filter_map(|e| e.source.as_ref()?.record_id)
            .collect::<Vec<_>>()
    };
    let other = || {
        crate::pipeline::testing::event(
            palisade_proto::events::EventType::AgentStarted,
            palisade_proto::events::Outcome::Info,
            1,
        )
    };

    // Stored, but the journal could not remove its row.
    j.capture(&frame(&xml(1), "m1", owner(1))).unwrap();
    j.db.execute_batch("CREATE TRIGGER busy BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT,'injected busy journal'); END;").unwrap();
    assert!(run(&mut j, &mut pipe).is_err());
    j.db.execute_batch("DROP TRIGGER busy").unwrap();
    pipe.submit_captured(other(), 300);
    run(&mut j, &mut pipe).unwrap();
    assert_eq!(rows(&j, "outbox"), 0);
    assert_eq!(stored(&mut pipe), [1]);

    // Prepared for a spool that was lost: its number belongs to another event.
    j.capture(&frame(&xml(2), "m2", owner(1))).unwrap();
    j.db.execute_batch("CREATE TRIGGER busy BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT,'injected busy journal'); END;").unwrap();
    let (spool, recovery) =
        SegmentSpool::open(MemoryStorage::default(), SpoolLimits::default()).unwrap();
    let mut lost = Pipeline::new(
        Identity::unenrolled(),
        PipelineSettings::default(),
        Box::new(spool),
        &recovery,
        [1; 4],
    );
    assert!(run(&mut j, &mut lost).is_err());
    j.db.execute_batch("DROP TRIGGER busy").unwrap();
    pipe.submit_captured(other(), 400);
    run(&mut j, &mut pipe).unwrap();
    assert_eq!(rows(&j, "outbox"), 0);
    assert_eq!(stored(&mut pipe), [1, 2]);
}

#[test]
fn a_decision_survives_restart_until_its_zero_signature_companion_arrives() {
    const CI: &str = "X-Windows-CodeIntegrity/Operational";
    let make = |event, id, data: &str| {
        format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>{event}</EventID><EventRecordID>{id}</EventRecordID><Channel>{CI}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/><Correlation ActivityID="{{a244370e-44c9-4c06-b551-f6016e563076}}"/></System><EventData>{data}</EventData></Event>"#
        )
    };
    let sha = "1".repeat(64);
    // As the OS writes a decision: the signing level the file missed comes
    // first, with the same signature record. It is not a second decision.
    let level = make(
        3033,
        1,
        r#"<Data Name="FileNameBuffer">C:\sample.exe</Data>"#,
    );
    let unsigned = r#"<Data Name="TotalSignatureCount">0</Data><Data Name="Signature">0</Data>"#;
    let level_signature = make(3089, 2, unsigned);
    let decision = make(
        3076,
        3,
        &format!(
            r#"<Data Name="File Name">C:\sample.exe</Data><Data Name="SI Signing Scenario">1</Data><Data Name="SHA256 Flat Hash">{sha}</Data>"#
        ),
    );
    let signature = make(3089, 4, unsigned);
    let files = Files::new();
    let mut journal = files.journal();
    let mut first = frame(&level, "level", owner(1));
    first.channel = CI;
    for (xml, mark) in [
        (&level, "level"),
        (&level_signature, "level signature"),
        (&decision, "first"),
    ] {
        (first.xml, first.bookmark) = (Ok(xml.as_str()), mark);
        journal.capture(&first).unwrap();
        assert!(journal.next_group(first.received + 1).unwrap().is_none());
    }
    drop(journal);
    let mut journal = files.journal();
    let mut next = frame(&signature, "next", owner(1));
    next.channel = CI;
    next.received = first.received + 10;
    journal.capture(&next).unwrap();
    let mut pipe = files.pipeline();
    let (mut envelopes, _) = intake::channel(1, 1);
    journal
        .pump(
            &mut pipe,
            &mut Ingest::new().unwrap(),
            &mut envelopes,
            next.received,
            12,
            || false,
        )
        .unwrap();
    let audit = pipe
        .spool_mut()
        .pending(Class::Audit, None, 2, usize::MAX)
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(pipe.spool_mut().head().map(|h| h.0), Some(0), "one event");
    let event = Event::from_json(std::str::from_utf8(&audit[0].payload).unwrap()).unwrap();
    assert_eq!(event.file.unwrap().hashes.sha256.unwrap().to_string(), sha);
    assert!(
        !journal
            .losses()
            .unwrap()
            .iter()
            .any(|(s, _)| s == "incomplete native groups")
    );
    assert_eq!((rows(&journal, "raw"), rows(&journal, "outbox")), (0, 0));
}

#[test]
fn powershell_parts_survive_restart_and_project_one_complete_block() {
    const PS: &str = "PowerShellCore/Operational";
    let part = |record_id, number, text| {
        format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>4104</EventID><EventRecordID>{record_id}</EventRecordID><Channel>{PS}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/></System><EventData><Data Name="ScriptBlockId">11111111-2222-3333-4444-555555555555</Data><Data Name="MessageNumber">{number}</Data><Data Name="MessageTotal">2</Data><Data Name="ScriptBlockText">{text}</Data><Data Name="Path">C:\audit.ps1</Data></EventData></Event>"#
        )
    };
    let files = Files::new();
    let mut journal = files.journal();
    let second = part(1, 2, "'done'");
    let mut first = frame(&second, "mark1", owner(1));
    first.channel = PS;
    journal.capture(&first).unwrap();
    let now = first.received + 5_000_000;
    assert!(journal.next_group(now).unwrap().is_none());
    assert!(
        journal
            .next_group(first.received + 30_000_000)
            .unwrap()
            .is_some()
    );
    drop(journal);
    let mut journal = files.journal();
    let first_part = part(2, 1, "Write-Output ");
    let mut last = frame(&first_part, "mark2", owner(1));
    last.channel = PS;
    last.received = now;
    journal.capture(&last).unwrap();
    let mut pipeline = files.pipeline();
    let (mut envelopes, _) = intake::channel(1, 1);
    journal
        .pump(
            &mut pipeline,
            &mut Ingest::new().unwrap(),
            &mut envelopes,
            now,
            250,
            || false,
        )
        .unwrap();
    let pending = pipeline
        .spool_mut()
        .pending(Class::Info, None, 2, usize::MAX)
        .unwrap();
    assert_eq!(pending.len(), 1);
    let event = Event::from_json(std::str::from_utf8(&pending[0].payload).unwrap()).unwrap();
    let script = event.script.unwrap();
    assert_eq!(script.text.unwrap().as_str(), "Write-Output 'done'");
    assert_eq!(
        script.content_sha256,
        Some(palisade_proto::secrets::sha256_hex(b"Write-Output 'done'"))
    );
    assert_eq!((rows(&journal, "raw"), rows(&journal, "outbox")), (0, 0));
}

#[test]
fn repeated_powershell_fragments_do_not_displace_completing_part() {
    const PS: &str = "PowerShellCore/Operational";
    let part = |record_id, number, total, text: &str| {
        format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>4104</EventID><EventRecordID>{record_id}</EventRecordID><Channel>{PS}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/></System><EventData><Data Name="ScriptBlockId">aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</Data><Data Name="MessageNumber">{number}</Data><Data Name="MessageTotal">{total}</Data><Data Name="ScriptBlockText">{text}</Data><Data Name="Path">C:\large.ps1</Data></EventData></Event>"#
        )
    };
    let files = Files::new();
    let mut journal = files.journal();
    let mut record_id = 1u64;
    let mut expected = String::new();
    for number in 1..=255 {
        let text = format!("p{number};");
        expected.push_str(&text);
        let body = part(record_id, number, 256, &text);
        let mark = format!("m{record_id}");
        let mut obs = frame(&body, &mark, owner(1));
        obs.channel = PS;
        journal.capture(&obs).unwrap();
        record_id += 1;
        if number == 1 {
            // Two repeated deliveries of part 1 with distinct EventRecordIDs push
            // the completing part 256 past raw row 256.
            for _ in 0..2 {
                let dup = part(record_id, 1, 256, &text);
                let mark = format!("m{record_id}");
                let mut obs = frame(&dup, &mark, owner(1));
                obs.channel = PS;
                journal.capture(&obs).unwrap();
                record_id += 1;
            }
        }
    }
    let final_text = "p256;";
    expected.push_str(final_text);
    let body = part(record_id, 256, 256, final_text);
    let mark = format!("m{record_id}");
    let mut last = frame(&body, &mark, owner(1));
    last.channel = PS;
    journal.capture(&last).unwrap();
    assert_eq!(rows(&journal, "raw"), 258);

    let mut pipeline = files.pipeline();
    let (mut envelopes, _) = intake::channel(1, 1);
    journal
        .pump(
            &mut pipeline,
            &mut Ingest::new().unwrap(),
            &mut envelopes,
            last.received,
            250,
            || false,
        )
        .unwrap();
    let pending = pipeline
        .spool_mut()
        .pending(Class::Info, None, 2, usize::MAX)
        .unwrap();
    assert_eq!(pending.len(), 1);
    let event = Event::from_json(std::str::from_utf8(&pending[0].payload).unwrap()).unwrap();
    let script = event.script.unwrap();
    assert_eq!(script.text.unwrap().as_str(), expected);
    assert_eq!(
        script.content_sha256,
        Some(palisade_proto::secrets::sha256_hex(expected.as_bytes()))
    );
    assert_eq!((rows(&journal, "raw"), rows(&journal, "outbox")), (0, 0));
}

#[test]
fn incomplete_powershell_block_does_not_defer_complete_block() {
    const PS: &str = "PowerShellCore/Operational";
    let part = |record_id, block_id, number, text| {
        format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>4104</EventID><EventRecordID>{record_id}</EventRecordID><Channel>{PS}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/></System><EventData><Data Name="ScriptBlockId">{block_id}</Data><Data Name="MessageNumber">{number}</Data><Data Name="MessageTotal">2</Data><Data Name="ScriptBlockText">{text}</Data><Data Name="Path">C:\audit.ps1</Data></EventData></Event>"#
        )
    };
    let files = Files::new();
    let mut journal = files.journal();
    let incomplete_a = part(1, "11111111-1111-1111-1111-111111111111", 1, "pending-a");
    let complete_b1 = part(2, "22222222-2222-2222-2222-222222222222", 1, "Write-Host ");
    let complete_b2 = part(3, "22222222-2222-2222-2222-222222222222", 2, "'ready'");
    let mut now = 0;
    for (idx, body) in (0i64..).zip([&incomplete_a, &complete_b1, &complete_b2]) {
        let mark = format!("m{}", idx + 1);
        let mut obs = frame(body, &mark, owner(1));
        obs.channel = PS;
        obs.received += idx;
        now = obs.received;
        journal.capture(&obs).unwrap();
    }

    let mut pipeline = files.pipeline();
    let (mut envelopes, _) = intake::channel(1, 1);
    journal
        .pump(
            &mut pipeline,
            &mut Ingest::new().unwrap(),
            &mut envelopes,
            now,
            250,
            || false,
        )
        .unwrap();
    let pending = pipeline
        .spool_mut()
        .pending(Class::Info, None, 2, usize::MAX)
        .unwrap();
    assert_eq!(pending.len(), 1);
    let event = Event::from_json(std::str::from_utf8(&pending[0].payload).unwrap()).unwrap();
    assert_eq!(
        event.script.unwrap().text.unwrap().as_str(),
        "Write-Host 'ready'"
    );
    // Incomplete group A remains in raw until its second fragment arrives or expires.
    assert_eq!((rows(&journal, "raw"), rows(&journal, "outbox")), (1, 0));
}

#[test]
fn source_and_ownership_are_bound_to_protected_xml() {
    let files = Files::new();
    let mut j = files.journal();
    j.capture(&frame(&xml(1), "one", owner(1))).unwrap();
    j.db.execute("UPDATE raw SET tenant=?1", [owner(3).tenant.0.to_string()])
        .unwrap();
    assert!(j.next_group(i64::MAX).is_err());
    assert_eq!(rows(&j, "raw"), 1);
}

#[test]
fn activation_evidence_survives_restart_and_stays_with_its_observed_owner() {
    let files = Files::new();
    let ci = "X-Windows-CodeIntegrity/Operational";
    let id = "{a244370e-44c9-4c06-b551-f6016e563076}";
    let activation = xml(10).replace(CHANNEL, ci).replace("8004", "3099");
    let before = activation.split("<UserData>").next().unwrap();
    let body = format!(
        r#"{before}<EventData><Data Name="PolicyGUID">{id}</Data><Data Name="Options">0x10004</Data><Data Name="PolicyHash">{}</Data></EventData></Event>"#,
        "5A".repeat(32)
    );
    let mut source = frame(&body, "activation", owner(1));
    source.channel = ci;
    let mut j = files.journal();
    j.capture(&source).unwrap();
    drop(j);
    let j = files.journal();
    let table = j.activations(owner(1)).unwrap();
    let observed = &table[&super::super::reconcile::guid(id).unwrap()];
    assert_eq!(observed.options, Some(0x10004));
    assert_eq!(observed.sha256.unwrap().to_string(), "5a".repeat(32));
    assert!(j.activations(owner(3)).unwrap().is_empty());
    assert!(j.activations(EventOwner::UNENROLLED).unwrap().is_empty());
}

#[test]
fn version_one_journal_keeps_the_committed_bookmark_and_pending_raw_on_upgrade() {
    let files = Files::new();
    let mut old = files.journal();
    old.capture(&frame(&xml(1), "one", owner(1))).unwrap();
    old.db
        .execute_batch("DROP TABLE activations; PRAGMA user_version=1;")
        .unwrap();
    drop(old);
    let journal = files.journal();
    assert_eq!(journal.bookmark(CHANNEL).unwrap().as_deref(), Some("one"));
    assert!(journal.activations(owner(1)).unwrap().is_empty());
    assert_eq!(
        journal.next_group(i64::MAX).unwrap().unwrap().owner,
        owner(1)
    );
}

#[test]
fn burst_ingestion_across_simulated_restarts_delivers_zero_loss_and_zero_duplicates() {
    use std::collections::BTreeSet;

    use crate::eventlog::ingest::{LagMonitor, LagSample, LagThresholds};
    use palisade_proto::events::{SourceKind, Timestamp};

    const CI_CH: &str = "X-Windows-CodeIntegrity/Operational";
    const SEC_CH: &str = "Security";
    const SYS_CH: &str = "System";

    let files = Files::new();
    let owner1 = owner(1);
    let base_ts = Timestamp::parse_utc("2026-11-24T03:15:22Z")
        .unwrap()
        .unix_micros();

    // Build a deterministic 240-event multi-channel burst:
    // - 80 Rule Collection 8004 blocks (record_id 1..=80)
    // - 60 Security 4688 process creation events (record_id 101..=160)
    // - 50 System 7045 service install events (record_id 201..=250)
    // - 50 CI 3076 + 3089 correlated pairs (100 raw records -> 50 emitted events, record_id 301..=400)
    let mut frames: Vec<(&'static str, String, String, i64)> = Vec::new();
    for i in 1..=80u32 {
        frames.push((CHANNEL, format!("rc-{i}"), xml(i), base_ts + i64::from(i)));
    }
    for i in 1..=60u32 {
        let rid = 100 + i;
        let sec_xml = format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>4688</EventID><EventRecordID>{rid}</EventRecordID><Channel>{SEC_CH}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/></System><EventData><Data Name="NewProcessId">0x{rid:x}</Data><Data Name="NewProcessName">C:\Tools\worker_{i}.exe</Data><Data Name="CommandLine">worker_{i}.exe --run</Data><Data Name="SubjectUserSid">S-1-5-18</Data></EventData></Event>"#
        );
        frames.push((
            SEC_CH,
            format!("sec-{rid}"),
            sec_xml,
            base_ts + i64::from(rid),
        ));
    }
    for i in 1..=50u32 {
        let rid = 200 + i;
        let sys_xml = format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>7045</EventID><EventRecordID>{rid}</EventRecordID><Channel>{SYS_CH}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/></System><EventData><Data Name="ServiceName">Svc{i}</Data><Data Name="ImagePath">C:\Services\svc{i}.exe</Data><Data Name="ServiceType">user mode service</Data><Data Name="StartType">auto start</Data></EventData></Event>"#
        );
        frames.push((
            SYS_CH,
            format!("sys-{rid}"),
            sys_xml,
            base_ts + i64::from(rid),
        ));
    }
    for i in 0..50u32 {
        let decision_rid = 301 + i * 2;
        let sig_rid = decision_rid + 1;
        let act = format!("{{a244370e-44c9-4c06-b551-{:012x}}}", i + 1);
        let sha = format!("{:064x}", i + 1);
        let ci_3076 = format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>3076</EventID><EventRecordID>{decision_rid}</EventRecordID><Channel>{CI_CH}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/><Correlation ActivityID="{act}"/></System><EventData><Data Name="File Name">C:\Apps\bin_{i}.exe</Data><Data Name="SI Signing Scenario">1</Data><Data Name="SHA256 Flat Hash">{sha}</Data><Data Name="TotalSignatureCount">1</Data></EventData></Event>"#
        );
        let ci_3089 = format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>3089</EventID><EventRecordID>{sig_rid}</EventRecordID><Channel>{CI_CH}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/><Correlation ActivityID="{act}"/></System><EventData><Data Name="TotalSignatureCount">1</Data><Data Name="Signature">0</Data><Data Name="PublisherName">Burst Publisher {i}</Data><Data Name="SignatureType">1</Data><Data Name="VerificationError">0</Data></EventData></Event>"#
        );
        frames.push((
            CI_CH,
            format!("ci-{decision_rid}"),
            ci_3076,
            base_ts + i64::from(decision_rid),
        ));
        frames.push((
            CI_CH,
            format!("ci-{sig_rid}"),
            ci_3089,
            base_ts + i64::from(sig_rid),
        ));
    }

    // Phase 1: capture first half of burst (splitting mid-CI pair on purpose!),
    // verify pending_depth triggers LagMonitor, pump partially, then simulate crash/restart.
    let split1 = frames.len() / 2;
    let split2 = (frames.len() * 3) / 4;
    {
        let mut j = files.journal();
        let mut pipe = files.pipeline();
        for (ch, mark, xml, rx_ts) in &frames[..split1] {
            j.capture(&Observation {
                channel: ch,
                bookmark: mark,
                xml: Ok(xml),
                owner: owner1,
                received: *rx_ts,
                owner_since: 0,
            })
            .unwrap();
        }
        let depth = j.pending_depth().unwrap();
        assert_eq!(depth, u64::try_from(split1).unwrap());
        let lag = LagMonitor::new(LagThresholds {
            max_queue_depth: 100,
            max_bookmark_lag: 500,
            cooldown_micros: 60_000_000,
        });
        let (mut envelopes, _) = intake::channel(1, 1);
        let lag_event = lag.build_if_lagging(
            &LagSample {
                channel: Some(SEC_CH),
                source: Some(Source::Security),
                queue_depth: depth,
                bookmark_lag_records: 0,
                now_monotonic_micros: 1_000,
                now_utc: Timestamp::from_unix_micros(base_ts).unwrap(),
            },
            &mut envelopes,
        );
        assert!(lag_event.is_some(), "burst depth must trip LagMonitor");

        // Pump only one batch (64 iterations) before simulating sudden restart.
        run(&mut j, &mut pipe).unwrap();
    }

    // Phase 2: simulate restart with overlapping bookmark replay (last 25 frames of phase 1
    // re-delivered alongside phase 2 frames), pump one batch, restart again.
    {
        let mut j = files.journal();
        let mut pipe = files.pipeline();
        let replay_start = split1 - 25;
        for (ch, mark, xml, rx_ts) in &frames[replay_start..split2] {
            j.capture(&Observation {
                channel: ch,
                bookmark: mark,
                xml: Ok(xml),
                owner: owner1,
                received: *rx_ts,
                owner_since: 0,
            })
            .unwrap();
        }
        run(&mut j, &mut pipe).unwrap();
    }

    // Phase 3: final restart, replay 20 overlapping frames + deliver remainder, drain completely.
    {
        let mut j = files.journal();
        let mut pipe = files.pipeline();
        let replay_start = split2 - 20;
        for (ch, mark, xml, rx_ts) in &frames[replay_start..] {
            j.capture(&Observation {
                channel: ch,
                bookmark: mark,
                xml: Ok(xml),
                owner: owner1,
                received: *rx_ts,
                owner_since: 0,
            })
            .unwrap();
        }
        for _ in 0..20 {
            run(&mut j, &mut pipe).unwrap();
            if j.pending_depth().unwrap() == 0 {
                break;
            }
        }
        assert_eq!(j.pending_depth().unwrap(), 0);
        assert_eq!(j.bookmark(CHANNEL).unwrap().as_deref(), Some("rc-80"));
        assert_eq!(j.bookmark(SEC_CH).unwrap().as_deref(), Some("sec-160"));
        assert_eq!(j.bookmark(SYS_CH).unwrap().as_deref(), Some("sys-250"));
        assert_eq!(j.bookmark(CI_CH).unwrap().as_deref(), Some("ci-400"));

        // Collect every delivered event across all spool classes.
        let mut all_stored = Vec::new();
        for class in Class::ALL {
            all_stored.extend(
                pipe.spool_mut()
                    .pending(class, None, 1000, usize::MAX)
                    .unwrap(),
            );
        }
        all_stored.sort_by_key(|r| r.seq);

        let expected_total = 80 + 60 + 50 + 50;
        assert_eq!(
            all_stored.len(),
            expected_total,
            "expected zero loss and zero duplicate deliveries across restarts"
        );

        let events: Vec<Event> = all_stored
            .iter()
            .map(|r| Event::from_json(std::str::from_utf8(&r.payload).unwrap()).unwrap())
            .collect();
        assert!(
            chain::verify(None, &events),
            "hash chain must stay intact across restarts"
        );

        // Verify exact uniqueness and completeness by (SourceKind, record_id).
        let mut seen_keys = BTreeSet::new();
        let mut ci_with_signer = 0usize;
        for ev in &events {
            let src = ev.source.as_ref().expect("source metadata");
            let rid = src.record_id.expect("record_id");
            assert!(
                seen_keys.insert((src.kind, rid)),
                "duplicate event delivered for ({:?}, {rid})",
                src.kind
            );
            if src.kind == SourceKind::OsCodeIntegrity {
                assert_eq!(
                    ev.file.as_ref().unwrap().signers.len(),
                    1,
                    "CI 3076+3089 pair must remain correlated across restart"
                );
                ci_with_signer += 1;
            }
        }
        assert_eq!(seen_keys.len(), expected_total);
        assert_eq!(ci_with_signer, 50);
    }
}

mod qualification;
