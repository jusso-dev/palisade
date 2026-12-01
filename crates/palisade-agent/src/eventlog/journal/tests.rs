use super::*;
use crate::eventlog::os_ids::EVENT_NS;
use crate::pipeline::{
    chain,
    core::{Identity, PipelineSettings},
    intake,
    segment::Class,
    spool::{SegmentSpool, SpoolLimits},
    storage::FileStorage,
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
    journal.pump(pipeline, &mut ingest, &mut envelopes, i64::MAX, 250)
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

#[test]
fn a_decision_survives_restart_until_its_zero_signature_companion_arrives() {
    const CI: &str = "X-Windows-CodeIntegrity/Operational";
    let make = |event, id, data: &str| {
        format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>{event}</EventID><EventRecordID>{id}</EventRecordID><Channel>{CI}</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/><Correlation ActivityID="{{a244370e-44c9-4c06-b551-f6016e563076}}"/></System><EventData>{data}</EventData></Event>"#
        )
    };
    let sha = "1".repeat(64);
    let decision = make(
        3076,
        1,
        &format!(
            r#"<Data Name="File Name">C:\sample.exe</Data><Data Name="SI Signing Scenario">1</Data><Data Name="SHA256 Flat Hash">{sha}</Data>"#
        ),
    );
    let signature = make(
        3089,
        2,
        r#"<Data Name="TotalSignatureCount">0</Data><Data Name="Signature">0</Data>"#,
    );
    let files = Files::new();
    let mut journal = files.journal();
    let mut first = frame(&decision, "first", owner(1));
    first.channel = CI;
    journal.capture(&first).unwrap();
    assert!(journal.next_group(first.received + 1).unwrap().is_none());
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
        )
        .unwrap();
    let audit = pipe
        .spool_mut()
        .pending(Class::Audit, None, 2, usize::MAX)
        .unwrap();
    assert_eq!(audit.len(), 1);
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
