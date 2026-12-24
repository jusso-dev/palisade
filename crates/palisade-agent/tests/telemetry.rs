//! The process monitor end to end on encoded kernel records (#59): a spawn
//! storm, a forced process ID reuse harness, and the fuzz seeds.

// Test code: helpers outside `#[test]` functions may unwrap or expect, since
// a failure there should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use palisade_agent::telemetry::kernel::{
    FileEvent, FileRecordKind, ImageEvent, ProcessStart, ProcessStop, RawEvent, encode,
};
use palisade_agent::telemetry::monitor::{
    Enricher, Enrichment, MonitorSettings, NoEnrichment, ProcessMonitor,
};
use palisade_agent::telemetry::output::{
    ChannelSink, Counters, FileOperation, ImageKind, TelemetryEvent,
};
use palisade_agent::telemetry::tree::{DEFAULT_CAPACITY, DEFAULT_RETENTION, ProcessTree};
use palisade_core::path::VolumeMap;
use palisade_core::platform::{Elevation, IntegrityLevel, ProcessKey, UtcTime};
use palisade_policy::model::{AdvancedValue, PolicySettings};

const T0: i64 = 1_795_000_000_000_000;

fn start(pid: u32, created: i64, parent: u32, sequence: u64, parent_sequence: u64) -> ProcessStart {
    ProcessStart {
        pid,
        sequence: Some(sequence),
        created: UtcTime(created),
        logged: UtcTime(created),
        parent_pid: parent,
        parent_sequence: Some(parent_sequence),
        session_id: 1,
        user_sid: None,
        flags: Some(0),
        elevation: Some(Elevation::Limited),
        elevated: Some(false),
        integrity: Some(IntegrityLevel::Medium),
        image_name: "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe".into(),
        image_checksum: Some(1),
        time_date_stamp: Some(2),
        package_full_name: None,
        package_app_id: None,
        security_mitigations: Some(0),
        creator_pid: parent,
    }
}

fn stop(pid: u32, created: i64, exited: i64, sequence: u64) -> ProcessStop {
    ProcessStop {
        pid,
        sequence: Some(sequence),
        created: UtcTime(created),
        exited: UtcTime(exited),
        exit_code: 0,
        image_name: "cmd.exe".into(),
    }
}

struct CmdLine;
impl Enricher for CmdLine {
    fn enrich(&self, key: ProcessKey) -> Enrichment {
        Enrichment {
            command_line: Some(format!("cmd /c echo {}", key.pid)),
            ..Enrichment::default()
        }
    }
}

fn monitor() -> (
    ProcessMonitor<ChannelSink>,
    Receiver<TelemetryEvent>,
    Arc<Counters>,
) {
    let (sink, rx) = ChannelSink::bounded(100_000);
    let counters = Arc::new(Counters::default());
    let mut volumes = VolumeMap::new();
    volumes.insert("\\Device\\HarddiskVolume3", 'c');
    let m = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        MonitorSettings::default(),
        volumes,
        sink,
        Arc::clone(&counters),
    );
    (m, rx, counters)
}

/// A 1,000-process `cmd /c` storm: a shell spawns each child, which spawns
/// a grandchild, and both exit. Every grandchild has the right parent and
/// grandparent and a command line, and nothing is lost.
#[test]
fn a_spawn_storm_is_fully_observed() {
    let (mut m, rx, counters) = monitor();
    let shell = start(500, T0, 4, 1, 0);
    m.handle(&encode::process_start(&shell, 4, 0), &CmdLine);
    let mut seq = 10;
    let mut t = T0;
    for i in 0..500_u32 {
        let child_pid = 1000 + (i % 50) * 4; // IDs are reused across rounds.
        let grandchild_pid = 5000 + (i % 50) * 4;
        t += 10;
        let child_seq = seq;
        m.handle(
            &encode::process_start(&start(child_pid, t, 500, child_seq, 1), 4, 0),
            &CmdLine,
        );
        t += 10;
        m.handle(
            &encode::process_start(
                &start(grandchild_pid, t, child_pid, child_seq + 1, child_seq),
                4,
                0,
            ),
            &CmdLine,
        );
        t += 10;
        m.handle(
            &encode::process_stop(&stop(grandchild_pid, t - 10, t, child_seq + 1), 2, 0),
            &NoEnrichment,
        );
        m.handle(
            &encode::process_stop(&stop(child_pid, t - 20, t, child_seq), 2, 0),
            &NoEnrichment,
        );
        seq += 2;
    }
    let events: Vec<_> = rx.try_iter().collect();
    let starts: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            TelemetryEvent::ProcessStart { process, ancestry } => Some((process, ancestry)),
            _ => None,
        })
        .collect();
    assert_eq!(starts.len(), 1001);
    for (process, ancestry) in &starts[1..] {
        assert!(
            process
                .command_line
                .text()
                .unwrap()
                .starts_with("cmd /c echo")
        );
        assert_eq!(
            process.image_path_normalised.as_deref(),
            Some("C:\\Windows\\System32\\cmd.exe")
        );
        if process.key.pid >= 5000 {
            assert_eq!(ancestry.len(), 2, "{process:?}");
            let parent = ancestry[0];
            assert_eq!(parent.created.0, process.key.created.0 - 10);
            assert_eq!(ancestry[1].pid, 500);
        } else {
            assert_eq!(ancestry.len(), 1);
        }
    }
    let stops = events
        .iter()
        .filter(|e| matches!(e, TelemetryEvent::ProcessStop { .. }))
        .count();
    assert_eq!(stops, 1000);
    assert_eq!(Counters::get(&counters.dropped), 0);
    assert_eq!(Counters::get(&counters.decode_errors), 0);
}

/// Forced process ID reuse: every process reuses one ID right after the
/// previous holder exits, and the ancestry of each is still exact.
#[test]
fn forced_pid_reuse_does_not_corrupt_ancestry() {
    let (mut m, rx, _) = monitor();
    let mut t = T0;
    // Generation g: process 100 (reused every time) spawns process 200
    // (also reused). Without creation times, 200 of generation g would be
    // linked to 100 of generation g + 1.
    for g in 0..200_u64 {
        t += 100;
        let parent = start(100, t, 4, 1000 + 2 * g, 0);
        m.handle(&encode::process_start(&parent, 4, 0), &NoEnrichment);
        let child = start(200, t + 1, 100, 1001 + 2 * g, 1000 + 2 * g);
        m.handle(&encode::process_start(&child, 4, 0), &NoEnrichment);
        m.handle(
            &encode::process_stop(&stop(100, t, t + 2, 1000 + 2 * g), 2, 0),
            &NoEnrichment,
        );
        m.handle(
            &encode::process_stop(&stop(200, t + 1, t + 3, 1001 + 2 * g), 2, 0),
            &NoEnrichment,
        );
    }
    // Late start records, older than the processes now using the IDs,
    // without sequence numbers: they are matched by creation time.
    let late = ProcessStart {
        sequence: None,
        parent_sequence: None,
        ..start(300, T0 + 101, 100, 0, 0)
    };
    m.handle(&encode::process_start(&late, 2, 0), &NoEnrichment);
    for e in rx.try_iter() {
        if let TelemetryEvent::ProcessStart { process, ancestry } = e {
            if process.key.pid == 200 {
                assert_eq!(ancestry.len(), 1);
                assert_eq!(ancestry[0].pid, 100);
                assert_eq!(ancestry[0].created.0, process.key.created.0 - 1);
            }
            if process.key.pid == 300 {
                assert_eq!(
                    ancestry,
                    [ProcessKey {
                        pid: 100,
                        created: UtcTime(T0 + 100)
                    }]
                );
            }
        }
    }
}

/// `Kernel-File` create, write, rename, and delete records resolve NT paths
/// via `FileObject`/`FileKey`, normalise drive letters, and attribute every
/// event to the exact writer process key even across PID reuse (#59, #60, #70).
#[test]
fn kernel_file_create_write_rename_delete_tracks_writer_across_pid_reuse() {
    let (mut m, rx, counters) = monitor();

    // Generation 1 of PID 700 (installer).
    let mut writer1 = start(700, T0, 4, 10, 0);
    writer1.image_name = "\\Device\\HarddiskVolume3\\Installers\\setup.exe".into();
    m.handle(&encode::process_start(&writer1, 4, 0), &NoEnrichment);

    let file_obj = 0xffff_8000_0000_1111_u64;
    let file_key = 0xffff_8000_0000_2222_u64;
    let nt_orig = "\\Device\\HarddiskVolume3\\Program Files\\Acme\\drop.tmp";
    let nt_final = "\\Device\\HarddiskVolume3\\Program Files\\Acme\\app.exe";

    // NameCreate caches the FileKey -> path mapping without emitting FileActivity.
    m.handle(
        &encode::file_event(
            &FileEvent {
                kind: FileRecordKind::NameCreate,
                pid: 4,
                tid: 1,
                file_object: 0,
                file_key,
                file_name: Some(nt_orig.into()),
                byte_offset: None,
                io_size: None,
                timestamp: UtcTime(T0 + 5),
            },
            8,
        ),
        &NoEnrichment,
    );

    // Create binds FileObject -> path and emits FileActivity(Create).
    m.handle(
        &encode::file_event(
            &FileEvent {
                kind: FileRecordKind::Create,
                pid: 700,
                tid: 12,
                file_object: file_obj,
                file_key,
                file_name: Some(nt_orig.into()),
                byte_offset: None,
                io_size: None,
                timestamp: UtcTime(T0 + 10),
            },
            8,
        ),
        &NoEnrichment,
    );

    // Write carries no inline path and resolves via FileObject.
    m.handle(
        &encode::file_event(
            &FileEvent {
                kind: FileRecordKind::Write,
                pid: 700,
                tid: 12,
                file_object: file_obj,
                file_key,
                file_name: None,
                byte_offset: Some(0),
                io_size: Some(4096),
                timestamp: UtcTime(T0 + 20),
            },
            8,
        ),
        &NoEnrichment,
    );

    // RenamePath updates the mapping and preserves previous_path_normalised.
    m.handle(
        &encode::file_event(
            &FileEvent {
                kind: FileRecordKind::Rename,
                pid: 700,
                tid: 12,
                file_object: file_obj,
                file_key,
                file_name: Some(nt_final.into()),
                byte_offset: None,
                io_size: None,
                timestamp: UtcTime(T0 + 30),
            },
            8,
        ),
        &NoEnrichment,
    );

    // Stop writer1 and immediately reuse PID 700 with a different image.
    m.handle(
        &encode::process_stop(&stop(700, T0, T0 + 40, 10), 2, 0),
        &NoEnrichment,
    );
    let mut writer2 = start(700, T0 + 50, 4, 11, 0);
    writer2.image_name = "\\Device\\HarddiskVolume3\\Windows\\System32\\clean.exe".into();
    let header = u64::try_from((T0 + 50 + 11_644_473_600_000_000) * 10).unwrap();
    m.handle(&encode::process_start(&writer2, 4, header), &NoEnrichment);

    // A delayed write timestamped while writer1 was still alive resolves to
    // writer1's ProcessKey rather than writer2's reused PID.
    m.handle(
        &encode::file_event(
            &FileEvent {
                kind: FileRecordKind::Write,
                pid: 700,
                tid: 12,
                file_object: file_obj,
                file_key,
                file_name: None,
                byte_offset: Some(4096),
                io_size: Some(512),
                timestamp: UtcTime(T0 + 35),
            },
            8,
        ),
        &NoEnrichment,
    );

    // A delete issued after writer2 started resolves to writer2.
    m.handle(
        &encode::file_event(
            &FileEvent {
                kind: FileRecordKind::Delete,
                pid: 700,
                tid: 99,
                file_object: file_obj,
                file_key,
                file_name: Some(nt_final.into()),
                byte_offset: None,
                io_size: None,
                timestamp: UtcTime(T0 + 60),
            },
            8,
        ),
        &NoEnrichment,
    );

    // Close cleans up the FileObject entry without emitting FileActivity.
    m.handle(
        &encode::file_event(
            &FileEvent {
                kind: FileRecordKind::Close,
                pid: 700,
                tid: 99,
                file_object: file_obj,
                file_key,
                file_name: None,
                byte_offset: None,
                io_size: None,
                timestamp: UtcTime(T0 + 65),
            },
            8,
        ),
        &NoEnrichment,
    );

    let files: Vec<_> = rx
        .try_iter()
        .filter_map(|e| match e {
            TelemetryEvent::FileActivity(f) => Some(f),
            _ => None,
        })
        .collect();
    assert_eq!(files.len(), 5);

    let key1 = ProcessKey {
        pid: 700,
        created: UtcTime(T0),
    };
    let key2 = ProcessKey {
        pid: 700,
        created: UtcTime(T0 + 50),
    };

    // 0: Create
    assert_eq!(files[0].operation, FileOperation::Create);
    assert_eq!(
        files[0].path_normalised.as_deref(),
        Some("C:\\Program Files\\Acme\\drop.tmp")
    );
    assert_eq!(files[0].writer, Some(key1));
    assert_eq!(
        files[0].writer_image.as_deref(),
        Some("C:\\Installers\\setup.exe")
    );

    // 1: Write (resolved via FileObject)
    assert_eq!(files[1].operation, FileOperation::Write);
    assert_eq!(
        files[1].path_normalised.as_deref(),
        Some("C:\\Program Files\\Acme\\drop.tmp")
    );
    assert_eq!(files[1].io_size, Some(4096));
    assert_eq!(files[1].writer, Some(key1));

    // 2: Rename
    assert_eq!(files[2].operation, FileOperation::Rename);
    assert_eq!(
        files[2].previous_path_normalised.as_deref(),
        Some("C:\\Program Files\\Acme\\drop.tmp")
    );
    assert_eq!(
        files[2].path_normalised.as_deref(),
        Some("C:\\Program Files\\Acme\\app.exe")
    );
    assert_eq!(files[2].writer, Some(key1));

    // 3: Late Write (attributed to generation 1 despite PID 700 reuse)
    assert_eq!(files[3].operation, FileOperation::Write);
    assert_eq!(
        files[3].path_normalised.as_deref(),
        Some("C:\\Program Files\\Acme\\app.exe")
    );
    assert_eq!(files[3].io_size, Some(512));
    assert_eq!(files[3].writer, Some(key1));
    assert_eq!(
        files[3].writer_image.as_deref(),
        Some("C:\\Installers\\setup.exe")
    );

    // 4: Delete (attributed to generation 2)
    assert_eq!(files[4].operation, FileOperation::Delete);
    assert_eq!(
        files[4].path_normalised.as_deref(),
        Some("C:\\Program Files\\Acme\\app.exe")
    );
    assert_eq!(files[4].writer, Some(key2));
    assert_eq!(
        files[4].writer_image.as_deref(),
        Some("C:\\Windows\\System32\\clean.exe")
    );

    assert_eq!(Counters::get(&counters.decode_errors), 0);
    assert_eq!(Counters::get(&counters.dropped), 0);
}

/// The `kernel_file` policy setting toggles `Kernel-File` handling off and on
/// cleanly without counting skipped records as decode errors (#59).
#[test]
fn kernel_file_policy_toggle_disables_and_reenables_events() {
    let mut policy = PolicySettings::default();
    policy
        .advanced
        .insert("kernel_file".into(), AdvancedValue::Bool(false));
    let settings = MonitorSettings::from_policy(&policy);
    assert!(!settings.file_writes);

    let (sink, rx) = ChannelSink::bounded(64);
    let counters = Arc::new(Counters::default());
    let mut volumes = VolumeMap::new();
    volumes.insert("\\Device\\HarddiskVolume3", 'c');
    let mut m = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        settings,
        volumes,
        sink,
        Arc::clone(&counters),
    );

    m.handle(
        &encode::process_start(&start(800, T0, 4, 1, 0), 4, 0),
        &NoEnrichment,
    );
    let write_rec = encode::file_event(
        &FileEvent {
            kind: FileRecordKind::Create,
            pid: 800,
            tid: 1,
            file_object: 0x100,
            file_key: 0x200,
            file_name: Some("\\Device\\HarddiskVolume3\\Temp\\a.exe".into()),
            byte_offset: None,
            io_size: None,
            timestamp: UtcTime(T0 + 5),
        },
        8,
    );

    // Disabled by policy: ignored silently.
    m.handle(&write_rec, &NoEnrichment);
    let events: Vec<_> = rx.try_iter().collect();
    assert!(
        events
            .iter()
            .all(|e| !matches!(e, TelemetryEvent::FileActivity(_)))
    );
    assert_eq!(Counters::get(&counters.decode_errors), 0);

    // Re-enabled dynamically: subsequent records emit FileActivity.
    m.set_file_writes(true);
    m.handle(&write_rec, &NoEnrichment);
    let after: Vec<_> = rx.try_iter().collect();
    assert_eq!(
        after
            .iter()
            .filter(|e| matches!(e, TelemetryEvent::FileActivity(_)))
            .count(),
        1
    );
    assert_eq!(Counters::get(&counters.decode_errors), 0);
}

/// Classic `NT Kernel Logger` MOF records (fallback for older Windows builds)
/// drive `ProcessMonitor` start, image-load, and stop tracking cleanly (#59).
#[test]
fn nt_kernel_logger_classic_records_drive_process_monitor() {
    use palisade_agent::telemetry::monitor::DllEvents;

    let (sink, rx) = ChannelSink::bounded(64);
    let counters = Arc::new(Counters::default());
    let mut volumes = VolumeMap::new();
    volumes.insert("\\Device\\HarddiskVolume3", 'c');
    let mut m = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        MonitorSettings {
            dll_events: DllEvents::All,
            ..MonitorSettings::default()
        },
        volumes,
        sink,
        Arc::clone(&counters),
    );

    let mut proc_start = start(900, T0, 4, 0, 0);
    proc_start.image_name = "tool.exe".into();
    proc_start.sequence = None;
    proc_start.parent_sequence = None;

    m.handle(
        &encode::nt_process(&proc_start, true, 0, 4, 8, None, "tool.exe --flag"),
        &NoEnrichment,
    );
    // DLL load inside PID 900.
    m.handle(
        &encode::nt_image(
            &ImageEvent {
                pid: 900,
                base: 0x7ff8_0000_0000,
                size: 0x2000,
                checksum: 0x10,
                time_date_stamp: 0x20,
                default_base: 0x7ff8_0000_0000,
                image_name: "\\Device\\HarddiskVolume3\\Tools\\helper.dll".into(),
                timestamp: UtcTime(T0 + 1),
            },
            true,
            8,
        ),
        &NoEnrichment,
    );
    // Kernel driver load (pid 4).
    m.handle(
        &encode::nt_image(
            &ImageEvent {
                pid: 4,
                base: 0xffff_f800_0000_1000,
                size: 0x4000,
                checksum: 0x30,
                time_date_stamp: 0x40,
                default_base: 0xffff_f800_0000_1000,
                image_name: "\\SystemRoot\\System32\\drivers\\sample.sys".into(),
                timestamp: UtcTime(T0 + 2),
            },
            true,
            8,
        ),
        &NoEnrichment,
    );
    let mut proc_end = proc_start.clone();
    proc_end.created = UtcTime(T0 + 50);
    m.handle(
        &encode::nt_process(&proc_end, false, 0, 4, 8, None, ""),
        &NoEnrichment,
    );

    let events: Vec<_> = rx.try_iter().collect();
    assert!(events.iter().any(|e| matches!(
        e,
        TelemetryEvent::ProcessStart { process, .. } if process.key.pid == 900
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        TelemetryEvent::ImageLoad(img)
            if img.kind == ImageKind::Library
                && img.image_path_normalised.as_deref() == Some("C:\\Tools\\helper.dll")
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        TelemetryEvent::ImageLoad(img)
            if img.kind == ImageKind::Driver
                && img.image_path == "\\SystemRoot\\System32\\drivers\\sample.sys"
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        TelemetryEvent::ProcessStop { process, keyed: false }
            if process.key.pid == 900 && process.end_time == Some(UtcTime(T0 + 50))
    )));
    assert!(m.tree().alive_at(900, UtcTime(T0 + 51)).is_none());
    assert_eq!(Counters::get(&counters.decode_errors), 0);
}

/// Seeds for the `kernel_records` fuzz target, in its input format.
///
/// ```sh
/// PALISADE_FUZZ_SEED_DIR=target/seeds \
///     cargo test -p palisade-agent --test telemetry -- --ignored write_kernel_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_kernel_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let frame = |out: &mut Vec<u8>, raw: &RawEvent| {
        out.extend_from_slice(&raw.id.to_le_bytes());
        out.push(raw.version);
        out.push(raw.pointer_size);
        out.extend_from_slice(&u16::try_from(raw.data.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&raw.data);
    };
    let image = ImageEvent {
        pid: 4,
        base: 0x1000,
        size: 0x2000,
        checksum: 1,
        time_date_stamp: 2,
        default_base: 0x1000,
        image_name: "\\SystemRoot\\System32\\drivers\\x.sys".into(),
        timestamp: UtcTime(T0),
    };
    let mut all = Vec::new();
    for v in 0..=4 {
        let mut one = Vec::new();
        frame(
            &mut one,
            &encode::process_start(&start(10, T0, 4, 1, 0), v, 0),
        );
        std::fs::write(dir.join(format!("seed-start-v{v}")), &one).unwrap();
        all.extend_from_slice(&one);
    }
    for v in 0..=2 {
        let mut one = Vec::new();
        frame(
            &mut one,
            &encode::process_stop(&stop(10, T0, T0 + 1, 1), v, 0),
        );
        std::fs::write(dir.join(format!("seed-stop-v{v}")), &one).unwrap();
        all.extend_from_slice(&one);
    }
    for ptr in [4, 8] {
        let mut one = Vec::new();
        frame(&mut one, &encode::image_load(&image, ptr));
        std::fs::write(dir.join(format!("seed-image-{ptr}")), &one).unwrap();
        all.extend_from_slice(&one);
    }
    std::fs::write(dir.join("seed-sequence"), &all).unwrap();
}
