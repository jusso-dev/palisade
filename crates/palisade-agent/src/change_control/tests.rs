//! Endpoint change-control tests (#183).

use std::collections::BTreeMap;

use palisade_policy::change_control::content_tracking::{
    ContentTracking, DetectedEncoding, TrackedEntry,
};
use palisade_policy::change_control::fim::{FimEvent, FimEventKind, VolumeControl};
use palisade_policy::containment_access::env::Environment;
use sha2::{Digest as _, Sha256};

use super::coalesce::BUCKET_MS;
use super::*;

fn vc(window: u32, per_minute: u32, queue: u32) -> VolumeControl {
    VolumeControl {
        coalesce_window_ms: window,
        max_events_per_minute: per_minute,
        queue_capacity: queue,
    }
}

fn change(kind: FimEventKind, path: &str, size: u64, at: i64) -> FimEvent {
    let mut e = FimEvent::new(kind, path, at);
    e.before.size = Some(size);
    e.after.size = Some(size + 1);
    e
}

#[test]
fn hex_is_lowercase() {
    assert_eq!(hex(&[0x0a, 0xff]), "0aff");
    assert_eq!(hex(&[]), "");
}

#[test]
fn coalesces_within_window() {
    let mut c = Coalescer::new(vc(2000, 100, 10));
    assert!(
        c.push(change(FimEventKind::ModifyContent, r"C:\a.txt", 1, 0), 0)
            .is_empty()
    );
    assert!(
        c.push(
            change(FimEventKind::ModifyContent, r"c:\A.TXT", 5, 500),
            500
        )
        .is_empty()
    );
    assert!(
        c.push(
            change(FimEventKind::ModifyContent, r"C:\a.txt", 9, 1500),
            1500
        )
        .is_empty()
    );
    assert_eq!(c.pending(), 1);
    assert!(c.flush(1999).is_empty());
    let out = c.flush(2000);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].coalesced, 3);
    assert_eq!(out[0].event.before.size, Some(1));
    assert_eq!(out[0].event.after.size, Some(10));
    assert_eq!(out[0].event.at_ms, 1500);
    assert_eq!(c.pending(), 0);
}

#[test]
fn distinct_kinds_keep_order() {
    let mut c = Coalescer::new(vc(2000, 100, 10));
    assert!(
        c.push(change(FimEventKind::ModifyContent, r"C:\a", 1, 0), 0)
            .is_empty()
    );
    let out = c.push(change(FimEventKind::ModifyAcl, r"C:\a", 1, 10), 10);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].event.kind, Some(FimEventKind::ModifyContent));
    // A delete is never merged and flushes the pending ACL change first.
    let out = c.push(change(FimEventKind::Delete, r"C:\a", 1, 20), 20);
    let kinds: Vec<_> = out.iter().map(|e| e.event.kind).collect();
    assert_eq!(
        kinds,
        [Some(FimEventKind::ModifyAcl), Some(FimEventKind::Delete)]
    );
    // Unmergeable kinds go straight out.
    let out = c.push(change(FimEventKind::Rename, r"C:\b", 1, 30), 30);
    assert_eq!(out.len(), 1);
    // Default (kind-less) events are never merged either.
    let out = c.push(FimEvent::default(), 40);
    assert_eq!(out.len(), 1);
}

#[test]
fn zero_window_disables_coalescing() {
    let mut c = Coalescer::new(vc(0, 100, 10));
    assert_eq!(
        c.push(change(FimEventKind::ModifyContent, r"C:\a", 1, 0), 0)
            .len(),
        1
    );
    assert_eq!(
        c.push(change(FimEventKind::ModifyContent, r"C:\a", 1, 1), 1)
            .len(),
        1
    );
}

#[test]
fn throttles_flood_and_reports() {
    let mut c = Coalescer::new(vc(0, 10, 10));
    let mut emitted = 0;
    // 100k changes in one minute.
    for i in 0..100_000_i64 {
        let t = i / 2; // within 50 s
        emitted += c
            .push(change(FimEventKind::Delete, &format!(r"C:\f{i}"), 0, t), t)
            .len();
    }
    assert_eq!(emitted, 10);
    assert!(c.take_throttled(false).is_empty());
    let s = c.take_throttled(true);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].dropped, 99_990);
    assert_eq!(s[0].overflow, 0);
    assert_eq!(s[0].bucket_start_ms, 0);
    // The next bucket starts afresh, and the closed one is reported once.
    let mut c = Coalescer::new(vc(0, 1, 10));
    c.push(change(FimEventKind::Delete, r"C:\a", 0, 0), 0);
    c.push(change(FimEventKind::Delete, r"C:\b", 0, 1), 1);
    assert_eq!(
        c.push(
            change(FimEventKind::Delete, r"C:\c", 0, BUCKET_MS),
            BUCKET_MS
        )
        .len(),
        1
    );
    let s = c.take_throttled(false);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].dropped, 1);
    // A zero budget never throttles.
    let mut c = Coalescer::new(vc(0, 0, 10));
    for i in 0..50 {
        assert_eq!(
            c.push(change(FimEventKind::Delete, r"C:\a", 0, i), i).len(),
            1
        );
    }
}

#[test]
fn queue_overflow_is_counted_and_drain_empties() {
    let mut c = Coalescer::new(vc(2000, 100, 2));
    c.push(change(FimEventKind::ModifyContent, r"C:\a", 0, 0), 0);
    c.push(change(FimEventKind::ModifyContent, r"C:\b", 0, 0), 0);
    c.push(change(FimEventKind::ModifyContent, r"C:\c", 0, 0), 0);
    assert_eq!(c.pending(), 2);
    let out = c.drain(10);
    assert_eq!(out.len(), 2);
    let s = c.take_throttled(true);
    assert_eq!((s[0].overflow, s[0].dropped), (1, 0));
}

struct Files(BTreeMap<String, Vec<u8>>);

impl FileSource for Files {
    fn size(&self, path: &str) -> Option<u64> {
        self.0.get(path).map(|b| b.len() as u64)
    }
    fn read(&self, path: &str, max_bytes: u64) -> Option<Vec<u8>> {
        self.0
            .get(path)
            .filter(|b| b.len() as u64 <= max_bytes)
            .cloned()
    }
    fn sha256(&self, path: &str) -> Option<[u8; 32]> {
        self.0.get(path).map(|b| Sha256::digest(b).into())
    }
}

fn tracker(max_kib: u32) -> ContentTracker {
    let ct = ContentTracking {
        entries: vec![TrackedEntry {
            include_patterns: vec!["*.xml".into(), "*.bin".into()],
            ..TrackedEntry::new(r"C:\App")
        }],
        max_file_size_kib: max_kib,
        ..ContentTracking::default()
    };
    ContentTracker::new(ct.compile(&Environment::for_user("a", "S-1-5-21-1")))
}

#[test]
fn acceptance_three_edits_three_versions() {
    let mut t = tracker(1000);
    let mut files = Files(BTreeMap::new());
    let p = r"C:\App\config.xml";
    let mut versions = Vec::new();
    for (i, body) in (0_i64..).zip(["<a>1</a>\n", "<a>2</a>\n", "<a>3</a>\n"].iter()) {
        files.0.insert(p.into(), body.as_bytes().to_vec());
        let v = t.on_change(&files, p, i).unwrap();
        assert_eq!(v.encoding, DetectedEncoding::Ascii);
        assert_eq!(v.content.as_deref(), Some(*body));
        assert_eq!(v.path, r"C:\APP\CONFIG.XML");
        versions.push(v);
    }
    assert_eq!(versions.len(), 3);
    assert_ne!(versions[0].sha256, versions[2].sha256);
    // No change, no version.
    assert!(t.on_change(&files, p, 9).is_none());
    assert_eq!(t.known(), 1);
}

#[test]
fn binary_and_oversized_are_hash_only() {
    let mut t = tracker(1);
    let mut files = Files(BTreeMap::new());
    files
        .0
        .insert(r"C:\App\a.bin".into(), vec![0, 1, 2, 0xff, 0]);
    let v = t.on_change(&files, r"C:\App\a.bin", 0).unwrap();
    assert_eq!(v.encoding, DetectedEncoding::Binary);
    assert!(v.content.is_none());
    assert_eq!(v.sha256, hex(&Sha256::digest([0, 1, 2, 0xff, 0])));
    files.0.insert(r"C:\App\big.xml".into(), vec![b'a'; 2048]);
    let v = t.on_change(&files, r"C:\App\big.xml", 0).unwrap();
    assert_eq!(v.encoding, DetectedEncoding::Binary);
    assert_eq!(v.size, 2048);
    assert!(v.content.is_none());
}

#[test]
fn untracked_deleted_and_policy_change() {
    let mut t = tracker(1000);
    let mut files = Files(BTreeMap::new());
    files.0.insert(r"C:\App\a.txt".into(), b"x".to_vec());
    assert!(t.on_change(&files, r"C:\App\a.txt", 0).is_none());
    let p = r"C:\App\a.xml";
    assert!(t.on_change(&files, p, 0).is_none());
    files.0.insert(p.into(), b"x".to_vec());
    assert!(t.on_change(&files, p, 0).is_some());
    t.on_delete(p);
    assert_eq!(t.known(), 0);
    assert!(t.on_change(&files, p, 1).is_some());
    files.0.remove(p);
    assert!(t.on_change(&files, p, 2).is_none());
    assert_eq!(t.known(), 0);
    files.0.insert(p.into(), b"y".to_vec());
    t.on_change(&files, p, 3);
    let narrower = ContentTracking {
        entries: vec![TrackedEntry::new(r"C:\Other")],
        ..ContentTracking::default()
    };
    t.set_policy(narrower.compile(&Environment::for_user("a", "S-1-5-21-1")));
    assert_eq!(t.known(), 0);
    assert!(t.on_change(&files, p, 4).is_none());
}
