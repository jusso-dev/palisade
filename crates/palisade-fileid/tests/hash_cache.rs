//! The hash cache, verify-on-launch modes, file stamps, parallel-hash limit and metrics (#46).

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use palisade_fileid::fsctx::LocationClass;
use palisade_fileid::hash::cache::{FILEID_LIB_VERSION, FLAT_TIER_VERSION, IMAGE_TIER_VERSION};
use palisade_fileid::hash::{
    AlgorithmSet, CacheConfig, CacheRecord, CacheValue, DeferReason, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN, FileKey, FileLocation,
    FileStamp, FileTime, FlatTier, HashAlgorithm, HashCache, HashLimiter, HashOptions, HashPurpose,
    HashStatus, HashVerifyMode, ImageTier, MIN_KEY_LEN, MacKey, Miss, RecordError, Through,
    ValueSource, default_max_parallel_hashes, hash_bytes, hash_reader, hash_through,
    skip_for_inventory,
};
use proptest::prelude::*;

fn strong_key(vol: u64, file: u8, jid: u64, usn: i64, mtime: u64, size: u64) -> FileKey {
    FileKey::Strong {
        volume_serial: vol,
        file_id: [file; 16],
        usn_journal_id: jid,
        usn,
        last_write: FileTime(mtime),
        size,
    }
}
fn strong(file: u8, usn: i64) -> FileKey {
    strong_key(0xabcd, file, 77, usn, 1_000, 3)
}
fn weak_key(path: &str, mtime: u64, creation: u64) -> FileKey {
    FileKey::Weak {
        path: path.to_owned(),
        size: 3,
        last_write: FileTime(mtime),
        creation: FileTime(creation),
    }
}
fn weak(path: &str, mtime: u64) -> FileKey {
    weak_key(path, mtime, 500)
}
fn value(data: &[u8]) -> CacheValue {
    CacheValue::from_flat(hash_bytes(data, AlgorithmSet::DEFAULT), 1, FileTime(42))
}
fn key() -> MacKey {
    MacKey::new(&[7; MIN_KEY_LEN]).unwrap()
}

fn rich_record() -> CacheRecord {
    let mut v = CacheValue::from_flat(hash_bytes(b"abc", AlgorithmSet::ALL), 9, FileTime(77));
    v.image = Some(ImageTier {
        version: IMAGE_TIER_VERSION,
        digests: hash_bytes(b"img", AlgorithmSet::SHA256 | AlgorithmSet::SHA1).digests,
        conformant: false,
    });
    CacheRecord {
        key: weak("C:\\Program Files\\é.exe", 5),
        path: Some("C:\\Program Files\\é.exe".into()),
        value: v,
    }
}

/// Scripted stamp source: yields each key in order, then repeats the last.
struct Script(RefCell<VecDeque<FileKey>>, RefCell<FileKey>);
impl Script {
    fn new(keys: &[FileKey]) -> Self {
        Self(
            RefCell::new(keys.iter().cloned().collect()),
            RefCell::new(keys.last().unwrap().clone()),
        )
    }
}
impl FileStamp for Script {
    type File = ();
    type Error = String;
    fn open(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn rewind(&self, _: &()) -> Result<(), String> {
        Ok(())
    }
    fn stamp(&self, _: &()) -> Result<FileKey, String> {
        if let Some(k) = self.0.borrow_mut().pop_front() {
            *self.1.borrow_mut() = k.clone();
            return Ok(k);
        }
        Ok(self.1.borrow().clone())
    }
}

fn done(t: Through) -> (CacheValue, ValueSource, bool) {
    match t {
        Through::Done {
            value,
            source,
            cache_disagreed,
        } => (value, source, cache_disagreed),
        other => panic!("{other:?}"),
    }
}
fn through<S: FileStamp, H: std::fmt::Debug>(
    cache: &Mutex<HashCache>,
    stamps: &S,
    path: &str,
    mode: HashVerifyMode,
    compute: impl FnMut(&S::File) -> Result<CacheValue, H>,
) -> Through
where
    S::Error: std::fmt::Debug,
{
    hash_through(cache, stamps, path, mode, &FileLocation::default(), compute).unwrap()
}
fn through_val(
    cache: &Mutex<HashCache>,
    keys: &[FileKey],
    mode: HashVerifyMode,
    v: CacheValue,
) -> Through {
    through(cache, &Script::new(keys), "p", mode, |_: &()| {
        Ok::<_, String>(v.clone())
    })
}
fn cache_with(k: FileKey, data: &[u8]) -> Mutex<HashCache> {
    let mut cache = HashCache::default();
    cache.insert(k, None, value(data));
    Mutex::new(cache)
}

struct Metadata;
impl FileStamp for Metadata {
    type File = (fs::File, String);
    type Error = std::io::Error;
    fn open(&self, path: &str) -> std::io::Result<Self::File> {
        Ok((fs::File::open(path)?, path.to_owned()))
    }
    fn rewind(&self, (file, _): &Self::File) -> std::io::Result<()> {
        Seek::seek(&mut &*file, SeekFrom::Start(0)).map(|_| ())
    }
    fn stamp(&self, (file, path): &Self::File) -> std::io::Result<FileKey> {
        let m = file.metadata()?;
        let nanos = |t: std::io::Result<SystemTime>| {
            t.ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos() as u64)
        };
        Ok(FileKey::Weak {
            path: path.clone(),
            size: m.len(),
            last_write: FileTime(nanos(m.modified())),
            creation: FileTime(0),
        })
    }
}
fn hash_real(file: &fs::File) -> Result<CacheValue, String> {
    match hash_reader(file, &HashOptions::default()) {
        Ok(HashStatus::Complete(h)) => Ok(CacheValue::from_flat(h, 1, FileTime(0))),
        other => Err(format!("{other:?}")),
    }
}
fn temp_file(tag: &str, data: &[u8]) -> (PathBuf, PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("palisade-hash-{tag}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tool.exe");
    fs::write(&path, data).unwrap();
    let s = path.to_str().unwrap().to_owned();
    (dir, path, s)
}

#[test]
fn a_hit_needs_every_key_component_to_match() {
    let mut cache = HashCache::default();
    let base = strong(1, 10);
    cache.insert(base.clone(), Some("C:\\a.exe".into()), value(b"abc"));
    assert_eq!(cache.get(&base, None).unwrap(), &value(b"abc"));
    for k in [
        strong_key(0xabcd, 1, 77, 11, 1_000, 3),
        strong_key(0xabcd, 1, 78, 10, 1_000, 3),
        strong_key(0xabcd, 1, 77, 10, 1_001, 3),
        strong_key(0xabcd, 1, 77, 10, 1_000, 4),
    ] {
        cache.insert(base.clone(), None, value(b"abc"));
        assert_eq!(cache.get(&k, None), Err(Miss::Changed), "{k}");
        assert_eq!(cache.get(&base, None), Err(Miss::NotCached));
    }
    cache.insert(base.clone(), None, value(b"abc"));
    for other in [strong(2, 10), strong_key(1, 1, 77, 10, 1_000, 3)] {
        assert_eq!(cache.get(&other, None), Err(Miss::NotCached));
    }
    assert_eq!(cache.len(), 1);
    assert!(cache.evict_file(0xabcd, [1; 16]) && !cache.evict_file(0xabcd, [1; 16]));
    assert_eq!(cache.get(&base, None), Err(Miss::NotCached));
}

#[test]
fn keys_invalidation_and_paths() {
    // Path updates, byte accounting and eviction of older entries on growth.
    let mut cache = HashCache::new(CacheConfig {
        max_entries: 10,
        max_bytes: 4_000,
    });
    let k = strong(1, 10);
    cache.insert(k.clone(), None, value(b"abc"));
    let before = cache.bytes();
    let long = format!("C:\\{}", "d".repeat(1_000));
    assert!(cache.get(&k, Some(&long)).is_ok());
    assert_eq!(
        (cache.path_of(&k), cache.bytes()),
        (Some(long.as_str()), before + long.len())
    );
    assert!(cache.get(&k, Some("C:\\a")).is_ok() && cache.bytes() == before + 4);
    for id in [2, 3] {
        cache.insert(strong(id, 1), None, value(b"abc"));
    }
    assert_eq!(cache.len(), 3);
    assert!(cache.get(&k, Some(&"e".repeat(4_000 - before))).is_ok());
    assert!(
        cache.bytes() <= 4_000 && cache.peek(&k).is_some() && cache.peek(&strong(2, 1)).is_none()
    );
    assert!(cache.metrics().snapshot().evictions >= 1);

    // Weak keys fall back to path and invalidate on mtime or creation changes.
    let mut cache = HashCache::default();
    let w = weak("\\\\server\\share\\a.exe", 1);
    assert!(w.is_weak() && !strong(1, 1).is_weak());
    cache.insert(w.clone(), None, value(b"abc"));
    assert!(cache.get(&w, None).is_ok());
    for changed in [
        weak("\\\\server\\share\\a.exe", 2),
        weak_key("\\\\server\\share\\a.exe", 1, 501),
    ] {
        cache.insert(w.clone(), None, value(b"abc"));
        assert_eq!(cache.get(&changed, None), Err(Miss::Changed));
    }
    cache.insert(w, None, value(b"abc"));
    assert!(cache.evict_path("\\\\server\\share\\a.exe") && cache.is_empty());
}

#[test]
fn rename_rekey_and_tier_versions() {
    let mut cache = HashCache::default();
    let old = strong(1, 10);
    cache.insert(old.clone(), Some("C:\\old.exe".into()), value(b"abc"));
    assert_eq!(cache.get(&strong(1, 11), None), Err(Miss::Changed));
    cache.insert(old.clone(), Some("C:\\old.exe".into()), value(b"abc"));
    assert_eq!(
        (cache.key_of(0xabcd, [1; 16]), cache.key_of(0xabcd, [2; 16])),
        (Some(&old), None)
    );
    let renamed = strong(1, 11);
    assert!(cache.rekey_after_rename(renamed.clone(), Some("C:\\new.exe".into())));
    assert_eq!(cache.get(&renamed, None).unwrap(), &value(b"abc"));
    assert_eq!(
        (cache.path_of(&renamed), cache.len()),
        (Some("C:\\new.exe"), 1)
    );

    for (why, new) in [
        ("grown", strong_key(0xabcd, 1, 77, 12, 1_000, 4)),
        ("rewritten", strong_key(0xabcd, 1, 77, 12, 1_001, 3)),
        ("new journal", strong_key(0xabcd, 1, 78, 12, 1_000, 3)),
        ("same USN", strong(1, 10)),
        ("earlier USN", strong(1, 9)),
    ] {
        cache.clear();
        cache.insert(old.clone(), None, value(b"abc"));
        assert!(
            !cache.rekey_after_rename(new, None) && cache.is_empty(),
            "{why}"
        );
    }
    assert!(!cache.rekey_after_rename(strong(2, 11), None));
    cache.insert(weak("C:\\a.exe", 1), None, value(b"abc"));
    assert!(!cache.rekey_after_rename(weak("C:\\a.exe", 2), None) && cache.is_empty());

    // Outdated tiers are ignored while current tiers and versions are kept.
    let mut old_val = value(b"abc");
    old_val.flat.as_mut().unwrap().version = 0;
    cache.insert(strong(1, 1), None, old_val.clone());
    assert!(cache.is_empty(), "only outdated tiers is not stored");
    cache.insert(strong(1, 1), None, value(b"abc"));
    cache.insert(strong(1, 1), None, old_val);
    assert!(cache.is_empty());

    let mut mixed = value(b"abc");
    mixed.image = Some(ImageTier {
        version: IMAGE_TIER_VERSION + 1,
        digests: Vec::new(),
        conformant: true,
    });
    cache.insert(strong(1, 1), None, mixed);
    let got = cache.get(&strong(1, 1), None).unwrap();
    assert!(
        got.flat.is_some() && got.image.is_none() && got.fileid_lib_version == FILEID_LIB_VERSION
    );

    let v = value(b"abc");
    let FlatTier { version, hashes } = v.flat.clone().unwrap();
    assert_eq!(
        (version, v.classifier_version, v.computed_at),
        (FLAT_TIER_VERSION, 1, FileTime(42))
    );
    assert_eq!(
        hashes.get(HashAlgorithm::Sha256),
        hash_bytes(b"abc", AlgorithmSet::SHA256).get(HashAlgorithm::Sha256)
    );
}

#[test]
fn lru_and_byte_bounds() {
    let mut cache = HashCache::new(CacheConfig {
        max_entries: 3,
        max_bytes: usize::MAX,
    });
    for i in 0..3 {
        cache.insert(strong(i, 1), None, value(b"abc"));
    }
    assert!(cache.get(&strong(0, 1), None).is_ok());
    cache.insert(strong(3, 1), None, value(b"abc"));
    assert!(cache.len() == 3 && cache.get(&strong(1, 1), None) == Err(Miss::NotCached));
    for i in [0, 2, 3] {
        assert!(cache.get(&strong(i, 1), None).is_ok(), "{i}");
    }
    assert_eq!(cache.metrics().snapshot().evictions, 1);

    let mut cache = HashCache::new(CacheConfig {
        max_entries: usize::MAX,
        max_bytes: 2_000,
    });
    for i in 0..200 {
        cache.insert(strong(i, 1), None, value(b"abc"));
        assert!(cache.bytes() <= 2_000 || cache.len() == 1);
    }
    assert!(cache.len() > 1 && cache.len() < 200);
    let mut tiny = HashCache::new(CacheConfig {
        max_entries: 10,
        max_bytes: 1,
    });
    for i in [1, 2] {
        tiny.insert(strong(i, 1), None, value(b"abc"));
    }
    assert!(tiny.len() == 1 && tiny.get(&strong(2, 1), None).is_ok());
    assert_eq!(
        CacheConfig::default(),
        CacheConfig {
            max_entries: 1_000_000,
            max_bytes: 256 * 1024 * 1024
        }
    );
}

#[test]
fn every_tampered_byte_is_detected() {
    let bytes = rich_record().encode(&key());
    for i in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            CacheRecord::decode(&bad, &key()),
            Err(RecordError::BadMac),
            "byte {i}"
        );
    }
    let mut longer = bytes.clone();
    longer.push(0);
    for bad in [&bytes[..bytes.len() - 1], &longer[..], &[]] {
        assert_eq!(CacheRecord::decode(bad, &key()), Err(RecordError::BadMac));
    }
    assert_eq!(
        CacheRecord::decode(&bytes, &MacKey::new(&[8; MIN_KEY_LEN]).unwrap()),
        Err(RecordError::BadMac)
    );
    let mut cache = HashCache::default();
    let mut bad = bytes;
    bad[10] ^= 1;
    assert_eq!(cache.import(&bad, &key()), Err(RecordError::BadMac));
    assert!(cache.is_empty() && cache.metrics().snapshot().tamper_events == 1);
}

#[test]
fn a_record_cannot_be_moved_to_another_file() {
    let mut cache = HashCache::default();
    let record = CacheRecord {
        key: strong(1, 10),
        path: None,
        value: value(b"good"),
    };
    cache.import(&record.encode(&key()), &key()).unwrap();
    assert_eq!(cache.get(&strong(2, 10), None), Err(Miss::NotCached));
    assert_eq!(cache.get(&strong(1, 11), None), Err(Miss::Changed));
}

#[test]
fn persisted_records_and_macs() {
    for record in [
        rich_record(),
        CacheRecord {
            key: strong(9, -1),
            path: None,
            value: value(b""),
        },
    ] {
        let bytes = record.encode(&key());
        assert_eq!(CacheRecord::decode(&bytes, &key()).unwrap(), record);
        let mut cache = HashCache::default();
        cache.import(&bytes, &key()).unwrap();
        assert_eq!(cache.export(), [record]);
    }
    // Authentic MAC with an unknown format version is Malformed, not a tamper event.
    let mut body = rich_record().encode(&key());
    body.truncate(body.len() - 32);
    body[4] = 99;
    let tag = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[7; MIN_KEY_LEN]),
        &body,
    );
    body.extend_from_slice(tag.as_ref());
    assert_eq!(
        CacheRecord::decode(&body, &key()),
        Err(RecordError::Malformed)
    );
    let mut cache = HashCache::default();
    assert_eq!(cache.import(&body, &key()), Err(RecordError::Malformed));
    assert_eq!(cache.metrics().snapshot().tamper_events, 0);

    // Short MAC keys are rejected and redacted.
    assert!(MacKey::new(&[1; MIN_KEY_LEN - 1]).is_err());
    assert_eq!(
        format!("{:?}", MacKey::new(&[0x41; 40]).unwrap()),
        "MacKey(..)"
    );
}

proptest! {
    #[test]
    fn arbitrary_records_are_rejected(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        prop_assert!(CacheRecord::decode(&bytes, &key()).is_err());
    }
}

#[test]
fn verify_modes() {
    use HashVerifyMode::{Cached, Recompute, RecomputeUntrustedLocations};
    use LocationClass::*;
    let loc = |class, user_writable| FileLocation {
        class,
        user_writable,
    };
    let trusted = loc(Some(OsVolume), Some(false));
    let (s, w) = (strong(1, 1), weak("C:\\a.exe", 1));
    assert_eq!(HashVerifyMode::default(), Cached);
    assert!(
        !Cached.must_recompute(&w, &FileLocation::default())
            && Recompute.must_recompute(&s, &trusted)
    );
    assert!(
        RecomputeUntrustedLocations.must_recompute(&w, &trusted),
        "weak keys are never trusted"
    );
    for (l, expected) in [
        (trusted, false),
        (loc(Some(OtherFixed), Some(false)), false),
        (loc(Some(OsVolume), Some(true)), true),
        (loc(Some(OsVolume), None), true),
        (loc(None, Some(false)), true),
        (loc(Some(Removable), Some(false)), true),
        (loc(Some(Network), Some(false)), true),
        (loc(Some(Unknown), Some(false)), true),
    ] {
        assert_eq!(
            RecomputeUntrustedLocations.must_recompute(&s, &l),
            expected,
            "{l:?}"
        );
    }
}

#[test]
fn hash_through_caching_and_recompute() {
    use HashVerifyMode::{Cached, Recompute};
    let (cache, stamps, reads) = (
        Mutex::new(HashCache::default()),
        Script::new(&[strong(1, 1)]),
        Cell::new(0),
    );
    let compute = |_: &()| {
        reads.set(reads.get() + 1);
        Ok::<_, String>(value(b"abc"))
    };
    let (v, src, _) = done(through(&cache, &stamps, "C:\\a.exe", Cached, compute));
    assert_eq!((src, reads.get()), (ValueSource::Computed, 1));
    for _ in 0..5 {
        let (again, src, _) = done(through(&cache, &stamps, "C:\\a.exe", Cached, compute));
        assert_eq!((src, &again), (ValueSource::Cache, &v));
    }
    assert_eq!(reads.get(), 1, "an unchanged file is never read again");
    let m = cache.lock().unwrap().metrics().snapshot();
    assert_eq!(
        (m.hits, m.misses, m.hashes, m.bytes_hashed, m.hit_ratio()),
        (5, 1, 1, 3, Some(5.0 / 6.0))
    );
    assert!(m.average_latency().is_some());

    // Recompute rehashes, replaces stale values and reports disagreement only when hashes differ.
    let k = weak("C:\\a.exe", 1);
    let cache = cache_with(k.clone(), b"old");
    let (v, src, disagreed) = done(through_val(
        &cache,
        std::slice::from_ref(&k),
        Recompute,
        value(b"new"),
    ));
    assert_eq!(
        (src, disagreed, v),
        (ValueSource::Computed, true, value(b"new"))
    );
    assert_eq!(cache.lock().unwrap().get(&k, None).unwrap(), &value(b"new"));
    assert_eq!(cache.lock().unwrap().metrics().snapshot().hits, 1);
    assert!(!done(through_val(&cache, &[k], Recompute, value(b"new"))).2);

    // Settling on a new key or a fresh value without SHA-256 is not a disagreement.
    let cache = cache_with(strong(1, 1), b"old");
    let (_, src, disagreed) = done(through_val(
        &cache,
        &[strong(1, 1), strong(1, 2), strong(1, 2)],
        Recompute,
        value(b"new"),
    ));
    assert_eq!((src, disagreed), (ValueSource::Computed, false));
    {
        let guard = cache.lock().unwrap();
        assert_eq!(
            (guard.peek(&strong(1, 1)), guard.peek(&strong(1, 2))),
            (None, Some(&value(b"new")))
        );
    }
    let cache = cache_with(strong(1, 1), b"abc");
    let md5_only = CacheValue::from_flat(hash_bytes(b"abc", AlgorithmSet::MD5), 1, FileTime(1));
    assert!(!done(through_val(&cache, &[strong(1, 1)], Recompute, md5_only)).2);
}

#[test]
fn a_file_changing_while_hashed_is_retried_then_unstable() {
    use HashVerifyMode::{Cached, Recompute};
    let keys: Vec<FileKey> = (0..20).map(|i| strong(1, i)).collect();
    let (cache, attempts) = (Mutex::new(HashCache::default()), Cell::new(0));
    let t = through(
        &cache,
        &Script::new(&keys),
        "C:\\a.exe",
        Cached,
        |_: &()| {
            attempts.set(attempts.get() + 1);
            Ok::<_, String>(value(b"abc"))
        },
    );
    assert_eq!((t, attempts.get()), (Through::Unstable { attempts: 4 }, 4));
    assert!(cache.lock().unwrap().is_empty());

    let cache = cache_with(strong(1, 0), b"abc");
    assert!(matches!(
        through_val(&cache, &keys, Recompute, value(b"abc")),
        Through::Unstable { .. }
    ));
    {
        let c = cache.lock().unwrap();
        assert!(c.is_empty() && c.metrics().snapshot().unstable == 1);
    }
    let cache = Mutex::new(HashCache::default());
    assert_eq!(
        done(through_val(
            &cache,
            &[strong(1, 1), strong(1, 2), strong(1, 2)],
            Cached,
            value(b"abc")
        ))
        .1,
        ValueSource::Computed
    );
    assert!(cache.lock().unwrap().get(&strong(1, 2), None).is_ok());

    let cache = cache_with(strong(1, 1), b"abc");
    assert_eq!(
        through_val(&cache, &[strong(1, 1)], Recompute, value(b"abcd")),
        Through::Unstable { attempts: 1 }
    );
    assert!(cache.lock().unwrap().is_empty());
}

#[test]
fn hash_through_unstable_handles_and_errors() {
    use HashVerifyMode::Cached;
    // Single handle is opened, stamped, and hashed.
    struct Handles(Cell<u32>, RefCell<Vec<u32>>);
    impl FileStamp for Handles {
        type File = u32;
        type Error = String;
        fn open(&self, _: &str) -> Result<u32, String> {
            self.0.set(self.0.get() + 1);
            Ok(self.0.get())
        }
        fn rewind(&self, _: &u32) -> Result<(), String> {
            Ok(())
        }
        fn stamp(&self, f: &u32) -> Result<FileKey, String> {
            self.1.borrow_mut().push(*f);
            Ok(strong(1, 1))
        }
    }
    let (stamps, hashed, cache) = (
        Handles(Cell::new(0), RefCell::new(Vec::new())),
        RefCell::new(Vec::new()),
        Mutex::new(HashCache::default()),
    );
    through(&cache, &stamps, "p", Cached, |f: &u32| {
        hashed.borrow_mut().push(*f);
        Ok::<_, String>(value(b"abc"))
    });
    assert_eq!(stamps.0.get(), 1);
    assert_eq!(*stamps.1.borrow(), [1, 1]);
    assert_eq!(*hashed.borrow(), [1]);

    // Stamp and hash errors are passed through without caching.
    struct Failing;
    impl FileStamp for Failing {
        type File = ();
        type Error = &'static str;
        fn open(&self, _: &str) -> Result<(), &'static str> {
            Err("no such file")
        }
        fn rewind(&self, _: &()) -> Result<(), &'static str> {
            Ok(())
        }
        fn stamp(&self, _: &()) -> Result<FileKey, &'static str> {
            Err("no such file")
        }
    }
    let (cache, loc) = (Mutex::new(HashCache::default()), FileLocation::default());
    let r = hash_through(&cache, &Failing, "p", Cached, &loc, |_: &()| {
        Ok::<_, String>(value(b""))
    });
    assert!(r.unwrap_err().to_string().contains("no such file"));
    let r = hash_through(
        &cache,
        &Script::new(&[strong(1, 1)]),
        "p",
        Cached,
        &loc,
        |_: &()| Err::<CacheValue, _>("disk on fire"),
    );
    assert!(
        r.unwrap_err().to_string().contains("disk on fire") && cache.lock().unwrap().is_empty()
    );
}

#[test]
fn placeholders_limiter_and_metrics() {
    const SPARSE: u32 = 0x200;
    for attr in [
        FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_RECALL_ON_OPEN,
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | SPARSE,
    ] {
        assert_eq!(
            skip_for_inventory(attr, HashPurpose::Inventory),
            Some(DeferReason::CloudPlaceholder)
        );
        assert_eq!(skip_for_inventory(attr, HashPurpose::Execution), None);
    }
    for attr in [SPARSE, 0] {
        assert_eq!(skip_for_inventory(attr, HashPurpose::Inventory), None);
    }

    assert!(default_max_parallel_hashes() >= 1 && HashLimiter::new(0).max() == 1);
    let limiter = Arc::new(HashLimiter::new(2));
    let (running, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (l, r, p) = (limiter.clone(), running.clone(), peak.clone());
            std::thread::spawn(move || {
                let _permit = l.acquire();
                p.fetch_max(r.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                r.fetch_sub(1, Ordering::SeqCst);
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!((peak.load(Ordering::SeqCst), limiter.running()), (2, 0));
    let (a, _b) = (
        limiter.try_acquire().unwrap(),
        limiter.try_acquire().unwrap(),
    );
    assert!(limiter.try_acquire().is_none());
    drop(a);
    assert!(limiter.try_acquire().is_some());

    let cache = HashCache::default();
    let m = cache.metrics().snapshot();
    assert_eq!((m.hit_ratio(), m.average_latency()), (None, None));
    cache
        .metrics()
        .record_hash(u64::MAX, Duration::from_millis(2));
    cache.metrics().record_hash(10, Duration::from_millis(4));
    let m = cache.metrics().snapshot();
    assert_eq!(
        (m.bytes_hashed, m.average_latency()),
        (u64::MAX, Some(Duration::from_millis(3)))
    );
}

#[test]
fn real_files_cache_and_retry() {
    let (dir, path, path_str) = temp_file("cache", &vec![0x5a; 200_000]);
    let (cache, reads) = (Mutex::new(HashCache::default()), Cell::new(0));
    let run = || {
        done(through(
            &cache,
            &Metadata,
            &path_str,
            HashVerifyMode::Cached,
            |(f, _): &(fs::File, String)| {
                reads.set(reads.get() + 1);
                hash_real(f)
            },
        ))
    };
    let (first, _, _) = run();
    for _ in 0..3 {
        assert_eq!(run().1, ValueSource::Cache);
    }
    assert_eq!(reads.get(), 1, "a warm cache reads no file content");
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&[1])
        .unwrap();
    let (second, src, _) = run();
    assert_eq!(
        (src, reads.get(), second.flat.as_ref().unwrap().hashes.size),
        (ValueSource::Computed, 2, 200_001)
    );
    assert_ne!(first, second);
    fs::remove_dir_all(&dir).unwrap();

    // A file replaced mid-hash settles on retry and reads the full new content via the same handle.
    let (dir, path, path_str) = temp_file("retry", &vec![0x11; 100_000]);
    let (cache, attempt) = (Mutex::new(HashCache::default()), Cell::new(0));
    let (v, src, _) = done(through(
        &cache,
        &Metadata,
        &path_str,
        HashVerifyMode::Cached,
        |(f, _): &(fs::File, String)| {
            attempt.set(attempt.get() + 1);
            let res = hash_real(f);
            if attempt.get() == 1 {
                fs::write(&path, vec![0x22; 150_000]).unwrap();
            }
            res
        },
    ));
    assert_eq!((attempt.get(), src), (2, ValueSource::Computed));
    assert_eq!(
        v.flat.unwrap().hashes,
        hash_bytes(&vec![0x22; 150_000], AlgorithmSet::DEFAULT)
    );
    fs::remove_dir_all(&dir).unwrap();
}
