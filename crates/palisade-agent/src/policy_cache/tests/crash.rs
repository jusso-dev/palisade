//! Interrupt a genuine cache writer while it holds the transaction lock.

use super::*;
use std::{
    io,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const FIXTURE_DIR: &str = "PALISADE_TEST_INTERRUPTED_ACTIVATION_DIR";
const STOP_AT: &str = "PALISADE_TEST_INTERRUPTED_ACTIVATION_PHASE";

#[derive(Debug)]
struct PauseRecordWrite {
    store: FileRecordStore,
    dir: PathBuf,
    calls: AtomicUsize,
    pause: usize,
}

impl RecordStore for PauseRecordWrite {
    fn read(&self) -> Vec<Option<Vec<u8>>> {
        self.store.read()
    }

    fn write(&self, sealed: &[u8]) -> io::Result<()> {
        if self.calls.fetch_add(1, Ordering::Relaxed) + 1 == self.pause {
            fs::write(self.dir.join("ready"), [])?;
            // The parent kills and joins this process. Bound the wait if
            // the parent exits early.
            thread::sleep(Duration::from_secs(30));
            return Err(io::Error::new(io::ErrorKind::TimedOut, "parent exited"));
        }
        self.store.write(sealed)
    }
}

#[test]
fn worker() {
    let Some(dir) = std::env::var_os(FIXTURE_DIR).map(PathBuf::from) else {
        return;
    };
    let phase = std::env::var(STOP_AT).unwrap().parse().unwrap();
    let public =
        palisade_proto::pki::PublicKey::from_spki_der(&fs::read(dir.join("public")).unwrap())
            .unwrap();
    let mut set = TrustSet::new(1, ts(T0), &[SignatureAlgorithm::Ed25519]).unwrap();
    set.add_policy_key(
        TrustedKey::new(
            public,
            KeyPurpose::PolicySigning,
            SignatureAlgorithm::Ed25519,
            KeyStatus::Active,
            validity(),
        )
        .unwrap(),
    )
    .unwrap();
    let records = PauseRecordWrite {
        store: FileRecordStore::open(dir.join("record")).unwrap(),
        dir: dir.clone(),
        calls: AtomicUsize::new(0),
        pause: phase,
    };
    let mut setup = setup(&dir, Box::new(records), EffectiveMode::ENFORCE);
    setup.verifier = Box::new(SignedEnvelopes::new(Arc::new(ArcSwap::from_pointee(set))));
    let cache = PolicyCache::new(setup);
    cache.load_startup(ts(T0));
    assert_eq!(version(&cache), 1);
    cache
        .activate(&fs::read(dir.join("candidate")).unwrap(), ts(T0))
        .unwrap();
    panic!("parent failed to interrupt activation");
}

#[test]
fn terminating_the_writer_before_and_after_rename_recovers_a_verified_policy() {
    for (phase, expected) in [(1, 1), (2, 2)] {
        let dir = TempDir::new("process-interruption");
        let (cache, _) = started(dir.path());
        cache.activate(&signed(1), ts(T0)).unwrap();
        let public = keys().signer.public_key(&keys().listed).unwrap();
        fs::write(dir.path().join("public"), public.spki_der()).unwrap();
        fs::write(dir.path().join("candidate"), signed(2)).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "policy_cache::tests::crash::worker",
                "--nocapture",
            ])
            .env(FIXTURE_DIR, dir.path())
            .env(STOP_AT, phase.to_string())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !dir.path().join("ready").exists() {
            assert!(child.try_wait().unwrap().is_none(), "writer exited early");
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("writer did not reach phase {phase}");
            }
            thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let (recovered, _) = started(dir.path());
        assert_eq!(version(&recovered), expected);
        assert_eq!(decide(&recovered.current(), 'b').0, Verdict2::Blocked);
        // The recovered store remains writable and enforces forward-only updates.
        recovered.activate(&signed(3), ts(T0)).unwrap();
        assert!(recovered.activate(&signed(1), ts(T0)).is_err());
    }
}
