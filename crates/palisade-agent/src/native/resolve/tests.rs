use std::sync::atomic::{AtomicUsize, Ordering};

use palisade_core::platform::UtcTime;
use palisade_policy::model::Criterion;

use super::*;
use crate::comms::tests::inventory_signing::{fixture, timestamped_pe};
use crate::inventory::entry::{Discovery, EntryKey, InvEntry};
use crate::inventory::store::{InventoryStore as _, MemoryStore};
use crate::native::tool::tests::temp;
use crate::platform::SystemClock;
use crate::telemetry::eval::FsFileIdentifier;

/// The real identifier, counting the files it opens.
#[derive(Debug)]
struct Counting(FsFileIdentifier, AtomicUsize);

impl Counting {
    fn new() -> Self {
        Self(
            FsFileIdentifier::new(Arc::new(SystemClock)),
            AtomicUsize::new(0),
        )
    }
    fn opened(&self) -> usize {
        self.1.load(Ordering::Relaxed)
    }
}

impl FileIdentifier for Counting {
    fn identify(&self, path: &str, tiers: Tiers, admins: &AdminSids) -> Option<FileIdentity> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.identify(path, tiers, admins)
    }
}

fn inventory(entries: &[(&str, IdentitySummary)]) -> InventoryFiles {
    let mut store = MemoryStore::default();
    for (n, (path, identity)) in entries.iter().enumerate() {
        let mut e = InvEntry::new(
            EntryKey {
                volume_serial: 1,
                file_id: [u8::try_from(n).unwrap(); 16],
            },
            (*path).to_owned(),
            UtcTime(0),
            Discovery::InitialScan,
        );
        e.stale = false;
        e.identity = Some(identity.clone());
        store.put(e).unwrap();
    }
    InventoryFiles::new(Arc::new(Mutex::new(store)))
}

fn sha(bytes: &[u8]) -> String {
    crate::native::rollback::sha256_lower(bytes)
}

fn is(field: Field, value: &str) -> Match {
    Match::Criterion(Criterion::new(field, Operator::Equals, [value]))
}

#[test]
fn a_file_is_found_by_content_in_the_inventory_or_after_a_block() {
    let dir = temp("resolve");
    let (known, blocked) = (dir.join("known.ps1"), dir.join("blocked.ps1"));
    std::fs::write(&known, b"Get-Date").unwrap();
    std::fs::write(&blocked, b"Get-Item .").unwrap();
    let summary = |bytes: &[u8]| IdentitySummary {
        sha256: Some(sha(bytes)),
        executable_content: Some(true),
        ..IdentitySummary::default()
    };
    let files = inventory(&[(known.to_str().unwrap(), summary(b"Get-Date"))]);
    let (identifier, cache) = (Counting::new(), FileCache::default());
    let find = |hash: &str| {
        DeviceFiles::new(&files, &identifier, BTreeMap::new(), &cache).by_content(hash)
    };

    let record = find(&sha(b"Get-Date")).unwrap();
    assert!(record.is_script_or_non_pe);
    assert_eq!(record.flat_sha256, Some(sha(b"Get-Date")));
    assert!(find(&sha(b"Get-Date")).is_some());
    assert_eq!(identifier.opened(), 1, "the identity is kept");

    assert!(find(&sha(b"Get-Item .")).is_none());
    cache.saw(blocked.to_str().unwrap().to_owned());
    assert!(find(&sha(b"Get-Item .")).is_some());

    // A stopped file that did not change is not read again.
    let opened = identifier.opened();
    assert!(find(&sha(b"absent")).is_none());
    assert_eq!(identifier.opened(), opened);
    // The inventory is behind: the file at that path is another one now.
    std::fs::write(&known, b"Get-Process").unwrap();
    let fresh = FileCache::default();
    let device = DeviceFiles::new(&files, &identifier, BTreeMap::new(), &fresh);
    assert!(device.by_content(&sha(b"Get-Date")).is_none());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn what_is_known_survives_a_restart_and_the_file() {
    let dir = temp("kept");
    let path = dir.join("tool.ps1");
    std::fs::write(&path, b"Get-Date").unwrap();
    let (files, identifier) = (inventory(&[]), Counting::new());
    let find = |cache: &FileCache, hash: &str| {
        DeviceFiles::new(&files, &identifier, BTreeMap::new(), cache).by_content(hash)
    };
    let cache = FileCache::open(dir.join("files.json"));
    assert!(cache.saw(path.to_str().unwrap().to_owned()));
    assert!(!cache.saw(path.to_str().unwrap().to_owned()));
    let record = find(&cache, &sha(b"Get-Date"));
    assert!(record.is_some());
    cache.save();

    std::fs::remove_file(&path).unwrap();
    let cache = FileCache::open(dir.join("files.json"));
    // Another policy may trust other signers, but a hash stays a hash.
    cache.for_policy(Some("next"));
    assert_eq!(find(&cache, &sha(b"Get-Date")), record);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_publisher_counts_only_when_the_policy_trusts_the_signature() {
    let dir = temp("publisher");
    let path = dir.join("signed.ps1");
    std::fs::write(&path, b"Get-Date").unwrap();
    // The inventory believed the signature once; the file itself has none.
    let files = inventory(&[
        (
            path.to_str().unwrap(),
            IdentitySummary {
                sha256: Some(sha(b"Get-Date")),
                signer: Some("Example Ltd".to_owned()),
                ..IdentitySummary::default()
            },
        ),
        (
            "/nowhere/else.exe",
            IdentitySummary {
                sha256: Some(sha(b"else")),
                signer: Some("Other Ltd".to_owned()),
                ..IdentitySummary::default()
            },
        ),
    ]);
    let (identifier, cache) = (Counting::new(), FileCache::default());
    let device = DeviceFiles::new(&files, &identifier, BTreeMap::new(), &cache);
    let publisher = is(Field::SignerPublisher, "Example Ltd");
    assert!(
        device
            .matching(ActionKind::Allow, &publisher)
            .files
            .is_empty()
    );
    assert_eq!(identifier.opened(), 1, "only the candidate is opened");
    // Nothing narrows this down, so no file is opened for it.
    let version = Match::Criterion(Criterion::new(
        Field::MetaFileVersion,
        Operator::VersionGe,
        ["1.0"],
    ));
    assert!(
        device
            .matching(ActionKind::Allow, &version)
            .files
            .is_empty()
    );
    assert_eq!(identifier.opened(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Judges signatures by the fixture's root, as a policy's `file_signing` does.
#[derive(Debug)]
struct Trusting(bool);

impl FileIdentifier for Trusting {
    fn identify(&self, path: &str, tiers: Tiers, _: &AdminSids) -> Option<FileIdentity> {
        use palisade_fileid::authenticode::TrustConfig;
        use palisade_fileid::identity::{IdentityContext, identify};
        let mut trust = [TrustConfig::default(), TrustConfig::default()];
        if self.0 {
            for (trust, root) in trust.iter_mut().zip(["root.der", "tsa-root.der"]) {
                trust.add_anchor(root, &fixture(root)).unwrap();
            }
        }
        let ctx = IdentityContext {
            code_trust: &trust[0],
            tsa_trust: &trust[1],
            catalogs: None,
            revocation: &palisade_fileid::authenticode::RevocationSet::default(),
            validity: &palisade_fileid::authenticode::ValidityPolicy::default(),
            now: 1_798_074_000,
            clock_floor: None,
            protected: &palisade_fileid::identity::ProtectedList::default(),
            known_folders: None,
            flat_algorithms: palisade_fileid::hash::AlgorithmSet::default(),
            hash_options: palisade_fileid::hash::HashOptions::default(),
            max_in_memory: 1 << 24,
            content_rules: None,
            admin_sids: None,
        };
        identify(std::path::Path::new(path), tiers, &ctx).ok()
    }
}

#[test]
fn a_blocked_program_is_found_by_the_publisher_inside_it() {
    let dir = temp("signed");
    let path = dir.join("signed.exe");
    std::fs::write(&path, timestamped_pe()).unwrap();
    let files = inventory(&[]);
    let find = |trusted: bool, tree: &Match| {
        let cache = FileCache::default();
        cache.saw(path.to_str().unwrap().to_owned());
        let identifier = Trusting(trusted);
        DeviceFiles::new(&files, &identifier, BTreeMap::new(), &cache)
            .matching(ActionKind::Allow, tree)
            .files
    };
    let name = {
        let id = Trusting(true)
            .identify(
                path.to_str().unwrap(),
                Tiers::only(Tier::Trust),
                &AdminSids::default(),
            )
            .unwrap();
        record_of(&id).leaf_cn.unwrap()
    };
    let publisher = is(Field::SignerPublisher, &name);
    let found = find(true, &publisher);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].signer_roots.len(), 1);
    // The same name from a certificate the policy does not trust.
    assert!(find(false, &publisher).is_empty());
    // A catalog could name more signers, so the absence of one is unknown.
    let not_other = Match::Not(Box::new(is(Field::SignerPublisher, "Other Ltd")));
    assert!(find(true, &Match::All(vec![publisher, not_other])).is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Files made from one signed program: each has the content its path names,
/// and a second signature by another publisher.
#[derive(Debug)]
struct Many {
    signed: FileIdentity,
    opened: AtomicUsize,
}

const OTHER: &str = "Second Ltd";

impl Many {
    fn new() -> Self {
        let dir = temp("many");
        let path = dir.join("signed.exe");
        std::fs::write(&path, timestamped_pe()).unwrap();
        let tiers = [Tier::Classify, Tier::Hash, Tier::Trust, Tier::Deep]
            .into_iter()
            .fold(Tiers::only(Tier::Stat), |t, x| t.union(Tiers::only(x)));
        let mut signed = Trusting(true)
            .identify(path.to_str().unwrap(), tiers, &AdminSids::default())
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        let palisade_fileid::identity::Field::Computed(signatures) = &mut signed.signatures else {
            panic!("no signatures")
        };
        let mut other = signatures[0].clone();
        let chain = other.chain.as_mut().unwrap();
        let named = [chain.leaf.as_mut().unwrap(), &mut chain.certs[0]];
        for leaf in named {
            leaf.subject_cn = Some(OTHER.to_owned());
        }
        for cert in chain.leaf.iter_mut().chain(&mut chain.pca) {
            cert.tbs_hash = Some("cd".repeat(32));
        }
        signatures.push(other);
        Self {
            signed,
            opened: AtomicUsize::new(0),
        }
    }

    fn name(&self) -> String {
        record_of(&self.signed).leaf_cn.unwrap()
    }
}

fn content_of(path: &str) -> String {
    sha(path.as_bytes())
}

impl FileIdentifier for Many {
    fn identify(&self, path: &str, _: Tiers, _: &AdminSids) -> Option<FileIdentity> {
        self.opened.fetch_add(1, Ordering::Relaxed);
        if path.contains("broken") {
            return None;
        }
        let mut id = self.signed.clone();
        if let palisade_fileid::identity::Field::Computed(hashes) = &mut id.hashes {
            hashes.sha256 = Some(content_of(path));
        }
        Some(id)
    }
}

#[test]
fn each_publisher_of_a_file_is_found_with_its_own_certificate() {
    let many = Many::new();
    let first = many.name();
    let summary = IdentitySummary::from_identity(&many.signed);
    assert_eq!(summary.signer.as_deref(), Some(first.as_str()));
    assert_eq!(summary.publishers, [OTHER]);
    let files = inventory(&[(
        "/apps/dual.exe",
        IdentitySummary {
            sha256: Some(content_of("/apps/dual.exe")),
            ..summary
        },
    )]);
    let roots = |publisher: &str| {
        let cache = FileCache::default();
        let device = DeviceFiles::new(&files, &many, BTreeMap::new(), &cache);
        let tree = is(Field::SignerPublisher, publisher);
        let found = device.matching(ActionKind::Allow, &tree).files;
        assert_eq!(found.len(), 1, "{publisher}");
        found[0].signer_roots.clone()
    };
    assert_eq!(roots(OTHER), ["cd".repeat(32)]);
    let other = roots(&first);
    assert!(other.len() == 1 && other[0] != "cd".repeat(32));
}

#[test]
fn a_rule_with_many_files_gets_them_all_in_the_end() {
    let many = Many::new();
    let publisher = many.name();
    let mut store = MemoryStore::default();
    let total = MAX_OPENED + 88;
    for n in 0..=total {
        let path = if n == 0 {
            "/apps/broken.exe".to_owned()
        } else {
            format!("/apps/{n}.exe")
        };
        let mut file_id = [0; 16];
        file_id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
        let key = EntryKey {
            volume_serial: 1,
            file_id,
        };
        let sha256 = Some(content_of(&path));
        let mut entry = InvEntry::new(key, path, UtcTime(0), Discovery::InitialScan);
        entry.stale = false;
        entry.identity = Some(IdentitySummary {
            sha256,
            signer: Some(publisher.clone()),
            ..IdentitySummary::default()
        });
        store.put(entry).unwrap();
    }
    let files = InventoryFiles::new(Arc::new(Mutex::new(store)));
    let cache = FileCache::default();
    let tree = is(Field::SignerPublisher, &publisher);
    let round = || {
        let device = DeviceFiles::new(&files, &many, BTreeMap::new(), &cache);
        let found = device.matching(ActionKind::Allow, &tree);
        assert!(!found.capped);
        let opened = many.opened.swap(0, Ordering::Relaxed);
        (found.files.len(), device.is_complete(), opened)
    };
    let (found, complete, opened) = round();
    assert!((MAX_OPENED - 1..=MAX_OPENED).contains(&found));
    assert!(!complete && opened == MAX_OPENED);
    // The next goes on where this one stopped, and is then done.
    let (found, complete, opened) = round();
    assert!(found == total && complete);
    assert!(opened <= 90, "{opened}");
    // The file that cannot be read is tried again, and holds nothing up.
    assert_eq!(round(), (total, true, 1));
}
