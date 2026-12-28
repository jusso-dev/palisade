//! Local TUF repository integration tests covering the full TUF attack list,
//! chained root key rotation (`v1 -> v2 -> v3`), Authenticode publisher SPKI
//! pinning, and dual-gated `#222` downgrade authorisation (#226).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use palisade_agent::update::{
    Blocked, DeviceState, Downloader, Installer, Mode, RecordingSignalSink, Staging, TufBlocked,
    TufDownloadOutcome, TufPlanInput, TufStaging, UpdatePolicy, download_and_verify_tuf,
    install_tuf, plan_tuf,
};
use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp, Uuid7};
use palisade_proto::pki::unlock::{Claims, Operation, Operations, UnlockToken};
use palisade_proto::pki::{
    KeyPurpose, KeyStatus, SignatureAlgorithm, Signer as _, SkewTolerance, SoftwareSigner,
    TrustSet, TrustedKey, Validity,
};
use palisade_proto::update::publisher::{
    PinMatchKind, PublisherPinError, extract_authenticode_spkis,
};
use palisade_proto::update::tuf::{
    DEFAULT_TIMESTAMP_LIFETIME_MICROS, EVENT_METADATA_STALE, MAX_TUF_ROOT_BYTES,
    MAX_TUF_SNAPSHOT_BYTES, MAX_TUF_TARGETS_BYTES, MAX_TUF_TIMESTAMP_BYTES, MetaFileRef,
    RoleDelegation, RootMetadata, RootRoles, SignedTufMetadata, SnapshotMetadata, TUF_SPEC_VERSION,
    TargetEntry, TargetsMetadata, TimestampMetadata, TufChannel, TufClientState,
    TufDowngradeBinding, TufError, TufKeyPair, TufMetadataBundle, TufPlatform, TufRole,
    open_pinned_root, verify_root_chain,
};
use palisade_proto::update::{
    AgentVersion, Arch, PackageDigests, UpdateError, UpdateManifest, UpdateOffer,
};

const SIGNED_MSI: &[u8] =
    include_bytes!("../../palisade-fileid/tests/fixtures/installer/product-sha256.msi");
const UNSIGNED_MSI: &[u8] =
    include_bytes!("../../palisade-fileid/tests/fixtures/installer/product.msi");

const DAY_MICROS: i64 = 86_400 * 1_000_000;
const BASE_MICROS: i64 = 1_800_000_000_000_000;

fn ts(offset_days: i64) -> Timestamp {
    Timestamp::from_unix_micros(BASE_MICROS + offset_days * DAY_MICROS).unwrap()
}

fn ver(s: &str) -> AgentVersion {
    s.parse().unwrap()
}

fn device_state() -> DeviceState {
    DeviceState {
        local_time: Some((1, 10)),
        free_disk: 10 * 1024 * 1024,
        battery_pct: Some(90),
        on_mains: true,
        reboot_pending: false,
        do_not_disturb: false,
    }
}

fn auto_policy() -> UpdatePolicy {
    UpdatePolicy {
        mode: Mode::Auto,
        windows: Vec::new(),
        min_battery_pct: 30,
        commit_timeout: Duration::from_secs(600),
        ..UpdatePolicy::default()
    }
}

struct LocalTufRepo {
    root_keys: Vec<TufKeyPair>,
    targets_key: TufKeyPair,
    snapshot_key: TufKeyPair,
    timestamp_key: TufKeyPair,
    publisher_spki: Sha256Hex,
    root_doc: RootMetadata,
    root_bytes: Vec<u8>,
}

impl LocalTufRepo {
    fn new(alg: SignatureAlgorithm) -> Self {
        let root_keys = vec![
            TufKeyPair::generate(alg).unwrap(),
            TufKeyPair::generate(alg).unwrap(),
            TufKeyPair::generate(alg).unwrap(),
        ];
        let targets_key = TufKeyPair::generate(alg).unwrap();
        let snapshot_key = TufKeyPair::generate(alg).unwrap();
        let timestamp_key = TufKeyPair::generate(alg).unwrap();
        let publisher_spki = extract_authenticode_spkis(SIGNED_MSI)
            .unwrap()
            .leaf_spki_sha256;

        let all_pub: Vec<_> = root_keys
            .iter()
            .chain([&targets_key, &snapshot_key, &timestamp_key])
            .map(|k| k.public_key().clone())
            .collect();
        let root_kids: Vec<_> = root_keys.iter().map(TufKeyPair::kid).collect();
        let roles = RootRoles {
            root: RoleDelegation::new(&root_kids, 2).unwrap(),
            targets: RoleDelegation::new(&[targets_key.kid()], 1).unwrap(),
            snapshot: RoleDelegation::new(&[snapshot_key.kid()], 1).unwrap(),
            timestamp: RoleDelegation::new(&[timestamp_key.kid()], 1).unwrap(),
        };
        let root_doc =
            RootMetadata::new(1, ts(0), ts(365), &all_pub, roles, vec![publisher_spki]).unwrap();
        let root_bytes =
            SignedTufMetadata::sign(TufRole::Root, &root_doc, &[&root_keys[0], &root_keys[1]])
                .unwrap()
                .encode(TufRole::Root)
                .unwrap();

        Self {
            root_keys,
            targets_key,
            snapshot_key,
            timestamp_key,
            publisher_spki,
            root_doc,
            root_bytes,
        }
    }

    fn publish(
        &self,
        targets_version: u64,
        snapshot_version: u64,
        timestamp_version: u64,
        targets: Vec<TargetEntry>,
        timestamp_issued: Timestamp,
        timestamp_expires: Timestamp,
    ) -> PublishedMeta {
        let targets_doc = TargetsMetadata {
            spec_version: TUF_SPEC_VERSION,
            role: TufRole::Targets,
            version: targets_version,
            issued_at: ts(0),
            expires_at: ts(90),
            targets: BoundedVec::new(targets).unwrap(),
        };
        let targets_bytes =
            SignedTufMetadata::sign(TufRole::Targets, &targets_doc, &[&self.targets_key])
                .unwrap()
                .encode(TufRole::Targets)
                .unwrap();

        let snapshot_doc = SnapshotMetadata {
            spec_version: TUF_SPEC_VERSION,
            role: TufRole::Snapshot,
            version: snapshot_version,
            issued_at: ts(0),
            expires_at: ts(30),
            targets: MetaFileRef::of(TufRole::Targets, targets_version, &targets_bytes).unwrap(),
        };
        let snapshot_bytes =
            SignedTufMetadata::sign(TufRole::Snapshot, &snapshot_doc, &[&self.snapshot_key])
                .unwrap()
                .encode(TufRole::Snapshot)
                .unwrap();

        let timestamp_doc = TimestampMetadata {
            spec_version: TUF_SPEC_VERSION,
            role: TufRole::Timestamp,
            version: timestamp_version,
            issued_at: timestamp_issued,
            expires_at: timestamp_expires,
            snapshot: MetaFileRef::of(TufRole::Snapshot, snapshot_version, &snapshot_bytes)
                .unwrap(),
        };
        let timestamp_bytes =
            SignedTufMetadata::sign(TufRole::Timestamp, &timestamp_doc, &[&self.timestamp_key])
                .unwrap()
                .encode(TufRole::Timestamp)
                .unwrap();

        PublishedMeta {
            targets_bytes,
            snapshot_bytes,
            timestamp_bytes,
        }
    }

    fn target_entry(
        name: &str,
        bytes: &[u8],
        version: &str,
        min_from: &str,
        allow_downgrade: bool,
    ) -> TargetEntry {
        let digests = PackageDigests::of(bytes);
        TargetEntry {
            name: Text::new(name.to_owned()).unwrap(),
            length: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            version: ver(version),
            platform: TufPlatform::WindowsX64,
            channel: TufChannel::Stable,
            min_from_version: ver(min_from),
            allow_downgrade,
            requires_reboot: false,
            release_notes_url: None,
            publisher_spki_pins: BoundedVec::default(),
        }
    }
}

struct PublishedMeta {
    targets_bytes: Vec<u8>,
    snapshot_bytes: Vec<u8>,
    timestamp_bytes: Vec<u8>,
}

struct MemStaging(Vec<u8>);

impl Staging for MemStaging {
    fn len(&self) -> u64 {
        u64::try_from(self.0.len()).unwrap()
    }

    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn digests(&self) -> std::io::Result<PackageDigests> {
        Ok(PackageDigests::of(&self.0))
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

impl TufStaging for MemStaging {
    fn read_staged_bytes(&self, max_bytes: u64) -> std::io::Result<Vec<u8>> {
        if self.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "staged package exceeded declared length",
            ));
        }
        Ok(self.0.clone())
    }
}

struct SliceDownloader {
    bytes: Vec<u8>,
    chunk: usize,
    extra_tail: Vec<u8>,
}

impl Downloader for SliceDownloader {
    async fn fetch(&self, offset: u64, max: usize) -> Result<Vec<u8>, String> {
        let start = usize::try_from(offset).unwrap();
        let end = (start + max.min(self.chunk)).min(self.bytes.len());
        let mut out = self.bytes[start..end].to_vec();
        if end == self.bytes.len() && !self.extra_tail.is_empty() {
            out.extend_from_slice(&self.extra_tail);
        }
        Ok(out)
    }
}

struct RecordingInstaller {
    installed: Vec<AgentVersion>,
}

impl Installer for RecordingInstaller {
    fn install(&mut self, manifest: &UpdateManifest) -> Result<(), String> {
        self.installed.push(manifest.version);
        Ok(())
    }

    fn roll_back(&mut self) -> Result<(), String> {
        Ok(())
    }
}

fn uuid7(seed: u8) -> Uuid7 {
    let mut b = [seed; 16];
    b[6] = 0x70 | (seed & 0x0f);
    b[8] = 0x80 | (seed & 0x3f);
    Uuid7::from_bytes(b).unwrap()
}

fn make_offer(version: &str) -> UpdateOffer {
    UpdateOffer {
        version: ver(version),
        rollout: uuid7(1),
        percent: 100,
    }
}

fn make_plan_input<'a>(
    offer: &'a UpdateOffer,
    running: &str,
    bundle: TufMetadataBundle<'a>,
    now: Timestamp,
    trust_set: Option<&'a TrustSet>,
    downgrade_token: Option<&'a UnlockToken>,
) -> TufPlanInput<'a> {
    TufPlanInput {
        offer,
        requested: true,
        device: HostId(uuid7(2)),
        tenant: TenantId(uuid7(3)),
        running: ver(running),
        arch: Some(Arch::X86_64),
        channel: TufChannel::Stable,
        bundle,
        trust_set,
        downgrade_token,
        now,
    }
}

#[tokio::test]
async fn valid_update_and_chained_root_rotation_v1_to_v2_to_v3() {
    let mut repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let pointer = RootMetadata::pointer_for_bytes(1, &repo.root_bytes).unwrap();
    let pinned_v1 = open_pinned_root(&repo.root_bytes, Some(pointer)).unwrap();
    assert_eq!(pinned_v1, repo.root_doc);

    // Rotate v1 -> v2 (replacing root key 0 with new P-384 key r4, threshold 2-of-3).
    let r4 = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
    let v2_root_keys = [&repo.root_keys[1], &repo.root_keys[2], &r4];
    let v2_all_pub: Vec<_> = v2_root_keys
        .iter()
        .copied()
        .chain([&repo.targets_key, &repo.snapshot_key, &repo.timestamp_key])
        .map(|k| k.public_key().clone())
        .collect();
    let v2_roles = RootRoles {
        root: RoleDelegation::new(&v2_root_keys.iter().map(|k| k.kid()).collect::<Vec<_>>(), 2)
            .unwrap(),
        targets: RoleDelegation::new(&[repo.targets_key.kid()], 1).unwrap(),
        snapshot: RoleDelegation::new(&[repo.snapshot_key.kid()], 1).unwrap(),
        timestamp: RoleDelegation::new(&[repo.timestamp_key.kid()], 1).unwrap(),
    };
    let root_v2 = RootMetadata::new(
        2,
        ts(1),
        ts(400),
        &v2_all_pub,
        v2_roles,
        vec![repo.publisher_spki],
    )
    .unwrap();
    // Signed by 2-of-3 old (v1: r0, r1) AND 2-of-3 new (v2: r1, r4).
    let root_v2_bytes = SignedTufMetadata::sign(
        TufRole::Root,
        &root_v2,
        &[&repo.root_keys[0], &repo.root_keys[1], &r4],
    )
    .unwrap()
    .encode(TufRole::Root)
    .unwrap();

    // Rotate v2 -> v3 switching to Ed25519 offline maintainer keys (2-of-3)!
    let ed1 = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
    let ed2 = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
    let ed3 = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
    let new_targets = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
    let new_snapshot = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
    let new_timestamp = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
    let v3_all_pub = vec![
        ed1.public_key().clone(),
        ed2.public_key().clone(),
        ed3.public_key().clone(),
        new_targets.public_key().clone(),
        new_snapshot.public_key().clone(),
        new_timestamp.public_key().clone(),
    ];
    let v3_roles = RootRoles {
        root: RoleDelegation::new(&[ed1.kid(), ed2.kid(), ed3.kid()], 2).unwrap(),
        targets: RoleDelegation::new(&[new_targets.kid()], 1).unwrap(),
        snapshot: RoleDelegation::new(&[new_snapshot.kid()], 1).unwrap(),
        timestamp: RoleDelegation::new(&[new_timestamp.kid()], 1).unwrap(),
    };
    let root_v3 = RootMetadata::new(
        3,
        ts(2),
        ts(500),
        &v3_all_pub,
        v3_roles,
        vec![repo.publisher_spki],
    )
    .unwrap();
    // Signed by 2-of-3 old (v2: r2, r4) AND 2-of-3 new (v3: ed1, ed2).
    let root_v3_bytes = SignedTufMetadata::sign(
        TufRole::Root,
        &root_v3,
        &[&repo.root_keys[2], &r4, &ed1, &ed2],
    )
    .unwrap()
    .encode(TufRole::Root)
    .unwrap();

    // Reject skipped version v1 -> v3 without v2!
    assert_eq!(
        verify_root_chain(
            &pinned_v1,
            &[root_v3_bytes.as_slice()],
            ts(3),
            SkewTolerance::DEFAULT
        ),
        Err(TufError::RootChainGap {
            expected: 2,
            found: 3
        })
    );
    // Reject rotation missing old root threshold (signed only by new keys)!
    let v2_only_new = SignedTufMetadata::sign(TufRole::Root, &root_v2, &[&repo.root_keys[1], &r4])
        .unwrap()
        .encode(TufRole::Root)
        .unwrap();
    assert_eq!(
        verify_root_chain(
            &pinned_v1,
            &[v2_only_new.as_slice()],
            ts(3),
            SkewTolerance::DEFAULT
        ),
        Err(TufError::NotEnoughSignatures(TufRole::Root))
    );

    // Publish metadata signed under the rotated v3 Ed25519 keys.
    repo.targets_key = new_targets;
    repo.snapshot_key = new_snapshot;
    repo.timestamp_key = new_timestamp;
    let published = repo.publish(
        1,
        1,
        1,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.0-x64.msi",
            SIGNED_MSI,
            "0.2.0",
            "0.1.0",
            false,
        )],
        ts(3),
        Timestamp::from_unix_micros(ts(3).unix_micros() + DEFAULT_TIMESTAMP_LIFETIME_MICROS)
            .unwrap(),
    );

    let mut client = TufClientState::new(pinned_v1).unwrap();
    let offer = make_offer("0.2.0");
    let chain = [root_v2_bytes.as_slice(), root_v3_bytes.as_slice()];
    let bundle = TufMetadataBundle {
        root_chain: &chain,
        timestamp: &published.timestamp_bytes,
        snapshot: &published.snapshot_bytes,
        targets: &published.targets_bytes,
    };
    let input = make_plan_input(&offer, "0.1.0", bundle, ts(4), None, None);
    let mut sink = RecordingSignalSink::new();
    let planned = plan_tuf(
        &auto_policy(),
        &device_state(),
        &mut client,
        &input,
        &mut sink,
    )
    .unwrap()
    .expect("update should be planned");
    assert_eq!(client.root.version, 3);
    assert!(sink.signals().is_empty());

    let mut staging = MemStaging(Vec::new());
    let downloader = SliceDownloader {
        bytes: SIGNED_MSI.to_vec(),
        chunk: 4096,
        extra_tail: Vec::new(),
    };
    let outcome =
        download_and_verify_tuf(&planned, &[], &mut staging, &downloader, &mut sink).await;
    match outcome {
        TufDownloadOutcome::Verified(pub_info) => {
            assert_eq!(pub_info.matched_pin, repo.publisher_spki);
            assert_eq!(pub_info.match_kind, PinMatchKind::Leaf);
        }
        other => panic!("expected verified download, got {other:?}"),
    }

    let mut installer = RecordingInstaller {
        installed: Vec::new(),
    };
    let pre_install_pub = install_tuf(&planned, &[], &mut staging, &mut installer).unwrap();
    assert_eq!(pre_install_pub.matched_pin, repo.publisher_spki);
    assert_eq!(installer.installed, vec![ver("0.2.0")]);
}

#[tokio::test]
async fn hash_mismatch_and_pre_install_toctou_swap_are_rejected() {
    let repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let published = repo.publish(
        1,
        1,
        1,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.0-x64.msi",
            SIGNED_MSI,
            "0.2.0",
            "0.1.0",
            false,
        )],
        ts(0),
        ts(7),
    );
    let mut client = TufClientState::new(repo.root_doc.clone()).unwrap();
    let offer = make_offer("0.2.0");
    let bundle = TufMetadataBundle {
        root_chain: &[],
        timestamp: &published.timestamp_bytes,
        snapshot: &published.snapshot_bytes,
        targets: &published.targets_bytes,
    };
    let input = make_plan_input(&offer, "0.1.0", bundle, ts(1), None, None);
    let mut sink = RecordingSignalSink::new();
    let planned = plan_tuf(
        &auto_policy(),
        &device_state(),
        &mut client,
        &input,
        &mut sink,
    )
    .unwrap()
    .unwrap();

    // Flip one byte in the served package -> rejected and staging cleared.
    let mut tampered = SIGNED_MSI.to_vec();
    *tampered.last_mut().unwrap() ^= 0x01;
    let mut staging = MemStaging(Vec::new());
    let bad_dl = SliceDownloader {
        bytes: tampered,
        chunk: 4096,
        extra_tail: Vec::new(),
    };
    assert_eq!(
        download_and_verify_tuf(&planned, &[], &mut staging, &bad_dl, &mut sink).await,
        TufDownloadOutcome::Corrupt
    );
    assert!(staging.is_empty());

    // Download genuine bytes, then tamper on disk before install -> caught by install_tuf.
    let good_dl = SliceDownloader {
        bytes: SIGNED_MSI.to_vec(),
        chunk: 4096,
        extra_tail: Vec::new(),
    };
    assert!(matches!(
        download_and_verify_tuf(&planned, &[], &mut staging, &good_dl, &mut sink).await,
        TufDownloadOutcome::Verified(_)
    ));
    staging.0[0] ^= 0xff;
    let mut installer = RecordingInstaller {
        installed: Vec::new(),
    };
    assert!(install_tuf(&planned, &[], &mut staging, &mut installer).is_err());
    assert!(installer.installed.is_empty());
    assert!(staging.is_empty());
}

#[test]
fn rollback_and_equivocation_attacks_are_refused_across_all_roles() {
    let repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let t_entry = LocalTufRepo::target_entry(
        "Palisade-0.2.0-x64.msi",
        SIGNED_MSI,
        "0.2.0",
        "0.1.0",
        false,
    );
    let initial = repo.publish(3, 4, 5, vec![t_entry.clone()], ts(0), ts(7));

    let mut client = TufClientState::new(repo.root_doc.clone()).unwrap();
    let bundle = TufMetadataBundle {
        root_chain: &[],
        timestamp: &initial.timestamp_bytes,
        snapshot: &initial.snapshot_bytes,
        targets: &initial.targets_bytes,
    };
    client
        .verify_and_advance(&bundle, ts(1), SkewTolerance::DEFAULT)
        .unwrap();

    // 1. Older timestamp version (v4 < v5).
    let older_ts = repo.publish(3, 4, 4, vec![t_entry.clone()], ts(0), ts(7));
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &older_ts.timestamp_bytes,
                snapshot: &older_ts.snapshot_bytes,
                targets: &older_ts.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::Rollback(TufRole::Timestamp))
    );

    // 2. Older snapshot version (v3 < v4), even under a newer timestamp v6.
    let older_snap = repo.publish(3, 3, 6, vec![t_entry.clone()], ts(0), ts(7));
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &older_snap.timestamp_bytes,
                snapshot: &older_snap.snapshot_bytes,
                targets: &older_snap.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::Rollback(TufRole::Snapshot))
    );

    // 3. Older targets version (v2 < v3), even under newer timestamp v6 & snapshot v5.
    let older_targets = repo.publish(2, 5, 6, vec![t_entry], ts(0), ts(7));
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &older_targets.timestamp_bytes,
                snapshot: &older_targets.snapshot_bytes,
                targets: &older_targets.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::Rollback(TufRole::Targets))
    );

    // 4. Equivocation: same targets version v3 with different payload bytes.
    let different_target = LocalTufRepo::target_entry(
        "Palisade-0.2.1-x64.msi",
        SIGNED_MSI,
        "0.2.1",
        "0.1.0",
        false,
    );
    let equiv = repo.publish(3, 5, 6, vec![different_target], ts(0), ts(7));
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &equiv.timestamp_bytes,
                snapshot: &equiv.snapshot_bytes,
                targets: &equiv.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::Equivocation(TufRole::Targets))
    );

    // 5. Root rollback (passing v1 again in chain).
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[repo.root_bytes.as_slice()],
                timestamp: &initial.timestamp_bytes,
                snapshot: &initial.snapshot_bytes,
                targets: &initial.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::Rollback(TufRole::Root))
    );
}

#[test]
fn freeze_attack_expired_timestamp_refuses_update_and_raises_metadata_stale() {
    let repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let published = repo.publish(
        1,
        1,
        1,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.0-x64.msi",
            SIGNED_MSI,
            "0.2.0",
            "0.1.0",
            false,
        )],
        ts(0),
        ts(7),
    );
    let mut client = TufClientState::new(repo.root_doc.clone()).unwrap();
    let offer = make_offer("0.2.0");
    let bundle = TufMetadataBundle {
        root_chain: &[],
        timestamp: &published.timestamp_bytes,
        snapshot: &published.snapshot_bytes,
        targets: &published.targets_bytes,
    };
    // Day 8 is past the 7-day timestamp expiry (beyond skew tolerance).
    let input = make_plan_input(&offer, "0.1.0", bundle, ts(8), None, None);
    let mut sink = RecordingSignalSink::new();
    let err = plan_tuf(
        &auto_policy(),
        &device_state(),
        &mut client,
        &input,
        &mut sink,
    )
    .expect_err("expired timestamp must refuse update");
    assert_eq!(err, TufBlocked::MetadataStale);
    assert!(
        sink.has_event(EVENT_METADATA_STALE),
        "must raise update.metadata_stale"
    );
    // Client state was not mutated.
    assert_eq!(client.timestamp_version, 0);
}

#[test]
fn mix_and_match_attack_is_rejected() {
    let repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let set_a = repo.publish(
        1,
        1,
        1,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.0-x64.msi",
            SIGNED_MSI,
            "0.2.0",
            "0.1.0",
            false,
        )],
        ts(0),
        ts(7),
    );
    let set_b = repo.publish(
        2,
        2,
        2,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.3.0-x64.msi",
            SIGNED_MSI,
            "0.3.0",
            "0.1.0",
            false,
        )],
        ts(0),
        ts(7),
    );

    let mut client = TufClientState::new(repo.root_doc.clone()).unwrap();
    // Mix snapshot from set_a with targets from set_b.
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &set_a.timestamp_bytes,
                snapshot: &set_a.snapshot_bytes,
                targets: &set_b.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::MixAndMatch(TufRole::Targets))
    );
    // Mix timestamp from set_a with snapshot from set_b.
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &set_a.timestamp_bytes,
                snapshot: &set_b.snapshot_bytes,
                targets: &set_b.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::MixAndMatch(TufRole::Snapshot))
    );
}

#[tokio::test]
async fn endless_data_attack_on_metadata_and_artefact_is_rejected() {
    let repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let published = repo.publish(
        1,
        1,
        1,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.0-x64.msi",
            SIGNED_MSI,
            "0.2.0",
            "0.1.0",
            false,
        )],
        ts(0),
        ts(7),
    );
    let mut client = TufClientState::new(repo.root_doc.clone()).unwrap();

    // Oversized metadata envelopes rejected before JSON parsing.
    let huge_root = vec![b' '; MAX_TUF_ROOT_BYTES + 1];
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[huge_root.as_slice()],
                timestamp: &published.timestamp_bytes,
                snapshot: &published.snapshot_bytes,
                targets: &published.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::EndlessData(TufRole::Root))
    );
    let huge_ts = vec![b' '; MAX_TUF_TIMESTAMP_BYTES + 1];
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &huge_ts,
                snapshot: &published.snapshot_bytes,
                targets: &published.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::EndlessData(TufRole::Timestamp))
    );
    let huge_snap = vec![b' '; MAX_TUF_SNAPSHOT_BYTES + 1];
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &published.timestamp_bytes,
                snapshot: &huge_snap,
                targets: &published.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::EndlessData(TufRole::Snapshot))
    );
    let huge_targets = vec![b' '; MAX_TUF_TARGETS_BYTES + 1];
    assert_eq!(
        client.verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &published.timestamp_bytes,
                snapshot: &published.snapshot_bytes,
                targets: &huge_targets,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        ),
        Err(TufError::EndlessData(TufRole::Targets))
    );

    // Oversized package stream from Downloader -> rejected with EndlessData.
    let offer = make_offer("0.2.0");
    let bundle = TufMetadataBundle {
        root_chain: &[],
        timestamp: &published.timestamp_bytes,
        snapshot: &published.snapshot_bytes,
        targets: &published.targets_bytes,
    };
    let input = make_plan_input(&offer, "0.1.0", bundle, ts(1), None, None);
    let mut sink = RecordingSignalSink::new();
    let planned = plan_tuf(
        &auto_policy(),
        &device_state(),
        &mut client,
        &input,
        &mut sink,
    )
    .unwrap()
    .unwrap();
    let mut staging = MemStaging(Vec::new());
    let endless_dl = SliceDownloader {
        bytes: SIGNED_MSI.to_vec(),
        chunk: 4096,
        extra_tail: vec![0xaa; 32],
    };
    assert_eq!(
        download_and_verify_tuf(&planned, &[], &mut staging, &endless_dl, &mut sink).await,
        TufDownloadOutcome::EndlessData
    );
    assert!(staging.is_empty());
}

#[tokio::test]
async fn wrong_publisher_spki_pin_and_unsigned_msi_are_rejected() {
    let mut repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let wrong_pin = Sha256Hex::from_bytes([0xde; 32]);
    // Replace root's publisher SPKI pin with a different publisher's SPKI.
    let all_pub: Vec<_> = repo
        .root_keys
        .iter()
        .chain([&repo.targets_key, &repo.snapshot_key, &repo.timestamp_key])
        .map(|k| k.public_key().clone())
        .collect();
    let root_kids: Vec<_> = repo.root_keys.iter().map(TufKeyPair::kid).collect();
    let roles = RootRoles {
        root: RoleDelegation::new(&root_kids, 2).unwrap(),
        targets: RoleDelegation::new(&[repo.targets_key.kid()], 1).unwrap(),
        snapshot: RoleDelegation::new(&[repo.snapshot_key.kid()], 1).unwrap(),
        timestamp: RoleDelegation::new(&[repo.timestamp_key.kid()], 1).unwrap(),
    };
    repo.root_doc = RootMetadata::new(1, ts(0), ts(365), &all_pub, roles, vec![wrong_pin]).unwrap();

    let published = repo.publish(
        1,
        1,
        1,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.0-x64.msi",
            SIGNED_MSI,
            "0.2.0",
            "0.1.0",
            false,
        )],
        ts(0),
        ts(7),
    );
    let mut client = TufClientState::new(repo.root_doc.clone()).unwrap();
    let offer = make_offer("0.2.0");
    let bundle = TufMetadataBundle {
        root_chain: &[],
        timestamp: &published.timestamp_bytes,
        snapshot: &published.snapshot_bytes,
        targets: &published.targets_bytes,
    };
    let input = make_plan_input(&offer, "0.1.0", bundle, ts(1), None, None);
    let mut sink = RecordingSignalSink::new();
    let planned = plan_tuf(
        &auto_policy(),
        &device_state(),
        &mut client,
        &input,
        &mut sink,
    )
    .unwrap()
    .unwrap();

    let mut staging = MemStaging(Vec::new());
    let dl = SliceDownloader {
        bytes: SIGNED_MSI.to_vec(),
        chunk: 4096,
        extra_tail: Vec::new(),
    };
    let outcome = download_and_verify_tuf(&planned, &[], &mut staging, &dl, &mut sink).await;
    assert!(matches!(
        outcome,
        TufDownloadOutcome::PublisherPinRejected(PublisherPinError::PinMismatch { .. })
    ));
    assert!(sink.has_event("update.publisher_pin_rejected"));
    assert!(staging.is_empty());

    // Unsigned MSI is also rejected even if its TUF hashes match!
    let unsigned_pub = repo.publish(
        2,
        2,
        2,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.1-x64.msi",
            UNSIGNED_MSI,
            "0.2.1",
            "0.1.0",
            false,
        )],
        ts(0),
        ts(7),
    );
    let offer2 = make_offer("0.2.1");
    let bundle2 = TufMetadataBundle {
        root_chain: &[],
        timestamp: &unsigned_pub.timestamp_bytes,
        snapshot: &unsigned_pub.snapshot_bytes,
        targets: &unsigned_pub.targets_bytes,
    };
    let input2 = make_plan_input(&offer2, "0.1.0", bundle2, ts(1), None, None);
    let planned2 = plan_tuf(
        &auto_policy(),
        &device_state(),
        &mut client,
        &input2,
        &mut sink,
    )
    .unwrap()
    .unwrap();
    let unsigned_dl = SliceDownloader {
        bytes: UNSIGNED_MSI.to_vec(),
        chunk: 4096,
        extra_tail: Vec::new(),
    };
    assert_eq!(
        download_and_verify_tuf(&planned2, &[], &mut staging, &unsigned_dl, &mut sink).await,
        TufDownloadOutcome::PublisherPinRejected(PublisherPinError::Unsigned)
    );
}

#[test]
fn downgrade_requires_both_allow_downgrade_target_and_222_unlock_token() {
    let repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let device = HostId(uuid7(2));
    let tenant = TenantId(uuid7(3));

    // Build a TrustSet with an unlock-token signing key (#222).
    let mut signer = SoftwareSigner::new();
    let root_ca = signer
        .generate(KeyPurpose::RootCa, SignatureAlgorithm::EcdsaP384Sha384)
        .unwrap();
    let unlock_kid = signer
        .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
        .unwrap();
    let validity = Validity::new(ts(-10), ts(365)).unwrap();
    let mut trust_set = TrustSet::new(
        1,
        ts(0),
        &[
            SignatureAlgorithm::EcdsaP384Sha384,
            SignatureAlgorithm::Ed25519,
        ],
    )
    .unwrap();
    trust_set
        .add_trust_key(
            TrustedKey::new(
                signer.public_key(&root_ca).unwrap(),
                KeyPurpose::RootCa,
                SignatureAlgorithm::EcdsaP384Sha384,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();
    trust_set
        .add_unlock_key(
            TrustedKey::new(
                signer.public_key(&unlock_kid).unwrap(),
                KeyPurpose::UnlockToken,
                SignatureAlgorithm::Ed25519,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();

    let allow_target =
        LocalTufRepo::target_entry("Palisade-0.2.0-x64.msi", SIGNED_MSI, "0.2.0", "0.1.0", true);
    let target_binding_reason = TufDowngradeBinding::from_target(&allow_target).canonical_reason();

    let sign_token = |ops: Operations, target_device: HostId, reason: String| -> UnlockToken {
        let claims = Claims {
            kid: unlock_kid,
            device: target_device,
            tenant,
            ops,
            not_before: ts(0),
            expires: ts(2),
            nonce: [7; 16],
            issuer: uuid7(9),
            single_use: true,
            reason,
            ticket: Some("INC-226".to_owned()),
        };
        UnlockToken::sign(claims, &signer).unwrap()
    };

    let downgrade_token = sign_token(
        Operations::new(&[Operation::Downgrade]).unwrap(),
        device,
        target_binding_reason.clone(),
    );
    let unbound_token = sign_token(
        Operations::new(&[Operation::Downgrade]).unwrap(),
        device,
        "emergency rollback".to_owned(),
    );
    let wrong_op_token = sign_token(
        Operations::new(&[Operation::Maintenance]).unwrap(),
        device,
        target_binding_reason.clone(),
    );
    let wrong_device_token = sign_token(
        Operations::new(&[Operation::Downgrade]).unwrap(),
        HostId(uuid7(0x99)),
        target_binding_reason,
    );

    let offer = make_offer("0.2.0");
    let mut sink = RecordingSignalSink::new();

    // Case 1: allow_downgrade = false, WITH valid #222 downgrade token -> REFUSED.
    let no_flag_pub = repo.publish(
        1,
        1,
        1,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.0-x64.msi",
            SIGNED_MSI,
            "0.2.0",
            "0.1.0",
            false,
        )],
        ts(0),
        ts(7),
    );
    let mut client1 = TufClientState::new(repo.root_doc.clone()).unwrap();
    let input1 = make_plan_input(
        &offer,
        "0.3.0",
        TufMetadataBundle {
            root_chain: &[],
            timestamp: &no_flag_pub.timestamp_bytes,
            snapshot: &no_flag_pub.snapshot_bytes,
            targets: &no_flag_pub.targets_bytes,
        },
        ts(1),
        Some(&trust_set),
        Some(&downgrade_token),
    );
    assert_eq!(
        plan_tuf(
            &auto_policy(),
            &device_state(),
            &mut client1,
            &input1,
            &mut sink
        ),
        Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
    );

    // Prepare allow_downgrade = true metadata.
    let allow_pub = repo.publish(
        2,
        2,
        2,
        vec![LocalTufRepo::target_entry(
            "Palisade-0.2.0-x64.msi",
            SIGNED_MSI,
            "0.2.0",
            "0.1.0",
            true,
        )],
        ts(0),
        ts(7),
    );
    let allow_bundle = TufMetadataBundle {
        root_chain: &[],
        timestamp: &allow_pub.timestamp_bytes,
        snapshot: &allow_pub.snapshot_bytes,
        targets: &allow_pub.targets_bytes,
    };

    // Case 2: allow_downgrade = true, NO token -> REFUSED.
    let mut client2 = TufClientState::new(repo.root_doc.clone()).unwrap();
    let input2 = make_plan_input(&offer, "0.3.0", allow_bundle, ts(1), Some(&trust_set), None);
    assert_eq!(
        plan_tuf(
            &auto_policy(),
            &device_state(),
            &mut client2,
            &input2,
            &mut sink
        ),
        Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
    );

    // Case 3: allow_downgrade = true, token lacks Operation::Downgrade -> REFUSED.
    let mut client3 = TufClientState::new(repo.root_doc.clone()).unwrap();
    let input3 = make_plan_input(
        &offer,
        "0.3.0",
        allow_bundle,
        ts(1),
        Some(&trust_set),
        Some(&wrong_op_token),
    );
    assert_eq!(
        plan_tuf(
            &auto_policy(),
            &device_state(),
            &mut client3,
            &input3,
            &mut sink
        ),
        Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
    );

    // Case 4: allow_downgrade = true, token for wrong device -> REFUSED.
    let mut client4 = TufClientState::new(repo.root_doc.clone()).unwrap();
    let input4 = make_plan_input(
        &offer,
        "0.3.0",
        allow_bundle,
        ts(1),
        Some(&trust_set),
        Some(&wrong_device_token),
    );
    assert_eq!(
        plan_tuf(
            &auto_policy(),
            &device_state(),
            &mut client4,
            &input4,
            &mut sink
        ),
        Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
    );

    // Case 4b: allow_downgrade = true, token unbound to target release -> REFUSED.
    let mut client4b = TufClientState::new(repo.root_doc.clone()).unwrap();
    let input4b = make_plan_input(
        &offer,
        "0.3.0",
        allow_bundle,
        ts(1),
        Some(&trust_set),
        Some(&unbound_token),
    );
    assert_eq!(
        plan_tuf(
            &auto_policy(),
            &device_state(),
            &mut client4b,
            &input4b,
            &mut sink
        ),
        Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
    );

    // Case 5: allow_downgrade = true AND valid target-bound #222 Downgrade token -> ACCEPTED!
    let mut client5 = TufClientState::new(repo.root_doc.clone()).unwrap();
    let input5 = make_plan_input(
        &offer,
        "0.3.0",
        allow_bundle,
        ts(1),
        Some(&trust_set),
        Some(&downgrade_token),
    );
    let planned = plan_tuf(
        &auto_policy(),
        &device_state(),
        &mut client5,
        &input5,
        &mut sink,
    )
    .unwrap()
    .expect("dual-authorised downgrade must succeed");
    assert_eq!(planned.target.version, ver("0.2.0"));

    // Case 6: replaying the exact same single-use downgrade token MUST be refused!
    assert_eq!(
        plan_tuf(
            &auto_policy(),
            &device_state(),
            &mut client5,
            &input5,
            &mut sink
        ),
        Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
    );
}

#[test]
fn targets_metadata_cannot_widen_root_publisher_pins_or_use_traversal_names() {
    let repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let wrong_root_pin = Sha256Hex::from_bytes([0xde; 32]);
    let all_pub: Vec<_> = repo
        .root_keys
        .iter()
        .chain([&repo.targets_key, &repo.snapshot_key, &repo.timestamp_key])
        .map(|k| k.public_key().clone())
        .collect();
    let root_kids: Vec<_> = repo.root_keys.iter().map(TufKeyPair::kid).collect();
    let roles = RootRoles {
        root: RoleDelegation::new(&root_kids, 2).unwrap(),
        targets: RoleDelegation::new(&[repo.targets_key.kid()], 1).unwrap(),
        snapshot: RoleDelegation::new(&[repo.snapshot_key.kid()], 1).unwrap(),
        timestamp: RoleDelegation::new(&[repo.timestamp_key.kid()], 1).unwrap(),
    };
    let pinned_root =
        RootMetadata::new(1, ts(0), ts(365), &all_pub, roles, vec![wrong_root_pin]).unwrap();

    // A compromised `targets` key attempts to append the MSI's leaf SPKI pin to bypass `root`.
    let mut attacker_target = LocalTufRepo::target_entry(
        "Palisade-0.2.0-x64.msi",
        SIGNED_MSI,
        "0.2.0",
        "0.1.0",
        false,
    );
    attacker_target.publisher_spki_pins = BoundedVec::new(vec![repo.publisher_spki]).unwrap();
    assert_eq!(
        attacker_target.effective_publisher_spki_pins(&pinned_root, &[]),
        Some(Vec::new())
    );
    assert!(matches!(
        attacker_target.verify_package_bytes(SIGNED_MSI, &pinned_root, &[]),
        Err(TufError::PublisherPin(
            PublisherPinError::PinMismatch { .. }
        ))
    ));

    // Narrowing a multi-pin root down to one valid pin succeeds.
    let multi_pin_root = RootMetadata::new(
        1,
        ts(0),
        ts(365),
        &all_pub,
        pinned_root.roles.clone(),
        vec![wrong_root_pin, repo.publisher_spki],
    )
    .unwrap();
    assert_eq!(
        attacker_target.effective_publisher_spki_pins(&multi_pin_root, &[]),
        Some(vec![repo.publisher_spki])
    );
    assert!(
        attacker_target
            .verify_package_bytes(SIGNED_MSI, &multi_pin_root, &[])
            .is_ok()
    );

    // Path traversal or separator target names are rejected by TargetsMetadata::validate.
    for bad_name in [
        "../evil.msi",
        "sub/evil.msi",
        r"sub\evil.msi",
        "C:evil.msi",
        ".hidden.msi",
    ] {
        let bad_targets = TargetsMetadata {
            spec_version: TUF_SPEC_VERSION,
            role: TufRole::Targets,
            version: 1,
            issued_at: ts(0),
            expires_at: ts(90),
            targets: BoundedVec::new(vec![LocalTufRepo::target_entry(
                bad_name, SIGNED_MSI, "0.2.0", "0.1.0", false,
            )])
            .unwrap(),
        };
        assert_eq!(
            bad_targets.validate(),
            Err(TufError::Malformed(TufRole::Targets)),
            "expected {bad_name:?} to be rejected"
        );
    }
}

#[test]
fn tuf_5_3_11_timestamp_and_snapshot_key_rotation_resets_versions_cleanly() {
    let mut repo = LocalTufRepo::new(SignatureAlgorithm::EcdsaP384Sha384);
    let target = LocalTufRepo::target_entry(
        "Palisade-0.2.0-x64.msi",
        SIGNED_MSI,
        "0.2.0",
        "0.1.0",
        false,
    );
    // Advance client to high timestamp/snapshot versions (targets v2, snapshot v50, timestamp v100).
    let high = repo.publish(2, 50, 100, vec![target.clone()], ts(0), ts(7));
    let mut client = TufClientState::new(repo.root_doc.clone()).unwrap();
    client
        .verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[],
                timestamp: &high.timestamp_bytes,
                snapshot: &high.snapshot_bytes,
                targets: &high.targets_bytes,
            },
            ts(1),
            SkewTolerance::DEFAULT,
        )
        .unwrap();
    assert_eq!(client.timestamp_version, 100);
    assert_eq!(client.snapshot_version, 50);

    // Rotate compromised online timestamp and snapshot keys in root v2.
    let new_snapshot = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
    let new_timestamp = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
    let v2_pub: Vec<_> = repo
        .root_keys
        .iter()
        .chain([&repo.targets_key, &new_snapshot, &new_timestamp])
        .map(|k| k.public_key().clone())
        .collect();
    let root_kids: Vec<_> = repo.root_keys.iter().map(TufKeyPair::kid).collect();
    let v2_roles = RootRoles {
        root: RoleDelegation::new(&root_kids, 2).unwrap(),
        targets: RoleDelegation::new(&[repo.targets_key.kid()], 1).unwrap(),
        snapshot: RoleDelegation::new(&[new_snapshot.kid()], 1).unwrap(),
        timestamp: RoleDelegation::new(&[new_timestamp.kid()], 1).unwrap(),
    };
    let root_v2 = RootMetadata::new(
        2,
        ts(1),
        ts(365),
        &v2_pub,
        v2_roles,
        vec![repo.publisher_spki],
    )
    .unwrap();
    let root_v2_bytes = SignedTufMetadata::sign(
        TufRole::Root,
        &root_v2,
        &[&repo.root_keys[0], &repo.root_keys[1]],
    )
    .unwrap()
    .encode(TufRole::Root)
    .unwrap();

    // New online keys start fresh at snapshot v1 / timestamp v1 (targets stays monotonic at v3).
    repo.snapshot_key = new_snapshot;
    repo.timestamp_key = new_timestamp;
    let recovered = repo.publish(3, 1, 1, vec![target], ts(1), ts(8));
    let verified = client
        .verify_and_advance(
            &TufMetadataBundle {
                root_chain: &[root_v2_bytes.as_slice()],
                timestamp: &recovered.timestamp_bytes,
                snapshot: &recovered.snapshot_bytes,
                targets: &recovered.targets_bytes,
            },
            ts(2),
            SkewTolerance::DEFAULT,
        )
        .expect("TUF §5.3.11 must reset timestamp/snapshot version tracking on key rotation");
    assert_eq!(verified.root.version, 2);
    assert_eq!(verified.snapshot.version, 1);
    assert_eq!(verified.timestamp.version, 1);
    assert_eq!(verified.targets.version, 3);
}
