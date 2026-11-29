#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::str::FromStr;

use super::*;
use crate::pki::SoftwareSigner;

const SEC: i64 = 1_000_000;

fn ts(s: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_800_000_000 * SEC + s * SEC).unwrap()
}

fn v(s: &str) -> AgentVersion {
    s.parse().unwrap()
}

struct Keys {
    signer: SoftwareSigner,
    kids: Vec<Kid>,
}

fn keys(n: usize) -> Keys {
    let mut signer = SoftwareSigner::new();
    let kids = (0..n)
        .map(|_| {
            signer
                .generate(
                    KeyPurpose::UpdateSigning,
                    SignatureAlgorithm::EcdsaP384Sha384,
                )
                .unwrap()
        })
        .collect();
    Keys { signer, kids }
}

fn root(k: &Keys, threshold: u8) -> UpdateRoot {
    UpdateRoot::new(
        3,
        threshold,
        k.kids
            .iter()
            .map(|kid| k.signer.public_key(kid).unwrap())
            .collect(),
    )
    .unwrap()
}

fn manifest() -> UpdateManifest {
    UpdateManifest {
        manifest_version: 5,
        version: v("0.2.0"),
        channel: Channel::Stable,
        arch: Arch::X86_64,
        min_from_version: v("0.1.0"),
        requires_reboot: false,
        sha256: sha256(b"package"),
        sha512: PackageDigests::of(b"package").sha512,
        size: 7,
        release_notes_url: None,
        issued_at: ts(0),
        expires_at: ts(7 * 86_400),
    }
}

#[test]
fn versions_parse_strictly_and_order_numerically() {
    assert!(v("0.10.0") > v("0.9.9"));
    assert_eq!(v("1.2.3").to_string(), "1.2.3");
    for bad in [
        "",
        "1.2",
        "1.2.3.4",
        "1.2.3-rc1",
        "a.b.c",
        "1..3",
        "1234567890.0.0",
    ] {
        assert!(AgentVersion::from_str(bad).is_err(), "{bad}");
    }
    assert_eq!(AgentVersion::running("0.1.0"), Some(v("0.1.0")));
    assert_eq!(AgentVersion::running("0.1.0-dev"), None);
    assert_eq!(serde_json::to_string(&v("1.0.0")).unwrap(), r#""1.0.0""#);
    assert!(serde_json::from_str::<AgentVersion>(r#""1.0""#).is_err());
    assert!(Arch::current().is_some() || !matches!(std::env::consts::ARCH, "x86_64" | "aarch64"));
}

#[test]
fn the_update_root_must_match_the_trust_set_pointer() {
    let k = keys(2);
    let r = root(&k, 2);
    let bytes = r.encode().unwrap();
    let pointer = r.pointer().unwrap();
    assert_eq!(UpdateRoot::open(&bytes, Some(pointer)).unwrap(), r);
    assert_eq!(r.version(), 3);
    // No pointer: no signed releases yet.
    assert_eq!(UpdateRoot::open(&bytes, None), Err(UpdateError::NoRoot));
    // Other bytes, even a valid root.
    let other = root(&keys(1), 1).encode().unwrap();
    assert_eq!(
        UpdateRoot::open(&other, Some(pointer)),
        Err(UpdateError::RootMismatch)
    );
    // A pointer with another version.
    let wrong = UpdateRootPointer {
        version: 4,
        ..pointer
    };
    assert_eq!(
        UpdateRoot::open(&bytes, Some(wrong)),
        Err(UpdateError::BadRoot)
    );
    // Bytes matching the pointer but not a root.
    let junk = b"{}";
    let junk_ptr = UpdateRootPointer {
        version: 3,
        sha256: sha256(junk),
    };
    assert_eq!(
        UpdateRoot::open(junk, Some(junk_ptr)),
        Err(UpdateError::BadRoot)
    );
    let big = vec![b' '; MAX_ROOT_BYTES + 1];
    assert_eq!(
        UpdateRoot::open(
            &big,
            Some(UpdateRootPointer {
                version: 3,
                sha256: sha256(&big)
            })
        ),
        Err(UpdateError::RootMismatch)
    );
}

#[test]
fn roots_refuse_bad_thresholds_duplicates_and_wrong_key_types() {
    let k = keys(2);
    let pk = |i: usize| k.signer.public_key(&k.kids[i]).unwrap();
    assert_eq!(UpdateRoot::new(1, 1, vec![]), Err(UpdateError::BadRoot));
    assert_eq!(
        UpdateRoot::new(1, 0, vec![pk(0)]),
        Err(UpdateError::BadRoot)
    );
    assert_eq!(
        UpdateRoot::new(1, 2, vec![pk(0)]),
        Err(UpdateError::BadRoot)
    );
    assert_eq!(
        UpdateRoot::new(1, 1, vec![pk(0), pk(0)]),
        Err(UpdateError::BadRoot)
    );
    let mut ed = SoftwareSigner::new();
    let ed_kid = ed
        .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
        .unwrap();
    assert_eq!(
        UpdateRoot::new(1, 1, vec![ed.public_key(&ed_kid).unwrap()]),
        Err(UpdateError::BadRoot)
    );
}

#[test]
fn manifests_need_a_threshold_of_valid_signatures_in_their_window() {
    let k = keys(3);
    let r = root(&k, 2);
    let skew = SkewTolerance::DEFAULT;
    let two = SignedManifest::sign(&manifest(), &k.signer, &k.kids[..2]).unwrap();
    assert_eq!(two.verify(&r, ts(10), skew, None).unwrap(), manifest());
    let json = serde_json::to_vec(&two).unwrap();
    let back: SignedManifest = serde_json::from_slice(&json).unwrap();
    assert_eq!(back, two);

    let one = SignedManifest::sign(&manifest(), &k.signer, &k.kids[..1]).unwrap();
    assert_eq!(
        one.verify(&r, ts(10), skew, None),
        Err(UpdateError::NotEnoughSignatures)
    );
    // The same key twice counts once.
    let mut doubled = one.clone();
    doubled.signatures = BoundedVec::new(vec![
        one.signatures.as_slice()[0].clone(),
        one.signatures.as_slice()[0].clone(),
    ])
    .unwrap();
    assert_eq!(
        doubled.verify(&r, ts(10), skew, None),
        Err(UpdateError::NotEnoughSignatures)
    );
    // A key the root does not list is ignored.
    let stranger = keys(1);
    let mut mixed = two.clone();
    let extra = SignedManifest::sign(&manifest(), &stranger.signer, &stranger.kids).unwrap();
    let mut sigs: Vec<_> = two.signatures.iter().cloned().collect();
    sigs.push(extra.signatures.as_slice()[0].clone());
    mixed.signatures = BoundedVec::new(sigs).unwrap();
    assert!(mixed.verify(&r, ts(10), skew, None).is_ok());
    // A changed payload, a mislabelled or bad signature from a listed key.
    let mut changed = two.clone();
    let mut m = manifest();
    m.size = 8;
    changed.payload = Base64::new(serde_json::to_vec(&m).unwrap()).unwrap();
    assert_eq!(
        changed.verify(&r, ts(10), skew, None),
        Err(UpdateError::BadSignature)
    );
    let mut relabelled = two.clone();
    let mut sigs: Vec<_> = two.signatures.iter().cloned().collect();
    sigs[0].alg = Text::new("ed25519").unwrap();
    relabelled.signatures = BoundedVec::new(sigs).unwrap();
    assert_eq!(
        relabelled.verify(&r, ts(10), skew, None),
        Err(UpdateError::BadSignature)
    );
    let mut short = two.clone();
    let mut sigs: Vec<_> = two.signatures.iter().cloned().collect();
    sigs[0].sig = Base64::new(vec![1; 10]).unwrap();
    short.signatures = BoundedVec::new(sigs).unwrap();
    assert_eq!(
        short.verify(&r, ts(10), skew, None),
        Err(UpdateError::BadSignature)
    );
    // An unparseable kid is ignored.
    let mut odd = two.clone();
    let mut sigs: Vec<_> = two.signatures.iter().cloned().collect();
    sigs.push(ManifestSignature {
        kid: Text::new("zz").unwrap(),
        alg: Text::new("x").unwrap(),
        sig: Base64::new(vec![0]).unwrap(),
    });
    odd.signatures = BoundedVec::new(sigs).unwrap();
    assert!(odd.verify(&r, ts(10), skew, None).is_ok());
    // The window.
    assert_eq!(
        two.verify(&r, ts(-3600), skew, None),
        Err(UpdateError::NotYetValid)
    );
    assert!(two.verify(&r, ts(-60), skew, None).is_ok());
    assert_eq!(
        two.verify(&r, ts(8 * 86_400), skew, None),
        Err(UpdateError::Expired)
    );
}

#[test]
fn only_update_keys_sign_and_bad_payloads_are_refused() {
    let mut s = SoftwareSigner::new();
    let policy = s
        .generate(
            KeyPurpose::PolicySigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    assert!(matches!(
        SignedManifest::sign(&manifest(), &s, &[policy]),
        Err(UpdateError::Sign(_))
    ));
    let k = keys(1);
    let r = root(&k, 1);
    for bad_size in [0, MAX_PACKAGE + 1] {
        let mut m = manifest();
        m.size = bad_size;
        let signed = SignedManifest::sign(&m, &k.signer, &k.kids).unwrap();
        assert_eq!(
            signed.verify(&r, ts(10), SkewTolerance::DEFAULT, None),
            Err(UpdateError::Malformed)
        );
    }
    // Signed bytes that are not a manifest.
    let sig = k.signer.sign(&k.kids[0], Domain::Update, b"{}").unwrap();
    let junk = SignedManifest {
        payload: Base64::new(b"{}".to_vec()).unwrap(),
        signatures: BoundedVec::new(vec![ManifestSignature {
            kid: Text::new(k.kids[0].to_string()).unwrap(),
            alg: Text::new(sig.algorithm().label()).unwrap(),
            sig: Base64::new(sig.bytes().to_vec()).unwrap(),
        }])
        .unwrap(),
    };
    assert_eq!(
        junk.verify(&r, ts(10), SkewTolerance::DEFAULT, None),
        Err(UpdateError::Malformed)
    );
}

#[test]
fn decisions_refuse_downgrades_wrong_targets_and_upgrade_paths() {
    let m = manifest();
    let x = Some(Arch::X86_64);
    assert_eq!(
        decide(&m, v("0.2.0"), v("0.1.0"), x, false),
        Decision::Install
    );
    assert_eq!(
        decide(&m, v("0.2.0"), v("0.2.0"), x, false),
        Decision::Current
    );
    assert_eq!(
        decide(&m, v("0.2.0"), v("0.3.0"), x, false),
        Decision::Refuse(UpdateError::Downgrade)
    );
    assert_eq!(
        decide(&m, v("0.2.0"), v("0.3.0"), x, true),
        Decision::Install
    );
    assert_eq!(
        decide(&m, v("0.3.0"), v("0.1.0"), x, false),
        Decision::Refuse(UpdateError::NotOffered)
    );
    assert_eq!(
        decide(&m, v("0.2.0"), v("0.1.0"), Some(Arch::Aarch64), false),
        Decision::Refuse(UpdateError::WrongArch)
    );
    assert_eq!(
        decide(&m, v("0.2.0"), v("0.1.0"), None, false),
        Decision::Refuse(UpdateError::WrongArch)
    );
    assert_eq!(
        decide(&m, v("0.2.0"), v("0.0.9"), x, false),
        Decision::Refuse(UpdateError::UpgradePath)
    );
}

#[test]
fn rollout_buckets_are_stable_and_grow_with_the_percentage() {
    let rollout = Uuid7::from_str("019a0000-0000-7000-8000-00000000a001").unwrap();
    let devices: Vec<HostId> = (0..1000u32)
        .map(|i| HostId(Uuid7::from_str(&format!("019a0000-0000-7000-8000-{i:012x}")).unwrap()))
        .collect();
    let count = |p| {
        devices
            .iter()
            .filter(|d| in_rollout(**d, rollout, p))
            .count()
    };
    assert_eq!(count(0), 0);
    assert_eq!(count(100), 1000);
    assert_eq!(count(255), 1000);
    let ten = count(10);
    assert!((50..=150).contains(&ten), "{ten}");
    // Monotone: everyone in at 10% is in at 50%.
    for d in &devices {
        if in_rollout(*d, rollout, 10) {
            assert!(in_rollout(*d, rollout, 50));
        }
    }
}

#[test]
fn messages_round_trip_and_errors_have_text() {
    let offer = UpdateOffer {
        version: v("0.2.0"),
        rollout: Uuid7::from_str("019a0000-0000-7000-8000-00000000a001").unwrap(),
        percent: 10,
    };
    let text = serde_json::to_string(&offer).unwrap();
    assert_eq!(serde_json::from_str::<UpdateOffer>(&text).unwrap(), offer);
    let report = UpdateReport {
        version: v("0.2.0"),
        state: UpdateState::RolledBack,
        reason: Some(Text::new("health check failed").unwrap()),
    };
    let text = serde_json::to_string(&report).unwrap();
    assert!(text.contains("rolled_back"));
    assert_eq!(serde_json::from_str::<UpdateReport>(&text).unwrap(), report);
    for e in [
        UpdateError::Malformed,
        UpdateError::NoRoot,
        UpdateError::RootMismatch,
        UpdateError::BadRoot,
        UpdateError::BadSignature,
        UpdateError::NotEnoughSignatures,
        UpdateError::NotYetValid,
        UpdateError::Expired,
        UpdateError::NotOffered,
        UpdateError::WrongArch,
        UpdateError::Downgrade,
        UpdateError::UpgradePath,
        UpdateError::Rollback,
        UpdateError::Equivocation,
        UpdateError::PackageMismatch,
        UpdateError::Sign(SignerError::NotX509),
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn an_older_manifest_or_another_at_an_accepted_version_is_refused() {
    let k = keys(1);
    let r = root(&k, 1);
    let skew = SkewTolerance::DEFAULT;
    let signed = SignedManifest::sign(&manifest(), &k.signer, &k.kids).unwrap();
    let m = signed.verify(&r, ts(10), skew, None).unwrap();
    let accepted = signed.accepted(&m);
    assert_eq!(accepted.manifest_version, 5);
    // The same manifest again is fine (a retry after a restart).
    assert!(signed.verify(&r, ts(10), skew, Some(accepted)).is_ok());
    // A newer one is fine.
    let mut newer = manifest();
    newer.manifest_version = 6;
    let newer = SignedManifest::sign(&newer, &k.signer, &k.kids).unwrap();
    assert!(newer.verify(&r, ts(10), skew, Some(accepted)).is_ok());
    // An older one is a rollback, even validly signed and unexpired.
    let mut older = manifest();
    older.manifest_version = 4;
    let older = SignedManifest::sign(&older, &k.signer, &k.kids).unwrap();
    assert_eq!(
        older.verify(&r, ts(10), skew, Some(accepted)),
        Err(UpdateError::Rollback)
    );
    // Another manifest reusing the accepted version is equivocation.
    let mut other = manifest();
    other.requires_reboot = true;
    let other = SignedManifest::sign(&other, &k.signer, &k.kids).unwrap();
    assert!(other.verify(&r, ts(10), skew, None).is_ok());
    assert_eq!(
        other.verify(&r, ts(10), skew, Some(accepted)),
        Err(UpdateError::Equivocation)
    );
}

#[test]
fn envelopes_are_bounded_and_strict() {
    let k = keys(1);
    let r = root(&k, 1);
    let signed = SignedManifest::sign(&manifest(), &k.signer, &k.kids).unwrap();
    let bytes = signed.encode().unwrap();
    assert_eq!(SignedManifest::decode(&bytes).unwrap(), signed);
    // Over the limit: refused before parsing, even if it would parse.
    let mut padded = bytes.clone();
    padded.extend(std::iter::repeat_n(b' ', MAX_MANIFEST_BYTES));
    assert_eq!(SignedManifest::decode(&padded), Err(UpdateError::Malformed));
    // An unknown field in the envelope.
    let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    json["extra"] = serde_json::Value::Bool(true);
    assert_eq!(
        SignedManifest::decode(json.to_string().as_bytes()),
        Err(UpdateError::Malformed)
    );
    // A duplicate field in the envelope.
    let dup = format!(
        "{{\"payload\":\"e30=\",{}",
        std::str::from_utf8(&bytes[1..]).unwrap()
    );
    assert_eq!(
        SignedManifest::decode(dup.as_bytes()),
        Err(UpdateError::Malformed)
    );
    // An unknown field in the signed payload: signed, but not a manifest.
    let mut payload: serde_json::Value = serde_json::to_value(manifest()).unwrap();
    payload["allow_anything"] = serde_json::Value::Bool(true);
    let payload = serde_json::to_vec(&payload).unwrap();
    let sig = k.signer.sign(&k.kids[0], Domain::Update, &payload).unwrap();
    let unknown = SignedManifest {
        payload: Base64::new(payload).unwrap(),
        signatures: BoundedVec::new(vec![ManifestSignature {
            kid: Text::new(k.kids[0].to_string()).unwrap(),
            alg: Text::new(sig.algorithm().label()).unwrap(),
            sig: Base64::new(sig.bytes().to_vec()).unwrap(),
        }])
        .unwrap(),
    };
    assert_eq!(
        unknown.verify(&r, ts(10), SkewTolerance::DEFAULT, None),
        Err(UpdateError::Malformed)
    );
}

#[test]
fn a_package_must_match_length_and_both_digests() {
    let m = manifest();
    assert_eq!(m.check_package(&PackageDigests::of(b"package")), Ok(()));
    // Another length.
    assert_eq!(
        m.check_package(&PackageDigests::of(b"package!")),
        Err(UpdateError::PackageMismatch)
    );
    // Same length, other bytes.
    assert_eq!(
        m.check_package(&PackageDigests::of(b"packagf")),
        Err(UpdateError::PackageMismatch)
    );
    // Each digest is checked on its own.
    let good = PackageDigests::of(b"package");
    let bad = PackageDigests::of(b"other");
    for digests in [
        PackageDigests {
            sha256: bad.sha256,
            ..good
        },
        PackageDigests {
            sha512: bad.sha512,
            ..good
        },
    ] {
        assert_eq!(m.check_package(&digests), Err(UpdateError::PackageMismatch));
    }
    // SHA-512 of the empty input, as a known answer.
    assert_eq!(
        PackageDigests::of(b"").sha512.to_string(),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
         47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
}
