#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::str::FromStr;

use super::*;
use crate::pki::SoftwareSigner;

const SEC: i64 = 1_000_000;
const P384: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;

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
        .map(|_| signer.generate(KeyPurpose::UpdateSigning, P384).unwrap())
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

fn raw_signed(k: &Keys, payload: Vec<u8>) -> SignedManifest {
    let sig = k.signer.sign(&k.kids[0], Domain::Update, &payload).unwrap();
    SignedManifest {
        payload: Base64::new(payload).unwrap(),
        signatures: BoundedVec::new(vec![ManifestSignature {
            kid: Text::new(k.kids[0].to_string()).unwrap(),
            alg: Text::new(sig.algorithm().label()).unwrap(),
            sig: Base64::new(sig.bytes().to_vec()).unwrap(),
        }])
        .unwrap(),
    }
}

#[test]
fn versions_parse_strictly_and_order_numerically() {
    assert!(v("0.10.0") > v("0.9.9") && v("1.2.3").to_string() == "1.2.3");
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
    assert_eq!(
        (
            AgentVersion::running("0.1.0"),
            AgentVersion::running("0.1.0-dev")
        ),
        (Some(v("0.1.0")), None)
    );
    assert_eq!(serde_json::to_string(&v("1.0.0")).unwrap(), r#""1.0.0""#);
    assert!(serde_json::from_str::<AgentVersion>(r#""1.0""#).is_err());
    assert!(Arch::current().is_some() || !matches!(std::env::consts::ARCH, "x86_64" | "aarch64"));
}

#[test]
fn the_update_root_must_match_the_trust_set_pointer() {
    let r = root(&keys(2), 2);
    let (bytes, pointer) = (r.encode().unwrap(), r.pointer().unwrap());
    assert_eq!(
        (
            UpdateRoot::open(&bytes, Some(pointer)).unwrap(),
            r.version()
        ),
        (r, 3)
    );
    assert_eq!(UpdateRoot::open(&bytes, None), Err(UpdateError::NoRoot));
    assert_eq!(
        UpdateRoot::open(&root(&keys(1), 1).encode().unwrap(), Some(pointer)),
        Err(UpdateError::RootMismatch)
    );
    assert_eq!(
        UpdateRoot::open(
            &bytes,
            Some(UpdateRootPointer {
                version: 4,
                ..pointer
            })
        ),
        Err(UpdateError::BadRoot)
    );
    assert_eq!(
        UpdateRoot::open(
            b"{}",
            Some(UpdateRootPointer {
                version: 3,
                sha256: sha256(b"{}")
            })
        ),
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
    let mut ed = SoftwareSigner::new();
    let ed_kid = ed
        .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
        .unwrap();
    for (thresh, list) in [
        (1, vec![]),
        (0, vec![pk(0)]),
        (2, vec![pk(0)]),
        (1, vec![pk(0), pk(0)]),
        (1, vec![ed.public_key(&ed_kid).unwrap()]),
    ] {
        assert_eq!(UpdateRoot::new(1, thresh, list), Err(UpdateError::BadRoot));
    }
}

#[test]
fn manifests_need_a_threshold_of_valid_signatures_in_their_window() {
    let (k, skew) = (keys(3), SkewTolerance::DEFAULT);
    let r = root(&k, 2);
    let two = SignedManifest::sign(&manifest(), &k.signer, &k.kids[..2]).unwrap();
    assert_eq!(two.verify(&r, ts(10), skew, None).unwrap(), manifest());
    assert_eq!(
        serde_json::from_slice::<SignedManifest>(&serde_json::to_vec(&two).unwrap()).unwrap(),
        two
    );

    let one = SignedManifest::sign(&manifest(), &k.signer, &k.kids[..1]).unwrap();
    assert_eq!(
        one.verify(&r, ts(10), skew, None),
        Err(UpdateError::NotEnoughSignatures)
    );
    let mut doubled = one.clone();
    doubled.signatures = BoundedVec::new(vec![one.signatures.as_slice()[0].clone(); 2]).unwrap();
    assert_eq!(
        doubled.verify(&r, ts(10), skew, None),
        Err(UpdateError::NotEnoughSignatures)
    );

    let with_sigs = |edit: &dyn Fn(&mut Vec<ManifestSignature>)| {
        let mut copy = two.clone();
        let mut sigs: Vec<_> = two.signatures.iter().cloned().collect();
        edit(&mut sigs);
        copy.signatures = BoundedVec::new(sigs).unwrap();
        copy.verify(&r, ts(10), skew, None)
    };
    let stranger = keys(1);
    let extra = SignedManifest::sign(&manifest(), &stranger.signer, &stranger.kids).unwrap();
    assert!(with_sigs(&|s| s.push(extra.signatures.as_slice()[0].clone())).is_ok());
    assert!(
        with_sigs(&|s| s.push(ManifestSignature {
            kid: Text::new("zz").unwrap(),
            alg: Text::new("x").unwrap(),
            sig: Base64::new(vec![0]).unwrap()
        }))
        .is_ok()
    );
    assert_eq!(
        with_sigs(&|s| s[0].alg = Text::new("ed25519").unwrap()),
        Err(UpdateError::BadSignature)
    );
    assert_eq!(
        with_sigs(&|s| s[0].sig = Base64::new(vec![1; 10]).unwrap()),
        Err(UpdateError::BadSignature)
    );

    let mut changed = two.clone();
    let mut m = manifest();
    m.size = 8;
    changed.payload = Base64::new(serde_json::to_vec(&m).unwrap()).unwrap();
    assert_eq!(
        changed.verify(&r, ts(10), skew, None),
        Err(UpdateError::BadSignature)
    );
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
    let policy = s.generate(KeyPurpose::PolicySigning, P384).unwrap();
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
    assert_eq!(
        raw_signed(&k, b"{}".to_vec()).verify(&r, ts(10), SkewTolerance::DEFAULT, None),
        Err(UpdateError::Malformed)
    );
}

#[test]
fn decisions_refuse_downgrades_wrong_targets_and_upgrade_paths() {
    let (m, x) = (manifest(), Some(Arch::X86_64));
    for (offered, running, arch, downgrade, want) in [
        ("0.2.0", "0.1.0", x, false, Decision::Install),
        ("0.2.0", "0.2.0", x, false, Decision::Current),
        (
            "0.2.0",
            "0.3.0",
            x,
            false,
            Decision::Refuse(UpdateError::Downgrade),
        ),
        ("0.2.0", "0.3.0", x, true, Decision::Install),
        (
            "0.3.0",
            "0.1.0",
            x,
            false,
            Decision::Refuse(UpdateError::NotOffered),
        ),
        (
            "0.2.0",
            "0.1.0",
            Some(Arch::Aarch64),
            false,
            Decision::Refuse(UpdateError::WrongArch),
        ),
        (
            "0.2.0",
            "0.1.0",
            None,
            false,
            Decision::Refuse(UpdateError::WrongArch),
        ),
        (
            "0.2.0",
            "0.0.9",
            x,
            false,
            Decision::Refuse(UpdateError::UpgradePath),
        ),
    ] {
        assert_eq!(decide(&m, v(offered), v(running), arch, downgrade), want);
    }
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
    assert_eq!((count(0), count(100), count(255)), (0, 1000, 1000));
    assert!((50..=150).contains(&count(10)));
    assert!(
        devices
            .iter()
            .all(|d| !in_rollout(*d, rollout, 10) || in_rollout(*d, rollout, 50))
    );
}

#[test]
fn messages_round_trip_and_errors_have_text() {
    let offer = UpdateOffer {
        version: v("0.2.0"),
        rollout: Uuid7::from_str("019a0000-0000-7000-8000-00000000a001").unwrap(),
        percent: 10,
    };
    assert_eq!(
        serde_json::from_str::<UpdateOffer>(&serde_json::to_string(&offer).unwrap()).unwrap(),
        offer
    );
    let report = UpdateReport {
        version: v("0.2.0"),
        state: UpdateState::RolledBack,
        reason: Some(Text::new("health check failed").unwrap()),
    };
    let text = serde_json::to_string(&report).unwrap();
    assert!(
        text.contains("rolled_back")
            && serde_json::from_str::<UpdateReport>(&text).unwrap() == report
    );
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
    let (k, skew) = (keys(1), SkewTolerance::DEFAULT);
    let r = root(&k, 1);
    let signed = SignedManifest::sign(&manifest(), &k.signer, &k.kids).unwrap();
    let accepted = signed.accepted(&signed.verify(&r, ts(10), skew, None).unwrap());
    assert_eq!(accepted.manifest_version, 5);
    assert!(signed.verify(&r, ts(10), skew, Some(accepted)).is_ok());

    let sign_edit = |edit: fn(&mut UpdateManifest)| {
        let mut m = manifest();
        edit(&mut m);
        SignedManifest::sign(&m, &k.signer, &k.kids).unwrap()
    };
    assert!(
        sign_edit(|m| m.manifest_version = 6)
            .verify(&r, ts(10), skew, Some(accepted))
            .is_ok()
    );
    assert_eq!(
        sign_edit(|m| m.manifest_version = 4).verify(&r, ts(10), skew, Some(accepted)),
        Err(UpdateError::Rollback)
    );
    let other = sign_edit(|m| m.requires_reboot = true);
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

    let mut padded = bytes.clone();
    padded.extend(std::iter::repeat_n(b' ', MAX_MANIFEST_BYTES));
    assert_eq!(SignedManifest::decode(&padded), Err(UpdateError::Malformed));
    let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    json["extra"] = serde_json::Value::Bool(true);
    assert_eq!(
        SignedManifest::decode(json.to_string().as_bytes()),
        Err(UpdateError::Malformed)
    );
    let dup = format!(
        "{{\"payload\":\"e30=\",{}",
        std::str::from_utf8(&bytes[1..]).unwrap()
    );
    assert_eq!(
        SignedManifest::decode(dup.as_bytes()),
        Err(UpdateError::Malformed)
    );

    let mut payload: serde_json::Value = serde_json::to_value(manifest()).unwrap();
    payload["allow_anything"] = serde_json::Value::Bool(true);
    assert_eq!(
        raw_signed(&k, serde_json::to_vec(&payload).unwrap()).verify(
            &r,
            ts(10),
            SkewTolerance::DEFAULT,
            None
        ),
        Err(UpdateError::Malformed)
    );
}

#[test]
fn a_package_must_match_length_and_both_digests() {
    let m = manifest();
    assert_eq!(m.check_package(&PackageDigests::of(b"package")), Ok(()));
    let (good, bad) = (PackageDigests::of(b"package"), PackageDigests::of(b"other"));
    for d in [
        PackageDigests::of(b"package!"),
        PackageDigests::of(b"packagf"),
        PackageDigests {
            sha256: bad.sha256,
            ..good
        },
        PackageDigests {
            sha512: bad.sha512,
            ..good
        },
    ] {
        assert_eq!(m.check_package(&d), Err(UpdateError::PackageMismatch));
    }
    assert_eq!(
        PackageDigests::of(b"").sha512.to_string(),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
}

#[test]
fn signed_manifest_rejects_inverted_window_and_unsafe_release_notes_url() {
    let k = keys(1);
    let r = root(&k, 1);

    // expires_at <= issued_at must be rejected even when now is within skew.
    let mut inverted = manifest();
    inverted.expires_at = inverted.issued_at;
    let signed = SignedManifest::sign(&inverted, &k.signer, &k.kids).unwrap();
    assert_eq!(
        signed.verify(&r, inverted.issued_at, SkewTolerance::DEFAULT, None),
        Err(UpdateError::Malformed)
    );

    // Non-HTTPS or unsafe release_notes_url must be rejected.
    for bad_url in [
        "javascript:alert(1)",
        "http://example.org/notes",
        "https://user:pass@example.org/notes",
    ] {
        let mut m = manifest();
        m.release_notes_url = Some(Text::new(bad_url).unwrap());
        let signed = SignedManifest::sign(&m, &k.signer, &k.kids).unwrap();
        assert_eq!(
            signed.verify(&r, ts(10), SkewTolerance::DEFAULT, None),
            Err(UpdateError::Malformed),
            "{bad_url}"
        );
    }

    // Valid HTTPS release_notes_url verifies cleanly.
    let mut good = manifest();
    good.release_notes_url = Some(Text::new("https://releases.example.org/v0.2.0").unwrap());
    let signed = SignedManifest::sign(&good, &k.signer, &k.kids).unwrap();
    assert!(
        signed
            .verify(&r, ts(10), SkewTolerance::DEFAULT, None)
            .is_ok()
    );
}
