//! Catalog-signed files (#51): #50 validity checks, lookup settings, persistent index, authoring.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::PeBuilder;
use palisade_fileid::authenticode::{
    CertSummary, CertificateMatch, ExpiryPolicy, RevocationReason, RevocationSet, RevocationSource,
    RevokedCertificate, SignerIssue, TimeValidity, TrustConfig, ValidityPolicy, VerificationError,
};
use palisade_fileid::catalog::{
    AuthorError, CatalogEntry, CatalogIndex, CatalogLookup, CatalogScope, CatalogSettings,
    CatalogSource, CatalogStore, CatalogStoreBuilder, EntryKind, FileDigests, INDEX_FORMAT,
    IndexError, IndexState, LoadError, LookupSkipped, StoreLimits, SubjectAlgorithm,
    ValidityOptions, build_catalog, parse_catalog, parse_ctl,
};
use palisade_fileid::fsctx::path::normalize_win32;
use palisade_fileid::hash::{AlgorithmSet, Digest, HashAlgorithm, MacKey, hash_bytes};
use proptest::prelude::*;
use std::{fs, path::Path};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/catalog");
const FLAT_MEMBER: &[u8] = b"Palisade catalog test: a flat (non-PE) member file.\n";
const Y2021: i64 = 1_609_459_200;
const Y2026: i64 = 1_767_225_600;

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!("{FIXTURES}/{name}")).unwrap()
}
fn pe_member() -> Vec<u8> {
    PeBuilder::default().build()
}
fn key() -> MacKey {
    MacKey::new(&[7; 32]).unwrap()
}
fn sha256(data: &[u8]) -> Digest {
    hash_bytes(data, AlgorithmSet::SHA256)
        .get(HashAlgorithm::Sha256)
        .cloned()
        .unwrap()
}
fn anchors(name: &str) -> TrustConfig {
    let mut cfg = TrustConfig::new();
    cfg.add_anchor(name, &fixture(name)).unwrap();
    cfg
}

fn load(name: &str, opts: Option<ValidityOptions>) -> CatalogStore {
    let mut b = CatalogStoreBuilder::new(StoreLimits::default())
        .trust(CatalogSource::System, anchors("validity-root.der"));
    if let Some(o) = opts {
        b = b.validity(o);
    }
    assert_eq!(
        b.add_bytes(CatalogSource::System, None, &fixture(name))
            .valid,
        1
    );
    b.build()
}

fn load_valid(
    name: &str,
    now: i64,
    policy: ValidityPolicy,
    revocation: RevocationSet,
) -> CatalogStore {
    load(
        name,
        Some(ValidityOptions {
            policy,
            revocation,
            tsa_trust: anchors("validity-tsa-root.der"),
            now,
            clock_floor: None,
        }),
    )
}

fn system_and_policy_store() -> CatalogStore {
    let mut b = CatalogStoreBuilder::new(StoreLimits::default())
        .trust(CatalogSource::System, anchors("ca.der"))
        .trust(CatalogSource::Policy, anchors("org-ca.der"));
    b.add_bytes(CatalogSource::System, None, &fixture("v2-sha256.cat"));
    b.add_bytes(CatalogSource::Policy, None, &fixture("org-sha256.cat"));
    b.build()
}

fn resign(body: &[u8]) -> Vec<u8> {
    let mut k = [0_u8; 64];
    k[..32].copy_from_slice(&[7; 32]);
    let inner: Vec<u8> = k
        .iter()
        .map(|b| b ^ 0x36)
        .chain(body.iter().copied())
        .collect();
    let outer: Vec<u8> = k
        .iter()
        .map(|b| b ^ 0x5c)
        .chain(sha256(&inner).as_bytes().iter().copied())
        .collect();
    [body, sha256(&outer).as_bytes()].concat()
}

#[test]
fn catalog_validity_expiry_and_revocation() {
    let pe = FileDigests::of_bytes(&pe_member());
    let ts_bytes = fixture("v2-expired-timestamped.cat");

    let store = load_valid(
        "v2-expired-timestamped.cat",
        Y2026,
        ValidityPolicy::default(),
        RevocationSet::new(),
    );
    let rec = &store.records()[0];
    let v = rec.validity.as_ref().unwrap();
    let m = &store.lookup(&pe).matches[0];
    assert!(rec.trusted && rec.usable() && m.usable() && m.trusted());
    assert_eq!(
        (v.error, v.time_validity, v.signing_time, v.signer_issue),
        (
            VerificationError::Ok,
            Some(TimeValidity::ValidTimestamped),
            Some(Y2021),
            None
        )
    );

    let store = load_valid(
        "v2-expired.cat",
        Y2026,
        ValidityPolicy::default(),
        RevocationSet::new(),
    );
    let rec = &store.records()[0];
    let v = rec.validity.as_ref().unwrap();
    let m = &store.lookup(&pe).matches[0];
    assert!(rec.trusted && !rec.usable() && m.trusted() && !m.usable());
    assert_eq!(
        (v.error, v.signer_issue),
        (VerificationError::Expired, Some(SignerIssue::ExpiredLeaf))
    );
    assert!(
        load_valid(
            "v2-expired.cat",
            Y2021,
            ValidityPolicy::default(),
            RevocationSet::new()
        )
        .records()[0]
            .usable()
    );
    let strict = ValidityPolicy {
        expiry_policy: ExpiryPolicy::Strict,
        ..ValidityPolicy::default()
    };
    assert_eq!(
        load_valid(
            "v2-expired-timestamped.cat",
            Y2026,
            strict,
            RevocationSet::new()
        )
        .records()[0]
            .validity
            .as_ref()
            .unwrap()
            .error,
        VerificationError::Expired
    );

    let cat = parse_catalog(&ts_bytes).unwrap();
    let sig = cat.signature().unwrap();
    let signer =
        CertSummary::from_der(&sig.certs_in_blob[sig.signer.as_ref().unwrap().signer_cert])
            .unwrap();
    let (mut rev_cert, mut rev_hash) = (RevocationSet::new(), RevocationSet::new());
    rev_cert.add_certificate(RevokedCertificate {
        cert: CertificateMatch::Sha256Thumbprint(signer.sha256_thumbprint),
        revoked_at: None,
        reason: RevocationReason::KeyCompromise,
        source: RevocationSource::Policy,
    });
    rev_hash.add_file_hash(sha256(&ts_bytes));
    for (rev, err) in [
        (rev_cert, VerificationError::Revoked),
        (rev_hash, VerificationError::RevokedByHash),
    ] {
        let s = load_valid(
            "v2-expired-timestamped.cat",
            Y2026,
            ValidityPolicy::default(),
            rev,
        );
        assert_eq!(
            (
                s.records()[0].validity.as_ref().unwrap().error,
                s.records()[0].usable()
            ),
            (err, false)
        );
    }
    let no_val = load("v2-expired-timestamped.cat", None);
    assert!(
        no_val.records()[0].trusted
            && no_val.records()[0].validity.is_none()
            && !no_val.records()[0].usable()
    );

    // Zero-padded catalog cannot bypass RevokedByHash regardless of whether the
    // canonical DER digest or the padded whole-file digest was revoked.
    let mut padded = ts_bytes.clone();
    padded.extend([0, 0, 0]);
    for revoked_digest in [sha256(&ts_bytes), sha256(&padded)] {
        let mut rev = RevocationSet::new();
        rev.add_file_hash(revoked_digest);
        let mut b = CatalogStoreBuilder::new(StoreLimits::default())
            .trust(CatalogSource::System, anchors("validity-root.der"))
            .validity(ValidityOptions {
                policy: ValidityPolicy::default(),
                revocation: rev,
                tsa_trust: anchors("validity-tsa-root.der"),
                now: Y2026,
                clock_floor: None,
            });
        assert_eq!(b.add_bytes(CatalogSource::System, None, &padded).valid, 1);
        let store = b.build();
        assert_eq!(
            (
                store.records()[0].validity.as_ref().unwrap().error,
                store.records()[0].usable()
            ),
            (VerificationError::RevokedByHash, false)
        );
    }
}

#[test]
fn settings_and_member_limit() {
    let store = system_and_policy_store();
    let digests = FileDigests::of_bytes(&pe_member());
    for (scope, want_len, want_src) in [
        (CatalogScope::All, 2, None),
        (CatalogScope::System, 1, Some(CatalogSource::System)),
        (CatalogScope::SystemAndDriverStore, 1, None),
    ] {
        let res = store
            .lookup_with(
                &digests,
                &CatalogSettings {
                    catalog_scope: scope,
                    ..CatalogSettings::default()
                },
                None,
            )
            .done()
            .unwrap();
        assert_eq!(res.matches.len(), want_len);
        if let Some(src) = want_src {
            assert_eq!(res.matches[0].record.source, src);
        }
    }
    assert_eq!(
        store.lookup_with(
            &digests,
            &CatalogSettings {
                catalog_lookup_enabled: false,
                ..CatalogSettings::default()
            },
            None
        ),
        CatalogLookup::Skipped(LookupSkipped::Disabled)
    );

    let skip = CatalogSettings {
        skip_catalog_for_paths: vec![normalize_win32(r"C:\Build\Out").unwrap()],
        ..CatalogSettings::default()
    };
    let (under, other) = (
        normalize_win32(r"c:\BUILD\out\.\tool.exe").unwrap(),
        normalize_win32(r"C:\Build\Output\tool.exe").unwrap(),
    );
    assert_eq!(
        store.lookup_with(&digests, &skip, Some(&under)),
        CatalogLookup::Skipped(LookupSkipped::PathExcluded(0))
    );
    assert_eq!(
        store
            .lookup_with(&digests, &skip, Some(&other))
            .done()
            .unwrap()
            .matches
            .len(),
        2
    );

    let root = std::env::temp_dir().join(format!("palisade-cat-members-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("b")).unwrap();
    fs::write(root.join("a.cat"), fixture("v2-sha256.cat")).unwrap();
    fs::write(root.join("b").join("c.cat"), fixture("v1-sha1.cat")).unwrap();
    let r = CatalogStoreBuilder::new(StoreLimits {
        max_members: 2,
        ..StoreLimits::default()
    })
    .add_dir(CatalogSource::System, &root);
    assert_eq!((r.recorded, r.errors), (1, vec![LoadError::MemberLimit]));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn persistent_index_roundtrip_tamper_and_cost() {
    let store = system_and_policy_store();
    let mut index = CatalogIndex::from_store(&store);
    let (settings, absent) = (
        CatalogSettings::default(),
        FileDigests::of_bytes(b"not in any catalog"),
    );
    assert_eq!(
        (index.state(), index.indexed_members()),
        (IndexState::Building, store.indexed_members())
    );
    assert_eq!(
        index.lookup_with(&absent, &settings, None),
        CatalogLookup::Indeterminate
    );
    assert_eq!(
        index
            .lookup_with(&FileDigests::of_bytes(&pe_member()), &settings, None)
            .done()
            .unwrap()
            .len(),
        2
    );

    for data in [pe_member(), FLAT_MEMBER.to_vec(), b"absent".to_vec()] {
        let d = FileDigests::of_bytes(&data);
        let s: Vec<_> = store
            .lookup(&d)
            .matches
            .iter()
            .map(|m| (m.catalog, m.trusted()))
            .collect();
        let i: Vec<_> = index
            .lookup(&d)
            .iter()
            .map(|m| (m.catalog, m.record.trusted))
            .collect();
        assert_eq!(s, i);
    }

    index.finish_build();
    assert_eq!(
        index.lookup_with(&absent, &settings, None),
        CatalogLookup::Done(Vec::new())
    );
    let bytes = index.encode(&key());
    let back = CatalogIndex::decode(&bytes, &key()).unwrap();
    assert_eq!(
        (&back, back.state(), back.catalogs()[0].publisher.as_deref()),
        (
            &index,
            IndexState::Ready,
            Some("Palisade Test Catalog Signer")
        )
    );

    for at in [0, 5, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert_eq!(
            CatalogIndex::decode(&bad, &key()).unwrap_err(),
            IndexError::BadMac
        );
    }
    assert_eq!(
        CatalogIndex::decode(&bytes, &MacKey::new(&[8; 32]).unwrap()).unwrap_err(),
        IndexError::BadMac
    );
    assert_eq!(
        CatalogIndex::decode(&[], &key()).unwrap_err(),
        IndexError::BadMac
    );
    let mut body = bytes[..bytes.len() - 32].to_vec();
    body[4] = INDEX_FORMAT + 1;
    assert!(matches!(
        CatalogIndex::decode(&resign(&body), &key()).unwrap_err(),
        IndexError::Rebuild { .. }
    ));
    assert_eq!(
        CatalogIndex::decode(&resign(&bytes[..bytes.len() - 35]), &key()).unwrap_err(),
        IndexError::Malformed
    );

    let encoded = |max_members| {
        let mut b = CatalogStoreBuilder::new(StoreLimits {
            max_members,
            ..StoreLimits::default()
        })
        .trust(CatalogSource::System, anchors("ca.der"));
        b.add_bytes(CatalogSource::System, None, &fixture("v2-sha256.cat"));
        let idx = CatalogIndex::from_store(&b.build());
        (idx.indexed_members(), idx.encode(&key()).len())
    };
    let ((one, one_len), (two, two_len)) = (encoded(1), encoded(2));
    assert_eq!((one, two, two_len - one_len), (1, 2, 41));
}

#[test]
fn index_follows_catalogs_added_changed_and_removed() {
    let root = std::env::temp_dir().join(format!("palisade-cat-index-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let path = root.join("a.cat");
    fs::write(&path, fixture("v2-sha256.cat")).unwrap();
    let load_file = |p: &Path| {
        let mut b = CatalogStoreBuilder::new(StoreLimits::default())
            .trust(CatalogSource::System, anchors("ca.der"));
        b.add_file(CatalogSource::System, p);
        b.build()
    };
    let mut index = CatalogIndex::from_store(&load_file(&path));
    index.finish_build();
    let pe = FileDigests::of_bytes(&pe_member());
    assert_eq!(
        (index.lookup(&pe).len(), index.merge(&load_file(&path))),
        (1, 0)
    );

    fs::write(&path, fixture("v1-sha1.cat")).unwrap();
    assert_eq!(
        (index.remove_path(&path), index.merge(&load_file(&path))),
        (1, 1)
    );
    let now = index.lookup(&pe);
    assert!(now.len() == 1 && now[0].relies_on_sha1());

    assert_eq!(index.remove_path(&path), 1);
    assert!(index.lookup(&pe).is_empty() && index.indexed_members() == 0);
    assert!(
        CatalogIndex::decode(&index.encode(&key()), &key())
            .unwrap()
            .catalogs()
            .is_empty()
    );

    fs::write(&path, fixture("v2-sha256.cat")).unwrap();
    assert_eq!(
        (index.merge(&load_file(&path)), index.lookup(&pe).len()),
        (1, 1)
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn authoring_roundtrip_and_rejections() {
    let pe = FileDigests::of_bytes(&pe_member());
    let entries = [
        CatalogEntry::from_digests("tool.exe", &pe).unwrap(),
        CatalogEntry {
            kind: EntryKind::Flat,
            digest: sha256(FLAT_MEMBER),
            file_name: "readme.txt".into(),
        },
        CatalogEntry::from_digests("copy-of-tool.exe", &pe).unwrap(),
    ];
    assert_eq!(entries[0].kind, EntryKind::PeImage);
    let ctl = build_catalog(&entries, "Example App 1.0", "2:10.0", 1_700_000_000).unwrap();
    let parsed = parse_ctl(&ctl.der).unwrap();
    assert_eq!(
        (
            ctl.members,
            parsed.this_update,
            parsed.os_attr(),
            &parsed.subject_algorithm,
            parsed.members.len()
        ),
        (
            2,
            1_700_000_000,
            Some("2:10.0"),
            &SubjectAlgorithm::CatalogListMemberV2,
            2
        )
    );
    assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
    for m in &parsed.members {
        let d = m.digest.as_ref().unwrap();
        assert!(m.tag.is_digest(&d.digest) && m.os_attr() == Some("2:10.0"));
        if d.is_pe_image() {
            assert_eq!(
                d.digest,
                pe.authenticode_sha256.as_ref().unwrap().as_bytes()
            );
        } else {
            assert_eq!(
                (d.digest.as_slice(), m.file_name()),
                (sha256(FLAT_MEMBER).as_bytes(), Some("readme.txt"))
            );
        }
    }
    assert_eq!(
        build_catalog(&entries[..2], "Example App 1.0", "2:10.0", 1_700_000_000).unwrap(),
        build_catalog(
            &[entries[1].clone(), entries[0].clone()],
            "Example App 1.0",
            "2:10.0",
            1_700_000_000
        )
        .unwrap()
    );
    let dup = build_catalog(&[entries[2].clone(), entries[0].clone()], "n", "o", 0).unwrap();
    assert_eq!(
        parse_ctl(&dup.der).unwrap().members[0].file_name(),
        Some("copy-of-tool.exe")
    );

    let good = CatalogEntry {
        kind: EntryKind::Flat,
        digest: sha256(b"x"),
        file_name: "x.txt".into(),
    };
    let sha1 = CatalogEntry {
        digest: hash_bytes(b"x", AlgorithmSet::SHA1)
            .get(HashAlgorithm::Sha1)
            .cloned()
            .unwrap(),
        ..good.clone()
    };
    let as_pe = CatalogEntry {
        kind: EntryKind::PeImage,
        ..good.clone()
    };
    assert_eq!(
        build_catalog(&[], "n", "o", 0).unwrap_err(),
        AuthorError::Empty
    );
    assert_eq!(
        build_catalog(&[good.clone(), sha1], "n", "o", 0).unwrap_err(),
        AuthorError::NotSha256 { entry: 1 }
    );
    assert_eq!(
        build_catalog(&[good.clone(), as_pe], "n", "o", 0).unwrap_err(),
        AuthorError::ConflictingKinds { entry: 1 }
    );
    for bad in ["", "a\u{0}b", "line\nbreak", &"x".repeat(2000)] {
        let e = CatalogEntry {
            file_name: bad.to_owned(),
            ..good.clone()
        };
        assert!(matches!(
            build_catalog(&[e], "n", "o", 0).unwrap_err(),
            AuthorError::BadText { entry: Some(0), .. }
        ));
        assert!(matches!(
            build_catalog(std::slice::from_ref(&good), bad, "o", 0).unwrap_err(),
            AuthorError::BadText { entry: None, .. }
        ));
    }
    assert!(CatalogEntry::from_digests("empty", &FileDigests::of_bytes(&[])).is_none());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn authored_catalogs_always_read_back(files in proptest::collection::vec((proptest::collection::vec(any::<u8>(), 1..64), "[a-zA-Z0-9 ._-]{1,40}"), 1..24)) {
        let entries: Vec<_> = files.iter().map(|(data, name)| CatalogEntry { kind: EntryKind::Flat, digest: sha256(data), file_name: name.clone() }).collect();
        let ctl = build_catalog(&entries, "Prop", "2:10.0", 1_700_000_000).unwrap();
        let parsed = parse_ctl(&ctl.der).unwrap();
        prop_assert_eq!(parsed.members.len(), ctl.members);
        prop_assert!(parsed.warnings.is_empty());
        let mut digests: Vec<_> = entries.iter().map(|e| e.digest.as_bytes().to_vec()).collect();
        digests.sort();
        digests.dedup();
        let got: Vec<_> = parsed.members.iter().map(|m| m.digest.as_ref().unwrap().digest.clone()).collect();
        prop_assert_eq!(got, digests);
    }

    #[test]
    fn mutated_indexes_never_decode_or_panic(at in any::<prop::sample::Index>(), flip in 1_u8..) {
        let mut bad = CatalogIndex::from_store(&system_and_policy_store()).encode(&key());
        let i = at.index(bad.len());
        bad[i] ^= flip;
        prop_assert!(CatalogIndex::decode(&bad, &key()).is_err());
    }

    #[test]
    fn resigned_garbage_never_panics(body in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut data = b"PCI1".to_vec();
        data.push(INDEX_FORMAT);
        data.extend(body);
        let _ = CatalogIndex::decode(&resign(&data), &key());
    }
}
