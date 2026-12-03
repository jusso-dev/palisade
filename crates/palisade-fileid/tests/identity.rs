//! Tests of the unified file identity record (#55): tiers, merging,
//! comparison, the serialised form and the no-panic guarantee.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::*;
use palisade_fileid::authenticode::{RevocationSet, TrustConfig, ValidityPolicy, hash_pe};
use palisade_fileid::hash::{AlgorithmSet, Digest, HashAlgorithm, HashOptions};
use palisade_fileid::identity::{
    Field, FileIdSummary, FileIdentity, IdentityContext, IdentityStrength, MASQUERADE_THRESHOLD,
    MAX_IN_MEMORY, MasqueradeReason, OsComparisonSummary, OsCrossCheckSummary, ProtectedList,
    RuleLevel, SCHEMA_VERSION, SigningStateKind, Tier, Tiers, VolumeSummary, WritableSummary,
    compare, identify, identify_bytes, masquerade, recommend, strength,
};
use proptest::prelude::*;
use serde_json::json;

const NOW: i64 = 1_795_564_800;

fn ctx() -> IdentityContext<'static> {
    IdentityContext::untrusted(NOW)
}

fn tool_image(v: (u16, u16, u16, u16)) -> Vec<u8> {
    with_version(&VersionSpec {
        fixed: Some(fixed_info(v, v)),
        tables: vec![("040904B0", all_standard_strings())],
        translations: vec![(0x0409, 0x04b0)],
    })
    .build()
}

fn id_all(bytes: &[u8], name: Option<&str>, c: &IdentityContext<'_>) -> FileIdentity {
    identify_bytes(bytes, name, Tiers::ALL, c)
}

fn write_in(dir: &ScratchDir, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let p = dir.0.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

#[test]
fn tiers_compute_only_what_was_asked() {
    let (c, image) = (ctx(), PeBuilder::default().build());

    let stat = identify_bytes(&image, Some("a.exe"), Tiers::only(Tier::Stat), &c);
    assert_eq!(stat.size, Field::Computed(1536));
    assert_eq!(
        (&stat.pe, &stat.hashes, &stat.signing_state),
        (
            &Field::NotRequested,
            &Field::NotRequested,
            &Field::NotRequested
        )
    );
    assert_eq!(stat.computed_tiers.iter().collect::<Vec<_>>(), [Tier::Stat]);
    assert!(stat.masquerade.unassessed.contains(&"name_mismatch"));

    let classify = identify_bytes(&image, Some("a.exe"), Tier::Classify.into(), &c);
    assert!(classify.pe.is_computed() && classify.hashes == Field::NotRequested);
    let kind = classify.kind.computed().unwrap();
    assert_eq!(
        (
            kind.content_kind.as_str(),
            kind.pe_sub_kind.as_deref(),
            kind.executable_content,
            kind.mismatch_severity.as_str()
        ),
        ("pe", Some("exe"), true, "none"),
    );

    let trust = identify_bytes(&image, Some("a.exe"), Tier::Trust.into(), &c);
    assert!(
        trust.hashes.is_computed()
            && trust.signing_state.is_computed()
            && trust.computed_tiers.contains(Tier::Hash)
    );
    assert_eq!(trust.pe, Field::NotRequested);

    let all = id_all(&image, Some("a.exe"), &c);
    assert_eq!(
        (&all.installer, &all.package, &all.script),
        (
            &Field::NotApplicable,
            &Field::NotApplicable,
            &Field::NotApplicable
        )
    );
    let h = all.hashes.computed().unwrap();
    assert_eq!(
        (
            &h.msi_normalised_sha256,
            &h.script_normalised_sha256,
            &all.fs.owner
        ),
        (
            &Field::NotApplicable,
            &Field::NotApplicable,
            &Field::NotApplicable
        )
    );
    assert_eq!(
        all.computed_tiers.contains(Tier::Deep),
        cfg!(feature = "content-rules")
    );
    assert!(all.computed_tiers.contains(Tier::Trust));
}

#[test]
fn merging_tiers_and_identity_guards() {
    let (c, late_tiers) = (
        ctx(),
        [Tier::Context, Tier::Deep].into_iter().collect::<Tiers>(),
    );
    let tool = tool_image((1, 2, 3, 4));
    let mut early = identify_bytes(&tool, Some("extool.exe"), Tiers::EXECUTION, &c);
    assert!(early.merge(
        identify_bytes(&tool, Some("extool.exe"), late_tiers, &c),
        &c
    ));
    assert_eq!(early, id_all(&tool, Some("extool.exe"), &c));

    // Refuses another file, or same size+name with different content; accepts identical content.
    let (a, b_dll) = (PeBuilder::default().build(), PeBuilder::dll().build());
    let mut x = identify_bytes(&a, None, Tiers::EXECUTION, &c);
    let before = x.clone();
    assert!(!x.merge(id_all(&b_dll, None, &c), &c) && x == before);

    let mut b = a.clone();
    *b.last_mut().unwrap() ^= 0x01;
    let mut x = identify_bytes(&a, Some("same.exe"), Tiers::only(Tier::Classify), &c);
    assert!(x.content_sha256.is_some());
    let (before, trust) = (x.clone(), Tiers::only(Tier::Trust));
    assert!(!x.merge(identify_bytes(&b, Some("same.exe"), trust, &c), &c) && x == before);
    assert!(x.merge(identify_bytes(&a, Some("same.exe"), trust, &c), &c));

    // Known final_path survives merge and refuses a conflicting final_path (#294).
    let with_final = |p: Option<&str>| {
        let mut id = id_all(&a, Some(r"C:\t\a.exe"), &c);
        if let Field::Computed(info) = &mut id.fs.path {
            info.final_path = p.map(str::to_owned);
        }
        id
    };
    let mut x = with_final(None);
    assert!(x.merge(with_final(Some(r"C:\real\a.exe")), &c));
    assert_eq!(
        x.fs.path.computed().unwrap().final_path.as_deref(),
        Some(r"C:\real\a.exe")
    );
    let before = x.clone();
    assert!(!x.merge(with_final(Some(r"C:\other\a.exe")), &c) && x == before);

    // File key parts are compared independently (#344).
    let key = |usn: Option<i64>, journal: Option<u64>, fid: &str| {
        Field::Computed(FileIdSummary {
            volume_serial: Some(7),
            file_id: Some(fid.to_owned()),
            usn_journal_id: journal,
            usn,
            link_count: Some(1),
            link_names: Vec::new(),
        })
    };
    let with_key = |k: Field<FileIdSummary>, tiers: Tiers| {
        let mut id = identify_bytes(&tool, Some("extool.exe"), tiers, &c);
        id.fs.file_id = k;
        id
    };
    for (k1, k2, want) in [
        (key(None, None, "01"), key(Some(5), Some(9), "01"), true),
        (
            key(Some(4), Some(9), "01"),
            key(Some(5), Some(9), "01"),
            false,
        ),
        (key(None, None, "01"), key(None, None, "02"), false),
    ] {
        assert_eq!(
            with_key(k1, Tiers::EXECUTION).merge(with_key(k2, late_tiers), &c),
            want
        );
    }
}

#[test]
fn compare_reports_rule_relevant_differences() {
    let c = ctx();
    let v1 = id_all(&tool_image((1, 2, 3, 4)), Some("extool.exe"), &c);
    let v2 = id_all(&tool_image((2, 0, 0, 0)), Some("extool.exe"), &c);
    let names: Vec<&str> = compare(&v1, &v2).into_iter().map(|d| d.attribute).collect();
    assert!(
        names.contains(&"sha256") && names.contains(&"file_version"),
        "{names:?}"
    );
    assert!(
        !names.contains(&"product_name") && !names.contains(&"original_file_name"),
        "{names:?}"
    );
    assert!(compare(&v1, &v1).is_empty());
}

#[test]
fn strengths_and_path_writability() {
    let c = ctx();
    let strength_of = |rec: &FileIdentity, name: &str| {
        rec.strengths
            .iter()
            .find(|s| s.attribute == name)
            .map(|s| s.strength)
    };
    let pe_id = id_all(&PeBuilder::default().build(), Some("a.exe"), &c);
    for (attr, want) in [
        ("sha256", Some(IdentityStrength::Strong)),
        ("authenticode_sha256", Some(IdentityStrength::Strong)),
        ("sha1", Some(IdentityStrength::Insecure)),
        ("md5", Some(IdentityStrength::Insecure)),
        ("authenticode_sha1", Some(IdentityStrength::Insecure)),
        ("file_name", Some(IdentityStrength::Weak)),
        ("signer_chain", None),
    ] {
        assert_eq!(strength_of(&pe_id, attr), want, "{attr}");
    }

    let empty = id_all(&[], Some("e.exe"), &c);
    assert!(
        empty
            .strengths
            .iter()
            .filter(|s| s.attribute.starts_with("sha") || s.attribute == "md5")
            .all(|s| s.strength == IdentityStrength::Insecure)
    );
    assert_eq!(recommend(&empty).level, RuleLevel::None);

    let tool = id_all(&tool_image((1, 0, 0, 0)), Some("extool.exe"), &c);
    for attr in [
        "original_file_name",
        "company_name",
        "product_name",
        "file_description",
        "internal_name",
    ] {
        assert_eq!(
            strength_of(&tool, attr),
            Some(IdentityStrength::Weak),
            "{attr}"
        );
    }

    // Path strength follows proven writability and local fixed disk location (#55, #344).
    let dir = ScratchDir::new("writable");
    let mut id = identify(
        &write_in(&dir, "extool.exe", &tool_image((1, 0, 0, 0))),
        Tiers::ALL,
        &c,
    )
    .unwrap();
    drop(dir);
    let volume = |loc: &str| {
        Field::Computed(VolumeSummary {
            mount_root: None,
            fs_type: Some("ntfs".to_owned()),
            location: loc.to_owned(),
            drive_type: None,
            bus_type: None,
            is_hotplug: Some(false),
            is_os_volume: Some(loc == "os_volume"),
            serial: None,
            supports_owner: true,
        })
    };
    let path_str = |rec: &FileIdentity| {
        strength::classify(rec)
            .into_iter()
            .find(|s| s.attribute == "path")
            .map(|s| s.strength)
    };
    let safe = WritableSummary {
        path_user_writable: false,
        file_user_writable: false,
        first_user_writable_ancestor: None,
        change_perms_by_non_admin: false,
        principals_with_write: Vec::new(),
    };
    id.fs.volume = volume("os_volume");
    for (field, want) in [
        (
            Field::Unavailable("not read".to_owned()),
            IdentityStrength::Weak,
        ),
        (Field::Computed(safe.clone()), IdentityStrength::Medium),
        (
            Field::Computed(WritableSummary {
                path_user_writable: true,
                first_user_writable_ancestor: Some(r"C:\Users\alice".to_owned()),
                ..safe.clone()
            }),
            IdentityStrength::Weak,
        ),
        (
            Field::Computed(WritableSummary {
                change_perms_by_non_admin: true,
                ..safe.clone()
            }),
            IdentityStrength::Weak,
        ),
    ] {
        id.fs.user_writable = field.clone();
        assert_eq!(path_str(&id), Some(want), "{field:?}");
        let rec = recommend(&id);
        assert!(
            rec.level != RuleLevel::Path && rec.refused.iter().any(|(l, _)| *l == RuleLevel::Path),
            "{field:?}"
        );
    }
    id.fs.user_writable = Field::Computed(safe);
    for (loc, want) in [
        ("other_fixed", IdentityStrength::Medium),
        ("network", IdentityStrength::Weak),
        ("removable", IdentityStrength::Weak),
        ("virtual_disk", IdentityStrength::Weak),
        ("unknown", IdentityStrength::Weak),
    ] {
        id.fs.volume = volume(loc);
        assert_eq!(path_str(&id), Some(want), "{loc}");
    }
    id.fs.volume = Field::Unavailable("not read".to_owned());
    assert_eq!(path_str(&id), Some(IdentityStrength::Weak));
}

#[test]
fn non_conformant_and_masquerade_recommendations() {
    let c = ctx();
    // Cert table followed by overlay -> non-conformant + broken signature (#47).
    let image = PeBuilder {
        certificate: Some(vec![0; 16]),
        overlay: b"trailing".to_vec(),
        ..PeBuilder::default()
    }
    .build();
    let id = id_all(&image, Some("a.exe"), &c);
    let h = id.hashes.computed().unwrap();
    assert_eq!(h.authoritative, "sha256");
    assert!(!h.authenticode.computed().unwrap().conformant);
    assert!(
        id.strengths
            .iter()
            .any(|s| s.attribute == "authenticode_sha256"
                && s.strength == IdentityStrength::Insecure)
    );
    assert_eq!(
        (
            id.signing_state.computed().unwrap().state,
            recommend(&id).level
        ),
        (SigningStateKind::Invalid, RuleLevel::None)
    );

    // Unsigned non-conformant (gap before first section) -> flat sha256 hash rule.
    let mut gapped = PeBuilder::default().build();
    let ptr = PeBuilder::default().section_table_offset() + 20;
    gapped[ptr..ptr + 4].copy_from_slice(&0x600_u32.to_le_bytes());
    let mut padded = gapped[..0x400].to_vec();
    padded.extend(std::iter::repeat_n(0_u8, 0x200));
    padded.extend_from_slice(&gapped[0x400..]);
    let id = id_all(&padded, Some("a.exe"), &c);
    let h = id.hashes.computed().unwrap();
    let a = h.authenticode.computed().unwrap();
    assert!(
        !a.conformant && a.non_conformance.iter().any(|r| r.contains("start")),
        "{a:?}"
    );
    assert_eq!(
        (h.authoritative, id.signing_state.computed().unwrap().state),
        ("sha256", SigningStateKind::Unverified)
    );
    let rec = recommend(&id);
    assert_eq!(
        (rec.level, rec.values[0].0.as_str()),
        (RuleLevel::Hash, "sha256")
    );

    // Masquerade (RLO) blocks recommendations.
    let id = id_all(
        &tool_image((1, 0, 0, 0)),
        Some("invoice\u{202e}fdp.exe"),
        &c,
    );
    assert!(id.masquerade.score >= MASQUERADE_THRESHOLD && recommend(&id).level == RuleLevel::None);
}

#[test]
fn serialised_form_is_stable() {
    let id = identify_bytes(
        &PeBuilder::default().build(),
        Some("a.exe"),
        Tiers::EXECUTION,
        &ctx(),
    );
    let v = serde_json::to_value(&id).unwrap();
    for (got, want) in [
        (&v["schema"], json!(SCHEMA_VERSION)),
        (
            &v["requested_tiers"],
            json!(["stat", "classify", "hash", "trust"]),
        ),
        (&v["size"], json!({"status": "computed", "value": 1536})),
        (&v["fs"]["owner"], json!({"status": "not_requested"})),
        (&v["kind"]["status"], json!("computed")),
        (&v["kind"]["value"]["content_kind"], json!("pe")),
        (&v["kind"]["value"]["extension_kind"], json!("pe")),
        (&v["installer"], json!({"status": "not_requested"})),
        (&v["signing_state"]["value"]["state"], json!("unverified")),
        (
            &v["hashes"]["value"]["authenticode"]["value"]["sha256"],
            json!("5d876fe0b3bdd41254d4349c547926bd02e4fa093498f289e712a29027f2589f"),
        ),
    ] {
        assert_eq!(*got, want);
    }
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    let expected = [
        "schema",
        "library_version",
        "path",
        "name_hint",
        "requested_tiers",
        "computed_tiers",
        "name",
        "size",
        "content_sha256",
        "timestamps",
        "kind",
        "pe",
        "hashes",
        "signing_state",
        "signatures",
        "catalog_matches",
        "installer",
        "package",
        "script",
        "content_tags",
        "os_cross_check",
        "fs",
        "derived",
        "masquerade",
        "strengths",
        "errors",
    ];
    assert!(
        expected.iter().all(|k| keys.contains(k)) && keys.len() == expected.len(),
        "{keys:?}"
    );
}

#[test]
fn identify_file_tier_isolation_and_limits() {
    let (c, image) = (ctx(), tool_image((1, 2, 3, 4)));
    let dir = ScratchDir::new("identity");
    let id = identify(&write_in(&dir, "extool.exe", &image), Tiers::ALL, &c).unwrap();
    assert_eq!(id.size, Field::Computed(image.len() as u64));
    assert!(id.timestamps.computed().unwrap().modified.is_some());
    let from_bytes = id_all(&image, Some("extool.exe"), &c);
    assert_eq!(
        (&id.hashes, &id.pe, &id.signing_state),
        (
            &from_bytes.hashes,
            &from_bytes.pe,
            &from_bytes.signing_state
        )
    );
    assert!(id.fs.path.computed().is_some_and(|p| !p.claimed));
    if cfg!(windows) {
        assert!(id.fs.file_id.is_computed() || matches!(id.fs.file_id, Field::Unavailable(_)));
    } else {
        for ok in [
            matches!(id.fs.owner, Field::Unavailable(_)),
            matches!(id.fs.user_writable, Field::Unavailable(_)),
            matches!(id.fs.streams, Field::Unavailable(_)),
            matches!(id.fs.reparse, Field::Unavailable(_)),
            matches!(id.fs.file_id, Field::Unavailable(_)),
            matches!(id.fs.volume, Field::Unavailable(_)),
        ] {
            assert!(ok, "{:?}", id.fs);
        }
    }
    assert!(matches!(id.fs.provenance, Field::NotYetSupported(_)));
    assert!(
        identify(&dir.0, Tiers::ALL, &c).is_err()
            && identify(&dir.0.join("missing"), Tiers::ALL, &c).is_err()
    );

    // Unrequested tiers stay untouched and errors charge only requested tiers.
    let pe = PeBuilder::default().build();
    let h = identify_bytes(&pe, None, Tier::Hash.into(), &c);
    assert!(h.hashes.computed().unwrap().authenticode.is_computed());
    assert_eq!(
        (&h.pe, &h.kind),
        (&Field::NotRequested, &Field::NotRequested)
    );
    assert_eq!(
        identify_bytes(b"plain text", None, Tier::Hash.into(), &c)
            .hashes
            .computed()
            .unwrap()
            .authenticode,
        Field::NotApplicable
    );
    let classify = identify(&write_in(&dir, "a.exe", &pe), Tier::Classify.into(), &c).unwrap();
    assert!(
        classify.hashes == Field::NotRequested
            && classify.errors.iter().all(|e| e.tier == Tier::Classify)
    );

    // Deferred hashing keeps binding digest; large files stream-hash without parsing.
    let expected = id_all(&pe, None, &c)
        .hashes
        .computed()
        .unwrap()
        .sha256
        .clone()
        .unwrap();
    let mut deferred_ctx = ctx();
    deferred_ctx.hash_options.max_hash_size = 128;
    let deferred = id_all(&pe, None, &deferred_ctx);
    assert!(
        matches!(deferred.hashes, Field::Unavailable(_))
            && deferred.content_sha256.as_ref() == Some(&expected)
    );

    let mut small_mem = ctx();
    small_mem.max_in_memory = 100;
    let id = id_all(&pe, Some("a.exe"), &small_mem);
    assert!(
        id.hashes.is_computed()
            && matches!(id.pe, Field::Unavailable(_))
            && matches!(id.signatures, Field::Unavailable(_))
    );
    assert_eq!(
        id.signing_state.computed().unwrap().state,
        SigningStateKind::Unverified
    );
    assert!(
        id.errors.iter().any(|e| e.code == "too_large")
            && id.masquerade.unassessed.contains(&"name_mismatch")
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn any_bytes_identify(
        data in prop::collection::vec(any::<u8>(), 0..4096),
        name in "[a-zA-Z0-9 ._\u{202e}\u{0430}-]{0,24}",
    ) {
        let id = identify_bytes(&data, Some(&name), Tiers::ALL, &ctx());
        prop_assert!(serde_json::to_string(&id).is_ok());
        prop_assert!(id.masquerade.score <= 100);
    }

    #[test]
    fn mutated_images_identify(
        flips in prop::collection::vec((0_usize..1536, any::<u8>()), 1..16),
        cut in 0_usize..1536,
    ) {
        let mut image = tool_image((1, 0, 0, 0));
        for (at, v) in flips { let at = at % image.len(); image[at] = v; }
        image.truncate(cut.max(64).min(image.len()));
        prop_assert!(serde_json::to_string(&identify_bytes(&image, Some("extool.exe"), Tiers::ALL, &ctx())).is_ok());
    }
}

#[test]
fn revocation_review_minors_and_wiring() {
    use sha2::Digest as _;
    let (c, tool) = (ctx(), tool_image((1, 0, 0, 0)));

    // #294: revocation by any algorithm (flat SHA-384 or Authenticode SHA-1) is found.
    let flat384 = Digest::new(HashAlgorithm::Sha384, &sha2::Sha384::digest(&tool)).unwrap();
    let auth_sha1 = hash_pe(&tool, AlgorithmSet::SHA1)
        .unwrap()
        .get(HashAlgorithm::Sha1)
        .unwrap()
        .clone();
    for digest in [flat384, auth_sha1] {
        let mut rev = RevocationSet::new();
        rev.add_file_hash(digest.clone());
        let mut rc = ctx();
        rc.revocation = &rev;
        let id = id_all(&tool, Some("extool.exe"), &rc);
        assert_eq!(
            (
                id.signing_state.computed().unwrap().state,
                recommend(&id).level
            ),
            (SigningStateKind::Invalid, RuleLevel::None),
            "{digest:?}"
        );
    }

    // #294 minors: fullwidth homoglyph, unnamed versioned PE, empty context tier off Windows.
    let list = ProtectedList::defaults();
    let mut pc = ctx();
    pc.protected = &list;
    let id = id_all(
        &PeBuilder::default().build(),
        Some("\u{ff43}\u{ff4d}\u{ff44}.exe"),
        &pc,
    );
    assert!(
        id.masquerade
            .reasons
            .iter()
            .any(|r| matches!(r, MasqueradeReason::Homoglyph { .. })),
        "{:?}",
        id.masquerade
    );
    let id = id_all(&tool, None, &c);
    assert!(
        id.masquerade.unassessed.contains(&"name_mismatch")
            && recommend(&id).level == RuleLevel::None
    );
    if !cfg!(windows) {
        let dir = ScratchDir::new("ctx");
        let id = identify(&write_in(&dir, "extool.exe", &tool), Tiers::ALL, &c).unwrap();
        assert!(
            !id.fs.motw.is_computed()
                && !id.fs.path_variables.is_computed()
                && !id.computed_tiers.contains(Tier::Context)
        );
    }

    // #55 wiring: OS cross-check is diagnostic only; deep tier tags content when enabled.
    let mut id = id_all(&tool, Some("extool.exe"), &c);
    assert_eq!(id.os_cross_check, Field::NotApplicable);
    let (state, level) = (id.signing_state.clone(), recommend(&id).level);
    id.os_cross_check = Field::Computed(OsCrossCheckSummary {
        agrees: false,
        comparisons: vec![OsComparisonSummary {
            os_index: 0,
            os_code: Some(0x8009_6010),
            outcome: "rust_accepts_os_rejects".to_owned(),
        }],
        secondary_count_differs: false,
    });
    id.masquerade = masquerade::assess(&id, c.protected, c.code_trust, c.known_folders);
    assert_eq!((&id.signing_state, recommend(&id).level), (&state, level));
    let dir = ScratchDir::new("oscheck");
    let disk = identify(&write_in(&dir, "extool.exe", &tool), Tiers::ALL, &c).unwrap();
    assert!(if cfg!(windows) {
        !matches!(disk.os_cross_check, Field::NotRequested)
    } else {
        matches!(disk.os_cross_check, Field::Unavailable(_))
    });

    let id = id_all(&tool, Some("extool.exe"), &c);
    if cfg!(feature = "content-rules") {
        let tags = id.content_tags.computed().unwrap();
        assert!(
            tags.complete && id.computed_tiers.contains(Tier::Deep) && tags.tags.is_empty(),
            "{tags:?}"
        );
    } else {
        assert!(matches!(id.content_tags, Field::Unavailable(_)));
    }
    assert_eq!(
        identify_bytes(&tool, Some("extool.exe"), Tiers::EXECUTION, &c).content_tags,
        Field::NotRequested
    );

    // #345 m4: field-by-field IdentityContext compiles under any feature set.
    let (trust, revocation, validity, protected) = (
        TrustConfig::new(),
        RevocationSet::new(),
        ValidityPolicy::default(),
        ProtectedList::defaults(),
    );
    let explicit = IdentityContext {
        code_trust: &trust,
        tsa_trust: &trust,
        catalogs: None,
        revocation: &revocation,
        validity: &validity,
        now: NOW,
        clock_floor: None,
        protected: &protected,
        known_folders: None,
        flat_algorithms: AlgorithmSet::DEFAULT,
        hash_options: HashOptions::default(),
        max_in_memory: MAX_IN_MEMORY,
        content_rules: None,
        admin_sids: None,
    };
    assert!(matches!(
        id_all(&tool, Some("a.exe"), &explicit).content_tags,
        Field::Unavailable(_)
    ));
}
