//! Golden policy bundles (#43): committed canonical bytes and hashes (`PALISADE_BLESS=1` regenerates).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use palisade_core::Uuid7;
use palisade_policy::bundle::format::hex;
use palisade_policy::bundle::{
    AgentVersion, Body, BundleLimits, Header, InlineLibrary, PolicyBundle, SetContent,
    SourceRevisions, Target, TargetScope, decode_header,
};
use palisade_policy::hashset::Digests;
use palisade_policy::library::{LibraryId, LibraryRef, Pin};
use palisade_policy::model::{Criterion, Field, Match, Mode, PolicyDocument};
use palisade_policy::test_util::{
    PolicyBuilder, RuleBuilder, RuleSetBuilder, all, hash, publisher, under,
};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/bundles")
}
fn id(text: &str) -> Uuid7 {
    text.parse().unwrap()
}

fn header(scope: TargetScope, version: u64) -> Header {
    Header {
        min_agent_version: AgentVersion::new(0, 1, 0),
        expires_at: Some(1_767_225_600_000_000),
        ..Header::new(
            Target {
                tenant: id("01890a5d-ac96-774b-bcce-b302099a8057"),
                scope,
            },
            version,
            1_764_201_600_000_000,
        )
    }
}

fn bundle(doc: PolicyDocument, scope: TargetScope, version: u64) -> PolicyBundle {
    let sources = SourceRevisions {
        policies: vec![(doc.policy.id, doc.policy.revision)],
        libraries: Vec::new(),
    };
    PolicyBundle::new(
        header(scope, version),
        Body::new(doc, Vec::new(), sources).unwrap(),
    )
}

fn hash_set_bundle(scope: TargetScope) -> PolicyBundle {
    let set = LibraryRef {
        id: LibraryId(id("01890a5d-ac96-774b-bcce-b302099a8068")),
        pin: Pin::Version(3),
    };
    let mut doc = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
        .build();
    doc.rule_sets[0].rules[0].match_ =
        Match::Criterion(Criterion::in_hash_set(Field::HashSha256, set, false));
    let library = InlineLibrary {
        id: set.id,
        resolved_version: 3,
        content: SetContent::HashSet {
            field: Field::HashSha256,
            digests: Digests::from_digests([[0xcc; 32], [0xaa; 32], [0xbb; 32]]),
        },
    };
    let sources = SourceRevisions {
        policies: vec![(doc.policy.id, doc.policy.revision)],
        libraries: vec![(set.id, 3)],
    };
    PolicyBundle::new(
        header(scope, 7),
        Body::new(doc, vec![library], sources).unwrap(),
    )
}

fn cases() -> Vec<(&'static str, PolicyBundle)> {
    let group = TargetScope::Group(id("01890a5d-ac96-774b-bcce-b302099a8058"));
    let device = TargetScope::Device(id("01890a5d-ac96-774b-bcce-b302099a8059"));
    let mut baseline = PolicyBuilder::new()
        .mode(Mode::Audit)
        .rule_set(
            RuleSetBuilder::allowlist(1)
                .rule(RuleBuilder::allow(
                    1,
                    publisher("CN=Example Software, O=Example, C=AU"),
                ))
                .rule(RuleBuilder::allow(
                    2,
                    all(vec![under("C:\\Program Files\\Example"), hash('a')]),
                )),
        )
        .rule_set(RuleSetBuilder::mandatory_blocklist(2).rule(RuleBuilder::deny(3, hash('b'))))
        .build();
    baseline.rule_sets[0].rules[0].name = "Cafe\u{301} tools".to_owned();
    baseline.rule_sets[0].rules[0].metadata.ticket_ref = Some("CHG-1".to_owned());
    vec![
        ("minimal", bundle(PolicyBuilder::new().build(), group, 1)),
        ("baseline", bundle(baseline, device, 42)),
        ("hash_set", hash_set_bundle(group)),
    ]
}

#[test]
fn golden_bundles_are_byte_identical_and_round_trip() {
    let bless = std::env::var_os("PALISADE_BLESS").is_some();
    let hint = "Regenerate with:\n  PALISADE_BLESS=1 cargo test -p palisade-policy --all-features --test bundle_golden";
    for (name, bundle) in cases() {
        let bytes = bundle.to_bytes().unwrap();
        let text = format!(
            "bundle_hash {}\ndecision_hash {}\nmetadata_digest {}\nbytes {}\n",
            hex(&bundle.bundle_hash().unwrap()),
            hex(&bundle.decision_hash().unwrap()),
            hex(bundle.body.metadata_digest()),
            bytes.len()
        );
        let (bin, sum) = (
            dir().join(format!("{name}.cbor")),
            dir().join(format!("{name}.txt")),
        );
        if bless {
            fs::create_dir_all(dir()).unwrap();
            fs::write(&bin, &bytes).unwrap();
            fs::write(&sum, &text).unwrap();
        } else {
            assert!(
                fs::read(&bin).unwrap_or_default() == bytes,
                "{name}.cbor differs. {hint}"
            );
            assert_eq!(
                fs::read_to_string(&sum)
                    .unwrap_or_default()
                    .replace("\r\n", "\n"),
                text,
                "{name}.txt differs. {hint}"
            );
        }
        let disk = fs::read(&bin).unwrap();
        let decoded = PolicyBundle::decode(&disk, &BundleLimits::DEFAULT).unwrap();
        assert_eq!(decoded, bundle, "{name}");
        assert_eq!(
            decode_header(&disk, &BundleLimits::DEFAULT).unwrap(),
            bundle.header,
            "{name}"
        );
        decoded.validate().unwrap();
    }
}
