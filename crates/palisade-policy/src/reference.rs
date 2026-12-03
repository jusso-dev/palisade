//! Reference policy for performance budget benchmarks and tests (#42). Not part of the API.
//!
//! Contains 10,000 mixed rules plus 100,000 ([`Size::Reference`]) or 1,000,000 ([`Size::Million`])
//! SHA-256 entries, 500 publisher rules, 200 path rules, and 50 regex rules.

use palisade_core::path::VolumeMap;

use crate::bundle::{BundleLimits, Header, Source, SourceRevisions, Target, TargetScope};
use crate::context::EvaluationContext;
use crate::decision::Outcome;
use crate::facts::{ObjectFacts, PathFact, SignatureSource, SignerFact, SignerStatus};
use crate::library::{Catalogue, Library, LibraryId, LibraryRef, Pin, Visibility};
use crate::model::{Criterion, Field, Match, PolicyDocument, PrecedenceModel};
use crate::unknown::VolumeKind;
use crate::validate::ValidatedPolicy;

/// Hash set size for the reference policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    /// 100,000 hashes.
    Reference,
    /// 1,000,000 hashes.
    Million,
}

impl Size {
    const fn hashes(self) -> u32 {
        match self {
            Self::Reference => 100_000,
            Self::Million => 1_000_000,
        }
    }
}

/// Non-hash-set rule count in the reference policy.
pub const OTHER_RULES: u32 = 10_000;
/// Publisher rule count.
pub const PUBLISHERS: u32 = 500;
/// Path rule count.
pub const PATHS: u32 = 200;
/// Regex rule count.
pub const REGEXES: u32 = 50;
/// ID of the reference hash set library (#368).
pub const HASH_SET_ID: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d5e70";
/// SHA-256 blocked by the mandatory deny rule.
pub const MANDATORY: &str = "dead00000000000000000000000000000000000000000000000000000000beef";

fn id(kind: u16, n: u32) -> String {
    format!(
        "01936b2e-{kind:04x}-7{:03x}-9f21-{:012x}",
        n >> 20,
        u64::from(n & 0xf_ffff)
    )
}

/// Returns the SHA-256 hex digest of hash-set entry `n`.
#[must_use]
pub fn hash(n: u32) -> String {
    format!(
        "{:016x}{:048x}",
        0x5ef0_u64 << 48 | u64::from(n),
        u64::from(n)
    )
}

fn crit(field: &str, operator: &str, values: &[String]) -> serde_json::Value {
    serde_json::json!({"criterion": {"field": field, "operator": operator, "values": values}})
}

fn rule(kind: u16, n: u32, tree: serde_json::Value, action: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id(kind, n),
        "name": format!("R{kind}-{n}"),
        "object_types": ["executable", "library", "installer"],
        "match": tree,
        "action": {"type": action},
    })
}

/// Builds the reference [`PolicyDocument`] under `model`.
#[must_use]
pub fn document(size: Size, model: PrecedenceModel) -> PolicyDocument {
    let mut rules = Vec::new();
    let per = 25;
    for r in 0..size.hashes() / per {
        let values: Vec<String> = (0..per).map(|k| hash(r * per + k)).collect();
        rules.push(rule(1, r, crit("hash.sha256", "equals", &values), "allow"));
    }
    for n in 0..PUBLISHERS {
        let pub_c = crit("signer.publisher", "equals", &[format!("Publisher {n}")]);
        let tree = if n % 2 == 0 {
            pub_c
        } else {
            serde_json::json!({"all": [pub_c, crit("meta.product_name", "equals", &[format!("Product {n}")])]})
        };
        rules.push(rule(2, n, tree, "allow"));
    }
    for n in 0..PATHS {
        let tree = if n % 2 == 0 {
            crit(
                "path.directory",
                "starts_with",
                &[format!(r"C:\Program Files\Vendor {n}")],
            )
        } else {
            crit(
                "path.full",
                "wildcard",
                &[format!(r"C:\Program Files\Vendor {n}\*\*.exe")],
            )
        };
        rules.push(rule(3, n, tree, if n % 4 == 3 { "deny" } else { "allow" }));
    }
    for n in 0..REGEXES {
        let tree = serde_json::json!({"all": [
            crit("signer.publisher", "equals", &[format!("Publisher {n}")]),
            crit("meta.original_filename", "regex", &[format!("tool{n}[0-9]*\\.exe")]),
        ]});
        rules.push(rule(4, n, tree, "audit"));
    }
    let rest = OTHER_RULES - PUBLISHERS - PATHS - REGEXES;
    for n in 0..rest {
        let tree = match n % 3 {
            0 => crit(
                "hash.sha256",
                "equals",
                &[format!("{:064x}", 0xabcd_0000_u64 + u64::from(n))],
            ),
            1 => serde_json::json!({"all": [
                crit("signer.publisher", "equals", &[format!("Publisher {}", n % PUBLISHERS)]),
                crit("path.file_name", "equals", &[format!("app{n}.exe")]),
            ]}),
            _ => crit("hash.sha1", "equals", &[format!("{:040x}", u64::from(n))]),
        };
        rules.push(rule(5, n, tree, if n % 3 == 2 { "deny" } else { "allow" }));
    }
    for (i, r) in rules.iter_mut().enumerate() {
        let i = u32::try_from(i).unwrap_or(u32::MAX);
        if let Some(obj) = r.as_object_mut() {
            obj.insert("order".into(), (200_000 + i % 700_000).into());
            obj.insert("priority".into(), i.into());
        }
    }
    let mandatory = vec![rule(
        6,
        0,
        crit("hash.sha256", "equals", &[MANDATORY.to_owned()]),
        "deny",
    )];
    let model_name = match model {
        PrecedenceModel::DenyWins => "deny_wins",
        PrecedenceModel::AllowWins => "allow_wins",
        PrecedenceModel::Specificity => "specificity",
        PrecedenceModel::FirstMatch => "first_match",
        PrecedenceModel::Priority => "priority",
    };
    let json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "name": "Reference",
            "revision": 1,
            "mode": "enforce",
            "precedence_model": model_name,
            "rule_sets": [
                "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001",
                "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002"
            ],
        },
        "rule_sets": [
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Reference", "kind": "mixed", "rules": rules},
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002", "name": "Mandatory", "kind": "blocklist", "mandatory": true, "rules": mandatory},
        ],
    });
    match serde_json::from_value(json) {
        Ok(doc) => doc,
        Err(e) => panic!("the reference policy is not a document: {e}"),
    }
}

/// Builds and validates the reference policy.
///
/// # Panics
///
/// Panics if the reference policy fails validation.
#[must_use]
pub fn policy(size: Size, model: PrecedenceModel) -> ValidatedPolicy {
    match document(size, model).validate() {
        Ok(p) => p,
        Err(e) => panic!("the reference policy does not validate: {e:?}"),
    }
}

fn compile_bundle(policy: &ValidatedPolicy, catalogue: &Catalogue, label: &str) -> Vec<u8> {
    let p = &policy.document().policy;
    let source = Source {
        policy,
        catalogue,
        from: Visibility::Global,
        sources: SourceRevisions {
            policies: vec![(p.id, p.revision)],
            libraries: Vec::new(),
        },
        facts: crate::analysis::Facts::default(),
        admin: None,
    };
    match crate::bundle::compile(&source, reference_header(), &BundleLimits::DEFAULT) {
        Ok(c) => c.bytes,
        Err(e) => panic!("the {label} policy does not compile into a bundle: {e}"),
    }
}

/// Compiles the reference policy into bundle bytes (#43) with no library sets.
///
/// # Panics
///
/// Panics if compilation fails.
#[must_use]
pub fn bundle(size: Size, model: PrecedenceModel) -> Vec<u8> {
    let policy = policy(size, model);
    let catalogue = match Catalogue::new(Vec::new()) {
        Ok(c) => c,
        Err(e) => panic!("an empty catalogue: {e:?}"),
    };
    compile_bundle(&policy, &catalogue, "reference")
}

/// Compiles the reference policy using a first-class library hash set (#368).
///
/// # Panics
///
/// Panics if validation or compilation fails.
#[must_use]
pub fn hash_set_bundle(size: Size, model: PrecedenceModel) -> Vec<u8> {
    let mut doc = document(size, model);
    let set_id: LibraryId = match serde_json::from_value(serde_json::json!(HASH_SET_ID)) {
        Ok(id) => id,
        Err(e) => panic!("not a library ID: {e}"),
    };
    let hash_rules = usize::try_from(size.hashes() / 25).unwrap_or(usize::MAX);
    let set = &mut doc.rule_sets[0];
    let mut rule = set.rules[0].clone();
    set.rules.drain(..hash_rules);
    rule.match_ = Match::Criterion(Criterion::in_hash_set(
        Field::HashSha256,
        LibraryRef {
            id: set_id,
            pin: Pin::Version(1),
        },
        false,
    ));
    set.rules.push(rule);
    let policy = match doc.validate() {
        Ok(p) => p,
        Err(e) => panic!("the hash set policy does not validate: {e:?}"),
    };
    let hashes: Vec<String> = (0..size.hashes()).map(hash).collect();
    let library: Library = match serde_json::from_value(serde_json::json!({
        "id": HASH_SET_ID,
        "version": 1,
        "name": "Reference hashes",
        "realm": "global",
        "content": {"kind": "hash_set", "field": "hash.sha256", "hashes": hashes},
    })) {
        Ok(l) => l,
        Err(e) => panic!("not a library: {e}"),
    };
    let catalogue = match Catalogue::new(vec![library]) {
        Ok(c) => c,
        Err(e) => panic!("the catalogue does not build: {e:?}"),
    };
    compile_bundle(&policy, &catalogue, "hash set")
}

fn reference_header() -> Header {
    let id = |n: u8| {
        let mut b = [0u8; 16];
        b[6] = 0x70;
        b[8] = 0x80;
        b[15] = n;
        palisade_core::Uuid7::from_bytes(b)
    };
    let (Some(tenant), Some(group)) = (id(1), id(2)) else {
        panic!("not UUIDv7s");
    };
    Header::new(
        Target {
            tenant,
            scope: TargetScope::Group(group),
        },
        1,
        1_764_201_600_000_000,
    )
}

/// Benchmark subject cases measured against the reference policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Case {
    /// Entry in the hash set.
    HashHit,
    /// Publisher rule matching publisher and product.
    PublisherHit,
    /// Path wildcard allow rule.
    PathWildcard,
    /// Unmatched object (implicit deny).
    UnknownBlock,
    /// Mandatory deny hash.
    MandatoryDeny,
}

impl Case {
    /// All benchmark cases.
    pub const ALL: [Self; 5] = [
        Self::HashHit,
        Self::PublisherHit,
        Self::PathWildcard,
        Self::UnknownBlock,
        Self::MandatoryDeny,
    ];

    /// Benchmark name for this case.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HashHit => "eval_hash_hit",
            Self::PublisherHit => "eval_publisher_hit",
            Self::PathWildcard => "eval_path_wildcard",
            Self::UnknownBlock => "eval_unknown_block",
            Self::MandatoryDeny => "eval_mandatory_deny",
        }
    }

    /// Generates fully populated [`ObjectFacts`] for variant `i`.
    #[must_use]
    pub fn facts(self, i: u32, size: Size) -> ObjectFacts {
        let (sha, path, signer) = match self {
            Self::HashHit => (
                hash(i.wrapping_mul(7919) % size.hashes()),
                r"C:\Users\u\Downloads\setup.exe".to_owned(),
                None,
            ),
            Self::PublisherHit => {
                let n = (i % (PUBLISHERS / 2)) * 2 + 1;
                (
                    format!("{:064x}", 0xffff_0000_u64 + u64::from(i)),
                    r"C:\Apps\x\tool.exe".to_owned(),
                    Some((format!("Publisher {n}"), format!("Product {n}"))),
                )
            }
            Self::PathWildcard => {
                let n = (i % (PATHS / 4)) * 4 + 1;
                (
                    format!("{:064x}", 0xeeee_0000_u64 + u64::from(i)),
                    format!(r"C:\Program Files\Vendor {n}\bin\app.exe"),
                    None,
                )
            }
            Self::UnknownBlock => (
                format!("{:064x}", 0xdddd_0000_u64 + u64::from(i)),
                format!(r"C:\Users\u\AppData\Local\Temp\{i}\x.exe"),
                Some(("Unknown Signer".to_owned(), "Unknown".to_owned())),
            ),
            Self::MandatoryDeny => (
                MANDATORY.to_owned(),
                r"C:\Program Files\Vendor 1\bin\a.exe".to_owned(),
                None,
            ),
        };
        let mut facts = ObjectFacts::new()
            .with(Field::HashSha256, sha)
            .with(
                Field::HashSha1,
                format!("{:040x}", 0xf000_0000_u64 + u64::from(i)),
            )
            .with(Field::MetaOriginalFilename, "tool.exe")
            .with_path(
                PathFact::new(&path, &VolumeMap::new())
                    .with_user_writable(false)
                    .with_volume(VolumeKind::Fixed),
            );
        let signers = match signer {
            Some((publisher, product)) => {
                facts.set(Field::MetaProductName, product);
                vec![SignerFact {
                    status: SignerStatus::Valid,
                    source: SignatureSource::Embedded,
                    publisher: Some(publisher),
                    issuer: Some("Example CA".to_owned()),
                    leaf_thumbprint_sha256: Some("ab".repeat(32)),
                    details: Default::default(),
                }]
            }
            None => Vec::new(),
        };
        facts.with_signers(signers)
    }

    /// Expected outcome under `deny_wins`.
    #[must_use]
    pub const fn expected(self) -> Outcome {
        match self {
            Self::HashHit | Self::PublisherHit | Self::PathWildcard => Outcome::Allowed,
            Self::UnknownBlock | Self::MandatoryDeny => Outcome::Blocked,
        }
    }
}

/// Returns an empty [`EvaluationContext`].
#[must_use]
pub fn context() -> EvaluationContext {
    EvaluationContext::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::TraceId;
    use crate::evaluate::{Evaluator, Subject};
    use crate::facts::PathVariables;
    use crate::model::ObjectType;

    #[test]
    fn the_reference_policy_validates_and_decides_each_case() {
        let p = policy(Size::Reference, PrecedenceModel::DenyWins);
        let rules: usize = p.document().rule_sets.iter().map(|s| s.rules.len()).sum();
        assert_eq!(rules, 4_000 + 10_000 + 1);
        let e = Evaluator::new(&p).unwrap();
        assert_eq!(
            e.index_stats().always_eval,
            0,
            "every reference rule is indexed"
        );
        let (v, c) = (PathVariables::new(), context());
        for case in Case::ALL {
            for i in [0, 1, 99] {
                let f = case.facts(i, Size::Reference);
                let s = Subject {
                    object_type: ObjectType::Executable,
                    facts: &f,
                    variables: &v,
                    context: &c,
                };
                let d = e.evaluate(&s, TraceId([0; 16]));
                assert_eq!(d.outcome(), case.expected(), "{case:?} {i}");
                assert_eq!(
                    d.matched_rule().is_some(),
                    case != Case::UnknownBlock,
                    "{case:?} {i}"
                );
                assert_eq!(d, e.evaluate_linear(&s, TraceId([0; 16])), "{case:?} {i}");
            }
        }
    }
}
