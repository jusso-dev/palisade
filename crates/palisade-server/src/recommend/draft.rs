//! Building rule drafts, and checking them with `palisade-policy`: every
//! draft is validated in a throwaway policy, then evaluated against the
//! files it claims to cover and every other file in the repository.

use palisade_core::path::VolumeMap;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::{Outcome, TraceId};
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::model::{
    Criterion, Field, Match, ObjectType, Operator, PolicyDocument, Rule, ScriptKind,
};
use palisade_policy::unknown::VolumeKind;
use palisade_policy::validate::ValidatedPolicy;
use serde_json::json;

use crate::apps::{FileFacts, FileKind};

/// Most values in one criterion (the policy model's limit).
pub const MAX_VALUES: usize = palisade_policy::model::limits::MAX_VALUES_PER_CRITERION;

/// The policy object type of a file, or `None` for a file no allow rule
/// applies to.
#[must_use]
pub fn object_type(f: &FileFacts) -> Option<ObjectType> {
    Some(match f.kind? {
        FileKind::Exe => ObjectType::Executable,
        FileKind::Dll => ObjectType::Library,
        FileKind::Driver => ObjectType::Driver,
        FileKind::Installer => ObjectType::Installer,
        FileKind::Package => ObjectType::PackagedApp,
        FileKind::Script => ObjectType::Script(match f.script_kind.as_deref() {
            Some("power_shell" | "powershell") => ScriptKind::Powershell,
            Some("batch") => ScriptKind::Batch,
            Some("vb_script" | "vbscript") => ScriptKind::Vbscript,
            Some("j_script" | "jscript") => ScriptKind::Jscript,
            Some("cmd") => ScriptKind::Cmd,
            Some("java") => ScriptKind::Java,
            Some("reg") => ScriptKind::Reg,
            Some("wsf") => ScriptKind::Wsf,
            Some("wsc") => ScriptKind::Wsc,
            Some("python") => ScriptKind::Python,
            _ => ScriptKind::Other,
        }),
        FileKind::Other => return None,
    })
}

/// The facts the agent would report for the file, as far as the stored
/// identity knows them: the SHA-256, the trusted signer's publisher, the
/// version resource's product name and file version, and, when given, a
/// path on a fixed disk users cannot write. An unknown signer is an absent
/// fact, so no publisher criterion can match it.
#[must_use]
pub fn object_facts(f: &FileFacts, path: Option<&str>) -> ObjectFacts {
    let mut o = ObjectFacts::new();
    if let Some(s) = f.sha256 {
        o.set(Field::HashSha256, s.to_string());
    }
    if let Some(p) = &f.product_name {
        o.set(Field::MetaProductName, p.clone());
    }
    if let Some(v) = &f.file_version {
        o.set(Field::MetaFileVersion, v.clone());
    }
    // Mirror the agent: even an untrusted MSI can report a ProductCode.
    // Every installer proposal separately requires a matching trusted signer.
    if let Some(code) = &f.product_code {
        o.set(Field::MsiProductCode, code.clone());
    }
    if let Some(pfn) = f.pfn.as_ref().filter(|_| f.package_verified) {
        o.set(Field::PackageFamilyName, pfn.clone());
    }
    o.signers = f.publisher.as_ref().map(|p| {
        let (status, source) = if f.catalog_signed {
            (SignerStatus::CatalogSigned, SignatureSource::Catalog)
        } else {
            (SignerStatus::Valid, SignatureSource::Embedded)
        };
        let mut s = SignerFact::new(status, source);
        s.publisher = Some(p.clone());
        s.details.leaf_tbs_hash.clone_from(&f.signer_tbs);
        if !f.signer_ekus.is_empty() {
            s.details.eku = Some(f.signer_ekus.clone());
        }
        vec![s]
    });
    if let Some(p) = path {
        o.path = Some(
            PathFact::new(p, &VolumeMap::default())
                .with_volume(VolumeKind::Fixed)
                .with_user_writable(false),
        );
    }
    o
}

/// A path the draft may use: a drive path whose keys are reliable, on a
/// fixed disk users cannot write. Returns the normalised text.
#[must_use]
pub fn safe_path(raw: &str) -> Option<String> {
    let fact = PathFact::new(raw, &VolumeMap::default())
        .with_volume(VolumeKind::Fixed)
        .with_user_writable(false);
    (fact.acl_proven() && fact.keys_reliable()).then(|| fact.path.as_str().to_owned())
}

/// `field equals values`, in chunks of at most [`MAX_VALUES`], one match
/// tree per chunk.
#[must_use]
pub fn equals_chunks(field: Field, values: &[String]) -> Vec<Match> {
    values
        .chunks(MAX_VALUES)
        .map(|c| Match::Criterion(Criterion::new(field, Operator::Equals, c.iter().cloned())))
        .collect()
}

/// Publisher and product, with `version or later` when given.
#[must_use]
pub fn publisher_tree(publisher: &str, product: &str, min_version: Option<&str>) -> Match {
    let mut all = vec![
        Match::Criterion(Criterion::new(
            Field::SignerPublisher,
            Operator::Equals,
            [publisher],
        )),
        Match::Criterion(Criterion::new(
            Field::MetaProductName,
            Operator::Equals,
            [product],
        )),
    ];
    if let Some(v) = min_version {
        all.push(Match::Criterion(Criterion::new(
            Field::MetaFileVersion,
            Operator::VersionGe,
            [v],
        )));
    }
    Match::All(all)
}

/// Wraps `rules` in a policy with one allowlist and validates it.
///
/// # Errors
///
/// The validation messages.
pub fn validate(rules: &[Rule]) -> Result<ValidatedPolicy, Vec<String>> {
    // Fixed IDs: this document exists only to be checked.
    let doc = json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01900000-0000-7000-8000-00000000c0de",
            "name": "Recommendation check",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": ["01900000-0000-7000-8000-00000000c0df"],
        },
        "rule_sets": [{
            "id": "01900000-0000-7000-8000-00000000c0df",
            "name": "Recommended rules",
            "kind": "allowlist",
            "rules": rules,
        }],
    });
    let doc: PolicyDocument = serde_json::from_value(doc).map_err(|e| vec![e.to_string()])?;
    doc.validate()
        .map_err(|errs| errs.into_iter().map(|e| e.to_string()).collect())
}

/// Builds an [`EvaluationContext`] carrying observed parent and grandparent
/// process facts, if any (#74, #75).
#[must_use]
pub fn ancestor_context(
    obs: Option<&crate::apps::evidence::AncestorObservation>,
) -> EvaluationContext {
    let mut ctx = EvaluationContext::default();
    let Some(obs) = obs else {
        return ctx;
    };
    ctx.process.parent.path.clone_from(&obs.parent_path);
    ctx.process.parent.file_name = obs
        .parent_path
        .as_deref()
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    ctx.process.parent.sha256 = obs.parent_sha256.map(|h| h.to_string());
    ctx.process
        .parent
        .publisher
        .clone_from(&obs.parent_publisher);
    ctx.process
        .grandparent
        .path
        .clone_from(&obs.grandparent_path);
    ctx.process.grandparent.file_name = obs
        .grandparent_path
        .as_deref()
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    ctx.process.grandparent.sha256 = obs.grandparent_sha256.map(|h| h.to_string());
    ctx.process
        .grandparent
        .publisher
        .clone_from(&obs.grandparent_publisher);
    ctx
}

/// Whether `policy` allows a file with these facts, as enforce mode sees it.
#[must_use]
pub fn allows(evaluator: &Evaluator<'_>, f: &FileFacts, path: Option<&str>) -> bool {
    allows_with_context(evaluator, f, path, &EvaluationContext::default())
}

/// Whether `policy` allows a file with these facts and execution context.
#[must_use]
pub fn allows_with_context(
    evaluator: &Evaluator<'_>,
    f: &FileFacts,
    path: Option<&str>,
    context: &EvaluationContext,
) -> bool {
    let Some(object_type) = object_type(f) else {
        return false;
    };
    let facts = object_facts(f, path);
    allows_object(evaluator, object_type, &facts, context)
}

pub(crate) fn allows_object(
    evaluator: &Evaluator<'_>,
    object_type: ObjectType,
    facts: &ObjectFacts,
    context: &EvaluationContext,
) -> bool {
    let variables = PathVariables::default();
    let subject = Subject {
        object_type,
        facts,
        variables: &variables,
        context,
    };
    evaluator.evaluate(&subject, TraceId([0; 16])).outcome() == Outcome::Allowed
}
