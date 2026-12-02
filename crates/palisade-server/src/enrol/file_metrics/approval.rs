//! Explicit decisions under each observed group's current signed policy.
use std::collections::BTreeMap;

use palisade_policy::{
    bundle::BundleSets,
    context::EvaluationContext,
    decision::TraceId,
    evaluate::{Evaluator, Subject},
    facts::{ObjectFacts, PathFact, SignatureSource, SignerFact, SignerStatus},
    lifecycle::RuleClock,
    model::{self, Field, ObjectType},
    scope::TrustedTime,
    unknown::VolumeKind,
};
use palisade_proto::{
    comms::repo::IdentityContent,
    events::{Sha256Hex, TenantId, Timestamp, Uuid7},
};
use sqlx::types::Uuid;
use tokio_stream::StreamExt;

use crate::{
    apps::{FileFacts, FileKind, evidence::SignaturePresence},
    db::{DbError, TenantTx},
    enrol::{
        Authority, PgEnrolStore,
        publication::{require_current, uuid, verified_group},
    },
    inbox::scan::FileDecision,
    recommend::draft,
};

fn identity(raw: &str, hash: Sha256Hex) -> Option<(ObjectType, ObjectFacts)> {
    let content: IdentityContent = serde_json::from_str(raw).ok()?;
    let file = FileFacts::from_content(&content);
    let kind = content.as_map().get("kind")?.get("value")?;
    if file.sha256 != Some(hash)
        || file.empty
        || kind["extension_assisted"] == true
        || kind["executable_content"] == false
        || !kind["parse_error"].is_null()
        // Inventory cannot distinguish applet invocation from a DLL load,
        // package activation from installation, or a batch file's host.
        || kind["pe_sub_kind"] == "cpl"
        || file.kind == Some(FileKind::Package)
        || (file.kind == Some(FileKind::Script)
            && matches!(file.script_kind.as_deref(), None | Some("batch")))
    {
        return None;
    }
    let kind = draft::object_type(&file)?;
    let mut facts = draft::object_facts(&file, None);
    facts.signers = if file.signature == SignaturePresence::Unsigned {
        Some(Vec::new())
    } else {
        embedded_signers(&content)
    };
    Some((kind, facts))
}

/// A single preferred publisher cannot rule out a second signer. Project only
/// a complete list of trusted embedded signatures, with catalog lookup complete.
fn embedded_signers(content: &IdentityContent) -> Option<Vec<SignerFact>> {
    let fields = content.as_map();
    let computed = |key: &str| {
        let field = fields.get(key)?;
        (field["status"] == "computed").then(|| &field["value"])
    };
    let state = computed("signing_state")?;
    let signatures = computed("signatures")?.as_array()?;
    if state["state"] != "trusted"
        || state["catalog"] != "not_listed"
        || !computed("catalog_matches")?.as_array()?.is_empty()
        || fields
            .get("errors")
            .and_then(|e| e.as_array())
            .is_some_and(|errors| {
                errors
                    .iter()
                    .any(|e| e["code"] == "catalog_matches_truncated")
            })
        || signatures.is_empty()
        || signatures.len() >= palisade_fileid::authenticode::MAX_SIGNATURES
    {
        return None;
    }
    signatures
        .iter()
        .map(|s| {
            if s["status"] != "valid"
                || s["trusted"] != true
                || s["validity_error"] != "ok"
                || !["digest_alg", "signer_digest_alg"]
                    .iter()
                    .all(|k| matches!(s[k].as_str(), Some("sha256" | "sha384" | "sha512")))
            {
                return None;
            }
            let timestamp = s["trusted_signing_time"].as_i64();
            let status = match (s["expired_now"].as_bool()?, timestamp) {
                (false, _) => SignerStatus::Valid,
                (true, Some(_)) => SignerStatus::ValidExpiredTimestamped,
                (true, None) => return None,
            };
            let mut signer = SignerFact::new(status, SignatureSource::Embedded);
            let leaf = s.pointer("/chain/certs/0")?;
            signer.publisher = leaf["subject_cn"].as_str().map(str::to_owned);
            signer.issuer = leaf["issuer_cn"].as_str().map(str::to_owned);
            signer.details.leaf_tbs_hash = leaf["tbs_hash"].as_str().map(str::to_owned);
            signer.leaf_thumbprint_sha256 = leaf["sha256_thumbprint"].as_str().map(str::to_owned);
            signer.details.timestamp = timestamp;
            signer.details.countersigned = s["rfc3161_timestamp"].as_bool();
            Some(signer)
        })
        .collect()
}

pub(super) async fn by_group(
    tx: &mut TenantTx,
    authority: &Authority,
    tenant: TenantId,
    hash: Sha256Hex,
    groups: &[String],
    now: Timestamp,
) -> Result<BTreeMap<Uuid7, Option<FileDecision>>, DbError> {
    let mut result = BTreeMap::new();
    if groups.is_empty() {
        return Ok(result);
    }
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT content FROM palisade.file_identity WHERE tenant_id=$1 AND sha256=$2",
    )
    .bind(uuid(tenant.0))
    .bind(hash.as_bytes().as_slice())
    .fetch_optional(tx.conn())
    .await?;
    let identity = raw.as_deref().and_then(|raw| identity(raw, hash));
    let seconds = now.unix_micros().div_euclid(1_000_000);
    let mut context = EvaluationContext::default();
    context.scope.time = Some(TrustedTime {
        unix_secs: seconds,
        trusted: true,
    });
    for key in groups {
        let group = key
            .parse()
            .map_err(|_| DbError("invalid inventory group ID".into()))?;
        let decision = result.entry(group).or_insert(None);
        let Some((kind, facts)) = &identity else {
            continue;
        };
        let Some(head) = PgEnrolStore::published_in(tx, tenant, group).await? else {
            continue;
        };
        let Ok(bundle) = verified_group(authority, &head, tenant, group, now) else {
            continue;
        };
        if require_current(&bundle, now).is_err() {
            continue;
        }
        let Ok(policy) = bundle.validate() else {
            continue;
        };
        let Ok(eval) = Evaluator::with_library(&policy, &BundleSets::new(&bundle)) else {
            continue;
        };
        let eval = eval.at(RuleClock::at(model::Timestamp(seconds)));
        let decide = |facts: &ObjectFacts, context: &EvaluationContext| {
            let subject = Subject {
                object_type: *kind,
                facts,
                context,
                variables: &Default::default(),
            };
            eval.explicit_matches_known(&subject)
                .then(|| FileDecision::from_decision(&eval.evaluate(&subject, TraceId([0; 16]))))
        };
        *decision = copies_decision(tx, tenant, group, hash, facts, &context, decide).await?;
    }
    Ok(result)
}

async fn copies_decision(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
    hash: Sha256Hex,
    facts: &ObjectFacts,
    context: &EvaluationContext,
    decide: impl Fn(&ObjectFacts, &EvaluationContext) -> Option<FileDecision>,
) -> Result<Option<FileDecision>, DbError> {
    // No per-copy lookup for rules determined entirely by content.
    if let Some(decision) = decide(facts, context) {
        return Ok(Some(decision));
    }
    let mut decision = None;
    let mut copies = sqlx::query_as::<_, CopyFacts>(
        "SELECT d.id, d.hostname, f.path, f.fixed_volume, f.user_writable, f.size_bytes,
                encode(f.authenticode_sha256,'hex') AS authenticode
         FROM palisade.inventory_presence_member m
         JOIN palisade.device d ON (d.tenant_id,d.id,d.group_id)=(m.tenant_id,m.device_id,m.group_id)
         JOIN palisade.device_inventory_state s ON (s.tenant_id,s.device_id)=(m.tenant_id,m.device_id)
         JOIN palisade.device_inventory_file f ON (f.tenant_id,f.device_id,f.generation,f.sha256)=
              (m.tenant_id,m.device_id,s.active_generation,m.sha256)
         WHERE m.tenant_id=$1 AND m.group_id=$2 AND m.sha256=$3
           AND NOT d.revoked AND s.complete AND f.removed_at IS NULL",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .bind(hash.as_bytes().as_slice())
    .fetch(tx.conn());
    while let Some(copy) = copies.try_next().await? {
        let mut facts = facts.clone();
        // A mapped drive may have an unreported UNC alias. A short-name
        // candidate may resolve to a different final name.
        if copy.fixed_volume == Some(true)
            && !copy
                .path
                .split(['/', '\\'])
                .any(palisade_fileid::fsctx::path::is_short_name_candidate)
        {
            let mut path = PathFact::new(&copy.path, &Default::default());
            path.volume = Some(VolumeKind::Fixed);
            path.user_writable = copy.user_writable;
            facts.path = path.path.is_resolved().then_some(path);
        }
        if let Some(authenticode) = copy.authenticode {
            facts.set(Field::HashAuthenticodeSha256, authenticode);
        }
        if let Some(size) = copy.size_bytes {
            facts.set(Field::MetaFileSize, size.to_string());
        }
        let mut context = context.clone();
        context.device.hostname = Some(copy.hostname);
        context.scope.device_id = Uuid7::from_bytes(*copy.id.as_bytes());
        let Some(next) = decide(&facts, &context) else {
            return Ok(None);
        };
        // Inventory has no per-directory case-sensitivity flag. Both
        // readings must identify the same rule.
        if let Some(path) = &mut facts.path {
            path.case_sensitive_dir = true;
            if decide(&facts, &context) != Some(next) {
                return Ok(None);
            }
        }
        if decision.is_some_and(|previous| previous != next) {
            return Ok(None);
        }
        decision = Some(next);
    }
    Ok(decision)
}

#[derive(sqlx::FromRow)]
struct CopyFacts {
    id: Uuid,
    hostname: String,
    path: String,
    fixed_volume: Option<bool>,
    user_writable: Option<bool>,
    authenticode: Option<String>,
    size_bytes: Option<i64>,
}
