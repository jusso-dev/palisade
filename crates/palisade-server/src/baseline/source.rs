//! Baselines as a recommendation source (#77): proposals only.
//!
//! [`propose`] treats a baseline as one asserted application (like a
//! capture, #72) and runs the normal recommendation engine (#74) over it,
//! preferring publisher, product and version rules for signed files
//! ([`Preference::UpdateTolerant`]), so a stock image becomes mostly signer
//! rules plus a bounded hash remainder, never a bulk hash list. Path
//! identities are never offered: a baseline cannot show that a path is on a
//! fixed disk users cannot write.
//!
//! Each [`Proposal`] says how far its baseline is trusted. One from an
//! imported offline scan, or from a partial inventory, is never
//! auto-approvable, and [`guardrails`] adds a `hold` result to it whatever
//! the tenant's settings, so auto-apply (#75) never picks it and a person
//! must approve it. Nothing here publishes: proposals go through
//! [`crate::recommend::review::intake`] like any other.

use std::collections::BTreeSet;

use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::Serialize;

use super::{Baseline, BaselineSource};
use crate::apps::evidence::Sighting;
use crate::apps::{Application, Evidence, FileFacts, FileKind, Member, Role, Source};
use crate::recommend::guard::{self, GuardId, GuardrailResult, Settings};
use crate::recommend::{Config, Identity, Preference, Recommendation, recommend};

/// A recommendation from a baseline.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Proposal {
    /// The recommendation.
    #[serde(flatten)]
    pub recommendation: Recommendation,
    /// The baseline.
    pub baseline: Uuid7,
    /// Its version.
    pub version: u32,
    /// Where it came from.
    pub source: BaselineSource,
    /// How far it is trusted.
    pub confidence: u8,
    /// Whether it may ever be approved without a person: only for an
    /// agent-collected, complete baseline.
    pub auto_approvable: bool,
}

fn role(kind: FileKind) -> Option<Role> {
    Some(match kind {
        FileKind::Exe => Role::Exe,
        FileKind::Dll => Role::Dll,
        FileKind::Driver => Role::Driver,
        FileKind::Script => Role::Script,
        FileKind::Installer => Role::Installer,
        FileKind::Package => Role::Package,
        FileKind::Other => return None,
    })
}

/// The evidence a baseline gives, and the application it stands for.
#[must_use]
pub fn evidence(b: &Baseline) -> (Evidence, Application) {
    let mut ev = Evidence::default();
    let device = HostId(b.id);
    let mut members = Vec::new();
    let mut member_hashes: BTreeSet<Sha256Hex> = BTreeSet::new();
    for e in &b.entries {
        let facts = ev.files.entry(e.sha256).or_insert_with(|| FileFacts {
            sha256: Some(e.sha256),
            kind: Some(e.kind),
            // An imported entry never has one; re-checked here.
            publisher: e.signer.clone().filter(|_| b.source.agent_collected()),
            signer_product: e.product.clone().filter(|_| e.signer.is_some()),
            product_name: e.product.clone(),
            file_version: e.version.clone(),
            masquerade: e.masquerade,
            ..FileFacts::default()
        });
        if facts.kind == Some(FileKind::Script) && facts.script_kind.is_none() {
            // The captured language, else the path's (older entries).
            facts.script_kind = e.script_kind.clone().or_else(|| {
                e.path
                    .as_deref()
                    .and_then(|p| crate::discovery::kind_from_path(p).1)
                    .map(str::to_owned)
            });
        }
        ev.add_sighting(
            e.sha256,
            Sighting {
                device,
                path: e.path.clone(),
                user_writable: e.user_writable,
                fixed_volume: e.fixed_volume.filter(|_| b.source.agent_collected()),
                first_seen: Some(b.created_at),
            },
        );
        if let Some(role) = role(e.kind)
            && member_hashes.insert(e.sha256)
        {
            members.push(Member {
                sha256: e.sha256,
                role,
                confidence: b.confidence,
                version: e.version.clone(),
                pinned: true,
            });
        }
    }
    let app = Application {
        id: b.id,
        keys: vec![format!("baseline:{}", b.id)],
        name: format!("{} v{}", b.name, b.version),
        custom_name: true,
        vendor: None,
        version_range: None,
        members,
        publishers: Vec::new(),
        install_locations: Vec::new(),
        product_codes: Vec::new(),
        pfns: Vec::new(),
        source: Source::Capture,
        confidence: b.confidence,
        shared_component: false,
        first_seen: Some(b.created_at),
        last_active: None,
        last_seen: Some(b.created_at),
        device_count: 1,
        user_count: 0,
        tags: vec!["baseline".to_owned()],
        category: None,
        excluded: Vec::new(),
    };
    (ev, app)
}

/// The rule proposals a baseline gives, skipping what `current` (the
/// policy in force) already allows or denies. Returns the evidence too,
/// for [`guardrails`].
#[must_use]
pub fn propose(
    b: &Baseline,
    current: Option<&palisade_policy::evaluate::Evaluator<'_>>,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> (Vec<Proposal>, Evidence) {
    let (ev, app) = evidence(b);
    let config = Config {
        allowed: [
            Identity::Hash,
            Identity::PublisherProductVersion,
            Identity::PublisherProduct,
        ]
        .into(),
        preference: Preference::UpdateTolerant,
        ..Config::default()
    };
    let report = recommend(&ev, &[app], current, &config, now, new_id);
    let auto = b.source.agent_collected() && !b.partial;
    let out = report
        .recommendations
        .into_iter()
        .map(|recommendation| Proposal {
            recommendation,
            baseline: b.id,
            version: b.version,
            source: b.source,
            confidence: b.confidence,
            auto_approvable: auto,
        })
        .collect();
    (out, ev)
}

/// The chosen proposals evaluated in an isolated enforce-mode allowlist against
/// the baseline's distinct file identities. This previews inventory coverage.
#[derive(Default, Serialize)]
pub(super) struct InventoryPreview {
    would_allow: usize,
    would_block: usize,
    unsupported: usize,
}

pub(super) fn preview_inventory(
    proposals: &[Proposal],
    evidence: &Evidence,
) -> Result<InventoryPreview, String> {
    use crate::recommend::draft;
    use palisade_policy::evaluate::Evaluator;

    let rules = proposals
        .iter()
        .flat_map(|p| p.recommendation.chosen.rules.iter().cloned())
        .collect::<Vec<_>>();
    let policy = draft::validate(&rules).map_err(|e| e.join(", "))?;
    let evaluator = Evaluator::new(&policy).map_err(|e| e.to_string())?;
    let mut preview = InventoryPreview::default();
    for file in evidence.files.values() {
        if draft::object_type(file).is_none() {
            preview.unsupported += 1;
        } else if draft::allows(&evaluator, file, None) {
            preview.would_allow += 1;
        } else {
            preview.would_block += 1;
        }
    }
    Ok(preview)
}

/// The guardrail results of a proposal ([`guard::check`]), plus a dedicated
/// `G020` (`unverified_baseline`, floor `hold`) result for one that is not
/// auto-approvable (imported offline scan or partial inventory). Because
/// `G020` has floor `Hold`, an imported or partial baseline never auto-approves
/// anything regardless of tenant settings, while allowing tenants to raise its
/// severity to `Block` via [`Settings`].
#[must_use]
pub fn guardrails(
    p: &Proposal,
    ctx: &guard::Context<'_>,
    settings: &Settings,
) -> Vec<GuardrailResult> {
    let mut out = guard::check(&p.recommendation, ctx, settings);
    if !p.auto_approvable && !out.iter().any(|r| r.id == GuardId::UnverifiedBaseline) {
        out.push(settings.result(
            GuardId::UnverifiedBaseline,
            format!(
                "from baseline {} v{} ({}, confidence {}): never approved automatically",
                p.baseline,
                p.version,
                p.source.as_str(),
                p.confidence
            ),
        ));
    }
    out
}
