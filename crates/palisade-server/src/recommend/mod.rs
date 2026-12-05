//! Rule recommendations (#74): from grouped applications (#72) and observed
//! executions, the allow rules that would cover what legitimately runs.
//!
//! Recommendations are proposals only. [`guard`] checks them against the
//! guardrails and [`change`] turns accepted ones into a policy draft for
//! the normal publish path (#75); nothing here publishes. Each
//! [`Recommendation`] carries policy-model rule drafts that validate with
//! `palisade-policy`, the evidence behind them, alternatives with what
//! each would also allow, risk notes and a templated explanation.
//!
//! # How a recommendation is chosen
//!
//! 1. **Candidates.** Files of an executable kind that ran or loaded at
//!    least [`Config::min_executions`] times on at least
//!    [`Config::min_devices`] devices (one in a single-device tenant), or
//!    that a capture or an administrator placed in an application. Files
//!    the current policy already allows are skipped, and so are files it
//!    explicitly denies: a recommendation never works around a deny.
//!    Masquerading and empty files are never recommended.
//! 2. **Clusters.** One per application, split into parts: the files of
//!    each trusted publisher and product, and the rest. Files in no
//!    application are their own cluster.
//! 3. **Identities.** For each part, the candidate identities in the
//!    policy trace's draft order ([`palisade_policy::trace::DraftIdentity`]):
//!    hash, then publisher with product and the lowest observed version,
//!    then publisher with product. Installers can use the trusted publisher
//!    and exact ProductCodes from signature-verified databases. Every
//!    publisher rule is constrained to its products. A path identity needs
//!    every sighting of every file to be on a fixed disk with an ACL that
//!    proves users cannot write it, and is never offered for drivers.
//! 4. **Checks.** Each identity's rules are validated in a throwaway
//!    policy and evaluated: they must allow every file of the part, and
//!    every other repository file they would allow is counted. An identity
//!    that fails is listed as refused, with why.
//! 5. **Choice.** Under [`Preference::Strongest`] (the default) the first
//!    identity that passes: never broader than the evidence. Under
//!    [`Preference::UpdateTolerant`], publisher with product and version
//!    comes first for signed files, so updates keep running. The other
//!    identities are the alternatives. `Strongest` is the default rule
//!    order (#75 settled #74's question); `UpdateTolerant` is an opt-in.

mod catalogue;
pub(crate) use catalogue::select_template;
pub mod authored;
pub mod change;
pub mod draft;
pub mod explain;
pub mod guard;
pub mod production;
pub mod profile;
pub mod promote;
pub mod review;
pub mod routes;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use palisade_fileid::authenticode::eku::HARDWARE_CERTIFICATION;
use palisade_fileid::identity::MASQUERADE_THRESHOLD;
use palisade_policy::decision::{Outcome, ReasonCode, TraceId};
use palisade_policy::evaluate::{self, Evaluator};
use palisade_policy::facts::PathVariables;
use palisade_policy::model::{
    Action, Criterion, Date, Field, Match, Metadata, ObjectType, Operator, Rule, RuleId,
    RuleMetadata, RuleSource, SignerOptions, SignerSource, TbsPosition,
};
use palisade_policy::ops::Version;
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use crate::apps::evidence::AncestorObservation;
use crate::apps::{Application, Evidence, FileFacts, FileKind, Source};
pub use explain::{ExplanationMetadata, ExplanationProvider, GeneratedExplanation};
pub use profile::{
    GroupProfile, PrevalenceHint, Schedule, ScheduleCadence, ScoringWeights, VersionFloorPolicy,
    WildcardPreference,
};

/// How firmly a recommended rule identifies the files, strongest first:
/// the policy trace's draft order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    /// The exact content, by SHA-256 (plus hardware-certification EKU when
    /// present on a signed driver).
    Hash,
    /// A trusted publisher, the product name, and the version floor.
    PublisherProductVersion,
    /// A trusted publisher and the product name, any version.
    PublisherProduct,
    /// A trusted publisher and product scoped to a safe fixed-disk directory.
    PublisherInPath,
    /// A verified catalog signer (`signer.source = catalog`) and product/TBS.
    CatalogSigner,
    /// A trusted installer publisher and an exact, signed MSI ProductCode.
    InstallerProduct,
    /// A verified package family and its trusted publisher.
    PackageFamily,
    /// A verified packaged-app publisher rule (carries an OS-native PFN+signer
    /// mixing warning).
    PackagePublisher,
    /// Object identity paired with a single consistent, trusted, non-shell
    /// parent process.
    ParentContext,
    /// Object identity paired with a single consistent, non-shell grandparent
    /// process.
    GrandparentContext,
    /// The full path, on a fixed disk users cannot write.
    Path,
}

impl Identity {
    /// All available forms.
    pub const ALL: [Self; 11] = [
        Self::Hash,
        Self::PublisherProductVersion,
        Self::PublisherProduct,
        Self::PublisherInPath,
        Self::CatalogSigner,
        Self::InstallerProduct,
        Self::PackageFamily,
        Self::PackagePublisher,
        Self::ParentContext,
        Self::GrandparentContext,
        Self::Path,
    ];

    /// Forms considered for an ordinary inventory recommendation.
    const AUTOMATIC: [Self; 11] = Self::ALL;

    /// The stable `snake_case` name used by API and CLI filters.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::PublisherProductVersion => "publisher_product_version",
            Self::PublisherProduct => "publisher_product",
            Self::PublisherInPath => "publisher_in_path",
            Self::CatalogSigner => "catalog_signer",
            Self::InstallerProduct => "installer_product",
            Self::PackageFamily => "package_family",
            Self::PackagePublisher => "package_publisher",
            Self::ParentContext => "parent_context",
            Self::GrandparentContext => "grandparent_context",
            Self::Path => "path",
        }
    }

    /// Parses a `snake_case` trust type name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|i| i.as_str() == s)
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::PublisherProductVersion => "publisher, product and version",
            Self::PublisherProduct => "publisher and product",
            Self::PublisherInPath => "publisher, product and safe path",
            Self::CatalogSigner => "catalog signer",
            Self::InstallerProduct => "installer product and publisher",
            Self::PackageFamily => "package family and publisher",
            Self::PackagePublisher => "package publisher",
            Self::ParentContext => "parent process context",
            Self::GrandparentContext => "grandparent process context",
            Self::Path => "path",
        }
    }
}

/// Which passing identity becomes the recommendation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    /// The strongest identity, in the policy trace's draft order: hash
    /// first, so a rule is never broader than the evidence.
    #[default]
    Strongest,
    /// Update-tolerant identities first for signed files, packages, catalogs
    /// and installers, ranked by [`ScoringWeights`], falling back to hash.
    UpdateTolerant,
}

/// Settings of a recommendation run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// A file must have run on at least this many devices (lowered to the
    /// number of devices in the evidence when that is smaller).
    pub min_devices: usize,
    /// A file must have run or loaded at least this many times.
    pub min_executions: usize,
    /// Minimum days observed between first and last sighting (0 disables
    /// engine-level day filtering; `G013` still enforces guardrail thresholds).
    pub min_days_observed: i64,
    /// Lookback analysis window in days for scheduled/incremental runs
    /// (default 14 days).
    pub analysis_period_days: i64,
    /// Limit an explicit inbox request to these hashes. Each selection still goes
    /// through the evidence guardrail, including files with no executions.
    pub selected: Option<BTreeSet<Sha256Hex>>,
    /// The identities that may be recommended.
    pub allowed: BTreeSet<Identity>,
    /// Which passing identity is chosen.
    pub preference: Preference,
    /// How version floors are derived for publisher+product+version rules.
    pub version_floor_policy: VersionFloorPolicy,
    /// How path-based rules use wildcards.
    pub wildcard_preference: WildcardPreference,
    /// Publishers explicitly approved for bare publisher rules (without a
    /// product name). Default empty: zero bare-publisher rules.
    pub publisher_breadth_limit: BTreeSet<String>,
    /// Deterministic scoring weights for ranking candidate proposals.
    pub scoring_weights: ScoringWeights,
    /// The most recommendations a run returns.
    pub max_recommendations: usize,
    /// Days from now until an accepted rule is due for review (ISM-1582).
    pub review_days: i64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            min_devices: 2,
            min_executions: 3,
            min_days_observed: 0,
            analysis_period_days: 14,
            selected: None,
            allowed: Identity::ALL.into_iter().collect(),
            preference: Preference::default(),
            version_floor_policy: VersionFloorPolicy::default(),
            wildcard_preference: WildcardPreference::default(),
            publisher_breadth_limit: BTreeSet::new(),
            scoring_weights: ScoringWeights::default(),
            max_recommendations: 200,
            review_days: 365,
        }
    }
}

/// What the recommendation is for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Subject {
    /// Files of an application.
    Application {
        /// The application.
        id: Uuid7,
        /// Its name.
        name: String,
        /// A shared component.
        shared_component: bool,
    },
    /// A file in no application.
    File {
        /// The file.
        sha256: Sha256Hex,
    },
}

/// The evidence behind a recommendation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EvidenceSummary {
    /// The files it covers.
    pub files: Vec<Sha256Hex>,
    /// Their trusted publishers.
    pub publishers: Vec<String>,
    /// Devices they ran on.
    pub devices: usize,
    /// Users who ran them.
    pub users: usize,
    /// Executions and loads.
    pub executions: usize,
    /// Of those, blocked or would-block.
    pub blocked: usize,
    /// The first execution or sighting.
    pub first_seen: Option<Timestamp>,
    /// The last execution or sighting.
    pub last_seen: Option<Timestamp>,
    /// Placed by a capture or an administrator rather than observed.
    pub asserted: bool,
}

/// A risk to read before accepting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Risk {
    /// A stable code.
    pub code: &'static str,
    /// For reading.
    pub note: String,
}

/// One identity's drafts and what they would do.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Proposal {
    /// The identity.
    pub identity: Identity,
    /// The rule drafts, validated together.
    pub rules: Vec<Rule>,
    /// Other repository files the rules would also allow.
    pub also_allows: Vec<Sha256Hex>,
    /// Risks.
    pub risks: Vec<Risk>,
    /// Deterministic candidate score (0..=1000) computed with
    /// [`Config::scoring_weights`].
    pub score: u32,
}

/// An identity that cannot be used, with why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Refused {
    /// The identity.
    pub identity: Identity,
    /// Why.
    pub reason: String,
}

/// A recommended set of rules for one part of a cluster.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Recommendation {
    /// A stable key: the same cluster part gives the same key on every
    /// run, so an unchanged recommendation keeps its identity.
    pub key: String,
    /// What it is for.
    pub subject: Subject,
    /// The recommended identity and rules.
    pub chosen: Proposal,
    /// The other identities that would work.
    pub alternatives: Vec<Proposal>,
    /// The identities that would not, with why.
    pub refused: Vec<Refused>,
    /// The evidence.
    pub evidence: EvidenceSummary,
    /// Deterministic text for reading.
    pub explanation: String,
    /// Optional replay simulation result (#71), when a lookback replay ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulation: Option<guard::Simulation>,
    /// Findings from checking this proposal during an investigation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub guardrails: Vec<guard::GuardrailResult>,
    /// Advisory tenant-local prevalence summary (#76). Never trust by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prevalence: Option<PrevalenceHint>,
    /// Optional generated explanation from a configured [`ExplanationProvider`].
    /// `None` unless an organisation explicitly enables a provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_explanation: Option<GeneratedExplanation>,
}

/// Why a file got no recommendation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum SkipReason {
    /// The current policy already allows it.
    AlreadyAllowed,
    /// The current policy denies it explicitly.
    Denied,
    /// It looks like a masquerade.
    Masquerade,
    /// Empty, or not a kind an allow rule applies to.
    NotExecutable,
    /// Too little evidence.
    Insufficient {
        /// Executions and loads seen.
        executions: usize,
        /// Devices it ran on.
        devices: usize,
    },
    /// No identity passed its checks.
    NoIdentity,
    /// Over [`Config::max_recommendations`].
    OverLimit,
}

/// A file without a recommendation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Skipped {
    /// The file.
    pub sha256: Sha256Hex,
    /// Why.
    pub reason: SkipReason,
}

/// The result of a run.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Report {
    /// The recommendations, applications first, by key.
    pub recommendations: Vec<Recommendation>,
    /// Files with none, by hash.
    pub skipped: Vec<Skipped>,
}

const DAY_MICROS: i64 = 86_400 * 1_000_000;

/// Recommends rules for `evidence`, grouped by `applications`, skipping
/// what `current` (the policy in force, if any) already allows or denies.
/// `new_id` makes rule IDs.
#[must_use]
pub fn recommend(
    evidence: &Evidence,
    applications: &[Application],
    current: Option<&Evaluator<'_>>,
    config: &Config,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Report {
    let mut report = Report::default();
    let all_devices: BTreeSet<HostId> = evidence.executions.iter().map(|x| x.device).collect();
    let min_devices = config.min_devices.min(all_devices.len()).max(1);
    let asserted: BTreeSet<Sha256Hex> = applications
        .iter()
        .filter(|a| {
            matches!(
                a.source,
                Source::Capture | Source::Manual | Source::Learning
            )
        })
        .flat_map(|a| a.members.iter().map(|m| m.sha256))
        .collect();

    // 1. Candidates.
    let mut candidates: BTreeSet<Sha256Hex> = BTreeSet::new();
    for (sha, f) in &evidence.files {
        if config
            .selected
            .as_ref()
            .is_some_and(|files| !files.contains(sha))
        {
            continue;
        }
        let reason = if f.empty || draft::object_type(f).is_none() {
            Some(SkipReason::NotExecutable)
        } else if f.masquerade >= MASQUERADE_THRESHOLD {
            Some(SkipReason::Masquerade)
        } else if let Some(r) = current.and_then(|e| current_decision(e, f)) {
            Some(r)
        } else {
            let runs: Vec<_> = evidence
                .executions
                .iter()
                .filter(|x| x.sha256 == *sha)
                .collect();
            let devices = runs.iter().map(|x| x.device).collect::<BTreeSet<_>>().len();
            let enough = runs.len() >= config.min_executions && devices >= min_devices;
            (!enough && config.selected.is_none() && !asserted.contains(sha)).then_some(
                SkipReason::Insufficient {
                    executions: runs.len(),
                    devices,
                },
            )
        };
        match reason {
            Some(reason) => report.skipped.push(Skipped {
                sha256: *sha,
                reason,
            }),
            None => {
                candidates.insert(*sha);
            }
        }
    }

    // 2. Clusters: applications, then the files in none.
    let mut clusters: Vec<(Subject, String, Vec<Sha256Hex>)> = Vec::new();
    let mut placed = BTreeSet::new();
    for a in applications {
        let files: Vec<Sha256Hex> = a
            .members
            .iter()
            .map(|m| m.sha256)
            .filter(|s| candidates.contains(s))
            .collect();
        placed.extend(files.iter().copied());
        if !files.is_empty() {
            clusters.push((
                Subject::Application {
                    id: a.id,
                    name: a.name.clone(),
                    shared_component: a.shared_component,
                },
                format!("app:{}", a.id),
                files,
            ));
        }
    }
    for s in candidates.iter().filter(|s| !placed.contains(*s)) {
        clusters.push((Subject::File { sha256: *s }, format!("file:{s}"), vec![*s]));
    }

    // 3 to 5, per part.
    let review_by =
        Date(now.unix_micros().div_euclid(DAY_MICROS) + config.review_days.clamp(1, 3650));
    for (subject, key, files) in clusters {
        for (part_key, part) in parts(evidence, &files) {
            if report.recommendations.len() >= config.max_recommendations {
                report.skipped.extend(part.iter().map(|s| Skipped {
                    sha256: *s,
                    reason: SkipReason::OverLimit,
                }));
                continue;
            }
            let ctx = Part {
                evidence,
                subject: &subject,
                files: &part,
                config,
                review_by,
            };
            match ctx.recommend(new_id) {
                Some((chosen, alternatives, refused)) => {
                    let summary = summarise(evidence, &part, &asserted);
                    let explanation = explain(&subject, &chosen, &summary);
                    report.recommendations.push(Recommendation {
                        key: format!("{key}:{part_key}"),
                        subject: subject.clone(),
                        chosen,
                        alternatives,
                        refused,
                        evidence: summary,
                        explanation,
                        simulation: None,
                        guardrails: Vec::new(),
                        prevalence: None,
                        generated_explanation: None,
                    });
                }
                None => report.skipped.extend(part.iter().map(|s| Skipped {
                    sha256: *s,
                    reason: SkipReason::NoIdentity,
                })),
            }
        }
    }
    report.skipped.sort_by_key(|s| s.sha256);
    report
}

/// The current policy's verdict that makes a recommendation pointless or
/// wrong: already allowed, or explicitly denied.
pub(crate) fn current_decision(e: &Evaluator<'_>, f: &FileFacts) -> Option<SkipReason> {
    let object_type = draft::object_type(f)?;
    let facts = draft::object_facts(f, None);
    let variables = PathVariables::default();
    let context = palisade_policy::context::EvaluationContext::default();
    let d = e.evaluate(
        &evaluate::Subject {
            object_type,
            facts: &facts,
            variables: &variables,
            context: &context,
        },
        TraceId([0; 16]),
    );
    match (d.outcome(), d.reason_code()) {
        (Outcome::Allowed, _) => Some(SkipReason::AlreadyAllowed),
        (_, ReasonCode::ExplicitDeny | ReasonCode::MandatoryDeny) => Some(SkipReason::Denied),
        _ => None,
    }
}

/// Splits a cluster's files into parts: one per trusted publisher and
/// product name, and one for the rest. Keys are stable.
fn parts(evidence: &Evidence, files: &[Sha256Hex]) -> BTreeMap<String, Vec<Sha256Hex>> {
    let mut out: BTreeMap<String, Vec<Sha256Hex>> = BTreeMap::new();
    for s in files {
        let f = evidence.files.get(s);
        let key = match f.map(|f| (&f.publisher, &f.product_name, f.kind)) {
            Some((Some(p), Some(n), Some(k))) if k != FileKind::Driver => {
                format!("signed:{p}|{n}")
            }
            _ => "other".to_owned(),
        };
        out.entry(key).or_default().push(*s);
    }
    out
}

struct Part<'a> {
    evidence: &'a Evidence,
    subject: &'a Subject,
    files: &'a [Sha256Hex],
    config: &'a Config,
    review_by: Date,
}

impl Part<'_> {
    fn facts(&self) -> Vec<&FileFacts> {
        self.files
            .iter()
            .filter_map(|s| self.evidence.files.get(s))
            .collect()
    }

    fn name(&self) -> String {
        match self.subject {
            Subject::Application { name, .. } => name.clone(),
            Subject::File { sha256 } => self
                .evidence
                .files
                .get(sha256)
                .and_then(|f| f.file_name.clone())
                .unwrap_or_else(|| sha256.to_string()),
        }
    }

    fn object_types(&self) -> Vec<ObjectType> {
        let set: BTreeSet<ObjectType> = self
            .facts()
            .into_iter()
            .filter_map(draft::object_type)
            .collect();
        set.into_iter().collect()
    }

    fn rule(
        &self,
        n: usize,
        identity: Identity,
        tree: Match,
        new_id: &mut dyn FnMut() -> Uuid7,
    ) -> Rule {
        let mut name = format!("Allow {} by {}", self.name(), identity.label());
        if n > 0 {
            let _ = write!(name, " ({})", n + 1);
        }
        let name: String = name
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(palisade_policy::model::limits::MAX_NAME_CHARS)
            .collect::<String>()
            .trim()
            .to_owned();
        Rule {
            id: RuleId(new_id()),
            display_id: None,
            name,
            description: None,
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: palisade_policy::model::OnExpire::default(),
            object_types: self.object_types(),
            match_: tree,
            catch_all: false,
            attribute: false,
            action: Action::Allow {},
            effects: palisade_policy::model::Effects::default(),
            order: None,
            priority: None,
            enforcement_override: palisade_policy::model::EnforcementOverride::default(),
            scope: None,
            metadata: RuleMetadata::from(Metadata {
                source: Some(RuleSource::Recommendation),
                review_by: Some(self.review_by),
                tags: vec!["recommended".to_owned()],
                ..Metadata::default()
            }),
        }
    }

    /// The match trees of an identity, or why it cannot be used.
    fn trees(&self, identity: Identity) -> Result<Vec<Match>, String> {
        let facts = self.facts();
        match identity {
            Identity::Hash => {
                let mut hashes: Vec<String> = facts
                    .iter()
                    .filter_map(|f| f.sha256)
                    .map(|s| s.to_string())
                    .collect();
                hashes.sort();
                let hash_trees = draft::equals_chunks(Field::HashSha256, &hashes);
                // Drivers with a trusted signer carrying the hardware-certification
                // EKU include signer + EKU alongside the exact hash (#74).
                let all_certified_drivers = !facts.is_empty()
                    && facts.iter().all(|f| {
                        f.kind == Some(FileKind::Driver)
                            && f.publisher.is_some()
                            && f.signer_ekus
                                .iter()
                                .any(|oid| oid == HARDWARE_CERTIFICATION.dotted)
                    });
                if all_certified_drivers {
                    let pubs: BTreeSet<&str> = facts
                        .iter()
                        .filter_map(|f| f.publisher.as_deref())
                        .collect();
                    if pubs.len() == 1
                        && let Some(&publisher) = pubs.iter().next()
                    {
                        return Ok(hash_trees
                            .into_iter()
                            .map(|h| {
                                Match::All(vec![
                                    h,
                                    Match::Criterion(Criterion::new(
                                        Field::SignerPublisher,
                                        Operator::Equals,
                                        [publisher],
                                    )),
                                    Match::Criterion(Criterion::new(
                                        Field::SignerEku,
                                        Operator::MemberOf,
                                        [HARDWARE_CERTIFICATION.dotted],
                                    )),
                                ])
                            })
                            .collect());
                    }
                }
                Ok(hash_trees)
            }
            Identity::PublisherProductVersion | Identity::PublisherProduct => {
                if facts.iter().any(|f| f.kind == Some(FileKind::Driver)) {
                    return Err("drivers are allowed by signer and hash only".to_owned());
                }
                let mut pubs: BTreeSet<&str> = BTreeSet::new();
                let mut products: BTreeSet<&str> = BTreeSet::new();
                let mut missing_product = false;
                for f in &facts {
                    let Some(p) = f.publisher.as_deref() else {
                        return Err("a file has no trusted signer".to_owned());
                    };
                    pubs.insert(p);
                    match f.product_name.as_deref() {
                        Some(n) => {
                            products.insert(n);
                        }
                        None => missing_product = true,
                    }
                }
                if pubs.len() != 1 {
                    return Err("the files have more than one publisher".to_owned());
                }
                let Some(&publisher) = pubs.iter().next() else {
                    return Err("no publisher".to_owned());
                };
                if missing_product {
                    let broad_allowed = identity == Identity::PublisherProduct
                        && self
                            .config
                            .publisher_breadth_limit
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(publisher));
                    if broad_allowed {
                        return Ok(vec![Match::Criterion(Criterion::new(
                            Field::SignerPublisher,
                            Operator::Equals,
                            [publisher],
                        ))]);
                    }
                    return Err(
                        "a file has no product name; a bare publisher rule is never recommended"
                            .to_owned(),
                    );
                }
                if products.len() != 1 {
                    return Err("the files have more than one publisher and product".to_owned());
                }
                let Some(&product) = products.iter().next() else {
                    return Err("no product name".to_owned());
                };
                let min = if identity == Identity::PublisherProductVersion {
                    let versions: Option<Vec<Version>> = facts
                        .iter()
                        .map(|f| {
                            f.file_version
                                .as_deref()
                                .and_then(Version::parse_fact)
                                .map(|v| v.0)
                        })
                        .collect();
                    let versions = versions.ok_or("a file has no numeric file version")?;
                    if self.config.version_floor_policy == VersionFloorPolicy::None {
                        return Err("version_floor_policy is set to none".to_owned());
                    }
                    self.config
                        .version_floor_policy
                        .floor(&versions)
                        .ok_or("a file has no numeric file version")?
                } else {
                    return Ok(vec![draft::publisher_tree(publisher, product, None)]);
                };
                Ok(vec![draft::publisher_tree(publisher, product, Some(&min))])
            }
            Identity::PublisherInPath => {
                if facts.iter().any(|f| f.kind == Some(FileKind::Driver)) {
                    return Err("drivers are allowed by signer and hash only".to_owned());
                }
                let mut pp: BTreeSet<(&str, &str)> = BTreeSet::new();
                for f in &facts {
                    match (f.publisher.as_deref(), f.product_name.as_deref()) {
                        (Some(p), Some(n)) => {
                            pp.insert((p, n));
                        }
                        (None, _) => return Err("a file has no trusted signer".to_owned()),
                        (_, None) => {
                            return Err("a file has no product name".to_owned());
                        }
                    }
                }
                let [(publisher, product)] = pp.into_iter().collect::<Vec<_>>()[..] else {
                    return Err("the files have more than one publisher and product".to_owned());
                };
                let dir = self.common_safe_dir()?;
                let path_crit = self.dir_criterion(&dir);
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
                    Match::Criterion(path_crit),
                ];
                if self.config.version_floor_policy != VersionFloorPolicy::None {
                    let versions: Option<Vec<Version>> = facts
                        .iter()
                        .map(|f| {
                            f.file_version
                                .as_deref()
                                .and_then(Version::parse_fact)
                                .map(|v| v.0)
                        })
                        .collect();
                    if let Some(versions) = versions
                        && let Some(floor) = self.config.version_floor_policy.floor(&versions)
                    {
                        all.push(Match::Criterion(Criterion::new(
                            Field::MetaFileVersion,
                            Operator::VersionGe,
                            [floor],
                        )));
                    }
                }
                Ok(vec![Match::All(all)])
            }
            Identity::CatalogSigner => {
                if facts.iter().any(|f| f.kind == Some(FileKind::Driver)) {
                    return Err("drivers are allowed by signer and hash only".to_owned());
                }
                let mut pubs: BTreeSet<&str> = BTreeSet::new();
                let mut products: BTreeSet<&str> = BTreeSet::new();
                let mut tbs: BTreeSet<&str> = BTreeSet::new();
                for f in &facts {
                    if !f.catalog_signed {
                        return Err("a file is not signed by a verified catalog".to_owned());
                    }
                    let publisher = f
                        .publisher
                        .as_deref()
                        .ok_or("missing trusted catalog signer")?;
                    pubs.insert(publisher);
                    if let Some(p) = f.product_name.as_deref() {
                        products.insert(p);
                    }
                    if let Some(h) = f.signer_tbs.as_deref() {
                        tbs.insert(h);
                    }
                }
                let [publisher] = pubs.into_iter().collect::<Vec<_>>()[..] else {
                    return Err("the files have more than one catalog signer".to_owned());
                };
                let mut pub_crit =
                    Criterion::new(Field::SignerPublisher, Operator::Equals, [publisher]);
                pub_crit.signer = Some(Box::new(SignerOptions {
                    source: Some(SignerSource::Catalog),
                    ..Default::default()
                }));
                let mut all = vec![Match::Criterion(pub_crit)];
                if products.len() == 1 && facts.iter().all(|f| f.product_name.is_some()) {
                    let Some(&product) = products.iter().next() else {
                        return Err("missing product name".to_owned());
                    };
                    all.push(Match::Criterion(Criterion::new(
                        Field::MetaProductName,
                        Operator::Equals,
                        [product],
                    )));
                } else if tbs.len() == 1 && facts.iter().all(|f| f.signer_tbs.is_some()) {
                    let Some(&leaf_tbs) = tbs.iter().next() else {
                        return Err("missing catalog leaf TBS hash".to_owned());
                    };
                    let mut tbs_crit =
                        Criterion::new(Field::SignerTbsHash, Operator::Equals, [leaf_tbs]);
                    tbs_crit.signer = Some(Box::new(SignerOptions {
                        position: Some(TbsPosition::Leaf),
                        source: Some(SignerSource::Catalog),
                        ..Default::default()
                    }));
                    all.push(Match::Criterion(tbs_crit));
                } else {
                    return Err(
                        "catalog signer requires a product name or pinned leaf TBS hash".to_owned(),
                    );
                }
                Ok(vec![Match::All(all)])
            }
            Identity::InstallerProduct => {
                let mut products = BTreeMap::<&str, BTreeSet<String>>::new();
                for f in facts {
                    if f.kind != Some(FileKind::Installer) || !f.installer_verified {
                        return Err("a file lacks a signature-verified installer database".into());
                    }
                    let publisher = f
                        .publisher
                        .as_deref()
                        .ok_or("missing trusted installer signer")?;
                    let product = f
                        .product_code
                        .as_ref()
                        .ok_or("missing installer ProductCode")?;
                    products
                        .entry(publisher)
                        .or_default()
                        .insert(product.clone());
                }
                let mut trees = Vec::new();
                for (publisher, codes) in products {
                    for code in draft::equals_chunks(Field::MsiProductCode, &Vec::from_iter(codes))
                    {
                        trees.push(Match::All(vec![
                            Match::Criterion(Criterion::new(
                                Field::SignerPublisher,
                                Operator::Equals,
                                [publisher],
                            )),
                            code,
                        ]));
                    }
                }
                Ok(trees)
            }
            Identity::PackageFamily => {
                let mut pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
                for f in &facts {
                    if f.kind != Some(FileKind::Package) || !f.package_verified {
                        return Err("a file is not a signature-verified packaged app".to_owned());
                    }
                    let publisher = f
                        .publisher
                        .as_deref()
                        .ok_or("missing trusted package signer")?;
                    let pfn = f.pfn.as_deref().ok_or("missing package family name")?;
                    pairs.insert((publisher, pfn));
                }
                let [(publisher, pfn)] = pairs.into_iter().collect::<Vec<_>>()[..] else {
                    return Err("the files belong to more than one package family".to_owned());
                };
                let mut all = vec![
                    Match::Criterion(Criterion::new(
                        Field::SignerPublisher,
                        Operator::Equals,
                        [publisher],
                    )),
                    Match::Criterion(Criterion::new(
                        Field::PackageFamilyName,
                        Operator::Equals,
                        [pfn],
                    )),
                ];
                if self.config.version_floor_policy != VersionFloorPolicy::None {
                    let versions: Option<Vec<Version>> = facts
                        .iter()
                        .map(|f| {
                            f.file_version
                                .as_deref()
                                .or(f.product_version.as_deref())
                                .and_then(Version::parse_fact)
                                .map(|v| v.0)
                        })
                        .collect();
                    if let Some(versions) = versions
                        && let Some(floor) = self.config.version_floor_policy.floor(&versions)
                    {
                        all.push(Match::Criterion(Criterion::new(
                            Field::MetaFileVersion,
                            Operator::VersionGe,
                            [floor],
                        )));
                    }
                }
                Ok(vec![Match::All(all)])
            }
            Identity::PackagePublisher => {
                let mut pubs: BTreeSet<&str> = BTreeSet::new();
                let mut pfns: BTreeSet<&str> = BTreeSet::new();
                for f in &facts {
                    if f.kind != Some(FileKind::Package) || !f.package_verified {
                        return Err("a file is not a signature-verified packaged app".to_owned());
                    }
                    let publisher = f
                        .publisher
                        .as_deref()
                        .ok_or("missing trusted package signer")?;
                    let pfn = f.pfn.as_deref().ok_or("missing package family name")?;
                    pubs.insert(publisher);
                    pfns.insert(pfn);
                }
                let [publisher] = pubs.into_iter().collect::<Vec<_>>()[..] else {
                    return Err("the packaged files have more than one publisher".to_owned());
                };
                let pfn_list: Vec<String> = pfns.into_iter().map(str::to_owned).collect();
                let mut trees = Vec::new();
                for chunk in draft::equals_chunks(Field::PackageFamilyName, &pfn_list) {
                    trees.push(Match::All(vec![
                        Match::Criterion(Criterion::new(
                            Field::SignerPublisher,
                            Operator::Equals,
                            [publisher],
                        )),
                        chunk,
                    ]));
                }
                Ok(trees)
            }
            Identity::ParentContext => self.ancestor_trees(false),
            Identity::GrandparentContext => self.ancestor_trees(true),
            Identity::Path => {
                if facts.iter().any(|f| f.kind == Some(FileKind::Driver)) {
                    return Err("path rules are never recommended for drivers".to_owned());
                }
                if self.config.wildcard_preference != WildcardPreference::Avoid
                    && let Ok(dir) = self.common_safe_dir()
                    && self.files.len() > 1
                {
                    return Ok(vec![Match::Criterion(self.dir_criterion(&dir))]);
                }
                let mut paths = BTreeSet::new();
                for s in self.files {
                    let sightings = self
                        .evidence
                        .sightings
                        .get(s)
                        .map_or(&[][..], Vec::as_slice);
                    if sightings.is_empty() {
                        return Err("a file has no known path".to_owned());
                    }
                    for x in sightings {
                        let safe = x.user_writable == Some(false) && x.fixed_volume == Some(true);
                        let p = x
                            .path
                            .as_deref()
                            .filter(|_| safe)
                            .and_then(draft::safe_path)
                            .ok_or(
                                "a file was seen where users can write, off a fixed disk, or with an unproven ACL",
                            )?;
                        paths.insert(p);
                    }
                }
                let paths: Vec<String> = paths.into_iter().collect();
                Ok(draft::equals_chunks(Field::PathFull, &paths))
            }
        }
    }

    /// Finds the deepest common fixed-disk non-user-writable directory shared
    /// by every sighting of every file in this part (at least depth 2 below
    /// the drive root so broad root prefixes are never emitted).
    fn common_safe_dir(&self) -> Result<String, String> {
        let mut dirs: Vec<Vec<String>> = Vec::new();
        for s in self.files {
            let sightings = self
                .evidence
                .sightings
                .get(s)
                .map_or(&[][..], Vec::as_slice);
            if sightings.is_empty() {
                return Err("a file has no known path".to_owned());
            }
            for x in sightings {
                let safe = x.user_writable == Some(false) && x.fixed_volume == Some(true);
                let p = x
                    .path
                    .as_deref()
                    .filter(|_| safe)
                    .and_then(draft::safe_path)
                    .ok_or(
                        "a file was seen where users can write, off a fixed disk, or with an unproven ACL",
                    )?;
                let Some(cut) = p.rfind('\\') else {
                    return Err("path has no directory component".to_owned());
                };
                let dir = &p[..cut];
                let segs: Vec<String> = dir
                    .split('\\')
                    .filter(|c| !c.is_empty())
                    .map(str::to_owned)
                    .collect();
                // Require drive + at least 2 components (e.g. C:\Program Files\Suite).
                if segs.len() < 3 {
                    return Err("directory is too close to the drive root".to_owned());
                }
                dirs.push(segs);
            }
        }
        let Some(first) = dirs.first() else {
            return Err("no sightings".to_owned());
        };
        let mut common_len = first.len();
        for other in dirs.iter().skip(1) {
            let mut k = 0;
            while k < common_len && k < other.len() && first[k].eq_ignore_ascii_case(&other[k]) {
                k += 1;
            }
            common_len = k;
        }
        // Drive + at least 2 folder components.
        if common_len < 3 {
            return Err("files do not share a safe non-root directory".to_owned());
        }
        Ok(first[..common_len].join("\\"))
    }

    fn dir_criterion(&self, dir: &str) -> Criterion {
        match self.config.wildcard_preference {
            WildcardPreference::Avoid => {
                Criterion::new(Field::PathDirectory, Operator::StartsWith, [dir])
            }
            WildcardPreference::AllowTrailingRecursive => {
                Criterion::new(Field::PathFull, Operator::Wildcard, [format!("{dir}\\**")])
            }
            WildcardPreference::AllowAnyPosition => {
                Criterion::new(Field::PathFull, Operator::Wildcard, [format!("{dir}\\*")])
            }
        }
    }

    /// Generates parent or grandparent context trees only when every file in
    /// the part was launched by a single consistent, non-shell ancestor.
    fn ancestor_trees(&self, grandparent: bool) -> Result<Vec<Match>, String> {
        let facts = self.facts();
        if facts.iter().any(|f| f.kind == Some(FileKind::Driver)) {
            return Err("drivers are allowed by signer and hash only".to_owned());
        }
        let blocked: BTreeSet<String> = guard::DEFAULT_BLOCKED_PARENTS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let mut parent_paths: BTreeSet<String> = BTreeSet::new();
        let mut parent_hashes: BTreeSet<String> = BTreeSet::new();
        let mut parent_pubs: BTreeSet<String> = BTreeSet::new();
        let mut gp_paths: BTreeSet<String> = BTreeSet::new();
        let mut gp_hashes: BTreeSet<String> = BTreeSet::new();
        let mut gp_pubs: BTreeSet<String> = BTreeSet::new();
        for s in self.files {
            let obs_list = self
                .evidence
                .ancestors
                .get(s)
                .map_or(&[][..], Vec::as_slice);
            if obs_list.is_empty() {
                return Err("no consistent parent/grandparent launch history recorded".to_owned());
            }
            for obs in obs_list {
                if let Some(p) = obs.parent_path.as_deref() {
                    if guard::is_blocked_parent(p, &blocked) {
                        return Err(format!(
                            "parent `{p}` is a shell, interpreter or generic launcher (G003)"
                        ));
                    }
                    parent_paths.insert(p.to_ascii_lowercase());
                }
                if let Some(h) = obs.parent_sha256 {
                    parent_hashes.insert(h.to_string());
                }
                if let Some(pub_name) = obs.parent_publisher.as_deref() {
                    parent_pubs.insert(pub_name.to_owned());
                }
                if let Some(gp) = obs.grandparent_path.as_deref() {
                    if guard::is_blocked_parent(gp, &blocked) {
                        return Err(format!(
                            "grandparent `{gp}` is a shell, interpreter or generic launcher (G003)"
                        ));
                    }
                    gp_paths.insert(gp.to_ascii_lowercase());
                }
                if let Some(h) = obs.grandparent_sha256 {
                    gp_hashes.insert(h.to_string());
                }
                if let Some(pub_name) = obs.grandparent_publisher.as_deref() {
                    gp_pubs.insert(pub_name.to_owned());
                }
            }
        }
        let mut context_criteria = Vec::new();
        if grandparent {
            if gp_paths.len() != 1 && gp_hashes.len() != 1 {
                return Err(
                    "files do not share one consistent non-shell grandparent process".to_owned(),
                );
            }
            if gp_paths.len() == 1
                && let Some(orig) = self
                    .files
                    .iter()
                    .flat_map(|s| self.evidence.ancestors.get(s).into_iter().flatten())
                    .find_map(|o| o.grandparent_path.as_deref())
            {
                context_criteria.push(Match::Criterion(Criterion::new(
                    Field::GrandparentPath,
                    Operator::Equals,
                    [orig],
                )));
            }
            if gp_hashes.len() == 1
                && let Some(h) = gp_hashes.iter().next()
            {
                context_criteria.push(Match::Criterion(Criterion::new(
                    Field::GrandparentHashSha256,
                    Operator::Equals,
                    [h.as_str()],
                )));
            }
            if gp_pubs.len() == 1
                && let Some(p) = gp_pubs.iter().next()
            {
                context_criteria.push(Match::Criterion(Criterion::new(
                    Field::GrandparentPublisher,
                    Operator::Equals,
                    [p.as_str()],
                )));
            }
        } else {
            if parent_paths.len() != 1 && parent_hashes.len() != 1 {
                return Err("files do not share one consistent non-shell parent process".to_owned());
            }
            if parent_pubs.is_empty() && parent_hashes.is_empty() {
                return Err(
                    "parent process lacks a trusted publisher or pinned SHA-256 hash".to_owned(),
                );
            }
            if parent_paths.len() == 1
                && let Some(orig) = self
                    .files
                    .iter()
                    .flat_map(|s| self.evidence.ancestors.get(s).into_iter().flatten())
                    .find_map(|o| o.parent_path.as_deref())
            {
                context_criteria.push(Match::Criterion(Criterion::new(
                    Field::ParentPath,
                    Operator::Equals,
                    [orig],
                )));
            }
            if parent_hashes.len() == 1
                && let Some(h) = parent_hashes.iter().next()
            {
                context_criteria.push(Match::Criterion(Criterion::new(
                    Field::ParentHashSha256,
                    Operator::Equals,
                    [h.as_str()],
                )));
            }
            if parent_pubs.len() == 1
                && let Some(p) = parent_pubs.iter().next()
            {
                context_criteria.push(Match::Criterion(Criterion::new(
                    Field::ParentPublisher,
                    Operator::Equals,
                    [p.as_str()],
                )));
            }
        }
        let mut hashes: Vec<String> = facts
            .iter()
            .filter_map(|f| f.sha256)
            .map(|s| s.to_string())
            .collect();
        hashes.sort();
        Ok(draft::equals_chunks(Field::HashSha256, &hashes)
            .into_iter()
            .map(|anchor| {
                let mut all = Vec::with_capacity(1 + context_criteria.len());
                all.push(anchor);
                all.extend(context_criteria.iter().cloned());
                Match::All(all)
            })
            .collect())
    }

    fn option(
        &self,
        identity: Identity,
        new_id: &mut dyn FnMut() -> Uuid7,
    ) -> Result<Proposal, String> {
        self.checked_option(identity, self.trees(identity)?, new_id)
    }

    fn checked_option(
        &self,
        identity: Identity,
        trees: Vec<Match>,
        new_id: &mut dyn FnMut() -> Uuid7,
    ) -> Result<Proposal, String> {
        let rules: Vec<Rule> = trees
            .into_iter()
            .enumerate()
            .map(|(n, t)| self.rule(n, identity, t, new_id))
            .collect();
        let needs_path = matches!(identity, Identity::Path | Identity::PublisherInPath);
        let needs_ancestor = matches!(
            identity,
            Identity::ParentContext | Identity::GrandparentContext
        );
        let mut covers: Vec<(&FileFacts, Option<&str>, Option<&AncestorObservation>)> = Vec::new();
        for s in self.files {
            let Some(f) = self.evidence.files.get(s) else {
                continue;
            };
            let ancs: Vec<Option<&AncestorObservation>> = if needs_ancestor {
                self.evidence
                    .ancestors
                    .get(s)
                    .map(|v| v.iter().map(Some).collect())
                    .unwrap_or_default()
            } else {
                vec![None]
            };
            if needs_path {
                for x in self.evidence.sightings.get(s).into_iter().flatten() {
                    for &ancestor in &ancs {
                        covers.push((f, x.path.as_deref(), ancestor));
                    }
                }
            } else {
                for &ancestor in &ancs {
                    covers.push((f, None, ancestor));
                }
            }
        }
        let validated =
            draft::validate(&rules).map_err(|e| format!("invalid: {}", e.join("; ")))?;
        let evaluator = Evaluator::new(&validated).map_err(|e| e.to_string())?;
        for (f, path, ancestor) in &covers {
            let eval_ctx = draft::ancestor_context(*ancestor);
            if !draft::allows_with_context(&evaluator, f, *path, &eval_ctx) {
                return Err("the rules would not allow every file".to_owned());
            }
            if needs_ancestor && draft::allows(&evaluator, f, *path) {
                return Err(
                    "ancestor context rule must fail closed without its ancestor".to_owned(),
                );
            }
        }
        let own: BTreeSet<Sha256Hex> = self.files.iter().copied().collect();
        let mut also: Vec<Sha256Hex> = Vec::new();
        for (s, f) in &self.evidence.files {
            if own.contains(s) {
                continue;
            }
            let paths = self.evidence.sightings.get(s).into_iter().flatten();
            let ancs: Vec<Option<&AncestorObservation>> = if needs_ancestor {
                self.evidence
                    .ancestors
                    .get(s)
                    .map(|v| v.iter().map(Some).collect())
                    .filter(|v: &Vec<Option<&AncestorObservation>>| !v.is_empty())
                    .unwrap_or_else(|| vec![None])
            } else {
                vec![None]
            };
            let hit = ancs.iter().any(|ancestor| {
                let eval_ctx = draft::ancestor_context(*ancestor);
                draft::allows_with_context(&evaluator, f, None, &eval_ctx)
                    || paths
                        .clone()
                        .filter_map(|x| x.path.as_deref())
                        .any(|p| draft::allows_with_context(&evaluator, f, Some(p), &eval_ctx))
            });
            if hit {
                also.push(*s);
            }
        }
        let risks = self.risks(identity, &also);
        let score = self.config.scoring_weights.score(
            identity,
            self.files.len(),
            self.files.len(),
            also.len(),
            &risks,
        );
        Ok(Proposal {
            identity,
            rules,
            also_allows: also,
            risks,
            score,
        })
    }

    fn risks(&self, identity: Identity, also: &[Sha256Hex]) -> Vec<Risk> {
        let mut out = Vec::new();
        if !also.is_empty() {
            out.push(Risk {
                code: "over_match",
                note: format!(
                    "would also allow {} other file(s) already in your repository",
                    also.len()
                ),
            });
        }
        match identity {
            Identity::Hash => {
                out.push(Risk {
                    code: "hash_breaks_on_update",
                    note: "an update changes the hash: the new files are blocked until a new rule allows them"
                        .to_owned(),
                });
                let uncertified_driver = self.facts().iter().any(|f| {
                    f.kind == Some(FileKind::Driver)
                        && !f
                            .signer_ekus
                            .iter()
                            .any(|oid| oid == HARDWARE_CERTIFICATION.dotted)
                });
                if uncertified_driver {
                    out.push(Risk {
                        code: "driver_missing_hardware_cert_eku",
                        note: "driver lacks the hardware-certification EKU (1.3.6.1.4.1.311.10.3.5); allowed by exact SHA-256 hash only"
                            .to_owned(),
                    });
                }
            }
            Identity::PublisherProductVersion => out.push(Risk {
                code: "future_versions",
                note: "allows later versions of the product that have not been seen yet".to_owned(),
            }),
            Identity::PublisherProduct => {
                out.push(Risk {
                    code: "any_version",
                    note: "allows every version of the product, older ones with known flaws included"
                        .to_owned(),
                });
                if self.facts().iter().any(|f| f.product_name.is_none()) {
                    out.push(Risk {
                        code: "broad_publisher_trust",
                        note: "bare publisher rule allowed only because the publisher is in publisher_breadth_limit"
                            .to_owned(),
                    });
                }
            }
            Identity::PublisherInPath => out.push(Risk {
                code: "future_versions_in_folder",
                note: "allows signed updates for this product placed in the same admin-locked folder"
                    .to_owned(),
            }),
            Identity::CatalogSigner => out.push(Risk {
                code: "catalog_updates",
                note: "allows files vouched for by this trusted catalog signer".to_owned(),
            }),
            Identity::InstallerProduct => out.push(Risk {
                code: "same_installer_product",
                note: "allows other packages this publisher signs with the same ProductCode".to_owned(),
            }),
            Identity::PackageFamily => {
                out.push(Risk {
                    code: "package_updates",
                    note: "allows updates to the same signed package family".to_owned(),
                });
                out.push(Risk {
                    code: "os_native_pfn_signer_mix",
                    note: "OS-native code integrity policy does not allow mixing PFN and signer rules for packaged apps in one base policy; keep packaged-app rules uniform or place them in separate supplemental policies"
                        .to_owned(),
                });
            }
            Identity::PackagePublisher => {
                out.push(Risk {
                    code: "package_updates",
                    note: "allows updates to packaged apps signed by this publisher".to_owned(),
                });
                out.push(Risk {
                    code: "os_native_pfn_signer_mix",
                    note: "OS-native code integrity policy does not allow mixing PFN and signer rules for packaged apps in one base policy; keep packaged-app rules uniform or place them in separate supplemental policies"
                        .to_owned(),
                });
            }
            Identity::ParentContext => out.push(Risk {
                code: "parent_context_trust",
                note: "requires the observed trusted parent process; launching the file from another process will not match"
                    .to_owned(),
            }),
            Identity::GrandparentContext => out.push(Risk {
                code: "grandparent_context_trust",
                note: "requires the observed non-shell grandparent process; launching from another chain will not match"
                    .to_owned(),
            }),
            Identity::Path => out.push(Risk {
                code: "path_trust",
                note: "anything an administrator puts at these paths runs; the ACL must stay locked down"
                    .to_owned(),
            }),
        }
        let writable = self.files.iter().any(|s| {
            self.evidence
                .sightings
                .get(s)
                .into_iter()
                .flatten()
                .any(|x| x.user_writable == Some(true))
        });
        if writable {
            out.push(Risk {
                code: "user_writable_location",
                note: "a file was seen in a folder users can write".to_owned(),
            });
        }
        if matches!(
            self.subject,
            Subject::Application {
                shared_component: true,
                ..
            }
        ) {
            out.push(Risk {
                code: "shared_component",
                note:
                    "a shared component: allowing it allows it for every application that loads it"
                        .to_owned(),
            });
        }
        out
    }

    fn recommend(
        &self,
        new_id: &mut dyn FnMut() -> Uuid7,
    ) -> Option<(Proposal, Vec<Proposal>, Vec<Refused>)> {
        let mut ok = Vec::new();
        let mut refused = Vec::new();
        for identity in Identity::AUTOMATIC {
            if !self.config.allowed.contains(&identity) {
                refused.push(Refused {
                    identity,
                    reason: "not allowed by the settings".to_owned(),
                });
                continue;
            }
            match self.option(identity, new_id) {
                Ok(o) => ok.push(o),
                Err(reason) => refused.push(Refused { identity, reason }),
            }
        }
        let pick = match self.config.preference {
            Preference::UpdateTolerant => {
                // Prefer strong update-tolerant identities (never Path over Hash),
                // ranking among them by deterministic score, then preference order.
                let priority = |id: Identity| match id {
                    Identity::PublisherProductVersion => 0u8,
                    Identity::PublisherInPath => 1,
                    Identity::PublisherProduct => 2,
                    Identity::CatalogSigner => 3,
                    Identity::PackageFamily => 4,
                    Identity::PackagePublisher => 5,
                    Identity::InstallerProduct => 6,
                    Identity::Hash => 7,
                    Identity::ParentContext => 8,
                    Identity::GrandparentContext => 9,
                    Identity::Path => 10,
                };
                ok.iter()
                    .enumerate()
                    .filter(|(_, p)| p.identity != Identity::Path)
                    .max_by(|(_, a), (_, b)| {
                        let a_upd = a.identity != Identity::Hash;
                        let b_upd = b.identity != Identity::Hash;
                        a_upd
                            .cmp(&b_upd)
                            .then_with(|| a.score.cmp(&b.score))
                            .then_with(|| priority(b.identity).cmp(&priority(a.identity)))
                    })
                    .map(|(i, _)| i)
            }
            Preference::Strongest => None,
        }
        .or_else(|| (!ok.is_empty()).then_some(0))?;
        let chosen = ok.remove(pick);
        Some((chosen, ok, refused))
    }
}

/// Greedy set cover with a strength constraint (#74): given candidate rules
/// (each covering a set of files with a deterministic score), picks the
/// minimum highest-scoring subset of candidates that covers every file in
/// `universe`.
#[must_use]
pub fn greedy_set_cover<T: Clone>(
    universe: &BTreeSet<Sha256Hex>,
    candidates: &[(T, BTreeSet<Sha256Hex>, u32)],
) -> Vec<T> {
    let mut uncovered = universe.clone();
    let mut chosen = Vec::new();
    let mut used = vec![false; candidates.len()];
    while !uncovered.is_empty() {
        let best = candidates
            .iter()
            .enumerate()
            .filter(|(i, _)| !used[*i])
            .filter_map(|(i, (_, cov, score))| {
                let gain = cov.intersection(&uncovered).count();
                (gain > 0).then_some((i, gain, *score))
            })
            .max_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| b.0.cmp(&a.0))
            });
        let Some((idx, _, _)) = best else {
            break;
        };
        used[idx] = true;
        for f in &candidates[idx].1 {
            uncovered.remove(f);
        }
        chosen.push(candidates[idx].0.clone());
    }
    chosen
}

/// Attaches tenant-local prevalence hints (#76) onto every recommendation in
/// `report`.
pub fn annotate_prevalence(report: &mut Report, prevalence: &crate::analytics::PrevalenceReport) {
    for rec in &mut report.recommendations {
        rec.prevalence = PrevalenceHint::from_report(prevalence, &rec.subject, &rec.evidence.files);
    }
}

/// Applies an optional [`ExplanationProvider`] to every recommendation in
/// `report`. When `provider` is `None` (the default), nothing is invoked.
pub fn apply_explanations(report: &mut Report, provider: Option<&dyn ExplanationProvider>) {
    let Some(provider) = provider else {
        return;
    };
    for rec in &mut report.recommendations {
        explain::apply_explanation(rec, Some(provider));
    }
}

/// Target for the single-item investigation-to-rule flow (#74).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InvestigationTarget {
    /// Investigate one file by SHA-256.
    File {
        /// File SHA-256 hash.
        sha256: Sha256Hex,
    },
    /// Investigate one grouped application by ID.
    Application {
        /// Application ID.
        id: Uuid7,
    },
}

/// Comparison row for one trust method in [`InvestigationResult`].
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TrustComparison {
    /// Trust identity evaluated.
    pub identity: Identity,
    /// Whether this trust method is usable for the target.
    pub available: bool,
    /// Why it was refused when `available` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_reason: Option<String>,
    /// Files covered by this trust method.
    pub files_covered: usize,
    /// Other repository files it would also allow.
    pub also_allows_count: usize,
    /// Deterministic candidate score (0..=1000).
    pub score: u32,
    /// Risk codes for this trust method.
    pub risks: Vec<&'static str>,
}

/// Output of the single-item "recommend rule" investigation flow (#74).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct InvestigationResult {
    /// The target that was investigated.
    pub target: InvestigationTarget,
    /// Recommendations produced for the target (usually 1, or more for
    /// multi-part applications).
    pub recommendations: Vec<Recommendation>,
    /// Skip reasons if any files could not be recommended.
    pub skipped: Vec<Skipped>,
    /// Side-by-side comparison of every trust method for the primary
    /// recommendation.
    pub trust_comparison: Vec<TrustComparison>,
    /// Related files sharing the same application or trusted publisher.
    pub related_files: Vec<Sha256Hex>,
}

/// Runs the recommendation engine for a single file or application (#74),
/// returning a trust-method comparison and related repository files.
#[must_use]
pub fn recommend_for_item(
    evidence: &Evidence,
    applications: &[Application],
    current: Option<&Evaluator<'_>>,
    target: InvestigationTarget,
    base_config: &Config,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> InvestigationResult {
    let selected_files: BTreeSet<Sha256Hex> = match &target {
        InvestigationTarget::File { sha256 } => [*sha256].into(),
        InvestigationTarget::Application { id } => applications
            .iter()
            .find(|a| a.id == *id)
            .map(|a| a.members.iter().map(|m| m.sha256).collect())
            .unwrap_or_default(),
    };
    let mut cfg = base_config.clone();
    cfg.selected = Some(selected_files.clone());
    let report = recommend(evidence, applications, current, &cfg, now, new_id);

    let mut trust_comparison = Vec::new();
    if let Some(primary) = report.recommendations.first() {
        let mut by_id: BTreeMap<Identity, TrustComparison> = BTreeMap::new();
        for prop in std::iter::once(&primary.chosen).chain(&primary.alternatives) {
            by_id.insert(
                prop.identity,
                TrustComparison {
                    identity: prop.identity,
                    available: true,
                    refused_reason: None,
                    files_covered: primary.evidence.files.len(),
                    also_allows_count: prop.also_allows.len(),
                    score: prop.score,
                    risks: prop.risks.iter().map(|r| r.code).collect(),
                },
            );
        }
        for r in &primary.refused {
            by_id.entry(r.identity).or_insert_with(|| TrustComparison {
                identity: r.identity,
                available: false,
                refused_reason: Some(r.reason.clone()),
                files_covered: 0,
                also_allows_count: 0,
                score: 0,
                risks: Vec::new(),
            });
        }
        trust_comparison = by_id.into_values().collect();
    }

    let publishers: BTreeSet<&str> = selected_files
        .iter()
        .filter_map(|s| evidence.files.get(s)?.publisher.as_deref())
        .collect();
    let related_files: Vec<Sha256Hex> = evidence
        .files
        .iter()
        .filter(|(s, f)| {
            !selected_files.contains(s)
                && f.publisher
                    .as_deref()
                    .is_some_and(|p| publishers.contains(p))
        })
        .map(|(s, _)| *s)
        .collect();

    InvestigationResult {
        target,
        recommendations: report.recommendations,
        skipped: report.skipped,
        trust_comparison,
        related_files,
    }
}

fn summarise(
    evidence: &Evidence,
    files: &[Sha256Hex],
    asserted: &BTreeSet<Sha256Hex>,
) -> EvidenceSummary {
    let set: BTreeSet<Sha256Hex> = files.iter().copied().collect();
    let runs: Vec<_> = evidence
        .executions
        .iter()
        .filter(|x| set.contains(&x.sha256))
        .collect();
    let mut times: Vec<Timestamp> = runs.iter().map(|x| x.at).collect();
    times.extend(
        files
            .iter()
            .flat_map(|s| evidence.sightings.get(s).into_iter().flatten())
            .filter_map(|x| x.first_seen),
    );
    EvidenceSummary {
        files: set.iter().copied().collect(),
        publishers: files
            .iter()
            .filter_map(|s| evidence.files.get(s)?.publisher.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        devices: runs.iter().map(|x| x.device).collect::<BTreeSet<_>>().len(),
        users: runs
            .iter()
            .filter_map(|x| x.user.as_ref())
            .collect::<BTreeSet<_>>()
            .len(),
        executions: runs.len(),
        blocked: runs.iter().filter(|x| x.blocked).count(),
        first_seen: times.iter().min().copied(),
        last_seen: times.iter().max().copied(),
        asserted: files.iter().any(|s| asserted.contains(s)),
    }
}

/// The templated explanation of the chosen option.
fn explain(subject: &Subject, chosen: &Proposal, e: &EvidenceSummary) -> String {
    let what = match subject {
        Subject::Application { name, .. } => format!("{} file(s) of {name}", e.files.len()),
        Subject::File { sha256 } => format!("the file {sha256}"),
    };
    let criteria = |field: Field| {
        chosen
            .rules
            .iter()
            .find_map(|r| find_value(&r.match_, field))
    };
    let mut s = match chosen.identity {
        Identity::Hash => format!("Allows {what} by their exact SHA-256 hash."),
        Identity::PublisherProductVersion => format!(
            "Allows files signed by {} for product {}, version {} or later: {what}.",
            criteria(Field::SignerPublisher).unwrap_or_default(),
            criteria(Field::MetaProductName).unwrap_or_default(),
            criteria(Field::MetaFileVersion).unwrap_or_default(),
        ),
        Identity::PublisherProduct => format!(
            "Allows files signed by {} for product {}, any version: {what}.",
            criteria(Field::SignerPublisher).unwrap_or_default(),
            criteria(Field::MetaProductName).unwrap_or_default(),
        ),
        Identity::PublisherInPath => format!(
            "Allows files signed by {} for product {} under a locked folder: {what}.",
            criteria(Field::SignerPublisher).unwrap_or_default(),
            criteria(Field::MetaProductName).unwrap_or_default(),
        ),
        Identity::CatalogSigner => format!(
            "Allows {what} vouched for by trusted catalog signer {}.",
            criteria(Field::SignerPublisher).unwrap_or_default(),
        ),
        Identity::InstallerProduct => {
            format!("Allows {what} by trusted publisher and exact Windows Installer ProductCode.")
        }
        Identity::PackageFamily => {
            format!("Allows {what} by verified package family and publisher.")
        }
        Identity::PackagePublisher => {
            format!(
                "Allows {what} by verified packaged-app publisher (OS-native PFN+signer mixing warning applies)."
            )
        }
        Identity::ParentContext => {
            format!("Allows {what} when launched by its consistent trusted parent process.")
        }
        Identity::GrandparentContext => {
            format!(
                "Allows {what} when launched under its consistent non-shell grandparent process."
            )
        }
        Identity::Path => {
            format!("Allows {what} at their paths, on a fixed disk users cannot write.")
        }
    };
    if e.asserted && e.executions == 0 {
        s.push_str(" Placed by a capture or an administrator; not yet seen running.");
    } else {
        let _ = write!(
            s,
            " Covers {} execution(s) on {} device(s)",
            e.executions, e.devices
        );
        if e.blocked > 0 {
            let _ = write!(s, ", {} of them blocked or would-block", e.blocked);
        }
        s.push('.');
    }
    match chosen.also_allows.len() {
        0 => s.push_str(" Allows no other file in your repository."),
        n => {
            let _ = write!(s, " Would also allow {n} other file(s) in your repository.");
        }
    }
    s
}

fn find_value(m: &Match, field: Field) -> Option<String> {
    match m {
        Match::Criterion(c) if c.field == field => c.values.first().cloned(),
        Match::All(v) | Match::Any(v) => v.iter().find_map(|m| find_value(m, field)),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
