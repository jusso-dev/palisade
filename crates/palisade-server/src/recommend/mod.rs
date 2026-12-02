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
pub mod change;
pub mod draft;
pub mod guard;
pub mod review;
pub mod routes;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use palisade_fileid::identity::MASQUERADE_THRESHOLD;
use palisade_policy::decision::{Outcome, ReasonCode, TraceId};
use palisade_policy::evaluate::{self, Evaluator};
use palisade_policy::facts::PathVariables;
use palisade_policy::model::{
    Action, Criterion, Date, Field, Match, Metadata, ObjectType, Operator, Rule, RuleId,
    RuleMetadata, RuleSource,
};
use palisade_policy::ops::Version;
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use crate::apps::{Application, Evidence, FileFacts, FileKind, Source};

/// How firmly a recommended rule identifies the files, strongest first:
/// the policy trace's draft order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    /// The exact content, by SHA-256.
    Hash,
    /// A trusted publisher, the product name, and the lowest observed
    /// file version or later.
    PublisherProductVersion,
    /// A trusted publisher and the product name, any version.
    PublisherProduct,
    /// A trusted installer publisher and an exact, signed MSI ProductCode.
    InstallerProduct,
    /// A verified package family and its trusted publisher.
    PackageFamily,
    /// The full path, on a fixed disk users cannot write.
    Path,
}

impl Identity {
    /// All available forms, including opt-in catalogue templates.
    pub const ALL: [Self; 6] = [
        Self::Hash,
        Self::PublisherProductVersion,
        Self::PublisherProduct,
        Self::InstallerProduct,
        Self::PackageFamily,
        Self::Path,
    ];

    /// Forms considered for an ordinary inventory recommendation.
    const AUTOMATIC: [Self; 5] = [
        Self::Hash,
        Self::PublisherProductVersion,
        Self::PublisherProduct,
        Self::InstallerProduct,
        Self::Path,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::PublisherProductVersion => "publisher, product and version",
            Self::PublisherProduct => "publisher and product",
            Self::InstallerProduct => "installer product and publisher",
            Self::PackageFamily => "package family and publisher",
            Self::Path => "path",
        }
    }
}

/// Which passing identity becomes the recommendation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    /// The strongest identity, in the policy trace's draft order: hash
    /// first, so a rule is never broader than the evidence.
    #[default]
    Strongest,
    /// Publisher, product and version first for signed files, so updates
    /// keep running. Prefer signer and ProductCode for verified installers,
    /// then fall back to hash.
    UpdateTolerant,
}

/// Settings of a recommendation run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// A file must have run on at least this many devices (lowered to the
    /// number of devices in the evidence when that is smaller).
    pub min_devices: usize,
    /// A file must have run or loaded at least this many times.
    pub min_executions: usize,
    /// Limit an explicit inbox request to these hashes. Each selection still goes
    /// through the evidence guardrail, including files with no executions.
    pub selected: Option<BTreeSet<Sha256Hex>>,
    /// The identities that may be recommended.
    pub allowed: BTreeSet<Identity>,
    /// Which passing identity is chosen.
    pub preference: Preference,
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
            selected: None,
            allowed: Identity::ALL.into_iter().collect(),
            preference: Preference::default(),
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
                Ok(draft::equals_chunks(Field::HashSha256, &hashes))
            }
            Identity::PublisherProductVersion | Identity::PublisherProduct => {
                if facts.iter().any(|f| f.kind == Some(FileKind::Driver)) {
                    return Err("drivers are allowed by signer and hash only".to_owned());
                }
                let mut pp: BTreeSet<(&str, &str)> = BTreeSet::new();
                for f in &facts {
                    match (&f.publisher, &f.product_name) {
                        (Some(p), Some(n)) => {
                            pp.insert((p, n));
                        }
                        (None, _) => return Err("a file has no trusted signer".to_owned()),
                        (_, None) => {
                            return Err(
                                "a file has no product name; a bare publisher rule is never recommended"
                                    .to_owned(),
                            );
                        }
                    }
                }
                let [(publisher, product)] = pp.into_iter().collect::<Vec<_>>()[..] else {
                    return Err("the files have more than one publisher and product".to_owned());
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
                    let v = versions
                        .and_then(|v| v.into_iter().min())
                        .ok_or("a file has no numeric file version")?;
                    Some(v.to_string())
                } else {
                    None
                };
                Ok(vec![draft::publisher_tree(
                    publisher,
                    product,
                    min.as_deref(),
                )])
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
            Identity::PackageFamily => Err("choose a signed catalogue package template".to_owned()),
            Identity::Path => {
                if facts.iter().any(|f| f.kind == Some(FileKind::Driver)) {
                    return Err("path rules are never recommended for drivers".to_owned());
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
        // Every file with each of its paths must be allowed (for a path
        // rule, each path it was seen at).
        let mut covers: Vec<(&FileFacts, Option<&str>)> = Vec::new();
        for s in self.files {
            let Some(f) = self.evidence.files.get(s) else {
                continue;
            };
            if identity == Identity::Path {
                for x in self.evidence.sightings.get(s).into_iter().flatten() {
                    covers.push((f, x.path.as_deref()));
                }
            } else {
                covers.push((f, None));
            }
        }
        let validated =
            draft::validate(&rules).map_err(|e| format!("invalid: {}", e.join("; ")))?;
        let evaluator = Evaluator::new(&validated).map_err(|e| e.to_string())?;
        for (f, path) in &covers {
            if !draft::allows(&evaluator, f, *path) {
                return Err("the rules would not allow every file".to_owned());
            }
        }
        let own: BTreeSet<Sha256Hex> = self.files.iter().copied().collect();
        let mut also: Vec<Sha256Hex> = Vec::new();
        for (s, f) in &self.evidence.files {
            if own.contains(s) {
                continue;
            }
            let paths = self.evidence.sightings.get(s).into_iter().flatten();
            let hit = draft::allows(&evaluator, f, None)
                || paths
                    .filter_map(|x| x.path.as_deref())
                    .any(|p| draft::allows(&evaluator, f, Some(p)));
            if hit {
                also.push(*s);
            }
        }
        let risks = self.risks(identity, &also);
        Ok(Proposal {
            identity,
            rules,
            also_allows: also,
            risks,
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
            Identity::Hash => out.push(Risk {
                code: "hash_breaks_on_update",
                note: "an update changes the hash: the new files are blocked until a new rule allows them"
                    .to_owned(),
            }),
            Identity::PublisherProductVersion => out.push(Risk {
                code: "future_versions",
                note: "allows later versions of the product that have not been seen yet".to_owned(),
            }),
            Identity::PublisherProduct => out.push(Risk {
                code: "any_version",
                note: "allows every version of the product, older ones with known flaws included"
                    .to_owned(),
            }),
            Identity::InstallerProduct => out.push(Risk {
                code: "same_installer_product",
                note: "allows other packages this publisher signs with the same ProductCode".to_owned(),
            }),
            Identity::PackageFamily => out.push(Risk {
                code: "package_updates",
                note: "allows updates to the same signed package family".to_owned(),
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
            Preference::UpdateTolerant => ok
                .iter()
                .position(|o| o.identity == Identity::PublisherProductVersion)
                .or_else(|| {
                    ok.iter()
                        .position(|o| o.identity == Identity::InstallerProduct)
                })
                .or_else(|| ok.iter().position(|o| o.identity == Identity::Hash)),
            Preference::Strongest => None,
        }
        .or_else(|| (!ok.is_empty()).then_some(0))?;
        let chosen = ok.remove(pick);
        Some((chosen, ok, refused))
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
        Identity::InstallerProduct => {
            format!("Allows {what} by trusted publisher and exact Windows Installer ProductCode.")
        }
        Identity::PackageFamily => {
            format!("Allows {what} by verified package family and publisher.")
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
