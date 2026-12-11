//! Policy coverage (#212, ISM-0955, ISM-1582).
//!
//! [`coverage`] reports what one policy covers, for every host it is
//! assigned to or for one group of them:
//!
//! - the hosts assigned, and those on an older policy revision;
//! - enabled rules counted by identification method ([`RuleMethod`]),
//!   and the share of allowed executions each method allowed;
//! - the top allowed publishers and products;
//! - the file types (object types, #209) the policy governs, and those it
//!   does not;
//! - the locations path rules allow;
//! - whether a blocklist and a driver blocklist are in force;
//! - "allow everything" detections, such as a permitting catch-all;
//! - how long the policy has been in a non-enforcing mode;
//! - applications seen executing that no allow rule covers.
//!
//! The executions come from events: each [`ExecutionRecord`] says which
//! rule decided, if any, and how. The caller supplies the time, so the
//! report is a pure function of its inputs.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::model::Level;
use palisade_policy::model::{
    ActionKind, Criterion, Field, Match, Mode, ObjectType, PolicyDocument, PolicyId, RuleId,
    RuleSetKind,
};
use palisade_policy::trust::owner::OwnerTrustPolicy;
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::{DAY_MICROS, Leaf, basis_points, csv_row, leaves, referenced_rule_sets, serde_name};

/// How a rule identifies the objects it matches, strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMethod {
    /// A file hash.
    Hash,
    /// A certificate: a thumbprint, a key hash, or the issuing CA or
    /// policy CA (`signer.issuer`, `signer.pca`).
    Certificate,
    /// An installer: a Windows Installer package or packaged-app identity,
    /// or a trusted installer process.
    Installer,
    /// A publisher with a product or file name.
    PublisherProduct,
    /// A publisher alone.
    PublisherOnly,
    /// The file's NTFS owner (owner-based trust).
    OwnerBased,
    /// A path or folder.
    Path,
    /// Only a file name, extension or version-resource string.
    FileNameOnly,
    /// No identity: context alone, or a catch-all.
    Other,
}

impl RuleMethod {
    /// Every method, in report order.
    pub const ALL: [Self; 9] = [
        Self::Hash,
        Self::Certificate,
        Self::Installer,
        Self::PublisherProduct,
        Self::PublisherOnly,
        Self::OwnerBased,
        Self::Path,
        Self::FileNameOnly,
        Self::Other,
    ];
}

fn positive_fields(tree: &Match) -> BTreeSet<Field> {
    let mut out = BTreeSet::new();
    let mut stack = vec![(tree, true)];
    while let Some((node, positive)) = stack.pop() {
        match node {
            Match::All(c) | Match::Any(c) => stack.extend(c.iter().map(|m| (m, positive))),
            Match::Not(c) => stack.push((c, !positive)),
            Match::Ref(_) => {}
            Match::Criterion(Criterion {
                field, operator, ..
            }) => {
                if positive == operator.is_positive() {
                    out.insert(*field);
                }
            }
        }
    }
    out
}

/// The identification method of a rule: the strongest identity among its
/// positive criteria.
#[must_use]
pub fn method_of(rule: &palisade_policy::model::Rule) -> RuleMethod {
    if rule.action.kind() == ActionKind::TrustSource {
        return RuleMethod::Installer;
    }
    let f = positive_fields(&rule.match_);
    let any = |fs: &[Field]| fs.iter().any(|x| f.contains(x));
    let certificate = [
        Field::SignerLeafThumbprint,
        Field::SignerLeafThumbprintSha1,
        Field::SignerRootThumbprint,
        Field::SignerRootThumbprintSha1,
        Field::SignerTbsHash,
        Field::SignerSpkiSha256,
        Field::SignerIssuer,
        Field::SignerPca,
    ];
    // Thumbprints have a hash class too, so they are checked first.
    let hash = f.iter().any(|x| {
        matches!(
            x.class(),
            palisade_policy::model::FieldClass::Hash { .. }
                | palisade_policy::model::FieldClass::Digest
        ) && !certificate.contains(x)
    });
    if hash {
        RuleMethod::Hash
    } else if any(&certificate) {
        RuleMethod::Certificate
    } else if any(&[
        Field::MsiProductCode,
        Field::MsiUpgradeCode,
        Field::MsiPackageCode,
        Field::MsiProductName,
        Field::MsiManufacturer,
        Field::MsiProductVersion,
        Field::PackageFamilyName,
    ]) {
        RuleMethod::Installer
    } else if f.contains(&Field::SignerPublisher) {
        if any(&[
            Field::MetaProductName,
            Field::MetaOriginalFilename,
            Field::MetaInternalName,
            Field::MetaFileNameFallback,
            Field::PathFileName,
        ]) {
            RuleMethod::PublisherProduct
        } else {
            RuleMethod::PublisherOnly
        }
    } else if any(&[Field::PathFull, Field::PathDirectory]) {
        RuleMethod::Path
    } else if any(&[
        Field::PathFileName,
        Field::PathExtension,
        Field::MetaOriginalFilename,
        Field::MetaInternalName,
        Field::MetaFileNameFallback,
        Field::MetaProductName,
        Field::MetaCompanyName,
        Field::MetaFileDescription,
    ]) {
        RuleMethod::FileNameOnly
    } else {
        RuleMethod::Other
    }
}

/// A host the policy is assigned to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAssignment {
    /// The host.
    pub host: HostId,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Uuid7>,
    /// The policy revision it last confirmed, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
}

/// How an execution was decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Allowed by a rule (or the unknown policy when no rule decided).
    Allowed,
    /// Blocked.
    Blocked,
    /// Would have been blocked, but the mode only audits.
    AuditWouldBlock,
}

/// One execution from events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRecord {
    /// The host.
    pub host: HostId,
    /// When.
    pub at: Timestamp,
    /// The file.
    pub sha256: Sha256Hex,
    /// Its object type.
    pub object_type: ObjectType,
    /// The trusted signer's publisher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// The rule that decided, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<RuleId>,
    /// The decision.
    pub outcome: Outcome,
}

/// A change of the policy's base mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeChange {
    /// When.
    pub at: Timestamp,
    /// The new mode.
    pub mode: Mode,
}

/// What [`coverage`] reads.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// The policy.
    pub doc: &'a PolicyDocument,
    /// Owner-based trust, when configured.
    pub owner_trust: Option<&'a OwnerTrustPolicy>,
    /// The hosts it is assigned to.
    pub hosts: &'a [HostAssignment],
    /// Executions on those hosts, from events.
    pub executions: &'a [ExecutionRecord],
    /// The base mode's history, any order.
    pub mode_history: &'a [ModeChange],
}

/// Report settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Params {
    /// How many top publishers and products are listed.
    pub top: usize,
    /// Executions older than this many days are left out.
    pub window_days: u32,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            top: 10,
            window_days: 30,
        }
    }
}

/// Counts for one identification method.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodStats {
    /// Enabled allow rules.
    pub allow_rules: u64,
    /// Enabled deny rules.
    pub deny_rules: u64,
    /// Other enabled rules (audit, trust and so on).
    pub other_rules: u64,
    /// Allowed executions its rules decided.
    pub allowed_executions: u64,
    /// Those as a share of every allowed execution, in basis points.
    pub allowed_share_bp: u32,
}

/// A publisher or product with its allowed executions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Top {
    /// The publisher, or `publisher / product`.
    pub key: String,
    /// Allowed executions.
    pub executions: u64,
    /// Hosts it ran on.
    pub hosts: u64,
}

/// One object type's governance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileType {
    /// The object type.
    pub object_type: ObjectType,
    /// Its effective mode.
    pub mode: Mode,
    /// What happens to an unknown object of this type.
    pub unknown: Level,
    /// Enabled rules that apply to it.
    pub rules: u64,
    /// Enforced, and unknown objects are not allowed silently.
    pub governed: bool,
}

/// A location a path rule allows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// The folder, as written.
    pub path: String,
    /// The rules that trust it.
    pub rules: Vec<RuleId>,
}

/// A way the policy allows everything.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AllowAll {
    /// A permitting catch-all rule.
    CatchAll {
        /// The rule.
        rule_id: RuleId,
    },
    /// A path allow on a whole drive or every path.
    RootPath {
        /// The rule.
        rule_id: RuleId,
        /// The value.
        value: String,
    },
    /// A publisher allow whose value is only a wildcard.
    AnyPublisher {
        /// The rule.
        rule_id: RuleId,
    },
    /// Unknown objects are allowed silently by default.
    UnknownAllowed,
    /// The precedence model lets any allow override every deny.
    AllowWins,
}

/// Non-enforcing time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDuration {
    /// The current mode, when the history has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<Mode>,
    /// The start of the current non-enforcing stretch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Timestamp>,
    /// Its length, in whole days.
    pub days: i64,
}

/// An application seen executing that no allow rule covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uncovered {
    /// The publisher, when signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// A file name seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Distinct files.
    pub files: u64,
    /// Executions.
    pub executions: u64,
    /// Hosts.
    pub hosts: u64,
}

/// A host on an older revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Behind {
    /// The host.
    pub host: HostId,
    /// Its revision, `None` when it never confirmed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
}

/// The gaps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gaps {
    /// Applications seen executing with no allow rule, most executions first.
    pub uncovered: Vec<Uncovered>,
    /// Hosts on an older revision.
    pub hosts_behind: Vec<Behind>,
    /// Object types not governed.
    pub ungoverned_types: Vec<ObjectType>,
}

/// The coverage of one policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageReport {
    /// The policy.
    pub policy_id: PolicyId,
    /// Its name.
    pub policy: String,
    /// Its revision.
    pub revision: u64,
    /// The group, for a per-group report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Uuid7>,
    /// When.
    pub at: Timestamp,
    /// Hosts assigned.
    pub hosts: u64,
    /// Per method.
    pub methods: BTreeMap<RuleMethod, MethodStats>,
    /// Allowed executions in the window.
    pub allowed_executions: u64,
    /// Allowed executions no rule decided.
    pub allowed_without_rule: u64,
    /// Top allowed publishers.
    pub top_publishers: Vec<Top>,
    /// Top allowed products.
    pub top_products: Vec<Top>,
    /// Per object type.
    pub file_types: Vec<FileType>,
    /// Locations path rules allow.
    pub locations: Vec<Location>,
    /// A blocklist rule set is in force.
    pub blocklist: bool,
    /// A mandatory blocklist is in force.
    pub mandatory_blocklist: bool,
    /// A blocklist has driver rules.
    pub driver_blocklist: bool,
    /// "Allow everything" detections.
    pub allow_all: Vec<AllowAll>,
    /// Non-enforcing time.
    pub audit_mode: AuditDuration,
    /// The gaps.
    pub gaps: Gaps,
}

/// An application's key: publisher and product.
type AppKey = (Option<String>, Option<String>);

/// Files, executions, hosts and a file name seen.
type AppTally = (BTreeSet<Sha256Hex>, u64, BTreeSet<HostId>, Option<String>);

fn effective_mode(doc: &PolicyDocument, t: ObjectType) -> Mode {
    doc.policy
        .mode_options
        .mode_by_type
        .get(&t)
        .copied()
        .unwrap_or(doc.policy.mode)
}

fn unknown_level(doc: &PolicyDocument, t: ObjectType) -> Level {
    let u = &doc.policy.unknown;
    u.by_type.get(&t).copied().unwrap_or(u.default)
}

fn audit_duration(history: &[ModeChange], now: Timestamp) -> AuditDuration {
    let mut h: Vec<ModeChange> = history.iter().copied().filter(|c| c.at <= now).collect();
    h.sort_by_key(|c| c.at);
    let Some(last) = h.last() else {
        return AuditDuration::default();
    };
    if last.mode == Mode::Enforce {
        return AuditDuration {
            current: Some(last.mode),
            since: None,
            days: 0,
        };
    }
    // Walk back over the non-enforcing stretch.
    let since = h
        .iter()
        .rev()
        .take_while(|c| c.mode != Mode::Enforce)
        .last()
        .map_or(last.at, |c| c.at);
    AuditDuration {
        current: Some(last.mode),
        since: Some(since),
        days: now
            .unix_micros()
            .saturating_sub(since.unix_micros())
            .div_euclid(DAY_MICROS),
    }
}

fn top(map: BTreeMap<String, (u64, BTreeSet<HostId>)>, n: usize) -> Vec<Top> {
    let mut v: Vec<Top> = map
        .into_iter()
        .map(|(key, (executions, hosts))| Top {
            key,
            executions,
            hosts: hosts.len() as u64,
        })
        .collect();
    v.sort_by(|a, b| b.executions.cmp(&a.executions).then(a.key.cmp(&b.key)));
    v.truncate(n);
    v
}

/// Whether a path wildcard or prefix covers a whole drive or every path.
/// Only `*` runs and separators are trimmed: `?` matches exactly one
/// character, so `C:\?` is one-letter names, not the drive.
fn is_root_path(value: &str) -> bool {
    let v = value.trim().replace('/', "\\");
    let v = v.trim_end_matches(['*', '\\']);
    v.is_empty()
        || (v.len() == 2 && v.ends_with(':'))
        || v.eq_ignore_ascii_case("%osdrive%")
        || v.eq_ignore_ascii_case("%systemdrive%")
}

/// Whether a positive test that is sufficient for its rule to match
/// leaves that rule unrestricted: a broad path or any-publisher value.
fn broad(leaf: &Leaf<'_>, rule_id: RuleId, out: &mut BTreeSet<AllowAll>) {
    let c = leaf.criterion;
    let operator = c.operator.positive();
    let wildcard = matches!(
        operator,
        palisade_policy::model::Operator::Wildcard | palisade_policy::model::Operator::StartsWith
    );
    if matches!(c.field, Field::PathFull | Field::PathDirectory) && wildcard {
        for v in c.values.iter().filter(|v| is_root_path(v)) {
            out.insert(AllowAll::RootPath {
                rule_id,
                value: v.clone(),
            });
        }
    }
    if c.field == Field::SignerPublisher
        && operator == palisade_policy::model::Operator::Wildcard
        && c.values
            .iter()
            .any(|v| v.trim().chars().all(|ch| ch == '*'))
    {
        out.insert(AllowAll::AnyPublisher { rule_id });
    }
}

/// Whether `rule` takes part in evaluation at `now`: enabled, activated
/// and not expired, as the lifecycle module decides with an anchored
/// clock.
fn active_at(rule: &palisade_policy::model::Rule, now: Timestamp) -> bool {
    let secs = now.unix_micros().div_euclid(1_000_000);
    let clock = palisade_policy::lifecycle::RuleClock::at(palisade_policy::model::Timestamp(secs));
    palisade_policy::lifecycle::activity(rule, &clock).is_active()
}

/// The ways `doc` allows everything at `now`. A criterion counts only
/// when it alone makes its rule match: a broad path inside an `all` with
/// a hash test is constrained by the hash.
fn allow_all(doc: &PolicyDocument, now: Timestamp) -> Vec<AllowAll> {
    let mut out = BTreeSet::new();
    for rs in referenced_rule_sets(doc) {
        for r in &rs.rules {
            if !active_at(r, now) || !r.action.kind().permits() {
                continue;
            }
            if r.catch_all {
                out.insert(AllowAll::CatchAll { rule_id: r.id });
            }
            for leaf in leaves(&r.match_) {
                if leaf.positive && leaf.sufficient {
                    broad(&leaf, r.id, &mut out);
                }
            }
        }
    }
    if doc.policy.unknown.default == Level::Allow {
        out.insert(AllowAll::UnknownAllowed);
    }
    if doc.policy.precedence_model == palisade_policy::model::PrecedenceModel::AllowWins {
        out.insert(AllowAll::AllowWins);
    }
    out.into_iter().collect()
}

/// The coverage of `input.doc` at `now`, for every assigned host or, with
/// `group`, the hosts of that group.
#[must_use]
pub fn coverage(
    input: &Input<'_>,
    group: Option<Uuid7>,
    params: &Params,
    now: Timestamp,
) -> CoverageReport {
    let doc = input.doc;
    let hosts: Vec<&HostAssignment> = input
        .hosts
        .iter()
        .filter(|h| group.is_none() || h.group == group)
        .collect();
    let host_set: BTreeSet<HostId> = hosts.iter().map(|h| h.host).collect();
    let window_start = now
        .unix_micros()
        .saturating_sub(i64::from(params.window_days).saturating_mul(DAY_MICROS));
    let executions: Vec<&ExecutionRecord> = input
        .executions
        .iter()
        .filter(|e| host_set.contains(&e.host))
        .filter(|e| e.at <= now && e.at.unix_micros() >= window_start)
        .collect();

    // Rules.
    let mut methods: BTreeMap<RuleMethod, MethodStats> = RuleMethod::ALL
        .into_iter()
        .map(|m| (m, MethodStats::default()))
        .collect();
    let mut rule_method: BTreeMap<RuleId, RuleMethod> = BTreeMap::new();
    let mut allow_rules: BTreeSet<RuleId> = BTreeSet::new();
    let mut type_rules: BTreeMap<ObjectType, u64> = BTreeMap::new();
    let (mut blocklist, mut mandatory, mut driver) = (false, false, false);
    for rs in referenced_rule_sets(doc) {
        let enabled: Vec<_> = rs.rules.iter().filter(|r| r.enabled).collect();
        // Presence flags only count rules in force now; the rule counts
        // below are of every enabled rule.
        let live: Vec<_> = enabled.iter().filter(|r| active_at(r, now)).collect();
        if rs.kind == RuleSetKind::Blocklist && !live.is_empty() {
            blocklist = true;
            mandatory |= rs.mandatory;
            // No object types means every type, drivers included.
            driver |= live
                .iter()
                .any(|r| r.object_types.is_empty() || r.object_types.contains(&ObjectType::Driver));
        }
        for r in enabled {
            let m = method_of(r);
            rule_method.insert(r.id, m);
            let s = methods.entry(m).or_default();
            match r.action.kind() {
                k if k.permits() => {
                    s.allow_rules += 1;
                    allow_rules.insert(r.id);
                }
                ActionKind::Deny => s.deny_rules += 1,
                _ => s.other_rules += 1,
            }
            let types: Vec<ObjectType> = if r.object_types.is_empty() {
                ObjectType::ALL.to_vec()
            } else {
                r.object_types.clone()
            };
            for t in types {
                *type_rules.entry(t).or_default() += 1;
            }
        }
    }
    if let Some(o) = input.owner_trust.filter(|o| o.enabled) {
        methods
            .entry(RuleMethod::OwnerBased)
            .or_default()
            .allow_rules += o.trusted_owners.len() as u64;
    }

    // Executions.
    let mut allowed = 0u64;
    let mut without_rule = 0u64;
    let mut publishers: BTreeMap<String, (u64, BTreeSet<HostId>)> = BTreeMap::new();
    let mut products: BTreeMap<String, (u64, BTreeSet<HostId>)> = BTreeMap::new();
    let mut uncovered: BTreeMap<AppKey, AppTally> = BTreeMap::new();
    for e in &executions {
        let by_allow = e.rule_id.filter(|r| allow_rules.contains(r));
        if e.outcome == Outcome::Allowed {
            allowed += 1;
            match by_allow.and_then(|r| rule_method.get(&r)) {
                Some(m) => methods.entry(*m).or_default().allowed_executions += 1,
                None => without_rule += 1,
            }
            if let Some(p) = &e.publisher {
                let s = publishers.entry(p.clone()).or_default();
                s.0 += 1;
                s.1.insert(e.host);
                if let Some(prod) = &e.product {
                    let s = products.entry(format!("{p} / {prod}")).or_default();
                    s.0 += 1;
                    s.1.insert(e.host);
                }
            }
        }
        let not_allowed_by_rule = by_allow.is_none() && e.outcome != Outcome::Blocked;
        if not_allowed_by_rule {
            let k = (e.publisher.clone(), e.product.clone());
            let s = uncovered.entry(k).or_default();
            s.0.insert(e.sha256);
            s.1 += 1;
            s.2.insert(e.host);
            // The lexically smallest name, so input order does not matter.
            if let Some(n) = &e.file_name
                && s.3.as_ref().is_none_or(|cur| n < cur)
            {
                s.3 = Some(n.clone());
            }
        }
    }
    for s in methods.values_mut() {
        s.allowed_share_bp = basis_points(s.allowed_executions, allowed);
    }
    let mut uncovered: Vec<Uncovered> = uncovered
        .into_iter()
        .map(
            |((publisher, product), (files, n, hosts, file_name))| Uncovered {
                publisher,
                product,
                file_name,
                files: files.len() as u64,
                executions: n,
                hosts: hosts.len() as u64,
            },
        )
        .collect();
    uncovered.sort_by(|a, b| {
        b.executions
            .cmp(&a.executions)
            .then_with(|| a.publisher.cmp(&b.publisher))
            .then_with(|| a.product.cmp(&b.product))
    });

    // File types.
    let file_types: Vec<FileType> = ObjectType::ALL
        .into_iter()
        .map(|t| {
            let mode = effective_mode(doc, t);
            let unknown = unknown_level(doc, t);
            FileType {
                object_type: t,
                mode,
                unknown,
                rules: type_rules.get(&t).copied().unwrap_or(0),
                governed: mode == Mode::Enforce && unknown != Level::Allow,
            }
        })
        .collect();
    let ungoverned_types = file_types
        .iter()
        .filter(|f| !f.governed)
        .map(|f| f.object_type)
        .collect();

    // Locations.
    let mut locations: BTreeMap<String, BTreeSet<RuleId>> = BTreeMap::new();
    for rule in super::acl::path_rules(doc) {
        for r in rule.roots() {
            locations.entry(r).or_default().insert(rule.rule.id);
        }
    }

    let mut hosts_behind: Vec<Behind> = hosts
        .iter()
        .filter(|h| h.revision.is_none_or(|r| r < doc.policy.revision))
        .map(|h| Behind {
            host: h.host,
            revision: h.revision,
        })
        .collect();
    hosts_behind.sort_by_key(|b| b.host);

    CoverageReport {
        policy_id: doc.policy.id,
        policy: doc.policy.name.clone(),
        revision: doc.policy.revision,
        group,
        at: now,
        hosts: host_set.len() as u64,
        methods,
        allowed_executions: allowed,
        allowed_without_rule: without_rule,
        top_publishers: top(publishers, params.top),
        top_products: top(products, params.top),
        file_types,
        locations: locations
            .into_iter()
            .map(|(path, rules)| Location {
                path,
                rules: rules.into_iter().collect(),
            })
            .collect(),
        blocklist,
        mandatory_blocklist: mandatory,
        driver_blocklist: driver,
        allow_all: allow_all(doc, now),
        audit_mode: audit_duration(input.mode_history, now),
        gaps: Gaps {
            uncovered,
            hosts_behind,
            ungoverned_types,
        },
    }
}

/// [`coverage`] for every group with an assigned host, by group ID.
#[must_use]
pub fn coverage_by_group(
    input: &Input<'_>,
    params: &Params,
    now: Timestamp,
) -> Vec<CoverageReport> {
    let groups: BTreeSet<Uuid7> = input.hosts.iter().filter_map(|h| h.group).collect();
    groups
        .into_iter()
        .map(|g| coverage(input, Some(g), params, now))
        .collect()
}

impl CoverageReport {
    /// The report as `section,key,value` rows.
    #[must_use]
    pub fn csv(&self) -> String {
        let mut out = csv_row(["section", "key", "metric", "value"]);
        let mut row = |s: &str, k: &str, m: &str, v: String| {
            out.push_str(&csv_row([s, k, m, v.as_str()]));
        };
        row(
            "policy",
            &self.policy,
            "revision",
            self.revision.to_string(),
        );
        row("policy", &self.policy, "hosts", self.hosts.to_string());
        row(
            "policy",
            &self.policy,
            "allowed_executions",
            self.allowed_executions.to_string(),
        );
        row(
            "policy",
            &self.policy,
            "allowed_without_rule",
            self.allowed_without_rule.to_string(),
        );
        for (m, s) in &self.methods {
            let k = serde_name(m);
            row("method", &k, "allow_rules", s.allow_rules.to_string());
            row("method", &k, "deny_rules", s.deny_rules.to_string());
            row("method", &k, "other_rules", s.other_rules.to_string());
            row(
                "method",
                &k,
                "allowed_executions",
                s.allowed_executions.to_string(),
            );
            row(
                "method",
                &k,
                "allowed_share_bp",
                s.allowed_share_bp.to_string(),
            );
        }
        for t in &self.top_publishers {
            row(
                "top_publisher",
                &t.key,
                "executions",
                t.executions.to_string(),
            );
        }
        for t in &self.top_products {
            row(
                "top_product",
                &t.key,
                "executions",
                t.executions.to_string(),
            );
        }
        for f in &self.file_types {
            let k = f.object_type.to_string();
            row("file_type", &k, "mode", serde_name(&f.mode));
            row("file_type", &k, "unknown", f.unknown.as_str().to_owned());
            row("file_type", &k, "rules", f.rules.to_string());
            row("file_type", &k, "governed", f.governed.to_string());
        }
        for l in &self.locations {
            row("location", &l.path, "rules", l.rules.len().to_string());
        }
        row("blocklist", "any", "present", self.blocklist.to_string());
        row(
            "blocklist",
            "mandatory",
            "present",
            self.mandatory_blocklist.to_string(),
        );
        row(
            "blocklist",
            "driver",
            "present",
            self.driver_blocklist.to_string(),
        );
        for a in &self.allow_all {
            let (k, v) = match a {
                AllowAll::CatchAll { rule_id } => ("catch_all", rule_id.to_string()),
                AllowAll::RootPath { rule_id, value } => {
                    ("root_path", format!("{rule_id} {value}"))
                }
                AllowAll::AnyPublisher { rule_id } => ("any_publisher", rule_id.to_string()),
                AllowAll::UnknownAllowed => ("unknown_allowed", String::new()),
                AllowAll::AllowWins => ("allow_wins", String::new()),
            };
            row("allow_all", k, "detail", v);
        }
        row(
            "audit_mode",
            "current",
            "days",
            self.audit_mode.days.to_string(),
        );
        for u in &self.gaps.uncovered {
            let k = format!(
                "{} / {}",
                u.publisher.as_deref().unwrap_or("(unsigned)"),
                u.product
                    .as_deref()
                    .or(u.file_name.as_deref())
                    .unwrap_or("(unknown)")
            );
            row("gap_uncovered", &k, "executions", u.executions.to_string());
        }
        for b in &self.gaps.hosts_behind {
            row(
                "gap_host_behind",
                &b.host.0.to_string(),
                "revision",
                b.revision.map(|r| r.to_string()).unwrap_or_default(),
            );
        }
        for t in &self.gaps.ungoverned_types {
            row(
                "gap_file_type",
                &t.to_string(),
                "governed",
                "false".to_owned(),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests;
