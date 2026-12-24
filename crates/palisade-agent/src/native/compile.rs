//! From the verified policy to the OS-native policy of this device (ADR 0002).
//!
//! [`compile`] runs the multi-policy planner on the active policy document and
//! adds what only the device knows:
//!
//! - **What must always run.** The operating system's own signers
//!   ([`apply_os_baseline`]), and Palisade's installed files: by hash, and by
//!   the folders only administrators can write, so an upgraded agent can start
//!   before its new hashes are in the policy. A rule that would deny a file
//!   the machine needs to start, or Palisade, is left out and reported.
//! - **Which files a rule means.** An approval names a file by the hash of its
//!   content or its publisher's name. The kernel knows a program by the hash
//!   of its signed image or by a certificate. [`FileResolver`] looks at the
//!   files on this device to turn the one into the other.
//! - **Where a rule's folders are.** The kernel knows `%OSDRIVE%`, `%WINDIR%`
//!   and `%SYSTEM32%`. Any other folder variable that is the same for every
//!   user, such as `%PROGRAMFILES%`, is replaced by the folders it stands for
//!   on this device. One that differs by user is reported.
//! - **What happens to everything else.** A catch-all rule or `unknown` decides
//!   whether the policy is an allowlist, or lets unknown files run. The kernel
//!   has one default for every user-mode file, so a catch-all for only some
//!   files is reported and never widened.
//!
//! Nothing is dropped silently: every rule the native policy does not hold is
//! in [`NativePolicy::unenforced`] with the reason, and every setting it can
//! only approximate is in [`NativePolicy::notes`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::codeintegrity::RuleOption;
use palisade_core::{Mode, ObjectType, RuleId, ScriptKind};
use palisade_policy::decision::RuleRef;
use palisade_policy::facts::{PathVariable, PathVariables};
use palisade_policy::mode::{DeviceState, object_mode};
use palisade_policy::model::{
    Action, ActionKind, Criterion, DriverBootPolicy, EnforcementOverride, Field, FieldClass,
    ImplicitBaselineOnEnforce, Level, LocationClass, Match, Operator, Policy, PolicyDocument,
    PrecedenceModel, Rule, RuleSet,
};
use palisade_policy::native::ci::baseline::apply_os_baseline;
use palisade_policy::native::ci::bin::compile_cip;
use palisade_policy::native::ci::ir::{
    CiPolicy, FileRule, FileRuleKind, Origin, SCENARIO_KERNEL, SCENARIO_USER, Setting, SettingValue,
};
use palisade_policy::native::ci::multi::{
    MultiPolicyPlan, MultiPolicyPlanner, PlanError, PlanStrategy, PlannerConfig, PolicyUnitRole,
    RULE_NOT_ENFORCED, map_palisade_version,
};
use palisade_policy::native::ci::translate::{
    EmptyFileIdentityStore, FileIdentityRecord, FileIdentityStore as _, InMemoryFileIdentityStore,
    NativeLevel, SpecificFileNameLevel, TargetProfile, TranslateOptions, TranslationProfile,
    translate_policy,
};
use palisade_policy::native::simulate::{SimulatedFile, simulate_single_policy};
use palisade_policy::precedence::{Candidate, Precedence as _, Resolver, Spec, Verdict};
use palisade_policy::scope::ScopeLibrary;
use palisade_policy::unknown::baseline::is_system_baseline;
use serde::{Deserialize, Serialize};

use crate::native::rollback::sha256_lower;

/// Provider of the setting that marks a policy as Palisade's.
const MARK_PROVIDER: &str = "Palisade";
/// Key of the same setting.
const MARK_KEY: &str = "Policy";
/// Value name of the same setting.
const MARK_NAME: &str = "Owner";
/// Its value.
const MARK_VALUE: &str = "palisade-agent";

/// Starts the ID of each rule for one of Palisade's own programs.
pub(crate) const OWN_HASH_PREFIX: &str = "ID_ALLOW_PALISADE_HASH_";

/// Most rules one rule with nested `any` groups is split into.
const MAX_BRANCHES: usize = 256;
/// Most hashes taken from library sets. The kernel holds every rule in
/// memory, and a policy much larger than this slows each new process.
const MAX_SET_HASHES: usize = 50_000;
/// Palisade major version in the OS policy's version number.
const NATIVE_MAJOR: u16 = 1;

/// Marks `policy` as one Palisade created.
pub fn mark(policy: &mut CiPolicy) {
    policy.upsert_setting(Setting {
        provider: MARK_PROVIDER.to_owned(),
        key: MARK_KEY.to_owned(),
        value_name: MARK_NAME.to_owned(),
        value: SettingValue::String(MARK_VALUE.to_owned()),
        comment: None,
        origin: Origin::Palisade,
    });
}

/// Whether Palisade created `policy` ([`mark`]). Only such a policy is ever
/// replaced or removed.
#[must_use]
pub fn is_marked(policy: &CiPolicy) -> bool {
    policy.settings.iter().any(|s| {
        s.provider == MARK_PROVIDER
            && s.key == MARK_KEY
            && s.value_name == MARK_NAME
            && matches!(&s.value, SettingValue::String(v) if v == MARK_VALUE)
    })
}

/// A rule the OS-native policy does not hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unenforced {
    /// The rule.
    pub rule_id: RuleId,
    /// Its name.
    pub name: String,
    /// What it does: `allow`, `deny` and so on.
    pub action: String,
    /// Why the native policy cannot hold it, and what to do.
    pub reason: String,
    /// It is only waiting for a file it matches to appear on the device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub waiting: bool,
}

impl Unenforced {
    /// What leaving the rule out means for the files it matches.
    #[must_use]
    pub fn effect(&self) -> &'static str {
        match self.action.as_str() {
            _ if self.waiting => "nothing yet: no such file is known here",
            "allow" => "files only this rule allows are blocked",
            "deny" => "files it denies run if another rule allows them",
            _ => "the native policy takes no such action",
        }
    }
}

/// A file on the device that a rule matches.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedFile {
    /// Its identity, for hash rules.
    pub record: FileIdentityRecord,
    /// For each signature the rule matches, the TBS hash of the certificate a
    /// signer rule is anchored to. Empty if the OS supports none for them.
    pub signer_roots: Vec<String>,
}

/// The files on the device that a rule matches, as far as they are known.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Matches {
    /// The files.
    pub files: Vec<MatchedFile>,
    /// There are more than the native policy takes for one rule.
    pub capped: bool,
}

/// Finds the files a rule names among those the device has.
pub trait FileResolver {
    /// The file whose content has this SHA-256.
    fn by_content(&self, sha256: &str) -> Option<FileIdentityRecord>;

    /// The files `tree` matches, evaluated as the agent's own engine does, so
    /// a signature counts only if the policy trusts it.
    fn matching(&self, action: ActionKind, tree: &Match) -> Matches;

    /// Whether every file asked about was looked at. If not, the same
    /// questions have more complete answers later.
    fn is_complete(&self) -> bool {
        true
    }
}

/// Knows no files.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFiles;

impl FileResolver for NoFiles {
    fn by_content(&self, _: &str) -> Option<FileIdentityRecord> {
        None
    }
    fn matching(&self, _: ActionKind, _: &Match) -> Matches {
        Matches::default()
    }
}

/// Palisade's own installation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnFiles {
    /// The installed programs.
    pub files: Vec<FileIdentityRecord>,
    /// Folders only administrators can write, whose programs may run.
    pub dirs: Vec<String>,
}

/// What a native policy is compiled from.
pub struct Inputs<'a> {
    /// The verified policy.
    pub document: &'a PolicyDocument,
    /// The library sets its bundle carries.
    pub sets: &'a dyn ScopeLibrary,
    /// The device's state, for the mode of each object type.
    pub state: &'a DeviceState,
    /// The operating system.
    pub target: TargetProfile,
    /// The tenant, which the policy's GUID is derived from.
    pub tenant: String,
    /// Palisade's installation.
    pub own: &'a OwnFiles,
    /// Files the machine cannot do without.
    pub essential: &'a [SimulatedFile],
    /// The device's files.
    pub files: &'a dyn FileResolver,
    /// The device's folders.
    pub variables: &'a PathVariables,
}

impl std::fmt::Debug for Inputs<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inputs")
            .field("policy", &self.document.policy.id)
            .field("target", &self.target.name)
            .finish_non_exhaustive()
    }
}

/// The compiled policy, and what it leaves out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePolicy {
    /// The units to deploy, at version zero ([`Self::numbered`]).
    pub plan: MultiPolicyPlan,
    /// Whether it blocks, rather than audits.
    pub enforcing: bool,
    /// The rules it does not hold.
    pub unenforced: Vec<Unenforced>,
    /// Settings it can only approximate.
    pub notes: Vec<String>,
    /// The kinds of file it stops when no rule allows them.
    pub default_deny: Vec<ObjectType>,
    /// Some files its rules may mean were not looked at yet.
    pub incomplete: bool,
    /// Content hashes that rules name and the policy leaves out, because it
    /// has the hash of the program's image instead. The kernel never compares
    /// a program with the hash of its content.
    pub as_images: BTreeSet<String>,
    /// Digest of what it says. Two compilations that say the same have the
    /// same digest, whenever they ran.
    pub digest: String,
}

impl NativePolicy {
    /// The plan as deployment number `counter`: the OS shows the number in
    /// the policy's version.
    #[must_use]
    pub fn numbered(&self, counter: u32) -> MultiPolicyPlan {
        let mut plan = self.plan.clone();
        for unit in &mut plan.units {
            unit.policy.version = map_palisade_version(NATIVE_MAJOR, counter);
        }
        plan
    }
}

/// What the policy says about a file no rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unknown {
    /// It is blocked.
    Block,
    /// It runs from a folder only administrators can write.
    AllowProtected,
    /// It runs.
    Allow,
}

/// Compiles `inputs` into the native policy for this device.
///
/// # Errors
///
/// [`PlanError`] if the policy has no native form at all.
pub fn compile(inputs: &Inputs<'_>) -> Result<NativePolicy, PlanError> {
    let policy = &inputs.document.policy;
    let mode_of = |t| object_mode(policy, inputs.state, t);
    let enforcing = mode_of(ObjectType::Executable) == Mode::Enforce;
    let mut notes = Vec::new();
    let mut unenforced = Vec::new();

    let mut prepared = prepare(inputs, &mut unenforced);
    let scripts = script_types().all(|t| mode_of(t) == Mode::Enforce) || !enforcing;
    let packaged = mode_of(ObjectType::PackagedApp) == Mode::Enforce || !enforcing;
    let boot_drivers = mode_of(ObjectType::Driver) == Mode::Enforce
        && policy.unknown.driver_boot_policy == DriverBootPolicy::Enforce;
    // The kinds of file the one default of the native policy decides on.
    let mut kinds = vec![ObjectType::Executable, ObjectType::Library];
    kinds.extend(script_types().filter(|_| scripts));
    kinds.extend(packaged.then_some(ObjectType::PackagedApp));
    kinds.extend(boot_drivers.then_some(ObjectType::Driver));
    let default = catch_all(inputs.document, &kinds);
    let unknown = unknown_files(policy, default.verdict, &kinds, &mut notes);
    unenforced.extend(default.unheld(unknown));
    let drivers = boot_drivers && unknown == Unknown::Block;
    if enforcing && !drivers {
        notes.push(
            "drivers no rule denies are not blocked: the policy audits unknown drivers at boot \
             (unknown.driver_boot_policy)"
                .to_owned(),
        );
    }
    describe_types(policy, &mode_of, enforcing, &mut notes);
    describe_policy(policy, &prepared.document, enforcing, &mut notes);

    // Leaving out a rule that would deny an essential file can uncover
    // another, so this repeats; each round removes a rule.
    loop {
        let mut plan = plan(inputs, &prepared, enforcing)?;
        for unit in &mut plan.units {
            finish(
                &mut unit.policy,
                &FinishOptions {
                    unknown,
                    drivers,
                    scripts,
                    packaged,
                    own: inputs.own,
                },
            );
            if unknown != Unknown::Block {
                unit.role = PolicyUnitRole::BlocklistBase;
            }
        }
        if let Some((rule, path)) = denies_essential(&plan, inputs) {
            let removed = prepared.remove(rule);
            unenforced.extend(removed.map(|r| {
                unenforced_rule(
                    &r,
                    format!(
                        "it would block `{path}`, which the machine or Palisade needs to run; \
                         narrow the rule"
                    ),
                )
            }));
            continue;
        }

        let names = rule_names(inputs.document);
        for d in &plan.diagnostics {
            let Some(id) = d.rule_id.filter(|_| d.code == RULE_NOT_ENFORCED) else {
                notes.push(d.message.clone());
                continue;
            };
            let Some(rule) = names.get(&id) else { continue };
            // The reason follows the rule's ID, which the report shows apart.
            let reason = d
                .message
                .split_once("native policy: ")
                .map_or(d.message.as_str(), |(_, why)| why);
            unenforced.push(unenforced_rule(rule, reason.to_owned()));
        }
        unenforced.sort_by(|a, b| (&a.rule_id, &a.reason).cmp(&(&b.rule_id, &b.reason)));
        unenforced.dedup();

        let incomplete = !inputs.files.is_complete();
        if incomplete {
            notes.push(
                "not every file its rules may mean was looked at yet; the policy grows until \
                 all were"
                    .to_owned(),
            );
        }
        let mut digest = Vec::new();
        for unit in &plan.units {
            digest.extend(
                compile_cip(&unit.policy).map_err(|e| PlanError::CompileFailed(e.to_string()))?,
            );
        }
        return Ok(NativePolicy {
            plan,
            enforcing,
            unenforced,
            notes,
            default_deny: if unknown == Unknown::Block {
                kinds
            } else {
                Vec::new()
            },
            incomplete,
            as_images: std::mem::take(&mut prepared.as_images),
            digest: sha256_lower(&digest),
        });
    }
}

fn unenforced_rule(rule: &Rule, reason: String) -> Unenforced {
    Unenforced {
        rule_id: rule.id,
        name: rule.name.clone(),
        action: format!("{:?}", rule.action.kind()).to_lowercase(),
        reason,
        waiting: false,
    }
}

/// Why a rule waits for a file.
const NOT_SEEN: &str = "no file it matches has been seen on this device yet, and the native \
     policy needs the file's certificate or hash; it is added when one is seen";

/// Why some files of a rule are left out.
const TOO_MANY: &str = "it matches more files on this device than the native policy takes for one \
     rule, and holds only for the first; name their publisher alone, or a folder";

/// A rule in the kernel's terms.
struct Resolved {
    rules: Vec<Rule>,
    /// Some files it matches are left out.
    capped: bool,
}

/// Why a rule could not be put in the kernel's terms.
enum Unresolved {
    /// It never can be.
    Never(String),
    /// No file it matches is known.
    NotSeen,
}

fn rule_names(document: &PolicyDocument) -> BTreeMap<RuleId, &Rule> {
    document
        .rule_sets
        .iter()
        .flat_map(|s| &s.rules)
        .map(|r| (r.id, r))
        .collect()
}

/// The policy's rules in the shapes the translator reads.
struct Prepared {
    document: PolicyDocument,
    /// Files known by the hash of their content.
    store: InMemoryFileIdentityStore,
    as_images: BTreeSet<String>,
}

impl Prepared {
    /// Takes `rule` out, in every form it was split into.
    fn remove(&mut self, rule: RuleId) -> impl Iterator<Item = Rule> + use<> {
        let mut found = None;
        for set in &mut self.document.rule_sets {
            set.rules.retain(|r| {
                let keep = r.id != rule;
                if !keep {
                    found.get_or_insert_with(|| r.clone());
                }
                keep
            });
        }
        found.into_iter()
    }
}

fn prepare(inputs: &Inputs<'_>, unenforced: &mut Vec<Unenforced>) -> Prepared {
    let mut document = inputs.document.clone();
    let mut store = InMemoryFileIdentityStore::default();
    let mut set_hashes = 0;
    // The agent adds the OS publishers as a rule set of its own; the native
    // policy trusts the OS through its signers instead.
    document.rule_sets.retain(|s| !is_system_baseline(s));
    let settings = document.policy.clone();
    for set in &mut document.rule_sets {
        let mut rules = Vec::with_capacity(set.rules.len());
        for rule in std::mem::take(&mut set.rules) {
            // A catch-all is the policy's default, not a rule beside others
            // ([`catch_all`]).
            if !rule.enabled || rule.catch_all {
                continue;
            }
            for branch in branches(&rule) {
                match resolve_rule(inputs, &settings, set, branch, &mut set_hashes, &mut store) {
                    Ok(resolved) => {
                        rules.extend(resolved.rules);
                        if resolved.capped {
                            unenforced.push(unenforced_rule(&rule, TOO_MANY.to_owned()));
                        }
                    }
                    Err(Unresolved::Never(why)) => unenforced.push(unenforced_rule(&rule, why)),
                    Err(Unresolved::NotSeen) => unenforced.push(Unenforced {
                        waiting: true,
                        ..unenforced_rule(&rule, NOT_SEEN.to_owned())
                    }),
                }
            }
        }
        set.rules = rules;
    }
    let as_images = document
        .rule_sets
        .iter()
        .flat_map(|s| &s.rules)
        .flat_map(|r| content_hashes(&r.match_))
        .filter(|sha256| {
            store
                .lookup_by_sha256(sha256)
                .is_some_and(|r| r.authenticode_sha256.is_some())
        })
        .map(|sha256| sha256.to_ascii_uppercase())
        .collect();
    Prepared {
        document,
        store,
        as_images,
    }
}

/// What the catch-all rules decide for a file no other rule matches.
struct CatchAll {
    /// For every file. `None` leaves it to `unknown`.
    verdict: Option<Verdict>,
    /// Catch-all rules for only some files, which the native policy has no
    /// default for, with the reason.
    partial: Vec<(Rule, &'static str)>,
}

impl CatchAll {
    /// The partial rules the native default does not happen to carry out.
    fn unheld(&self, unknown: Unknown) -> impl Iterator<Item = Unenforced> {
        self.partial.iter().filter_map(move |(rule, why)| {
            let carried_out = match &rule.action {
                Action::Deny(_) => {
                    unknown == Unknown::Block
                        && rule.enforcement_override != EnforcementOverride::NeverEnforce
                }
                Action::Allow {} => unknown == Unknown::Allow,
                _ => false,
            };
            (!carried_out).then(|| unenforced_rule(rule, (*why).to_owned()))
        })
    }
}

/// The catch-all rule that decides, as the engine picks it: by the precedence
/// model, before `unknown` has a say. Only a rule for every file of `kinds`,
/// without any condition, can be the native policy's default.
fn catch_all(document: &PolicyDocument, kinds: &[ObjectType]) -> CatchAll {
    let policy = &document.policy;
    let mut partial = Vec::new();
    let mut candidates = Vec::new();
    let sets = document
        .rule_sets
        .iter()
        .filter(|s| policy.rule_sets.contains(&s.id) && !is_system_baseline(s));
    for set in sets {
        let scoped =
            policy.scope.is_some() || policy.rule_set_scopes.iter().any(|a| a.rule_set == set.id);
        for rule in set.rules.iter().filter(|r| r.enabled && r.catch_all) {
            let everything = matches!(&rule.match_, Match::All(c) if c.is_empty());
            let every_kind =
                rule.object_types.is_empty() || kinds.iter().all(|k| rule.object_types.contains(k));
            let why = if !matches!(rule.action, Action::Allow {} | Action::Deny(_)) {
                Some("the native policy's default is to allow or to block, nothing else")
            } else if !everything {
                Some("the native policy's default has no conditions, and this rule has")
            } else if !every_kind {
                Some(
                    "the native policy has one default for programs, libraries, scripts and \
                     installers together, and this rule is for only some object types",
                )
            } else if scoped || rule.scope.is_some() {
                Some("the native policy's default applies to everyone, and this rule has a scope")
            } else if rule.activates_at.is_some() || rule.expires_at.is_some() {
                Some("the native policy's default applies always, and this rule has a time limit")
            } else if rule.enforcement_override == EnforcementOverride::NeverEnforce {
                Some("the native policy's default cannot only report")
            } else {
                None
            };
            match (why, Verdict::of(&rule.action)) {
                (None, Some(verdict)) => candidates.push(Candidate {
                    rule: RuleRef::new(policy, set, rule),
                    verdict,
                    spec: Spec::of(&rule.match_),
                    order: rule.order,
                    priority: rule.priority,
                    curated: set.read_only,
                    band: set.band,
                }),
                (why, _) => partial.push((rule.clone(), why.unwrap_or_default())),
            }
        }
    }
    let verdict = Resolver::new(policy.precedence_model, &policy.precedence_options)
        .pick(&candidates)
        .and_then(|i| candidates.get(i))
        .map(|c| c.verdict);
    CatchAll { verdict, partial }
}

/// `rule` as rules without `any` groups, which one native rule cannot hold.
/// The rule itself if there would be too many; the translator then says so.
fn branches(rule: &Rule) -> Vec<Rule> {
    fn split(node: &Match) -> Option<Vec<Vec<Match>>> {
        let out = match node {
            Match::Any(children) => {
                let mut out = Vec::new();
                for c in children {
                    out.extend(split(c)?);
                }
                out
            }
            Match::All(children) => {
                let mut out = vec![Vec::new()];
                for c in children {
                    let parts = split(c)?;
                    if out.len().saturating_mul(parts.len()) > MAX_BRANCHES {
                        return None;
                    }
                    out = out
                        .iter()
                        .flat_map(|head| {
                            parts.iter().map(move |tail| {
                                head.iter().chain(tail).cloned().collect::<Vec<_>>()
                            })
                        })
                        .collect();
                }
                out
            }
            other => vec![vec![other.clone()]],
        };
        (out.len() <= MAX_BRANCHES).then_some(out)
    }
    match split(&rule.match_) {
        Some(parts) if parts.len() > 1 => parts
            .into_iter()
            .map(|p| Rule {
                match_: Match::All(p),
                ..rule.clone()
            })
            .collect(),
        _ => vec![rule.clone()],
    }
}

/// The rule in terms the kernel can check, using the files on this device
/// where the rule itself is not enough.
fn resolve_rule(
    inputs: &Inputs<'_>,
    policy: &Policy,
    set: &RuleSet,
    mut rule: Rule,
    set_hashes: &mut usize,
    store: &mut InMemoryFileIdentityStore,
) -> Result<Resolved, Unresolved> {
    expand_sets(inputs, &mut rule.match_, set_hashes).map_err(Unresolved::Never)?;
    expand_folders(inputs.variables, &mut rule.match_);
    for sha256 in content_hashes(&rule.match_) {
        if let Some(record) = inputs.files.by_content(&sha256) {
            store.insert(record);
        }
    }
    let kind = rule.action.kind();
    if !matches!(kind, ActionKind::Allow | ActionKind::Deny)
        || translates(inputs, policy, set, &rule)
        || !only_content(&rule.match_)
    {
        return Ok(Resolved {
            rules: vec![rule],
            capped: false,
        });
    }

    // The rule says what a file is, but not in the kernel's terms: a
    // publisher's name, or a condition with no native form. The files it
    // matches here can be named exactly.
    let Matches {
        files: found,
        capped,
    } = inputs.files.matching(kind, &rule.match_);
    if found.is_empty() {
        return Err(Unresolved::NotSeen);
    }
    let mut out = Vec::new();
    let roots: BTreeSet<String> = found
        .iter()
        .flat_map(|f| f.signer_roots.iter().cloned())
        .collect();
    let mut signed = rule.clone();
    signed.match_ = Match::All(vec![
        rule.match_.clone(),
        Match::Criterion(Criterion::new(
            Field::SignerTbsHash,
            Operator::Equals,
            roots.iter().cloned(),
        )),
    ]);
    let by_signer = names_a_publisher(&rule.match_)
        && !roots.is_empty()
        && translates(inputs, policy, set, &signed);
    if by_signer {
        out.push(signed);
    }
    for field in [Field::HashAuthenticodeSha256, Field::HashSha256] {
        let hashes: BTreeSet<String> = found
            .iter()
            .filter(|f| !by_signer || f.signer_roots.is_empty())
            .filter_map(|f| {
                let image = f.record.authenticode_sha256.clone();
                match field {
                    Field::HashAuthenticodeSha256 => image,
                    _ if image.is_none() => f.record.flat_sha256.clone(),
                    _ => None,
                }
            })
            .collect();
        if !hashes.is_empty() {
            let mut by_hash = rule.clone();
            by_hash.match_ = Match::Criterion(Criterion::new(field, Operator::Equals, hashes));
            out.push(by_hash);
        }
    }
    Ok(Resolved { rules: out, capped })
}

/// Whether the native format holds `rule` as it is.
fn translates(inputs: &Inputs<'_>, policy: &Policy, set: &RuleSet, rule: &Rule) -> bool {
    let document = PolicyDocument {
        schema_version: inputs.document.schema_version,
        policy: Policy {
            rule_sets: vec![set.id],
            ..policy.clone()
        },
        rule_sets: vec![RuleSet {
            rules: vec![rule.clone()],
            ..set.clone()
        }],
    };
    let options = TranslateOptions {
        mode: Mode::Enforce,
        profile: hash_profile(),
        target: inputs.target.clone(),
        ..TranslateOptions::default()
    };
    translate_policy(&document, &EmptyFileIdentityStore, &options)
        .is_ok_and(|(_, report)| report.untranslatable.is_empty())
}

/// Puts the hashes of a library set into the criterion that names it.
fn expand_sets(inputs: &Inputs<'_>, node: &mut Match, used: &mut usize) -> Result<(), String> {
    match node {
        Match::All(children) | Match::Any(children) => {
            for c in children {
                expand_sets(inputs, c, used)?;
            }
        }
        Match::Not(child) => expand_sets(inputs, child, used)?,
        Match::Criterion(c) => {
            let Some(set) = c.set else {
                return Ok(());
            };
            let digests = inputs
                .sets
                .hash_set(&set, c.field)
                .ok_or("its library hash set is not in the policy bundle")?;
            *used = used.saturating_add(digests.len());
            if *used > MAX_SET_HASHES {
                return Err(format!(
                    "the policy's library hash sets hold more than {MAX_SET_HASHES} hashes, the \
                     most the native policy takes; use publisher rules"
                ));
            }
            c.values = digests.iter().map(hex).collect();
            c.set = None;
            c.operator = match c.operator {
                Operator::MemberOf => Operator::Equals,
                Operator::NotMemberOf => Operator::NotEquals,
                other => other,
            };
        }
        Match::Ref(_) => {}
    }
    Ok(())
}

/// Folder variables that mean the same for every user, and either have no name
/// in the native format or mean more than that name does: there `%SYSTEM32%`
/// leaves out the folder of the 32-bit programs.
const SHARED_FOLDERS: [PathVariable; 4] = [
    PathVariable::ProgramFiles,
    PathVariable::ProgramData,
    PathVariable::Public,
    PathVariable::System32,
];

/// Writes each path value that starts with one of [`SHARED_FOLDERS`] once for
/// every folder the variable stands for, as the engine reads it. A variable
/// this device has no folder for stays, and the rule is reported.
fn expand_folders(variables: &PathVariables, node: &mut Match) {
    match node {
        Match::All(children) | Match::Any(children) => {
            for c in children {
                expand_folders(variables, c);
            }
        }
        Match::Not(child) => expand_folders(variables, child),
        Match::Criterion(c)
            if c.field.class() == FieldClass::Path
                && !matches!(c.operator, Operator::Regex | Operator::NotRegex) =>
        {
            let mut values = Vec::with_capacity(c.values.len());
            for value in std::mem::take(&mut c.values) {
                let folders = folders_of(variables, &value);
                if folders.is_empty() {
                    values.push(value);
                }
                values.extend(folders);
            }
            c.values = values;
        }
        Match::Criterion(_) | Match::Ref(_) => {}
    }
}

fn folders_of(variables: &PathVariables, value: &str) -> BTreeSet<String> {
    let Some((name, rest)) = value.strip_prefix('%').and_then(|v| v.split_once('%')) else {
        return BTreeSet::new();
    };
    let Some(variable) = PathVariable::from_name(name).filter(|v| SHARED_FOLDERS.contains(v))
    else {
        return BTreeSet::new();
    };
    let drive = variables.get(PathVariable::OsDrive).first();
    variables
        .get(variable)
        .iter()
        .map(|folder| folder.as_str().trim_end_matches('\\'))
        // The value may be a pattern, where these would mean something else.
        .filter(|folder| !folder.contains(['*', '?', '[', '%']))
        .map(|folder| {
            let on_os_drive = drive.and_then(|d| {
                let (d, len) = (d.as_str().trim_end_matches('\\'), folder.len());
                let (head, tail) = folder.split_at_checked(d.len().min(len))?;
                head.eq_ignore_ascii_case(d).then_some(tail)
            });
            on_os_drive.map_or_else(
                || format!("{folder}{rest}"),
                |tail| format!("%OSDRIVE%{tail}{rest}"),
            )
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn criteria(node: &Match) -> Vec<&Criterion> {
    match node {
        Match::Criterion(c) => vec![c],
        other => other.children().iter().flat_map(criteria).collect(),
    }
}

fn content_hashes(node: &Match) -> Vec<String> {
    criteria(node)
        .into_iter()
        .filter(|c| c.field == Field::HashSha256 && c.operator == Operator::Equals)
        .flat_map(|c| c.values.iter().map(|v| v.to_ascii_lowercase()))
        .collect()
}

fn names_a_publisher(node: &Match) -> bool {
    criteria(node)
        .iter()
        .any(|c| c.field == Field::SignerPublisher)
}

/// Whether every condition is about what a file is, and none about where it
/// is or who runs it. Only then does a hash of the file mean the same.
fn only_content(node: &Match) -> bool {
    fn known(node: &Match) -> bool {
        match node {
            Match::Ref(_) => false,
            Match::Criterion(c) => {
                let by_place = matches!(c.field.class(), FieldClass::Path | FieldClass::FileName);
                !c.field.is_context() && !by_place
            }
            other => other.children().iter().all(known),
        }
    }
    known(node) && !criteria(node).is_empty()
}

/// Known files are named by their hash alone: an approval of one file must
/// not become an approval of its publisher.
fn hash_profile() -> TranslationProfile {
    TranslationProfile {
        primary: NativeLevel::Hash,
        fallbacks: Vec::new(),
        specific_file_name_level: SpecificFileNameLevel::OriginalFileName,
        allow_file_name_fallbacks: false,
        hash_warning_threshold: MAX_SET_HASHES,
    }
}

fn plan(
    inputs: &Inputs<'_>,
    prepared: &Prepared,
    enforcing: bool,
) -> Result<MultiPolicyPlan, PlanError> {
    MultiPolicyPlanner::new(PlannerConfig {
        tenant_id: inputs.tenant.clone(),
        // One policy is replaced in one step, so the device is never between
        // two halves of a change.
        strategy: PlanStrategy::SingleBase,
        target: inputs.target.clone(),
        mode: if enforcing {
            Mode::Enforce
        } else {
            Mode::Audit
        },
        translation_profile: hash_profile(),
        partition_by_scope_tag: false,
        palisade_major: NATIVE_MAJOR,
        build_counter: 0,
        ..PlannerConfig::default()
    })
    .plan_document(&prepared.document, &prepared.store)
}

struct FinishOptions<'a> {
    unknown: Unknown,
    drivers: bool,
    scripts: bool,
    packaged: bool,
    own: &'a OwnFiles,
}

/// Adds what every deployed policy has, whatever its rules say.
fn finish(policy: &mut CiPolicy, options: &FinishOptions<'_>) {
    mark(policy);
    policy.friendly_name = format!("Palisade: {}", policy.friendly_name);
    let (name, id) = (
        policy.friendly_name.clone(),
        policy.policy_id.to_braced_upper(),
    );
    policy.set_policy_info(&name, &id);

    apply_os_baseline(policy);
    // Boot safety. If the policy blocks a driver the machine needs to start,
    // the OS starts with the policy in audit mode instead of not at all, and
    // the agent then rolls it back; and the startup menu stays reachable.
    // Someone who could use either could also delete an unsigned policy.
    policy.options.insert(RuleOption::EnabledBootAuditOnFailure);
    policy
        .options
        .insert(RuleOption::EnabledAdvancedBootOptionsMenu);
    if !options.scripts {
        policy.options.insert(RuleOption::DisabledScriptEnforcement);
    }
    if options.packaged {
        policy
            .options
            .insert(RuleOption::RequiredEnforceStoreApplications);
    }

    let mut allow = |scenario: u32, rule: FileRule| {
        if let Some(s) = policy.scenarios.iter_mut().find(|s| s.value == scenario) {
            s.product_signers.file_rules_ref.push(rule.id.clone());
            policy.file_rules.push(rule);
        }
    };
    let rule = |id: String, name: &str| {
        let mut rule = FileRule::new(id, FileRuleKind::Allow);
        rule.friendly_name = Some(name.to_owned());
        rule
    };
    let mut n = 0;
    for file in &options.own.files {
        for hash in [
            &file.authenticode_sha256,
            &file.authenticode_sha1,
            &file.page_sha256,
            &file.page_sha1,
        ]
        .into_iter()
        .flatten()
        {
            n += 1;
            let mut r = rule(format!("{OWN_HASH_PREFIX}{n}"), "Palisade, by hash");
            r.hash = Some(hash.to_ascii_uppercase());
            allow(SCENARIO_USER, r);
        }
    }
    for (i, dir) in options.own.dirs.iter().enumerate() {
        let mut r = rule(format!("ID_ALLOW_PALISADE_PATH_{i}"), "Palisade, by folder");
        r.file_path = Some(format!("{}\\*", dir.trim_end_matches('\\')));
        allow(SCENARIO_USER, r);
    }
    if !options.drivers {
        let mut r = rule(
            "ID_ALLOW_UNKNOWN_DRIVERS".to_owned(),
            "Drivers no rule denies",
        );
        r.file_name = Some("*".to_owned());
        allow(SCENARIO_KERNEL, r);
    }
    match options.unknown {
        Unknown::Block => {}
        Unknown::Allow => {
            let mut r = rule("ID_ALLOW_UNKNOWN_FILES".to_owned(), "Files no rule denies");
            r.file_name = Some("*".to_owned());
            allow(SCENARIO_USER, r);
        }
        // The OS ignores an allow by path for a file a standard user could
        // have put there, which is the distinction the policy makes.
        Unknown::AllowProtected => {
            let mut r = rule(
                "ID_ALLOW_PROTECTED_FOLDERS".to_owned(),
                "Files in folders only administrators can write",
            );
            r.file_path = Some("*".to_owned());
            allow(SCENARIO_USER, r);
        }
    }
}

/// The first rule that denies a file the machine or Palisade needs, with the
/// file. Allows are the baseline's concern: only a deny can undo it.
fn denies_essential(plan: &MultiPolicyPlan, inputs: &Inputs<'_>) -> Option<(RuleId, String)> {
    let own = inputs.own.files.iter().map(simulated);
    for file in inputs.essential.iter().cloned().chain(own) {
        for unit in &plan.units {
            let result = simulate_single_policy(&unit.policy, &file);
            if !result.allowed
                && let Some(rule) = result.palisade_rule_id
            {
                return Some((rule, file.path));
            }
        }
    }
    None
}

/// `record` as the simulator reads it.
#[must_use]
pub fn simulated(record: &FileIdentityRecord) -> SimulatedFile {
    SimulatedFile {
        path: record.path.clone().unwrap_or_default(),
        is_kernel_mode: record.is_kernel_mode && !record.is_user_mode,
        hashes: [
            &record.flat_sha256,
            &record.authenticode_sha256,
            &record.authenticode_sha1,
            &record.page_sha256,
            &record.page_sha1,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect(),
        signer_tbs_hashes: [&record.leaf_tbs_hash, &record.pca_tbs_hash]
            .into_iter()
            .flatten()
            .cloned()
            .collect(),
        publisher_cn: record.leaf_cn.clone(),
        issuer_cn: record.issuer_cn.clone(),
        original_filename: record.original_filename.clone(),
        internal_name: record.internal_name.clone(),
        file_description: record.file_description.clone(),
        product_name: record.product_name.clone(),
        file_version: record.file_version,
        on_os_volume: true,
        ..SimulatedFile::default()
    }
}

fn unknown_files(
    policy: &Policy,
    catch_all: Option<Verdict>,
    kinds: &[ObjectType],
    notes: &mut Vec<String>,
) -> Unknown {
    match catch_all {
        Some(Verdict::Deny) => return Unknown::Block,
        Some(_) => return Unknown::Allow,
        None => {}
    }
    let unknown = &policy.unknown;
    let level = |l: Level| l.floor(unknown.prompt.fallback);
    let stops = |l: Level| level(l) > Level::Detect;
    if !unknown.by_origin.is_empty() {
        notes.push(
            "unknown.by_origin is not in the native policy, which does not know where a file \
             came from"
                .to_owned(),
        );
    }
    let for_kind = |t: &ObjectType| unknown.by_type.get(t).copied().unwrap_or(unknown.default);
    let default = for_kind(&ObjectType::Executable);
    if kinds.iter().any(|t| stops(for_kind(t)) != stops(default)) {
        notes.push(
            "unknown files of every type are treated as programs are: the native policy cannot \
             tell their types apart (unknown.by_type)"
                .to_owned(),
        );
    }
    if matches!(default, Level::Prompt | Level::Restrict) {
        notes.push(format!(
            "unknown files are blocked before they start: the native policy cannot apply `{default}`"
        ));
    }
    if stops(default) {
        if unknown.by_location.values().any(|l| !stops(*l)) {
            notes.push(
                "unknown files are blocked everywhere: the native policy cannot relax one \
                 location (unknown.by_location)"
                    .to_owned(),
            );
        }
        return Unknown::Block;
    }
    let user_folders = [
        LocationClass::UserProfile,
        LocationClass::Temp,
        LocationClass::UserWritableOther,
    ];
    let blocked = |c: &LocationClass| unknown.by_location.get(c).is_some_and(|l| stops(*l));
    if user_folders.iter().any(blocked) {
        Unknown::AllowProtected
    } else {
        Unknown::Allow
    }
}

fn script_types() -> impl Iterator<Item = ObjectType> {
    // The kinds whose OS hosts ask before they run a script.
    [
        ScriptKind::Powershell,
        ScriptKind::Vbscript,
        ScriptKind::Jscript,
        ScriptKind::Wsf,
    ]
    .into_iter()
    .map(ObjectType::Script)
    .chain([ObjectType::Installer, ObjectType::HtmlApplication])
}

fn describe_types(
    policy: &Policy,
    mode_of: &impl Fn(ObjectType) -> Mode,
    enforcing: bool,
    notes: &mut Vec<String>,
) {
    if !enforcing {
        if ObjectType::ALL
            .into_iter()
            .any(|t| mode_of(t) == Mode::Enforce)
        {
            notes.push(
                "the policy enforces some object types but not executables; the native policy \
                 audits them all"
                    .to_owned(),
            );
        }
        return;
    }
    let (on, off): (Vec<_>, Vec<_>) = script_types().partition(|t| mode_of(*t) == Mode::Enforce);
    if off.is_empty() {
        notes.push(
            "scripts, installers and interactive shells are enforced by their OS hosts: \
             PowerShell runs unapproved scripts and commands in Constrained Language Mode"
                .to_owned(),
        );
    } else {
        notes.push(if on.is_empty() {
            "scripts and installers are not enforced, as the policy asks".to_owned()
        } else {
            "scripts and installers are not enforced: the native policy has one switch for all \
             of them, and the policy enforces only some"
                .to_owned()
        });
    }
    if mode_of(ObjectType::Library) != Mode::Enforce {
        notes.push(
            "libraries are enforced with executables: the native policy cannot separate them"
                .to_owned(),
        );
    }
    if matches!(
        policy.mode_options.implicit_baseline_on_enforce,
        ImplicitBaselineOnEnforce::ExistingAtInstall
            | ImplicitBaselineOnEnforce::SeenDuringLearning
    ) {
        notes.push(
            "files allowed only by implicit_baseline_on_enforce are blocked: those allows expire \
             on trusted time, which the kernel does not have; approve them with rules"
                .to_owned(),
        );
    }
}

fn describe_policy(
    policy: &Policy,
    document: &PolicyDocument,
    enforcing: bool,
    notes: &mut Vec<String>,
) {
    let rules = || {
        document
            .rule_sets
            .iter()
            .flat_map(|s| s.rules.iter().map(move |r| (s, r)))
    };
    let has = |kind| rules().any(|(_, r)| r.action.kind() == kind);
    if policy.precedence_model != PrecedenceModel::DenyWins
        && has(ActionKind::Allow)
        && has(ActionKind::Deny)
    {
        notes.push(
            "a matching deny always wins in the native policy, whatever precedence_model says"
                .to_owned(),
        );
    }
    let always = rules()
        .filter(|(s, r)| {
            r.action.kind() == ActionKind::Deny
                && (s.mandatory || r.enforcement_override == EnforcementOverride::AlwaysEnforce)
        })
        .count();
    if !enforcing && always > 0 {
        notes.push(format!(
            "{always} deny rule(s) that apply in every mode are only audited while the policy is \
             not enforced"
        ));
    }
}

#[cfg(test)]
mod tests;
