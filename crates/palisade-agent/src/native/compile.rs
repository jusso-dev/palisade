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
//! - **What happens to everything else.** `unknown` decides whether the policy
//!   is an allowlist, or lets unknown files run.
//!
//! Nothing is dropped silently: every rule the native policy does not hold is
//! in [`NativePolicy::unenforced`] with the reason, and every setting it can
//! only approximate is in [`NativePolicy::notes`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::codeintegrity::RuleOption;
use palisade_core::{Mode, ObjectType, RuleId, ScriptKind};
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
    EmptyFileIdentityStore, FileIdentityRecord, InMemoryFileIdentityStore, NativeLevel,
    SpecificFileNameLevel, TargetProfile, TranslateOptions, TranslationProfile, translate_policy,
};
use palisade_policy::native::simulate::{SimulatedFile, simulate_single_policy};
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
    /// TBS hash of the certificate a signer rule for it is anchored to, if
    /// the OS supports one for its signature.
    pub signer_root: Option<String>,
}

/// Finds the files a rule names among those the device has.
pub trait FileResolver {
    /// The file whose content has this SHA-256.
    fn by_content(&self, sha256: &str) -> Option<FileIdentityRecord>;

    /// The files `tree` matches, evaluated as the agent's own engine does, so
    /// a signature counts only if the policy trusts it.
    fn matching(&self, action: ActionKind, tree: &Match) -> Vec<MatchedFile>;
}

/// Knows no files.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFiles;

impl FileResolver for NoFiles {
    fn by_content(&self, _: &str) -> Option<FileIdentityRecord> {
        None
    }
    fn matching(&self, _: ActionKind, _: &Match) -> Vec<MatchedFile> {
        Vec::new()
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
    let unknown = unknown_files(policy, prepared.default_allow, &mut notes);
    let drivers = mode_of(ObjectType::Driver) == Mode::Enforce
        && policy.unknown.driver_boot_policy == DriverBootPolicy::Enforce
        && unknown == Unknown::Block;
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
                    scripts: script_types().all(|t| mode_of(t) == Mode::Enforce) || !enforcing,
                    packaged: mode_of(ObjectType::PackagedApp) == Mode::Enforce || !enforcing,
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
    /// A catch-all rule lets unknown files run.
    default_allow: bool,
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
    let mut default_allow = false;
    let mut set_hashes = 0;
    // The agent adds the OS publishers as a rule set of its own; the native
    // policy trusts the OS through its signers instead.
    document.rule_sets.retain(|s| !is_system_baseline(s));
    let settings = document.policy.clone();
    for set in &mut document.rule_sets {
        let mut rules = Vec::with_capacity(set.rules.len());
        for rule in std::mem::take(&mut set.rules) {
            if !rule.enabled {
                continue;
            }
            if rule.catch_all {
                match rule.action {
                    Action::Allow {} | Action::Audit {} => default_allow = true,
                    // Unknown files are blocked without a rule for it.
                    _ => {}
                }
                continue;
            }
            for branch in branches(&rule) {
                match resolve_rule(inputs, &settings, set, branch, &mut set_hashes, &mut store) {
                    Ok(resolved) => rules.extend(resolved),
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
    Prepared {
        document,
        store,
        default_allow,
    }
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
) -> Result<Vec<Rule>, Unresolved> {
    expand_sets(inputs, &mut rule.match_, set_hashes).map_err(Unresolved::Never)?;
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
        return Ok(vec![rule]);
    }

    // The rule says what a file is, but not in the kernel's terms: a
    // publisher's name, or a condition with no native form. The files it
    // matches here can be named exactly.
    let found = inputs.files.matching(kind, &rule.match_);
    if found.is_empty() {
        return Err(Unresolved::NotSeen);
    }
    let mut out = Vec::new();
    let roots: BTreeSet<String> = found.iter().filter_map(|f| f.signer_root.clone()).collect();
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
            .filter(|f| !by_signer || f.signer_root.is_none())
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
    Ok(out)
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
        }
        Match::Ref(_) => {}
    }
    Ok(())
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
            let mut r = rule(format!("ID_ALLOW_PALISADE_HASH_{n}"), "Palisade, by hash");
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

fn unknown_files(policy: &Policy, default_allow: bool, notes: &mut Vec<String>) -> Unknown {
    let unknown = &policy.unknown;
    let level = |l: Level| l.floor(unknown.prompt.fallback);
    if !unknown.by_origin.is_empty() {
        notes.push(
            "unknown.by_origin is not in the native policy, which does not know where a file \
             came from"
                .to_owned(),
        );
    }
    let default = unknown
        .by_type
        .get(&ObjectType::Executable)
        .copied()
        .unwrap_or(unknown.default);
    if matches!(default, Level::Prompt | Level::Restrict) {
        notes.push(format!(
            "unknown files are blocked before they start: the native policy cannot apply `{default}`"
        ));
    }
    if !default_allow && level(default) > Level::Detect {
        if unknown
            .by_location
            .values()
            .any(|l| level(*l) <= Level::Detect)
        {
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
    let blocked = |c: &LocationClass| {
        unknown
            .by_location
            .get(c)
            .is_some_and(|l| level(*l) > Level::Detect)
    };
    if !default_allow && user_folders.iter().any(blocked) {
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
