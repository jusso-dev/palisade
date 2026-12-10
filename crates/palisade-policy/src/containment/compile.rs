//! Compiled containment profiles and their evaluation (#173).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use jiff::tz::{TimeZone, TimeZoneDatabase};
use serde::Serialize;

use super::model::Operation;
use super::model::{
    Attachment, CombinePrecedence, ContainmentMode, ContainmentProfile, ContainmentSettings,
    Effect, FileOrigin, Inherit, ResourcePattern, ScheduleZone, SectionKind, Stance, Target,
    UnknownLineageStance, limits,
};
use super::pattern::{
    DeviceIndex, NetIndex, ParsedDest, PathIndex, PathPattern, PathVars, Term, net_term,
    parse_destination,
};
use super::validate::{ProfileIssue, has_errors, validate};
use crate::context::EvaluationContext;
use crate::model::{ContainmentProfileRef, RuleId, TimeZoneBasis, Timestamp};
use crate::ops::Tri;
use crate::scope::compile::{Bias, CompiledScope, Env};
use crate::scope::schedule::CompiledSchedule;
use crate::scope::{DEFAULT_GROUP_CACHE_MAX_AGE_SECS, ScopeLibrary, ScopeNotes};

/// What a request asks to do.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Which kind of boundary the operation crosses.
    pub kind: SectionKind,
    /// The operation.
    pub operation: Operation,
    /// The resource.
    pub resource: Resource<'a>,
    /// The contained process's path variables.
    pub vars: &'a PathVars,
}

/// The resource of a request.
#[derive(Clone, Copy, Debug)]
pub enum Resource<'a> {
    /// A file or registry path, or (for `child_process`, `process_access`
    /// and `app_interaction`) the other process's image path.
    Path(&'a str),
    /// A network destination: the address, the name it was resolved
    /// from if known, and the port.
    Network {
        /// The remote address.
        addr: Option<IpAddr>,
        /// The DNS name, if the agent saw the lookup.
        host: Option<&'a str>,
        /// The remote port.
        port: u16,
    },
    /// A device instance ID or class.
    Device(&'a str),
    /// No resource.
    None,
}

/// The time a decision is made at.
#[derive(Clone, Copy, Debug)]
pub struct When<'a> {
    /// Seconds since the Unix epoch, from a trusted clock.
    pub unix_secs: i64,
    /// The endpoint's time zone, if known.
    pub endpoint_zone: Option<&'a TimeZone>,
}

/// What happens to the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It proceeds.
    Allow,
    /// It is blocked.
    Deny,
    /// An audit-mode section would have blocked it; it proceeds and is
    /// reported.
    Audit,
}

/// One profile's answer for one section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SectionVerdict {
    /// The profile.
    pub profile: ContainmentProfileRef,
    /// Its version.
    pub version: u64,
    /// The section.
    pub section: SectionKind,
    /// The position of the exception that decided, or `None` for the
    /// section's stance.
    pub exception: Option<usize>,
    /// Allow or deny.
    pub effect: Effect,
    /// The section's effective mode.
    pub mode: ContainmentMode,
    /// How specific the deciding exception is (literal characters or
    /// prefix bits); `0` for the stance.
    pub specificity: u32,
    /// The exception lets the child start without this profile.
    pub break_inheritance: bool,
}

impl SectionVerdict {
    fn outcome(&self) -> Outcome {
        match (self.effect, self.mode) {
            (Effect::Allow, _) | (_, ContainmentMode::Off) => Outcome::Allow,
            (Effect::Deny, ContainmentMode::Audit) => Outcome::Audit,
            (Effect::Deny, ContainmentMode::Enforce) => Outcome::Deny,
        }
    }
}

/// The combined decision for one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContainmentDecision {
    /// What happens to the operation.
    pub outcome: Outcome,
    /// The verdict that decided, or `None` when no profile in force has
    /// the section.
    pub decided_by: Option<SectionVerdict>,
    /// Every contributing profile's verdict, by profile ID: the trace.
    pub verdicts: Vec<SectionVerdict>,
    /// For an allowed `child_process` launch: the profiles the child does
    /// not inherit, because their deciding exception breaks inheritance.
    pub uninherited: Vec<ContainmentProfileRef>,
}

#[derive(Clone, Debug)]
enum Index {
    Path(Box<PathIndex>),
    Net(Box<NetIndex>),
    Device(DeviceIndex),
    None,
}

#[derive(Clone, Copy, Debug)]
struct ExceptionMeta {
    effect: Effect,
    break_inheritance: bool,
    specificity: u32,
}

#[derive(Clone, Debug)]
struct CompiledSection {
    kind: SectionKind,
    mode: ContainmentMode,
    stance: Stance,
    exceptions: Vec<ExceptionMeta>,
    index: Index,
}

impl CompiledSection {
    fn compile(profile_mode: ContainmentMode, section: &super::model::Section) -> Self {
        let mode = match (section.section_mode_override, section.mode) {
            (true, Some(m)) => m,
            (_, m) => profile_mode.max(m.unwrap_or(profile_mode)),
        };
        let mut index = match section.kind.resource_kind() {
            super::model::ResourceKind::FilePath => Index::Path(Box::new(PathIndex::new(false))),
            super::model::ResourceKind::RegistryPath => Index::Path(Box::new(PathIndex::new(true))),
            super::model::ResourceKind::Network => Index::Net(Box::default()),
            super::model::ResourceKind::Device => Index::Device(DeviceIndex::default()),
            super::model::ResourceKind::None => Index::None,
        };
        let all_ops = section
            .kind
            .operations()
            .iter()
            .fold(0u32, |acc, op| acc | op.bit());
        let mut exceptions = Vec::with_capacity(section.exceptions.len());
        for (i, e) in section.exceptions.iter().enumerate() {
            let ops = if e.operations.is_empty() {
                all_ops
            } else {
                e.operations.iter().fold(0u32, |acc, op| acc | op.bit()) & all_ops
            };
            let term = Term { index: i, ops };
            let specificity = match (&mut index, &e.resource) {
                (Index::Path(idx), ResourcePattern::Path(p)) => {
                    match PathPattern::parse(p, section.kind == SectionKind::Registry) {
                        Ok(pattern) => {
                            idx.insert(&pattern, term);
                            pattern.specificity()
                        }
                        Err(_) => 0,
                    }
                }
                (Index::Net(idx), ResourcePattern::Network(n)) => match parse_destination(&n.to) {
                    Ok(dest) => {
                        let spec = match &dest {
                            ParsedDest::Block { prefix, .. } => *prefix,
                            ParsedDest::Domain(labels) => u32::try_from(labels.len())
                                .unwrap_or(u32::MAX)
                                .saturating_mul(8),
                            ParsedDest::Class(_) => 0,
                        };
                        idx.insert(&dest, net_term(i, ops, n));
                        spec.saturating_add(u32::from(!n.ports.is_empty()))
                    }
                    Err(_) => 0,
                },
                (Index::Device(idx), ResourcePattern::Device(d)) => {
                    idx.insert(d, term);
                    u32::try_from(d.chars().filter(|c| !matches!(c, '*' | '?')).count())
                        .unwrap_or(u32::MAX)
                }
                _ => 0,
            };
            exceptions.push(ExceptionMeta {
                effect: e
                    .effect
                    .unwrap_or_else(|| section.stance.exception_effect()),
                break_inheritance: e.break_inheritance,
                specificity,
            });
        }
        Self {
            kind: section.kind,
            mode,
            stance: section.stance,
            exceptions,
            index,
        }
    }

    /// The first exception that matches, or `None`.
    fn first_match(&self, request: &Request<'_>, comps: Option<&[String]>) -> Option<usize> {
        match (&self.index, request.resource) {
            (Index::Path(idx), Resource::Path(raw)) => match comps {
                Some(c) => idx.lookup(c, request.operation, request.vars),
                None => idx.lookup(&idx.split(raw), request.operation, request.vars),
            },
            (Index::Net(idx), Resource::Network { addr, host, port }) => {
                idx.lookup(addr, host, port, request.operation)
            }
            (Index::Device(idx), Resource::Device(d)) => idx.lookup(d, request.operation),
            _ => None,
        }
    }

    fn decide(&self, request: &Request<'_>, comps: Option<&[String]>) -> (Option<usize>, Effect) {
        match self.first_match(request, comps) {
            Some(i) => (Some(i), self.exceptions[i].effect),
            None => (None, self.stance.default_effect()),
        }
    }
}

#[derive(Clone, Debug)]
enum CompiledTarget {
    Attached,
    Apps(Vec<String>),
    Rules(Vec<RuleId>),
    AnyPermitted,
    AnyUnpermitted,
    TreeOf(Box<PathIndex>),
    Origins(Vec<FileOrigin>),
}

/// A compiled profile.
#[derive(Clone, Debug)]
pub struct CompiledProfile {
    id: ContainmentProfileRef,
    version: u64,
    mode: ContainmentMode,
    inherit: Inherit,
    target: CompiledTarget,
    conditions: Option<Arc<CompiledScope>>,
    sections: [Option<CompiledSection>; 8],
    schedule: Option<(CompiledSchedule, Option<TimeZone>)>,
    expires_at: Option<Timestamp>,
    log: bool,
    notify: bool,
}

impl CompiledProfile {
    fn compile(profile: &ContainmentProfile, library: &dyn ScopeLibrary) -> Self {
        let mut sections: [Option<CompiledSection>; 8] = Default::default();
        for section in &profile.sections {
            if section.kind.is_enforced() {
                let slot = section.kind as usize;
                sections[slot] = Some(CompiledSection::compile(profile.mode, section));
            }
        }
        let (target, conditions) = match &profile.scope {
            Attachment::Attached => (CompiledTarget::Attached, None),
            Attachment::Standalone { target, conditions } => {
                let target = match target {
                    Target::AppRef { apps } => CompiledTarget::Apps(apps.clone()),
                    Target::RuleRef { rules } => CompiledTarget::Rules(rules.clone()),
                    Target::AnyPermitted => CompiledTarget::AnyPermitted,
                    Target::AnyUnpermitted => CompiledTarget::AnyUnpermitted,
                    Target::ProcessTreeOf { images } => {
                        let mut idx = PathIndex::new(false);
                        for (i, image) in images.iter().enumerate() {
                            if let Ok(p) = PathPattern::parse(image, false) {
                                idx.insert(
                                    &p,
                                    Term {
                                        index: i,
                                        ops: Operation::Execute.bit(),
                                    },
                                );
                            }
                        }
                        CompiledTarget::TreeOf(Box::new(idx))
                    }
                    Target::FileOrigin { origins } => CompiledTarget::Origins(origins.clone()),
                };
                let env = Env {
                    library,
                    basis: TimeZoneBasis::DeviceLocal,
                };
                let conditions = conditions.as_ref().map(|s| {
                    Arc::new(CompiledScope::compile(
                        s,
                        env,
                        DEFAULT_GROUP_CACHE_MAX_AGE_SECS,
                    ))
                });
                (target, conditions)
            }
        };
        let schedule = profile.schedule.as_ref().map(|s| {
            let zone = match &s.zone {
                ScheduleZone::EndpointLocal => None,
                ScheduleZone::Fixed(name) => TimeZoneDatabase::bundled().get(name).ok(),
            };
            (
                CompiledSchedule::compile(&s.when, TimeZoneBasis::DeviceLocal),
                zone,
            )
        });
        Self {
            id: profile.id,
            version: profile.version,
            mode: profile.mode,
            inherit: profile.inherit,
            target,
            conditions,
            sections,
            schedule,
            expires_at: profile.expires_at,
            log: profile.log,
            notify: profile.notify,
        }
    }

    /// The profile's ID.
    #[must_use]
    pub const fn id(&self) -> ContainmentProfileRef {
        self.id
    }

    /// The profile's version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Which processes started by a contained process are contained too.
    #[must_use]
    pub const fn inherit(&self) -> Inherit {
        self.inherit
    }

    /// Whether decisions produce `containment.decision` events.
    #[must_use]
    pub const fn logs(&self) -> bool {
        self.log
    }

    /// Whether enforced denies notify the user.
    #[must_use]
    pub const fn notifies(&self) -> bool {
        self.notify
    }

    /// Whether the profile has expired at `unix_secs`.
    #[must_use]
    pub fn expired(&self, unix_secs: i64) -> bool {
        self.expires_at.is_some_and(|t| unix_secs >= t.0)
    }

    /// Whether the profile applies at `when`: not `off`, not expired, and
    /// inside its schedule. A schedule whose clock is unknown or
    /// malformed reads as active, so containment fails closed.
    #[must_use]
    pub fn is_active(&self, when: When<'_>) -> bool {
        if self.mode == ContainmentMode::Off || self.expired(when.unix_secs) {
            return false;
        }
        let Some((schedule, fixed)) = &self.schedule else {
            return true;
        };
        let zone = fixed.as_ref().or(when.endpoint_zone);
        match zone {
            Some(tz) => schedule.is_active(when.unix_secs, tz).unwrap_or(true),
            None => true,
        }
    }

    fn section(&self, kind: SectionKind) -> Option<&CompiledSection> {
        self.sections[kind as usize].as_ref()
    }
}

/// Facts about a starting process, for standalone targeting.
#[derive(Clone, Debug, Default)]
pub struct TargetFacts<'a> {
    /// The catalogue applications the image belongs to.
    pub app_ids: &'a [String],
    /// The rule that authorised the process, if one did.
    pub rule: Option<RuleId>,
    /// The profile an `allow_contained` rule or the unknown policy's
    /// `restrict` attached to the process.
    pub attached: Option<ContainmentProfileRef>,
    /// Whether a rule permitted the process.
    pub permitted: bool,
    /// The image path.
    pub image_path: &'a str,
    /// Where the image came from, if known.
    pub origin: Option<FileOrigin>,
}

/// A profile applied directly to a starting process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Applied {
    /// The profile.
    pub profile: ContainmentProfileRef,
    /// How far down the tree it reaches.
    pub inherit: Inherit,
}

/// Compiled profiles, by ID, with the tenant's settings.
#[derive(Clone, Debug, Default)]
pub struct ProfileSet {
    profiles: BTreeMap<ContainmentProfileRef, Arc<CompiledProfile>>,
    settings: ContainmentSettings,
}

/// Why a profile set could not be built or changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileSetError {
    /// A profile failed validation.
    Invalid {
        /// The profile.
        profile: ContainmentProfileRef,
        /// The findings, errors and warnings.
        issues: Vec<ProfileIssue>,
    },
    /// Two profiles share an ID.
    Duplicate(ContainmentProfileRef),
    /// An update carries a version that is not newer than the one held.
    Stale {
        /// The profile.
        profile: ContainmentProfileRef,
        /// The version held.
        held: u64,
        /// The version offered.
        offered: u64,
    },
    /// More than [`limits::MAX_PROFILES`] profiles.
    TooMany,
}

impl core::fmt::Display for ProfileSetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Invalid { profile, issues } => {
                write!(f, "containment profile {profile} is invalid")?;
                for i in issues {
                    write!(f, "; {} at {}: {}", i.code, i.at, i.message)?;
                }
                Ok(())
            }
            Self::Duplicate(id) => write!(f, "containment profile {id} is listed twice"),
            Self::Stale {
                profile,
                held,
                offered,
            } => write!(
                f,
                "containment profile {profile} version {offered} is not newer than {held}"
            ),
            Self::TooMany => write!(f, "more than {} containment profiles", limits::MAX_PROFILES),
        }
    }
}

impl std::error::Error for ProfileSetError {}

impl ProfileSet {
    /// Validates and compiles `profiles`.
    pub fn compile(
        profiles: &[ContainmentProfile],
        settings: ContainmentSettings,
        library: &dyn ScopeLibrary,
    ) -> Result<Self, ProfileSetError> {
        if profiles.len() > limits::MAX_PROFILES {
            return Err(ProfileSetError::TooMany);
        }
        let mut set = Self {
            profiles: BTreeMap::new(),
            settings,
        };
        for p in profiles {
            if set.profiles.contains_key(&p.id) {
                return Err(ProfileSetError::Duplicate(p.id));
            }
            set.insert_checked(p, library)?;
        }
        Ok(set)
    }

    fn insert_checked(
        &mut self,
        profile: &ContainmentProfile,
        library: &dyn ScopeLibrary,
    ) -> Result<(), ProfileSetError> {
        let issues = validate(profile);
        if has_errors(&issues) {
            return Err(ProfileSetError::Invalid {
                profile: profile.id,
                issues,
            });
        }
        self.profiles.insert(
            profile.id,
            Arc::new(CompiledProfile::compile(profile, library)),
        );
        Ok(())
    }

    /// Replaces or adds one profile, as an exception edit pushed as a delta
    /// does, without recompiling the others. A version not newer than the
    /// one held is refused, so a replayed delta cannot roll a profile back.
    pub fn upsert(
        &mut self,
        profile: &ContainmentProfile,
        library: &dyn ScopeLibrary,
    ) -> Result<(), ProfileSetError> {
        if let Some(held) = self.profiles.get(&profile.id) {
            if profile.version <= held.version {
                return Err(ProfileSetError::Stale {
                    profile: profile.id,
                    held: held.version,
                    offered: profile.version,
                });
            }
        } else if self.profiles.len() >= limits::MAX_PROFILES {
            return Err(ProfileSetError::TooMany);
        }
        self.insert_checked(profile, library)
    }

    /// Removes a profile. Returns whether it was present.
    pub fn remove(&mut self, id: ContainmentProfileRef) -> bool {
        self.profiles.remove(&id).is_some()
    }

    /// The tenant's settings.
    #[must_use]
    pub const fn settings(&self) -> &ContainmentSettings {
        &self.settings
    }

    /// One profile.
    #[must_use]
    pub fn get(&self, id: ContainmentProfileRef) -> Option<&CompiledProfile> {
        self.profiles.get(&id).map(AsRef::as_ref)
    }

    /// The number of profiles.
    #[must_use]
    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// The profiles that have expired at `unix_secs`, for the server's
    /// `containment.profile.expired` event.
    #[must_use]
    pub fn expired(&self, unix_secs: i64) -> Vec<ContainmentProfileRef> {
        self.profiles
            .values()
            .filter(|p| p.expired(unix_secs))
            .map(|p| p.id)
            .collect()
    }

    /// The stance for a process whose lineage is unknown, with the default
    /// resolved: `contain` when any profile inherits to `descendants`.
    #[must_use]
    pub fn unknown_lineage_stance(&self) -> UnknownLineageStance {
        self.settings.unknown_lineage_stance.unwrap_or_else(|| {
            if self
                .profiles
                .values()
                .any(|p| p.inherit == Inherit::Descendants && p.mode != ContainmentMode::Off)
            {
                UnknownLineageStance::Contain
            } else {
                UnknownLineageStance::Ignore
            }
        })
    }

    /// The profiles a process of unknown lineage is contained with: every
    /// `descendants` profile not `off`, under the `contain` stance, and
    /// none under `ignore`.
    #[must_use]
    pub fn unknown_lineage_profiles(&self) -> Vec<ContainmentProfileRef> {
        match self.unknown_lineage_stance() {
            UnknownLineageStance::Ignore => Vec::new(),
            UnknownLineageStance::Contain => self
                .profiles
                .values()
                .filter(|p| p.inherit == Inherit::Descendants && p.mode != ContainmentMode::Off)
                .map(|p| p.id)
                .collect(),
        }
    }

    /// The profiles that apply directly to a starting process: the
    /// attached one, and every standalone profile whose target and
    /// conditions match. Unknown facts in conditions read as a match, so
    /// containment fails closed. Sorted by profile ID.
    #[must_use]
    pub fn targets(
        &self,
        facts: &TargetFacts<'_>,
        ctx: &EvaluationContext,
        when: When<'_>,
    ) -> Vec<Applied> {
        let image = super::pattern::file_components(facts.image_path);
        let no_vars = PathVars::default();
        self.profiles
            .values()
            .filter(|p| p.is_active(when))
            .filter(|p| {
                let hit = match &p.target {
                    CompiledTarget::Attached => facts.attached == Some(p.id),
                    CompiledTarget::Apps(apps) => {
                        facts.app_ids.iter().any(|a| apps.iter().any(|b| a == b))
                    }
                    CompiledTarget::Rules(rules) => facts.rule.is_some_and(|r| rules.contains(&r)),
                    CompiledTarget::AnyPermitted => facts.permitted,
                    CompiledTarget::AnyUnpermitted => !facts.permitted,
                    CompiledTarget::TreeOf(idx) => {
                        idx.lookup(&image, Operation::Execute, &no_vars).is_some()
                    }
                    CompiledTarget::Origins(o) => facts.origin.is_some_and(|x| o.contains(&x)),
                };
                hit && p.conditions.as_ref().is_none_or(|c| {
                    let mut notes = ScopeNotes::default();
                    c.eval(ctx, Bias::Restrictive, &mut notes).0 != Tri::NoMatch
                })
            })
            .map(|p| Applied {
                profile: p.id,
                inherit: p.inherit,
            })
            .collect()
    }

    /// Decides one request for a process contained by `profiles`.
    /// Profiles that are unknown, inactive at `when`, or have no section
    /// of the request's kind do not contribute.
    #[must_use]
    pub fn decide(
        &self,
        profiles: &[ContainmentProfileRef],
        request: &Request<'_>,
        when: When<'_>,
    ) -> ContainmentDecision {
        let mut ids: Vec<ContainmentProfileRef> = profiles.to_vec();
        ids.sort_unstable();
        ids.dedup();
        let comps = match request.resource {
            Resource::Path(raw) if request.kind == SectionKind::Registry => {
                Some(super::pattern::split_components(raw, true))
            }
            Resource::Path(raw) => Some(super::pattern::file_components(raw)),
            _ => None,
        };
        let mut verdicts = Vec::new();
        for id in ids {
            let Some(p) = self.profiles.get(&id) else {
                continue;
            };
            if !p.is_active(when) {
                continue;
            }
            let Some(section) = p.section(request.kind) else {
                continue;
            };
            if section.mode == ContainmentMode::Off {
                continue;
            }
            let (exception, effect) = section.decide(request, comps.as_deref());
            let meta = exception.map(|i| section.exceptions[i]);
            verdicts.push(SectionVerdict {
                profile: p.id,
                version: p.version,
                section: section.kind,
                exception,
                effect,
                mode: section.mode,
                specificity: meta.map_or(0, |m| m.specificity),
                break_inheritance: meta.is_some_and(|m| m.break_inheritance),
            });
        }
        combine(self.settings.precedence, request, verdicts)
    }
}

fn deny_wins(verdicts: &[SectionVerdict]) -> Option<SectionVerdict> {
    verdicts
        .iter()
        .find(|v| v.outcome() == Outcome::Deny)
        .or_else(|| verdicts.iter().find(|v| v.outcome() == Outcome::Audit))
        .or_else(|| verdicts.iter().find(|v| v.exception.is_some()))
        .or_else(|| verdicts.first())
        .copied()
}

fn most_specific(verdicts: &[SectionVerdict]) -> Option<SectionVerdict> {
    let matched: Vec<SectionVerdict> = verdicts
        .iter()
        .filter(|v| v.exception.is_some())
        .copied()
        .collect();
    if matched.is_empty() {
        return deny_wins(verdicts);
    }
    // Highest specificity; on a tie an enforced deny, then an audited deny,
    // then the earliest profile.
    let rank = |v: &SectionVerdict| match v.outcome() {
        Outcome::Deny => 2u8,
        Outcome::Audit => 1,
        Outcome::Allow => 0,
    };
    let mut best = matched[0];
    for v in &matched[1..] {
        if (v.specificity, rank(v)) > (best.specificity, rank(&best)) {
            best = *v;
        }
    }
    Some(best)
}

fn combine(
    precedence: CombinePrecedence,
    request: &Request<'_>,
    verdicts: Vec<SectionVerdict>,
) -> ContainmentDecision {
    let decided_by = match precedence {
        CombinePrecedence::DenyWins => deny_wins(&verdicts),
        CombinePrecedence::MostSpecificWins => most_specific(&verdicts),
    };
    let outcome = decided_by.map_or(Outcome::Allow, |v| v.outcome());
    let uninherited = if request.kind == SectionKind::ChildProcess
        && request.operation == Operation::Launch
        && outcome != Outcome::Deny
    {
        verdicts
            .iter()
            .filter(|v| v.break_inheritance && v.effect == Effect::Allow)
            .map(|v| v.profile)
            .collect()
    } else {
        Vec::new()
    };
    ContainmentDecision {
        outcome,
        decided_by,
        verdicts,
        uninherited,
    }
}
