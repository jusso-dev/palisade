//! Compiling a canonical bundle from a validated policy (#43).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use super::format::{
    Body, BundleLimits, Header, InlineLibrary, PolicyBundle, SetContent, SourceRevisions,
};
use super::serial;
use crate::analysis::{self, Facts, Finding, Gate, Override};
use crate::hierarchy::EffectivePolicy;
use crate::library::{Catalogue, LibraryId, LibraryRef, Pin, Visibility};
use crate::model::{Mode, PolicyDocument, Timestamp};
use crate::scope::{Schedule, ScopeLibrary, SetRef};
use crate::validate::{Severity, ValidatedPolicy};

/// What a bundle is compiled from.
#[derive(Clone, Debug)]
pub struct Source<'a> {
    /// The policy.
    pub policy: &'a ValidatedPolicy,
    /// The catalogue that the policy's scope set references resolve in.
    pub catalogue: &'a Catalogue,
    /// Whose libraries the policy may use.
    pub from: Visibility,
    /// The source policies and library versions, for the evidence record (ISM-1582).
    pub sources: SourceRevisions,
    /// External facts for the policy assistant (#40) static analysis.
    pub facts: Facts,
    /// Optional tenant administrator override for analysis `error` findings.
    pub admin: Option<Override>,
}

impl<'a> Source<'a> {
    /// Builds a source from a device's effective policy (`None` if unmanaged).
    #[must_use]
    pub fn effective(
        effective: &'a EffectivePolicy,
        catalogue: &'a Catalogue,
        from: Visibility,
    ) -> Option<Self> {
        let policy = effective.policy()?;
        let p = &policy.document().policy;
        Some(Self {
            policy,
            catalogue,
            from,
            sources: SourceRevisions {
                policies: vec![(p.id, p.revision)],
                libraries: effective.libraries().iter().copied().collect(),
            },
            facts: Facts::default(),
            admin: None,
        })
    }
}

/// Why a bundle could not be compiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompileError {
    /// Policy error, schema mismatch, or agent decode/validation failure.
    Invalid(String),
    /// A scope or hash-set criterion references an unresolvable or incompatible library set.
    UnresolvedSet {
        /// The library.
        id: LibraryId,
        /// The pin.
        pin: Pin,
    },
    /// Policy assistant (#40) reported `error` findings without an administrator override.
    Blocked(Vec<Finding>),
    /// The bundle does not encode.
    Encode(serial::Error),
    /// The bundle is larger than the limit.
    TooLarge {
        /// Its size, in bytes.
        size: usize,
        /// The limit.
        limit: usize,
    },
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "the policy is not valid: {why}"),
            Self::UnresolvedSet { id, pin } => write!(
                f,
                "library set {id} at {pin} is not in the catalogue as a set a scope can read"
            ),
            Self::Blocked(findings) => {
                write!(
                    f,
                    "the policy assistant found {} error finding(s); fix them or have a tenant administrator override them with a reason",
                    findings.len()
                )?;
                if let Some(first) = findings.first() {
                    write!(f, ": {}: {}", first.code.as_str(), first.message)?;
                }
                Ok(())
            }
            Self::Encode(e) => write!(f, "the bundle does not encode: {e}"),
            Self::TooLarge { size, limit } => write!(
                f,
                "the bundle is {size} bytes, over the limit of {limit}: split it into a group bundle and a device bundle, or replace hash rules with signer rules"
            ),
        }
    }
}

impl std::error::Error for CompileError {}

/// Compiles `source` into a canonical bundle with `header`, running analysis, inlining sets, and verifying agent round-trip.
pub fn compile(
    source: &Source<'_>,
    header: Header,
    limits: &BundleLimits,
) -> Result<Compiled, CompileError> {
    check_policy(source.policy)?;
    let gate = analyse(
        source.policy,
        &source.facts,
        source.admin.as_ref(),
        &header,
        false,
    )?;
    let mut doc = source.policy.document().clone();
    check_document(&doc, &header)?;

    let mut libraries = Vec::new();
    let mut inlined: BTreeSet<(LibraryId, u32)> = BTreeSet::new();
    let mut failed = None;
    crate::scope::for_each_document_set_ref(&mut doc, |r| {
        let resolved = source
            .catalogue
            .resolve(r, source.from)
            .ok()
            .and_then(|lib| {
                if inlined.contains(&(lib.id, lib.version)) {
                    return Some((lib, None));
                }
                Some((lib, Some(SetContent::of(&lib.content)?)))
            });
        match resolved {
            Some((lib, content)) => {
                r.pin = Pin::Version(lib.version);
                if let Some(content) = content {
                    inlined.insert((lib.id, lib.version));
                    libraries.push(InlineLibrary {
                        id: lib.id,
                        resolved_version: lib.version,
                        content,
                    });
                }
            }
            None => {
                failed.get_or_insert(CompileError::UnresolvedSet {
                    id: r.id,
                    pin: r.pin,
                });
            }
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }

    let unresolved = |r: &LibraryRef| CompileError::UnresolvedSet {
        id: r.id,
        pin: r.pin,
    };
    for r in criterion_sets(&doc) {
        let Pin::Version(v) = r.pin else {
            return Err(unresolved(&r));
        };
        if inlined.contains(&(r.id, v)) {
            let is_hash = libraries
                .iter()
                .find(|l| l.id == r.id && l.resolved_version == v)
                .is_some_and(|l| matches!(l.content, SetContent::HashSet { .. }));
            if !is_hash {
                return Err(unresolved(&r));
            }
            continue;
        }
        let Some((lib, content)) = source
            .catalogue
            .resolve(&r, source.from)
            .ok()
            .filter(|l| l.version == v)
            .and_then(|l| Some((l, SetContent::of(&l.content)?)))
            .filter(|(_, c)| matches!(c, SetContent::HashSet { .. }))
        else {
            return Err(unresolved(&r));
        };
        inlined.insert((lib.id, lib.version));
        libraries.push(InlineLibrary {
            id: lib.id,
            resolved_version: lib.version,
            content,
        });
    }

    let mut sources = source.sources.clone();
    sources
        .libraries
        .extend(libraries.iter().map(|l| (l.id, l.resolved_version)));
    finish(
        header,
        Body::new(doc, libraries, sources).map_err(CompileError::Encode)?,
        limits,
        gate,
    )
}

/// Compiles a mode-only Enforce draft against the verified base group bundle.
pub fn compile_enforce_draft(
    base: &PolicyBundle,
    draft: &ValidatedPolicy,
    generated_at: i64,
    limits: &BundleLimits,
) -> Result<Compiled, CompileError> {
    let (old, proposed) = (&base.body.document().policy, &draft.document().policy);
    if proposed.mode != Mode::Enforce || old.revision.checked_add(1) != Some(proposed.revision) {
        return Err(CompileError::Invalid(
            "expected an Enforce draft at the next revision".into(),
        ));
    }
    check_policy(draft)?;
    check_document(draft.document(), &base.header)?;
    let mut prior = draft.document().clone();
    prior.policy.mode = old.mode;
    prior.policy.revision = old.revision;
    let libraries = base.body.libraries();
    let mut sources = base.body.source_revisions().clone();
    let prior =
        Body::new(prior, libraries.to_vec(), sources.clone()).map_err(CompileError::Encode)?;
    if prior != base.body || sources.policies != [(old.id, old.revision)] {
        return Err(CompileError::Invalid(
            "draft must match the observed single-policy group bundle except for mode and revision"
                .into(),
        ));
    }
    sources.policies = vec![(proposed.id, proposed.revision)];
    let header = next_header(base.header, generated_at)?;
    let gate = analyse(draft, &Facts::default(), None, &header, false)?;
    let body = Body::new(draft.document().clone(), libraries.to_vec(), sources)
        .map_err(CompileError::Encode)?;
    finish(header, body, limits, gate)
}

/// Closes an active signed Learning time box, restoring its base mode while preserving metadata digest and pinned libraries.
pub fn compile_learning_end(
    base: &PolicyBundle,
    generated_at: i64,
    limits: &BundleLimits,
) -> Result<Compiled, CompileError> {
    use crate::mode::time_box::{BoxState, base_mode};

    let mut doc = base
        .validate()
        .map_err(|_| CompileError::Invalid("invalid signed base policy".into()))?
        .into_document();
    if base_mode(&doc.policy, Some(generated_at.div_euclid(1_000_000)))
        != (Mode::Learning, BoxState::Active)
        || !matches!(doc.policy.mode, Mode::Audit | Mode::Enforce)
    {
        return Err(CompileError::Invalid(
            "expected an active Learning time box over Audit or Enforce".into(),
        ));
    }
    let mut sources = base.body.source_revisions().clone();
    if sources.policies != [(doc.policy.id, doc.policy.revision)] {
        return Err(CompileError::Invalid(
            "expected a single source at the signed policy revision".into(),
        ));
    }
    doc.policy.mode_options.time_box = None;
    doc.policy.revision = doc
        .policy
        .revision
        .checked_add(1)
        .ok_or_else(|| CompileError::Invalid("policy revision exhausted".into()))?;
    sources.policies[0].1 = doc.policy.revision;
    let draft = doc
        .validate_bundle()
        .map_err(|errors| CompileError::Invalid(format!("invalid restored policy: {errors:?}")))?;
    let header = next_header(base.header, generated_at)?;
    check_policy(&draft)?;
    check_document(draft.document(), &header)?;
    let gate = analyse(&draft, &Facts::default(), None, &header, true)?;
    let body = Body::with_digest(
        draft.into_document(),
        base.body.libraries().to_vec(),
        sources,
        *base.body.metadata_digest(),
    )
    .map_err(CompileError::Encode)?;
    finish(header, body, limits, gate)
}

fn next_header(mut header: Header, generated_at: i64) -> Result<Header, CompileError> {
    header.generated_at = generated_at;
    header.policy_version = header
        .policy_version
        .checked_add(1)
        .ok_or_else(|| CompileError::Invalid("policy version exhausted".into()))?;
    Ok(header)
}

fn check_document(doc: &PolicyDocument, header: &Header) -> Result<(), CompileError> {
    if doc
        .rule_sets
        .iter()
        .any(crate::unknown::baseline::is_system_baseline)
    {
        return Err(CompileError::Invalid(
            "the policy holds the managed `system_baseline`; the agent adds it from its own facts after it loads the bundle (`ValidatedPolicy::with_system_baseline`), so compile the policy without it".to_owned(),
        ));
    }
    if doc.schema_version != header.schema_version {
        return Err(CompileError::Invalid(format!(
            "the header says schema {} and the policy {}",
            header.schema_version, doc.schema_version
        )));
    }
    Ok(())
}

fn check_policy(policy: &ValidatedPolicy) -> Result<(), CompileError> {
    if let Some(e) = policy
        .warnings()
        .iter()
        .find(|w| w.severity == Severity::Error)
    {
        return Err(CompileError::Invalid(e.to_string()));
    }
    Ok(())
}

fn finish(
    header: Header,
    body: Body,
    limits: &BundleLimits,
    gate: Gate,
) -> Result<Compiled, CompileError> {
    let bundle = PolicyBundle::new(header, body);
    let bytes = bundle.to_bytes().map_err(CompileError::Encode)?;
    if bytes.len() > limits.max_bytes {
        return Err(CompileError::TooLarge {
            size: bytes.len(),
            limit: limits.max_bytes,
        });
    }
    let read = PolicyBundle::decode(&bytes, limits)
        .map_err(|e| CompileError::Invalid(format!("an agent could not read the bundle: {e}")))?;
    if let Err(errors) = read.validate() {
        let first = errors.first().map_or_else(String::new, ToString::to_string);
        return Err(CompileError::Invalid(format!(
            "the bundle an agent reads is not valid ({} findings): {first}",
            errors.len()
        )));
    }
    Ok(Compiled {
        bundle,
        bytes,
        gate,
    })
}

fn criterion_sets(doc: &PolicyDocument) -> BTreeSet<LibraryRef> {
    let mut out = BTreeSet::new();
    for rule in doc.rule_sets.iter().flat_map(|s| &s.rules) {
        let mut stack = vec![&rule.match_];
        while let Some(node) = stack.pop() {
            if let crate::model::Match::Criterion(c) = node
                && let Some(r) = c.set
            {
                out.insert(r);
            }
            stack.extend(node.children());
        }
    }
    out
}

/// A compiled bundle.
#[derive(Clone, Debug)]
pub struct Compiled {
    /// The bundle.
    pub bundle: PolicyBundle,
    /// Its canonical bytes.
    pub bytes: Vec<u8>,
    /// Policy assistant gate outcome ([`Gate::Pass`] or [`Gate::Overridden`]; never [`Gate::Blocked`]).
    pub gate: Gate,
}

fn analyse(
    policy: &ValidatedPolicy,
    facts: &Facts,
    admin: Option<&Override>,
    header: &Header,
    stripped_metadata: bool,
) -> Result<Gate, CompileError> {
    let now = Timestamp::checked(header.generated_at.div_euclid(1_000_000)).ok_or_else(|| {
        CompileError::Invalid(format!(
            "the header's generated_at ({}) is not a time the policy assistant can check against",
            header.generated_at
        ))
    })?;
    let mut findings = analysis::analyse(policy.document(), facts, now);
    if stripped_metadata {
        findings.retain(|f| {
            !matches!(
                f.code,
                analysis::FindingCode::MissingJustification
                    | analysis::FindingCode::ExceptionWithoutExpiry
            )
        });
    }
    match analysis::publish_gate(&findings, admin) {
        Gate::Blocked(errors) => Err(CompileError::Blocked(errors)),
        gate => Ok(gate),
    }
}

/// The library sets inlined in a bundle, exposed as a [`ScopeLibrary`].
#[derive(Clone, Debug, Default)]
pub struct BundleSets {
    sets: BTreeMap<LibraryId, Vec<(u32, SetContent)>>,
}

impl BundleSets {
    /// Builds a scope library view over `bundle`'s inlined sets.
    #[must_use]
    pub fn new(bundle: &PolicyBundle) -> Self {
        let mut sets: BTreeMap<LibraryId, Vec<(u32, SetContent)>> = BTreeMap::new();
        for l in bundle.body.libraries() {
            sets.entry(l.id)
                .or_default()
                .push((l.resolved_version, l.content.clone()));
        }
        Self { sets }
    }

    fn get(&self, r: &SetRef) -> Option<&SetContent> {
        let versions = self.sets.get(&r.id)?;
        match (r.pin, versions.as_slice()) {
            (Pin::Version(v), _) => versions.iter().find(|(n, _)| *n == v).map(|(_, c)| c),
            (Pin::Latest, [(_, c)]) => Some(c),
            (Pin::Latest, _) => None,
        }
    }
}

impl ScopeLibrary for BundleSets {
    fn principal_set(&self, set: &SetRef) -> Option<Vec<String>> {
        match self.get(set)? {
            SetContent::PrincipalSet(p) => Some(p.clone()),
            _ => None,
        }
    }
    fn network_set(&self, set: &SetRef) -> Option<Vec<String>> {
        match self.get(set)? {
            SetContent::NetworkSet(e) => Some(e.clone()),
            _ => None,
        }
    }
    fn schedule_set(&self, set: &SetRef) -> Option<Schedule> {
        match self.get(set)? {
            SetContent::ScheduleSet(e) if e.len() == 1 => serde_json::from_str(&e[0]).ok(),
            _ => None,
        }
    }
    fn hash_set(
        &self,
        set: &SetRef,
        field: crate::model::Field,
    ) -> Option<crate::hashset::Digests> {
        if set.pin == Pin::Latest {
            return None;
        }
        match self.get(set)? {
            SetContent::HashSet { field: f, digests } if *f == field => Some(digests.clone()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
