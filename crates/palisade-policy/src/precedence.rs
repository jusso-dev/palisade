//! Precedence models: choosing one rule from matching stage-4 candidates (#35, ADR 0004).
//!
//! Supports `deny_wins`, `allow_wins`, `specificity`, `first_match`, and `priority`.
//! Every tiebreak ends with the unique rule ID so resolution is deterministic.

use core::cmp::Reverse;

use crate::decision::RuleRef;
use crate::facts::PathVariable;
use crate::model::{
    Action, ActionKind, AllowTiebreak, Criterion, ElevationCondition, Field, Match, Operator,
    PrecedenceModel, PrecedenceOptions, PriorityDirection, RuleId, RuleSetId, TbsPosition,
    TierTiebreak,
};

/// Rule identity specificity tier, declared from most specific (1) to least (7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// 1: a file hash (`hash.*`), including compatibility hashes (#329).
    Hash,
    /// 2: a signer with a file name and a version, tested together.
    SignerFileVersion,
    /// 3: a signer with a product name, tested together.
    SignerProduct,
    /// 4: a signer alone (publisher, leaf thumbprint, or leaf TBS/SPKI hash).
    Signer,
    /// 5: one file by its full path (`path.full` with `equals`).
    PathFile,
    /// 6: a directory (`path.directory`, or `path.full` with prefix/wildcard/regex).
    PathDirectory,
    /// 7: metadata, file name, extension, CA-wide criteria, or no identity.
    Metadata,
}

impl Tier {
    /// The tier's number, 1 to 7.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Hash => 1,
            Self::SignerFileVersion => 2,
            Self::SignerProduct => 3,
            Self::Signer => 4,
            Self::PathFile => 5,
            Self::PathDirectory => 6,
            Self::Metadata => 7,
        }
    }
}

/// Rule specificity: tier and, in tier 6, fixed directory depth (most specific sorts smallest).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Spec {
    /// The tier.
    pub tier: Tier,
    /// Fixed directory components below the root in tier 6 (zero otherwise).
    pub depth: u16,
}

impl Ord for Spec {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.tier, Reverse(self.depth)).cmp(&(other.tier, Reverse(other.depth)))
    }
}

impl PartialOrd for Spec {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Spec {
    /// The least specific value.
    pub const LEAST: Self = Self {
        tier: Tier::Metadata,
        depth: 0,
    };

    const fn tier(tier: Tier) -> Self {
        Self { tier, depth: 0 }
    }

    /// Specificity of a match tree from the strongest identity every match must satisfy.
    #[must_use]
    pub fn of(tree: &Match) -> Self {
        if tree.depth() > crate::model::limits::MAX_TREE_DEPTH {
            return Self::LEAST;
        }
        spec_of(tree).unwrap_or(Self::LEAST)
    }
}

#[derive(Clone, Copy, Default)]
struct Features {
    signer: bool,
    file: bool,
    version: bool,
    product: bool,
}

impl Features {
    fn union(self, o: Self) -> Self {
        Self {
            signer: self.signer || o.signer,
            file: self.file || o.file,
            version: self.version || o.version,
            product: self.product || o.product,
        }
    }

    fn spec(self) -> Option<Spec> {
        if self.signer && self.file && self.version {
            Some(Spec::tier(Tier::SignerFileVersion))
        } else if self.signer && self.product {
            Some(Spec::tier(Tier::SignerProduct))
        } else {
            None
        }
    }
}

fn spec_of(node: &Match) -> Option<Spec> {
    match node {
        Match::Criterion(c) => criterion_spec(c),
        Match::Not(_) | Match::Ref(_) => None,
        Match::Any(children) => {
            let mut least: Option<Spec> = None;
            for child in children {
                let s = spec_of(child)?;
                least = Some(least.map_or(s, |l| l.max(s)));
            }
            least
        }
        Match::All(children) => children
            .iter()
            .filter_map(spec_of)
            .chain(features(node).spec())
            .min(),
    }
}

fn features(node: &Match) -> Features {
    match node {
        Match::Criterion(c) if c.operator.is_positive() => Features {
            signer: is_signer_identity(c),
            file: matches!(
                c.field,
                Field::PathFileName | Field::MetaOriginalFilename | Field::MetaInternalName
            ),
            version: matches!(c.field, Field::MetaFileVersion | Field::MetaProductVersion),
            product: c.field == Field::MetaProductName,
        },
        Match::All(children) => children
            .iter()
            .map(features)
            .fold(Features::default(), Features::union),
        Match::Criterion(_) | Match::Any(_) | Match::Not(_) | Match::Ref(_) => Features::default(),
    }
}

fn is_signer_identity(c: &Criterion) -> bool {
    match c.field {
        Field::SignerPublisher | Field::SignerLeafThumbprint | Field::SignerLeafThumbprintSha1 => {
            true
        }
        Field::SignerTbsHash | Field::SignerSpkiSha256 => {
            c.signer.as_deref().and_then(|o| o.position) == Some(TbsPosition::Leaf)
        }
        _ => false,
    }
}

fn criterion_spec(c: &Criterion) -> Option<Spec> {
    if !c.operator.is_positive() || c.field.is_context() {
        return None;
    }
    let tier = match c.field {
        Field::HashSha256
        | Field::HashSha384
        | Field::HashSha512
        | Field::HashAuthenticodeSha256
        | Field::HashAuthenticodeSha1
        | Field::HashPageSha256
        | Field::HashPageSha1
        | Field::HashMsiFuzzySha256
        | Field::HashScriptNormalisedSha256
        | Field::HashSha1
        | Field::HashMd5 => Tier::Hash,
        _ if is_signer_identity(c) => Tier::Signer,
        Field::PathFull | Field::PathRequested if c.operator == Operator::Equals => Tier::PathFile,
        Field::PathFull | Field::PathRequested | Field::PathDirectory
            if matches!(
                c.operator,
                Operator::Equals | Operator::StartsWith | Operator::Wildcard | Operator::Regex
            ) =>
        {
            let depth = c
                .values
                .iter()
                .map(|v| path_depth(v, c.operator))
                .min()
                .unwrap_or(0);
            return Some(Spec {
                tier: Tier::PathDirectory,
                depth,
            });
        }
        _ => Tier::Metadata,
    };
    Some(Spec::tier(tier))
}

/// Fixed directory components below the root in a path value, matching [`crate::ops`] semantics.
pub(crate) fn path_depth(value: &str, operator: Operator) -> u16 {
    let wildcard = match operator {
        Operator::Regex => return 0,
        Operator::Wildcard => true,
        _ => false,
    };
    let (base, path) = match variable_prefix(value) {
        Some((v, rest)) => (
            variable_depth(v),
            palisade_core::path::normalize(&format!("C:\\{rest}")),
        ),
        None => {
            let b = value.as_bytes();
            if wildcard && b.len() >= 2 && matches!(b[0], b'?' | b'*') && b[1] == b':' {
                return 0;
            }
            (0, palisade_core::path::normalize(value))
        }
    };
    if !path.is_resolved() || (wildcard && path.root().contains(['*', '?', '['])) {
        return 0;
    }
    let below_root = path
        .without_stream()
        .get(path.root().len()..)
        .unwrap_or_default();
    let fixed = below_root
        .split('\\')
        .filter(|c| !c.is_empty())
        .take_while(|c| !wildcard || !c.contains(['*', '?', '[']))
        .count();
    base.saturating_add(u16::try_from(fixed).unwrap_or(u16::MAX))
}

fn variable_prefix(value: &str) -> Option<(PathVariable, &str)> {
    let (name, rest) = value.strip_prefix('%')?.split_once('%')?;
    Some((PathVariable::from_name(name)?, rest))
}

const fn variable_depth(variable: PathVariable) -> u16 {
    match variable {
        PathVariable::OsDrive | PathVariable::Removable | PathVariable::Hot => 0,
        PathVariable::Windir | PathVariable::ProgramFiles | PathVariable::ProgramData => 1,
        PathVariable::System32 | PathVariable::UserProfile | PathVariable::Public => 2,
        PathVariable::AppData | PathVariable::LocalAppData => 4,
        PathVariable::Temp => 5,
    }
}

/// The action of a stage-4 candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// `deny`.
    Deny,
    /// `allow_contained`.
    AllowContained,
    /// `allow`.
    Allow,
    /// `allow_elevated`, with its condition.
    AllowElevated(ElevationCondition),
}

impl Verdict {
    /// The verdict of a stage-4 action, or `None` for non-precedence actions.
    #[must_use]
    pub const fn of(action: &Action) -> Option<Self> {
        Some(match action {
            Action::Deny(_) => Self::Deny,
            Action::AllowContained(_) => Self::AllowContained,
            Action::Allow {} => Self::Allow,
            Action::AllowElevated(e) => Self::AllowElevated(e.condition),
            Action::Audit {} | Action::TrustSource(_) | Action::Ignore {} | Action::Defer {} => {
                return None;
            }
        })
    }

    /// The action kind.
    #[must_use]
    pub const fn kind(self) -> ActionKind {
        match self {
            Self::Deny => ActionKind::Deny,
            Self::AllowContained => ActionKind::AllowContained,
            Self::Allow => ActionKind::Allow,
            Self::AllowElevated(_) => ActionKind::AllowElevated,
        }
    }

    /// Whether the object runs.
    #[must_use]
    pub const fn allows(self) -> bool {
        !matches!(self, Self::Deny)
    }

    const fn allow_rank(self, tiebreak: AllowTiebreak) -> u8 {
        let restrictive = match self {
            Self::Deny | Self::AllowContained => 0,
            Self::Allow => 1,
            Self::AllowElevated(ElevationCondition::Always) => 2,
            Self::AllowElevated(ElevationCondition::IfRequired) => 3,
        };
        match (tiebreak, self) {
            (AllowTiebreak::MostRestrictive, _) | (_, Self::Deny) => restrictive,
            (AllowTiebreak::MostPermissive, _) => 3 - restrictive,
        }
    }

    const fn priority_rank(self) -> u8 {
        match self {
            Self::Deny => 0,
            Self::AllowContained => 1,
            Self::Allow => 2,
            Self::AllowElevated(ElevationCondition::Always) => 3,
            Self::AllowElevated(ElevationCondition::IfRequired) => 4,
        }
    }
}

/// One matching rule the model may choose, with the metadata it reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// The rule.
    pub rule: RuleRef,
    /// What it decides.
    pub verdict: Verdict,
    /// How specifically it identifies the object.
    pub spec: Spec,
    /// Its `order`, for `first_match`.
    pub order: Option<u32>,
    /// Its `priority`, for `priority`.
    pub priority: Option<i32>,
    /// Whether its rule set is curated (read-only), for `curated_first`.
    pub curated: bool,
    /// Hierarchy band of its rule set, for `first_match` (0 outside a hierarchy, #37).
    pub band: u8,
}

impl Candidate {
    const fn id(&self) -> RuleId {
        self.rule.rule_id
    }
    const fn set(&self) -> RuleSetId {
        self.rule.rule_set_id
    }
}

/// The candidates of one evaluation, in any order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MatchSet {
    /// The candidates.
    pub candidates: Vec<Candidate>,
}

/// What a model chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// Index of the deciding candidate in the match set, or `None` if empty.
    pub winner: Option<usize>,
}

/// Order-independent precedence model over matching stage-4 candidates.
pub trait Precedence {
    /// Chooses the deciding candidate.
    fn resolve(&self, matches: &MatchSet) -> Resolution {
        Resolution {
            winner: self.pick(&matches.candidates),
        }
    }

    /// Index of the deciding candidate in `candidates`, or `None` if empty (#42).
    fn pick(&self, candidates: &[Candidate]) -> Option<usize>;
}

fn best<K: Ord>(
    matches: &[Candidate],
    keep: impl Fn(&Candidate) -> bool,
    key: impl Fn(&Candidate) -> K,
) -> Option<usize> {
    matches
        .iter()
        .enumerate()
        .filter(|(_, c)| keep(c))
        .min_by_key(|(_, c)| key(c))
        .map(|(i, _)| i)
}

/// `deny_wins`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DenyWins {
    /// Which allow decides among allows.
    pub allow_tiebreak: AllowTiebreak,
}

impl Precedence for DenyWins {
    fn pick(&self, matches: &[Candidate]) -> Option<usize> {
        let tb = self.allow_tiebreak;
        best(matches, |c| !c.verdict.allows(), |c| (c.spec, c.id())).or_else(|| {
            best(
                matches,
                |c| c.verdict.allows(),
                |c| (c.verdict.allow_rank(tb), c.spec, c.id()),
            )
        })
    }
}

/// `allow_wins`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllowWins {
    /// Which allow decides among allows.
    pub allow_tiebreak: AllowTiebreak,
    /// Narrow each rule set's candidates to its most specific ones first.
    pub granularity_tiebreak: bool,
}

impl Precedence for AllowWins {
    fn pick(&self, matches: &[Candidate]) -> Option<usize> {
        let tb = self.allow_tiebreak;
        let survives = |c: &Candidate| {
            !self.granularity_tiebreak
                || !matches
                    .iter()
                    .any(|o| o.set() == c.set() && o.spec < c.spec)
        };
        best(
            matches,
            |c| c.verdict.allows() && survives(c),
            |c| (c.verdict.allow_rank(tb), c.spec, c.id()),
        )
        .or_else(|| {
            best(
                matches,
                |c| !c.verdict.allows() && survives(c),
                |c| (c.spec, c.id()),
            )
        })
    }
}

/// `specificity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Specificity {
    /// Which allow decides among equally specific allows.
    pub allow_tiebreak: AllowTiebreak,
    /// Which action wins between equally specific candidates.
    pub same_tier_tiebreak: TierTiebreak,
}

impl Precedence for Specificity {
    fn pick(&self, matches: &[Candidate]) -> Option<usize> {
        best(
            matches,
            |_| true,
            |c| {
                let side = match (self.same_tier_tiebreak, c.verdict.allows()) {
                    (TierTiebreak::Deny, false) | (TierTiebreak::Allow, true) => 0u8,
                    _ => 1,
                };
                (
                    c.spec,
                    side,
                    c.verdict.allow_rank(self.allow_tiebreak),
                    c.id(),
                )
            },
        )
    }
}

/// `first_match`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstMatch {
    /// Curated rules come before custom ones.
    pub curated_first: bool,
}

impl Precedence for FirstMatch {
    fn pick(&self, matches: &[Candidate]) -> Option<usize> {
        best(
            matches,
            |_| true,
            |c| {
                (
                    c.band,
                    self.curated_first && !c.curated,
                    c.order.is_none(),
                    c.order,
                    Reverse(c.id()),
                )
            },
        )
    }
}

/// `priority`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    /// Which number wins.
    pub direction: PriorityDirection,
}

impl Precedence for Priority {
    fn pick(&self, matches: &[Candidate]) -> Option<usize> {
        best(
            matches,
            |_| true,
            |c| {
                let key = c.priority.map(|p| match self.direction {
                    PriorityDirection::LowerWins => i64::from(p),
                    PriorityDirection::HigherWins => -i64::from(p),
                });
                (key.is_none(), key, c.verdict.priority_rank(), c.id())
            },
        )
    }
}

/// The model a policy selects, with its options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolver {
    /// `deny_wins`.
    DenyWins(DenyWins),
    /// `allow_wins`.
    AllowWins(AllowWins),
    /// `specificity`.
    Specificity(Specificity),
    /// `first_match`.
    FirstMatch(FirstMatch),
    /// `priority`.
    Priority(Priority),
}

impl Resolver {
    /// The resolver for a model and its options (unused options are ignored).
    #[must_use]
    pub const fn new(model: PrecedenceModel, o: &PrecedenceOptions) -> Self {
        match model {
            PrecedenceModel::DenyWins => Self::DenyWins(DenyWins {
                allow_tiebreak: o.allow_tiebreak,
            }),
            PrecedenceModel::AllowWins => Self::AllowWins(AllowWins {
                allow_tiebreak: o.allow_tiebreak,
                granularity_tiebreak: o.granularity_tiebreak,
            }),
            PrecedenceModel::Specificity => Self::Specificity(Specificity {
                allow_tiebreak: o.allow_tiebreak,
                same_tier_tiebreak: o.same_tier_tiebreak,
            }),
            PrecedenceModel::FirstMatch => Self::FirstMatch(FirstMatch {
                curated_first: o.curated_first,
            }),
            PrecedenceModel::Priority => Self::Priority(Priority {
                direction: o.priority_direction,
            }),
        }
    }
}

impl Precedence for Resolver {
    fn pick(&self, matches: &[Candidate]) -> Option<usize> {
        match self {
            Self::DenyWins(m) => m.pick(matches),
            Self::AllowWins(m) => m.pick(matches),
            Self::Specificity(m) => m.pick(matches),
            Self::FirstMatch(m) => m.pick(matches),
            Self::Priority(m) => m.pick(matches),
        }
    }
}

/// Most specific candidate, breaking ties by lowest rule ID (used for stages 1 and 2).
pub(crate) fn most_specific(matches: &[Candidate]) -> Option<usize> {
    best(matches, |_| true, |c| (c.spec, c.id()))
}

#[cfg(test)]
mod tests;
