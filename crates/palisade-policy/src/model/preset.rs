//! Presets: match trees for the recommended rule forms (#31, #33).
//!
//! A preset builds an ordinary match tree, so a policy that uses one is
//! validated, evaluated and ranked by precedence like any other.

use palisade_core::RuleId;

use super::{
    Action, Criterion, Effects, EnforcementOverride, Field, Match, OnExpire, Operator,
    PerfExclusion, PerfExclusions, Rule, RuleMetadata, Timestamp,
};

/// The publisher rule `publisher_product` (#31, ISM-1471): a signer's
/// publisher **and** a product name, optionally narrowed by the original
/// file name and a file-version range. This is the recommended form of an
/// allow rule: a publisher alone trusts everything the publisher signs.
///
/// ```
/// use palisade_policy::model::preset::PublisherProduct;
///
/// let tree = PublisherProduct::new("Example Software Ltd", "Example Editor")
///     .original_filename("editor.exe")
///     .min_version("2.0")
///     .into_match();
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub struct PublisherProduct {
    /// `signer.publisher equals`: the leaf subject's common name.
    pub publisher: String,
    /// `meta.product_name equals`.
    pub product_name: String,
    /// `meta.original_filename equals`, if set.
    pub original_filename: Option<String>,
    /// The lowest `meta.file_version`, inclusive, if set.
    pub min_version: Option<String>,
    /// The highest `meta.file_version`, inclusive, if set.
    pub max_version: Option<String>,
}

impl PublisherProduct {
    /// A publisher and a product name.
    pub fn new(publisher: impl Into<String>, product_name: impl Into<String>) -> Self {
        Self {
            publisher: publisher.into(),
            product_name: product_name.into(),
            original_filename: None,
            min_version: None,
            max_version: None,
        }
    }

    /// Also requires this original file name.
    pub fn original_filename(mut self, name: impl Into<String>) -> Self {
        self.original_filename = Some(name.into());
        self
    }

    /// Also requires a file version of at least `version`.
    pub fn min_version(mut self, version: impl Into<String>) -> Self {
        self.min_version = Some(version.into());
        self
    }

    /// Also requires a file version of at most `version`.
    pub fn max_version(mut self, version: impl Into<String>) -> Self {
        self.max_version = Some(version.into());
        self
    }

    /// The match tree: an `all` of the publisher, the product name, then
    /// the original file name and the version test that are set. Values
    /// are trimmed of leading and trailing white space, which a copied name
    /// often carries and a fact never matches. Values are not otherwise
    /// checked here: validating the policy rejects an empty value or a
    /// malformed version, as for any criterion.
    #[must_use]
    pub fn into_match(self) -> Match {
        let test = |field, operator, values: Vec<String>| {
            let values = values.into_iter().map(|v| v.trim().to_owned());
            Match::Criterion(Criterion::new(field, operator, values))
        };
        let mut all = vec![
            test(
                Field::SignerPublisher,
                Operator::Equals,
                vec![self.publisher],
            ),
            test(
                Field::MetaProductName,
                Operator::Equals,
                vec![self.product_name],
            ),
        ];
        if let Some(name) = self.original_filename {
            all.push(test(
                Field::MetaOriginalFilename,
                Operator::Equals,
                vec![name],
            ));
        }
        let version = match (self.min_version, self.max_version) {
            (Some(min), Some(max)) => Some((Operator::VersionBetween, vec![min, max])),
            (Some(min), None) => Some((Operator::VersionGe, vec![min])),
            (None, Some(max)) => Some((Operator::VersionLe, vec![max])),
            (None, None) => None,
        };
        if let Some((operator, values)) = version {
            all.push(test(Field::MetaFileVersion, operator, values));
        }
        Match::All(all)
    }
}

/// Why a preset could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PresetError {
    /// A `metarule` must start with a positive identity criterion (#33).
    NotAnIdentity,
    /// A `metarule` takes at most [`MAX_METARULE_CONTEXT`] context
    /// criteria.
    TooManyContextCriteria(usize),
    /// A `metarule`'s other criteria must be context criteria.
    NotContext(usize),
    /// A `post_allow_attribute` rule only denies or audits (#329).
    InvalidAttributeAction,
}

impl core::fmt::Display for PresetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAnIdentity => {
                f.write_str("a metarule starts with a positive identity criterion")
            }
            Self::TooManyContextCriteria(n) => write!(
                f,
                "{n} context criteria; a metarule takes at most {MAX_METARULE_CONTEXT}"
            ),
            Self::NotContext(i) => write!(f, "criterion {i} is not a context criterion"),
            Self::InvalidAttributeAction => {
                f.write_str("a post-allow attribute rule must deny or audit")
            }
        }
    }
}

impl std::error::Error for PresetError {}

/// The most context criteria a [`metarule`] adds to its identity.
pub const MAX_METARULE_CONTEXT: usize = 4;

/// The preset `metarule` (#33): one positive identity criterion, AND-ed
/// with up to four context criteria, the one-to-five criterion form other
/// products call metadata rules. The tree is an `all` of the identity,
/// then the context criteria in order; with no context it is the
/// identity alone.
///
/// ```
/// use palisade_policy::model::preset::metarule;
/// use palisade_policy::model::{Criterion, Field, Operator};
///
/// let tree = metarule(
///     Criterion::new(Field::SignerPublisher, Operator::Equals, ["Example Ltd"]),
///     vec![Criterion::new(Field::UserIsAdmin, Operator::IsTrue, Vec::<String>::new())],
/// )
/// .unwrap();
/// ```
///
/// # Errors
///
/// [`PresetError`] if the first criterion is not a positive identity, a
/// later one is not context, or there are more than four.
pub fn metarule(identity: Criterion, context: Vec<Criterion>) -> Result<Match, PresetError> {
    if identity.field.is_context() || !identity.operator.is_positive() {
        return Err(PresetError::NotAnIdentity);
    }
    if context.len() > MAX_METARULE_CONTEXT {
        return Err(PresetError::TooManyContextCriteria(context.len()));
    }
    if let Some(i) = context.iter().position(|c| !c.field.is_context()) {
        return Err(PresetError::NotContext(i));
    }
    if context.is_empty() {
        return Ok(Match::Criterion(identity));
    }
    let mut all = vec![Match::Criterion(identity)];
    all.extend(context.into_iter().map(Match::Criterion));
    Ok(Match::All(all))
}

/// The preset `signed_in_directory` (#33): files under a directory, at
/// any depth, that a publisher signed, optionally narrowed to one product.
/// The tree is an `all` of `path.directory starts_with` the directory
/// (which ends at a component boundary, so `C:\Tools` does not cover
/// `C:\ToolsX`), `signer.publisher equals` the publisher, and
/// `meta.product_name equals` the product if set. A path only identifies a
/// file in an allow where users cannot write it (#31), so the signer is
/// what the rule rests on there.
#[must_use]
pub fn signed_in_directory(
    directory: impl Into<String>,
    publisher: impl Into<String>,
    product: Option<String>,
) -> Match {
    let test = |field, value: String| {
        Match::Criterion(Criterion::new(
            field,
            Operator::Equals,
            [value.trim().to_owned()],
        ))
    };
    let mut all = vec![
        Match::Criterion(Criterion::new(
            Field::PathDirectory,
            Operator::StartsWith,
            [directory.into().trim().to_owned()],
        )),
        test(Field::SignerPublisher, publisher.into()),
    ];
    if let Some(product) = product {
        all.push(test(Field::MetaProductName, product));
    }
    Match::All(all)
}

/// The preset `publisher_product_version` (#33): [`PublisherProduct`] with
/// a lowest file version, so a rule allows a product from a release on.
#[must_use]
pub fn publisher_product_version(
    publisher: impl Into<String>,
    product_name: impl Into<String>,
    min_version: impl Into<String>,
) -> Match {
    PublisherProduct::new(publisher, product_name)
        .min_version(min_version)
        .into_match()
}

/// The preset `post_allow_attribute` (#33, #35, #329): a stage-5 attribute
/// rule that runs only after stage 4 has allowed an object, narrowing that
/// allow with `deny` or annotating it with `audit`.
///
/// The tree needs no identity anchor: it can match only context criteria
/// (for example a command-line test and `user.is_admin is_false`), or also
/// narrow an identity. `action` must be [`Action::Deny`] or [`Action::Audit`].
///
/// # Errors
///
/// [`PresetError::InvalidAttributeAction`] if `action` is not `deny` or
/// `audit`.
pub fn post_allow_attribute(
    id: RuleId,
    name: impl Into<String>,
    match_: Match,
    action: Action,
) -> Result<Rule, PresetError> {
    if !matches!(action, Action::Deny(_) | Action::Audit {}) {
        return Err(PresetError::InvalidAttributeAction);
    }
    Ok(Rule {
        id,
        display_id: None,
        name: name.into(),
        description: None,
        enabled: true,
        activates_at: None,
        expires_at: None,
        on_expire: OnExpire::default(),
        object_types: Vec::new(),
        match_,
        catch_all: false,
        attribute: true,
        action,
        effects: Effects::default(),
        order: None,
        priority: None,
        enforcement_override: EnforcementOverride::default(),
        scope: None,
        metadata: RuleMetadata::default(),
    })
}

/// Guidance note for Domain Controller SYSVOL and NETLOGON logon scripts (#68).
///
/// E05 learning captures scripts executing from `SYSVOL` and `NETLOGON` shares
/// so administrators can review and pin them by hash or Authenticode signer
/// rather than blanket-allowing the share path.
pub const DOMAIN_CONTROLLER_SYSVOL_NETLOGON_NOTE: &str = "Domain Controller SYSVOL and NETLOGON \
    logon scripts must be reviewed through learning mode and pinned by SHA-256 hash or trusted \
    signer; never add blanket path allows or enforcement exclusions for SYSVOL or NETLOGON.";

/// Recommended background performance exclusions for a Windows Domain
/// Controller whose Active Directory database (`NTDS`), transaction logs, and
/// `SYSVOL` DFSR staging reside on a dedicated non-`%SystemRoot%` data volume
/// (such as `D:\AD\NTDS` and `D:\AD\SYSVOL\staging`) (#68, #65).
///
/// These exclusions only narrow background inventory scanning and non-executable
/// content hashing (`inventory_exclusions` and `hash_skip_paths`). They never
/// bypass execution decisions, and executable files are still hashed on
/// execution. Paths under `C:\Windows` (such as the default `C:\Windows\NTDS`)
/// are protected OS locations and are intentionally refused by validation; move
/// high-churn directory databases onto a dedicated data folder before excluding
/// them.
#[must_use]
pub fn domain_controller_exclusions(
    ntds_dir: impl Into<String>,
    sysvol_staging_dir: Option<impl Into<String>>,
    owner: impl Into<String>,
    created_at: Timestamp,
    expires_at: Timestamp,
) -> PerfExclusions {
    let owner = owner.into();
    let ntds = ntds_dir.into();
    let mut hash_skip_paths = vec![PerfExclusion {
        pattern: ntds.clone(),
        owner: owner.clone(),
        reason: "Active Directory NTDS database and transaction logs (non-executable churn)"
            .to_owned(),
        created_at: Some(created_at),
        expires_at,
    }];
    let mut inventory_exclusions = vec![PerfExclusion {
        pattern: ntds,
        owner: owner.clone(),
        reason: "Active Directory NTDS database directory (no executable binaries expected)"
            .to_owned(),
        created_at: Some(created_at),
        expires_at,
    }];
    if let Some(staging) = sysvol_staging_dir {
        let staging = staging.into();
        hash_skip_paths.push(PerfExclusion {
            pattern: staging.clone(),
            owner: owner.clone(),
            reason: "DFSR SYSVOL replication staging area (compressed staging churn)".to_owned(),
            created_at: Some(created_at),
            expires_at,
        });
        inventory_exclusions.push(PerfExclusion {
            pattern: staging,
            owner,
            reason: "DFSR SYSVOL replication staging area (excluded from background walk)"
                .to_owned(),
            created_at: Some(created_at),
            expires_at,
        });
    }
    PerfExclusions {
        inventory_exclusions,
        hash_skip_paths,
        monitoring_exclusions: Vec::new(),
    }
}
