//! The curated known-application catalogue (#78): its data model and
//! import format, its risk model, matching entries to grouped applications
//! (#72), and the tenant's acceptance of catalogue versions.
//!
//! The catalogue only **suggests**. A match enriches an application with a
//! category, a risk rating and a review priority, and feeds the
//! recommendation guardrails (`G017`, [`crate::recommend::guard`]); it never
//! trusts anything. Rules an organisation creates from an entry are
//! ordinary organisation rules that go through review (#75), with no hidden
//! precedence.
//!
//! # Import format
//!
//! `palisade.catalogue.v1` as JSON ([`Catalogue::from_json`]): the compiled
//! form of the community YAML source. Unknown fields are refused, every
//! entry is validated ([`Catalogue::validate`]), and an entry can only be
//! identified by a signer with a product, a package with its publisher, or
//! an installer code with its signer: **never by a name alone**.
//!
//! # Updates
//!
//! Signed releases are verified against independently pinned content keys. Staged
//! updates expose a changelog for review. Tenant overrides survive acceptance.

mod advisory;
pub(crate) mod channel;
pub use advisory::{Advisory, AdvisoryDictionary, VersionRisk};
pub(crate) mod pilot;
pub mod routes;
pub mod signed;
pub(crate) mod source;
pub mod store;

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::ops::Version;
use palisade_proto::events::{Sha256Hex, Uuid7};
use serde::{Deserialize, Serialize};

use crate::apps::{Application, Evidence, FileFacts};

/// The format name.
pub const FORMAT: &str = "palisade.catalogue.v1";

/// The most entries in a catalogue.
pub const MAX_ENTRIES: usize = 20_000;

/// The most values in any list of an entry.
pub const MAX_LIST: usize = 256;

/// The longest text value.
pub const MAX_TEXT: usize = 4096;

/// The fixed category taxonomy.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Web browsers.
    Browser,
    /// Office suites and productivity.
    Productivity,
    /// Chat, mail and meetings.
    Communication,
    /// Developer tools.
    DeveloperTools,
    /// Interpreters and runtimes.
    InterpretersRuntimes,
    /// Remote access and remote management.
    RemoteAccess,
    /// VPN and network tools.
    VpnNetwork,
    /// Password managers.
    PasswordManagers,
    /// File transfer and sync.
    FileTransfer,
    /// Archivers.
    Archivers,
    /// Media.
    Media,
    /// Security tools.
    SecurityTools,
    /// System utilities.
    SystemUtilities,
    /// Administration tools.
    AdminTools,
    /// AI assistants and agents.
    AiAssistants,
    /// Games.
    Games,
    /// Virtualisation and containers.
    Virtualisation,
    /// Database tools.
    DatabaseTools,
    /// Printing and imaging.
    Printing,
    /// Drivers and hardware utilities.
    DriversHardware,
    /// Shared runtime components.
    SharedRuntime,
    /// Installers and updaters.
    InstallersUpdaters,
    /// Potentially unwanted software.
    PotentiallyUnwanted,
    /// Known malicious tools, for deny templates only.
    KnownMalicious,
    /// Anything else.
    Other,
}

impl Category {
    /// The stable `snake_case` name stored on grouped applications (#72).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Productivity => "productivity",
            Self::Communication => "communication",
            Self::DeveloperTools => "developer_tools",
            Self::InterpretersRuntimes => "interpreters_runtimes",
            Self::RemoteAccess => "remote_access",
            Self::VpnNetwork => "vpn_network",
            Self::PasswordManagers => "password_managers",
            Self::FileTransfer => "file_transfer",
            Self::Archivers => "archivers",
            Self::Media => "media",
            Self::SecurityTools => "security_tools",
            Self::SystemUtilities => "system_utilities",
            Self::AdminTools => "admin_tools",
            Self::AiAssistants => "ai_assistants",
            Self::Games => "games",
            Self::Virtualisation => "virtualisation",
            Self::DatabaseTools => "database_tools",
            Self::Printing => "printing",
            Self::DriversHardware => "drivers_hardware",
            Self::SharedRuntime => "shared_runtime",
            Self::InstallersUpdaters => "installers_updaters",
            Self::PotentiallyUnwanted => "potentially_unwanted",
            Self::KnownMalicious => "known_malicious",
            Self::Other => "other",
        }
    }

    /// Whether applications of this category are reviewed first, and their
    /// recommendations held (#78).
    #[must_use]
    pub const fn review_priority(self) -> bool {
        matches!(
            self,
            Self::RemoteAccess
                | Self::FileTransfer
                | Self::PasswordManagers
                | Self::AiAssistants
                | Self::Games
                | Self::InterpretersRuntimes
                | Self::AdminTools
                | Self::PotentiallyUnwanted
                | Self::KnownMalicious
        )
    }
}

/// An entry's lifecycle.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    /// Maintained.
    #[default]
    Active,
    /// Kept for matching; no longer maintained.
    Deprecated,
    /// The product is past its end of life.
    EndOfLife,
}

/// A signer the entry's files carry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    /// The publisher name a trusted signature reports.
    pub publisher: String,
    /// The leaf certificate's TBS hash (SHA-256 hex), when pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tbs_hash: Option<String>,
}

/// A packaged app's identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// The package family name.
    pub pfn: String,
    /// The package publisher (the signer's publisher name).
    pub publisher: String,
}

/// An installer's identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Installer {
    /// Windows Installer `UpgradeCode`s, braced GUIDs.
    pub upgrade_codes: Vec<String>,
    /// The installer's signer publisher.
    pub publisher: String,
}

/// How to identify the application's files.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Identification {
    /// Signers.
    pub signers: Vec<Signer>,
    /// Exact product names, used together with a signer.
    pub products: Vec<String>,
    /// Original file names of the main executables (a hint, never a match).
    pub main_executables: Vec<String>,
    /// Packages.
    pub packages: Vec<Package>,
    /// Installers.
    pub installers: Vec<Installer>,
    /// Cited whole-file SHA-256 indicators for a known-malicious entry's optional deny template.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(inner(regex(pattern = "^[A-Fa-f0-9]{64}$")))]
    pub deny_hashes: Vec<String>,
    /// The lowest version still supported by its publisher.
    pub min_supported_version: Option<String>,
}

/// A rule template an organisation may turn into its own rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleTemplate {
    /// Signer, product and a minimum version.
    PublisherProductVersion,
    /// Signer and product.
    PublisherProduct,
    /// Package family name with its publisher.
    PackageFamily,
    /// An optional deny proposal restricted to observed whole-file SHA-256 values.
    DenyHash,
}

/// The documented risk factors. Each graded factor runs from 0 (none) to 3
/// (high).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RiskFactors {
    /// Can control the machine remotely.
    pub remote_control_capability: u8,
    /// Reads or stores credentials.
    pub credential_access: u8,
    /// Runs code: interpreters, plugins, macros.
    pub code_execution_surface: u8,
    /// Known vulnerabilities exploited in the wild.
    pub known_exploited_vulns: u32,
    /// The product is past its end of life.
    pub eol_status: bool,
    /// How slowly updates arrive (0 fast, 3 rarely).
    pub update_cadence: u8,
    /// How poor its signing practice is (0 good, 3 unsigned or erratic).
    pub signing_hygiene: u8,
    /// Can move data off the machine.
    pub data_exfil_potential: u8,
    /// Needs administrator rights.
    pub admin_required: bool,
}

/// The risk model's weights, out of [`RISK_WEIGHT_TOTAL`] at the factors'
/// maximums. Documented and fixed, so a score is reproducible.
const WEIGHTS: [(u32, u32); 9] = [
    (4, 3), // remote control
    (3, 3), // credential access
    (3, 3), // code execution surface
    (4, 3), // known exploited, capped at 3
    (3, 1), // end of life
    (1, 3), // update cadence
    (2, 3), // signing hygiene
    (3, 3), // data exfiltration
    (1, 1), // admin required
];

/// The weighted total at every factor's maximum.
pub const RISK_WEIGHT_TOTAL: u32 = 24;

impl RiskFactors {
    fn values(&self) -> [u32; 9] {
        [
            u32::from(self.remote_control_capability),
            u32::from(self.credential_access),
            u32::from(self.code_execution_surface),
            self.known_exploited_vulns.min(3),
            u32::from(self.eol_status),
            u32::from(self.update_cadence),
            u32::from(self.signing_hygiene),
            u32::from(self.data_exfil_potential),
            u32::from(self.admin_required),
        ]
    }

    /// The risk score, 1 to 10: `1 + round(9 · Σ wᵢ·(vᵢ/maxᵢ) / 24)`.
    #[must_use]
    pub fn score(&self) -> u8 {
        // Work in 1/3 units so every factor's share is an integer.
        let num: u32 = WEIGHTS
            .iter()
            .zip(self.values())
            .map(|((w, max), v)| w * v.min(*max) * (3 / max))
            .sum();
        let den = RISK_WEIGHT_TOTAL * 3;
        let scaled = (9 * num + den / 2) / den;
        u8::try_from(1 + scaled.min(9)).unwrap_or(10)
    }

    fn check(&self) -> Result<(), String> {
        let graded = [
            ("remote_control_capability", self.remote_control_capability),
            ("credential_access", self.credential_access),
            ("code_execution_surface", self.code_execution_surface),
            ("update_cadence", self.update_cadence),
            ("signing_hygiene", self.signing_hygiene),
            ("data_exfil_potential", self.data_exfil_potential),
        ];
        match graded.iter().find(|(_, v)| *v > 3) {
            Some((name, v)) => Err(format!("risk factor {name} is {v}; factors run 0 to 3")),
            None => Ok(()),
        }
    }
}

/// The combined rating: the risk when it outweighs the business value,
/// else `0.8·risk + 0.2·business`, rounded.
#[must_use]
pub fn combined(risk: u8, business: u8) -> u8 {
    BusinessWeight::default().combine(risk, business)
}

/// The tenant's percentage of business value in a combined rating. Risk sets the floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8")]
pub struct BusinessWeight(u8);

impl Default for BusinessWeight {
    fn default() -> Self {
        Self(20)
    }
}

impl TryFrom<u8> for BusinessWeight {
    type Error = &'static str;

    fn try_from(percent: u8) -> Result<Self, Self::Error> {
        (percent <= 100)
            .then_some(Self(percent))
            .ok_or("business weight must be between 0 and 100 percent")
    }
}

impl BusinessWeight {
    fn combine(self, risk: u8, business: u8) -> u8 {
        let extra = u16::from(business.saturating_sub(risk)) * u16::from(self.0);
        risk.saturating_add(u8::try_from((extra + 50) / 100).unwrap_or(0))
    }
}

/// A business value rating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BusinessValue {
    /// 1 to 10.
    pub score: u8,
    /// Why.
    pub rationale: String,
}

/// One catalogue entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// A reverse-DNS style slug, such as `org.example.editor`.
    pub id: String,
    /// The application's name.
    pub name: String,
    /// Its vendor.
    pub vendor: String,
    /// Its homepage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Its category.
    pub category: Category,
    /// Free subcategories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subcategories: Vec<String>,
    /// `x64`, `arm64`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<String>,
    /// How its files are identified.
    pub identification: Identification,
    /// Shared components and dependency entries, by ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// The rule forms an organisation may create from it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_rules: Vec<RuleTemplate>,
    /// Identity-only entry pending independent assessment. Such matches always require review.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unassessed: bool,
    /// The reviewed risk factors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<RiskFactors>,
    /// The reviewed business value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_value: Option<BusinessValue>,
    /// CPE 2.3 names, for vulnerability mapping.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpe: Vec<String>,
    /// Offline CPE-to-CVE mappings reviewed with this catalogue version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<Advisory>,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// References.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    /// Maintainers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maintainers: Vec<String>,
    /// When it was last reviewed, `YYYY-MM-DD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed: Option<String>,
    /// Its status.
    #[serde(default)]
    pub status: EntryStatus,
}

/// A catalogue version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Catalogue {
    /// [`FORMAT`].
    pub format: String,
    /// The catalogue's semantic version.
    pub version: String,
    /// Its release date, `YYYY-MM-DD`.
    pub date: String,
    /// The entries.
    pub entries: Vec<Entry>,
}

/// Why a catalogue was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogueError(pub Vec<String>);

impl std::fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the catalogue is not valid: {}", self.0.join("; "))
    }
}

impl std::error::Error for CatalogueError {}

fn slug_ok(id: &str) -> bool {
    let parts: Vec<&str> = id.split('.').collect();
    (2..=8).contains(&parts.len())
        && id.len() <= 128
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !p.starts_with('-')
                && !p.ends_with('-')
        })
}

fn text_ok(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_TEXT && !s.chars().any(char::is_control)
}

fn date_ok(s: &str) -> bool {
    palisade_policy::model::Date::parse(s).is_some()
}

fn semver_ok(s: &str) -> bool {
    semver::Version::parse(s).is_ok()
}

impl Entry {
    fn errors(&self) -> Vec<String> {
        let mut e = Vec::new();
        let id = &self.id;
        if !slug_ok(id) {
            e.push(format!("{id}: the id is not a lowercase reverse-DNS slug"));
        }
        for (what, v) in [("name", &self.name), ("vendor", &self.vendor)] {
            if !text_ok(v) {
                e.push(format!(
                    "{id}: the {what} is empty, too long or has control characters"
                ));
            }
        }
        let i = &self.identification;
        let lists = [
            i.signers.len(),
            i.products.len(),
            i.main_executables.len(),
            i.packages.len(),
            i.installers.len(),
            i.deny_hashes.len(),
            self.subcategories.len(),
            self.members.len(),
            self.cpe.len(),
            self.advisories.len(),
            self.references.len(),
            self.maintainers.len(),
        ];
        if lists.iter().any(|n| *n > MAX_LIST) {
            e.push(format!("{id}: a list has more than {MAX_LIST} values"));
        }
        let texts = i
            .signers
            .iter()
            .map(|s| &s.publisher)
            .chain(&i.products)
            .chain(&i.main_executables)
            .chain(i.packages.iter().flat_map(|p| [&p.pfn, &p.publisher]))
            .chain(i.installers.iter().map(|x| &x.publisher))
            .chain(i.installers.iter().flat_map(|x| &x.upgrade_codes))
            .chain(&self.subcategories)
            .chain(&self.cpe)
            .chain(&self.references)
            .chain(&self.maintainers);
        if texts.into_iter().any(|t| !text_ok(t)) {
            e.push(format!(
                "{id}: a value is empty, too long or has control characters"
            ));
        }
        if let Some(h) = i
            .signers
            .iter()
            .filter_map(|s| s.tbs_hash.as_deref())
            .find(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            e.push(format!("{id}: {h} is not a SHA-256 TBS hash"));
        }
        let by_signer = !i.signers.is_empty() && !i.products.is_empty();
        let by_package = !i.packages.is_empty();
        let by_installer = i.installers.iter().any(|x| !x.upgrade_codes.is_empty());
        let has_deny_hashes = !i.deny_hashes.is_empty();
        let dangerous = self.category == Category::KnownMalicious;
        if has_deny_hashes
            && (!dangerous
                || self.references.is_empty()
                || i.deny_hashes
                    .iter()
                    .any(|h| h.parse::<Sha256Hex>().is_err())
                || !self.recommended_rules.contains(&RuleTemplate::DenyHash))
        {
            e.push(format!("{id}: deny_hashes require a known-malicious deny_hash template, SHA-256 values and source references"));
        }
        if !(by_signer || by_package || by_installer || has_deny_hashes) {
            e.push(format!(
                "{id}: needs a signer with a product, a package or an installer code; a name alone never identifies an application"
            ));
        }
        for r in &self.recommended_rules {
            let ok = match r {
                RuleTemplate::PublisherProduct | RuleTemplate::PublisherProductVersion => by_signer,
                RuleTemplate::PackageFamily => by_package,
                RuleTemplate::DenyHash => dangerous,
            };
            if !ok {
                e.push(format!(
                    "{id}: the {r:?} template has no identity to build from; a bare publisher rule is never offered"
                ));
            }
        }
        if self
            .recommended_rules
            .contains(&RuleTemplate::PublisherProductVersion)
            && i.min_supported_version
                .as_deref()
                .and_then(Version::parse_fact)
                .is_none()
        {
            e.push(format!(
                "{id}: a version template needs a numeric min_supported_version"
            ));
        }
        if self.cpe.iter().any(|id| !advisory::cpe_name(id)) {
            e.push(format!("{id}: invalid CPE 2.3 formatted name"));
        }
        for advisory in &self.advisories {
            if !advisory.valid(&self.cpe) {
                e.push(format!(
                    "{id}: invalid advisory CPE, CVE, CVSS score or version range"
                ));
            }
        }
        if !matches!(
            (self.unassessed, &self.risk, &self.business_value),
            (true, None, None) | (false, Some(_), Some(_))
        ) {
            e.push(format!(
                "{id}: supply both ratings, or set unassessed and omit both"
            ));
        }
        if let Some(Err(m)) = self.risk.as_ref().map(RiskFactors::check) {
            e.push(format!("{id}: {m}"));
        }
        if self
            .business_value
            .as_ref()
            .is_some_and(|b| !(1..=10).contains(&b.score) || !text_ok(&b.rationale))
        {
            e.push(format!(
                "{id}: business_value needs a score of 1 to 10 and a rationale"
            ));
        }
        if self.last_reviewed.as_deref().is_some_and(|d| !date_ok(d)) {
            e.push(format!("{id}: last_reviewed is not YYYY-MM-DD"));
        }
        if dangerous
            && self
                .recommended_rules
                .iter()
                .any(|r| *r != RuleTemplate::DenyHash)
        {
            e.push(format!(
                "{id}: a known-malicious entry offers deny templates only, never allow rules"
            ));
        }
        e
    }

    /// The risk score ([`RiskFactors::score`]).
    #[must_use]
    pub fn risk_score(&self) -> Option<u8> {
        self.risk.as_ref().map(RiskFactors::score)
    }

    /// Whether `f` is one of this entry's files: a trusted signer of the
    /// entry with one of its products, the entry's package with its
    /// publisher, or one of its installer codes with its signer.
    #[must_use]
    pub fn matches(&self, f: &FileFacts) -> bool {
        let i = &self.identification;
        let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        if self.category == Category::KnownMalicious
            && !f.empty
            && f.sha256.is_some_and(|hash| {
                i.deny_hashes
                    .iter()
                    .any(|h| h.parse::<Sha256Hex>().ok() == Some(hash))
            })
        {
            return true;
        }
        let Some(publisher) = f.publisher.as_deref() else {
            return false;
        };
        let signer = i.signers.iter().any(|s| {
            eq(&s.publisher, publisher)
                && s.tbs_hash
                    .as_deref()
                    .is_none_or(|h| f.signer_tbs.as_deref().is_some_and(|t| eq(t, h)))
        });
        let product = f
            .product()
            .is_some_and(|p| i.products.iter().any(|x| x == p));
        let package = f.package_verified
            && f.pfn.as_deref().is_some_and(|pfn| {
                i.packages
                    .iter()
                    .any(|p| eq(&p.pfn, pfn) && eq(&p.publisher, publisher))
            });
        let installer = f.installer_verified
            && f.upgrade_code.as_deref().is_some_and(|u| {
                i.installers.iter().any(|x| {
                    eq(&x.publisher, publisher) && x.upgrade_codes.iter().any(|c| eq(c, u))
                })
            });
        (signer && product) || package || installer
    }
}

impl Catalogue {
    /// Reads and validates a catalogue.
    ///
    /// # Errors
    ///
    /// [`CatalogueError`] with every problem found.
    pub fn from_json(input: &str) -> Result<Self, CatalogueError> {
        let c: Self =
            serde_json::from_str(input).map_err(|e| CatalogueError(vec![e.to_string()]))?;
        c.validate()?;
        Ok(c)
    }

    /// Checks the format, the version, the date, every entry, unique IDs
    /// and member references.
    ///
    /// # Errors
    ///
    /// [`CatalogueError`] with every problem found.
    pub fn validate(&self) -> Result<(), CatalogueError> {
        let mut e = Vec::new();
        if self.format != FORMAT {
            e.push(format!("the format is {}, not {FORMAT}", self.format));
        }
        if !semver_ok(&self.version) {
            e.push(format!("{} is not a semantic version", self.version));
        }
        if !date_ok(&self.date) {
            e.push(format!("{} is not YYYY-MM-DD", self.date));
        }
        if self.entries.len() > MAX_ENTRIES {
            e.push(format!("more than {MAX_ENTRIES} entries"));
        }
        let mut ids = BTreeSet::new();
        for x in &self.entries {
            if !ids.insert(x.id.as_str()) {
                e.push(format!("{}: the id is used twice", x.id));
            }
        }
        for x in &self.entries {
            e.extend(x.errors());
            for m in &x.members {
                if !ids.contains(m.as_str()) {
                    e.push(format!("{}: member {m} is not in the catalogue", x.id));
                }
            }
        }
        if e.is_empty() {
            Ok(())
        } else {
            Err(CatalogueError(e))
        }
    }

    /// The entry with this ID.
    #[must_use]
    pub fn entry(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }
}

/// What changed between two catalogue versions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changelog {
    /// The version before, if any.
    pub from: Option<String>,
    /// The version after.
    pub to: String,
    /// New entries.
    pub added: Vec<String>,
    /// Changed entries.
    pub changed: Vec<String>,
    /// Removed entries.
    pub removed: Vec<String>,
}

/// The changelog from `old` to `new`.
#[must_use]
pub fn diff(old: Option<&Catalogue>, new: &Catalogue) -> Changelog {
    let before: BTreeMap<&str, &Entry> = old
        .map(|c| c.entries.iter().map(|e| (e.id.as_str(), e)).collect())
        .unwrap_or_default();
    let after: BTreeMap<&str, &Entry> = new.entries.iter().map(|e| (e.id.as_str(), e)).collect();
    let mut log = Changelog {
        from: old.map(|c| c.version.clone()),
        to: new.version.clone(),
        ..Changelog::default()
    };
    for (id, e) in &after {
        match before.get(id) {
            None => log.added.push((*id).to_owned()),
            Some(b) if b != e => log.changed.push((*id).to_owned()),
            Some(_) => {}
        }
    }
    log.removed = before
        .keys()
        .filter(|id| !after.contains_key(*id))
        .map(|id| (*id).to_owned())
        .collect();
    log
}

/// A tenant's own edit to an entry, kept across catalogue updates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Override {
    /// Another category.
    pub category: Option<Category>,
    /// Other risk factors.
    pub risk: Option<RiskFactors>,
    /// Another business value, 1 to 10.
    pub business_value: Option<u8>,
    /// Additional offline vulnerability mappings maintained by this tenant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dictionary: Option<AdvisoryDictionary>,
    /// Never match this entry.
    pub disabled: bool,
}

/// How a tenant takes catalogue updates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoUpdate {
    /// Updates are not staged.
    Off,
    /// Updates are staged and wait for an administrator (the default).
    #[default]
    #[serde(alias = "auto_accept")]
    NotifyOnly,
}

/// A tenant's catalogue: the accepted version, a staged one waiting for
/// acceptance, and the overlay.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Whether matching runs at all (default on). Matching never trusts.
    pub enabled: bool,
    /// How updates are taken.
    pub auto_update: AutoUpdate,
    /// Percentage of business value blended into ratings where business value exceeds risk.
    #[serde(default)]
    pub business_weight_percent: BusinessWeight,
    /// The accepted version.
    pub accepted: Option<Catalogue>,
    /// Signature of the accepted release, retained for offline audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_signature: Option<signed::ReleaseSignature>,
    /// Signature presented with the staged release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_signature: Option<signed::ReleaseSignature>,
    /// Who accepted it.
    pub accepted_by: Option<String>,
    /// A staged version waiting for acceptance.
    pub pending: Option<Catalogue>,
    /// The tenant's edits, by entry ID.
    pub overlay: BTreeMap<String, Override>,
}

impl State {
    /// A tenant's starting state: matching on, updates waiting for an
    /// administrator, nothing accepted.
    #[must_use]
    pub fn new() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// Stages an imported catalogue (already validated by
    /// [`Catalogue::from_json`]) and returns its changelog against the
    /// accepted version. Nothing changes what matching uses until
    /// [`State::accept`].
    ///
    /// # Errors
    ///
    /// [`CatalogueError`] if updates are off, the catalogue does not
    /// validate, or it is not newer than the accepted version.
    pub fn stage(&mut self, catalogue: Catalogue) -> Result<Changelog, CatalogueError> {
        if self.auto_update == AutoUpdate::Off {
            return Err(CatalogueError(vec!["catalogue updates are off".to_owned()]));
        }
        catalogue.validate()?;
        if let Some(a) = self.pending.as_ref().or(self.accepted.as_ref())
            && !newer(&catalogue.version, &a.version)
        {
            return Err(CatalogueError(vec![format!(
                "version {} is not newer than the current {}",
                catalogue.version, a.version
            )]));
        }
        let log = diff(self.accepted.as_ref(), &catalogue);
        self.pending = Some(catalogue);
        self.pending_signature = None;
        Ok(log)
    }

    /// Accepts the staged version.
    ///
    /// # Errors
    ///
    /// [`CatalogueError`] if nothing is staged or the actor is empty.
    pub fn accept(&mut self, actor: &str) -> Result<Changelog, CatalogueError> {
        if actor.trim().is_empty() || actor.chars().count() > 128 {
            return Err(CatalogueError(vec!["an actor is needed".to_owned()]));
        }
        let Some(p) = self.pending.take() else {
            return Err(CatalogueError(vec!["no catalogue is staged".to_owned()]));
        };
        let log = diff(self.accepted.as_ref(), &p);
        self.accepted = Some(p);
        self.accepted_signature = self.pending_signature.take();
        self.accepted_by = Some(actor.trim().to_owned());
        Ok(log)
    }

    /// Sets the tenant's edit to an entry.
    ///
    /// # Errors
    ///
    /// [`CatalogueError`] if the edit's values are out of range.
    pub fn set_override(&mut self, id: &str, o: Override) -> Result<(), CatalogueError> {
        if let Some(r) = &o.risk {
            r.check().map_err(|m| CatalogueError(vec![m]))?;
        }
        if o.business_value.is_some_and(|b| !(1..=10).contains(&b)) {
            return Err(CatalogueError(vec![
                "a business value is 1 to 10".to_owned(),
            ]));
        }
        if o.dictionary.as_ref().is_some_and(|d| !d.valid()) {
            return Err(CatalogueError(vec![
                "invalid custom advisory dictionary".to_owned(),
            ]));
        }
        self.overlay.insert(id.to_owned(), o);
        Ok(())
    }

    /// The accepted entries with the overlay applied, without disabled
    /// ones. Empty when matching is off.
    #[must_use]
    pub fn effective(&self) -> Vec<Entry> {
        if !self.enabled {
            return Vec::new();
        }
        let Some(c) = &self.accepted else {
            return Vec::new();
        };
        c.entries
            .iter()
            .filter_map(|e| {
                let o = self.overlay.get(&e.id);
                if o.is_some_and(|o| o.disabled) {
                    return None;
                }
                let mut e = e.clone();
                if let Some(o) = o {
                    if let Some(dictionary) = &o.dictionary {
                        dictionary.apply(&mut e);
                    }
                    if let Some(c) = o.category
                        && e.category != Category::KnownMalicious
                    {
                        e.category = c;
                    }
                    if let (Some(base), Some(r)) = (&mut e.risk, &o.risk) {
                        *base = r.clone();
                    }
                    if let (Some(base), Some(b)) = (&mut e.business_value, o.business_value) {
                        base.score = b;
                    }
                }
                Some(e)
            })
            .collect()
    }
}

fn newer(a: &str, b: &str) -> bool {
    match (semver::Version::parse(a), semver::Version::parse(b)) {
        (Ok(a), Ok(b)) => a.cmp_precedence(&b).is_gt(),
        _ => false,
    }
}

/// What the catalogue says about an application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    /// The application.
    pub application: Uuid7,
    /// The entry.
    pub entry: String,
    /// The entry's name.
    pub name: String,
    /// The category.
    pub category: Category,
    /// The risk score, 1 to 10.
    pub risk: Option<u8>,
    /// The business value, 1 to 10.
    pub business_value: Option<u8>,
    /// The combined rating ([`combined`]).
    pub combined: Option<u8>,
    /// Reviewed first; its recommendations are held (`G017`).
    pub review_priority: bool,
    /// The entry is past end of life.
    pub end_of_life: bool,
    /// Member files below the entry's minimum supported version.
    pub below_min_version: Vec<Sha256Hex>,
    /// Highest-scoring CVE for each affected, observed product version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub version_risks: Vec<VersionRisk>,
    /// The member files that matched.
    pub matched_files: Vec<Sha256Hex>,
}

/// An application whose files match more than one entry: not assessed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ambiguous {
    /// The application.
    pub application: Uuid7,
    /// The entries its files matched.
    pub entries: Vec<String>,
}

/// The result of matching.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matching {
    /// Observed member and fallback files identified by accepted known-malicious entries.
    /// These remain actionable when an application cannot be uniquely assessed.
    #[serde(skip)]
    pub(crate) malicious_files: BTreeSet<Sha256Hex>,
    /// Applications with one matching entry.
    pub assessed: Vec<Assessment>,
    /// Applications whose files match several entries, left unassessed.
    pub ambiguous: Vec<Ambiguous>,
}

impl Matching {
    /// Observed files within an advisory's affected product versions.
    pub(crate) fn vulnerable_files(&self) -> impl Iterator<Item = Sha256Hex> + '_ {
        self.assessed
            .iter()
            .flat_map(|a| &a.version_risks)
            .flat_map(|r| r.files.iter().copied())
    }

    /// The assessment for a recommendation about a grouped application.
    #[must_use]
    pub fn for_subject(&self, subject: &crate::recommend::Subject) -> Option<&Assessment> {
        let crate::recommend::Subject::Application { id, .. } = subject else {
            return None;
        };
        self.assessed.iter().find(|a| a.application == *id)
    }
}

/// Matches `entries` (usually [`State::effective`]) to `applications`.
/// An application is assessed when its files match exactly one entry; one
/// that matches several is reported as ambiguous and never assessed.
#[must_use]
pub fn match_applications(
    entries: &[Entry],
    applications: &[Application],
    evidence: &Evidence,
) -> Matching {
    match_with_weight(entries, applications, evidence, BusinessWeight::default())
}

pub(crate) fn match_with_weight(
    entries: &[Entry],
    applications: &[Application],
    evidence: &Evidence,
    business_weight: BusinessWeight,
) -> Matching {
    let mut out = Matching::default();
    for entry in entries
        .iter()
        .filter(|e| e.category == Category::KnownMalicious)
    {
        out.malicious_files.extend(
            evidence
                .files
                .iter()
                .filter(|(_, facts)| entry.matches(facts))
                .map(|(hash, _)| *hash),
        );
    }
    for a in applications {
        let mut hits: BTreeMap<&str, Vec<Sha256Hex>> = BTreeMap::new();
        for m in &a.members {
            let Some(f) = evidence.files.get(&m.sha256) else {
                continue;
            };
            for e in entries.iter().filter(|e| e.matches(f)) {
                hits.entry(e.id.as_str()).or_default().push(m.sha256);
            }
        }
        match hits.len() {
            0 => {}
            1 => {
                let Some((id, files)) = hits.into_iter().next() else {
                    continue;
                };
                let Some(e) = entries.iter().find(|e| e.id == id) else {
                    continue;
                };
                let min = e
                    .identification
                    .min_supported_version
                    .as_deref()
                    .and_then(Version::parse_fact)
                    .map(|v| v.0);
                let below = min
                    .map(|min| {
                        files
                            .iter()
                            .filter(|s| {
                                evidence
                                    .files
                                    .get(s)
                                    .and_then(|f| f.file_version.as_deref())
                                    .and_then(Version::parse_fact)
                                    .is_some_and(|(v, _)| v < min)
                            })
                            .copied()
                            .collect()
                    })
                    .unwrap_or_default();
                let risk = e.risk_score();
                let business = e.business_value.as_ref().map(|b| b.score);
                out.assessed.push(Assessment {
                    application: a.id,
                    entry: e.id.clone(),
                    name: e.name.clone(),
                    category: e.category,
                    risk,
                    business_value: business,
                    combined: risk
                        .zip(business)
                        .map(|(r, b)| business_weight.combine(r, b)),
                    review_priority: e.category.review_priority(),
                    end_of_life: e.status == EntryStatus::EndOfLife
                        || e.risk.as_ref().is_some_and(|r| r.eol_status),
                    below_min_version: below,
                    version_risks: advisory::assess(e, &files, evidence),
                    matched_files: files,
                });
            }
            _ => out.ambiguous.push(Ambiguous {
                application: a.id,
                entries: hits.keys().map(|k| (*k).to_owned()).collect(),
            }),
        }
    }
    out
}

/// Adds the catalogue's view of each recommendation's application as a
/// risk note, so the rating is shown with the recommendation.
pub fn annotate(report: &mut crate::recommend::Report, matching: &Matching) {
    for rec in &mut report.recommendations {
        let Some(a) = matching.for_subject(&rec.subject) else {
            continue;
        };
        let rating = match (a.risk, a.business_value, a.combined) {
            (Some(r), Some(b), Some(c)) => {
                format!("risk {r}/10, business value {b}/10, combined {c}/10")
            }
            _ => "rating pending independent review".to_owned(),
        };
        let mut note = format!("catalogue: {} ({:?}), {rating}", a.name, a.category);
        if a.review_priority {
            note.push_str("; a priority-review category");
        }
        if a.end_of_life {
            note.push_str("; end of life");
        }
        if !a.below_min_version.is_empty() {
            note.push_str("; some files are below the supported version");
        }
        rec.chosen.risks.push(crate::recommend::Risk {
            code: "catalogue",
            note,
        });
    }
}

#[cfg(test)]
mod tests;
