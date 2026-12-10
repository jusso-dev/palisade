//! Advisory file reputation lookups (#206).
//!
//! A [`ReputationProvider`] answers "what does this source know about this
//! file hash?" with normalised [`Verdict`]s. The built-in providers are a
//! configurable REST hash lookup ([`rest`]), imported hash lists and a
//! known-software reference set ([`local`]), and the tenant's own fleet
//! prevalence ([`local::FleetPrevalence`]). [`Service`] runs lookups through
//! a per-provider token bucket, daily quota and circuit breaker
//! ([`schedule`]), keeps results in a TTL cache with negative caching
//! ([`cache`]), and [`aggregate::combine`] folds every provider's verdict into
//! one advisory [`aggregate::Aggregate`].
//!
//! # Advisory only
//!
//! Reputation informs review, alerts and reports. It is never a reason to
//! allow execution: a cloud-reputation check is not application control
//! (Essential Eight). The code enforces that in three places:
//!
//! - the policy model has no reputation field, so no rule can test it, and
//!   a document that tries is rejected before evaluation (tested here);
//! - there is no reputation-based approval: the only place reputation reaches
//!   a recommendation is guardrail `G006`, which can hold one for review and
//!   never makes one pass;
//! - the optional block-on-malicious tenant setting produces a **deny** rule
//!   with provenance ([`recheck::block_rule`]), never an allow.
//!
//! # Privacy
//!
//! Providers receive [`FileHash`] values only: the type carries digests and
//! nothing else, so names, paths and file contents cannot reach a provider
//! through a lookup. Uploading a file body is off by default and needs a
//! tenant setting plus a per-file administrator action under a size limit
//! ([`authorise_upload`]); no built-in provider uploads.

pub mod aggregate;
pub mod cache;
pub mod local;
pub mod recheck;
pub mod rest;
pub mod schedule;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_proto::events::{Md5Hex, Sha1Hex, Sha256Hex, TenantId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::apps::FileFacts;

pub use aggregate::{Aggregate, Settings as CombineSettings, combine};
pub use cache::{CacheScope, ReputationCache, TtlPolicy};
pub use schedule::{BreakerSettings, ProviderHealth, ProviderState};

/// Seconds in a day.
pub const DAY_SECS: i64 = 86_400;

/// A digest algorithm a provider can be asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashKind {
    /// SHA-256, the primary key.
    Sha256,
    /// SHA-1, only for providers that need it.
    Sha1,
    /// MD5, only for providers that need it.
    Md5,
}

/// The digests of one file. This is everything a provider is ever told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileHash {
    /// SHA-256 of the whole file.
    pub sha256: Sha256Hex,
    /// SHA-1, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<Sha1Hex>,
    /// MD5, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<Md5Hex>,
}

impl FileHash {
    /// A file known by its SHA-256 only.
    #[must_use]
    pub const fn sha256(sha256: Sha256Hex) -> Self {
        Self {
            sha256,
            sha1: None,
            md5: None,
        }
    }

    /// The hash of a stored identity. Only digests are copied; names, paths
    /// and version text stay behind.
    #[must_use]
    pub fn from_facts(f: &FileFacts) -> Option<Self> {
        f.sha256.filter(|_| !f.empty).map(Self::sha256)
    }

    /// The digest of `kind` as lowercase hex, when known.
    #[must_use]
    pub fn digest(&self, kind: HashKind) -> Option<String> {
        match kind {
            HashKind::Sha256 => Some(self.sha256.to_string()),
            HashKind::Sha1 => self.sha1.map(|h| h.to_string()),
            HashKind::Md5 => self.md5.map(|h| h.to_string()),
        }
    }

    /// Whether `provider` can be asked about this file.
    #[must_use]
    pub fn lookable(&self, provider: &dyn ReputationProvider) -> bool {
        [HashKind::Sha256, HashKind::Sha1, HashKind::Md5]
            .into_iter()
            .any(|k| provider.supports(k) && self.digest(k).is_some())
    }
}

/// A normalised reputation status, ordered best to worst so the combined
/// status is the maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The source believes the file is clean or known software.
    Clean,
    /// The source has no opinion.
    Unknown,
    /// Potentially unwanted software.
    Pua,
    /// Some detections, or a source's suspicion.
    Suspicious,
    /// The source believes the file is malicious.
    Malicious,
}

impl Status {
    /// Whether a recommendation covering the file needs manual review.
    #[must_use]
    pub const fn needs_review(self) -> bool {
        matches!(self, Self::Suspicious | Self::Malicious)
    }

    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Unknown => "unknown",
            Self::Pua => "pua",
            Self::Suspicious => "suspicious",
            Self::Malicious => "malicious",
        }
    }

    /// Reads a status or a common list synonym (`good`, `bad`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "clean" | "good" | "known_good" | "trusted" => Self::Clean,
            "unknown" => Self::Unknown,
            "pua" | "pup" => Self::Pua,
            "suspicious" => Self::Suspicious,
            "malicious" | "bad" | "known_bad" => Self::Malicious,
            _ => return None,
        })
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A provider's configured ID: 1 to 64 of `a-z`, `0-9`, `_` and `-`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProviderId(String);

impl ProviderId {
    /// Checks and wraps an ID.
    ///
    /// # Errors
    ///
    /// The ID is empty, too long or has other characters.
    pub fn new(id: &str) -> Result<Self, String> {
        let ok = !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if ok {
            Ok(Self(id.to_owned()))
        } else {
            Err(format!(
                "provider ID {id:?} must be 1 to 64 of a-z, 0-9, _ and -"
            ))
        }
    }

    /// The ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProviderId {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Self::new(&s)
    }
}

impl From<ProviderId> for String {
    fn from(id: ProviderId) -> Self {
        id.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What kind of source a provider is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// A configurable REST hash lookup.
    RestHashLookup,
    /// Imported known-bad and known-good hash lists.
    LocalList,
    /// A reference set of known software. Known is not safe.
    KnownGoodSet,
    /// Prevalence across the tenant's own fleet.
    FleetPrevalence,
}

/// Scanner matches over scanners asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detections {
    /// Scanners that flagged the file.
    pub matched: u32,
    /// Scanners asked.
    pub total: u32,
}

impl Detections {
    /// `matched/total`, as approval panels show it.
    #[must_use]
    pub fn ratio(&self) -> String {
        format!("{}/{}", self.matched, self.total)
    }
}

/// Where and since when the tenant has seen a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prevalence {
    /// Distinct devices that reported it.
    pub hosts: u32,
    /// The earliest sighting, if reported.
    pub first_seen: Option<Timestamp>,
}

/// One provider's normalised answer about one file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    /// The provider that answered.
    pub provider: ProviderId,
    /// The file, by SHA-256.
    pub hash: Sha256Hex,
    /// The status.
    pub status: Status,
    /// How sure the provider is, 0 to 100.
    pub confidence: u8,
    /// Scanner matches, for multi-scanner sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detections: Option<Detections>,
    /// Threat names, as the provider gives them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub threat_names: Vec<String>,
    /// When the provider first saw the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<Timestamp>,
    /// When the provider last saw the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<Timestamp>,
    /// Fleet prevalence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prevalence: Option<Prevalence>,
    /// The provider's own reference for the result, for drill-down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_ref: Option<String>,
    /// When the answer was fetched.
    pub fetched_at: Timestamp,
    /// How long it stays fresh, in seconds. `0` lets the tenant's
    /// [`TtlPolicy`] decide; otherwise the shorter of the two applies.
    pub ttl_secs: i64,
}

impl Verdict {
    /// A verdict with only the required fields set.
    #[must_use]
    pub fn new(
        provider: ProviderId,
        hash: Sha256Hex,
        status: Status,
        confidence: u8,
        now: Timestamp,
    ) -> Self {
        Self {
            provider,
            hash,
            status,
            confidence: confidence.min(100),
            detections: None,
            threat_names: Vec::new(),
            first_seen: None,
            last_seen: None,
            prevalence: None,
            raw_ref: None,
            fetched_at: now,
            ttl_secs: 0,
        }
    }

    /// When the verdict goes stale.
    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        add_secs(self.fetched_at, self.ttl_secs)
    }
}

/// How many requests a provider may receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimit {
    /// Requests per minute; `None` is unlimited.
    pub per_minute: Option<u32>,
    /// Requests per UTC day; `None` is unlimited.
    pub per_day: Option<u32>,
    /// Hashes per request (at least 1).
    pub max_batch: usize,
}

impl RateLimit {
    /// No limit, any batch size: local providers.
    pub const UNLIMITED: Self = Self {
        per_minute: None,
        per_day: None,
        max_batch: usize::MAX,
    };
}

/// Why a lookup failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderError {
    /// The provider could not be reached or answered with an error.
    Unavailable(String),
    /// The provider refused for quota; retry after this many seconds.
    QuotaExhausted {
        /// Seconds until the next try.
        retry_after_secs: i64,
    },
    /// The provider answered with something that cannot be read.
    Invalid(String),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "unavailable: {m}"),
            Self::QuotaExhausted { retry_after_secs } => {
                write!(f, "quota exhausted, retry in {retry_after_secs} s")
            }
            Self::Invalid(m) => write!(f, "invalid answer: {m}"),
        }
    }
}

/// A file reputation lookup provider.
pub trait ReputationProvider: Send + Sync {
    /// Its configured ID.
    fn id(&self) -> &ProviderId;
    /// What kind of source it is.
    fn kind(&self) -> ProviderKind;
    /// Whether it can be asked about digests of `kind`.
    fn supports(&self, kind: HashKind) -> bool;
    /// How often it may be asked.
    fn rate_limit(&self) -> RateLimit;
    /// The provider's own view of its health. The service adds the breaker
    /// and quota state ([`Service::health`]).
    fn health(&self) -> ProviderHealth {
        ProviderHealth::Ok
    }
    /// Whether its answers describe public data, so a tenant that opts in may
    /// share cached answers with other tenants.
    fn public(&self) -> bool;
    /// Looks up a batch of at most [`RateLimit::max_batch`] files. A file the
    /// provider knows nothing about may be left out or answered `unknown`.
    ///
    /// # Errors
    ///
    /// The whole batch failed.
    fn lookup(&self, hashes: &[FileHash], now: Timestamp) -> Result<Vec<Verdict>, ProviderError>;
}

/// A tenant's reputation settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Cache lifetimes.
    pub ttl: TtlPolicy,
    /// How verdicts combine.
    pub combine: CombineSettings,
    /// Share cached answers of public providers with other tenants that also
    /// opted in. Off by default.
    pub share_public_results: bool,
    /// Generate a deny rule for files whose combined status is malicious.
    /// Off by default.
    pub block_on_malicious: bool,
    /// Circuit breaker and health alert.
    pub breaker: BreakerSettings,
    /// File upload. Off by default.
    pub upload: UploadSettings,
    /// How often hashes allowed in policy are looked up again, in seconds.
    pub recheck_interval_secs: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ttl: TtlPolicy::default(),
            combine: CombineSettings::default(),
            share_public_results: false,
            block_on_malicious: false,
            breaker: BreakerSettings::default(),
            upload: UploadSettings::default(),
            recheck_interval_secs: 7 * DAY_SECS,
        }
    }
}

/// What one [`Service::lookup`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LookupOutcome {
    /// Fresh and cached verdicts, by file.
    pub verdicts: BTreeMap<Sha256Hex, Vec<Verdict>>,
    /// Files each provider could not be asked yet (rate limit, quota or an
    /// open breaker), to retry later.
    pub deferred: BTreeMap<ProviderId, Vec<Sha256Hex>>,
    /// Failed lookups and dropped answers.
    pub errors: Vec<(ProviderId, String)>,
    /// Requests sent, by provider.
    pub requests: BTreeMap<ProviderId, u32>,
}

impl LookupOutcome {
    /// The combined verdict of every looked-up file.
    #[must_use]
    pub fn combined(&self, settings: &CombineSettings) -> BTreeMap<Sha256Hex, Aggregate> {
        self.verdicts
            .iter()
            .map(|(h, v)| (*h, combine(*h, v, settings)))
            .collect()
    }
}

struct Entry {
    provider: Box<dyn ReputationProvider>,
    state: ProviderState,
}

/// The providers of one server, their scheduling state and the cache.
pub struct Service {
    entries: Vec<Entry>,
    /// Cached verdicts.
    pub cache: ReputationCache,
}

impl Service {
    /// A service over `providers`.
    ///
    /// # Errors
    ///
    /// Two providers share an ID.
    pub fn new(providers: Vec<Box<dyn ReputationProvider>>) -> Result<Self, String> {
        let mut ids = BTreeSet::new();
        for p in &providers {
            if !ids.insert(p.id().clone()) {
                return Err(format!("duplicate reputation provider ID {}", p.id()));
            }
        }
        Ok(Self {
            entries: providers
                .into_iter()
                .map(|provider| Entry {
                    provider,
                    state: ProviderState::default(),
                })
                .collect(),
            cache: ReputationCache::default(),
        })
    }

    /// The provider IDs, in configuration order.
    pub fn providers(&self) -> impl Iterator<Item = &ProviderId> {
        self.entries.iter().map(|e| e.provider.id())
    }

    /// A provider's effective health: its own report, an open breaker,
    /// a long failure streak or an exhausted quota.
    #[must_use]
    pub fn health(
        &self,
        id: &ProviderId,
        settings: &BreakerSettings,
        now: Timestamp,
    ) -> Option<ProviderHealth> {
        let e = self.entries.iter().find(|e| e.provider.id() == id)?;
        let own = e.provider.health();
        Some(if own == ProviderHealth::Ok {
            e.state.health(settings, now)
        } else {
            own
        })
    }

    /// Looks up `hashes` with every provider that supports them, cache
    /// first, within each provider's rate limit, quota and breaker.
    pub fn lookup(
        &mut self,
        tenant: TenantId,
        hashes: &[FileHash],
        settings: &Settings,
        now: Timestamp,
    ) -> LookupOutcome {
        let mut out = LookupOutcome::default();
        let mut seen = BTreeSet::new();
        let unique: Vec<FileHash> = hashes
            .iter()
            .filter(|h| seen.insert(h.sha256))
            .copied()
            .collect();
        for e in &mut self.entries {
            let p = e.provider.as_ref();
            let id = p.id().clone();
            let share = settings.share_public_results && p.public();
            let mut pending = Vec::new();
            for h in unique.iter().filter(|h| h.lookable(p)) {
                match self.cache.get(tenant, share, &h.sha256, &id, now) {
                    Some(v) => out.verdicts.entry(h.sha256).or_default().push(v.clone()),
                    None => pending.push(*h),
                }
            }
            let limit = p.rate_limit();
            let batch = limit.max_batch.max(1);
            let mut next = 0;
            while next < pending.len() {
                if !e.state.try_acquire(limit, now) {
                    break;
                }
                let end = next.saturating_add(batch).min(pending.len());
                let chunk = pending.get(next..end).unwrap_or_default();
                *out.requests.entry(id.clone()).or_default() += 1;
                match p.lookup(chunk, now) {
                    Ok(verdicts) => {
                        e.state.success();
                        next = end;
                        let asked: BTreeSet<Sha256Hex> = chunk.iter().map(|h| h.sha256).collect();
                        for mut v in verdicts {
                            if v.provider != id || !asked.contains(&v.hash) {
                                out.errors.push((
                                    id.clone(),
                                    format!("dropped an answer for {}", v.hash),
                                ));
                                continue;
                            }
                            v.fetched_at = now;
                            v.confidence = v.confidence.min(100);
                            let policy = settings.ttl.for_status(v.status);
                            v.ttl_secs = if v.ttl_secs > 0 {
                                v.ttl_secs.min(policy)
                            } else {
                                policy
                            };
                            self.cache
                                .put(CacheScope::for_lookup(tenant, share), v.clone());
                            out.verdicts.entry(v.hash).or_default().push(v);
                        }
                    }
                    Err(ProviderError::QuotaExhausted { retry_after_secs }) => {
                        e.state
                            .quota_exhausted(add_secs(now, retry_after_secs.max(1)));
                        out.errors.push((id.clone(), "quota exhausted".to_owned()));
                        break;
                    }
                    Err(err) => {
                        e.state.failure(&settings.breaker, now);
                        out.errors.push((id.clone(), err.to_string()));
                    }
                }
            }
            if next < pending.len() {
                out.deferred.insert(
                    id,
                    pending
                        .get(next..)
                        .unwrap_or_default()
                        .iter()
                        .map(|h| h.sha256)
                        .collect(),
                );
            }
        }
        out
    }
}

/// When uploading a file body is permitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UploadSettings {
    /// The tenant allows uploads at all. Off by default.
    pub tenant_enabled: bool,
    /// The largest file that may be uploaded, in bytes.
    pub max_bytes: u64,
}

impl Default for UploadSettings {
    fn default() -> Self {
        Self {
            tenant_enabled: false,
            max_bytes: 5 * 1024 * 1024,
        }
    }
}

/// An administrator's request to upload one file to one provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadRequest {
    /// The file.
    pub sha256: Sha256Hex,
    /// Its size in bytes.
    pub size: u64,
    /// The provider.
    pub provider: ProviderId,
    /// The administrator who approved this file's upload.
    pub approved_by: Option<String>,
}

/// The audit record of a permitted upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadAudit {
    /// The file.
    pub sha256: Sha256Hex,
    /// Its size in bytes.
    pub size: u64,
    /// The provider.
    pub provider: ProviderId,
    /// The approving administrator.
    pub approved_by: String,
    /// When.
    pub at: Timestamp,
}

/// Why an upload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadRefused {
    /// The tenant has not enabled uploads.
    Disabled,
    /// No administrator approved this file.
    NotApproved,
    /// The file is over the size limit.
    TooLarge,
}

/// Checks an upload against the tenant setting, the per-file approval and
/// the size limit, and returns the record to audit.
///
/// # Errors
///
/// The first reason the upload is refused.
pub fn authorise_upload(
    settings: &UploadSettings,
    req: &UploadRequest,
    now: Timestamp,
) -> Result<UploadAudit, UploadRefused> {
    if !settings.tenant_enabled {
        return Err(UploadRefused::Disabled);
    }
    let approved_by = req
        .approved_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(UploadRefused::NotApproved)?;
    if req.size > settings.max_bytes {
        return Err(UploadRefused::TooLarge);
    }
    Ok(UploadAudit {
        sha256: req.sha256,
        size: req.size,
        provider: req.provider.clone(),
        approved_by: approved_by.to_owned(),
        at: now,
    })
}

/// `t` plus `secs`, saturating at the representable range.
#[must_use]
pub fn add_secs(t: Timestamp, secs: i64) -> Timestamp {
    let micros = t
        .unix_micros()
        .saturating_add(secs.saturating_mul(1_000_000));
    Timestamp::from_unix_micros(micros).unwrap_or(if secs >= 0 {
        Timestamp::MAX
    } else {
        Timestamp::MIN
    })
}
