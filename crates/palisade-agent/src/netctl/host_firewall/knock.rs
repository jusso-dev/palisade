//! Keyword authorisation: temporary inbound permits opened by a request to
//! `/<keyword>` (#177).
//!
//! The listener is off by default ([`KnockConfig::enabled`]). When on, a
//! request from source `S` whose path is a live keyword opens an inbound
//! permit for `S` on the ports of the rules that name the keyword
//! (`source.kind = keyword`). The permit lasts [`KnockConfig::open_secs`]
//! (default five minutes) and is re-validated every
//! [`KnockConfig::revalidate_secs`] (default one minute): each successful
//! re-validation keeps it open for another `open_secs`, up to
//! [`KnockConfig::max_lifetime_secs`]. Once the keyword is revoked or the
//! authorisation check fails, re-validation stops extending it, and it
//! closes `open_secs` after the failure.
//!
//! Keywords are stored as salted SHA-256 digests and compared in constant
//! time over every record, so neither the store nor timing reveals them.
//! Requests are rate-limited per source, plaintext HTTP is refused unless
//! the lab override is set, and every attempt is logged.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;

use palisade_policy::host_firewall::KeywordGrant;
use palisade_policy::host_firewall::event_names::{KEYWORD_CLOSED, KEYWORD_OPENED};
use palisade_proto::secrets::constant_time_eq;
use sha2::{Digest, Sha256};

/// Default permit length: five minutes.
pub const DEFAULT_OPEN_SECS: i64 = 300;
/// Default re-validation interval: one minute.
pub const DEFAULT_REVALIDATE_SECS: i64 = 60;
/// Default longest life of one permit: eight hours.
pub const DEFAULT_MAX_LIFETIME_SECS: i64 = 8 * 3600;
/// Longest keyword accepted in a request, in bytes.
pub const MAX_KEYWORD_BYTES: usize = 128;

/// The listener's settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnockConfig {
    /// Whether the listener runs. Off by default.
    pub enabled: bool,
    /// The port it listens on.
    pub port: u16,
    /// Accept plaintext HTTP. For labs only; HTTPS is otherwise required.
    pub allow_plain_http_for_lab: bool,
    /// How long a permit stays open without re-validation.
    pub open_secs: i64,
    /// How often a permit is re-validated.
    pub revalidate_secs: i64,
    /// The longest a permit can stay open, however often it re-validates.
    pub max_lifetime_secs: i64,
    /// Most requests one source may make per window.
    pub rate_limit: u32,
    /// The rate-limit window.
    pub rate_window_secs: i64,
}

impl Default for KnockConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 0,
            allow_plain_http_for_lab: false,
            open_secs: DEFAULT_OPEN_SECS,
            revalidate_secs: DEFAULT_REVALIDATE_SECS,
            max_lifetime_secs: DEFAULT_MAX_LIFETIME_SECS,
            rate_limit: 5,
            rate_window_secs: 60,
        }
    }
}

/// A keyword as stored: never the keyword itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeywordRecord {
    /// The keyword's ID, as rules name it.
    pub id: String,
    /// A random salt.
    pub salt: [u8; 16],
    /// `SHA-256(salt || keyword)`.
    pub digest: [u8; 32],
    /// Whether the keyword has been revoked.
    pub revoked: bool,
    /// The inbound ports its rules open, as merged ranges.
    pub ports: Vec<(u16, u16)>,
}

impl KeywordRecord {
    /// Hashes a new keyword. The caller supplies a random salt.
    #[must_use]
    pub fn new(id: &str, keyword: &str, salt: [u8; 16], ports: Vec<(u16, u16)>) -> Self {
        Self {
            id: id.to_owned(),
            salt,
            digest: digest(&salt, keyword.as_bytes()),
            revoked: false,
            ports,
        }
    }

    fn verify(&self, keyword: &[u8]) -> bool {
        constant_time_eq(&digest(&self.salt, keyword), &self.digest)
    }
}

fn digest(salt: &[u8; 16], keyword: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(keyword);
    h.finalize().into()
}

/// One request to the listener.
#[derive(Clone, Copy, Debug)]
pub struct KnockRequest<'a> {
    /// The source address.
    pub source: IpAddr,
    /// The request path, such as `/open-sesame`.
    pub path: &'a str,
    /// Whether it arrived over TLS.
    pub tls: bool,
    /// Trusted time, in Unix seconds.
    pub now: i64,
}

/// Why a request opened nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KnockRefusal {
    /// The listener is off.
    Disabled,
    /// Plaintext HTTP without the lab override.
    HttpsRequired,
    /// The source has made too many requests.
    RateLimited,
    /// The path is not a keyword request.
    BadPath,
    /// No live keyword matches.
    Unknown,
}

impl KnockRefusal {
    /// The HTTP status the listener answers with. Unknown keywords and bad
    /// paths look the same, so a prober learns nothing.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::Disabled | Self::BadPath | Self::Unknown => 404,
            Self::HttpsRequired => 426,
            Self::RateLimited => 429,
        }
    }
}

/// A `network.keyword.*` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeywordEvent {
    /// `network.keyword.opened` or `network.keyword.closed`.
    pub name: &'static str,
    /// The keyword's ID (never the keyword).
    pub keyword_id: String,
    /// The authorised source.
    pub source: IpAddr,
    /// The ports opened.
    pub ports: Vec<(u16, u16)>,
    /// When the event happened.
    pub at: i64,
    /// Why a permit closed: `expired`, `revoked`, `authorisation_failed`
    /// or `max_lifetime`.
    pub reason: Option<&'static str>,
}

/// What a request did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KnockOutcome {
    /// A permit opened (or an open one was refreshed) until `expires_at`.
    Opened {
        /// The event to send.
        event: KeywordEvent,
        /// When it closes unless re-validated.
        expires_at: i64,
    },
    /// Nothing opened.
    Refused(KnockRefusal),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Grant {
    opened_at: i64,
    expires_at: i64,
    next_check: i64,
    /// Set once re-validation fails; the permit is no longer extended.
    failed: Option<&'static str>,
    ports: Vec<(u16, u16)>,
}

/// The keyword gate: the stored keywords, the open permits and the
/// per-source rate limits.
#[derive(Debug)]
pub struct KnockGate {
    config: KnockConfig,
    keywords: Vec<KeywordRecord>,
    grants: BTreeMap<(String, IpAddr), Grant>,
    attempts: HashMap<IpAddr, VecDeque<i64>>,
}

impl KnockGate {
    /// A gate with `config` and the stored `keywords`.
    #[must_use]
    pub fn new(config: KnockConfig, keywords: Vec<KeywordRecord>) -> Self {
        Self {
            config,
            keywords,
            grants: BTreeMap::new(),
            attempts: HashMap::new(),
        }
    }

    /// The settings.
    #[must_use]
    pub const fn config(&self) -> &KnockConfig {
        &self.config
    }

    /// Replaces the stored keywords, as the policy pushes them. Revoked
    /// or removed keywords fail their next re-validation.
    pub fn set_keywords(&mut self, keywords: Vec<KeywordRecord>) {
        self.keywords = keywords;
    }

    /// Handles one request.
    pub fn request(&mut self, req: &KnockRequest<'_>) -> KnockOutcome {
        let refused = |r| KnockOutcome::Refused(r);
        if !self.config.enabled {
            return refused(KnockRefusal::Disabled);
        }
        if !self.admit(req.source, req.now) {
            tracing::warn!(source = %req.source, "keyword request rate-limited");
            return refused(KnockRefusal::RateLimited);
        }
        if !req.tls && !self.config.allow_plain_http_for_lab {
            return refused(KnockRefusal::HttpsRequired);
        }
        let Some(keyword) = keyword_of(req.path) else {
            return refused(KnockRefusal::BadPath);
        };
        // Check every live record, so timing does not depend on which (if
        // any) matched.
        let mut found: Option<&KeywordRecord> = None;
        for rec in &self.keywords {
            if rec.verify(keyword.as_bytes()) && !rec.revoked && found.is_none() {
                found = Some(rec);
            }
        }
        let Some(rec) = found else {
            tracing::warn!(source = %req.source, "keyword request refused");
            return refused(KnockRefusal::Unknown);
        };
        let expires_at = req.now.saturating_add(self.config.open_secs);
        let grant = Grant {
            opened_at: req.now,
            expires_at,
            next_check: req.now.saturating_add(self.config.revalidate_secs),
            failed: None,
            ports: rec.ports.clone(),
        };
        let event = KeywordEvent {
            name: KEYWORD_OPENED,
            keyword_id: rec.id.clone(),
            source: req.source,
            ports: rec.ports.clone(),
            at: req.now,
            reason: None,
        };
        tracing::info!(keyword = %rec.id, source = %req.source, "keyword permit opened");
        self.grants.insert((rec.id.clone(), req.source), grant);
        KnockOutcome::Opened { event, expires_at }
    }

    fn admit(&mut self, source: IpAddr, now: i64) -> bool {
        let window = self.config.rate_window_secs;
        let q = self.attempts.entry(source).or_default();
        while q.front().is_some_and(|t| *t <= now - window) {
            q.pop_front();
        }
        if q.len() >= self.config.rate_limit as usize {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Re-validates due permits and closes lapsed ones. `authorised` checks
    /// that the user behind a permit is still allowed (keyword ID, source).
    /// Returns the `network.keyword.closed` events.
    pub fn tick(
        &mut self,
        now: i64,
        authorised: &dyn Fn(&str, IpAddr) -> bool,
    ) -> Vec<KeywordEvent> {
        let open_secs = self.config.open_secs;
        let every = self.config.revalidate_secs;
        let max_life = self.config.max_lifetime_secs;
        let mut closed = Vec::new();
        let keywords = &self.keywords;
        self.grants.retain(|(id, source), g| {
            if g.failed.is_none() && now >= g.next_check {
                let live = keywords.iter().any(|k| &k.id == id && !k.revoked);
                if !live {
                    g.failed = Some("revoked");
                } else if !authorised(id, *source) {
                    g.failed = Some("authorisation_failed");
                }
                if g.failed.is_some() {
                    g.expires_at = g.expires_at.min(now.saturating_add(open_secs));
                } else {
                    g.expires_at = now
                        .saturating_add(open_secs)
                        .min(g.opened_at.saturating_add(max_life));
                    g.next_check = now.saturating_add(every);
                }
            }
            if now < g.expires_at {
                return true;
            }
            let reason =
                g.failed
                    .unwrap_or(if g.expires_at >= g.opened_at.saturating_add(max_life) {
                        "max_lifetime"
                    } else {
                        "expired"
                    });
            tracing::info!(keyword = %id, source = %source, reason, "keyword permit closed");
            closed.push(KeywordEvent {
                name: KEYWORD_CLOSED,
                keyword_id: id.clone(),
                source: *source,
                ports: g.ports.clone(),
                at: now,
                reason: Some(reason),
            });
            false
        });
        closed
    }

    /// The open permits, for the firewall evaluator.
    #[must_use]
    pub fn grants(&self) -> Vec<KeywordGrant> {
        self.grants
            .iter()
            .map(|((id, source), g)| KeywordGrant {
                keyword_id: id.clone(),
                source: *source,
                expires_at: g.expires_at,
            })
            .collect()
    }
}

/// The keyword in a request path: `/<keyword>`, with any query dropped.
fn keyword_of(path: &str) -> Option<&str> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let kw = path.strip_prefix('/')?;
    (!kw.is_empty() && kw.len() <= MAX_KEYWORD_BYTES && !kw.contains('/')).then_some(kw)
}
