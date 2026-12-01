//! Pipeline field redaction, event filtering, per-rule `log_allowed`
//! overrides, and per-rule hit counters (#63, #197).
//!
//! - [`RedactionProfile`]: applies command-line & script-text redaction via
//!   [`palisade_policy::trace::privacy::Redactor`] (always including the
//!   mandatory default secret-argument patterns), optional tenant-salted
//!   username pseudonymisation (`hash_usernames`), and optional field dropping
//!   (`drop_fields`) before events ever touch the spool.
//! - [`EventFilter`]: per-event-type toggles, per-file-extension filters,
//!   per-rule `log_allowed` overrides, and per-rule `ignore_filters` bypass.
//!   **Hard security invariant:** blocked, audited, tamper, and
//!   [`Class::Security`] events can never be dropped by [`EventFilter`].
//! - [`RuleHitCounts`]: bounded per-[`RuleId`] counter updated on every
//!   decision submitted to the pipeline, preserving exact hit counts even when
//!   allowed events are summarised or suppressed.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::trace::privacy::{RedactionError, Redactor};
use palisade_proto::events::{
    Event, EventType, LongText, Name, Outcome, RuleId, TenantId, Timestamp,
};
use palisade_proto::secrets::sha256_hex;

use super::aggregate::AllowedMode;
use super::segment::Class;
use crate::telemetry::cmdline::{DEFAULT_PATTERNS, MAX_CMDLINE_CHARS};

/// Maximum number of distinct [`RuleId`] entries tracked in [`RuleHitCounts`].
pub const MAX_RULE_HIT_ENTRIES: usize = 16_384;

/// Optional PII / high-volume fields that [`RedactionProfile`] may strip from
/// outgoing events. Security-critical identifiers (SIDs, hashes, policy/rule
/// IDs, sequence numbers) can never be dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DropField {
    /// `process.cmdline`.
    ProcessCmdline,
    /// `process.parent.cmdline`.
    ParentCmdline,
    /// `user.session.client_hostname`.
    ClientHostname,
    /// `user.session.client_ip`.
    ClientIp,
    /// `user.name`.
    UserName,
    /// `user.domain`.
    UserDomain,
    /// `user.upn`.
    UserUpn,
    /// `host.name`.
    HostName,
    /// `host.fqdn`.
    HostFqdn,
    /// `script.text`.
    ScriptText,
}

/// Privacy and redaction profile applied inside the pipeline before
/// aggregation, chaining, or spooling (#63, #196).
#[derive(Clone, Debug)]
pub struct RedactionProfile {
    redactor: Redactor,
    /// Replace `user.name` and `user.upn` with a tenant-salted SHA-256
    /// pseudonym (`sha256:<16 hex chars>`).
    pub hash_usernames: bool,
    /// Optional per-tenant salt mixed into username hashing.
    pub username_salt: String,
    /// Optional fields to drop from every event.
    pub drop_fields: BTreeSet<DropField>,
}

impl Default for RedactionProfile {
    fn default() -> Self {
        let redactor = Redactor::new(DEFAULT_PATTERNS).unwrap_or_else(|_| Redactor::none());
        Self {
            redactor,
            hash_usernames: false,
            username_salt: String::new(),
            drop_fields: BTreeSet::new(),
        }
    }
}

impl RedactionProfile {
    /// Builds a profile combining mandatory [`DEFAULT_PATTERNS`] with
    /// policy-supplied `extra_cmdline_patterns` (so policy can only strengthen
    /// redaction, never weaken it).
    ///
    /// # Errors
    ///
    /// [`RedactionError`] if any extra regex pattern fails to compile or
    /// exceeds linear-time engine limits.
    pub fn new<S: AsRef<str>>(
        extra_cmdline_patterns: &[S],
        hash_usernames: bool,
        username_salt: String,
        drop_fields: BTreeSet<DropField>,
    ) -> Result<Self, RedactionError> {
        let mut patterns: Vec<&str> = DEFAULT_PATTERNS.to_vec();
        patterns.extend(extra_cmdline_patterns.iter().map(AsRef::as_ref));
        let redactor = Redactor::new(&patterns).map_err(|mut e| {
            e.index = e.index.saturating_sub(DEFAULT_PATTERNS.len());
            e
        })?;
        Ok(Self {
            redactor,
            hash_usernames,
            username_salt,
            drop_fields,
        })
    }

    /// Applies redaction, username pseudonymisation, and field drops in place
    /// to `event`.
    pub fn apply(&self, event: &mut Event, tenant: TenantId) {
        if let Some(proc) = event.process.as_mut() {
            if self.drop_fields.contains(&DropField::ProcessCmdline) {
                proc.cmdline = None;
            } else if let Some(cmd) = proc.cmdline.as_ref() {
                proc.cmdline = redact_long_text(&self.redactor, cmd.as_str());
            }
            if let Some(parent) = proc.parent.as_mut() {
                if self.drop_fields.contains(&DropField::ParentCmdline) {
                    parent.cmdline = None;
                } else if let Some(cmd) = parent.cmdline.as_ref() {
                    parent.cmdline = redact_long_text(&self.redactor, cmd.as_str());
                }
            }
        }

        if let Some(script) = event.script.as_mut() {
            if self.drop_fields.contains(&DropField::ScriptText) {
                script.text = None;
            } else if let Some(text) = script.text.as_ref() {
                script.text = redact_long_text(&self.redactor, text.as_str());
            }
        }

        if self.drop_fields.contains(&DropField::HostName) {
            event.host.name = None;
        }
        if self.drop_fields.contains(&DropField::HostFqdn) {
            event.host.fqdn = None;
        }

        if let Some(user) = event.user.as_mut() {
            if let Some(session) = user.session.as_mut() {
                if self.drop_fields.contains(&DropField::ClientHostname) {
                    session.client_hostname = None;
                }
                if self.drop_fields.contains(&DropField::ClientIp) {
                    session.client_ip = None;
                }
            }
            if self.drop_fields.contains(&DropField::UserDomain) {
                user.domain = None;
            }
            if self.drop_fields.contains(&DropField::UserName) {
                user.name = None;
            } else if self.hash_usernames
                && let Some(raw) = user.name.as_ref()
            {
                user.name = pseudonymize_user(tenant, &self.username_salt, raw.as_str());
            }
            if self.drop_fields.contains(&DropField::UserUpn) {
                user.upn = None;
            } else if self.hash_usernames
                && let Some(raw) = user.upn.as_ref()
            {
                user.upn = pseudonymize_user(tenant, &self.username_salt, raw.as_str());
            }
        }
    }
}

fn redact_long_text(redactor: &Redactor, raw: &str) -> Option<LongText> {
    let redacted = redactor.redact(raw);
    let clamped: String = redacted.chars().take(MAX_CMDLINE_CHARS).collect();
    LongText::new(clamped).ok()
}

fn pseudonymize_user(tenant: TenantId, salt: &str, raw: &str) -> Option<Name> {
    let normalized = raw.trim().to_ascii_lowercase();
    let input = format!(
        "palisade-user-hash-v1\x00{}\x00{salt}\x00{normalized}",
        tenant.0
    );
    let digest = sha256_hex(input.as_bytes()).to_string();
    let prefix: String = digest.chars().take(16).collect();
    Name::new(format!("sha256:{prefix}")).ok()
}

/// Per-event-type, per-extension, and per-rule event filtering (#63, #197).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventFilter {
    /// Event types disabled for non-security/non-block/non-audit traffic.
    pub disabled_types: BTreeSet<EventType>,
    /// File extensions (lowercase, with leading `.`, e.g. `".tmp"`) excluded
    /// from non-security/non-block/non-audit traffic.
    pub excluded_extensions: BTreeSet<String>,
    /// Per-rule `log_allowed` overrides (`AllowedMode`) applied to allowed
    /// decisions matching that rule (#63).
    pub per_rule_log_allowed: BTreeMap<RuleId, AllowedMode>,
    /// Rules whose events bypass `disabled_types` and `excluded_extensions`
    /// (`ignore_filters`, #197).
    pub ignore_filters_rules: BTreeSet<RuleId>,
}

impl EventFilter {
    /// Normalises and inserts a file extension (for example `"tmp"` or
    /// `".TMP"` → `".tmp"`).
    pub fn exclude_extension(&mut self, ext: &str) {
        let trimmed = ext.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return;
        }
        let dotted = if trimmed.starts_with('.') {
            trimmed
        } else {
            format!(".{trimmed}")
        };
        self.excluded_extensions.insert(dotted);
    }

    /// Returns `true` if `event` should be suppressed by filters.
    ///
    /// **Security invariant:** [`Class::Blocked`], [`Class::Audit`], and
    /// [`Class::Security`] events are NEVER filtered out.
    #[must_use]
    pub fn should_drop(&self, event: &Event, class: Class) -> bool {
        if matches!(class, Class::Blocked | Class::Audit | Class::Security) {
            return false;
        }
        if let Some(rule_id) = event.policy.as_ref().and_then(|p| p.rule_id)
            && self.ignore_filters_rules.contains(&rule_id)
        {
            return false;
        }
        if self.disabled_types.contains(&event.event_type) {
            return true;
        }
        if !self.excluded_extensions.is_empty()
            && let Some(path) = event
                .file
                .as_ref()
                .and_then(|f| f.path.as_ref())
                .map(palisade_proto::events::Text::as_str)
                .or_else(|| {
                    event
                        .script
                        .as_ref()
                        .and_then(|s| s.path.as_ref())
                        .map(palisade_proto::events::Text::as_str)
                })
            && let Some(ext) = extension_lower(path)
            && self.excluded_extensions.contains(&ext)
        {
            return true;
        }
        false
    }

    /// Returns any per-rule `log_allowed` [`AllowedMode`] override for `event`.
    #[must_use]
    pub fn allowed_mode_override(&self, event: &Event) -> Option<AllowedMode> {
        let rule_id = event.policy.as_ref().and_then(|p| p.rule_id)?;
        self.per_rule_log_allowed.get(&rule_id).copied()
    }
}

fn extension_lower(path: &str) -> Option<String> {
    let base = path.rsplit(['\\', '/']).next()?;
    let dot = base.rfind('.')?;
    if dot == 0 || dot + 1 >= base.len() {
        return None;
    }
    Some(base[dot..].to_ascii_lowercase())
}

/// Hit counters accumulated for one policy rule (#63).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleHits {
    /// Allowed or elevated decisions matched by this rule.
    pub allowed: u64,
    /// Blocked decisions matched by this rule.
    pub blocked: u64,
    /// Audited (would-block) decisions matched by this rule.
    pub audited: u64,
    /// Other outcomes matched by this rule.
    pub other: u64,
    /// Timestamp of the most recent hit.
    pub last_hit: Timestamp,
}

impl RuleHits {
    /// Total hits across all outcomes.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.allowed
            .saturating_add(self.blocked)
            .saturating_add(self.audited)
            .saturating_add(self.other)
    }
}

/// Bounded per-rule hit counter table (#63).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleHitCounts {
    counts: BTreeMap<RuleId, RuleHits>,
    overflowed: u64,
}

impl RuleHitCounts {
    /// Records one decision event if it carries a `policy.rule_id`.
    pub fn record(&mut self, event: &Event) {
        let Some(rule_id) = event.policy.as_ref().and_then(|p| p.rule_id) else {
            return;
        };
        if !self.counts.contains_key(&rule_id) && self.counts.len() >= MAX_RULE_HIT_ENTRIES {
            self.overflowed = self.overflowed.saturating_add(1);
            return;
        }
        let entry = self.counts.entry(rule_id).or_insert(RuleHits {
            allowed: 0,
            blocked: 0,
            audited: 0,
            other: 0,
            last_hit: event.ts,
        });
        match event.outcome {
            Outcome::Allowed | Outcome::Elevated => {
                entry.allowed = entry.allowed.saturating_add(1);
            }
            Outcome::Blocked => {
                entry.blocked = entry.blocked.saturating_add(1);
            }
            Outcome::Audited => {
                entry.audited = entry.audited.saturating_add(1);
            }
            _ => {
                entry.other = entry.other.saturating_add(1);
            }
        }
        if event.ts > entry.last_hit {
            entry.last_hit = event.ts;
        }
    }

    /// Snapshot of all rule hit counts.
    #[must_use]
    pub const fn counts(&self) -> &BTreeMap<RuleId, RuleHits> {
        &self.counts
    }

    /// Number of hits not tracked individually because [`MAX_RULE_HIT_ENTRIES`]
    /// was reached.
    #[must_use]
    pub const fn overflowed(&self) -> u64 {
        self.overflowed
    }

    /// Drains and returns all accumulated rule hit counts (for periodic
    /// check-in upload).
    pub fn take(&mut self) -> BTreeMap<RuleId, RuleHits> {
        self.overflowed = 0;
        std::mem::take(&mut self.counts)
    }
}
