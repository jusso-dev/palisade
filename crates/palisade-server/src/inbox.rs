//! The application inbox and policy coverage (#79): every application no
//! rule handles yet, ranked, triaged and driven to an explicit decision.
//!
//! - [`scan`]: evaluates every executable file in a scope against the
//!   policy in force and rolls the files up into subjects: one per
//!   application (#72), falling back to publisher and product, then to the
//!   file. A subject with a file no explicit rule decides (neither allowed
//!   nor denied, only the default) is a [`scan::Candidate`]; one whose
//!   every file a rule decides is [`scan::Decided`]. The same pass yields
//!   [`scan::Coverage`]: the share of applications, executions and devices
//!   explicit rules decide.
//! - [`score`]: the documented priority formula, from prevalence (#76),
//!   would-block impact (the evidence and a lookback report, #71) and
//!   catalogue risk (#78), with weights an administrator can change.
//! - [`refresh`]: merges a scan with the stored inbox. New subjects open,
//!   subjects rules now cover resolve on their own (`covered_by_rule` or
//!   `denied`), expired snoozes and ignores reopen, an ignored item that
//!   changed reopens when asked, an approval the review declined reopens,
//!   and open items untriaged past their band's threshold are escalated.
//! - [`act`], [`approve`] and [`deny`]: the triage actions, each
//!   attributed and recorded as an [`AuditEntry`].
//! - [`store`]: [`store::InboxStore`], in memory and in Postgres
//!   (migration `0007_application_inbox.sql`, row-level security).
//! - [`routes`]: the development server's routes.
//!
//! # Never a rule directly
//!
//! No triage action edits a policy. **Approve** links the item to
//! recommendation review items (#74, #75) that cover every file the item
//! lacks a rule for; the rules reach a policy only through review and the
//! draft and publish path, and the item resolves when the published policy
//! covers it. **Deny** stores a validated deny-rule draft on the item for
//! the policy editor: the review path accepts allow rules only today. Both
//! leave the item `awaiting_policy` until a published rule decides it.
//!
//! # Fail closed
//!
//! - Without a policy, nothing is decided and coverage is 0.
//! - A file counts as decided by a path rule only when every place it was
//!   seen is a fixed disk users cannot write.
//! - Approval needs review items covering every undecided file; a known
//!   malicious item (#78) cannot be approved at all.
//! - Ignores require a reason and keep counting as unmanaged. By default
//!   they reopen on new files or devices. An optional expiry is bounded.
//! - An approval whose review items are missing, rejected, dismissed or
//!   reverted reopens the item.

mod context;
pub mod routes;
pub mod scan;
pub mod score;
pub mod store;
mod tenant;
mod views;
pub(crate) use views::Filters;

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::model::{
    Action as RuleAction, Metadata, PolicyDocument, Rule, RuleId, RuleMetadata, RuleSource,
};
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Token, Uuid7};
use serde::{Deserialize, Serialize};

use crate::apps::FileFacts;
use crate::catalogue::Category;
use crate::recommend::draft;
use crate::recommend::review::{self, AUTO_ACTOR, MAX_ACTOR_CHARS, MAX_REASON_CHARS};
use scan::{Candidate, Scan, SignalView};
use score::Band;

/// The actor the inbox's own changes are recorded as.
pub const ENGINE_ACTOR: &str = "engine";

/// The longest ignore, in days.
pub const MAX_IGNORE_DAYS: i64 = 365;

/// The longest snooze, in days.
pub const MAX_SNOOZE_DAYS: i64 = 90;

const DAY: i64 = 86_400 * 1_000_000;

/// What an inbox item is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Subject {
    /// A grouped application (#72).
    Application {
        /// Its ID.
        id: Uuid7,
        /// Its name.
        name: String,
    },
    /// Files of one trusted publisher and product in no application.
    Product {
        /// The publisher.
        publisher: String,
        /// The product.
        product: String,
    },
    /// One file in no application and without publisher identity.
    File {
        /// Its hash.
        sha256: Sha256Hex,
        /// Its file name, if known.
        name: Option<String>,
    },
}

/// Why the item is in the inbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// No rule handles it.
    Unmanaged,
    /// No rule handles it, and enforce mode would block it (#71).
    WouldBlock,
    /// No rule handles it, and devices block it now.
    Blocked,
    /// No rule handles it, and it is spreading (#76).
    Propagating,
    /// A scoped discovery upload reports the file.
    ImportedDiscovery,
    /// An agent reported that it could not learn a member file.
    NotLearned,
    /// Recommendation review holds one or more member files.
    HeldRecommendation,
}

/// Where an item is in triage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Untriaged.
    Open,
    /// Decided by a person; waiting for a published rule.
    AwaitingPolicy,
    /// Put off until a date.
    Snoozed,
    /// Ignored until a date, or until it changes.
    Ignored,
    /// No longer unhandled.
    Resolved,
}

impl Status {
    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::AwaitingPolicy => "awaiting_policy",
            Self::Snoozed => "snoozed",
            Self::Ignored => "ignored",
            Self::Resolved => "resolved",
        }
    }

    /// The status named `s`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Open,
            Self::AwaitingPolicy,
            Self::Snoozed,
            Self::Ignored,
            Self::Resolved,
        ]
        .into_iter()
        .find(|x| x.as_str() == s)
    }
}

/// How an item was resolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Resolution {
    /// Explicit rules in the published policy decide every file, at least
    /// one of them an allow.
    CoveredByRule {
        /// The deciding rules.
        rules: Vec<RuleId>,
    },
    /// Explicit deny rules decide every file.
    Denied {
        /// The deciding rules.
        rules: Vec<RuleId>,
    },
    /// Its files are no longer seen in the scope.
    Gone,
}

/// A person's decision, waiting for the policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Decision {
    /// Approved through recommendation review (#75).
    Approve {
        /// The review items that carry the rules.
        review_items: Vec<Uuid7>,
    },
    /// Denied: deny-rule drafts for the policy editor.
    Deny {
        /// The drafts, validated in a blocklist.
        rules: Vec<Rule>,
    },
}

/// An ignore's terms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ignore {
    /// When it ends.
    pub until: Option<Timestamp>,
    /// Reopen when new files or devices appear.
    pub reopen_on_change: bool,
    /// The undecided files when it was ignored.
    pub files_at: Vec<Sha256Hex>,
    /// The devices when it was ignored.
    pub devices_at: u64,
    /// Device IDs at the decision, available after refreshing a current inbox.
    #[serde(default)]
    pub device_ids_at: BTreeSet<HostId>,
}

/// The catalogue's view of an item's application (#78).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueView {
    /// The entry.
    pub entry: String,
    /// Its name.
    pub name: String,
    /// The category.
    pub category: Category,
    /// The combined rating, 1 to 10.
    pub combined: Option<u8>,
    /// A category reviewed first.
    pub review_priority: bool,
    /// Past end of life.
    pub end_of_life: bool,
    /// A known malicious tool.
    pub known_malicious: bool,
    /// Highest-scoring CVE for each observed product version with a catalogue advisory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub version_risks: Vec<crate::catalogue::VersionRisk>,
}

/// The evidence behind a row. One subject can have several sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    /// An authenticated group discovery upload.
    ImportedDiscovery,
    /// An observed file on a device.
    FileSighting,
    /// A file decision event.
    DecisionEvent,
    /// A learning result.
    Learning,
    /// A linked end-user approval request.
    ApprovalRequest,
    /// A held recommendation review in the row's group.
    HeldRecommendation,
    /// An application matched a catalogue entry.
    Catalogue,
}

/// Observed values for inbox filters and grouping. Old items acquire them on refresh.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dimensions {
    /// Discovery formats and their advisory confidence (percent), by observed file.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub imported: BTreeMap<Sha256Hex, BTreeMap<palisade_proto::discovery::DiscoverySource, u8>>,
    /// Evidence types supporting this subject.
    #[serde(default)]
    pub sources: BTreeSet<EvidenceSource>,
    /// All member files observed in scope, including decided files.
    pub files: BTreeSet<Sha256Hex>,
    /// Signature evidence across scoped members. Empty on legacy rows.
    #[serde(default)]
    pub signatures: BTreeSet<crate::apps::evidence::SignaturePresence>,
    /// Trusted publishers of member files.
    pub publishers: BTreeSet<String>,
    /// Devices that saw or ran member files.
    pub devices: BTreeSet<HostId>,
    /// Users with an execution in the coverage window.
    pub users: BTreeSet<String>,
    /// Location classes established by scoped sighting facts.
    pub locations: BTreeSet<palisade_policy::model::LocationClass>,
}

/// The latest rejection of a file on one device in the inbox scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotLearnedEvidence {
    /// Source device.
    pub device: HostId,
    /// Agent's policy revision for this learning window, if reported.
    pub window_revision: Option<u64>,
    /// Location class reported by the agent.
    pub location: Token,
    /// Agent's reason, absent when the source event omitted it.
    pub reason: Option<Token>,
}

/// File-linked learning, approval and recommendation records.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedEvidence {
    /// Member files whose latest learning result on a scoped device was not learned.
    pub not_learned_files: BTreeSet<Sha256Hex>,
    /// Rejection details by member hash and device, in device order.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub not_learned_evidence: BTreeMap<Sha256Hex, Vec<NotLearnedEvidence>>,
    /// Observed end-user approval request IDs from scoped events.
    pub related_request_ids: BTreeSet<Uuid7>,
    /// Recommendation review IDs currently held in the same group.
    pub held_reviews: BTreeSet<Uuid7>,
}

/// The last file collection requested from an observed device. All requests also appear in history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retrieval {
    /// The enrolled device expected to hold this hash.
    pub device: HostId,
    /// The bounded and attributed repository command.
    pub request: palisade_proto::comms::repo::FileRequest,
}

/// A local ticket request keyed by its inbox item. External delivery belongs to E16.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRequest {
    /// Verified operator who first requested this ticket.
    pub requested_by: String,
    /// Time of the first request.
    pub requested_at: Timestamp,
    /// Context supplied by the operator.
    pub reason: Option<String>,
    /// Current state of delivery to ITSM.
    pub delivery: TicketDelivery,
}

/// Delivery state exposed to inbox clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketDelivery {
    /// The request is recorded locally and no ITSM connector is available.
    Unavailable,
}

/// One inbox item.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// The item's ID.
    pub id: Uuid7,
    /// The group whose policy it was checked against, if one.
    pub group: Option<Uuid7>,
    /// The subject's stable key: `app:<id>`, `product:<publisher>|<product>`
    /// or `file:<sha256>`.
    pub key: String,
    /// What it is.
    pub subject: Subject,
    /// Why it is here.
    pub kind: Kind,
    /// Where it is in triage.
    pub status: Status,
    /// Its files no rule decides.
    pub files: Vec<Sha256Hex>,
    /// Its files a rule decides.
    pub decided_files: usize,
    /// Devices its files are on.
    pub devices: u64,
    /// Users who ran its files.
    pub users: u64,
    /// Executions and loads in the last 30 days.
    pub executions: u64,
    /// Blocked and would-block executions.
    pub would_block: u64,
    /// First seen.
    pub first_seen: Option<Timestamp>,
    /// Last seen.
    pub last_seen: Option<Timestamp>,
    /// Learning and review context linked to this subject.
    #[serde(default)]
    pub linked: LinkedEvidence,
    /// Values behind the device, user, publisher and file views.
    #[serde(default)]
    pub dimensions: Dimensions,
    /// The risk flags.
    pub signals: SignalView,
    /// The catalogue's view, if it matched.
    pub catalogue: Option<CatalogueView>,
    /// The priority score ([`score`]).
    pub score: u64,
    /// Its band.
    pub band: Band,
    /// When it last became open.
    pub opened_at: Timestamp,
    /// When it was escalated, if it was since it last opened.
    pub escalated_at: Option<Timestamp>,
    /// Who it is assigned to.
    pub assignee: Option<String>,
    /// Snoozed until.
    pub snoozed_until: Option<Timestamp>,
    /// The ignore, while ignored.
    pub ignore: Option<Ignore>,
    /// The decision, while awaiting the policy.
    pub decision: Option<Decision>,
    /// Last file retrieval requested, if any.
    #[serde(default)]
    pub retrieval: Option<Retrieval>,
    /// First ticket request for this item, retained across refreshes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_request: Option<TicketRequest>,
    /// Target application ID assigned via `add_to_application` triage (#79).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_application: Option<Uuid7>,
    /// Requested scoped learning window expiry (#70, #79).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_window_until: Option<Timestamp>,
    /// How it was resolved.
    pub resolution: Option<Resolution>,
    /// The stored revision: 0 until first saved.
    #[serde(default)]
    pub revision: u64,
}

impl Item {
    fn from_candidate(c: &Candidate, group: Option<Uuid7>, id: Uuid7, now: Timestamp) -> Self {
        let mut item = Self {
            id,
            group,
            key: c.key.clone(),
            subject: c.subject.clone(),
            kind: c.kind,
            status: Status::Open,
            files: Vec::new(),
            decided_files: 0,
            devices: 0,
            users: 0,
            executions: 0,
            would_block: 0,
            first_seen: None,
            last_seen: None,
            linked: LinkedEvidence::default(),
            dimensions: Dimensions::default(),
            signals: SignalView::default(),
            catalogue: None,
            score: 0,
            band: Band::Low,
            opened_at: now,
            escalated_at: None,
            assignee: None,
            snoozed_until: None,
            ignore: None,
            decision: None,
            retrieval: None,
            ticket_request: None,
            target_application: None,
            learning_window_until: None,
            resolution: None,
            revision: 0,
        };
        item.update(c);
        item
    }

    fn update(&mut self, c: &Candidate) {
        self.subject = c.subject.clone();
        self.kind = c.kind;
        self.files.clone_from(&c.files);
        self.decided_files = c.decided_files;
        self.devices = c.devices;
        self.users = c.users;
        self.executions = c.executions;
        self.would_block = c.would_block;
        self.first_seen = c.first_seen;
        self.last_seen = c.last_seen;
        self.linked.clone_from(&c.linked);
        self.dimensions.clone_from(&c.dimensions);
        self.signals = c.signals;
        self.catalogue.clone_from(&c.catalogue);
        self.score = c.score;
        self.band = c.band;
    }

    fn known_malicious(&self) -> bool {
        self.signals.malicious_file || self.catalogue.as_ref().is_some_and(|c| c.known_malicious)
    }

    /// Days it has been open at `now`, or `None` when it is not open.
    #[must_use]
    pub fn open_days(&self, now: Timestamp) -> Option<i64> {
        (self.status == Status::Open)
            .then(|| (now.unix_micros() - self.opened_at.unix_micros()).div_euclid(DAY))
    }
}

/// What happened to an item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// It entered the inbox.
    Opened,
    /// It became open again.
    Reopened {
        /// Why.
        why: String,
    },
    /// Rules now decide it.
    Resolved {
        /// How.
        resolution: Resolution,
    },
    /// Open past its band's threshold.
    Escalated {
        /// Days open.
        days: i64,
    },
    /// Approved through recommendation review.
    Approve {
        /// The review items.
        review_items: Vec<Uuid7>,
    },
    /// Denied, with deny-rule drafts.
    Deny {
        /// The drafts' IDs.
        rules: Vec<RuleId>,
    },
    /// Ignored.
    Ignore {
        /// Until.
        until: Option<Timestamp>,
        /// Reopen when it changes.
        reopen_on_change: bool,
    },
    /// Snoozed.
    Snooze {
        /// Until.
        until: Timestamp,
    },
    /// Assigned, or unassigned.
    Assign {
        /// To whom.
        to: Option<String>,
    },
    /// Asked an enrolled device to upload an observed file through the repository.
    RequestFile(Retrieval),
    /// Recorded a local request for an ITSM ticket.
    TicketRequested,
    /// Assigned the item's files to an existing application (#79).
    AddToApplication {
        /// Target application identifier.
        application_id: Uuid7,
        /// Optional human-readable target application name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        application_name: Option<String>,
    },
    /// Requested a scoped learning window for additional evidence (#70, #79).
    StartLearningWindow {
        /// Requested duration in hours (1..=720).
        duration_hours: u32,
        /// Computed window expiration timestamp.
        expires_at: Timestamp,
    },
    /// Reopened by a person.
    Reopen,
}

/// One entry of an item's history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// The item.
    pub item: Uuid7,
    /// Its key.
    pub key: String,
    /// When.
    pub at: Timestamp,
    /// Who: a person, or [`ENGINE_ACTOR`].
    pub actor: String,
    /// What.
    pub action: Action,
    /// Why, when given.
    pub reason: Option<String>,
    /// The status before.
    pub from: Option<Status>,
    /// The status after.
    pub to: Status,
}

fn entry(
    item: &Item,
    at: Timestamp,
    actor: &str,
    action: Action,
    reason: Option<&str>,
    from: Option<Status>,
) -> AuditEntry {
    AuditEntry {
        item: item.id,
        key: item.key.clone(),
        at,
        actor: actor.to_owned(),
        action,
        reason: reason.map(|r| r.trim().to_owned()),
        from,
        to: item.status,
    }
}

/// Days open before an untriaged item is escalated, per band. Every field
/// has a default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Escalation {
    /// For `high` items.
    pub high_days: u32,
    /// For `medium` items.
    pub medium_days: u32,
    /// For `low` items.
    pub low_days: u32,
}

impl Default for Escalation {
    fn default() -> Self {
        Self {
            high_days: 2,
            medium_days: 7,
            low_days: 30,
        }
    }
}

impl Escalation {
    /// The threshold for `band`.
    #[must_use]
    pub const fn days(&self, band: Band) -> u32 {
        match band {
            Band::High => self.high_days,
            Band::Medium => self.medium_days,
            Band::Low => self.low_days,
        }
    }

    /// Checks the thresholds: 1 to 365 days, no looser for a higher band.
    ///
    /// # Errors
    ///
    /// A message saying what is wrong.
    pub fn check(&self) -> Result<(), String> {
        let all = [self.high_days, self.medium_days, self.low_days];
        if all.iter().any(|d| *d == 0 || *d > 365) {
            return Err("an escalation threshold is 1 to 365 days".to_owned());
        }
        if self.high_days > self.medium_days || self.medium_days > self.low_days {
            return Err("a higher band cannot wait longer than a lower one".to_owned());
        }
        Ok(())
    }
}

/// What [`refresh`] changed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Refresh {
    /// New and changed items, to save.
    pub items: Vec<Item>,
    /// Their history entries.
    pub entries: Vec<AuditEntry>,
}

fn declined(status: review::Status) -> bool {
    matches!(
        status,
        review::Status::Rejected | review::Status::Dismissed | review::Status::Reverted
    )
}

fn reopen(item: &mut Item, now: Timestamp) {
    item.status = Status::Open;
    item.opened_at = now;
    item.escalated_at = None;
    item.snoozed_until = None;
    item.ignore = None;
    item.decision = None;
    item.resolution = None;
}

/// Merges `scan` (of `group`) with the `existing` items of that group.
/// `review` is the tenant's recommendation review items, to see what
/// became of approvals. Returns the items to save and their history.
#[must_use]
pub fn refresh(
    existing: &[Item],
    scan: &Scan,
    review: &[review::Item],
    group: Option<Uuid7>,
    escalation: &Escalation,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Refresh {
    let mut out = Refresh::default();
    let candidates: BTreeMap<&str, &Candidate> = scan
        .candidates
        .iter()
        .map(|c| (c.key.as_str(), c))
        .collect();
    let decided: BTreeMap<&str, &scan::Decided> =
        scan.decided.iter().map(|d| (d.key.as_str(), d)).collect();
    let reviews: BTreeMap<Uuid7, review::Status> =
        review.iter().map(|r| (r.id, r.status)).collect();
    let held = context::held_by_file(group, review);
    let mut seen = BTreeSet::new();
    for old in existing.iter().filter(|i| i.group == group) {
        seen.insert(old.key.as_str());
        let mut item = old.clone();
        let mut entries = Vec::new();
        let mut note = |item: &Item, action: Action, from: Status| {
            entries.push(entry(item, now, ENGINE_ACTOR, action, None, Some(from)));
        };
        if let Some(d) = decided.get(old.key.as_str()) {
            let resolution = if d.denied {
                Resolution::Denied {
                    rules: d.rules.clone(),
                }
            } else {
                Resolution::CoveredByRule {
                    rules: d.rules.clone(),
                }
            };
            if item.status != Status::Resolved || item.resolution.as_ref() != Some(&resolution) {
                let from = item.status;
                reopen(&mut item, now);
                item.status = Status::Resolved;
                item.files.clear();
                item.resolution = Some(resolution.clone());
                note(&item, Action::Resolved { resolution }, from);
            }
        } else if let Some(c) = candidates.get(old.key.as_str()) {
            let new_files = c.files.iter().any(|f| !old.files.contains(f));
            item.update(c);
            let from = item.status;
            let why = match &old.status {
                Status::Resolved => Some("files no rule handles appeared again".to_owned()),
                Status::Snoozed if old.snoozed_until.is_none_or(|u| u <= now) => {
                    Some("the snooze ended".to_owned())
                }
                Status::Ignored => match &old.ignore {
                    None => Some("the ignore has no terms".to_owned()),
                    Some(i) if i.until.is_some_and(|end| end <= now) => {
                        Some("the ignore expired".to_owned())
                    }
                    Some(i)
                        if i.reopen_on_change
                            && (c.files.iter().any(|f| !i.files_at.contains(f))
                                || c.devices > i.devices_at
                                || (!i.device_ids_at.is_empty()
                                    && !c.dimensions.devices.is_subset(&i.device_ids_at))) =>
                    {
                        Some("new files or devices appeared".to_owned())
                    }
                    Some(_) => None,
                },
                Status::AwaitingPolicy => match &old.decision {
                    Some(Decision::Approve { review_items }) => {
                        let any_live = review_items
                            .iter()
                            .any(|r| reviews.get(r).is_some_and(|s| !declined(*s)));
                        if !any_live {
                            Some("the review declined or lost the approval".to_owned())
                        } else if new_files {
                            Some("new files the approval does not cover appeared".to_owned())
                        } else {
                            None
                        }
                    }
                    Some(Decision::Deny { .. }) if new_files => {
                        Some("new files the deny drafts do not cover appeared".to_owned())
                    }
                    Some(Decision::Deny { .. }) => None,
                    None => Some("the decision is missing".to_owned()),
                },
                _ => None,
            };
            if let Some(why) = why {
                reopen(&mut item, now);
                note(&item, Action::Reopened { why }, from);
            }
        } else if !matches!(old.status, Status::Resolved) {
            let from = item.status;
            reopen(&mut item, now);
            item.status = Status::Resolved;
            item.files.clear();
            item.resolution = Some(Resolution::Gone);
            note(
                &item,
                Action::Resolved {
                    resolution: Resolution::Gone,
                },
                from,
            );
        }
        context::link_held(&mut item, &held);
        escalate(&mut item, escalation, now, &mut entries);
        if &item != old {
            out.items.push(item);
            out.entries.extend(entries);
        }
    }
    for c in scan
        .candidates
        .iter()
        .filter(|c| !seen.contains(c.key.as_str()))
    {
        let mut item = Item::from_candidate(c, group, new_id(), now);
        let mut entries = vec![entry(&item, now, ENGINE_ACTOR, Action::Opened, None, None)];
        context::link_held(&mut item, &held);
        escalate(&mut item, escalation, now, &mut entries);
        out.items.push(item);
        out.entries.extend(entries);
    }
    out
}

fn escalate(item: &mut Item, e: &Escalation, now: Timestamp, entries: &mut Vec<AuditEntry>) {
    let Some(days) = item.open_days(now) else {
        return;
    };
    if item.escalated_at.is_none() && days >= i64::from(e.days(item.band)) {
        item.escalated_at = Some(now);
        entries.push(entry(
            item,
            now,
            ENGINE_ACTOR,
            Action::Escalated { days },
            None,
            Some(Status::Open),
        ));
    }
}

/// Sorts items for the inbox view: escalated open items first, then open,
/// then the rest, each by score (highest first) and key.
pub fn rank(items: &mut [Item]) {
    items.sort_by(|a, b| {
        let class = |i: &Item| match (i.status, i.escalated_at.is_some()) {
            (Status::Open, true) => 0,
            (Status::Open, false) => 1,
            _ => 2,
        };
        class(a)
            .cmp(&class(b))
            .then(b.score.cmp(&a.score))
            .then_with(|| a.key.cmp(&b.key))
    });
}

/// Why a triage action was refused. Nothing changes then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriageError {
    /// The action does not apply in this status.
    Transition {
        /// The status.
        from: Status,
        /// The action.
        action: &'static str,
    },
    /// The actor is empty, too long or reserved.
    Actor,
    /// A reason is required, or it is too long.
    Reason,
    /// A date is in the past or too far ahead.
    Until(String),
    /// A known malicious application is never approved.
    Malicious,
    /// The review items do not cover every undecided file.
    Uncovered(Vec<Sha256Hex>),
    /// No deny rule could be drafted.
    Draft(String),
}

impl std::fmt::Display for TriageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transition { from, action } => {
                write!(f, "cannot {action} an item that is {}", from.as_str())
            }
            Self::Actor => write!(f, "an actor is 1 to {MAX_ACTOR_CHARS} characters"),
            Self::Reason => write!(
                f,
                "a reason is required here, at most {MAX_REASON_CHARS} characters"
            ),
            Self::Until(m) | Self::Draft(m) => f.write_str(m),
            Self::Malicious => {
                f.write_str("a known malicious application cannot be approved; deny it")
            }
            Self::Uncovered(files) => write!(
                f,
                "the recommendations do not cover {} file(s) of the item",
                files.len()
            ),
        }
    }
}

impl std::error::Error for TriageError {}

fn check_actor(actor: &str) -> Result<&str, TriageError> {
    let a = actor.trim();
    let n = a.chars().count();
    if n == 0
        || n > MAX_ACTOR_CHARS
        || a.chars().any(char::is_control)
        || a.eq_ignore_ascii_case(AUTO_ACTOR)
        || a.eq_ignore_ascii_case(ENGINE_ACTOR)
    {
        return Err(TriageError::Actor);
    }
    Ok(a)
}

fn check_reason(reason: Option<&str>, required: bool) -> Result<(), TriageError> {
    match reason.map(str::trim) {
        Some(r) if r.chars().count() > MAX_REASON_CHARS => Err(TriageError::Reason),
        Some(r) if !r.is_empty() => Ok(()),
        _ if required => Err(TriageError::Reason),
        _ => Ok(()),
    }
}

fn check_until(until: Timestamp, now: Timestamp, max_days: i64) -> Result<(), TriageError> {
    if until <= now {
        return Err(TriageError::Until(
            "the date must be in the future".to_owned(),
        ));
    }
    if until.unix_micros() - now.unix_micros() > max_days * DAY {
        return Err(TriageError::Until(format!(
            "the date is at most {max_days} days ahead"
        )));
    }
    Ok(())
}

/// A triage action that needs nothing but the item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Triage {
    /// Ignore indefinitely or until a date, at most [`MAX_IGNORE_DAYS`] days ahead. Needs
    /// a reason.
    Ignore {
        /// Until.
        until: Option<Timestamp>,
        /// Reopen when new files or devices appear (default on).
        #[serde(default = "yes")]
        reopen_on_change: bool,
    },
    /// Snooze until a date, at most [`MAX_SNOOZE_DAYS`] days ahead.
    Snooze {
        /// Until.
        until: Timestamp,
    },
    /// Assign to a person, or unassign with `null`.
    Assign {
        /// Who.
        to: Option<String>,
    },
    /// Associate this item with an existing application (#79).
    AddToApplication {
        /// Target application ID.
        application_id: Uuid7,
        /// Optional target application display name.
        #[serde(default)]
        application_name: Option<String>,
    },
    /// Request a scoped learning window for this item's scope (#70, #79).
    StartLearningWindow {
        /// Window duration in hours (1 to 720).
        duration_hours: u32,
    },
    /// Reopen an ignored or snoozed item.
    Reopen,
}

const fn yes() -> bool {
    true
}

/// Applies `triage` to `item`.
///
/// # Errors
///
/// [`TriageError`]; `item` is unchanged then.
pub fn act(
    item: &mut Item,
    triage: Triage,
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
) -> Result<AuditEntry, TriageError> {
    let actor = check_actor(actor)?;
    let from = item.status;
    let refuse = |action: &'static str| TriageError::Transition { from, action };
    let mut next = item.clone();
    let action = match triage {
        Triage::Ignore {
            until,
            reopen_on_change,
        } => {
            if !matches!(from, Status::Open | Status::Snoozed | Status::Ignored) {
                return Err(refuse("ignore"));
            }
            check_reason(reason, true)?;
            if let Some(end) = until {
                check_until(end, now, MAX_IGNORE_DAYS)?;
            }
            next.status = Status::Ignored;
            next.snoozed_until = None;
            next.ignore = Some(Ignore {
                until,
                reopen_on_change,
                files_at: item.files.clone(),
                devices_at: item.devices,
                device_ids_at: item.dimensions.devices.clone(),
            });
            Action::Ignore {
                until,
                reopen_on_change,
            }
        }
        Triage::Snooze { until } => {
            if !matches!(from, Status::Open | Status::Snoozed) {
                return Err(refuse("snooze"));
            }
            check_reason(reason, false)?;
            check_until(until, now, MAX_SNOOZE_DAYS)?;
            next.status = Status::Snoozed;
            next.snoozed_until = Some(until);
            Action::Snooze { until }
        }
        Triage::Assign { to } => {
            if from == Status::Resolved {
                return Err(refuse("assign"));
            }
            check_reason(reason, false)?;
            let to = match to {
                Some(t) => Some(check_actor(&t)?.to_owned()),
                None => None,
            };
            next.assignee.clone_from(&to);
            Action::Assign { to }
        }
        Triage::AddToApplication {
            application_id,
            application_name,
        } => {
            if from == Status::Resolved {
                return Err(refuse("add_to_application"));
            }
            check_reason(reason, false)?;
            let application_name = application_name
                .map(|n| n.trim().to_owned())
                .filter(|n| !n.is_empty());
            next.target_application = Some(application_id);
            Action::AddToApplication {
                application_id,
                application_name,
            }
        }
        Triage::StartLearningWindow { duration_hours } => {
            if from == Status::Resolved {
                return Err(refuse("start_learning_window"));
            }
            check_reason(reason, false)?;
            if !(1..=720).contains(&duration_hours) {
                return Err(TriageError::Until(
                    "learning window duration_hours must be between 1 and 720".to_owned(),
                ));
            }
            let delta = i64::from(duration_hours).saturating_mul(3_600 * 1_000_000);
            let expires_at = Timestamp::from_unix_micros(now.unix_micros().saturating_add(delta))
                .ok_or_else(|| {
                TriageError::Until("learning window expiry out of range".to_owned())
            })?;
            next.learning_window_until = Some(expires_at);
            Action::StartLearningWindow {
                duration_hours,
                expires_at,
            }
        }
        Triage::Reopen => {
            if !matches!(from, Status::Snoozed | Status::Ignored) {
                return Err(refuse("reopen"));
            }
            check_reason(reason, false)?;
            reopen(&mut next, now);
            Action::Reopen
        }
    };
    *item = next;
    Ok(entry(item, now, actor, action, reason, Some(from)))
}

/// Approves `item` through recommendation review: links it to `linked`,
/// review items (#75) that between them cover every file the item lacks a
/// rule for. The item waits for the published policy.
///
/// # Errors
///
/// [`TriageError`]: the item is not open (or snoozed), it is a known
/// malicious application, a review item is already declined, or the
/// review items leave files uncovered. `item` is unchanged then.
pub fn approve(
    item: &mut Item,
    linked: &[review::Item],
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
) -> Result<AuditEntry, TriageError> {
    let actor = check_actor(actor)?;
    check_reason(reason, false)?;
    let from = item.status;
    if !matches!(from, Status::Open | Status::Snoozed) {
        return Err(TriageError::Transition {
            from,
            action: "approve",
        });
    }
    if item.known_malicious() {
        return Err(TriageError::Malicious);
    }
    let live: Vec<&review::Item> = linked.iter().filter(|r| !declined(r.status)).collect();
    let covered: BTreeSet<Sha256Hex> = live.iter().flat_map(|r| r.files.iter().copied()).collect();
    let uncovered: Vec<Sha256Hex> = item
        .files
        .iter()
        .filter(|f| !covered.contains(f))
        .copied()
        .collect();
    if !uncovered.is_empty() || live.is_empty() {
        return Err(TriageError::Uncovered(uncovered));
    }
    let review_items: Vec<Uuid7> = live.iter().map(|r| r.id).collect();
    let mut next = item.clone();
    next.status = Status::AwaitingPolicy;
    next.snoozed_until = None;
    next.decision = Some(Decision::Approve {
        review_items: review_items.clone(),
    });
    *item = next;
    Ok(entry(
        item,
        now,
        actor,
        Action::Approve { review_items },
        reason,
        Some(from),
    ))
}

/// Denies `item`: drafts deny rules by hash for every file the item lacks
/// a rule for (`facts` gives each file's kind), validated in a blocklist,
/// and stores them on the item for the policy editor. Needs a reason.
///
/// # Errors
///
/// [`TriageError`]: the item is not open, snoozed or ignored, the reason
/// is missing, or no valid draft could be made. `item` is unchanged then.
pub fn deny(
    item: &mut Item,
    facts: &BTreeMap<Sha256Hex, FileFacts>,
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<AuditEntry, TriageError> {
    let actor = check_actor(actor)?;
    check_reason(reason, true)?;
    let from = item.status;
    if !matches!(from, Status::Open | Status::Snoozed | Status::Ignored) {
        return Err(TriageError::Transition {
            from,
            action: "deny",
        });
    }
    let rules = deny_rules(item, facts, actor, reason.unwrap_or_default(), now, new_id)?;
    let ids = rules.iter().map(|r| r.id).collect();
    let mut next = item.clone();
    next.status = Status::AwaitingPolicy;
    next.snoozed_until = None;
    next.ignore = None;
    next.decision = Some(Decision::Deny { rules });
    *item = next;
    Ok(entry(
        item,
        now,
        actor,
        Action::Deny { rules: ids },
        reason,
        Some(from),
    ))
}

fn deny_rules(
    item: &Item,
    facts: &BTreeMap<Sha256Hex, FileFacts>,
    actor: &str,
    reason: &str,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<Vec<Rule>, TriageError> {
    let mut by_type: BTreeMap<palisade_policy::model::ObjectType, Vec<String>> = BTreeMap::new();
    for s in &item.files {
        let t = facts
            .get(s)
            .filter(|facts| facts.sha256 == Some(*s))
            .and_then(draft::object_type)
            .ok_or_else(|| TriageError::Draft(format!("the kind of file {s} is not known")))?;
        by_type.entry(t).or_default().push(s.to_string());
    }
    if by_type.is_empty() {
        return Err(TriageError::Draft(
            "the item has no files to deny".to_owned(),
        ));
    }
    let name_of = match &item.subject {
        Subject::Application { name, .. } => name.clone(),
        Subject::Product { publisher, product } => format!("{product} ({publisher})"),
        Subject::File { sha256, name } => name.clone().unwrap_or_else(|| sha256.to_string()),
    };
    let mut rules = Vec::new();
    for (t, hashes) in by_type {
        for tree in draft::equals_chunks(palisade_policy::model::Field::HashSha256, &hashes) {
            let name: String = format!("Deny {name_of} by hash")
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(palisade_policy::model::limits::MAX_NAME_CHARS)
                .collect();
            rules.push(Rule {
                id: RuleId(new_id()),
                display_id: None,
                name: name.trim().to_owned(),
                description: None,
                enabled: true,
                activates_at: None,
                expires_at: None,
                on_expire: palisade_policy::model::OnExpire::default(),
                object_types: vec![t],
                match_: tree,
                catch_all: false,
                attribute: false,
                action: RuleAction::Deny(palisade_policy::model::DenyOptions::default()),
                effects: palisade_policy::model::Effects::default(),
                order: None,
                priority: None,
                enforcement_override: palisade_policy::model::EnforcementOverride::default(),
                scope: None,
                metadata: RuleMetadata::from(Metadata {
                    source: Some(RuleSource::Manual),
                    created_by: Some(actor.to_owned()),
                    created_at: Some(palisade_policy::model::Timestamp(
                        now.unix_micros().div_euclid(1_000_000),
                    )),
                    justification: Some(
                        format!("Inbox item {}: {}", item.key, reason.trim())
                            .chars()
                            .take(palisade_policy::model::limits::MAX_TEXT_CHARS)
                            .collect(),
                    ),
                    tags: vec!["inbox".to_owned()],
                    ..Metadata::default()
                }),
            });
        }
    }
    validate_blocklist(&rules).map_err(|e| TriageError::Draft(e.join("; ")))?;
    Ok(rules)
}

/// Append triaged deny drafts to a candidate policy for this inbox group.
fn append_denies(doc: &mut PolicyDocument, id: Uuid7, rules: Vec<Rule>) -> Result<(), String> {
    if !rules.is_empty() {
        let set = serde_json::from_value(serde_json::json!({
            "id": id, "name": "Inbox denies", "kind": "blocklist", "rules": rules,
        }))
        .map_err(|e| e.to_string())?;
        doc.rule_sets.push(set);
        doc.policy
            .rule_sets
            .push(palisade_policy::model::RuleSetId(id));
    }
    Ok(())
}

fn validate_blocklist(rules: &[Rule]) -> Result<(), Vec<String>> {
    // Fixed IDs: this document exists only to be checked.
    let doc = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01900000-0000-7000-8000-00000000c1de",
            "name": "Inbox deny check",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": ["01900000-0000-7000-8000-00000000c1df"],
        },
        "rule_sets": [{
            "id": "01900000-0000-7000-8000-00000000c1df",
            "name": "Inbox denies",
            "kind": "blocklist",
            "rules": rules,
        }],
    });
    let doc: PolicyDocument = serde_json::from_value(doc).map_err(|e| vec![e.to_string()])?;
    doc.validate()
        .map(|_| ())
        .map_err(|errs| errs.into_iter().map(|e| e.to_string()).collect())
}

#[cfg(test)]
mod tests;
