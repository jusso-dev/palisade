//! The report catalogue: every predefined report and the named dataset
//! behind it.
//!
//! A dataset is a typed table: a stable id, a fixed list of columns with
//! their kinds, and a default sort. The dataset layer that fills it runs
//! inside one tenant's scope; [`super::render::build`] refuses any table
//! whose rows were not produced for the requested tenant, or whose cells do
//! not match the declared kinds.
//!
//! Each catalogue entry is also a ready-made one-section report
//! ([`definition`]), so "every catalogue report renders" is checked by
//! rendering each of them.

use serde::Serialize;

use super::definition::{Parameters, ReportDefinition, Section, SortKey, Source, Visualisation};

/// The catalogue group a report is listed under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Essential Eight and ISM evidence.
    Compliance,
    /// Execution, device and containment activity.
    Operations,
    /// Rules, policy changes, approvals and overrides.
    Governance,
    /// Software and driver inventory.
    Inventory,
    /// Agent and host state.
    Endpoint,
    /// A rendering of a policy version for evidence.
    Configuration,
}

/// The kind of value a column holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnKind {
    /// Free text.
    Text,
    /// A signed 64-bit count or number.
    Integer,
    /// A yes/no flag.
    Bool,
    /// An instant, rendered in the report's time zone.
    Timestamp,
}

/// One column of a dataset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Column {
    /// The stable key used in definitions, JSON and CSV headers.
    pub key: &'static str,
    /// The human label used in rendered tables.
    pub label: &'static str,
    /// The kind of value.
    pub kind: ColumnKind,
}

/// A named, typed dataset and the catalogue report built on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Dataset {
    /// Stable id, `<category>.<name>`.
    pub id: &'static str,
    /// The catalogue group.
    pub category: Category,
    /// The catalogue report's title.
    pub title: &'static str,
    /// What the report shows.
    pub description: &'static str,
    /// The columns, in their natural order.
    pub columns: &'static [Column],
    /// The default sort: a column key and whether it is descending.
    pub default_sort: (&'static str, bool),
    /// The issue that provides the underlying data, when it is not the
    /// core event and inventory store.
    pub source_issue: Option<u16>,
    /// The ISM controls this report is evidence for.
    pub ism: &'static [&'static str],
}

impl Dataset {
    /// The column with this key.
    #[must_use]
    pub fn column(&self, key: &str) -> Option<&'static Column> {
        self.columns.iter().find(|c| c.key == key)
    }
}

const fn text(key: &'static str, label: &'static str) -> Column {
    Column {
        key,
        label,
        kind: ColumnKind::Text,
    }
}

const fn int(key: &'static str, label: &'static str) -> Column {
    Column {
        key,
        label,
        kind: ColumnKind::Integer,
    }
}

const fn flag(key: &'static str, label: &'static str) -> Column {
    Column {
        key,
        label,
        kind: ColumnKind::Bool,
    }
}

const fn time(key: &'static str, label: &'static str) -> Column {
    Column {
        key,
        label,
        kind: ColumnKind::Timestamp,
    }
}

const HOST: Column = text("host", "Host");
const USER: Column = text("user", "User");
const FILE: Column = text("file", "File");
const PUBLISHER: Column = text("publisher", "Publisher");
const COUNT: Column = int("count", "Count");
const AT: Column = time("at", "Time");
const LAST_SEEN: Column = time("last_seen", "Last seen");
const STATUS: Column = text("status", "Status");

macro_rules! dataset {
    (
        $id:literal, $cat:ident, $title:literal, $desc:literal,
        [$($col:expr),+ $(,)?], ($sort:literal, $desc_sort:literal),
        $issue:expr, [$($ism:literal),* $(,)?]
    ) => {
        Dataset {
            id: $id,
            category: Category::$cat,
            title: $title,
            description: $desc,
            columns: &[$($col),+],
            default_sort: ($sort, $desc_sort),
            source_issue: $issue,
            ism: &[$($ism),*],
        }
    };
}

/// Every catalogue report, grouped by category and in listing order.
pub const DATASETS: &[Dataset] = &[
    // Compliance.
    dataset!(
        "compliance.e8_posture",
        Compliance,
        "Essential Eight posture by maturity level",
        "Each Essential Eight control's assessed maturity level, with the target and the gap.",
        [
            text("control", "Control"),
            int("target_ml", "Target ML"),
            int("achieved_ml", "Achieved ML"),
            int("gaps", "Gaps"),
            time("assessed_at", "Assessed"),
        ],
        ("control", false),
        Some(208),
        []
    ),
    dataset!(
        "compliance.ism_evidence",
        Compliance,
        "ISM control evidence detail",
        "Evidence collected for each ISM control in scope, with its source and age.",
        [
            text("control", "ISM control"),
            text("evidence", "Evidence"),
            text("source", "Source"),
            time("collected_at", "Collected"),
        ],
        ("control", false),
        None,
        ["ISM-1582"]
    ),
    dataset!(
        "compliance.coverage",
        Compliance,
        "Coverage and enforcement",
        "Hosts under policy by enforcement mode, and hosts outside coverage.",
        [
            text("group", "Group"),
            int("hosts", "Hosts"),
            int("enforced", "Enforced"),
            int("audit", "Audit"),
            int("uncovered", "Uncovered"),
        ],
        ("group", false),
        Some(209),
        ["ISM-0843"]
    ),
    dataset!(
        "compliance.harness_results",
        Compliance,
        "Harness results",
        "Outcomes of the application control test harness runs.",
        [text("test", "Test"), HOST, text("outcome", "Outcome"), AT],
        ("at", true),
        Some(213),
        []
    ),
    dataset!(
        "compliance.probe_results",
        Compliance,
        "Probe results",
        "Outcomes of the benign enforcement probes on each host.",
        [text("probe", "Probe"), HOST, flag("blocked", "Blocked"), AT],
        ("at", true),
        Some(210),
        []
    ),
    dataset!(
        "compliance.exception_register",
        Compliance,
        "Exception register",
        "Approved exceptions with owner, justification and expiry.",
        [
            text("exception", "Exception"),
            text("owner", "Owner"),
            text("justification", "Justification"),
            time("expires_at", "Expires"),
        ],
        ("expires_at", false),
        Some(211),
        []
    ),
    dataset!(
        "compliance.review_attestation",
        Compliance,
        "Review campaign attestation",
        "Each review campaign item with the reviewer's attestation.",
        [
            text("campaign", "Campaign"),
            text("item", "Item"),
            text("reviewer", "Reviewer"),
            text("decision", "Decision"),
            time("attested_at", "Attested"),
        ],
        ("attested_at", true),
        Some(211),
        ["ISM-1582"]
    ),
    dataset!(
        "compliance.path_acl_safety",
        Compliance,
        "Path-rule ACL safety",
        "Path rules whose directories are writable by standard users.",
        [
            text("rule", "Rule"),
            text("path", "Path"),
            text("writable_by", "Writable by"),
            HOST
        ],
        ("rule", false),
        Some(212),
        []
    ),
    dataset!(
        "compliance.baseline_drift",
        Compliance,
        "Baseline drift",
        "Hosts that differ from their assigned baseline.",
        [
            HOST,
            text("baseline", "Baseline"),
            int("added", "Added"),
            int("removed", "Removed"),
            int("changed", "Changed"),
        ],
        ("host", false),
        Some(212),
        []
    ),
    dataset!(
        "compliance.log_retention",
        Compliance,
        "Log retention evidence",
        "Retention configured and achieved for each event log store.",
        [
            text("store", "Store"),
            int("configured_days", "Configured days"),
            time("oldest_record", "Oldest record"),
            flag("meets_policy", "Meets policy"),
        ],
        ("store", false),
        Some(217),
        ["ISM-0859"]
    ),
    dataset!(
        "compliance.admin_privileges",
        Compliance,
        "Restrict administrative privileges evidence",
        "Privileged accounts, their justification and last review.",
        [
            USER,
            text("privilege", "Privilege"),
            text("justification", "Justification"),
            time("reviewed_at", "Reviewed"),
        ],
        ("user", false),
        Some(218),
        ["ISM-1175"]
    ),
    // Operations.
    dataset!(
        "operations.allowed_vs_blocked",
        Operations,
        "Allowed vs blocked executions",
        "Allowed and blocked execution counts per day.",
        [
            time("day", "Day"),
            int("allowed", "Allowed"),
            int("blocked", "Blocked"),
            int("audited", "Audit only"),
        ],
        ("day", false),
        None,
        ["ISM-1660"]
    ),
    dataset!(
        "operations.blocked_executions",
        Operations,
        "Blocked executions by host, user and file",
        "Blocked executions grouped by host, user and file.",
        [HOST, USER, FILE, COUNT, LAST_SEEN],
        ("count", true),
        None,
        ["ISM-1660"]
    ),
    dataset!(
        "operations.new_files",
        Operations,
        "New files first seen",
        "Files seen for the first time in the period.",
        [
            FILE,
            text("sha256", "SHA-256"),
            PUBLISHER,
            time("first_seen", "First seen"),
            int("hosts", "Hosts"),
        ],
        ("first_seen", true),
        None,
        []
    ),
    dataset!(
        "operations.reputation_flagged_allowed",
        Operations,
        "Reputation-flagged files allowed",
        "Files a reputation provider flagged that policy still allowed.",
        [
            FILE,
            text("sha256", "SHA-256"),
            text("verdict", "Verdict"),
            text("allowed_by", "Allowed by"),
            COUNT,
        ],
        ("count", true),
        None,
        []
    ),
    dataset!(
        "operations.top_publishers",
        Operations,
        "Top publishers and parents",
        "The publishers and parent processes behind the most executions.",
        [PUBLISHER, text("parent", "Parent process"), COUNT],
        ("count", true),
        None,
        []
    ),
    dataset!(
        "operations.script_events",
        Operations,
        "Script and constrained-language events",
        "Script host events, including constrained language mode decisions.",
        [
            HOST,
            USER,
            text("script_kind", "Script kind"),
            text("decision", "Decision"),
            COUNT
        ],
        ("count", true),
        None,
        []
    ),
    dataset!(
        "operations.device_events",
        Operations,
        "Device and storage events",
        "Removable device and storage control events.",
        [
            HOST,
            text("device", "Device"),
            text("decision", "Decision"),
            AT
        ],
        ("at", true),
        None,
        []
    ),
    dataset!(
        "operations.containment_denials",
        Operations,
        "Containment denials",
        "Accesses denied by application containment.",
        [
            HOST,
            text("application", "Application"),
            text("resource", "Resource"),
            COUNT
        ],
        ("count", true),
        None,
        []
    ),
    dataset!(
        "operations.network_denials",
        Operations,
        "Network denials",
        "Outbound connections denied by network rules.",
        [
            HOST,
            text("application", "Application"),
            text("destination", "Destination"),
            COUNT
        ],
        ("count", true),
        None,
        []
    ),
    // Governance.
    dataset!(
        "governance.rule_inventory",
        Governance,
        "Rule inventory",
        "Every rule with its owner, review-by date and last hit.",
        [
            text("rule", "Rule"),
            text("policy", "Policy"),
            text("owner", "Owner"),
            time("review_by", "Review by"),
            time("last_hit", "Last hit"),
        ],
        ("rule", false),
        None,
        ["ISM-1582"]
    ),
    dataset!(
        "governance.stale_rules",
        Governance,
        "Stale and zero-hit rules",
        "Rules with no hits in the period or past their review-by date.",
        [
            text("rule", "Rule"),
            text("policy", "Policy"),
            int("hits", "Hits"),
            time("review_by", "Review by"),
        ],
        ("hits", false),
        None,
        []
    ),
    dataset!(
        "governance.policy_changes",
        Governance,
        "Policy change history",
        "Administrative policy changes with old and new values.",
        [
            AT,
            text("actor", "Actor"),
            text("action", "Action"),
            text("target", "Target"),
            text("old_value", "Old value"),
            text("new_value", "New value"),
        ],
        ("at", true),
        None,
        []
    ),
    dataset!(
        "governance.override_codes",
        Governance,
        "Override and OTP codes issued and used",
        "Temporary override codes, who issued them and when they were used.",
        [
            text("code_id", "Code"),
            HOST,
            text("issued_by", "Issued by"),
            time("issued_at", "Issued"),
            time("used_at", "Used"),
        ],
        ("issued_at", true),
        None,
        []
    ),
    dataset!(
        "governance.maintenance_windows",
        Governance,
        "Maintenance windows",
        "Scheduled and past maintenance windows and their scope.",
        [
            text("window", "Window"),
            text("scope", "Scope"),
            time("starts_at", "Starts"),
            time("ends_at", "Ends"),
        ],
        ("starts_at", true),
        None,
        []
    ),
    dataset!(
        "governance.approvals",
        Governance,
        "Approvals",
        "Approval requests with their outcome and time to decision.",
        [
            text("request", "Request"),
            USER,
            text("decision", "Decision"),
            time("requested_at", "Requested"),
            int("minutes_to_decision", "Minutes to decision"),
            flag("within_sla", "Within SLA"),
        ],
        ("requested_at", true),
        None,
        []
    ),
    dataset!(
        "governance.self_approval",
        Governance,
        "Self-approval audit",
        "Requests a user approved for themselves.",
        [
            USER,
            text("request", "Request"),
            text("reason", "Reason"),
            AT
        ],
        ("at", true),
        None,
        []
    ),
    // Inventory.
    dataset!(
        "inventory.software",
        Inventory,
        "Software inventory",
        "Installed software with publisher and version.",
        [
            text("product", "Product"),
            PUBLISHER,
            text("version", "Version"),
            int("hosts", "Hosts")
        ],
        ("product", false),
        None,
        []
    ),
    dataset!(
        "inventory.unapproved_software",
        Inventory,
        "Unapproved software present",
        "Installed software that no rule approves.",
        [
            text("product", "Product"),
            PUBLISHER,
            text("version", "Version"),
            int("hosts", "Hosts")
        ],
        ("hosts", true),
        None,
        []
    ),
    dataset!(
        "inventory.drivers",
        Inventory,
        "Drivers inventory",
        "Loaded drivers and whether policy approves them.",
        [
            text("driver", "Driver"),
            PUBLISHER,
            text("version", "Version"),
            flag("approved", "Approved"),
            int("hosts", "Hosts"),
        ],
        ("driver", false),
        None,
        []
    ),
    dataset!(
        "inventory.unsupported",
        Inventory,
        "Unsupported operating systems and applications",
        "Operating systems and applications past their support date.",
        [
            text("product", "Product"),
            text("version", "Version"),
            time("support_ended", "Support ended"),
            int("hosts", "Hosts"),
        ],
        ("support_ended", false),
        None,
        ["ISM-1704"]
    ),
    dataset!(
        "inventory.browser_extensions",
        Inventory,
        "Browser and extension inventory",
        "Browsers and the extensions installed in them.",
        [
            text("browser", "Browser"),
            text("extension", "Extension"),
            text("version", "Version"),
            int("hosts", "Hosts"),
        ],
        ("browser", false),
        None,
        []
    ),
    // Endpoint.
    dataset!(
        "endpoint.agent_status",
        Endpoint,
        "Agent status",
        "Each host's agent health and last check-in.",
        [
            HOST,
            text("group", "Group"),
            STATUS,
            text("mode", "Mode"),
            LAST_SEEN
        ],
        ("host", false),
        None,
        []
    ),
    dataset!(
        "endpoint.agent_versions",
        Endpoint,
        "Agent versions",
        "Hosts per agent version.",
        [text("version", "Version"), int("hosts", "Hosts")],
        ("version", true),
        None,
        []
    ),
    dataset!(
        "endpoint.duplicates",
        Endpoint,
        "Duplicate hosts",
        "Hosts enrolled more than once under the same name or hardware id.",
        [
            HOST,
            text("hardware_id", "Hardware id"),
            int("enrolments", "Enrolments"),
            LAST_SEEN
        ],
        ("enrolments", true),
        None,
        []
    ),
    dataset!(
        "endpoint.unregulated",
        Endpoint,
        "Unregulated hosts",
        "Hosts seen on the network with no agent.",
        [
            HOST,
            text("address", "Address"),
            text("discovered_by", "Discovered by"),
            LAST_SEEN
        ],
        ("last_seen", true),
        None,
        []
    ),
    dataset!(
        "endpoint.audit_mode",
        Endpoint,
        "Hosts in audit mode",
        "Hosts whose policy is in audit rather than enforcement.",
        [
            HOST,
            text("group", "Group"),
            text("policy", "Policy"),
            time("since", "Since")
        ],
        ("since", false),
        None,
        []
    ),
    dataset!(
        "endpoint.local_admins",
        Endpoint,
        "Local Administrators membership",
        "Members of each host's local Administrators group.",
        [
            HOST,
            text("member", "Member"),
            text("member_kind", "Kind"),
            flag("expected", "Expected")
        ],
        ("host", false),
        None,
        ["ISM-1175"]
    ),
    // Configuration.
    dataset!(
        "configuration.policy_snapshot",
        Configuration,
        "Configuration snapshot",
        "A full or filtered rendering of one policy version, for evidence.",
        [
            text("policy", "Policy"),
            int("version", "Version"),
            text("path", "Setting"),
            text("value", "Value"),
        ],
        ("path", false),
        None,
        []
    ),
];

/// The dataset with this id.
#[must_use]
pub fn dataset(id: &str) -> Option<&'static Dataset> {
    DATASETS.iter().find(|d| d.id == id)
}

/// The catalogue report for a dataset, as a one-section definition with
/// default parameters, ready to render or to copy into the builder.
#[must_use]
pub fn definition(dataset: &Dataset) -> ReportDefinition {
    ReportDefinition {
        name: dataset.title.to_owned(),
        description: dataset.description.to_owned(),
        parameters: Parameters::default(),
        time_zone: None,
        locale: None,
        sections: vec![Section {
            title: dataset.title.to_owned(),
            source: Source {
                dataset: dataset.id.to_owned(),
                query: None,
            },
            visualisation: Visualisation::Table,
            columns: Vec::new(),
            sort: vec![SortKey {
                column: dataset.default_sort.0.to_owned(),
                descending: dataset.default_sort.1,
            }],
            limit: None,
            narrative_text: String::new(),
        }],
    }
}
