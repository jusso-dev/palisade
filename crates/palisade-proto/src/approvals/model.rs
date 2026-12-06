//! Approval request domain model, numeric wire enums, E8 exception metadata,
//! aggregation keys, form schemas, and agent-server request protocol messages
//! (#139, #140, #141).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use unicode_normalization::UnicodeNormalization;

use crate::pki::crypto;

/// Maximum E8-APG exception review-by horizon in days (1 year = 365 days).
pub const MAX_EXCEPTION_REVIEW_DAYS: u16 = 365;
/// Maximum E8-APG exception review-by horizon in seconds (`365 * 86_400`).
pub const MAX_EXCEPTION_REVIEW_SECS: i64 = 365 * 86_400;
/// Default validity window for a one-time Run Now token (15 minutes).
pub const DEFAULT_RUN_NOW_TTL_SECS: i64 = 15 * 60;
/// Maximum custom fields allowed on a request form (#140).
pub const MAX_CUSTOM_FIELDS: usize = 5;
/// Hard ceiling on `reason.min_chars` (#140).
pub const MAX_REASON_MIN_CHARS: usize = 1000;
/// Hard ceiling on `reason.max_chars` (#140).
pub const MAX_REASON_MAX_CHARS: usize = 4000;
/// Default `reason.min_chars` (#140).
pub const DEFAULT_REASON_MIN_CHARS: usize = 30;
/// Default `reason.max_chars` (#140).
pub const DEFAULT_REASON_MAX_CHARS: usize = 1000;
/// Default attachment cap in MiB (#140).
pub const DEFAULT_ATTACH_MAX_MB: u32 = 200;

/// Errors raised while parsing or validating approval model values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalModelError {
    /// Unknown numeric `RequestType` code (rejected for forward safety).
    UnknownRequestType(u16),
    /// Unknown numeric `RequestStatus` code.
    UnknownRequestStatus(u16),
    /// Exception `review_by_date` is at or before approval time.
    ReviewDateNotInFuture,
    /// Exception `review_by_date` exceeds the configured/E8 1-year ceiling.
    ReviewDateExceedsLimit {
        /// Requested horizon in seconds.
        requested_secs: i64,
        /// Maximum allowed horizon in seconds.
        max_secs: i64,
    },
    /// Required E8-APG exception-register field was missing or blank.
    MissingExceptionField(&'static str),
    /// Post-request URL template uses a disallowed or dangerous scheme.
    DisallowedUrlScheme(String),
    /// Post-request URL template is malformed.
    MalformedUrlTemplate(&'static str),
    /// Resolution requires a non-empty note (`other` or `malicious`).
    MissingResolutionNote(Resolution),
}

crate::impl_display_error!(ApprovalModelError, |s, f| match s {
    Self::UnknownRequestType(code) => write!(f, "unknown approval request type code {code}"),
    Self::UnknownRequestStatus(code) => write!(f, "unknown approval request status code {code}"),
    Self::ReviewDateNotInFuture => {
        f.write_str("exception review_by_date must be strictly after approval time")
    }
    Self::ReviewDateExceedsLimit {
        requested_secs,
        max_secs,
    } => write!(
        f,
        "exception review_by_date horizon ({requested_secs}s) exceeds maximum ({max_secs}s)"
    ),
    Self::MissingExceptionField(field) => {
        write!(f, "strict exception register requires field '{field}'")
    }
    Self::DisallowedUrlScheme(scheme) => {
        write!(f, "disallowed URL scheme '{scheme}' in post-request URL")
    }
    Self::MalformedUrlTemplate(reason) => {
        write!(f, "malformed post-request URL template: {reason}")
    }
    Self::MissingResolutionNote(res) => {
        write!(
            f,
            "resolution '{res:?}' requires a non-empty resolution_note"
        )
    }
});

/// Canonical approval request type with stable numeric wire codes (`1..=14`, #139).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequestType {
    /// Run a blocked executable.
    Execute = 1,
    /// Run an installer or open an install window.
    Install = 2,
    /// Run with elevated rights (#12).
    Elevate = 3,
    /// Run a blocked script for a given interpreter.
    Script = 4,
    /// Load a DLL or OCX.
    Library = 5,
    /// Load a kernel driver.
    Driver = 6,
    /// Read or write removable or network storage (#14).
    Storage = 7,
    /// Egress or port exception (#14).
    Network = 8,
    /// Relax a containment boundary for an allowed app (#14).
    ContainmentException = 9,
    /// Time-boxed audit/learning window on this device (#9).
    TemporaryAuditSession = 10,
    /// Just-in-time admin session (#12).
    JitAdmin = 11,
    /// Install from the self-service catalogue (#145).
    CatalogueInstall = 12,
    /// Browser extension exception (reserved).
    BrowserExtension = 13,
    /// Agentic command policy exception (reserved for #7).
    AiAgentCommand = 14,
}

impl RequestType {
    /// Every defined request type in numeric order.
    pub const ALL: &'static [Self] = &[
        Self::Execute,
        Self::Install,
        Self::Elevate,
        Self::Script,
        Self::Library,
        Self::Driver,
        Self::Storage,
        Self::Network,
        Self::ContainmentException,
        Self::TemporaryAuditSession,
        Self::JitAdmin,
        Self::CatalogueInstall,
        Self::BrowserExtension,
        Self::AiAgentCommand,
    ];

    /// Stable numeric code (`1..=14`).
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Parses a numeric code, rejecting unknown future codes with an explicit error.
    pub const fn from_code(code: u16) -> Result<Self, ApprovalModelError> {
        match code {
            1 => Ok(Self::Execute),
            2 => Ok(Self::Install),
            3 => Ok(Self::Elevate),
            4 => Ok(Self::Script),
            5 => Ok(Self::Library),
            6 => Ok(Self::Driver),
            7 => Ok(Self::Storage),
            8 => Ok(Self::Network),
            9 => Ok(Self::ContainmentException),
            10 => Ok(Self::TemporaryAuditSession),
            11 => Ok(Self::JitAdmin),
            12 => Ok(Self::CatalogueInstall),
            13 => Ok(Self::BrowserExtension),
            14 => Ok(Self::AiAgentCommand),
            other => Err(ApprovalModelError::UnknownRequestType(other)),
        }
    }

    /// Canonical `snake_case` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Execute => "execute",
            Self::Install => "install",
            Self::Elevate => "elevate",
            Self::Script => "script",
            Self::Library => "library",
            Self::Driver => "driver",
            Self::Storage => "storage",
            Self::Network => "network",
            Self::ContainmentException => "containment_exception",
            Self::TemporaryAuditSession => "temporary_audit_session",
            Self::JitAdmin => "jit_admin",
            Self::CatalogueInstall => "catalogue_install",
            Self::BrowserExtension => "browser_extension",
            Self::AiAgentCommand => "ai_agent_command",
        }
    }

    /// Whether a submission of this type must correlate to a recent block or
    /// prompt event on the device (#140).
    #[must_use]
    pub const fn requires_block_correlation(self) -> bool {
        !matches!(self, Self::JitAdmin | Self::TemporaryAuditSession)
    }
}

impl Serialize for RequestType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.code())
    }
}

impl<'de> Deserialize<'de> for RequestType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = u16::deserialize(deserializer)?;
        Self::from_code(code).map_err(de::Error::custom)
    }
}

/// Canonical approval request lifecycle status with stable numeric codes (`1..=17`, #139).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequestStatus {
    /// Newly submitted and awaiting triage or claim.
    Pending = 1,
    /// Soft-claimed by an approver for active review.
    InReview = 2,
    /// Awaiting a second approver or higher authority.
    Escalated = 3,
    /// Approved by an authorised approver.
    Approved = 4,
    /// Temporarily approved by a delegate and awaiting full-admin review (#142).
    PendingReview = 5,
    /// Surfaced automatically from learning or simulated-deny data.
    NotLearned = 6,
    /// Approved by an auto-triage or repeat-approval rule.
    AutoApproved = 7,
    /// Self-approved by the end user under policy guardrails (#143).
    SelfApproved = 8,
    /// Merged into an existing application definition (#141).
    AddedToApplication = 9,
    /// Denied by an approver or policy rule.
    Rejected = 10,
    /// Closed without notifying the requester.
    Ignored = 11,
    /// Timed out before a decision was made.
    Expired = 12,
    /// Cancelled by the requester.
    Withdrawn = 13,
    /// Device confirmed the rule was applied or the user executed it.
    Fulfilled = 14,
    /// Decision could not be applied (for example a policy compile failure).
    Failed = 15,
    /// Approved time-boxed grant reached its expiry.
    GrantExpired = 16,
    /// Approved grant was revoked early.
    Revoked = 17,
}

impl RequestStatus {
    /// Every defined request status in numeric order.
    pub const ALL: &'static [Self] = &[
        Self::Pending,
        Self::InReview,
        Self::Escalated,
        Self::Approved,
        Self::PendingReview,
        Self::NotLearned,
        Self::AutoApproved,
        Self::SelfApproved,
        Self::AddedToApplication,
        Self::Rejected,
        Self::Ignored,
        Self::Expired,
        Self::Withdrawn,
        Self::Fulfilled,
        Self::Failed,
        Self::GrantExpired,
        Self::Revoked,
    ];

    /// Stable numeric code (`1..=17`).
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Parses a numeric status code.
    pub const fn from_code(code: u16) -> Result<Self, ApprovalModelError> {
        match code {
            1 => Ok(Self::Pending),
            2 => Ok(Self::InReview),
            3 => Ok(Self::Escalated),
            4 => Ok(Self::Approved),
            5 => Ok(Self::PendingReview),
            6 => Ok(Self::NotLearned),
            7 => Ok(Self::AutoApproved),
            8 => Ok(Self::SelfApproved),
            9 => Ok(Self::AddedToApplication),
            10 => Ok(Self::Rejected),
            11 => Ok(Self::Ignored),
            12 => Ok(Self::Expired),
            13 => Ok(Self::Withdrawn),
            14 => Ok(Self::Fulfilled),
            15 => Ok(Self::Failed),
            16 => Ok(Self::GrantExpired),
            17 => Ok(Self::Revoked),
            other => Err(ApprovalModelError::UnknownRequestStatus(other)),
        }
    }

    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InReview => "in_review",
            Self::Escalated => "escalated",
            Self::Approved => "approved",
            Self::PendingReview => "pending_review",
            Self::NotLearned => "not_learned",
            Self::AutoApproved => "auto_approved",
            Self::SelfApproved => "self_approved",
            Self::AddedToApplication => "added_to_application",
            Self::Rejected => "rejected",
            Self::Ignored => "ignored",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
            Self::Fulfilled => "fulfilled",
            Self::Failed => "failed",
            Self::GrantExpired => "grant_expired",
            Self::Revoked => "revoked",
        }
    }

    /// Whether this status is terminal and immutable (#139).
    ///
    /// Terminal requests can never transition again; they may only be reopened
    /// as a new linked request via `reopened_from`.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected
                | Self::Ignored
                | Self::Expired
                | Self::Withdrawn
                | Self::Fulfilled
                | Self::GrantExpired
                | Self::Revoked
        )
    }

    /// Whether this status represents an open request awaiting a decision.
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(
            self,
            Self::Pending
                | Self::InReview
                | Self::Escalated
                | Self::PendingReview
                | Self::NotLearned
        )
    }
}

impl Serialize for RequestStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.code())
    }
}

impl<'de> Deserialize<'de> for RequestStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = u16::deserialize(deserializer)?;
        Self::from_code(code).map_err(de::Error::custom)
    }
}

/// Resolution taxonomy recorded when an approval request is closed (#139).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// Approved by file hash rule.
    RuleHash,
    /// Approved by publisher/signer rule.
    RulePublisher,
    /// Approved by path rule.
    RulePath,
    /// Approved by trusted parent-process rule.
    RuleParentProcess,
    /// Merged into an existing application definition.
    AddedToExistingApp,
    /// Granted via a time-boxed install window.
    InstallWindow,
    /// Granted via a time-boxed learning window.
    LearningWindow,
    /// Granted via a time-boxed audit window.
    AuditWindow,
    /// Granted via a time-boxed elevation grant.
    ElevationGrant,
    /// Fulfilled via the self-service application catalogue.
    Catalogue,
    /// Closed as a duplicate of another request.
    Duplicate,
    /// Closed because the block could not be reproduced.
    NotReproducible,
    /// Closed because policy is working as intended.
    PolicyWorkingAsIntended,
    /// Rejected because the file was deemed malicious.
    Malicious,
    /// Rejected because a software licence is not available.
    LicenceNotAvailable,
    /// Other resolution (requires `resolution_note`).
    Other,
}

impl Resolution {
    /// Whether this resolution requires a non-empty `resolution_note` (#139).
    #[must_use]
    pub const fn requires_note(self) -> bool {
        matches!(self, Self::Other | Self::Malicious)
    }
}

/// Channel through which a request decision was taken (#139).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecidedVia {
    /// Web management console.
    Console,
    /// REST API.
    Api,
    /// Signed email approval link.
    EmailLink,
    /// Mobile approver web app.
    MobilePwa,
    /// Team chat interactive card.
    TeamChat,
    /// ITSM ticketing integration.
    Itsm,
    /// Inbound approval webhook.
    InboundWebhook,
    /// Automated triage rule (#142).
    TriageRule,
    /// Automated repeat-approval rule (#142).
    RepeatRule,
    /// End-user self-approval or prompt mode (#143).
    SelfService,
    /// Command-line interface (`pal`).
    Cli,
}

/// Priority level of an approval request (#139).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RequestPriority {
    /// Low urgency.
    Low,
    /// Default urgency.
    #[default]
    Normal,
    /// Elevated urgency.
    High,
    /// Critical urgency.
    Critical,
}

/// Scope at which an approval decision creates a policy rule or grant (#141).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    /// Requesting endpoint only.
    Computer,
    /// All endpoints in the aggregated request group.
    Computers,
    /// Selected computer group.
    ComputerGroup,
    /// Entire tenant.
    Tenant,
    /// Global / template level.
    Global,
}

/// Trust method chosen by an approver (#141).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMethod {
    /// File hash (SHA-256 + Authenticode).
    Hash,
    /// Publisher signer + product metadata.
    Publisher,
    /// Path rule (subject to ACL safety checks).
    Path,
    /// Trusted parent-process condition.
    ParentProcess,
    /// Time-boxed installation window.
    InstallWindow,
    /// Time-boxed learning window.
    LearningWindow,
    /// Time-boxed audit window.
    AuditWindow,
    /// Time-boxed elevation grant.
    ElevationGrant,
}

/// Risk rating for E8-APG exception register records (#139).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Low residual or inherent risk.
    Low,
    /// Medium risk.
    Medium,
    /// High risk.
    High,
    /// Extreme risk.
    Extreme,
}

/// Strictness of E8-APG exception-register validation (#139).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionRegisterMode {
    /// Mandatory E8-APG fields and <= 1-year `review_by_date` (default for ML2/ML3).
    #[default]
    Strict,
    /// Optional metadata for low-risk hash approvals; `review_by_date` cap still enforced.
    Lenient,
}

/// E8-APG exception-register metadata attached to an approved request (#139).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionMeta {
    /// Scope of the exception.
    pub scope: ApprovalScope,
    /// Target object identifiers (device IDs, group IDs, or tenant ID).
    pub scope_object_ids: Vec<String>,
    /// Business justification for the exception.
    pub justification: String,
    /// Structured compensating-control tags (for example `containment`, `audit_only`).
    pub compensating_controls: Vec<String>,
    /// Optional free-text elaboration of compensating controls.
    pub compensating_controls_note: Option<String>,
    /// Risk rating before compensating controls.
    pub risk_before: RiskLevel,
    /// Residual risk rating after compensating controls.
    pub risk_after: RiskLevel,
    /// Optional caveats or operational conditions.
    pub caveats: Option<String>,
    /// Accountable authority accepting the residual risk.
    pub risk_accepted_by: String,
    /// Mandatory review-by timestamp (Unix seconds UTC, strictly <= 1 year from approval).
    pub review_by_unix_secs: i64,
    /// Optional external ITSM ticket reference.
    pub ticket_ref: Option<String>,
    /// Optional requester email address.
    pub requester_email: Option<String>,
    /// Optional approving manager identifier.
    pub approving_manager: Option<String>,
}

impl ExceptionMeta {
    /// Validates the exception metadata against E8-APG rules.
    ///
    /// Regardless of `mode`, `review_by_unix_secs` must be strictly in the
    /// future and no more than `min(max_review_days, 365)` days after
    /// `approved_at_unix_secs`. In [`ExceptionRegisterMode::Strict`],
    /// `justification`, `risk_accepted_by`, and at least one scope target ID
    /// are mandatory.
    pub fn validate(
        &self,
        approved_at_unix_secs: i64,
        mode: ExceptionRegisterMode,
        max_review_days: u16,
    ) -> Result<(), ApprovalModelError> {
        let horizon = self
            .review_by_unix_secs
            .saturating_sub(approved_at_unix_secs);
        if horizon <= 0 {
            return Err(ApprovalModelError::ReviewDateNotInFuture);
        }
        let capped_days = max_review_days.clamp(1, MAX_EXCEPTION_REVIEW_DAYS);
        let max_secs = i64::from(capped_days) * 86_400;
        if horizon > max_secs || horizon > MAX_EXCEPTION_REVIEW_SECS {
            return Err(ApprovalModelError::ReviewDateExceedsLimit {
                requested_secs: horizon,
                max_secs: max_secs.min(MAX_EXCEPTION_REVIEW_SECS),
            });
        }

        if mode == ExceptionRegisterMode::Strict {
            if self.justification.trim().is_empty() {
                return Err(ApprovalModelError::MissingExceptionField("justification"));
            }
            if self.risk_accepted_by.trim().is_empty() {
                return Err(ApprovalModelError::MissingExceptionField(
                    "risk_accepted_by",
                ));
            }
            if self.scope_object_ids.is_empty() {
                return Err(ApprovalModelError::MissingExceptionField(
                    "scope_object_ids",
                ));
            }
        }
        Ok(())
    }
}

/// Actor category that initiated a state transition (#139).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    /// Human console or endpoint user.
    User,
    /// Scoped REST API token.
    ApiToken,
    /// Automated internal system job (for example SLA expiry timer).
    System,
    /// Auto-triage or repeat-approval rule.
    TriageRule,
    /// External approval channel (chat, ITSM, webhook).
    Channel,
}

/// Append-only timeline event recording a single state transition (#139).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequestEvent {
    /// Unique event identifier.
    pub event_id: String,
    /// Parent approval request ID.
    pub request_id: String,
    /// Monotonic request revision after this transition.
    pub revision: u64,
    /// Category of actor performing the transition.
    pub actor_type: ActorType,
    /// Identifier of the actor (user ID, token ID, rule ID, or `"system"`).
    pub actor_id: String,
    /// Channel through which the action arrived.
    pub channel: DecidedVia,
    /// Previous status before the transition.
    pub from_status: RequestStatus,
    /// New status after the transition.
    pub to_status: RequestStatus,
    /// Optional resolution recorded on close.
    pub resolution: Option<Resolution>,
    /// Optional comment or reason.
    pub comment: Option<String>,
    /// Transition timestamp (Unix seconds UTC).
    pub at_unix_secs: i64,
}

/// Windows interactive session type (#139).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// Local physical console session.
    #[default]
    Console,
    /// Remote Desktop Protocol session.
    Rdp,
    /// Other remote interactive session.
    OtherRemote,
}

/// Requester identity captured at block/submission time (#139).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequesterIdentity {
    /// Windows security identifier (`S-1-5-21-...`).
    pub user_sid: String,
    /// User principal name (`alice@example.com`).
    pub user_upn: Option<String>,
    /// Display name.
    pub user_display_name: Option<String>,
    /// Windows domain or machine authority.
    pub user_domain: Option<String>,
    /// Interactive session ID.
    pub session_id: u32,
    /// Session transport kind.
    pub session_type: SessionKind,
    /// Optional contact email.
    pub email: Option<String>,
    /// Optional contact phone.
    pub phone: Option<String>,
    /// Whether the requester held local admin privileges at submission time.
    pub is_admin: bool,
}

/// Endpoint context captured at submission time (#139).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceContext {
    /// Short hostname.
    pub hostname: String,
    /// Optional FQDN.
    pub fqdn: Option<String>,
    /// Reported interface IP addresses.
    pub ip_addresses: Vec<String>,
    /// Primary local IP.
    pub local_ip: Option<String>,
    /// OS version string.
    pub os_version: String,
    /// OS build number.
    pub os_build: String,
    /// CPU architecture (`x86_64`, `aarch64`).
    pub arch: String,
    /// Whether the device is a server SKU.
    pub is_server: bool,
    /// Whether the device is a VDI / multi-session host.
    pub is_vdi: bool,
}

/// File identity evidence snapshot attached to a request (#139).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentitySnapshot {
    /// Full file path on the endpoint.
    pub path: String,
    /// On-disk basename.
    pub file_name: String,
    /// PE version-resource original filename, if present.
    pub original_file_name: Option<String>,
    /// Lowercase hex SHA-256 of the file.
    pub sha256: String,
    /// Optional Authenticode SHA-256 hex digest.
    pub authenticode_sha256: Option<String>,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Optional PE file version.
    pub file_version: Option<String>,
    /// Optional PE product name.
    pub product_name: Option<String>,
    /// Optional publisher / company name.
    pub company: Option<String>,
    /// Optional Authenticode signer CN.
    pub signer_cn: Option<String>,
    /// Whether the file carries a valid signature.
    pub is_signed: bool,
    /// Whether the file is catalog-signed.
    pub catalog_signed: bool,
    /// Optional Mark-of-the-Web download URL.
    pub download_url: Option<String>,
    /// Optional file owner SID.
    pub owner_sid: Option<String>,
}

/// Process context snapshot attached to a request (#139).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessContextSnapshot {
    /// Process identifier.
    pub pid: u32,
    /// Parent process path.
    pub parent_path: Option<String>,
    /// Parent process SHA-256 hex.
    pub parent_sha256: Option<String>,
    /// Redacted or full command line per privacy policy.
    pub command_line: Option<String>,
    /// Process integrity level label.
    pub integrity_level: Option<String>,
}

/// Advisory file reputation verdict (#141, #142, #143).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationAdvisory {
    /// No advisory verdict available.
    #[default]
    Unknown,
    /// Known benign advisory.
    Clean,
    /// Suspicious advisory.
    Suspicious,
    /// Malicious advisory.
    Malicious,
}

/// Deterministic aggregation key grouping identical requests across devices (#139).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AggregationKey(String);

impl AggregationKey {
    /// Computes an aggregation key for a file-based request from
    /// `(tenant_id, request_type, sha256)`.
    #[must_use]
    pub fn compute_for_file(tenant_id: &str, request_type: RequestType, sha256_hex: &str) -> Self {
        Self::compute_for_target(tenant_id, request_type, &sha256_hex.to_ascii_lowercase())
    }

    /// Computes an aggregation key for a non-file target (for example
    /// `driver_hash` or `host:port`) from `(tenant_id, request_type, target)`.
    #[must_use]
    pub fn compute_for_target(
        tenant_id: &str,
        request_type: RequestType,
        canonical_target: &str,
    ) -> Self {
        let mut buf = Vec::with_capacity(24 + tenant_id.len() + canonical_target.len());
        buf.extend_from_slice(b"palisade-agg-v1\0");
        buf.extend_from_slice(tenant_id.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&request_type.code().to_be_bytes());
        buf.push(0);
        buf.extend_from_slice(canonical_target.as_bytes());
        let digest = crypto::sha256(&buf);
        Self(hex_lower(&digest))
    }

    /// Returns the hex string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AggregationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical approval request entity (#139).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// UUIDv7 identifier.
    pub id: String,
    /// Per-tenant human-friendly sequence number (e.g. `REQ-000123`).
    pub number: String,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Submitting computer identifier.
    pub computer_id: String,
    /// Computer group ID at submission time.
    pub computer_group_id: String,
    /// Agent version string.
    pub agent_version: String,
    /// Active policy identifier.
    pub policy_id: String,
    /// Active policy version.
    pub policy_version: u64,
    /// Blocking rule ID, if applicable.
    pub rule_id: Option<String>,
    /// Link to the E02 decision trace, if recorded.
    pub decision_trace_ref: Option<String>,
    /// Kind of access requested.
    pub request_type: RequestType,
    /// Current lifecycle state.
    pub status: RequestStatus,
    /// Optimistic concurrency revision incremented on every transition.
    pub revision: u64,
    /// Request urgency.
    pub priority: RequestPriority,
    /// Cross-device deduplication/grouping key.
    pub aggregation_key: AggregationKey,
    /// End-user identity.
    pub requester: RequesterIdentity,
    /// Endpoint metadata.
    pub device: DeviceContext,
    /// File identity evidence snapshot (when file-backed).
    pub file_identity: Option<FileIdentitySnapshot>,
    /// Process context snapshot.
    pub process_context: Option<ProcessContextSnapshot>,
    /// End-user justification text.
    pub reason: String,
    /// Number of times the user submitted for this key within the dedupe window.
    pub submit_count: u32,
    /// Approver who currently holds a soft-claim, if any.
    pub claimed_by: Option<String>,
    /// Soft-claim expiry (Unix seconds UTC).
    pub claimed_until_unix_secs: Option<i64>,
    /// Channel used for the decision, once decided.
    pub decided_via: Option<DecidedVia>,
    /// Actor who made the decision, once decided.
    pub decided_by: Option<String>,
    /// Resolution taxonomy recorded on close.
    pub resolution: Option<Resolution>,
    /// Free-text resolution note.
    pub resolution_note: Option<String>,
    /// E8-APG exception-register metadata, if applicable.
    pub exception: Option<ExceptionMeta>,
    /// Link to prior terminal request if this request was reopened.
    pub reopened_from: Option<String>,
    /// Link to prior rejected/expired request if this request was resubmitted.
    pub resubmitted_from: Option<String>,
    /// Legal hold flag suspending automated retention purge.
    pub legal_hold: bool,
    /// Creation timestamp (Unix seconds UTC).
    pub created_at_unix_secs: i64,
    /// Last update timestamp (Unix seconds UTC).
    pub updated_at_unix_secs: i64,
    /// First approver response timestamp (Unix seconds UTC).
    pub first_response_at_unix_secs: Option<i64>,
    /// Resolution timestamp (Unix seconds UTC).
    pub resolved_at_unix_secs: Option<i64>,
}

/// Reason capture mode on the request form (#140).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonMode {
    /// No reason input shown.
    None,
    /// Optional reason input.
    Optional,
    /// Mandatory reason input (default).
    #[default]
    Required,
}

/// Input widget kind for the reason field (#140).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonInput {
    /// Free-text entry.
    #[default]
    FreeText,
    /// Predefined dropdown choices only.
    Dropdown,
    /// Predefined dropdown with an "Other" free-text fallback.
    DropdownPlusOther,
}

/// Visibility / requirement mode for optional form fields (#140).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldMode {
    /// Field is hidden.
    #[default]
    Hidden,
    /// Field is shown and optional.
    Optional,
    /// Field is shown and mandatory.
    Required,
}

/// File attachment mode on the request form (#140).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachFileMode {
    /// Attachment UI hidden.
    #[default]
    Hidden,
    /// User may choose to attach the blocked file.
    Optional,
    /// Attachment is uploaded automatically when within the size limit.
    Forced,
}

/// Custom field input kind (#140).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldType {
    /// Single-line text field.
    Text,
    /// Predefined choice list.
    Select,
    /// Boolean checkbox.
    Checkbox,
}

/// Admin-defined custom field on the request form (max 5, #140).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomFieldDef {
    /// Stable machine key.
    pub key: String,
    /// Localised label.
    pub label: String,
    /// Field widget kind.
    pub field_type: CustomFieldType,
    /// Allowed options when `field_type == CustomFieldType::Select`.
    pub options: Vec<String>,
    /// Whether a value is required.
    pub required: bool,
}

/// Behaviour of an external ticket portal post-request URL (#140).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostRequestUrlMode {
    /// Submit to Palisade and also open the portal URL.
    #[default]
    InAddition,
    /// Open the portal URL instead of an internal approver flow (still recorded as external pending).
    Instead,
}

/// Configuration for redirecting users to an external ticket portal (#140).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostRequestUrlConfig {
    /// Whether the redirect is enabled.
    pub enabled: bool,
    /// URL template supporting `%%placeholder%%` substitutions.
    pub template: String,
    /// Whether plain `http:` is allowed alongside `https:` (off by default).
    pub allow_http: bool,
    /// Whether to submit internally as well or use the external portal instead.
    pub mode: PostRequestUrlMode,
}

/// Server-managed form schema cached by the agent and rendered by the tray (#140).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFormSchema {
    /// Whether user request submission is enabled.
    pub enabled: bool,
    /// Request types users may submit.
    pub types_allowed: Vec<RequestType>,
    /// Reason requirement mode.
    pub reason_mode: ReasonMode,
    /// Reason widget style.
    pub reason_input: ReasonInput,
    /// Predefined reason strings for dropdown modes.
    pub reason_predefined: Vec<String>,
    /// Minimum character count for free-text / "Other" reasons (default 30, max 1000).
    pub reason_min_chars: usize,
    /// Maximum character count for reasons (default 1000, max 4000).
    pub reason_max_chars: usize,
    /// Remember last reason per file hash per user.
    pub reason_remember_per_app: bool,
    /// Email field visibility/requirement.
    pub email_mode: FieldMode,
    /// Remember last email per user.
    pub email_cache: bool,
    /// Phone field visibility/requirement.
    pub phone_mode: FieldMode,
    /// Whether the user may select priority.
    pub priority_selectable: bool,
    /// Whether the user may hint a requested duration.
    pub duration_selectable: bool,
    /// Allowed duration hint labels (e.g. `once`, `1h`, `8h`, `1d`, `7d`, `30d`).
    pub duration_options: Vec<String>,
    /// File attachment mode.
    pub attach_file_mode: AttachFileMode,
    /// Attachment size cap in MiB (default 200).
    pub attach_file_max_mb: u32,
    /// Existing ticket reference field mode.
    pub ticket_ref_mode: FieldMode,
    /// Up to 5 admin-defined custom fields.
    pub custom_fields: Vec<CustomFieldDef>,
    /// Optional external ticket-portal URL redirect configuration.
    pub post_request_url: PostRequestUrlConfig,
}

impl Default for RequestFormSchema {
    fn default() -> Self {
        Self {
            enabled: true,
            types_allowed: vec![
                RequestType::Execute,
                RequestType::Install,
                RequestType::Script,
                RequestType::Library,
            ],
            reason_mode: ReasonMode::Required,
            reason_input: ReasonInput::FreeText,
            reason_predefined: Vec::new(),
            reason_min_chars: DEFAULT_REASON_MIN_CHARS,
            reason_max_chars: DEFAULT_REASON_MAX_CHARS,
            reason_remember_per_app: false,
            email_mode: FieldMode::Optional,
            email_cache: true,
            phone_mode: FieldMode::Hidden,
            priority_selectable: false,
            duration_selectable: false,
            duration_options: vec![
                "once".to_owned(),
                "1h".to_owned(),
                "8h".to_owned(),
                "1d".to_owned(),
                "7d".to_owned(),
                "30d".to_owned(),
            ],
            attach_file_mode: AttachFileMode::Hidden,
            attach_file_max_mb: DEFAULT_ATTACH_MAX_MB,
            ticket_ref_mode: FieldMode::Hidden,
            custom_fields: Vec::new(),
            post_request_url: PostRequestUrlConfig::default(),
        }
    }
}

/// Raw user-entered form values prior to sanitization and validation (#140).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFormValues {
    /// Entered or selected justification text.
    pub reason: String,
    /// Optional contact email.
    pub email: Option<String>,
    /// Optional contact phone.
    pub phone: Option<String>,
    /// Optional user-selected priority.
    pub priority: Option<RequestPriority>,
    /// Optional requested duration hint.
    pub requested_duration: Option<String>,
    /// Optional external ticket reference.
    pub ticket_ref: Option<String>,
    /// Values for admin-defined custom fields keyed by `CustomFieldDef::key`.
    pub custom_fields: BTreeMap<String, String>,
}

/// Validated, NFC-normalised form values ready for wire submission (#140).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedFormValues {
    /// Trimmed, control-character-stripped, NFC-normalised reason.
    pub reason: String,
    /// Trimmed email, if provided.
    pub email: Option<String>,
    /// Trimmed phone, if provided.
    pub phone: Option<String>,
    /// Effective priority (`Normal` when user selection is disabled).
    pub priority: RequestPriority,
    /// Requested duration hint, if allowed and provided.
    pub requested_duration: Option<String>,
    /// External ticket reference, if provided.
    pub ticket_ref: Option<String>,
    /// Validated custom field values.
    pub custom_fields: BTreeMap<String, String>,
}

/// Errors produced when validating a request form submission (#140).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormValidationError {
    /// Request submission is disabled by policy.
    RequestsDisabled,
    /// Submitted request type is not in `types_allowed`.
    TypeNotAllowed(RequestType),
    /// Reason is shorter than `reason_min_chars`.
    ReasonTooShort {
        /// Effective character count after sanitisation.
        actual: usize,
        /// Minimum required character count.
        min: usize,
    },
    /// Selected reason is not one of the configured predefined choices.
    ReasonNotInPredefinedList,
    /// Required email address was missing or malformed.
    InvalidEmail,
    /// Required phone number was missing.
    MissingPhone,
    /// Required ticket reference was missing.
    MissingTicketRef,
    /// Selected duration option is not allowed by policy.
    DisallowedDuration(String),
    /// Required custom field was missing or had an invalid option.
    InvalidCustomField(String),
    /// Form schema itself exceeded the 5-custom-field cap.
    TooManyCustomFields,
}

crate::impl_display_error!(FormValidationError, |s, f| match s {
    Self::RequestsDisabled => f.write_str("approval requests are disabled by policy"),
    Self::TypeNotAllowed(ty) => write!(f, "request type '{}' is not allowed", ty.as_str()),
    Self::ReasonTooShort { actual, min } => {
        write!(f, "reason must be at least {min} characters (got {actual})")
    }
    Self::ReasonNotInPredefinedList => {
        f.write_str("reason must match one of the configured predefined options")
    }
    Self::InvalidEmail => f.write_str("a valid email address is required"),
    Self::MissingPhone => f.write_str("a phone number is required"),
    Self::MissingTicketRef => f.write_str("a ticket reference is required"),
    Self::DisallowedDuration(opt) => write!(f, "requested duration '{opt}' is not allowed"),
    Self::InvalidCustomField(key) => write!(f, "custom field '{key}' is missing or invalid"),
    Self::TooManyCustomFields => f.write_str("form schema defines more than 5 custom fields"),
});

impl RequestFormSchema {
    /// Sanitises a raw reason string per #140: strips control characters,
    /// trims whitespace, normalises to Unicode NFC, and caps at
    /// `min(reason_max_chars, 4000)`.
    #[must_use]
    pub fn sanitize_reason(&self, raw: &str) -> String {
        let cap = self.reason_max_chars.clamp(1, MAX_REASON_MAX_CHARS);
        let filtered: String = raw
            .chars()
            .filter(|c| !c.is_control() || *c == ' ' || *c == '\t' || *c == '\n')
            .collect();
        let normalized: String = filtered.trim().nfc().collect();
        normalized.chars().take(cap).collect()
    }

    /// Validates and sanitises a user's submission against this schema.
    pub fn validate_submission(
        &self,
        request_type: RequestType,
        raw: &RequestFormValues,
    ) -> Result<SanitizedFormValues, FormValidationError> {
        if !self.enabled {
            return Err(FormValidationError::RequestsDisabled);
        }
        if !self.types_allowed.contains(&request_type) {
            return Err(FormValidationError::TypeNotAllowed(request_type));
        }
        if self.custom_fields.len() > MAX_CUSTOM_FIELDS {
            return Err(FormValidationError::TooManyCustomFields);
        }

        let reason = if self.reason_mode == ReasonMode::None {
            String::new()
        } else {
            self.sanitize_reason(&raw.reason)
        };

        let min_chars = self.reason_min_chars.min(MAX_REASON_MIN_CHARS);
        let is_predefined_match = self.reason_predefined.iter().any(|p| p == &reason);

        match self.reason_mode {
            ReasonMode::None => {}
            ReasonMode::Optional => {
                if !reason.is_empty() {
                    validate_reason_rules(
                        self.reason_input,
                        &reason,
                        min_chars,
                        is_predefined_match,
                    )?;
                }
            }
            ReasonMode::Required => {
                validate_reason_rules(self.reason_input, &reason, min_chars, is_predefined_match)?;
            }
        }

        let email = normalize_opt_field(raw.email.as_deref());
        match self.email_mode {
            FieldMode::Hidden => {}
            FieldMode::Optional => {
                if let Some(ref addr) = email
                    && !is_plausible_email(addr)
                {
                    return Err(FormValidationError::InvalidEmail);
                }
            }
            FieldMode::Required => {
                if email.as_deref().is_none_or(|a| !is_plausible_email(a)) {
                    return Err(FormValidationError::InvalidEmail);
                }
            }
        }

        let phone = normalize_opt_field(raw.phone.as_deref());
        if self.phone_mode == FieldMode::Required && phone.is_none() {
            return Err(FormValidationError::MissingPhone);
        }

        let ticket_ref = normalize_opt_field(raw.ticket_ref.as_deref());
        if self.ticket_ref_mode == FieldMode::Required && ticket_ref.is_none() {
            return Err(FormValidationError::MissingTicketRef);
        }

        let priority = if self.priority_selectable {
            raw.priority.unwrap_or_default()
        } else {
            RequestPriority::Normal
        };

        let requested_duration = if self.duration_selectable {
            let opt = normalize_opt_field(raw.requested_duration.as_deref());
            if let Some(ref val) = opt
                && !self.duration_options.is_empty()
                && !self.duration_options.contains(val)
            {
                return Err(FormValidationError::DisallowedDuration(val.clone()));
            }
            opt
        } else {
            None
        };

        let mut custom_fields = BTreeMap::new();
        for def in &self.custom_fields {
            let value = raw
                .custom_fields
                .get(&def.key)
                .map(|v| v.trim().nfc().collect::<String>())
                .filter(|v| !v.is_empty());
            match value {
                None if def.required => {
                    return Err(FormValidationError::InvalidCustomField(def.key.clone()));
                }
                None => {}
                Some(v) => {
                    if def.field_type == CustomFieldType::Select && !def.options.contains(&v) {
                        return Err(FormValidationError::InvalidCustomField(def.key.clone()));
                    }
                    if def.field_type == CustomFieldType::Checkbox && v != "true" && v != "false" {
                        return Err(FormValidationError::InvalidCustomField(def.key.clone()));
                    }
                    custom_fields.insert(def.key.clone(), v);
                }
            }
        }

        Ok(SanitizedFormValues {
            reason,
            email: if self.email_mode == FieldMode::Hidden {
                None
            } else {
                email
            },
            phone: if self.phone_mode == FieldMode::Hidden {
                None
            } else {
                phone
            },
            priority,
            requested_duration,
            ticket_ref: if self.ticket_ref_mode == FieldMode::Hidden {
                None
            } else {
                ticket_ref
            },
            custom_fields,
        })
    }
}

fn validate_reason_rules(
    input: ReasonInput,
    reason: &str,
    min_chars: usize,
    is_predefined_match: bool,
) -> Result<(), FormValidationError> {
    match input {
        ReasonInput::Dropdown => {
            if !is_predefined_match {
                return Err(FormValidationError::ReasonNotInPredefinedList);
            }
        }
        ReasonInput::DropdownPlusOther => {
            if !is_predefined_match {
                let actual = reason.chars().count();
                if actual < min_chars {
                    return Err(FormValidationError::ReasonTooShort {
                        actual,
                        min: min_chars,
                    });
                }
            }
        }
        ReasonInput::FreeText => {
            let actual = reason.chars().count();
            if actual < min_chars {
                return Err(FormValidationError::ReasonTooShort {
                    actual,
                    min: min_chars,
                });
            }
        }
    }
    Ok(())
}

fn normalize_opt_field(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().nfc().collect::<String>())
        .filter(|s| !s.is_empty())
}

fn is_plausible_email(addr: &str) -> bool {
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !addr.chars().any(char::is_whitespace)
}

/// Validates a post-request redirect URL template (#140).
///
/// Rejects `javascript:`, `file:`, `data:`, `vbscript:`, and any scheme other
/// than `https:` (or `http:` only when `allow_http` is true).
pub fn validate_post_request_url_template(
    template: &str,
    allow_http: bool,
) -> Result<(), ApprovalModelError> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Err(ApprovalModelError::MalformedUrlTemplate("empty URL"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ApprovalModelError::MalformedUrlTemplate(
            "control characters not permitted",
        ));
    }
    let Some((scheme, rest)) = trimmed.split_once(':') else {
        return Err(ApprovalModelError::MalformedUrlTemplate(
            "missing URL scheme",
        ));
    };
    let lower_scheme = scheme.to_ascii_lowercase();
    let allowed = match lower_scheme.as_str() {
        "https" => true,
        "http" => allow_http,
        _ => false,
    };
    if !allowed {
        return Err(ApprovalModelError::DisallowedUrlScheme(lower_scheme));
    }
    if !rest.starts_with("//") || rest.len() <= 2 {
        return Err(ApprovalModelError::MalformedUrlTemplate(
            "expected '://' authority",
        ));
    }
    Ok(())
}

/// Substitutes `%%placeholder%%` variables in a validated post-request URL
/// template with URL-encoded values (#140).
pub fn render_post_request_url(
    config: &PostRequestUrlConfig,
    vars: &BTreeMap<&str, &str>,
) -> Result<String, ApprovalModelError> {
    validate_post_request_url_template(&config.template, config.allow_http)?;
    let mut out = String::with_capacity(config.template.len() + 64);
    let mut rest = config.template.trim();
    while let Some(start) = rest.find("%%") {
        let Some((before, after_open)) = rest.split_at_checked(start) else {
            break;
        };
        out.push_str(before);
        let Some(inner_and_rest) = after_open.strip_prefix("%%") else {
            break;
        };
        let Some(end) = inner_and_rest.find("%%") else {
            out.push_str(after_open);
            rest = "";
            break;
        };
        let Some((key, after_key)) = inner_and_rest.split_at_checked(end) else {
            break;
        };
        let val = vars.get(key).copied().unwrap_or("");
        let encoded: String = form_urlencoded::byte_serialize(val.as_bytes()).collect();
        out.push_str(&encoded);
        rest = after_key.strip_prefix("%%").unwrap_or("");
    }
    out.push_str(rest);
    // Re-validate the rendered URL to guarantee substitutions cannot smuggle a bad scheme.
    validate_post_request_url_template(&out, config.allow_http)?;
    Ok(out)
}

/// Agent-to-server request submission message (#140).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitRequest {
    /// Client-generated UUIDv7 for server-side idempotency.
    pub request_uuid: String,
    /// Submitting endpoint identifier.
    pub device_id: String,
    /// Kind of access requested.
    pub request_type: RequestType,
    /// Originating block or prompt event ID (required except for `JitAdmin` / `TemporaryAuditSession`).
    pub block_event_id: Option<String>,
    /// File identity computed by the privileged service.
    pub file_identity: Option<FileIdentitySnapshot>,
    /// Process context captured by the service.
    pub process_context: Option<ProcessContextSnapshot>,
    /// Requesting user identity.
    pub user: RequesterIdentity,
    /// Sanitised form payload.
    pub form: SanitizedFormValues,
    /// Whether the agent intends to upload the blocked file blob.
    pub attach: bool,
    /// Client timestamp (Unix seconds UTC).
    pub client_time_unix_secs: i64,
    /// Policy version active on the endpoint at block time.
    pub policy_version: u64,
}

/// Server-to-agent acknowledgement for a [`SubmitRequest`] (#140).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitRequestAck {
    /// Server-assigned approval request ID.
    pub request_id: String,
    /// Human-friendly request number (`REQ-000123`).
    pub number: String,
    /// Resulting status.
    pub status: RequestStatus,
    /// If deduplicated against an existing open request, its ID.
    pub duplicate_of: Option<String>,
}

/// Kind of grant returned inside a [`RequestStatusUpdate`] (#140, #141).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantKind {
    /// Permanent or expiring policy allow rule.
    PolicyRule,
    /// Armed install window waiting for installer re-run (#123).
    ArmedInstall,
    /// Active install, learning, or audit window.
    TimedWindow,
    /// Elevation or JIT admin grant.
    Elevation,
}

/// One-time token authorizing the service to launch an approved file via "Run Now" (#141, #146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunNowToken {
    /// Opaque random token string.
    pub token: String,
    /// Target file path to launch.
    pub file_path: String,
    /// Lowercase hex SHA-256 the service must re-verify before launch.
    pub expected_sha256: String,
    /// Requesting user SID allowed to trigger this token.
    pub user_sid: String,
    /// Expiry timestamp (Unix seconds UTC; default 15 minutes from issue).
    pub expires_at_unix_secs: i64,
}

/// Grant summary accompanying an approved [`RequestStatusUpdate`] (#140, #141).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantInfo {
    /// Category of grant issued.
    pub kind: GrantKind,
    /// Optional expiry timestamp (Unix seconds UTC).
    pub expires_at_unix_secs: Option<i64>,
    /// Optional one-time Run Now token for approved execute/install requests.
    pub run_now_token: Option<RunNowToken>,
}

/// Server-to-agent status push/poll notification for a request (#140, #146).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestStatusUpdate {
    /// Approval request ID.
    pub request_id: String,
    /// Human-friendly request number (`REQ-000123`).
    pub number: String,
    /// Updated lifecycle status.
    pub status: RequestStatus,
    /// Optional user-facing message rendered from the response template.
    pub message: Option<String>,
    /// Optional grant details when approved.
    pub grant: Option<GrantInfo>,
    /// Update timestamp (Unix seconds UTC).
    pub updated_at_unix_secs: i64,
}

/// End-user request withdrawal message (#140).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawRequest {
    /// Approval request ID to cancel.
    pub request_id: String,
    /// Requesting user SID.
    pub user_sid: String,
    /// Optional user note explaining withdrawal.
    pub reason: Option<String>,
    /// Withdrawal timestamp (Unix seconds UTC).
    pub at_unix_secs: i64,
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&h), Some(&l)) = (DIGITS.get(hi), DIGITS.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_type_numeric_codes_round_trip_and_reject_unknown() {
        for (idx, &ty) in RequestType::ALL.iter().enumerate() {
            let expected = u16::try_from(idx + 1).unwrap();
            assert_eq!(ty.code(), expected);
            assert_eq!(RequestType::from_code(expected).unwrap(), ty);
            let json = serde_json::to_string(&ty).unwrap();
            assert_eq!(json, expected.to_string());
            let decoded: RequestType = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, ty);
        }
        assert_eq!(
            RequestType::from_code(0),
            Err(ApprovalModelError::UnknownRequestType(0))
        );
        assert_eq!(
            RequestType::from_code(99),
            Err(ApprovalModelError::UnknownRequestType(99))
        );
        assert!(serde_json::from_str::<RequestType>("15").is_err());
    }

    #[test]
    fn request_status_numeric_codes_round_trip() {
        assert_eq!(RequestStatus::ALL.len(), 17);
        for (idx, &st) in RequestStatus::ALL.iter().enumerate() {
            let expected = u16::try_from(idx + 1).unwrap();
            assert_eq!(st.code(), expected);
            assert_eq!(RequestStatus::from_code(expected).unwrap(), st);
            let json = serde_json::to_string(&st).unwrap();
            assert_eq!(serde_json::from_str::<RequestStatus>(&json).unwrap(), st);
        }
        assert!(RequestStatus::Rejected.is_terminal());
        assert!(RequestStatus::Fulfilled.is_terminal());
        assert!(RequestStatus::Revoked.is_terminal());
        assert!(!RequestStatus::Pending.is_terminal());
        assert!(!RequestStatus::Approved.is_terminal());
    }

    #[test]
    fn exception_meta_enforces_one_year_e8_review_limit() {
        let now = 1_700_000_000;
        let mut meta = ExceptionMeta {
            scope: ApprovalScope::Computer,
            scope_object_ids: vec!["dev-1".to_owned()],
            justification: "Needed for quarterly accounting export".to_owned(),
            compensating_controls: vec!["containment".to_owned()],
            compensating_controls_note: None,
            risk_before: RiskLevel::Medium,
            risk_after: RiskLevel::Low,
            caveats: None,
            risk_accepted_by: "ciso@example.com".to_owned(),
            review_by_unix_secs: now + 365 * 86_400,
            ticket_ref: Some("INC-42".to_owned()),
            requester_email: Some("alice@example.com".to_owned()),
            approving_manager: Some("mgr@example.com".to_owned()),
        };
        assert!(
            meta.validate(now, ExceptionRegisterMode::Strict, 365)
                .is_ok()
        );

        // 1 second past 1 year must be rejected.
        meta.review_by_unix_secs = now + 365 * 86_400 + 1;
        assert!(matches!(
            meta.validate(now, ExceptionRegisterMode::Strict, 365),
            Err(ApprovalModelError::ReviewDateExceedsLimit { .. })
        ));
        // Even in lenient mode, > 1 year is refused.
        assert!(matches!(
            meta.validate(now, ExceptionRegisterMode::Lenient, 400),
            Err(ApprovalModelError::ReviewDateExceedsLimit { .. })
        ));

        // Missing justification rejected in strict mode, allowed in lenient mode.
        meta.review_by_unix_secs = now + 30 * 86_400;
        meta.justification.clear();
        assert_eq!(
            meta.validate(now, ExceptionRegisterMode::Strict, 365),
            Err(ApprovalModelError::MissingExceptionField("justification"))
        );
        assert!(
            meta.validate(now, ExceptionRegisterMode::Lenient, 365)
                .is_ok()
        );
    }

    #[test]
    fn form_validation_normalizes_and_checks_min_chars() {
        let schema = RequestFormSchema::default();
        let short = RequestFormValues {
            reason: "short".to_owned(),
            ..Default::default()
        };
        assert!(matches!(
            schema.validate_submission(RequestType::Execute, &short),
            Err(FormValidationError::ReasonTooShort { actual: 5, min: 30 })
        ));

        // Decomposed e + combining acute normalizes to 1 NFC char; control chars stripped.
        let valid = RequestFormValues {
            reason: "  \x07Re\u{0301}quired for quarterly payroll reconciliation run  ".to_owned(),
            email: Some("alice@example.com".to_owned()),
            ..Default::default()
        };
        let sanitized = schema
            .validate_submission(RequestType::Execute, &valid)
            .unwrap();
        assert!(!sanitized.reason.contains('\x07'));
        assert!(sanitized.reason.contains('\u{00e9}'));
        assert_eq!(sanitized.email.as_deref(), Some("alice@example.com"));
    }

    #[test]
    fn post_request_url_blocks_dangerous_schemes_and_encodes_vars() {
        assert!(matches!(
            validate_post_request_url_template("javascript:alert(1)", false),
            Err(ApprovalModelError::DisallowedUrlScheme(_))
        ));
        assert!(matches!(
            validate_post_request_url_template("file:///C:/Windows/cmd.exe", false),
            Err(ApprovalModelError::DisallowedUrlScheme(_))
        ));
        assert!(matches!(
            validate_post_request_url_template("data:text/html,<script>", false),
            Err(ApprovalModelError::DisallowedUrlScheme(_))
        ));

        let cfg = PostRequestUrlConfig {
            enabled: true,
            template:
                "https://help.example/new?host=%%hostname%%&file=%%filename%%&req=%%request_id%%"
                    .to_owned(),
            allow_http: false,
            mode: PostRequestUrlMode::InAddition,
        };
        let mut vars = BTreeMap::new();
        vars.insert("hostname", "WS 01");
        vars.insert("filename", "app&x=1.exe");
        vars.insert("request_id", "REQ-000042");
        let rendered = render_post_request_url(&cfg, &vars).unwrap();
        assert_eq!(
            rendered,
            "https://help.example/new?host=WS+01&file=app%26x%3D1.exe&req=REQ-000042"
        );
    }

    #[test]
    fn aggregation_key_is_deterministic_and_case_insensitive_for_sha256() {
        let k1 = AggregationKey::compute_for_file("t1", RequestType::Execute, "AABBCC");
        let k2 = AggregationKey::compute_for_file("t1", RequestType::Execute, "aabbcc");
        let k3 = AggregationKey::compute_for_file("t1", RequestType::Install, "aabbcc");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_eq!(k1.as_str().len(), 64);
    }
}
