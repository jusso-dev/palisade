//! Canonical approval request model, lifecycle state machine, governance
//! controls, challenge/response authorisation codes, and triggered install
//! windows (#121, #123, #139, #140, #141, #142).

#![forbid(unsafe_code)]

pub mod armed_install;
pub mod challenge_response;
pub mod elevation_cr_crypto;
pub mod governance;
pub mod model;
pub mod state_machine;

pub use armed_install::{
    ActiveInstallerSession, ArmedInstall, ArmedInstallError, ArmedInstallEvent,
    NEVER_TRUST_DESCENDANTS, ProcessTrustVerdict, TriggerLaunch, TriggerMatchResult,
};
pub use challenge_response::{
    AllowedGrantPolicy, ChallengeAction, ChallengeAttemptTracker, ChallengeCode, ChallengeContext,
    ChildrenPolicy, CrError, EndpointCrKey, EndpointShortId, GrantPeriod, GrantSpec,
    HelpdeskKeyPair, LockoutDecision, LockoutPolicy, LongRequestPayload, ProactiveGrant,
    ResponseCode, SealedLongRequest, SignedPalGrant, TenantCrKey,
};
pub use governance::{
    ApprovalTimerPolicy, BusinessCalendar, DelegatedDecisionInput, DualControlDecision,
    DualControlPolicy, DualControlState, DualControlTrigger, GovernanceError, PendingReviewAction,
    PendingReviewOutcome, RepeatApprovalDecision, RepeatApprovalMode, RepeatApprovalPolicy,
    RepeatApprovalTracker, RequestFacts, ScheduledTimer, SeparationOfDutiesPolicy, SlaPolicy,
    SlaState, TemporaryApprovalPolicy, TemporaryGrant, TimerKind, TriageAction, TriageCondition,
    TriageEvaluation, TriageMode, TriageRule, TriageRuleSet, WeeklyHours,
};
pub use model::{
    ActorType, AggregationKey, ApprovalMethod, ApprovalModelError, ApprovalRequest,
    ApprovalRequestEvent, ApprovalScope, CustomFieldDef, CustomFieldType, DecidedVia,
    DeviceContext, ExceptionMeta, ExceptionRegisterMode, FieldMode, FileIdentitySnapshot,
    FormValidationError, GrantInfo, GrantKind, PostRequestUrlConfig, PostRequestUrlMode,
    ProcessContextSnapshot, ReasonInput, ReasonMode, ReputationAdvisory, RequestFormSchema,
    RequestFormValues, RequestPriority, RequestStatus, RequestStatusUpdate, RequestType,
    RequesterIdentity, Resolution, RiskLevel, RunNowToken, SanitizedFormValues, SessionKind,
    SubmitRequest, SubmitRequestAck, WithdrawRequest, render_post_request_url,
    validate_post_request_url_template,
};
pub use state_machine::{
    SideEffect, TRANSITIONS, TransitionActor, TransitionError, TransitionOutcome,
    TransitionPermission, TransitionRequest, TransitionRule, reopen_request, transition,
};
