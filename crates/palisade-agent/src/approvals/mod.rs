//! Agent-side approval request queue, local self-approval & prompt-mode
//! engine, active challenge/response grant store, armed-install runtime,
//! Run Now launcher contract, block-storm coalescer, and multi-session
//! notification router (#121, #123, #140, #143, #146).

#![forbid(unsafe_code)]

pub mod queue;
pub mod self_approval;
pub mod session;

pub use queue::{
    BlockEventLedger, BlockRecord, OfflineRequestQueue, QueueConfig, QueueDropEvent, QueueError,
    QueueInsertResult, QueuedRequest, RateLimitError, RateLimitPolicy, SubmissionRateLimiter,
    validate_post_request_url,
};
pub use self_approval::{
    ComplianceTarget, LocalChallenge, LocalChallengeVerifier, OverlayDecision, OverlaySelfEntry,
    PromptDecisionOutcome, ReauthVerifier, SelfApprovalContext, SelfApprovalDenial,
    SelfApprovalEngine, SelfApprovalEvent, SelfApprovalOutcome, SelfApprovalPolicy, TimeoutAction,
    VerificationMethod,
};
pub use session::{
    ActiveCrGrant, ActiveCrGrantStore, ArmedInstallRuntime, BlockStormCoalescer, CoalesceOutput,
    CoalescedBlock, NotificationRouter, NotificationTarget, RunNowError, RunNowLauncher,
    RunNowReceipt, RunNowTokenStore, SessionGrantEvent, SystemBlockRouting,
};
