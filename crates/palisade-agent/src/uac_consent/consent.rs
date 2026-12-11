//! The consent integration seam and broker (#155).
//!
//! # Mechanism
//!
//! The issue weighs three ways to stand in for the native consent prompt:
//!
//! - **(a) Redirecting the consent binary through an IFEO `Debugger`
//!   value.** Rejected: the image-file-execution-options key is a known
//!   persistence and hijack surface, and the redirect breaks whenever the
//!   OS changes how it starts the consent process.
//!   [`ConsentMechanism::IfeoConsentRedirect`] exists only so that
//!   [`check_mechanism`] can refuse it by name.
//! - **(b) A pre-launch broker next to the application information
//!   service.** Chosen. Elevation requests are seen through ETW and through
//!   the policy pre-launch path (#149 Path A) before the native prompt is
//!   shown; for manifested `requireAdministrator` programs started through
//!   `ShellExecute`, the agent's shell hook hands the launch to the broker.
//! - **(c) A credential-provider consent UI.** Kept as a fallback for the
//!   secure-desktop presentation (#156 owns rendering).
//!
//! Some entry points cannot be intercepted before the native prompt
//! ([`ElevationEntry::support`]); those keep the native prompt, governed by
//! `ConsentPromptBehaviorUser` (see [`super::uac_health`]).
//!
//! The mechanism sits behind [`ConsentIntegration`], so an OS update that
//! changes consent internals changes one implementation, with integration
//! tests on each supported build.

use std::fmt;

use palisade_policy::uac_consent::{
    MessageBinding, UacDecision, UacOutcome, UacPolicy, UacRequest,
};

/// How Palisade stands in for the native consent prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConsentMechanism {
    /// The consent binary redirected through an IFEO `Debugger` value.
    /// Always refused.
    IfeoConsentRedirect,
    /// The pre-launch broker (the supported mechanism).
    PreLaunchBroker,
    /// A credential-provider consent UI.
    CredentialProvider,
}

impl ConsentMechanism {
    /// A stable name for events and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IfeoConsentRedirect => "ifeo_consent_redirect",
            Self::PreLaunchBroker => "pre_launch_broker",
            Self::CredentialProvider => "credential_provider",
        }
    }
}

/// Checks that `mechanism` is one Palisade will run.
///
/// # Errors
///
/// [`ConsentError::RejectedMechanism`] for the IFEO redirect.
pub const fn check_mechanism(mechanism: ConsentMechanism) -> Result<(), ConsentError> {
    match mechanism {
        ConsentMechanism::IfeoConsentRedirect => Err(ConsentError::RejectedMechanism),
        ConsentMechanism::PreLaunchBroker | ConsentMechanism::CredentialProvider => Ok(()),
    }
}

/// How an elevation request reached the OS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ElevationEntry {
    /// A manifested `requireAdministrator` program started by `ShellExecute`.
    ManifestedShellExecute,
    /// The native "Run as administrator" verb.
    RunAsVerb,
    /// A shield button in a program that starts an elevated helper.
    ShieldButton,
    /// A Windows Installer package that asks for elevation.
    InstallerPackage,
    /// A COM class activated through the elevation moniker by an arbitrary
    /// program.
    ComElevationMoniker,
    /// A program that calls `CreateProcess` directly on a manifested image
    /// (fails with "elevation required" and never shows a prompt).
    DirectCreateProcess,
}

/// Whether the broker can decide for an entry point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntrySupport {
    /// The broker decides before the native prompt.
    Brokered,
    /// Seen through ETW, but the native prompt is not suppressed: it
    /// keeps the OS behaviour (`ConsentPromptBehaviorUser`).
    ObserveOnly,
    /// Nothing to intercept.
    NotApplicable,
}

impl ElevationEntry {
    /// Whether the broker can decide for this entry point. COM elevation
    /// moniker activations from arbitrary programs are documented as
    /// unsupported: they are observed, not replaced.
    #[must_use]
    pub const fn support(self) -> EntrySupport {
        match self {
            Self::ManifestedShellExecute
            | Self::RunAsVerb
            | Self::ShieldButton
            | Self::InstallerPackage => EntrySupport::Brokered,
            Self::ComElevationMoniker => EntrySupport::ObserveOnly,
            Self::DirectCreateProcess => EntrySupport::NotApplicable,
        }
    }
}

/// The token an elevated launch gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevatedToken {
    /// The full administrative token.
    Full,
    /// A reduced token profile, by name (de-elevation).
    Reduced(String),
}

/// What the OS integration is asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsentAction {
    /// Launch the target with this token; the native prompt is suppressed.
    Launch(ElevatedToken),
    /// Show this message; the native prompt is suppressed.
    ShowMessage(MessageBinding),
}

/// The OS seam: the consent mechanism in use, and the actions it takes.
pub trait ConsentIntegration {
    /// The mechanism this implementation uses.
    fn mechanism(&self) -> ConsentMechanism;

    /// Launches the request's target elevated. Returns the new process ID.
    ///
    /// # Errors
    ///
    /// [`ConsentError::LaunchFailed`] if the OS refused the launch.
    fn launch(
        &mut self,
        request: &UacRequest<'_>,
        token: &ElevatedToken,
    ) -> Result<u32, ConsentError>;

    /// Shows a Palisade message to the user who asked.
    ///
    /// # Errors
    ///
    /// [`ConsentError::MessageFailed`] if it could not be shown.
    fn show_message(&mut self, message: &MessageBinding) -> Result<(), ConsentError>;
}

/// What the broker did with a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrokerOutcome {
    /// The native prompt handles it.
    PassThrough {
        /// Whether that prompt may take an administrator's typed
        /// credentials.
        native_credentials_allowed: bool,
    },
    /// Launched elevated.
    Launched {
        /// The new process ID.
        pid: u32,
        /// The token it got.
        token: ElevatedToken,
        /// Whether the native prompt is shown after Palisade's.
        native_after: bool,
    },
    /// Refused with a message.
    Blocked,
    /// Handed to the approval flow (#158).
    PendingApproval,
    /// Handed to the challenge flow (#159).
    PendingChallenge,
    /// Audit mode: the decision was recorded but not applied.
    Audited(UacOutcome),
}

/// A consent integration failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsentError {
    /// The configured mechanism is the rejected IFEO redirect.
    RejectedMechanism,
    /// The broker cannot decide for this entry point.
    Unsupported(ElevationEntry),
    /// The elevated launch failed.
    LaunchFailed(String),
    /// The message could not be shown.
    MessageFailed(String),
}

impl fmt::Display for ConsentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RejectedMechanism => {
                f.write_str("the IFEO consent redirect is not a supported mechanism")
            }
            Self::Unsupported(entry) => write!(f, "{entry:?} cannot be brokered"),
            Self::LaunchFailed(why) => write!(f, "elevated launch failed: {why}"),
            Self::MessageFailed(why) => write!(f, "message could not be shown: {why}"),
        }
    }
}

impl std::error::Error for ConsentError {}

/// One brokered request and what happened, for the audit event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerRecord {
    /// The policy decision.
    pub decision: UacDecision,
    /// What the broker did.
    pub outcome: BrokerOutcome,
}

/// Turns UAC decisions into launches, messages and hand-offs.
#[derive(Debug)]
pub struct ConsentBroker<I> {
    integration: I,
    enforce: bool,
}

impl<I: ConsentIntegration> ConsentBroker<I> {
    /// A broker over `integration`. With `enforce` off (audit mode), every
    /// request passes to the native prompt and the decision is recorded.
    ///
    /// # Errors
    ///
    /// [`ConsentError::RejectedMechanism`] for the IFEO redirect.
    pub fn new(integration: I, enforce: bool) -> Result<Self, ConsentError> {
        check_mechanism(integration.mechanism())?;
        Ok(Self {
            integration,
            enforce,
        })
    }

    /// The integration, for tests and diagnostics.
    pub const fn integration(&self) -> &I {
        &self.integration
    }

    /// Decides `request` with `policy` and applies the decision.
    ///
    /// # Errors
    ///
    /// [`ConsentError::Unsupported`] when the entry point cannot be
    /// brokered (the caller lets the native prompt run), or the
    /// integration's error.
    pub fn handle(
        &mut self,
        policy: &UacPolicy,
        entry: ElevationEntry,
        request: &UacRequest<'_>,
    ) -> Result<BrokerRecord, ConsentError> {
        if entry.support() != EntrySupport::Brokered {
            return Err(ConsentError::Unsupported(entry));
        }
        let decision = policy.evaluate(request);
        if !self.enforce {
            return Ok(BrokerRecord {
                outcome: BrokerOutcome::Audited(decision.outcome.clone()),
                decision,
            });
        }
        let outcome = match &decision.outcome {
            UacOutcome::Native => BrokerOutcome::PassThrough {
                native_credentials_allowed: decision.native_credentials_allowed,
            },
            UacOutcome::Elevate { reduced_profile } => {
                let token = reduced_profile
                    .clone()
                    .map_or(ElevatedToken::Full, ElevatedToken::Reduced);
                let pid = self.integration.launch(request, &token)?;
                BrokerOutcome::Launched {
                    pid,
                    token,
                    native_after: decision.show_native_after,
                }
            }
            UacOutcome::Block => {
                self.notify(&decision)?;
                BrokerOutcome::Blocked
            }
            UacOutcome::Request => {
                self.notify(&decision)?;
                BrokerOutcome::PendingApproval
            }
            UacOutcome::Challenge => {
                self.notify(&decision)?;
                BrokerOutcome::PendingChallenge
            }
        };
        Ok(BrokerRecord { decision, outcome })
    }

    fn notify(&mut self, decision: &UacDecision) -> Result<(), ConsentError> {
        match &decision.message {
            Some(message) => self.integration.show_message(message),
            None => Ok(()),
        }
    }
}

/// Whether a decision means the native prompt must not appear.
#[must_use]
pub const fn suppresses_native(outcome: &BrokerOutcome) -> bool {
    match outcome {
        BrokerOutcome::PassThrough { .. } | BrokerOutcome::Audited(_) => false,
        BrokerOutcome::Launched { native_after, .. } => !*native_after,
        BrokerOutcome::Blocked
        | BrokerOutcome::PendingApproval
        | BrokerOutcome::PendingChallenge => true,
    }
}
