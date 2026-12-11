//! Pure, deterministic evaluation, validation, and posture assessment for
//! developer subsystems, containers, and desktop hypervisors (#170).
//!
//! Every function here is pure: all facts, exception records, and trusted
//! timestamps are supplied by the caller (ADR 0003).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::dev_subsystems::model::{
    AllowContainerRuntime, AllowDesktopHypervisor, AllowLinuxSubsystem, CompensatingControls,
    ComponentKind, DEFAULT_CONTAINER_CLIS, DEFAULT_HYPERVISOR_BINARIES,
    DEFAULT_LINUX_SUBSYSTEM_HOSTS, DEFAULT_LINUX_SUBSYSTEM_LAUNCHERS,
    DEFAULT_LINUX_SUBSYSTEM_MANAGER_DLLS, DevSubsystemPolicy, DrvfsMountPolicy, FeatureAssessment,
    ISM_CONTROLS, LintCode, LintFinding, LintSeverity, OptionalFeatureKind, PolicyLintReport,
    SignedProductMatcher, SiloStance, SubsystemCategory, SubsystemContainmentProfile, WslConfCheck,
};
use crate::exceptions::{ExceptionKind, ExceptionRecord, RiskLevel};
use crate::model::Timestamp;

/// Facts supplied for evaluating one process launch or image load against
/// [`DevSubsystemPolicy`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemRequest {
    /// Whether the endpoint belongs to a developer device group.
    pub device_is_dev: bool,
    /// Whether OS developer mode is currently active on the endpoint.
    pub dev_mode_active: bool,
    /// Launching user's SID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Launching user's group SIDs or group names.
    #[serde(default)]
    pub user_groups: Vec<String>,
    /// Full image path of the binary or DLL.
    pub image_path: String,
    /// File name of the binary or DLL (e.g. `"wsl.exe"`, `"lxssmanager.dll"`).
    pub file_name: String,
    /// PE `OriginalFileName` version resource, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    /// Authenticode signer publisher, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE `ProductName`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Whether the Authenticode signature chain is trusted.
    pub signer_trusted: bool,
    /// `true` when evaluating a DLL image load (e.g. `lxssmanager.dll`).
    pub is_image_load: bool,
    /// File name of the immediate parent process, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_file_name: Option<String>,
    /// Explicit signal that a Windows binary was started through Linux-subsystem interop.
    pub interop_from_linux_subsystem: bool,
    /// Process-isolated Windows container silo identifier, if inside a silo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    /// Optional component classification supplied by the caller/inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_hint: Option<ComponentKind>,
}

/// Top-level verdict produced by [`evaluate_subsystem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionVerdict {
    /// Block execution or image load.
    Deny,
    /// Allow execution with an attached containment profile and exception record.
    AllowContained,
    /// Windows binary launched through Linux-subsystem interop: NOT exempted;
    /// hand to standard Windows application control evaluation.
    EvaluateWindowsPolicy,
    /// Process running inside a process-isolated Windows container silo:
    /// evaluated against the separate container rule set.
    EvaluateContainerRuleSet,
    /// Not a developer subsystem component or container silo; standard host policy applies.
    NotApplicable,
}

/// Machine-readable reason accompanying a [`SubsystemDecision`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    /// Blocked by default baseline policy (ISM-1544 / ISM-0846).
    BaselineBlocklist,
    /// Developer allow pattern for this subsystem is disabled.
    SubsystemNotPermitted,
    /// Policy requires active OS developer mode (`require_dev_mode: true`).
    DevModeRequired,
    /// User/group is not in the allow pattern's permitted principals.
    PrincipalNotAllowed,
    /// No active, valid exception record covers this allowance.
    ExceptionRequired,
    /// Binary is untrusted or does not match any allowed publisher+product.
    UntrustedOrUnmatchedRuntime,
    /// Permitted by an active, governed developer allow pattern.
    AllowedByDevProfile,
    /// Interop-launched Windows binary must still be evaluated by host Windows policy.
    InteropBinaryRequiresHostPolicy,
    /// Process-isolated container silo allowed by container rule set.
    ContainerSiloAllowed,
    /// Process-isolated container silo audited by container rule set.
    ContainerSiloAudited,
    /// Process-isolated container silo denied by container rule set.
    ContainerSiloDenied,
    /// Subject is not a subsystem component, interop child, or container silo process.
    NotASubsystemComponent,
}

/// Complete, explainable result of evaluating a [`SubsystemRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemDecision {
    /// Verdict for this request.
    pub verdict: DecisionVerdict,
    /// Machine-readable reason.
    pub reason: DecisionReason,
    /// Matched subsystem category, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<SubsystemCategory>,
    /// Matched component role, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<ComponentKind>,
    /// Attached containment profile when allowed or inherited by interop children.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment: Option<SubsystemContainmentProfile>,
    /// Exception record ID authorising this decision, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
    /// Compensating-control guidance attached to governed allows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensating_controls: Option<CompensatingControls>,
    /// Container silo ID when evaluated in process-isolated container context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    /// Container rule set ID when evaluated in container silo context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_rule_set_id: Option<String>,
    /// `true` when an interop-launched Windows binary is explicitly delegated
    /// to standard Windows application control.
    pub interop_host_evaluated: bool,
    /// User-facing Palisade message explaining the decision.
    pub message: String,
    /// Associated ISM control references.
    pub ism_controls: Vec<String>,
}

fn ism_vec() -> Vec<String> {
    ISM_CONTROLS.iter().map(|s| (*s).to_owned()).collect()
}

fn matches_any_name(request: &SubsystemRequest, names: &[&str]) -> bool {
    let fname = request.file_name.trim();
    let orig = request.original_file_name.as_deref().map(str::trim);
    names.iter().any(|candidate| {
        fname.eq_ignore_ascii_case(candidate)
            || orig.is_some_and(|o| o.eq_ignore_ascii_case(candidate))
    })
}

fn matches_any_owned(request: &SubsystemRequest, names: &[String]) -> bool {
    let fname = request.file_name.trim();
    let orig = request.original_file_name.as_deref().map(str::trim);
    names.iter().any(|candidate| {
        let c = candidate.trim();
        !c.is_empty()
            && (fname.eq_ignore_ascii_case(c) || orig.is_some_and(|o| o.eq_ignore_ascii_case(c)))
    })
}

fn is_linux_subsystem_parent(parent: Option<&str>) -> bool {
    let Some(p) = parent.map(str::trim) else {
        return false;
    };
    DEFAULT_LINUX_SUBSYSTEM_HOSTS
        .iter()
        .chain(DEFAULT_LINUX_SUBSYSTEM_LAUNCHERS.iter())
        .any(|host| p.eq_ignore_ascii_case(host))
}

/// Classifies `request` into a [`ComponentKind`] when it targets a Linux
/// subsystem component, container runtime, or desktop hypervisor.
#[must_use]
pub fn classify_component(
    policy: &DevSubsystemPolicy,
    request: &SubsystemRequest,
) -> Option<ComponentKind> {
    if request.is_image_load && matches_any_name(request, DEFAULT_LINUX_SUBSYSTEM_MANAGER_DLLS) {
        return Some(ComponentKind::LinuxManagerDll);
    }
    if matches_any_name(request, DEFAULT_LINUX_SUBSYSTEM_LAUNCHERS) {
        return Some(ComponentKind::LinuxLauncher);
    }
    if matches_any_name(request, DEFAULT_LINUX_SUBSYSTEM_HOSTS) {
        return Some(ComponentKind::LinuxHost);
    }
    if let Some(hint) = request.component_hint {
        return Some(hint);
    }
    if matches_any_name(request, DEFAULT_CONTAINER_CLIS)
        || matches_any_owned(request, &policy.extra_blocked_container_clis)
    {
        return Some(ComponentKind::ContainerCli);
    }
    if matches_any_name(request, DEFAULT_HYPERVISOR_BINARIES)
        || matches_any_owned(request, &policy.extra_blocked_hypervisor_binaries)
    {
        return Some(ComponentKind::HypervisorManager);
    }
    if let (Some(pub_name), Some(prod_name)) =
        (request.publisher.as_deref(), request.product.as_deref())
    {
        for matcher in &policy.allow_container_runtime.runtimes {
            let candidate = matcher
                .allowed_components
                .first()
                .copied()
                .unwrap_or(ComponentKind::ContainerCli);
            if matcher.matches(pub_name, prod_name, candidate) {
                return Some(candidate);
            }
        }
        for matcher in &policy.allow_desktop_hypervisor.hypervisors {
            let candidate = matcher
                .allowed_components
                .first()
                .copied()
                .unwrap_or(ComponentKind::HypervisorManager);
            if matcher.matches(pub_name, prod_name, candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn principal_allowed(allowed: &[String], request: &SubsystemRequest) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let sid_ok = request.user_sid.as_deref().is_some_and(|sid| {
        allowed
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(sid.trim()))
    });
    let grp_ok = request.user_groups.iter().any(|g| {
        allowed
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(g.trim()))
    });
    sid_ok || grp_ok
}

fn find_active_exception<'a>(
    exception_id: Option<&str>,
    exceptions: &'a [ExceptionRecord],
    now: Timestamp,
    require_blocklist_kind: bool,
) -> Option<&'a ExceptionRecord> {
    let wanted = exception_id.map(str::trim).filter(|s| !s.is_empty())?;
    exceptions.iter().find(|rec| {
        rec.id == wanted
            && rec.validate().is_ok()
            && rec.is_active_at(now)
            && (!require_blocklist_kind || rec.kind == ExceptionKind::BlocklistExemption)
    })
}

fn deny_decision(
    reason: DecisionReason,
    category: SubsystemCategory,
    component: Option<ComponentKind>,
    message: impl Into<String>,
) -> SubsystemDecision {
    SubsystemDecision {
        verdict: DecisionVerdict::Deny,
        reason,
        category: Some(category),
        component,
        containment: None,
        exception_id: None,
        compensating_controls: None,
        container_id: None,
        container_rule_set_id: None,
        interop_host_evaluated: false,
        message: message.into(),
        ism_controls: ism_vec(),
    }
}

fn evaluate_container_silo(
    policy: &DevSubsystemPolicy,
    request: &SubsystemRequest,
    container_id: &str,
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> SubsystemDecision {
    let silo = &policy.allow_container_runtime.silo_policy;
    if !request.device_is_dev || !policy.allow_container_runtime.enabled {
        return SubsystemDecision {
            verdict: DecisionVerdict::Deny,
            reason: DecisionReason::ContainerSiloDenied,
            category: Some(SubsystemCategory::ContainerRuntime),
            component: None,
            containment: None,
            exception_id: None,
            compensating_controls: None,
            container_id: Some(container_id.to_owned()),
            container_rule_set_id: Some(silo.rule_set_id.clone()),
            interop_host_evaluated: false,
            message: format!(
                "Palisade blocked process-isolated container silo '{container_id}': container runtime allowance is not active."
            ),
            ism_controls: ism_vec(),
        };
    }

    let Some(exc) = find_active_exception(
        policy.allow_container_runtime.exception_id.as_deref(),
        exceptions,
        now,
        false,
    ) else {
        return SubsystemDecision {
            verdict: DecisionVerdict::Deny,
            reason: DecisionReason::ExceptionRequired,
            category: Some(SubsystemCategory::ContainerRuntime),
            component: None,
            containment: None,
            exception_id: None,
            compensating_controls: None,
            container_id: Some(container_id.to_owned()),
            container_rule_set_id: Some(silo.rule_set_id.clone()),
            interop_host_evaluated: false,
            message: format!(
                "Palisade blocked container silo '{container_id}': an active exception record is required."
            ),
            ism_controls: ism_vec(),
        };
    };

    let publisher_allowed = request.signer_trusted
        && request.publisher.as_deref().is_some_and(|pub_name| {
            silo.allowed_publishers
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(pub_name.trim()))
        });

    let (verdict, reason, msg) = match silo.stance {
        SiloStance::DenyByDefault => {
            if publisher_allowed {
                (
                    DecisionVerdict::EvaluateContainerRuleSet,
                    DecisionReason::ContainerSiloAllowed,
                    format!(
                        "Container silo '{container_id}' process allowed by container rule set '{}'.",
                        silo.rule_set_id
                    ),
                )
            } else {
                (
                    DecisionVerdict::Deny,
                    DecisionReason::ContainerSiloDenied,
                    format!(
                        "Palisade blocked untrusted binary '{}' inside container silo '{container_id}' (rule set '{}').",
                        request.file_name, silo.rule_set_id
                    ),
                )
            }
        }
        SiloStance::AuditOnly => (
            DecisionVerdict::EvaluateContainerRuleSet,
            DecisionReason::ContainerSiloAudited,
            format!(
                "Container silo '{container_id}' process audited under container rule set '{}'.",
                silo.rule_set_id
            ),
        ),
        SiloStance::AllowSigned => {
            if request.signer_trusted {
                (
                    DecisionVerdict::EvaluateContainerRuleSet,
                    DecisionReason::ContainerSiloAllowed,
                    format!(
                        "Signed binary '{}' allowed inside container silo '{container_id}' (rule set '{}').",
                        request.file_name, silo.rule_set_id
                    ),
                )
            } else {
                (
                    DecisionVerdict::Deny,
                    DecisionReason::ContainerSiloDenied,
                    format!(
                        "Palisade blocked unsigned binary '{}' inside container silo '{container_id}' (rule set '{}').",
                        request.file_name, silo.rule_set_id
                    ),
                )
            }
        }
    };

    SubsystemDecision {
        verdict,
        reason,
        category: Some(SubsystemCategory::ContainerRuntime),
        component: None,
        containment: Some(policy.allow_container_runtime.containment_profile.clone()),
        exception_id: Some(exc.id.clone()),
        compensating_controls: Some(policy.allow_container_runtime.compensating_controls.clone()),
        container_id: Some(container_id.to_owned()),
        container_rule_set_id: Some(silo.rule_set_id.clone()),
        interop_host_evaluated: false,
        message: msg,
        ism_controls: ism_vec(),
    }
}

fn evaluate_linux_subsystem(
    cfg: &AllowLinuxSubsystem,
    request: &SubsystemRequest,
    component: ComponentKind,
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> SubsystemDecision {
    if !request.device_is_dev {
        return deny_decision(
            DecisionReason::BaselineBlocklist,
            SubsystemCategory::LinuxSubsystem,
            Some(component),
            format!(
                "Palisade blocked Linux subsystem component '{}' on a non-developer device (ISM-1544).",
                request.file_name
            ),
        );
    }
    if !cfg.enabled {
        return deny_decision(
            DecisionReason::SubsystemNotPermitted,
            SubsystemCategory::LinuxSubsystem,
            Some(component),
            format!(
                "Palisade blocked Linux subsystem component '{}': allow_linux_subsystem is disabled.",
                request.file_name
            ),
        );
    }
    if cfg.require_dev_mode && !request.dev_mode_active {
        return deny_decision(
            DecisionReason::DevModeRequired,
            SubsystemCategory::LinuxSubsystem,
            Some(component),
            format!(
                "Palisade blocked Linux subsystem component '{}': active developer mode is required.",
                request.file_name
            ),
        );
    }
    if !principal_allowed(&cfg.allowed_principals, request) {
        return deny_decision(
            DecisionReason::PrincipalNotAllowed,
            SubsystemCategory::LinuxSubsystem,
            Some(component),
            format!(
                "Palisade blocked Linux subsystem component '{}': user is not in allowed_principals.",
                request.file_name
            ),
        );
    }
    let Some(exc) = find_active_exception(cfg.exception_id.as_deref(), exceptions, now, true)
    else {
        return deny_decision(
            DecisionReason::ExceptionRequired,
            SubsystemCategory::LinuxSubsystem,
            Some(component),
            format!(
                "Palisade blocked Linux subsystem component '{}': an active blocklist-exemption record is required (ISM-1544).",
                request.file_name
            ),
        );
    };

    SubsystemDecision {
        verdict: DecisionVerdict::AllowContained,
        reason: DecisionReason::AllowedByDevProfile,
        category: Some(SubsystemCategory::LinuxSubsystem),
        component: Some(component),
        containment: Some(cfg.containment_profile.clone()),
        exception_id: Some(exc.id.clone()),
        compensating_controls: Some(cfg.compensating_controls.clone()),
        container_id: None,
        container_rule_set_id: None,
        interop_host_evaluated: false,
        message: format!(
            "Linux subsystem component '{}' allowed with containment profile '{}' under exception '{}'.",
            request.file_name, cfg.containment_profile.profile_id, exc.id
        ),
        ism_controls: ism_vec(),
    }
}

fn matches_signed_product(
    matchers: &[SignedProductMatcher],
    request: &SubsystemRequest,
    component: ComponentKind,
) -> bool {
    if !request.signer_trusted {
        return false;
    }
    let (Some(pub_name), Some(prod_name)) =
        (request.publisher.as_deref(), request.product.as_deref())
    else {
        return false;
    };
    matchers
        .iter()
        .any(|m| m.matches(pub_name, prod_name, component))
}

fn evaluate_container_runtime(
    cfg: &AllowContainerRuntime,
    request: &SubsystemRequest,
    component: ComponentKind,
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> SubsystemDecision {
    if !request.device_is_dev {
        return deny_decision(
            DecisionReason::BaselineBlocklist,
            SubsystemCategory::ContainerRuntime,
            Some(component),
            format!(
                "Palisade blocked container runtime binary '{}' on a non-developer device.",
                request.file_name
            ),
        );
    }
    if !cfg.enabled {
        return deny_decision(
            DecisionReason::SubsystemNotPermitted,
            SubsystemCategory::ContainerRuntime,
            Some(component),
            format!(
                "Palisade blocked container runtime binary '{}': allow_container_runtime is disabled.",
                request.file_name
            ),
        );
    }
    if cfg.require_dev_mode && !request.dev_mode_active {
        return deny_decision(
            DecisionReason::DevModeRequired,
            SubsystemCategory::ContainerRuntime,
            Some(component),
            format!(
                "Palisade blocked container runtime binary '{}': active developer mode is required.",
                request.file_name
            ),
        );
    }
    if !principal_allowed(&cfg.allowed_principals, request) {
        return deny_decision(
            DecisionReason::PrincipalNotAllowed,
            SubsystemCategory::ContainerRuntime,
            Some(component),
            format!(
                "Palisade blocked container runtime binary '{}': user is not in allowed_principals.",
                request.file_name
            ),
        );
    }
    let Some(exc) = find_active_exception(cfg.exception_id.as_deref(), exceptions, now, false)
    else {
        return deny_decision(
            DecisionReason::ExceptionRequired,
            SubsystemCategory::ContainerRuntime,
            Some(component),
            format!(
                "Palisade blocked container runtime binary '{}': an active exception record is required.",
                request.file_name
            ),
        );
    };
    if !matches_signed_product(&cfg.runtimes, request, component) {
        return deny_decision(
            DecisionReason::UntrustedOrUnmatchedRuntime,
            SubsystemCategory::ContainerRuntime,
            Some(component),
            format!(
                "Palisade blocked container runtime binary '{}': signer publisher and product do not match an allowed runtime.",
                request.file_name
            ),
        );
    }

    SubsystemDecision {
        verdict: DecisionVerdict::AllowContained,
        reason: DecisionReason::AllowedByDevProfile,
        category: Some(SubsystemCategory::ContainerRuntime),
        component: Some(component),
        containment: Some(cfg.containment_profile.clone()),
        exception_id: Some(exc.id.clone()),
        compensating_controls: Some(cfg.compensating_controls.clone()),
        container_id: None,
        container_rule_set_id: None,
        interop_host_evaluated: false,
        message: format!(
            "Container runtime binary '{}' allowed with containment profile '{}' under exception '{}'.",
            request.file_name, cfg.containment_profile.profile_id, exc.id
        ),
        ism_controls: ism_vec(),
    }
}

fn evaluate_desktop_hypervisor(
    cfg: &AllowDesktopHypervisor,
    request: &SubsystemRequest,
    component: ComponentKind,
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> SubsystemDecision {
    if !request.device_is_dev {
        return deny_decision(
            DecisionReason::BaselineBlocklist,
            SubsystemCategory::DesktopHypervisor,
            Some(component),
            format!(
                "Palisade blocked desktop hypervisor binary '{}' on a non-developer device.",
                request.file_name
            ),
        );
    }
    if !cfg.enabled {
        return deny_decision(
            DecisionReason::SubsystemNotPermitted,
            SubsystemCategory::DesktopHypervisor,
            Some(component),
            format!(
                "Palisade blocked desktop hypervisor binary '{}': allow_desktop_hypervisor is disabled.",
                request.file_name
            ),
        );
    }
    if cfg.require_dev_mode && !request.dev_mode_active {
        return deny_decision(
            DecisionReason::DevModeRequired,
            SubsystemCategory::DesktopHypervisor,
            Some(component),
            format!(
                "Palisade blocked desktop hypervisor binary '{}': active developer mode is required.",
                request.file_name
            ),
        );
    }
    if !principal_allowed(&cfg.allowed_principals, request) {
        return deny_decision(
            DecisionReason::PrincipalNotAllowed,
            SubsystemCategory::DesktopHypervisor,
            Some(component),
            format!(
                "Palisade blocked desktop hypervisor binary '{}': user is not in allowed_principals.",
                request.file_name
            ),
        );
    }
    let Some(exc) = find_active_exception(cfg.exception_id.as_deref(), exceptions, now, false)
    else {
        return deny_decision(
            DecisionReason::ExceptionRequired,
            SubsystemCategory::DesktopHypervisor,
            Some(component),
            format!(
                "Palisade blocked desktop hypervisor binary '{}': an active exception record is required.",
                request.file_name
            ),
        );
    };
    if !matches_signed_product(&cfg.hypervisors, request, component) {
        return deny_decision(
            DecisionReason::UntrustedOrUnmatchedRuntime,
            SubsystemCategory::DesktopHypervisor,
            Some(component),
            format!(
                "Palisade blocked desktop hypervisor binary '{}': signer publisher and product do not match an allowed hypervisor.",
                request.file_name
            ),
        );
    }

    SubsystemDecision {
        verdict: DecisionVerdict::AllowContained,
        reason: DecisionReason::AllowedByDevProfile,
        category: Some(SubsystemCategory::DesktopHypervisor),
        component: Some(component),
        containment: Some(cfg.containment_profile.clone()),
        exception_id: Some(exc.id.clone()),
        compensating_controls: Some(cfg.compensating_controls.clone()),
        container_id: None,
        container_rule_set_id: None,
        interop_host_evaluated: false,
        message: format!(
            "Desktop hypervisor binary '{}' allowed with containment profile '{}' under exception '{}'.",
            request.file_name, cfg.containment_profile.profile_id, exc.id
        ),
        ism_controls: ism_vec(),
    }
}

/// Evaluates `request` against `policy` and active `exceptions` at trusted
/// time `now`.
///
/// Evaluation order:
/// 1. Process-isolated Windows container silo (`container_id` non-empty) ->
///    routed to the separate container rule set.
/// 2. Classified Linux-subsystem, container-runtime, or desktop-hypervisor
///    component -> denied on non-developer devices, or governed allow with
///    containment + active exception on developer devices.
/// 3. Windows binary launched through Linux-subsystem interop (explicit flag
///    or parent is a Linux-subsystem host) -> never exempted; explicitly
///    delegated to standard Windows application control
///    ([`DecisionVerdict::EvaluateWindowsPolicy`]).
/// 4. Any other host binary -> [`DecisionVerdict::NotApplicable`].
#[must_use]
pub fn evaluate_subsystem(
    policy: &DevSubsystemPolicy,
    request: &SubsystemRequest,
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> SubsystemDecision {
    if let Some(cid) = request
        .container_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return evaluate_container_silo(policy, request, cid, exceptions, now);
    }

    if let Some(component) = classify_component(policy, request) {
        return match component.category() {
            SubsystemCategory::LinuxSubsystem => evaluate_linux_subsystem(
                &policy.allow_linux_subsystem,
                request,
                component,
                exceptions,
                now,
            ),
            SubsystemCategory::ContainerRuntime => evaluate_container_runtime(
                &policy.allow_container_runtime,
                request,
                component,
                exceptions,
                now,
            ),
            SubsystemCategory::DesktopHypervisor => evaluate_desktop_hypervisor(
                &policy.allow_desktop_hypervisor,
                request,
                component,
                exceptions,
                now,
            ),
        };
    }

    if request.interop_from_linux_subsystem
        || is_linux_subsystem_parent(request.parent_file_name.as_deref())
    {
        let containment = policy
            .allow_linux_subsystem
            .enabled
            .then(|| policy.allow_linux_subsystem.containment_profile.clone());
        return SubsystemDecision {
            verdict: DecisionVerdict::EvaluateWindowsPolicy,
            reason: DecisionReason::InteropBinaryRequiresHostPolicy,
            category: Some(SubsystemCategory::LinuxSubsystem),
            component: None,
            containment,
            exception_id: None,
            compensating_controls: None,
            container_id: None,
            container_rule_set_id: None,
            interop_host_evaluated: true,
            message: format!(
                "Windows binary '{}' launched via Linux-subsystem interop remains subject to Windows application control policy.",
                request.file_name
            ),
            ism_controls: ism_vec(),
        };
    }

    SubsystemDecision {
        verdict: DecisionVerdict::NotApplicable,
        reason: DecisionReason::NotASubsystemComponent,
        category: None,
        component: None,
        containment: None,
        exception_id: None,
        compensating_controls: None,
        container_id: None,
        container_rule_set_id: None,
        interop_host_evaluated: false,
        message: "Binary is not a developer subsystem component.".to_owned(),
        ism_controls: Vec::new(),
    }
}

/// Parses a Linux distribution's `/etc/wsl.conf` and verifies it against
/// `block_interop_exec` (`[interop] enabled=false`) and `drvfs`
/// (`[automount] options="metadata,noexec"`).
#[must_use]
pub fn check_wsl_conf(
    content: &str,
    block_interop_exec: bool,
    drvfs: &DrvfsMountPolicy,
) -> WslConfCheck {
    let mut section = String::new();
    let mut interop_disabled = false;
    let mut drvfs_metadata = false;
    let mut drvfs_noexec = false;

    for raw_line in content.lines() {
        let stripped = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        if let Some(inner) = stripped.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = inner.trim().to_ascii_lowercase();
            continue;
        }
        let Some((key, val)) = stripped.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim().trim_matches('"').trim_matches('\'').trim();

        if section == "interop" && key == "enabled" {
            interop_disabled = val.eq_ignore_ascii_case("false") || val == "0";
        } else if section == "automount" && key == "options" {
            for opt in val.split(',') {
                let opt = opt.trim().to_ascii_lowercase();
                if opt == "metadata" {
                    drvfs_metadata = true;
                } else if opt == "noexec" {
                    drvfs_noexec = true;
                }
            }
        }
    }

    let mut issues = Vec::new();
    if block_interop_exec && !interop_disabled {
        issues.push(
            "Missing [interop] enabled=false in /etc/wsl.conf (Windows-binary interop remains enabled)."
                .to_owned(),
        );
    }
    if drvfs.require_metadata && !drvfs_metadata {
        issues.push("Missing 'metadata' in [automount] options in /etc/wsl.conf.".to_owned());
    }
    if drvfs.require_noexec && !drvfs_noexec {
        issues.push("Missing 'noexec' in [automount] options in /etc/wsl.conf.".to_owned());
    }

    let mut mount_opts = Vec::new();
    if drvfs.require_metadata {
        mount_opts.push("metadata");
    }
    if drvfs.require_noexec {
        mount_opts.push("noexec");
    }
    let mut snippet = String::new();
    if block_interop_exec {
        snippet.push_str("[interop]\nenabled = false\n");
    }
    if !mount_opts.is_empty() {
        if !snippet.is_empty() {
            snippet.push('\n');
        }
        snippet.push_str("[automount]\noptions = \"");
        snippet.push_str(&mount_opts.join(","));
        snippet.push_str("\"\n");
    }

    WslConfCheck {
        interop_disabled,
        drvfs_metadata,
        drvfs_noexec,
        compliant: issues.is_empty(),
        issues,
        recommended_snippet: snippet,
    }
}

fn push_finding(
    findings: &mut Vec<LintFinding>,
    severity: LintSeverity,
    code: LintCode,
    message: impl Into<String>,
) {
    findings.push(LintFinding {
        severity,
        code,
        message: message.into(),
        ism_controls: ism_vec(),
    });
}

fn validate_matchers(
    findings: &mut Vec<LintFinding>,
    matchers: &[SignedProductMatcher],
    empty_code: LintCode,
    label: &str,
) {
    if matchers.is_empty() {
        push_finding(
            findings,
            LintSeverity::Error,
            empty_code,
            format!("{label} is enabled but configures no publisher+product matchers."),
        );
    }
    for m in matchers {
        if m.publisher.trim().is_empty() || m.product.trim().is_empty() {
            push_finding(
                findings,
                LintSeverity::Error,
                LintCode::InvalidSignedProductMatcher,
                format!("{label} matcher requires both non-empty publisher and product."),
            );
        }
    }
}

/// Validates `policy` against `exceptions` at trusted instant `now` and returns
/// all lint errors and warnings.
#[must_use]
pub fn validate_policy(
    policy: &DevSubsystemPolicy,
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> PolicyLintReport {
    let mut findings = Vec::new();

    if policy.allow_linux_subsystem.enabled {
        let cfg = &policy.allow_linux_subsystem;
        if !cfg.evaluate_interop_windows_binaries {
            push_finding(
                findings.as_mut(),
                LintSeverity::Error,
                LintCode::InteropEvaluationDisabled,
                "Windows binaries launched through Linux-subsystem interop must remain evaluated by Windows application control.",
            );
        }
        let any_active = find_active_exception(cfg.exception_id.as_deref(), exceptions, now, false);
        let blocklist_active =
            find_active_exception(cfg.exception_id.as_deref(), exceptions, now, true);
        if blocklist_active.is_none() {
            if any_active.is_some() {
                push_finding(
                    findings.as_mut(),
                    LintSeverity::Error,
                    LintCode::BlocklistExceptionKindRequired,
                    "allow_linux_subsystem conflicts with the ISM-1544 recommended blocklist and requires a blocklist_exemption record.",
                );
            } else {
                push_finding(
                    findings.as_mut(),
                    LintSeverity::Error,
                    LintCode::MissingExceptionRecord,
                    "allow_linux_subsystem requires an active, valid exception record (ISM-1544).",
                );
            }
        }
        if !cfg.require_dev_mode {
            push_finding(
                findings.as_mut(),
                LintSeverity::Warning,
                LintCode::DevModeNotRequired,
                "allow_linux_subsystem has require_dev_mode disabled; keep require_dev_mode=true on developer profiles.",
            );
        }
        if !cfg.block_interop_exec {
            push_finding(
                findings.as_mut(),
                LintSeverity::Warning,
                LintCode::InteropExecNotBlocked,
                "allow_linux_subsystem has block_interop_exec disabled; recommend [interop] enabled=false in /etc/wsl.conf.",
            );
        }
    }

    if policy.allow_container_runtime.enabled {
        let cfg = &policy.allow_container_runtime;
        if find_active_exception(cfg.exception_id.as_deref(), exceptions, now, false).is_none() {
            push_finding(
                findings.as_mut(),
                LintSeverity::Error,
                LintCode::MissingExceptionRecord,
                "allow_container_runtime requires an active, valid exception record.",
            );
        }
        validate_matchers(
            &mut findings,
            &cfg.runtimes,
            LintCode::EmptyContainerMatchers,
            "allow_container_runtime",
        );
        if !cfg.require_dev_mode {
            push_finding(
                findings.as_mut(),
                LintSeverity::Warning,
                LintCode::DevModeNotRequired,
                "allow_container_runtime has require_dev_mode disabled.",
            );
        }
    }

    if policy.allow_desktop_hypervisor.enabled {
        let cfg = &policy.allow_desktop_hypervisor;
        if find_active_exception(cfg.exception_id.as_deref(), exceptions, now, false).is_none() {
            push_finding(
                findings.as_mut(),
                LintSeverity::Error,
                LintCode::MissingExceptionRecord,
                "allow_desktop_hypervisor requires an active, valid exception record.",
            );
        }
        validate_matchers(
            &mut findings,
            &cfg.hypervisors,
            LintCode::EmptyHypervisorMatchers,
            "allow_desktop_hypervisor",
        );
        if !cfg.require_dev_mode {
            push_finding(
                findings.as_mut(),
                LintSeverity::Warning,
                LintCode::DevModeNotRequired,
                "allow_desktop_hypervisor has require_dev_mode disabled.",
            );
        }
        if cfg.allow_network_bridging {
            push_finding(
                findings.as_mut(),
                LintSeverity::Warning,
                LintCode::VmNetworkBridgingEnabled,
                "VM network bridging exposes guest VMs directly to corporate LAN segments; prefer isolated NAT/dev network segments.",
            );
        }
    }

    if policy.ignore_container_io {
        push_finding(
            findings.as_mut(),
            LintSeverity::Warning,
            LintCode::IgnoreContainerIoEnabled,
            "ignore_container_io is enabled for troubleshooting only; host execution from container layers remains evaluated, but file-I/O visibility is reduced.",
        );
        if find_active_exception(
            policy.ignore_container_io_exception_id.as_deref(),
            exceptions,
            now,
            false,
        )
        .is_none()
        {
            push_finding(
                findings.as_mut(),
                LintSeverity::Error,
                LintCode::MissingExceptionRecord,
                "ignore_container_io requires an active, valid exception record.",
            );
        }
    }

    PolicyLintReport { findings }
}

/// Evaluates observed optional Windows features against `policy` to flag
/// unauthorised feature enablement on non-developer (or ungoverned) devices
/// and recommend a brokered admin-approved revert task.
#[must_use]
pub fn assess_optional_features(
    policy: &DevSubsystemPolicy,
    device_is_dev: bool,
    observed: &[(OptionalFeatureKind, bool)],
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> Vec<FeatureAssessment> {
    observed
        .iter()
        .map(|&(feature, enabled)| {
            if !enabled {
                return FeatureAssessment {
                    feature,
                    enabled: false,
                    authorised: true,
                    recommend_brokered_revert: false,
                    risk: RiskLevel::Low,
                    reason: format!("Optional feature '{}' is disabled.", feature.as_str()),
                };
            }
            if !device_is_dev {
                return FeatureAssessment {
                    feature,
                    enabled: true,
                    authorised: false,
                    recommend_brokered_revert: true,
                    risk: RiskLevel::High,
                    reason: format!(
                        "Optional feature '{}' is enabled on a non-developer device; schedule an admin-approved brokered revert task.",
                        feature.as_str()
                    ),
                };
            }
            let covered = match feature.category() {
                SubsystemCategory::LinuxSubsystem => {
                    policy.allow_linux_subsystem.enabled
                        && find_active_exception(
                            policy.allow_linux_subsystem.exception_id.as_deref(),
                            exceptions,
                            now,
                            true,
                        )
                        .is_some()
                }
                SubsystemCategory::ContainerRuntime => {
                    policy.allow_container_runtime.enabled
                        && find_active_exception(
                            policy.allow_container_runtime.exception_id.as_deref(),
                            exceptions,
                            now,
                            false,
                        )
                        .is_some()
                }
                SubsystemCategory::DesktopHypervisor => {
                    policy.allow_desktop_hypervisor.enabled
                        && find_active_exception(
                            policy.allow_desktop_hypervisor.exception_id.as_deref(),
                            exceptions,
                            now,
                            false,
                        )
                        .is_some()
                }
            };
            if covered {
                FeatureAssessment {
                    feature,
                    enabled: true,
                    authorised: true,
                    recommend_brokered_revert: false,
                    risk: RiskLevel::Low,
                    reason: format!(
                        "Optional feature '{}' is covered by an active developer policy exception.",
                        feature.as_str()
                    ),
                }
            } else {
                FeatureAssessment {
                    feature,
                    enabled: true,
                    authorised: false,
                    recommend_brokered_revert: true,
                    risk: RiskLevel::Medium,
                    reason: format!(
                        "Optional feature '{}' is enabled on a developer device without an active policy allowance and exception.",
                        feature.as_str()
                    ),
                }
            }
        })
        .collect()
}
