//! Service control on the device (#179).
//!
//! Three paths reach a service:
//!
//! - A command (`sc`, `net`, PowerShell's service cmdlets): the
//!   process-creation gate asks [`ServiceGuard::on_process_create`], which
//!   finds the operation with [`parse_service_command`].
//! - The SCM API (`ControlService`, `ChangeServiceConfig*`, `DeleteService`,
//!   `SetServiceObjectSecurity`), including services.msc: the RPC audit
//!   reports each call to [`ServiceGuard::on_scm_request`], and a refused
//!   change is reverted.
//! - The registry key `HKLM\SYSTEM\CurrentControlSet\Services\<svc>`:
//!   registry protection (#174).
//!
//! The optional DACL policy ([`DaclEnforcer`]) is the most robust layer:
//! the hardened security descriptor makes the SCM itself refuse.

#![forbid(unsafe_code)]

use palisade_policy::context::cmdline::split_args;
use palisade_policy::sysctl::evaluate::{
    dacl_drifted, dacl_policy_for, decide_service, service_sddl,
};
use palisade_policy::sysctl::{
    ControlDecision, ControlKind, Override, ServiceControl, ServiceOperation, ServiceRequest,
};

use super::{Attempt, SysctlEvent, SysctlSink, emit_decision, permits};

/// A service operation found on a command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceCommand {
    /// The service named, by key or display name.
    pub service: String,
    /// The operation.
    pub operation: ServiceOperation,
}

fn program_stem(arg0: &str) -> String {
    let name = arg0
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(arg0)
        .to_ascii_lowercase();
    name.strip_suffix(".exe")
        .map_or(name.clone(), str::to_owned)
}

fn sc_operation(verb: &str) -> Option<ServiceOperation> {
    Some(match verb {
        "stop" => ServiceOperation::Stop,
        "start" => ServiceOperation::Start,
        "pause" => ServiceOperation::Pause,
        "continue" => ServiceOperation::Continue,
        "config" | "failure" | "failureflag" | "sidtype" | "privs" | "managedaccount"
        | "description" | "triggerinfo" | "preferrednode" => ServiceOperation::ChangeConfig,
        "sdset" => ServiceOperation::ChangeDacl,
        "delete" => ServiceOperation::Delete,
        _ => return None,
    })
}

fn cmdlet_operation(cmdlet: &str) -> Option<ServiceOperation> {
    Some(match cmdlet {
        "stop-service" | "spsv" => ServiceOperation::Stop,
        "start-service" | "sasv" => ServiceOperation::Start,
        "suspend-service" => ServiceOperation::Pause,
        "resume-service" => ServiceOperation::Continue,
        "restart-service" => ServiceOperation::Stop,
        "set-service" => ServiceOperation::ChangeConfig,
        "remove-service" => ServiceOperation::Delete,
        _ => return None,
    })
}

/// Finds the service operations a command line would run.
#[must_use]
pub fn parse_service_command(command_line: &str) -> Vec<ServiceCommand> {
    let args = split_args(command_line);
    let Some(program) = args.first() else {
        return Vec::new();
    };
    match program_stem(program).as_str() {
        "sc" => {
            // `sc [\\server] <verb> <service> ...`
            let rest: Vec<&String> = args[1..]
                .iter()
                .skip_while(|a| a.starts_with("\\\\"))
                .collect();
            match (rest.first(), rest.get(1)) {
                (Some(verb), Some(svc)) => sc_operation(&verb.to_ascii_lowercase())
                    .map(|operation| ServiceCommand {
                        service: (*svc).clone(),
                        operation,
                    })
                    .into_iter()
                    .collect(),
                _ => Vec::new(),
            }
        }
        "net" | "net1" => {
            let (Some(verb), Some(svc)) = (args.get(1), args.get(2)) else {
                return Vec::new();
            };
            let operation = match verb.to_ascii_lowercase().as_str() {
                "stop" => ServiceOperation::Stop,
                "start" => ServiceOperation::Start,
                "pause" => ServiceOperation::Pause,
                "continue" => ServiceOperation::Continue,
                _ => return Vec::new(),
            };
            vec![ServiceCommand {
                service: svc.clone(),
                operation,
            }]
        }
        "powershell" | "pwsh" => parse_powershell(command_line),
        _ => Vec::new(),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PsToken {
    Word(String),
    Comma,
    Sep,
}

fn extract_ps_script(command_line: &str) -> String {
    let args = split_args(command_line);
    let mut i = 1;
    while i < args.len() {
        let lower = args[i].to_ascii_lowercase();
        if let Some((flag, inline)) = args[i].split_once(':')
            && matches!(flag.to_ascii_lowercase().as_str(), "-c" | "-command")
            && i + 1 == args.len()
        {
            return inline.to_owned();
        }
        if matches!(lower.as_str(), "-c" | "-command") {
            if i + 2 == args.len() {
                return args[i + 1].clone();
            }
            break;
        }
        if matches!(
            lower.as_str(),
            "-executionpolicy" | "-ep" | "-windowstyle" | "-w" | "-inputformat" | "-outputformat"
        ) {
            i += 2;
            continue;
        }
        if lower.starts_with('-') {
            i += 1;
            continue;
        }
        if i + 1 == args.len() {
            return args[i].clone();
        }
        break;
    }
    command_line.to_owned()
}

fn lex_ps_tokens(script: &str) -> Vec<PsToken> {
    let chars: Vec<char> = script.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == ' ' || ch == '\t' {
            i += 1;
            continue;
        }
        if matches!(ch, ';' | '|' | '\n' | '\r' | '{' | '}' | '(' | ')') {
            tokens.push(PsToken::Sep);
            i += 1;
            continue;
        }
        if ch == '&' && chars.get(i + 1) == Some(&'&') {
            tokens.push(PsToken::Sep);
            i += 2;
            continue;
        }
        if ch == ',' {
            tokens.push(PsToken::Comma);
            i += 1;
            continue;
        }
        let mut word = String::new();
        while i < chars.len() {
            let c = chars[i];
            if matches!(
                c,
                ' ' | '\t' | ';' | '|' | '\n' | '\r' | '{' | '}' | '(' | ')' | ','
            ) || (c == '&' && chars.get(i + 1) == Some(&'&'))
            {
                break;
            }
            if c == '\'' {
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\'' {
                        if chars.get(i + 1) == Some(&'\'') {
                            word.push('\'');
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        word.push(chars[i]);
                        i += 1;
                    }
                }
            } else if c == '"' {
                i += 1;
                while i < chars.len() {
                    if matches!(chars[i], '\\' | '`') && chars.get(i + 1) == Some(&'"') {
                        word.push('"');
                        i += 2;
                    } else if chars[i] == '"' {
                        if chars.get(i + 1) == Some(&'"') {
                            word.push('"');
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        word.push(chars[i]);
                        i += 1;
                    }
                }
            } else {
                word.push(c);
                i += 1;
            }
        }
        if !word.is_empty() {
            tokens.push(PsToken::Word(word));
        }
    }
    tokens
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PsParamState {
    Ready,
    CollectingTarget { expect_next: bool },
    SkippingValue { expect_next: bool },
}

fn parse_powershell(command_line: &str) -> Vec<ServiceCommand> {
    let script = extract_ps_script(command_line);
    let tokens = lex_ps_tokens(&script);
    let mut out = Vec::new();
    for statement in tokens.split(|t| *t == PsToken::Sep) {
        let Some(at) = statement.iter().position(|t| {
            matches!(t, PsToken::Word(w) if cmdlet_operation(&w.to_ascii_lowercase()).is_some())
        }) else {
            continue;
        };
        let PsToken::Word(cmd_word) = &statement[at] else {
            continue;
        };
        let Some(operation) = cmdlet_operation(&cmd_word.to_ascii_lowercase()) else {
            continue;
        };
        let mut positional_taken = false;
        let mut state = PsParamState::Ready;
        for token in &statement[at + 1..] {
            match token {
                PsToken::Sep => break,
                PsToken::Comma => match state {
                    PsParamState::CollectingTarget { .. } => {
                        state = PsParamState::CollectingTarget { expect_next: true };
                    }
                    PsParamState::SkippingValue { .. } => {
                        state = PsParamState::SkippingValue { expect_next: true };
                    }
                    PsParamState::Ready => {}
                },
                PsToken::Word(w) => {
                    if w.starts_with('-') && w.len() > 1 {
                        let (flag, colon_val) = match w.split_once(':') {
                            Some((f, v)) => (f, Some(v)),
                            None => (w.as_str(), None),
                        };
                        let flag_lower = flag.to_ascii_lowercase();
                        if matches!(
                            flag_lower.as_str(),
                            "-name" | "-displayname" | "-servicename"
                        ) {
                            positional_taken = true;
                            if let Some(val) = colon_val {
                                if !val.is_empty() {
                                    out.push(ServiceCommand {
                                        service: val.to_owned(),
                                        operation,
                                    });
                                }
                                state = PsParamState::CollectingTarget { expect_next: false };
                            } else {
                                state = PsParamState::CollectingTarget { expect_next: true };
                            }
                        } else if colon_val.is_some() {
                            state = PsParamState::SkippingValue { expect_next: false };
                        } else if matches!(
                            flag_lower.as_str(),
                            "-force"
                                | "-passthru"
                                | "-nowait"
                                | "-confirm"
                                | "-whatif"
                                | "-verbose"
                                | "-debug"
                        ) {
                            state = PsParamState::Ready;
                        } else {
                            state = PsParamState::SkippingValue { expect_next: true };
                        }
                    } else {
                        match state {
                            PsParamState::CollectingTarget { expect_next: true } => {
                                out.push(ServiceCommand {
                                    service: w.clone(),
                                    operation,
                                });
                                state = PsParamState::CollectingTarget { expect_next: false };
                            }
                            PsParamState::SkippingValue { expect_next: true } => {
                                state = PsParamState::SkippingValue { expect_next: false };
                            }
                            PsParamState::Ready
                            | PsParamState::CollectingTarget { expect_next: false }
                            | PsParamState::SkippingValue { expect_next: false } => {
                                if !positional_taken {
                                    out.push(ServiceCommand {
                                        service: w.clone(),
                                        operation,
                                    });
                                    positional_taken = true;
                                    state = PsParamState::CollectingTarget { expect_next: false };
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// A service's names, as the SCM reports them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceNames {
    /// The service (key) name.
    pub service_name: String,
    /// The display name.
    pub display_name: String,
}

/// The SCM's service list, to resolve a display name to the key name.
pub trait ServiceCatalog: Send + Sync {
    /// The service whose key or display name is `name`.
    fn lookup(&self, name: &str) -> Option<ServiceNames>;
}

/// The decision for one service operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceOutcome {
    /// The service.
    pub service: ServiceNames,
    /// The operation.
    pub operation: ServiceOperation,
    /// The decision.
    pub decision: ControlDecision,
    /// Whether it may go ahead (or, for an observed SCM call, stay).
    pub permitted: bool,
}

/// The service control.
pub struct ServiceGuard<'a> {
    /// The control's settings.
    pub control: &'a ServiceControl,
    /// The SCM's service list.
    pub catalog: &'a dyn ServiceCatalog,
    /// Where events go.
    pub sink: &'a dyn SysctlSink,
}

impl ServiceGuard<'_> {
    /// Decides a new process. Empty when it runs no service operation. The
    /// process may start only if every outcome permits it.
    #[must_use]
    pub fn on_process_create(
        &self,
        attempt: &Attempt,
        caller_is_palisade: bool,
        overrides: &[Override],
        now: i64,
    ) -> Vec<ServiceOutcome> {
        parse_service_command(&attempt.command_line)
            .into_iter()
            .map(|cmd| {
                let names = self.catalog.lookup(&cmd.service).unwrap_or(ServiceNames {
                    service_name: cmd.service.clone(),
                    display_name: cmd.service,
                });
                self.decide(
                    names,
                    cmd.operation,
                    attempt,
                    caller_is_palisade,
                    overrides,
                    now,
                )
            })
            .collect()
    }

    /// Decides one SCM call the RPC audit observed.
    #[must_use]
    pub fn on_scm_request(
        &self,
        service: ServiceNames,
        operation: ServiceOperation,
        attempt: &Attempt,
        caller_is_palisade: bool,
        overrides: &[Override],
        now: i64,
    ) -> ServiceOutcome {
        self.decide(
            service,
            operation,
            attempt,
            caller_is_palisade,
            overrides,
            now,
        )
    }

    fn decide(
        &self,
        service: ServiceNames,
        operation: ServiceOperation,
        attempt: &Attempt,
        caller_is_palisade: bool,
        overrides: &[Override],
        now: i64,
    ) -> ServiceOutcome {
        let req = ServiceRequest {
            service_name: &service.service_name,
            display_name: &service.display_name,
            operation,
            user_name: attempt.user_name.as_deref(),
            user_sid: attempt.user_sid.as_deref(),
            caller_is_palisade,
        };
        let decision = decide_service(self.control, &req, overrides, now);
        emit_decision(self.sink, ControlKind::Service, &decision, now, |e| {
            attempt.fields(
                e.with("service.name", Some(service.service_name.as_str()))
                    .with("service.display_name", Some(service.display_name.as_str()))
                    .with("service.operation", Some(operation_name(operation))),
            )
        });
        ServiceOutcome {
            service,
            operation,
            permitted: permits(&decision),
            decision,
        }
    }
}

/// The event name of a service operation.
#[must_use]
pub const fn operation_name(op: ServiceOperation) -> &'static str {
    match op {
        ServiceOperation::Stop => "stop",
        ServiceOperation::Start => "start",
        ServiceOperation::Pause => "pause",
        ServiceOperation::Continue => "continue",
        ServiceOperation::ChangeConfig => "change_config",
        ServiceOperation::ChangeDacl => "change_dacl",
        ServiceOperation::Delete => "delete",
    }
}

/// The OS seam for service security descriptors
/// (`QueryServiceObjectSecurity` / `SetServiceObjectSecurity`).
pub trait ServiceSecurity: Send + Sync {
    /// The service's current DACL, as SDDL.
    ///
    /// # Errors
    ///
    /// The OS failure.
    fn get_sddl(&self, service_name: &str) -> Result<String, String>;
    /// Replaces the service's DACL.
    ///
    /// # Errors
    ///
    /// The OS failure.
    fn set_sddl(&self, service_name: &str, sddl: &str) -> Result<(), String>;
}

/// What the DACL enforcer did to one service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaclAction {
    /// No policy covers the service.
    NoPolicy,
    /// The descriptor already matches.
    InPlace,
    /// It drifted, and was re-applied (or, in audit mode, would have been).
    Reapplied {
        /// The descriptor found.
        before: String,
        /// The descriptor applied.
        after: String,
    },
    /// Reading or writing failed.
    Failed(String),
}

/// Applies the service DACL policy and re-applies it on drift.
pub struct DaclEnforcer<'a> {
    /// The control's settings.
    pub control: &'a ServiceControl,
    /// The OS seam.
    pub security: &'a dyn ServiceSecurity,
    /// Where events go.
    pub sink: &'a dyn SysctlSink,
}

impl DaclEnforcer<'_> {
    /// Checks every service in `services`, re-applying any that drifted.
    /// In audit mode it only reports.
    #[must_use]
    pub fn sweep(&self, services: &[&str], now: i64) -> Vec<(String, DaclAction)> {
        services
            .iter()
            .map(|s| ((*s).to_owned(), self.check(s, now)))
            .collect()
    }

    /// Checks one service.
    #[must_use]
    pub fn check(&self, service_name: &str, now: i64) -> DaclAction {
        use palisade_policy::sysctl::ControlMode;
        if self.control.mode == ControlMode::Off {
            return DaclAction::NoPolicy;
        }
        let Some(level) = dacl_policy_for(self.control, service_name) else {
            return DaclAction::NoPolicy;
        };
        let before = match self.security.get_sddl(service_name) {
            Ok(s) => s,
            Err(e) => return DaclAction::Failed(e),
        };
        if !dacl_drifted(&before, level) {
            return DaclAction::InPlace;
        }
        let after = service_sddl(level);
        let audit = self.control.mode == ControlMode::Audit;
        let result = if audit {
            Ok(())
        } else {
            self.security.set_sddl(service_name, &after)
        };
        let outcome = match (&result, audit) {
            (_, true) => palisade_proto::events::Outcome::Audited,
            (Ok(()), false) => palisade_proto::events::Outcome::Blocked,
            (Err(_), false) => palisade_proto::events::Outcome::Failed,
        };
        self.sink.emit(
            SysctlEvent::new(
                palisade_policy::sysctl::events::SERVICE_DENIED,
                ControlKind::Service,
                outcome,
                now,
            )
            .with("service.name", Some(service_name))
            .with("service.operation", Some("change_dacl"))
            .with("service.sddl_before", Some(before.as_str()))
            .with("service.sddl_after", Some(after.as_str())),
        );
        match result {
            Ok(()) => DaclAction::Reapplied { before, after },
            Err(e) => DaclAction::Failed(e),
        }
    }
}
