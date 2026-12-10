//! File, registry and process-access containment in the agent (#174).
//!
//! The policy crate decides ([`palisade_policy::containment_access`]); this
//! module turns a decision into a `containment.decision` event and applies
//! the driver-absent fallback.
//!
//! # Where decisions are made
//!
//! - With the Palisade driver, the minifilter (`IRP_MJ_CREATE`,
//!   `IRP_MJ_SET_INFORMATION`, section acquisition), the registry callback
//!   and the object pre-operation callbacks ask for a decision, and the
//!   driver applies [`AccessDecision::effective`] and
//!   [`AccessDecision::effective_access`]. Live wiring is follow-up work.
//! - Without the driver, the agent only sees the operation after the fact,
//!   from the kernel file, registry and audit-API ETW providers. It cannot
//!   block, so [`fallback_mode`] caps the mode at `audit`: the decision is
//!   still made and reported as a would-block, and nothing claims a block
//!   that did not happen.

#![forbid(unsafe_code)]

use palisade_core::Mode;
use palisade_policy::containment_access::{AccessDecision, Actor, Section, Verdict};
use palisade_proto::events::{
    Event, EventMode, EventType, File, LabelKey, Labels, LongText, Name, Outcome, Process,
    Registry, RegistryKey, RegistryOperation as EventRegistryOperation, Text, Timestamp,
};

use crate::pipeline::core::new_event;

/// The mode a decision takes effect in: the profile's mode, capped at
/// `audit` when no driver can enforce it.
#[must_use]
pub fn fallback_mode(mode: Mode, driver_connected: bool) -> Mode {
    if driver_connected || mode != Mode::Enforce {
        mode
    } else {
        Mode::Audit
    }
}

fn outcome(d: &AccessDecision) -> Outcome {
    match (d.mode, d.verdict) {
        (_, Verdict::Allow) => Outcome::Allowed,
        (Mode::Enforce, _) => Outcome::Blocked,
        _ => Outcome::Audited,
    }
}

fn label(key: &str, value: &str) -> Option<(LabelKey, Name)> {
    Some((key.parse().ok()?, Name::new(value).ok()?))
}

fn registry_operation(op: &str) -> Option<EventRegistryOperation> {
    Some(match op {
        "create_key" => EventRegistryOperation::CreateKey,
        "delete_key" => EventRegistryOperation::DeleteKey,
        "set_value" => EventRegistryOperation::SetValue,
        "delete_value" => EventRegistryOperation::DeleteValue,
        "read" => EventRegistryOperation::ReadKey,
        // `set_security` and `rename` have no event operation; the action
        // token and labels carry them.
        _ => return None,
    })
}

/// The `containment.decision` event for `decision`, or `None` when the
/// decision is not reported (it restricted nothing) or cannot be expressed.
///
/// The event carries the operation as its action, the normalised resource
/// (in `file` or `registry`, or `process.target_*` labels), the requested
/// access, the granted mask after a strip, and the matched exception index
/// or `default` in the `containment.matched` label.
#[must_use]
pub fn decision_event(
    decision: &AccessDecision,
    actor: &Actor,
    profile_id: &str,
    at: Timestamp,
) -> Option<Event> {
    if !decision.reportable() {
        return None;
    }
    let verb = match (decision.mode, decision.verdict) {
        (Mode::Enforce, Verdict::Strip) => "stripped",
        (Mode::Enforce, Verdict::HideListing) => "hid",
        (Mode::Enforce, _) => "denied",
        _ => "would deny",
    };
    let description = format!(
        "Containment {verb} {} {} on {} for {} (matched {}).",
        decision.section.as_str(),
        decision.operation,
        decision.resource,
        actor.image_path,
        decision.matched.label(),
    );
    let description: String = description.chars().take(1000).collect();
    let mut ev = new_event(
        EventType::ContainmentDecision,
        outcome(decision),
        &decision.operation,
        &description,
        at,
    )?;
    ev.mode = EventMode::from_policy_mode(decision.mode);
    ev.process = Some(Process {
        pid: (actor.pid != 0).then_some(actor.pid),
        image_path: LongText::new(&actor.image_path).ok(),
        ..Process::default()
    });

    let mut labels = std::collections::BTreeMap::new();
    let mut add = |k: &str, v: &str| {
        if let Some((k, v)) = label(k, v) {
            labels.insert(k, v);
        }
    };
    add("containment.section", decision.section.as_str());
    add("containment.profile", profile_id);
    add("containment.matched", &decision.matched.label());
    add("containment.requested", &decision.requested.join(","));
    if let Some(denied) = &decision.denied {
        add("containment.denied", denied);
    }
    if let Some(mask) = decision.requested_access {
        add("containment.requested_access", &format!("0x{mask:08x}"));
    }
    if let Some(mask) = decision.granted_access {
        add("containment.granted_access", &format!("0x{mask:08x}"));
    }

    match decision.section {
        Section::File => {
            ev.file = Some(File {
                path_normalised: LongText::new(&decision.resource).ok(),
                ..File::default()
            });
            if let Some(dest) = &decision.secondary {
                add("containment.destination", dest);
            }
        }
        Section::Registry => {
            let key = RegistryKey::normalise(&decision.resource).ok();
            if key.is_none() {
                add("containment.resource", &decision.resource);
            }
            let value = decision.secondary.as_deref();
            ev.registry = Some(Registry {
                key,
                value_name: value
                    .filter(|v| !v.is_empty())
                    .and_then(|v| Text::new(v).ok()),
                default_value: value.is_some_and(str::is_empty),
                operation: registry_operation(&decision.operation),
                ..Registry::default()
            });
        }
        Section::ProcessAccess => {
            add("containment.target_image", &decision.resource);
            if let Some(pid) = &decision.secondary {
                add("containment.target_pid", pid);
            }
        }
    }
    ev.labels = Labels::new(labels).ok()?;
    Some(ev)
}

#[cfg(test)]
mod tests {
    use palisade_policy::containment_access::env::NoResolve;
    use palisade_policy::containment_access::file::{
        ExceptionAction, FileAccess, FileException, FileOperation, FileRequest, MonitoredLocations,
    };
    use palisade_policy::containment_access::os_ids::HKCU_RUN;
    use palisade_policy::containment_access::process::{
        ProcessAccessRequest, ProcessAccessSection, mask,
    };
    use palisade_policy::containment_access::registry::{
        RegistryOperation, RegistryRequest, RegistrySection, default_monitored_keys,
    };
    use palisade_policy::containment_access::{Environment, FileSection};

    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1001";

    fn at() -> Timestamp {
        Timestamp::from_unix_micros(1_765_000_000_000_000).unwrap()
    }

    fn label_of<'a>(ev: &'a Event, k: &str) -> Option<&'a str> {
        ev.labels
            .as_map()
            .get(&k.parse::<LabelKey>().unwrap())
            .map(|n| n.as_str())
    }

    fn file_denial(mode: Mode) -> (AccessDecision, Actor) {
        let env = Environment::for_user("alice", SID);
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Any,
            "{Documents}",
        ));
        let actor = Actor {
            pid: 77,
            ..Actor::new(r"C:\Tools\remote.exe")
        };
        let req = FileRequest {
            actor: actor.clone(),
            operation: FileOperation::Open {
                access_mask: 1,
                creates: false,
                delete_on_close: false,
            },
            path: r"C:\Users\alice\Documents\test.docx".to_owned(),
            is_directory: false,
        };
        let monitored = MonitoredLocations {
            paths: vec!["%USERPROFILE%".to_owned()],
            extensions: vec![],
        };
        let d = s
            .evaluate(&req, &monitored, &env, &NoResolve)
            .in_mode(mode)
            .unwrap();
        (d, actor)
    }

    #[test]
    fn file_denial_event() {
        let (d, actor) = file_denial(Mode::Enforce);
        let ev = decision_event(&d, &actor, "remote-tools", at()).unwrap();
        assert_eq!(ev.event_type, EventType::ContainmentDecision);
        assert_eq!(ev.outcome, Outcome::Blocked);
        assert_eq!(ev.mode, Some(EventMode::Enforce));
        assert_eq!(ev.action.as_str(), "open");
        assert_eq!(
            ev.file
                .as_ref()
                .and_then(|f| f.path_normalised.as_ref())
                .map(|p| p.as_str()),
            Some(r"C:\Users\alice\Documents\test.docx")
        );
        assert_eq!(label_of(&ev, "containment.matched"), Some("0"));
        assert_eq!(label_of(&ev, "containment.section"), Some("file"));
        assert_eq!(label_of(&ev, "containment.requested"), Some("read"));
        assert_eq!(label_of(&ev, "containment.denied"), Some("read"));
        assert_eq!(ev.process.as_ref().and_then(|p| p.pid), Some(77));
    }

    #[test]
    fn audit_event_is_audited_not_blocked() {
        let (d, actor) = file_denial(Mode::Audit);
        let ev = decision_event(&d, &actor, "remote-tools", at()).unwrap();
        assert_eq!(ev.outcome, Outcome::Audited);
        assert_eq!(ev.mode, Some(EventMode::Audit));
        assert!(ev.description.as_str().contains("would deny"));
    }

    #[test]
    fn driver_absent_fallback_is_audit_only() {
        assert_eq!(fallback_mode(Mode::Enforce, false), Mode::Audit);
        assert_eq!(fallback_mode(Mode::Enforce, true), Mode::Enforce);
        assert_eq!(fallback_mode(Mode::Monitor, false), Mode::Monitor);
        let (d, actor) = file_denial(fallback_mode(Mode::Enforce, false));
        assert_eq!(d.effective(), Verdict::Allow);
        let ev = decision_event(&d, &actor, "p", at()).unwrap();
        assert_eq!(ev.outcome, Outcome::Audited);
    }

    #[test]
    fn registry_event() {
        let env = Environment::for_user("alice", SID);
        let actor = Actor::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let d = RegistrySection::default()
            .evaluate(
                &RegistryRequest {
                    actor: actor.clone(),
                    operation: RegistryOperation::SetValue,
                    key: HKCU_RUN.to_owned(),
                    value: Some("Updater".to_owned()),
                },
                &default_monitored_keys(),
                &env,
            )
            .in_mode(Mode::Enforce)
            .unwrap();
        let ev = decision_event(&d, &actor, "scripts", at()).unwrap();
        let reg = ev.registry.as_ref().unwrap();
        assert!(
            reg.key
                .as_ref()
                .unwrap()
                .as_str()
                .starts_with(&format!(r"HKEY_USERS\{SID}\"))
        );
        assert_eq!(reg.value_name.as_ref().unwrap().as_str(), "Updater");
        assert_eq!(reg.operation, Some(EventRegistryOperation::SetValue));
        assert_eq!(label_of(&ev, "containment.matched"), Some("default"));
        assert_eq!(ev.outcome, Outcome::Blocked);
    }

    #[test]
    fn process_strip_event() {
        let env = Environment::for_user("alice", SID);
        let actor = Actor {
            pid: 10,
            ..Actor::new(r"C:\Program Files\Suite\winword.exe")
        };
        let d = ProcessAccessSection::default()
            .evaluate(
                &ProcessAccessRequest {
                    actor: actor.clone(),
                    target_image: r"C:\Windows\explorer.exe".to_owned(),
                    target_pid: 20,
                    target_is_descendant: false,
                    thread: false,
                    desired_access: mask::PROCESS_VM_WRITE | mask::PROCESS_QUERY_INFORMATION,
                },
                &env,
            )
            .in_mode(Mode::Enforce)
            .unwrap();
        let ev = decision_event(&d, &actor, "office", at()).unwrap();
        assert_eq!(ev.action.as_str(), "open_process");
        assert_eq!(label_of(&ev, "containment.matched"), Some("deny_injection"));
        assert_eq!(
            label_of(&ev, "containment.granted_access"),
            Some("0x00000400")
        );
        assert_eq!(label_of(&ev, "containment.target_pid"), Some("20"));
        assert!(ev.description.as_str().contains("stripped"));
    }

    #[test]
    fn allowed_decisions_are_not_reported() {
        let env = Environment::for_user("alice", SID);
        let actor = Actor::new(r"C:\x.exe");
        let d = ProcessAccessSection::default().evaluate(
            &ProcessAccessRequest {
                actor: actor.clone(),
                target_image: r"C:\y.exe".to_owned(),
                target_pid: 2,
                target_is_descendant: false,
                thread: false,
                desired_access: mask::PROCESS_QUERY_LIMITED_INFORMATION,
            },
            &env,
        );
        assert!(decision_event(&d, &actor, "p", at()).is_none());
    }
}
