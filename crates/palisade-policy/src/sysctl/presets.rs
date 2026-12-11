//! The self-protection preset (#179): one button that adds the Palisade
//! components to every system control.
//!
//! Applying it is idempotent: rules it already added (by ID) are not added
//! twice, and nothing the administrator wrote is changed or removed. A
//! control that is off is switched to `enforce`; one already in `audit` or
//! `enforce` keeps its mode.

use super::evaluate::PALISADE_SERVICES;
use super::model::{
    BuiltinGroup, ControlMode, EventLogAction, EventLogRule, ProcessMatch, ServiceAction,
    ServiceOperation, ServiceRule, SystemControls, TerminationRule, UninstallAction,
    UninstallOperation, UninstallRule,
};

/// The prefix of every rule ID the preset adds.
pub const PRESET_PREFIX: &str = "palisade-self-";

/// The Palisade product name, as installed.
pub const PRODUCT_NAME_PATTERN: &str = "Palisade*";

/// The Palisade executables.
pub const PALISADE_IMAGES: [&str; 4] = [
    "palisade-agent.exe",
    "palisade-watchdog.exe",
    "palisade-session.exe",
    "palisade-updater.exe",
];

fn on(mode: &mut ControlMode) {
    if *mode == ControlMode::Off {
        *mode = ControlMode::Enforce;
    }
}

fn push_unique<T>(rules: &mut Vec<T>, rule: T, id: impl Fn(&T) -> &str) {
    let new = id(&rule).to_owned();
    if !rules.iter().any(|r| id(r) == new) {
        rules.push(rule);
    }
}

/// Adds the Palisade components to every control.
pub fn apply_self_protection(c: &mut SystemControls) {
    on(&mut c.uninstall.mode);
    push_unique(
        &mut c.uninstall.rules,
        UninstallRule {
            id: format!("{PRESET_PREFIX}uninstall"),
            action: UninstallAction::Deny,
            product_name_pattern: PRODUCT_NAME_PATTERN.to_owned(),
            publisher_pattern: "*".to_owned(),
            version_pattern: "*".to_owned(),
            operations: vec![
                UninstallOperation::Uninstall,
                UninstallOperation::Modify,
                UninstallOperation::Repair,
            ],
        },
        |r| &r.id,
    );

    on(&mut c.service.mode);
    c.service.default_protected = true;
    for svc in PALISADE_SERVICES {
        push_unique(
            &mut c.service.rules,
            ServiceRule {
                id: format!("{PRESET_PREFIX}service-{}", svc.to_ascii_lowercase()),
                action: ServiceAction::Deny,
                service_name_pattern: Some(svc.to_owned()),
                display_name_pattern: None,
                operations: ServiceOperation::TAMPER.to_vec(),
                users: Vec::new(),
            },
            |r| &r.id,
        );
    }

    on(&mut c.event_log.mode);
    c.event_log.default_protected = true;
    push_unique(
        &mut c.event_log.rules,
        EventLogRule {
            id: format!("{PRESET_PREFIX}eventlog"),
            action: EventLogAction::Deny,
            channel_pattern: "Palisade*".to_owned(),
        },
        |r| &r.id,
    );

    on(&mut c.terminate.mode);
    for image in PALISADE_IMAGES {
        let stem = image.trim_end_matches(".exe");
        push_unique(
            &mut c.terminate.rules,
            TerminationRule {
                id: format!("{PRESET_PREFIX}terminate-{stem}"),
                protected_process_match: ProcessMatch {
                    path_pattern: None,
                    name_pattern: Some(image.to_owned()),
                    publisher_pattern: None,
                },
                allow_graceful: false,
                exempt_callers: Vec::new(),
            },
            |r| &r.id,
        );
    }

    // Never end a Palisade process on a policy change. The control's mode
    // is left as it is: application termination is off by default.
    for image in PALISADE_IMAGES {
        let m = ProcessMatch {
            path_pattern: None,
            name_pattern: Some(image.to_owned()),
            publisher_pattern: None,
        };
        if !c.app_termination.never_terminate.contains(&m) {
            c.app_termination.never_terminate.push(m);
        }
    }

    on(&mut c.local_groups.mode);
    if !c
        .local_groups
        .groups
        .contains(&BuiltinGroup::Administrators)
    {
        c.local_groups.groups.push(BuiltinGroup::Administrators);
    }
}

/// A fresh [`SystemControls`] with only the self-protection preset.
#[must_use]
pub fn self_protection() -> SystemControls {
    let mut c = SystemControls::default();
    apply_self_protection(&mut c);
    c
}
