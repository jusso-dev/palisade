//! Canonical events for credential-protection findings and lure use (#181).

#![forbid(unsafe_code)]

use palisade_policy::credential::{
    Finding, FindingKind, ObjectKind, ProcessIdentity, ProtectionMode,
};
use palisade_proto::events::{
    Event, EventMode, EventType, File, Identity, IpAddress, LongText, Name, Network, Outcome,
    Process, Registry, Severity, Sha256Hex, Timestamp, User,
};

use crate::pipeline::core::new_event;

use super::lures::LureUse;

fn long(s: &str) -> Option<LongText> {
    LongText::new(s).ok()
}

fn name(s: &str) -> Option<Name> {
    Name::new(s).ok()
}

fn process_of(who: &ProcessIdentity) -> Process {
    Process {
        image_path: long(&who.image_path),
        cmdline: who.command_line.as_deref().and_then(long),
        hashes: palisade_proto::events::Hashes {
            sha256: who
                .sha256
                .as_deref()
                .and_then(|h| h.parse::<Sha256Hex>().ok()),
            ..Default::default()
        },
        ..Process::default()
    }
}

/// The event type for a finding.
#[must_use]
pub fn event_type_for(finding: &Finding) -> EventType {
    match finding.kind {
        FindingKind::LsassAccess => EventType::CredentialLsassAccess,
        FindingKind::BootTamper => EventType::BootTamperDenied,
        FindingKind::StoreAccess | FindingKind::SuspiciousAction => {
            if finding.blocks() {
                EventType::CredentialAccessDenied
            } else {
                EventType::CredentialAccessDetected
            }
        }
    }
}

/// The canonical event for a guard finding. `None` only if a fixed text
/// fails validation, which the tests rule out.
#[must_use]
pub fn finding_event(finding: &Finding, who: &ProcessIdentity, ts: Timestamp) -> Option<Event> {
    let ty = event_type_for(finding);
    let blocked = finding.blocks();
    let outcome = if blocked {
        Outcome::Blocked
    } else {
        Outcome::Audited
    };
    let (action, description) = match finding.kind {
        FindingKind::StoreAccess if blocked => (
            "access",
            "A process was blocked from a protected credential store.",
        ),
        FindingKind::StoreAccess => ("access", "A process accessed a protected credential store."),
        FindingKind::SuspiciousAction if blocked => {
            ("execute", "A credential-harvesting action was blocked.")
        }
        FindingKind::SuspiciousAction => {
            ("execute", "A credential-harvesting action was detected.")
        }
        FindingKind::LsassAccess if blocked => (
            "open_process",
            "Memory-read, handle-duplication or thread-creation rights on the local security authority process were stripped.",
        ),
        FindingKind::LsassAccess => (
            "open_process",
            "A process asked for memory-read, handle-duplication or thread-creation rights on the local security authority process.",
        ),
        FindingKind::BootTamper if blocked => (
            "configure_boot",
            "A boot-configuration change that weakens protection was blocked.",
        ),
        FindingKind::BootTamper => (
            "configure_boot",
            "A boot-configuration change that weakens protection was detected.",
        ),
    };
    let mut e = new_event(ty, outcome, action, description, ts)?;
    e.mode = Some(if blocked {
        EventMode::Enforce
    } else {
        EventMode::Monitor
    });
    e.process = Some(process_of(who));
    match finding.object_kind {
        ObjectKind::File => {
            e.file = Some(File {
                path: long(&finding.object),
                ..File::default()
            });
        }
        ObjectKind::Registry => {
            e.registry = palisade_proto::events::RegistryKey::normalise(&finding.object)
                .ok()
                .map(|key| Registry {
                    key: Some(key),
                    ..Registry::default()
                });
        }
        ObjectKind::Process | ObjectKind::Command => {}
    }
    let mut labels = std::collections::BTreeMap::new();
    for (k, v) in [
        ("credential.group", finding.group.as_str()),
        ("credential.rule", finding.rule_id.as_str()),
    ] {
        if let (Ok(k), Some(v)) = (k.parse(), name(v)) {
            labels.insert(k, v);
        }
    }
    if finding.via_shadow_copy
        && let (Ok(k), Some(v)) = ("credential.shadow_copy".parse(), name("true"))
    {
        labels.insert(k, v);
    }
    if finding.object_kind == ObjectKind::Process
        && let (Ok(k), Some(v)) = ("credential.target".parse(), name(&finding.object))
    {
        labels.insert(k, v);
    }
    if let Some(granted) = finding.granted_access
        && let (Ok(k), Some(v)) = (
            "credential.granted_access".parse(),
            name(&format!("{granted:#010x}")),
        )
    {
        labels.insert(k, v);
    }
    e.labels = palisade_proto::events::Labels::new(labels).ok()?;
    if finding.mode == ProtectionMode::Detect && finding.kind == FindingKind::SuspiciousAction {
        e.severity = Severity::new(5)?;
    }
    Some(e)
}

/// The canonical `credential.lure.used` event.
#[must_use]
pub fn lure_event(u: &LureUse, ts: Timestamp) -> Option<Event> {
    let description = match u.kind {
        super::lures::LureKind::LocalAdmin => {
            "A decoy local administrator account was used to log on."
        }
        super::lures::LureKind::Browser => "A decoy saved browser credential was used.",
    };
    let mut e = new_event(
        EventType::CredentialLureUsed,
        if u.succeeded {
            Outcome::Info
        } else {
            Outcome::Failed
        },
        "logon",
        description,
        ts,
    )?;
    e.user = Some(User {
        name: name(&u.account),
        domain: u.domain.as_deref().and_then(name),
        logon_type: u.logon_type,
        ..User::default()
    });
    e.identity = Some(Identity {
        workstation: u.workstation.as_deref().and_then(name),
        ..Identity::default()
    });
    if u.source_ip.is_some() || u.hostname.is_some() {
        e.network = Some(Network {
            remote_ip: u
                .source_ip
                .as_deref()
                .and_then(|ip| ip.parse::<IpAddress>().ok()),
            remote_hostname: u.hostname.as_deref().and_then(|h| h.parse().ok()),
            ..Network::default()
        });
    }
    if let Some(image) = &u.process_image {
        e.process = Some(Process {
            pid: u.process_id,
            image_path: long(image),
            ..Process::default()
        });
    }
    let mut labels = std::collections::BTreeMap::new();
    for (k, v) in [
        ("credential.lure", u.lure_id.as_str()),
        ("credential.lure_source", u.source.as_str()),
    ] {
        if let (Ok(k), Some(v)) = (k.parse(), name(v)) {
            labels.insert(k, v);
        }
    }
    e.labels = palisade_proto::events::Labels::new(labels).ok()?;
    Some(e)
}
