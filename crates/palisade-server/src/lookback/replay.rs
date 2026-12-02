//! Recorded decision events as simulator inputs (#71).
//!
//! [`snapshot`] turns one canonical decision event (`exec.decision`,
//! `library.decision` and the other file decisions) into the
//! [`FactsSnapshot`] that `palisade_policy::trace::simulate` replays. The
//! mapping only copies facts the event states. It never infers one, so a
//! rule that needs a fact the event did not record evaluates to unknown in
//! the replay, as it would on an agent that did not collect it.
//!
//! # Fail closed
//!
//! - **Signers.** An event's signer list says nothing about a file with no
//!   signature (an empty list is left out of the event), and each signer's
//!   `chain_valid` may be missing. The list is used only when it is not
//!   empty and every signer's result is known: `chain_valid: true` with no
//!   verification error is `valid`, `chain_valid: false` is
//!   `untrusted_root`. Otherwise the signers are unknown, so a publisher
//!   allow never applies on a guess.
//! - **Device groups.** Events name groups, and policy matches group SIDs
//!   or directory object IDs, so groups are left out (unknown).
//! - **Path variables** are not in events. A rule written with `%VAR%`
//!   evaluates to unknown in a replay. That over-reports would-blocks for
//!   such allow rules, never under-reports them.
//! - **A volume** of type `virtual` has no policy volume kind, so the path
//!   is never trusted as an identity there.
//!
//! The device's recorded mode becomes the snapshot's device mode, so an
//! event recorded in `enforce` that the policy blocks is a block, not a
//! would-block. An event with no mode follows the policy's mode.

use std::collections::BTreeMap;

use palisade_policy::model::{Field, Mode, ObjectType, ScriptKind};
use palisade_policy::trace::simulate::{
    FactsSnapshot, RecordedDecision, SimOutcome, SnapshotContext, SnapshotFacts, SnapshotPath,
    SnapshotSigner, SnapshotSignerStatus, SnapshotState, SnapshotVolume,
};
use palisade_proto::events::{
    DeviceType, Event, EventMode, EventType, File, Outcome, Signer, VersionInfo,
};

/// Seconds since the Unix epoch of an event's time.
#[must_use]
pub fn event_secs(event: &Event) -> i64 {
    event.ts.unix_micros().div_euclid(1_000_000)
}

/// Whether `event` records a decision on a file that the simulator can
/// replay: a file decision type, with an `allowed`, `blocked` or `audited`
/// outcome.
#[must_use]
pub fn is_replayable(event: &Event) -> bool {
    object_type(event).is_some()
        && matches!(
            event.outcome,
            Outcome::Allowed | Outcome::Blocked | Outcome::Audited
        )
}

/// The object type a decision event is about, from the event's own
/// `file.object_type`, or else from its type. `None` for an event that is
/// not a file decision.
fn object_type(event: &Event) -> Option<ObjectType> {
    let by_type = match event.event_type {
        EventType::ExecDecision => ObjectType::Executable,
        EventType::LibraryDecision => ObjectType::Library,
        EventType::DriverDecision => ObjectType::Driver,
        EventType::InstallerDecision => ObjectType::Installer,
        EventType::PackagedAppDecision => ObjectType::PackagedApp,
        EventType::ScriptDecision => ObjectType::Script(
            event
                .script
                .as_ref()
                .and_then(|s| s.kind)
                .unwrap_or(ScriptKind::Other),
        ),
        _ => return None,
    };
    Some(
        event
            .file
            .as_ref()
            .and_then(|f| f.object_type)
            .unwrap_or(by_type),
    )
}

/// The snapshot of a replayable event, or `None` for any other event
/// ([`is_replayable`]).
#[must_use]
pub fn snapshot(event: &Event) -> Option<FactsSnapshot> {
    if !is_replayable(event) {
        return None;
    }
    let object_type = object_type(event)?;
    let facts = event.file.as_ref().map(facts).unwrap_or_default();
    Some(FactsSnapshot {
        event_id: event.event_id.to_string(),
        device_id: Some(event.host.id.0.to_string()),
        timestamp: Some(event_secs(event)),
        object_type,
        facts,
        variables: BTreeMap::new(),
        context: context(event),
        device_state: SnapshotState {
            mode: event.mode.and_then(mode),
            ..SnapshotState::default()
        },
        recorded: recorded(event),
    })
}

/// The policy mode an event's mode stands for. `maintenance` and
/// `simulate` are not device modes the evaluator knows: the snapshot then
/// follows the policy's mode.
const fn mode(m: EventMode) -> Option<Mode> {
    match m {
        EventMode::Enforce => Some(Mode::Enforce),
        EventMode::Monitor => Some(Mode::Monitor),
        EventMode::Audit => Some(Mode::Audit),
        EventMode::Learning => Some(Mode::Learning),
        EventMode::Maintenance | EventMode::Simulate => None,
    }
}

fn recorded(event: &Event) -> Option<RecordedDecision> {
    let outcome = match event.outcome {
        Outcome::Allowed => SimOutcome::Allowed,
        Outcome::Blocked => SimOutcome::Blocked,
        Outcome::Audited => SimOutcome::AllowedAudit,
        _ => return None,
    };
    Some(RecordedDecision {
        outcome,
        rule_id: event.policy.as_ref().and_then(|p| p.rule_id),
    })
}

fn facts(file: &File) -> SnapshotFacts {
    let mut values = BTreeMap::new();
    let mut put = |field: Field, value: Option<String>| {
        if let Some(v) = value {
            values.insert(field, v);
        }
    };
    let h = &file.hashes;
    put(
        Field::HashSha256,
        h.sha256.as_ref().map(ToString::to_string),
    );
    put(Field::HashSha1, h.sha1.as_ref().map(ToString::to_string));
    put(Field::HashMd5, h.md5.as_ref().map(ToString::to_string));
    put(
        Field::HashAuthenticodeSha256,
        h.authenticode_sha256.as_ref().map(ToString::to_string),
    );
    put(
        Field::HashAuthenticodeSha1,
        h.authenticode_sha1.as_ref().map(ToString::to_string),
    );
    version_facts(&file.version_info, &mut put);
    SnapshotFacts {
        values,
        path: path(file),
        signers: signers(file.signers.as_slice()),
    }
}

fn version_facts(v: &VersionInfo, put: &mut impl FnMut(Field, Option<String>)) {
    let text = |t: &Option<palisade_proto::events::Name>| t.as_ref().map(|n| n.as_str().to_owned());
    put(Field::MetaOriginalFilename, text(&v.original_filename));
    put(Field::MetaInternalName, text(&v.internal_name));
    put(Field::MetaProductName, text(&v.product_name));
    put(Field::MetaCompanyName, text(&v.company));
    put(Field::MetaFileVersion, text(&v.file_version));
    put(Field::MetaProductVersion, text(&v.product_version));
    put(Field::MetaFileDescription, text(&v.description));
}

/// The path: the normalised form when there is one (drive letters, not
/// device paths), else the path as reported.
fn path(file: &File) -> Option<SnapshotPath> {
    let p = file.path_normalised.as_ref().or(file.path.as_ref())?;
    Some(SnapshotPath {
        path: p.as_str().to_owned(),
        alias: None,
        short_name_unresolved: false,
        fold_unknown: false,
        user_writable: file.user_writable_location,
        volume: file.device_type.and_then(|d| match d {
            DeviceType::Fixed => Some(SnapshotVolume::Fixed),
            DeviceType::Removable => Some(SnapshotVolume::Removable),
            DeviceType::Network => Some(SnapshotVolume::Network),
            DeviceType::Cdrom => Some(SnapshotVolume::Optical),
            DeviceType::Virtual => None,
        }),
    })
}

/// The signers, only when every result is known (see the module docs).
fn signers(list: &[Signer]) -> Option<Vec<SnapshotSigner>> {
    if list.is_empty() {
        return None;
    }
    list.iter()
        .map(|s| {
            let status = match (s.chain_valid, s.verification_error) {
                (Some(true), None | Some(0)) => SnapshotSignerStatus::Valid,
                (Some(false), _) => SnapshotSignerStatus::UntrustedRoot,
                _ => return None,
            };
            Some(SnapshotSigner {
                status,
                catalog: false,
                publisher: s.publisher.as_ref().map(|p| p.as_str().to_owned()),
                issuer: s.issuer.as_ref().map(|p| p.as_str().to_owned()),
                leaf_thumbprint_sha256: s
                    .leaf_thumbprint
                    .as_ref()
                    .filter(|t| t.as_bytes().len() == 32)
                    .map(ToString::to_string),
            })
        })
        .collect()
}

fn context(event: &Event) -> SnapshotContext {
    let user = event.user.as_ref();
    let text = |t: Option<&palisade_proto::events::Name>| t.map(|n| n.as_str().to_owned());
    let parent = event.process.as_ref().and_then(|p| p.parent.as_deref());
    let parent_path = parent
        .and_then(|p| p.image_path_normalised.as_ref().or(p.image_path.as_ref()))
        .map(|p| p.as_str().to_owned());
    let parent_file_name = parent_path
        .as_deref()
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let parent_hash_sha256 = parent.and_then(|p| p.hashes.sha256).map(|h| h.to_string());
    let parent_publisher = parent.and_then(|p| {
        p.signers
            .as_slice()
            .iter()
            .find(|s| s.chain_valid == Some(true) && matches!(s.verification_error, None | Some(0)))
            .and_then(|s| s.publisher.as_ref())
            .map(|n| n.as_str().to_owned())
    });
    let grandparent_path = event
        .process
        .as_ref()
        .and_then(|p| p.grandparent.as_ref())
        .and_then(|g| g.image_path.as_ref())
        .map(|p| p.as_str().to_owned());
    let grandparent_file_name = grandparent_path
        .as_deref()
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    SnapshotContext {
        user_sid: user
            .and_then(|u| u.sid.as_ref())
            .map(|s| s.as_str().to_owned()),
        user_account_name: user.and_then(|u| match (&u.domain, &u.name) {
            (Some(d), Some(n)) => Some(format!("{}\\{}", d.as_str(), n.as_str())),
            _ => None,
        }),
        user_upn: user.and_then(|u| text(u.upn.as_ref())),
        user_is_admin: user.and_then(|u| u.is_admin),
        user_is_elevated: user.and_then(|u| u.elevated),
        device_hostname: text(event.host.name.as_ref()),
        device_fqdn: text(event.host.fqdn.as_ref()),
        device_domain: text(event.host.domain.as_ref()),
        device_arch: text(event.host.arch.as_ref()),
        parent_path,
        parent_file_name,
        parent_hash_sha256,
        parent_publisher,
        grandparent_path,
        grandparent_file_name,
        ..SnapshotContext::default()
    }
}
