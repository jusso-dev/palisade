//! Recorded canonical decision events as simulator inputs (#71).
//!
//! [`snapshot`] turns one canonical decision event (`exec.decision`,
//! `library.decision` and the other file decisions) into the
//! [`FactsSnapshot`] that `palisade_policy::trace::simulate` replays. The
//! mapping copies every runtime fact the event faithfully records — file
//! hashes, paths, path variables, signer verification status and details,
//! user/device group SIDs, session facts, and process context — and never
//! fabricates missing ones, so absent facts remain unknown and fail closed.

use std::collections::BTreeMap;

use palisade_core::VerificationError;
use palisade_core::codeintegrity::SignatureType;
use palisade_policy::facts::PathVariable;
use palisade_policy::model::{Field, Mode, ObjectType, ScriptKind};
use palisade_policy::trace::simulate::{
    FactsSnapshot, RecordedDecision, SimOutcome, SnapshotContext, SnapshotFacts, SnapshotPath,
    SnapshotSigner, SnapshotSignerStatus, SnapshotState, SnapshotVolume,
};

use super::{
    DeviceType, Event, EventMode, EventType, File, IntegrityLevel, LogonType, Outcome, Signer,
    TerminalSessionKind, TokenElevationType, VersionInfo,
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
    let mut variables = BTreeMap::new();
    let facts = facts(event, &mut variables);
    extract_label_variables(event, &mut variables);
    Some(FactsSnapshot {
        event_id: event.event_id.to_string(),
        device_id: Some(event.host.id.0.to_string()),
        timestamp: Some(event_secs(event)),
        object_type,
        facts,
        variables,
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

fn facts(event: &Event, variables: &mut BTreeMap<String, Vec<String>>) -> SnapshotFacts {
    let mut values = BTreeMap::new();
    let mut put = |field: Field, value: Option<String>| {
        if let Some(v) = value {
            values.insert(field, v);
        }
    };
    if let Some(file) = &event.file {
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
        put(Field::MetaFileSize, file.size.map(|n| n.to_string()));
        put(
            Field::PackageFamilyName,
            file.package_name.as_ref().map(|n| n.as_str().to_owned()),
        );
    }
    if !values.contains_key(&Field::HashSha256)
        && let Some(script_hash) = event
            .script
            .as_ref()
            .and_then(|s| s.content_sha256.as_ref())
    {
        values.insert(Field::HashSha256, script_hash.to_string());
    }
    let path = event
        .file
        .as_ref()
        .and_then(|f| path(f, variables))
        .or_else(|| {
            event
                .script
                .as_ref()
                .and_then(|s| s.path.as_ref())
                .map(|p| SnapshotPath {
                    path: p.as_str().to_owned(),
                    alias: None,
                    short_name_unresolved: false,
                    fold_unknown: false,
                    user_writable: None,
                    volume: None,
                })
        });
    let signers = event
        .file
        .as_ref()
        .and_then(|f| signers(f.signers.as_slice()));
    SnapshotFacts {
        values,
        path,
        signers,
    }
}

fn version_facts(v: &VersionInfo, put: &mut impl FnMut(Field, Option<String>)) {
    let text = |t: &Option<super::Name>| t.as_ref().map(|n| n.as_str().to_owned());
    put(Field::MetaOriginalFilename, text(&v.original_filename));
    put(Field::MetaInternalName, text(&v.internal_name));
    put(Field::MetaProductName, text(&v.product_name));
    put(Field::MetaCompanyName, text(&v.company));
    put(Field::MetaFileVersion, text(&v.file_version));
    put(Field::MetaProductVersion, text(&v.product_version));
    put(Field::MetaFileDescription, text(&v.description));
}

/// The path: the normalised form when it is already a concrete drive/UNC path,
/// or the concrete `file.path` when `path_normalised` uses a leading `%VAR%`
/// substitution (which also binds that path variable for simulation).
fn path(file: &File, variables: &mut BTreeMap<String, Vec<String>>) -> Option<SnapshotPath> {
    let chosen = match (&file.path_normalised, &file.path) {
        (Some(norm), Some(raw)) => {
            if let Some((var_name, expanded_root)) =
                infer_path_variable(norm.as_str(), raw.as_str())
            {
                bind_variable(variables, &var_name, expanded_root);
                raw.as_str()
            } else if norm.as_str().starts_with('%')
                && palisade_core::path::normalize(raw.as_str()).is_resolved()
            {
                raw.as_str()
            } else {
                norm.as_str()
            }
        }
        (Some(norm), None) => norm.as_str(),
        (None, Some(raw)) => raw.as_str(),
        (None, None) => return None,
    };
    Some(SnapshotPath {
        path: chosen.to_owned(),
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

/// Infers a `%VAR%` binding when `normalised` starts with `%VAR%\<suffix>` and
/// `raw` is a concrete resolved drive/UNC path ending with the same `<suffix>`
/// (case-insensitively).
fn infer_path_variable(normalised: &str, raw: &str) -> Option<(String, String)> {
    let rest = normalised.strip_prefix('%')?;
    let end = rest.find('%')?;
    let var_name = &rest[..end];
    let canonical = canonical_var_name(PathVariable::from_name(var_name)?);
    let suffix = &rest[end + 1..];
    if suffix.is_empty() || !suffix.starts_with(['\\', '/']) {
        return None;
    }
    let norm_raw = palisade_core::path::normalize(raw);
    if !norm_raw.is_resolved() {
        return None;
    }
    let raw_str = norm_raw.as_str();
    let suffix_norm = suffix.replace('/', "\\");
    if raw_str.len() <= suffix_norm.len() {
        return None;
    }
    let split = raw_str.len() - suffix_norm.len();
    if !raw_str.is_char_boundary(split) {
        return None;
    }
    if !raw_str[split..].eq_ignore_ascii_case(&suffix_norm) {
        return None;
    }
    let root = &raw_str[..split];
    let root_candidate = if root.len() == 2 && root.ends_with(':') {
        format!("{root}\\")
    } else {
        root.to_owned()
    };
    if palisade_core::path::normalize(&root_candidate).is_resolved() {
        Some((canonical.to_owned(), root_candidate))
    } else {
        None
    }
}

/// Extracts explicit path variable bindings from `event.labels` under
/// `var.<name>` or `path_var.<name>` (values separated by `;`).
fn extract_label_variables(event: &Event, variables: &mut BTreeMap<String, Vec<String>>) {
    for (k, v) in event.labels.as_map() {
        let key = k.as_str();
        let Some(raw_name) = key
            .strip_prefix("var.")
            .or_else(|| key.strip_prefix("path_var."))
        else {
            continue;
        };
        let Some(var) = PathVariable::from_name(raw_name) else {
            continue;
        };
        let canonical = canonical_var_name(var);
        for part in v.as_str().split(';') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && palisade_core::path::normalize(trimmed).is_resolved() {
                bind_variable(variables, canonical, trimmed.to_owned());
            }
        }
    }
}

fn bind_variable(variables: &mut BTreeMap<String, Vec<String>>, canonical: &str, value: String) {
    let entry = variables.entry(canonical.to_owned()).or_default();
    if !entry
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(&value))
    {
        entry.push(value);
    }
}

const fn canonical_var_name(var: PathVariable) -> &'static str {
    match var {
        PathVariable::Windir => "WINDIR",
        PathVariable::System32 => "SYSTEM32",
        PathVariable::ProgramFiles => "PROGRAMFILES",
        PathVariable::ProgramData => "PROGRAMDATA",
        PathVariable::OsDrive => "OSDRIVE",
        PathVariable::UserProfile => "USERPROFILE",
        PathVariable::AppData => "APPDATA",
        PathVariable::LocalAppData => "LOCALAPPDATA",
        PathVariable::Temp => "TEMP",
        PathVariable::Public => "PUBLIC",
        PathVariable::Removable => "REMOVABLE",
        PathVariable::Hot => "HOT",
    }
}

/// The signers, only when every signer's verification result is known.
fn signers(list: &[Signer]) -> Option<Vec<SnapshotSigner>> {
    if list.is_empty() {
        return None;
    }
    list.iter()
        .map(|s| {
            let catalog = s
                .signature_type
                .and_then(SignatureType::from_code)
                .is_some_and(|t| {
                    matches!(
                        t,
                        SignatureType::CachedCatalog
                            | SignatureType::UncachedCatalog
                            | SignatureType::CatalogHint
                            | SignatureType::PackageCatalog
                    )
                });
            let status = signer_status(s.chain_valid, s.verification_error, catalog)?;
            let leaf_thumbprint_sha256 = s
                .leaf_thumbprint
                .as_ref()
                .filter(|t| t.as_bytes().len() == 32)
                .map(ToString::to_string);
            let leaf_thumbprint_sha1 = s
                .leaf_thumbprint
                .as_ref()
                .filter(|t| t.as_bytes().len() == 20)
                .map(ToString::to_string);
            Some(SnapshotSigner {
                status,
                catalog,
                publisher: s.publisher.as_ref().map(|p| p.as_str().to_owned()),
                issuer: s.issuer.as_ref().map(|p| p.as_str().to_owned()),
                leaf_thumbprint_sha256,
                leaf_thumbprint_sha1,
                leaf_tbs_hash: s.tbs_hash.as_ref().map(ToString::to_string),
                timestamp: s.timestamp.map(|t| t.unix_micros().div_euclid(1_000_000)),
            })
        })
        .collect()
}

fn signer_status(
    chain_valid: Option<bool>,
    verification_error: Option<u8>,
    catalog: bool,
) -> Option<SnapshotSignerStatus> {
    match (chain_valid, verification_error) {
        (Some(true), None | Some(0)) => Some(if catalog {
            SnapshotSignerStatus::CatalogSigned
        } else {
            SnapshotSignerStatus::Valid
        }),
        (_, Some(code)) if code != 0 => Some(match VerificationError::from_code(u16::from(code)) {
            Some(VerificationError::Expired) => SnapshotSignerStatus::Expired,
            Some(VerificationError::Revoked | VerificationError::RevokedByHash) => {
                SnapshotSignerStatus::Revoked
            }
            Some(VerificationError::InvalidHash | VerificationError::PageHashMismatch) => {
                SnapshotSignerStatus::DigestMismatch
            }
            _ => SnapshotSignerStatus::UntrustedRoot,
        }),
        (Some(false), None | Some(0)) => Some(SnapshotSignerStatus::UntrustedRoot),
        _ => None,
    }
}

fn context(event: &Event) -> SnapshotContext {
    let user = event.user.as_ref();
    let process = event.process.as_ref();
    let text = |t: Option<&super::Name>| t.map(|n| n.as_str().to_owned());

    let user_sid = user
        .and_then(|u| u.sid.as_ref())
        .or_else(|| process.and_then(|p| p.owner_sid.as_ref()))
        .map(|s| s.as_str().to_owned());
    let user_is_system = user_sid
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("S-1-5-18"));
    let user_is_service_account = user_sid.as_deref().and_then(|s| {
        if s.eq_ignore_ascii_case("S-1-5-19")
            || s.eq_ignore_ascii_case("S-1-5-20")
            || s.get(..9)
                .is_some_and(|p| p.eq_ignore_ascii_case("S-1-5-80-"))
        {
            Some(true)
        } else {
            None
        }
    });
    let user_is_elevated = user.and_then(|u| u.elevated).or_else(|| {
        process
            .and_then(|p| p.token_elevation_type)
            .and_then(|e| match e {
                TokenElevationType::Full => Some(true),
                TokenElevationType::Limited => Some(false),
                TokenElevationType::Default => None,
            })
    });
    let user_integrity_level = process
        .and_then(|p| p.integrity_level)
        .map(|l| integrity_name(l).to_owned());

    let user_groups = extract_principal_list_from_labels(event, "user.groups", "user_groups");
    let user_primary_group = label_value(event, "user.primary_group")
        .or_else(|| label_value(event, "user_primary_group"))
        .filter(|s| is_sid_or_object_id(s))
        .map(str::to_owned);

    let device_groups = extract_device_groups(event);
    let device_tags = extract_tags_from_labels(event);
    let device_os_build = event
        .host
        .os_build
        .as_ref()
        .and_then(|b| parse_os_build(b.as_str()));

    let (session_type, session_is_remote, session_client_hostname, session_client_ip) =
        extract_session(user);

    let parent = process.and_then(|p| p.parent.as_deref());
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
    let grandparent_path = process
        .and_then(|p| p.grandparent.as_ref())
        .and_then(|g| g.image_path.as_ref())
        .map(|p| p.as_str().to_owned());
    let grandparent_file_name = grandparent_path
        .as_deref()
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    SnapshotContext {
        user_sid,
        user_account_name: user.and_then(|u| match (&u.domain, &u.name) {
            (Some(d), Some(n)) => Some(format!("{}\\{}", d.as_str(), n.as_str())),
            _ => None,
        }),
        user_upn: user.and_then(|u| text(u.upn.as_ref())),
        user_groups,
        user_primary_group,
        user_is_admin: user.and_then(|u| u.is_admin),
        user_is_elevated,
        user_is_service_account,
        user_is_system,
        user_integrity_level,
        device_hostname: text(event.host.name.as_ref()),
        device_fqdn: text(event.host.fqdn.as_ref()),
        device_domain: text(event.host.domain.as_ref()),
        device_groups,
        device_tags,
        device_os_version: text(event.host.os_build.as_ref().or(event.host.os.as_ref())),
        device_os_build,
        device_arch: text(event.host.arch.as_ref()),
        session_type,
        session_id: user.and_then(|u| u.session_id),
        session_client_hostname,
        session_client_ip,
        session_is_remote,
        parent_path,
        parent_file_name,
        parent_hash_sha256,
        parent_publisher,
        grandparent_path,
        grandparent_file_name,
        process_command_line: process
            .and_then(|p| p.cmdline.as_ref())
            .map(|c| c.as_str().to_owned()),
        ..SnapshotContext::default()
    }
}

const fn integrity_name(level: IntegrityLevel) -> &'static str {
    match level {
        IntegrityLevel::Untrusted => "untrusted",
        IntegrityLevel::Low => "low",
        IntegrityLevel::Medium => "medium",
        IntegrityLevel::MediumPlus => "medium_plus",
        IntegrityLevel::High => "high",
        IntegrityLevel::System => "system",
        IntegrityLevel::Protected => "protected",
    }
}

fn extract_session(
    user: Option<&super::User>,
) -> (Option<String>, Option<bool>, Option<String>, Option<String>) {
    if let Some(session) = user.and_then(|u| u.session.as_ref()) {
        let kind = match session.kind {
            TerminalSessionKind::Console => "console",
            TerminalSessionKind::RemoteDesktop => "rdp",
            TerminalSessionKind::Services => "service",
        };
        let remote = session.kind == TerminalSessionKind::RemoteDesktop;
        let client_hostname = remote
            .then(|| {
                session
                    .client_hostname
                    .as_ref()
                    .map(|n| n.as_str().to_owned())
            })
            .flatten();
        let client_ip = remote
            .then(|| session.client_ip.map(|ip| ip.0.to_string()))
            .flatten();
        return (
            Some(kind.to_owned()),
            Some(remote),
            client_hostname,
            client_ip,
        );
    }
    if let Some(logon) = user.and_then(|u| u.logon_type) {
        let mapped = match logon {
            LogonType::Interactive | LogonType::CachedInteractive => Some(("console", false)),
            LogonType::RemoteInteractive | LogonType::CachedRemoteInteractive => {
                Some(("rdp", true))
            }
            LogonType::Service => Some(("service", false)),
            LogonType::Batch => Some(("batch", false)),
            LogonType::Network | LogonType::NetworkCleartext => Some(("network", true)),
            LogonType::Unlock | LogonType::NewCredentials | LogonType::CachedUnlock => None,
        };
        if let Some((kind, remote)) = mapped {
            return (Some(kind.to_owned()), Some(remote), None, None);
        }
    }
    (None, None, None, None)
}

fn label_value<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
    event
        .labels
        .as_map()
        .iter()
        .find(|(k, _)| k.as_str() == key)
        .map(|(_, v)| v.as_str())
}

fn extract_principal_list_from_labels(
    event: &Event,
    primary_key: &str,
    alt_key: &str,
) -> Option<Vec<String>> {
    let raw = label_value(event, primary_key).or_else(|| label_value(event, alt_key))?;
    parse_sid_or_object_id_list(raw.split([',', ';']))
}

fn extract_device_groups(event: &Event) -> Option<Vec<String>> {
    if !event.host.groups.is_empty() {
        return parse_sid_or_object_id_list(event.host.groups.iter().map(super::Name::as_str));
    }
    extract_principal_list_from_labels(event, "device.groups", "device_groups")
}

/// Keeps a group list only when every entry is a SID or directory object ID
/// (UUID), so display-name groups never turn into an incomplete list that
/// could falsely satisfy `not_member_of`.
fn parse_sid_or_object_id_list<'a>(
    items: impl IntoIterator<Item = &'a str>,
) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_sid_or_object_id(trimmed) {
            return None;
        }
        out.push(trimmed.to_owned());
    }
    (!out.is_empty()).then_some(out)
}

fn is_sid_or_object_id(s: &str) -> bool {
    s.parse::<super::Sid>().is_ok() || s.parse::<super::Guid>().is_ok()
}

fn extract_tags_from_labels(event: &Event) -> Option<Vec<String>> {
    let raw = label_value(event, "device.tags").or_else(|| label_value(event, "device_tags"))?;
    let tags: Vec<String> = raw
        .split([',', ';'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();
    (!tags.is_empty()).then_some(tags)
}

fn parse_os_build(raw: &str) -> Option<u32> {
    let head = raw.split('.').next()?.trim();
    head.parse::<u32>().ok()
}
