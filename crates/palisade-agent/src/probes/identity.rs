//! Local Administrators hygiene probes (#210, restrict administrative
//! privileges).
//!
//! [`LocalAdministratorsProbe`] lists the direct members of the built-in
//! Administrators group with their SID, kind (built-in, local or domain)
//! and, for the built-in Administrator account, whether it is enabled. It
//! passes when the built-in Administrator is disabled and no local account
//! other than it is a member: local administrator accounts are the ones an
//! attacker reuses across machines.

#![forbid(unsafe_code)]

use palisade_core::platform::{Hive, RegistryValue};
use palisade_proto::events::ProbeStatus;
use serde_json::{Value, json};

use super::{ComplianceProbe, ProbeContext, ProbeResult};
use crate::profile::os_ids;

/// The built-in Administrators group.
pub const ADMINISTRATORS: &str = "S-1-5-32-544";

/// The relative ID of the built-in Administrator account.
const ADMINISTRATOR_RID: u32 = 500;

/// Offset of the account control flags in a local account's `F` record.
const F_ACCOUNT_CONTROL: usize = 0x38;

/// The account-disabled account control flag.
const ACB_DISABLED: u16 = 0x0001;

/// What kind of account a member is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberKind {
    /// The built-in Administrator account (RID 500) of this machine.
    BuiltIn,
    /// Another account of this machine.
    Local,
    /// A domain account or group.
    Domain,
    /// A well-known or other account, such as `NT AUTHORITY\...`.
    WellKnown,
}

impl MemberKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::BuiltIn => "built_in",
            Self::Local => "local",
            Self::Domain => "domain",
            Self::WellKnown => "well_known",
        }
    }
}

/// Classifies `sid` against the machine's account domain SID.
#[must_use]
pub fn classify(sid: &str, machine_sid: Option<&str>) -> MemberKind {
    let upper = sid.to_ascii_uppercase();
    if let Some(machine) = machine_sid
        && let Some(rid) = upper
            .strip_prefix(&machine.to_ascii_uppercase())
            .and_then(|r| r.strip_prefix('-'))
        && !rid.contains('-')
    {
        return if rid.parse::<u32>() == Ok(ADMINISTRATOR_RID) {
            MemberKind::BuiltIn
        } else {
            MemberKind::Local
        };
    }
    if upper.starts_with("S-1-5-21-") {
        MemberKind::Domain
    } else {
        MemberKind::WellKnown
    }
}

/// Whether the local account with relative ID `rid` is enabled, from its
/// record in the security accounts database. `None` when the record cannot
/// be read (the agent is not SYSTEM, or the layout is unexpected).
#[must_use]
pub fn local_account_enabled(
    registry: &dyn palisade_core::platform::Registry,
    rid: u32,
) -> Option<bool> {
    let key = format!("{}\\{rid:08X}", os_ids::SAM_ACCOUNT_USERS);
    match registry.value(Hive::LocalMachine, &key, "F") {
        Ok(Some(RegistryValue::Binary(bytes))) => {
            let flags = bytes.get(F_ACCOUNT_CONTROL..F_ACCOUNT_CONTROL + 2)?;
            let flags = u16::from_le_bytes([flags[0], flags[1]]);
            Some(flags & ACB_DISABLED == 0)
        }
        _ => None,
    }
}

/// The local Administrators membership probe.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalAdministratorsProbe;

impl ComplianceProbe for LocalAdministratorsProbe {
    fn id(&self) -> &str {
        "local_administrators"
    }

    fn collect(&self, ctx: &ProbeContext<'_>) -> Vec<ProbeResult> {
        let mut result = ProbeResult {
            id: self.id().to_owned(),
            description: "The built-in Administrator account is disabled and no other local \
                          account is a member of the local Administrators group."
                .to_owned(),
            ism_ids: Vec::new(),
            status: ProbeStatus::Fail,
            observed: serde_json::Map::new(),
            expected: json!({
                "built_in_administrator": "disabled",
                "other_local_members": 0,
            }),
            source: format!(
                "NetLocalGroupGetMembers {ADMINISTRATORS}; LookupAccountSidW; registry \
                 HKLM\\{} (machine SID); registry HKLM\\{}\\<RID>\\F (account flags)",
                os_ids::ACCOUNT_DOMAIN_SID,
                os_ids::SAM_ACCOUNT_USERS
            ),
            user_sid: None,
            note: None,
        };
        let members = match ctx.identity.local_group_members(ADMINISTRATORS) {
            Ok(members) => members,
            Err(e) => {
                result.status = ProbeStatus::Error;
                result.note = Some(format!("Could not list the Administrators group: {e}."));
                return vec![result];
            }
        };
        let machine_sid = crate::image::vdi::read_machine_sid(ctx.registry);
        // The built-in Administrator's state matters whether or not it is
        // still a member: an enabled one is a well-known target.
        let builtin_enabled = local_account_enabled(ctx.registry, ADMINISTRATOR_RID);
        let mut listed = Vec::new();
        let mut other_local = 0_u32;
        for sid in &members {
            let kind = classify(sid, machine_sid.as_deref());
            let mut entry = serde_json::Map::new();
            entry.insert("sid".to_owned(), json!(sid));
            entry.insert("type".to_owned(), json!(kind.as_str()));
            if let Ok(Some(name)) = ctx.identity.account_name(sid) {
                let full = match name.domain {
                    Some(domain) => format!("{domain}\\{}", name.name),
                    None => name.name,
                };
                entry.insert("name".to_owned(), json!(full));
            }
            let enabled = match kind {
                MemberKind::BuiltIn => builtin_enabled,
                MemberKind::Local => {
                    other_local += 1;
                    sid.rsplit('-')
                        .next()
                        .and_then(|r| r.parse::<u32>().ok())
                        .and_then(|rid| local_account_enabled(ctx.registry, rid))
                }
                MemberKind::Domain | MemberKind::WellKnown => None,
            };
            if let Some(enabled) = enabled {
                entry.insert("enabled".to_owned(), json!(enabled));
            }
            listed.push(Value::Object(entry));
        }
        result
            .observed
            .insert("members".to_owned(), Value::Array(listed));
        result
            .observed
            .insert("other_local_members".to_owned(), json!(other_local));
        result.observed.insert(
            "built_in_administrator".to_owned(),
            json!(match builtin_enabled {
                Some(true) => "enabled",
                Some(false) => "disabled",
                None => "unknown",
            }),
        );
        let unknown = match (machine_sid.is_some(), builtin_enabled.is_some()) {
            (false, _) => Some("Could not read the machine SID to tell local from domain members."),
            (true, false) => Some("Could not read the built-in Administrator account's state."),
            (true, true) => None,
        };
        result.status = if builtin_enabled == Some(true) || other_local > 0 {
            ProbeStatus::Fail
        } else if let Some(note) = unknown {
            result.note = Some(note.to_owned());
            ProbeStatus::Error
        } else {
            ProbeStatus::Pass
        };
        vec![result]
    }
}
