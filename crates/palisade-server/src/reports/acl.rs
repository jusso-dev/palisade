//! Path-rule ACL safety (#212, ISM-1392, ISM-1746).
//!
//! A path rule is only as safe as the ACL of the folder it trusts: if a
//! non-administrator can write to the folder, or change its permissions,
//! they can drop a program there and the rule allows it. This module is
//! the server half of the writable-path scan:
//!
//! - [`AclScan`] is the scan artefact an agent sends: each folder's
//!   security descriptor ([`SecurityDescriptor`]) and the principals it
//!   probed ([`Principal`]). It travels compressed ([`encode`],
//!   [`decode`]) rather than as per-path events.
//! - [`effective_access`] is a reference effective-access check over one
//!   descriptor for one principal, as an access check with a client
//!   context built from SIDs computes it, without impersonation: ACEs in
//!   order, deny ACEs, inherit-only ACEs skipped, generic rights mapped,
//!   the owner's implicit rights (unless an `OWNER RIGHTS` ACE replaces
//!   them), a mandatory integrity label's no-write-up policy, and
//!   conditional ACEs best effort (a conditional allow is reported as a
//!   possible grant, a conditional deny is never relied on).
//! - [`writable_paths`] is the per-host writable-path list, which feeds
//!   the bypass-harness targets (#213).
//! - [`assess`] gives every path rule of a policy a [`Verdict`] per host
//!   (`safe | user_writable | acl_changeable | unknown`) with the offending
//!   principal and ACE, and [`ism_inputs`] turns that into ISM-1392 and
//!   ISM-1746 evaluator inputs.
//! - [`missing_system_exceptions`] checks that a broad allow of the
//!   Windows folder has exceptions for the known user-writable system
//!   subfolders.
//! - [`writable_dirs`] is what the policy linter consults
//!   (`palisade_policy::analysis::Facts::writable_dirs`) to warn about or
//!   block a new path rule on a user-writable location.
//! - [`plan`] is the scan schedule: a full scan weekly, path-rule folders
//!   daily, and an immediate re-check after a file-integrity ACL-change
//!   event (#183).
//!
//! # Conservative by design
//!
//! A rule's verdict considers its root folder and every scanned folder
//! below it, so a writable subfolder that a wildcard could reach is
//! reported. A folder the scan did not cover is `unknown`, never `safe`.
//! Administrator SIDs in a probe token are deny-only, as in a filtered
//! standard-user token: they can deny but never grant.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::model::{
    ActionKind, Criterion, Field, Match, Operator, PolicyDocument, RuleId, RuleSetId,
};
use palisade_proto::events::{HostId, Timestamp};
use serde::{Deserialize, Serialize};

use super::{DAY_MICROS, HOUR_MICROS, csv_row, serde_name};

/// `FILE_LIST_DIRECTORY` / `FILE_READ_DATA`.
pub const FILE_READ_DATA: u32 = 0x0001;
/// `FILE_ADD_FILE` / `FILE_WRITE_DATA`.
pub const FILE_ADD_FILE: u32 = 0x0002;
/// `FILE_ADD_SUBDIRECTORY` / `FILE_APPEND_DATA`.
pub const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
/// `FILE_WRITE_EA`.
pub const FILE_WRITE_EA: u32 = 0x0010;
/// `FILE_DELETE_CHILD`.
pub const FILE_DELETE_CHILD: u32 = 0x0040;
/// `FILE_WRITE_ATTRIBUTES`.
pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
/// `DELETE`.
pub const DELETE: u32 = 0x0001_0000;
/// `READ_CONTROL`.
pub const READ_CONTROL: u32 = 0x0002_0000;
/// `WRITE_DAC`.
pub const WRITE_DAC: u32 = 0x0004_0000;
/// `WRITE_OWNER`.
pub const WRITE_OWNER: u32 = 0x0008_0000;
/// `SYNCHRONIZE`.
pub const SYNCHRONIZE: u32 = 0x0010_0000;
/// `GENERIC_ALL`.
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// `GENERIC_EXECUTE`.
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;
/// `GENERIC_READ`.
pub const GENERIC_READ: u32 = 0x8000_0000;
/// `FILE_ALL_ACCESS`: what `GENERIC_ALL` maps to for files and folders.
pub const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
/// `FILE_GENERIC_WRITE`.
pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
/// `FILE_GENERIC_READ`.
pub const FILE_GENERIC_READ: u32 = 0x0012_0089;
/// `FILE_GENERIC_EXECUTE`.
pub const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;

/// The rights a mandatory label's no-write-up policy withholds.
const WRITE_CLASS: u32 = FILE_ADD_FILE
    | FILE_ADD_SUBDIRECTORY
    | FILE_WRITE_EA
    | FILE_DELETE_CHILD
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER;

/// `Everyone`.
pub const SID_EVERYONE: &str = "S-1-1-0";
/// `CREATOR OWNER`.
pub const SID_CREATOR_OWNER: &str = "S-1-3-0";
/// `OWNER RIGHTS`.
pub const SID_OWNER_RIGHTS: &str = "S-1-3-4";
/// `INTERACTIVE`.
pub const SID_INTERACTIVE: &str = "S-1-5-4";
/// `Authenticated Users`.
pub const SID_AUTHENTICATED_USERS: &str = "S-1-5-11";
/// `BUILTIN\Users`.
pub const SID_USERS: &str = "S-1-5-32-545";
/// `BUILTIN\Guests`.
pub const SID_GUESTS: &str = "S-1-5-32-546";

/// The largest decoded scan artefact accepted, in bytes.
pub const MAX_ARTEFACT_BYTES: usize = 64 * 1024 * 1024;

/// A right the safety check evaluates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Right {
    /// `FILE_ADD_FILE` (`FILE_WRITE_DATA`): create a file in the folder.
    AddFile,
    /// `FILE_ADD_SUBDIRECTORY` (`FILE_APPEND_DATA`): create a subfolder.
    AddSubdirectory,
    /// `FILE_DELETE_CHILD`: delete any file in the folder.
    DeleteChild,
    /// `DELETE`: delete or rename the folder.
    Delete,
    /// `WRITE_DAC`: change the folder's permissions.
    WriteDac,
    /// `WRITE_OWNER`: take ownership of the folder.
    WriteOwner,
    /// `FILE_DELETE_CHILD` on the parent: delete and replace the folder.
    ParentDeleteChild,
}

impl Right {
    /// The rights evaluated on the folder itself, in report order.
    pub const ON_FOLDER: [Self; 6] = [
        Self::AddFile,
        Self::AddSubdirectory,
        Self::DeleteChild,
        Self::Delete,
        Self::WriteDac,
        Self::WriteOwner,
    ];

    /// The access-mask bit.
    #[must_use]
    pub const fn mask(self) -> u32 {
        match self {
            Self::AddFile => FILE_ADD_FILE,
            Self::AddSubdirectory => FILE_ADD_SUBDIRECTORY,
            Self::DeleteChild | Self::ParentDeleteChild => FILE_DELETE_CHILD,
            Self::Delete => DELETE,
            Self::WriteDac => WRITE_DAC,
            Self::WriteOwner => WRITE_OWNER,
        }
    }

    /// Whether the right lets the principal put content in the folder.
    #[must_use]
    pub const fn writes(self) -> bool {
        !self.changes_acl()
    }

    /// Whether the right lets the principal change the folder's ACL.
    #[must_use]
    pub const fn changes_acl(self) -> bool {
        matches!(self, Self::WriteDac | Self::WriteOwner)
    }
}

/// The type of an ACE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AceKind {
    /// `ACCESS_ALLOWED_ACE`.
    Allow,
    /// `ACCESS_DENIED_ACE`.
    Deny,
    /// `ACCESS_ALLOWED_CALLBACK_ACE`: allow, when its condition holds.
    AllowConditional,
    /// `ACCESS_DENIED_CALLBACK_ACE`: deny, when its condition holds.
    DenyConditional,
}

/// One access-control entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ace {
    /// Its type.
    pub kind: AceKind,
    /// The trustee, as a SID string.
    pub sid: String,
    /// The access mask, generic bits included.
    pub mask: u32,
    /// `INHERITED_ACE`: it came from a parent.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub inherited: bool,
    /// `INHERIT_ONLY_ACE`: it applies to children only.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub inherit_only: bool,
    /// `OBJECT_INHERIT_ACE`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub object_inherit: bool,
    /// `CONTAINER_INHERIT_ACE`.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub container_inherit: bool,
    /// A conditional ACE's condition, in SDDL, for reading only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
}

/// A mandatory integrity level, lowest first.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityLevel {
    /// Untrusted.
    Untrusted,
    /// Low.
    Low,
    /// Medium: a standard user's token, and an unlabelled object.
    #[default]
    Medium,
    /// High.
    High,
    /// System.
    System,
}

/// A mandatory label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrityLabel {
    /// The object's level.
    pub level: IntegrityLevel,
    /// `SYSTEM_MANDATORY_LABEL_NO_WRITE_UP`.
    #[serde(default = "yes")]
    pub no_write_up: bool,
}

const fn yes() -> bool {
    true
}

/// A folder's security descriptor, as the agent read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityDescriptor {
    /// The owner SID, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// The DACL. `None` is a NULL DACL, which grants everyone everything;
    /// an empty list grants nothing.
    #[serde(default)]
    pub dacl: Option<Vec<Ace>>,
    /// `SE_DACL_PROTECTED`: inheritance from the parent is broken.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub protected: bool,
    /// The mandatory label, when the SACL has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<IntegrityLabel>,
}

/// A principal the scan probes: a SID and the group SIDs its token holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    /// A display name, such as `BUILTIN\Users`.
    pub name: String,
    /// The SID.
    pub sid: String,
    /// The token's group SIDs. `Everyone` is always added; administrator
    /// SIDs are deny-only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// The token's integrity level.
    #[serde(default)]
    pub integrity: IntegrityLevel,
}

impl Principal {
    /// A probe for a well-known group: its SID, `Everyone`, and
    /// `Authenticated Users` unless it is `Everyone` or `Guests`.
    #[must_use]
    pub fn group(name: &str, sid: &str) -> Self {
        let mut groups = vec![SID_EVERYONE.to_owned()];
        if sid != SID_EVERYONE && sid != SID_GUESTS {
            groups.push(SID_AUTHENTICATED_USERS.to_owned());
        }
        Self {
            name: name.to_owned(),
            sid: sid.to_owned(),
            groups,
            integrity: IntegrityLevel::Medium,
        }
    }

    /// The probe principals every scan evaluates: `Everyone`,
    /// `Authenticated Users`, `Users`, `INTERACTIVE`, `BUILTIN\Guests` and,
    /// on a domain member, the domain users group. Logged-on standard
    /// users are added by the agent with their own groups.
    #[must_use]
    pub fn standard(domain_users: Option<&str>) -> Vec<Self> {
        let mut out = vec![
            Self::group("Everyone", SID_EVERYONE),
            Self::group("Authenticated Users", SID_AUTHENTICATED_USERS),
            Self::group("BUILTIN\\Users", SID_USERS),
            Self::group("INTERACTIVE", SID_INTERACTIVE),
            Self::group("BUILTIN\\Guests", SID_GUESTS),
        ];
        if let Some(sid) = domain_users {
            let mut p = Self::group("Domain Users", sid);
            p.groups.push(SID_USERS.to_owned());
            out.push(p);
        }
        out
    }
}

/// Whether `sid` is an administrative identity: never a grant in a
/// standard-user probe.
#[must_use]
pub fn is_admin_sid(sid: &str) -> bool {
    let s = sid.to_ascii_uppercase();
    if matches!(
        s.as_str(),
        "S-1-5-32-544" | "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-5-32-549" | "S-1-5-32-551"
    ) || s.starts_with("S-1-5-80-")
    {
        return true;
    }
    // Domain or local: Administrator (500), Domain Admins (512), Schema
    // Admins (518), Enterprise Admins (519).
    s.starts_with("S-1-5-21-")
        && s.rsplit('-')
            .next()
            .is_some_and(|rid| matches!(rid, "500" | "512" | "518" | "519"))
}

/// A probe token: enabled SIDs (grant and deny) and deny-only SIDs.
struct Token {
    enabled: BTreeSet<String>,
    deny_only: BTreeSet<String>,
    integrity: IntegrityLevel,
}

impl Token {
    fn of(p: &Principal) -> Self {
        let mut enabled = BTreeSet::new();
        let mut deny_only = BTreeSet::new();
        for sid in std::iter::once(&p.sid)
            .chain(&p.groups)
            .map(String::as_str)
            .chain([SID_EVERYONE])
        {
            let s = sid.to_ascii_uppercase();
            if is_admin_sid(&s) {
                deny_only.insert(s);
            } else {
                enabled.insert(s);
            }
        }
        Self {
            enabled,
            deny_only,
            integrity: p.integrity,
        }
    }

    fn grants(&self, sid: &str) -> bool {
        self.enabled.contains(&sid.to_ascii_uppercase())
    }

    fn denies(&self, sid: &str) -> bool {
        let s = sid.to_ascii_uppercase();
        self.enabled.contains(&s) || self.deny_only.contains(&s)
    }
}

/// Maps generic bits to the file-object specific rights.
#[must_use]
pub const fn map_generic(mask: u32) -> u32 {
    let mut out = mask & !(GENERIC_ALL | GENERIC_EXECUTE | GENERIC_WRITE | GENERIC_READ);
    if mask & GENERIC_ALL != 0 {
        out |= FILE_ALL_ACCESS;
    }
    if mask & GENERIC_WRITE != 0 {
        out |= FILE_GENERIC_WRITE;
    }
    if mask & GENERIC_READ != 0 {
        out |= FILE_GENERIC_READ;
    }
    if mask & GENERIC_EXECUTE != 0 {
        out |= FILE_GENERIC_EXECUTE;
    }
    out
}

/// Where a granted right came from.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum Grant {
    /// An ACE.
    Ace {
        /// Its position in the DACL.
        index: usize,
        /// Its trustee.
        sid: String,
        /// Its type.
        kind: AceKind,
        /// Its mask.
        mask: u32,
        /// Whether it was inherited.
        inherited: bool,
    },
    /// The owner's implicit `READ_CONTROL` and `WRITE_DAC`.
    Owner {
        /// The owner SID.
        sid: String,
    },
    /// A NULL DACL.
    NullDacl,
}

/// One principal's effective access to one descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Access {
    /// Rights certainly granted (specific bits).
    pub granted: u32,
    /// Rights a conditional ACE may also grant.
    pub maybe: u32,
    /// The first grant of each evaluated right.
    pub sources: BTreeMap<u32, Grant>,
    /// A conditional ACE matched, so the result is best effort.
    pub conditional: bool,
}

impl Access {
    /// Whether `right` is certainly granted.
    #[must_use]
    pub const fn has(&self, mask: u32) -> bool {
        self.granted & mask != 0
    }
}

fn record(access: &mut Access, newly: u32, grant: &Grant) {
    for r in Right::ON_FOLDER {
        let bit = r.mask();
        if newly & bit != 0 {
            access.sources.entry(bit).or_insert_with(|| grant.clone());
        }
    }
}

/// The effective access of `principal` to an object with `sd`.
#[must_use]
pub fn effective_access(sd: &SecurityDescriptor, principal: &Principal) -> Access {
    let token = Token::of(principal);
    let mut a = Access::default();
    let Some(dacl) = &sd.dacl else {
        a.granted = FILE_ALL_ACCESS;
        record(&mut a, FILE_ALL_ACCESS, &Grant::NullDacl);
        return limit_by_label(a, sd, &token);
    };
    let is_owner = sd.owner.as_deref().is_some_and(|o| token.grants(o));
    let owner_rights_ace = dacl
        .iter()
        .any(|e| !e.inherit_only && e.sid.eq_ignore_ascii_case(SID_OWNER_RIGHTS));
    if is_owner && !owner_rights_ace {
        let implicit = READ_CONTROL | WRITE_DAC;
        a.granted |= implicit;
        if let Some(owner) = &sd.owner {
            record(&mut a, implicit, &Grant::Owner { sid: owner.clone() });
        }
    }
    let mut denied = 0u32;
    for (index, ace) in dacl.iter().enumerate() {
        if ace.inherit_only {
            continue;
        }
        // `CREATOR OWNER` is a placeholder for children; `OWNER RIGHTS`
        // applies to whoever owns the object.
        let (grants, denies) = if ace.sid.eq_ignore_ascii_case(SID_CREATOR_OWNER) {
            (false, false)
        } else if ace.sid.eq_ignore_ascii_case(SID_OWNER_RIGHTS) {
            (is_owner, is_owner)
        } else {
            (token.grants(&ace.sid), token.denies(&ace.sid))
        };
        let mask = map_generic(ace.mask);
        let grant = || Grant::Ace {
            index,
            sid: ace.sid.clone(),
            kind: ace.kind,
            mask: ace.mask,
            inherited: ace.inherited,
        };
        match ace.kind {
            AceKind::Deny if denies => denied |= mask & !a.granted,
            AceKind::Allow if grants => {
                let newly = mask & !denied & !a.granted;
                a.granted |= newly;
                record(&mut a, newly, &grant());
            }
            AceKind::AllowConditional if grants => {
                a.conditional = true;
                let newly = mask & !denied & !a.granted & !a.maybe;
                a.maybe |= newly;
                record(&mut a, newly, &grant());
            }
            // A conditional deny may not apply, so it never protects.
            AceKind::DenyConditional if denies => a.conditional = true,
            _ => {}
        }
    }
    limit_by_label(a, sd, &token)
}

fn limit_by_label(mut a: Access, sd: &SecurityDescriptor, token: &Token) -> Access {
    let label = sd.integrity.unwrap_or(IntegrityLabel {
        level: IntegrityLevel::Medium,
        no_write_up: true,
    });
    if label.no_write_up && label.level > token.integrity {
        a.granted &= !WRITE_CLASS;
        a.maybe &= !WRITE_CLASS;
        a.sources.retain(|bit, _| bit & WRITE_CLASS == 0);
    }
    a
}

/// One folder in a scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderAcl {
    /// The folder's full path.
    pub path: String,
    /// Its security descriptor.
    pub sd: SecurityDescriptor,
}

/// What started a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    /// Every directory on every fixed volume, plus the well-known roots.
    Full,
    /// The folders path rules reference.
    PathRules,
    /// Folders a file-integrity ACL-change event named (#183).
    AclChange,
}

/// A writable-path scan artefact from one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclScan {
    /// The host.
    pub host: HostId,
    /// When the scan finished.
    pub at: Timestamp,
    /// What started it.
    pub kind: ScanKind,
    /// The host's path variables (`PROGRAMFILES` to `C:\Program Files`),
    /// to resolve rules written with variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub variables: BTreeMap<String, String>,
    /// The principals probed.
    pub principals: Vec<Principal>,
    /// The folders.
    pub folders: Vec<FolderAcl>,
}

/// A scan artefact could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum ArtefactError {
    /// The compressed data is corrupt or larger than [`MAX_ARTEFACT_BYTES`].
    Decompress(String),
    /// The JSON is not a scan.
    Json(String),
}

impl core::fmt::Display for ArtefactError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Decompress(e) => write!(f, "scan artefact does not decompress: {e}"),
            Self::Json(e) => write!(f, "scan artefact is not a scan: {e}"),
        }
    }
}

impl std::error::Error for ArtefactError {}

/// A scan as its compressed artefact: JSON, then raw deflate.
///
/// # Errors
///
/// A serialisation error, which a scan never produces.
pub fn encode(scan: &AclScan) -> Result<Vec<u8>, serde_json::Error> {
    let json = serde_json::to_vec(scan)?;
    Ok(miniz_oxide::deflate::compress_to_vec(&json, 6))
}

/// Reads a compressed scan artefact.
///
/// # Errors
///
/// [`ArtefactError`] when it does not decompress within
/// [`MAX_ARTEFACT_BYTES`] or is not a scan.
pub fn decode(bytes: &[u8]) -> Result<AclScan, ArtefactError> {
    let json = miniz_oxide::inflate::decompress_to_vec_with_limit(bytes, MAX_ARTEFACT_BYTES)
        .map_err(|e| ArtefactError::Decompress(e.to_string()))?;
    serde_json::from_slice(&json).map_err(|e| ArtefactError::Json(e.to_string()))
}

/// The key a path is compared by: normalised and case-folded, without a
/// trailing separator.
fn key(path: &str) -> String {
    let n = palisade_core::path::normalize(path.trim());
    palisade_policy::ops::fold_path(n.as_str().trim_end_matches('\\'), false)
}

/// `child` is `parent` or below it (both keys).
fn under(child: &str, parent: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|r| r.is_empty() || r.starts_with('\\'))
}

/// `%NAME%\rest` resolved with the host's variables; `None` when the
/// variable is unknown.
fn resolve(path: &str, variables: &BTreeMap<String, String>) -> Option<String> {
    let Some(rest) = path.strip_prefix('%') else {
        return Some(path.to_owned());
    };
    let (name, tail) = rest.split_once('%')?;
    let value = variables
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)?;
    Some(format!("{}{tail}", value.trim_end_matches('\\')))
}

/// One principal's dangerous rights on a folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exposure {
    /// The principal's name.
    pub principal: String,
    /// Its SID.
    pub sid: String,
    /// The rights it certainly holds.
    pub rights: Vec<Right>,
    /// The rights only a conditional ACE grants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_rights: Vec<Right>,
    /// The grant behind the first right.
    pub grant: Grant,
}

/// One folder's assessment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderSafety {
    /// The folder, as scanned.
    pub path: String,
    /// The owner SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Inheritance from the parent is broken.
    pub inheritance_broken: bool,
    /// An inheritable `CREATOR OWNER` ACE grants write or permission
    /// rights, so a principal that can create a child will hold them on
    /// it.
    pub creator_owner_grants: bool,
    /// Who can write or change its ACL.
    pub exposures: Vec<Exposure>,
    /// A principal certainly can write.
    pub writable: bool,
    /// A principal certainly can change the ACL or owner.
    pub acl_changeable: bool,
    /// Only conditional ACEs grant a dangerous right.
    pub conditional_only: bool,
}

fn rights_of(mask: u32) -> Vec<Right> {
    Right::ON_FOLDER
        .into_iter()
        .filter(|r| mask & r.mask() != 0)
        .collect()
}

fn creator_owner_grants(sd: &SecurityDescriptor) -> bool {
    sd.dacl.as_ref().is_some_and(|d| {
        d.iter().any(|e| {
            e.kind == AceKind::Allow
                && e.sid.eq_ignore_ascii_case(SID_CREATOR_OWNER)
                && (e.object_inherit || e.container_inherit)
                && map_generic(e.mask) & (WRITE_CLASS | WRITE_DAC) != 0
        })
    })
}

/// Assesses one folder of `scan`, with its parent when the scan has it.
#[must_use]
pub fn folder_safety(scan: &AclScan, folder: &FolderAcl) -> FolderSafety {
    let parent_key = {
        let k = key(&folder.path);
        k.rfind('\\').and_then(|i| k.get(..i)).map(str::to_owned)
    };
    let parent = parent_key.and_then(|pk| scan.folders.iter().find(|f| key(&f.path) == pk));
    let mut exposures = Vec::new();
    for p in &scan.principals {
        let a = effective_access(&folder.sd, p);
        let mut rights = rights_of(a.granted);
        let mut grant = rights
            .first()
            .and_then(|r| a.sources.get(&r.mask()).cloned());
        if let Some(parent) = parent {
            let pa = effective_access(&parent.sd, p);
            if pa.has(FILE_DELETE_CHILD) {
                rights.push(Right::ParentDeleteChild);
                if grant.is_none() {
                    grant = pa.sources.get(&FILE_DELETE_CHILD).cloned();
                }
            }
        }
        let conditional_rights: Vec<Right> = rights_of(a.maybe & !a.granted);
        if grant.is_none() {
            grant = conditional_rights
                .first()
                .and_then(|r| a.sources.get(&r.mask()).cloned());
        }
        if let Some(grant) = grant {
            exposures.push(Exposure {
                principal: p.name.clone(),
                sid: p.sid.clone(),
                rights,
                conditional_rights,
                grant,
            });
        }
    }
    let writable = exposures
        .iter()
        .any(|e| e.rights.iter().any(|r| r.writes()));
    let acl_changeable = exposures
        .iter()
        .any(|e| e.rights.iter().any(|r| r.changes_acl()));
    let conditional_only =
        !writable && !acl_changeable && exposures.iter().any(|e| !e.conditional_rights.is_empty());
    FolderSafety {
        path: folder.path.clone(),
        owner: folder.sd.owner.clone(),
        inheritance_broken: folder.sd.protected,
        creator_owner_grants: creator_owner_grants(&folder.sd),
        exposures,
        writable,
        acl_changeable,
        conditional_only,
    }
}

/// The per-host writable-path list: every folder some probed principal
/// can write to or change the ACL of, by path. Feeds the bypass-harness
/// targets (#213).
#[must_use]
pub fn writable_paths(scan: &AclScan) -> Vec<FolderSafety> {
    let mut out: Vec<FolderSafety> = scan
        .folders
        .iter()
        .map(|f| folder_safety(scan, f))
        .filter(|s| s.writable || s.acl_changeable || s.conditional_only)
        .collect();
    out.sort_by(|a, b| key(&a.path).cmp(&key(&b.path)).then(a.path.cmp(&b.path)));
    out
}

/// The writable directories of the latest scans, for the policy linter
/// (`palisade_policy::analysis::Facts::writable_dirs`): sorted, unique.
#[must_use]
pub fn writable_dirs(scans: &[AclScan]) -> Vec<String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for s in scans {
        for f in writable_paths(s) {
            if f.writable || f.acl_changeable {
                out.entry(key(&f.path)).or_insert(f.path);
            }
        }
    }
    out.into_values().collect()
}

/// A path rule's safety on one host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every folder it trusts is scanned and safe. Mildest.
    Safe,
    /// A folder it trusts was not scanned, its path could not be resolved,
    /// or only a conditional ACE grants a dangerous right.
    Unknown,
    /// A non-administrator can change a trusted folder's ACL or owner.
    AclChangeable,
    /// A non-administrator can write to a trusted folder. Worst.
    UserWritable,
}

/// One path rule's verdict on one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostVerdict {
    /// The host.
    pub host: HostId,
    /// The verdict.
    pub verdict: Verdict,
    /// The folder the rule trusts, resolved on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// The folder that decided the verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// The offending principal and ACE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<Exposure>,
    /// Some principal can also change the ACL (ISM-1746), even when the
    /// verdict is `user_writable`.
    pub acl_changeable: bool,
    /// Why, for reading.
    pub note: String,
}

/// One path rule's safety across hosts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSafety {
    /// Its rule set.
    pub rule_set_id: RuleSetId,
    /// The rule.
    pub rule_id: RuleId,
    /// Its name.
    pub name: String,
    /// The path roots its path criteria trust, as written.
    pub roots: Vec<String>,
    /// The worst verdict on any host.
    pub verdict: Verdict,
    /// Per host, worst first.
    pub hosts: Vec<HostVerdict>,
}

/// The ACL safety report of a policy's path rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyReport {
    /// Every enabled permitting rule with a path criterion, worst first.
    pub rules: Vec<RuleSafety>,
    /// Rules per verdict.
    pub counts: BTreeMap<Verdict, u64>,
}

/// The folder a path value trusts: the fixed part before the first
/// wildcard (or regular-expression metacharacter), cut back to a whole
/// folder; for a file path, its folder.
#[must_use]
pub fn path_root(c: &Criterion, value: &str) -> Option<String> {
    let v = value.trim();
    let fixed_end = match c.operator {
        Operator::Wildcard => v.find(['*', '?']).unwrap_or(v.len()),
        Operator::Regex => {
            // Only a literal prefix: `^C:\\Tools\\.*` gives `C:\Tools`.
            let body = v.strip_prefix('^').unwrap_or(v);
            let mut lit = String::new();
            let mut chars = body.chars();
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => match chars.next() {
                        Some(n) if !n.is_ascii_alphanumeric() => lit.push(n),
                        _ => break,
                    },
                    '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' => {
                        break;
                    }
                    other => lit.push(other),
                }
            }
            let cut = lit.rfind('\\')?;
            return lit.get(..cut).map(str::to_owned).filter(|s| !s.is_empty());
        }
        Operator::Equals | Operator::StartsWith => v.len(),
        _ => return None,
    };
    let fixed = v.get(..fixed_end)?;
    let is_dir_field = c.field == Field::PathDirectory;
    let folder = if fixed_end < v.len() || !is_dir_field && c.operator != Operator::StartsWith {
        // A file path or a pattern: the folder before the last separator.
        let cut = fixed.rfind('\\')?;
        fixed.get(..cut)?
    } else {
        fixed.trim_end_matches('\\')
    };
    (!folder.is_empty()).then(|| folder.to_owned())
}

/// Positive path criteria of `tree`: those whose match counts towards the
/// tree matching.
fn positive_paths(tree: &Match) -> Vec<&Criterion> {
    walk(tree)
        .into_iter()
        .filter(|(c, positive)| {
            *positive && matches!(c.field, Field::PathFull | Field::PathDirectory)
        })
        .map(|(c, _)| c)
        .collect()
}

/// Every criterion with its polarity (flipped under each `not`).
fn walk(tree: &Match) -> Vec<(&Criterion, bool)> {
    let mut out = Vec::new();
    let mut stack = vec![(tree, true)];
    while let Some((node, positive)) = stack.pop() {
        match node {
            Match::All(c) | Match::Any(c) => stack.extend(c.iter().rev().map(|m| (m, positive))),
            Match::Not(c) => stack.push((c, !positive)),
            Match::Ref(_) => {}
            Match::Criterion(c) => out.push((c, positive == c.operator.is_positive())),
        }
    }
    out
}

/// The roots every enabled permitting rule of `doc` trusts by path.
pub(crate) fn path_rules(doc: &PolicyDocument) -> Vec<(RuleSetId, RuleId, String, Vec<String>)> {
    let mut out = Vec::new();
    for rs in &doc.rule_sets {
        for r in &rs.rules {
            if !r.enabled || !r.action.kind().permits() {
                continue;
            }
            let mut roots: Vec<String> = positive_paths(&r.match_)
                .into_iter()
                .flat_map(|c| c.values.iter().filter_map(move |v| path_root(c, v)))
                .collect();
            roots.sort();
            roots.dedup();
            if !roots.is_empty() {
                out.push((rs.id, r.id, r.name.clone(), roots));
            }
        }
    }
    out
}

fn host_verdict(scan: &AclScan, roots: &[String]) -> HostVerdict {
    let mut worst: Option<HostVerdict> = None;
    let mut consider = |v: HostVerdict| {
        let replace = worst
            .as_ref()
            .is_none_or(|w| (v.verdict, v.acl_changeable) > (w.verdict, w.acl_changeable));
        if replace {
            worst = Some(v);
        }
    };
    for raw in roots {
        let Some(resolved) = resolve(raw, &scan.variables) else {
            consider(HostVerdict {
                host: scan.host,
                verdict: Verdict::Unknown,
                root: None,
                folder: None,
                exposure: None,
                acl_changeable: false,
                note: format!("the path variable in `{raw}` is unknown on this host"),
            });
            continue;
        };
        let root_key = key(&resolved);
        let mut covered = false;
        let mut root_verdict = HostVerdict {
            host: scan.host,
            verdict: Verdict::Safe,
            root: Some(resolved.clone()),
            folder: None,
            exposure: None,
            acl_changeable: false,
            note: "every trusted folder is writable only by administrators".to_owned(),
        };
        let mut acl_any = false;
        for f in &scan.folders {
            let fk = key(&f.path);
            if !under(&fk, &root_key) {
                continue;
            }
            covered |= fk == root_key;
            let s = folder_safety(scan, f);
            acl_any |= s.acl_changeable;
            let verdict = if s.writable {
                Verdict::UserWritable
            } else if s.acl_changeable {
                Verdict::AclChangeable
            } else if s.conditional_only {
                Verdict::Unknown
            } else {
                continue;
            };
            if verdict > root_verdict.verdict {
                let exposure = s.exposures.iter().find(|e| {
                    e.rights.iter().any(|r| match verdict {
                        Verdict::UserWritable => r.writes(),
                        _ => r.changes_acl(),
                    }) || verdict == Verdict::Unknown
                });
                root_verdict.verdict = verdict;
                root_verdict.folder = Some(f.path.clone());
                root_verdict.exposure = exposure.cloned();
                root_verdict.note = match (verdict, exposure) {
                    (Verdict::Unknown, _) => {
                        "only a conditional ACE grants a non-administrator write access".to_owned()
                    }
                    (_, Some(e)) => format!(
                        "{} can {} `{}`",
                        e.principal,
                        if verdict == Verdict::UserWritable {
                            "write to"
                        } else {
                            "change the permissions of"
                        },
                        f.path
                    ),
                    (_, None) => String::new(),
                };
            }
        }
        root_verdict.acl_changeable = acl_any;
        if !covered && root_verdict.verdict == Verdict::Safe {
            root_verdict.verdict = Verdict::Unknown;
            root_verdict.note = format!("`{resolved}` was not in the scan");
        }
        consider(root_verdict);
    }
    worst.unwrap_or(HostVerdict {
        host: scan.host,
        verdict: Verdict::Unknown,
        root: None,
        folder: None,
        exposure: None,
        acl_changeable: false,
        note: "no path root".to_owned(),
    })
}

/// Assesses every enabled permitting path rule of `doc` against the
/// latest scan of each host. Pass one scan per host (the latest); a rule
/// with no scans is `unknown`.
#[must_use]
pub fn assess(doc: &PolicyDocument, scans: &[AclScan]) -> SafetyReport {
    let mut report = SafetyReport::default();
    for (rule_set_id, rule_id, name, roots) in path_rules(doc) {
        let mut hosts: Vec<HostVerdict> = scans.iter().map(|s| host_verdict(s, &roots)).collect();
        hosts.sort_by(|a, b| {
            (b.verdict, b.acl_changeable)
                .cmp(&(a.verdict, a.acl_changeable))
                .then(a.host.cmp(&b.host))
        });
        let verdict = hosts.first().map_or(Verdict::Unknown, |h| h.verdict);
        *report.counts.entry(verdict).or_default() += 1;
        report.rules.push(RuleSafety {
            rule_set_id,
            rule_id,
            name,
            roots,
            verdict,
            hosts,
        });
    }
    report.rules.sort_by(|a, b| {
        b.verdict
            .cmp(&a.verdict)
            .then(a.rule_set_id.cmp(&b.rule_set_id))
            .then(a.rule_id.cmp(&b.rule_id))
    });
    report
}

impl SafetyReport {
    /// One row per rule and host.
    #[must_use]
    pub fn csv(&self) -> String {
        let mut out = csv_row([
            "rule_set_id",
            "rule_id",
            "rule",
            "rule_verdict",
            "host",
            "host_verdict",
            "acl_changeable",
            "root",
            "folder",
            "principal",
            "principal_sid",
            "rights",
            "ace_sid",
            "ace_index",
            "note",
        ]);
        for r in &self.rules {
            for h in &r.hosts {
                let (principal, psid, rights, ace_sid, ace_index) = match &h.exposure {
                    Some(e) => {
                        let rights = e
                            .rights
                            .iter()
                            .chain(&e.conditional_rights)
                            .map(serde_name)
                            .collect::<Vec<_>>()
                            .join(";");
                        let (sid, idx) = match &e.grant {
                            Grant::Ace { index, sid, .. } => (sid.clone(), index.to_string()),
                            Grant::Owner { sid } => (sid.clone(), "owner".to_owned()),
                            Grant::NullDacl => (String::new(), "null_dacl".to_owned()),
                        };
                        (e.principal.clone(), e.sid.clone(), rights, sid, idx)
                    }
                    None => Default::default(),
                };
                out.push_str(&csv_row([
                    r.rule_set_id.to_string(),
                    r.rule_id.to_string(),
                    r.name.clone(),
                    serde_name(&r.verdict),
                    h.host.0.to_string(),
                    serde_name(&h.verdict),
                    h.acl_changeable.to_string(),
                    h.root.clone().unwrap_or_default(),
                    h.folder.clone().unwrap_or_default(),
                    principal,
                    psid,
                    rights,
                    ace_sid,
                    ace_index,
                    h.note.clone(),
                ]));
            }
        }
        out
    }
}

/// The writable-path list as CSV: one row per folder and principal.
#[must_use]
pub fn writable_paths_csv(host: HostId, folders: &[FolderSafety]) -> String {
    let mut out = csv_row([
        "host",
        "path",
        "owner",
        "inheritance_broken",
        "creator_owner_grants",
        "principal",
        "principal_sid",
        "rights",
        "conditional_rights",
    ]);
    for f in folders {
        for e in &f.exposures {
            let names = |rs: &[Right]| rs.iter().map(serde_name).collect::<Vec<_>>().join(";");
            out.push_str(&csv_row([
                host.0.to_string(),
                f.path.clone(),
                f.owner.clone().unwrap_or_default(),
                f.inheritance_broken.to_string(),
                f.creator_owner_grants.to_string(),
                e.principal.clone(),
                e.sid.clone(),
                names(&e.rights),
                names(&e.conditional_rights),
            ]));
        }
    }
    out
}

/// An ISM control's assessment from the scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effectiveness {
    /// The evidence shows the control is met.
    Effective,
    /// Some evidence is missing.
    NotAssessed,
    /// The evidence shows the control is not met.
    Ineffective,
}

/// Input for one ISM control's evaluator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsmInput {
    /// The control, such as `ISM-1392`.
    pub control: String,
    /// The assessment.
    pub effectiveness: Effectiveness,
    /// The evidence, one line per rule and host that decided it.
    pub evidence: Vec<String>,
}

/// ISM-1392 (only approved users can modify approved files and write to
/// approved folders) and ISM-1746 (only approved users can change file
/// system permissions) from a safety report.
#[must_use]
pub fn ism_inputs(report: &SafetyReport) -> Vec<IsmInput> {
    let mut i1392 = (Effectiveness::Effective, Vec::new());
    let mut i1746 = (Effectiveness::Effective, Vec::new());
    for r in &report.rules {
        for h in &r.hosts {
            let line = format!("{} on {}: {}", r.name, h.host.0, h.note);
            match h.verdict {
                Verdict::UserWritable => {
                    i1392.0 = Effectiveness::Ineffective;
                    i1392.1.push(line.clone());
                }
                Verdict::Unknown => {
                    i1392.0 = i1392.0.max(Effectiveness::NotAssessed);
                    i1746.0 = i1746.0.max(Effectiveness::NotAssessed);
                }
                Verdict::Safe | Verdict::AclChangeable => {}
            }
            if h.acl_changeable {
                i1746.0 = Effectiveness::Ineffective;
                i1746.1.push(line);
            }
        }
    }
    vec![
        IsmInput {
            control: "ISM-1392".to_owned(),
            effectiveness: i1392.0,
            evidence: i1392.1,
        },
        IsmInput {
            control: "ISM-1746".to_owned(),
            effectiveness: i1746.0,
            evidence: i1746.1,
        },
    ]
}

/// System subfolders standard users can write to by default, below the
/// Windows folder. A `*` stands for any one folder name.
pub const KNOWN_WRITABLE_SYSTEM_FOLDERS: [&str; 11] = [
    r"System32\spool\drivers\color",
    r"System32\Tasks",
    r"Tasks",
    r"Temp",
    r"System32\*\Crypto\RSA\MachineKeys",
    r"System32\Com\dmp",
    r"System32\FxsTmp",
    r"System32\spool\PRINTERS",
    r"System32\spool\SERVERS",
    r"Registration\CRMLog",
    r"tracing",
];

/// The forms the Windows folder is written in.
const WINDIR_FORMS: [&str; 3] = ["%windir%", "%systemroot%", r"c:\windows"];

/// Folds a path for the exception check: lower case, `\` only, no
/// trailing separator, with the Windows folder as `%windir%`.
fn system_key(path: &str) -> String {
    let p = path.trim().replace('/', "\\").to_lowercase();
    let p = p.trim_end_matches('\\');
    for form in WINDIR_FORMS {
        if let Some(rest) = p.strip_prefix(form)
            && (rest.is_empty() || rest.starts_with('\\'))
        {
            return format!("%windir%{rest}");
        }
    }
    p.to_owned()
}

/// Whether the folder `root` (a [`system_key`]) is `sub` (a pattern with
/// `*` components) or above it.
fn covers_pattern(root: &str, sub: &str) -> bool {
    let r: Vec<&str> = root.split('\\').collect();
    let s: Vec<&str> = sub.split('\\').collect();
    r.len() <= s.len() && r.iter().zip(&s).all(|(a, b)| *b == "*" || a == b)
}

/// A known user-writable system folder a broad allow lacks an exception
/// for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingException {
    /// The broad allow.
    pub rule_id: RuleId,
    /// Its name.
    pub rule: String,
    /// The folder, below `%windir%`.
    pub folder: String,
}

/// For each enabled allow that trusts the whole Windows folder by path
/// (`%WINDIR%\*` and the like), the known user-writable subfolders that
/// neither a deny path rule nor a negated path test inside the allow
/// excludes.
#[must_use]
pub fn missing_system_exceptions(doc: &PolicyDocument) -> Vec<MissingException> {
    // Folders a deny (or a block-list) rule takes back by path.
    let mut denied: Vec<String> = Vec::new();
    for rs in &doc.rule_sets {
        for r in &rs.rules {
            if r.enabled && r.action.kind() == ActionKind::Deny {
                for c in positive_paths(&r.match_) {
                    denied.extend(c.values.iter().filter_map(|v| path_root(c, v)));
                }
            }
        }
    }
    let denied: Vec<String> = denied.iter().map(|d| system_key(d)).collect();
    let mut out = Vec::new();
    for (_, rule_id, name, roots) in path_rules(doc) {
        if !roots.iter().any(|r| system_key(r) == "%windir%") {
            continue;
        }
        let rule = doc
            .rule_sets
            .iter()
            .flat_map(|rs| &rs.rules)
            .find(|r| r.id == rule_id);
        // Negated path tests inside the allow itself.
        let carved: Vec<String> = rule
            .map(|r| {
                walk(&r.match_)
                    .into_iter()
                    .filter(|(c, positive)| {
                        !*positive && matches!(c.field, Field::PathFull | Field::PathDirectory)
                    })
                    .flat_map(|(c, _)| {
                        let positive = Criterion {
                            operator: c.operator.positive(),
                            ..c.clone()
                        };
                        c.values
                            .iter()
                            .filter_map(|v| path_root(&positive, v))
                            .map(|p| system_key(&p))
                            .collect::<Vec<_>>()
                    })
                    .collect()
            })
            .unwrap_or_default();
        for sub in KNOWN_WRITABLE_SYSTEM_FOLDERS {
            let pattern = format!("%windir%\\{}", sub.to_lowercase());
            let excluded = denied
                .iter()
                .chain(&carved)
                .any(|d| d != "%windir%" && covers_pattern(d, &pattern));
            if !excluded {
                out.push(MissingException {
                    rule_id,
                    rule: name.clone(),
                    folder: sub.to_owned(),
                });
            }
        }
    }
    out
}

/// When scans run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanSchedule {
    /// Days between full scans.
    pub full_every_days: u32,
    /// Hours between re-checks of path-rule folders.
    pub path_rules_every_hours: u32,
    /// The longest an ACL-change event waits for its re-check, in seconds.
    pub acl_change_within_secs: u32,
    /// The CPU share a scan may use, in percent.
    pub max_cpu_percent: u8,
    /// The directory reads a scan may make per second.
    pub max_dirs_per_sec: u32,
}

impl Default for ScanSchedule {
    fn default() -> Self {
        Self {
            full_every_days: 7,
            path_rules_every_hours: 24,
            acl_change_within_secs: 300,
            max_cpu_percent: 10,
            max_dirs_per_sec: 500,
        }
    }
}

/// A file-integrity ACL-change event (#183).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclChange {
    /// When.
    pub at: Timestamp,
    /// The folder.
    pub path: String,
}

/// A host's scan history, for [`plan`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanState {
    /// The last full scan.
    pub last_full: Option<Timestamp>,
    /// The last path-rule re-check (a full scan also counts).
    pub last_path_rules: Option<Timestamp>,
    /// The last ACL-change re-check (any scan also counts).
    pub last_acl_check: Option<Timestamp>,
    /// ACL-change events received.
    pub acl_changes: Vec<AclChange>,
}

/// A scan to run now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanJob {
    /// What kind.
    pub kind: ScanKind,
    /// The folders, for a targeted scan; empty for a full scan.
    pub paths: Vec<String>,
    /// The throttle.
    pub max_cpu_percent: u8,
    /// The throttle.
    pub max_dirs_per_sec: u32,
}

fn older_than(last: Option<Timestamp>, now: Timestamp, micros: i64) -> bool {
    last.is_none_or(|t| now.unix_micros().saturating_sub(t.unix_micros()) >= micros)
}

/// The scans a host is due at `now`: a full scan, else a path-rule
/// re-check of `rule_folders`, plus an immediate re-check of the folders
/// named by ACL-change events since the last scan, so a changed ACL on a
/// path-rule folder is re-evaluated well within
/// [`ScanSchedule::acl_change_within_secs`].
#[must_use]
pub fn plan(
    schedule: &ScanSchedule,
    state: &ScanState,
    rule_folders: &[String],
    now: Timestamp,
) -> Vec<ScanJob> {
    let job = |kind, paths| ScanJob {
        kind,
        paths,
        max_cpu_percent: schedule.max_cpu_percent,
        max_dirs_per_sec: schedule.max_dirs_per_sec,
    };
    let mut out = Vec::new();
    let full_due = older_than(
        state.last_full,
        now,
        i64::from(schedule.full_every_days).saturating_mul(DAY_MICROS),
    );
    if full_due {
        out.push(job(ScanKind::Full, Vec::new()));
        return out;
    }
    let since = [state.last_full, state.last_path_rules, state.last_acl_check]
        .into_iter()
        .flatten()
        .max();
    let mut changed: BTreeMap<String, String> = BTreeMap::new();
    for c in &state.acl_changes {
        if since.is_none_or(|s| c.at > s) {
            changed
                .entry(key(&c.path))
                .or_insert_with(|| c.path.clone());
        }
    }
    if !changed.is_empty() {
        out.push(job(ScanKind::AclChange, changed.into_values().collect()));
    }
    let rules_due = older_than(
        state.last_path_rules.max(state.last_full),
        now,
        i64::from(schedule.path_rules_every_hours).saturating_mul(HOUR_MICROS),
    );
    if rules_due && !rule_folders.is_empty() {
        let mut paths: BTreeMap<String, String> = BTreeMap::new();
        for p in rule_folders {
            paths.entry(key(p)).or_insert_with(|| p.clone());
        }
        out.push(job(ScanKind::PathRules, paths.into_values().collect()));
    }
    out
}

/// The folders the path rules of `doc` trust, for [`plan`] and the agent's
/// enumeration roots, sorted and unique (as written, variables kept).
#[must_use]
pub fn rule_folders(doc: &PolicyDocument) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for (_, _, _, roots) in path_rules(doc) {
        out.extend(roots);
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests;
