//! Immutable, versioned built-in access token profiles and deterministic content hashing (#150).
//!
//! Built-in profiles have stable UUIDs and deterministic SHA-256 content hashes.
//! Never mutate a shipped built-in profile in place: breaking adjustments must
//! ship as a new version so audit logs (`token_profile_id` + `token_profile_hash`)
//! remain reproducible.

use core::fmt;
use std::collections::BTreeMap;

use palisade_core::token::{
    DefaultDacl, GroupAttributes, GroupEntry, GroupTarget, IntegrityLevel, MandatoryPolicy,
    PrivilegePolicy, PrivilegeState, ProcessProtection, TokenOwner, TokenProfile, TokenProfileBase,
    TokenProfileId, WellKnownGroup, WindowsPrivilege,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Current schema version of the shipped built-in profiles.
pub const BUILTIN_PROFILE_VERSION: u32 = 1;

/// Recommended default profile name for newly created elevation rules.
pub const DEFAULT_ELEVATE_PROFILE_NAME: &str = "reduced_admin";

/// Stable UUID for the built-in `passive` profile.
pub const PASSIVE_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000001");
/// Stable UUID for the built-in `enforce_default` profile.
pub const ENFORCE_DEFAULT_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000002");
/// Stable UUID for the built-in `drop_admin` profile.
pub const DROP_ADMIN_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000003");
/// Stable UUID for the built-in `full_admin` profile.
pub const FULL_ADMIN_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000004");
/// Stable UUID for the built-in `reduced_admin` profile.
pub const REDUCED_ADMIN_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000005");
/// Stable UUID for the built-in `admin_group_only` profile.
pub const ADMIN_GROUP_ONLY_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000006");
/// Stable UUID for the built-in `system_integrity` profile.
pub const SYSTEM_INTEGRITY_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000007");
/// Stable UUID for the built-in `support` profile.
pub const SUPPORT_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000008");
/// Stable UUID for the built-in `keep_enhanced` profile.
pub const KEEP_ENHANCED_PROFILE_ID: TokenProfileId =
    TokenProfileId::parse_const("c0000150-0001-4000-8000-000000000009");

/// Names of all 9 immutable built-in token profiles, in stable declaration order.
pub const BUILTIN_PROFILE_NAMES: [&str; 9] = [
    "passive",
    "enforce_default",
    "drop_admin",
    "full_admin",
    "reduced_admin",
    "admin_group_only",
    "system_integrity",
    "support",
    "keep_enhanced",
];

/// Stable UUIDs of all 9 built-in token profiles, matching [`BUILTIN_PROFILE_NAMES`] order.
pub const BUILTIN_PROFILE_IDS: [TokenProfileId; 9] = [
    PASSIVE_PROFILE_ID,
    ENFORCE_DEFAULT_PROFILE_ID,
    DROP_ADMIN_PROFILE_ID,
    FULL_ADMIN_PROFILE_ID,
    REDUCED_ADMIN_PROFILE_ID,
    ADMIN_GROUP_ONLY_PROFILE_ID,
    SYSTEM_INTEGRITY_PROFILE_ID,
    SUPPORT_PROFILE_ID,
    KEEP_ENHANCED_PROFILE_ID,
];

/// Deterministic SHA-256 content digest of a [`TokenProfile`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenProfileHash([u8; 32]);

impl TokenProfileHash {
    /// Returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use core::fmt::Write as _;
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }
}

impl fmt::Display for TokenProfileHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for TokenProfileHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenProfileHash({})", self.to_hex())
    }
}

impl Serialize for TokenProfileHash {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

/// Audit-event metadata identifying the exact token profile and content hash applied (#150).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTokenProfileMeta {
    /// Stable UUID of the token profile.
    pub token_profile_id: TokenProfileId,
    /// Lowercase SHA-256 hex digest of the canonical profile contents.
    pub token_profile_hash: String,
}

impl EventTokenProfileMeta {
    /// Computes event metadata for `profile`.
    #[must_use]
    pub fn from_profile(profile: &TokenProfile) -> Self {
        Self {
            token_profile_id: profile.id,
            token_profile_hash: content_hash(profile).to_hex(),
        }
    }
}

fn feed_len_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

fn feed_group_entries(hasher: &mut Sha256, entries: &[GroupEntry]) {
    let count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    hasher.update(count.to_be_bytes());
    for entry in entries {
        match &entry.target {
            GroupTarget::Sid(s) => {
                hasher.update([0x01]);
                feed_len_bytes(hasher, s.as_bytes());
            }
            GroupTarget::WellKnown(g) => {
                hasher.update([0x02]);
                feed_len_bytes(hasher, g.as_str().as_bytes());
            }
            GroupTarget::LocalName(n) => {
                hasher.update([0x03]);
                feed_len_bytes(hasher, n.as_bytes());
            }
            GroupTarget::DirectoryRef(r) => {
                hasher.update([0x04]);
                feed_len_bytes(hasher, r.as_bytes());
            }
        }
        feed_len_bytes(hasher, entry.attributes.as_str().as_bytes());
    }
}

/// Computes the deterministic SHA-256 content hash of `profile`.
///
/// Every semantic field of [`TokenProfile`] is encoded with domain separation
/// and explicit length prefixes so the hash is stable across runs, platforms,
/// and serialisation formats.
#[must_use]
pub fn content_hash(profile: &TokenProfile) -> TokenProfileHash {
    let mut hasher = Sha256::new();
    hasher.update(b"palisade.token_profile.v1\0");
    hasher.update(profile.id.as_guid().as_bytes());
    feed_len_bytes(&mut hasher, profile.name.as_bytes());
    feed_len_bytes(&mut hasher, profile.description.as_bytes());
    feed_len_bytes(&mut hasher, profile.base.as_str().as_bytes());
    hasher.update(profile.version.to_be_bytes());
    feed_group_entries(&mut hasher, &profile.groups_add);
    feed_group_entries(&mut hasher, &profile.groups_remove);

    hasher.update([u8::from(profile.privileges.clear_all_first)]);
    let priv_count = u64::try_from(profile.privileges.entries.len()).unwrap_or(u64::MAX);
    hasher.update(priv_count.to_be_bytes());
    for (privilege, state) in &profile.privileges.entries {
        feed_len_bytes(&mut hasher, privilege.as_str().as_bytes());
        feed_len_bytes(&mut hasher, state.as_str().as_bytes());
    }

    feed_len_bytes(&mut hasher, profile.integrity.as_str().as_bytes());
    hasher.update([u8::from(profile.force_medium_for_admin)]);
    feed_len_bytes(&mut hasher, profile.owner.as_str().as_bytes());
    feed_len_bytes(&mut hasher, profile.default_dacl.as_str().as_bytes());

    let denied = profile.process_protection.effective_denied_rights();
    let denied_count = u64::try_from(denied.len()).unwrap_or(u64::MAX);
    hasher.update(denied_count.to_be_bytes());
    for right in denied {
        feed_len_bytes(&mut hasher, right.win32_name().as_bytes());
    }
    hasher.update([u8::from(profile.process_protection.deny_terminate)]);

    hasher.update([
        u8::from(profile.anti_tamper_exempt),
        u8::from(profile.ui_access),
        u8::from(profile.block_native_elevation),
        u8::from(profile.anti_tamper_tracking),
        u8::from(profile.lineage_tracking),
        u8::from(profile.builtin),
    ]);
    feed_len_bytes(&mut hasher, profile.mandatory_policy.as_str().as_bytes());

    TokenProfileHash(hasher.finalize().into())
}

/// Built-in `passive`: no token change; audit-only tracking hook.
#[must_use]
pub fn passive_profile() -> TokenProfile {
    TokenProfile {
        id: PASSIVE_PROFILE_ID,
        name: "passive".to_owned(),
        description: "No token change. The process is still tracked for auditing.".to_owned(),
        base: TokenProfileBase::Current,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::Keep,
        force_medium_for_admin: false,
        owner: TokenOwner::Keep,
        default_dacl: DefaultDacl::Keep,
        process_protection: ProcessProtection::none(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: false,
        lineage_tracking: false,
        builtin: true,
    }
}

/// Built-in `enforce_default`: keeps the user's normal filtered token and blocks native elevation.
#[must_use]
pub fn enforce_default_profile() -> TokenProfile {
    TokenProfile {
        id: ENFORCE_DEFAULT_PROFILE_ID,
        name: "enforce_default".to_owned(),
        description:
            "Enforces the user's normal filtered token and blocks the native elevation path."
                .to_owned(),
        base: TokenProfileBase::Current,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::Keep,
        force_medium_for_admin: false,
        owner: TokenOwner::User,
        default_dacl: DefaultDacl::Keep,
        process_protection: ProcessProtection::none(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: true,
        anti_tamper_tracking: false,
        lineage_tracking: true,
        builtin: true,
    }
}

/// Built-in `drop_admin`: de-elevates even real administrators to standard-user rights and Medium integrity.
#[must_use]
pub fn drop_admin_profile() -> TokenProfile {
    TokenProfile {
        id: DROP_ADMIN_PROFILE_ID,
        name: "drop_admin".to_owned(),
        description: "Demotes Administrators and privileged local groups to deny-only, strips privileges to standard-user set, and sets Medium integrity.".to_owned(),
        base: TokenProfileBase::DropAdmin,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::Medium,
        force_medium_for_admin: false,
        owner: TokenOwner::User,
        default_dacl: DefaultDacl::UserAndSystem,
        process_protection: ProcessProtection::none(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: true,
        anti_tamper_tracking: false,
        lineage_tracking: true,
        builtin: true,
    }
}

/// Built-in `full_admin`: full local administrator token at High integrity, including debug and driver load.
#[must_use]
pub fn full_admin_profile() -> TokenProfile {
    TokenProfile {
        id: FULL_ADMIN_PROFILE_ID,
        name: "full_admin".to_owned(),
        description: "Full local administrator token at High integrity, including SeDebugPrivilege and SeLoadDriverPrivilege.".to_owned(),
        base: TokenProfileBase::AddAdmin,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::High,
        force_medium_for_admin: false,
        owner: TokenOwner::User,
        default_dacl: DefaultDacl::AdminsAndSystem,
        process_protection: ProcessProtection::default_hardened(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: true,
        lineage_tracking: true,
        builtin: true,
    }
}

/// Built-in `reduced_admin` (recommended default): `full_admin` minus the 6 highest-risk privileges.
#[must_use]
pub fn reduced_admin_profile() -> TokenProfile {
    let mut privileges = PrivilegePolicy::new();
    for p in WindowsPrivilege::REDUCED_ADMIN_REMOVED {
        privileges.entries.insert(p, PrivilegeState::Removed);
    }
    TokenProfile {
        id: REDUCED_ADMIN_PROFILE_ID,
        name: "reduced_admin".to_owned(),
        description: "Recommended default administrator token: full_admin with SeDebugPrivilege, SeLoadDriverPrivilege, SeTcbPrivilege, SeCreateTokenPrivilege, SeAssignPrimaryTokenPrivilege, and SeImpersonatePrivilege removed.".to_owned(),
        base: TokenProfileBase::AddAdmin,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges,
        integrity: IntegrityLevel::High,
        force_medium_for_admin: false,
        owner: TokenOwner::User,
        default_dacl: DefaultDacl::AdminsAndSystem,
        process_protection: ProcessProtection::default_hardened(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: true,
        lineage_tracking: true,
        builtin: true,
    }
}

/// Builds a custom derivative of `reduced_admin` that retains `SeImpersonatePrivilege`
/// for applications that require client impersonation (#150).
#[must_use]
pub fn reduced_admin_with_impersonate(id: TokenProfileId, name: impl Into<String>) -> TokenProfile {
    let mut profile = reduced_admin_profile();
    profile.id = id;
    profile.name = name.into();
    profile.description =
        "Custom reduced_admin variant retaining SeImpersonatePrivilege.".to_owned();
    profile
        .privileges
        .entries
        .remove(&WindowsPrivilege::SeImpersonatePrivilege);
    profile.builtin = false;
    profile
}

/// Built-in `admin_group_only`: adds enabled Administrators membership without raising privileges or integrity.
#[must_use]
pub fn admin_group_only_profile() -> TokenProfile {
    TokenProfile {
        id: ADMIN_GROUP_ONLY_PROFILE_ID,
        name: "admin_group_only".to_owned(),
        description: "Adds enabled Administrators group membership while keeping standard privileges and Medium integrity.".to_owned(),
        base: TokenProfileBase::Current,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: vec![GroupEntry::well_known(
            WellKnownGroup::Administrators,
            GroupAttributes::Enabled,
        )],
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::Medium,
        force_medium_for_admin: false,
        owner: TokenOwner::User,
        default_dacl: DefaultDacl::Keep,
        process_protection: ProcessProtection::default_hardened(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: true,
        lineage_tracking: true,
        builtin: true,
    }
}

/// Built-in `system_integrity`: user rights unchanged, integrity raised to System for assistive technology.
#[must_use]
pub fn system_integrity_profile() -> TokenProfile {
    TokenProfile {
        id: SYSTEM_INTEGRITY_PROFILE_ID,
        name: "system_integrity".to_owned(),
        description: "User rights unchanged with mandatory integrity raised to System for assistive-technology tools.".to_owned(),
        base: TokenProfileBase::Current,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::System,
        force_medium_for_admin: false,
        owner: TokenOwner::Keep,
        default_dacl: DefaultDacl::Keep,
        process_protection: ProcessProtection::default_hardened(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: true,
        lineage_tracking: true,
        builtin: true,
    }
}

/// Built-in `support`: `full_admin` plus anti-tamper exemption; requires MFA or challenge/response.
#[must_use]
pub fn support_profile() -> TokenProfile {
    TokenProfile {
        id: SUPPORT_PROFILE_ID,
        name: "support".to_owned(),
        description: "Full administrator token with Palisade anti-tamper exemption for authorised troubleshooting; requires MFA or challenge/response.".to_owned(),
        base: TokenProfileBase::AddAdmin,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::High,
        force_medium_for_admin: false,
        owner: TokenOwner::User,
        default_dacl: DefaultDacl::AdminsAndSystem,
        process_protection: ProcessProtection::default_hardened(),
        anti_tamper_exempt: true,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: false,
        lineage_tracking: true,
        builtin: true,
    }
}

/// Built-in `keep_enhanced`: no rights change, tagged for anti-tamper and lineage tracking.
#[must_use]
pub fn keep_enhanced_profile() -> TokenProfile {
    TokenProfile {
        id: KEEP_ENHANCED_PROFILE_ID,
        name: "keep_enhanced".to_owned(),
        description: "Preserves existing user rights while enrolling the process in anti-tamper protection and lineage tracking.".to_owned(),
        base: TokenProfileBase::Current,
        version: BUILTIN_PROFILE_VERSION,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::Keep,
        force_medium_for_admin: false,
        owner: TokenOwner::Keep,
        default_dacl: DefaultDacl::Keep,
        process_protection: ProcessProtection::default_hardened(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: true,
        lineage_tracking: true,
        builtin: true,
    }
}

/// Returns all 9 immutable built-in token profiles in [`BUILTIN_PROFILE_NAMES`] order.
#[must_use]
pub fn builtin_profiles() -> Vec<TokenProfile> {
    vec![
        passive_profile(),
        enforce_default_profile(),
        drop_admin_profile(),
        full_admin_profile(),
        reduced_admin_profile(),
        admin_group_only_profile(),
        system_integrity_profile(),
        support_profile(),
        keep_enhanced_profile(),
    ]
}

/// Returns the recommended default profile for new elevation rules (`reduced_admin`).
#[must_use]
pub fn default_elevate_profile() -> TokenProfile {
    reduced_admin_profile()
}

/// Looks up one of the 9 built-in profiles by exact name.
#[must_use]
pub fn builtin_profile_by_name(name: &str) -> Option<TokenProfile> {
    match name {
        "passive" => Some(passive_profile()),
        "enforce_default" => Some(enforce_default_profile()),
        "drop_admin" => Some(drop_admin_profile()),
        "full_admin" => Some(full_admin_profile()),
        "reduced_admin" => Some(reduced_admin_profile()),
        "admin_group_only" => Some(admin_group_only_profile()),
        "system_integrity" => Some(system_integrity_profile()),
        "support" => Some(support_profile()),
        "keep_enhanced" => Some(keep_enhanced_profile()),
        _ => None,
    }
}

/// Looks up one of the 9 built-in profiles by stable UUID.
#[must_use]
pub fn builtin_profile_by_id(id: TokenProfileId) -> Option<TokenProfile> {
    builtin_profiles().into_iter().find(|p| p.id == id)
}

/// Returns `true` if `name` is reserved by a built-in profile.
#[must_use]
pub fn is_builtin_name(name: &str) -> bool {
    BUILTIN_PROFILE_NAMES.contains(&name)
}

/// Returns `true` if `id` is reserved by a built-in profile.
#[must_use]
pub fn is_builtin_id(id: TokenProfileId) -> bool {
    BUILTIN_PROFILE_IDS.contains(&id)
}

/// Computes deterministic SHA-256 content hashes for all 9 built-in profiles.
#[must_use]
pub fn builtin_profile_hashes() -> BTreeMap<&'static str, TokenProfileHash> {
    BUILTIN_PROFILE_NAMES
        .into_iter()
        .zip(builtin_profiles())
        .map(|(name, profile)| (name, content_hash(&profile)))
        .collect()
}
