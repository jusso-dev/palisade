//! Reusable access token profile library, linter, and runtime planner (#150).
//!
//! - [`builtins`]: the 9 immutable, versioned built-in profiles (`passive`,
//!   `enforce_default`, `drop_admin`, `full_admin`, `reduced_admin`,
//!   `admin_group_only`, `system_integrity`, `support`, `keep_enhanced`) and
//!   deterministic SHA-256 content hashing.
//! - [`lint`]: policy validator and linter enforcing group/profile limits,
//!   protected user/logon SIDs, directory reference resolution, strong-auth
//!   requirements for `support` / `anti_tamper_exempt`, and risk warnings.
//! - [`runtime_plan`]: pure translation from a [`TokenProfile`] + base user
//!   token into exact expected `TOKEN_GROUPS`, `TOKEN_PRIVILEGES`,
//!   `TOKEN_MANDATORY_LABEL`, `TOKEN_OWNER`, `TOKEN_DEFAULT_DACL`, and
//!   anti-injection process DACL, plus the fail-closed post-creation
//!   token-dump self-check.

pub mod builtins;
pub mod lint;
pub mod runtime_plan;

#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::BTreeMap;

use palisade_core::token::{MAX_PROFILES_PER_POLICY, TokenProfile, TokenProfileId};

pub use builtins::{
    ADMIN_GROUP_ONLY_PROFILE_ID, BUILTIN_PROFILE_IDS, BUILTIN_PROFILE_NAMES,
    BUILTIN_PROFILE_VERSION, DEFAULT_ELEVATE_PROFILE_NAME, DROP_ADMIN_PROFILE_ID,
    ENFORCE_DEFAULT_PROFILE_ID, EventTokenProfileMeta, FULL_ADMIN_PROFILE_ID,
    KEEP_ENHANCED_PROFILE_ID, PASSIVE_PROFILE_ID, REDUCED_ADMIN_PROFILE_ID, SUPPORT_PROFILE_ID,
    SYSTEM_INTEGRITY_PROFILE_ID, TokenProfileHash, admin_group_only_profile, builtin_profile_by_id,
    builtin_profile_by_name, builtin_profile_hashes, builtin_profiles, content_hash,
    default_elevate_profile, drop_admin_profile, enforce_default_profile, full_admin_profile,
    is_builtin_id, is_builtin_name, keep_enhanced_profile, passive_profile, reduced_admin_profile,
    reduced_admin_with_impersonate, support_profile, system_integrity_profile,
};
pub use lint::{
    LintContext, LintSeverity, ProfileLintCode, ProfileLintFinding, RuleAuthRequirement,
    RuleMatchStrength, RuleProfileReference, granted_high_risk_privileges, is_strong_token,
    is_valid, lint_policy_profiles, lint_profile, resolve_directory_refs,
};
pub use runtime_plan::{
    AccessCheckResult, ActualTokenDump, BaseUserToken, CallerPrincipal, ERROR_ACCESS_DENIED,
    EffectiveIntegrityLevel, EffectivePrivilegeState, FailClosedAction, ProcessSecurityDescriptor,
    RuntimeTokenPlan, TokenDefaultDacl, TokenGroupEntry, TokenMandatoryLabel, TokenMismatch,
    TokenSelfCheckEvent, TokenVerificationResult, TranslationContext, TranslationError,
    translate_profile, verify_token_dump,
};

/// Error returned when inserting a custom profile into [`ProfileRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Attempted to overwrite or shadow an immutable built-in profile.
    BuiltinImmutable(String),
    /// A profile with the same name is already registered.
    DuplicateName(String),
    /// A profile with the same UUID is already registered.
    DuplicateId(TokenProfileId),
    /// Adding the profile would exceed [`MAX_PROFILES_PER_POLICY`] (256).
    TooManyProfiles {
        /// Maximum number of profiles allowed in one policy.
        max: usize,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuiltinImmutable(name) => {
                write!(f, "built-in token profile `{name}` is immutable")
            }
            Self::DuplicateName(name) => write!(f, "duplicate token profile name `{name}`"),
            Self::DuplicateId(id) => write!(f, "duplicate token profile ID `{id}`"),
            Self::TooManyProfiles { max } => {
                write!(f, "token profile limit exceeded (max {max})")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// Immutable built-in profiles combined with validated custom profiles for a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileRegistry {
    by_name: BTreeMap<String, TokenProfile>,
    name_by_id: BTreeMap<TokenProfileId, String>,
}

impl Default for ProfileRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl ProfileRegistry {
    /// Creates a registry populated with all 9 immutable built-in profiles.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut by_name = BTreeMap::new();
        let mut name_by_id = BTreeMap::new();
        for profile in builtin_profiles() {
            name_by_id.insert(profile.id, profile.name.clone());
            by_name.insert(profile.name.clone(), profile);
        }
        Self {
            by_name,
            name_by_id,
        }
    }

    /// Inserts a custom profile into the registry, preserving built-in immutability
    /// and enforcing [`MAX_PROFILES_PER_POLICY`].
    pub fn insert_custom(&mut self, profile: TokenProfile) -> Result<(), RegistryError> {
        if is_builtin_name(&profile.name) || is_builtin_id(profile.id) || profile.builtin {
            return Err(RegistryError::BuiltinImmutable(profile.name));
        }
        if self.by_name.contains_key(&profile.name) {
            return Err(RegistryError::DuplicateName(profile.name));
        }
        if self.name_by_id.contains_key(&profile.id) {
            return Err(RegistryError::DuplicateId(profile.id));
        }
        if self.by_name.len() >= MAX_PROFILES_PER_POLICY {
            return Err(RegistryError::TooManyProfiles {
                max: MAX_PROFILES_PER_POLICY,
            });
        }
        self.name_by_id.insert(profile.id, profile.name.clone());
        self.by_name.insert(profile.name.clone(), profile);
        Ok(())
    }

    /// Looks up a profile by name.
    #[must_use]
    pub fn get_by_name(&self, name: &str) -> Option<&TokenProfile> {
        self.by_name.get(name)
    }

    /// Looks up a profile by stable UUID.
    #[must_use]
    pub fn get_by_id(&self, id: TokenProfileId) -> Option<&TokenProfile> {
        self.name_by_id
            .get(&id)
            .and_then(|name| self.by_name.get(name))
    }

    /// Returns the audit-event metadata (`token_profile_id` + `token_profile_hash`)
    /// for the profile named `name`.
    #[must_use]
    pub fn event_meta_by_name(&self, name: &str) -> Option<EventTokenProfileMeta> {
        self.get_by_name(name)
            .map(EventTokenProfileMeta::from_profile)
    }

    /// Number of profiles in the registry (built-in plus custom).
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Returns `true` if the registry contains no profiles.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// Iterates over every profile in deterministic name order.
    pub fn iter(&self) -> impl Iterator<Item = &TokenProfile> {
        self.by_name.values()
    }
}

/// Serialises `profile` to canonical block-style YAML using the policy DSL emitter.
pub fn to_yaml(profile: &TokenProfile) -> Result<String, crate::dsl::WriteError> {
    crate::dsl::emit::to_string(profile, "")
}
