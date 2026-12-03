//! Unknown-application policy (#39): stage 6 fallback levels, prompt settings, presets, and layer merging.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::settings::unique_keys;
use super::{ContainmentProfileRef, Effects, ObjectType};

/// Ranges of the numeric unknown-handling settings, used by the schema and validation.
pub mod limits {
    /// Shortest prompt timeout, in seconds.
    pub const PROMPT_TIMEOUT_MIN: u32 = 10;
    /// Longest prompt timeout, in seconds.
    pub const PROMPT_TIMEOUT_MAX: u32 = 600;
    /// The default prompt timeout, in seconds.
    pub const PROMPT_TIMEOUT_DEFAULT: u32 = 60;
    /// Shortest temporary approval, in days.
    pub const TEMP_APPROVAL_DAYS_MIN: u16 = 1;
    /// Longest temporary approval, in days.
    pub const TEMP_APPROVAL_DAYS_MAX: u16 = 90;
    /// The default temporary approval, in days.
    pub const TEMP_APPROVAL_DAYS_DEFAULT: u16 = 14;
}

use limits::{
    PROMPT_TIMEOUT_DEFAULT, PROMPT_TIMEOUT_MAX, PROMPT_TIMEOUT_MIN, TEMP_APPROVAL_DAYS_DEFAULT,
    TEMP_APPROVAL_DAYS_MAX, TEMP_APPROVAL_DAYS_MIN,
};

macro_rules! str_enum {
    (@all $count:literal ; $($var:ident),*) => {
        /// Every variant, in declaration order.
        pub const ALL: [Self; $count] = [$(Self::$var,)*];
    };
    (@all ; $($var:ident),*) => {};
    ($(#[$meta:meta])* pub enum $name:ident $([all: $count:literal])? {
        $($(#[$vmeta:meta])* $var:ident => $str:literal),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$vmeta])* $var,)* }

        impl $name {
            str_enum!(@all $($count)? ; $($var),*);
            /// The stable `snake_case` name.
            #[must_use]
            pub const fn as_str(self) -> &'static str { match self { $(Self::$var => $str,)* } }
        }
    };
}

macro_rules! default_struct {
    ($(#[$meta:meta])* pub struct $name:ident {
        $($(#[$fmeta:meta])* $field:ident : $ty:ty = $def:expr),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(default, deny_unknown_fields)]
        pub struct $name { $($(#[$fmeta])* pub $field: $ty,)* }

        impl Default for $name {
            fn default() -> Self { Self { $($field: $def,)* } }
        }
    };
}

str_enum!(
    #[doc = "How an unknown object is handled. The variants are declared from least\nto most restrictive, so `Ord` is the restrictiveness order."]
    pub enum Level [all: 5] {
        #[doc = "Allowed silently. Validation warns, and Essential Eight presets do\nnot permit it for user profiles or temporary folders."]
        Allow => "allow",
        /// Allowed, but logged with severity medium and flagged unhandled.
        Detect => "detect",
        #[doc = "The user is asked (#11). Not for libraries, drivers, objects that a\nblocklist matched, or sessions with no interactive user; those get\nthe prompt's fallback."]
        Prompt => "prompt",
        #[doc = "Allowed inside the `restrict_profile` containment profile (#14).\nOnly for executables, scripts and installers. It fails closed to\n`block` when the containment component is not installed."]
        Restrict => "restrict",
        /// Blocked. The default.
        Block => "block",
    }
);

impl Level {
    /// Least restrictive effective level (`prompt` can fall back to `prompt_fallback`).
    #[must_use]
    pub fn floor(self, prompt_fallback: Self) -> Self {
        match self {
            Self::Prompt => self.min(prompt_fallback),
            other => other,
        }
    }
}

impl core::fmt::Display for Level {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

str_enum!(
    #[doc = "Where an object is, as the agent classifies its normalised path and ACL\nfacts (#4, [`crate::unknown::location`]). One path can be in several\nclasses: a file under `%TEMP%` is also in `user_profile` and\n`user_writable_other`."]
    pub enum LocationClass [all: 10] {
        #[doc = "The user's profile: `%USERPROFILE%`, AppData, Downloads, Desktop,\nand the shared `%PUBLIC%` profile."]
        UserProfile => "user_profile",
        #[doc = "Temporary folders: `%TEMP%`, `%WINDIR%\\Temp`, and the OS browser and\nattachment caches."]
        Temp => "temp",
        #[doc = "Any path a non-administrator can write, or whose ACL facts are not\nknown."]
        UserWritableOther => "user_writable_other",
        /// The program-files directories.
        ProgramFiles => "program_files",
        /// The Windows directory.
        Windows => "windows",
        /// A fixed drive, outside the classes above.
        OtherFixed => "other_fixed",
        /// A removable volume.
        Removable => "removable",
        /// A network share or mapped network drive.
        Network => "network",
        /// An optical disc.
        Optical => "optical",
        /// An alternate data stream.
        Ads => "ads",
    }
);

str_enum!(
    /// Where an object came from, as the agent determines it (#4).
    pub enum OriginClass [all: 7] {
        /// Downloaded: a zone marker or a browser-origin tag.
        Internet => "internet",
        /// Saved from an email attachment.
        EmailAttachment => "email_attachment",
        /// Copied from a removable volume.
        RemovableCopy => "removable_copy",
        /// Copied from a network share.
        NetworkShare => "network_share",
        #[doc = "Written by a trusted source (#9). Trust rules normally allow these;\nit is listed so that a policy can say what happens when they do not."]
        TrustedSource => "trusted_source",
        /// Present when the agent took its baseline.
        Preexisting => "preexisting",
        /// Not known. An object with no origin facts has this origin.
        Unknown => "unknown",
    }
);

/// An answer the user may give to a prompt.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PromptOption {
    /// Run this once.
    AllowOnce,
    #[doc = "Run it, and approve its hash on this device\n([`crate::unknown::LocalApproval`]). The approval is uploaded for\nreview, and is temporary for objects from the internet, removable\nmedia or a network."]
    AllowAlwaysLocal,
    /// Do not run it, and ask an administrator to approve it (#11).
    RequestApproval,
    /// Do not run it.
    Block,
}

#[doc = "What the user must do before an answer counts. Ordered from the\nweakest to the strongest."]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Reauth {
    /// Nothing more.
    #[default]
    None,
    /// Enter their password again.
    Password,
    /// Complete multi-factor authentication.
    Mfa,
}

/// Who a device-local approval applies to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    /// Only the user who approved it. The default.
    #[default]
    User,
    /// Every user of the device.
    Device,
}

default_struct!(
    /// How the `prompt` level asks the user.
    pub struct PromptSettings {
        #[doc = "The answers offered, each at most once. The default is\n`allow_once`, `request_approval` and `block`."]
        #[schemars(length(min = 1, max = 4))]
        options: Vec<PromptOption> = vec![PromptOption::AllowOnce, PromptOption::RequestApproval, PromptOption::Block],
        /// The user must give a reason before an answer counts.
        require_justification: bool = false,
        /// What the user must do again before an answer counts.
        reauth: Reauth = Reauth::None,
        /// How long the prompt waits, in seconds: 10 to 600, default 60.
        #[schemars(range(min = PROMPT_TIMEOUT_MIN, max = PROMPT_TIMEOUT_MAX))]
        timeout_secs: u32 = PROMPT_TIMEOUT_DEFAULT,
        #[doc = "The level applied when the prompt times out, when there is no\ninteractive session, and for objects that cannot be prompted for.\nAny level but `prompt`; the default is `block`."]
        fallback: Level = Level::Block,
        /// Who an `allow_always_local` approval applies to.
        local_approval_scope: ApprovalScope = ApprovalScope::User,
        #[doc = "How long an `allow_always_local` approval lasts, in days, for an\nobject from the internet, removable media or a network, or of\nunknown origin: 1 to 90, default 14. Other approvals do not expire."]
        #[schemars(range(min = TEMP_APPROVAL_DAYS_MIN, max = TEMP_APPROVAL_DAYS_MAX))]
        temp_approval_days: u16 = TEMP_APPROVAL_DAYS_DEFAULT,
    }
);

impl PromptSettings {
    /// Whether every setting has its default.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Stricter combination of two layers' prompt settings (keeping `self.timeout_secs`).
    #[must_use]
    pub fn stricter(&self, other: &Self) -> Self {
        let mut options: Vec<_> = self
            .options
            .iter()
            .filter(|o| other.options.contains(o))
            .copied()
            .collect();
        if options.is_empty() {
            options.push(PromptOption::Block);
        }
        Self {
            options,
            require_justification: self.require_justification || other.require_justification,
            reauth: self.reauth.max(other.reauth),
            timeout_secs: self.timeout_secs,
            fallback: self.fallback.max(other.fallback),
            local_approval_scope: if self.local_approval_scope == ApprovalScope::User
                || other.local_approval_scope == ApprovalScope::User
            {
                ApprovalScope::User
            } else {
                ApprovalScope::Device
            },
            temp_approval_days: self.temp_approval_days.min(other.temp_approval_days),
        }
    }
}

fn stricter_effects(a: &Effects, b: &Effects) -> Effects {
    use super::{ActionKind, LogLevel, Notify, Upload};
    let (ra, rb) = (a.resolve(ActionKind::Deny), b.resolve(ActionKind::Deny));
    let u_rank = |u| match u {
        Upload::Immediate => 2,
        Upload::Batched => 1,
        Upload::LocalOnly => 0,
    };
    let l_rank = |l| match l {
        LogLevel::Always => 3,
        LogLevel::Sampled => 2,
        LogLevel::Summary => 1,
        LogLevel::Never => 0,
    };
    let log = (a.log.is_some() || b.log.is_some()).then(|| {
        if l_rank(ra.log) >= l_rank(rb.log) {
            ra.log
        } else {
            rb.log
        }
    });
    let upload = (a.upload.is_some() || b.upload.is_some()).then(|| {
        if u_rank(ra.upload) >= u_rank(rb.upload) {
            ra.upload
        } else {
            rb.upload
        }
    });
    let severity =
        (a.severity.is_some() || b.severity.is_some()).then(|| ra.severity.max(rb.severity));
    let suppress_duplicates_secs = (a.suppress_duplicates_secs.is_some()
        || b.suppress_duplicates_secs.is_some())
    .then(|| ra.suppress_duplicates_secs.min(rb.suppress_duplicates_secs));
    let from = if a.notify.is_some() || a.notification_text.is_some() || a.help_url.is_some() {
        a
    } else {
        b
    };
    let shown = from.notify_for(ActionKind::Deny);
    let mut tags = a.tags.clone();
    for t in &b.tags {
        if !tags.contains(t) && tags.len() < super::limits::MAX_TAGS {
            tags.push(t.clone());
        }
    }
    Effects {
        log,
        upload,
        notify: from.notify,
        notification_text: from
            .notification_text
            .clone()
            .filter(|_| shown == Notify::Custom),
        help_url: from.help_url.clone().filter(|_| shown != Notify::None),
        severity,
        tags,
        suppress_duplicates_secs,
    }
}

#[doc = "What happens to files that were on the device when the agent was\ninstalled (origin `preexisting`)."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreexistingPolicy {
    /// They are unknown like any other object.
    TreatAsUnknown,
    #[doc = "The agent approves each one locally at install (#69). The engine\nthen sees the approvals as rules, and treats a file without one as\nunknown."]
    LocalApprove,
    #[doc = "They run only if the approved baseline (#5) allows them: at stage 6\nthey are blocked, whatever the levels say. The default."]
    #[default]
    BaselineOnly,
}

#[doc = "How unknown drivers are handled while the device boots, before the agent\nhas fully started (`boot_phase: early`)."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DriverBootPolicy {
    #[doc = "Report what would be blocked, and block nothing. The default, until\nthe tenant enables enforcement explicitly."]
    #[default]
    Audit,
    /// Apply the unknown-handling level.
    Enforce,
}

str_enum!(
    #[doc = "A compliance preset: a named starting configuration. Changes that make\nthe policy weaker than its preset raise a compliance warning (#17).\nOrdered from the least to the most demanding."]
    pub enum CompliancePreset {
        #[doc = "Essential Eight maturity level 1: block in user profiles, temporary\nfolders and other user-writable locations, detect elsewhere\n(ISM-1870)."]
        E8Ml1 => "e8_ml1",
        #[doc = "Essential Eight maturity level 2: block in every location\n(ISM-1871)."]
        E8Ml2 => "e8_ml2",
        #[doc = "Essential Eight maturity level 3: level 2, drivers blocked, and a\nmandatory blocklist required (ISM-1658). Drivers loaded during early\nboot are only audited unless `driver_boot_policy` is `enforce`;\nvalidation warns about that exemption."]
        E8Ml3 => "e8_ml3",
    }
);

default_struct!(
    #[doc = "The unknown-application policy (#39). Every field is optional in a\ndocument; the defaults block every unknown object."]
    pub struct UnknownPolicy {
        /// The compliance preset this policy started from, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        preset: Option<CompliancePreset> = None,
        /// The level when no entry below applies. The default is `block`.
        default: Level = Level::Block,
        /// The level per location class.
        #[serde(skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "unique_keys")] #[schemars(transform = location_keys)]
        by_location: BTreeMap<LocationClass, Level> = BTreeMap::new(),
        /// The level per origin.
        #[serde(skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "unique_keys")] #[schemars(transform = origin_keys)]
        by_origin: BTreeMap<OriginClass, Level> = BTreeMap::new(),
        #[doc = "The level per object type. `restrict` only for executables, scripts\nand installers; `prompt` not for libraries or drivers."]
        #[serde(skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "unique_keys")] #[schemars(transform = object_type_keys)]
        by_type: BTreeMap<ObjectType, Level> = BTreeMap::new(),
        #[doc = "The containment profile of the `restrict` level (#14). Required when\nany level, or the prompt's fallback, is `restrict`."]
        #[serde(skip_serializing_if = "Option::is_none")]
        restrict_profile: Option<ContainmentProfileRef> = None,
        /// How the `prompt` level asks.
        #[serde(skip_serializing_if = "PromptSettings::is_default")]
        prompt: PromptSettings = PromptSettings::default(),
        #[doc = "Logging, upload, notification, severity and tags of unknown-object\ndecisions (#34). `log` must be `always` or `sampled`: an unhandled\nobject is always reported."]
        #[serde(skip_serializing_if = "Effects::is_empty")]
        effects: Effects = Effects::default(),
        /// When an unknown object is blocked, the user may ask for approval (#11).
        allow_request: bool = false,
        /// What happens to files present at install.
        preexisting_policy: PreexistingPolicy = PreexistingPolicy::BaselineOnly,
        /// How unknown drivers are handled during early boot.
        driver_boot_policy: DriverBootPolicy = DriverBootPolicy::Audit,
        #[doc = "Where these settings apply, besides the policy's `scope` (#38): a\nsubject in at least one of these scopes, at most 1000. Empty, the\ndefault, means wherever the policy applies. A subject outside it is\ndecided by the built-in implicit deny ([`crate::unknown`])."]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        scopes: Vec<crate::scope::Scope> = Vec::new(),
        #[doc = "Effective policies only (#37): where these settings apply, one\n[`ScopeLimit`] per contributing policy, kept as that policy wrote it.\nThe settings apply to a subject when **any** entry holds; empty, the\ndefault, means no further limit. An effective policy has no\n`policy.scope`, so the hierarchy moves each contributing policy's\n`scope` and `scopes` here unexpanded\n([`UnknownPolicy::scope_limit_of`]). The size is therefore linear in\ncontributing policies, at most `MAX_CONTRIBUTING_POLICIES` (in\n`hierarchy::limits`) entries, and building an effective policy from valid policies never\nfails on it. Validation rejects it in a document it validates as\nauthored, which writes `policy.scope` and `unknown.scopes` instead."]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        scope_limits: Vec<ScopeLimit> = Vec::new(),
    }
);

#[doc = "One contributing policy's limit on where its unknown settings apply, in\nan effective policy ([`UnknownPolicy::scope_limits`]). It holds when\nevery scope of `all_of` matches and, if `any_of` is not empty, one of\nits scopes matches."]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopeLimit {
    #[doc = "The contributing policy's `policy.scope`, if it has one. At most one\nscope: the width of an entry is never more than its source policy's,\nso the authored limits apply to it unchanged."]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<crate::scope::Scope>,
    /// The contributing policy's `unknown.scopes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<crate::scope::Scope>,
}

impl ScopeLimit {
    /// Canonical JSON form with sorted keys for deduplication.
    #[must_use]
    pub fn canonical(&self) -> String {
        serde_json::to_value(self)
            .map(|v| v.to_string())
            .unwrap_or_default()
    }

    /// How many scope values the limit holds.
    #[must_use]
    pub fn size(&self) -> usize {
        self.all_of.len() + self.any_of.len()
    }
}

impl UnknownPolicy {
    /// Whether every field has its default.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Returns the starting configuration tagged with `preset`.
    #[must_use]
    pub fn preset(preset: CompliancePreset) -> Self {
        let mut p = Self {
            preset: Some(preset),
            ..Self::default()
        };
        match preset {
            CompliancePreset::E8Ml1 => {
                p.default = Level::Detect;
                for c in [
                    LocationClass::UserProfile,
                    LocationClass::Temp,
                    LocationClass::UserWritableOther,
                ] {
                    p.by_location.insert(c, Level::Block);
                }
            }
            CompliancePreset::E8Ml2 => {}
            CompliancePreset::E8Ml3 => {
                p.by_type.insert(ObjectType::Driver, Level::Block);
            }
        }
        p
    }

    /// Strictest fail-closed combination of `self` (nearer layer) and `other` (#37).
    #[must_use]
    pub fn stricter(&self, other: &Self) -> Self {
        let mut out = self
            .without_limits()
            .stricter_settings(&other.without_limits());
        out.scope_limits = match (self.limits(), other.limits()) {
            (Some(mut a), Some(b)) => {
                let mut seen: std::collections::HashSet<_> =
                    a.iter().map(ScopeLimit::canonical).collect();
                for l in b {
                    if seen.insert(l.canonical()) {
                        a.push(l);
                    }
                }
                a
            }
            _ => Vec::new(),
        };
        out
    }

    /// This policy without `scopes` or `scope_limits`.
    #[must_use]
    pub fn without_limits(&self) -> Self {
        Self {
            scopes: Vec::new(),
            scope_limits: Vec::new(),
            ..self.clone()
        }
    }

    /// Strictest combination of settings alone, clearing `scopes` and `scope_limits`.
    #[must_use]
    pub fn stricter_settings(&self, other: &Self) -> Self {
        let (a, b) = (
            self.without_limits().as_applied(),
            other.without_limits().as_applied(),
        );
        let mut out = a.merged(&b);
        let has = |p: &Self, lvl: Level| p.entry_levels().any(|l| l == lvl);
        let (ap, bp) = (has(&a, Level::Prompt), has(&b, Level::Prompt));
        out.prompt.fallback = match (ap, bp) {
            (true, false) => a.prompt.fallback,
            (false, true) => b.prompt.fallback,
            _ => a.prompt.fallback.max(b.prompt.fallback),
        };
        if has(&out, Level::Prompt) && (has(&a, Level::Detect) || has(&b, Level::Detect)) {
            out.prompt.fallback = out.prompt.fallback.max(Level::Detect);
        }
        let blocking: Vec<&Self> = [(&a, ap), (&b, bp)]
            .into_iter()
            .filter(|(p, pr)| *pr && p.prompt.fallback == Level::Block)
            .map(|(p, _)| p)
            .collect();
        fn raise<K: Ord>(merged: &mut BTreeMap<K, Level>, sides: &[&BTreeMap<K, Level>]) {
            for (k, l) in merged.iter_mut() {
                if *l == Level::Restrict
                    && !sides
                        .iter()
                        .all(|s| s.get(k).is_some_and(|x| *x >= Level::Restrict))
                {
                    *l = Level::Block;
                }
            }
        }
        if !blocking.is_empty() {
            let locs: Vec<_> = blocking.iter().map(|p| &p.by_location).collect();
            let origs: Vec<_> = blocking.iter().map(|p| &p.by_origin).collect();
            let types: Vec<_> = blocking.iter().map(|p| &p.by_type).collect();
            raise(&mut out.by_location, &locs);
            raise(&mut out.by_origin, &origs);
            raise(&mut out.by_type, &types);
            if out.default == Level::Restrict && blocking.iter().any(|p| p.default == Level::Prompt)
            {
                out.default = Level::Block;
            }
        }
        out
    }

    fn as_applied(&self) -> Self {
        let mut p = self.clone();
        if p.prompt.fallback == Level::Prompt {
            p.prompt.fallback = Level::Block;
        }
        if p.restrict_profile.is_none() {
            p.prompt.fallback = contained(p.prompt.fallback);
            p.map_levels(contained);
        }
        let fallback = p.prompt.fallback;
        for (t, level) in &mut p.by_type {
            *level = for_type(*t, *level, fallback);
        }
        p
    }

    fn map_levels(&mut self, f: impl Fn(Level) -> Level) {
        self.default = f(self.default);
        for l in self
            .by_location
            .values_mut()
            .chain(self.by_origin.values_mut())
            .chain(self.by_type.values_mut())
        {
            *l = f(*l);
        }
    }

    /// Whether any non-fallback level is less restrictive than `block`.
    #[must_use]
    pub fn permits(&self) -> bool {
        self.entry_levels().any(|l| l != Level::Block)
    }

    /// Builds one contributing policy's [`ScopeLimit`] from `policy_scope` and `self.scopes`.
    #[must_use]
    pub fn scope_limit_of(
        &self,
        policy_scope: Option<&crate::scope::Scope>,
        each: impl Fn(crate::scope::Scope) -> crate::scope::Scope,
    ) -> Option<ScopeLimit> {
        let limit = ScopeLimit {
            all_of: policy_scope.cloned().map(&each).into_iter().collect(),
            any_of: self.scopes.iter().cloned().map(&each).collect(),
        };
        (!limit.all_of.is_empty() || !limit.any_of.is_empty()).then_some(limit)
    }

    fn limits(&self) -> Option<Vec<ScopeLimit>> {
        if self.scope_limits.is_empty() {
            self.scope_limit_of(None, |s| s).map(|l| vec![l])
        } else {
            Some(self.scope_limits.clone())
        }
    }

    fn entry_levels(&self) -> impl Iterator<Item = Level> + '_ {
        core::iter::once(self.default)
            .chain(self.by_location.values().copied())
            .chain(self.by_origin.values().copied())
            .chain(self.by_type.values().copied())
    }

    fn merged(&self, other: &Self) -> Self {
        fn merge<K: Ord + Copy>(
            a: &BTreeMap<K, Level>,
            ad: Level,
            b: &BTreeMap<K, Level>,
            bd: Level,
        ) -> BTreeMap<K, Level> {
            a.keys()
                .chain(b.keys())
                .map(|&k| {
                    (
                        k,
                        a.get(&k)
                            .copied()
                            .unwrap_or(ad)
                            .max(b.get(&k).copied().unwrap_or(bd)),
                    )
                })
                .collect()
        }
        Self {
            preset: self.preset.max(other.preset),
            default: self.default.max(other.default),
            by_location: merge(
                &self.by_location,
                self.default,
                &other.by_location,
                other.default,
            ),
            by_origin: merge(
                &self.by_origin,
                self.default,
                &other.by_origin,
                other.default,
            ),
            by_type: self
                .by_type
                .keys()
                .chain(other.by_type.keys())
                .map(|&t| {
                    let side = |p: &Self| {
                        p.by_type
                            .get(&t)
                            .copied()
                            .unwrap_or_else(|| for_type(t, p.default, p.prompt.fallback))
                    };
                    (t, side(self).max(side(other)))
                })
                .collect(),
            restrict_profile: self.restrict_profile.or(other.restrict_profile),
            prompt: self.prompt.stricter(&other.prompt),
            effects: stricter_effects(&self.effects, &other.effects),
            allow_request: self.allow_request && other.allow_request,
            preexisting_policy: match (self.preexisting_policy, other.preexisting_policy) {
                (PreexistingPolicy::BaselineOnly, _) | (_, PreexistingPolicy::BaselineOnly) => {
                    PreexistingPolicy::BaselineOnly
                }
                (PreexistingPolicy::LocalApprove, _) | (_, PreexistingPolicy::LocalApprove) => {
                    PreexistingPolicy::LocalApprove
                }
                _ => PreexistingPolicy::TreatAsUnknown,
            },
            driver_boot_policy: if self.driver_boot_policy == DriverBootPolicy::Enforce
                || other.driver_boot_policy == DriverBootPolicy::Enforce
            {
                DriverBootPolicy::Enforce
            } else {
                DriverBootPolicy::Audit
            },
            scopes: Vec::new(),
            scope_limits: Vec::new(),
        }
    }

    /// Every level the policy sets: `default`, each entry, and the prompt's fallback.
    pub fn levels(&self) -> impl Iterator<Item = Level> + '_ {
        self.entry_levels()
            .chain(core::iter::once(self.prompt.fallback))
    }
}

fn contained(level: Level) -> Level {
    if level == Level::Restrict {
        Level::Block
    } else {
        level
    }
}

fn for_type(t: ObjectType, level: Level, fallback: Level) -> Level {
    let level = match level {
        Level::Prompt if !crate::unknown::prompt_valid_for(t) => fallback,
        other => other,
    };
    match level {
        Level::Restrict if !crate::unknown::restrict_valid_for(t) => Level::Block,
        Level::Prompt if !crate::unknown::prompt_valid_for(t) => Level::Block,
        other => other,
    }
}

fn enum_keys(
    schema: &mut schemars::Schema,
    names: impl IntoIterator<Item = impl Into<serde_json::Value>>,
) {
    let list: Vec<serde_json::Value> = names.into_iter().map(Into::into).collect();
    schema.insert(
        "propertyNames".to_owned(),
        serde_json::json!({ "enum": list }),
    );
}
fn location_keys(s: &mut schemars::Schema) {
    enum_keys(s, LocationClass::ALL.iter().map(|c| c.as_str()));
}
fn origin_keys(s: &mut schemars::Schema) {
    enum_keys(s, OriginClass::ALL.iter().map(|c| c.as_str()));
}
fn object_type_keys(s: &mut schemars::Schema) {
    enum_keys(s, ObjectType::ALL.iter().map(ToString::to_string));
}
