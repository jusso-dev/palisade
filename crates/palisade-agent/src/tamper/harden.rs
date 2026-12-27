//! What the agent's protected objects must look like (#220, the `minimal`
//! level), and the checks that compare what the OS reports with it.
//!
//! | Object | Who may write | Repaired to |
//! |---|---|---|
//! | `%ProgramFiles%\Palisade` | SYSTEM, Administrators, `TrustedInstaller` | SYSTEM and Administrators full, Users read and execute, not inherited |
//! | `%ProgramData%\Palisade` and its folders | SYSTEM, Administrators, `TrustedInstaller` | SYSTEM and Administrators full, not inherited (as the installer sets it) |
//! | `HKLM\SOFTWARE\Palisade\Agent` | SYSTEM, Administrators, `TrustedInstaller` | SYSTEM and Administrators full, not inherited (as the installer sets it) |
//! | the `PalisadeAgent` and `PalisadeWatchdog` services | SYSTEM | SYSTEM all; Administrators query, start, stop, interrogate and user controls; interactive users query status |
//!
//! In every case the owner must be SYSTEM, Administrators or
//! `TrustedInstaller`, SYSTEM must keep full access (the agent needs it),
//! and no one else may hold a right that writes, deletes, or changes
//! permissions or ownership. Read access for others is not a problem.
//!
//! **Administrators keep write access to the folders and the settings
//! key.** #220 asks for Administrators to be reduced to read, but the
//! installer, the enrolment-token handoff file, `--seal-image` and the
//! package's repair test are all run as an administrator and write there.
//! Reducing it is a decision for the owner (see the PR). This level stops
//! standard users and user-level malware, which is #220's `minimal`
//! acceptance.
//!
//! **Services:** Administrators may not change the configuration, pause,
//! delete, or change the security of the services. They keep `STOP`,
//! because whether a stop is accepted is decided by the tamper guard
//! through the controls the service offers (`control::TamperGuard`), and
//! a break-glass session must let an administrator stop it.
//!
//! The service also checks its own configuration: start type automatic,
//! LocalSystem, an unrestricted service SID, and restart on failure after
//! 1, 5 and 30 s with a one-day reset (the owner's decision on #56 and
//! #220), including non-crash failures.
//!
//! The checks here are pure: a [`SecurityDescriptor`] in, a
//! [`Finding`] out, so they are tested on every OS. Reading and applying
//! descriptors is the Windows half (`tamper::windows`).

#![forbid(unsafe_code)]

use std::fmt;

use palisade_fileid::fsctx::{
    Sid,
    acl::{AceKind, SecurityDescriptor, control},
    sid::well_known,
};

/// One protected object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protected {
    /// The install folder.
    InstallDir,
    /// The data folder, or one of the installer's folders below it.
    DataDir,
    /// The settings key.
    SettingsKey,
    /// A service object.
    Service,
}

/// `FILE_ALL_ACCESS`.
const FILE_ALL: u32 = 0x001F_01FF;
/// `KEY_ALL_ACCESS`.
const KEY_ALL: u32 = 0x000F_003F;
/// `SERVICE_ALL_ACCESS`.
const SERVICE_ALL: u32 = 0x000F_01FF;
/// `GENERIC_ALL | GENERIC_WRITE | DELETE | WRITE_DAC | WRITE_OWNER`, which
/// write on every object type.
const ANY_WRITE: u32 = 0x1000_0000 | 0x4000_0000 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000;
/// File and folder rights that write: write or append data (add file or
/// subfolder), write extended attributes, delete a child, write
/// attributes.
const FILE_WRITE: u32 = ANY_WRITE | 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100;
/// Registry rights that write: set value, create subkey, create link.
const KEY_WRITE: u32 = ANY_WRITE | 0x0002 | 0x0004 | 0x0020;
/// Service rights an administrator may not hold: change config, pause or
/// continue, plus the generic writes.
const SERVICE_FORBIDDEN_FOR_ADMINS: u32 = ANY_WRITE | 0x0002 | 0x0040;
/// Service rights that change anything: everything but query status,
/// query config, enumerate dependents, interrogate and read control.
const SERVICE_WRITE: u32 = ANY_WRITE | (0x0000_01FF & !0x0002_008D);

impl Protected {
    /// The descriptor a repair applies, as SDDL.
    pub const fn sddl(self) -> &'static str {
        match self {
            Self::InstallDir => {
                "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
            }
            Self::DataDir => "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            Self::SettingsKey => "O:SYG:SYD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)",
            Self::Service => "D:(A;;0xf01ff;;;SY)(A;;0x201b5;;;BA)(A;;0x20084;;;IU)",
        }
    }

    /// The rights SYSTEM must hold.
    const fn system_needs(self) -> u32 {
        match self {
            Self::InstallDir | Self::DataDir => FILE_ALL,
            Self::SettingsKey => KEY_ALL,
            Self::Service => SERVICE_ALL,
        }
    }

    /// The rights no one but the trusted SIDs may hold.
    const fn write_rights(self) -> u32 {
        match self {
            Self::InstallDir | Self::DataDir => FILE_WRITE,
            Self::SettingsKey => KEY_WRITE,
            Self::Service => SERVICE_WRITE,
        }
    }

    /// Whether the object must not inherit from its parent. The install
    /// folder inherits from `%ProgramFiles%` until it is first repaired,
    /// which is fine: that folder is administrator-only too.
    const fn must_be_protected(self) -> bool {
        matches!(self, Self::DataDir | Self::SettingsKey)
    }

    /// Compares `actual` with the rules in the module docs.
    pub fn check(self, actual: &SecurityDescriptor) -> Finding {
        let mut problems = Vec::new();
        let trusted = |sid: &Sid| {
            *sid == well_known::LOCAL_SYSTEM
                || *sid == well_known::ADMINISTRATORS
                || *sid == well_known::TRUSTED_INSTALLER
        };
        if self != Self::Service && !actual.owner.as_ref().is_some_and(trusted) {
            problems.push(Problem::Owner);
        }
        if self.must_be_protected() && actual.control & control::DACL_PROTECTED == 0 {
            problems.push(Problem::Inherits);
        }
        let Some(dacl) = &actual.dacl else {
            problems.push(Problem::NoDacl);
            return Finding { problems };
        };
        let mut system = 0u32;
        let mut system_denied = false;
        let is_container = self != Self::Service;
        for ace in dacl {
            let applies_here = ace.applies_to_object();
            // Inherit-only ACEs carrying OBJECT_INHERIT (0x01) or CONTAINER_INHERIT (0x02)
            // apply to newly created child files/subkeys inside a protected container.
            let applies_to_children = is_container && (ace.flags & 0x03 != 0);
            if !applies_here && !applies_to_children {
                continue;
            }
            let sid = ace.sid.as_ref();
            match ace.kind {
                AceKind::Allow => {
                    let Some(sid) = sid else {
                        problems.push(Problem::Unexpected);
                        continue;
                    };
                    if applies_here && *sid == well_known::LOCAL_SYSTEM {
                        system |= ace.mask;
                    }
                    let too_much = match self {
                        Self::Service if *sid == well_known::LOCAL_SYSTEM => false,
                        Self::Service if *sid == well_known::ADMINISTRATORS => {
                            ace.mask & SERVICE_FORBIDDEN_FOR_ADMINS != 0
                        }
                        Self::Service => ace.mask & self.write_rights() != 0,
                        _ if trusted(sid) => false,
                        _ => ace.mask & self.write_rights() != 0,
                    };
                    if too_much && !problems.contains(&Problem::Grants(*sid)) {
                        problems.push(Problem::Grants(*sid));
                    }
                }
                // A deny for SYSTEM, Everyone, or Authenticated Users blocks
                // SYSTEM (whose token holds both Everyone and Authenticated Users).
                AceKind::Deny => {
                    let denies_system = sid.is_some_and(|s| {
                        *s == well_known::LOCAL_SYSTEM
                            || *s == well_known::EVERYONE
                            || *s == well_known::AUTHENTICATED_USERS
                    });
                    if applies_here && denies_system && ace.mask & self.system_needs() != 0 {
                        system_denied = true;
                    }
                }
                // An object ACE or a type the model does not know can
                // grant anything.
                _ => problems.push(Problem::Unexpected),
            }
        }
        let needs = self.system_needs();
        if system_denied || (system & needs != needs && system & 0x1000_0000 == 0) {
            problems.push(Problem::Missing(well_known::LOCAL_SYSTEM));
        }
        Finding { problems }
    }
}

/// What a check found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Finding {
    /// Every problem, in the order found. Empty means as expected.
    pub problems: Vec<Problem>,
}

impl Finding {
    /// Whether the object is as expected.
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }

    /// The problems, joined for a log line.
    pub fn summary(&self) -> String {
        self.problems
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// One way an object differs from what is expected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The owner is not SYSTEM, Administrators or `TrustedInstaller`.
    Owner,
    /// The DACL inherits from the parent.
    Inherits,
    /// There is no DACL, or it is NULL: everyone has every right.
    NoDacl,
    /// This SID may write, delete, or change permissions.
    Grants(Sid),
    /// This SID lacks rights the agent needs.
    Missing(Sid),
    /// An ACE whose effect the model cannot judge.
    Unexpected,
    /// The descriptor could not be read or parsed.
    Unreadable,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Owner => f.write_str("not owned by SYSTEM or Administrators"),
            Self::Inherits => f.write_str("inherits permissions from its parent"),
            Self::NoDacl => f.write_str("has no access control list"),
            Self::Grants(sid) => write!(f, "lets {sid} change it"),
            Self::Missing(sid) => write!(f, "does not give {sid} full access"),
            Self::Unexpected => f.write_str("has an entry the agent cannot judge"),
            Self::Unreadable => f.write_str("its security cannot be read"),
        }
    }
}

/// What the service configuration must be (#56, #220).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSettings {
    /// Starts automatically.
    pub auto_start: bool,
    /// Runs as LocalSystem.
    pub local_system: bool,
    /// The service SID type is unrestricted.
    pub sid_unrestricted: bool,
    /// The failure actions: each a restart delay in milliseconds. `None`
    /// for an action that is not a restart.
    pub restarts: Vec<Option<u32>>,
    /// The failure-count reset, in seconds.
    pub reset_secs: Option<u32>,
    /// Failure actions also apply to non-crash failures.
    pub non_crash: bool,
}

/// The restart delays, in milliseconds: 1, 5 and 30 s.
pub const RESTART_DELAYS_MS: [u32; 3] = [1_000, 5_000, 30_000];
/// The failure-count reset: one day.
pub const RESET_SECS: u32 = 86_400;

impl ServiceSettings {
    /// The expected settings.
    pub fn expected() -> Self {
        Self {
            auto_start: true,
            local_system: true,
            sid_unrestricted: true,
            restarts: RESTART_DELAYS_MS.iter().copied().map(Some).collect(),
            reset_secs: Some(RESET_SECS),
            non_crash: true,
        }
    }

    /// The settings that differ from [`Self::expected`].
    pub fn differences(&self) -> Vec<ServiceSetting> {
        let want = Self::expected();
        let mut out = Vec::new();
        if self.auto_start != want.auto_start {
            out.push(ServiceSetting::StartType);
        }
        if self.local_system != want.local_system {
            out.push(ServiceSetting::Account);
        }
        if self.sid_unrestricted != want.sid_unrestricted {
            out.push(ServiceSetting::SidType);
        }
        if self.restarts != want.restarts || self.reset_secs != want.reset_secs {
            out.push(ServiceSetting::FailureActions);
        }
        if self.non_crash != want.non_crash {
            out.push(ServiceSetting::NonCrashFailures);
        }
        out
    }
}

/// One service setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceSetting {
    /// The start type. Repaired via `ChangeServiceConfigW` with
    /// `SERVICE_NO_CHANGE` for all other fields (#220).
    StartType,
    /// The account. Reported, not repaired: changing it requires rewriting
    /// credentials and restarting the service.
    Account,
    /// The service SID type. Repaired.
    SidType,
    /// The restart actions and reset period. Repaired.
    FailureActions,
    /// Whether failure actions apply to non-crash failures. Repaired.
    NonCrashFailures,
}

impl ServiceSetting {
    /// Whether the agent repairs this setting.
    pub const fn repairable(self) -> bool {
        matches!(
            self,
            Self::StartType | Self::SidType | Self::FailureActions | Self::NonCrashFailures
        )
    }
}

impl fmt::Display for ServiceSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StartType => "start type",
            Self::Account => "account",
            Self::SidType => "service SID type",
            Self::FailureActions => "failure actions",
            Self::NonCrashFailures => "non-crash failure actions",
        })
    }
}

#[cfg(test)]
mod tests {
    use palisade_fileid::fsctx::acl::Ace;

    use super::*;

    const ALL: [Protected; 4] = [
        Protected::InstallDir,
        Protected::DataDir,
        Protected::SettingsKey,
        Protected::Service,
    ];

    const INHERIT: u8 = 0x03;

    fn sd(owner: Option<Sid>, protected: bool, dacl: Vec<Ace>) -> SecurityDescriptor {
        let mut sd = SecurityDescriptor::new(owner, Some(dacl));
        if protected {
            sd.control |= control::DACL_PROTECTED;
        }
        sd
    }

    /// The descriptor each repair applies, in the portable model.
    fn repaired(p: Protected) -> SecurityDescriptor {
        let sy = well_known::LOCAL_SYSTEM;
        let ba = well_known::ADMINISTRATORS;
        match p {
            Protected::InstallDir => sd(
                Some(sy),
                true,
                vec![
                    Ace::allow(sy, FILE_ALL).with_flags(INHERIT),
                    Ace::allow(ba, FILE_ALL).with_flags(INHERIT),
                    Ace::allow(well_known::USERS, 0x0012_00A9).with_flags(INHERIT),
                ],
            ),
            Protected::DataDir => sd(
                Some(sy),
                true,
                vec![
                    Ace::allow(sy, FILE_ALL).with_flags(INHERIT),
                    Ace::allow(ba, FILE_ALL).with_flags(INHERIT),
                ],
            ),
            Protected::SettingsKey => sd(
                Some(sy),
                true,
                vec![
                    Ace::allow(sy, KEY_ALL).with_flags(0x02),
                    Ace::allow(ba, KEY_ALL).with_flags(0x02),
                ],
            ),
            Protected::Service => sd(
                None,
                false,
                vec![
                    Ace::allow(sy, SERVICE_ALL),
                    Ace::allow(ba, 0x0002_01B5),
                    Ace::allow(well_known::INTERACTIVE, 0x0002_0084),
                ],
            ),
        }
    }

    #[test]
    fn the_repaired_descriptor_passes_its_own_check() {
        for p in ALL {
            let f = p.check(&repaired(p));
            assert!(f.ok(), "{p:?}: {}", f.summary());
        }
    }

    #[test]
    fn the_sddl_snapshots_are_stable() {
        assert_eq!(
            ALL.map(Protected::sddl),
            [
                "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
                "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
                "O:SYG:SYD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)",
                "D:(A;;0xf01ff;;;SY)(A;;0x201b5;;;BA)(A;;0x20084;;;IU)",
            ]
        );
        // The installer's data and settings descriptors are what a repair
        // applies.
        let wxs = include_str!("../../../../packaging/wix/Palisade.wxs");
        assert!(wxs.contains(r#"Sddl="O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)""#));
        assert!(wxs.contains(r#"Sddl="O:SYG:SYD:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)""#));
    }

    #[test]
    fn administrators_cannot_reconfigure_pause_or_delete_the_service() {
        let admin = 0x0002_01B5_u32;
        for right in [0x0002, 0x0040, 0x0001_0000, 0x0004_0000, 0x0008_0000] {
            assert_eq!(admin & right, 0, "{right:#x}");
        }
        // Stop (0x20), start (0x10) and user controls (0x100) are kept.
        assert_eq!(admin & 0x0130, 0x0130);
        // The OS default lets Administrators do everything.
        let default = sd(
            None,
            false,
            vec![
                Ace::allow(well_known::LOCAL_SYSTEM, SERVICE_ALL),
                Ace::allow(well_known::ADMINISTRATORS, SERVICE_ALL),
                Ace::allow(well_known::INTERACTIVE, 0x0002_018D),
            ],
        );
        assert_eq!(
            Protected::Service.check(&default).problems,
            [
                Problem::Grants(well_known::ADMINISTRATORS),
                Problem::Grants(well_known::INTERACTIVE),
            ]
        );
    }

    #[test]
    fn a_standard_user_who_can_write_is_found() {
        for p in [Protected::InstallDir, Protected::DataDir] {
            let mut d = repaired(p);
            d.dacl
                .as_mut()
                .unwrap()
                .push(Ace::allow(well_known::USERS, 0x0002).with_flags(INHERIT));
            assert_eq!(p.check(&d).problems, [Problem::Grants(well_known::USERS)]);
            // Read access for anyone is fine.
            let mut d = repaired(p);
            d.dacl
                .as_mut()
                .unwrap()
                .push(Ace::allow(well_known::EVERYONE, 0x0012_0089));
            assert!(p.check(&d).ok());
        }
        let mut key = repaired(Protected::SettingsKey);
        key.dacl
            .as_mut()
            .unwrap()
            .push(Ace::allow(well_known::AUTHENTICATED_USERS, 0x0002));
        assert_eq!(
            Protected::SettingsKey.check(&key).problems,
            [Problem::Grants(well_known::AUTHENTICATED_USERS)]
        );
    }

    #[test]
    fn owner_inheritance_null_dacl_and_system_access_are_checked() {
        let p = Protected::DataDir;
        let mut d = repaired(p);
        d.owner = Some(well_known::USERS);
        d.control &= !control::DACL_PROTECTED;
        assert_eq!(p.check(&d).problems, [Problem::Owner, Problem::Inherits]);
        // The install folder may inherit, and Administrators or
        // TrustedInstaller may own it.
        let mut d = repaired(Protected::InstallDir);
        d.control &= !control::DACL_PROTECTED;
        d.owner = Some(well_known::TRUSTED_INSTALLER);
        assert!(Protected::InstallDir.check(&d).ok());
        let mut d = repaired(p);
        d.dacl = None;
        assert_eq!(p.check(&d).problems, [Problem::NoDacl]);
        // SYSTEM denied, or SYSTEM's entry removed.
        let mut d = repaired(p);
        d.dacl
            .as_mut()
            .unwrap()
            .insert(0, Ace::deny(well_known::LOCAL_SYSTEM, 0x0001_0000));
        assert_eq!(
            p.check(&d).problems,
            [Problem::Missing(well_known::LOCAL_SYSTEM)]
        );
        let mut d = repaired(p);
        d.dacl.as_mut().unwrap().remove(0);
        assert_eq!(
            p.check(&d).problems,
            [Problem::Missing(well_known::LOCAL_SYSTEM)]
        );
        // GENERIC_ALL counts as full access.
        let mut d = repaired(p);
        d.dacl.as_mut().unwrap()[0] = Ace::allow(well_known::LOCAL_SYSTEM, 0x1000_0000);
        assert!(p.check(&d).ok());
        // A deny for BUILTIN\Users does not affect SYSTEM; an inherit-only ACE
        // without OI/CI flags does not propagate.
        let mut d = repaired(p);
        let dacl = d.dacl.as_mut().unwrap();
        dacl.push(Ace::deny(well_known::USERS, FILE_ALL));
        dacl.push(Ace::allow(well_known::EVERYONE, FILE_ALL).with_flags(0x08));
        assert!(p.check(&d).ok());
        // An inherit-only ACE WITH OI/CI flags grants write to new child files in DataDir.
        let mut d = repaired(p);
        d.dacl
            .as_mut()
            .unwrap()
            .push(Ace::allow(well_known::EVERYONE, FILE_ALL).with_flags(0x08 | INHERIT));
        assert_eq!(
            p.check(&d).problems,
            [Problem::Grants(well_known::EVERYONE)]
        );
        // A Deny for Everyone or Authenticated Users blocks SYSTEM as well.
        for broad_sid in [well_known::EVERYONE, well_known::AUTHENTICATED_USERS] {
            let mut d = repaired(p);
            d.dacl
                .as_mut()
                .unwrap()
                .insert(0, Ace::deny(broad_sid, 0x0001_0000));
            assert_eq!(
                p.check(&d).problems,
                [Problem::Missing(well_known::LOCAL_SYSTEM)]
            );
        }
    }

    #[test]
    fn problems_and_findings_describe_themselves() {
        let f = Finding {
            problems: vec![
                Problem::Owner,
                Problem::Inherits,
                Problem::NoDacl,
                Problem::Grants(well_known::EVERYONE),
                Problem::Missing(well_known::LOCAL_SYSTEM),
                Problem::Unexpected,
                Problem::Unreadable,
            ],
        };
        assert!(!f.ok());
        assert_eq!(f.summary().matches("; ").count(), 6);
        assert!(Finding::default().ok());
    }

    #[test]
    fn service_settings_differences_are_named_and_some_are_repaired() {
        assert!(ServiceSettings::expected().differences().is_empty());
        let s = ServiceSettings {
            auto_start: false,
            local_system: false,
            sid_unrestricted: false,
            restarts: vec![Some(1_000), None],
            reset_secs: None,
            non_crash: false,
        };
        let d = s.differences();
        assert_eq!(
            d,
            [
                ServiceSetting::StartType,
                ServiceSetting::Account,
                ServiceSetting::SidType,
                ServiceSetting::FailureActions,
                ServiceSetting::NonCrashFailures,
            ]
        );
        assert_eq!(
            d.iter().map(|s| s.repairable()).collect::<Vec<_>>(),
            [true, false, true, true, true]
        );
        assert!(d.iter().all(|s| !s.to_string().is_empty()));
    }
}
