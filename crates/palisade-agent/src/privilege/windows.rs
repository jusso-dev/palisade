//! [`LocalAccounts`] on Windows, through the network management API in
//! `crate::ffi::accounts` (#161). No `unsafe` code here.

#![forbid(unsafe_code)]

use std::io;

use palisade_fileid::fsctx::sid::Sid;

use super::{AccountError, AccountKind, LocalAccounts, LocalUser, Member};
use crate::ffi;

/// The Windows backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct NetApiAccounts;

fn os(e: &io::Error, what: &str) -> AccountError {
    match e.raw_os_error() {
        // ERROR_ACCESS_DENIED
        Some(5) => AccountError::AccessDenied(what.to_owned()),
        // NERR_GroupNotFound, ERROR_NO_SUCH_ALIAS, NERR_UserNotFound,
        // ERROR_NO_SUCH_MEMBER, ERROR_NONE_MAPPED
        Some(2220 | 1376 | 2221 | 1387 | 1332) => AccountError::NotFound(what.to_owned()),
        _ => AccountError::Os(format!("{what}: {e}")),
    }
}

fn parse(sid: &str) -> Result<Sid, AccountError> {
    sid.parse::<Sid>()
        .map_err(|_| AccountError::Os(format!("not a SID: {sid}")))
}

/// The bare local name of the group `group` (a SID or a name).
fn group_name(group: &str) -> Result<String, AccountError> {
    if group.len() > 2 && group[..2].eq_ignore_ascii_case("s-") {
        let sid = parse(group)?;
        let (_, name) = ffi::lookup_account_sid(&sid.to_bytes())
            .map_err(|e| os(&e, group))?
            .ok_or_else(|| AccountError::NotFound(group.to_owned()))?;
        Ok(name)
    } else {
        Ok(group.to_owned())
    }
}

/// `SID_NAME_USE` to [`AccountKind`].
const fn kind(use_: i32) -> AccountKind {
    match use_ {
        1 => AccountKind::User,
        2 | 4 | 9 => AccountKind::Group,
        5 => AccountKind::WellKnown,
        _ => AccountKind::Unknown,
    }
}

impl NetApiAccounts {
    fn local_user_name(&self, sid: &str) -> Result<String, AccountError> {
        let sid = parse(sid)?;
        let (_, name) = ffi::lookup_account_sid(&sid.to_bytes())
            .map_err(|e| os(&e, "account name"))?
            .ok_or_else(|| AccountError::NotFound(sid.to_string()))?;
        Ok(name)
    }
}

impl LocalAccounts for NetApiAccounts {
    fn members(&self, group: &str) -> Result<Vec<Member>, AccountError> {
        let name = group_name(group)?;
        let raw = ffi::local_group_members(&name).map_err(|e| match e {
            ffi::MembersError::TooMany => AccountError::Os(format!("{group}: too many members")),
            ffi::MembersError::Os(e) => os(&e, group),
        })?;
        Ok(raw
            .iter()
            .filter_map(|bytes| Sid::from_bytes(bytes).ok().map(|(s, _)| s))
            .map(|sid| {
                let resolved = ffi::lookup_account_sid(&sid.to_bytes()).ok().flatten();
                let resolved_kind = ffi::lookup_account_name(
                    &resolved
                        .as_ref()
                        .map(|(d, n)| {
                            if d.is_empty() {
                                n.clone()
                            } else {
                                format!("{d}\\{n}")
                            }
                        })
                        .unwrap_or_default(),
                )
                .ok()
                .map_or(AccountKind::Unknown, |(_, u)| kind(u));
                Member {
                    sid: sid.to_string(),
                    name: resolved.map(|(d, n)| if d.is_empty() { n } else { format!("{d}\\{n}") }),
                    kind: resolved_kind,
                }
            })
            .collect())
    }

    fn add_member(&self, group: &str, member: &str) -> Result<(), AccountError> {
        let name = group_name(group)?;
        ffi::accounts::change_member(&name, &parse(member)?.to_bytes(), true)
            .map_err(|e| os(&e, group))
    }

    fn remove_member(&self, group: &str, member: &str) -> Result<(), AccountError> {
        let name = group_name(group)?;
        ffi::accounts::change_member(&name, &parse(member)?.to_bytes(), false)
            .map_err(|e| os(&e, group))
    }

    fn users(&self) -> Result<Vec<LocalUser>, AccountError> {
        let domain = self.machine_domain_sid()?;
        let now = crate::admin::now_micros().div_euclid(1_000_000);
        let raw = ffi::accounts::users().map_err(|e| os(&e, "local users"))?;
        Ok(raw
            .into_iter()
            .map(|u| {
                let (disabled, never_expires) = ffi::accounts::user_flags(u.flags);
                LocalUser {
                    sid: format!("{domain}-{}", u.rid),
                    name: u.name,
                    enabled: !disabled,
                    last_logon: (u.last_logon != 0).then_some(i64::from(u.last_logon)),
                    password_last_set: Some(now - i64::from(u.password_age)),
                    password_never_expires: never_expires,
                }
            })
            .collect())
    }

    fn set_enabled(&self, sid: &str, enabled: bool) -> Result<(), AccountError> {
        let name = self.local_user_name(sid)?;
        ffi::accounts::set_enabled(&name, enabled).map_err(|e| os(&e, sid))
    }

    fn machine_domain_sid(&self) -> Result<String, AccountError> {
        let bytes = ffi::accounts::account_domain_sid().map_err(|e| os(&e, "account domain"))?;
        Sid::from_bytes(&bytes)
            .map(|(s, _)| s.to_string())
            .map_err(|_| AccountError::Os("malformed account domain SID".into()))
    }

    fn joined_domain_sid(&self) -> Option<String> {
        // The domain's SID is the prefix of its `Domain Admins` group.
        let dns = crate::platform::windows::domain()?;
        let netbios = dns.split('.').next()?.to_owned();
        let (bytes, _) = ffi::lookup_account_name(&format!("{netbios}\\Domain Admins")).ok()?;
        let (sid, _) = Sid::from_bytes(&bytes).ok()?;
        super::domain_of(&sid.to_string()).map(str::to_owned)
    }

    fn host_name(&self) -> String {
        crate::platform::windows::hostname()
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .unwrap_or_default()
    }

    fn sessions_of(&self, user_sid: &str) -> Vec<u32> {
        parse(user_sid)
            .map(|s| ffi::accounts::sessions_of(&s.to_bytes()))
            .unwrap_or_default()
    }

    fn notify_session(&self, session: u32, title: &str, text: &str) -> bool {
        ffi::accounts::notify_session(session, title, text)
    }

    fn logoff_session(&self, session: u32) -> bool {
        ffi::accounts::logoff_session(session)
    }

    fn kill_elevated_processes(&self, user_sid: &str) -> usize {
        let Ok(ids) = ffi::snapshot::process_ids() else {
            return 0;
        };
        ids.into_iter()
            .filter(|&pid| {
                ffi::Process::open(pid)
                    .and_then(|p| p.token())
                    .ok()
                    .and_then(|t| {
                        let elevated =
                            t.dword(windows_sys::Win32::Security::TokenElevation).ok()?;
                        let user = t
                            .information(windows_sys::Win32::Security::TokenUser)
                            .ok()?;
                        let sid = crate::platform::nt::token_user(
                            crate::platform::nt::Record::new(&user.bytes, user.base),
                        )
                        .ok()?;
                        Some(elevated != 0 && sid.eq_ignore_ascii_case(user_sid))
                    })
                    .unwrap_or(false)
            })
            .filter(|&pid| ffi::accounts::terminate_process(pid))
            .count()
    }
}
