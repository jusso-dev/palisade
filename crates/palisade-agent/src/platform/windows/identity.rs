//! [`IdentityProvider`] through the OS.

use std::sync::{PoisonError, RwLock};

use palisade_core::platform::{
    AccountName, DirectoryGroups, ErrorKind, IdentityProvider, PlatformError, ProcessKey, Result,
    TokenInfo,
};
use palisade_fileid::fsctx::Sid;
use windows_sys::Win32::Foundation::{ERROR_NO_SUCH_ALIAS, ERROR_NONE_MAPPED};
use windows_sys::Win32::NetworkManagement::NetManagement::NERR_GroupNotFound as NERR_GROUP_NOT_FOUND;
use windows_sys::Win32::Security::{
    TokenElevation, TokenElevationType, TokenGroups, TokenIntegrityLevel, TokenIsAppContainer,
    TokenSessionId, TokenStatistics, TokenUser,
};

use super::os_error;
use super::process::open_key;
use crate::ffi::{self, MembersError, Process, Token};
use crate::platform::nt::{self, Record};
use crate::policy_cache::{group_cache::DirectorySnapshot, protect::Dpapi};

/// Users, groups and sessions through the OS.
///
/// Tokens are read in full or not at all: if any part of a token cannot be
/// read (the user, the groups, the integrity level, the elevation type),
/// the query fails, so a caller never sees a token with a part guessed
/// (ADR 0018). The one exception is the session kind, which is
/// [`SessionKind::Unknown`](palisade_core::platform::SessionKind::Unknown)
/// when the OS cannot say how a session was started.
///
/// A group that is present in a token but not enabled is reported as
/// deny-only, like a group UAC filtered: the OS does not use it to grant
/// access.
///
/// Directory groups (#38) come from a cache the directory sync fills
/// through [`WindowsIdentity::cache_directory_groups`].
#[derive(Debug)]
pub struct WindowsIdentity {
    store_dir: Option<std::path::PathBuf>,
    directory: RwLock<DirectorySnapshot>,
}

impl WindowsIdentity {
    /// An identity provider using the installed agent data directory.
    #[must_use]
    pub fn new() -> Self {
        Self::with_directory_cache(crate::health::data_dir(|k| std::env::var(k).ok()))
    }

    /// Opens the machine-protected directory group cache in the chosen data directory.
    /// An agent without a data directory can still read local tokens.
    #[must_use]
    pub fn with_directory_cache(store_dir: Option<std::path::PathBuf>) -> Self {
        let directory = store_dir
            .as_ref()
            .and_then(|dir| match DirectorySnapshot::load(dir, &Dpapi) {
                Ok(snapshot) => Some(snapshot),
                Err(error) => {
                    tracing::warn!(%error, "cannot load cached directory memberships");
                    None
                }
            })
            .unwrap_or_default();
        Self {
            store_dir,
            directory: RwLock::new(directory),
        }
    }

    /// Caches the directory groups of `user_sid`, replacing any cached
    /// before.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `user_sid` is not a SID.
    pub fn cache_directory_groups(&self, user_sid: &str, groups: DirectoryGroups) -> Result<()> {
        let sid = nt::parse_sid(user_sid)?;
        let dir = self
            .store_dir
            .as_deref()
            .ok_or_else(|| PlatformError::new(ErrorKind::Other, "no protected directory store"))?;
        let mut cache = self
            .directory
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *cache = DirectorySnapshot::update(
            dir,
            &Dpapi,
            sid.to_string(),
            groups,
            crate::admin::now_micros(),
        )
        .map_err(|e| os_error(&e, "persist directory groups"))?;
        Ok(())
    }

    /// Clears cached directory group memberships in memory and on disk so
    /// subsequent lookups reflect fresh directory sync state (#67).
    ///
    /// # Errors
    ///
    /// Returns an error if the protected store cannot be cleared.
    pub fn refresh_directory_cache(&self) -> Result<usize> {
        let mut cache = self
            .directory
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let cleared = cache.len();
        if let Some(dir) = self.store_dir.as_deref() {
            DirectorySnapshot::clear(dir).map_err(|e| os_error(&e, "clear directory groups"))?;
        }
        *cache = DirectorySnapshot::default();
        Ok(cleared)
    }
}

impl Default for WindowsIdentity {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads every part of `token`.
fn token_info(token: &Token) -> Result<TokenInfo> {
    let read = |class, what: &str| token.information(class).map_err(|e| os_error(&e, what));
    let user = read(TokenUser, "token user")?;
    let groups = read(TokenGroups, "token groups")?;
    let integrity = read(TokenIntegrityLevel, "token integrity level")?;
    let dword = |class, what: &str| token.dword(class).map_err(|e| os_error(&e, what));
    let session_id = dword(TokenSessionId, "token session")?;
    let elevation_type = dword(TokenElevationType, "token elevation type")?;
    let elevated = dword(TokenElevation, "token elevation")?;
    let logon_id = token
        .information(TokenStatistics)
        .ok()
        .and_then(|raw| nt::token_logon_id(Record::new(&raw.bytes, raw.base)).ok());
    let app_container = token.dword(TokenIsAppContainer).ok().map(|v| v != 0);

    Ok(TokenInfo {
        user_sid: nt::token_user(Record::new(&user.bytes, user.base))?,
        groups: nt::token_groups(Record::new(&groups.bytes, groups.base))?,
        logon_id,
        session_id,
        // A failed protocol query is "unknown", never the console.
        session_kind: nt::session_kind(session_id, ffi::session_protocol(session_id).ok()),
        integrity: nt::token_integrity(Record::new(&integrity.bytes, integrity.base))?,
        elevation: nt::elevation_type(elevation_type)?,
        elevated: elevated != 0,
        app_container,
    })
}

/// `ERROR_NONE_MAPPED`, as `std::io::Error::raw_os_error` reports it.
const ERROR_NONE_MAPPED_CODE: i32 = ERROR_NONE_MAPPED.cast_signed();

fn not_a_local_group(sid: &Sid) -> PlatformError {
    PlatformError::not_found(format!("{sid} is not a local group"))
}

impl IdentityProvider for WindowsIdentity {
    fn token(&self, process: ProcessKey) -> Result<TokenInfo> {
        // The token is read through the handle that `open_key` checked, so
        // it belongs to `process`, not to a later process with its ID.
        let token = open_key(process)?
            .token()
            .map_err(|e| os_error(&e, "open process token"))?;
        token_info(&token)
    }

    fn current(&self) -> Result<TokenInfo> {
        let token = Process::current()
            .token()
            .map_err(|e| os_error(&e, "open own token"))?;
        token_info(&token)
    }

    /// `None` only when no account has the SID. A lookup that fails for
    /// any other reason (an unreachable domain controller, say) is an
    /// error, so a transient failure is never read as "no such account".
    fn account_name(&self, sid: &str) -> Result<Option<AccountName>> {
        let sid = nt::parse_sid(sid)?;
        let found = ffi::lookup_account_sid(&sid.to_bytes())
            .map_err(|e| os_error(&e, &format!("account name of {sid}")))?;
        Ok(found.map(|(domain, name)| AccountName {
            domain: (!domain.is_empty()).then_some(domain),
            name,
        }))
    }

    /// The OS lists a local group's members by its bare name, so the SID
    /// is turned into a name first. Members are only listed if that bare
    /// name, resolved on this computer, is a local group (an alias) with
    /// exactly this SID. So neither an account of another kind, nor a
    /// different local group that shares the name of a domain group
    /// (`DOMAIN\Ops` against a local `Ops`), is ever listed in its place.
    fn local_group_members(&self, group_sid: &str) -> Result<Vec<String>> {
        let sid = nt::parse_sid(group_sid)?;
        let (_, name) = ffi::lookup_account_sid(&sid.to_bytes())
            .map_err(|e| os_error(&e, &format!("account name of {sid}")))?
            .ok_or_else(|| not_a_local_group(&sid))?;
        if !names_requested_group(&sid, &name)? {
            return Err(not_a_local_group(&sid));
        }
        let members = ffi::local_group_members(&name).map_err(|e| match e {
            MembersError::TooMany => PlatformError::new(
                ErrorKind::TooLarge,
                format!("{sid} has more than {} members", ffi::MAX_GROUP_MEMBERS),
            ),
            MembersError::Os(e) => match e.raw_os_error().and_then(|c| u32::try_from(c).ok()) {
                Some(NERR_GROUP_NOT_FOUND | ERROR_NO_SUCH_ALIAS) => not_a_local_group(&sid),
                _ => os_error(&e, "local group members"),
            },
        })?;
        // The enumeration took a name, not the SID: if the group was
        // renamed meanwhile and another took its name, the members read
        // may be the other group's. Check the name again, and fail rather
        // than return members that might not be this group's (#60, the
        // race left open in #322). A rename and a restore both inside the
        // window still pass; only an administrator can rename a local
        // group, and an administrator can change its members directly.
        if !names_requested_group(&sid, &name)? {
            return Err(PlatformError::new(
                ErrorKind::Other,
                format!("{sid} was renamed while its members were read"),
            ));
        }
        members
            .iter()
            .map(|bytes| match Sid::from_bytes(bytes) {
                Ok((member, _)) => Ok(member.to_string()),
                Err(e) => Err(PlatformError::new(
                    ErrorKind::Other,
                    format!("malformed member SID of {sid}: {e}"),
                )),
            })
            .collect()
    }

    fn directory_groups(&self, user_sid: &str) -> Result<Option<DirectoryGroups>> {
        let sid = nt::parse_sid(user_sid)?;
        Ok(self
            .directory
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&sid.to_string(), crate::admin::now_micros()))
    }
}

/// Whether the bare `name`, resolved on this computer, is a local group
/// (an alias) with exactly the SID `sid`. A name that maps to nothing is
/// `false`; any other lookup failure is an error.
fn names_requested_group(sid: &Sid, name: &str) -> Result<bool> {
    match ffi::lookup_account_name(name) {
        Ok((local, kind)) => Ok(nt::is_requested_local_group(sid, &local, kind)),
        Err(e) if e.raw_os_error() == Some(ERROR_NONE_MAPPED_CODE) => Ok(false),
        Err(e) => Err(os_error(&e, name)),
    }
}
