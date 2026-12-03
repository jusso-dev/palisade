//! Access policy for Windows secret files. A file owner can replace its DACL,
//! so ownership and grants must both be checked.

use palisade_fileid::fsctx::{AceKind, SecurityDescriptor, Sid, sid::well_known};

fn private_to_server(sd: &SecurityDescriptor, account: &Sid) -> bool {
    let trusted = |sid: &Sid| {
        sid == account || *sid == well_known::LOCAL_SYSTEM || *sid == well_known::ADMINISTRATORS
    };
    sd.owner.as_ref().is_some_and(trusted)
        && sd.dacl.as_ref().is_some_and(|entries| {
            entries.iter().all(|ace| match ace.kind {
                AceKind::Deny => true,
                AceKind::Allow => {
                    // OWNER RIGHTS addresses the already-verified owner.
                    !ace.applies_to_object()
                        || ace
                            .sid
                            .as_ref()
                            .is_some_and(|sid| trusted(sid) || *sid == well_known::OWNER_RIGHTS)
                }
                // Require a simple, auditable DACL. Unknown types can grant access.
                _ => false,
            })
        })
}

#[cfg(windows)]
fn verify(file: &std::fs::File, account: &Sid) -> std::io::Result<()> {
    use palisade_fileid::file_security::read_persistent_descriptor;
    use std::io::{Error, ErrorKind};
    let descriptor = SecurityDescriptor::from_self_relative(&read_persistent_descriptor(file)?)
        .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
    if !private_to_server(&descriptor, account) {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "require an owner and a simple DACL restricted to the server account, SYSTEM and Administrators",
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn check(file: &std::fs::File) -> std::io::Result<()> {
    verify(file, &palisade_fileid::file_security::process_user_sid()?)
}

#[cfg(windows)]
pub(super) fn create(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use palisade_fileid::file_security::{create_file_with_sddl, process_user_sid};
    let account = process_user_sid()?;
    let sddl = format!("O:{account}D:P(A;;FA;;;{account})(A;;FA;;;SY)(A;;FA;;;BA)");
    let file = create_file_with_sddl(path, &sddl)?;
    verify(&file, &account)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_fileid::fsctx::{
        Ace,
        acl::{ace_flags, mask},
    };

    #[test]
    fn only_account_system_and_admins_can_own_or_access_secrets() {
        let account: Sid = "S-1-5-21-1-2-3-1001".parse().unwrap();
        let grants = vec![
            Ace::allow(account, mask::FILE_ALL_ACCESS),
            Ace::allow(well_known::OWNER_RIGHTS, mask::READ_CONTROL),
            Ace::allow(well_known::LOCAL_SYSTEM, mask::FILE_ALL_ACCESS),
            Ace::allow(well_known::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
        ];
        for owner in [
            account,
            well_known::LOCAL_SYSTEM,
            well_known::ADMINISTRATORS,
        ] {
            let sd = SecurityDescriptor::new(Some(owner), Some(grants.clone()));
            assert!(private_to_server(&sd, &account));
        }
        let other: Sid = "S-1-5-21-1-2-3-1002".parse().unwrap();
        for owner in [None, Some(other), Some(well_known::USERS)] {
            assert!(!private_to_server(
                &SecurityDescriptor::new(owner, Some(grants.clone())),
                &account
            ));
        }
        let restricted =
            |dacl| private_to_server(&SecurityDescriptor::new(Some(account), dacl), &account);
        assert!(!restricted(None)); // NULL and absent DACLs both grant everyone access.
        for sid in [
            well_known::EVERYONE,
            well_known::AUTHENTICATED_USERS,
            well_known::USERS,
            other,
        ] {
            for rights in [1, mask::FILE_WRITE_DATA, mask::WRITE_DAC, mask::WRITE_OWNER] {
                let ace = Ace::allow(sid, rights).with_flags(ace_flags::INHERITED);
                assert!(!restricted(Some(vec![ace])));
            }
        }
        let mut unknown = Ace::allow(account, 1);
        unknown.kind = AceKind::Unknown(42);
        assert!(!restricted(Some(vec![unknown])));
        assert!(restricted(Some(vec![Ace::deny(
            well_known::EVERYONE,
            mask::FILE_WRITE_DATA
        )])));
    }

    #[cfg(windows)]
    #[test]
    fn reader_rejects_a_real_broad_acl() {
        use palisade_fileid::file_security::{create_file_with_sddl, process_user_sid};
        use std::io::Write as _;
        let path = std::env::temp_dir().join(format!("palisade-acl-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let sid = process_user_sid().unwrap();
        let sddl = format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FR;;;WD)");
        let mut file = create_file_with_sddl(&path, &sddl).unwrap();
        file.write_all(b"acl-canary").unwrap();
        drop(file);
        let error = crate::secret::read_secret_file(&path, 1024).unwrap_err();
        std::fs::remove_file(path).unwrap();
        assert!(error.contains("DACL"), "{error}");
        assert!(!error.contains("acl-canary"));
    }
}
