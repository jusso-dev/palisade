//! The OS trust-verification cross-check (#48).
//!
//! [`verify_file`] asks the OS trust-verification API (`WinVerifyTrust`
//! with `WINTRUST_ACTION_GENERIC_VERIFY_V2`) about every embedded signature
//! the OS reads in a file: the primary signature, then each secondary
//! (nested) one, one call per signature with `WSS_VERIFY_SPECIFIC`. Its
//! result goes to [`crate::authenticode::cross_check`], which compares it
//! with this crate's own [`crate::authenticode::SignatureReport`] and never
//! changes it.
//!
//! The calls never show UI (`WTD_UI_NONE`), never check revocation
//! (`WTD_REVOKE_NONE`, plus `WTD_REVOCATION_CHECK_NONE` so not even cached
//! revocation data is consulted) and never fetch anything from the network
//! (`WTD_CACHE_ONLY_URL_RETRIEVAL`), so a cross-check cannot stall on a
//! slow or hostile URL in a certificate. Every verify is followed by a
//! close (`WTD_STATEACTION_CLOSE`), even when it fails, so no OS state is
//! leaked.
//!
//! The OS reads the file through the handle passed in, so the cross-check
//! looks at the same file object the caller hashed and parsed, whatever
//! happens to its path in between. The path is passed too, because the OS
//! uses it to pick the signature format by file extension.

#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;

use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WINTRUST_SIGNATURE_SETTINGS, WSS_GET_SECONDARY_SIG_COUNT, WSS_VERIFY_SPECIFIC,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};

use crate::authenticode::{MAX_OS_SIGNATURES, OsSignatureResult, OsTrustResult};

/// `size_of::<T>()` as the `u32` the OS structures' `cbStruct` fields
/// hold. Every structure here is far smaller than 4 GiB.
fn cb<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

/// One verify-and-close round for signature `index` of the file. Returns
/// the result code and the secondary-signature count the OS reported.
fn verify_index(file: &File, wide_path: &[u16], index: u32) -> (u32, u32) {
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: cb::<WINTRUST_FILE_INFO>(),
        pcwszFilePath: wide_path.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut settings = WINTRUST_SIGNATURE_SETTINGS {
        cbStruct: cb::<WINTRUST_SIGNATURE_SETTINGS>(),
        dwIndex: index,
        dwFlags: WSS_VERIFY_SPECIFIC | WSS_GET_SECONDARY_SIG_COUNT,
        cSecondarySigs: 0,
        dwVerifiedSigIndex: 0,
        pCryptoPolicy: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: cb::<WINTRUST_DATA>(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        pSignatureSettings: &raw mut settings,
        ..WINTRUST_DATA::default()
    };
    data.Anonymous.pFile = &raw mut file_info;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    // SAFETY: `data` is a fully initialised `WINTRUST_DATA` whose
    // `cbStruct` is its own size. Its `pFile` points at `file_info`, whose
    // path is `wide_path` (NUL-terminated, see `verify_file`) and whose
    // handle is `file`'s open handle; its `pSignatureSettings` points at
    // `settings`. Every one of these lives on this stack frame or is
    // borrowed for it, so all outlive both calls. A null window handle
    // with `WTD_UI_NONE` shows no UI. The OS writes only into `data`
    // (`hWVTStateData`) and `settings`.
    let status = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &raw mut action,
            (&raw mut data).cast(),
        )
    };
    let secondary = settings.cSecondarySigs;

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: the same structures as above, still alive, now with
    // `WTD_STATEACTION_CLOSE` and the `hWVTStateData` the verify call
    // stored. A close releases that state and is required after every
    // verify, whatever it returned; its own result carries no information.
    let _ = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &raw mut action,
            (&raw mut data).cast(),
        )
    };
    (status.cast_unsigned(), secondary)
}

/// Identity measured from one opened executable with a valid embedded primary signature.
pub struct SignedImage {
    /// Common name of the verified signer.
    pub publisher: String,
    /// SHA-256 of the complete file.
    pub sha256: [u8; 32],
    /// Verified signer's public key fingerprint for comparison with a trusted image.
    pub signer_spki: String,
}

/// Read from the start of a newly opened image. Bound both allocation and bytes read.
pub fn signed_image(file: &File, require_sha2: bool) -> Option<SignedImage> {
    use crate::authenticode::{AttributeKind, CertSummary, VerifyOptions, verify_pe};
    use std::io::Read;
    const MAX_IMAGE: u64 = 128 << 20;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_IMAGE {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_IMAGE + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_IMAGE {
        return None;
    }
    let report = verify_pe(&bytes, &VerifyOptions::default()).ok()?;
    let signature = report.primary_signature()?;
    if require_sha2 && !(signature.digest_alg?.is_sha2() && signature.signer_digest_alg?.is_sha2())
    {
        return None;
    }
    let der = signature
        .certs_in_blob
        .get(signature.signer.as_ref()?.signer_cert)?;
    let cert = CertSummary::from_der(der).ok()?;
    let mut names = cert.subject.values(AttributeKind::CommonName);
    let name = names.next()?;
    if name.lossy || names.next().is_some() {
        return None;
    }
    let publisher = name.value.clone();
    Some(SignedImage {
        publisher,
        sha256: <sha2::Sha256 as sha2::Digest>::digest(&bytes).into(),
        signer_spki: cert.spki_sha256.clone(),
    })
}

/// Asks the OS about every embedded signature it reads in `file`, whose
/// path is `path`: the primary signature (index 0), then each of the
/// secondary signatures nested in it, up to
/// [`MAX_OS_SIGNATURES`] in total.
///
/// `file` must be open for reading. `path` should be the path it was
/// opened from; the OS uses its extension to pick the signature format.
/// The OS reads through `file`'s handle and may move its file position, so
/// a caller that reads `file` afterwards must seek first.
/// Fails only if `path` contains a NUL character. Every OS result,
/// including "no signature", is a result, not an error.
///
/// The result is a diagnostic: compare it with
/// [`crate::authenticode::cross_check`] and never use it to decide.
pub fn verify_file(file: &File, path: &Path) -> io::Result<OsTrustResult> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a NUL character",
        ));
    }
    wide.push(0);

    let (code, secondary_count) = verify_index(file, &wide, 0);
    let mut result = OsTrustResult {
        signatures: vec![OsSignatureResult { index: 0, code }],
        secondary_count,
        truncated: secondary_count >= MAX_OS_SIGNATURES,
    };
    for index in 1..=secondary_count.min(MAX_OS_SIGNATURES - 1) {
        let (code, _) = verify_index(file, &wide, index);
        result.signatures.push(OsSignatureResult { index, code });
    }
    Ok(result)
}

/// Returns the first catalog listed by the system database for each of its
/// SHA-256 and SHA-1 member hashes of this opened file. A catalog path is
/// only a candidate. Callers must independently verify its contents and
/// match the member digest before reporting a signer.
///
/// # Errors
/// Returns an error if Windows cannot hash the file or read a catalog context.
pub fn catalog_candidates(file: &mut File) -> io::Result<Vec<std::path::PathBuf>> {
    use std::{ffi::OsString, io::Seek as _, os::windows::ffi::OsStringExt as _};
    use windows_sys::Win32::Foundation::{
        ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND, ERROR_SUCCESS, SetLastError,
    };
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
    };
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
    };
    struct Admin(isize);
    impl Drop for Admin {
        fn drop(&mut self) {
            // SAFETY: this is the owned context from a successful acquire.
            unsafe {
                CryptCATAdminReleaseContext(self.0, 0);
            }
        }
    }

    let mut paths = Vec::new();
    for algorithm in [BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM] {
        file.rewind()?;
        let mut raw = 0;
        // SAFETY: the algorithm is a static wide string. Null optional
        // pointers select the system catalog subsystem and its default policy.
        if unsafe {
            CryptCATAdminAcquireContext2(
                &raw mut raw,
                std::ptr::null(),
                algorithm,
                std::ptr::null(),
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let admin = Admin(raw);
        let mut digest = [0_u8; 32];
        let mut length = 32_u32;
        // SAFETY: file and admin remain open; length is the actual capacity
        // of the output buffer. Both selected algorithms fit.
        if unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin.0,
                file.as_raw_handle(),
                &raw mut length,
                digest.as_mut_ptr(),
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if !matches!(length, 20 | 32) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected catalog digest length",
            ));
        }
        // SAFETY: resets only this thread's last error, so a null result
        // with no extended error can be distinguished from a failed lookup.
        unsafe {
            SetLastError(ERROR_SUCCESS);
        }
        // SAFETY: digest holds the returned length; null previous context
        // asks for the first registered catalog, independent of file names.
        let cat = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                admin.0,
                digest.as_ptr(),
                length,
                0,
                std::ptr::null_mut(),
            )
        };
        if cat == 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error().map(i32::cast_unsigned) {
                Some(ERROR_SUCCESS | ERROR_NO_MORE_ITEMS | ERROR_NOT_FOUND | 0x8009_2004) => {
                    continue;
                }
                _ => return Err(error),
            }
        }
        let mut info = CATALOG_INFO {
            cbStruct: cb::<CATALOG_INFO>(),
            ..Default::default()
        };
        // SAFETY: cat is this admin's live context and info is an initialized
        // output structure. Preserve any OS error before releasing cat.
        let result = unsafe { CryptCATCatalogInfoFromContext(cat, &raw mut info, 0) };
        let error = (result == 0).then(io::Error::last_os_error);
        // SAFETY: release exactly the context just returned for this admin.
        unsafe {
            CryptCATAdminReleaseCatalogContext(admin.0, cat, 0);
        }
        if let Some(error) = error {
            return Err(error);
        }
        let end = info
            .wszCatalogFile
            .iter()
            .position(|ch| *ch == 0)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "unterminated catalog path")
            })?;
        let path = std::path::PathBuf::from(OsString::from_wide(
            info.wszCatalogFile.get(..end).unwrap_or_default(),
        ));
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected an absolute system catalog path",
            ));
        }
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticode::{OsVerdict, code};

    /// A directory this test created, removed when dropped, even if the
    /// test panics.
    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_file_without_a_signature() {
        let dir = Scratch(
            std::env::temp_dir().join(format!("palisade-win-trust-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir(&dir.0).unwrap();
        let path = dir.0.join("plain.txt");
        std::fs::write(&path, b"not a signed file").unwrap();
        let file = File::open(&path).unwrap();
        let r = verify_file(&file, &path).unwrap();
        assert_eq!(r.signatures.len(), 1);
        // A text file has no signature format the OS knows.
        assert_ne!(r.signatures[0].verdict(), OsVerdict::Trusted);
        assert_ne!(r.signatures[0].code, code::S_OK);
        assert_eq!(r.secondary_count, 0);
    }

    #[test]
    fn a_path_with_a_nul_is_rejected() {
        let path = std::env::current_exe().unwrap();
        let file = File::open(&path).unwrap();
        let bad = Path::new("a\0b.exe");
        assert_eq!(
            verify_file(&file, bad).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
