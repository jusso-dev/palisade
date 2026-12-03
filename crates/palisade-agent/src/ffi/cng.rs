//! Windows TPM 2.0 CNG Key Storage Provider (`MS_PLATFORM_CRYPTO_PROVIDER`)
//! wrappers for non-exportable ECDSA P-384 device keys (#223).
//!
//! Private keys are persisted in the machine TPM KSP with export policy set to
//! zero (explicitly omitting `NCRYPT_ALLOW_EXPORT_FLAG`), so the private key
//! never leaves hardware. All `unsafe` calls are isolated here with RAII
//! handle guards (`ADR 0011`).

#![allow(unsafe_code)]

use std::io;
use std::ptr;

use sha2::{Digest as _, Sha384};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P384_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER,
    NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_MACHINE_KEY_FLAG,
    NCRYPT_OVERWRITE_KEY_FLAG, NCRYPT_PROV_HANDLE, NCryptCreatePersistedKey, NCryptDeleteKey,
    NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty, NCryptSignHash,
};

/// Expected `BCRYPT_ECCKEY_BLOB::dwMagic` for an ECDSA P-384 public key (`"ECS3"`).
const BCRYPT_ECDSA_PUBLIC_P384_MAGIC: u32 = 0x3353_4345;
/// Coordinate byte length of NIST P-384.
const P384_COORD_LEN: usize = 48;
/// Fixed DER `SubjectPublicKeyInfo` prefix for an uncompressed NIST P-384 EC public key.
/// `SEQUENCE { SEQUENCE { id-ecPublicKey, secp384r1 }, BIT STRING (0 unused, 0x04 || x || y) }`
const P384_SPKI_PREFIX: [u8; 24] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04,
];

struct ProvHandle(NCRYPT_PROV_HANDLE);

impl Drop for ProvHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` was obtained from `NCryptOpenStorageProvider` and
            // is freed exactly once when this guard drops.
            unsafe {
                let _ = NCryptFreeObject(self.0 as NCRYPT_HANDLE);
            }
        }
    }
}

struct KeyHandle(NCRYPT_KEY_HANDLE);

impl Drop for KeyHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` was obtained from `NCryptCreatePersistedKey` or
            // `NCryptOpenKey` and is freed exactly once unless consumed by
            // `NCryptDeleteKey`.
            unsafe {
                let _ = NCryptFreeObject(self.0 as NCRYPT_HANDLE);
            }
        }
    }
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn ncrypt_err(op: &str, status: i32) -> io::Error {
    io::Error::other(format!("{op} failed with SECURITY_STATUS 0x{status:08x}"))
}

fn open_tpm_provider() -> io::Result<ProvHandle> {
    let mut handle: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: `MS_PLATFORM_CRYPTO_PROVIDER` is a static NUL-terminated UTF-16
    // string provided by `windows-sys`, and `handle` is a valid out-pointer.
    let status = unsafe { NCryptOpenStorageProvider(&mut handle, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if status != 0 {
        return Err(ncrypt_err("NCryptOpenStorageProvider", status));
    }
    Ok(ProvHandle(handle))
}

fn export_p384_spki(key: &KeyHandle) -> io::Result<Vec<u8>> {
    let mut len: u32 = 0;
    // SAFETY: `key.0` is a live CNG key handle, `BCRYPT_ECCPUBLIC_BLOB` is a
    // static NUL-terminated UTF-16 string, and passing null output queries size.
    let status = unsafe {
        NCryptExportKey(
            key.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            ptr::null_mut(),
            0,
            &mut len,
            0,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptExportKey(size)", status));
    }
    let expected = 8 + 2 * P384_COORD_LEN;
    if usize::try_from(len).ok() != Some(expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected BCRYPT_ECCPUBLIC_BLOB size {len}"),
        ));
    }
    let mut blob = vec![0u8; expected];
    let mut written: u32 = 0;
    // SAFETY: `blob` has length `expected == len` and is exclusively owned here.
    let status = unsafe {
        NCryptExportKey(
            key.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            blob.as_mut_ptr(),
            len,
            &mut written,
            0,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptExportKey(data)", status));
    }
    if usize::try_from(written).ok() != Some(expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated BCRYPT_ECCPUBLIC_BLOB",
        ));
    }
    let header: [u8; 8] = blob
        .get(..8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short BCRYPT_ECCPUBLIC_BLOB"))?;
    let coords = blob
        .get(8..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short BCRYPT_ECCPUBLIC_BLOB"))?;
    let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let cb_key = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if magic != BCRYPT_ECDSA_PUBLIC_P384_MAGIC
        || usize::try_from(cb_key).ok() != Some(P384_COORD_LEN)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "exported CNG public key is not ECDSA P-384",
        ));
    }
    let mut spki = Vec::with_capacity(P384_SPKI_PREFIX.len() + 2 * P384_COORD_LEN);
    spki.extend_from_slice(&P384_SPKI_PREFIX);
    spki.extend_from_slice(coords);
    Ok(spki)
}

/// Creates a persisted, non-exportable ECDSA P-384 key in the Windows TPM 2.0
/// Platform Crypto Provider and returns its DER `SubjectPublicKeyInfo`.
pub(crate) fn create_p384_key(key_name: &str) -> io::Result<Vec<u8>> {
    let prov = open_tpm_provider()?;
    let name = wide_nul(key_name);
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: `prov.0` is a live storage provider handle, `BCRYPT_ECDSA_P384_ALGORITHM`
    // is a static UTF-16 string, and `name` is NUL-terminated UTF-16.
    let status = unsafe {
        NCryptCreatePersistedKey(
            prov.0,
            &mut raw_key,
            BCRYPT_ECDSA_P384_ALGORITHM,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG | NCRYPT_OVERWRITE_KEY_FLAG,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptCreatePersistedKey", status));
    }
    let key = KeyHandle(raw_key);

    // Explicitly lock export policy to 0 (non-exportable, no NCRYPT_ALLOW_EXPORT_FLAG).
    let export_policy: [u8; 4] = 0u32.to_le_bytes();
    // SAFETY: `key.0` is live, `NCRYPT_EXPORT_POLICY_PROPERTY` is static UTF-16,
    // and `export_policy` is a valid 4-byte DWORD buffer.
    let status = unsafe {
        NCryptSetProperty(
            key.0 as NCRYPT_HANDLE,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            export_policy.as_ptr(),
            4,
            0,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptSetProperty(ExportPolicy)", status));
    }

    // SAFETY: `key.0` is a valid unfinalized persisted key handle.
    let status = unsafe { NCryptFinalizeKey(key.0, 0) };
    if status != 0 {
        return Err(ncrypt_err("NCryptFinalizeKey", status));
    }
    export_p384_spki(&key)
}

/// Opens an existing persisted TPM 2.0 ECDSA P-384 key and returns its DER
/// `SubjectPublicKeyInfo`.
pub(crate) fn open_p384_key_spki(key_name: &str) -> io::Result<Vec<u8>> {
    let prov = open_tpm_provider()?;
    let name = wide_nul(key_name);
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: `prov.0` is a live storage provider handle and `name` is NUL-terminated UTF-16.
    let status = unsafe {
        NCryptOpenKey(
            prov.0,
            &mut raw_key,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptOpenKey", status));
    }
    let key = KeyHandle(raw_key);
    export_p384_spki(&key)
}

/// Signs `message` (hashed with SHA-384) using the persisted TPM 2.0 ECDSA
/// P-384 key `key_name`, returning the raw 96-byte `r || s` signature.
pub(crate) fn sign_p384_sha384_fixed(key_name: &str, message: &[u8]) -> io::Result<Vec<u8>> {
    let prov = open_tpm_provider()?;
    let name = wide_nul(key_name);
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: `prov.0` is a live storage provider handle and `name` is NUL-terminated UTF-16.
    let status = unsafe {
        NCryptOpenKey(
            prov.0,
            &mut raw_key,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptOpenKey", status));
    }
    let key = KeyHandle(raw_key);
    let digest = Sha384::digest(message);
    let mut sig_len: u32 = 0;
    // SAFETY: `key.0` is live, `digest` is 48 bytes, and null output queries required size.
    let status = unsafe {
        NCryptSignHash(
            key.0,
            ptr::null(),
            digest.as_ptr(),
            u32::try_from(digest.len()).unwrap_or(48),
            ptr::null_mut(),
            0,
            &mut sig_len,
            0,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptSignHash(size)", status));
    }
    let sig_len_usize = usize::try_from(sig_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid signature size"))?;
    if sig_len_usize != 2 * P384_COORD_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected P-384 signature length {sig_len_usize}"),
        ));
    }
    let mut sig = vec![0u8; sig_len_usize];
    let mut written: u32 = 0;
    // SAFETY: `sig` has length `sig_len`, exclusively owned by this call.
    let status = unsafe {
        NCryptSignHash(
            key.0,
            ptr::null(),
            digest.as_ptr(),
            u32::try_from(digest.len()).unwrap_or(48),
            sig.as_mut_ptr(),
            sig_len,
            &mut written,
            0,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptSignHash(sign)", status));
    }
    if usize::try_from(written).ok() != Some(2 * P384_COORD_LEN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated P-384 signature",
        ));
    }
    Ok(sig)
}

/// Deletes a persisted TPM 2.0 key (for example during renewal cleanup).
#[allow(dead_code)]
pub(crate) fn delete_key(key_name: &str) -> io::Result<()> {
    let prov = open_tpm_provider()?;
    let name = wide_nul(key_name);
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: `prov.0` is live and `name` is NUL-terminated UTF-16.
    let status = unsafe {
        NCryptOpenKey(
            prov.0,
            &mut raw_key,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        )
    };
    if status != 0 {
        return Err(ncrypt_err("NCryptOpenKey(delete)", status));
    }
    // SAFETY: `NCryptDeleteKey` frees `raw_key` on success; on failure we free it via `KeyHandle`.
    let status = unsafe { NCryptDeleteKey(raw_key, 0) };
    if status != 0 {
        let _guard = KeyHandle(raw_key);
        return Err(ncrypt_err("NCryptDeleteKey", status));
    }
    Ok(())
}
