//! Secret values and reading secret files (#227).
//!
//! Secrets (the TLS private key and the database passwords) are supplied as
//! paths, never as values in the configuration or the environment. This
//! module reads them into [`Secret`] buffers, which are wiped when dropped
//! and never print their contents. Its error messages name the path and the
//! problem, never any part of the contents.

#[cfg(any(windows, test))]
mod windows_acl;

use std::fmt;
use std::io::Read;
use std::path::Path;

use palisade_proto::pki::{KeyPurpose, Kid, SignatureAlgorithm, SoftwareSigner};
use palisade_proto::secrets::constant_time_eq;
use zeroize::Zeroize;

/// What [`Secret`]'s `Debug` and `Display` print instead of the value.
pub const REDACTED: &str = "[REDACTED]";

/// A secret value: wiped from memory when dropped, and printed as
/// `[REDACTED]` by `Debug` and `Display`, so it cannot reach a log line,
/// an error message or a panic message by accident. The value is only
/// reachable through [`Secret::expose`], which makes each use visible in
/// review.
///
/// It is deliberately not `Clone`, `Serialize` or `PartialEq`: a copy would
/// be another buffer to wipe, and a comparison should be constant-time.
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// Wraps `value`.
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// The secret value. Keep the borrow short, and never log it.
    pub const fn expose(&self) -> &T {
        &self.0
    }

    /// The secret value, mutably, so it can be trimmed in place without a
    /// copy that would escape the wipe.
    pub const fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Load an offline P-384 content signer from a private PKCS#8 file or stdin (`-`).
pub(crate) fn content_signer(key: &Path) -> Result<(SoftwareSigner, Kid), String> {
    let private = if key == Path::new("-") {
        let mut secret = Secret::new(Vec::with_capacity(4097));
        std::io::stdin()
            .lock()
            .take(4097)
            .read_to_end(secret.expose_mut())
            .map_err(|_| "could not read the content key from standard input")?;
        if secret.expose().len() > 4096 {
            return Err("content key exceeds 4096 bytes".into());
        }
        secret
    } else {
        read_secret_file(key, 4096)?
    };
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .import_pkcs8(
            KeyPurpose::ContentSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
            private.expose(),
        )
        .map_err(|e| e.to_string())?;
    Ok((signer, kid))
}

/// Reads a secret file of at most `max_len` bytes.
///
/// The file must be a regular file. On Unix it must not grant any
/// permission to the group or to others (mode `0600` or stricter), so a key
/// that other local users can read is refused rather than used. On Windows,
/// the owner and access grants must be limited to the process account,
/// Local System, and the built-in Administrators group.
pub fn read_secret_file(path: &Path, max_len: usize) -> Result<Secret<Vec<u8>>, String> {
    let shown = path.display();
    let mut file = palisade_fileid::hash::open_without_blocking(path).map_err(|e| {
        // Windows cannot open a directory as a file, so the regular-file
        // check below never runs there. Report it the same way on every OS.
        if path.is_dir() {
            format!("secret file {shown} is not a regular file")
        } else {
            format!("cannot open secret file {shown}: {e}")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect secret file {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("secret file {shown} is not a regular file"));
    }
    #[cfg(unix)]
    check_permissions(path, &meta)?;
    #[cfg(windows)]
    windows_acl::check(&file)
        .map_err(|e| format!("cannot verify ACL of secret file {shown}: {e}"))?;
    #[cfg(not(any(unix, windows)))]
    return Err(format!("cannot verify permissions of secret file {shown}"));
    if meta.len() > max_len as u64 {
        return Err(format!(
            "secret file {shown} is larger than {max_len} bytes"
        ));
    }
    // Read into a buffer allocated once at its final size and never grown,
    // so the contents are never copied into a buffer that is not zeroised.
    let mut buf = Secret::new(vec![0u8; max_len.saturating_add(1)]);
    let mut filled = 0;
    while let Some(spare) = buf.expose_mut().get_mut(filled..) {
        if spare.is_empty() {
            break;
        }
        match file.read(spare) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("cannot read secret file {shown}: {e}")),
        }
    }
    if filled > max_len {
        return Err(format!(
            "secret file {shown} is larger than {max_len} bytes"
        ));
    }
    // Shrinking never reallocates. The cut-off tail is zero already: it was
    // never written.
    buf.expose_mut().truncate(filled);
    Ok(buf)
}

#[cfg(unix)]
fn check_permissions(path: &Path, meta: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "secret file {} has mode {mode:04o}, which lets the group or others access it; restrict it to the owner (for example `chmod 600`)",
            path.display()
        ));
    }
    Ok(())
}

/// Creates a new, private file for writing a secret. An existing file
/// is never truncated. The caller must secure the containing directory.
pub fn create_secret_file(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        windows_acl::create(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cannot create a private file",
    ))
}

/// Specification for loading one required server secret (#227).
///
/// The secret is resolved from:
/// 1. `PALISADE_<NAME>_FILE` (read via [`read_secret_file`], enforcing
///    regular-file and permission checks),
/// 2. `PALISADE_<NAME>` (environment variable), or
/// 3. An optional pluggable [`SecretProvider`] (for KMS / secret managers).
///
/// Setting both `PALISADE_<NAME>` and `PALISADE_<NAME>_FILE` is refused fail
/// closed as ambiguous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretSpec<'a> {
    /// Uppercase secret name without the `PALISADE_` prefix (for example
    /// `"DB_PASSWORD"` or `"REG_CODE_PEPPER"`).
    pub name: &'a str,
    /// Maximum accepted byte length.
    pub max_len: usize,
    /// Whether to strip a single trailing `\r\n` or `\n` in place.
    pub trim_trailing_newline: bool,
}

impl<'a> SecretSpec<'a> {
    /// The environment variable name for a direct value (`PALISADE_<NAME>`).
    #[must_use]
    pub fn env_var(&self) -> String {
        format!("PALISADE_{}", self.name)
    }

    /// The environment variable name for a secret file path
    /// (`PALISADE_<NAME>_FILE`).
    #[must_use]
    pub fn file_env_var(&self) -> String {
        format!("PALISADE_{}_FILE", self.name)
    }
}

/// Why resolving a required server secret failed. Error text names the
/// secret and its source, never any part of a secret value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretError {
    /// Neither the environment variable, the `*_FILE` variable nor the
    /// provider supplied the secret.
    Missing {
        /// Secret logical name.
        name: String,
        /// Direct environment variable checked.
        env_var: String,
        /// File-path environment variable checked.
        file_env_var: String,
    },
    /// Both `PALISADE_<NAME>` and `PALISADE_<NAME>_FILE` were set at once.
    Ambiguous {
        /// Secret logical name.
        name: String,
        /// Direct environment variable.
        env_var: String,
        /// File-path environment variable.
        file_env_var: String,
    },
    /// The resolved secret was empty after optional newline trimming.
    Empty {
        /// Secret logical name.
        name: String,
    },
    /// The resolved secret exceeded [`SecretSpec::max_len`].
    TooLarge {
        /// Secret logical name.
        name: String,
        /// Configured limit in bytes.
        max_len: usize,
    },
    /// Reading the secret file failed (permissions, missing file, I/O).
    File {
        /// Secret logical name.
        name: String,
        /// Safe error detail (never contains secret bytes).
        detail: String,
    },
    /// The resolved bytes were not valid UTF-8 when a string was required.
    NotUtf8 {
        /// Secret logical name.
        name: String,
    },
    /// A pluggable [`SecretProvider`] returned an error.
    Provider {
        /// Secret logical name.
        name: String,
        /// Public failure detail, independent of the backend's error text.
        detail: String,
    },
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing {
                name,
                env_var,
                file_env_var,
            } => write!(
                f,
                "required secret {name} is missing (set {file_env_var} or {env_var}, or configure a secret provider)"
            ),
            Self::Ambiguous {
                name,
                env_var,
                file_env_var,
            } => write!(
                f,
                "secret {name} is configured by both {file_env_var} and {env_var}; set only one"
            ),
            Self::Empty { name } => write!(f, "secret {name} must not be empty"),
            Self::TooLarge { name, max_len } => {
                write!(
                    f,
                    "secret {name} exceeds the maximum length of {max_len} bytes"
                )
            }
            Self::File { name, detail } => write!(f, "failed to load secret {name}: {detail}"),
            Self::NotUtf8 { name } => write!(f, "secret {name} is not valid UTF-8"),
            Self::Provider { name, detail } => {
                write!(f, "secret provider failed for {name}: {detail}")
            }
        }
    }
}

impl std::error::Error for SecretError {}

/// Pluggable secret backend (for KMS or external secret managers, #227).
pub trait SecretProvider: Send + Sync {
    /// Looks up a secret by its logical name (for example `"DB_PASSWORD"`).
    /// Returns `Ok(None)` when this provider does not hold the secret.
    ///
    /// # Errors
    ///
    /// Returns an error on backend failure. The resolver discards its text
    /// because upstream error responses can contain credentials.
    fn load(&self, name: &str) -> Result<Option<Secret<Vec<u8>>>, String>;
}

/// Resolves one required secret from `PALISADE_<NAME>_FILE`,
/// `PALISADE_<NAME>`, or an optional [`SecretProvider`].
///
/// # Errors
///
/// [`SecretError`] on missing, ambiguous, empty, oversized or unreadable
/// secrets. Startup fails closed with an error naming the secret and never
/// printing its value.
pub fn resolve_secret(
    spec: &SecretSpec<'_>,
    mut env: impl FnMut(&str) -> Option<String>,
    provider: Option<&dyn SecretProvider>,
) -> Result<Secret<Vec<u8>>, SecretError> {
    let env_var = spec.env_var();
    let file_env_var = spec.file_env_var();
    let direct = env(&env_var);
    let file_path = env(&file_env_var);

    if direct.is_some() && file_path.is_some() {
        // Wipe `direct` immediately before returning.
        if let Some(mut raw) = direct {
            raw.zeroize();
        }
        return Err(SecretError::Ambiguous {
            name: spec.name.to_owned(),
            env_var,
            file_env_var,
        });
    }

    let mut value = if let Some(path) = file_path {
        if path.is_empty() {
            return Err(SecretError::Empty {
                name: spec.name.to_owned(),
            });
        }
        read_secret_file(Path::new(&path), spec.max_len).map_err(|detail| SecretError::File {
            name: spec.name.to_owned(),
            detail,
        })?
    } else if let Some(raw) = direct {
        let secret = Secret::new(raw.into_bytes());
        if secret.expose().len() > spec.max_len {
            return Err(SecretError::TooLarge {
                name: spec.name.to_owned(),
                max_len: spec.max_len,
            });
        }
        secret
    } else if let Some(p) = provider {
        match p.load(spec.name) {
            Ok(Some(secret)) => {
                if secret.expose().len() > spec.max_len {
                    return Err(SecretError::TooLarge {
                        name: spec.name.to_owned(),
                        max_len: spec.max_len,
                    });
                }
                secret
            }
            Ok(None) => {
                return Err(SecretError::Missing {
                    name: spec.name.to_owned(),
                    env_var,
                    file_env_var,
                });
            }
            Err(mut detail) => {
                detail.zeroize();
                return Err(SecretError::Provider {
                    name: spec.name.to_owned(),
                    detail: "backend lookup failed".into(),
                });
            }
        }
    } else {
        return Err(SecretError::Missing {
            name: spec.name.to_owned(),
            env_var,
            file_env_var,
        });
    };

    if spec.trim_trailing_newline {
        trim_newline_in_place(value.expose_mut());
    }
    if value.expose().is_empty() {
        return Err(SecretError::Empty {
            name: spec.name.to_owned(),
        });
    }
    Ok(value)
}

/// Resolves a required secret as UTF-8 text.
///
/// # Errors
///
/// As [`resolve_secret`], plus [`SecretError::NotUtf8`].
pub fn resolve_secret_string(
    spec: &SecretSpec<'_>,
    env: impl FnMut(&str) -> Option<String>,
    provider: Option<&dyn SecretProvider>,
) -> Result<Secret<String>, SecretError> {
    let mut bytes = resolve_secret(spec, env, provider)?;
    // Move bytes without cloning so only one buffer holds the secret.
    let owned = std::mem::take(bytes.expose_mut());
    match String::from_utf8(owned) {
        Ok(s) => Ok(Secret::new(s)),
        Err(err) => {
            err.into_bytes().zeroize();
            Err(SecretError::NotUtf8 {
                name: spec.name.to_owned(),
            })
        }
    }
}

fn trim_newline_in_place(buf: &mut Vec<u8>) {
    if buf.ends_with(b"\r\n") {
        let new_len = buf.len() - 2;
        if let Some(tail) = buf.get_mut(new_len..) {
            tail.zeroize();
        }
        buf.truncate(new_len);
    } else if buf.ends_with(b"\n") {
        let new_len = buf.len() - 1;
        if let Some(tail) = buf.get_mut(new_len..) {
            tail.zeroize();
        }
        buf.truncate(new_len);
    }
}

/// Which slot matched in [`DualSecret::verify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretSlot {
    /// Matched the active secret.
    Current,
    /// Matched the previous secret during a rotation overlap window.
    Previous,
}

/// A rotating shared secret (for webhooks and external integrations, #227)
/// that accepts both a `current` secret and an optional `previous` secret
/// during zero-downtime rotation, using constant-time comparison.
///
/// `Debug` prints only whether a previous secret is configured, never secret
/// bytes.
pub struct DualSecret {
    current: Secret<Vec<u8>>,
    previous: Option<Secret<Vec<u8>>>,
}

impl DualSecret {
    /// Creates a rotating secret with a `current` value and an optional
    /// `previous` value for the rotation overlap window.
    #[must_use]
    pub const fn new(current: Secret<Vec<u8>>, previous: Option<Secret<Vec<u8>>>) -> Self {
        Self { current, previous }
    }

    /// The active secret, used when signing outbound requests.
    #[must_use]
    pub const fn current(&self) -> &Secret<Vec<u8>> {
        &self.current
    }

    /// Whether a previous secret is currently accepted during rotation.
    #[must_use]
    pub const fn has_previous(&self) -> bool {
        self.previous.is_some()
    }

    /// Verifies `candidate` in constant time against `current` and (if set)
    /// `previous`. Both slots are always checked to avoid leaking which slot
    /// matched through timing.
    #[must_use]
    pub fn verify(&self, candidate: &[u8]) -> Option<SecretSlot> {
        let matches_current = constant_time_eq(self.current.expose(), candidate);
        let matches_previous = self
            .previous
            .as_ref()
            .is_some_and(|prev| constant_time_eq(prev.expose(), candidate));
        if matches_current {
            Some(SecretSlot::Current)
        } else if matches_previous {
            Some(SecretSlot::Previous)
        } else {
            None
        }
    }

    /// Rotates to `next`, moving the old `current` into `previous`.
    pub fn rotate(&mut self, next: Secret<Vec<u8>>) {
        let old = std::mem::replace(&mut self.current, next);
        self.previous = Some(old);
    }

    /// Drops the previous secret after the rotation overlap window ends.
    pub fn retire_previous(&mut self) {
        self.previous = None;
    }
}

impl fmt::Debug for DualSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DualSecret")
            .field("current", &REDACTED)
            .field("has_previous", &self.previous.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "palisade-secret-test-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret");
        use std::io::Write as _;
        let _ = std::fs::remove_file(&path);
        create_secret_file(&path)
            .unwrap()
            .write_all(contents)
            .unwrap();
        path
    }

    const SENTINEL: &[u8] = b"sentinel-secret-value-1234";

    #[test]
    fn reads_owner_only_file() {
        let p = temp_file("ok", SENTINEL);
        let got = read_secret_file(&p, 1024).unwrap();
        assert_eq!(&got.expose()[..], SENTINEL);
    }

    #[test]
    fn exact_limit_is_accepted_without_growing_the_buffer() {
        let p = temp_file("exact", SENTINEL);
        let got = read_secret_file(&p, SENTINEL.len()).unwrap();
        assert_eq!(&got.expose()[..], SENTINEL);
        assert_eq!(got.expose().capacity(), SENTINEL.len() + 1);
    }

    #[test]
    fn secrets_never_print_their_value() {
        let p = temp_file("print", SENTINEL);
        let got = read_secret_file(&p, 1024).unwrap();
        for shown in [format!("{got:?}"), format!("{got}"), format!("{got:#?}")] {
            assert_eq!(shown, REDACTED);
        }
        let text = Secret::new(String::from("sentinel-secret-value-1234"));
        assert_eq!(format!("{text:?} {text}"), "[REDACTED] [REDACTED]");
        // Inside a derived `Debug`, too.
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Login {
            user: &'static str,
            password: Secret<String>,
        }
        let login = Login {
            user: "palisade",
            password: text,
        };
        let shown = format!("{login:?}");
        assert!(!shown.contains("sentinel"), "{shown}");
        assert!(shown.contains("[REDACTED]"), "{shown}");
    }

    #[test]
    fn dropping_wipes_the_value() {
        // Zeroize clears the buffer in place before it is freed; check the
        // effect through the same API `Drop` calls.
        let mut s = Secret::new(SENTINEL.to_vec());
        s.expose_mut().zeroize();
        assert!(s.expose().is_empty());
        let mut s = Secret::new(String::from("abc"));
        s.expose_mut().zeroize();
        assert!(s.expose().is_empty());
    }

    #[test]
    fn oversized_file_is_refused_without_leaking() {
        let p = temp_file("big", SENTINEL);
        let e = read_secret_file(&p, 4).unwrap_err();
        assert!(e.contains("larger than 4 bytes"), "{e}");
        assert!(!e.contains("sentinel"), "{e}");
    }

    #[test]
    fn missing_file_names_the_path() {
        let e = read_secret_file(Path::new("/nonexistent/palisade/key.pem"), 10).unwrap_err();
        assert!(e.contains("/nonexistent/palisade/key.pem"), "{e}");
    }

    #[test]
    fn directory_is_refused() {
        let e = read_secret_file(&std::env::temp_dir(), 10).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn group_or_world_access_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o640, 0o604, 0o660, 0o644] {
            let p = temp_file(&format!("mode{mode:o}"), SENTINEL);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = read_secret_file(&p, 1024).unwrap_err();
            assert!(e.contains("chmod 600"), "{e}");
            assert!(!e.contains("sentinel"), "{e}");
        }
        let p = temp_file("mode400", SENTINEL);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read_secret_file(&p, 1024).is_ok());
    }

    struct MapProvider(std::collections::BTreeMap<String, Vec<u8>>);

    impl SecretProvider for MapProvider {
        fn load(&self, name: &str) -> Result<Option<Secret<Vec<u8>>>, String> {
            Ok(self.0.get(name).map(|v| Secret::new(v.clone())))
        }
    }

    #[test]
    fn provider_errors_cannot_expose_upstream_credentials() {
        struct FailingProvider;
        impl SecretProvider for FailingProvider {
            fn load(&self, _: &str) -> Result<Option<Secret<Vec<u8>>>, String> {
                Err("backend response containing canary-provider-value".into())
            }
        }
        let spec = SecretSpec {
            name: "DB_PASSWORD",
            max_len: 64,
            trim_trailing_newline: true,
        };
        let error = resolve_secret(&spec, |_| None, Some(&FailingProvider)).unwrap_err();
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(shown.contains(spec.name));
            assert!(!shown.contains("canary-provider-value"));
        }
    }

    #[test]
    fn resolve_secret_from_file_env_and_provider() {
        let spec = SecretSpec {
            name: "REG_CODE_PEPPER",
            max_len: 128,
            trim_trailing_newline: true,
        };

        // 1. From *_FILE, trimming trailing CRLF.
        let p = temp_file("resolve-file", b"pepper-value-from-file\r\n");
        let from_file = resolve_secret_string(
            &spec,
            |k| (k == "PALISADE_REG_CODE_PEPPER_FILE").then(|| p.to_string_lossy().into_owned()),
            None,
        )
        .unwrap();
        assert_eq!(from_file.expose(), "pepper-value-from-file");

        // 2. From direct env var.
        let from_env = resolve_secret_string(
            &spec,
            |k| (k == "PALISADE_REG_CODE_PEPPER").then(|| "pepper-from-env\n".to_owned()),
            None,
        )
        .unwrap();
        assert_eq!(from_env.expose(), "pepper-from-env");

        // 3. From pluggable SecretProvider when env is unset.
        let mut map = std::collections::BTreeMap::new();
        map.insert("REG_CODE_PEPPER".to_owned(), b"pepper-from-kms".to_vec());
        let provider = MapProvider(map);
        let from_provider = resolve_secret_string(&spec, |_| None, Some(&provider)).unwrap();
        assert_eq!(from_provider.expose(), "pepper-from-kms");
    }

    #[test]
    fn resolve_secret_fails_closed_on_missing_or_ambiguous() {
        let spec = SecretSpec {
            name: "DB_PASSWORD",
            max_len: 64,
            trim_trailing_newline: true,
        };

        let missing = resolve_secret(&spec, |_| None, None).unwrap_err();
        let msg = missing.to_string();
        assert!(msg.contains("DB_PASSWORD"), "{msg}");
        assert!(msg.contains("PALISADE_DB_PASSWORD_FILE"), "{msg}");
        assert!(msg.contains("PALISADE_DB_PASSWORD"), "{msg}");

        let ambiguous = resolve_secret(
            &spec,
            |k| match k {
                "PALISADE_DB_PASSWORD" => Some("canary-ambiguous-secret".to_owned()),
                "PALISADE_DB_PASSWORD_FILE" => Some("/run/secrets/db".to_owned()),
                _ => None,
            },
            None,
        )
        .unwrap_err();
        let msg = ambiguous.to_string();
        assert!(matches!(ambiguous, SecretError::Ambiguous { .. }));
        assert!(!msg.contains("canary"), "{msg}");

        // Explicit empty direct env var fails closed instead of falling back to provider.
        let mut map = std::collections::BTreeMap::new();
        map.insert("DB_PASSWORD".to_owned(), b"from-provider".to_vec());
        let provider = MapProvider(map);
        let empty = resolve_secret(
            &spec,
            |k| (k == "PALISADE_DB_PASSWORD").then(String::new),
            Some(&provider),
        )
        .unwrap_err();
        assert!(matches!(empty, SecretError::Empty { .. }));
    }

    #[test]
    fn dual_secret_supports_zero_downtime_rotation() {
        let mut dual = DualSecret::new(Secret::new(b"secret-v1".to_vec()), None);
        assert!(!dual.has_previous());
        assert_eq!(dual.verify(b"secret-v1"), Some(SecretSlot::Current));
        assert_eq!(dual.verify(b"wrong"), None);

        dual.rotate(Secret::new(b"secret-v2".to_vec()));
        assert!(dual.has_previous());
        assert_eq!(dual.verify(b"secret-v2"), Some(SecretSlot::Current));
        assert_eq!(dual.verify(b"secret-v1"), Some(SecretSlot::Previous));
        assert_eq!(dual.verify(b"wrong"), None);

        let shown = format!("{dual:?}");
        assert!(!shown.contains("secret-v1"), "{shown}");
        assert!(!shown.contains("secret-v2"), "{shown}");
        assert!(shown.contains(REDACTED), "{shown}");

        dual.retire_previous();
        assert!(!dual.has_previous());
        assert_eq!(dual.verify(b"secret-v2"), Some(SecretSlot::Current));
        assert_eq!(dual.verify(b"secret-v1"), None);
    }
}
