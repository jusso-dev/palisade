//! Connection profiles (`config.toml`) and the opt-in file credential store.
//!
//! The config file holds named profiles: server, tenant, auth method,
//! default output and CA certificate. It never holds a secret. A token is
//! stored only when `pal login --insecure-file-store` asks for it, in a
//! separate `credentials.toml` that only its owner may read.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::Failure;
use super::render::OutputFormat;

/// The profile used when none is selected.
pub const DEFAULT_PROFILE: &str = "default";

/// The largest config or credential file `pal` reads (1 MiB).
const MAX_FILE: u64 = 1 << 20;

/// How a profile authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMethod {
    /// A personal access or service token (`pal login --token-stdin`).
    Token,
}

/// One named connection profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<OutputFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
}

/// The whole config file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The profile used when neither `--profile` nor `PAL_PROFILE` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    #[serde(default)]
    profiles: BTreeMap<String, StoredCredential>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredCredential {
    token: String,
}

impl Drop for StoredCredential {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

/// The config file path: `PAL_CONFIG`, else `%APPDATA%\Palisade\config.toml`
/// on Windows, else `$XDG_CONFIG_HOME/palisade/config.toml`, else
/// `~/.config/palisade/config.toml`.
pub fn config_path() -> Result<PathBuf, Failure> {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    if let Some(path) = var("PAL_CONFIG") {
        return Ok(PathBuf::from(path));
    }
    let dir = if cfg!(windows) {
        var("APPDATA").map(|d| PathBuf::from(d).join("Palisade"))
    } else {
        var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| var("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|d| d.join("palisade"))
    };
    dir.map(|d| d.join("config.toml"))
        .ok_or_else(|| Failure::generic("cannot find the config directory; set PAL_CONFIG"))
}

fn credentials_path(config: &Path) -> PathBuf {
    config.with_file_name("credentials.toml")
}

/// Profile names are short and printable, so they are safe in TOML keys,
/// messages and file names.
pub fn check_profile_name(name: &str) -> Result<(), Failure> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Failure::usage(format!(
            "invalid profile name `{}`: use 1-64 letters, digits, `-`, `_` or `.`",
            crate::output::escape(name)
        )));
    }
    Ok(())
}

fn read_limited(path: &Path) -> Result<Option<String>, Failure> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Failure::generic(format!(
                "cannot read {}: {e}",
                path.display()
            )));
        }
    };
    let mut text = String::new();
    file.take(MAX_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| Failure::generic(format!("cannot read {}: {e}", path.display())))?;
    if text.len() as u64 > MAX_FILE {
        return Err(Failure::generic(format!("{} is too large", path.display())));
    }
    Ok(Some(text))
}

impl Config {
    /// Loads the config file; a missing file is an empty config.
    pub fn load(path: &Path) -> Result<Self, Failure> {
        match read_limited(path)? {
            None => Ok(Self::default()),
            // The full error quotes the line, which may hold a pasted token.
            Some(text) => toml::from_str(&text).map_err(|e| {
                let line = e.span().map_or(1, |s| {
                    text.get(..s.start)
                        .map_or(0, |before| before.matches('\n').count())
                        + 1
                });
                Failure::usage(format!(
                    "invalid config file {}, line {line}: {}",
                    path.display(),
                    e.message().lines().next().unwrap_or("not valid TOML")
                ))
            }),
        }
    }

    /// Writes the config file, creating its directory.
    pub fn save(&self, path: &Path) -> Result<(), Failure> {
        let text = toml::to_string_pretty(self)
            .map_err(|e| Failure::generic(format!("cannot encode the config: {e}")))?;
        write_atomic(path, text.as_bytes(), false)
    }

    /// The selected profile name: `--profile`/`PAL_PROFILE`, else
    /// `current_profile`, else `default`.
    pub fn selected(&self, requested: Option<&str>) -> String {
        requested
            .map(str::to_owned)
            .or_else(|| self.current_profile.clone())
            .unwrap_or_else(|| DEFAULT_PROFILE.to_owned())
    }
}

/// Writes `bytes` to `path` through a unique temporary file in the same
/// directory. With `private`, the file is created readable by its owner only
/// (`0600` on Unix, owner-only protected DACL on Windows).
fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<(), Failure> {
    let fail =
        |e: std::io::Error| Failure::generic(format!("cannot write {}: {e}", path.display()));
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let suffix = super::client::random_hex(8)?;
    let tmp = path.with_extension(format!("tmp.{suffix}"));
    let open_tmp = || -> std::io::Result<File> {
        #[cfg(windows)]
        if private {
            use palisade_fileid::file_security::{create_file_with_sddl, process_user_sid};
            let sid = process_user_sid()?;
            let sddl = format!("O:{sid}D:P(A;;FA;;;{sid})");
            return create_file_with_sddl(&tmp, &sddl);
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        #[cfg(not(any(unix, windows)))]
        let _ = private;
        options.open(&tmp)
    };
    let result = open_tmp()
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(fail)
}

fn load_credentials(config: &Path) -> Result<Credentials, Failure> {
    let path = credentials_path(config);
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Credentials::default()),
        Err(e) => {
            return Err(Failure::generic(format!(
                "cannot read {}: {e}",
                path.display()
            )));
        }
    };
    // Inspect metadata on the open file descriptor to avoid a path-based
    // metadata->open TOCTOU / symlink race.
    let meta = file
        .metadata()
        .map_err(|e| Failure::generic(format!("cannot inspect {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(Failure::auth(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(Failure::auth(format!(
                "{} has mode {mode:04o}, which lets the group or others read it; restrict it to the owner (chmod 600)",
                path.display()
            )));
        }
    }
    let mut text = Zeroizing::new(String::new());
    file.take(MAX_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| Failure::generic(format!("cannot read {}: {e}", path.display())))?;
    if text.len() as u64 > MAX_FILE {
        return Err(Failure::generic(format!("{} is too large", path.display())));
    }
    toml::from_str(&text)
        .map_err(|_| Failure::auth(format!("invalid credential file {}", path.display())))
}

/// The token stored for `profile`, if any.
pub fn stored_token(config: &Path, profile: &str) -> Result<Option<Zeroizing<String>>, Failure> {
    Ok(load_credentials(config)?
        .profiles
        .get(profile)
        .map(|c| Zeroizing::new(c.token.clone())))
}

/// Stores (or with `None`, removes) the token for `profile`. Returns
/// whether anything changed.
pub fn store_token(config: &Path, profile: &str, token: Option<&str>) -> Result<bool, Failure> {
    let mut creds = load_credentials(config)?;
    let changed = match token {
        Some(t) => {
            creds.profiles.insert(
                profile.to_owned(),
                StoredCredential {
                    token: t.to_owned(),
                },
            );
            true
        }
        None => creds.profiles.remove(profile).is_some(),
    };
    if changed {
        let text = Zeroizing::new(
            toml::to_string(&creds)
                .map_err(|e| Failure::generic(format!("cannot encode credentials: {e}")))?,
        );
        write_atomic(&credentials_path(config), text.as_bytes(), true)?;
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pal-config-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join("config.toml")
    }

    #[test]
    fn profiles_round_trip_without_secrets() {
        let path = temp("roundtrip");
        let mut config = Config::default();
        config.profiles.insert(
            "prod".into(),
            Profile {
                server: Some("https://palisade.example".into()),
                tenant: Some("acme".into()),
                auth: Some(AuthMethod::Token),
                output: Some(OutputFormat::Json),
                ca_cert: None,
            },
        );
        config.current_profile = Some("prod".into());
        config.save(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("[profiles.prod]") && text.contains("output = \"json\""),
            "{text}"
        );
        assert_eq!(Config::load(&path).unwrap(), config);
        assert_eq!(config.selected(None), "prod");
        assert_eq!(config.selected(Some("dev")), "dev");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn unknown_keys_and_secrets_in_the_config_are_rejected() {
        let path = temp("unknown");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "[profiles.x]\ntoken = \"pal_dev_x\"\n").unwrap();
        let err = Config::load(&path).unwrap_err();
        assert_eq!(err.code, crate::exit::USAGE);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn credentials_are_private_and_removable() {
        let path = temp("creds");
        assert!(store_token(&path, "dev", Some("secret-value")).unwrap());
        assert_eq!(
            stored_token(&path, "dev")
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("secret-value")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let cred = credentials_path(&path);
            assert_eq!(
                fs::metadata(&cred).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&cred, fs::Permissions::from_mode(0o644)).unwrap();
            let err = stored_token(&path, "dev").unwrap_err();
            assert!(err.message.contains("chmod 600") && !err.message.contains("secret-value"));
            fs::set_permissions(&cred, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(store_token(&path, "dev", None).unwrap());
        assert!(stored_token(&path, "dev").unwrap().is_none());
        assert!(!store_token(&path, "dev", None).unwrap());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn profile_names_are_restricted() {
        for ok in ["default", "prod-1", "a.b_c"] {
            check_profile_name(ok).unwrap();
        }
        for bad in ["", "a b", "x]\ny", &"a".repeat(65)] {
            assert!(check_profile_name(bad).is_err(), "{bad:?}");
        }
    }
}
