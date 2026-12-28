//! Authenticated application triage on the admin HTTPS listener.
use clap::{Args, Subcommand, ValueEnum};
use palisade_proto::events::Uuid7;
use palisade_proto::secrets::token::{MAX_TOKEN_LEN, ParsedToken};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use zeroize::Zeroizing;

#[derive(Debug, Args)]
pub struct Inbox {
    /// HTTPS origin of the admin listener.
    #[arg(long, default_value = "https://localhost:8443", global = true)]
    server: String,
    /// Private file containing the operator's bearer token, or - to read from stdin.
    #[arg(long)]
    token_file: PathBuf,
    /// PEM CA for a private admin listener. Defaults to system trust.
    #[arg(long, global = true)]
    ca: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum Status {
    Open,
    AwaitingPolicy,
    Snoozed,
    Ignored,
    Resolved,
}

#[derive(Debug, Args)]
struct List {
    /// Read the persisted inbox for this group on the production admin listener.
    #[arg(long)]
    group: Option<Uuid7>,
    #[arg(long)]
    status: Option<Status>,
    /// Group rows by application, file, publisher, device or user.
    #[arg(long, value_parser = ["application", "file", "publisher", "device", "user"])]
    view: Option<String>,
    /// Match a field (e.g. --filter signed=true --filter kind=would_block).
    #[arg(long, value_name = "FIELD=VALUE")]
    filter: Vec<String>,
    /// Load filters and grouping from a saved JSON view. Flags override saved fields.
    #[arg(long)]
    view_file: Option<PathBuf>,
    /// Save filters and grouping to a new JSON file. Supply --group separately on each run.
    #[arg(long)]
    save_view: Option<PathBuf>,
}

impl List {
    fn path(&self) -> String {
        self.group.map_or_else(
            || "/api/v1/inbox".into(),
            |g| format!("/api/v1/groups/{g}/inbox"),
        )
    }

    fn parameters(&self) -> Result<BTreeMap<String, String>, String> {
        let mut parameters: BTreeMap<String, String> = match &self.view_file {
            Some(path) => serde_json::from_reader(File::open(path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("invalid saved inbox view: {e}"))?,
            None => BTreeMap::new(),
        };
        for filter in &self.filter {
            let (key, value) = filter.split_once('=').ok_or("use --filter FIELD=VALUE")?;
            parameters.insert(key.into(), value.into());
        }
        if let Some(view) = &self.view {
            parameters.insert("view".into(), view.clone());
        }
        if let Some(status) = self.status {
            parameters.insert(
                "status".into(),
                status
                    .to_possible_value()
                    .ok_or("invalid status")?
                    .get_name()
                    .into(),
            );
        }
        // curl accepts a file reference in place of a parameter name. Only
        // literal field names go on its command line.
        if parameters
            .keys()
            .any(|k| k.is_empty() || !k.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'))
        {
            return Err("invalid inbox filter name".into());
        }
        Ok(parameters)
    }
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Refresh the group's inbox from its current published policy and inventory.
    Refresh {
        /// Production device group UUID.
        #[arg(long)]
        group: Uuid7,
    },
    /// List inbox items, ordered by priority.
    List(List),
    /// Report policy coverage for the configured group or all enrolled groups.
    Coverage {
        /// Request distinct tenant-wide totals. Requires inbox:tenant_read.
        #[arg(long)]
        tenant: bool,
    },
    /// Replay the last 30 days under each group's published policy, by UTC day.
    Trend {
        /// Include all enrolled groups. Requires inbox:tenant_read.
        #[arg(long)]
        tenant: bool,
    },
    /// Show an item's evidence, history and linked reviews.
    Show { id: Uuid7 },
    /// Submit an action for one or more items and print every result.
    Act {
        /// JSON object with items, action and an optional reason.
        #[arg(long)]
        bulk_file: PathBuf,
    },
}

impl Inbox {
    fn request(&self) -> Result<(), String> {
        let base = self.server.trim_end_matches('/');
        let host = base
            .strip_prefix("https://")
            .ok_or("the admin server needs an HTTPS origin")?;
        if host.is_empty()
            || host.contains(['/', '\\', '@', '#', '?'])
            || host.chars().any(char::is_whitespace)
        {
            return Err("invalid admin HTTPS origin".into());
        }
        let token = read_token(&self.token_file, io::stdin().lock())?;
        let token = token.as_str();

        let mut curl = Command::new("curl");
        curl.args([
            "-q",
            "--silent",
            "--show-error",
            "--fail-with-body",
            "--globoff",
            "--proto",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "60",
            "--header",
            "@-",
        ]);
        if let Some(ca) = &self.ca {
            curl.arg("--cacert").arg(ca);
        }
        let mut saved_view = None;
        let path = match &self.action {
            Action::Refresh { group } => {
                curl.args(["--request", "POST"]);
                format!("/api/v1/groups/{group}/inbox/refresh")
            }
            Action::List(list) => {
                let parameters = list.parameters()?;
                curl.arg("--get");
                for (key, value) in &parameters {
                    curl.arg("--data-urlencode").arg(format!("{key}={value}"));
                }
                saved_view = list.save_view.as_ref().map(|path| (path, parameters));
                list.path()
            }
            Action::Trend { tenant: true } => "/api/v1/inbox/tenant-trend".into(),
            Action::Trend { tenant: false } => "/api/v1/inbox/trend".into(),
            Action::Coverage { tenant: true } => "/api/v1/inbox/tenant-coverage".into(),
            Action::Coverage { tenant: false } => "/api/v1/inbox/coverage".into(),
            Action::Show { id } => format!("/api/v1/inbox/{id}"),
            Action::Act { bulk_file } => {
                let body = bulk_file
                    .canonicalize()
                    .map_err(|e| format!("cannot locate the action file: {e}"))?;
                let mut file_arg = std::ffi::OsString::from("@");
                file_arg.push(body);
                curl.args([
                    "--header",
                    "Content-Type: application/json",
                    "--data-binary",
                ])
                .arg(file_arg);
                "/api/v1/inbox/actions".into()
            }
        };
        let mut child = curl
            .arg("--url")
            .arg(format!("{base}{path}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start curl: {e}"))?;
        let sent = child
            .stdin
            .take()
            .ok_or("curl stdin unavailable")
            .and_then(|mut stdin| {
                writeln!(stdin, "Authorization: Bearer {token}")
                    .map_err(|_| "cannot send the authorization header")
            });
        if let Err(error) = sent {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("cannot read the response: {e}"))?;
        if !output.status.success() {
            return Err(format!("request failed ({})", output.status));
        }
        let data: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| "the server returned no JSON response")?;
        let json = data.to_string();
        if json.contains(token) {
            return Err("the response contained a credential".into());
        }
        let valid = match self.action {
            Action::Refresh { .. } => {
                data["coverage"].is_object() && data["opened"].is_u64() && data["resolved"].is_u64()
            }
            Action::List(_) => data["items"].is_array(),
            Action::Trend { .. } => data["days"].is_object(),
            Action::Coverage { .. } => data["apps_detected"].is_u64(),
            Action::Show { .. } => data["item"].is_object(),
            Action::Act { .. } => data["results"].as_array().is_some_and(|rows| {
                !rows.is_empty()
                    && rows.iter().all(|row| {
                        row["status"]
                            .as_u64()
                            .is_some_and(|status| (200..300).contains(&status))
                    })
            }),
        };
        if valid && let Some((path, view)) = saved_view {
            let file =
                File::create_new(path).map_err(|e| format!("cannot create saved view: {e}"))?;
            serde_json::to_writer_pretty(file, &view)
                .map_err(|e| format!("cannot save view: {e}"))?;
        }
        println!("{json}");
        valid
            .then_some(())
            .ok_or_else(|| "inbox request or one of its items failed".into())
    }

    pub fn run(self) -> ExitCode {
        match self.request() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("pal inbox: {e}");
                ExitCode::FAILURE
            }
        }
    }
}

/// Reads and validates an admin bearer token from a private file (enforcing
/// regular-file and owner-only permissions on Unix) or from `stdin` when
/// `path` is `"-"` (#227). Never echoes any part of the token in errors.
fn read_token(path: &Path, stdin: impl io::Read) -> Result<Zeroizing<String>, String> {
    let mut token = Zeroizing::new(String::new());
    if path == Path::new("-") {
        stdin
            .take((MAX_TOKEN_LEN + 3) as u64)
            .read_to_string(&mut token)
            .map_err(|e| format!("cannot read the token from stdin: {e}"))?;
    } else {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(e) => {
                // On Windows, opening a directory fails with ERROR_ACCESS_DENIED
                // rather than returning a handle whose metadata reports !is_file().
                if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
                    return Err("token file is not a regular file".into());
                }
                return Err(format!("cannot read the token file: {e}"));
            }
        };
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot inspect the token file: {e}"))?;
        if !meta.is_file() {
            return Err("token file is not a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "token file {} has mode {mode:04o}, which lets the group or others read it; restrict it to the owner (chmod 600)",
                    path.display()
                ));
            }
        }
        file.take((MAX_TOKEN_LEN + 3) as u64)
            .read_to_string(&mut token)
            .map_err(|e| format!("cannot read the token file: {e}"))?;
    }
    if token.len() > MAX_TOKEN_LEN + 2 {
        return Err("invalid admin token".into());
    }
    while token.ends_with(['\r', '\n']) {
        token.pop();
    }
    ParsedToken::parse(token.as_str()).map_err(|e| e.to_string())?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::secrets::token::GeneratedToken;

    #[test]
    fn list_targets_the_production_group_only_when_selected_explicitly() {
        use clap::Parser as _;

        let group = "01952dec-b174-7000-8000-000000000001";
        let parse = |extra: &[&str]| {
            let mut args = vec!["pal", "inbox", "--token-file", "-", "list"];
            args.extend_from_slice(extra);
            let crate::Command::Inbox(Inbox {
                action: Action::List(list),
                ..
            }) = crate::Cli::try_parse_from(args).unwrap().command
            else {
                panic!("expected inbox list")
            };
            list
        };
        let list = parse(&["--filter", &format!("group={group}")]);
        assert_eq!(list.path(), "/api/v1/inbox");
        assert_eq!(list.parameters().unwrap()["group"], group);
        let list = parse(&["--group", group, "--status", "open"]);
        assert_eq!(list.path(), format!("/api/v1/groups/{group}/inbox"));
        assert_eq!(
            list.parameters().unwrap(),
            BTreeMap::from([("status".into(), "open".into())])
        );
    }

    #[test]
    fn reads_valid_token_from_stdin_and_never_leaks_on_error() {
        let generated = GeneratedToken::generate("prod").unwrap();
        let input = format!("{}\r\n", generated.expose_secret());
        let read = read_token(Path::new("-"), input.as_bytes()).unwrap();
        assert_eq!(read.as_str(), generated.expose_secret());

        let bad_canary = "canary-malformed-token-secret-9999999999";
        let err = read_token(Path::new("-"), bad_canary.as_bytes()).unwrap_err();
        assert!(!err.contains("canary"), "{err}");

        let huge = "a".repeat(MAX_TOKEN_LEN + 32);
        let err = read_token(Path::new("-"), huge.as_bytes()).unwrap_err();
        assert!(!err.contains("aaaa"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_group_or_world_readable_token_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let generated = GeneratedToken::generate("dev").unwrap();
        let dir = std::env::temp_dir().join(format!("pal-inbox-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        std::fs::write(&path, format!("{}\n", generated.expose_secret())).unwrap();

        for mode in [0o644, 0o640, 0o604] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = read_token(&path, io::empty()).unwrap_err();
            assert!(err.contains("chmod 600"), "{err}");
            assert!(!err.contains(generated.expose_secret()), "{err}");
        }

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ok = read_token(&path, io::empty()).unwrap();
        assert_eq!(ok.as_str(), generated.expose_secret());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
