//! Authenticated application triage on the admin HTTPS listener.
use clap::{Args, Subcommand, ValueEnum};
use palisade_proto::events::Uuid7;
use palisade_proto::secrets::token::{MAX_TOKEN_LEN, ParsedToken};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use zeroize::Zeroizing;

#[derive(Debug, Args)]
pub struct Inbox {
    /// HTTPS origin of the admin listener.
    #[arg(long, default_value = "https://localhost:8443", global = true)]
    server: String,
    /// Private file containing the operator's bearer token.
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

#[derive(Debug, Subcommand)]
enum Action {
    /// List inbox items, ordered by priority.
    List {
        #[arg(long)]
        status: Option<Status>,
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
        let mut token = Zeroizing::new(String::new());
        File::open(&self.token_file)
            .and_then(|file| {
                file.take((MAX_TOKEN_LEN + 3) as u64)
                    .read_to_string(&mut token)
            })
            .map_err(|e| format!("cannot read the token file: {e}"))?;
        if token.len() > MAX_TOKEN_LEN + 2 {
            return Err("invalid admin token file".into());
        }
        let token = token.trim_end_matches(['\r', '\n']);
        ParsedToken::parse(token).map_err(|e| e.to_string())?;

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
        let suffix = match &self.action {
            Action::List {
                status: Some(status),
            } => format!(
                "?status={}",
                status
                    .to_possible_value()
                    .ok_or("invalid inbox status")?
                    .get_name()
            ),
            Action::List { status: None } => String::new(),
            Action::Show { id } => format!("/{id}"),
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
                "/actions".into()
            }
        };
        let mut child = curl
            .arg("--url")
            .arg(format!("{base}/api/v1/inbox{suffix}"))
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
            Action::List { .. } => data["items"].is_array(),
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
