//! Authenticated rule recommendation management on the admin HTTPS listener (#74, #75).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use clap::{Args, Subcommand, ValueEnum};
use palisade_proto::events::Uuid7;
use palisade_proto::secrets::token::{MAX_TOKEN_LEN, ParsedToken};
use zeroize::Zeroizing;

/// Run, list, inspect, accept, and dismiss policy rule recommendations.
#[derive(Debug, Args)]
pub struct Recommend {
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
enum PreferenceArg {
    Strongest,
    UpdateTolerant,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum StatusArg {
    Proposed,
    Held,
    Approved,
    Rejected,
    Dismissed,
    Applied,
    Reverted,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum RiskArg {
    Clean,
    Warn,
    Hold,
    Block,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum DismissScopeArg {
    Recommendation,
    Cluster,
    Files,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Target computer group UUID (uses its saved recommendation profile when present).
    #[arg(long)]
    group: Option<Uuid7>,
    /// Override trust preference (`strongest` or `update_tolerant`).
    #[arg(long)]
    preference: Option<PreferenceArg>,
    /// Override minimum executions before recommending.
    #[arg(long)]
    min_executions: Option<usize>,
    /// Override minimum distinct devices before recommending.
    #[arg(long)]
    min_devices: Option<usize>,
    /// Override minimum distinct calendar days observed.
    #[arg(long)]
    min_days_observed: Option<i64>,
    /// Override rolling analysis window in days.
    #[arg(long)]
    analysis_period_days: Option<i64>,
}

#[derive(Debug, Args)]
struct ListArgs {
    /// Filter by review status.
    #[arg(long)]
    status: Option<StatusArg>,
    /// Filter by destination computer group UUID.
    #[arg(long)]
    group: Option<Uuid7>,
    /// Filter by trust identity type (e.g. `hash`, `publisher_product_version`, `publisher_in_path`).
    #[arg(long)]
    trust_type: Option<String>,
    /// Filter by guardrail severity or risk band.
    #[arg(long)]
    risk: Option<RiskArg>,
    /// Filter by application UUID or cluster key (`app:<id>` / `file:<sha256>`).
    #[arg(long)]
    application: Option<String>,
    /// Filter by catalogue category (e.g. `enterprise_software`, `remote_access`).
    #[arg(long)]
    category: Option<String>,
}

impl ListArgs {
    fn parameters(&self) -> Result<BTreeMap<String, String>, String> {
        let mut params = BTreeMap::new();
        if let Some(status) = self.status {
            params.insert(
                "status".into(),
                status
                    .to_possible_value()
                    .ok_or("invalid status")?
                    .get_name()
                    .into(),
            );
        }
        if let Some(group) = self.group {
            params.insert("group".into(), group.to_string());
        }
        if let Some(trust_type) = &self.trust_type {
            if trust_type.is_empty()
                || !trust_type
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b',')
            {
                return Err("invalid --trust-type value".into());
            }
            params.insert("trust_type".into(), trust_type.clone());
        }
        if let Some(risk) = self.risk {
            params.insert(
                "risk".into(),
                risk.to_possible_value()
                    .ok_or("invalid risk")?
                    .get_name()
                    .into(),
            );
        }
        if let Some(app) = &self.application {
            if app.is_empty() || app.chars().any(char::is_whitespace) {
                return Err("invalid --application value".into());
            }
            params.insert("application".into(), app.clone());
        }
        if let Some(cat) = &self.category {
            if cat.is_empty()
                || !cat
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b',')
            {
                return Err("invalid --category value".into());
            }
            params.insert("category".into(), cat.clone());
        }
        Ok(params)
    }
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Run the recommendation engine and store new or updated review items.
    Run(RunArgs),
    /// List stored recommendation review items with optional filters.
    List(ListArgs),
    /// Show one recommendation item and its audit history.
    Show {
        /// Recommendation item UUID.
        id: Uuid7,
    },
    /// Accept (approve) a recommendation item, with optional metadata edits.
    Accept {
        /// Recommendation item UUID.
        id: Uuid7,
        /// Optional audit note.
        #[arg(long)]
        reason: Option<String>,
        /// Optional replacement name for the recommended rules.
        #[arg(long)]
        rule_name: Option<String>,
        /// Optional review-by date (`YYYY-MM-DD`).
        #[arg(long)]
        review_by: Option<String>,
    },
    /// Dismiss a recommendation so it stays hidden on future runs.
    Dismiss {
        /// Recommendation item UUID.
        id: Uuid7,
        /// Required reason recorded in the audit log.
        #[arg(long)]
        reason: String,
        /// How far the dismissal reaches (`recommendation`, `cluster`, or `files`).
        #[arg(long, default_value = "recommendation")]
        scope: DismissScopeArg,
    },
}

struct RequestSpec {
    suffix: String,
    body: Option<serde_json::Value>,
    params: BTreeMap<String, String>,
}

impl Recommend {
    fn build_request_spec(&self) -> Result<RequestSpec, String> {
        match &self.action {
            Action::Run(args) => {
                let mut body = serde_json::Map::new();
                if let Some(group) = args.group {
                    body.insert(
                        "target_group".into(),
                        serde_json::Value::String(group.to_string()),
                    );
                }
                if let Some(pref) = args.preference {
                    let name = pref
                        .to_possible_value()
                        .ok_or("invalid preference")?
                        .get_name()
                        .to_owned();
                    body.insert("preference".into(), serde_json::Value::String(name));
                }
                if let Some(v) = args.min_executions {
                    body.insert("min_executions".into(), serde_json::Value::from(v));
                }
                if let Some(v) = args.min_devices {
                    body.insert("min_devices".into(), serde_json::Value::from(v));
                }
                if let Some(v) = args.min_days_observed {
                    body.insert("min_days_observed".into(), serde_json::Value::from(v));
                }
                if let Some(v) = args.analysis_period_days {
                    body.insert("analysis_period_days".into(), serde_json::Value::from(v));
                }
                Ok(RequestSpec {
                    suffix: "/run".into(),
                    body: Some(serde_json::Value::Object(body)),
                    params: BTreeMap::new(),
                })
            }
            Action::List(args) => Ok(RequestSpec {
                suffix: String::new(),
                body: None,
                params: args.parameters()?,
            }),
            Action::Show { id } => Ok(RequestSpec {
                suffix: format!("/{id}"),
                body: None,
                params: BTreeMap::new(),
            }),
            Action::Accept {
                id,
                reason,
                rule_name,
                review_by,
            } => {
                let mut body = serde_json::Map::new();
                body.insert("action".into(), serde_json::Value::String("accept".into()));
                if let Some(r) = reason {
                    body.insert("reason".into(), serde_json::Value::String(r.clone()));
                }
                if let Some(n) = rule_name {
                    body.insert("rule_name".into(), serde_json::Value::String(n.clone()));
                }
                if let Some(d) = review_by {
                    body.insert("review_by".into(), serde_json::Value::String(d.clone()));
                }
                Ok(RequestSpec {
                    suffix: format!("/{id}/act"),
                    body: Some(serde_json::Value::Object(body)),
                    params: BTreeMap::new(),
                })
            }
            Action::Dismiss { id, reason, scope } => {
                let scope_name = scope
                    .to_possible_value()
                    .ok_or("invalid dismiss scope")?
                    .get_name()
                    .to_owned();
                let mut body = serde_json::Map::new();
                body.insert("action".into(), serde_json::Value::String("dismiss".into()));
                body.insert("reason".into(), serde_json::Value::String(reason.clone()));
                body.insert(
                    "dismiss_scope".into(),
                    serde_json::Value::String(scope_name),
                );
                Ok(RequestSpec {
                    suffix: format!("/{id}/act"),
                    body: Some(serde_json::Value::Object(body)),
                    params: BTreeMap::new(),
                })
            }
        }
    }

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

        let RequestSpec {
            suffix,
            body,
            params,
        } = self.build_request_spec()?;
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
        if !params.is_empty() {
            curl.arg("--get");
            for (key, value) in &params {
                curl.arg("--data-urlencode").arg(format!("{key}={value}"));
            }
        }
        if let Some(payload) = &body {
            curl.args([
                "--request",
                "POST",
                "--header",
                "Content-Type: application/json",
                "--data-raw",
            ])
            .arg(payload.to_string());
        }
        let mut child = curl
            .arg("--url")
            .arg(format!("{base}/api/v1/recommendations{suffix}"))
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
            Action::Run(_) => data["run_id"].is_string(),
            Action::List(_) => data["items"].is_array(),
            Action::Show { .. } => data["item"].is_object(),
            Action::Accept { .. } | Action::Dismiss { .. } => data["item"].is_object(),
        };
        println!("{json}");
        valid
            .then_some(())
            .ok_or_else(|| "recommendation request returned an unexpected response".into())
    }

    pub fn run(self) -> ExitCode {
        match self.request() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct Wrapper {
        #[command(flatten)]
        rec: Recommend,
    }

    #[test]
    fn parses_all_recommend_subcommands_and_builds_specs() {
        let id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
        let run = Wrapper::try_parse_from([
            "pal",
            "--token-file",
            "/tmp/tok",
            "run",
            "--group",
            id,
            "--preference",
            "update_tolerant",
            "--min-executions",
            "5",
        ])
        .unwrap()
        .rec;
        let spec = run.build_request_spec().unwrap();
        assert_eq!(spec.suffix, "/run");
        assert!(spec.params.is_empty());
        let body = spec.body.unwrap();
        assert_eq!(body["target_group"], id);
        assert_eq!(body["preference"], "update_tolerant");
        assert_eq!(body["min_executions"], 5);

        let list = Wrapper::try_parse_from([
            "pal",
            "--token-file",
            "/tmp/tok",
            "list",
            "--status",
            "proposed",
            "--trust-type",
            "publisher_product_version",
            "--risk",
            "clean",
            "--category",
            "enterprise_software",
        ])
        .unwrap()
        .rec;
        let spec = list.build_request_spec().unwrap();
        assert_eq!(spec.suffix, "");
        assert!(spec.body.is_none());
        assert_eq!(spec.params["status"], "proposed");
        assert_eq!(spec.params["trust_type"], "publisher_product_version");
        assert_eq!(spec.params["risk"], "clean");
        assert_eq!(spec.params["category"], "enterprise_software");

        let show = Wrapper::try_parse_from(["pal", "--token-file", "/tmp/tok", "show", id])
            .unwrap()
            .rec;
        let spec = show.build_request_spec().unwrap();
        assert_eq!(spec.suffix, format!("/{id}"));

        let accept = Wrapper::try_parse_from([
            "pal",
            "--token-file",
            "/tmp/tok",
            "accept",
            id,
            "--rule-name",
            "Allow Acme",
            "--review-by",
            "2027-06-01",
        ])
        .unwrap()
        .rec;
        let spec = accept.build_request_spec().unwrap();
        assert_eq!(spec.suffix, format!("/{id}/act"));
        let body = spec.body.unwrap();
        assert_eq!(body["action"], "accept");
        assert_eq!(body["rule_name"], "Allow Acme");
        assert_eq!(body["review_by"], "2027-06-01");

        let dismiss = Wrapper::try_parse_from([
            "pal",
            "--token-file",
            "/tmp/tok",
            "dismiss",
            id,
            "--reason",
            "unused tool",
            "--scope",
            "cluster",
        ])
        .unwrap()
        .rec;
        let spec = dismiss.build_request_spec().unwrap();
        assert_eq!(spec.suffix, format!("/{id}/act"));
        let body = spec.body.unwrap();
        assert_eq!(body["action"], "dismiss");
        assert_eq!(body["reason"], "unused tool");
        assert_eq!(body["dismiss_scope"], "cluster");
    }
}
