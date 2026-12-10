//! The lab's server API client (#240): the requests a remote console makes.
//!
//! It runs `curl`, which every supported host has, so xtask needs no HTTP
//! or TLS stack. The bearer token goes to curl in a config read from
//! standard input, never on its command line ([`super::check_argv`]), and
//! TLS is always verified: against the lab's root certificate, or the
//! system's roots for a server with a public certificate.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;

/// The fixed policy the lab publishes (development tenant IDs).
const POLICY_ID: &str = "019a0000-0000-7000-8000-0000000000f1";
const RULE_SET_ID: &str = "019a0000-0000-7000-8000-0000000000f2";
const RULE_ID: &str = "019a0000-0000-7000-8000-0000000000f3";

/// The benign fixture the lab's deny rule names: a text marker, never an
/// executable. Its SHA-256 is what the published rule blocks.
pub const FIXTURE: &[u8] = b"PALISADE-FLEET-LAB-BENIGN-FIXTURE\r\n";

/// A device as `GET /api/v1/devices` lists it, with the fields the lab
/// reads.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Device {
    /// The device ID.
    pub device_id: String,
    /// The group.
    pub group_id: String,
    /// The host name it enrolled with.
    pub hostname: String,
    /// `active`, `quarantined`, `stale` or `revoked`.
    pub status: String,
    /// Revoked.
    pub revoked: bool,
    /// When it enrolled.
    pub enrolled_at: String,
    /// Its latest check-in.
    pub last_seen: Option<String>,
    /// The source address of that check-in.
    #[serde(default)]
    pub last_ip: Option<String>,
    /// The mode it reported.
    pub last_reported_mode: Option<ReportedMode>,
    /// The policy the server wants it to run.
    pub desired_policy_mode: Option<DesiredMode>,
}

/// `last_reported_mode`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ReportedMode {
    /// Too old to trust.
    pub stale: bool,
    /// The base mode.
    pub mode: String,
    /// The running bundle, when the agent reported one.
    #[serde(default)]
    pub class_defaults: Option<ClassDefaults>,
}

/// `last_reported_mode.class_defaults`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClassDefaults {
    /// The running policy revision.
    pub policy_version: u64,
}

/// `desired_policy_mode`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DesiredMode {
    /// The published policy revision.
    pub policy_version: u64,
}

impl Device {
    /// Online: active, not revoked, and its latest check-in carried a mode
    /// report the server does not consider stale (more than a few check-in
    /// intervals old).
    pub fn online(&self) -> bool {
        self.status == "active"
            && !self.revoked
            && self.last_reported_mode.as_ref().is_some_and(|m| !m.stale)
    }

    /// The policy revision the device reports running.
    pub fn running_revision(&self) -> Option<u64> {
        self.last_reported_mode
            .as_ref()
            .and_then(|m| m.class_defaults.as_ref())
            .map(|c| c.policy_version)
    }

    /// The mode it reported.
    pub fn mode(&self) -> Option<&str> {
        self.last_reported_mode.as_ref().map(|m| m.mode.as_str())
    }
}

#[derive(Deserialize)]
struct DeviceList {
    devices: Vec<Device>,
}

#[derive(Deserialize)]
struct CodeList {
    codes: Vec<CodeSummary>,
}

/// One registration code as `GET /api/v1/enrol/codes` lists it (no code).
#[derive(Debug, Clone, Deserialize)]
pub struct CodeSummary {
    /// The code's SHA-256 under the server's pepper.
    pub hash: String,
    /// Usable.
    pub active: bool,
}

/// Where a queued command stands (`GET /api/v1/devices/{id}/commands/{command}`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CommandStatus {
    /// `pending` or `acknowledged`.
    pub state: String,
    /// The agent's handling status once acknowledged: `executed`,
    /// `accepted`, `rejected` or `failed`.
    #[serde(default)]
    pub status: Option<String>,
    /// The server time the acknowledgement arrived.
    #[serde(default)]
    pub acked_at: Option<String>,
}

impl CommandStatus {
    /// The time the device acknowledged running the command, if it did.
    /// A rejected or failed command did not run.
    pub fn executed_at(&self) -> Option<&str> {
        (self.state == "acknowledged"
            && matches!(self.status.as_deref(), Some("executed" | "accepted")))
        .then_some(self.acked_at.as_deref())
        .flatten()
    }
}

/// A server API client.
#[derive(Debug, Clone)]
pub struct Client {
    base: String,
    ca_file: Option<PathBuf>,
    token: String,
}

impl Client {
    /// A client for `base` (`https://host:port`), trusting `ca_file` (or the
    /// system's roots), authenticating with `token`.
    pub fn new(base: &str, ca_file: Option<&Path>, token: String) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            ca_file: ca_file.map(Path::to_path_buf),
            token,
        }
    }

    /// `method path` with an optional JSON body; returns the status and
    /// body.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let args = self.curl_args(method, path, body.is_some());
        super::check_argv(&args, &[&self.token])?;
        let mut child = Command::new("curl")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot run curl: {e}"))?;
        {
            let mut stdin = child.stdin.take().ok_or("no curl stdin")?;
            stdin
                .write_all(curl_config(&self.token, body).as_bytes())
                .map_err(|e| format!("cannot write to curl: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("curl failed: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            return Err(super::redact(
                &format!(
                    "{method} {path}: curl exited {:?}: {}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                &[&self.token],
            ));
        }
        split_status(&stdout).ok_or_else(|| format!("{method} {path}: no HTTP status from curl"))
    }

    fn curl_args(&self, method: &str, path: &str, has_body: bool) -> Vec<String> {
        let mut args = vec![
            // First, or curl reads the operator's `.curlrc`, which could
            // turn off TLS verification for these bearer requests.
            "--disable".to_owned(),
            "--silent".to_owned(),
            "--show-error".to_owned(),
            "--max-time".to_owned(),
            "30".to_owned(),
            "--proto".to_owned(),
            "=https".to_owned(),
            "-X".to_owned(),
            method.to_owned(),
            "--write-out".to_owned(),
            "\n%{http_code}".to_owned(),
            // The header (and body) come from this config on stdin.
            "--config".to_owned(),
            "-".to_owned(),
        ];
        if let Some(ca) = &self.ca_file {
            args.push("--cacert".to_owned());
            args.push(ca.display().to_string());
        }
        if has_body {
            args.push("-H".to_owned());
            args.push("Content-Type: application/json".to_owned());
        }
        args.push(format!("{}{path}", self.base));
        args
    }

    fn expect(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        ok: &[u16],
    ) -> Result<String, String> {
        let (status, text) = self.request(method, path, body)?;
        if ok.contains(&status) {
            Ok(text)
        } else {
            Err(format!(
                "{method} {path}: HTTP {status}: {}",
                super::redact(text.trim(), &[&self.token])
            ))
        }
    }

    /// `GET /api/v1/devices`.
    pub fn devices(&self) -> Result<Vec<Device>, String> {
        let text = self.expect("GET", "/api/v1/devices", None, &[200])?;
        serde_json::from_str::<DeviceList>(&text)
            .map(|l| l.devices)
            .map_err(|e| format!("GET /api/v1/devices: unexpected reply: {e}"))
    }

    /// `POST /api/v1/enrol/codes` for `group`, valid for `max_uses`
    /// enrolments and a day. Returns the code and its hash. The code is a
    /// secret: the caller writes it to a `*_file` and nowhere else.
    pub fn create_code(
        &self,
        group: &str,
        max_uses: u32,
        expires_at: &str,
    ) -> Result<(String, String), String> {
        let body = serde_json::json!({
            "group": group,
            "max_uses": max_uses,
            "expires_at": expires_at,
        })
        .to_string();
        let text = self.expect("POST", "/api/v1/enrol/codes", Some(&body), &[201])?;
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| "unexpected enrolment code reply")?;
        match (v["code"].as_str(), v["hash"].as_str()) {
            (Some(code), Some(hash)) => Ok((code.to_owned(), hash.to_owned())),
            _ => Err("the enrolment code reply has no code".to_owned()),
        }
    }

    /// `GET /api/v1/enrol/codes`.
    pub fn codes(&self) -> Result<Vec<CodeSummary>, String> {
        let text = self.expect("GET", "/api/v1/enrol/codes", None, &[200])?;
        serde_json::from_str::<CodeList>(&text)
            .map(|l| l.codes)
            .map_err(|e| format!("GET /api/v1/enrol/codes: unexpected reply: {e}"))
    }

    /// `DELETE /api/v1/enrol/codes/{hash}`; an unknown code is not an error.
    pub fn revoke_code(&self, hash: &str) -> Result<(), String> {
        self.expect(
            "DELETE",
            &format!("/api/v1/enrol/codes/{hash}"),
            None,
            &[204, 404],
        )
        .map(drop)
    }

    /// `POST /api/v1/devices/{id}/revoke`; an unknown device is not an error.
    pub fn revoke_device(&self, id: &str) -> Result<(), String> {
        self.expect(
            "POST",
            &format!("/api/v1/devices/{id}/revoke"),
            None,
            &[200, 404],
        )
        .map(drop)
    }

    /// `POST /api/v1/devices/{id}/check-in`; returns the queued command's
    /// ID.
    pub fn request_checkin(&self, id: &str) -> Result<String, String> {
        let text = self.expect(
            "POST",
            &format!("/api/v1/devices/{id}/check-in"),
            None,
            &[202],
        )?;
        serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["command_id"].as_str().map(str::to_owned))
            .ok_or_else(|| "the check-in request reply has no command_id".to_owned())
    }

    /// `GET /api/v1/devices/{id}/commands/{command}`.
    pub fn command_status(&self, id: &str, command: &str) -> Result<CommandStatus, String> {
        let path = format!("/api/v1/devices/{id}/commands/{command}");
        let text = self.expect("GET", &path, None, &[200])?;
        serde_json::from_str(&text).map_err(|e| format!("GET {path}: unexpected reply: {e}"))
    }

    /// `POST /api/v1/dev/policy` (a lab development server): publishes the
    /// lab policy at `revision` for the development group. Returns the
    /// published revision, or `None` when the server has no such route (not
    /// a development server).
    pub fn publish_lab_policy(
        &self,
        revision: u64,
        mode: &str,
        deny: bool,
    ) -> Result<Option<u64>, String> {
        let body = lab_policy(revision, mode, deny);
        let (status, text) = self.request("POST", "/api/v1/dev/policy", Some(&body))?;
        match status {
            200 => serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v["policy_version"].as_u64())
                .map(Some)
                .ok_or_else(|| "unexpected policy publication reply".to_owned()),
            404 | 405 => Ok(None),
            other => Err(format!(
                "POST /api/v1/dev/policy: HTTP {other}: {}",
                super::redact(text.trim(), &[&self.token])
            )),
        }
    }
}

/// The curl config with the bearer header and, for a request with one, the
/// body. Values are quoted and escaped for curl's config syntax.
pub fn curl_config(token: &str, body: Option<&str>) -> String {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out = format!("header = \"Authorization: Bearer {}\"\n", quote(token));
    if let Some(body) = body {
        out.push_str(&format!("data-binary = \"{}\"\n", quote(body)));
    }
    out
}

/// Splits curl's output into the HTTP status (the last line, from
/// `--write-out`) and the body.
pub fn split_status(stdout: &str) -> Option<(u16, String)> {
    let (body, status) = stdout.rsplit_once('\n')?;
    Some((status.trim().parse().ok()?, body.to_owned()))
}

/// The lab policy document (JSON) at `revision`: `mode`, and with `deny` a
/// mandatory blocklist rule on the SHA-256 of [`FIXTURE`].
pub fn lab_policy(revision: u64, mode: &str, deny: bool) -> String {
    use sha2::Digest as _;
    let hash: String = sha2::Sha256::digest(FIXTURE)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let rule_sets = if deny {
        serde_json::json!([{
            "id": RULE_SET_ID,
            "name": "Fleet lab blocklist",
            "kind": "blocklist",
            "mandatory": true,
            "rules": [{
                "id": RULE_ID,
                "name": "Block the fleet lab fixture",
                "match": {"criterion": {
                    "field": "hash.sha256", "operator": "equals", "values": [hash]
                }},
                "action": {"type": "deny"}
            }]
        }])
    } else {
        serde_json::json!([])
    };
    let refs: Vec<&str> = if deny { vec![RULE_SET_ID] } else { Vec::new() };
    serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": POLICY_ID,
            "name": "Fleet lab policy",
            "revision": revision.max(1),
            "mode": mode,
            "rule_sets": refs
        },
        "rule_sets": rule_sets
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_is_never_an_argument() {
        let client = Client::new("https://localhost:8443/", None, "pal_dev_secret123".into());
        let args = client.curl_args("GET", "/api/v1/devices", false);
        assert!(super::super::check_argv(&args, &[&client.token]).is_ok());
        assert_eq!(
            args.last().unwrap(),
            "https://localhost:8443/api/v1/devices"
        );
        assert!(args.windows(2).any(|w| w == ["--config", "-"]));
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        // TLS is never switched off, not even by a `.curlrc`: `--disable`
        // must be the very first argument to take effect.
        assert!(!args.iter().any(|a| a == "-k" || a == "--insecure"));
        assert_eq!(args.first().map(String::as_str), Some("--disable"));
        let config = curl_config(&client.token, Some(r#"{"a":"b\c"}"#));
        assert!(config.contains("Authorization: Bearer pal_dev_secret123"));
        assert!(
            config.contains(r#"data-binary = "{\"a\":\"b\\c\"}""#),
            "{config}"
        );
    }

    #[test]
    fn the_status_is_the_last_line() {
        assert_eq!(
            split_status("{\"x\":1}\n201"),
            Some((201, "{\"x\":1}".to_owned()))
        );
        assert_eq!(split_status("\n204"), Some((204, String::new())));
        assert_eq!(split_status("no status"), None);
    }

    #[test]
    fn devices_are_read_from_the_list_reply() {
        let text = r#"{"devices":[{"device_id":"d1","group_id":"g","hostname":"pal-fleet-01",
            "key_protection":"software","status":"active","quarantined":false,
            "duplicate_suspected":false,"revoked":false,"vdi_clone":false,
            "enrolled_at":"2026-12-10T14:18:33.179011Z","last_seen":"2026-12-10T14:18:33.229506Z",
            "cert_expires_at":null,"stale_at":null,"replaced_by":null,"last_ip":"10.0.2.15",
            "last_reported_mode":{"received_at":"x","stale":false,"mode":"enforce","status":"protected_enforce",
              "class_defaults":{"policy_version":7,"bundle_hash":"h","modes":[]}},
            "desired_policy_mode":{"source":"group","policy_version":7,"bundle_hash":"h","base_mode":"enforce","mode_by_type":{}}}]}"#;
        let list: DeviceList = serde_json::from_str(text).unwrap();
        let d = &list.devices[0];
        assert!(d.online());
        assert_eq!(d.running_revision(), Some(7));
        assert_eq!(d.mode(), Some("enforce"));
        assert_eq!(d.last_ip.as_deref(), Some("10.0.2.15"));
        let mut stale = d.clone();
        stale.last_reported_mode.as_mut().unwrap().stale = true;
        assert!(!stale.online());
        let mut revoked = d.clone();
        revoked.revoked = true;
        assert!(!revoked.online());
    }

    #[test]
    fn the_lab_policy_blocks_only_the_benign_fixture() {
        let doc: serde_json::Value = serde_json::from_str(&lab_policy(3, "enforce", true)).unwrap();
        assert_eq!(doc["policy"]["revision"], 3);
        assert_eq!(doc["policy"]["mode"], "enforce");
        let rule = &doc["rule_sets"][0]["rules"][0];
        assert_eq!(rule["action"]["type"], "deny");
        let values = rule["match"]["criterion"]["values"].as_array().unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].as_str().unwrap().len(), 64);
        assert!(!FIXTURE.starts_with(b"MZ"));
        let plain: serde_json::Value =
            serde_json::from_str(&lab_policy(0, "audit", false)).unwrap();
        assert_eq!(plain["policy"]["revision"], 1);
        assert_eq!(plain["rule_sets"], serde_json::json!([]));
    }
}
