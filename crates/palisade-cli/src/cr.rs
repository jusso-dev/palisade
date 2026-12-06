//! Offline Challenge/Response helpdesk CLI utilities (#121):
//!
//! - `pal cr respond`: compute an 8-digit response code (`NNNN-NNNN`) for an
//!   endpoint's offline challenge code using the tenant C/R master key read
//!   from `--key-file` or stdin (never as a raw CLI flag).
//! - `pal cr verify`: verify a candidate 8-digit response code against the
//!   endpoint's derived key and allowed grant policy.

#![forbid(unsafe_code)]

use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Subcommand, ValueEnum};
use palisade_proto::approvals::{
    AllowedGrantPolicy, ChallengeAction, ChallengeCode, ChildrenPolicy, EndpointShortId,
    GrantPeriod, GrantSpec, ResponseCode, TenantCrKey,
};
use palisade_proto::pki::daily_code::UtcDay;
use palisade_proto::pki::{Clock as _, SystemClock};
use serde_json::json;
use zeroize::Zeroizing;

/// Maximum bytes read from `--key-file` or stdin.
const MAX_KEY_INPUT_BYTES: u64 = 1024;

/// Subcommands under `pal cr`.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Compute an 8-digit offline Challenge/Response answer for a helpdesk caller.
    Respond {
        /// Target endpoint identifier (used to derive K_cr_ep via HKDF-SHA256).
        #[arg(long)]
        endpoint: String,
        /// 8-digit challenge code shown on the endpoint (e.g. `1234-5678`).
        #[arg(long)]
        challenge: String,
        /// Action to grant (`run` or `elevate`).
        #[arg(long, value_enum, default_value_t = CrActionArg::Run)]
        action: CrActionArg,
        /// Child-process inheritance policy (`none` or `inherit`).
        #[arg(long, value_enum, default_value_t = CrChildrenArg::None)]
        children: CrChildrenArg,
        /// Grant validity period (`once`, `session`, `hours`, or `until`).
        #[arg(long, value_enum, default_value_t = CrPeriodArg::Once)]
        period: CrPeriodArg,
        /// Duration in hours when `--period hours` is selected (1..=720).
        #[arg(long)]
        hours: Option<u16>,
        /// Calendar expiry date `YYYY-MM-DD` (UTC) when `--period until` is selected.
        #[arg(long)]
        until: Option<String>,
        /// Path to a private file containing the 64-hex-character tenant C/R key (defaults to stdin).
        #[arg(long, value_name = "PATH")]
        key_file: Option<PathBuf>,
        /// Print structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify a candidate 8-digit Challenge/Response answer against the endpoint key.
    Verify {
        /// Target endpoint identifier.
        #[arg(long)]
        endpoint: String,
        /// 8-digit challenge code (`NNNN-NNNN`).
        #[arg(long)]
        challenge: String,
        /// 8-digit candidate response code (`NNNN-NNNN`).
        #[arg(long)]
        response: String,
        /// Path to a private file containing the 64-hex-character tenant C/R key (defaults to stdin).
        #[arg(long, value_name = "PATH")]
        key_file: Option<PathBuf>,
        /// Maximum grant horizon in days checked against the allowed grant set.
        #[arg(long, default_value_t = 14)]
        max_days: u16,
        /// Override UTC date (`YYYY-MM-DD`) used when expanding `until` offsets.
        #[arg(long)]
        today: Option<String>,
        /// Print structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CrActionArg {
    /// Run normally without elevation.
    Run,
    /// Run elevated via the elevation broker.
    Elevate,
}

impl From<CrActionArg> for ChallengeAction {
    fn from(v: CrActionArg) -> Self {
        match v {
            CrActionArg::Run => Self::Run,
            CrActionArg::Elevate => Self::Elevate,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CrChildrenArg {
    /// Target process only.
    None,
    /// Inherit to child processes (blocklists still apply).
    Inherit,
}

impl From<CrChildrenArg> for ChildrenPolicy {
    fn from(v: CrChildrenArg) -> Self {
        match v {
            CrChildrenArg::None => Self::None,
            CrChildrenArg::Inherit => Self::Inherit,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CrPeriodArg {
    /// Single launch.
    Once,
    /// Current logon session.
    Session,
    /// Bounded hour duration (`--hours`).
    Hours,
    /// Calendar date expiry (`--until YYYY-MM-DD`).
    Until,
}

pub(crate) fn run(command: Command) -> ExitCode {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    match execute(command, &mut stdin, &mut stdout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("pal cr: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn execute<R: io::Read, W: io::Write>(
    command: Command,
    stdin: &mut R,
    stdout: &mut W,
) -> Result<(), String> {
    match command {
        Command::Respond {
            endpoint,
            challenge,
            action,
            children,
            period,
            hours,
            until,
            key_file,
            json: as_json,
        } => {
            let tenant_key = read_tenant_key(key_file.as_deref(), stdin)?;
            let ep_key = tenant_key
                .derive_endpoint_key(&endpoint)
                .map_err(|e| e.to_string())?;
            let chal = ChallengeCode::parse(&challenge).map_err(|e| e.to_string())?;
            let grant_period = build_period(period, hours, until.as_deref())?;
            let grant = GrantSpec {
                period: grant_period,
                action: action.into(),
                children: children.into(),
            };
            let resp = ep_key.compute_response(chal, &grant);
            let short_id = EndpointShortId::derive(&endpoint);
            if as_json {
                let doc = json!({
                    "endpoint": endpoint,
                    "endpoint_short_id": short_id.as_str(),
                    "challenge": chal.formatted(),
                    "response": resp.formatted(),
                    "grant": grant,
                });
                writeln!(stdout, "{doc}").map_err(|e| format!("write failed: {e}"))
            } else {
                writeln!(
                    stdout,
                    "Endpoint:  {} ({})\nChallenge: {}\nResponse:  {}\nGrant:     {}",
                    endpoint,
                    short_id,
                    chal.formatted(),
                    resp.formatted(),
                    grant.canonical_encoding()
                )
                .map_err(|e| format!("write failed: {e}"))
            }
        }
        Command::Verify {
            endpoint,
            challenge,
            response,
            key_file,
            max_days,
            today,
            json: as_json,
        } => {
            let tenant_key = read_tenant_key(key_file.as_deref(), stdin)?;
            let ep_key = tenant_key
                .derive_endpoint_key(&endpoint)
                .map_err(|e| e.to_string())?;
            let chal = ChallengeCode::parse(&challenge).map_err(|e| e.to_string())?;
            let cand = ResponseCode::parse(&response).map_err(|e| e.to_string())?;
            let day = match today.as_deref() {
                Some(raw) => parse_utc_day(raw)?,
                None => UtcDay::from_timestamp(SystemClock.now()),
            };
            let policy = AllowedGrantPolicy {
                max_grant_days: max_days,
                ..AllowedGrantPolicy::default()
            };
            match ep_key.verify_response(chal, cand, &policy, day) {
                Ok(grant) => {
                    if as_json {
                        let doc = json!({
                            "valid": true,
                            "endpoint": endpoint,
                            "challenge": chal.formatted(),
                            "grant": grant,
                        });
                        writeln!(stdout, "{doc}").map_err(|e| format!("write failed: {e}"))
                    } else {
                        writeln!(stdout, "VALID: {}", grant.canonical_encoding())
                            .map_err(|e| format!("write failed: {e}"))
                    }
                }
                Err(e) => {
                    if as_json {
                        let doc = json!({
                            "valid": false,
                            "endpoint": endpoint,
                            "challenge": chal.formatted(),
                            "error": e.to_string(),
                        });
                        let _ = writeln!(stdout, "{doc}");
                    }
                    Err(format!("response verification failed: {e}"))
                }
            }
        }
    }
}

fn build_period(
    period: CrPeriodArg,
    hours: Option<u16>,
    until: Option<&str>,
) -> Result<GrantPeriod, String> {
    match period {
        CrPeriodArg::Once => Ok(GrantPeriod::Once),
        CrPeriodArg::Session => Ok(GrantPeriod::Session),
        CrPeriodArg::Hours => {
            let h = hours.ok_or_else(|| "--hours is required when --period hours".to_owned())?;
            if h == 0 || h > 720 {
                return Err("--hours must be between 1 and 720".to_owned());
            }
            Ok(GrantPeriod::Hours(h))
        }
        CrPeriodArg::Until => {
            let raw = until
                .ok_or_else(|| "--until YYYY-MM-DD is required when --period until".to_owned())?;
            let day = parse_utc_day(raw)?;
            Ok(GrantPeriod::Until {
                year: day.year(),
                month: day.month(),
                day: day.day(),
            })
        }
    }
}

fn parse_utc_day(raw: &str) -> Result<UtcDay, String> {
    UtcDay::parse_iso(raw.trim()).map_err(|e| format!("invalid date '{raw}': {e}"))
}

fn read_tenant_key<R: io::Read>(
    key_file: Option<&Path>,
    stdin: &mut R,
) -> Result<TenantCrKey, String> {
    let raw = match key_file {
        Some(path) => {
            let mut file = std::fs::File::open(path)
                .map_err(|e| format!("cannot open key file {}: {e}", path.display()))?;
            let mut buf = Zeroizing::new(String::new());
            file.by_ref()
                .take(MAX_KEY_INPUT_BYTES + 1)
                .read_to_string(&mut buf)
                .map_err(|e| format!("cannot read key file {}: {e}", path.display()))?;
            buf
        }
        None => {
            let mut buf = Zeroizing::new(String::new());
            stdin
                .by_ref()
                .take(MAX_KEY_INPUT_BYTES + 1)
                .read_to_string(&mut buf)
                .map_err(|e| format!("cannot read key from stdin: {e}"))?;
            buf
        }
    };
    let hex = raw.trim();
    if hex.len() != 64 {
        return Err(
            "tenant C/R key must be exactly 64 hexadecimal characters (32 bytes)".to_owned(),
        );
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| "tenant C/R key contains non-UTF-8 bytes".to_owned())?;
        bytes[i] = u8::from_str_radix(s, 16)
            .map_err(|_| "tenant C/R key contains non-hexadecimal characters".to_owned())?;
    }
    Ok(TenantCrKey::from_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn respond_and_verify_round_trip() {
        let mut out = Vec::new();
        execute(
            Command::Respond {
                endpoint: "ep-field-01".to_owned(),
                challenge: "1234-5678".to_owned(),
                action: CrActionArg::Run,
                children: CrChildrenArg::None,
                period: CrPeriodArg::Hours,
                hours: Some(4),
                until: None,
                key_file: None,
                json: true,
            },
            &mut SAMPLE_KEY_HEX.as_bytes(),
            &mut out,
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let response = parsed["response"].as_str().unwrap().to_owned();
        assert_eq!(parsed["challenge"], "1234-5678");

        let mut verify_out = Vec::new();
        execute(
            Command::Verify {
                endpoint: "ep-field-01".to_owned(),
                challenge: "1234-5678".to_owned(),
                response: response.clone(),
                key_file: None,
                max_days: 14,
                today: Some("2026-12-06".to_owned()),
                json: true,
            },
            &mut SAMPLE_KEY_HEX.as_bytes(),
            &mut verify_out,
        )
        .unwrap();
        let verdict: serde_json::Value = serde_json::from_slice(&verify_out).unwrap();
        assert_eq!(verdict["valid"], true);

        // Wrong endpoint must fail verification.
        let mut bad_out = Vec::new();
        let err = execute(
            Command::Verify {
                endpoint: "ep-other-02".to_owned(),
                challenge: "1234-5678".to_owned(),
                response,
                key_file: None,
                max_days: 14,
                today: Some("2026-12-06".to_owned()),
                json: false,
            },
            &mut SAMPLE_KEY_HEX.as_bytes(),
            &mut bad_out,
        )
        .unwrap_err();
        assert!(err.contains("verification failed"));
    }

    #[test]
    fn rejects_short_key() {
        let mut out = Vec::new();
        let err = execute(
            Command::Respond {
                endpoint: "ep-1".to_owned(),
                challenge: "1234-5678".to_owned(),
                action: CrActionArg::Run,
                children: CrChildrenArg::None,
                period: CrPeriodArg::Once,
                hours: None,
                until: None,
                key_file: None,
                json: false,
            },
            &mut b"deadbeef".as_slice(),
            &mut out,
        )
        .unwrap_err();
        assert!(err.contains("64 hexadecimal"));
    }
}
