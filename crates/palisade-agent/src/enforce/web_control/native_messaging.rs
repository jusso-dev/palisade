//! The native messaging contract between the Palisade browser extension
//! and the agent (#184).
//!
//! # Framing
//!
//! Browsers talk to a native messaging host over its standard input and
//! output. Each message is a 32-bit length in native byte order (little
//! endian on every platform Palisade supports) followed by that many bytes
//! of UTF-8 JSON. Messages from the extension are at most
//! [`MAX_FROM_EXTENSION`] bytes and messages to it at most
//! [`MAX_TO_EXTENSION`] bytes (the browsers' own limit for host replies).
//! [`read_frame`] refuses anything larger before allocating it.
//!
//! # Messages
//!
//! Every message is a JSON object with a `type` field. Unknown fields and
//! types are refused, so neither side guesses at a newer peer.
//!
//! | Direction | `type` | Purpose |
//! |---|---|---|
//! | ext → agent | `hello` | Protocol version, extension ID and version, browser family. |
//! | agent → ext | `welcome` | Accepts the hello; carries the session ID and heartbeat interval. |
//! | agent → ext | `rules` | The compiled rules for the extension's `declarativeNetRequest` (or Gecko equivalent), with a revision. |
//! | ext → agent | `decide` | Asks the agent to decide a URL the extension's rules do not cover. |
//! | agent → ext | `decision` | The agent's answer, and the block page to show if denied. |
//! | ext → agent | `report` | A decision the extension enforced on its own. |
//! | ext → agent | `request` | The user asked for access from the block page. |
//! | agent → ext | `request_ack` | The request was recorded (`web.request.created`). |
//! | ext → agent | `heartbeat` | Liveness, with the rules revision in force. |
//! | agent → ext | `error` | A refused message, with a code. |
//!
//! # Host manifest
//!
//! The agent writes the host manifest into its own protected program data
//! folder, which standard users cannot write, and points each browser's
//! native messaging registration at it. [`HostManifest::render`] gives the
//! exact bytes, and [`HostManifest::verify`] checks that the file on disk
//! still matches them, so a changed host path or origin list is detected
//! and rewritten. The host executable is code-signed like every other
//! Palisade binary, and the browser launches it only for the extension IDs
//! the manifest allows.

use std::io::{self, Read, Write};

use palisade_policy::web_control::browser::BrowserFamily;
use serde::{Deserialize, Serialize};

/// The protocol version this agent speaks.
pub const PROTOCOL_VERSION: u32 = 1;
/// The native messaging host name.
pub const HOST_NAME: &str = "org.palisade.agent";
/// The largest message accepted from the extension.
pub const MAX_FROM_EXTENSION: u32 = 1 << 20;
/// The largest message sent to the extension.
pub const MAX_TO_EXTENSION: u32 = 1 << 20;

/// Why a frame could not be read or written.
#[derive(Debug)]
pub enum FrameError {
    /// The stream failed.
    Io(io::Error),
    /// The stream ended cleanly before a frame started.
    Closed,
    /// The length is over the limit.
    TooLarge(u32),
    /// The payload is not a valid message.
    Json(serde_json::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "native messaging I/O: {e}"),
            Self::Closed => f.write_str("native messaging stream closed"),
            Self::TooLarge(n) => write!(f, "native messaging frame of {n} bytes is over the limit"),
            Self::Json(e) => write!(f, "native messaging message: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Reads one framed message.
///
/// # Errors
///
/// [`FrameError`] on I/O failure, a closed stream, an oversized frame or
/// a malformed message.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<FromExtension, FrameError> {
    let mut len = [0u8; 4];
    match reader.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(FrameError::Io(e)),
    }
    let len = u32::from_le_bytes(len);
    if len > MAX_FROM_EXTENSION {
        return Err(FrameError::TooLarge(len));
    }
    let mut payload = vec![0u8; usize::try_from(len).unwrap_or(0)];
    reader.read_exact(&mut payload).map_err(FrameError::Io)?;
    serde_json::from_slice(&payload).map_err(FrameError::Json)
}

/// Writes one framed message.
///
/// # Errors
///
/// [`FrameError`] on I/O failure, or if the message is over the limit.
pub fn write_frame<W: Write>(writer: &mut W, message: &ToExtension) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(message).map_err(FrameError::Json)?;
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge(u32::MAX))?;
    if len > MAX_TO_EXTENSION {
        return Err(FrameError::TooLarge(len));
    }
    writer
        .write_all(&len.to_le_bytes())
        .map_err(FrameError::Io)?;
    writer.write_all(&payload).map_err(FrameError::Io)?;
    writer.flush().map_err(FrameError::Io)
}

/// Whether a load was the top-level page or a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Frame {
    /// The top-level page.
    TopLevel,
    /// An embedded frame.
    Subframe,
}

/// What the extension did, or the agent decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Allowed.
    Allowed,
    /// Denied, with the block page.
    Denied,
    /// Redirected.
    Redirected,
    /// Would have been denied; audit mode allowed it.
    Audited,
}

/// A message from the extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FromExtension {
    /// The first message.
    Hello {
        /// The protocol version the extension speaks.
        protocol: u32,
        /// Its extension ID.
        extension_id: String,
        /// Its version.
        extension_version: String,
        /// The browser family.
        family: BrowserFamily,
        /// The browser's version.
        browser_version: String,
    },
    /// Asks for a decision.
    Decide {
        /// Correlates the answer.
        id: u64,
        /// The address.
        url: String,
        /// Top level or frame.
        frame: Frame,
        /// The browser tab, for the block page.
        tab: Option<i64>,
    },
    /// A decision the extension enforced from its rules.
    Report {
        /// The address.
        url: String,
        /// What happened.
        outcome: Outcome,
        /// The rule ID.
        rule: Option<String>,
        /// Top level or frame.
        frame: Frame,
    },
    /// The user asked for access.
    Request {
        /// Correlates the acknowledgement.
        id: u64,
        /// The blocked address.
        url: String,
        /// The rule that blocked it.
        rule: Option<String>,
        /// The user's reason, at most 1000 characters.
        justification: String,
    },
    /// Liveness.
    Heartbeat {
        /// The rules revision in force.
        rules_revision: u64,
    },
}

/// One compiled rule for the extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionRule {
    /// The rule ID.
    pub id: String,
    /// `allow`, `deny` or `redirect`.
    pub action: String,
    /// `domain`, `url_prefix` or `url_regex`. Address, block, category and
    /// tag rules are decided by the agent through `decide`.
    pub match_kind: String,
    /// The value.
    pub value: String,
    /// Include subdomains.
    pub include_subdomains: bool,
    /// Apply to frames.
    pub apply_to_subframes: bool,
    /// The redirect.
    pub redirect_url: Option<String>,
    /// Higher first.
    pub priority: i32,
}

/// A message to the extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToExtension {
    /// The hello was accepted.
    Welcome {
        /// The protocol version the agent chose.
        protocol: u32,
        /// The session ID.
        session: String,
        /// Seconds between heartbeats.
        heartbeat_secs: u32,
    },
    /// The rules to install.
    Rules {
        /// Increases with each change.
        revision: u64,
        /// `audit` or `enforce`.
        mode: String,
        /// `allow` or `deny`.
        default: String,
        /// The rules the extension can match itself.
        rules: Vec<ExtensionRule>,
        /// The host-only rules (category, tag, address) are delegated:
        /// the extension must ask with `decide` for hosts it cannot match.
        delegate_unmatched: bool,
    },
    /// The answer to `decide`.
    Decision {
        /// The `decide` ID.
        id: u64,
        /// What to do.
        outcome: Outcome,
        /// The deciding rule.
        rule: Option<String>,
        /// The redirect target.
        redirect_url: Option<String>,
        /// The block page HTML, for a denial.
        block_page: Option<String>,
    },
    /// The request was recorded.
    RequestAck {
        /// The `request` ID.
        id: u64,
        /// The request's ID on the server.
        request_id: String,
    },
    /// A refused message.
    Error {
        /// A stable code.
        code: ErrorCode,
        /// A description.
        message: String,
    },
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The protocol version is not supported.
    UnsupportedProtocol,
    /// The extension ID is not the managed Palisade extension.
    UnknownExtension,
    /// A message came before `hello`.
    NotHandshaken,
    /// The message is malformed.
    BadMessage,
}

/// What the agent does with a `hello`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelloOutcome {
    /// Accepted: send the welcome and the rules.
    Accept(ToExtension),
    /// Refused: send the error and close.
    Refuse(ToExtension),
}

/// Checks a `hello` against the allowed Palisade extension IDs.
#[must_use]
pub fn check_hello(
    message: &FromExtension,
    allowed_ids: &[String],
    session: &str,
    heartbeat_secs: u32,
) -> HelloOutcome {
    let refuse = |code, message: &str| {
        HelloOutcome::Refuse(ToExtension::Error {
            code,
            message: message.to_owned(),
        })
    };
    let FromExtension::Hello {
        protocol,
        extension_id,
        ..
    } = message
    else {
        return refuse(
            ErrorCode::NotHandshaken,
            "the first message must be `hello`",
        );
    };
    if *protocol != PROTOCOL_VERSION {
        return refuse(
            ErrorCode::UnsupportedProtocol,
            "unsupported protocol version",
        );
    }
    if !allowed_ids.iter().any(|id| id == extension_id) {
        return refuse(
            ErrorCode::UnknownExtension,
            "not the managed Palisade extension",
        );
    }
    HelloOutcome::Accept(ToExtension::Welcome {
        protocol: PROTOCOL_VERSION,
        session: session.to_owned(),
        heartbeat_secs,
    })
}

/// The native messaging host manifest for one browser family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostManifest {
    /// The family: its manifest lists `allowed_origins` or
    /// `allowed_extensions`.
    pub family: BrowserFamily,
    /// The absolute path of the host executable.
    pub host_path: String,
    /// The extension IDs allowed to start the host.
    pub extension_ids: Vec<String>,
}

impl HostManifest {
    /// The manifest bytes, in a fixed form.
    ///
    /// # Errors
    ///
    /// Only if JSON serialisation fails.
    pub fn render(&self) -> Result<String, serde_json::Error> {
        let mut ids = self.extension_ids.clone();
        ids.sort();
        ids.dedup();
        let mut value = serde_json::json!({
            "name": HOST_NAME,
            "description": "Palisade agent web control host",
            "path": self.host_path,
            "type": "stdio",
        });
        if let Some(object) = value.as_object_mut() {
            match self.family {
                BrowserFamily::Gecko => {
                    object.insert("allowed_extensions".to_owned(), serde_json::json!(ids));
                }
                BrowserFamily::Chromium | BrowserFamily::Legacy => {
                    let origins: Vec<String> = ids
                        .iter()
                        .map(|id| format!("chrome-extension://{id}/"))
                        .collect();
                    object.insert("allowed_origins".to_owned(), serde_json::json!(origins));
                }
            }
        }
        serde_json::to_string_pretty(&value)
    }

    /// Whether `on_disk` is exactly what [`Self::render`] gives.
    #[must_use]
    pub fn verify(&self, on_disk: &str) -> bool {
        self.render().is_ok_and(|expected| expected == on_disk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(json: &str) -> Vec<u8> {
        let mut v = u32::try_from(json.len()).unwrap().to_le_bytes().to_vec();
        v.extend_from_slice(json.as_bytes());
        v
    }

    #[test]
    fn reads_and_writes_frames() {
        let bytes = frame(
            r#"{"type":"hello","protocol":1,"extension_id":"abc","extension_version":"1.0","family":"chromium","browser_version":"130"}"#,
        );
        let msg = read_frame(&mut bytes.as_slice()).unwrap();
        assert!(matches!(msg, FromExtension::Hello { protocol: 1, .. }));
        let mut out = Vec::new();
        write_frame(
            &mut out,
            &ToExtension::RequestAck {
                id: 7,
                request_id: "r1".into(),
            },
        )
        .unwrap();
        let len = u32::from_le_bytes(out[..4].try_into().unwrap());
        assert_eq!(usize::try_from(len).unwrap(), out.len() - 4);
        let v: serde_json::Value = serde_json::from_slice(&out[4..]).unwrap();
        assert_eq!(v["type"], "request_ack");
    }

    #[test]
    fn refuses_bad_frames() {
        let mut big = (MAX_FROM_EXTENSION + 1).to_le_bytes().to_vec();
        big.extend_from_slice(b"{}");
        assert!(matches!(
            read_frame(&mut big.as_slice()),
            Err(FrameError::TooLarge(_))
        ));
        assert!(matches!(
            read_frame(&mut [].as_slice()),
            Err(FrameError::Closed)
        ));
        let unknown = frame(r#"{"type":"heartbeat","rules_revision":1,"extra":true}"#);
        assert!(matches!(
            read_frame(&mut unknown.as_slice()),
            Err(FrameError::Json(_))
        ));
        let short = [5u8, 0, 0, 0, b'{'];
        assert!(matches!(
            read_frame(&mut short.as_slice()),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn handshake() {
        let allowed = vec!["palisadeextensionid".to_owned()];
        let hello = |protocol, id: &str| FromExtension::Hello {
            protocol,
            extension_id: id.into(),
            extension_version: "1.0.0".into(),
            family: BrowserFamily::Chromium,
            browser_version: "130.0".into(),
        };
        assert!(matches!(
            check_hello(&hello(1, "palisadeextensionid"), &allowed, "s", 10),
            HelloOutcome::Accept(ToExtension::Welcome { .. })
        ));
        for (msg, code) in [
            (
                hello(2, "palisadeextensionid"),
                ErrorCode::UnsupportedProtocol,
            ),
            (hello(1, "other"), ErrorCode::UnknownExtension),
            (
                FromExtension::Heartbeat { rules_revision: 0 },
                ErrorCode::NotHandshaken,
            ),
        ] {
            let HelloOutcome::Refuse(ToExtension::Error { code: got, .. }) =
                check_hello(&msg, &allowed, "s", 10)
            else {
                panic!("accepted {msg:?}");
            };
            assert_eq!(got, code);
        }
    }

    #[test]
    fn host_manifest_round_trip_and_tamper() {
        let m = HostManifest {
            family: BrowserFamily::Chromium,
            host_path: r"C:\Program Files\Palisade\palisade-web-host.exe".into(),
            extension_ids: vec!["b".into(), "a".into(), "a".into()],
        };
        let text = m.render().unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["name"], HOST_NAME);
        assert_eq!(v["type"], "stdio");
        assert_eq!(
            v["allowed_origins"],
            serde_json::json!(["chrome-extension://a/", "chrome-extension://b/"])
        );
        assert!(m.verify(&text));
        assert!(!m.verify(&text.replace("palisade-web-host", "evil")));
        let g = HostManifest {
            family: BrowserFamily::Gecko,
            ..m
        };
        let v: serde_json::Value = serde_json::from_str(&g.render().unwrap()).unwrap();
        assert_eq!(v["allowed_extensions"], serde_json::json!(["a", "b"]));
    }
}
