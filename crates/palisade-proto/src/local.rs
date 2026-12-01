//! M1 read-only diagnostic pipe. One request and one response per connection.
//! Each protobuf payload is prefixed by its length as a little-endian u32.

#[cfg(feature = "local-ipc")]
use prost::Message;

/// Local SCM service endpoint.
pub const PIPE: &str = r"\\.\pipe\palisade-agent";
/// Absolute bound on either frame, excluding its length.
pub const MAX_FRAME: usize = 64 * 1024;

/// The two canonical protobuf requests. Only field 1 (enum verb) is supported.
/// Requiring the exact encoding also rejects unknown fields, duplicates, absent
/// verbs and trailing data before any operation runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Coarse agent state, with no free text.
    Status,
    /// Named subsystem checks and restart counts, restricted to the signed CLI.
    Subsystems,
}

impl Request {
    /// Canonical protobuf payload.
    pub const fn encode(self) -> [u8; 2] {
        match self {
            Self::Status => [8, 1],
            Self::Subsystems => [8, 2],
        }
    }

    /// Decode only supported, argument-free diagnostic requests.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [8, 1] => Some(Self::Status),
            [8, 2] => Some(Self::Subsystems),
            _ => None,
        }
    }
}

/// Diagnostic result. An empty state and no rows accompany errors.
#[cfg(feature = "local-ipc")]
#[derive(Clone, PartialEq, Message)]
pub struct Reply {
    /// Outcome of dispatch.
    #[prost(enumeration = "Outcome", tag = "1")]
    pub outcome: i32,
    /// Coarse agent state, e.g. "running".
    #[prost(string, tag = "2")]
    pub state: String,
    /// Privileged, bounded subsystem rows. Free-text reasons are omitted.
    #[prost(message, repeated, tag = "3")]
    pub subsystems: Vec<Row>,
}

/// Result codes. Zero is never a successful response.
#[cfg(feature = "local-ipc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Outcome {
    /// Unset or invalid.
    Unspecified = 0,
    /// Report available.
    Ok = 1,
    /// Peer or request refused.
    Denied = 2,
    /// Reconnect once so the service can verify the same live process on a fresh pipe instance.
    Reconnect = 3,
    /// Supervisor report unavailable.
    Unavailable = 4,
}

/// One subsystem's read-only diagnostic counters.
#[cfg(feature = "local-ipc")]
#[derive(Clone, PartialEq, Message)]
pub struct Row {
    /// Stable service-defined subsystem name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Coarse check status.
    #[prost(string, tag = "2")]
    pub status: String,
    /// Restart count in this service run.
    #[prost(uint32, tag = "3")]
    pub restarts: u32,
}

#[cfg(feature = "local-ipc")]
impl Reply {
    /// Decode only the bounded, canonical reply shape for this request. Never
    /// expose free text, detail rows on a coarse request, or fields on an error.
    pub fn from_payload(bytes: &[u8], request: Request) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return None;
        }
        let reply = Self::decode(bytes).ok()?;
        let outcome = Outcome::try_from(reply.outcome).ok()?;
        let valid = match outcome {
            Outcome::Ok => {
                matches!(
                    reply.state.as_str(),
                    "starting"
                        | "running"
                        | "degraded"
                        | "stopping"
                        | "stopped"
                        | "updating"
                        | "safe_mode"
                        | "fail_safe"
                ) && (request == Request::Subsystems || reply.subsystems.is_empty())
                    && reply.subsystems.len() <= crate::comms::health::MAX_HEALTH_ITEMS
                    && reply.subsystems.iter().all(|row| {
                        (1..=64).contains(&row.name.len())
                            && row.name.bytes().all(|c| {
                                c.is_ascii_lowercase()
                                    || c.is_ascii_digit()
                                    || matches!(c, b'_' | b'-')
                            })
                            && matches!(row.status.as_str(), "ok" | "warn" | "fail")
                    })
            }
            Outcome::Denied | Outcome::Unavailable | Outcome::Reconnect => {
                reply.state.is_empty() && reply.subsystems.is_empty()
            }
            Outcome::Unspecified => false,
        };
        (valid && reply.encode_to_vec() == bytes).then_some(reply)
    }

    /// Encodes a bounded response payload.
    pub fn payload(&self) -> Option<Vec<u8>> {
        (self.encoded_len() <= MAX_FRAME).then(|| self.encode_to_vec())
    }
}
