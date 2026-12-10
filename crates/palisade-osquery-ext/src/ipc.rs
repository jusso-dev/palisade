//! The read-only side of the agent's local IPC (#56, #67).
//!
//! [`ReadRequest`] names the only questions the extension may ask. It has
//! no mutating verb, and [`encode`] still refuses any request the protocol
//! marks as mutating ([`ensure_read_only`]), so a future variant cannot
//! slip one through. [`parse_reply`] accepts only a complete, canonical
//! reply frame of at most [`MAX_FRAME`] bytes, of the shape the protocol
//! defines for the request, and maps every other outcome to an [`Error`].

use palisade_proto::local::{
    MAX_EVENTS_TAIL_LIMIT, MAX_FRAME, MAX_PATH_BYTES, Outcome, Reply, Request,
};

use crate::Error;

/// The read-only questions the extension asks the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadRequest {
    /// Coarse agent state.
    Status,
    /// Named subsystem checks, for the overall health.
    Subsystems,
    /// Active policy metadata, with the rule summary when `rules` is set.
    PolicyShow {
        /// Include the rule set and rule counts.
        rules: bool,
    },
    /// Recent decisions, newest first.
    EventsTail {
        /// Only decisions with this outcome (`allow`, `block`, `audit`, ...); empty for all.
        outcome: String,
        /// At most this many (`1..=`[`MAX_EVENTS_TAIL_LIMIT`]).
        limit: u32,
    },
    /// File identity for one path.
    Identity {
        /// The file path.
        path: String,
    },
    /// Per-rule hit counters of the active policy.
    RulesCounters,
}

impl ReadRequest {
    /// The protocol request for this question.
    #[must_use]
    pub fn to_request(&self) -> Request {
        match self {
            Self::Status => Request::Status,
            Self::Subsystems => Request::Subsystems,
            Self::PolicyShow { rules } => Request::PolicyShow {
                rules: *rules,
                version_only: false,
            },
            Self::EventsTail { outcome, limit } => Request::EventsTail {
                event_type: outcome.clone(),
                limit: *limit,
            },
            Self::Identity { path } => Request::Identity { path: path.clone() },
            Self::RulesCounters => Request::RulesCounters,
        }
    }
}

/// A checked, successful reply.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// The coarse agent state (`Status`).
    State(String),
    /// Subsystem check statuses (`ok`, `warn`, `fail`), for `Subsystems`.
    Checks(Vec<String>),
    /// The structured JSON payload of a `#67` verb.
    Json(serde_json::Value),
}

/// Refuses any request the protocol marks as mutating.
///
/// # Errors
///
/// [`Error::Mutating`] for a mutating request.
pub fn ensure_read_only(request: &Request) -> Result<(), Error> {
    if request.is_mutating() || request.mutation_auth_code().is_some() {
        return Err(Error::Mutating);
    }
    Ok(())
}

/// Encodes `request` as a length-prefixed frame.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for an argument the protocol refuses (an empty
/// or over-long path, a limit out of range, a bad outcome filter), and
/// [`Error::Mutating`] if the request would mutate the agent.
pub fn encode(request: &ReadRequest) -> Result<Vec<u8>, Error> {
    match request {
        ReadRequest::EventsTail { limit, .. } if !(1..=MAX_EVENTS_TAIL_LIMIT).contains(limit) => {
            return Err(Error::InvalidArgument("limit must be 1 to 1000"));
        }
        ReadRequest::Identity { path } if path.is_empty() || path.len() > MAX_PATH_BYTES => {
            return Err(Error::InvalidArgument("path must be 1 to 4096 bytes"));
        }
        _ => {}
    }
    let wire = request.to_request();
    ensure_read_only(&wire)?;
    wire.encode_frame()
        .map_err(|_| Error::InvalidArgument("the agent protocol refuses this request"))
}

/// Result of parsing one reply frame.
#[derive(Debug, Clone, PartialEq)]
pub enum Parsed {
    /// The agent answered.
    Answer(Answer),
    /// The agent asked the client to reconnect once (PID-reuse pinning).
    Reconnect,
}

/// Parses one complete, length-prefixed reply frame for `request`.
///
/// # Errors
///
/// [`Error::Malformed`] for a frame that is truncated, over-long, not
/// canonical or not of the request's reply shape, and the matching error
/// for a refusal.
pub fn parse_reply(frame: &[u8], request: &ReadRequest) -> Result<Parsed, Error> {
    if frame.len() > MAX_FRAME.saturating_add(4) {
        return Err(Error::Malformed);
    }
    let wire = request.to_request();
    let reply = Reply::decode_frame(frame, &wire).ok_or(Error::Malformed)?;
    match Outcome::try_from(reply.outcome).map_err(|_| Error::Malformed)? {
        Outcome::Ok => {}
        Outcome::Reconnect => return Ok(Parsed::Reconnect),
        Outcome::Denied => return Err(Error::Denied),
        Outcome::Unavailable => return Err(Error::Unavailable),
        Outcome::UnsupportedVersion => return Err(Error::UnsupportedVersion),
        Outcome::InvalidRequest => return Err(Error::Rejected),
        Outcome::Unspecified => return Err(Error::Malformed),
    }
    let answer = match request {
        ReadRequest::Status => Answer::State(reply.state),
        ReadRequest::Subsystems => {
            Answer::Checks(reply.subsystems.into_iter().map(|r| r.status).collect())
        }
        _ => Answer::Json(serde_json::from_str(&reply.payload_json).map_err(|_| Error::Malformed)?),
    };
    Ok(Parsed::Answer(answer))
}

/// One request and reply exchange with the agent. Each call is a fresh
/// connection: the agent serves one request per pipe instance.
pub trait Transport {
    /// Sends `frame` and returns the complete reply frame, at most
    /// [`MAX_FRAME`] bytes after its 4-byte length prefix.
    ///
    /// # Errors
    ///
    /// Any transport failure.
    fn round_trip(&mut self, frame: &[u8]) -> std::io::Result<Vec<u8>>;
}

/// Asks `request` over `transport`, reconnecting once if the agent asks to.
///
/// # Errors
///
/// See [`encode`], [`parse_reply`] and [`Transport::round_trip`].
pub fn query(transport: &mut impl Transport, request: &ReadRequest) -> Result<Answer, Error> {
    let frame = encode(request)?;
    for _ in 0..2 {
        let reply = transport.round_trip(&frame)?;
        if let Parsed::Answer(answer) = parse_reply(&reply, request)? {
            return Ok(answer);
        }
    }
    Err(Error::Denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::local::{IpcTamperLevel, Row, UnlockOperation};

    #[test]
    fn every_read_request_is_read_only_and_encodes() {
        for req in [
            ReadRequest::Status,
            ReadRequest::Subsystems,
            ReadRequest::PolicyShow { rules: true },
            ReadRequest::EventsTail {
                outcome: String::new(),
                limit: 10,
            },
            ReadRequest::Identity {
                path: r"C:\Windows\notepad.exe".into(),
            },
            ReadRequest::RulesCounters,
        ] {
            assert!(!req.to_request().is_mutating(), "{req:?}");
            let frame = encode(&req).unwrap();
            assert_eq!(Request::decode_frame(&frame).unwrap(), req.to_request());
        }
    }

    #[test]
    fn mutating_requests_are_refused() {
        let code = String::from("CODE");
        for req in [
            Request::Unlock {
                operation: UnlockOperation::Stop,
                token: code.clone(),
            },
            Request::SetTamperLevel {
                level: IpcTamperLevel::Off,
                reason: "r".into(),
            },
            Request::CheckIn {
                rapid: true,
                auth_code: code.clone(),
            },
            Request::PolicyRollback {
                auth_code: code.clone(),
            },
            Request::InventoryRescan {
                level: 1,
                auth_code: code.clone(),
            },
            Request::CacheFlush {
                hash: true,
                catalog: true,
                auth_code: code.clone(),
            },
            Request::LogLevel {
                level: "debug".into(),
                subsystem: String::new(),
                duration_secs: 60,
                auth_code: code.clone(),
            },
            Request::ServiceRestart {
                auth_code: code.clone(),
            },
            Request::GroupsRefresh { auth_code: code },
        ] {
            assert!(
                matches!(ensure_read_only(&req), Err(Error::Mutating)),
                "{req:?}"
            );
        }
    }

    #[test]
    fn bad_arguments_are_refused_before_sending() {
        for req in [
            ReadRequest::EventsTail {
                outcome: String::new(),
                limit: 0,
            },
            ReadRequest::EventsTail {
                outcome: String::new(),
                limit: MAX_EVENTS_TAIL_LIMIT + 1,
            },
            ReadRequest::EventsTail {
                outcome: "a b".into(),
                limit: 1,
            },
            ReadRequest::Identity {
                path: String::new(),
            },
            ReadRequest::Identity {
                path: "a".repeat(MAX_PATH_BYTES + 1),
            },
            ReadRequest::Identity {
                path: "a\nb".into(),
            },
        ] {
            assert!(
                matches!(encode(&req), Err(Error::InvalidArgument(_))),
                "{req:?}"
            );
        }
    }

    #[test]
    fn replies_map_to_answers_and_errors() {
        let status = Reply {
            state: "running".into(),
            ..Reply::empty(Outcome::Ok)
        };
        let frame = status.encode_frame().unwrap();
        assert_eq!(
            parse_reply(&frame, &ReadRequest::Status).unwrap(),
            Parsed::Answer(Answer::State("running".into()))
        );
        let checks = Reply {
            state: "degraded".into(),
            subsystems: vec![Row {
                name: "ipc".into(),
                status: "warn".into(),
                restarts: 1,
            }],
            ..Reply::empty(Outcome::Ok)
        };
        assert_eq!(
            parse_reply(&checks.encode_frame().unwrap(), &ReadRequest::Subsystems).unwrap(),
            Parsed::Answer(Answer::Checks(vec!["warn".into()]))
        );
        let json = Reply::json_ok(r#"{"version":3}"#.into());
        assert_eq!(
            parse_reply(&json.encode_frame().unwrap(), &ReadRequest::RulesCounters).unwrap(),
            Parsed::Answer(Answer::Json(serde_json::json!({"version": 3})))
        );
        for (outcome, want) in [
            (Outcome::Denied, "denied"),
            (Outcome::Unavailable, "could not answer"),
            (Outcome::UnsupportedVersion, "version"),
            (Outcome::InvalidRequest, "rejected"),
        ] {
            let frame = Reply::empty(outcome).encode_frame().unwrap();
            let err = parse_reply(&frame, &ReadRequest::Status).unwrap_err();
            assert!(err.to_string().contains(want), "{err}");
        }
        let frame = Reply::empty(Outcome::Reconnect).encode_frame().unwrap();
        assert_eq!(
            parse_reply(&frame, &ReadRequest::Status).unwrap(),
            Parsed::Reconnect
        );
    }

    #[test]
    fn malformed_frames_are_refused() {
        let good = Reply::json_ok("{}".into()).encode_frame().unwrap();
        let req = ReadRequest::RulesCounters;
        // Truncated, extended, wrong length prefix, wrong reply shape.
        assert!(matches!(
            parse_reply(&good[..good.len() - 1], &req),
            Err(Error::Malformed)
        ));
        let mut long = good.clone();
        long.push(0);
        assert!(matches!(parse_reply(&long, &req), Err(Error::Malformed)));
        assert!(matches!(parse_reply(&[], &req), Err(Error::Malformed)));
        assert!(matches!(
            parse_reply(&[0, 0, 0, 0], &req),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            parse_reply(&good, &ReadRequest::Status),
            Err(Error::Malformed)
        ));
        let huge = vec![0u8; MAX_FRAME + 5];
        assert!(matches!(parse_reply(&huge, &req), Err(Error::Malformed)));
    }

    struct Canned(Vec<Vec<u8>>, usize);

    impl Transport for Canned {
        fn round_trip(&mut self, _: &[u8]) -> std::io::Result<Vec<u8>> {
            self.1 += 1;
            if self.0.is_empty() {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            Ok(self.0.remove(0))
        }
    }

    #[test]
    fn query_reconnects_once_only() {
        let reconnect = Reply::empty(Outcome::Reconnect).encode_frame().unwrap();
        let ok = Reply {
            state: "running".into(),
            ..Reply::empty(Outcome::Ok)
        }
        .encode_frame()
        .unwrap();
        let mut t = Canned(vec![reconnect.clone(), ok], 0);
        assert_eq!(
            query(&mut t, &ReadRequest::Status).unwrap(),
            Answer::State("running".into())
        );
        let mut t = Canned(vec![reconnect.clone(), reconnect.clone(), reconnect], 0);
        assert!(matches!(
            query(&mut t, &ReadRequest::Status),
            Err(Error::Denied)
        ));
        assert_eq!(t.1, 2);
        let mut t = Canned(Vec::new(), 0);
        assert!(matches!(
            query(&mut t, &ReadRequest::Status),
            Err(Error::Io(_))
        ));
    }
}
