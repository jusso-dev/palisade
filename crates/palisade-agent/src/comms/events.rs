//! Event upload over the check-in connection (#63, #334):
//! `POST /v1/events` with a batch of canonical events, answered with the
//! highest sequence number the server handled
//! (`palisade_proto::comms::ingest`).
//!
//! [`EventUploader`] is the transport half of the event pipeline's
//! `Uploader` (#63, `pipeline::upload`, still in review when this landed).
//! Its [`Delivered`] answer maps one to one onto the pipeline's `Ack`:
//! `UpTo(seq)`, `Nothing`, and `Throttle { retry_after }`, so the pipeline
//! wires it in with a `block_on` and a `match`. Until then the fake agent
//! (`--simulate`) uses it directly.

#![forbid(unsafe_code)]

use std::time::Duration;

use palisade_proto::comms::ingest::{self, EventAck};

use super::transport::{Client, TransportError};

/// The server's answer to one batch, in the pipeline's terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivered {
    /// Every event up to and including this sequence number is handled;
    /// the rest of the batch is sent again.
    UpTo {
        /// The last handled sequence number.
        seq: u64,
        /// The server's full reply, for counters and logs.
        ack: EventAck,
    },
    /// Nothing was handled; send the batch again later.
    Nothing,
    /// The server asked the agent to wait.
    Throttle {
        /// How long.
        retry_after: Duration,
    },
}

/// Why a batch was not delivered.
#[derive(Debug)]
pub enum UploadError {
    /// The transport failed (connect, TLS, timeout, malformed reply).
    Transport(TransportError),
    /// The server refused the batch for a reason sending it again will not
    /// fix: the device is rejected, the body is malformed or too large.
    Refused(u16),
    /// The reply is not an acknowledgement.
    BadReply,
    /// The server acknowledged nothing for too many attempts in a row.
    Stalled,
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "event upload failed: {e}"),
            Self::Refused(status) => write!(f, "the server refused the events ({status})"),
            Self::BadReply => f.write_str("the event upload reply is malformed"),
            Self::Stalled => f.write_str("the server acknowledged no events; giving up"),
        }
    }
}

impl std::error::Error for UploadError {}

/// Sends event batches over an mTLS [`Client`] to the check-in endpoint.
#[derive(Debug, Clone)]
pub struct EventUploader {
    client: Client,
}

impl EventUploader {
    /// An uploader over `client` (the check-in client).
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    /// Sends `events`, each already in canonical JSON, in ascending
    /// sequence order.
    ///
    /// # Errors
    ///
    /// [`UploadError`].
    pub async fn send(&self, events: &[&[u8]]) -> Result<Delivered, UploadError> {
        let body = ingest::write_batch(events.iter().copied());
        let response = self
            .client
            .request(
                "POST",
                ingest::PATH_EVENTS,
                Some(&body),
                ingest::MAX_ACK_BODY,
            )
            .await
            .map_err(UploadError::Transport)?;
        answer(response.status, &response.body, response.retry_after)
    }
}

/// Maps a reply to a [`Delivered`].
fn answer(status: u16, body: &[u8], retry_after: Option<u32>) -> Result<Delivered, UploadError> {
    match status {
        200 => {
            let ack: EventAck = serde_json::from_slice(body).map_err(|_| UploadError::BadReply)?;
            Ok(match ack.acked_seq {
                Some(seq) => Delivered::UpTo { seq, ack },
                None => Delivered::Nothing,
            })
        }
        429 | 503 => Ok(Delivered::Throttle {
            retry_after: Duration::from_secs(u64::from(retry_after.unwrap_or(1).max(1))),
        }),
        s if s >= 500 => Ok(Delivered::Nothing),
        s => Err(UploadError::Refused(s)),
    }
}

/// What [`deliver_all`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryReport {
    /// Batches sent, including ones sent again.
    pub batches: u32,
    /// Events the server newly stored.
    pub stored: u64,
    /// Events the server already had.
    pub duplicates: u64,
    /// Events the server acknowledged without storing them.
    pub rejected: u64,
}

/// Delivers `events` (sequence number and canonical JSON, ascending) in
/// batches of at most [`ingest::MAX_BATCH_EVENTS`], sending what the server
/// did not acknowledge again, until every event is acknowledged. Waits
/// between attempts as the server asks, or with backoff, and gives up after
/// `attempts` answers in a row that acknowledge nothing.
///
/// This is the one-shot delivery the fake agent uses; the agent's own
/// pipeline (#63) pumps its spool through [`EventUploader::send`] instead.
///
/// # Errors
///
/// The last [`UploadError`] when the server refuses or the attempts run
/// out.
pub async fn deliver_all(
    uploader: &EventUploader,
    events: &[(u64, Vec<u8>)],
    attempts: u32,
) -> Result<DeliveryReport, UploadError> {
    let mut report = DeliveryReport::default();
    let mut rest = events;
    let mut failures = 0u32;
    while !rest.is_empty() {
        let batch: Vec<&[u8]> = rest
            .iter()
            .take(ingest::MAX_BATCH_EVENTS)
            .map(|(_, e)| e.as_slice())
            .collect();
        report.batches = report.batches.saturating_add(1);
        let (asked, error) = match uploader.send(&batch).await {
            Ok(Delivered::UpTo { seq, ack }) => {
                let done = rest.iter().take_while(|(s, _)| *s <= seq).count();
                rest = rest.get(done..).unwrap_or_default();
                report.stored = report.stored.saturating_add(u64::from(ack.stored));
                report.duplicates = report.duplicates.saturating_add(u64::from(ack.duplicates));
                report.rejected = report
                    .rejected
                    .saturating_add(u64::try_from(ack.rejected.len()).unwrap_or(u64::MAX));
                if done > 0 {
                    failures = 0;
                    continue;
                }
                (None, UploadError::Stalled)
            }
            Ok(Delivered::Nothing) => (None, UploadError::Stalled),
            Ok(Delivered::Throttle { retry_after }) => (Some(retry_after), UploadError::Stalled),
            Err(e @ UploadError::Refused(_)) => return Err(e),
            Err(e) => (None, e),
        };
        failures = failures.saturating_add(1);
        if failures >= attempts {
            return Err(error);
        }
        let backoff = super::checkin::backoff(
            failures,
            Duration::from_secs(10),
            super::checkin::random_unit(),
        );
        tokio::time::sleep(asked.unwrap_or(backoff)).await;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_map_to_the_pipeline_answers() {
        let body = br#"{"acked_seq":4,"stored":5,"duplicates":0}"#;
        assert!(matches!(
            answer(200, body, None).unwrap(),
            Delivered::UpTo { seq: 4, .. }
        ));
        assert_eq!(
            answer(200, br#"{"stored":0,"duplicates":0}"#, None).unwrap(),
            Delivered::Nothing
        );
        assert!(matches!(
            answer(200, b"{}", None),
            Err(UploadError::BadReply)
        ));
        assert_eq!(
            answer(429, b"", Some(7)).unwrap(),
            Delivered::Throttle {
                retry_after: Duration::from_secs(7)
            }
        );
        assert_eq!(
            answer(503, b"", None).unwrap(),
            Delivered::Throttle {
                retry_after: Duration::from_secs(1)
            }
        );
        assert_eq!(answer(500, b"", None).unwrap(), Delivered::Nothing);
        let refused = answer(403, b"", None).unwrap_err();
        assert!(matches!(refused, UploadError::Refused(403)));
        assert!(refused.to_string().contains("403"));
        assert!(UploadError::BadReply.to_string().contains("malformed"));
        assert!(
            UploadError::Transport(TransportError::Timeout)
                .to_string()
                .contains("timed out")
        );
    }
}
