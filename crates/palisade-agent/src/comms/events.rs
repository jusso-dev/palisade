//! Event upload over the check-in connection (#63, #334):
//! `POST /v1/events` with a batch of canonical events, answered with the
//! highest sequence number the server handled
//! (`palisade_proto::comms::ingest`).
//!
//! [`LiveEventUploader`] binds the event pipeline to the current authenticated
//! client. Its delivery cursor advances over accepted records and terminal
//! rejections. The simulator can send its own batches with [`EventUploader`].

#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use palisade_proto::comms::ingest::{self, EventAck};

use super::transport::{Client, TransportError};
use crate::pipeline::core::EventOwner;
use crate::pipeline::upload::{Ack, Batch, UploadError as PipelineUploadError, Uploader};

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
    /// One event is larger than a whole batch may be.
    TooLarge {
        /// Its sequence number.
        seq: u64,
    },
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "event upload failed: {e}"),
            Self::Refused(status) => write!(f, "the server refused the events ({status})"),
            Self::BadReply => f.write_str("the event upload reply is malformed"),
            Self::Stalled => f.write_str("the server acknowledged no events; giving up"),
            Self::TooLarge { seq } => {
                write!(f, "event {seq} alone is larger than an upload batch")
            }
        }
    }
}

impl std::error::Error for UploadError {}

/// Swappable [`Uploader`] bridge between [`crate::pipeline::subsystem::EventPipeline`]
/// (which runs on a dedicated OS thread) and [`super::subsystem::CommsSubsystem`]
/// (which attaches the mTLS [`Client`] once enrolled, #62, #63).
///
/// Before enrolment completes, [`Uploader::upload`] returns
/// [`PipelineUploadError::Offline`] so events remain safely spooled on disk.
/// Once attached, batches are sent over `POST /v1/events` via [`EventUploader`]
/// using the attached tokio runtime handle.
#[derive(Debug, Clone, Default)]
pub struct LiveEventUploader {
    inner: Arc<RwLock<Option<Attachment>>>,
}

#[derive(Clone, Debug)]
struct Attachment {
    uploader: EventUploader,
    handle: tokio::runtime::Handle,
    owner_since: i64,
}

impl LiveEventUploader {
    /// Creates an initially offline uploader handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches an authenticated mTLS [`Client`] and tokio runtime handle.
    pub fn attach(&self, client: Client, handle: tokio::runtime::Handle) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        use palisade_core::platform::Clock;
        let owner_since = guard
            .as_ref()
            .filter(|prior| prior.uploader.client.event_owner == client.event_owner)
            .map_or_else(
                || crate::platform::SystemClock.now_utc().0,
                |prior| prior.owner_since,
            );
        *guard = Some(Attachment {
            uploader: EventUploader::new(client),
            handle,
            owner_since,
        });
    }

    /// Detaches the client (returning to offline mode, e.g. on device rejection).
    pub fn detach(&self) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }

    /// Whether an authenticated client is currently attached.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
}

impl Uploader for LiveEventUploader {
    fn event_owner(&self) -> Option<EventOwner> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|target| target.uploader.client.event_owner)
    }

    fn event_owner_since(&self) -> Option<(EventOwner, i64)> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let target = guard.as_ref()?;
        Some((target.uploader.client.event_owner?, target.owner_since))
    }

    fn normal_interval(&self) -> Duration {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(Duration::from_secs(30), |target| {
                target.uploader.client.event_interval()
            })
    }

    fn upload(&self, batch: &Batch) -> Result<Ack, PipelineUploadError> {
        self.send_until(batch, std::future::pending())
    }

    fn upload_cancellable(
        &self,
        batch: &Batch,
        stop: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<Ack, PipelineUploadError> {
        self.send_until(batch, async {
            let _ = stop.wait_for(|requested| *requested).await;
        })
    }
}

impl LiveEventUploader {
    fn send_until(
        &self,
        batch: &Batch,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<Ack, PipelineUploadError> {
        let target = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(Attachment {
            uploader, handle, ..
        }) = target
        else {
            return Err(PipelineUploadError::Offline);
        };
        handle.block_on(async {
            tokio::select! {
                biased;
                // A cancelled request leaves its records available for replay.
                () = stop => Err(PipelineUploadError::Offline),
                reply = uploader.send_owned(batch) => reply,
            }
        })
    }
}

/// Read only the owner fields. Upload uses the original canonical bytes and chain.
fn recorded_owner(bytes: &[u8]) -> Option<EventOwner> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        tenant_id: palisade_proto::events::TenantId,
        host: Host,
    }
    #[derive(serde::Deserialize)]
    struct Host {
        id: palisade_proto::events::HostId,
    }
    let envelope: Envelope = serde_json::from_slice(bytes).ok()?;
    Some(EventOwner {
        tenant: envelope.tenant_id,
        device: envelope.host.id,
    })
}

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

    /// Handles one contiguous prefix at a time. Only records already naming
    /// the attached identity can cross its connection. Retire a rejected
    /// prefix locally so a different owner's later records cannot starve.
    async fn send_owned(&self, batch: &Batch) -> Result<Ack, PipelineUploadError> {
        let owner = self
            .client
            .event_owner
            .ok_or(PipelineUploadError::Offline)?;
        let mut payloads = Vec::new();
        let mut unbound = 0_u64;
        let mut foreign = 0_u64;
        let mut invalid = 0_u64;
        let mut through = None;
        for record in &batch.events {
            let recorded = recorded_owner(&record.payload);
            if recorded == Some(owner) {
                if through.is_some() {
                    break;
                }
                payloads.push(record.payload.as_slice());
            } else {
                if !payloads.is_empty() {
                    break;
                }
                match recorded {
                    Some(EventOwner::UNENROLLED) => unbound += 1,
                    Some(_) => foreign += 1,
                    None => invalid += 1,
                }
                through = Some(record.seq);
            }
        }
        if let Some(seq) = through {
            if unbound > 0 {
                tracing::info!(
                    seq,
                    unbound,
                    "records written before enrolment name no device and are not uploaded"
                );
            }
            if foreign + invalid > 0 {
                tracing::warn!(
                    seq,
                    foreign,
                    invalid,
                    "spooled records rejected before upload"
                );
            }
            return Ok(Ack::WithRejections {
                seq,
                rejected: foreign + invalid,
                unowned: unbound,
            });
        }
        if payloads.is_empty() {
            return Ok(Ack::Nothing);
        }
        match self
            .send_class(&payloads, batch.class)
            .await
            .map_err(|e| PipelineUploadError::Transport(e.to_string()))?
        {
            Delivered::UpTo { seq, ack } => {
                let sent = &batch.events[..payloads.len()];
                let handled = sent.binary_search_by_key(&seq, |r| r.seq).map_err(|_| {
                    PipelineUploadError::Transport(UploadError::BadReply.to_string())
                })? + 1;
                let accepted = u64::from(ack.stored) + u64::from(ack.duplicates);
                let rejected = ack.rejected.len() as u64;
                let mut rejected_seqs = std::collections::HashSet::new();
                if accepted + rejected != handled as u64
                    || ack.rejected.iter().any(|r| {
                        !rejected_seqs.insert(r.seq)
                            || sent[..handled]
                                .binary_search_by_key(&r.seq, |e| e.seq)
                                .is_err()
                    })
                {
                    return Err(PipelineUploadError::Transport(
                        UploadError::BadReply.to_string(),
                    ));
                }
                if rejected == 0 {
                    Ok(Ack::UpTo(seq))
                } else {
                    tracing::warn!(seq, rejected, "server rejected spooled records");
                    Ok(Ack::WithRejections {
                        seq,
                        rejected,
                        unowned: 0,
                    })
                }
            }
            Delivered::Nothing => Ok(Ack::Nothing),
            Delivered::Throttle { retry_after } => Ok(Ack::Throttle { retry_after }),
        }
    }

    async fn send_class(
        &self,
        events: &[&[u8]],
        class: crate::pipeline::segment::Class,
    ) -> Result<Delivered, UploadError> {
        if class == crate::pipeline::segment::Class::Summary
            && self.client.summary_chain.load(Ordering::Acquire)
            && let Some(body) = ingest::summary_chain::encode(events)
        {
            match self.send_body(&body).await {
                // A downgraded or alternate route may predate the negotiated format.
                Err(UploadError::Refused(400 | 415)) => {
                    self.client.summary_chain.store(false, Ordering::Release)
                }
                result => return result,
            }
        }
        self.send(events).await
    }

    /// Sends `events`, each already in canonical JSON, in ascending
    /// sequence order.
    ///
    /// # Errors
    ///
    /// [`UploadError`].
    pub async fn send(&self, events: &[&[u8]]) -> Result<Delivered, UploadError> {
        let body = ingest::write_batch(events.iter().copied());
        self.send_body(&body).await
    }

    async fn send_body(&self, body: &[u8]) -> Result<Delivered, UploadError> {
        let response = self
            .client
            .request(
                "POST",
                ingest::PATH_EVENTS,
                Some(body),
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
        let batch = next_batch(rest)?;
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

/// The longest prefix of `events` that fits one batch: at most
/// [`ingest::MAX_BATCH_EVENTS`] events, and a body (envelope and separators
/// included) of at most [`ingest::MAX_EVENTS_BODY`] bytes.
///
/// # Errors
///
/// [`UploadError::TooLarge`] when the first event alone does not fit.
fn next_batch(events: &[(u64, Vec<u8>)]) -> Result<Vec<&[u8]>, UploadError> {
    // `{"events":[` and `]}`.
    let mut size = ingest::write_batch(std::iter::empty()).len();
    let mut batch = Vec::new();
    for (seq, event) in events.iter().take(ingest::MAX_BATCH_EVENTS) {
        let add = event.len() + usize::from(!batch.is_empty());
        if size.saturating_add(add) > ingest::MAX_EVENTS_BODY {
            if batch.is_empty() {
                return Err(UploadError::TooLarge { seq: *seq });
            }
            break;
        }
        size += add;
        batch.push(event.as_slice());
    }
    Ok(batch)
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
            UploadError::TooLarge { seq: 3 }
                .to_string()
                .contains("event 3")
        );
        assert!(
            UploadError::Transport(TransportError::Timeout)
                .to_string()
                .contains("timed out")
        );
    }

    #[tokio::test]
    async fn native_history_binding_survives_same_device_refresh_and_resets_on_reassignment() {
        use crate::comms::transport::Endpoint;
        let endpoint = Endpoint::parse("https://test.invalid").unwrap();
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                crate::comms::tls::ring_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        let bridge = LiveEventUploader::new();
        let attach = |n| {
            let owner = EventOwner {
                tenant: palisade_proto::events::TenantId(crate::pipeline::fixed_uuid(n)),
                device: palisade_proto::events::HostId(crate::pipeline::fixed_uuid(n)),
            };
            bridge.attach(
                Client::new(endpoint.clone(), Arc::clone(&tls), None).with_event_owner(owner),
                tokio::runtime::Handle::current(),
            );
            owner
        };
        let a = attach(1);
        // Distinguish continuity from reattachment without relying on the
        // system clock advancing between two fast calls in this test.
        bridge.inner.write().unwrap().as_mut().unwrap().owner_since = 42;
        attach(1);
        assert_eq!(bridge.event_owner_since(), Some((a, 42)));
        let b = attach(2);
        assert!(
            bridge
                .event_owner_since()
                .is_some_and(|(o, t)| o == b && t > 42)
        );
        attach(1);
        assert!(
            bridge
                .event_owner_since()
                .is_some_and(|(o, t)| o == a && t > 42)
        );
        bridge.inner.write().unwrap().as_mut().unwrap().owner_since = 42;
        bridge.detach();
        assert_eq!(bridge.event_owner_since(), None);
        attach(1);
        assert!(
            bridge
                .event_owner_since()
                .is_some_and(|(o, t)| o == a && t > 42)
        );
    }

    #[test]
    fn batches_are_cut_by_count_and_by_body_size() {
        let small: Vec<(u64, Vec<u8>)> = (0..1500).map(|s| (s, b"{}".to_vec())).collect();
        assert_eq!(next_batch(&small).unwrap().len(), ingest::MAX_BATCH_EVENTS);
        assert!(next_batch(&[]).unwrap().is_empty());

        // Each event a quarter of the limit: three fit with the envelope,
        // a fourth would not.
        let quarter = ingest::MAX_EVENTS_BODY / 4;
        let big: Vec<(u64, Vec<u8>)> = (0..5).map(|s| (s, vec![b'x'; quarter])).collect();
        let batch = next_batch(&big).unwrap();
        assert_eq!(batch.len(), 3);
        let body = ingest::write_batch(batch.iter().copied());
        assert!(body.len() <= ingest::MAX_EVENTS_BODY);

        // Exactly the limit fits; one byte more does not.
        let envelope = ingest::write_batch(std::iter::empty()).len();
        let exact = vec![(0, vec![b'x'; ingest::MAX_EVENTS_BODY - envelope])];
        assert_eq!(next_batch(&exact).unwrap().len(), 1);
        let over = vec![(7, vec![b'x'; ingest::MAX_EVENTS_BODY - envelope + 1])];
        assert!(matches!(
            next_batch(&over),
            Err(UploadError::TooLarge { seq: 7 })
        ));
    }
}
