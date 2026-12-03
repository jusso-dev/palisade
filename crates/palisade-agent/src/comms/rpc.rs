//! ADR 0015 unary selection. The authenticated HTTP/2 and HTTPS paths use
//! the same signed payload validation. Only transport/framing failures count.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use http_body_util::BodyExt as _;
use palisade_proto::comms::{self, grpc};
use palisade_proto::events::Sha256Hex;
use tokio::time::Instant;
use tonic::codegen::http::{HeaderMap, Response as HttpResponse, Version};
use tower::ServiceExt as _;

use super::transport::{Client, Response, TransportError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    CheckIn,
    GetPolicy,
    GetPolicyDelta,
    UploadEvents,
    UploadInventory,
    GetCommands,
    AckCommands,
}

impl Method {
    fn for_route(verb: &str, path: &str) -> Option<Self> {
        match (verb, path) {
            ("POST", comms::ingest::PATH_EVENTS) => Some(Self::UploadEvents),
            ("POST", comms::inventory::PATH_INVENTORY) => Some(Self::UploadInventory),
            ("POST", comms::PATH_CHECKIN) => Some(Self::CheckIn),
            ("GET", comms::commands::PATH_COMMANDS) => Some(Self::GetCommands),
            ("POST", comms::commands::PATH_COMMANDS_ACK) => Some(Self::AckCommands),
            ("GET", comms::PATH_POLICY) => Some(Self::GetPolicy),
            ("GET", p)
                if p.split_once('?').is_some_and(|(path, q)| {
                    path == comms::PATH_POLICY && q.starts_with("base=")
                }) =>
            {
                Some(Self::GetPolicyDelta)
            }
            _ => None,
        }
    }
}

#[derive(Default)]
struct History {
    handshakes: u8,
    protocols: [u8; 7],
    fallback: Option<(Method, Instant)>,
    generation: u64,
    #[cfg(feature = "test-util")]
    observed_grpc: [bool; 7],
}

#[derive(Default)]
pub(super) struct Selection {
    history: Mutex<History>,
}

impl Selection {
    fn lock(&self) -> std::sync::MutexGuard<'_, History> {
        self.history.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn primary(&self) -> bool {
        self.lock().fallback.is_none()
    }

    #[cfg(test)]
    pub(super) fn expire_fallback_due(&self) {
        if let Some((_, due)) = &mut self.lock().fallback {
            *due = Instant::now();
        }
    }

    #[cfg(feature = "test-util")]
    pub(super) fn record_transport(&self, verb: &str, path: &str, grpc: bool) {
        if let Some(method) = Method::for_route(verb, path) {
            self.lock().observed_grpc[method as usize] = grpc;
        }
    }

    #[cfg(feature = "test-util")]
    pub(super) fn observed_grpc(&self, path: &str) -> bool {
        Method::for_route("POST", path)
            .is_some_and(|method| self.lock().observed_grpc[method as usize])
    }

    fn failure(
        &self,
        generation: u64,
        method: Method,
        handshake: bool,
        interval: Duration,
    ) -> bool {
        let mut h = self.lock();
        if h.generation != generation {
            return h.fallback.is_some();
        }
        let count = if handshake {
            &mut h.handshakes
        } else {
            &mut h.protocols[method as usize]
        };
        *count = count.saturating_add(1);
        if *count >= 3 && h.fallback.is_none() {
            h.fallback = Some((
                if handshake { Method::CheckIn } else { method },
                Instant::now() + interval,
            ));
            h.generation = h.generation.wrapping_add(1);
            tracing::warn!(
                event = "comms.grpc.protocol_failure",
                ?method,
                handshake,
                "using authenticated HTTPS fallback"
            );
        }
        h.fallback.is_some()
    }

    fn complete(&self, generation: u64, method: Method, probe: bool) {
        let mut h = self.lock();
        if h.generation != generation {
            return;
        }
        if probe {
            *h = History {
                generation: h.generation.wrapping_add(1),
                ..History::default()
            };
            tracing::info!(
                event = "comms.grpc.restored",
                ?method,
                "gRPC probe received a complete response"
            );
        } else {
            h.protocols[method as usize] = 0;
        }
    }

    pub(super) async fn request(
        &self,
        client: &Client,
        verb: &str,
        path: &str,
        body: Option<&[u8]>,
        max_body: usize,
        deadline: &mut Instant,
    ) -> Option<Result<Response, TransportError>> {
        let interval = client.grpc_retry();
        let method = Method::for_route(verb, path)?;
        if matches!(method, Method::UploadEvents | Method::UploadInventory)
            && client.uploads_paused()
        {
            return Some(Err(TransportError::Deferred));
        }
        let (generation, probe) = {
            let mut h = self.lock();
            let probe = if let Some((trigger, due)) = &mut h.fallback {
                if Instant::now() < *due {
                    return None;
                }
                *due = Instant::now() + interval;
                Some(*trigger)
            } else {
                None
            };
            (h.generation, probe)
        };
        let target = probe.unwrap_or(method);
        // A failed handshake cannot have submitted a report or consumed commands.
        // Try up to three handshakes within the caller's overall network deadline.
        for _ in 0..3 {
            let handshake_deadline = (*deadline).min(Instant::now() + Duration::from_secs(8));
            let channel = match tokio::time::timeout_at(handshake_deadline, client.grpc_channel())
                .await
                .unwrap_or(Err(TransportError::Timeout))
            {
                Ok(channel) => channel,
                Err(TransportError::PinMismatch) => return Some(Err(TransportError::PinMismatch)),
                Err(_) if self.failure(generation, target, true, interval) => return None,
                Err(_) => continue,
            };
            {
                let mut h = self.lock();
                if h.generation == generation {
                    h.handshakes = 0;
                }
            }
            let replay = target != method;
            let pauses = Arc::new(Pacing::default());
            let call = unary(
                client,
                channel,
                Unary {
                    method: target,
                    path,
                    body: if replay { None } else { body },
                    max_body,
                    probe: replay,
                },
                &pauses,
            );
            let (framed, result) = pauses
                .wait(call, deadline)
                .await
                .unwrap_or((false, Err(TransportError::Timeout)));
            if client.uploads_paused()
                && matches!(target, Method::UploadEvents | Method::UploadInventory)
            {
                return Some(Err(TransportError::Deferred));
            }
            if !framed {
                if self.failure(generation, target, false, interval) {
                    return None;
                }
                return Some(Err(TransportError::Protocol(format!(
                    "incomplete {target:?} gRPC response"
                ))));
            }
            self.complete(generation, target, probe.is_some());
            if replay {
                // A read-only probe of a different method carries no device work.
                // Send the triggering heartbeat over HTTPS during this round.
                return None;
            }
            if result.as_ref().is_ok_and(|r| r.status == 501) {
                // A version-compatible server can expose an older HTTP endpoint
                // before implementing this protobuf method. Its status was complete.
                return None;
            }
            return Some(result);
        }
        None
    }
}

fn status_present(headers: &HeaderMap) -> bool {
    headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u8>().ok())
        .is_some_and(|n| n <= 16)
}

#[derive(Default)]
struct Pacing {
    // Accumulate only time waiting for the device-wide byte budget.
    paused: Mutex<(Duration, Option<Instant>)>,
}

impl Pacing {
    fn elapsed(&self) -> Duration {
        let (total, active) = *self.paused.lock().unwrap_or_else(|e| e.into_inner());
        total + active.map_or(Duration::ZERO, |t| t.elapsed())
    }

    async fn chunk(&self, client: &Client, remaining: usize) -> Result<usize, TransportError> {
        self.paused.lock().unwrap_or_else(|e| e.into_inner()).1 = Some(Instant::now());
        let _active = ActivePause(self);
        client.upload_chunk(remaining).await
    }

    async fn wait<T>(&self, call: impl Future<Output = T>, deadline: &mut Instant) -> Option<T> {
        tokio::pin!(call);
        loop {
            let until = *deadline + self.elapsed();
            tokio::select! {
                result = &mut call => {
                    *deadline += self.elapsed();
                    return Some(result);
                }
                () = tokio::time::sleep_until(until) => {
                    if Instant::now() >= *deadline + self.elapsed() {
                        return None;
                    }
                }
            }
        }
    }
}

// Closing an HTTP/2 body cancels its pending byte reservation. Resume the
// network deadline even if the peer never sends the response afterwards.
struct ActivePause<'a>(&'a Pacing);
impl Drop for ActivePause<'_> {
    fn drop(&mut self) {
        let mut state = self.0.paused.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(start) = state.1.take() {
            state.0 += start.elapsed();
        }
    }
}

// Throttle bytes from the actual encoded protobuf frame. One bounded channel
// provides backpressure; dropping the request stops waiting for the limiter.
fn paced_body(
    mut source: tonic::body::Body,
    client: Client,
    pauses: Arc<Pacing>,
) -> tonic::body::Body {
    use http_body::Frame;
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(frame) = source.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            };
            match frame.into_data() {
                Ok(mut data) => {
                    while !data.is_empty() {
                        let count = tokio::select! {
                            () = tx.closed() => return,
                            result = pauses.chunk(&client, data.len()) => match result {
                                Ok(count) => count,
                                Err(_) => {
                                    let _ = tx.send(Err(tonic::Status::cancelled("upload deferred"))).await;
                                    return;
                                }
                            }
                        };
                        if tx
                            .send(Ok(Frame::data(data.split_to(count))))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                Err(frame) => {
                    if tx.send(Ok(frame)).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    tonic::body::Body::new(http_body_util::StreamBody::new(
        tokio_stream::wrappers::ReceiverStream::new(rx),
    ))
}

struct Unary<'a> {
    method: Method,
    path: &'a str,
    body: Option<&'a [u8]>,
    max_body: usize,
    probe: bool,
}

async fn unary(
    client: &Client,
    channel: tonic::transport::Channel,
    request: Unary<'_>,
    pauses: &Arc<Pacing>,
) -> (bool, Result<Response, TransportError>) {
    let Unary {
        method,
        path,
        body,
        max_body,
        probe,
    } = request;
    let complete = Arc::new(AtomicBool::new(false));
    let bulk = matches!(method, Method::UploadEvents | Method::UploadInventory) && !probe;
    let checked = channel
        .map_request({
            let client = client.clone();
            let pauses = Arc::clone(pauses);
            move |req: tonic::codegen::http::Request<tonic::body::Body>| {
                req.map(|body| {
                    if bulk {
                        paced_body(body, client.clone(), Arc::clone(&pauses))
                    } else {
                        body
                    }
                })
            }
        })
        .map_response({
            let complete = Arc::clone(&complete);
            move |response: HttpResponse<tonic::body::Body>| {
                let complete = Arc::clone(&complete);
                let grpc = response.version() == Version::HTTP_2
                    && response.status().as_u16() == 200
                    && response
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.split(';').next())
                        .is_some_and(|v| {
                            matches!(v, "application/grpc" | "application/grpc+proto")
                        });
                if grpc && status_present(response.headers()) {
                    complete.store(true, Ordering::Release);
                }
                response.map(move |body| {
                    body.map_frame(move |frame| {
                        if grpc && frame.trailers_ref().is_some_and(status_present) {
                            complete.store(true, Ordering::Release);
                        }
                        frame
                    })
                })
            }
        });
    let mut rpc = grpc::agent_service_client::AgentServiceClient::new(checked)
        .max_decoding_message_size(max_body.saturating_add(16))
        .max_encoding_message_size(if bulk {
            comms::compression::MAX_UPLOAD + 16
        } else {
            comms::MAX_CHECKIN_BODY
        });
    let mut response = Response {
        status: 200,
        body: Vec::new(),
        retry_after: None,
        accepts_zstd: false,
        summary_chain: false,
        class_modes: false,
        push: false,
    };
    let answer = match method {
        Method::CheckIn => {
            let report = if probe {
                grpc::CheckInReport::default()
            } else {
                match serde_json::from_slice(body.unwrap_or_default()) {
                    Ok(report) => report,
                    Err(e) => return (true, Err(TransportError::Protocol(e.to_string()))),
                }
            };
            let mut req = tonic::Request::new(report);
            // ImageOrigin formats only a UUID or the fixed unregistered token.
            if let Some(origin) = client.origin
                && let Ok(value) = origin.to_string().parse()
            {
                req.metadata_mut().insert(comms::IMAGE_ORIGIN_HEADER, value);
            }
            if client.uploads_paused() {
                req.metadata_mut().insert(
                    "palisade-defer-uploads",
                    tonic::metadata::MetadataValue::from_static("1"),
                );
            }
            if probe {
                req.metadata_mut().insert(
                    "palisade-probe",
                    tonic::metadata::MetadataValue::from_static("1"),
                );
            }
            rpc.check_in(req).await.map(|reply| {
                response.push = reply
                    .metadata()
                    .get("palisade-push")
                    .is_some_and(|v| v == "grpc");
                response.class_modes = reply
                    .metadata()
                    .get(comms::CLASS_MODES_HEADER)
                    .is_some_and(|v| v == comms::CLASS_MODES_VERSION);
                response.summary_chain = reply
                    .metadata()
                    .get(comms::ingest::summary_chain::HEADER)
                    .is_some_and(|v| v == comms::ingest::summary_chain::VERSION);
                response.accepts_zstd = reply
                    .metadata()
                    .get("palisade-upload")
                    .is_some_and(|v| v == "zstd");
                serde_json::to_vec(reply.get_ref())
                    .map_err(|e| TransportError::Protocol(e.to_string()))
            })
        }
        Method::UploadEvents | Method::UploadInventory => {
            let limit = if method == Method::UploadEvents {
                comms::ingest::MAX_EVENTS_BODY
            } else {
                comms::inventory::MAX_INVENTORY_BODY
            };
            let clear = body.unwrap_or_default();
            if clear.len() > limit {
                return (
                    true,
                    Err(TransportError::Protocol("upload too large".into())),
                );
            }
            let encoded = client
                .supports_zstd()
                .then(|| comms::compression::encode(clear, limit))
                .flatten();
            let batch = grpc::UploadBatch {
                body: Some(encoded.map_or_else(
                    || grpc::upload_batch::Body::CanonicalJson(clear.to_vec()),
                    grpc::upload_batch::Body::ZstdJson,
                )),
            };
            let mut req = tonic::Request::new(batch);
            if probe {
                req.metadata_mut().insert(
                    "palisade-probe",
                    tonic::metadata::MetadataValue::from_static("1"),
                );
            }
            if method == Method::UploadEvents {
                rpc.upload_events(req).await.map(|r| {
                    serde_json::to_vec(r.get_ref())
                        .map_err(|e| TransportError::Protocol(e.to_string()))
                })
            } else {
                rpc.upload_inventory(req).await.map(|r| {
                    serde_json::to_vec(r.get_ref())
                        .map_err(|e| TransportError::Protocol(e.to_string()))
                })
            }
        }
        Method::GetPolicy => {
            let mut req = tonic::Request::new(grpc::PolicyRequest {});
            if probe {
                req.metadata_mut().insert(
                    "palisade-probe",
                    tonic::metadata::MetadataValue::from_static("1"),
                );
            }
            rpc.get_policy(req)
                .await
                .map(|r| Ok(r.into_inner().envelope))
        }
        Method::GetPolicyDelta => {
            let base = path
                .split_once("?base=")
                .and_then(|(_, s)| s.parse::<Sha256Hex>().ok());
            let mut req = tonic::Request::new(grpc::DeltaRequest {
                base_sha256: base.map_or_else(Vec::new, |h| h.as_bytes().to_vec()),
            });
            if probe {
                req.metadata_mut().insert(
                    "palisade-probe",
                    tonic::metadata::MetadataValue::from_static("1"),
                );
            }
            rpc.get_policy_delta(req)
                .await
                .map(|r| Ok(r.into_inner().envelope))
        }
        Method::GetCommands => {
            let mut req = tonic::Request::new(grpc::CommandRequest {});
            if probe {
                req.metadata_mut().insert(
                    "palisade-probe",
                    tonic::metadata::MetadataValue::from_static("1"),
                );
            }
            rpc.get_commands(req).await.map(|r| {
                serde_json::to_vec(r.get_ref()).map_err(|e| TransportError::Protocol(e.to_string()))
            })
        }
        Method::AckCommands => {
            let batch = if probe {
                grpc::CommandAckBatch::default()
            } else {
                match serde_json::from_slice(body.unwrap_or_default()) {
                    Ok(batch) => batch,
                    Err(e) => return (true, Err(TransportError::Protocol(e.to_string()))),
                }
            };
            let mut req = tonic::Request::new(batch);
            if probe {
                req.metadata_mut().insert(
                    "palisade-probe",
                    tonic::metadata::MetadataValue::from_static("1"),
                );
            }
            rpc.ack_commands(req).await.map(|r| {
                serde_json::to_vec(r.get_ref()).map_err(|e| TransportError::Protocol(e.to_string()))
            })
        }
    };
    let framed = complete.load(Ordering::Acquire);
    match answer {
        Ok(Ok(data)) if data.len() <= max_body => response.body = data,
        Ok(Ok(_)) => {
            return (
                framed,
                Err(TransportError::Protocol("gRPC response too large".into())),
            );
        }
        Ok(Err(error)) => return (framed, Err(error)),
        Err(status) => {
            response.status = match status.code() {
                tonic::Code::Unimplemented => 501,
                tonic::Code::InvalidArgument => 400,
                tonic::Code::Unauthenticated => 401,
                tonic::Code::PermissionDenied => 403,
                tonic::Code::NotFound => 404,
                tonic::Code::ResourceExhausted => 429,
                tonic::Code::Unavailable => 503,
                _ => 500,
            };
            response.retry_after = status
                .metadata()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse().ok());
            response.body = status.details().iter().copied().take(max_body).collect();
        }
    }
    (framed, Ok(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_healthy_calls_do_not_mask_a_method_with_broken_trailers() {
        let selection = Selection::default();
        let interval = Duration::from_secs(900);
        for failure in 1..=3 {
            assert_eq!(
                selection.failure(0, Method::GetPolicy, false, interval),
                failure == 3
            );
            selection.complete(0, Method::CheckIn, false);
        }
        let (trigger, due) = selection.lock().fallback.unwrap();
        assert_eq!(trigger, Method::GetPolicy);
        assert!(due > Instant::now() + Duration::from_secs(899));
        // An in-flight successful response from before the transition cannot restore gRPC.
        selection.complete(0, Method::GetPolicy, true);
        assert!(selection.lock().fallback.is_some());
        selection.complete(1, Method::GetPolicy, true);
        assert!(selection.lock().fallback.is_none());
        assert!(!selection.failure(2, Method::GetPolicy, false, interval));
    }

    #[test]
    fn three_connection_failures_across_methods_switch_and_probe_the_heartbeat() {
        let selection = Selection::default();
        let interval = Duration::from_secs(900);
        assert!(!selection.failure(0, Method::GetPolicy, true, interval));
        assert!(!selection.failure(0, Method::GetPolicyDelta, true, interval));
        assert!(selection.failure(0, Method::CheckIn, true, interval));
        assert_eq!(selection.lock().fallback.unwrap().0, Method::CheckIn);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_paced_upload_resumes_the_network_deadline() {
        let pauses = Arc::new(Pacing::default());
        let copy = Arc::clone(&pauses);
        let waiter = tokio::spawn(async move {
            copy.paused.lock().unwrap().1 = Some(Instant::now());
            let _active = ActivePause(&copy);
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(40)).await;
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert_eq!(pauses.elapsed(), Duration::from_secs(40));
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(pauses.elapsed(), Duration::from_secs(40));
    }

    #[test]
    fn an_application_refusal_is_a_valid_trailer_and_missing_status_is_not() {
        let mut headers = HeaderMap::new();
        assert!(!status_present(&headers));
        for status in ["0", "3", "7", "14", "16"] {
            headers.insert("grpc-status", status.parse().unwrap());
            assert!(status_present(&headers));
        }
        for status in ["17", "garbage", ""] {
            headers.insert("grpc-status", status.parse().unwrap());
            assert!(!status_present(&headers));
        }
    }

    #[test]
    fn get_commands_and_ack_commands_switch_after_three_failures_and_recover() {
        let selection = Selection::default();
        let interval = Duration::from_secs(900);
        assert!(selection.primary());
        assert!(!selection.failure(0, Method::GetCommands, false, interval));
        assert!(!selection.failure(0, Method::GetCommands, false, interval));
        assert!(selection.primary());
        // Application-level complete response resets the method counter.
        selection.complete(0, Method::GetCommands, false);
        assert!(!selection.failure(0, Method::GetCommands, false, interval));
        assert!(!selection.failure(0, Method::GetCommands, false, interval));
        assert!(selection.failure(0, Method::GetCommands, false, interval));
        assert!(!selection.primary());
        assert_eq!(selection.lock().fallback.unwrap().0, Method::GetCommands);
        // Probe completion restores gRPC primary transport and resets counters.
        selection.complete(1, Method::GetCommands, true);
        assert!(selection.primary());
    }
}
