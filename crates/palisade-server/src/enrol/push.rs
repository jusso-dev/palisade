//! Certificate-scoped nudge stream. Payloads are fetched on authenticated routes.
use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{Extension, State},
};
use palisade_proto::comms::grpc::{
    CheckInReply, CheckInReport, CommandAckBatch, CommandAckReceipt, CommandBatch, CommandRequest,
    DeltaRequest, Nudge, PolicyRequest, SignedPolicy, Subscribe,
    agent_service_server::AgentService, nudge::Kind,
};
use palisade_proto::comms::{
    self,
    grpc::{EventReceipt, InventoryReceipt, UploadBatch, upload_batch},
};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, metadata::MetadataValue};

use super::EnrolService;
use crate::http::{ClientCert, Peer};

/// How often an idle push stream re-checks enrolment/revocation state so
/// streams belonging to revoked devices close promptly even without broadcasts.
const REVOCATION_RECHECK_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) struct Service(pub Arc<EnrolService>);

#[tonic::async_trait]
impl AgentService for Service {
    type StreamPushStream = ReceiverStream<Result<Nudge, Status>>;

    async fn check_in(
        &self,
        request: Request<CheckInReport>,
    ) -> Result<Response<CheckInReply>, Status> {
        self.authenticate_probe(&request).await?;
        let cert = request
            .extensions()
            .get::<ClientCert>()
            .cloned()
            .map(Extension);
        let peer = request.extensions().get::<Peer>().copied().map(Extension);
        let headers = request.metadata().clone().into_headers();
        let body = serde_json::to_vec(&request.into_inner())
            .map_err(|_| Status::invalid_argument("invalid check-in report"))?;
        let reply =
            super::check_in(State(Arc::clone(&self.0)), cert, peer, headers, body.into()).await;
        let mut response = Self::receipt(reply, palisade_proto::comms::MAX_CHECKIN_BODY).await?;
        response
            .metadata_mut()
            .insert("palisade-push", MetadataValue::from_static("grpc"));
        response
            .metadata_mut()
            .insert("palisade-upload", MetadataValue::from_static("zstd"));
        response.metadata_mut().insert(
            comms::CLASS_MODES_HEADER,
            MetadataValue::from_static(comms::CLASS_MODES_VERSION),
        );
        response.metadata_mut().insert(
            comms::ingest::summary_chain::HEADER,
            MetadataValue::from_static(comms::ingest::summary_chain::VERSION),
        );
        Ok(response)
    }

    async fn get_policy(
        &self,
        request: Request<PolicyRequest>,
    ) -> Result<Response<SignedPolicy>, Status> {
        self.authenticate_probe(&request).await?;
        self.published(request.extensions().get::<ClientCert>(), None)
            .await
    }

    async fn get_policy_delta(
        &self,
        request: Request<DeltaRequest>,
    ) -> Result<Response<SignedPolicy>, Status> {
        self.authenticate_probe(&request).await?;
        let bytes = request
            .get_ref()
            .base_sha256
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("bundle hash must be SHA-256"))?;
        self.published(
            request.extensions().get::<ClientCert>(),
            Some(palisade_proto::events::Sha256Hex::from_bytes(bytes)),
        )
        .await
    }

    async fn upload_events(
        &self,
        request: Request<UploadBatch>,
    ) -> Result<Response<EventReceipt>, Status> {
        let (cert, body) = self.batch(request, comms::ingest::MAX_EVENTS_BODY).await?;
        let reply = super::ingest_events(State(Arc::clone(&self.0)), cert, body).await;
        Self::receipt(reply, comms::ingest::MAX_ACK_BODY).await
    }

    async fn upload_inventory(
        &self,
        request: Request<UploadBatch>,
    ) -> Result<Response<InventoryReceipt>, Status> {
        let (cert, body) = self
            .batch(request, comms::inventory::MAX_INVENTORY_BODY)
            .await?;
        let reply = super::inventory::ingest(State(Arc::clone(&self.0)), cert, body).await;
        Self::receipt(reply, comms::inventory::MAX_INVENTORY_REPLY).await
    }

    async fn get_commands(
        &self,
        request: Request<CommandRequest>,
    ) -> Result<Response<CommandBatch>, Status> {
        self.authenticate_probe(&request).await?;
        let cert = request
            .extensions()
            .get::<ClientCert>()
            .cloned()
            .map(Extension);
        let reply = super::commands::get_commands(State(Arc::clone(&self.0)), cert).await;
        Self::receipt(reply, comms::commands::MAX_COMMANDS_BODY).await
    }

    async fn ack_commands(
        &self,
        request: Request<CommandAckBatch>,
    ) -> Result<Response<CommandAckReceipt>, Status> {
        self.authenticate_probe(&request).await?;
        let cert = request
            .extensions()
            .get::<ClientCert>()
            .cloned()
            .map(Extension);
        let body = serde_json::to_vec(&request.into_inner())
            .map_err(|_| Status::invalid_argument("invalid command ack batch"))?;
        let reply =
            super::commands::ack_commands(State(Arc::clone(&self.0)), cert, body.into()).await;
        Self::receipt(reply, comms::commands::MAX_COMMANDS_BODY).await
    }

    async fn stream_push(
        &self,
        request: Request<Subscribe>,
    ) -> Result<Response<Self::StreamPushStream>, Status> {
        self.stream_push_with_recheck(request, REVOCATION_RECHECK_INTERVAL)
            .await
    }
}

impl Service {
    async fn stream_push_with_recheck(
        &self,
        request: Request<Subscribe>,
        recheck_interval: Duration,
    ) -> Result<Response<<Self as AgentService>::StreamPushStream>, Status> {
        let svc = Arc::clone(&self.0);
        let cert = request.extensions().get::<ClientCert>().cloned();
        let mut device = svc
            .device(cert.as_ref())
            .await
            .map_err(|e| grpc_refusal(e, Status::unauthenticated("device certificate required")))?;
        let requested = request.into_inner();
        if !matches!(requested.bundle_sha256.len(), 0 | 32) {
            return Err(Status::invalid_argument("bundle hash must be SHA-256"));
        }
        // The device counts as `online` while this task holds the stream (#239).
        // Claim the per-device slot before subscribing so excess streams cannot
        // allocate broadcast receivers or tasks.
        let connected = svc
            .push_streams
            .open(device.device)
            .ok_or_else(|| Status::resource_exhausted("too many active push streams for device"))?;
        let mut publications = match svc.policy_store() {
            super::DeviceStore::Postgres(_) => svc.policy_nudges.subscribe(),
            super::DeviceStore::Local(store) => store
                .publications()
                .ok_or_else(|| Status::unavailable("store does not support subscriptions"))?,
        };
        let mut commands = svc.command_nudges.subscribe();
        let (tx, rx) = mpsc::channel(1);
        // Subscribe before reading the current publication so a concurrent publish
        // is either visible here or already queued in the broadcast receiver.
        if let Some((version, hash)) = svc
            .policy_head(&device)
            .await
            .map_err(|_| Status::unavailable("policy store unavailable"))?
            && (Some(version) != requested.policy_version
                || hash.as_bytes().as_slice() != requested.bundle_sha256)
        {
            let _ = tx.try_send(Ok(Nudge {
                kind: Kind::PolicyAvailable as i32,
            }));
        }
        tokio::spawn(async move {
            let _connected = connected;
            let mut recheck = tokio::time::interval_at(
                tokio::time::Instant::now() + recheck_interval,
                recheck_interval,
            );
            recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let kind = tokio::select! {
                    () = tx.closed() => return,
                    _ = recheck.tick() => {
                        match svc.device(cert.as_ref()).await {
                            Ok(d) if d.tenant == device.tenant => {
                                device.group = d.group;
                                continue;
                            }
                            _ => return,
                        }
                    }
                    change = publications.recv() => match change {
                        Ok((tenant, id)) if tenant == device.tenant && (id == device.group || id == device.device.0) => Kind::PolicyAvailable,
                        Err(broadcast::error::RecvError::Lagged(_)) => Kind::PolicyAvailable,
                        Err(broadcast::error::RecvError::Closed) => return,
                        _ => continue,
                    },
                    change = commands.recv() => match change {
                        Ok((tenant, host)) if tenant == device.tenant && host == device.device => Kind::CommandAvailable,
                        Err(broadcast::error::RecvError::Lagged(_)) => Kind::CommandAvailable,
                        Err(broadcast::error::RecvError::Closed) => return,
                        _ => continue,
                    }
                };
                // It may be in another group by now, or not enrolled any more.
                match svc.device(cert.as_ref()).await {
                    Ok(d) if d.tenant == device.tenant => device.group = d.group,
                    _ => return,
                }
                // A full slot already tells the agent to do the same check-in.
                let _ = tx.try_send(Ok(Nudge { kind: kind as i32 }));
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
    async fn receipt<T: serde::de::DeserializeOwned>(
        reply: axum::response::Response,
        limit: usize,
    ) -> Result<Response<T>, Status> {
        let (parts, body) = reply.into_parts();
        let body = axum::body::to_bytes(body, limit)
            .await
            .map_err(|_| Status::resource_exhausted("reply too large"))?;
        if !parts.status.is_success() {
            let code = match parts.status.as_u16() {
                400 => tonic::Code::InvalidArgument,
                401 => tonic::Code::Unauthenticated,
                403 => tonic::Code::PermissionDenied,
                413 | 429 => tonic::Code::ResourceExhausted,
                503 => tonic::Code::Unavailable,
                _ => tonic::Code::Internal,
            };
            let mut refusal = Status::with_details(code, "device request refused", body);
            if let Some(value) = parts
                .headers
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u32>().ok())
            {
                refusal.metadata_mut().insert("retry-after", value.into());
            }
            return Err(refusal);
        }
        let message =
            serde_json::from_slice(&body).map_err(|_| Status::internal("invalid device reply"))?;
        Ok(Response::new(message))
    }

    async fn batch(
        &self,
        request: Request<UploadBatch>,
        limit: usize,
    ) -> Result<(Option<Extension<ClientCert>>, Bytes), Status> {
        self.authenticate_probe(&request).await?;
        let cert = request.extensions().get::<ClientCert>().cloned();
        self.0
            .device(cert.as_ref())
            .await
            .map_err(|e| grpc_refusal(e, Status::unauthenticated("device certificate required")))?;
        let clear = match request.into_inner().body {
            Some(upload_batch::Body::CanonicalJson(bytes)) if bytes.len() <= limit => bytes,
            Some(upload_batch::Body::ZstdJson(bytes)) => {
                tokio::task::spawn_blocking(move || comms::compression::decode(&bytes, limit))
                    .await
                    .map_err(|_| Status::internal("upload decompression task failed"))?
                    .map_err(|_| Status::invalid_argument("invalid bounded zstd upload"))?
            }
            Some(_) => return Err(Status::resource_exhausted("upload too large")),
            None => return Err(Status::invalid_argument("upload body required")),
        };
        Ok((cert.map(Extension), clear.into()))
    }

    // A structurally valid application status proves that this specific RPC
    // survives the proxy, without consuming queued work or touching check-in time.
    async fn authenticate_probe<T: Sync>(&self, request: &Request<T>) -> Result<(), Status> {
        if request
            .metadata()
            .get("palisade-probe")
            .is_some_and(|v| v == "1")
        {
            self.0
                .device(request.extensions().get::<ClientCert>())
                .await
                .map_err(|e| {
                    grpc_refusal(e, Status::unauthenticated("device certificate required"))
                })?;
            return Err(Status::invalid_argument("probe received"));
        }
        Ok(())
    }

    async fn published(
        &self,
        cert: Option<&ClientCert>,
        base: Option<palisade_proto::events::Sha256Hex>,
    ) -> Result<Response<SignedPolicy>, Status> {
        let device = self.0.device(cert).await.map_err(|e| {
            grpc_refusal(e, Status::permission_denied("device certificate refused"))
        })?;
        let published = self
            .0
            .device_bundle(&device, base)
            .await
            .map_err(|_| Status::unavailable("policy store unavailable"))?
            .ok_or_else(|| Status::not_found("no policy published for this group"))?;
        Ok(Response::new(SignedPolicy {
            envelope: published.envelope.to_vec(),
        }))
    }
}

fn grpc_refusal(refusal: super::Refusal, denied: Status) -> Status {
    match refusal {
        super::Refusal::Unavailable => Status::unavailable("enrolment store unavailable"),
        _ => denied,
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use palisade_proto::events::{DnsName, HostId, TenantId, Timestamp, Uuid7};
    use palisade_proto::pki::FixedClock;
    use palisade_proto::pki::leaf_key::LeafKey;
    use tokio_stream::StreamExt;

    use super::*;
    use crate::enrol::authority::Authority;
    use crate::enrol::connectivity::MAX_STREAMS_PER_DEVICE;
    use crate::enrol::repo::MemoryRepository;
    use crate::enrol::store::{DeviceRecord, EnrolStore as _, MemoryStore};
    use crate::enrol::{EnrolSettings, code};

    struct PushFixture {
        svc: Service,
        enrol: Arc<EnrolService>,
        tenant: TenantId,
        device: HostId,
        cert: ClientCert,
    }

    fn push_fixture() -> PushFixture {
        let now = Timestamp::from_str("2026-11-29T00:00:00.000000Z").unwrap();
        let tenant = TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000aa").unwrap());
        let group = Uuid7::from_str("019a0000-0000-7000-8000-0000000000bb").unwrap();
        let device = HostId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000cc").unwrap());
        let dev =
            Authority::generate(now, &[DnsName::from_str("server.example.test").unwrap()]).unwrap();
        let (leaf_key, _) = LeafKey::generate().unwrap();
        let issued = dev
            .authority
            .issue_device(leaf_key.public_key(), device, tenant, now, 30)
            .unwrap();
        let store = Arc::new(MemoryStore::default());
        store.add_device(DeviceRecord {
            device,
            tenant,
            group,
            key_sha256: leaf_key.public_key().spki_sha256(),
            serial: issued.serial().to_vec(),
            key_protection: comms::KeyProtection::Software,
            hostname: "ws-push-test".to_owned(),
            vdi_clone: false,
            template_id: None,
            enrolled_at: now,
            last_seen: None,
            revoked: false,
            quarantined: false,
            duplicate_suspected: false,
            smbios_uuid: None,
            macs: Vec::new(),
            last_ip: None,
            cert_expires_at: None,
            stale_at: None,
            replaced_by: None,
        });
        let enrol = EnrolService::new(
            store,
            Arc::new(MemoryRepository::default()),
            Arc::new(dev.authority),
            code::Pepper::new(&[7u8; 32]),
            Arc::new(FixedClock(now)),
            EnrolSettings::default(),
        );
        let cert = ClientCert(Arc::from(issued.der().to_vec()));
        PushFixture {
            svc: Service(Arc::clone(&enrol)),
            enrol,
            tenant,
            device,
            cert,
        }
    }

    fn authed_request<T>(msg: T, cert: &ClientCert) -> Request<T> {
        let mut req = Request::new(msg);
        req.extensions_mut().insert(cert.clone());
        req
    }

    #[tokio::test]
    async fn batch_offloads_zstd_decompression_and_enforces_bounds() {
        let f = push_fixture();
        let payload = format!("{{\"events\":[{}]}}", "\"ok\",".repeat(300));
        let encoded =
            comms::compression::encode(payload.as_bytes(), comms::ingest::MAX_EVENTS_BODY).unwrap();

        let req = authed_request(
            UploadBatch {
                body: Some(upload_batch::Body::ZstdJson(encoded)),
            },
            &f.cert,
        );
        let (_, clear) = f
            .svc
            .batch(req, comms::ingest::MAX_EVENTS_BODY)
            .await
            .unwrap();
        assert_eq!(clear.as_ref(), payload.as_bytes());

        // Invalid zstd bytes fail cleanly as InvalidArgument.
        let bad_req = authed_request(
            UploadBatch {
                body: Some(upload_batch::Body::ZstdJson(b"not-valid-zstd".to_vec())),
            },
            &f.cert,
        );
        let err = f
            .svc
            .batch(bad_req, comms::ingest::MAX_EVENTS_BODY)
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Decoded payload exceeding `limit` is refused.
        let big = vec![b'a'; 1024];
        let big_zstd = comms::compression::encode(&big, 2048).unwrap();
        let over_req = authed_request(
            UploadBatch {
                body: Some(upload_batch::Body::ZstdJson(big_zstd)),
            },
            &f.cert,
        );
        let err = f.svc.batch(over_req, 128).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn stream_push_caps_concurrent_streams_per_device() {
        let f = push_fixture();
        let mut streams = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DEVICE {
            let req = authed_request(
                Subscribe {
                    policy_version: None,
                    bundle_sha256: Vec::new(),
                },
                &f.cert,
            );
            streams.push(f.svc.stream_push(req).await.unwrap().into_inner());
        }
        assert!(f.enrol.push_streams.connected(f.device));

        // Opening one more stream beyond MAX_STREAMS_PER_DEVICE fails with ResourceExhausted.
        let extra = authed_request(
            Subscribe {
                policy_version: None,
                bundle_sha256: Vec::new(),
            },
            &f.cert,
        );
        let err = f.svc.stream_push(extra).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);

        // Dropping one stream frees the slot for a new connection.
        streams.pop();
        tokio::task::yield_now().await;
        // Wait briefly for the spawned stream task to observe `tx.closed()` and drop its guard.
        for _ in 0..20 {
            let req = authed_request(
                Subscribe {
                    policy_version: None,
                    bundle_sha256: Vec::new(),
                },
                &f.cert,
            );
            if let Ok(resp) = f.svc.stream_push(req).await {
                streams.push(resp.into_inner());
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(streams.len(), MAX_STREAMS_PER_DEVICE as usize);
        drop(streams);
    }

    #[tokio::test]
    async fn idle_stream_push_terminates_promptly_after_device_revocation() {
        let f = push_fixture();
        let req = authed_request(
            Subscribe {
                policy_version: None,
                bundle_sha256: Vec::new(),
            },
            &f.cert,
        );
        let mut stream = f
            .svc
            .stream_push_with_recheck(req, Duration::from_millis(15))
            .await
            .unwrap()
            .into_inner();
        assert!(f.enrol.push_streams.connected(f.device));

        // Revoke the device with NO policy or command broadcasts fired.
        assert!(f.enrol.revoke_device(f.tenant, f.device).await.unwrap());

        // The idle stream must close on the next periodic re-check tick.
        let next = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("revoked idle stream must terminate promptly");
        assert!(next.is_none(), "expected stream EOF after revocation");
        assert!(
            !f.enrol.push_streams.connected(f.device),
            "device must no longer count as connected once stream closes"
        );
    }
}
