//! Certificate-scoped nudge stream. Payloads are fetched on authenticated routes.
use std::sync::Arc;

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
        let svc = Arc::clone(&self.0);
        let cert = request.extensions().get::<ClientCert>().cloned();
        let device = svc
            .device(cert.as_ref())
            .await
            .map_err(|e| grpc_refusal(e, Status::unauthenticated("device certificate required")))?;
        let mut publications = match svc.policy_store() {
            super::DeviceStore::Postgres(_) => svc.policy_nudges.subscribe(),
            super::DeviceStore::Local(store) => store
                .publications()
                .ok_or_else(|| Status::unavailable("store does not support subscriptions"))?,
        };
        let mut commands = svc.command_nudges.subscribe();
        let requested = request.into_inner();
        if !matches!(requested.bundle_sha256.len(), 0 | 32) {
            return Err(Status::invalid_argument("bundle hash must be SHA-256"));
        }
        let (tx, rx) = mpsc::channel(1);
        // Subscribe before reading the current publication so a concurrent publish
        // is either visible here or already queued in the broadcast receiver.
        if let Some((version, hash)) = svc
            .policy_head(device.tenant, device.group)
            .await
            .map_err(|_| Status::unavailable("policy store unavailable"))?
            && (Some(version) != requested.policy_version
                || hash.as_bytes().as_slice() != requested.bundle_sha256)
        {
            let _ = tx.try_send(Ok(Nudge {
                kind: Kind::PolicyAvailable as i32,
            }));
        }
        // The device counts as `online` while this task holds the stream (#239).
        let connected = svc.push_streams.open(device.device);
        tokio::spawn(async move {
            let _connected = connected;
            loop {
                let kind = tokio::select! {
                    () = tx.closed() => return,
                    change = publications.recv() => match change {
                        Ok((tenant, group)) if tenant == device.tenant && group == device.group => Kind::PolicyAvailable,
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
                if !svc
                    .device(cert.as_ref())
                    .await
                    .is_ok_and(|d| d.group == device.group && d.tenant == device.tenant)
                {
                    return;
                }
                // A full slot already tells the agent to do the same check-in.
                let _ = tx.try_send(Ok(Nudge { kind: kind as i32 }));
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

impl Service {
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
            Some(upload_batch::Body::ZstdJson(bytes)) => comms::compression::decode(&bytes, limit)
                .map_err(|_| Status::invalid_argument("invalid bounded zstd upload"))?,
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
        if device.quarantined {
            let published = self
                .0
                .quarantine_policy(device.tenant, device.group)
                .ok_or_else(|| Status::not_found("quarantine lockdown policy unavailable"))?;
            return Ok(Response::new(SignedPolicy {
                envelope: published.envelope.to_vec(),
            }));
        }
        let envelope = self
            .0
            .policy_bytes(device.tenant, device.group, base)
            .await
            .map_err(|_| Status::unavailable("policy store unavailable"))?
            .ok_or_else(|| Status::not_found("no policy published for this group"))?;
        Ok(Response::new(SignedPolicy {
            envelope: envelope.to_vec(),
        }))
    }
}

fn grpc_refusal(refusal: super::Refusal, denied: Status) -> Status {
    match refusal {
        super::Refusal::Unavailable => Status::unavailable("enrolment store unavailable"),
        _ => denied,
    }
}
