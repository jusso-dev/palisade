//! Certificate-scoped nudge stream. Payloads are fetched on authenticated routes.
use std::sync::Arc;

use palisade_proto::comms::grpc::{
    Nudge, Subscribe, agent_service_server::AgentService, nudge::Kind,
};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use super::EnrolService;
use crate::http::ClientCert;

pub(super) struct Service(pub Arc<EnrolService>);

#[tonic::async_trait]
impl AgentService for Service {
    type StreamPushStream = ReceiverStream<Result<Nudge, Status>>;

    async fn stream_push(
        &self,
        request: Request<Subscribe>,
    ) -> Result<Response<Self::StreamPushStream>, Status> {
        let svc = Arc::clone(&self.0);
        let cert = request.extensions().get::<ClientCert>().cloned();
        let device = svc
            .device(cert.as_ref())
            .map_err(|_| Status::unauthenticated("device certificate required"))?;
        let mut publications = svc
            .store
            .publications()
            .ok_or_else(|| Status::unavailable("store does not support subscriptions"))?;
        let mut commands = svc.command_nudges.subscribe();
        let requested = request.into_inner();
        if !matches!(requested.bundle_sha256.len(), 0 | 32) {
            return Err(Status::invalid_argument("bundle hash must be SHA-256"));
        }
        let (tx, rx) = mpsc::channel(1);
        // Subscribe before reading the current publication so a concurrent publish
        // is either visible here or already queued in the broadcast receiver.
        if let Some(policy) = svc.store.published(device.tenant, device.group)
            && (Some(policy.version) != requested.policy_version
                || policy.bundle_hash.as_bytes().as_slice() != requested.bundle_sha256)
        {
            let _ = tx.try_send(Ok(Nudge {
                kind: Kind::PolicyAvailable as i32,
            }));
        }
        tokio::spawn(async move {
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
