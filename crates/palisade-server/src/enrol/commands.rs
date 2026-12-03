//! Signed server commands queue and handlers (`GetCommands` / `AckCommands`, #62).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use palisade_proto::comms::ErrorCode;
use palisade_proto::comms::commands::{
    CommandAck, CommandAckBatch, CommandAckReceipt, CommandBatch, CommandEnvelope,
    MAX_COMMANDS_BODY, MAX_COMMANDS_PER_BATCH,
};
use palisade_proto::events::{BoundedVec, HostId, TenantId, Uuid7};

use super::{EnrolService, json_response, refuse};
use crate::http::ClientCert;

/// Maximum pending signed commands retained per device.
const MAX_PENDING_PER_DEVICE: usize = 64;
/// Maximum historical acknowledgements retained per device in memory.
const MAX_ACKS_PER_DEVICE: usize = 256;

#[derive(Default)]
struct DeviceCommands {
    pending: VecDeque<(Uuid7, CommandEnvelope)>,
    acks: VecDeque<CommandAck>,
}

/// In-memory queue of signed server commands and recorded acknowledgements,
/// isolated strictly by `(TenantId, HostId)`.
#[derive(Default)]
pub struct CommandStore {
    inner: Mutex<BTreeMap<(TenantId, HostId), DeviceCommands>>,
}

impl std::fmt::Debug for CommandStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandStore").finish_non_exhaustive()
    }
}

impl CommandStore {
    /// Queues a signed command envelope for `(tenant, device)`.
    pub fn enqueue(
        &self,
        tenant: TenantId,
        device: HostId,
        command_id: Uuid7,
        envelope: CommandEnvelope,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry((tenant, device)).or_default();
        if entry.pending.len() >= MAX_PENDING_PER_DEVICE {
            entry.pending.pop_front();
        }
        entry.pending.push_back((command_id, envelope));
    }

    /// Returns up to [`MAX_COMMANDS_PER_BATCH`] pending signed commands for
    /// `(tenant, device)`. Commands stay pending until explicitly acknowledged.
    #[must_use]
    pub fn pending(&self, tenant: TenantId, device: HostId) -> CommandBatch {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let items: Vec<CommandEnvelope> = guard
            .get(&(tenant, device))
            .map(|entry| {
                entry
                    .pending
                    .iter()
                    .take(MAX_COMMANDS_PER_BATCH)
                    .map(|(_, env)| env.clone())
                    .collect()
            })
            .unwrap_or_default();
        CommandBatch {
            commands: BoundedVec::new(items).unwrap_or_default(),
        }
    }

    /// Records acknowledgements for `(tenant, device)` and removes matched
    /// commands from the pending queue.
    #[must_use]
    pub fn acknowledge(
        &self,
        tenant: TenantId,
        device: HostId,
        batch: &CommandAckBatch,
    ) -> CommandAckReceipt {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry((tenant, device)).or_default();
        let mut acknowledged = 0u32;
        let mut unknown = 0u32;
        for ack in batch.acks.iter() {
            if let Some(pos) = entry
                .pending
                .iter()
                .position(|(id, _)| *id == ack.command_id)
            {
                entry.pending.remove(pos);
                acknowledged = acknowledged.saturating_add(1);
                if entry.acks.len() >= MAX_ACKS_PER_DEVICE {
                    entry.acks.pop_front();
                }
                entry.acks.push_back(ack.clone());
            } else {
                unknown = unknown.saturating_add(1);
            }
        }
        CommandAckReceipt {
            acknowledged,
            unknown,
        }
    }

    /// Returns recorded acknowledgements for `(tenant, device)`.
    #[must_use]
    pub fn acks(&self, tenant: TenantId, device: HostId) -> Vec<CommandAck> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(&(tenant, device))
            .map(|entry| entry.acks.iter().cloned().collect())
            .unwrap_or_default()
    }
}

pub(super) async fn get_commands(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let batch = svc.signed_commands.pending(device.tenant, device.device);
    json_response(&batch)
}

pub(super) async fn ack_commands(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > MAX_COMMANDS_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(batch) = serde_json::from_slice::<CommandAckBatch>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let receipt = svc
        .signed_commands
        .acknowledge(device.tenant, device.device, &batch);
    tracing::info!(
        event = "agent.commands.acked",
        device = %device.device.0,
        acknowledged = receipt.acknowledged,
        unknown = receipt.unknown,
        "command acknowledgements recorded"
    );
    json_response(&receipt)
}
