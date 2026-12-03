//! One local ticket request per inbox item, committed with its audit record.
use super::{DevInbox, Item, Status, StoreError, Timestamp, triage_status};
use crate::inbox::{
    Action, TicketDelivery, TicketRequest, TriageError, check_actor, check_reason, entry,
};
use serde_json::{Value, json};

pub(super) async fn request(
    s: &DevInbox,
    mut item: Item,
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
    preview: bool,
) -> Value {
    let id = item.id;
    let result =
        |item: Item| json!({"id": id, "status": if preview { 200 } else { 202 }, "item": item});
    let invalid = |error: TriageError| json!({"id": id, "status": triage_status(&error).as_u16(), "detail": error.to_string()});
    let actor = match check_actor(actor) {
        Ok(actor) => actor,
        Err(error) => return invalid(error),
    };
    if let Err(error) = check_reason(reason, false) {
        return invalid(error);
    }
    if item.ticket_request.is_some() {
        return result(item);
    }
    if item.status == Status::Resolved {
        return invalid(TriageError::Transition {
            from: item.status,
            action: "open_ticket",
        });
    }
    let audit = entry(
        &item,
        now,
        actor,
        Action::TicketRequested,
        reason,
        Some(item.status),
    );
    item.ticket_request = Some(TicketRequest {
        requested_by: audit.actor.clone(),
        requested_at: now,
        reason: audit.reason.clone(),
        delivery: TicketDelivery::Unavailable,
    });
    if preview {
        return result(item);
    }
    let saved = match s.inbox.commit(s.tenant, vec![item], vec![audit]).await {
        Ok(mut saved) => saved
            .pop()
            .ok_or_else(|| StoreError::Database("missing saved inbox item".into())),
        // Concurrent requests share the first committed result. Other changes need a retry.
        Err(StoreError::Stale(_)) => match s.inbox.item(s.tenant, id).await {
            Ok(Some(current))
                if current.group == Some(s.group) && current.ticket_request.is_some() =>
            {
                Ok(current)
            }
            Ok(_) => {
                return json!({"id": id, "status": 409, "detail": "inbox item changed; retry the request"});
            }
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    match saved {
        Ok(item) => result(item),
        Err(error) => {
            tracing::error!(%error, "could not store the inbox ticket request");
            json!({"id": id, "status": 500, "detail": "could not store the inbox ticket request"})
        }
    }
}
