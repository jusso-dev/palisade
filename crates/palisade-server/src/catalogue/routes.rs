//! Authenticated offline catalogue import and tenant review (#78).
use super::{AutoUpdate, BusinessWeight, Override, diff, signed::Release, store::Store};
use crate::problem::Problem;
use crate::token::{TokenStore, VerifiedToken, VerifyRejection};
use axum::extract::State as HttpState;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use palisade_proto::pki::Clock;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

/// Admin-listener routes sharing the catalogue used by recommendation and triage.
#[derive(Clone)]
pub struct Routes {
    /// Tenant-scoped catalogue store.
    pub store: Arc<Store>,
    /// Content keys installed independently of the release.
    pub content_keys: Vec<palisade_proto::pki::PublicKey>,
    /// Verifies the caller's tenant and permissions.
    pub tokens: Arc<dyn TokenStore>,
    /// Token expiry clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl Routes {
    /// Mounts catalogue inspection and compare-and-swap changes.
    pub fn router(self) -> Router {
        Router::new()
            .route("/api/v1/catalogue", get(read))
            .route("/api/v1/catalogue/changes", post(change))
            .with_state(self)
    }

    fn caller(&self, headers: &HeaderMap, scope: &str) -> Result<VerifiedToken, StatusCode> {
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        self.tokens
            .verify_authorization_header(bearer, Some(scope), self.clock.now())
            .map_err(|e| match e {
                VerifyRejection::MissingScope => StatusCode::FORBIDDEN,
                _ => StatusCode::UNAUTHORIZED,
            })
    }
}

fn failed() -> Response {
    Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR).into_response()
}

async fn read(HttpState(s): HttpState<Routes>, headers: HeaderMap) -> Response {
    let caller = match s.caller(&headers, "catalogue:read") {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    match s.store.read(caller.tenant).await {
        Ok(snapshot) => {
            let changes = snapshot
                .state
                .pending
                .as_ref()
                .map(|p| diff(snapshot.state.accepted.as_ref(), p));
            Json(json!({"revision":snapshot.revision,"state":snapshot.state,"changes":changes}))
                .into_response()
        }
        Err(_) => failed(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    revision: i64,
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Stage {
        release: Release,
    },
    Accept,
    SetOverride {
        entry: String,
        value: Override,
    },
    Settings {
        enabled: bool,
        auto_update: AutoUpdate,
        business_weight_percent: Option<BusinessWeight>,
    },
}

async fn change(
    HttpState(s): HttpState<Routes>,
    headers: HeaderMap,
    Json(request): Json<Change>,
) -> Response {
    let caller = match s.caller(&headers, "catalogue:write") {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(mut snapshot) = s.store.read(caller.tenant).await else {
        return failed();
    };
    if snapshot.revision != request.revision {
        return StatusCode::CONFLICT.into_response();
    }
    let state = &mut snapshot.state;
    let result = match request.action {
        Action::Stage { release } => release.stage(state, &s.content_keys).map(Some),
        Action::Accept => state.accept(&caller.created_by).map(Some),
        Action::SetOverride { entry, value } => {
            if !state
                .accepted
                .as_ref()
                .is_some_and(|c| c.entry(&entry).is_some())
            {
                return StatusCode::NOT_FOUND.into_response();
            }
            state.set_override(&entry, value).map(|()| None)
        }
        Action::Settings {
            enabled,
            auto_update,
            business_weight_percent,
        } => {
            if let Some(weight) = business_weight_percent {
                state.business_weight_percent = weight;
            }
            state.enabled = enabled;
            state.auto_update = auto_update;
            Ok(None)
        }
    };
    let changes = match result {
        Ok(log) => log,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"errors":e.0})),
            )
                .into_response();
        }
    };
    match s.store.save(caller.tenant, snapshot).await {
        Ok(Some(revision)) => Json(json!({"revision":revision,"changes":changes})).into_response(),
        Ok(None) => StatusCode::CONFLICT.into_response(),
        Err(_) => failed(),
    }
}
