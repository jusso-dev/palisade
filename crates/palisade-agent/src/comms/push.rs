//! The persistent gRPC nudge stream uses the same pinned identity as check-in.
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use palisade_proto::comms::grpc::{
    Subscribe, agent_service_client::AgentServiceClient, nudge::Kind,
};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::checkin::{backoff, random_unit};
use super::transport::{Client, REQUEST_TIMEOUT};
use crate::policy_cache::PolicyCache;

struct PushConnectedGuard<'a> {
    on_state: Option<&'a (dyn Fn(bool) + Send + Sync)>,
}

impl<'a> PushConnectedGuard<'a> {
    fn enter(on_state: Option<&'a (dyn Fn(bool) + Send + Sync)>) -> Self {
        if let Some(cb) = on_state {
            cb(true);
        }
        Self { on_state }
    }
}

impl Drop for PushConnectedGuard<'_> {
    fn drop(&mut self) {
        if let Some(cb) = self.on_state {
            cb(false);
        }
    }
}

pub(super) async fn listen(
    client: Client,
    cache: Option<Arc<PolicyCache>>,
    nudge: Arc<Notify>,
    rapid: Arc<AtomicBool>,
    on_state: Option<Arc<dyn Fn(bool) + Send + Sync>>,
) {
    let mut failures = 0;
    let mut short_closes = 0;
    let mut degraded = false;
    loop {
        let start = Instant::now();
        let mut delivered = false;
        let active = cache.as_ref().map(|c| c.current());
        let request = Subscribe {
            policy_version: active
                .as_ref()
                .and_then(|a| a.bundle_sha256().map(|_| a.policy_version())),
            bundle_sha256: active
                .as_ref()
                .and_then(|a| a.bundle_sha256())
                .map_or_else(Vec::new, |h| h.as_bytes().to_vec()),
        };
        if let Ok(Ok(channel)) = tokio::time::timeout(REQUEST_TIMEOUT, client.grpc_channel()).await
        {
            let mut rpc = AgentServiceClient::new(channel).max_decoding_message_size(128);
            if let Ok(Ok(response)) =
                tokio::time::timeout(REQUEST_TIMEOUT, rpc.stream_push(request)).await
            {
                let _connected = PushConnectedGuard::enter(on_state.as_deref());
                let mut stream = response.into_inner();
                while let Ok(Some(message)) = stream.message().await {
                    match Kind::try_from(message.kind) {
                        Ok(Kind::RapidCheckIn) => rapid.store(true, Ordering::Release),
                        Ok(
                            Kind::PolicyAvailable | Kind::CommandAvailable | Kind::ApprovalGranted,
                        ) => {}
                        _ => continue,
                    }
                    delivered = true;
                    if degraded {
                        tracing::info!(event = "comms.push.restored", "push subscription restored");
                        degraded = false;
                    }
                    nudge.notify_one();
                }
            }
        }
        if delivered || start.elapsed() > Duration::from_secs(60) {
            failures = 0;
            short_closes = 0;
            degraded = false;
        } else {
            short_closes += 1;
            if short_closes == 3 && !degraded {
                tracing::warn!(
                    event = "comms.push.degraded",
                    "push closed repeatedly; regular check-in continues"
                );
                degraded = true;
            }
        }
        let delay = backoff(failures, Duration::from_secs(75), random_unit());
        failures = failures.saturating_add(1);
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn push_connected_guard_toggles_status_on_enter_and_drop() {
        let states = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&states);
        let cb: Arc<dyn Fn(bool) + Send + Sync> = Arc::new(move |connected| {
            sink.lock().unwrap().push(connected);
        });
        {
            let _guard = PushConnectedGuard::enter(Some(cb.as_ref()));
            assert_eq!(*states.lock().unwrap(), vec![true]);
        }
        assert_eq!(*states.lock().unwrap(), vec![true, false]);
    }
}
