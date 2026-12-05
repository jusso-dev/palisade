//! Daily signed release refresh for a configured tenant. Administrative changes use the same CAS.
use super::{AutoUpdate, signed::Release, store::Store};
use palisade_proto::{events::TenantId, pki::PublicKey};
use std::io::Read as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// Release asset published by the separately licensed data repository.
pub(crate) const DEFAULT_URL: &str = "https://github.com/jusso-dev/palisade-catalogue/releases/latest/download/catalogue.signed.json";

fn fetch(url: &str) -> Result<Release, String> {
    // Use the platform curl and its TLS trust roots. Never run a shell or load a user's curlrc.
    let limit = palisade_policy::dsl::Limits::DEFAULT.max_bytes;
    let mut child = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--fail",
            "--location",
            "--max-redirs",
            "5",
            "--globoff",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "60",
            "--url",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start curl: {e}"))?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or("curl stdout unavailable")?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > limit {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    read.map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err("catalogue release exceeds the size limit".into());
    }
    if !status.success() {
        return Err(format!("catalogue download failed ({status})"));
    }
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

pub(super) async fn refresh(
    store: &Store,
    tenant: TenantId,
    keys: &[PublicKey],
    fetch_release: impl FnOnce() -> Result<Release, String> + Send + 'static,
) -> Result<(), String> {
    let mut snapshot = store.read(tenant).await.map_err(|e| e.to_string())?;
    if snapshot.state.auto_update == AutoUpdate::Off {
        return Ok(());
    }
    let release = tokio::task::spawn_blocking(fetch_release)
        .await
        .map_err(|e| e.to_string())??;
    // Daily fetches of the same signed document do not invalidate a reviewer's revision.
    if [
        snapshot.state.pending.as_ref(),
        snapshot.state.accepted.as_ref(),
    ]
    .contains(&Some(&release.catalogue))
    {
        return release.verify(keys).map_err(|e| e.to_string());
    }
    release
        .stage(&mut snapshot.state, keys)
        .map_err(|e| e.to_string())?;
    store
        .save(tenant, snapshot)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("catalogue changed during refresh")?;
    Ok(())
}

pub(crate) async fn run(store: Arc<Store>, tenant: TenantId, keys: Vec<PublicKey>, url: String) {
    let mut daily = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
    daily.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        daily.tick().await;
        let url = url.clone();
        if let Err(e) = refresh(&store, tenant, &keys, move || fetch(&url)).await {
            tracing::warn!(error = %e, "catalogue refresh failed");
        }
    }
}

/// Multi-tenant daily catalogue refresh worker mounted by production `serve` (#78).
pub(crate) struct Worker {
    pub(crate) store: Arc<Store>,
    pub(crate) keys: Vec<PublicKey>,
    pub(crate) url: String,
}

impl Worker {
    pub(crate) async fn run(self, tenants: &[TenantId]) {
        let mut daily = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
        daily.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            daily.tick().await;
            for &tenant in tenants {
                let url = self.url.clone();
                if let Err(e) = refresh(&self.store, tenant, &self.keys, move || fetch(&url)).await
                {
                    tracing::warn!(tenant = %tenant.0, error = %e, "catalogue refresh failed");
                }
            }
        }
    }
}
