//! The fake agent against a server (#334): enrol, check in, then upload
//! the scenario's events.
//!
//! `palisade-agent --simulate` with `PALISADE_SERVER`, `PALISADE_CA_PIN`
//! and `PALISADE_REGCODE` set (the same variables the real agent reads,
//! [`crate::comms::config_from_env`]) runs [`run_online`]:
//!
//! 1. enrols with the server through the real enrolment client, the
//!    server authenticated by the CA pin;
//! 2. checks in once over mTLS with the issued device certificate;
//! 3. replays the scenario with the enrolled device and tenant IDs in
//!    place of the scenario's, since the server refuses events that name
//!    another device;
//! 4. uploads the events with [`crate::comms::events`], sending again
//!    whatever the server does not acknowledge, until every event is
//!    acknowledged.
//!
//! The device key is sealed with a process-only key on every OS: the fake
//! agent is a development tool, and enrols afresh on every run. Each run
//! keeps its identity in a fresh directory under the configured data
//! directory, so an identity sealed by an earlier run (which no later
//! process can open) never stops a new enrolment, and the real agent's
//! identity is never touched.

#![forbid(unsafe_code)]

use palisade_core::platform::Clock as _;
use palisade_core::test_util::RecordingSink;
use palisade_proto::events::Timestamp;

use super::{Scenario, SimulateError, run};
use crate::comms::checkin::Round;
use crate::comms::events::{DeliveryReport, EventUploader, deliver_all};
use crate::comms::{CommsConfig, context, device_facts, load_or_enrol};
use crate::policy_cache::MemoryProtector;

/// How many answers in a row that acknowledge nothing before the upload
/// gives up.
const ATTEMPTS: u32 = 8;

/// What [`run_online`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineReport {
    /// The device ID the server assigned.
    pub device: String,
    /// Events simulated.
    pub simulated: u64,
    /// Transport actually used for the most recent check-in and event acknowledgement.
    pub grpc_checkin: bool,
    /// Whether the last event acknowledgement used gRPC.
    pub grpc_events: bool,
    /// What the upload did.
    pub delivery: DeliveryReport,
}

fn now() -> Timestamp {
    let micros = crate::platform::SystemClock.now_utc().0;
    Timestamp::from_unix_micros(micros).unwrap_or(Timestamp::MIN)
}

/// Enrols with the server in `config`, checks in once, then uploads the
/// events of `scenario`.
///
/// # Errors
///
/// [`SimulateError`] naming the step that failed.
pub async fn run_online(
    scenario: &Scenario,
    config: &CommsConfig,
) -> Result<OnlineReport, SimulateError> {
    let facts = device_facts(&scenario.device.hostname)
        .ok_or_else(|| SimulateError("the scenario's hostname is not valid".into()))?;
    let protector = MemoryProtector::new().map_err(|e| SimulateError(e.to_string()))?;
    let run_dir = fresh_dir(&config.data_dir)?;
    let config = &CommsConfig {
        data_dir: run_dir.clone(),
        ..config.clone()
    };
    let result = enrol_and_upload(scenario, config, protector, facts).await;
    let _ = std::fs::remove_dir_all(&run_dir);
    result
}

/// A new, empty directory under `parent`.
pub(crate) fn fresh_dir(parent: &std::path::Path) -> Result<std::path::PathBuf, SimulateError> {
    std::fs::create_dir_all(parent)
        .map_err(|e| SimulateError(format!("cannot create {}: {e}", parent.display())))?;
    for n in 0u32..1000 {
        let dir = parent.join(format!("simulate-{}-{n}", std::process::id()));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(SimulateError(format!(
                    "cannot create {}: {e}",
                    dir.display()
                )));
            }
        }
    }
    Err(SimulateError(format!(
        "no free run directory under {}",
        parent.display()
    )))
}

async fn enrol_and_upload(
    scenario: &Scenario,
    config: &CommsConfig,
    protector: MemoryProtector,
    facts: palisade_proto::comms::DeviceFacts,
) -> Result<OnlineReport, SimulateError> {
    let (identity, store) = load_or_enrol(config, Box::new(protector), facts, now())
        .await
        .map_err(|e| SimulateError(format!("enrolment: {e}")))?;
    let device = identity.device.0.to_string();
    let mut ctx = context(&identity, store, config, None, None, now())
        .map_err(|e| SimulateError(format!("check-in: {e}")))?;
    match ctx.round(now()).await {
        Round::Ok { .. } => {}
        other => return Err(SimulateError(format!("check-in: {other:?}"))),
    }

    let mut enrolled = scenario.clone();
    enrolled.device.tenant_id = identity.tenant.0.to_string();
    enrolled.device.host_id = device.clone();
    let mut sink = RecordingSink::new();
    let simulated = run(&enrolled, &mut sink)?;
    let events = sink
        .take()
        .into_iter()
        .map(|e| {
            e.to_canonical_json()
                .map(|json| (e.seq, json.into_bytes()))
                .map_err(|err| SimulateError(err.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let uploader = EventUploader::new(ctx.client.clone());
    let delivery = deliver_all(&uploader, &events, ATTEMPTS)
        .await
        .map_err(|e| SimulateError(e.to_string()))?;
    Ok(OnlineReport {
        device,
        simulated,
        grpc_checkin: ctx
            .client
            .observed_grpc(palisade_proto::comms::PATH_CHECKIN),
        grpc_events: ctx
            .client
            .observed_grpc(palisade_proto::comms::ingest::PATH_EVENTS),
        delivery,
    })
}

/// Runs [`run_online`] on a new current-thread runtime.
///
/// # Errors
///
/// As [`run_online`], or if the runtime cannot start.
pub fn run_online_blocking(
    scenario: &Scenario,
    config: &CommsConfig,
) -> Result<OnlineReport, SimulateError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| SimulateError(format!("cannot start the async runtime: {e}")))?;
    runtime.block_on(run_online(scenario, config))
}
