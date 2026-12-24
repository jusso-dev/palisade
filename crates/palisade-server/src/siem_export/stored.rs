//! SIEM export with a database (ADR 0023).
//!
//! **Export jobs.** The job is a management object; its input and result are
//! encrypted files. A server claims a job, in the database, before it renders
//! it, so two servers never run the same one. If a server stops half way, its
//! claim runs out and another starts the job again.
//!
//! **Pull streams.** `admin_audit` and `policy_changes` read
//! `palisade.admin_audit`, so every server answers a checkpoint the same way.

use super::bulk_export::{EXPORT_RETENTION_SECS, ExportJob, ExportJobError};
use super::checkpoint::{
    CheckpointError, ExportRecord, MAX_PULL_LIMIT, PullFilter, SiemStream, paginate, resolve_after,
};
use super::{PullResponse, audit_record, is_policy_change};
use crate::db::{DbError, TenantScope};
use crate::mgmt::vault::{Vault, delete_blob, get_blob, put_blob, tenant_uuid};
use crate::mgmt::{MgmtState, audit};

const INPUT: &str = "siem_export_input";
const RESULT: &str = "siem_export_result";
/// Audit records read at a time.
const AUDIT_PAGE: usize = 2_000;

/// Keeps the records an export job will render, in the change that queues it.
pub(crate) async fn stash_input(
    state: &MgmtState,
    job: &ExportJob,
    records: Vec<ExportRecord>,
) -> Result<(), DbError> {
    let Some(vault) = state.vault() else {
        state.siem_export.stash_export_input(&job.id, records);
        return Ok(());
    };
    let body = serde_json::to_vec(&records).map_err(|e| DbError(e.to_string()))?;
    let until = job.created_at_secs + EXPORT_RETENTION_SECS;
    put_blob(state, vault, &job.tenant_id, INPUT, &job.id, &body, until).await
}

/// A finished job and its file, for a valid download token.
pub(crate) async fn download(
    state: &MgmtState,
    tenant: &str,
    id: &str,
    token: &str,
) -> Result<Result<(ExportJob, Vec<u8>), ExportJobError>, DbError> {
    let jobs = &state.siem_export.jobs;
    let now = state.now_secs();
    let Some(vault) = state.vault() else {
        return Ok(jobs.download(tenant, id, token, now));
    };
    let job = match jobs.check_download(tenant, id, token, now) {
        Ok(job) => job,
        Err(e) => return Ok(Err(e)),
    };
    let body = get_blob(state, vault, tenant, RESULT, id).await?;
    Ok(body.map(|b| (job, b)).ok_or(ExportJobError::NotFound))
}

/// Runs every export job that is ready.
pub async fn run_exports(state: &MgmtState) {
    let result = match state.vault() {
        Some(vault) => run_stored(state, vault).await,
        None => {
            let bg = state.clone();
            let now = state.now_secs();
            let _ =
                tokio::task::spawn_blocking(move || bg.siem_export.run_ready_exports(now)).await;
            Ok(())
        }
    };
    if let Err(e) = result {
        tracing::warn!(error = %e, "export jobs are waiting for the database");
    }
}

async fn run_stored(state: &MgmtState, vault: &Vault) -> Result<(), DbError> {
    let jobs = &state.siem_export.jobs;
    loop {
        state.catch_up().await?;
        if !jobs.has_ready(state.now_secs()) {
            return Ok(());
        }
        let run = state.try_next_id().map_err(|e| DbError(e.to_owned()))?;
        let run = run.to_string();
        let claimed = state
            .change(async { Ok(jobs.claim_ready(&run, state.now_secs())) })
            .await?;
        if claimed.is_empty() {
            return Ok(());
        }
        for (tenant, id) in claimed {
            let input = get_blob(state, vault, &tenant, INPUT, &id).await;
            let bg = state.clone();
            let job = id.clone();
            let rendered = tokio::task::spawn_blocking(move || {
                let input = input
                    .map_err(|_| "the records to export cannot be read")?
                    .ok_or("the records to export are gone")?;
                let records: Vec<ExportRecord> =
                    serde_json::from_slice(&input).map_err(|_| "the records do not parse")?;
                let format = bg.siem_export.jobs.format(&job).ok_or("no such job")?;
                Ok::<_, &str>((super::bulk_export::render(format, &records), records.len()))
            })
            .await
            .unwrap_or(Err("rendering failed"));
            state
                .change(async {
                    let now = state.now_secs();
                    let outcome = match &rendered {
                        Ok((body, records)) => Ok((body.len(), *records)),
                        Err(e) => Err((*e).to_owned()),
                    };
                    // `None` if another server took the job over meanwhile.
                    let Some(job) = jobs.finish_run(&id, &run, outcome, now) else {
                        return Ok(());
                    };
                    if let (Ok((body, _)), true) = (&rendered, job.has_result()) {
                        let until = now + EXPORT_RETENTION_SECS;
                        put_blob(state, vault, &tenant, RESULT, &id, body, until).await?;
                    }
                    delete_blob(state, vault, &tenant, INPUT, &id).await
                })
                .await?;
        }
    }
}

/// One page of a stream that is read from the audit log.
pub(crate) async fn pull_audit(
    state: &MgmtState,
    vault: &Vault,
    tenant: &str,
    stream: SiemStream,
    checkpoint: Option<&str>,
    limit: usize,
    filter: &PullFilter,
) -> Result<Result<PullResponse, CheckpointError>, DbError> {
    let store = &state.siem_export;
    let id = tenant_uuid(tenant)?;
    let horizon = state.now_secs() - store.retention_ms / 1000;
    let mut tx = vault.db.tenant_tx(&TenantScope::one(id)).await?;
    // Sequence numbers follow time, so the newest record that is too old
    // ends the part that is gone.
    let (pruned,): (i64,) = sqlx::query_as(
        "SELECT coalesce(max(seq), 0) FROM palisade.admin_audit
         WHERE tenant_id = $1 AND occurred_at < to_timestamp($2)",
    )
    .bind(id)
    .bind(horizon)
    .fetch_one(tx.conn())
    .await?;
    tx.commit().await?;
    let codec = store.codec();
    let pruned = u64::try_from(pruned).unwrap_or(0);
    let mut after = match resolve_after(&codec, tenant, stream, checkpoint, pruned) {
        Ok(after) => after,
        Err(e) => return Ok(Err(e)),
    };
    let tenant_id = tenant
        .parse()
        .map_err(|_| DbError("a tenant ID is not a UUIDv7".to_owned()))?;
    let limit = limit.clamp(1, MAX_PULL_LIMIT);
    let mut events = Vec::new();
    loop {
        let from = i64::try_from(after).unwrap_or(i64::MAX);
        let page = audit::pg_list_audit(&vault.db, tenant_id, Some(from), AUDIT_PAGE).await?;
        let read = page.len();
        let records: Vec<ExportRecord> = page
            .iter()
            .filter(|e| stream == SiemStream::AdminAudit || is_policy_change(e))
            .map(|e| audit_record(e, stream))
            .collect();
        let got = paginate(records.iter(), after, limit - events.len(), filter);
        events.extend(got.records);
        after = if got.has_more {
            got.next_seq
        } else {
            page.last()
                .and_then(|e| u64::try_from(e.seq).ok())
                .unwrap_or(after)
        };
        let has_more = got.has_more || read == AUDIT_PAGE;
        if events.len() >= limit || !has_more {
            return Ok(Ok(PullResponse {
                events,
                next_checkpoint: codec.seal(tenant, stream, after),
                has_more,
            }));
        }
    }
}
