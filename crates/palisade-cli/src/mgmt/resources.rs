//! Resource commands over the management API: devices, policies,
//! approvals, deployments, jobs, tenants, events, audit, compliance and
//! the raw `pal api` escape hatch.

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};
use ureq::http::Method;

use super::{Ctx, Failure, Global, emit, render, seg};
use crate::exit;

/// The largest request body `pal api --data` reads (16 MiB).
const MAX_DATA: u64 = 16 << 20;

/// `pal device` (alias `computer`).
#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// List enrolled devices.
    #[command(visible_alias = "ls")]
    List,
    /// Show one device's latest health snapshot.
    Health { id: String },
    /// Show the effective policy (RSoP) summary of a device.
    EffectivePolicy { id: String },
    /// Quarantine a device (destructive; asks for confirmation).
    Quarantine { id: String },
    /// Lift a device's quarantine.
    Unquarantine { id: String },
    /// Revoke a device's enrolment (destructive; asks for confirmation).
    Revoke { id: String },
    /// Mark devices that stopped checking in as stale (destructive).
    CleanupStale,
}

/// Managed policies on the server.
#[derive(Debug, Subcommand)]
pub enum PolicyRemoteCommand {
    /// List managed policies on the server.
    List {
        #[command(flatten)]
        global: Global,
    },
    /// Show one managed policy.
    Get {
        #[command(flatten)]
        global: Global,
        id: String,
    },
    /// List a managed policy's immutable revisions.
    Versions {
        #[command(flatten)]
        global: Global,
        id: String,
    },
    /// Compare two revisions of a managed policy: `server:<id>@<n>` refs.
    Diff {
        #[command(flatten)]
        global: Global,
        /// Older revision, such as `server:<policy-id>@3`.
        a: String,
        /// Newer revision, such as `server:<policy-id>@4`.
        b: String,
    },
    /// Roll a managed policy forward to an earlier revision's content (destructive).
    Rollback {
        #[command(flatten)]
        global: Global,
        id: String,
        /// Revision to restore.
        #[arg(long = "to-revision", value_name = "N")]
        to_revision: i64,
        /// Why (recorded in the audit log).
        #[arg(long)]
        reason: String,
        /// Change ticket reference.
        #[arg(long)]
        ticket: Option<String>,
    },
    /// Move a managed policy to the recycle bin (destructive).
    Delete {
        #[command(flatten)]
        global: Global,
        id: String,
    },
}

/// Parses a `server:<policy-id>@<revision>` reference.
fn server_ref(r: &str) -> Result<(&str, i64), Failure> {
    let parsed = r.strip_prefix("server:").and_then(|rest| {
        let (id, rev) = rest.rsplit_once('@')?;
        let rev = rev.strip_prefix('v').unwrap_or(rev).parse().ok()?;
        (!id.is_empty()).then_some((id, rev))
    });
    parsed.ok_or_else(|| {
        Failure::usage(format!(
            "unsupported diff reference `{}`: use server:<policy-id>@<revision> (file and git references are not supported yet)",
            crate::output::escape(r)
        ))
    })
}

/// Resolution taxonomy for closing an approval request.
#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum Resolution {
    RuleHash,
    RulePublisher,
    RulePath,
    RuleParentProcess,
    AddedToExistingApp,
    InstallWindow,
    LearningWindow,
    AuditWindow,
    ElevationGrant,
    Catalogue,
    Duplicate,
    NotReproducible,
    PolicyWorkingAsIntended,
    Malicious,
    LicenceNotAvailable,
    Other,
}

/// Fields of an approval decision.
#[derive(Debug, Args)]
pub struct Decision {
    /// Approval request ID.
    pub id: String,
    /// Comment recorded with the decision.
    #[arg(long)]
    pub comment: Option<String>,
    /// How the request was resolved.
    #[arg(long, value_enum)]
    pub resolution: Option<Resolution>,
    /// Note required for `other` and `malicious` resolutions.
    #[arg(long)]
    pub resolution_note: Option<String>,
    /// Fail if the request changed since this revision.
    #[arg(long, value_name = "N")]
    pub expected_revision: Option<u64>,
}

/// `pal approval` (alias `request`).
#[derive(Debug, Subcommand)]
pub enum ApprovalCommand {
    /// List approval requests with their SLA state.
    #[command(visible_alias = "ls")]
    List,
    /// Show one request and its event history.
    Get { id: String },
    /// Approve a request.
    Approve {
        #[command(flatten)]
        decision: Decision,
        /// Approve temporarily.
        #[arg(long)]
        temporary: bool,
    },
    /// Deny a request.
    Deny {
        #[command(flatten)]
        decision: Decision,
    },
    /// Escalate a request (a comment is required).
    Escalate {
        #[command(flatten)]
        decision: Decision,
    },
    /// Expire a request.
    Expire { id: String },
}

/// `pal deployment`.
#[derive(Debug, Subcommand)]
pub enum DeploymentCommand {
    /// List policy deployments.
    #[command(visible_alias = "ls")]
    List,
    /// Show a deployment and its ring states.
    Get { id: String },
    /// Pause an active deployment.
    Pause { id: String },
    /// Resume a paused deployment.
    Resume { id: String },
    /// Advance the active ring now.
    Advance { id: String },
    /// Abort a deployment (destructive; asks for confirmation).
    Abort { id: String },
}

/// `pal job`.
#[derive(Debug, Subcommand)]
pub enum JobCommand {
    /// List background jobs.
    #[command(visible_alias = "ls")]
    List,
    /// Show one job.
    Get { id: String },
    /// Wait until a job finishes; exit 1 unless it succeeded.
    Wait {
        id: String,
        /// Seconds between polls.
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=60))]
        interval: u64,
        /// Give up after this many seconds (exit 1).
        #[arg(long, default_value_t = 3600)]
        max_wait: u64,
    },
    /// Cancel a queued or running job (destructive; asks for confirmation).
    Cancel { id: String },
}

/// `pal tenant`.
#[derive(Debug, Subcommand)]
pub enum TenantCommand {
    /// List tenants in scope.
    #[command(visible_alias = "ls")]
    List,
    /// Show a tenant by ID or slug.
    Get { id: String },
}

/// `pal events`.
#[derive(Debug, Subcommand)]
pub enum EventsCommand {
    /// Search execution events with a PQL query.
    Search {
        /// PQL query, such as `decision = "block" | stats count by file.name`.
        query: String,
    },
    /// Stream live events as they happen (Server-Sent Events). Prints one
    /// JSON object per line; --filter and --limit apply to each event.
    Tail {
        /// Reconnect when the stream ends, resuming from the last event ID.
        #[arg(long)]
        follow: bool,
    },
}

/// `pal audit`.
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// List admin audit entries.
    #[command(visible_alias = "ls")]
    List {
        /// Only entries after this sequence number.
        #[arg(long, value_name = "SEQ")]
        after: Option<i64>,
        /// Server-side PQL filter.
        #[arg(long, value_name = "QUERY")]
        pql: Option<String>,
        /// Page size (1-10000).
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u64).range(1..=10_000))]
        page_size: u64,
    },
    /// Pull new audit entries since a checkpoint file, as NDJSON, and
    /// advance the checkpoint (for cron-based collection).
    Pull {
        /// File holding the last pulled sequence number; created if missing.
        #[arg(long, value_name = "PATH")]
        checkpoint_file: PathBuf,
        /// Page size (1-10000).
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..=10_000))]
        page_size: u64,
    },
    /// Verify the tenant audit log's hash chain; exit 1 if it is broken.
    Verify,
}

/// `pal compliance`.
#[derive(Debug, Subcommand)]
pub enum ComplianceCommand {
    /// Verify the tamper-evident admin audit chain (ISM change management);
    /// exit 1 if it is broken.
    AuditChain,
    /// List a group's enforcement-readiness reports.
    Readiness {
        /// Device group UUID.
        #[arg(long)]
        group: String,
    },
    /// Show one readiness report.
    Report { id: String },
}

/// `pal api`: a raw, authenticated and tenant-aware request.
#[derive(Debug, Args)]
pub struct ApiArgs {
    /// HTTP method.
    #[arg(value_parser = ["GET", "POST", "PUT", "PATCH", "DELETE", "get", "post", "put", "patch", "delete"])]
    pub method: String,
    /// Path on the server, such as /api/v1/about.
    pub path: String,
    /// JSON body: literal JSON, @file, or @- for stdin.
    #[arg(long, value_name = "JSON|@FILE")]
    pub data: Option<String>,
    /// Query parameter KEY=VALUE (repeatable).
    #[arg(long = "query", value_name = "KEY=VALUE")]
    pub query: Vec<String>,
}

pub fn device(g: &Global, command: &DeviceCommand) -> Result<(), Failure> {
    match command {
        DeviceCommand::List => {
            let ctx = g.connect()?;
            let v = ctx.get("/api/v1/devices", &[])?;
            ctx.print_list(
                &v,
                "devices",
                &[
                    "device_id",
                    "hostname",
                    "status",
                    "quarantined",
                    "last_seen",
                    "group_id",
                ],
            )
        }
        DeviceCommand::Health { id } => {
            let id_seg = seg(id)?;
            let ctx = g.connect()?;
            let v = ctx.get(&format!("/api/v1/devices/{id_seg}/health"), &[])?;
            ctx.print_object(&v);
            Ok(())
        }
        DeviceCommand::EffectivePolicy { id } => {
            let id_seg = seg(id)?;
            let ctx = g.connect()?;
            let v = ctx.get(&format!("/api/v1/computers/{id_seg}/effective-policy"), &[])?;
            ctx.print_object(&v);
            Ok(())
        }
        DeviceCommand::Quarantine { id } => {
            let id_seg = seg(id)?;
            g.confirm(&format!("quarantine device {}", crate::output::escape(id)))?;
            let ctx = g.connect()?;
            let v = ctx.post(&format!("/api/v1/devices/{id_seg}/quarantine"), None)?;
            ctx.print_change(&v);
            Ok(())
        }
        DeviceCommand::Unquarantine { id } => {
            let id_seg = seg(id)?;
            let ctx = g.connect()?;
            let v = ctx.post(&format!("/api/v1/devices/{id_seg}/unquarantine"), None)?;
            ctx.print_change(&v);
            Ok(())
        }
        DeviceCommand::Revoke { id } => {
            let id_seg = seg(id)?;
            g.confirm(&format!("revoke device {}", crate::output::escape(id)))?;
            let ctx = g.connect()?;
            let v = ctx.post(&format!("/api/v1/devices/{id_seg}/revoke"), None)?;
            ctx.print_change(&v);
            Ok(())
        }
        DeviceCommand::CleanupStale => {
            g.confirm("mark stale devices")?;
            let ctx = g.connect()?;
            let v = ctx.post("/api/v1/devices/cleanup-stale", None)?;
            ctx.print_change(&v);
            Ok(())
        }
    }
}

pub fn policy(command: &PolicyRemoteCommand) -> Result<(), Failure> {
    match command {
        PolicyRemoteCommand::List { global } => {
            let ctx = global.connect()?;
            let v = ctx.get("/api/v1/policies", &[])?;
            ctx.print_list(
                &v,
                "items",
                &["id", "name", "platform", "active_revision_no", "revision"],
            )
        }
        PolicyRemoteCommand::Get { global, id } => {
            let id_seg = seg(id)?;
            let ctx = global.connect()?;
            ctx.print_object(&ctx.get(&format!("/api/v1/policies/{id_seg}"), &[])?);
            Ok(())
        }
        PolicyRemoteCommand::Versions { global, id } => {
            let id_seg = seg(id)?;
            let ctx = global.connect()?;
            let v = ctx.get(&format!("/api/v1/policies/{id_seg}/revisions"), &[])?;
            ctx.print_list(
                &v,
                "items",
                &["revision_no", "content_sha256", "parent_revision_no", "id"],
            )
        }
        PolicyRemoteCommand::Diff { global, a, b } => {
            let (id, from) = server_ref(a)?;
            let (other, to) = server_ref(b)?;
            if id != other {
                return Err(Failure::usage("both references must name the same policy"));
            }
            let id_seg = seg(id)?;
            let ctx = global.connect()?;
            let v = ctx.get(
                &format!("/api/v1/policies/{id_seg}/diff"),
                &[("from", from.to_string()), ("to", to.to_string())],
            )?;
            ctx.print_object(&v);
            Ok(())
        }
        PolicyRemoteCommand::Rollback {
            global,
            id,
            to_revision,
            reason,
            ticket,
        } => {
            let id_seg = seg(id)?;
            global.confirm(&format!(
                "roll policy {} back to revision {to_revision}",
                crate::output::escape(id)
            ))?;
            let ctx = global.connect()?;
            let body =
                json!({ "target_revision": to_revision, "reason": reason, "ticket_ref": ticket });
            let v = ctx.post(&format!("/api/v1/policies/{id_seg}/rollback"), Some(&body))?;
            ctx.print_change(&v);
            Ok(())
        }
        PolicyRemoteCommand::Delete { global, id } => {
            let id_seg = seg(id)?;
            global.confirm(&format!("delete policy {}", crate::output::escape(id)))?;
            let ctx = global.connect()?;
            let v = ctx.delete(&format!("/api/v1/policies/{id_seg}"))?;
            ctx.print_change(&v);
            Ok(())
        }
    }
}

fn decision_body(d: &Decision, temporary: bool) -> Value {
    let mut body = serde_json::Map::new();
    if let Some(c) = &d.comment {
        body.insert("comment".into(), json!(c));
    }
    if let Some(r) = d.resolution
        && let Some(v) = r.to_possible_value()
    {
        body.insert("resolution".into(), json!(v.get_name()));
    }
    if let Some(n) = &d.resolution_note {
        body.insert("resolution_note".into(), json!(n));
    }
    if let Some(r) = d.expected_revision {
        body.insert("expected_revision".into(), json!(r));
    }
    if temporary {
        body.insert("temporary".into(), json!(true));
    }
    Value::Object(body)
}

pub fn approval(g: &Global, command: &ApprovalCommand) -> Result<(), Failure> {
    let (path, body) = match command {
        ApprovalCommand::List => {
            let ctx = g.connect()?;
            let v = ctx.get("/api/v1/approvals", &[])?;
            return ctx.print_list(
                &v,
                "items",
                &[
                    "request.id",
                    "request.number",
                    "request.status",
                    "request.computer_id",
                    "sla_state",
                ],
            );
        }
        ApprovalCommand::Get { id } => {
            let id_seg = seg(id)?;
            let ctx = g.connect()?;
            ctx.print_object(&ctx.get(&format!("/api/v1/approvals/{id_seg}"), &[])?);
            return Ok(());
        }
        ApprovalCommand::Approve {
            decision,
            temporary,
        } => (
            format!("/api/v1/approvals/{}/approve", seg(&decision.id)?),
            decision_body(decision, *temporary),
        ),
        ApprovalCommand::Deny { decision } => (
            format!("/api/v1/approvals/{}/deny", seg(&decision.id)?),
            decision_body(decision, false),
        ),
        ApprovalCommand::Escalate { decision } => {
            if decision
                .comment
                .as_deref()
                .is_none_or(|c| c.trim().is_empty())
            {
                return Err(Failure::usage("escalate needs --comment with the reason"));
            }
            (
                format!("/api/v1/approvals/{}/escalate", seg(&decision.id)?),
                decision_body(decision, false),
            )
        }
        ApprovalCommand::Expire { id } => {
            let id_seg = seg(id)?;
            g.confirm(&format!("expire request {}", crate::output::escape(id)))?;
            (format!("/api/v1/approvals/{id_seg}/expire"), json!({}))
        }
    };
    let ctx = g.connect()?;
    let v = ctx.post(&path, Some(&body))?;
    ctx.print_change(&v);
    Ok(())
}

pub fn deployment(g: &Global, command: &DeploymentCommand) -> Result<(), Failure> {
    let (id, verb) = match command {
        DeploymentCommand::List => {
            let ctx = g.connect()?;
            let v = ctx.get("/api/v1/deployments", &[])?;
            return ctx.print_list(
                &v,
                "items",
                &["id", "state", "current_ring", "created_by", "reason"],
            );
        }
        DeploymentCommand::Get { id } => {
            let id_seg = seg(id)?;
            let ctx = g.connect()?;
            ctx.print_object(&ctx.get(&format!("/api/v1/deployments/{id_seg}"), &[])?);
            return Ok(());
        }
        DeploymentCommand::Pause { id } => (id, "pause"),
        DeploymentCommand::Resume { id } => (id, "resume"),
        DeploymentCommand::Advance { id } => (id, "advance"),
        DeploymentCommand::Abort { id } => {
            let _ = seg(id)?;
            g.confirm(&format!("abort deployment {}", crate::output::escape(id)))?;
            (id, "abort")
        }
    };
    let id_seg = seg(id)?;
    let ctx = g.connect()?;
    let v = ctx.post(&format!("/api/v1/deployments/{id_seg}/{verb}"), None)?;
    ctx.print_change(&v);
    Ok(())
}

pub fn job(g: &Global, command: &JobCommand) -> Result<(), Failure> {
    match command {
        JobCommand::List => {
            let ctx = g.connect()?;
            let v = ctx.get("/api/v1/jobs", &[])?;
            ctx.print_list(
                &v,
                "items",
                &["id", "job_type", "status", "progress", "created_by"],
            )
        }
        JobCommand::Get { id } => {
            let id_seg = seg(id)?;
            let ctx = g.connect()?;
            ctx.print_object(&ctx.get(&format!("/api/v1/jobs/{id_seg}"), &[])?);
            Ok(())
        }
        JobCommand::Cancel { id } => {
            let id_seg = seg(id)?;
            g.confirm(&format!("cancel job {}", crate::output::escape(id)))?;
            let ctx = g.connect()?;
            let v = ctx.delete(&format!("/api/v1/jobs/{id_seg}"))?;
            ctx.print_change(&v);
            Ok(())
        }
        JobCommand::Wait {
            id,
            interval,
            max_wait,
        } => {
            let id_seg = seg(id)?;
            let ctx = g.connect()?;
            let path = format!("/api/v1/jobs/{id_seg}");
            let mut waited = 0;
            loop {
                let v = ctx.get(&path, &[])?;
                let status = v["status"].as_str().unwrap_or("").to_owned();
                if !matches!(status.as_str(), "queued" | "running") || ctx.client.dry_run {
                    ctx.print_object(&v);
                    return if status == "succeeded" || ctx.client.dry_run {
                        Ok(())
                    } else {
                        Err(Failure::generic(format!(
                            "job {} finished as {}",
                            crate::output::escape(id),
                            crate::output::escape(&status)
                        )))
                    };
                }
                if waited >= *max_wait {
                    return Err(Failure::generic(format!(
                        "job {} is still {status} after {max_wait}s",
                        crate::output::escape(id)
                    )));
                }
                std::thread::sleep(Duration::from_secs(*interval));
                waited += interval;
            }
        }
    }
}

pub fn tenant(g: &Global, command: &TenantCommand) -> Result<(), Failure> {
    let ctx = g.connect()?;
    match command {
        TenantCommand::List => {
            let v = ctx.get("/api/v1/tenants", &[])?;
            ctx.print_list(&v, "items", &["id", "slug", "name", "kind", "status"])
        }
        TenantCommand::Get { id } => {
            let id_seg = seg(id)?;
            ctx.print_object(&ctx.get(&format!("/api/v1/tenants/{id_seg}"), &[])?);
            Ok(())
        }
    }
}

pub fn events(g: &Global, command: &EventsCommand) -> Result<(), Failure> {
    let ctx = g.connect()?;
    match command {
        EventsCommand::Search { query } => {
            let v = ctx.client.send(
                Method::POST,
                "/api/v1/events/search",
                &[],
                Some(&json!({ "query": query })),
                false,
            )?;
            if v.get("stats").is_some_and(|s| !s.is_null()) {
                ctx.print_list(&v, "stats", &[])
            } else {
                ctx.print_list(&v, "items", &[])
            }
        }
        EventsCommand::Tail { follow } => {
            let mut seen = 0_usize;
            let mut last_id: Option<String> = None;
            let mut fails = 0_u32;
            loop {
                let result = ctx
                    .client
                    .stream("/api/v1/stream", last_id.as_deref(), |ev| {
                        if ev["event"] == "connected" {
                            return true;
                        }
                        let item = &ev["data"];
                        if render::matches(item, &g.filter).unwrap_or(false) {
                            emit(&crate::output::render(
                                item,
                                crate::output::Format::Json,
                                true,
                            ));
                            seen += 1;
                        }
                        g.limit.is_none_or(|l| seen < l)
                    });
                match result {
                    Ok((id, stopped)) => {
                        fails = 0;
                        if id.is_some() {
                            last_id = id;
                        }
                        if stopped || !follow || ctx.client.dry_run {
                            return Ok(());
                        }
                    }
                    Err(e) if *follow && e.code == exit::GENERIC && fails < 5 => {
                        fails += 1;
                        ctx.note(&format!("stream ended ({}); reconnecting", e.message));
                    }
                    Err(e) => return Err(e),
                }
                std::thread::sleep(Duration::from_secs(1 << fails.min(4)));
            }
        }
    }
}

fn read_checkpoint(path: &Path) -> Result<Option<i64>, Failure> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(None),
        Ok(text) => text.trim().parse().map(Some).map_err(|_| {
            Failure::usage(format!(
                "{} does not hold a sequence number",
                path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Failure::generic(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

fn write_checkpoint(path: &Path, seq: i64) -> Result<(), Failure> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, format!("{seq}\n"))
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            Failure::generic(format!("cannot write {}: {e}", path.display()))
        })
}

pub fn audit(g: &Global, command: &AuditCommand) -> Result<(), Failure> {
    let ctx = g.connect()?;
    match command {
        AuditCommand::List {
            after,
            pql,
            page_size,
        } => {
            let mut query = vec![("limit", page_size.to_string())];
            if let Some(a) = after {
                query.push(("after", a.to_string()));
            }
            if let Some(p) = pql {
                query.push(("filter", p.clone()));
            }
            let v = ctx.get("/api/v1/audit", &query)?;
            ctx.print_list(
                &v,
                "items",
                &[
                    "seq",
                    "occurred_at",
                    "actor_display",
                    "action",
                    "outcome",
                    "target_display",
                ],
            )
        }
        AuditCommand::Pull {
            checkpoint_file,
            page_size,
        } => {
            let mut after = read_checkpoint(checkpoint_file)?;
            let mut pulled = 0_usize;
            loop {
                let mut query = vec![("limit", page_size.to_string())];
                if let Some(a) = after {
                    query.push(("after", a.to_string()));
                }
                let v = ctx.get("/api/v1/audit", &query)?;
                if ctx.client.dry_run {
                    return Ok(());
                }
                let items = v["items"].as_array().cloned().unwrap_or_default();
                for item in &items {
                    emit(&crate::output::render(
                        item,
                        crate::output::Format::Json,
                        true,
                    ));
                }
                pulled += items.len();
                let next = v["checkpoint"].as_i64();
                // Write the checkpoint only after the page is out, so a crash
                // repeats entries rather than losing them.
                if let Some(seq) = next
                    && Some(seq) != after
                {
                    write_checkpoint(checkpoint_file, seq)?;
                }
                if items.is_empty() || next.is_none() || next == after {
                    break;
                }
                after = next;
            }
            ctx.note(&format!(
                "pulled {pulled} audit entr{}",
                if pulled == 1 { "y" } else { "ies" }
            ));
            Ok(())
        }
        AuditCommand::Verify => verify_chain(&ctx),
    }
}

fn verify_chain(ctx: &Ctx) -> Result<(), Failure> {
    let v = ctx.get("/api/v1/audit/verify", &[])?;
    ctx.print_object(&v);
    if ctx.client.dry_run || v["valid"].as_bool() == Some(true) {
        Ok(())
    } else {
        Err(Failure::generic("the audit hash chain is broken"))
    }
}

pub fn compliance(g: &Global, command: &ComplianceCommand) -> Result<(), Failure> {
    let ctx = g.connect()?;
    match command {
        ComplianceCommand::AuditChain => verify_chain(&ctx),
        ComplianceCommand::Readiness { group } => {
            let group_seg = seg(group)?;
            let v = ctx.get(
                &format!("/api/v1/groups/{group_seg}/readiness/reports"),
                &[],
            )?;
            ctx.print_list(
                &v,
                "reports",
                &[
                    "id",
                    "created_at",
                    "devices",
                    "devices_ready",
                    "would_block",
                ],
            )
        }
        ComplianceCommand::Report { id } => {
            let id_seg = seg(id)?;
            ctx.print_object(&ctx.get(&format!("/api/v1/readiness/{id_seg}"), &[])?);
            Ok(())
        }
    }
}

fn read_data(data: &str) -> Result<Value, Failure> {
    let bytes = match data.strip_prefix('@') {
        Some("-") => super::client::read_limited(std::io::stdin().lock(), MAX_DATA)?,
        Some(path) => crate::local_file::read_bounded(Path::new(path), MAX_DATA)
            .map_err(|e| Failure::usage(format!("cannot read {path}: {e}")))?,
        None => data.as_bytes().to_vec(),
    };
    serde_json::from_slice(&bytes).map_err(|e| Failure::usage(format!("--data is not JSON: {e}")))
}

pub fn api(g: &Global, args: &ApiArgs) -> Result<(), Failure> {
    if !args.path.starts_with('/') || args.path.contains(['?', '#']) || args.path.contains("..") {
        return Err(Failure::usage(
            "the path must start with `/`, without `..`, `?` or `#`; use --query for parameters",
        ));
    }
    let method = Method::from_bytes(args.method.to_ascii_uppercase().as_bytes())
        .map_err(|_| Failure::usage("invalid method"))?;
    let query = args
        .query
        .iter()
        .map(|q| {
            q.split_once('=')
                .map(|(k, v)| (k, v.to_owned()))
                .ok_or_else(|| Failure::usage(format!("invalid --query `{q}`: use KEY=VALUE")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let body = args.data.as_deref().map(read_data).transpose()?;
    if method == Method::DELETE {
        g.confirm(&format!(
            "send DELETE {}",
            crate::output::escape(&args.path)
        ))?;
    }
    let mutating = method != Method::GET;
    let ctx = g.connect()?;
    let v = ctx
        .client
        .send(method, &args.path, &query, body.as_ref(), mutating)?;
    ctx.print_object(&v);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_refs_parse() {
        assert_eq!(server_ref("server:p1@12").unwrap(), ("p1", 12));
        assert_eq!(server_ref("server:p1@v3").unwrap(), ("p1", 3));
        for bad in ["p1@3", "server:@3", "server:p1", "git:main", "server:p1@x"] {
            assert_eq!(server_ref(bad).unwrap_err().code, exit::USAGE, "{bad}");
        }
    }

    #[test]
    fn verify_chain_fails_closed_on_empty_204_and_succeeds_on_dry_run() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        });

        let make_ctx = |dry_run: bool| Ctx {
            client: super::super::client::Client::new(super::super::client::Settings {
                server: &format!("http://{addr}"),
                token: None,
                tenant: None,
                ca_cert: None,
                proxy: None,
                timeout: Duration::from_secs(5),
                verbose: 0,
                dry_run,
            })
            .unwrap(),
            output: super::super::render::OutputFormat::Json,
            profile: "default".to_owned(),
            token_source: None,
            global: Global {
                profile: None,
                server: None,
                tenant: None,
                output: None,
                fields: Vec::new(),
                filter: Vec::new(),
                sort: None,
                limit: None,
                quiet: true,
                verbose: 0,
                yes: false,
                dry_run,
                timeout: 5,
                ca_cert: None,
                proxy: None,
                no_input: true,
            },
        };

        // Dry run succeeds without hitting the server.
        assert!(verify_chain(&make_ctx(true)).is_ok());
        // Live 204 (Value::Null) must fail closed, never report valid.
        assert!(verify_chain(&make_ctx(false)).is_err());
        handle.join().unwrap();
    }
}
