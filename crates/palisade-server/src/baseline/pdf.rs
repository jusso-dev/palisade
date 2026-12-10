//! PDF views of resolved drift results. Rendering has no access to stores or credentials.

pub(crate) mod document;
mod hack;

use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use palisade_proto::events::Uuid7;

use self::document::Document;
use super::{
    BaselineSummary, Entry,
    drift::{DeviceDrift, Metrics, Run},
    routes::detailed_problem,
};
use crate::problem::Problem;

pub(super) async fn saved(run: Run) -> Result<Response, Problem> {
    response(move |doc| {
        doc.line(&format!("Report {}", run.report));
        doc.line(&format!("Run {} at {}", run.id, run.at));
        doc.line(&format!(
            "{} devices   {} reference entries   Partial: {}",
            run.devices.len(),
            run.reference_entries,
            run.partial
        ));
        metrics(doc, run.totals);
        for alert in &run.alerts {
            let scope = alert
                .device
                .map_or_else(|| "Total".into(), |id| id.0.to_string());
            doc.line(&format!(
                "Alert: {scope} {:?} {} exceeds {}",
                alert.metric, alert.value, alert.threshold
            ));
        }
        if run.devices.is_empty() {
            doc.line("No devices in this run.");
        }
        for result in &run.devices {
            device(doc, result);
        }
    })
    .await
}

pub(super) async fn assigned(
    group: Uuid7,
    baseline: BaselineSummary,
    result: DeviceDrift,
) -> Result<Response, Problem> {
    response(move |doc| {
        doc.line(&format!("Group {group}"));
        doc.line(&format!(
            "Baseline {} (version {})",
            baseline.name, baseline.version
        ));
        doc.line(&format!("Capture {}", baseline.id));
        doc.line(&format!("Digest {}", baseline.digest));
        doc.line(&format!(
            "{} reference entries   Partial capture: {}",
            baseline.entries, baseline.partial
        ));
        device(doc, &result);
    })
    .await
}

async fn response(write: impl FnOnce(&mut Document) + Send + 'static) -> Result<Response, Problem> {
    let bytes = tokio::task::spawn_blocking(move || {
        let mut doc = Document::new()?;
        write(&mut doc);
        doc.finish()
    })
    .await
    .map_err(|_| detailed_problem(StatusCode::INTERNAL_SERVER_ERROR, "PDF rendering failed"))?
    .map_err(|detail| detailed_problem(StatusCode::INTERNAL_SERVER_ERROR, detail))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/pdf"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"baseline-drift.pdf\"",
            ),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        bytes,
    )
        .into_response())
}

fn metrics(doc: &mut Document, m: Metrics) {
    doc.line(&format!(
        "Drift {}   Weighted {}   Risk {}",
        m.drift, m.weighted_drift, m.risk_drift
    ));
}

fn device(doc: &mut Document, d: &DeviceDrift) {
    doc.line("");
    doc.line(&format!(
        "Device {}   {}",
        d.device.0,
        d.name.as_deref().unwrap_or("")
    ));
    doc.line(&format!(
        "Added {}   Changed {}   Missing {}   Moved {}",
        d.added, d.changed, d.missing, d.moved
    ));
    metrics(doc, d.metrics);
    if d.missing_unknown {
        doc.line("Partial inventory: missing files could not be assessed.");
    }
    if d.findings.is_empty() && d.exec_mismatch.is_empty() {
        doc.line("No findings or execution mismatches.");
    }
    for f in &d.findings {
        doc.line(&format!(
            "{:?} / {:?}   Risk {}   Weight {}   Executed: {}",
            f.change, f.severity, f.risk, f.weight, f.executed
        ));
        if let Some(e) = &f.current {
            entry(doc, "Current", e);
        }
        if let Some(e) = &f.reference {
            entry(doc, "Reference", e);
        }
        for reason in &f.reasons {
            doc.line(&format!("  {reason}"));
        }
    }
    for m in &d.exec_mismatch {
        doc.line(&format!(
            "Execution mismatch: {:?} / {:?}",
            m.kind, m.severity
        ));
        doc.line(&format!(
            "  Approved: {}   Executed: {}   {}",
            m.approved, m.executed, m.reason
        ));
        entry(doc, "File", &m.entry);
    }
}

fn entry(doc: &mut Document, label: &str, e: &Entry) {
    doc.line(&format!(
        "  {label} ({:?}): {}",
        e.kind,
        e.path.as_deref().unwrap_or("(path unknown)")
    ));
    doc.line(&format!("    SHA-256 {}", e.sha256));
    for (label, value) in [
        ("Signer", &e.signer),
        ("Product", &e.product),
        ("Version", &e.version),
    ] {
        if let Some(value) = value {
            doc.line(&format!("    {label}: {value}"));
        }
    }
}
