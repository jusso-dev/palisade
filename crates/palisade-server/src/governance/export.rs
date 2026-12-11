//! Evidence exports (#211, #216): the exception register view and the
//! attestation record, as CSV and PDF.

use serde::{Deserialize, Serialize};

use super::Attestation;
use crate::baseline::pdf::document::Document;
use crate::mgmt::m2_controls::PolicyExceptionRecord;

/// One row of the exception register view over E09 objects (#211).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RegisterRow {
    /// Exception ID.
    pub id: String,
    /// Kind.
    pub kind: String,
    /// Object reference.
    pub object_ref: String,
    /// Scope (hosts, users, files) as compact JSON.
    pub scope: String,
    /// Justification.
    pub justification: String,
    /// Compensating controls (`description (lifetime, review date)`).
    pub compensating_controls: Vec<String>,
    /// Risk before.
    pub risk_rating_before: String,
    /// Risk after.
    pub risk_rating_after: String,
    /// Caveats.
    pub caveats: String,
    /// Owner.
    pub owner: String,
    /// Risk acceptor.
    pub accepted_by: String,
    /// Acceptance (Unix seconds).
    pub accepted_at_secs: Option<i64>,
    /// Expiry (Unix seconds).
    pub expires_at_secs: Option<i64>,
    /// Next review (Unix seconds).
    pub next_review_secs: i64,
    /// Ticket.
    pub ticket_ref: String,
    /// Effective status at export time.
    pub status: String,
}

/// Builds the register view, ordered by ID.
#[must_use]
pub fn register_rows(records: &[PolicyExceptionRecord], now: i64) -> Vec<RegisterRow> {
    let mut rows: Vec<RegisterRow> = records
        .iter()
        .map(|r| RegisterRow {
            id: r.id.clone(),
            kind: r.kind.as_str().to_owned(),
            object_ref: r.object_ref.clone(),
            scope: serde_json::to_string(&r.scope).unwrap_or_default(),
            justification: r.justification.clone(),
            compensating_controls: r
                .compensating_control_details
                .iter()
                .map(|c| {
                    format!(
                        "{} (lifetime {}d, review {})",
                        c.description, c.lifetime_days, c.review_date_secs
                    )
                })
                .chain(r.compensating_controls.iter().cloned())
                .collect(),
            risk_rating_before: r.risk_before.as_str().to_owned(),
            risk_rating_after: r.risk_after.as_str().to_owned(),
            caveats: r.caveats.clone().unwrap_or_default(),
            owner: r.owner_id.clone(),
            accepted_by: r.accepted_by.clone().unwrap_or_default(),
            accepted_at_secs: r.accepted_at_unix_secs,
            expires_at_secs: r.expires_at_unix_secs,
            next_review_secs: r.next_review_at_unix_secs,
            ticket_ref: r.ticket_ref.clone().unwrap_or_default(),
            status: r.effective_status(now).as_str().to_owned(),
        })
        .collect();
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    rows
}

/// RFC 4180 field quoting, with spreadsheet formula neutralisation.
fn csv_field(out: &mut String, field: &str) {
    let neutralised;
    let field = if field.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        neutralised = format!("'{field}");
        neutralised.as_str()
    } else {
        field
    };
    if field.contains([',', '"', '\n', '\r']) {
        out.push('"');
        out.push_str(&field.replace('"', "\"\""));
        out.push('"');
    } else {
        out.push_str(field);
    }
}

fn csv_row(out: &mut String, fields: &[&str]) {
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        csv_field(out, f);
    }
    out.push_str("\r\n");
}

fn opt(v: Option<i64>) -> String {
    v.map(|t| t.to_string()).unwrap_or_default()
}

/// The register as CSV.
#[must_use]
pub fn register_csv(rows: &[RegisterRow]) -> String {
    let mut out = String::new();
    csv_row(
        &mut out,
        &[
            "id",
            "kind",
            "object_ref",
            "scope",
            "justification",
            "compensating_controls",
            "risk_rating_before",
            "risk_rating_after",
            "caveats",
            "owner",
            "accepted_by",
            "accepted_at",
            "expires_at",
            "next_review",
            "ticket_ref",
            "status",
        ],
    );
    for r in rows {
        let controls = r.compensating_controls.join("; ");
        csv_row(
            &mut out,
            &[
                &r.id,
                &r.kind,
                &r.object_ref,
                &r.scope,
                &r.justification,
                &controls,
                &r.risk_rating_before,
                &r.risk_rating_after,
                &r.caveats,
                &r.owner,
                &r.accepted_by,
                &opt(r.accepted_at_secs),
                &opt(r.expires_at_secs),
                &r.next_review_secs.to_string(),
                &r.ticket_ref,
                &r.status,
            ],
        );
    }
    out
}

/// The attestation as CSV: a header block followed by one row per item.
#[must_use]
pub fn attestation_csv(att: &Attestation) -> String {
    let b = &att.body;
    let mut out = String::new();
    csv_row(&mut out, &["field", "value"]);
    let reviewers = b.reviewers.iter().cloned().collect::<Vec<_>>().join("; ");
    let before = versions(&b.policy_versions_before);
    let after = versions(&b.policy_versions_after);
    for (k, v) in [
        ("schema", b.schema.as_str()),
        ("attestation_id", b.id.as_str()),
        ("campaign_id", b.campaign_id.as_str()),
        ("campaign_name", b.campaign_name.as_str()),
        ("created_at", &b.campaign_created_at_secs.to_string()),
        ("due_at", &b.campaign_due_at_secs.to_string()),
        ("completed_at", &b.completed_at_secs.to_string()),
        ("reviewers", &reviewers),
        ("policy_versions_before", &before),
        ("policy_versions_after", &after),
        ("digest_sha256", att.digest.as_str()),
        ("kid", att.kid.as_str()),
        ("algorithm", att.algorithm.as_str()),
        ("signature", att.signature.as_str()),
        ("audit_seq", &opt(att.audit_seq)),
    ] {
        csv_row(&mut out, &[k, v]);
    }
    out.push_str("\r\n");
    csv_row(
        &mut out,
        &[
            "item_id",
            "kind",
            "object_ref",
            "display",
            "owner",
            "high_risk",
            "decision",
            "reviewer",
            "decided_at",
            "comment",
            "new_review_by",
            "change_ref",
        ],
    );
    for i in &b.items {
        csv_row(
            &mut out,
            &[
                &i.item_id,
                i.kind.as_str(),
                &i.object_ref,
                &i.display,
                &i.owner,
                if i.high_risk { "true" } else { "false" },
                i.decision.as_str(),
                &i.reviewer_id,
                &i.decided_at_secs.to_string(),
                i.comment.as_deref().unwrap_or(""),
                &opt(i.new_review_by_secs),
                i.change_ref.as_deref().unwrap_or(""),
            ],
        );
    }
    out
}

fn versions(v: &std::collections::BTreeMap<String, i64>) -> String {
    v.iter()
        .map(|(p, r)| format!("{p}=r{r}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Renders the attestation as a PDF.
///
/// # Errors
///
/// A message if the PDF could not be written.
pub fn attestation_pdf(att: &Attestation) -> Result<Vec<u8>, &'static str> {
    let b = &att.body;
    let mut doc = Document::new()?;
    doc.line("Ruleset review attestation (ISM-1582)");
    doc.line(&format!(
        "Campaign: {} ({})",
        b.campaign_name, b.campaign_id
    ));
    doc.line(&format!("Attestation: {}", b.id));
    doc.line(&format!(
        "Created {}   Due {}   Completed {}",
        b.campaign_created_at_secs, b.campaign_due_at_secs, b.completed_at_secs
    ));
    doc.line(&format!(
        "Reviewers: {}",
        b.reviewers.iter().cloned().collect::<Vec<_>>().join(", ")
    ));
    doc.line(&format!(
        "Policy versions before: {}",
        versions(&b.policy_versions_before)
    ));
    doc.line(&format!(
        "Policy versions after: {}",
        versions(&b.policy_versions_after)
    ));
    doc.line(&format!("Digest (SHA-256): {}", att.digest));
    doc.line(&format!("Signed by key {} ({})", att.kid, att.algorithm));
    if let Some(seq) = att.audit_seq {
        doc.line(&format!("Admin audit entry #{seq}"));
    }
    doc.line(&format!("Items: {}", b.items.len()));
    for i in &b.items {
        doc.line(&format!(
            "{} {} [{}] {} by {} at {}{}",
            i.decision.as_str(),
            i.kind.as_str(),
            i.object_ref,
            i.display,
            i.reviewer_id,
            i.decided_at_secs,
            i.comment
                .as_deref()
                .map(|c| format!(": {c}"))
                .unwrap_or_default()
        ));
    }
    doc.finish()
}

/// Renders the register as a PDF.
///
/// # Errors
///
/// A message if the PDF could not be written.
pub fn register_pdf(rows: &[RegisterRow]) -> Result<Vec<u8>, &'static str> {
    let mut doc = Document::new()?;
    doc.line("Exception register");
    doc.line(&format!("Entries: {}", rows.len()));
    for r in rows {
        doc.line(&format!(
            "{} {} [{}] risk {}->{} status {}",
            r.id, r.kind, r.object_ref, r.risk_rating_before, r.risk_rating_after, r.status
        ));
        doc.line(&format!(
            "  owner {} accepted by {} expires {} next review {}",
            r.owner,
            if r.accepted_by.is_empty() {
                "-"
            } else {
                &r.accepted_by
            },
            opt(r.expires_at_secs),
            r.next_review_secs
        ));
        doc.line(&format!("  justification: {}", r.justification));
        for c in &r.compensating_controls {
            doc.line(&format!("  control: {c}"));
        }
    }
    doc.finish()
}
