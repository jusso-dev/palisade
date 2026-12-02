//! Streaming input for recorded JSON-lines journals (the development ingest
//! writes one canonical event per line). A parse or I/O error aborts the run.

use std::io::{BufRead, Read};

use palisade_proto::comms::ingest::MAX_EVENTS_BODY;
use palisade_proto::events::{Event, TenantId};

use super::{AnalysisError, PAGE_SIZE, Report, Request, analyse_pages};

/// Analyse a fixed journal of previously ingested event envelopes. The reader
/// supplies source order for duplicate IDs. Only the named tenant and requested
/// devices contribute. RAM used by the reader is bounded by page and line size.
///
/// # Errors
///
/// Returns a journal error on a malformed or oversized record, and the same
/// analysis errors as [`super::analyse`]. No partial report is returned.
pub fn analyse_journal(
    req: &Request<'_>,
    tenant: TenantId,
    mut reader: impl BufRead,
) -> Result<Report, AnalysisError> {
    let mut line = String::new();
    let mut row = 0u64;
    let pages = std::iter::from_fn(|| {
        let mut page = Vec::new();
        let mut bytes = 0;
        // Both limits matter: a file may hold large, schema-valid events.
        while bytes < MAX_EVENTS_BODY && page.len() < PAGE_SIZE.get() {
            line.clear();
            row += 1;
            let read = reader
                .by_ref()
                .take(MAX_EVENTS_BODY as u64 + 2)
                .read_line(&mut line);
            match read {
                Ok(0) => break,
                Ok(n) => bytes += n,
                Err(_) => {
                    return Some(Err(AnalysisError::Journal(format!(
                        "cannot read journal row {row}"
                    ))));
                }
            }
            let json = line.strip_suffix('\n').unwrap_or(&line);
            let json = json.strip_suffix('\r').unwrap_or(json);
            if json.len() > MAX_EVENTS_BODY {
                return Some(Err(AnalysisError::Journal(format!(
                    "journal row {row} exceeds the ingest limit"
                ))));
            }
            match Event::from_json(json) {
                Ok(event) if event.tenant_id == tenant => page.push(event),
                Ok(_) => (),
                Err(_) => {
                    return Some(Err(AnalysisError::Journal(format!(
                        "invalid event at journal row {row}"
                    ))));
                }
            }
        }
        (bytes != 0).then_some(Ok(page))
    });
    analyse_pages(req, pages)
}
