//! Shipped example connector definitions (#203).
//!
//! Three vendor-neutral starting points for common ITSM REST shapes, kept
//! as YAML in `crates/palisade-server/config/itsm/`:
//!
//! - `table-api`: records in tables, `{"result": {...}}` responses, basic
//!   authentication, ticket-driven approvals, comment sync and a signed
//!   inbound callback.
//! - `issue-tracker`: issues with a workflow status, bearer token,
//!   label-based correlation search and a body-HMAC inbound callback.
//! - `psa-generic`: PSA service tickets, OAuth 2.0 client credentials and
//!   an idempotency-key header, used for alerts, change windows and ticket
//!   references.
//!
//! They are examples: copy one, set `base_url` and create the secrets it
//! names.

#![forbid(unsafe_code)]

use super::connector::{ItsmConnector, ValidationIssue, parse_definition};

/// A shipped example.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExampleConnector {
    /// The connector id inside the file.
    pub id: &'static str,
    /// The file name.
    pub file: &'static str,
    /// The YAML source.
    pub yaml: &'static str,
}

/// Every shipped example.
pub const EXAMPLES: &[ExampleConnector] = &[
    ExampleConnector {
        id: "table-api",
        file: "table-api.yaml",
        yaml: include_str!("../../config/itsm/table-api.yaml"),
    },
    ExampleConnector {
        id: "issue-tracker",
        file: "issue-tracker.yaml",
        yaml: include_str!("../../config/itsm/issue-tracker.yaml"),
    },
    ExampleConnector {
        id: "psa-generic",
        file: "psa-generic.yaml",
        yaml: include_str!("../../config/itsm/psa-generic.yaml"),
    },
];

/// Finds an example by id.
#[must_use]
pub fn example(id: &str) -> Option<&'static ExampleConnector> {
    EXAMPLES.iter().find(|e| e.id == id)
}

impl ExampleConnector {
    /// Parses the example.
    ///
    /// # Errors
    ///
    /// As [`parse_definition`]; the shipped examples always parse.
    pub fn parse(&self) -> Result<ItsmConnector, Vec<ValidationIssue>> {
        parse_definition(self.yaml)
    }
}
