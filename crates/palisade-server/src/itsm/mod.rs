//! ITSM ticketing integration via REST (#203).
//!
//! A generic connector, defined as data, that opens and updates tickets
//! in an IT service management tool, maps ticket states to Palisade, lets
//! ticket state decide approval requests, and checks ticket references.
//! There are no vendor-specific code paths: a tool whose API cannot be
//! described by a definition needs a more expressive template engine, not
//! special-case code.
//!
//! - [`connector`]: the [`ItsmConnector`] definition (base URL, one of six
//!   authentication methods, `create`/`update`/`get`/`search`/`comment`
//!   request templates on the webhook template engine, JSONPath response
//!   extractors, `state_map`, `field_map`, polling, signed inbound
//!   callbacks, cutoff and representative service user), its validation
//!   and the dry-run tester.
//! - [`jsonpath`]: the bounded JSONPath subset used to read responses.
//! - [`examples`]: three vendor-neutral example connectors (`table-api`,
//!   `issue-tracker`, `psa-generic`).
//! - [`engine`]: the [`ItsmService`]: triggers, idempotent ticket
//!   creation, polling and inbound sync, ticket-driven approvals with the
//!   scope non-widening invariant, comment sync and sync-error surfacing.
//! - [`validation`]: `require_ticket` reference checks with an offline
//!   fallback, and the tray's post-request URL.
//! - [`routes`]: the `/api/v1/integrations/itsm` REST API.
//!
//! ISM-1582 (change governance with ticket references), ISM-1507
//! (privileged access requests validated against tickets) and the
//! Essential Eight application control exceptions process (approver and
//! ticket evidence).

#![forbid(unsafe_code)]

pub mod connector;
pub mod engine;
pub mod examples;
pub mod jsonpath;
pub mod routes;
pub mod validation;

#[cfg(test)]
mod tests;

pub use connector::{ItsmConnector, MappedState, TicketContext, TriggerKind};
pub use engine::{ItsmError, ItsmService, TicketDecision, TicketLink, narrow_grant};
pub use validation::{ItsmSettings, PostRequestUrl, ReferenceCheck, ReferenceTarget};
