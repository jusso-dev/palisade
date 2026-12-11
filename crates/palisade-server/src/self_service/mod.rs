//! Self-service application catalogue (#145).
//!
//! A curated, tenant-managed catalogue of pre-approved applications that
//! end users browse and install from without an admin. This is distinct
//! from the vendor-curated application definitions in [`crate::catalogue`]
//! (#78): here the *tenant* publishes what users may self-serve.
//!
//! - [`model`]: [`model::CatalogueItem`], its install sources (always
//!   SHA-256 pinned, HTTPS only), trust method, visibility, licence,
//!   elevation and governance fields, and their validation.
//! - [`sanitise`]: the strict SVG icon sanitiser and the Markdown subset
//!   sanitiser for descriptions and instructions.
//! - [`licence`]: atomic seat assignment (`per_device | per_user`),
//!   reclaim of unused seats, seat reports, and AES-256-GCM sealed
//!   licence keys.
//! - [`store`]: versioned publishing, the blocklist conflict guard,
//!   approved alternatives for block dialogs (`{catalogue.alternatives}`),
//!   install brokering with scoped grants, requests for apps not in the
//!   catalogue, the catalogue log, offline entitlements and JSON
//!   import/export.
//! - [`routes`]: the routes under `/api/v1/self-service`.
//!
//! The catalogue sits on top of enforcement and never replaces it
//! (Essential Eight application control): items cannot override the
//! blocklist, and the trust an install grants is scoped to the item's
//! application rules and the installer's process tree, never a blanket
//! allow (ISM-1657).

#![forbid(unsafe_code)]

pub mod licence;
pub mod model;
pub mod routes;
pub mod sanitise;
pub mod store;

pub use store::SelfServiceStore;

#[cfg(test)]
mod tests;
