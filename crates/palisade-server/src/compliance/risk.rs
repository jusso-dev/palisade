//! Risk acceptance (#208).
//!
//! An accepted risk is recorded per control and asset class, or for a whole
//! strategy. It never changes an outcome: an ineffective control stays
//! ineffective, with an "accepted risk" badge, and the achieved-level
//! calculation does not count it as met. A strategy-wide acceptance without
//! compensating controls puts the strategy at ML0, as the Essential Eight
//! FAQ says.
//!
//! An acceptance lasts at most a year; [`RiskAcceptance::validate`] rejects
//! a longer one. [`RiskAcceptance::reminder`] gives the 30, 7 and 0 day
//! expiry notifications (#205).

use palisade_policy::model::lifecycle::RiskRating;
use palisade_proto::events::Timestamp;
use serde::{Deserialize, Serialize};

use super::{AssetClass, IsmId, Strategy};

/// The longest an acceptance may last: 365 days, in microseconds.
pub const MAX_LIFETIME_MICROS: i64 = 365 * 86_400 * 1_000_000;

/// The days before expiry at which owners are reminded.
pub const REMINDER_DAYS: [i64; 3] = [30, 7, 0];

/// What an acceptance covers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Target {
    /// One control for one asset class.
    Control {
        /// The control.
        ism_id: IsmId,
        /// The asset class.
        scope: AssetClass,
    },
    /// Every control of a strategy.
    Strategy {
        /// The strategy.
        strategy: Strategy,
    },
}

/// A recorded risk acceptance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskAcceptance {
    /// What is accepted.
    pub target: Target,
    /// Why the risk is accepted.
    pub justification: String,
    /// Controls that compensate, as free text or ISM IDs.
    #[serde(default)]
    pub compensating_controls: Vec<String>,
    /// The risk without compensating controls.
    pub risk_before: RiskRating,
    /// The residual risk.
    pub risk_after: RiskRating,
    /// The role of the person who accepted it.
    pub accepted_by: String,
    /// When it was accepted.
    pub accepted_at: Timestamp,
    /// When it lapses, at most a year after `accepted_at`.
    pub expires_at: Timestamp,
    /// When it is next reviewed, no later than `expires_at`.
    pub review_date: Timestamp,
}

/// Why an acceptance was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcceptanceError {
    /// `expires_at` is not after `accepted_at`, or more than a year later.
    Lifetime,
    /// `review_date` is outside `accepted_at..=expires_at`.
    ReviewDate,
    /// The residual risk is higher than the risk before.
    RiskIncreased,
    /// A required text field is empty.
    Empty(&'static str),
}

impl std::fmt::Display for AcceptanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lifetime => {
                f.write_str("an acceptance must expire after it is accepted, and within a year")
            }
            Self::ReviewDate => {
                f.write_str("the review date must fall between acceptance and expiry")
            }
            Self::RiskIncreased => f.write_str("risk_after must not exceed risk_before"),
            Self::Empty(field) => write!(f, "{field} must not be empty"),
        }
    }
}

impl std::error::Error for AcceptanceError {}

impl RiskAcceptance {
    /// Checks the record.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self) -> Result<(), AcceptanceError> {
        let (from, to) = (
            self.accepted_at.unix_micros(),
            self.expires_at.unix_micros(),
        );
        if to <= from || to - from > MAX_LIFETIME_MICROS {
            return Err(AcceptanceError::Lifetime);
        }
        if self.review_date < self.accepted_at || self.review_date > self.expires_at {
            return Err(AcceptanceError::ReviewDate);
        }
        if self.risk_after > self.risk_before {
            return Err(AcceptanceError::RiskIncreased);
        }
        if self.justification.trim().is_empty() {
            return Err(AcceptanceError::Empty("justification"));
        }
        if self.accepted_by.trim().is_empty() {
            return Err(AcceptanceError::Empty("accepted_by"));
        }
        Ok(())
    }

    /// Whether the acceptance is in force at `now`.
    #[must_use]
    pub fn active(&self, now: Timestamp) -> bool {
        self.accepted_at <= now && now < self.expires_at
    }

    /// Whether it covers `ism_id` for `scope` (directly, or through one of
    /// the control's strategies).
    #[must_use]
    pub fn covers(&self, ism_id: &IsmId, scope: AssetClass, strategies: &[Strategy]) -> bool {
        match &self.target {
            Target::Control {
                ism_id: id,
                scope: s,
            } => id == ism_id && *s == scope,
            Target::Strategy { strategy } => strategies.contains(strategy),
        }
    }

    /// A strategy-wide acceptance without compensating controls, which
    /// places the strategy at ML0.
    #[must_use]
    pub fn uncompensated_strategy(&self) -> Option<Strategy> {
        match self.target {
            Target::Strategy { strategy } if self.compensating_controls.is_empty() => {
                Some(strategy)
            }
            _ => None,
        }
    }

    /// The reminder due at `now`, if any: the largest of [`REMINDER_DAYS`]
    /// whose day `now` falls on (whole days until expiry, rounded down).
    #[must_use]
    pub fn reminder(&self, now: Timestamp) -> Option<i64> {
        let left = self.expires_at.unix_micros() - now.unix_micros();
        if left < 0 {
            return None;
        }
        let days = left / (86_400 * 1_000_000);
        REMINDER_DAYS.into_iter().find(|d| *d == days)
    }
}
