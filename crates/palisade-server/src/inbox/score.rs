//! The inbox priority score (#79): a documented, reproducible formula an
//! administrator can reweight.
//!
//! ```text
//! impact = devices     × log2(1 + devices)
//!        + executions  × log2(1 + executions in the last 30 days)
//!        + would_block × log2(1 + blocked and would-block executions)
//! risk   = unsigned        if a file has no trusted publisher
//!        + user_writable   if a file was seen in a folder users can write
//!        + masquerade      if a file's masquerade score is 50 or more
//!        + propagating     if a file is spreading without approval (#76)
//!        + rare          if an undecided file is on at most two tenant devices
//!        + singleton     if an undecided file is on exactly one tenant device
//!        + server_device   if a scoped host reports a server OS
//!        + catalogue_risk × the catalogue's combined rating, 1 to 10 (#78)
//!        + review_priority if the catalogue category is reviewed first
//!        + end_of_life     if the catalogue entry is past end of life
//!        + known_malicious if the catalogue lists it as malicious
//! credit = low_risk_credit if the catalogue matched it with a combined
//!          rating of 3 or less and every file has a trusted publisher and
//!          a product name
//! score  = max(0, impact + risk − credit)
//! ```
//!
//! `log2` is the integer base-2 logarithm, so the score is an integer and
//! the same inputs always give the same score. Every name above is a field
//! of [`Weights`].

use serde::{Deserialize, Serialize};

/// The largest weight.
pub const MAX_WEIGHT: u32 = 1000;

/// The score's weights and its priority bands. Every field has a default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Weights {
    /// Per doubling of devices.
    pub devices: u32,
    /// Per doubling of executions in the last 30 days.
    pub executions: u32,
    /// Per doubling of blocked and would-block executions.
    pub would_block: u32,
    /// A file without a trusted publisher.
    pub unsigned: u32,
    /// A file seen in a folder users can write.
    pub user_writable: u32,
    /// A masquerading file.
    pub masquerade: u32,
    /// A file spreading without approval.
    pub propagating: u32,
    /// An undecided file is rare in tenant inventory.
    pub rare: u32,
    /// Additional weight if an undecided file is a singleton.
    pub singleton: u32,
    /// A member file was observed on a server-class host.
    pub server_device: u32,
    /// Per point of the catalogue's combined rating.
    pub catalogue_risk: u32,
    /// A catalogue category reviewed first.
    pub review_priority: u32,
    /// A catalogue entry past end of life.
    pub end_of_life: u32,
    /// A known malicious tool.
    pub known_malicious: u32,
    /// Taken off a catalogue-matched, low-risk item with publisher and
    /// product identity.
    pub low_risk_credit: u32,
    /// A score at or over this is `high`.
    pub high_at: u32,
    /// A score at or over this (and under `high_at`) is `medium`.
    pub medium_at: u32,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            devices: 10,
            executions: 5,
            would_block: 10,
            unsigned: 15,
            user_writable: 20,
            masquerade: 40,
            propagating: 30,
            rare: 10,
            singleton: 5,
            server_device: 15,
            catalogue_risk: 3,
            review_priority: 15,
            end_of_life: 10,
            known_malicious: 100,
            low_risk_credit: 20,
            high_at: 80,
            medium_at: 40,
        }
    }
}

impl Weights {
    /// Checks the weights.
    ///
    /// # Errors
    ///
    /// A message when a weight is over [`MAX_WEIGHT`] or `medium_at` is
    /// over `high_at`.
    pub fn check(&self) -> Result<(), String> {
        let all = [
            self.devices,
            self.executions,
            self.would_block,
            self.unsigned,
            self.user_writable,
            self.masquerade,
            self.propagating,
            self.rare,
            self.singleton,
            self.server_device,
            self.catalogue_risk,
            self.review_priority,
            self.end_of_life,
            self.known_malicious,
            self.low_risk_credit,
            self.high_at,
            self.medium_at,
        ];
        if all.iter().any(|w| *w > MAX_WEIGHT) {
            return Err(format!("a weight is at most {MAX_WEIGHT}"));
        }
        if self.medium_at > self.high_at {
            return Err("`medium_at` cannot be over `high_at`".to_owned());
        }
        Ok(())
    }

    /// The band of `score`.
    #[must_use]
    pub const fn band(&self, score: u64) -> Band {
        if score >= self.high_at as u64 {
            Band::High
        } else if score >= self.medium_at as u64 {
            Band::Medium
        } else {
            Band::Low
        }
    }
}

/// A priority band, for escalation thresholds and display.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Band {
    /// Under `medium_at`.
    Low,
    /// From `medium_at`.
    Medium,
    /// From `high_at`.
    High,
}

/// What the score reads about an item.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Signals {
    /// Devices the item's files are on.
    pub devices: u64,
    /// Executions and loads in the last 30 days.
    pub executions: u64,
    /// Blocked and would-block executions.
    pub would_block: u64,
    /// A file has no trusted publisher.
    pub unsigned: bool,
    /// A file was seen in a folder users can write.
    pub user_writable: bool,
    /// A file masquerades.
    pub masquerade: bool,
    /// A file is spreading without approval.
    pub propagating: bool,
    /// Tenant inventory flags for the item's undecided files.
    pub rarity: crate::analytics::rarity::FileRarity,
    /// A scoped host reported a server OS.
    pub server_device: bool,
    /// The catalogue's combined rating, if it matched.
    pub catalogue_combined: Option<u8>,
    /// A catalogue category reviewed first.
    pub review_priority: bool,
    /// Past end of life.
    pub end_of_life: bool,
    /// A known malicious tool.
    pub known_malicious: bool,
    /// Every file has a trusted publisher and a product name.
    pub publisher_product: bool,
}

/// The highest catalogue combined rating that earns the low-risk credit.
pub const LOW_RISK_COMBINED: u8 = 3;

fn log2p1(n: u64) -> u64 {
    u64::from(n.saturating_add(1).ilog2())
}

/// The score of `s` under `w`.
#[must_use]
pub fn score(s: &Signals, w: &Weights) -> u64 {
    let flag = |on: bool, weight: u32| if on { u64::from(weight) } else { 0 };
    let impact = u64::from(w.devices) * log2p1(s.devices)
        + u64::from(w.executions) * log2p1(s.executions)
        + u64::from(w.would_block) * log2p1(s.would_block);
    let risk = flag(s.unsigned, w.unsigned)
        + flag(s.user_writable, w.user_writable)
        + flag(s.masquerade, w.masquerade)
        + flag(s.propagating, w.propagating)
        + flag(s.rarity.rare == Some(true), w.rare)
        + flag(s.rarity.singleton == Some(true), w.singleton)
        + flag(s.server_device, w.server_device)
        + u64::from(w.catalogue_risk) * u64::from(s.catalogue_combined.unwrap_or(0))
        + flag(s.review_priority, w.review_priority)
        + flag(s.end_of_life, w.end_of_life)
        + flag(s.known_malicious, w.known_malicious);
    let credit = flag(
        s.publisher_product
            && !s.known_malicious
            && s.catalogue_combined.is_some_and(|c| c <= LOW_RISK_COMBINED),
        w.low_risk_credit,
    );
    (impact + risk).saturating_sub(credit)
}
