//! The application model (#72): what rules and the console refer to when
//! they mean "this application" rather than one file.

use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

/// The lowest membership confidence, in percent, at which the heuristics
/// put a file in an application. Below it a file is only suggested.
pub const MEMBERSHIP_THRESHOLD: u8 = 70;

/// How long ago the last execution may be for an application to count as
/// active, in days.
pub const ACTIVE_DAYS: i64 = 30;

/// How recent the first sighting must be for an application to count as
/// new, in days.
pub const NEW_DAYS: i64 = 7;

/// The longest application name, in characters.
pub const MAX_NAME_CHARS: usize = 200;

/// Fallback category label when an application matches no catalogue entry (#72).
pub const UNCATEGORISED: &str = "uncategorised";

/// What a member file does in its application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The program users start: it names the application.
    MainExe,
    /// Another program.
    Exe,
    /// A library.
    Dll,
    /// A kernel driver.
    Driver,
    /// A script.
    Script,
    /// The installer package.
    Installer,
    /// The uninstaller.
    Uninstaller,
    /// The updater.
    Updater,
    /// A packaged app or bundle.
    Package,
}

impl Role {
    /// The text form, as stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MainExe => "main_exe",
            Self::Exe => "exe",
            Self::Dll => "dll",
            Self::Driver => "driver",
            Self::Script => "script",
            Self::Installer => "installer",
            Self::Uninstaller => "uninstaller",
            Self::Updater => "updater",
            Self::Package => "package",
        }
    }

    /// Reads the text form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::MainExe,
            Self::Exe,
            Self::Dll,
            Self::Driver,
            Self::Script,
            Self::Installer,
            Self::Uninstaller,
            Self::Updater,
            Self::Package,
        ]
        .into_iter()
        .find(|r| r.as_str() == s)
    }
}

/// Where an application definition came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The grouping heuristics.
    Heuristic,
    /// A capture (packaging machine, running process, folder or share).
    Capture,
    /// The known-application catalogue (#78).
    Catalogue,
    /// An administrator.
    Manual,
    /// A learning window (#70).
    Learning,
}

impl Source {
    /// The text form, as stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Heuristic => "heuristic",
            Self::Capture => "capture",
            Self::Catalogue => "catalogue",
            Self::Manual => "manual",
            Self::Learning => "learning",
        }
    }

    /// Reads the text form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Heuristic,
            Self::Capture,
            Self::Catalogue,
            Self::Manual,
            Self::Learning,
        ]
        .into_iter()
        .find(|r| r.as_str() == s)
    }
}

/// One file of an application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// The file, by content hash (a file repository entry).
    pub sha256: Sha256Hex,
    /// What it does.
    pub role: Role,
    /// How sure the grouping is that it belongs, 0 to 100 (a 0 to 1 score,
    /// in percent). Manual and captured members are 100.
    pub confidence: u8,
    /// The product version of the file, for per-version views.
    pub version: Option<String>,
    /// Placed by an administrator or a capture: the heuristics never move
    /// it ("sticky" assignment).
    pub pinned: bool,
}

/// An application: files that are approved, versioned and reported on
/// together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Application {
    /// Stable ID. Regrouping keeps it while one of [`Self::keys`] still
    /// names the files, or most of the files are the same.
    pub id: Uuid7,
    /// The grouping keys the heuristics derived it from (for example
    /// `upgrade:{...}` or `root:c:\program files\example`), so regrouping
    /// finds the same application again. A merge keeps both sides' keys.
    pub keys: Vec<String>,
    /// Display name.
    pub name: String,
    /// An administrator chose the name: regrouping keeps it.
    pub custom_name: bool,
    /// The vendor: the trusted publisher, or else the version resource's
    /// company name.
    pub vendor: Option<String>,
    /// The lowest and highest product version among its programs.
    pub version_range: Option<(String, String)>,
    /// Its files.
    pub members: Vec<Member>,
    /// The trusted publishers that sign its files.
    pub publishers: Vec<String>,
    /// The folders it is installed in, lowercase.
    pub install_locations: Vec<String>,
    /// Windows Installer product and upgrade codes.
    pub product_codes: Vec<String>,
    /// Package family names.
    pub pfns: Vec<String>,
    /// Where the definition came from.
    pub source: Source,
    /// How sure the definition is, 0 to 100: the lowest member confidence.
    pub confidence: u8,
    /// A shared component (a runtime many applications load), not an
    /// application of its own.
    pub shared_component: bool,
    /// When a member was first seen.
    pub first_seen: Option<Timestamp>,
    /// When a member last ran or loaded.
    pub last_active: Option<Timestamp>,
    /// When a member was last seen at all.
    pub last_seen: Option<Timestamp>,
    /// Devices a member was seen or ran on.
    pub device_count: u32,
    /// Users who ran a member.
    pub user_count: u32,
    /// Free tags.
    pub tags: Vec<String>,
    /// The catalogue category (#78); `None` is uncategorised.
    pub category: Option<String>,
    /// Files an administrator removed: the heuristics never put them back.
    pub excluded: Vec<Sha256Hex>,
}

/// The status flags the console shows for an application.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// A member ran or loaded in the last [`ACTIVE_DAYS`] days.
    pub active_30d: bool,
    /// No member was seen at all in the last [`ACTIVE_DAYS`] days: only
    /// history remains.
    pub historical_only: bool,
    /// First seen in the last [`NEW_DAYS`] days.
    pub new_this_week: bool,
}

const DAY_MICROS: i64 = 86_400 * 1_000_000;

fn within(t: Option<Timestamp>, now: Timestamp, days: i64) -> bool {
    t.is_some_and(|t| now.unix_micros().saturating_sub(t.unix_micros()) <= days * DAY_MICROS)
}

impl Application {
    /// The status flags at `now`.
    #[must_use]
    pub fn status(&self, now: Timestamp) -> Status {
        let seen = self.last_seen.max(self.last_active);
        Status {
            active_30d: within(self.last_active, now, ACTIVE_DAYS),
            historical_only: !within(seen, now, ACTIVE_DAYS),
            new_this_week: within(self.first_seen, now, NEW_DAYS),
        }
    }

    /// The member for `sha256`.
    #[must_use]
    pub fn member(&self, sha256: &Sha256Hex) -> Option<&Member> {
        self.members.iter().find(|m| m.sha256 == *sha256)
    }

    /// The main program, if one is marked.
    #[must_use]
    pub fn main_exe(&self) -> Option<&Member> {
        self.members.iter().find(|m| m.role == Role::MainExe)
    }

    /// Recomputes [`Self::confidence`] from the members.
    pub fn refresh_confidence(&mut self) {
        self.confidence = self.members.iter().map(|m| m.confidence).min().unwrap_or(0);
    }

    /// The catalogue category, falling back to [`UNCATEGORISED`].
    #[must_use]
    pub fn effective_category(&self) -> &str {
        self.category.as_deref().unwrap_or(UNCATEGORISED)
    }
}

/// A checked application name: trimmed, 1 to [`MAX_NAME_CHARS`]
/// characters, no control characters.
///
/// # Errors
///
/// A message saying what is wrong.
pub fn check_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("an application name cannot be empty".to_owned());
    }
    if n.chars().count() > MAX_NAME_CHARS {
        return Err(format!(
            "an application name is at most {MAX_NAME_CHARS} characters"
        ));
    }
    if n.chars().any(char::is_control) {
        return Err("an application name cannot contain control characters".to_owned());
    }
    Ok(n.to_owned())
}
