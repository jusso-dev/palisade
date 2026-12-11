//! Launch and scope facts, and how rule matchers and scope filters test
//! them (#151).

use serde::{Deserialize, Serialize};

use super::model::{
    DevicePosture, ExecutionLevel, FileMatcher, LaunchSource, NetworkLocation, ScopeFilter,
    TimeWindow, Weekday,
};
use crate::child_process::matcher::compile_bounded_regex;
use crate::model::Timestamp;
use crate::native::simulate::wildcard_match_ci;
use crate::ops::fold;

/// Minutes in a day.
pub const DAY_MINUTES: u16 = 24 * 60;

/// File-name fragments the OS's installer detection treats as "needs
/// administrator" when the manifest says nothing.
pub const INSTALLER_NAME_HINTS: [&str; 4] = ["setup", "install", "update", "patch"];

/// Extensions that always need elevation (Windows Installer packages,
/// patches and update packages).
pub const INSTALLER_EXTENSIONS: [&str; 3] = ["msi", "msp", "msu"];

/// What the agent reports about the launched file and how it was launched.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchFacts {
    /// The full path.
    pub path: String,
    /// The file name.
    pub file_name: String,
    /// The verified publisher, if signed and verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The product name from the version resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The SHA-256 of the file, in hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The command line.
    #[serde(default)]
    pub command_line: String,
    /// The execution level the embedded manifest asks for, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_level: Option<ExecutionLevel>,
    /// The agent's installer detection (version resource strings, MSI
    /// markers) flagged the file.
    #[serde(default)]
    pub installer_detected: bool,
    /// How the launch reached the agent.
    #[serde(default)]
    pub launch_source: LaunchSource,
    /// The elevation session ID of the parent process, if it is elevated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_elevation_id: Option<String>,
    /// The file is a Palisade binary.
    #[serde(default)]
    pub palisade_binary: bool,
}

impl LaunchFacts {
    /// Whether the file needs an administrator token: the manifest asks for
    /// `requireAdministrator` or `highestAvailable`, the file is a Windows
    /// Installer package, or installer detection flags it (by the agent's
    /// own heuristics or a setup/install/update/patch file name) and the
    /// manifest does not say `asInvoker`.
    #[must_use]
    pub fn requires_elevation(&self) -> bool {
        let name = self.file_name.to_ascii_lowercase();
        let installer_ext = name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| INSTALLER_EXTENSIONS.contains(&ext));
        match self.execution_level {
            Some(ExecutionLevel::RequireAdministrator | ExecutionLevel::HighestAvailable) => true,
            Some(ExecutionLevel::AsInvoker) => installer_ext,
            None => {
                installer_ext
                    || self.installer_detected
                    || INSTALLER_NAME_HINTS.iter().any(|h| name.contains(h))
            }
        }
    }
}

/// What the agent reports about the user, device and session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeFacts {
    /// The user's SID.
    pub user_sid: String,
    /// The user's account name.
    #[serde(default)]
    pub account_name: String,
    /// The user's groups (SIDs and names), nested groups expanded.
    #[serde(default)]
    pub groups: Vec<String>,
    /// The user is a local administrator.
    #[serde(default)]
    pub admin_user: bool,
    /// The computer name.
    #[serde(default)]
    pub computer_name: String,
    /// The device groups.
    #[serde(default)]
    pub computer_groups: Vec<String>,
    /// The device tags.
    #[serde(default)]
    pub device_tags: Vec<String>,
    /// The network the device is on.
    #[serde(default)]
    pub network: NetworkLocation,
    /// The device posture.
    #[serde(default)]
    pub posture: DevicePosture,
    /// The requester's session is locked or disconnected.
    #[serde(default)]
    pub session_locked: bool,
}

/// The first part of a [`FileMatcher`] a launch failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatcherMiss {
    /// No path wildcard matched.
    Path,
    /// No file-name wildcard matched.
    FileName,
    /// No publisher matched.
    Publisher,
    /// No product matched.
    Product,
    /// No hash matched.
    Sha256,
    /// No command-line expression matched.
    CommandLine,
    /// The file does, or does not, need elevation.
    RequiresElevation,
    /// The launch came from another source.
    LaunchSource,
    /// The parent is not in a listed elevation session.
    ParentElevationId,
}

fn text_eq(a: &str, b: &str) -> bool {
    fold(a.trim(), false) == fold(b.trim(), false)
}

fn any_text_eq(wanted: &[String], have: Option<&str>) -> bool {
    have.is_some_and(|h| wanted.iter().any(|w| text_eq(w, h)))
}

fn any_text_in(wanted: &[String], have: &[String]) -> bool {
    wanted.iter().any(|w| have.iter().any(|h| text_eq(w, h)))
}

/// Tests `facts` against `m`; `Err` names the first part that failed. An
/// expression that does not compile never matches (the linter rejects it).
///
/// # Errors
///
/// The first [`MatcherMiss`].
pub fn match_file(m: &FileMatcher, facts: &LaunchFacts) -> Result<(), MatcherMiss> {
    let check = |ok: bool, miss: MatcherMiss| if ok { Ok(()) } else { Err(miss) };
    check(
        m.paths.is_empty() || m.paths.iter().any(|p| wildcard_match_ci(p, &facts.path)),
        MatcherMiss::Path,
    )?;
    check(
        m.file_names.is_empty()
            || m.file_names
                .iter()
                .any(|p| wildcard_match_ci(p, &facts.file_name)),
        MatcherMiss::FileName,
    )?;
    check(
        m.publishers.is_empty() || any_text_eq(&m.publishers, facts.publisher.as_deref()),
        MatcherMiss::Publisher,
    )?;
    check(
        m.products.is_empty() || any_text_eq(&m.products, facts.product.as_deref()),
        MatcherMiss::Product,
    )?;
    check(
        m.sha256.is_empty()
            || facts.sha256.as_deref().is_some_and(|h| {
                m.sha256
                    .iter()
                    .any(|w| w.trim().eq_ignore_ascii_case(h.trim()))
            }),
        MatcherMiss::Sha256,
    )?;
    check(
        m.command_lines.is_empty()
            || m.command_lines.iter().any(|p| {
                compile_bounded_regex(p, false).is_ok_and(|re| re.is_match(&facts.command_line))
            }),
        MatcherMiss::CommandLine,
    )?;
    check(
        m.requires_elevation
            .is_none_or(|want| want == facts.requires_elevation()),
        MatcherMiss::RequiresElevation,
    )?;
    check(
        m.launch_sources.is_empty() || m.launch_sources.contains(&facts.launch_source),
        MatcherMiss::LaunchSource,
    )?;
    check(
        m.parent_elevation_ids.is_empty()
            || facts
                .parent_elevation_id
                .as_deref()
                .is_some_and(|id| m.parent_elevation_ids.iter().any(|w| w == id)),
        MatcherMiss::ParentElevationId,
    )
}

const MINUTE_SECS: i64 = 60;
const DAY_SECS: i64 = 86_400;

/// The weekday and minute of the day of `now` at `offset_minutes` from UTC.
#[must_use]
pub fn local_day_minute(now: Timestamp, offset_minutes: i16) -> (Weekday, u16) {
    let local = now
        .0
        .saturating_add(i64::from(offset_minutes) * MINUTE_SECS);
    // 1970-01-01 was a Thursday, index 3 from Monday.
    let day = usize::try_from((local.div_euclid(DAY_SECS) + 3).rem_euclid(7)).unwrap_or(0);
    let minute = u16::try_from(local.rem_euclid(DAY_SECS) / MINUTE_SECS).unwrap_or(0);
    (Weekday::ALL[day], minute)
}

fn previous(day: Weekday) -> Weekday {
    let i = Weekday::ALL.iter().position(|d| *d == day).unwrap_or(0);
    Weekday::ALL[(i + 6) % 7]
}

/// Whether `now` falls in `w`.
#[must_use]
pub fn in_window(w: &TimeWindow, now: Timestamp) -> bool {
    let (day, minute) = local_day_minute(now, w.utc_offset_minutes);
    let on = |d: Weekday| w.days.is_empty() || w.days.contains(&d);
    if w.start < w.end {
        on(day) && (w.start..w.end).contains(&minute)
    } else if w.start > w.end {
        (on(day) && minute >= w.start) || (on(previous(day)) && minute < w.end)
    } else {
        false
    }
}

/// Whether `filter` matches `facts` at `now`.
#[must_use]
pub fn scope_matches(filter: &ScopeFilter, facts: &ScopeFacts, now: Timestamp) -> bool {
    match filter {
        ScopeFilter::All(fs) => fs.iter().all(|f| scope_matches(f, facts, now)),
        ScopeFilter::Any(fs) => fs.iter().any(|f| scope_matches(f, facts, now)),
        ScopeFilter::Not(f) => !scope_matches(f, facts, now),
        ScopeFilter::Accounts(want) => {
            any_text_eq(want, Some(&facts.user_sid)) || any_text_eq(want, Some(&facts.account_name))
        }
        ScopeFilter::Groups(want) => any_text_in(want, &facts.groups),
        ScopeFilter::AdminUser(want) => *want == facts.admin_user,
        ScopeFilter::Computers(want) => want
            .iter()
            .any(|p| wildcard_match_ci(p, &facts.computer_name)),
        ScopeFilter::ComputerGroups(want) => any_text_in(want, &facts.computer_groups),
        ScopeFilter::DeviceTags(want) => any_text_in(want, &facts.device_tags),
        ScopeFilter::NetworkLocations(want) => want.contains(&facts.network),
        ScopeFilter::DevicePostures(want) => want.contains(&facts.posture),
        ScopeFilter::TimeWindow(w) => in_window(w, now),
    }
}
