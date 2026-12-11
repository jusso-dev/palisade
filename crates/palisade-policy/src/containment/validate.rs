//! Validation of containment profiles (#173).

use std::collections::BTreeSet;

use jiff::tz::TimeZoneDatabase;
use serde::Serialize;

use super::model::{
    Attachment, ContainmentProfile, Effect, Exception, ResourceKind, ResourcePattern, ScheduleZone,
    Section, SectionKind, Target, limits,
};
use super::pattern::{PathPattern, parse_destination};
use crate::scope::{Window, schedule::CompiledSchedule};

/// How serious a validation finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// The profile is accepted; the finding is advice.
    Warning,
    /// The profile is rejected.
    Error,
}

/// One validation finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProfileIssue {
    /// How serious it is.
    pub severity: Severity,
    /// A stable code, such as `section_duplicate`.
    pub code: &'static str,
    /// Where: a JSON-pointer-like path such as `/sections/1/exceptions/0`.
    pub at: String,
    /// What is wrong, for people.
    pub message: String,
}

struct Findings(Vec<ProfileIssue>);

impl Findings {
    fn error(&mut self, code: &'static str, at: impl Into<String>, message: impl Into<String>) {
        self.0.push(ProfileIssue {
            severity: Severity::Error,
            code,
            at: at.into(),
            message: message.into(),
        });
    }

    fn warn(&mut self, code: &'static str, at: impl Into<String>, message: impl Into<String>) {
        self.0.push(ProfileIssue {
            severity: Severity::Warning,
            code,
            at: at.into(),
            message: message.into(),
        });
    }
}

/// Whether any finding is an error.
#[must_use]
pub fn has_errors(issues: &[ProfileIssue]) -> bool {
    issues.iter().any(|i| i.severity == Severity::Error)
}

/// Validates a profile. An empty result, or only warnings, means it
/// compiles.
#[must_use]
pub fn validate(profile: &ContainmentProfile) -> Vec<ProfileIssue> {
    let mut f = Findings(Vec::new());
    text(
        &mut f,
        "/name",
        Some(&profile.name),
        limits::MAX_NAME_CHARS,
        true,
    );
    for (at, value) in [
        ("/description", &profile.description),
        ("/owner", &profile.owner),
        ("/justification", &profile.justification),
        ("/ticket_ref", &profile.ticket_ref),
    ] {
        text(&mut f, at, value.as_ref(), limits::MAX_TEXT_CHARS, false);
    }
    attachment(&mut f, &profile.scope);
    let mut seen = BTreeSet::new();
    for (i, section) in profile.sections.iter().enumerate() {
        let at = format!("/sections/{i}");
        if !seen.insert(section.kind) {
            f.error(
                "section_duplicate",
                &at,
                format!(
                    "a profile has at most one `{}` section",
                    section.kind.as_str()
                ),
            );
        }
        section_issues(&mut f, &at, section);
    }
    if let Some(schedule) = &profile.schedule {
        if schedule.when.timezone_basis.is_some() {
            f.error(
                "schedule_basis_set",
                "/schedule/when/timezone_basis",
                "set the clock with `zone`, not `timezone_basis`",
            );
        }
        if let ScheduleZone::Fixed(name) = &schedule.zone
            && TimeZoneDatabase::bundled().get(name).is_err()
        {
            f.error(
                "schedule_zone_unknown",
                "/schedule/zone",
                format!("`{name}` is not a known IANA time zone"),
            );
        }
        if schedule
            .when
            .windows
            .iter()
            .any(|w| Window::minutes(w).is_none())
            || !CompiledSchedule::compile(&schedule.when, crate::model::TimeZoneBasis::Utc)
                .is_valid()
        {
            f.error(
                "schedule_invalid",
                "/schedule/when",
                "a window or date range is not well formed",
            );
        }
    }
    if let (Some(review), Some(expires)) = (profile.review_by, profile.expires_at)
        && review > expires
    {
        f.warn(
            "review_after_expiry",
            "/review_by",
            "the review date is after the profile expires",
        );
    }
    f.0
}

fn text(f: &mut Findings, at: &str, value: Option<&String>, max: usize, required: bool) {
    match value {
        None if required => f.error("text_missing", at, "must be set"),
        None => {}
        Some(v) if required && v.trim().is_empty() => {
            f.error("text_missing", at, "must not be empty")
        }
        Some(v) if v.chars().count() > max => {
            f.error("text_too_long", at, format!("at most {max} characters"));
        }
        Some(v) if v.chars().any(|c| c.is_control() && c != '\n' && c != '\t') => {
            f.error("text_control", at, "must not contain control characters");
        }
        Some(_) => {}
    }
}

fn attachment(f: &mut Findings, scope: &Attachment) {
    let Attachment::Standalone { target, .. } = scope else {
        return;
    };
    let at = "/scope/target";
    let count = match target {
        Target::AppRef { apps } => Some(apps.len()),
        Target::RuleRef { rules } => Some(rules.len()),
        Target::ProcessTreeOf { images } => {
            for (i, image) in images.iter().enumerate() {
                if let Err(e) = PathPattern::parse(image, false) {
                    f.error("pattern_invalid", format!("{at}/images/{i}"), e);
                }
            }
            Some(images.len())
        }
        Target::FileOrigin { origins } => Some(origins.len()),
        Target::AnyPermitted | Target::AnyUnpermitted => None,
    };
    match count {
        Some(0) => f.error("target_empty", at, "a target needs at least one value"),
        Some(n) if n > limits::MAX_TARGET_VALUES => f.error(
            "target_too_large",
            at,
            format!("at most {} values", limits::MAX_TARGET_VALUES),
        ),
        _ => {}
    }
}

fn section_issues(f: &mut Findings, at: &str, section: &Section) {
    if section.kind == SectionKind::Clipboard {
        f.warn(
            "section_future",
            at,
            "the clipboard section is reserved for the future and is not enforced",
        );
    }
    if section.section_mode_override && section.mode.is_none() {
        f.error(
            "section_override_without_mode",
            at,
            "`section_mode_override` needs a section `mode`",
        );
    }
    if section.exceptions.len() > limits::MAX_EXCEPTIONS_PER_SECTION {
        f.error(
            "section_too_many_exceptions",
            at,
            format!("at most {} exceptions", limits::MAX_EXCEPTIONS_PER_SECTION),
        );
    }
    for (i, exception) in section.exceptions.iter().enumerate() {
        exception_issues(f, &format!("{at}/exceptions/{i}"), section, exception);
    }
}

fn exception_issues(f: &mut Findings, at: &str, section: &Section, e: &Exception) {
    let kind = section.kind;
    let allowed = kind.operations();
    let mut seen = 0u32;
    for op in &e.operations {
        if !allowed.contains(op) {
            f.error(
                "operation_invalid",
                format!("{at}/operations"),
                format!(
                    "`{op:?}` is not an operation of a `{}` section",
                    kind.as_str()
                ),
            );
        }
        if seen & op.bit() != 0 {
            f.error(
                "operation_duplicate",
                format!("{at}/operations"),
                "listed twice",
            );
        }
        seen |= op.bit();
    }
    let res_at = format!("{at}/resource");
    match (kind.resource_kind(), &e.resource) {
        (ResourceKind::FilePath, ResourcePattern::Path(p)) => {
            pattern_text(f, &res_at, p);
            if let Err(err) = PathPattern::parse(p, false) {
                f.error("pattern_invalid", &res_at, err);
            }
        }
        (ResourceKind::RegistryPath, ResourcePattern::Path(p)) => {
            pattern_text(f, &res_at, p);
            if let Err(err) = PathPattern::parse(p, true) {
                f.error("pattern_invalid", &res_at, err);
            } else if p.trim_start().starts_with('%') {
                f.error(
                    "pattern_invalid",
                    &res_at,
                    "registry patterns cannot use path variables",
                );
            }
        }
        (ResourceKind::Network, ResourcePattern::Network(n)) => {
            if let Err(err) = parse_destination(&n.to) {
                f.error("pattern_invalid", &res_at, err);
            }
            if n.ports.len() > limits::MAX_PORT_RANGES {
                f.error(
                    "ports_too_many",
                    &res_at,
                    format!("at most {} port ranges", limits::MAX_PORT_RANGES),
                );
            }
            if n.ports.iter().any(|r| r.last() < r.from) {
                f.error(
                    "ports_invalid",
                    &res_at,
                    "a port range ends before it starts",
                );
            }
        }
        (ResourceKind::Device, ResourcePattern::Device(d)) => {
            pattern_text(f, &res_at, d);
            if d.trim().is_empty() {
                f.error("pattern_invalid", &res_at, "must not be empty");
            }
        }
        (ResourceKind::None, _) => {}
        (expected, _) => f.error(
            "resource_kind_mismatch",
            &res_at,
            format!(
                "a `{}` section needs a {expected:?} resource",
                kind.as_str()
            ),
        ),
    }
    if e.break_inheritance {
        let effect = e
            .effect
            .unwrap_or_else(|| section.stance.exception_effect());
        if kind != SectionKind::ChildProcess || effect != Effect::Allow {
            f.error(
                "break_inheritance_invalid",
                format!("{at}/break_inheritance"),
                "only an allowing `child_process` exception can break inheritance",
            );
        } else {
            f.warn(
                "break_inheritance_audited",
                format!("{at}/break_inheritance"),
                "children started through this exception run uncontained; every use is audited",
            );
        }
    }
    text(
        f,
        &format!("{at}/comment"),
        e.comment.as_ref(),
        limits::MAX_TEXT_CHARS,
        false,
    );
}

fn pattern_text(f: &mut Findings, at: &str, p: &str) {
    if p.len() > limits::MAX_PATTERN_BYTES {
        f.error(
            "pattern_too_long",
            at,
            format!("at most {} bytes", limits::MAX_PATTERN_BYTES),
        );
    }
}
