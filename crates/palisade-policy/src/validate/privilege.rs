//! Validation of the privileged-access settings (`admin_removal`,
//! `privileged_groups`, `admin_hygiene`) (#161).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use crate::model::PolicyDocument;
use crate::model::privilege::{
    AdminRemovalMode, AdminRemovalSettings, BuiltinAdmin, PreservedPrincipal, ProtectionMode,
    limits,
};

use super::{ErrorCode, Validator};

const BASE: &str = "/policy/settings";

/// Whether `text` is a usable principal or group pattern: not empty, not
/// too long, no control characters, and if it looks like a SID, a valid one.
fn valid_pattern(text: &str) -> bool {
    let t = text.trim();
    !t.is_empty()
        && t == text
        && t.chars().count() <= limits::MAX_PATTERN_CHARS
        && !t.chars().any(char::is_control)
        && (!looks_like_sid(t) || crate::context::normalize_sid(t).is_some())
}

fn looks_like_sid(text: &str) -> bool {
    text.len() > 2 && text.as_bytes()[..2].eq_ignore_ascii_case(b"s-")
}

impl Validator {
    pub(super) fn privilege(&mut self, doc: &PolicyDocument) {
        let s = &doc.policy.settings;
        if let Some(r) = &s.admin_removal {
            self.admin_removal(r);
        }
        if let Some(p) = &s.privileged_groups {
            let base = format!("{BASE}/privileged_groups");
            self.group_lists(&base, p.groups.len(), &p.custom_groups);
            if p.mode == ProtectionMode::EveryoneExceptPreserved
                && s.admin_removal
                    .as_ref()
                    .is_none_or(|r| r.preserve.is_empty() && r.break_glass_account.is_none())
            {
                self.push(
                    ErrorCode::PrivilegeNoRecoveryPrincipal,
                    &format!("{base}/mode"),
                    "`everyone_except_preserved` with no preserved principal or break-glass account blocks every administrator; only a support token can then change the protected groups",
                );
            }
        }
        if let Some(h) = &s.admin_hygiene {
            let base = format!("{BASE}/admin_hygiene");
            if h.inactive_days == 0 || h.inactive_days > limits::INACTIVE_DAYS_MAX {
                self.push(
                    ErrorCode::SettingOutOfRange,
                    &format!("{base}/inactive_days"),
                    format!(
                        "{} is outside 1..={}",
                        h.inactive_days,
                        limits::INACTIVE_DAYS_MAX
                    ),
                );
            }
            if h.builtin_admin_password_max_age_days == 0
                || h.builtin_admin_password_max_age_days > limits::PASSWORD_AGE_DAYS_MAX
            {
                self.push(
                    ErrorCode::SettingOutOfRange,
                    &format!("{base}/builtin_admin_password_max_age_days"),
                    format!(
                        "{} is outside 1..={}",
                        h.builtin_admin_password_max_age_days,
                        limits::PASSWORD_AGE_DAYS_MAX
                    ),
                );
            }
        }
    }

    fn admin_removal(&mut self, r: &AdminRemovalSettings) {
        let base = format!("{BASE}/admin_removal");
        if !(limits::SWEEP_MINUTES_MIN..=limits::SWEEP_MINUTES_MAX).contains(&r.sweep_minutes) {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/sweep_minutes"),
                format!(
                    "{} is outside {}..={}",
                    r.sweep_minutes,
                    limits::SWEEP_MINUTES_MIN,
                    limits::SWEEP_MINUTES_MAX
                ),
            );
        }
        if let Some(m) = r.force_logoff_after_minutes
            && (m == 0 || m > limits::LOGOFF_MINUTES_MAX)
        {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/force_logoff_after_minutes"),
                format!("{m} is outside 1..={}", limits::LOGOFF_MINUTES_MAX),
            );
        }
        self.group_lists(&base, r.groups.len(), &r.custom_groups);
        if r.groups.is_empty() && r.custom_groups.is_empty() && r.mode != AdminRemovalMode::Off {
            self.push(
                ErrorCode::InvalidPrivilegeSettings,
                &format!("{base}/groups"),
                "no group to sweep",
            );
        }
        if let Some(bg) = &r.break_glass_account
            && !valid_pattern(bg)
        {
            self.push(
                ErrorCode::InvalidPrivilegeSettings,
                &format!("{base}/break_glass_account"),
                format!("`{bg}` is not a valid SID or account name"),
            );
        }
        if r.preserve.len() > limits::MAX_PRESERVE {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/preserve"),
                format!(
                    "{} principals; at most {} are allowed",
                    r.preserve.len(),
                    limits::MAX_PRESERVE
                ),
            );
        }
        let mut seen = BTreeSet::new();
        for (i, p) in r.preserve.iter().enumerate() {
            let path = format!("{base}/preserve/{i}");
            self.preserved(&path, p);
            if !seen.insert(p.principal.to_lowercase()) {
                self.push(
                    ErrorCode::InvalidPrivilegeSettings,
                    &format!("{path}/principal"),
                    format!("`{}` is listed twice", p.principal),
                );
            }
        }
        if r.builtin_admin == BuiltinAdmin::Disable && r.mode.changes_membership() {
            self.push(
                ErrorCode::BuiltinAdminDisableNeedsRecovery,
                &format!("{base}/builtin_admin"),
                "the built-in administrator is disabled only once the agent verifies a recovery path (an OS-native local administrator password solution, or a preserved directory principal); until then it is kept",
            );
        }
        if r.mode.changes_membership()
            && r.preserve.is_empty()
            && r.break_glass_account.is_none()
            && !r.preserve_domain_admins
        {
            self.push(
                ErrorCode::PrivilegeNoRecoveryPrincipal,
                &format!("{base}/preserve"),
                "only the built-in administrator will be left as a recovery principal; preserve a break-glass account or a directory group",
            );
        }
        if r.restore_on_uninstall {
            self.push(
                ErrorCode::RestoreOnUninstall,
                &format!("{base}/restore_on_uninstall"),
                "restoring standing admin rights on uninstall rewards an attacker who manages to uninstall the agent",
            );
        }
    }

    fn preserved(&mut self, path: &str, p: &PreservedPrincipal) {
        if !valid_pattern(&p.principal) {
            self.push(
                ErrorCode::InvalidPrivilegeSettings,
                &format!("{path}/principal"),
                format!("`{}` is not a valid SID, name or wildcard", p.principal),
            );
        }
        if p.hosts.len() > limits::MAX_HOST_FILTERS {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{path}/hosts"),
                format!("at most {} host filters", limits::MAX_HOST_FILTERS),
            );
        }
        for (j, h) in p.hosts.iter().enumerate() {
            if !valid_pattern(h) {
                self.push(
                    ErrorCode::InvalidPrivilegeSettings,
                    &format!("{path}/hosts/{j}"),
                    format!("`{h}` is not a valid host name wildcard"),
                );
            }
        }
        for (field, value, max) in [
            (
                "preserve_justification",
                &p.preserve_justification,
                limits::MAX_JUSTIFICATION_CHARS,
            ),
            (
                "preserve_owner",
                &p.preserve_owner,
                limits::MAX_PATTERN_CHARS,
            ),
        ] {
            if let Some(v) = value
                && (v.trim().is_empty() || v.chars().count() > max)
            {
                self.push(
                    ErrorCode::InvalidText,
                    &format!("{path}/{field}"),
                    format!("expected 1 to {max} characters"),
                );
            }
        }
        if p.auto_remove_on_expiry && p.preserve_review_by.is_none() {
            self.push(
                ErrorCode::InvalidPrivilegeSettings,
                &format!("{path}/auto_remove_on_expiry"),
                "`auto_remove_on_expiry` needs `preserve_review_by`",
            );
        }
        if p.preserve_review_by.is_none()
            || p.preserve_justification.is_none()
            || p.preserve_owner.is_none()
        {
            self.push(
                ErrorCode::PreservedPrincipalUnreviewed,
                path,
                "ISM-1647 expects a justification, an owner and a `preserve_review_by` date for every privileged principal",
            );
        }
    }

    fn group_lists(&mut self, base: &str, well_known: usize, custom: &[String]) {
        if well_known > crate::model::privilege::PrivilegedGroup::ALL.len() {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/groups"),
                "too many groups",
            );
        }
        if custom.len() > limits::MAX_GROUPS {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/custom_groups"),
                format!("at most {} custom groups", limits::MAX_GROUPS),
            );
        }
        for (i, g) in custom.iter().enumerate() {
            if !valid_pattern(g) || g.contains(['*', '?']) {
                self.push(
                    ErrorCode::InvalidPrivilegeSettings,
                    &format!("{base}/custom_groups/{i}"),
                    format!("`{g}` is not a valid group SID or name"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::model::PolicyDocument;
    use crate::validate::{ErrorCode as E, Severity};
    use serde_json::{Value, json};

    fn doc(settings: Value) -> PolicyDocument {
        let j = json!({
            "schema_version": "1.0.0",
            "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "P", "revision": 1,
                "mode": "audit", "settings": settings}
        });
        PolicyDocument::from_json(&j.to_string()).unwrap()
    }

    fn findings(settings: Value) -> Vec<(E, String)> {
        let d = doc(settings);
        let mut v = crate::validate::Validator::default();
        v.privilege(&d);
        v.findings.into_iter().map(|f| (f.code, f.path)).collect()
    }

    #[test]
    fn a_reviewed_policy_has_no_findings() {
        let f = findings(json!({"admin_removal": {
            "mode": "enforce",
            "break_glass_account": "S-1-5-21-1-2-3-1500",
            "preserve": [{"principal": "CORP\\it-*", "hosts": ["ws-*"], "preserve_justification": "Helpdesk",
                "preserve_owner": "it-ops", "preserve_review_by": "2027-06-30"}]
        }, "admin_hygiene": {}, "privileged_groups": {"mode": "elevated_apps"}}));
        assert_eq!(f, []);
    }

    #[test]
    fn bad_values_are_reported() {
        let f = findings(json!({"admin_removal": {
            "mode": "enforce", "sweep_minutes": 2, "force_logoff_after_minutes": 0,
            "custom_groups": ["Ops*", "S-1-5-x"],
            "preserve": [
                {"principal": " a"},
                {"principal": "b", "auto_remove_on_expiry": true, "preserve_justification": "x", "preserve_owner": "y"},
                {"principal": "B", "preserve_review_by": "2027-01-01", "preserve_justification": "x", "preserve_owner": "y"},
            ],
            "builtin_admin": "disable", "restore_on_uninstall": true
        }}));
        let codes: Vec<E> = f.iter().map(|(c, _)| *c).collect();
        for code in [
            E::SettingOutOfRange,
            E::InvalidPrivilegeSettings,
            E::BuiltinAdminDisableNeedsRecovery,
            E::RestoreOnUninstall,
            E::PreservedPrincipalUnreviewed,
        ] {
            assert!(codes.contains(&code), "{code:?} missing from {f:?}");
        }
        assert!(f.iter().any(|(c, p)| *c == E::InvalidPrivilegeSettings
            && p == "/policy/settings/admin_removal/preserve/2/principal"));
        assert!(f.iter().any(|(c, p)| *c == E::InvalidPrivilegeSettings
            && p == "/policy/settings/admin_removal/custom_groups/1"));
    }

    fn has(f: &[(E, String)], code: E, path: &str) -> bool {
        f.iter()
            .any(|(c, p)| *c == code && p == &format!("/policy/settings/{path}"))
    }

    #[test]
    fn hygiene_limits_are_enforced() {
        for (inactive, age) in [(0, 0), (3651, 366)] {
            let f = findings(json!({"admin_hygiene": {
                "inactive_days": inactive, "builtin_admin_password_max_age_days": age
            }}));
            assert!(has(&f, E::SettingOutOfRange, "admin_hygiene/inactive_days"));
            assert!(has(
                &f,
                E::SettingOutOfRange,
                "admin_hygiene/builtin_admin_password_max_age_days"
            ));
        }
    }

    #[test]
    fn removal_lists_and_text_are_bounded() {
        let preserve: Vec<Value> = (0..=crate::model::privilege::limits::MAX_PRESERVE)
            .map(|i| json!({"principal": format!("p{i}")}))
            .collect();
        let f = findings(json!({"admin_removal": {
            "mode": "enforce", "groups": [], "break_glass_account": "S-1-x",
            "preserve": preserve
        }}));
        assert!(has(&f, E::InvalidPrivilegeSettings, "admin_removal/groups"));
        assert!(has(
            &f,
            E::InvalidPrivilegeSettings,
            "admin_removal/break_glass_account"
        ));
        assert!(has(&f, E::SettingOutOfRange, "admin_removal/preserve"));

        let hosts: Vec<String> = (0..=64).map(|i| format!("h{i}")).collect();
        let mut bad_hosts = hosts.clone();
        bad_hosts[0] = String::new();
        let f = findings(json!({"admin_removal": {
            "mode": "report_only",
            "preserve": [
                {"principal": "a", "hosts": bad_hosts, "preserve_justification": " ",
                    "preserve_owner": "o", "preserve_review_by": "2027-01-01"},
                {"principal": "b", "preserve_owner": "x".repeat(257)},
            ]
        }}));
        assert!(has(
            &f,
            E::SettingOutOfRange,
            "admin_removal/preserve/0/hosts"
        ));
        assert!(has(
            &f,
            E::InvalidPrivilegeSettings,
            "admin_removal/preserve/0/hosts/0"
        ));
        assert!(has(
            &f,
            E::InvalidText,
            "admin_removal/preserve/0/preserve_justification"
        ));
        assert!(has(
            &f,
            E::InvalidText,
            "admin_removal/preserve/1/preserve_owner"
        ));
    }

    #[test]
    fn group_lists_are_bounded() {
        let groups = vec!["administrators"; 12];
        let custom: Vec<String> = (0..=32).map(|i| format!("Group {i}")).collect();
        let f = findings(json!({"privileged_groups": {
            "mode": "elevated_apps", "groups": groups, "custom_groups": custom
        }}));
        assert!(has(&f, E::SettingOutOfRange, "privileged_groups/groups"));
        assert!(has(
            &f,
            E::SettingOutOfRange,
            "privileged_groups/custom_groups"
        ));
    }

    #[test]
    fn no_recovery_principal_is_a_warning() {
        let f = findings(
            json!({"admin_removal": {"mode": "enforce", "preserve_domain_admins": false},
            "privileged_groups": {"mode": "everyone_except_preserved"}}),
        );
        assert_eq!(
            f.iter()
                .filter(|(c, _)| *c == E::PrivilegeNoRecoveryPrincipal)
                .count(),
            2
        );
        assert_eq!(
            E::PrivilegeNoRecoveryPrincipal.severity(),
            Severity::Warning
        );
        // A whole document with only warnings still validates.
        assert!(
            doc(json!({"admin_removal": {"mode": "report_only"}}))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn non_ascii_principals_and_hosts_do_not_panic_on_sid_check() {
        let f = findings(json!({"admin_removal": {
            "mode": "enforce",
            "break_glass_account": "\u{20ac}ops",
            "custom_groups": ["\u{7ba1}\u{7406}\u{8005}", "\u{1f512}admin"],
            "preserve": [{
                "principal": "\u{7ba1}\u{7406}\u{8005}",
                "hosts": ["\u{20ac}host-*", "\u{1f512}-pc"],
                "preserve_justification": "Multibyte UTF-8 account name",
                "preserve_owner": "ops",
                "preserve_review_by": "2027-06-30"
            }]
        }}));
        assert_eq!(f, []);
    }
}
