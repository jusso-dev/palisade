//! Validation of where a policy sets its modes (#36).

use super::{ErrorCode, Validator, serde_name};
use crate::mode::strictness;
use crate::model::learning::limits::{MAX_ENTRIES, POST_TRIGGER_MAX_SECS, POST_TRIGGER_MIN_SECS};
use crate::model::mode::limits::{
    DISCONNECTED_AFTER_MAX, DISCONNECTED_AFTER_MIN, INITIAL_LEARNING_HOURS_MAX, TIME_BOX_MAX_SECS,
    TIME_BOX_MIN_SECS,
};
use crate::model::{
    Action, EnforcementOverride, LearningScope, Mode, ModeTimeBox, PolicyDocument, RuleSetKind,
};

impl Validator {
    pub(super) fn modes(&mut self, doc: &PolicyDocument) {
        let policy = &doc.policy;
        let o = &policy.mode_options;
        if policy.mode == Mode::Disabled {
            self.push(
                ErrorCode::ModeNotAllowed,
                "/policy/mode",
                "a policy cannot be `disabled`: only a device can, with a reason and an expiry",
            );
        }
        for (t, mode) in &o.mode_by_type {
            if *mode == Mode::Disabled {
                self.push(
                    ErrorCode::ModeNotAllowed,
                    &format!("/policy/mode_options/mode_by_type/{t}"),
                    "an object type cannot be `disabled`; set its control level to `off` instead",
                );
            }
        }
        if let Some(offline) = o.mode_disconnected {
            // The same mode, or a stricter one: an equally strict other
            // mode (`learning` for `audit`) would never apply.
            if offline == Mode::Disabled
                || (offline != policy.mode && strictness(offline) <= strictness(policy.mode))
            {
                self.push(
                    ErrorCode::ModeDisconnectedWeaker,
                    "/policy/mode_options/mode_disconnected",
                    format!(
                        "`{}` is not stricter than the policy's mode `{}`; a disconnected device must be as strict or stricter",
                        serde_name(&offline),
                        serde_name(&policy.mode)
                    ),
                );
            }
        }
        if let Some(secs) = o.disconnected_after_secs {
            let poll = policy.settings.poll_interval_secs;
            let min = DISCONNECTED_AFTER_MIN.max(poll);
            if !(min..=DISCONNECTED_AFTER_MAX).contains(&secs) {
                self.push(
                    ErrorCode::SettingOutOfRange,
                    "/policy/mode_options/disconnected_after_secs",
                    format!(
                        "{secs} is outside {min}..={DISCONNECTED_AFTER_MAX}; it must be at least the check-in interval"
                    ),
                );
            }
        }
        if o.initial_learning_hours > INITIAL_LEARNING_HOURS_MAX {
            self.push(
                ErrorCode::SettingOutOfRange,
                "/policy/mode_options/initial_learning_hours",
                format!(
                    "{} is outside 0..={INITIAL_LEARNING_HOURS_MAX}",
                    o.initial_learning_hours
                ),
            );
        }
        if let Some(b) = &o.time_box {
            self.time_box(policy.mode, b);
        }
        if let Some(l) = &o.learning {
            self.learning(l);
        }
        for (i, set) in doc.rule_sets.iter().enumerate() {
            for (j, rule) in set.rules.iter().enumerate() {
                if rule.enforcement_override != EnforcementOverride::Inherit
                    && !matches!(rule.action, Action::Deny(_))
                {
                    self.push(
                        ErrorCode::EnforcementOverrideNotDeny,
                        &format!("/rule_sets/{i}/rules/{j}/enforcement_override"),
                        "only a deny rule blocks, so only a deny rule can be enforced or relaxed",
                    );
                }
            }
            let Some(mode) = set.mode_override else {
                continue;
            };
            let path = format!("/rule_sets/{i}/mode_override");
            if set.kind != RuleSetKind::Blocklist || set.mandatory {
                self.push(
                    ErrorCode::ModeOverrideNotAllowed,
                    &path,
                    "only a blocklist that is not mandatory can set its own mode; a mandatory blocklist blocks in every mode (ADR 0004)",
                );
            } else if mode == Mode::Disabled {
                self.push(
                    ErrorCode::ModeNotAllowed,
                    &path,
                    "a rule set cannot be `disabled`; leave it out of the policy instead",
                );
            }
        }
    }

    /// A time box (#69): `learning` or `audit`, no stricter than the
    /// policy's `mode`, from 15 minutes to 90 days, with a reason.
    fn time_box(&mut self, base: Mode, b: &ModeTimeBox) {
        const PATH: &str = "/policy/mode_options/time_box";
        if !matches!(b.mode, Mode::Learning | Mode::Audit) {
            self.push(
                ErrorCode::ModeNotAllowed,
                &format!("{PATH}/mode"),
                format!(
                    "a time box is `learning` or `audit`, not `{}`",
                    serde_name(&b.mode)
                ),
            );
        } else if strictness(b.mode) > strictness(base) || b.mode == base {
            // A box in the policy's own mode changes nothing, and one that
            // is stricter would relax the device when it ends. `learning`
            // under `audit` (equally strict) is allowed.
            self.push(
                ErrorCode::ModeTimeBoxNotWeaker,
                &format!("{PATH}/mode"),
                format!(
                    "`{}` is the policy's mode `{}` or stricter; a time box relaxes a device for a while and then returns it to the policy's mode",
                    serde_name(&b.mode),
                    serde_name(&base)
                ),
            );
        }
        let len = b.duration_secs();
        if !(TIME_BOX_MIN_SECS..=TIME_BOX_MAX_SECS).contains(&len) {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{PATH}/until"),
                format!(
                    "the time box lasts {len} s; it must last {TIME_BOX_MIN_SECS} to {TIME_BOX_MAX_SECS} s (15 minutes to 90 days)"
                ),
            );
        }
        if b.reason.trim().is_empty() || b.reason.chars().count() > 1024 {
            self.push(
                ErrorCode::InvalidText,
                &format!("{PATH}/reason"),
                "a time box needs a reason of 1 to 1024 characters",
            );
        }
        if let Some(t) = &b.ticket
            && (t.trim().is_empty() || t.chars().count() > 128)
        {
            self.push(
                ErrorCode::InvalidText,
                &format!("{PATH}/ticket"),
                "a ticket reference is 1 to 128 characters",
            );
        }
    }
}

impl Validator {
    /// A learning scope (#70): patterns that compile, users that are SIDs,
    /// at most 64 entries a list, unique object types, and
    /// `post_trigger_secs` only with triggers, in range.
    fn learning(&mut self, l: &LearningScope) {
        const PATH: &str = "/policy/mode_options/learning";
        for (name, len) in [
            ("paths", l.paths.len()),
            ("processes", l.processes.len()),
            ("users", l.users.len()),
            ("triggers", l.triggers.len()),
            ("extra_denied", l.extra_denied.len()),
        ] {
            if len > MAX_ENTRIES {
                self.push(
                    ErrorCode::InvalidValueCount,
                    &format!("{PATH}/{name}"),
                    format!("at most {MAX_ENTRIES} entries"),
                );
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, t) in l.object_types.iter().enumerate() {
            if !seen.insert(*t) {
                self.push(
                    ErrorCode::DuplicateObjectType,
                    &format!("{PATH}/object_types/{i}"),
                    format!("`{t}` is listed twice"),
                );
            }
        }
        match l.post_trigger_secs {
            Some(_) if l.triggers.is_empty() => self.push(
                ErrorCode::OptionNotApplicable,
                &format!("{PATH}/post_trigger_secs"),
                "`post_trigger_secs` only applies with `triggers`",
            ),
            Some(s) if !(POST_TRIGGER_MIN_SECS..=POST_TRIGGER_MAX_SECS).contains(&s) => self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{PATH}/post_trigger_secs"),
                format!("{s} is outside {POST_TRIGGER_MIN_SECS}..={POST_TRIGGER_MAX_SECS}"),
            ),
            _ => {}
        }
        if let Err(errors) = crate::learning::CompiledScope::compile(l) {
            for e in errors {
                self.push(
                    ErrorCode::InvalidValue,
                    &format!("{PATH}{}", e.path),
                    e.message,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::model::learning::limits::MAX_ENTRIES;
    use crate::model::{LearningScope, Mode, ObjectType, PolicyDocument, RuleSetKind};
    use crate::validate::ErrorCode;

    fn doc(mode: Mode) -> PolicyDocument {
        let json = serde_json::json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
                "name": "Modes",
                "revision": 1,
                "mode": mode,
                "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"],
            },
            "rule_sets": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60",
                "name": "Blocklist",
                "kind": "blocklist",
            }],
        });
        PolicyDocument::from_json(&json.to_string()).unwrap()
    }

    fn codes(doc: PolicyDocument) -> Vec<(ErrorCode, String)> {
        match doc.validate() {
            Ok(_) => Vec::new(),
            Err(e) => e.into_iter().map(|f| (f.code, f.path)).collect(),
        }
    }

    #[test]
    fn mode_disconnected_is_the_same_or_stricter() {
        const ENABLED: [Mode; 4] = [Mode::Monitor, Mode::Audit, Mode::Learning, Mode::Enforce];
        for mode in ENABLED {
            for offline in [
                Mode::Disabled,
                Mode::Monitor,
                Mode::Audit,
                Mode::Learning,
                Mode::Enforce,
            ] {
                let mut d = doc(mode);
                d.policy.mode_options.mode_disconnected = Some(offline);
                let ok = offline == mode
                    || crate::mode::strictness(offline) > crate::mode::strictness(mode);
                let expected = if ok {
                    Vec::new()
                } else {
                    vec![(
                        ErrorCode::ModeDisconnectedWeaker,
                        "/policy/mode_options/mode_disconnected".to_owned(),
                    )]
                };
                assert_eq!(codes(d), expected, "{mode:?} offline {offline:?}");
            }
        }
    }

    #[test]
    fn disconnected_after_is_at_least_the_check_in_interval() {
        for (secs, poll, ok) in [
            (60, 60, true),
            (59, 60, false),
            (899, 900, false),
            (900, 900, true),
            (2_592_000, 900, true),
            (2_592_001, 900, false),
        ] {
            let mut d = doc(Mode::Enforce);
            d.policy.settings.poll_interval_secs = poll;
            d.policy.mode_options.disconnected_after_secs = Some(secs);
            assert_eq!(codes(d).is_empty(), ok, "{secs} with {poll}");
        }
    }

    #[test]
    fn only_an_ordinary_blocklist_may_set_its_mode() {
        let mut d = doc(Mode::Enforce);
        d.rule_sets[0].mode_override = Some(Mode::Audit);
        assert!(codes(d.clone()).is_empty());
        d.rule_sets[0].mandatory = true;
        assert_eq!(
            codes(d.clone()),
            [(
                ErrorCode::ModeOverrideNotAllowed,
                "/rule_sets/0/mode_override".to_owned()
            )]
        );
        d.rule_sets[0].mandatory = false;
        d.rule_sets[0].kind = RuleSetKind::Allowlist;
        assert_eq!(codes(d).len(), 1);
    }

    #[test]
    fn enforcement_override_is_only_for_denies() {
        let rule = |action: serde_json::Value, enforcement: &str| {
            let mut d = doc(Mode::Audit);
            d.rule_sets[0].kind = RuleSetKind::Mixed;
            d.rule_sets[0].rules = vec![
                serde_json::from_value(serde_json::json!({
                    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61",
                    "name": "Rule",
                    "match": {"criterion": {
                        "field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]
                    }},
                    "action": action,
                    "enforcement_override": enforcement,
                }))
                .unwrap(),
            ];
            codes(d)
        };
        let finding = [(
            ErrorCode::EnforcementOverrideNotDeny,
            "/rule_sets/0/rules/0/enforcement_override".to_owned(),
        )];
        for enforcement in ["always_enforce", "never_enforce"] {
            assert!(rule(serde_json::json!({"type": "deny"}), enforcement).is_empty());
            for action in ["allow", "audit"] {
                assert_eq!(
                    rule(serde_json::json!({"type": action}), enforcement),
                    finding,
                    "{action} {enforcement}"
                );
            }
        }
        assert!(rule(serde_json::json!({"type": "allow"}), "inherit").is_empty());
    }

    #[test]
    fn a_disabled_offline_mode_is_reported_even_with_a_disabled_policy() {
        let mut d = doc(Mode::Disabled);
        d.policy.mode_options.mode_disconnected = Some(Mode::Disabled);
        assert_eq!(codes(d).len(), 2);
    }

    #[test]
    fn disabled_is_only_for_a_device() {
        assert_eq!(
            codes(doc(Mode::Disabled)),
            [(ErrorCode::ModeNotAllowed, "/policy/mode".to_owned())]
        );
        let mut d = doc(Mode::Enforce);
        d.policy
            .mode_options
            .mode_by_type
            .insert(ObjectType::Library, Mode::Disabled);
        assert_eq!(
            codes(d),
            [(
                ErrorCode::ModeNotAllowed,
                "/policy/mode_options/mode_by_type/library".to_owned()
            )]
        );
    }

    fn time_box(mode: Mode, from: i64, until: i64) -> crate::model::ModeTimeBox {
        crate::model::ModeTimeBox {
            mode,
            from: crate::model::Timestamp(from),
            until: crate::model::Timestamp(until),
            reason: "pilot".to_owned(),
            ticket: None,
        }
    }

    #[test]
    fn a_time_box_is_learning_or_audit_and_weaker_than_the_policy() {
        const P: &str = "/policy/mode_options/time_box/mode";
        let cases = [
            (Mode::Enforce, Mode::Learning, None),
            (Mode::Enforce, Mode::Audit, None),
            // Equally strict, but a different mode: allowed.
            (Mode::Audit, Mode::Learning, None),
            (Mode::Learning, Mode::Audit, None),
            (
                Mode::Audit,
                Mode::Audit,
                Some(ErrorCode::ModeTimeBoxNotWeaker),
            ),
            (
                Mode::Monitor,
                Mode::Audit,
                Some(ErrorCode::ModeTimeBoxNotWeaker),
            ),
            (
                Mode::Enforce,
                Mode::Monitor,
                Some(ErrorCode::ModeNotAllowed),
            ),
            (
                Mode::Enforce,
                Mode::Enforce,
                Some(ErrorCode::ModeNotAllowed),
            ),
            (
                Mode::Enforce,
                Mode::Disabled,
                Some(ErrorCode::ModeNotAllowed),
            ),
        ];
        for (base, boxed, want) in cases {
            let mut d = doc(base);
            d.policy.mode_options.time_box = Some(time_box(boxed, 0, 3600));
            let want: Vec<_> = want.into_iter().map(|c| (c, P.to_owned())).collect();
            assert_eq!(codes(d), want, "{base:?} boxed {boxed:?}");
        }
    }

    #[test]
    fn a_time_box_lasts_15_minutes_to_90_days() {
        const P: &str = "/policy/mode_options/time_box/until";
        for (len, ok) in [
            (899, false),
            (900, true),
            (90 * 86_400, true),
            (90 * 86_400 + 1, false),
            (0, false),
            (-3600, false),
        ] {
            let mut d = doc(Mode::Enforce);
            d.policy.mode_options.time_box = Some(time_box(Mode::Audit, 1_000, 1_000 + len));
            let want = if ok {
                Vec::new()
            } else {
                vec![(ErrorCode::SettingOutOfRange, P.to_owned())]
            };
            assert_eq!(codes(d), want, "{len}");
        }
    }

    #[test]
    fn a_time_box_needs_a_reason_and_a_sensible_ticket() {
        let mut b = time_box(Mode::Audit, 0, 3600);
        b.reason = "  ".to_owned();
        b.ticket = Some(String::new());
        let mut d = doc(Mode::Enforce);
        d.policy.mode_options.time_box = Some(b.clone());
        assert_eq!(
            codes(d),
            [
                (
                    ErrorCode::InvalidText,
                    "/policy/mode_options/time_box/reason".to_owned()
                ),
                (
                    ErrorCode::InvalidText,
                    "/policy/mode_options/time_box/ticket".to_owned()
                ),
            ]
        );
        b.reason = "x".repeat(1025);
        b.ticket = Some("T".repeat(129));
        let mut d = doc(Mode::Enforce);
        d.policy.mode_options.time_box = Some(b.clone());
        assert_eq!(codes(d).len(), 2);
        b.reason = "pilot".to_owned();
        b.ticket = Some("CHG-1".to_owned());
        let mut d = doc(Mode::Enforce);
        d.policy.mode_options.time_box = Some(b);
        assert!(codes(d).is_empty());
    }

    #[test]
    fn a_learning_scope_is_checked() {
        const P: &str = "/policy/mode_options/learning";
        let mut d = doc(Mode::Enforce);
        d.policy.mode_options.learning = Some(
            serde_json::from_value(serde_json::json!({
                "paths": ["%PROGRAMFILES%\\Vendor\\*", "%NOPE%\\x"],
                "processes": [{"path": "**\\setup.exe"}],
                "users": ["S-1-5-21-1-2-3-1001", "nobody"],
                "object_types": ["executable", "executable"],
                "post_trigger_secs": 3600,
            }))
            .unwrap(),
        );
        let mut got = codes(d);
        got.sort();
        let mut want = vec![
            (ErrorCode::InvalidValue, format!("{P}/paths/1")),
            (ErrorCode::InvalidValue, format!("{P}/users/1")),
            (
                ErrorCode::DuplicateObjectType,
                format!("{P}/object_types/1"),
            ),
            (
                ErrorCode::OptionNotApplicable,
                format!("{P}/post_trigger_secs"),
            ),
        ];
        want.sort();
        assert_eq!(got, want);

        let mut d = doc(Mode::Enforce);
        d.policy.mode_options.learning = Some(LearningScope {
            triggers: vec![crate::model::LearningTrigger::InstallDetected],
            post_trigger_secs: Some(60),
            extra_denied: vec!["x".to_owned(); MAX_ENTRIES + 1],
            ..LearningScope::default()
        });
        let got = codes(d);
        assert!(got.contains(&(
            ErrorCode::SettingOutOfRange,
            format!("{P}/post_trigger_secs")
        )));
        assert!(got.contains(&(ErrorCode::InvalidValueCount, format!("{P}/extra_denied"))));

        let mut d = doc(Mode::Enforce);
        d.policy.mode_options.learning = Some(LearningScope::default());
        assert!(codes(d).is_empty());
    }

    #[test]
    fn initial_learning_hours_is_bounded_and_new_mode_options_roundtrip() {
        use crate::model::{AutoPromote, ImplicitBaselineOnEnforce};

        let mut d = doc(Mode::Enforce);
        d.policy.mode_options.initial_learning_hours = 0;
        d.policy.mode_options.wait_for_baseline = true;
        d.policy.mode_options.implicit_baseline_on_enforce = ImplicitBaselineOnEnforce::None;
        assert!(codes(d.clone()).is_empty());

        d.policy.mode_options.initial_learning_hours = 2_160;
        d.policy.mode_options.wait_for_baseline = false;
        d.policy.mode_options.implicit_baseline_on_enforce =
            ImplicitBaselineOnEnforce::ExistingAtInstall;
        d.policy.mode_options.learning = Some(LearningScope {
            auto_promote: AutoPromote::OnWindowEnd,
            ..LearningScope::default()
        });
        assert!(codes(d.clone()).is_empty());
        let json = d.to_json_pretty().unwrap();
        let again = PolicyDocument::from_json(&json).unwrap();
        assert_eq!(again, d);

        d.policy.mode_options.initial_learning_hours = 2_161;
        assert_eq!(
            codes(d),
            [(
                ErrorCode::SettingOutOfRange,
                "/policy/mode_options/initial_learning_hours".to_owned()
            )]
        );
    }
}
