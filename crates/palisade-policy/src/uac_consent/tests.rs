//! UAC consent and on-demand elevation tests, including the #155
//! acceptance criteria that are decided in this crate.

use std::collections::{BTreeMap, BTreeSet};

use super::model::MAX_RULES;
use super::*;

const SETUP: &str = r"C:\Users\alice\Downloads\Setup.exe";
const MSI: &str = r"C:\Users\alice\Downloads\tool.msi";
const PS1: &str = r"C:\scripts\fix.ps1";
const LNK: &str = r"C:\Users\alice\Desktop\Tool.lnk";

fn named(path: &str) -> TargetMatcher {
    TargetMatcher::FileName {
        value: path.rsplit('\\').next().unwrap().into(),
    }
}

fn signed(path: &str) -> UacTarget<'_> {
    UacTarget {
        signed: true,
        publisher: Some("Example Pty Ltd"),
        sha256: Some("ABCDEF"),
        program: Some("Example Tool"),
        ..UacTarget::image(path)
    }
}

fn req(user: UserKind, target: UacTarget<'_>) -> UacRequest<'_> {
    UacRequest { user, target }
}

fn exclusion(id: &str, matcher: TargetMatcher) -> UacExclusion {
    UacExclusion {
        id: id.into(),
        matcher,
        note: None,
    }
}

// --- model ---------------------------------------------------------------

#[test]
fn defaults_match_the_issue() {
    let p: UacPolicy = serde_json::from_str("{}").unwrap();
    assert_eq!(p, UacPolicy::default());
    assert!(p.replace_for_standard_users);
    assert!(!p.replace_for_admin_users);
    assert!(!p.allow_native_after_palisade);
    assert!(p.block_over_the_shoulder_native_credentials);
    assert_eq!(
        p.unmatched_for(UserKind::Standard),
        UnmatchedBehaviour::BlockWithMessage
    );
    assert_eq!(p.unmatched_for(UserKind::Admin), UnmatchedBehaviour::Native);
    assert_eq!(p.scope_for(UserKind::Standard), ReplacementScope::Palisade);
    assert_eq!(p.scope_for(UserKind::Admin), ReplacementScope::Native);
    assert!(!p.native_credentials_allowed(UserKind::Standard));
    assert!(p.native_credentials_allowed(UserKind::Admin));

    let explicit = UacPolicy {
        unmatched_behaviour: Some(UnmatchedBehaviour::Challenge),
        block_over_the_shoulder_native_credentials: false,
        ..UacPolicy::default()
    };
    assert_eq!(
        explicit.unmatched_for(UserKind::Admin),
        UnmatchedBehaviour::Challenge
    );
    assert!(explicit.native_credentials_allowed(UserKind::Standard));

    let od: OnDemandPolicy = serde_json::from_str("{}").unwrap();
    assert_eq!(od, OnDemandPolicy::default());
    assert!(!od.elevated_properties);
    assert_eq!(od.visibility, VerbVisibilityMode::OnlyListed);
}

#[test]
fn strict_serde_round_trips() {
    let json = r#"{
        "replace_for_admin_users": true,
        "unmatched_behaviour": "request",
        "exclusions": [{"id": "x", "matcher": {"kind": "path_contains", "value": "\\legacy\\"}}],
        "rules": [
            {"id": "all", "matcher": {"kind": "any_uac_prompt"}, "action": "block"},
            {"id": "r", "matcher": {"kind": "com_clsid", "value": "{AB}"}, "action": "reduced_profile",
             "reduced_profile": "dev_debugger", "users": "admin", "name": "Reduced"}
        ]
    }"#;
    let p: UacPolicy = serde_json::from_str(json).unwrap();
    assert_eq!(p.unmatched_behaviour, Some(UnmatchedBehaviour::Request));
    assert_eq!(p.rules[1].display_name(), "Reduced");
    assert_eq!(p.rules[0].display_name(), "all");
    let back: UacPolicy = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!(back, p);
    assert!(serde_json::from_str::<UacPolicy>(r#"{"bogus": 1}"#).is_err());
    assert!(serde_json::from_str::<UacPolicy>(r#"{"unmatched_behaviour": "allow"}"#).is_err());
    p.validate().unwrap();

    let od = OnDemandPolicy {
        verb_text: BTreeMap::from([("de".into(), "Mit Palisade erhöht ausführen".into())]),
        icon: Some(r"C:\Program Files\Palisade\tray.exe,0".into()),
        file_types: Some(BTreeSet::from([FileType::Msi, FileType::Lnk])),
        except: vec![exclusion("e", named(SETUP))],
        rules: vec![UacRule::new("m", named(MSI), UacAction::Elevate)],
        ..OnDemandPolicy::default()
    };
    let back: OnDemandPolicy = serde_json::from_str(&serde_json::to_string(&od).unwrap()).unwrap();
    assert_eq!(back, od);
    assert!(serde_json::from_str::<OnDemandPolicy>(r#"{"file_types": ["txt"]}"#).is_err());
}

#[test]
fn action_ranks() {
    use UacAction::*;
    for (a, r, refuses) in [
        (Elevate, 0, false),
        (ElevateIfRequired, 0, false),
        (ReducedProfile, 1, false),
        (Challenge, 2, false),
        (Request, 3, false),
        (Block, 4, true),
        (DropAdmin, 4, true),
    ] {
        assert_eq!(a.restrictiveness(), r);
        assert_eq!(a.refuses(), refuses);
    }
}

#[test]
fn matchers() {
    let com = UacTarget {
        kind: UacTargetKind::ComClass,
        clsid: Some("{3ad05575-8857-4850-9277-11b85bdb8e09}"),
        ..signed(r"C:\Windows\System32\fileop.dll")
    };
    let m = |kind: &str, v: &str| -> TargetMatcher {
        serde_json::from_str(&format!(r#"{{"kind": "{kind}", "value": "{v}"}}"#)).unwrap()
    };
    assert!(TargetMatcher::AnyUacPrompt.matches(&UacTarget::image(SETUP)));
    assert!(!TargetMatcher::AnySignedUacPrompt.matches(&UacTarget::image(SETUP)));
    assert!(TargetMatcher::AnySignedUacPrompt.matches(&signed(SETUP)));
    assert!(m("path_contains", r"\\DOWNLOADS\\").matches(&UacTarget::image(SETUP)));
    assert!(!m("path_contains", r"\\program files\\").matches(&UacTarget::image(SETUP)));
    assert!(m("file_name", "setup.EXE").matches(&UacTarget::image(SETUP)));
    assert!(m("sha256", " abcdef ").matches(&signed(SETUP)));
    assert!(!m("sha256", "abcdef").matches(&UacTarget::image(SETUP)));
    assert!(m("publisher", "example pty ltd").matches(&signed(SETUP)));
    assert!(!m("publisher", "example pty ltd").matches(&UacTarget::image(SETUP)));
    assert!(m("com_clsid", "3AD05575-8857-4850-9277-11B85BDB8E09").matches(&com));
    assert!(!m("com_clsid", "{00000000-0000-0000-0000-000000000000}").matches(&com));
    assert!(!m("com_clsid", "x").matches(&signed(SETUP)));

    assert!(TargetMatcher::AnyUacPrompt.is_catch_all());
    assert!(!m("sha256", "a").is_catch_all());
    assert_eq!(TargetMatcher::AnyUacPrompt.value(), None);
    assert_eq!(TargetMatcher::AnySignedUacPrompt.specificity(), 1);
    assert_eq!(m("publisher", "p").value(), Some("p"));

    let bare = UacTarget::image("tool.exe");
    assert_eq!(bare.file_name(), "tool.exe");
    assert_eq!(bare.program_name(), "tool.exe");
    assert_eq!(signed(SETUP).program_name(), "Example Tool");
}

#[test]
fn template_ids() {
    let ids: Vec<_> = MessageTemplate::ALL.iter().map(|t| t.id()).collect();
    assert_eq!(
        ids,
        [
            "uac_replaced_allow",
            "uac_replaced_block",
            "uac_replaced_request",
            "uac_replaced_challenge",
            "on_demand_confirm",
            "on_demand_block",
        ]
    );
}

#[test]
fn validation_reports_every_problem() {
    let mut bad_rule = UacRule::new("r", named(SETUP), UacAction::Elevate);
    bad_rule.reduced_profile = Some("p".into());
    let p = UacPolicy {
        exclusions: vec![
            exclusion("", named(SETUP)),
            exclusion("dup", TargetMatcher::AnyUacPrompt),
            exclusion("dup", TargetMatcher::Sha256 { value: "  ".into() }),
        ],
        rules: vec![
            bad_rule,
            UacRule::new("rp", named(SETUP), UacAction::ReducedProfile),
        ],
        ..UacPolicy::default()
    };
    let errors = p.validate().unwrap_err();
    assert_eq!(
        errors,
        [
            UacPolicyError::EmptyId,
            UacPolicyError::CatchAllExclusion("dup".into()),
            UacPolicyError::DuplicateId("dup".into()),
            UacPolicyError::EmptyValue("dup".into()),
            UacPolicyError::UnexpectedReducedProfile("r".into()),
            UacPolicyError::MissingReducedProfile("rp".into()),
        ]
    );

    let many = UacPolicy {
        rules: (0..=MAX_RULES)
            .map(|i| {
                UacRule::new(
                    &format!("r{i}"),
                    TargetMatcher::AnyUacPrompt,
                    UacAction::Block,
                )
            })
            .collect(),
        ..UacPolicy::default()
    };
    assert_eq!(many.validate().unwrap_err(), [UacPolicyError::TooManyRules]);

    let od = OnDemandPolicy {
        verb_text: BTreeMap::from([
            ("a".into(), " ".into()),
            ("b".into(), "x".repeat(MAX_VERB_TEXT_CHARS + 1)),
            ("c".into(), "bad\ttext".into()),
            ("d".into(), "é".repeat(MAX_VERB_TEXT_CHARS)),
        ]),
        file_types: Some(BTreeSet::new()),
        except: vec![exclusion("e", named(SETUP))],
        rules: vec![
            UacRule::new("e", named(SETUP), UacAction::Elevate),
            UacRule::new("p", named(SETUP), UacAction::ReducedProfile),
        ],
        ..OnDemandPolicy::default()
    };
    assert_eq!(
        od.validate().unwrap_err(),
        [
            UacPolicyError::VerbTextEmpty("a".into()),
            UacPolicyError::VerbTextTooLong("b".into()),
            UacPolicyError::VerbTextControl("c".into()),
            UacPolicyError::NoFileTypes,
            UacPolicyError::DuplicateId("e".into()),
            UacPolicyError::MissingReducedProfile("p".into()),
        ]
    );
    let many = OnDemandPolicy {
        except: (0..=MAX_RULES)
            .map(|i| exclusion(&format!("e{i}"), named(SETUP)))
            .collect(),
        ..OnDemandPolicy::default()
    };
    assert_eq!(many.validate().unwrap_err(), [UacPolicyError::TooManyRules]);
    OnDemandPolicy::default().validate().unwrap();
}

#[test]
fn errors_display() {
    let all = [
        UacPolicyError::TooManyRules,
        UacPolicyError::EmptyId,
        UacPolicyError::DuplicateId("a".into()),
        UacPolicyError::EmptyValue("a".into()),
        UacPolicyError::CatchAllExclusion("a".into()),
        UacPolicyError::MissingReducedProfile("a".into()),
        UacPolicyError::UnexpectedReducedProfile("a".into()),
        UacPolicyError::VerbTextEmpty("en".into()),
        UacPolicyError::VerbTextTooLong("en".into()),
        UacPolicyError::VerbTextControl("en".into()),
        UacPolicyError::NoFileTypes,
    ];
    let texts: BTreeSet<String> = all.iter().map(ToString::to_string).collect();
    assert_eq!(texts.len(), all.len());
    let err: &dyn std::error::Error = &all[0];
    assert!(err.to_string().contains("10000"));
}

// --- evaluate --------------------------------------------------------------

/// Acceptance: a standard user launching a `requireAdministrator` app
/// matched by an `elevate` rule gets no native prompt and runs elevated;
/// an unmatched one gets the Palisade block message and no native
/// credential prompt.
#[test]
fn standard_user_matched_elevates_unmatched_blocks() {
    let p = UacPolicy {
        rules: vec![UacRule::new("tool", named(SETUP), UacAction::Elevate)],
        ..UacPolicy::default()
    };
    let d = p.evaluate(&req(UserKind::Standard, signed(SETUP)));
    assert_eq!(
        d.outcome,
        UacOutcome::Elevate {
            reduced_profile: None
        }
    );
    assert_eq!(d.reason, UacReason::Rule("tool".into()));
    assert!(!d.show_native_after);
    assert!(!d.native_credentials_allowed);
    let msg = d.message.unwrap();
    assert_eq!(msg.template, MessageTemplate::UacReplacedAllow);
    assert_eq!(msg.params["program"], "Example Tool");
    assert_eq!(msg.params["publisher"], "Example Pty Ltd");
    assert_eq!(msg.params["hash"], "ABCDEF");
    assert_eq!(msg.params["rule"], "tool");
    assert_eq!(msg.params["reason"], "rule");

    let d = p.evaluate(&req(UserKind::Standard, UacTarget::image(MSI)));
    assert_eq!(d.outcome, UacOutcome::Block);
    assert_eq!(d.reason, UacReason::Unmatched);
    assert!(!d.native_credentials_allowed);
    let msg = d.message.unwrap();
    assert_eq!(msg.template, MessageTemplate::UacReplacedBlock);
    assert!(!msg.params.contains_key("rule"));
    assert!(!msg.params.contains_key("publisher"));
}

/// Acceptance: with `replace_for_admin_users`, an admin's elevation of a
/// `drop_admin` app is denied with a message.
#[test]
fn admin_drop_admin_is_denied() {
    let mut reduced = UacRule::new("reduced", named(MSI), UacAction::ReducedProfile);
    reduced.reduced_profile = Some("dev_debugger".into());
    let p = UacPolicy {
        replace_for_admin_users: true,
        rules: vec![
            UacRule::new("drop", named(SETUP), UacAction::DropAdmin),
            reduced,
        ],
        ..UacPolicy::default()
    };
    let d = p.evaluate(&req(UserKind::Admin, signed(SETUP)));
    assert_eq!(d.outcome, UacOutcome::Block);
    assert_eq!(
        d.message.unwrap().template,
        MessageTemplate::UacReplacedBlock
    );
    let d = p.evaluate(&req(UserKind::Admin, UacTarget::image(MSI)));
    assert_eq!(
        d.outcome,
        UacOutcome::Elevate {
            reduced_profile: Some("dev_debugger".into())
        }
    );
    // Unmatched admins default to the native prompt, which takes consent.
    let d = p.evaluate(&req(UserKind::Admin, UacTarget::image(PS1)));
    assert_eq!(d.outcome, UacOutcome::Native);
    assert_eq!(d.reason, UacReason::Unmatched);
    assert!(d.message.is_none());
    assert!(d.native_credentials_allowed);

    // Without admin replacement, the native prompt decides.
    let d = UacPolicy {
        replace_for_admin_users: false,
        ..p
    }
    .evaluate(&req(UserKind::Admin, signed(SETUP)));
    assert_eq!(d.reason, UacReason::NotReplaced);
    assert_eq!(d.reason.code(), "not_replaced");
}

#[test]
fn catch_alls_and_exclusions() {
    let p = UacPolicy {
        exclusions: vec![exclusion(
            "legacy",
            TargetMatcher::PathContains {
                value: r"\legacy\".into(),
            },
        )],
        rules: vec![
            UacRule::new("any", TargetMatcher::AnyUacPrompt, UacAction::Block),
            UacRule::new(
                "signed",
                TargetMatcher::AnySignedUacPrompt,
                UacAction::Challenge,
            ),
            UacRule::new("setup-req", named(SETUP), UacAction::Request),
            UacRule::new("setup-ok", named(SETUP), UacAction::ElevateIfRequired),
        ],
        ..UacPolicy::default()
    };
    let out = |t| p.evaluate(&req(UserKind::Standard, t));
    // Named beats the catch-alls; between equals, the more restrictive.
    let d = out(signed(SETUP));
    assert_eq!(d.outcome, UacOutcome::Request);
    assert_eq!(
        d.message.unwrap().template,
        MessageTemplate::UacReplacedRequest
    );
    // The signed catch-all beats the plain one.
    let d = out(signed(MSI));
    assert_eq!(d.outcome, UacOutcome::Challenge);
    assert_eq!(
        d.message.unwrap().template,
        MessageTemplate::UacReplacedChallenge
    );
    assert_eq!(out(UacTarget::image(MSI)).outcome, UacOutcome::Block);
    // An exclusion keeps the native prompt, without native credentials.
    let d = out(UacTarget::image(r"C:\Legacy\app.exe"));
    assert_eq!(d.outcome, UacOutcome::Native);
    assert_eq!(d.reason, UacReason::Excluded("legacy".into()));
    assert_eq!(d.reason.code(), "excluded");
    assert!(!d.native_credentials_allowed);
    assert_eq!(UacReason::Unmatched.code(), "unmatched");
    assert_eq!(UacReason::Rule(String::new()).code(), "rule");
}

/// The test matrix: 2 user types x 4 unmatched behaviours.
#[test]
fn unmatched_matrix() {
    for user in [UserKind::Standard, UserKind::Admin] {
        for (behaviour, want, template) in [
            (UnmatchedBehaviour::Native, UacOutcome::Native, None),
            (
                UnmatchedBehaviour::BlockWithMessage,
                UacOutcome::Block,
                Some(MessageTemplate::UacReplacedBlock),
            ),
            (
                UnmatchedBehaviour::Request,
                UacOutcome::Request,
                Some(MessageTemplate::UacReplacedRequest),
            ),
            (
                UnmatchedBehaviour::Challenge,
                UacOutcome::Challenge,
                Some(MessageTemplate::UacReplacedChallenge),
            ),
        ] {
            let p = UacPolicy {
                replace_for_admin_users: true,
                unmatched_behaviour: Some(behaviour),
                ..UacPolicy::default()
            };
            let d = p.evaluate(&req(user, UacTarget::image(SETUP)));
            assert_eq!(d.outcome, want, "{user:?} {behaviour:?}");
            assert_eq!(d.message.map(|m| m.template), template);
        }
    }
}

#[test]
fn native_after_palisade() {
    let mut p = UacPolicy {
        allow_native_after_palisade: true,
        rules: vec![
            UacRule::new("ok", named(SETUP), UacAction::Elevate),
            UacRule::new("no", named(MSI), UacAction::Block),
        ],
        ..UacPolicy::default()
    };
    let d = p.evaluate(&req(UserKind::Standard, UacTarget::image(SETUP)));
    assert!(d.show_native_after);
    // Over-the-shoulder credentials stay blocked for standard users.
    assert!(!d.native_credentials_allowed);
    let d = p.evaluate(&req(UserKind::Standard, UacTarget::image(MSI)));
    assert!(!d.show_native_after);
    p.block_over_the_shoulder_native_credentials = false;
    let d = p.evaluate(&req(UserKind::Standard, UacTarget::image(SETUP)));
    assert!(d.native_credentials_allowed);
}

#[test]
fn rules_scoped_to_users() {
    let mut admin_only = UacRule::new("admin", named(SETUP), UacAction::Elevate);
    admin_only.users = Some(UserKind::Admin);
    let p = UacPolicy {
        replace_for_admin_users: true,
        rules: vec![admin_only],
        ..UacPolicy::default()
    };
    assert_eq!(
        p.evaluate(&req(UserKind::Standard, UacTarget::image(SETUP)))
            .outcome,
        UacOutcome::Block
    );
    assert!(matches!(
        p.evaluate(&req(UserKind::Admin, UacTarget::image(SETUP)))
            .outcome,
        UacOutcome::Elevate { .. }
    ));
}

// --- on demand -------------------------------------------------------------

fn query<'a>(item: UacTarget<'a>, association: Association<'a>) -> VerbQuery<'a> {
    VerbQuery {
        user: UserKind::Standard,
        item,
        link_target: None,
        association,
        locale: "en-AU",
    }
}

#[test]
fn file_types() {
    assert_eq!(FileType::ALL.len(), 14);
    for t in FileType::ALL {
        let path = format!(r"C:\x\file{}", t.extension().to_uppercase());
        assert_eq!(FileType::from_path(&path), Some(t));
    }
    assert_eq!(FileType::from_path(r"C:\x\notes.txt"), None);
    assert_eq!(FileType::from_path(r"C:\x.d\README"), None);
    assert_eq!(FileType::from_path("a/b.ps1"), Some(FileType::Ps1));

    use Association::*;
    assert!(FileType::Exe.association_ok(Unknown));
    assert!(FileType::Lnk.association_ok(Unknown));
    assert!(FileType::Ps1.association_ok(Handler(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"
    )));
    assert!(FileType::Ps1.association_ok(Handler(r"C:\Program Files\PowerShell\7\pwsh.exe")));
    assert!(!FileType::Ps1.association_ok(Handler(r"C:\Windows\System32\notepad.exe")));
    assert!(!FileType::Ps1.association_ok(Unknown));
    assert!(!FileType::Ps1.association_ok(SelfExecuting));
    assert!(FileType::Bat.association_ok(SelfExecuting));
    assert!(FileType::Cmd.association_ok(Handler("cmd.exe")));
    assert!(FileType::Reg.association_ok(Handler("regedit.exe")));
    for (t, host) in [
        (FileType::Msi, "msiexec.exe"),
        (FileType::Msp, "msiexec.exe"),
        (FileType::Msu, "wusa.exe"),
        (FileType::Msc, "mmc.exe"),
        (FileType::Cpl, "control.exe"),
        (FileType::Vbs, "wscript.exe"),
        (FileType::Js, "cscript.exe"),
        (FileType::Wsf, "wscript.exe"),
    ] {
        assert!(t.association_ok(Handler(host)), "{t:?}");
        assert!(!t.association_ok(Handler("notepad.exe")), "{t:?}");
    }
}

/// Acceptance: right-click on a matched MSI shows the verb; selecting it
/// elevates.
#[test]
fn matched_msi_shows_verb_and_elevates() {
    let p = OnDemandPolicy {
        rules: vec![UacRule::new("tool", named(MSI), UacAction::Elevate)],
        ..OnDemandPolicy::default()
    };
    let v = p.verb_visibility(&query(
        UacTarget::image(MSI),
        Association::Handler("msiexec.exe"),
    ));
    assert_eq!(
        v,
        VerbVisibility::Shown {
            text: DEFAULT_VERB_TEXT.into()
        }
    );
    assert!(v.is_shown());
    let d = p.evaluate(
        LaunchSource::ExplorerVerb,
        UserKind::Standard,
        &UacTarget::image(MSI),
        None,
    );
    assert_eq!(
        d.outcome,
        OnDemandOutcome::Elevate {
            reduced_profile: None
        }
    );
    assert_eq!(d.rule.as_deref(), Some("tool"));
    assert_eq!(d.reason, "rule");
    assert_eq!(d.launch_path.as_deref(), Some(MSI));
    assert!(d.message.is_none());
    // Unlisted items stay hidden in `only_listed`.
    assert_eq!(
        p.verb_visibility(&query(UacTarget::image(SETUP), Association::Unknown)),
        VerbVisibility::Hidden(VerbHidden::NotListed)
    );
}

/// Acceptance: re-associating `.ps1` to a text editor removes the verb.
#[test]
fn reassociated_ps1_hides_verb() {
    let p = OnDemandPolicy {
        visibility: VerbVisibilityMode::Always,
        ..OnDemandPolicy::default()
    };
    let item = UacTarget::image(PS1);
    assert!(
        p.verb_visibility(&query(item, Association::Handler("powershell.exe")))
            .is_shown()
    );
    assert_eq!(
        p.verb_visibility(&query(item, Association::Handler("notepad.exe"))),
        VerbVisibility::Hidden(VerbHidden::AssociationMismatch)
    );
}

#[test]
fn shortcuts_evaluate_the_target() {
    let p = OnDemandPolicy {
        rules: vec![
            UacRule::new("target", named(SETUP), UacAction::Elevate),
            // A rule on the link itself never counts.
            UacRule::new("link", named(LNK), UacAction::Elevate),
        ],
        ..OnDemandPolicy::default()
    };
    let link = UacTarget::image(LNK);
    let mut q = query(link, Association::Unknown);
    assert_eq!(
        p.verb_visibility(&q),
        VerbVisibility::Hidden(VerbHidden::UnresolvedLink)
    );
    q.link_target = Some(UacTarget::image(SETUP));
    assert!(p.verb_visibility(&q).is_shown());
    q.link_target = Some(UacTarget::image(MSI));
    assert_eq!(
        p.verb_visibility(&q),
        VerbVisibility::Hidden(VerbHidden::AssociationMismatch)
    );
    q.link_target = Some(UacTarget::image(r"C:\x\other.lnk"));
    assert_eq!(
        p.verb_visibility(&q),
        VerbVisibility::Hidden(VerbHidden::LinkChain)
    );
    q.link_target = Some(UacTarget::image(r"C:\x\notes.txt"));
    assert_eq!(
        p.verb_visibility(&q),
        VerbVisibility::Hidden(VerbHidden::NotCovered)
    );

    let d = p.evaluate(
        LaunchSource::ExplorerVerb,
        UserKind::Standard,
        &link,
        Some(&UacTarget::image(SETUP)),
    );
    assert_eq!(d.rule.as_deref(), Some("target"));
    assert_eq!(d.launch_path.as_deref(), Some(SETUP));
    for (target, reason) in [
        (None, "unresolved_link"),
        (Some(UacTarget::image(r"C:\x\b.lnk")), "link_chain"),
        (Some(UacTarget::image(r"C:\x\b.txt")), "not_covered"),
    ] {
        let d = p.evaluate(
            LaunchSource::Cli,
            UserKind::Standard,
            &link,
            target.as_ref(),
        );
        assert_eq!(d.outcome, OnDemandOutcome::Block);
        assert_eq!(d.reason, reason);
        assert_eq!(d.launch_path, None);
        assert_eq!(d.message.unwrap().template, MessageTemplate::OnDemandBlock);
    }
}

#[test]
fn visibility_modes_and_coverage() {
    let mut p = OnDemandPolicy {
        visibility: VerbVisibilityMode::AllExceptListed,
        except: vec![exclusion("no-setup", named(SETUP))],
        file_types: Some(BTreeSet::from([FileType::Exe, FileType::Lnk])),
        ..OnDemandPolicy::default()
    };
    let other = UacTarget::image(r"C:\x\other.exe");
    assert!(
        p.verb_visibility(&query(other, Association::Unknown))
            .is_shown()
    );
    assert_eq!(
        p.verb_visibility(&query(UacTarget::image(SETUP), Association::Unknown)),
        VerbVisibility::Hidden(VerbHidden::Excepted)
    );
    assert_eq!(
        p.verb_visibility(&query(UacTarget::image(MSI), Association::Unknown)),
        VerbVisibility::Hidden(VerbHidden::NotCovered)
    );
    assert_eq!(
        p.verb_visibility(&query(
            UacTarget::image(r"C:\x\a.txt"),
            Association::Unknown
        )),
        VerbVisibility::Hidden(VerbHidden::NotCovered)
    );
    // A covered target behind an uncovered link type is hidden too.
    p.file_types = Some(BTreeSet::from([FileType::Exe]));
    let mut q = query(UacTarget::image(LNK), Association::Unknown);
    q.link_target = Some(other);
    assert_eq!(
        p.verb_visibility(&q),
        VerbVisibility::Hidden(VerbHidden::NotCovered)
    );
    let d = p.evaluate(
        LaunchSource::ExplorerVerb,
        UserKind::Standard,
        &UacTarget::image(LNK),
        Some(&other),
    );
    assert_eq!(d.reason, "not_covered");
    assert_eq!(d.launch_path.as_deref(), Some(other.path));

    // `only_listed` with a refusing rule hides the verb.
    let p = OnDemandPolicy {
        rules: vec![UacRule::new("no", named(SETUP), UacAction::Block)],
        ..OnDemandPolicy::default()
    };
    assert_eq!(
        p.verb_visibility(&query(UacTarget::image(SETUP), Association::Unknown)),
        VerbVisibility::Hidden(VerbHidden::NotListed)
    );
    assert_eq!(
        VerbVisibility::fail_closed(),
        VerbVisibility::Hidden(VerbHidden::AgentUnavailable)
    );
    assert!(!VerbVisibility::fail_closed().is_shown());
}

#[test]
fn unmatched_and_rule_outcomes() {
    for (behaviour, want) in [
        (OnDemandUnmatched::BlockWithMessage, OnDemandOutcome::Block),
        (OnDemandUnmatched::Request, OnDemandOutcome::Request),
        (OnDemandUnmatched::Challenge, OnDemandOutcome::Challenge),
    ] {
        let p = OnDemandPolicy {
            unmatched_behaviour: behaviour,
            ..OnDemandPolicy::default()
        };
        let d = p.evaluate(
            LaunchSource::Cli,
            UserKind::Standard,
            &UacTarget::image(SETUP),
            None,
        );
        assert_eq!(d.outcome, want);
        assert_eq!(d.reason, "unmatched");
        assert_eq!(d.source.as_str(), "cli");
        let template = d.message.unwrap().template;
        if want == OnDemandOutcome::Block {
            assert_eq!(template, MessageTemplate::OnDemandBlock);
        } else {
            assert_eq!(template, MessageTemplate::OnDemandConfirm);
        }
    }

    let mut reduced = UacRule::new("rp", named(PS1), UacAction::ReducedProfile);
    reduced.reduced_profile = Some("dev_profiler".into());
    let p = OnDemandPolicy {
        rules: vec![
            UacRule::new("c", named(SETUP), UacAction::Challenge),
            UacRule::new("r", named(MSI), UacAction::Request),
            UacRule::new("b", named(r"C:\x\bad.exe"), UacAction::DropAdmin),
            reduced,
        ],
        ..OnDemandPolicy::default()
    };
    let out = |path| {
        p.evaluate(
            LaunchSource::NativeRunAsOverride,
            UserKind::Admin,
            &UacTarget::image(path),
            None,
        )
    };
    assert_eq!(out(SETUP).outcome, OnDemandOutcome::Challenge);
    assert_eq!(out(MSI).outcome, OnDemandOutcome::Request);
    assert_eq!(out(r"C:\x\bad.exe").outcome, OnDemandOutcome::Block);
    assert_eq!(
        out(PS1).outcome,
        OnDemandOutcome::Elevate {
            reduced_profile: Some("dev_profiler".into())
        }
    );
    assert_eq!(out(SETUP).source.as_str(), "native_runas_override");
    assert_eq!(LaunchSource::ExplorerVerb.as_str(), "explorer_verb");
    let d = out(r"C:\x\a.txt");
    assert_eq!(d.reason, "not_covered");
}

#[test]
fn verb_text_and_native_runas() {
    let mut p = OnDemandPolicy {
        verb_text: BTreeMap::from([
            ("en".into(), "Run elevated".into()),
            ("de".into(), "Erhöht ausführen".into()),
            ("fr-CA".into(), "Exécuter".into()),
        ]),
        ..OnDemandPolicy::default()
    };
    assert_eq!(p.verb_text_for("de-DE"), "Erhöht ausführen");
    assert_eq!(p.verb_text_for("FR-ca"), "Exécuter");
    assert_eq!(p.verb_text_for("ja-JP"), "Run elevated");
    assert_eq!(p.verb_text_for("de_AT"), "Erhöht ausführen");
    assert_eq!(
        OnDemandPolicy::default().verb_text_for("en-AU"),
        DEFAULT_VERB_TEXT
    );
    assert!(DEFAULT_VERB_TEXT.chars().count() <= MAX_VERB_TEXT_CHARS);

    assert_eq!(p.native_runas(), NativeRunAsHandling::Keep);
    p.override_native_runas = true;
    assert_eq!(p.native_runas(), NativeRunAsHandling::Override);
    p.hide_native_runas = true;
    assert_eq!(p.native_runas(), NativeRunAsHandling::Hide);
    assert!(p.covers(FileType::Reg));
}

#[test]
fn shell_contract_constants() {
    assert_eq!(SHELL_IPC_TIMEOUT.as_millis(), 200);
    assert!(VERB_CACHE_TTL > SHELL_IPC_TIMEOUT);
    assert_eq!(
        child_rule_order(true),
        [ChildRuleSet::OnDemand, ChildRuleSet::Normal]
    );
    assert_eq!(child_rule_order(false), [ChildRuleSet::Normal]);
    let _: OnDemandRule = UacRule::new("x", TargetMatcher::AnyUacPrompt, UacAction::Block);
}
