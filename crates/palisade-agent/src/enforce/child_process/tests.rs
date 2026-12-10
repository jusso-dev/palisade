//! Agent-side child-process enforcement tests (#175).

use palisade_core::Mode;
use palisade_core::driver_abi::VerdictAction;
use palisade_policy::child_process::{
    AppInteractionPolicy, AppInteractionSection, BrokerKind, BrokeredRequester, ChildProcessPolicy,
    ChildProcessSection, ControlEntry, EntryAction, ImageFacts, ImageMatch, InteractionOp,
    LibrarySelection, ListMode, OpenProcessRequest, RuleState, model::access,
};
use palisade_policy::context::UserContext;
use palisade_proto::events::{EventType, Outcome, Timestamp};
use palisade_proto::tray::NotificationStyle;

use super::cache::{CacheKey, DecisionCache, ImageId};
use super::*;

const WORD: &str = r"C:\Program Files\Office\root\WINWORD.EXE";
const CMD: &str = r"C:\Windows\System32\cmd.exe";
const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const WMI: &str = r"C:\Windows\System32\wbem\WmiPrvSE.exe";

fn at() -> Timestamp {
    Timestamp::from_unix_micros(1_765_000_000_000_000).unwrap()
}

fn img(p: &str) -> ImageFacts {
    ImageFacts::from_path(p)
}

fn creation(parent: &str, child: &str, line: &str) -> ProcessCreation {
    ProcessCreation {
        pid: 4242,
        child: img(child),
        command_line: Some(line.to_owned()),
        creator: img(parent),
        creator_command_line: Some(format!("\"{parent}\" /n doc.docm")),
        ..ProcessCreation::default()
    }
}

fn enforcer(mode: Mode, enforceable: bool) -> ChildProcessEnforcer {
    ChildProcessEnforcer::new(
        ChildProcessPolicy::compile(&ChildProcessSection::default()).unwrap(),
        mode,
        enforceable,
    )
}

fn label<'a>(e: &'a palisade_proto::events::Event, key: &str) -> Option<&'a str> {
    e.labels
        .as_map()
        .iter()
        .find(|(k, _)| k.to_string() == key)
        .map(|(_, v)| v.as_str())
}

#[test]
fn word_cmd_whoami_blocked_in_enforce_with_event() {
    let mut e = enforcer(Mode::Enforce, true);
    let v = e.on_process_create(&creation(WORD, CMD, "cmd.exe /c whoami"), at());
    assert_eq!(v.verdict, VerdictAction::Deny);
    assert!(!v.kill_requester);
    let ev = v.event.expect("an event");
    assert_eq!(ev.event_type, EventType::ContainmentDecision);
    assert_eq!(ev.outcome, Outcome::Blocked);
    assert_eq!(label(&ev, "section"), Some("child_process"));
    assert_eq!(label(&ev, "rule"), Some("office_to_script_hosts"));
    assert_eq!(label(&ev, "library_rule"), Some("office_to_script_hosts"));
    assert_eq!(label(&ev, "depth"), Some("any_descendant"));
    let p = ev.process.as_ref().unwrap();
    assert_eq!(p.cmdline.as_ref().unwrap().as_str(), "cmd.exe /c whoami");
    assert_eq!(p.image_path.as_ref().unwrap().as_str(), CMD);
    let parent = p.parent.as_ref().unwrap();
    assert_eq!(parent.image_path.as_ref().unwrap().as_str(), WORD);
    assert!(parent.cmdline.is_some());
}

#[test]
fn word_cmd_whoami_logged_in_audit_mode() {
    let mut e = enforcer(Mode::Audit, true);
    let v = e.on_process_create(&creation(WORD, CMD, "cmd.exe /c whoami"), at());
    assert_eq!(v.verdict, VerdictAction::AuditAllow);
    assert_eq!(v.event.unwrap().outcome, Outcome::Audited);
}

#[test]
fn no_driver_is_audit_only() {
    let mut e = enforcer(Mode::Enforce, false);
    let v = e.on_process_create(&creation(WORD, CMD, "cmd.exe /c whoami"), at());
    assert_eq!(v.verdict, VerdictAction::AuditAllow);
    assert_eq!(v.event.unwrap().outcome, Outcome::Audited);
}

#[test]
fn allowed_default_launch_has_no_event() {
    let mut e = enforcer(Mode::Enforce, true);
    let v = e.on_process_create(&creation(WORD, r"C:\Windows\notepad.exe", "notepad"), at());
    assert_eq!(v.verdict, VerdictAction::Allow);
    assert!(v.event.is_none());
}

struct WordAskedWmi;

impl RequesterAttribution for WordAskedWmi {
    fn requester(&self, launch: &BrokeredLaunch<'_>) -> Option<BrokeredRequester> {
        assert_eq!(launch.child_pid, 4242);
        Some(BrokeredRequester {
            broker: BrokerKind::Wmi,
            requester: img(WORD),
            ancestors: Vec::new(),
        })
    }
}

#[test]
fn wmi_brokered_powershell_is_attributed_to_the_requester() {
    let mut section = ChildProcessSection::default();
    section
        .library
        .rules
        .insert("wmi_to_script_hosts".to_owned(), RuleState::Off);
    let policy = ChildProcessPolicy::compile(&section).unwrap();
    let mut e = ChildProcessEnforcer::new(policy, Mode::Enforce, true)
        .with_attribution(Box::new(WordAskedWmi));
    let v = e.on_process_create(&creation(WMI, PS, "powershell -nop -c iex x"), at());
    assert_eq!(v.verdict, VerdictAction::Deny);
    assert!(v.decision.attributed_to_requester);
    let ev = v.event.unwrap();
    assert_eq!(label(&ev, "broker"), Some("wmi"));
    assert_eq!(label(&ev, "requester"), Some("winword.exe"));
    assert_eq!(label(&ev, "attributed_to"), Some("requester"));
}

#[test]
fn attribution_is_only_asked_for_brokers() {
    struct Panics;
    impl RequesterAttribution for Panics {
        fn requester(&self, _: &BrokeredLaunch<'_>) -> Option<BrokeredRequester> {
            panic!("not a broker");
        }
    }
    let mut e = enforcer(Mode::Enforce, true).with_attribution(Box::new(Panics));
    e.on_process_create(&creation(WORD, CMD, "cmd /c whoami"), at());
}

#[test]
fn kill_parent_is_flagged_and_severe() {
    let mut section = ChildProcessSection::default();
    section.library.rules.insert(
        "office_to_script_hosts".to_owned(),
        RuleState::EnforceAndKillParent,
    );
    let mut e = ChildProcessEnforcer::new(
        ChildProcessPolicy::compile(&section).unwrap(),
        Mode::Enforce,
        true,
    );
    let v = e.on_process_create(&creation(WORD, PS, "powershell -c x"), at());
    assert!(v.kill_requester);
    let ev = v.event.unwrap();
    assert_eq!(ev.severity.get(), event::KILL_PARENT_SEVERITY);
    assert_eq!(label(&ev, "parent_termination"), Some("requested"));
    assert!(ev.description.as_str().contains("was requested"), "{ev:?}");
    assert_eq!(label(&ev, "action"), Some("deny_and_kill_parent"));

    // In audit mode nothing is killed.
    e.set_mode(Mode::Audit, true);
    let v = e.on_process_create(&creation(WORD, PS, "powershell -c x"), at());
    assert!(!v.kill_requester);
    assert!(label(&v.event.unwrap(), "parent_termination").is_none());
}

#[test]
fn decisions_are_cached_per_parent_child_and_cmdline() {
    let mut e = enforcer(Mode::Enforce, true);
    let c = creation(WORD, CMD, "cmd /c whoami");
    for _ in 0..5 {
        e.on_process_create(&c, at());
    }
    let s = e.cache_stats();
    assert_eq!((s.hits, s.misses), (4, 1));
    e.on_process_create(&creation(WORD, CMD, "cmd /c hostname"), at());
    assert_eq!(e.cache_stats().misses, 2);

    // A new policy generation drops the cache.
    e.set_policy(
        ChildProcessPolicy::compile(&ChildProcessSection {
            library: LibrarySelection {
                enabled: false,
                ..LibrarySelection::default()
            },
            ..ChildProcessSection::default()
        })
        .unwrap(),
        1,
    );
    let v = e.on_process_create(&c, at());
    assert_eq!(v.verdict, VerdictAction::Allow);
    assert_eq!(e.cache_stats().misses, 3);
}

#[test]
fn cache_key_separates_context() {
    let mut a = palisade_policy::child_process::LaunchRequest {
        parent: img(WORD),
        child: img(CMD),
        command_line: Some("cmd".to_owned()),
        ..Default::default()
    };
    let k1 = CacheKey::of(&a);
    a.user = UserContext {
        is_admin: Some(true),
        ..UserContext::default()
    };
    assert_ne!(k1, CacheKey::of(&a));
    a.requester = Some(BrokeredRequester {
        broker: BrokerKind::Com,
        requester: img(WORD),
        ancestors: Vec::new(),
    });
    assert_ne!(k1.context_hash, CacheKey::of(&a).context_hash);
    // Hash identity wins over path.
    let mut h = img(CMD);
    h.sha256 = Some("AB".repeat(32));
    assert_eq!(
        ImageId::of(&h).as_str(),
        format!("sha256:{}", "ab".repeat(32))
    );
    // A renamed image with a different original file name is a different image.
    let mut r = img(CMD);
    r.original_filename = Some("powershell.exe".to_owned());
    assert_ne!(ImageId::of(&r), ImageId::of(&img(CMD)));
}

#[test]
fn cache_is_bounded() {
    let mut c = DecisionCache::new(3);
    let policy = ChildProcessPolicy::compile(&ChildProcessSection::default()).unwrap();
    for i in 0..10 {
        let req = palisade_policy::child_process::LaunchRequest {
            parent: img(WORD),
            child: img(CMD),
            command_line: Some(format!("cmd /c {i}")),
            ..Default::default()
        };
        c.get_or_insert_with(CacheKey::of(&req), || policy.evaluate(&req));
    }
    assert_eq!(c.len(), 3);
    assert_eq!(c.stats().evictions, 7);
}

#[test]
fn open_process_rights_are_stripped_and_reported() {
    let mut entry = ControlEntry::new(
        "no-injection",
        EntryAction::Deny,
        ImageMatch::names(["lsass.exe"]),
    );
    entry.operations = vec![InteractionOp::VmWrite, InteractionOp::CreateThread];
    let app = AppInteractionPolicy::compile(&AppInteractionSection {
        default: ListMode::AllowAllExcept,
        entries: vec![entry],
    })
    .unwrap();
    let e = enforcer(Mode::Enforce, true).with_app_interaction(app);
    let mask = access::PROCESS_VM_READ | access::PROCESS_VM_WRITE | access::PROCESS_CREATE_THREAD;
    let (word, lsass, cmd) = (img(WORD), img(r"C:\Windows\System32\lsass.exe"), img(CMD));
    let user = UserContext::default();
    let req = |target| OpenProcessRequest {
        mask,
        source: &word,
        source_ancestors: &[],
        target,
        target_command_line: None,
        user: &user,
    };
    let (r, events) = e.on_open_process(&req(&lsass), at()).unwrap();
    assert_eq!(r.granted_mask, access::PROCESS_VM_READ);
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(
        |ev| ev.outcome == Outcome::Blocked && label(ev, "section") == Some("app_interaction")
    ));
    let ops: Vec<_> = events
        .iter()
        .filter_map(|ev| label(ev, "operation"))
        .collect();
    assert_eq!(ops, ["vm_write", "create_thread"]);
    assert!(
        enforcer(Mode::Enforce, true)
            .on_open_process(&req(&cmd), at())
            .is_none()
    );
}

#[test]
fn block_notification_offers_exception_request() {
    let mut e = enforcer(Mode::Enforce, true);
    let v = e.on_process_create(&creation(WORD, CMD, "cmd.exe /c whoami"), at());
    let settings = NotifySettings {
        style: NotificationStyle::Toast,
        allow_request_exception: true,
        show_rule_names: true,
    };
    let n = block_notification(&v, &img(CMD), "evt-1", settings, 1_765_000_000).unwrap();
    assert_eq!(n.file_name, "cmd.exe");
    assert_eq!(n.rule_id, "office_to_script_hosts");
    assert!(n.allow_request_access);
    assert_eq!(
        n.request_type,
        palisade_proto::approvals::RequestType::ContainmentException
    );
    let none = NotifySettings {
        style: NotificationStyle::None,
        ..settings
    };
    assert!(block_notification(&v, &img(CMD), "evt-1", none, 0).is_none());
    let mut audit = enforcer(Mode::Audit, true);
    let v = audit.on_process_create(&creation(WORD, CMD, "cmd.exe /c whoami"), at());
    assert!(block_notification(&v, &img(CMD), "evt-1", settings, 0).is_none());
}

#[test]
fn broker_kinds() {
    assert_eq!(broker_kind(&img(WMI)), Some(BrokerKind::Wmi));
    assert_eq!(
        broker_kind(&img(r"C:\Windows\System32\dllhost.exe")),
        Some(BrokerKind::Com)
    );
    assert_eq!(broker_kind(&img(WORD)), None);
}

/// The issue's overhead budget, scaled down for a unit test: 200 policy
/// entries plus the library, 1,000 distinct launches, then cached repeats.
#[test]
fn overhead_with_200_rules() {
    let entries: Vec<ControlEntry> = (0..200)
        .map(|i| {
            let mut e = ControlEntry::new(
                format!("e{i}"),
                EntryAction::Deny,
                ImageMatch::names([format!("tool{i}.exe")]),
            );
            e.cmdline_match = Some(palisade_policy::child_process::CmdlineMatch {
                contains: vec![format!("-flag{i}")],
                ..Default::default()
            });
            e
        })
        .collect();
    let policy = ChildProcessPolicy::compile(&ChildProcessSection {
        entries,
        ..ChildProcessSection::default()
    })
    .unwrap();
    let mut e = ChildProcessEnforcer::new(policy, Mode::Enforce, true);
    for i in 0..1000 {
        let c = creation(
            WORD,
            r"C:\Tools\tool7.exe",
            &format!("tool7 -flag7 {}", i % 100),
        );
        let v = e.on_process_create(&c, at());
        assert_eq!(v.verdict, VerdictAction::Deny);
    }
    let s = e.cache_stats();
    assert_eq!(s.misses, 100);
    assert_eq!(s.hits, 900);
}

// --- Review regressions (#632) -------------------------------------------------

fn no_library(entries: Vec<ControlEntry>, default: ListMode) -> ChildProcessPolicy {
    ChildProcessPolicy::compile(&ChildProcessSection {
        default,
        entries,
        library: LibrarySelection {
            enabled: false,
            ..LibrarySelection::default()
        },
    })
    .unwrap()
}

#[test]
fn cache_key_includes_location_facts_even_with_a_digest() {
    // The same parent binary (same digest) run from two places.
    let mut deny = ControlEntry::new(
        "deny",
        EntryAction::Deny,
        ImageMatch::names(["notepad.exe"]),
    );
    deny.parent_match = Some(ImageMatch {
        paths: vec![r"C:\Untrusted\*".to_owned()],
        ..ImageMatch::default()
    });
    let mut e = ChildProcessEnforcer::new(
        no_library(vec![deny], ListMode::AllowAllExcept),
        Mode::Enforce,
        true,
    );
    let digest = "cd".repeat(32);
    let at_path = |p: &str| {
        let mut c = creation(p, r"C:\Windows\notepad.exe", "notepad");
        c.creator.sha256 = Some(digest.clone());
        c
    };
    let trusted = e.on_process_create(&at_path(r"C:\Trusted\tool.exe"), at());
    assert_eq!(trusted.verdict, VerdictAction::Allow);
    let untrusted = e.on_process_create(&at_path(r"C:\Untrusted\tool.exe"), at());
    assert_eq!(untrusted.verdict, VerdictAction::Deny);

    // Every fact a rule can test separates keys, for each image.
    let base = palisade_policy::child_process::LaunchRequest {
        parent: img(WORD),
        child: img(CMD),
        ancestors: vec![img(r"C:\Windows\explorer.exe")],
        requester: Some(BrokeredRequester {
            broker: BrokerKind::Wmi,
            requester: img(r"C:\Tools\a.exe"),
            ancestors: vec![img(r"C:\Tools\b.exe")],
        }),
        ..Default::default()
    };
    let k = CacheKey::of(&base);
    let tweaks: [fn(&mut ImageFacts); 7] = [
        |f| f.path = Some(r"C:\Other\x.exe".to_owned()),
        |f| f.file_name = Some("y.exe".to_owned()),
        |f| f.original_filename = Some("z.exe".to_owned()),
        |f| f.sha256 = Some("ef".repeat(32)),
        |f| f.publisher = Some("O=P".to_owned()),
        |f| f.product = Some("Q".to_owned()),
        |f| f.user_writable = Some(true),
    ];
    for (i, tweak) in tweaks.iter().enumerate() {
        let mut variants = Vec::new();
        for which in 0..5 {
            let mut r = base.clone();
            let req = r.requester.as_mut().unwrap();
            match which {
                0 => tweak(&mut r.child),
                1 => tweak(&mut r.parent),
                2 => tweak(&mut r.ancestors[0]),
                3 => tweak(&mut req.requester),
                _ => tweak(&mut req.ancestors[0]),
            }
            variants.push(r);
        }
        for (which, r) in variants.iter().enumerate() {
            assert_ne!(
                k.context_hash,
                CacheKey::of(r).context_hash,
                "fact {i}, image {which}"
            );
        }
    }
}

#[test]
fn set_policy_clears_the_cache_at_the_same_generation() {
    let mut e = ChildProcessEnforcer::new(
        no_library(Vec::new(), ListMode::AllowAllExcept),
        Mode::Enforce,
        true,
    );
    let c = creation(
        r"C:\Windows\explorer.exe",
        r"C:\Windows\notepad.exe",
        "notepad",
    );
    assert_eq!(e.on_process_create(&c, at()).verdict, VerdictAction::Allow);
    // Generation 0, as the cache starts with.
    e.set_policy(
        no_library(
            vec![ControlEntry::new(
                "deny-notepad",
                EntryAction::Deny,
                ImageMatch::names(["notepad.exe"]),
            )],
            ListMode::AllowAllExcept,
        ),
        0,
    );
    assert_eq!(e.on_process_create(&c, at()).verdict, VerdictAction::Deny);
    assert_eq!(e.cache_stats().misses, 2);
}

fn spawn_policy(action: EntryAction, default: ListMode) -> AppInteractionPolicy {
    let mut entry = ControlEntry::new("spawn-notepad", action, ImageMatch::names(["notepad.exe"]));
    entry.operations = vec![InteractionOp::Spawn];
    AppInteractionPolicy::compile(&AppInteractionSection {
        default,
        entries: vec![entry],
    })
    .unwrap()
}

#[test]
fn app_interaction_spawn_deny_blocks_the_launch() {
    let notepad = r"C:\Windows\notepad.exe";
    let mut e = ChildProcessEnforcer::new(
        no_library(Vec::new(), ListMode::AllowAllExcept),
        Mode::Enforce,
        true,
    )
    .with_app_interaction(spawn_policy(EntryAction::Deny, ListMode::AllowAllExcept));
    let v = e.on_process_create(&creation(WORD, notepad, "notepad"), at());
    assert_eq!(v.verdict, VerdictAction::Deny);
    assert_eq!(v.decision.rule_id.as_deref(), Some("spawn-notepad"));
    let ev = v.event.unwrap();
    assert_eq!(label(&ev, "section"), Some("app_interaction"));
    assert_eq!(label(&ev, "operation"), Some("spawn"));
    // Other children are untouched.
    let v = e.on_process_create(&creation(WORD, r"C:\Windows\calc.exe", "calc"), at());
    assert_eq!(v.verdict, VerdictAction::Allow);
    assert!(v.event.is_none());

    // A brokered launch is decided on the requester's lineage.
    struct Fixed;
    impl RequesterAttribution for Fixed {
        fn requester(&self, _: &BrokeredLaunch<'_>) -> Option<BrokeredRequester> {
            Some(BrokeredRequester {
                broker: BrokerKind::Wmi,
                requester: img(WORD),
                ancestors: Vec::new(),
            })
        }
    }
    let mut e = e.with_attribution(Box::new(Fixed));
    let v = e.on_process_create(&creation(WMI, notepad, "notepad"), at());
    assert_eq!(v.verdict, VerdictAction::Deny);
    assert!(v.decision.attributed_to_requester);
}

#[test]
fn app_interaction_spawn_allow_never_weakens_a_child_process_deny() {
    // An interaction `allow` for the child; the library denies the launch.
    let mut e = enforcer(Mode::Enforce, true)
        .with_app_interaction(spawn_policy(EntryAction::Allow, ListMode::AllowAllExcept));
    let mut c = creation(WORD, r"C:\Windows\System32\notepad.exe", "notepad");
    c.child = img(r"C:\Windows\System32\notepad.exe");
    assert_eq!(e.on_process_create(&c, at()).verdict, VerdictAction::Allow);
    let mut lib_deny = c.clone();
    lib_deny.child = img(CMD);
    lib_deny.command_line = Some("cmd.exe /c whoami".to_owned());
    let v = e.on_process_create(&lib_deny, at());
    assert_eq!(v.verdict, VerdictAction::Deny);
    assert_eq!(label(&v.event.unwrap(), "section"), Some("child_process"));

    // `deny_all_except` on the interaction side denies a spawn no entry allows.
    let mut strict = enforcer(Mode::Enforce, true)
        .with_app_interaction(spawn_policy(EntryAction::Allow, ListMode::DenyAllExcept));
    let v = strict.on_process_create(&creation(WORD, r"C:\Windows\calc.exe", "calc"), at());
    assert_eq!(v.verdict, VerdictAction::Deny);
    assert_eq!(v.decision.rule_id.as_deref(), Some("default"));
}

#[test]
fn disabled_mode_reports_nothing() {
    let mut audit = ControlEntry::new(
        "audit-calc",
        EntryAction::Audit,
        ImageMatch::names(["calc.exe"]),
    );
    audit.through_shell = false;
    let mut e = ChildProcessEnforcer::new(
        no_library(vec![audit], ListMode::AllowAllExcept),
        Mode::Disabled,
        true,
    );
    let c = creation(WORD, r"C:\Windows\calc.exe", "calc");
    let v = e.on_process_create(&c, at());
    assert_eq!(v.verdict, VerdictAction::Allow);
    assert!(v.event.is_none());
    // A library deny on a disabled device: allowed, no event.
    let mut lib = enforcer(Mode::Disabled, true);
    let v = lib.on_process_create(&creation(WORD, CMD, "cmd /c whoami"), at());
    assert_eq!(v.verdict, VerdictAction::Allow);
    assert!(v.event.is_none());
    // The same audit entry reports in audit mode.
    e.set_mode(Mode::Audit, true);
    let v = e.on_process_create(&c, at());
    assert_eq!(v.verdict, VerdictAction::AuditAllow);
    assert!(v.event.is_some());
}

#[test]
fn a_default_allow_with_an_override_is_reported() {
    let mut allow = ControlEntry::new(
        "allow-wmi-ps",
        EntryAction::Allow,
        ImageMatch::names(["powershell.exe"]),
    );
    allow.parent_match = Some(ImageMatch::names(["wmiprvse.exe"]));
    allow.overrides_library = vec!["wmi_to_script_hosts".to_owned()];
    let mut section = ChildProcessSection {
        entries: vec![allow],
        ..ChildProcessSection::default()
    };
    section.library.default_state = Some(RuleState::Off);
    section
        .library
        .rules
        .insert("wmi_to_script_hosts".to_owned(), RuleState::Enforce);
    struct Requester;
    impl RequesterAttribution for Requester {
        fn requester(&self, _: &BrokeredLaunch<'_>) -> Option<BrokeredRequester> {
            Some(BrokeredRequester {
                broker: BrokerKind::Wmi,
                requester: img(r"C:\Tools\admin.exe"),
                ancestors: Vec::new(),
            })
        }
    }
    let mut e = ChildProcessEnforcer::new(
        ChildProcessPolicy::compile(&section).unwrap(),
        Mode::Enforce,
        true,
    )
    .with_attribution(Box::new(Requester));
    let v = e.on_process_create(&creation(WMI, PS, "powershell -c x"), at());
    assert_eq!(v.verdict, VerdictAction::Allow);
    let ev = v.event.expect("an override contributed, so an event");
    assert_eq!(label(&ev, "overrides"), Some("wmi_to_script_hosts"));
}

#[test]
fn open_process_passes_the_target_command_line() {
    let mut allow = ControlEntry::new(
        "diag",
        EntryAction::Allow,
        ImageMatch::names(["service.exe"]),
    );
    allow.operations = vec![InteractionOp::VmRead];
    allow.cmdline_match = Some(palisade_policy::child_process::CmdlineMatch {
        contains: vec!["--diagnostic".to_owned()],
        ..Default::default()
    });
    let app = AppInteractionPolicy::compile(&AppInteractionSection {
        default: ListMode::DenyAllExcept,
        entries: vec![allow],
    })
    .unwrap();
    let e = enforcer(Mode::Enforce, true).with_app_interaction(app);
    let (src, dst, user) = (
        img(r"C:\Tools\diag.exe"),
        img(r"C:\Svc\service.exe"),
        UserContext::default(),
    );
    let req = |line| OpenProcessRequest {
        mask: access::PROCESS_VM_READ,
        source: &src,
        source_ancestors: &[],
        target: &dst,
        target_command_line: line,
        user: &user,
    };
    let (r, events) = e
        .on_open_process(&req(Some("service.exe --diagnostic")), at())
        .unwrap();
    assert_eq!(r.granted_mask, access::PROCESS_VM_READ);
    let p = events[0].process.as_ref().unwrap();
    assert_eq!(
        p.cmdline.as_ref().map(|c| c.as_str()),
        Some("service.exe --diagnostic")
    );
    let (r, _) = e.on_open_process(&req(None), at()).unwrap();
    assert_eq!(r.granted_mask, 0);
}

#[test]
fn shell_segment_follows_command_line_privacy_controls() {
    use crate::pipeline::filter::{DropField, RedactionProfile};
    use palisade_proto::events::TenantId;

    let mut deny = ControlEntry::new(
        "deny-whoami",
        EntryAction::Deny,
        ImageMatch::names(["whoami.exe"]),
    );
    deny.through_shell = true;
    let mut e = ChildProcessEnforcer::new(
        no_library(vec![deny], ListMode::AllowAllExcept),
        Mode::Enforce,
        true,
    );
    let v = e.on_process_create(
        &creation(
            r"C:\Windows\explorer.exe",
            CMD,
            "cmd.exe /c whoami --password=Secret123",
        ),
        at(),
    );
    let ev = v.event.unwrap();
    assert!(label(&ev, "shell_segment").unwrap().contains("Secret123"));
    let tenant = TenantId(crate::pipeline::fixed_uuid(0));

    // Redacted as the command line is.
    let mut redacted = ev.clone();
    RedactionProfile::default().apply(&mut redacted, tenant);
    let seg = label(&redacted, "shell_segment").unwrap();
    assert!(!seg.contains("Secret123"), "{seg}");
    assert!(seg.starts_with("whoami"), "{seg}");

    // Dropped with `process.cmdline`.
    let mut dropped = ev.clone();
    RedactionProfile::new::<&str>(
        &[],
        false,
        String::new(),
        [DropField::ProcessCmdline].into_iter().collect(),
    )
    .unwrap()
    .apply(&mut dropped, tenant);
    assert!(label(&dropped, "shell_segment").is_none());
    assert!(dropped.process.as_ref().unwrap().cmdline.is_none());
    assert_eq!(label(&dropped, "rule"), Some("deny-whoami"));

    // Events without the label are untouched.
    let mut plain = enforcer(Mode::Enforce, true)
        .on_process_create(&creation(WORD, CMD, "cmd.exe /c whoami"), at())
        .event
        .unwrap();
    let before = plain.labels.clone();
    RedactionProfile::default().apply(&mut plain, tenant);
    assert_eq!(plain.labels, before);
}
