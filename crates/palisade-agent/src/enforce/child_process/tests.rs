//! Agent-side child-process enforcement tests (#175).

use palisade_core::Mode;
use palisade_core::driver_abi::VerdictAction;
use palisade_policy::child_process::{
    AppInteractionPolicy, AppInteractionSection, BrokerKind, BrokeredRequester, ChildProcessPolicy,
    ChildProcessSection, ControlEntry, EntryAction, ImageFacts, ImageMatch, InteractionOp,
    LibrarySelection, ListMode, RuleState, model::access,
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
    assert_eq!(label(&ev, "parent_terminated"), Some("true"));
    assert_eq!(label(&ev, "action"), Some("deny_and_kill_parent"));

    // In audit mode nothing is killed.
    e.set_mode(Mode::Audit, true);
    let v = e.on_process_create(&creation(WORD, PS, "powershell -c x"), at());
    assert!(!v.kill_requester);
    assert!(label(&v.event.unwrap(), "parent_terminated").is_none());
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
    let (r, events) = e
        .on_open_process(
            mask,
            &img(WORD),
            &[],
            &img(r"C:\Windows\System32\lsass.exe"),
            &UserContext::default(),
            at(),
        )
        .unwrap();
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
            .on_open_process(
                mask,
                &img(WORD),
                &[],
                &img(CMD),
                &UserContext::default(),
                at()
            )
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
