//! Coverage tests (#209): crafted policies, a simulated fleet with
//! check-ins, and directory-sync hosts with no agent.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use palisade_policy::model::{
    Field, Level, LocationClass, Mode, ObjectType, Operator, PolicyDocument, PrecedenceModel,
};
use palisade_policy::test_util::{
    PolicyBuilder, RuleBuilder, RuleSetBuilder, all, criterion, hash, policy_id, publisher,
    rule_id, rule_set_id,
};

use super::*;

const NOW: i64 = 1_800_000_000;
const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

fn base_policy() -> PolicyBuilder {
    PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
}

fn publish(doc: PolicyDocument) -> CoverageInput {
    let mut input = CoverageInput::default();
    input.policies.insert(
        doc.policy.id,
        PublishedPolicy {
            document: doc,
            published_at: NOW - DAY,
        },
    );
    input
}

fn agent() -> AgentReport {
    AgentReport {
        last_check_in: NOW - 600,
        agent_version: "1.4.0".to_owned(),
        driver_loaded: true,
        driver_version: Some("1.4.0".to_owned()),
        loaded_policy: Some(policy_id(1)),
        applied_revision: Some(1),
        reported_mode: Some(Mode::Enforce),
        mode_since: Some(NOW - 30 * DAY),
        ..AgentReport::default()
    }
}

fn host(name: &str, product: OsProductType, agent: Option<AgentReport>) -> HostInput {
    HostInput {
        host: name.to_owned(),
        ou: Some("OU=Sydney".to_owned()),
        os_product_type: product,
        policy: Some(policy_id(1)),
        agent,
        ..HostInput::default()
    }
}

/// 10 workstations (8 enforced, 1 audit, 1 no agent) and 2 servers.
fn lab(doc: PolicyDocument) -> CoverageInput {
    let mut input = publish(doc);
    for i in 0..8 {
        input.hosts.push(host(
            &format!("ws-{i:02}"),
            OsProductType::Workstation,
            Some(agent()),
        ));
    }
    let mut audit = agent();
    audit.reported_mode = Some(Mode::Audit);
    audit.mode_since = Some(NOW - 2 * DAY);
    input
        .hosts
        .push(host("ws-audit", OsProductType::Workstation, Some(audit)));
    let mut missing = host("ws-missing", OsProductType::Workstation, None);
    missing.ou = Some("OU=Melbourne".to_owned());
    input.hosts.push(missing);
    let mut web = host("srv-web", OsProductType::Server, Some(agent()));
    web.interface_ips = vec![IpAddr::V4(Ipv4Addr::new(203, 0, 114, 10))];
    input.hosts.push(web);
    input
        .hosts
        .push(host("srv-db", OsProductType::Server, Some(agent())));
    input
}

fn control_of(report: &CoverageReport, id: ControlId) -> &ControlResult {
    report
        .controls
        .iter()
        .find(|c| c.control == id)
        .expect("every control is reported")
}

fn host_of<'a>(report: &'a CoverageReport, name: &str) -> &'a HostCoverage {
    report
        .hosts
        .iter()
        .find(|h| h.host == name)
        .expect("host is reported")
}

#[test]
fn lab_reports_80_percent_and_ism_0843_ineffective() {
    let report = evaluate(
        &lab(base_policy().build()),
        &CoverageSettings::default(),
        NOW,
    );
    let ws = &report.by_class[0];
    assert_eq!(ws.asset_class, AssetClass::Workstation);
    assert_eq!(
        (ws.total, ws.enforced, ws.audit, ws.unregulated),
        (10, 8, 1, 1)
    );
    assert_eq!(ws.enforced_bps, 8_000);

    let c = control_of(&report, ControlId::Ism0843);
    assert_eq!(c.outcome, ControlOutcome::Ineffective);
    assert_eq!(c.hosts_in_scope, 10);
    assert_eq!(
        c.evidence,
        vec![
            "ws-audit: audit only".to_owned(),
            "ws-missing: unregulated, no agent".to_owned(),
        ]
    );
    assert_eq!(
        report.unregulated,
        vec![UnregulatedHost {
            ou: "OU=Melbourne".to_owned(),
            asset_class: AssetClass::Workstation,
            host: "ws-missing".to_owned(),
        }]
    );
    assert_eq!(
        control_of(&report, ControlId::Ism1490).outcome,
        ControlOutcome::Effective
    );
    assert_eq!(
        control_of(&report, ControlId::Ism1656).outcome,
        ControlOutcome::Effective
    );
    assert_eq!(
        host_of(&report, "srv-web").asset_class,
        AssetClass::InternetFacingServer
    );
    assert_eq!(
        host_of(&report, "srv-db").asset_class,
        AssetClass::NonInternetFacingServer
    );
}

#[test]
fn downloads_path_allow_flips_ism_1870_with_rule_cited() {
    let before = evaluate(
        &lab(base_policy().build()),
        &CoverageSettings::default(),
        NOW,
    );
    assert_eq!(
        control_of(&before, ControlId::Ism1870).outcome,
        ControlOutcome::Effective
    );

    let downloads = criterion(
        Field::PathFull,
        Operator::Wildcard,
        &["%USERPROFILE%\\Downloads\\*"],
    );
    let doc = base_policy()
        .rule_set(RuleSetBuilder::allowlist(2).rule(RuleBuilder::allow(2, downloads)))
        .build();
    let report = evaluate(&lab(doc), &CoverageSettings::default(), NOW);
    let c = control_of(&report, ControlId::Ism1870);
    assert_eq!(c.outcome, ControlOutcome::Ineffective);
    assert_eq!(c.rules, vec![rule_id(2)]);
    let ws = host_of(&report, "ws-00");
    let loc = &ws.locations[0];
    assert_eq!(loc.location, LocationGroup::UserProfileAndTemp);
    assert_eq!(loc.state, CoverageState::NotCovered);
    assert_eq!(loc.rules, vec![rule_id(2)]);
    assert_eq!(ws.enforcement, HostEnforcement::Partial);
    assert!(ws.flags.contains(&DegradationFlag::PathOnlyUserWritable {
        rules: vec![rule_id(2)]
    }));
    // Other fixed locations are untouched.
    assert_eq!(ws.locations[1].state, CoverageState::Enforced);
}

#[test]
fn path_allow_under_a_scanned_writable_dir_fails_ism_1871() {
    let tools = criterion(Field::PathDirectory, Operator::StartsWith, &["D:\\Tools"]);
    let doc = base_policy()
        .rule_set(RuleSetBuilder::allowlist(2).rule(RuleBuilder::allow(3, tools)))
        .build();
    let clean = evaluate(&lab(doc.clone()), &CoverageSettings::default(), NOW);
    assert_eq!(
        control_of(&clean, ControlId::Ism1871).outcome,
        ControlOutcome::Effective
    );
    let settings = CoverageSettings {
        writable_dirs: BTreeSet::from(["D:\\Tools\\Drop".to_owned()]),
        ..CoverageSettings::default()
    };
    let report = evaluate(&lab(doc), &settings, NOW);
    let c = control_of(&report, ControlId::Ism1871);
    assert_eq!(c.outcome, ControlOutcome::Ineffective);
    assert_eq!(c.rules, vec![rule_id(3)]);
}

#[test]
fn removing_cpl_handling_shows_the_file_type_gap() {
    let mut input = lab(base_policy().build());
    let report = evaluate(&input, &CoverageSettings::default(), NOW);
    assert_eq!(
        control_of(&report, ControlId::Ism1657).outcome,
        ControlOutcome::Effective
    );

    for h in &mut input.hosts {
        if let Some(a) = &mut h.agent {
            a.unhandled_types.insert(ObjectType::ControlPanelApplet);
        }
    }
    let report = evaluate(&input, &CoverageSettings::default(), NOW);
    let ws = host_of(&report, "ws-00");
    let cpl = ws
        .file_types
        .iter()
        .find(|f| f.file_type == FileType::Cpl)
        .expect("cpl is reported");
    assert_eq!(cpl.state, CoverageState::NotCovered);
    assert_eq!(cpl.domain, EnforcementDomain::Dll);
    let dll = ws
        .file_types
        .iter()
        .find(|f| f.file_type == FileType::Dll)
        .expect("dll is reported");
    assert_eq!(dll.state, CoverageState::Enforced);
    let c = control_of(&report, ControlId::Ism1657);
    assert_eq!(c.outcome, ControlOutcome::Ineffective);
    assert!(
        c.evidence
            .iter()
            .any(|e| e.starts_with("ws-00: .cpl the agent does not intercept"))
    );
}

#[test]
fn unknown_chm_allowed_by_policy_is_a_gap() {
    let mut doc = base_policy().build();
    doc.policy
        .unknown
        .by_type
        .insert(ObjectType::CompiledHtml, Level::Allow);
    let report = evaluate(&lab(doc), &CoverageSettings::default(), NOW);
    let chm = host_of(&report, "srv-db")
        .file_types
        .iter()
        .find(|f| f.file_type == FileType::Chm)
        .cloned()
        .expect("chm is reported");
    assert_eq!(chm.state, CoverageState::NotCovered);
    assert_eq!(
        chm.reason.as_deref(),
        Some("unknown `compiled_html` objects are allowed (allow)")
    );
}

#[test]
fn script_audit_mode_is_audit_not_enforced() {
    let mut doc = base_policy().build();
    doc.policy
        .mode_options
        .mode_by_type
        .insert(ObjectType::Script(ScriptKind::Powershell), Mode::Audit);
    let report = evaluate(&lab(doc), &CoverageSettings::default(), NOW);
    let ws = host_of(&report, "ws-00");
    let ps1 = &ws.file_types[4];
    assert_eq!(ps1.file_type, FileType::Ps1);
    assert_eq!(ps1.state, CoverageState::Audit);
    assert_eq!(ws.domain_modes[&EnforcementDomain::Script], Mode::Audit);
    assert_eq!(ws.domain_modes[&EnforcementDomain::Exe], Mode::Enforce);
    assert_eq!(ws.enforcement, HostEnforcement::Partial);
}

fn blocklist_policy(model: PrecedenceModel, mandatory: bool) -> CoverageInput {
    let deny = RuleBuilder::deny(10, hash('b'))
        .object_types(&[ObjectType::Executable, ObjectType::Library]);
    let set = if mandatory {
        RuleSetBuilder::mandatory_blocklist(10)
    } else {
        RuleSetBuilder::blocklist(10)
    }
    .rule(deny);
    let driver = RuleSetBuilder::mandatory_blocklist(11)
        .rule(RuleBuilder::deny(11, hash('c')).object_types(&[ObjectType::Driver]));
    let doc = base_policy()
        .precedence(model)
        .rule_set(set)
        .rule_set(driver)
        .build();
    let mut input = lab(doc);
    input.content_packs = vec![
        ContentPack {
            rule_set: rule_set_id(10),
            kind: BlocklistKind::RecommendedBlockList,
            version: "10.1.0".to_owned(),
            released: "2026-11-01".to_owned(),
        },
        ContentPack {
            rule_set: rule_set_id(11),
            kind: BlocklistKind::VulnerableDriverBlocklist,
            version: "2026.11".to_owned(),
            released: "2026-11-15".to_owned(),
        },
    ];
    input
}

#[test]
fn blocklist_version_and_precedence_per_host() {
    let report = evaluate(
        &blocklist_policy(PrecedenceModel::AllowWins, true),
        &CoverageSettings::default(),
        NOW,
    );
    let ws = host_of(&report, "ws-00");
    let rbl = &ws.blocklists[0];
    assert_eq!(rbl.kind, BlocklistKind::RecommendedBlockList);
    assert_eq!(rbl.evidence, BlocklistEvidence::PolicyRules);
    assert_eq!(rbl.version.as_deref(), Some("10.1.0"));
    assert_eq!(rbl.released.as_deref(), Some("2026-11-01"));
    assert!(rbl.enforced && rbl.precedence_over_allow);
    let vdb = &ws.blocklists[1];
    assert_eq!(vdb.version.as_deref(), Some("2026.11"));
    assert!(vdb.effective());
    assert_eq!(
        control_of(&report, ControlId::Ism1544).outcome,
        ControlOutcome::Effective
    );
    assert_eq!(
        control_of(&report, ControlId::Ism1659).outcome,
        ControlOutcome::Effective
    );
    // A mandatory deny enforces even on the audit host.
    assert!(host_of(&report, "ws-audit").blocklists[0].enforced);

    // Not mandatory, under allow-wins: allows beat it.
    let report = evaluate(
        &blocklist_policy(PrecedenceModel::AllowWins, false),
        &CoverageSettings::default(),
        NOW,
    );
    assert!(!host_of(&report, "ws-00").blocklists[0].precedence_over_allow);
    let c = control_of(&report, ControlId::Ism1544);
    assert_eq!(c.outcome, ControlOutcome::Ineffective);
    assert!(
        c.evidence
            .contains(&"ws-00: blocklist does not take precedence over allows".to_owned())
    );
    // Not mandatory on the audit host: not enforced.
    assert!(!host_of(&report, "ws-audit").blocklists[0].enforced);
}

#[test]
fn os_native_driver_blocklist_counts_with_memory_integrity() {
    let mut input = lab(base_policy().build());
    for h in &mut input.hosts {
        if let Some(a) = &mut h.agent {
            a.memory_integrity = Some(true);
            a.os_driver_blocklist_active = Some(true);
            a.os_driver_blocklist_version = Some("10.0.26100.1".to_owned());
        }
    }
    let report = evaluate(&input, &CoverageSettings::default(), NOW);
    let vdb = &host_of(&report, "srv-db").blocklists[1];
    assert_eq!(vdb.evidence, BlocklistEvidence::OsNative);
    assert_eq!(vdb.version.as_deref(), Some("10.0.26100.1"));
    assert_eq!(
        control_of(&report, ControlId::Ism1659).outcome,
        ControlOutcome::Effective
    );
    assert_eq!(
        control_of(&report, ControlId::Ism1544).outcome,
        ControlOutcome::Ineffective
    );
}

#[test]
fn driver_control_needs_an_approved_driver_inventory() {
    let report = evaluate(
        &lab(base_policy().build()),
        &CoverageSettings::default(),
        NOW,
    );
    let c = control_of(&report, ControlId::Ism1658);
    assert_eq!(c.outcome, ControlOutcome::Ineffective);
    assert!(
        c.evidence
            .contains(&"ws-00: no approved-driver inventory".to_owned())
    );

    let doc = base_policy()
        .rule_set(
            RuleSetBuilder::allowlist(3).rule(
                RuleBuilder::allow(20, publisher("Contoso Hardware"))
                    .object_types(&[ObjectType::Driver]),
            ),
        )
        .build();
    let report = evaluate(&lab(doc), &CoverageSettings::default(), NOW);
    assert_eq!(host_of(&report, "ws-00").driver_control.approved_drivers, 1);
    assert_eq!(
        control_of(&report, ControlId::Ism1658).outcome,
        ControlOutcome::Effective
    );
}

#[test]
fn rule_method_inspection() {
    let by_name = criterion(Field::PathFileName, Operator::Equals, &["setup.exe"]);
    let with_product = all(vec![
        publisher("Contoso Ltd"),
        criterion(
            Field::MetaProductName,
            Operator::Equals,
            &["Contoso Viewer"],
        ),
    ]);
    let doc = base_policy()
        .rule_set(
            RuleSetBuilder::allowlist(4)
                .rule(RuleBuilder::allow(30, by_name))
                .rule(RuleBuilder::allow(31, publisher("Contoso Ltd")))
                .rule(RuleBuilder::allow(32, with_product)),
        )
        .build();
    let report = evaluate(&lab(doc), &CoverageSettings::default(), NOW);
    assert_eq!(
        report.rule_findings,
        vec![
            RuleFinding {
                policy: policy_id(1),
                rule: rule_id(30),
                kind: RuleFindingKind::Unsuitable,
            },
            RuleFinding {
                policy: policy_id(1),
                rule: rule_id(31),
                kind: RuleFindingKind::PublisherWithoutProduct,
            },
        ]
    );
    // 1 of 4 active allows is file-name-only.
    assert_eq!(report.file_name_only_bps, 2_500);
    assert_eq!(
        control_of(&report, ControlId::Ism0955).rules,
        vec![rule_id(30)]
    );
    assert_eq!(
        control_of(&report, ControlId::Ism1471).rules,
        vec![rule_id(31)]
    );

    let clean = evaluate(
        &lab(base_policy().build()),
        &CoverageSettings::default(),
        NOW,
    );
    assert_eq!(clean.file_name_only_bps, 0);
    assert_eq!(
        control_of(&clean, ControlId::Ism0955).outcome,
        ControlOutcome::Effective
    );
}

#[test]
fn catch_all_allow_is_permit_all() {
    let mut catch_all = RuleBuilder::allow(40, all(vec![])).build();
    catch_all.catch_all = true;
    catch_all.name = "Default allow".to_owned();
    catch_all.object_types = vec![];
    let mut doc = base_policy().build();
    doc.rule_sets[0].rules.push(catch_all);
    let report = evaluate(&lab(doc), &CoverageSettings::default(), NOW);
    let ws = host_of(&report, "ws-00");
    assert!(ws.flags.contains(&DegradationFlag::PermitAll {
        rules: vec![rule_id(40)],
        unknown_allowed: false,
    }));
    assert!(
        ws.file_types
            .iter()
            .all(|f| f.state == CoverageState::NotCovered)
    );
    assert_eq!(ws.enforcement, HostEnforcement::Partial);
}

#[test]
fn degradation_flags() {
    let mut doc = base_policy().build();
    doc.policy.revision = 5;
    let mut input = publish(doc);
    let mut a = agent();
    a.applied_revision = Some(2);
    a.local_override = false;
    a.reported_mode = Some(Mode::Audit);
    a.mode_since = Some(NOW - 30 * DAY);
    a.windows = vec![
        ActiveWindow {
            kind: WindowKind::Maintenance,
            since: NOW - 2 * HOUR,
        },
        ActiveWindow {
            kind: WindowKind::Otp,
            since: NOW - 48 * HOUR,
        },
    ];
    input
        .hosts
        .push(host("ws-1", OsProductType::Workstation, Some(a)));
    let mut b = agent();
    b.local_override = true;
    b.last_check_in = NOW - 30 * HOUR;
    input
        .hosts
        .push(host("ws-2", OsProductType::Workstation, Some(b)));

    let report = evaluate(&input, &CoverageSettings::default(), NOW);
    let ws1 = host_of(&report, "ws-1");
    assert_eq!(
        ws1.flags,
        vec![
            DegradationFlag::PolicyBehind {
                applied: Some(2),
                latest: 5,
            },
            DegradationFlag::ModeMismatch {
                computed: Mode::Enforce,
                reported: Mode::Audit,
            },
            DegradationFlag::WindowTooLong {
                window: WindowKind::Otp,
                hours: 48,
            },
            DegradationFlag::AuditTooLong { days: 30 },
        ]
    );
    assert_eq!(ws1.enforcement, HostEnforcement::Audit);

    let ws2 = host_of(&report, "ws-2");
    assert_eq!(ws2.status, HostStatus::Stale);
    assert_eq!(ws2.enforcement, HostEnforcement::Disabled);
    assert!(
        ws2.flags
            .contains(&DegradationFlag::AgentStale { hours: 30 })
    );
    assert!(ws2.flags.contains(&DegradationFlag::LocalOverride));

    let c = control_of(&report, ControlId::Ism0846);
    assert_eq!(c.outcome, ControlOutcome::Ineffective);
    assert_eq!(
        c.evidence,
        vec![
            "ws-1: otp window open for 48 h".to_owned(),
            "ws-2: enforcement disabled by local override".to_owned(),
        ]
    );
}

#[test]
fn stale_host_is_unverified_and_long_silence_is_unregulated() {
    let mut input = publish(base_policy().build());
    let mut stale = agent();
    stale.last_check_in = NOW - 2 * DAY;
    input
        .hosts
        .push(host("ws-stale", OsProductType::Workstation, Some(stale)));
    let mut gone = agent();
    gone.last_check_in = NOW - 8 * DAY;
    input
        .hosts
        .push(host("ws-gone", OsProductType::Workstation, Some(gone)));
    let report = evaluate(&input, &CoverageSettings::default(), NOW);
    assert_eq!(
        host_of(&report, "ws-stale").enforcement,
        HostEnforcement::Unverified
    );
    let gone = host_of(&report, "ws-gone");
    assert_eq!(gone.status, HostStatus::Unregulated);
    assert_eq!(gone.enforcement, HostEnforcement::Unregulated);
    assert_eq!(report.unregulated.len(), 1);
    assert_eq!(report.by_class[0].enforced_bps, 0);
}

#[test]
fn classification_rules() {
    let s = CoverageSettings {
        internet_facing_groups: BTreeSet::from(["dmz".to_owned()]),
        ..CoverageSettings::default()
    };
    let server = |f: &dyn Fn(&mut HostInput)| {
        let mut h = host("h", OsProductType::Server, None);
        f(&mut h);
        classify(&h, &s)
    };
    assert_eq!(
        server(&|_| {}),
        (
            AssetClass::NonInternetFacingServer,
            AssetClassSource::OsProductType
        )
    );
    assert_eq!(
        server(&|h| {
            h.tags.insert(INTERNET_FACING_TAG.to_owned());
        }),
        (AssetClass::InternetFacingServer, AssetClassSource::Tag)
    );
    assert_eq!(
        server(&|h| {
            h.groups.insert("dmz".to_owned());
        }),
        (
            AssetClass::InternetFacingServer,
            AssetClassSource::HostGroup
        )
    );
    assert_eq!(
        server(&|h| h.interface_ips = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]),
        (
            AssetClass::NonInternetFacingServer,
            AssetClassSource::OsProductType
        )
    );
    assert_eq!(
        server(&|h| h.external_listener = true),
        (
            AssetClass::InternetFacingServer,
            AssetClassSource::ExternalListener
        )
    );
    assert_eq!(
        server(&|h| h.attested_internet_facing = true),
        (
            AssetClass::InternetFacingServer,
            AssetClassSource::Attestation
        )
    );
    let mut dc = host("dc", OsProductType::DomainController, None);
    assert_eq!(classify(&dc, &s).0, AssetClass::NonInternetFacingServer);
    dc.class_override = Some(AssetClass::Workstation);
    assert_eq!(
        classify(&dc, &s),
        (AssetClass::Workstation, AssetClassSource::Override)
    );
    let unknown = host("u", OsProductType::Unknown, None);
    assert_eq!(classify(&unknown, &s).0, AssetClass::Unknown);
}

#[test]
fn unknown_class_hosts_are_listed() {
    let mut input = lab(base_policy().build());
    input
        .hosts
        .push(host("mystery", OsProductType::Unknown, Some(agent())));
    let report = evaluate(&input, &CoverageSettings::default(), NOW);
    assert_eq!(report.unknown_class, vec!["mystery".to_owned()]);
}

#[test]
fn public_addresses() {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    assert!(is_public(v4(8, 8, 8, 8)));
    assert!(!is_public(v4(10, 1, 2, 3)));
    assert!(!is_public(v4(172, 16, 0, 1)));
    assert!(!is_public(v4(192, 168, 1, 1)));
    assert!(!is_public(v4(100, 64, 0, 1)));
    assert!(!is_public(v4(169, 254, 1, 1)));
    assert!(!is_public(v4(127, 0, 0, 1)));
    assert!(!is_public(v4(192, 0, 2, 1)));
    assert!(is_public(IpAddr::V6(Ipv6Addr::new(
        0x2606, 0x4700, 0, 0, 0, 0, 0, 1
    ))));
    assert!(!is_public(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_public(IpAddr::V6(Ipv6Addr::new(
        0xfd00, 0, 0, 0, 0, 0, 0, 1
    ))));
    assert!(!is_public(IpAddr::V6(Ipv6Addr::new(
        0xfe80, 0, 0, 0, 0, 0, 0, 1
    ))));
    assert!(!is_public(IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
    ))));
    assert!(!is_public(IpAddr::V6(
        Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()
    )));
}

#[test]
fn unknown_allowed_in_temp_is_a_location_gap() {
    let mut doc = base_policy().build();
    doc.policy
        .unknown
        .by_location
        .insert(LocationClass::Temp, Level::Detect);
    let report = evaluate(&lab(doc), &CoverageSettings::default(), NOW);
    let c = control_of(&report, ControlId::Ism1870);
    assert_eq!(c.outcome, ControlOutcome::Ineffective);
    assert!(c.rules.is_empty());
}

#[test]
fn report_is_deterministic_and_scored() {
    let input = blocklist_policy(PrecedenceModel::DenyWins, true);
    let a = evaluate(&input, &CoverageSettings::default(), NOW);
    let mut shuffled = input.clone();
    shuffled.hosts.reverse();
    shuffled.content_packs.reverse();
    let b = evaluate(&shuffled, &CoverageSettings::default(), NOW);
    assert_eq!(a, b);
    assert_eq!(
        serde_json::to_string(&a).expect("serialises"),
        serde_json::to_string(&b).expect("serialises")
    );
    let failing: Vec<ControlId> = a
        .controls
        .iter()
        .filter(|c| c.outcome == ControlOutcome::Ineffective)
        .map(|c| c.control)
        .collect();
    // The audit and unregulated workstations fail ISM-0843; no host has an
    // approved-driver inventory (ISM-1658). Everything else holds.
    assert_eq!(failing, vec![ControlId::Ism0843, ControlId::Ism1658]);
    assert_eq!(a.score_bps, bps(10, 12));
    assert_eq!(bps(2, 3), 6_666);
    assert_eq!(bps(1, 0), 0);
}

#[test]
fn no_policy_assigned_is_disabled() {
    let mut input = CoverageInput::default();
    let mut h = host("ws", OsProductType::Workstation, Some(agent()));
    h.policy = None;
    input.hosts.push(h);
    let report = evaluate(&input, &CoverageSettings::default(), NOW);
    let ws = host_of(&report, "ws");
    assert_eq!(ws.enforcement, HostEnforcement::Disabled);
    assert!(ws.flags.contains(&DegradationFlag::PolicyMismatch {
        assigned: None,
        loaded: Some(policy_id(1)),
    }));
}
