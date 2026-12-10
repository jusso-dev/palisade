use std::cell::RefCell;

use palisade_proto::events::{TenantId, Uuid7};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

use super::ReportError;
use super::audit::{self, DetachedSignature, Requester};
use super::catalogue::{self, ColumnKind, DATASETS, Dataset};
use super::definition::{
    Parameters, ReportDefinition, Scope, Section, SortKey, Source, TimeRange, Visualisation,
};
use super::delivery::{
    Channel, DeliveryJob, DeliveryPlan, DeliveryState, Format, LinkMode, Next, Recipient,
    SignedLink, TenantDeliverySettings,
};
use super::render::{self, Cell, Context, DatasetSource, Table, Window};
use super::schedule::{Cadence, Schedule};

fn id(n: u8) -> Uuid7 {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e{n:02x}")
        .parse()
        .unwrap()
}

fn tenant() -> TenantId {
    TenantId(id(1))
}

/// 2026-03-02T00:00:00Z.
const AS_OF: i64 = 1_772_409_600;

fn context() -> Context {
    Context {
        report_id: id(9),
        tenant: tenant(),
        tenant_name: "Example Tenant <Pty> Ltd".into(),
        tenant_time_zone: "Australia/Sydney".into(),
        generated_at: AS_OF + 120,
        data_as_of: AS_OF,
    }
}

/// A seeded tenant: three deterministic rows per dataset, returned in the
/// order given by `reverse`, stamped with `stamp`.
struct Seeded {
    stamp: TenantId,
    reverse: bool,
    calls: RefCell<Vec<(&'static str, Window)>>,
}

impl Seeded {
    fn new() -> Self {
        Self {
            stamp: tenant(),
            reverse: false,
            calls: RefCell::default(),
        }
    }
}

fn seed_cell(kind: ColumnKind, key: &str, row: usize) -> Cell {
    let n = i64::try_from(row).unwrap();
    match kind {
        ColumnKind::Text => Cell::Text(format!("{key}-{row}")),
        ColumnKind::Integer => Cell::Integer(1000 * (3 - n)),
        ColumnKind::Bool => Cell::Bool(row.is_multiple_of(2)),
        ColumnKind::Timestamp => Cell::Timestamp(AS_OF - 3600 * n),
    }
}

impl DatasetSource for Seeded {
    fn fetch(
        &self,
        tenant: TenantId,
        dataset: &'static Dataset,
        _source: &Source,
        _parameters: &Parameters,
        window: Window,
    ) -> Result<Table, ReportError> {
        assert_eq!(
            tenant,
            super::tests::tenant(),
            "queries run for the requested tenant"
        );
        self.calls.borrow_mut().push((dataset.id, window));
        let mut rows: Vec<Vec<Cell>> = (0..3)
            .map(|r| {
                dataset
                    .columns
                    .iter()
                    .map(|c| seed_cell(c.kind, c.key, r))
                    .collect()
            })
            .collect();
        if self.reverse {
            rows.reverse();
        }
        Ok(Table {
            tenant: self.stamp,
            columns: dataset.columns.iter().map(|c| c.key.to_owned()).collect(),
            rows,
        })
    }
}

fn custom() -> ReportDefinition {
    ReportDefinition {
        name: "Weekly executive summary".into(),
        description: "Blocked activity and posture: \"for the board\"".into(),
        parameters: Parameters {
            time_range: TimeRange::LastMonth,
            scope: Scope {
                groups: vec!["Finance".into(), "Servers: prod".into()],
                tags: vec![],
            },
            maturity_level: Some(2),
        },
        time_zone: Some("Australia/Perth".into()),
        locale: Some("en-AU".into()),
        sections: vec![
            Section {
                title: "E8 posture".into(),
                source: Source {
                    dataset: "compliance.e8_posture".into(),
                    query: None,
                },
                visualisation: Visualisation::Table,
                columns: vec![],
                sort: vec![],
                limit: None,
                narrative_text: "Line one.\n\nSecond paragraph: #1 & <b>".into(),
            },
            Section {
                title: "Top blocked".into(),
                source: Source {
                    dataset: "operations.blocked_executions".into(),
                    query: Some("decision == \"block\" and host ~ \"FIN-*\"".into()),
                },
                visualisation: Visualisation::Bar,
                columns: vec!["file".into(), "count".into(), "host".into()],
                sort: vec![SortKey {
                    column: "count".into(),
                    descending: true,
                }],
                limit: Some(2),
                narrative_text: String::new(),
            },
        ],
    }
}

// Catalogue.

#[test]
fn catalogue_ids_are_unique_and_well_formed() {
    let mut ids: Vec<&str> = DATASETS.iter().map(|d| d.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), DATASETS.len());
    for d in DATASETS {
        let (prefix, _) = d.id.split_once('.').unwrap();
        let category = serde_json::to_value(d.category).unwrap();
        assert_eq!(category.as_str(), Some(prefix), "{}", d.id);
        assert!(d.column(d.default_sort.0).is_some(), "{}", d.id);
        let mut keys: Vec<&str> = d.columns.iter().map(|c| c.key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), d.columns.len(), "{} repeats a column", d.id);
    }
}

#[test]
fn catalogue_covers_every_category_in_the_issue() {
    for (category, at_least) in [
        (catalogue::Category::Compliance, 11),
        (catalogue::Category::Operations, 9),
        (catalogue::Category::Governance, 7),
        (catalogue::Category::Inventory, 5),
        (catalogue::Category::Endpoint, 6),
        (catalogue::Category::Configuration, 1),
    ] {
        let n = DATASETS.iter().filter(|d| d.category == category).count();
        assert!(n >= at_least, "{category:?} has {n}");
    }
}

#[test]
fn every_catalogue_report_renders_on_a_seeded_tenant() {
    let source = Seeded::new();
    for dataset in DATASETS {
        let definition = catalogue::definition(dataset);
        definition.validate().unwrap();
        let report = render::build(&definition, &context(), &source).unwrap();
        assert_eq!(report.sections.len(), 1);
        assert_eq!(report.sections[0].rows.len(), 3, "{}", dataset.id);
        let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
        assert_eq!(json["report_hash"], report.hash.as_str());
        let csv = report.section_csv(0).unwrap();
        assert_eq!(csv.matches("\r\n").count(), 4, "{}", dataset.id);
        let html = report.to_html();
        assert!(html.contains(dataset.title.replace('\'', "&#39;").as_str()));
        assert!(html.contains(&format!("Report hash {}", report.hash)));
    }
}

// Builder and YAML.

#[test]
fn a_custom_report_round_trips_through_yaml() {
    let definition = custom();
    definition.validate().unwrap();
    let yaml = definition.to_yaml().unwrap();
    assert!(
        yaml.starts_with("format: \"palisade.report.v1\"\nreport:\n"),
        "{yaml}"
    );
    let back = ReportDefinition::from_yaml(&yaml).unwrap();
    assert_eq!(back, definition);
    assert_eq!(back.to_yaml().unwrap(), yaml, "the YAML form is canonical");
}

#[test]
fn every_catalogue_definition_round_trips_through_yaml() {
    for dataset in DATASETS {
        let definition = catalogue::definition(dataset);
        let yaml = definition.to_yaml().unwrap();
        assert_eq!(ReportDefinition::from_yaml(&yaml).unwrap(), definition);
    }
}

#[test]
fn hand_written_yaml_imports() {
    let yaml = "\
format: palisade.report.v1
report:
  name: Agents
  sections:
    - title: Status
      source:
        dataset: endpoint.agent_status
      sort:
        - column: last_seen
          descending: true
";
    let d = ReportDefinition::from_yaml(yaml).unwrap();
    assert_eq!(d.sections[0].visualisation, Visualisation::Table);
    assert_eq!(d.parameters.time_range, TimeRange::LastWeek);
}

#[test]
fn imports_refuse_unknown_fields_formats_and_datasets() {
    let base = custom().to_yaml().unwrap();
    let cases = [
        base.replace("\"palisade.report.v1\"", "\"palisade.report.v9\""),
        base.replace("report:\n", "extra: 1\nreport:\n"),
        base.replace("\"name\": \"Weekly", "\"title_text\": \"Weekly"),
        base.replace("compliance.e8_posture", "compliance.nope"),
        base.replace("\"file\"", "\"no_such_column\""),
        base.replace("Australia/Perth", "Mars/Olympus"),
        base.replace("\"limit\": 2", "\"limit\": 0"),
        base.replace("\"maturity_level\": 2", "\"maturity_level\": 4"),
        base.replace("\"en-AU\"", "\"english please\""),
        "format: palisade.report.v1\nreport: [1, 2]\n".to_owned(),
        "- just a list\n".to_owned(),
        "a: &x 1\nb: *x\n".to_owned(),
    ];
    for case in cases {
        assert!(
            ReportDefinition::from_yaml(&case).is_err(),
            "accepted:\n{case}"
        );
    }
}

#[test]
fn definitions_refuse_bad_text_and_empty_reports() {
    let mut d = custom();
    d.name = "bad\u{7}name".into();
    assert!(d.validate().is_err());
    let mut d = custom();
    d.sections.clear();
    assert!(d.validate().is_err());
    let mut d = custom();
    d.sections[1].columns = vec!["host".into(), "host".into()];
    assert!(d.validate().is_err());
}

// Rendering.

#[test]
fn rendering_is_deterministic_and_independent_of_row_order() {
    let a = render::build(&custom(), &context(), &Seeded::new()).unwrap();
    let mut reversed = Seeded::new();
    reversed.reverse = true;
    let b = render::build(&custom(), &context(), &reversed).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.to_json(), b.to_json());
    assert_eq!(a.to_html(), b.to_html());
    assert_eq!(a.section_csv(1), b.section_csv(1));
    assert_eq!(a.hash.len(), 64);
}

#[test]
fn the_hash_changes_with_the_data() {
    let a = render::build(&custom(), &context(), &Seeded::new()).unwrap();
    let mut ctx = context();
    ctx.data_as_of -= 1;
    let b = render::build(&custom(), &ctx, &Seeded::new()).unwrap();
    assert_ne!(a.hash, b.hash);
}

#[test]
fn sections_apply_columns_sort_and_limit() {
    let report = render::build(&custom(), &context(), &Seeded::new()).unwrap();
    let s = &report.sections[1];
    let keys: Vec<&str> = s.columns.iter().map(|c| c.key).collect();
    assert_eq!(keys, ["file", "count", "host"]);
    assert_eq!(s.total_rows, 3);
    assert_eq!(
        s.rows,
        vec![
            vec![
                Cell::Text("file-0".into()),
                Cell::Integer(3000),
                Cell::Text("host-0".into())
            ],
            vec![
                Cell::Text("file-1".into()),
                Cell::Integer(2000),
                Cell::Text("host-1".into())
            ],
        ]
    );
    assert!(report.to_html().contains("Showing 2 of 3 rows."));
}

#[test]
fn the_window_ends_at_data_as_of_and_spans_the_time_range() {
    let source = Seeded::new();
    render::build(&custom(), &context(), &source).unwrap();
    for (_, window) in source.calls.borrow().iter() {
        assert_eq!(
            *window,
            Window {
                from: AS_OF - 30 * 86_400,
                to: AS_OF
            }
        );
    }
}

#[test]
fn rows_from_another_tenant_are_refused() {
    let mut source = Seeded::new();
    source.stamp = TenantId(id(2));
    assert_eq!(
        render::build(&custom(), &context(), &source),
        Err(ReportError::TenantMismatch)
    );
}

struct Malformed(Vec<Vec<Cell>>, Vec<String>);

impl DatasetSource for Malformed {
    fn fetch(
        &self,
        tenant: TenantId,
        _dataset: &'static Dataset,
        _source: &Source,
        _parameters: &Parameters,
        _window: Window,
    ) -> Result<Table, ReportError> {
        Ok(Table {
            tenant,
            columns: self.1.clone(),
            rows: self.0.clone(),
        })
    }
}

#[test]
fn malformed_tables_are_refused() {
    let definition = catalogue::definition(catalogue::dataset("endpoint.agent_versions").unwrap());
    let cols = vec!["version".to_owned(), "hosts".to_owned()];
    let cases = [
        Malformed(vec![], vec!["hosts".into(), "version".into()]),
        Malformed(vec![vec![Cell::Text("1".into())]], cols.clone()),
        Malformed(
            vec![vec![Cell::Text("1".into()), Cell::Text("2".into())]],
            cols.clone(),
        ),
        Malformed(
            vec![vec![
                Cell::Text("x".repeat(render::MAX_CELL_CHARS + 1)),
                Cell::Null,
            ]],
            cols,
        ),
    ];
    for case in cases {
        assert!(render::build(&definition, &context(), &case).is_err());
    }
}

#[test]
fn json_output_carries_timestamps_in_utc_and_the_hash() {
    let report = render::build(&custom(), &context(), &Seeded::new()).unwrap();
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(json["generated_at"], "2026-03-02T00:02:00Z");
    assert_eq!(json["data_as_of"], "2026-03-02T00:00:00Z");
    assert_eq!(json["tenant_id"], tenant().0.to_string());
    assert_eq!(json["time_zone"], "Australia/Perth");
    assert_eq!(json["sections"][0]["rows"][0][4], "2026-03-02T00:00:00Z");
}

#[test]
fn html_has_cover_contents_and_local_times() {
    let report = render::build(&custom(), &context(), &Seeded::new()).unwrap();
    let html = report.to_html();
    assert!(html.contains("<html lang=\"en-AU\">"));
    assert!(html.contains("Example Tenant &lt;Pty&gt; Ltd"));
    assert!(html.contains("&quot;for the board&quot;"));
    assert!(html.contains("<a href=\"#section-2\">Top blocked</a>"));
    // 00:02 UTC is 08:02 in Perth.
    assert!(html.contains("02/03/2026 08:02 AWST"), "{html}");
    assert!(html.contains("<p>Second paragraph: #1 &amp; &lt;b&gt;</p>"));
    assert!(html.contains("counter(page)"));
    assert!(!html.contains("<b>"));
}

#[test]
fn the_default_time_zone_and_locale_come_from_the_tenant() {
    let mut d = custom();
    d.time_zone = None;
    d.locale = None;
    let report = render::build(&d, &context(), &Seeded::new()).unwrap();
    assert_eq!(report.time_zone, "Australia/Sydney");
    assert_eq!(report.locale, "en-AU");
    // Sydney is on daylight time (UTC+11) in March.
    assert!(report.to_html().contains("02/03/2026 11:02 AEDT"));
}

#[test]
fn csv_quotes_and_defuses_formulas() {
    let definition = catalogue::definition(catalogue::dataset("endpoint.agent_versions").unwrap());
    let rows = vec![
        vec![Cell::Text("=cmd|' /c calc'!A0".into()), Cell::Integer(1)],
        vec![Cell::Text("a,\"b\"\nc".into()), Cell::Null],
    ];
    let source = Malformed(rows, vec!["version".into(), "hosts".into()]);
    let report = render::build(&definition, &context(), &source).unwrap();
    let csv = report.section_csv(0).unwrap();
    assert_eq!(
        csv, "version,hosts\r\n\"a,\"\"b\"\"\nc\",\r\n'=cmd|' /c calc'!A0,1\r\n",
        "sorted by version, descending"
    );
    assert!(report.csv_file_name(0).ends_with("-section-01.csv"));
}

// Schedules.

fn at(text: &str) -> i64 {
    text.parse::<jiff::Timestamp>().unwrap().as_second()
}

fn schedule(cadence: Cadence, time: &str, tz: &str) -> Schedule {
    Schedule {
        cadence,
        at: time.into(),
        time_zone: tz.into(),
        anchor: "2026-01-05".into(),
    }
}

#[test]
fn weekly_schedules_keep_local_time_across_daylight_saving() {
    // Monday 07:00 in Sydney. Daylight time ends on 2026-04-05.
    let s = schedule(Cadence::Weekly { weekday: 1 }, "07:00", "Australia/Sydney");
    let first = s.next_after(at("2026-03-28T00:00:00Z")).unwrap();
    assert_eq!(first, at("2026-03-29T20:00:00Z"), "07:00 AEDT");
    let second = s.next_after(first).unwrap();
    assert_eq!(second, at("2026-04-05T21:00:00Z"), "07:00 AEST");
}

#[test]
fn a_run_in_a_daylight_saving_gap_moves_forward() {
    // Sydney skips 02:00-03:00 on 2026-10-04.
    let s = schedule(Cadence::Daily, "02:30", "Australia/Sydney");
    let run = s.next_after(at("2026-10-03T12:00:00Z")).unwrap();
    assert_eq!(run, at("2026-10-03T16:30:00Z"), "03:30 AEDT");
}

#[test]
fn a_run_in_a_daylight_saving_fold_happens_once() {
    // Sydney repeats 02:00-03:00 on 2026-04-05.
    let s = schedule(Cadence::Daily, "02:30", "Australia/Sydney");
    let run = s.next_after(at("2026-04-04T12:00:00Z")).unwrap();
    assert_eq!(run, at("2026-04-04T15:30:00Z"), "the earlier 02:30, AEDT");
    let next = s.next_after(run).unwrap();
    assert_eq!(
        next,
        at("2026-04-05T16:30:00Z"),
        "the next day, not the second 02:30"
    );
}

#[test]
fn monthly_schedules_clamp_to_the_last_day() {
    let s = schedule(Cadence::Monthly { day: 31 }, "09:00", "UTC");
    let feb = s.next_after(at("2026-02-01T00:00:00Z")).unwrap();
    assert_eq!(feb, at("2026-02-28T09:00:00Z"));
    assert_eq!(s.next_after(feb).unwrap(), at("2026-03-31T09:00:00Z"));
}

#[test]
fn fortnightly_and_quarterly_count_from_the_anchor() {
    let s = schedule(Cadence::Fortnightly { weekday: 3 }, "08:00", "UTC");
    let a = s.next_after(at("2026-01-05T00:00:00Z")).unwrap();
    assert_eq!(a, at("2026-01-07T08:00:00Z"));
    assert_eq!(s.next_after(a).unwrap(), at("2026-01-21T08:00:00Z"));

    let q = schedule(Cadence::Quarterly { day: 1 }, "06:00", "UTC");
    let a = q.next_after(at("2026-01-01T12:00:00Z")).unwrap();
    assert_eq!(a, at("2026-04-01T06:00:00Z"));
    assert_eq!(q.next_after(a).unwrap(), at("2026-07-01T06:00:00Z"));
}

#[test]
fn yearly_schedules_refuse_impossible_dates() {
    let y = schedule(Cadence::Yearly { month: 2, day: 29 }, "00:00", "UTC");
    y.validate().unwrap();
    assert_eq!(
        y.next_after(at("2026-01-01T00:00:00Z")).unwrap(),
        at("2026-02-28T00:00:00Z")
    );
    let bad = schedule(Cadence::Yearly { month: 4, day: 31 }, "00:00", "UTC");
    assert!(bad.validate().is_err());
}

#[test]
fn cron_schedules_follow_their_expression() {
    let cron = |e: &str| {
        schedule(
            Cadence::Cron {
                expression: e.into(),
            },
            "00:00",
            "Australia/Sydney",
        )
    };
    // 07:30 on weekdays.
    let s = cron("30 7 * * 1-5");
    let friday = s.next_after(at("2026-03-04T21:00:00Z")).unwrap();
    assert_eq!(friday, at("2026-03-05T20:30:00Z"), "Friday 07:30 AEDT");
    let monday = s.next_after(friday).unwrap();
    assert_eq!(monday, at("2026-03-08T20:30:00Z"), "skips the weekend");
    // Every 15 minutes from minute 5.
    let s = cron("5/15 * * * *");
    assert_eq!(
        s.next_after(at("2026-03-05T00:06:00Z")).unwrap(),
        at("2026-03-05T00:20:00Z")
    );
    // Sunday as 7.
    let s = cron("0 12 * * 7");
    assert_eq!(
        s.next_after(at("2026-03-05T00:00:00Z")).unwrap(),
        at("2026-03-08T01:00:00Z")
    );
    for bad in [
        "* * * *",
        "60 * * * *",
        "* * 0 * *",
        "*/0 * * * *",
        "1-x * * * *",
    ] {
        assert!(cron(bad).validate().is_err(), "{bad}");
    }
    // A date that never comes ends the search.
    assert!(cron("0 0 31 2 *").next_after(0).is_err());
}

#[test]
fn schedules_refuse_bad_settings() {
    for s in [
        schedule(Cadence::Daily, "25:00", "UTC"),
        schedule(Cadence::Daily, "07:00", "Nowhere/Town"),
        schedule(Cadence::Weekly { weekday: 0 }, "07:00", "UTC"),
        schedule(Cadence::Monthly { day: 32 }, "07:00", "UTC"),
        Schedule {
            anchor: "2026-13-01".into(),
            ..schedule(Cadence::Daily, "07:00", "UTC")
        },
    ] {
        assert!(s.validate().is_err(), "{s:?}");
    }
}

// Delivery.

fn settings() -> TenantDeliverySettings {
    TenantDeliverySettings {
        allowed_domains: vec!["example.com.au".into()],
        allow_preauthenticated_links: false,
    }
}

fn email(mode: LinkMode, ttl: i64) -> DeliveryPlan {
    DeliveryPlan {
        formats: vec![Format::Pdf],
        channels: vec![Channel::Email {
            attach: false,
            link_mode: mode,
            link_ttl_secs: ttl,
        }],
        recipients: vec![
            Recipient::User(id(3)),
            Recipient::Role("Auditor".into()),
            Recipient::External("ciso@board.example.com.au".into()),
        ],
    }
}

#[test]
fn external_recipients_must_be_in_allowlisted_domains() {
    email(LinkMode::RequireLogin, 86_400)
        .validate(&settings())
        .unwrap();
    for address in [
        "someone@elsewhere.test",
        "x@notexample.com.au",
        "no-at-sign",
        "a b@example.com.au",
        "@example.com.au",
    ] {
        let mut plan = email(LinkMode::RequireLogin, 86_400);
        plan.recipients = vec![Recipient::External(address.into())];
        assert!(plan.validate(&settings()).is_err(), "{address}");
    }
}

#[test]
fn preauthenticated_links_need_the_tenant_setting_and_at_most_seven_days() {
    let plan = email(LinkMode::PreAuthenticated, 86_400);
    assert!(plan.validate(&settings()).is_err());
    let mut allowed = settings();
    allowed.allow_preauthenticated_links = true;
    plan.validate(&allowed).unwrap();
    assert!(
        email(LinkMode::PreAuthenticated, 7 * 86_400 + 1)
            .validate(&allowed)
            .is_err()
    );
    assert!(
        email(LinkMode::RequireLogin, 0)
            .validate(&settings())
            .is_err()
    );
}

#[test]
fn plans_refuse_unsafe_storage_prefixes_and_missing_recipients() {
    let mut plan = email(LinkMode::RequireLogin, 3600);
    plan.channels = vec![Channel::ObjectStorage {
        target: "evidence".into(),
        prefix: "reports/../../etc".into(),
    }];
    assert!(plan.validate(&settings()).is_err());
    let mut plan = email(LinkMode::RequireLogin, 3600);
    plan.recipients.clear();
    assert!(plan.validate(&settings()).is_err());
}

#[test]
fn signed_links_verify_and_expire() {
    let key = b"0123456789abcdef0123456789abcdef";
    let link = SignedLink {
        report_id: id(9),
        format: Format::Pdf,
        expires_at: AS_OF + 3600,
        mode: LinkMode::RequireLogin,
    };
    let token = link.token(key).unwrap();
    assert_eq!(SignedLink::verify(&token, key, AS_OF).unwrap(), link);
    assert!(
        SignedLink::verify(&token, key, AS_OF + 3600).is_err(),
        "expired"
    );
    assert!(SignedLink::verify(&token, b"another key", AS_OF).is_err());
    let (payload, tag) = token.split_once('.').unwrap();
    let forged = SignedLink {
        expires_at: AS_OF + 999_999,
        ..link
    }
    .token(b"attacker")
    .unwrap();
    let (forged_payload, _) = forged.split_once('.').unwrap();
    assert!(SignedLink::verify(&format!("{forged_payload}.{tag}"), key, AS_OF).is_err());
    assert!(SignedLink::verify(payload, key, AS_OF).is_err());
}

#[test]
fn failed_deliveries_retry_with_backoff_then_notify_the_owner() {
    let owner = id(4);
    let mut job = DeliveryJob::new(id(9), 0, owner, 1000);
    assert_eq!(
        job.record(1000, Err("smtp 451".into())),
        Next::RetryAt(1060)
    );
    assert_eq!(
        job.record(1060, Err("smtp 451".into())),
        Next::RetryAt(1180)
    );
    assert_eq!(
        job.record(1180, Err("smtp 451".into())),
        Next::RetryAt(1420)
    );
    assert_eq!(
        job.record(1420, Err("smtp 451".into())),
        Next::RetryAt(1900)
    );
    assert_eq!(
        job.record(1900, Err("smtp 550".into())),
        Next::NotifyOwner {
            owner,
            error: "smtp 550".into()
        }
    );
    assert_eq!(
        job.state,
        DeliveryState::Failed {
            error: "smtp 550".into()
        }
    );
    assert_eq!(
        job.record(2000, Ok(())),
        Next::Done,
        "finished jobs stay finished"
    );
}

#[test]
fn a_successful_delivery_is_final() {
    let mut job = DeliveryJob::new(id(9), 0, id(4), 0);
    assert_eq!(job.record(5, Ok(())), Next::Done);
    assert_eq!(job.state, DeliveryState::Delivered { at: 5 });
}

#[test]
fn a_weekly_e8_report_by_email_with_a_login_link() {
    // The acceptance scenario, end to end without I/O: schedule, build,
    // audit, sign and link.
    let s = schedule(Cadence::Weekly { weekday: 1 }, "07:00", "Australia/Sydney");
    let due = s.next_after(AS_OF).unwrap();
    let plan = email(LinkMode::RequireLogin, 7 * 86_400);
    plan.validate(&settings()).unwrap();
    let mut ctx = context();
    ctx.generated_at = due;
    ctx.data_as_of = due;
    let definition = catalogue::definition(catalogue::dataset("compliance.e8_posture").unwrap());
    let report = render::build(&definition, &ctx, &Seeded::new()).unwrap();
    let record = audit::generated_record(
        &report,
        &plan.formats,
        &plan.recipients,
        &Requester::Schedule { id: "s1".into() },
    );
    assert_eq!(record.action, "admin.report.generated");
    let after = record.after.unwrap();
    assert_eq!(after["report_hash"], report.hash.as_str());
    assert_eq!(after["recipients"][2]["id"], "ciso@board.example.com.au");
    assert_eq!(after["formats"][0], "pdf");
    let link = SignedLink {
        report_id: report.report_id,
        format: Format::Pdf,
        expires_at: due + 7 * 86_400,
        mode: LinkMode::RequireLogin,
    };
    let verified = SignedLink::verify(&link.token(b"k").unwrap(), b"k", due).unwrap();
    assert_eq!(verified.mode, LinkMode::RequireLogin);
}

// Integrity.

fn keypair() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

#[test]
fn signatures_detect_a_modified_file() {
    let key = keypair();
    let report = render::build(&custom(), &context(), &Seeded::new()).unwrap();
    let artefact = report.to_json().into_bytes();
    let signature = audit::sign_artefact(&key, &artefact);
    let public = key.public_key().as_ref();
    audit::verify_artefact(public, &artefact, &signature).unwrap();

    let mut modified = artefact.clone();
    let last = modified.len() - 2;
    modified[last] ^= 1;
    assert!(audit::verify_artefact(public, &modified, &signature).is_err());

    let other = keypair();
    assert!(audit::verify_artefact(other.public_key().as_ref(), &artefact, &signature).is_err());

    let resigned = DetachedSignature {
        sha256: audit::sign_artefact(&other, &modified).sha256,
        ..signature
    };
    assert!(audit::verify_artefact(public, &modified, &resigned).is_err());
}

#[test]
fn audit_records_name_the_interactive_user() {
    let report = render::build(&custom(), &context(), &Seeded::new()).unwrap();
    let record = audit::generated_record(
        &report,
        &[Format::Csv, Format::Json],
        &[],
        &Requester::User {
            id: "u1".into(),
            display: "Alex".into(),
            request_id: "req-1".into(),
        },
    );
    assert_eq!(record.tenant_id, tenant().0);
    assert_eq!(record.target_id, report.report_id.to_string());
    assert_eq!(record.request_id, "req-1");
    assert_eq!(record.after.unwrap()["parameters"]["maturity_level"], 2);
}
