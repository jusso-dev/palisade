//! Web control evaluation tests, including the #184 acceptance criteria
//! that are decided in this crate.

use std::collections::BTreeMap;

use super::block_page::{BlockPageContext, render};
use super::*;
use crate::scope::facts::TrustedTime;

fn rule(id: &str, action: WebAction, kind: MatchKind, value: &str) -> WebRule {
    WebRule {
        id: id.into(),
        name: None,
        action,
        match_kind: kind,
        value: value.into(),
        include_subdomains: false,
        apply_to_subframes: false,
        redirect_url: None,
        priority: 0,
        users: Vec::new(),
        schedule: None,
    }
}

fn policy(rules: Vec<WebRule>) -> WebPolicy {
    WebPolicy {
        mode: WebMode::Enforce,
        rules,
        ..WebPolicy::default()
    }
}

fn decide(p: &CompiledWebPolicy, url: &str) -> WebDecision {
    decide_with(p, url, |_| {})
}

fn decide_with(
    p: &CompiledWebPolicy,
    url: &str,
    edit: impl FnOnce(&mut WebRequest<'_>),
) -> WebDecision {
    let parsed = ParsedUrl::parse(url).unwrap();
    let mut req = WebRequest {
        url: Some(&parsed),
        ..WebRequest::default()
    };
    edit(&mut req);
    p.evaluate(&req, &NoCategories)
}

/// Acceptance: `deny example.com` + `allow example.com/docs/*`. The docs
/// load, the rest of the site (including `/blocked/*`) is denied.
#[test]
fn sub_path_allow_inside_denied_domain() {
    let mut deny = rule(
        "deny-site",
        WebAction::Deny,
        MatchKind::Domain,
        "example.com",
    );
    deny.include_subdomains = true;
    let allow = rule(
        "allow-docs",
        WebAction::Allow,
        MatchKind::UrlPrefix,
        "example.com/docs/*",
    );
    let p = CompiledWebPolicy::compile(&policy(vec![deny, allow])).unwrap();
    for url in [
        "https://example.com/docs/",
        "https://example.com/docs/intro",
        "https://EXAMPLE.com/a/../docs/x?y=1",
    ] {
        let d = decide(&p, url);
        assert_eq!(d.verdict, WebVerdict::Allow, "{url}");
        assert_eq!(d.rule.unwrap().id, "allow-docs");
        assert_eq!(d.event, None);
    }
    for url in [
        "https://example.com/blocked/page",
        "https://example.com/",
        "https://example.com/docsx",
        "https://www.example.com/docs/",
        "https://example.com/%64ocs/../blocked/",
    ] {
        let d = decide(&p, url);
        assert_eq!(d.verdict, WebVerdict::Deny, "{url}");
        assert_eq!(d.rule.unwrap().id, "deny-site", "{url}");
        assert_eq!(d.event, Some(WebEventKind::Denied));
    }
}

#[test]
fn ties_go_to_deny_and_rule_order_does_not_matter() {
    let allow = rule("a", WebAction::Allow, MatchKind::Domain, "example.com");
    let deny = rule("b", WebAction::Deny, MatchKind::Domain, "example.com");
    for rules in [vec![allow.clone(), deny.clone()], vec![deny, allow]] {
        let p = CompiledWebPolicy::compile(&policy(rules)).unwrap();
        assert_eq!(decide(&p, "https://example.com/").verdict, WebVerdict::Deny);
    }
    let redirect = rule("r", WebAction::Redirect, MatchKind::Domain, "example.com");
    let allow = rule("a", WebAction::Allow, MatchKind::Domain, "example.com");
    let p = CompiledWebPolicy::compile(&policy(vec![allow, redirect])).unwrap();
    let d = decide(&p, "https://example.com/");
    assert_eq!(d.verdict, WebVerdict::Redirect(None));
    assert_eq!(d.event, Some(WebEventKind::Redirected));
}

#[test]
fn priority_overrides_specificity() {
    let mut deny = rule("deny", WebAction::Deny, MatchKind::Domain, "example.com");
    deny.priority = 10;
    let allow = rule(
        "allow",
        WebAction::Allow,
        MatchKind::UrlPrefix,
        "example.com/docs/",
    );
    let p = CompiledWebPolicy::compile(&policy(vec![deny, allow])).unwrap();
    assert_eq!(
        decide(&p, "https://example.com/docs/").verdict,
        WebVerdict::Deny
    );
}

#[test]
fn allowlist_model_with_star_like_default() {
    let mut p = policy(vec![rule(
        "ok",
        WebAction::Allow,
        MatchKind::Domain,
        "intranet.test",
    )]);
    p.default = WebDefault::Deny;
    let p = CompiledWebPolicy::compile(&p).unwrap();
    assert_eq!(
        decide(&p, "https://intranet.test/").verdict,
        WebVerdict::Allow
    );
    let d = decide(&p, "https://elsewhere.test/");
    assert_eq!(d.verdict, WebVerdict::Deny);
    assert_eq!(d.reason, WebReason::Default);
}

#[test]
fn more_specific_host_wins() {
    let mut deny = rule("deny", WebAction::Deny, MatchKind::Domain, "example.com");
    deny.include_subdomains = true;
    let allow = rule(
        "allow",
        WebAction::Allow,
        MatchKind::Domain,
        "ok.example.com",
    );
    let p = CompiledWebPolicy::compile(&policy(vec![deny, allow])).unwrap();
    assert_eq!(
        decide(&p, "https://ok.example.com/").verdict,
        WebVerdict::Allow
    );
    assert_eq!(
        decide(&p, "https://bad.example.com/").verdict,
        WebVerdict::Deny
    );
}

#[test]
fn ip_cidr_and_numeric_hosts() {
    let deny = rule("net", WebAction::Deny, MatchKind::Cidr, "10.0.0.0/8");
    let allow = rule("one", WebAction::Allow, MatchKind::Ip, "10.1.2.3");
    let p = CompiledWebPolicy::compile(&policy(vec![deny, allow])).unwrap();
    assert_eq!(decide(&p, "http://10.1.2.3/").verdict, WebVerdict::Allow);
    assert_eq!(decide(&p, "http://10.9.9.9/").verdict, WebVerdict::Deny);
    // 167772161 is 10.0.0.1.
    assert_eq!(decide(&p, "http://167772161/").verdict, WebVerdict::Deny);
    // A named host resolving into the block.
    let resolved = ["10.4.4.4".parse().unwrap()];
    let named = ParsedUrl::parse("https://named.test/").unwrap();
    let req = WebRequest {
        url: Some(&named),
        resolved: &resolved,
        ..WebRequest::default()
    };
    assert_eq!(p.evaluate(&req, &NoCategories).verdict, WebVerdict::Deny);
}

#[test]
fn regex_rules() {
    let r = rule(
        "re",
        WebAction::Deny,
        MatchKind::UrlRegex,
        r"^https://[^/]+/download/.*\.exe$",
    );
    let p = CompiledWebPolicy::compile(&policy(vec![r])).unwrap();
    assert_eq!(
        decide(&p, "https://a.test/download/x.exe").verdict,
        WebVerdict::Deny
    );
    assert_eq!(
        decide(&p, "https://a.test/download/x.txt").verdict,
        WebVerdict::Allow
    );
    let bad = rule("re", WebAction::Deny, MatchKind::UrlRegex, r"(?=x)");
    assert!(CompiledWebPolicy::compile(&policy(vec![bad])).is_err());
}

#[test]
fn categories_from_provider_and_custom_tag_lists() {
    let csv = CsvCategoryProvider::parse("games.test,games\n").unwrap();
    let mut p = policy(vec![
        rule("games", WebAction::Deny, MatchKind::Category, "games"),
        rule(
            "partners",
            WebAction::Allow,
            MatchKind::Category,
            "partners",
        ),
        rule("tagged", WebAction::Deny, MatchKind::Tag, "risky"),
    ]);
    p.tag_lists = BTreeMap::from([
        (
            "partner-sites".to_owned(),
            vec!["*.partner.test".to_owned()],
        ),
        ("risky".to_owned(), vec!["risky.test/path/*".to_owned()]),
    ]);
    p.custom_categories =
        BTreeMap::from([("partners".to_owned(), vec!["partner-sites".to_owned()])]);
    p.default = WebDefault::Deny;
    let p = CompiledWebPolicy::compile(&p).unwrap();
    let eval = |url: &str| {
        let parsed = ParsedUrl::parse(url).unwrap();
        p.evaluate(
            &WebRequest {
                url: Some(&parsed),
                ..WebRequest::default()
            },
            &csv,
        )
    };
    let d = eval("https://www.games.test/");
    assert_eq!(d.verdict, WebVerdict::Deny);
    assert_eq!(d.category.as_deref(), Some("games"));
    let d = eval("https://a.partner.test/");
    assert_eq!(d.verdict, WebVerdict::Allow);
    assert_eq!(d.category.as_deref(), Some("partners"));
    assert_eq!(eval("https://risky.test/path/x").rule.unwrap().id, "tagged");
    assert_eq!(eval("https://risky.test/other").reason, WebReason::Default);
}

#[test]
fn subframes_need_apply_to_subframes() {
    let deny = rule("d", WebAction::Deny, MatchKind::Domain, "ads.test");
    let mut framed = rule("f", WebAction::Deny, MatchKind::Domain, "tracker.test");
    framed.apply_to_subframes = true;
    let p = CompiledWebPolicy::compile(&policy(vec![deny, framed])).unwrap();
    let sub = |r: &mut WebRequest<'_>| r.frame = FrameType::Subframe;
    assert_eq!(
        decide_with(&p, "https://ads.test/", sub).verdict,
        WebVerdict::Allow
    );
    assert_eq!(
        decide_with(&p, "https://tracker.test/", sub).verdict,
        WebVerdict::Deny
    );
}

#[test]
fn host_only_layers_skip_path_rules() {
    let deny = rule("d", WebAction::Deny, MatchKind::Domain, "example.com");
    let allow = rule(
        "a",
        WebAction::Allow,
        MatchKind::UrlPrefix,
        "example.com/docs/",
    );
    let p = CompiledWebPolicy::compile(&policy(vec![deny, allow])).unwrap();
    let d = decide_with(&p, "https://example.com/docs/", |r| {
        r.layer = EnforcementLayer::Network;
    });
    // The network layer cannot see the path, so the domain rule decides
    // there; the extension makes the path-level call.
    assert_eq!(d.verdict, WebVerdict::Deny);
}

#[test]
fn users_and_schedules_fail_towards_restriction() {
    let mut allow = rule("a", WebAction::Allow, MatchKind::Domain, "social.test");
    allow.users = vec!["S-1-5-21-1-2-3-1001".into()];
    let mut deny = rule("d", WebAction::Deny, MatchKind::Domain, "social.test");
    deny.users = vec!["CORP\\kid".into()];
    let mut p = policy(vec![allow, deny]);
    p.default = WebDefault::Deny;
    let p = CompiledWebPolicy::compile(&p).unwrap();
    let d = decide_with(&p, "https://social.test/", |r| {
        r.user_sid = Some("s-1-5-21-1-2-3-1001");
        r.user_groups = Some(&[]);
    });
    assert_eq!(d.verdict, WebVerdict::Allow);
    // Unknown user: the allow does not apply, the deny does.
    let d = decide(&p, "https://social.test/");
    assert_eq!(d.rule.unwrap().id, "d");

    let schedule: crate::scope::model::Schedule = serde_json::from_str(
        r#"{"timezone_basis":"utc","windows":[{"days":["mon","tue","wed","thu","fri"],"start":"09:00","end":"17:00"}]}"#,
    )
    .unwrap();
    let mut work = rule("w", WebAction::Allow, MatchKind::Domain, "video.test");
    work.schedule = Some(schedule);
    let mut p = policy(vec![work]);
    p.default = WebDefault::Deny;
    let p = CompiledWebPolicy::compile(&p).unwrap();
    // 2026-12-07 is a Monday; 10:00 UTC.
    let monday_10 = 1_796_637_600;
    let at = |secs: i64, trusted: bool| {
        decide_with(&p, "https://video.test/", |r| {
            r.time = Some(TrustedTime {
                unix_secs: secs,
                trusted,
            });
        })
        .verdict
    };
    assert_eq!(at(monday_10, true), WebVerdict::Allow);
    assert_eq!(at(monday_10 + 10 * 3600, true), WebVerdict::Deny);
    assert_eq!(at(monday_10, false), WebVerdict::Deny);
}

#[test]
fn audit_mode_reports_without_blocking() {
    let mut p = policy(vec![rule(
        "d",
        WebAction::Deny,
        MatchKind::Domain,
        "x.test",
    )]);
    p.mode = WebMode::Audit;
    let p = CompiledWebPolicy::compile(&p).unwrap();
    let d = decide(&p, "https://x.test/");
    assert_eq!(d.verdict, WebVerdict::Allow);
    assert_eq!(d.would_have_been, WebVerdict::Deny);
    assert_eq!(d.event, Some(WebEventKind::Denied));
    let mut off = policy(vec![rule(
        "d",
        WebAction::Deny,
        MatchKind::Domain,
        "x.test",
    )]);
    off.mode = WebMode::Off;
    let off = CompiledWebPolicy::compile(&off).unwrap();
    assert_eq!(decide(&off, "https://x.test/").reason, WebReason::Off);
}

#[test]
fn unparseable_is_denied_and_other_schemes_pass() {
    let p = CompiledWebPolicy::compile(&policy(Vec::new())).unwrap();
    let d = p.evaluate(&WebRequest::default(), &NoCategories);
    assert_eq!(d.verdict, WebVerdict::Deny);
    assert_eq!(d.reason, WebReason::Unparseable);
    assert_eq!(decide(&p, "file://host/x").reason, WebReason::NotWeb);
}

#[test]
fn sampling_allowed_events() {
    let mut p = policy(Vec::new());
    assert!(!CompiledWebPolicy::compile(&p).unwrap().sample_allowed(0));
    p.allowed_sample_rate = 10;
    let c = CompiledWebPolicy::compile(&p).unwrap();
    assert!(c.sample_allowed(20));
    assert!(!c.sample_allowed(21));
    assert_eq!(WebEventKind::Allowed.event_type(), "web.allowed");
}

#[test]
fn validation_reports_every_problem() {
    let mut bad_redirect = rule("r", WebAction::Redirect, MatchKind::Domain, "x.test");
    bad_redirect.redirect_url = Some("http://evil.test/".into());
    let mut sub_on_ip = rule("i", WebAction::Deny, MatchKind::Ip, "1.2.3.4");
    sub_on_ip.include_subdomains = true;
    let mut p = policy(vec![
        bad_redirect,
        sub_on_ip,
        rule("i", WebAction::Deny, MatchKind::Cidr, "10.0.0.1/8"),
        rule("t", WebAction::Deny, MatchKind::Tag, "missing"),
        rule("c", WebAction::Deny, MatchKind::Category, "Two Words"),
        rule("d", WebAction::Deny, MatchKind::Domain, "1.2.3.4"),
    ]);
    p.block_page.help_desk_url = Some("javascript:x".into());
    p.custom_categories = BTreeMap::from([("c".to_owned(), vec!["none".to_owned()])]);
    let errors = p.validate().unwrap_err();
    let pointers: Vec<&str> = errors.iter().map(|e| e.pointer.as_str()).collect();
    for expected in [
        "/rules/0/redirect_url",
        "/rules/1/include_subdomains",
        "/rules/2/id",
        "/rules/2/value",
        "/rules/3/value",
        "/rules/4/value",
        "/rules/5/value",
        "/block_page/help_desk_url",
        "/custom_categories/c/0",
    ] {
        assert!(
            pointers.contains(&expected),
            "{expected} missing from {pointers:?}"
        );
    }
}

#[test]
fn strict_json_and_example_policy() {
    assert!(WebPolicy::from_json(r#"{"mode":"enforce","bogus":1}"#).is_err());
    let text = include_str!("../../../../docs/examples/web/web-policy.example.json");
    let p = WebPolicy::from_json(text).unwrap();
    p.validate().unwrap();
    let c = CompiledWebPolicy::compile(&p).unwrap();
    assert_eq!(
        decide(&c, "https://example.com/docs/").verdict,
        WebVerdict::Allow
    );
    assert_eq!(
        decide(&c, "https://example.com/blocked/a").verdict,
        WebVerdict::Deny
    );
}

/// Acceptance: a blocked address shows the branded block page with its
/// rule, the request button and the help desk link.
#[test]
fn branded_block_page_for_a_denied_address() {
    let mut p = policy(vec![{
        let mut r = rule(
            "deny-blocked",
            WebAction::Deny,
            MatchKind::UrlPrefix,
            "example.com/blocked/*",
        );
        r.name = Some("Blocked area".into());
        r
    }]);
    p.allow_request = true;
    p.block_page = BlockPage {
        title: Some("{host}: page blocked".into()),
        organisation: Some("Example Org".into()),
        logo_url: Some("https://cdn.example.org/logo.png".into()),
        message: Some("Sorry {user}, {url} is blocked by {rule} ({category}).".into()),
        help_desk_url: Some("https://help.example.org/".into()),
        accent_colour: Some("#004488".into()),
    };
    let compiled = CompiledWebPolicy::compile(&p).unwrap();
    let url = "https://example.com/blocked/report";
    let d = decide(&compiled, url);
    assert_eq!(d.verdict, WebVerdict::Deny);
    let rule_ref = d.rule.unwrap();
    let html = render(
        &p.block_page,
        &BlockPageContext {
            url,
            rule: &rule_ref.name,
            category: d.category.as_deref(),
            user: Some("Ada"),
            host: Some("PC-01"),
            reason: Some("Denied by rule"),
            request_action: p
                .allow_request
                .then_some("http://127.0.0.1:47011/web/request"),
            request_token: Some("t-1"),
        },
    );
    assert!(html.contains("<title>PC-01: page blocked</title>"));
    assert!(html.contains(
        "Sorry Ada, https://example.com/blocked/report is blocked by Blocked area (uncategorised)."
    ));
    assert!(html.contains("Example Org"));
    assert!(html.contains("src=\"https://cdn.example.org/logo.png\""));
    assert!(html.contains("background:#004488"));
    assert!(html.contains("<button type=\"submit\">Request access</button>"));
    assert!(html.contains("href=\"https://help.example.org/\""));
    assert!(html.contains("script-src") || html.contains("default-src 'none'"));
}
