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
        r.user_name = Some("CORP\\adult");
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

#[test]
fn verdicts_events_mode_and_error_display() {
    assert!(!WebVerdict::Allow.restricts());
    assert!(WebVerdict::Deny.restricts());
    assert!(WebVerdict::Redirect(None).restricts());
    assert_eq!(WebEventKind::Denied.event_type(), "web.denied");
    assert_eq!(WebEventKind::Redirected.event_type(), "web.redirected");
    let p = CompiledWebPolicy::compile(&policy(Vec::new())).unwrap();
    assert_eq!(p.mode(), WebMode::Enforce);
    let e = WebPolicyError {
        pointer: "/rules/0/value".into(),
        message: "bad".into(),
    };
    assert_eq!(e.to_string(), "/rules/0/value: bad");
}

#[test]
fn rest_provider_defaults_its_cache_and_needs_https() {
    let p = WebPolicy::from_json(
        r#"{"categories_provider":{"type":"rest","endpoint":"https://cat.example/"}}"#,
    )
    .unwrap();
    assert_eq!(
        p.categories_provider,
        Some(CategoriesProvider::Rest {
            endpoint: "https://cat.example/".into(),
            cache_secs: 3600,
        })
    );
    p.validate().unwrap();
    let p = WebPolicy {
        categories_provider: Some(CategoriesProvider::Rest {
            endpoint: "http://cat.example/".into(),
            cache_secs: 60,
        }),
        ..WebPolicy::default()
    };
    let errors = p.validate().unwrap_err();
    assert_eq!(errors[0].pointer, "/categories_provider/endpoint");
}

#[test]
fn url_prefix_schemes_wildcards_and_ip_hosts() {
    let mut p = policy(vec![
        rule(
            "plain",
            WebAction::Deny,
            MatchKind::UrlPrefix,
            "http://plain.test/",
        ),
        rule(
            "wild",
            WebAction::Deny,
            MatchKind::UrlPrefix,
            "*.wild.test/admin",
        ),
        rule(
            "ip",
            WebAction::Deny,
            MatchKind::UrlPrefix,
            "10.0.0.1/admin",
        ),
    ]);
    p.default = WebDefault::Allow;
    let p = CompiledWebPolicy::compile(&p).unwrap();
    let id = |url: &str| decide(&p, url).rule.map(|r| r.id);
    // A scheme-pinned prefix covers its WebSocket twin, not the other scheme.
    assert_eq!(id("http://plain.test/x").as_deref(), Some("plain"));
    assert_eq!(id("ws://plain.test/x").as_deref(), Some("plain"));
    assert_eq!(id("https://plain.test/x"), None);
    // `*.` covers the name and every name under it; the path ends at a
    // segment boundary.
    assert_eq!(id("https://a.wild.test/admin").as_deref(), Some("wild"));
    assert_eq!(id("https://wild.test/admin/x").as_deref(), Some("wild"));
    assert_eq!(id("https://wild.test/adminx"), None);
    // An address prefix matches only that address.
    assert_eq!(id("https://10.0.0.1/admin/x").as_deref(), Some("ip"));
    assert_eq!(id("https://10.0.0.2/admin/x"), None);
    assert_eq!(id("https://ten.test/admin/x"), None);

    let query = rule(
        "q",
        WebAction::Deny,
        MatchKind::UrlPrefix,
        "example.com/a?b=1",
    );
    let errors = CompiledWebPolicy::compile(&policy(vec![query])).unwrap_err();
    assert!(errors[0].message.contains("query"), "{errors:?}");
}

#[test]
fn equal_rules_tie_break_on_id_and_category_falls_back_to_provider() {
    let csv = CsvCategoryProvider::parse("news.test,news;media\n").unwrap();
    let p = CompiledWebPolicy::compile(&policy(vec![
        rule("b", WebAction::Deny, MatchKind::Domain, "news.test"),
        rule("a", WebAction::Deny, MatchKind::Domain, "news.test"),
    ]))
    .unwrap();
    let parsed = ParsedUrl::parse("https://news.test/").unwrap();
    let d = p.evaluate(
        &WebRequest {
            url: Some(&parsed),
            ..WebRequest::default()
        },
        &csv,
    );
    assert_eq!(d.rule.unwrap().id, "a");
    // No category rule matched, so the provider's first category is shown.
    assert_eq!(d.category.as_deref(), Some("media"));
}

#[test]
fn group_membership_and_uncollected_groups() {
    let mut by_group = rule("g", WebAction::Allow, MatchKind::Domain, "g.test");
    by_group.users = vec!["S-1-5-21-9-9-9-513".into()];
    let mut by_name = rule("n", WebAction::Allow, MatchKind::Domain, "n.test");
    by_name.users = vec!["CORP\\ada".into()];
    let mut deny_group = rule("dg", WebAction::Deny, MatchKind::Domain, "dg.test");
    deny_group.users = vec!["S-1-5-21-9-9-9-513".into()];
    let mut p = policy(vec![by_group, by_name, deny_group]);
    p.default = WebDefault::Deny;
    let p = CompiledWebPolicy::compile(&p).unwrap();
    let groups = vec!["s-1-5-21-9-9-9-513".to_owned()];
    let as_bob = |url: &str, collected: bool| {
        let parsed = ParsedUrl::parse(url).unwrap();
        let request = WebRequest {
            url: Some(&parsed),
            user_name: Some("CORP\\bob"),
            user_groups: collected.then_some(groups.as_slice()),
            ..WebRequest::default()
        };
        p.evaluate(&request, &NoCategories)
    };
    // In the group through its collected memberships.
    assert_eq!(as_bob("https://g.test/", true).verdict, WebVerdict::Allow);
    // Memberships not collected: a group allow cannot apply, but a group
    // deny can.
    assert_eq!(as_bob("https://g.test/", false).reason, WebReason::Default);
    assert_eq!(as_bob("https://dg.test/", false).rule.unwrap().id, "dg");
    // A name-only rule is ruled out without memberships.
    assert_eq!(as_bob("https://n.test/", false).reason, WebReason::Default);
}

#[test]
fn validation_covers_lists_block_page_and_rule_fields() {
    let schedule: crate::scope::model::Schedule = serde_json::from_str(
        r#"{"windows":[{"days":["mon"],"start":"09:00","end":"17:00"}],"grace_secs":999999}"#,
    )
    .unwrap();
    let mut scheduled = rule("s", WebAction::Deny, MatchKind::Domain, "s.test");
    scheduled.schedule = Some(schedule);
    let mut blank_user = rule("u", WebAction::Deny, MatchKind::Domain, "u.test");
    blank_user.users = vec!["  ".into()];
    let mut deny_with_redirect = rule("r", WebAction::Deny, MatchKind::Domain, "r.test");
    deny_with_redirect.redirect_url = Some("https://elsewhere.test/".into());
    let mut p = policy(vec![
        rule("", WebAction::Deny, MatchKind::Domain, "x.test"),
        rule("empty", WebAction::Deny, MatchKind::Domain, ""),
        deny_with_redirect,
        rule("ip", WebAction::Deny, MatchKind::Ip, "not-an-ip"),
        scheduled,
        blank_user,
    ]);
    p.tag_lists = BTreeMap::from([
        ("Bad Name".to_owned(), vec!["ok.test".to_owned()]),
        ("bad-entry".to_owned(), vec!["no host!".to_owned()]),
    ]);
    p.custom_categories = BTreeMap::from([
        ("Bad Name".to_owned(), vec!["bad-entry".to_owned()]),
        ("empty".to_owned(), Vec::new()),
    ]);
    p.block_page.accent_colour = Some("red".into());
    p.block_page.logo_url = Some("javascript:x".into());
    let errors = p.validate().unwrap_err();
    let pointers: Vec<&str> = errors.iter().map(|e| e.pointer.as_str()).collect();
    for expected in [
        "/tag_lists/Bad Name",
        "/tag_lists/bad-entry/0",
        "/custom_categories/Bad Name",
        "/custom_categories/empty",
        "/block_page/accent_colour",
        "/block_page/logo_url",
        "/rules/0/id",
        "/rules/1/value",
        "/rules/2/redirect_url",
        "/rules/3/value",
        "/rules/4/schedule",
        "/rules/5/users/0",
    ] {
        assert!(
            pointers.contains(&expected),
            "{expected} missing from {pointers:?}"
        );
    }
}

#[test]
fn validation_limits_rule_and_tag_list_sizes() {
    let rules = (0..=model::MAX_RULES)
        .map(|i| {
            rule(
                &format!("r{i}"),
                WebAction::Deny,
                MatchKind::Domain,
                "x.test",
            )
        })
        .collect();
    let errors = policy(rules).validate().unwrap_err();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].pointer, "/rules");

    let mut p = policy(Vec::new());
    p.tag_lists = BTreeMap::from([(
        "big".to_owned(),
        vec!["x.test".to_owned(); model::MAX_TAG_ENTRIES + 1],
    )]);
    let errors = p.validate().unwrap_err();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].pointer, "/tag_lists/big");
}

#[test]
fn a_prefix_with_a_port_matches_only_that_port() {
    let allow = |value: &str| {
        let mut p = policy(vec![rule(
            "a",
            WebAction::Allow,
            MatchKind::UrlPrefix,
            value,
        )]);
        p.default = WebDefault::Deny;
        CompiledWebPolicy::compile(&p).unwrap()
    };
    for (value, url, allowed) in [
        (
            "https://app.example:8443/",
            "https://app.example:8443/x",
            true,
        ),
        ("https://app.example:8443/", "https://app.example/x", false),
        (
            "https://app.example:8443/",
            "https://app.example:9999/x",
            false,
        ),
        // The scheme's own port, written out, is still that port only.
        ("https://app.example:443/", "https://app.example/x", true),
        (
            "https://app.example:443/",
            "https://app.example:8443/x",
            false,
        ),
        ("http://[::1]:8080/", "http://[::1]:8080/", true),
        ("http://[::1]:8080/", "http://[::1]/", false),
        // No port: any port, as before.
        ("https://app.example/", "https://app.example:8443/x", true),
    ] {
        let verdict = decide(&allow(value), url).verdict;
        assert_eq!(verdict == WebVerdict::Allow, allowed, "{value} {url}");
    }
}

#[test]
fn a_deny_naming_an_account_holds_when_only_the_sid_is_known() {
    let mut r = rule("d", WebAction::Deny, MatchKind::Domain, "example.com");
    r.users = vec!["CORP\\bob".to_owned()];
    let p = CompiledWebPolicy::compile(&policy(vec![r])).unwrap();
    let url = ParsedUrl::parse("https://example.com/").unwrap();
    let groups = ["S-1-5-32-545".to_owned()];
    let request = |name| WebRequest {
        url: Some(&url),
        user_sid: Some("S-1-5-21-1-2-3-1001"),
        user_name: name,
        user_groups: Some(&groups),
        ..WebRequest::default()
    };
    let denied = |name| p.evaluate(&request(name), &NoCategories).verdict == WebVerdict::Deny;
    assert!(denied(None));
    assert!(denied(Some("corp\\BOB")));
    assert!(!denied(Some("CORP\\alice")));
}

#[test]
fn ipv4_mapped_ipv6_and_double_slash_paths_cannot_bypass_url_prefix_denies() {
    let ip_deny = CompiledWebPolicy::compile(&policy(vec![rule(
        "deny-ip",
        WebAction::Deny,
        MatchKind::UrlPrefix,
        "http://10.0.0.1/admin",
    )]))
    .unwrap();
    assert_eq!(
        decide(&ip_deny, "http://[::ffff:10.0.0.1]/admin").verdict,
        WebVerdict::Deny
    );
    assert_eq!(
        decide(&ip_deny, "http://[::ffff:10.0.0.1]/admin/settings").verdict,
        WebVerdict::Deny
    );

    let path_deny = CompiledWebPolicy::compile(&policy(vec![rule(
        "deny-admin",
        WebAction::Deny,
        MatchKind::UrlPrefix,
        "https://example.com/admin",
    )]))
    .unwrap();
    assert_eq!(
        decide(&path_deny, "https://example.com//admin").verdict,
        WebVerdict::Deny
    );
    assert_eq!(
        decide(&path_deny, "https://example.com/public//../admin/panel").verdict,
        WebVerdict::Deny
    );
}

#[test]
fn repeated_slashes_widen_only_rules_that_restrict() {
    let verdict = |action, prefix: &str, default, url: &str| {
        let mut p = policy(vec![rule("r", action, MatchKind::UrlPrefix, prefix)]);
        p.default = default;
        decide(&CompiledWebPolicy::compile(&p).unwrap(), url).verdict
    };
    // A server may keep something else at `/public//docs`.
    let allow = |url| {
        verdict(
            WebAction::Allow,
            "https://example.com/public/docs",
            WebDefault::Deny,
            url,
        )
    };
    assert_eq!(
        allow("https://example.com/public/docs/a"),
        WebVerdict::Allow
    );
    assert_eq!(
        allow("https://example.com/public//docs/a"),
        WebVerdict::Deny
    );
    // The browser asks for `/support/request`; other spellings that a server
    // may resolve to the denied path are denied too.
    for url in [
        "https://example.com/support//../request",
        "https://example.com/support///../request",
        "https://example.com/support//request/1",
        "https://example.com/x/..//support/request",
    ] {
        assert_eq!(
            verdict(
                WebAction::Deny,
                "https://example.com/support/request",
                WebDefault::Allow,
                url
            ),
            WebVerdict::Deny,
            "{url}"
        );
    }
    // A prefix written with a repeated slash still denies the merged path.
    assert_eq!(
        verdict(
            WebAction::Deny,
            "https://example.com/a//b",
            WebDefault::Allow,
            "https://example.com/a/b"
        ),
        WebVerdict::Deny
    );
}

#[test]
fn a_custom_category_matches_repeated_slashes_only_for_a_rule_that_restricts() {
    let verdict = |action, default| {
        let mut p = policy(vec![rule("r", action, MatchKind::Category, "internal")]);
        p.default = default;
        p.tag_lists
            .insert("list".to_owned(), vec!["example.com/admin/x".to_owned()]);
        p.custom_categories
            .insert("internal".to_owned(), vec!["list".to_owned()]);
        let compiled = CompiledWebPolicy::compile(&p).unwrap();
        decide(&compiled, "https://example.com/admin//x").verdict
    };
    assert_eq!(
        verdict(WebAction::Deny, WebDefault::Allow),
        WebVerdict::Deny
    );
    assert_eq!(
        verdict(WebAction::Allow, WebDefault::Deny),
        WebVerdict::Deny
    );
}

#[test]
fn repeated_slashes_match_restricting_url_regex_but_not_allow_regex() {
    let deny_admin = CompiledWebPolicy::compile(&policy(vec![rule(
        "deny-admin-re",
        WebAction::Deny,
        MatchKind::UrlRegex,
        r"^https://example\.com/admin/",
    )]))
    .unwrap();
    for url in [
        "https://example.com/admin/panel",
        "https://example.com//admin/panel",
        "https://example.com/public//../admin/panel",
        "https://example.com/public///../admin/panel",
    ] {
        assert_eq!(decide(&deny_admin, url).verdict, WebVerdict::Deny, "{url}");
    }

    let deny_nested = CompiledWebPolicy::compile(&policy(vec![rule(
        "deny-nested-re",
        WebAction::Deny,
        MatchKind::UrlRegex,
        r"^https://example\.com:8443/app/admin/\?x=1$",
    )]))
    .unwrap();
    assert_eq!(
        decide(&deny_nested, "https://example.com:8443/app//admin/?x=1").verdict,
        WebVerdict::Deny
    );

    let mut redirect = rule(
        "redir-admin-re",
        WebAction::Redirect,
        MatchKind::UrlRegex,
        r"^https://example\.com/app/admin/",
    );
    redirect.redirect_url = Some("https://intranet.example/blocked".into());
    let redir_policy = CompiledWebPolicy::compile(&policy(vec![redirect])).unwrap();
    assert_eq!(
        decide(&redir_policy, "https://example.com/app//admin/panel").verdict,
        WebVerdict::Redirect(Some("https://intranet.example/blocked".into()))
    );

    // Non-restricting Allow regex must NOT widen via merged_paths().
    let mut allow_p = policy(vec![rule(
        "allow-docs-re",
        WebAction::Allow,
        MatchKind::UrlRegex,
        r"^https://example\.com/public/docs/",
    )]);
    allow_p.default = WebDefault::Deny;
    let allow_compiled = CompiledWebPolicy::compile(&allow_p).unwrap();
    assert_eq!(
        decide(&allow_compiled, "https://example.com/public/docs/page").verdict,
        WebVerdict::Allow
    );
    assert_eq!(
        decide(&allow_compiled, "https://example.com/public//docs/page").verdict,
        WebVerdict::Deny
    );
}
