use std::collections::BTreeMap;

use super::*;
use crate::notify::event::EventType;

fn branding() -> Branding {
    Branding {
        tenant_name: "Example Org".into(),
        logo_url: "https://cdn.example.com/logo.png".into(),
        accent_colour: "#123456".into(),
        footer: "Sent by Palisade".into(),
    }
}

fn ctx<'a>(b: &'a Branding, locale: &'a str) -> RenderContext<'a> {
    RenderContext {
        branding: b,
        console_url: "https://console.example.com/",
        locale,
        include_cmdline: false,
        approve_url: None,
        deny_url: None,
        recipient_name: None,
    }
}

fn vars(pairs: &[(&str, &str)]) -> Vars {
    let mut v = Vars::default();
    for (k, val) in pairs {
        v.set(*k, val);
    }
    v
}

fn render(src: &str, v: &Vars, e: Escape) -> String {
    Compiled::compile(src).unwrap().render(v, e)
}

#[test]
fn variables_substitute_with_surrounding_text() {
    let v = vars(&[("host.name", "pc-01"), ("file.name", "tool.exe")]);
    assert_eq!(
        render(
            "Blocked {{file.name}} on {{ host.name }}.",
            &v,
            Escape::Text
        ),
        "Blocked tool.exe on pc-01."
    );
}

#[test]
fn unknown_variables_render_empty_and_default_fills_them() {
    let v = Vars::default();
    assert_eq!(render("[{{ x }}]", &v, Escape::Text), "[]");
    assert_eq!(
        render("[{{ x | default(\"none, really\") }}]", &v, Escape::Text),
        "[none, really]"
    );
    assert_eq!(
        render("[{{ x | default(n/a) }}]", &v, Escape::Text),
        "[n/a]"
    );
}

#[test]
fn html_values_are_escaped_and_never_become_markup() {
    let v = vars(&[("file.name", "<script>alert('x')</script>&\"")]);
    let out = render("<b>{{ file.name }}</b>", &v, Escape::Html);
    assert_eq!(
        out,
        "<b>&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;</b>"
    );
}

#[test]
fn html_newlines_become_line_breaks_and_controls_vanish() {
    let v = vars(&[("note", "one\ntwo\u{7}")]);
    assert_eq!(render("{{note}}", &v, Escape::Html), "one<br>\ntwo");
}

#[test]
fn html_url_variables_only_allow_http_schemes() {
    let v = vars(&[
        ("evil_url", "javascript:alert(1)"),
        ("good_url", "https://x.example/"),
    ]);
    assert_eq!(
        render("<a href=\"{{ evil_url }}\">", &v, Escape::Html),
        "<a href=\"#\">"
    );
    assert_eq!(
        render("<a href=\"{{ good_url }}\">", &v, Escape::Html),
        "<a href=\"https://x.example/\">"
    );
}

#[test]
fn json_values_cannot_break_out_of_their_string() {
    let v = vars(&[("file.name", "a\"}, \"admin\": true, \"x\":\"\n\\")]);
    let out = render("{\"name\":\"{{ file.name }}\"}", &v, Escape::Json);
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed.as_object().unwrap().len(), 1);
    assert_eq!(parsed["name"], "a\"}, \"admin\": true, \"x\":\"\n\\");
}

#[test]
fn subject_lines_cannot_inject_headers() {
    let v = vars(&[("file.name", "x\r\nBcc: victim@example.com")]);
    let out = render("Blocked {{ file.name }}", &v, Escape::Line);
    assert!(!out.contains('\r') && !out.contains('\n'));
    assert_eq!(out, "Blocked x  Bcc: victim@example.com");
}

#[test]
fn values_are_substituted_once_and_not_reparsed() {
    let v = vars(&[("a", "{{ b }}"), ("b", "SECRET-B")]);
    assert_eq!(render("{{ a }}", &v, Escape::Text), "{{ b }}");
}

#[test]
fn sensitive_names_and_secret_looking_values_are_redacted() {
    let v = vars(&[
        ("integration.api_key", "abc123"),
        ("smtp.password", "hunter2"),
        (
            "integration.error",
            "401 with Authorization: Bearer eyJhbGciOi.secret.sig",
        ),
    ]);
    assert_eq!(
        render("{{ integration.api_key }}", &v, Escape::Text),
        REDACTED
    );
    assert_eq!(render("{{ smtp.password }}", &v, Escape::Text), REDACTED);
    let out = render("{{ integration.error }}", &v, Escape::Text);
    assert!(!out.contains("eyJhbGciOi"), "{out}");
    assert!(out.contains(REDACTED));
}

#[test]
fn cmdline_is_left_out_unless_the_rule_opts_in() {
    let b = branding();
    let event = NotificationEvent::new("e1", EventType::Alert, "t1", 0)
        .field("process.cmdline", "tool.exe --password=hunter2 --target x");
    let mut c = ctx(&b, "en");
    assert_eq!(Vars::for_event(&event, &c).get("process.cmdline"), "");
    c.include_cmdline = true;
    assert!(
        Vars::for_event(&event, &c)
            .get("process.cmdline")
            .contains("--target x")
    );
}

#[test]
fn truncate_counts_characters_and_marks_the_cut() {
    let v = vars(&[("s", "ééééééé")]);
    assert_eq!(render("{{ s | truncate(4) }}", &v, Escape::Text), "ééé…");
    assert_eq!(
        render("{{ s | truncate(40) }}", &v, Escape::Text),
        "ééééééé"
    );
}

#[test]
fn date_formats_epoch_and_rfc3339_in_a_zone() {
    let v = vars(&[("t", "1767225600"), ("r", "2026-01-01T00:00:00Z")]);
    assert_eq!(
        render("{{ t | date(\"%Y-%m-%d %H:%M\") }}", &v, Escape::Text),
        "2026-01-01 00:00"
    );
    assert_eq!(
        render(
            "{{ r | date(\"%Y-%m-%d %H:%M %Z\", \"Australia/Sydney\") }}",
            &v,
            Escape::Text
        ),
        "2026-01-01 11:00 AEDT"
    );
}

#[test]
fn date_leaves_unparseable_values_alone() {
    let v = vars(&[("t", "yesterday")]);
    assert_eq!(
        render("{{ t | date(\"%Y\") }}", &v, Escape::Text),
        "yesterday"
    );
}

#[test]
fn filters_chain_left_to_right() {
    let v = vars(&[("s", "")]);
    assert_eq!(
        render(
            "{{ s | default(\"hello world\") | upper | truncate(5) }}",
            &v,
            Escape::Text
        ),
        "HELL…"
    );
}

#[test]
fn bad_templates_fail_to_compile() {
    for bad in [
        "{{ unclosed",
        "{{ }}",
        "{{ bad name }}",
        "{{ .x }}",
        "{{ x | nope }}",
        "{{ x | truncate(0) }}",
        "{{ x | truncate(abc) }}",
        "{{ x | date(\"%Y\", \"Not/AZone\") }}",
        "{{ x | date(\"%\") }}",
        "{{ x | default(\"unterminated) }}",
        "{{ x | default(a,) }}",
        "{{ x | upper(1) }}",
        "{{ x | a | b | c | d | e | f | g | h | i }}",
    ] {
        assert!(Compiled::compile(bad).is_err(), "{bad}");
    }
    assert!(Compiled::compile(&"x".repeat(MAX_TEMPLATE_BYTES + 1)).is_err());
}

#[test]
fn quoted_arguments_may_contain_pipes_and_braces() {
    let v = Vars::default();
    assert_eq!(
        render("{{ x | default(\"a | b }} c\") }}", &v, Escape::Text),
        "a | b }} c"
    );
}

#[test]
fn long_values_are_capped() {
    let long = "a".repeat(MAX_VALUE_CHARS * 2);
    let v = vars(&[("s", &long)]);
    let out = render("{{ s }}", &v, Escape::Text);
    assert_eq!(out.chars().count(), MAX_VALUE_CHARS);
}

#[test]
fn output_is_bounded() {
    let v = vars(&[("s", &"a".repeat(MAX_VALUE_CHARS))]);
    let src = "{{ s }}".repeat(MAX_OUTPUT_BYTES / MAX_VALUE_CHARS + 4);
    assert!(render(&src, &v, Escape::Text).len() <= MAX_OUTPUT_BYTES);
}

#[test]
fn custom_json_templates_must_render_valid_json() {
    let ok = MessageTemplateSource {
        custom_json: "{\"text\":\"{{ alert.title }}\"}".into(),
        ..MessageTemplateSource::default()
    };
    assert!(MessageTemplate::compile(&ok).is_ok());
    let bad = MessageTemplateSource {
        custom_json: "{\"text\": {{ alert.title }} }".into(),
        ..MessageTemplateSource::default()
    };
    assert!(MessageTemplate::compile(&bad).is_err());
}

fn localised() -> LocalisedTemplate {
    let mut s = BTreeMap::new();
    s.insert(
        "en".to_owned(),
        MessageTemplateSource {
            subject: "Hello {{ recipient.name }}".into(),
            text: "en".into(),
            ..MessageTemplateSource::default()
        },
    );
    s.insert(
        "fr".to_owned(),
        MessageTemplateSource {
            subject: "Bonjour {{ recipient.name }}".into(),
            text: "fr".into(),
            ..MessageTemplateSource::default()
        },
    );
    s.insert(
        "fr-CA".to_owned(),
        MessageTemplateSource {
            subject: "Allô {{ recipient.name }}".into(),
            text: "fr-ca".into(),
            ..MessageTemplateSource::default()
        },
    );
    LocalisedTemplate::compile("greeting", &s).unwrap()
}

#[test]
fn locales_fall_back_from_region_to_language_to_en() {
    let t = localised();
    assert_eq!(t.for_locale("fr-CA").0, "fr-ca");
    assert_eq!(t.for_locale("fr_ca").0, "fr-ca");
    assert_eq!(t.for_locale("fr-BE").0, "fr");
    assert_eq!(t.for_locale("de-DE").0, "en");
    assert_eq!(t.for_locale("").0, "en");
}

#[test]
fn templates_render_per_locale() {
    let t = localised();
    let b = branding();
    let event = NotificationEvent::new("e1", EventType::Test, "t1", 0);
    let mut c = ctx(&b, "fr-BE");
    c.recipient_name = Some("Ana".into());
    assert_eq!(t.render(&event, &c).subject, "Bonjour Ana");
    c.locale = "ja";
    assert_eq!(t.render(&event, &c).subject, "Hello Ana");
}

#[test]
fn a_template_without_en_is_refused() {
    let mut s = BTreeMap::new();
    s.insert("fr".to_owned(), MessageTemplateSource::default());
    assert!(LocalisedTemplate::compile("x", &s).is_err());
}

#[test]
fn a_bad_locale_variant_names_the_locale() {
    let mut s = BTreeMap::new();
    s.insert("en".to_owned(), MessageTemplateSource::default());
    s.insert(
        "de".to_owned(),
        MessageTemplateSource {
            subject: "{{ oops".into(),
            ..MessageTemplateSource::default()
        },
    );
    let e = LocalisedTemplate::compile("x", &s).unwrap_err();
    assert!(e.to_string().contains("locale `de`"), "{e}");
}

#[test]
fn every_builtin_template_compiles() {
    for (id, src) in builtin_sources() {
        MessageTemplate::compile(&src).unwrap_or_else(|e| panic!("{id}: {e}"));
    }
}

fn approval_event() -> NotificationEvent {
    NotificationEvent::new("e42", EventType::ApprovalRequested, "t1", 1_767_225_600)
        .with_severity(Severity::High)
        .field("file.name", "setup<1>.exe")
        .field("host.name", "pc-01")
        .field("requester.name", "Sam")
        .field("request.reason", "Need it for a project")
        .for_request("r-1")
}

fn approval_ctx(b: &Branding) -> RenderContext<'_> {
    let mut c = ctx(b, "en-AU");
    c.approve_url = Some("https://console.example.com/approve/abc".into());
    c.deny_url = Some("https://console.example.com/deny/abc".into());
    c
}

fn approval_message() -> RenderedMessage {
    let src = builtin_sources().remove("approval_requested").unwrap();
    let mut m = BTreeMap::new();
    m.insert("en".to_owned(), src);
    let t = LocalisedTemplate::compile("approval_requested", &m).unwrap();
    let b = branding();
    t.render(&approval_event(), &approval_ctx(&b))
}

#[test]
fn golden_approval_request_text_and_subject() {
    let m = approval_message();
    assert_eq!(m.subject, "Approval needed: setup<1>.exe on pc-01");
    assert_eq!(
        m.text,
        "Sam asked to run setup<1>.exe on pc-01.\nReason: Need it for a project\nReview: https://console.example.com/approve/abc"
    );
}

#[test]
fn golden_approval_request_html() {
    let m = approval_message();
    assert_eq!(
        m.html,
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Approval needed: setup&lt;1&gt;.exe on pc-01</title></head>\
<body style=\"font-family:sans-serif\"><div style=\"border-top:4px solid #123456;padding:12px\">\
<img src=\"https://cdn.example.com/logo.png\" alt=\"Example Org\" height=\"40\"><br>\
Sam asked to run setup&lt;1&gt;.exe on pc-01.<br>\nReason: Need it for a project<br>\nReview: https://console.example.com/approve/abc\
<hr><small>Sent by Palisade</small></div></body></html>"
    );
}

#[test]
fn golden_card_dialects() {
    let card = approval_message().card;
    assert_eq!(card.colour, Severity::High.colour());
    assert_eq!(
        card.buttons
            .iter()
            .map(|b| b.label.as_str())
            .collect::<Vec<_>>(),
        ["Approve", "Deny", "Open console"]
    );
    let v1 = card.to_json(CardDialect::CardV1);
    let content = &v1["attachments"][0]["content"];
    assert_eq!(
        content["body"][0]["text"],
        "Approval needed: setup<1>.exe on pc-01"
    );
    assert_eq!(content["body"][2]["facts"][0]["title"], "Requester");
    assert_eq!(content["body"][2]["facts"][0]["value"], "Sam");
    assert_eq!(
        content["actions"][0]["url"],
        "https://console.example.com/approve/abc"
    );
    assert_eq!(content["accentColor"], Severity::High.colour());

    let blocks = card.to_json(CardDialect::BlocksV1);
    let b = &blocks["attachments"][0]["blocks"];
    assert_eq!(
        b[0]["text"]["text"],
        "Approval needed: setup<1>.exe on pc-01"
    );
    assert_eq!(b[2]["fields"][2]["text"], "*File*\nsetup&lt;1&gt;.exe");
    assert_eq!(
        b[3]["elements"][1]["url"],
        "https://console.example.com/deny/abc"
    );

    let simple = card.to_json(CardDialect::SimpleJson);
    assert_eq!(
        simple["links"][0],
        json!({ "label": "Approve", "url": "https://console.example.com/approve/abc" })
    );
    assert_eq!(
        simple["facts"][1],
        json!({ "name": "Device", "value": "pc-01" })
    );
}

#[test]
fn branding_accent_and_logo_are_validated() {
    let b = Branding {
        tenant_name: "<x>".into(),
        logo_url: "javascript:alert(1)".into(),
        accent_colour: "red;background:url(x)".into(),
        footer: "<b>f</b>".into(),
    };
    let html = wrap_html("body", "s", &b);
    assert!(!html.contains("javascript:"));
    assert!(!html.contains("red;"));
    assert!(html.contains("&lt;b&gt;f&lt;/b&gt;"));
}

#[test]
fn event_fields_cannot_plant_server_generated_links() {
    let b = branding();
    let event = NotificationEvent::new("e1", EventType::Alert, "t1", 0)
        .field("request.approve_url", "https://evil.example/")
        .field("request.review_url", "https://evil.example/")
        .field("console_url", "https://evil.example/");
    let v = Vars::for_event(&event, &ctx(&b, "en"));
    assert_eq!(v.get("request.approve_url"), "");
    assert_eq!(v.get("request.review_url"), "https://console.example.com/");
    assert_eq!(v.get("console_url"), "https://console.example.com/");
}
