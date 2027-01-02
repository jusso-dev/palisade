//! Comprehensive unit & rendering tests for `palisade-console`
//! (#136, #137, #147, #148).

use std::collections::BTreeMap;

use palisade_console::assets::{AssetRegistry, CONSOLE_CSS, CONSOLE_JS};
use palisade_console::branding::{
    BrandingConfig, BrandingOverride, ColourPair, EmailBranding, LoginBannerConfig,
    MAX_EMAIL_FOOTER_CHARS, MAX_LOGIN_BANNER_TITLE_CHARS, MAX_ORGANISATION_NAME_CHARS,
    MAX_SENDER_DISPLAY_NAME_CHARS, MAX_SUPPORT_HOURS_CHARS, MAX_SUPPORT_PHONE_CHARS,
    contrast_ratio, is_valid_asset_uri, is_valid_email, is_valid_support_url, meets_wcag_aa,
};
use palisade_console::html::{
    MAX_MARKDOWN_CHARS, el, render_restricted_markdown, sanitize_asset_src, sanitize_href,
    sanitize_markdown_url, sanitize_srcset,
};
use palisade_console::i18n::{
    LocaleCatalogue, TextDirection, fallback_chain, format_bytes, format_number,
    format_relative_seconds, format_timestamp, text_direction_for_locale,
};
use palisade_console::messages::{
    ActionButton, BannerConfig, ButtonKind, EscapeContext, LintSeverity, LocalisedMessageCopy,
    MAX_BUTTON_LABEL_CHARS, MAX_BUTTON_TARGET_CHARS, MAX_LINT_DIAGNOSTICS, MAX_MAILTO_BODY_CHARS,
    MAX_MAILTO_SUBJECT_CHARS, MAX_TEMPLATE_LANGUAGES, MAX_TEMPLATE_NAME_CHARS,
    MAX_TEMPLATE_TITLE_CHARS, MAX_UNSIGNED_PUBLISHER_LABEL_CHARS, MessageTemplate, MessageType,
    PreviewScenario, RuleMessageOverride, VariableContext, lint_template, render_message,
    render_template,
};
use palisade_console::pages::approvals::{
    ApprovalQueueTab, ApprovalRequestRow, ApprovalsSection, ApprovalsView, ExceptionOverrideRow,
    render_approvals_page,
};
use palisade_console::pages::computers::{
    AssignmentRuleRow, ComputerDetailTab, ComputerDetailView, ComputerRow, ComputersListView,
    DeviceFacts, EffectiveRuleEntry, EnrolmentCodeRow, EnrolmentView, GroupDetailView,
    GroupPolicyRow, GroupTreeNode, render_computer_detail_page, render_computers_list_page,
    render_enrolment_page, render_group_detail_page, render_groups_and_assignment_page,
};
use palisade_console::pages::dashboard::{DashboardView, RankedCount, render_dashboard_page};
use palisade_console::pages::events::{
    AdminAuditRow, EventDetailView, EventsSearchView, ExecutionEventRow, ProcessTreeNode,
    SavedSearchRow, render_admin_audit_page, render_event_detail_page, render_events_page,
};
use palisade_console::pages::files::{
    ApplicationRow, FileDetailView, FileRow, PublisherRow, SignerChainCert,
    render_file_detail_page, render_files_list_page, render_publishers_and_apps_page,
};
use palisade_console::pages::login::{
    LoginView, SsoProviderButton, TotpEnrolmentView, render_login_page, render_totp_enrolment_page,
};
use palisade_console::pages::osquery::{LiveQueryRow, OsqueryView, render_osquery_page};
use palisade_console::pages::policies::{
    BlocklistFeedRow, DeploymentRow, FeedSection, MessageDesignerView, PendingDeployRow,
    PolicyDiffItem, PolicyEditorView, PolicyProblem, PolicyRevisionEntry, PolicyRuleRow,
    PolicySummaryRow, PolicyTesterResult, RuleGroupRow, render_deployments_and_feeds_page,
    render_message_designer_page, render_policies_list_page, render_policy_editor_page,
};
use palisade_console::pages::settings::{
    HealthCheckRow, SessionTokenRow, SettingsView, UserRoleRow, render_settings_page,
};
use palisade_console::shell::{
    ApiAction, ConsoleContext, ConsoleTheme, RolePreset, api_form, render_api_button_to,
    render_app_shell, sanitize_api_path, visible_nav_groups,
};

const XSS_SCRIPT: &str = "<script>alert(1)</script>";
const XSS_ATTR: &str = "\" onclick=\"alert(1)";
const XSS_JS_URL: &str = "javascript:alert(1)";

#[test]
fn html_builder_escapes_xss_and_drops_event_handlers() {
    let html = el("div")
        .attr("title", XSS_ATTR)
        .attr("onclick", "alert(1)")
        .attr("onmouseover", "evil()")
        .elem(el("a").attr("href", XSS_JS_URL).text(XSS_SCRIPT))
        .build();
    let s = html.as_str();
    assert!(!s.contains("<script>"));
    assert!(!s.contains("onclick=\""));
    assert!(!s.contains("onmouseover="));
    assert!(!s.contains("javascript:"));
    assert!(s.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(s.contains("title=\"&quot; onclick=&quot;alert(1)\""));
    assert_eq!(sanitize_href("javascript:alert(1)"), None);
    assert_eq!(sanitize_href("data:text/html,<script>"), None);
    assert_eq!(sanitize_href("file:///etc/passwd"), None);
    assert_eq!(sanitize_href("//evil.example/x"), None);
    assert_eq!(sanitize_href("/\\evil.example/x"), None);
    assert_eq!(sanitize_asset_src("//evil.example/a.png"), None);
    assert_eq!(sanitize_asset_src("/\\evil.example/a.png"), None);
    assert_eq!(sanitize_srcset("javascript:alert(1) 1x"), None);
    assert_eq!(
        sanitize_srcset("/assets/logo.png 1x, /\\evil.example/a.png 2x"),
        None
    );
    assert_eq!(
        sanitize_srcset("/assets/logo.png 1x, https://cdn.example.com/logo@2x.png 2x"),
        Some("/assets/logo.png 1x, https://cdn.example.com/logo@2x.png 2x")
    );
    let form_btn = el("button")
        .attr("formaction", "javascript:alert(1)")
        .build();
    assert!(!form_btn.as_str().contains("formaction="));
    let video = el("video").attr("poster", "/\\evil.example/p.png").build();
    assert!(!video.as_str().contains("poster="));
    let img = el("img").attr("srcset", "javascript:alert(1) 1x").build();
    assert!(!img.as_str().contains("srcset="));
    assert_eq!(
        sanitize_href("/computers?pql=mode=enforce"),
        Some("/computers?pql=mode=enforce")
    );
    assert_eq!(
        sanitize_href("https://helpdesk.example.com"),
        Some("https://helpdesk.example.com")
    );
}

#[test]
fn restricted_markdown_allows_subset_and_strips_xss() {
    let md = format!(
        "Hello **world** and *team* with `code`.\n\n- [Safe HTTPS](https://example.com)\n- [Help](mailto:help@example.com)\n- [Bad JS]({XSS_JS_URL})\n- [Bad Data](data:text/html,hi)\n- {XSS_SCRIPT}"
    );
    let rendered = render_restricted_markdown(&md);
    let s = rendered.as_str();
    assert!(s.contains("<strong>world</strong>"));
    assert!(s.contains("<em>team</em>"));
    assert!(s.contains("<code class=\"mono bidi-ltr\">code</code>"));
    assert!(s.contains("href=\"https://example.com\""));
    assert!(s.contains("href=\"mailto:help@example.com\""));
    assert!(!s.contains("javascript:"));
    assert!(!s.contains("data:text/html"));
    assert!(!s.contains("<script>alert(1)</script>"));
    assert!(s.contains("Bad JS"));
    assert!(s.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn static_assets_have_deterministic_sha256_and_strict_csp() {
    let reg = AssetRegistry::new();
    assert!(reg.css.hashed_path.starts_with("/assets/console."));
    assert!(reg.css.hashed_path.ends_with(".css"));
    assert_eq!(reg.css.sha256_hex.len(), 64);
    assert!(reg.css.sri_integrity.starts_with("sha256-"));
    assert_eq!(reg.lookup(&reg.css.hashed_path), Some(&reg.css));
    assert_eq!(reg.lookup(&reg.js.hashed_path), Some(&reg.js));
    assert_eq!(reg.lookup("/assets/missing.js"), None);

    // Ensure embedded JS respects strict CSP (no eval / new Function)
    assert!(!CONSOLE_JS.contains("eval("));
    assert!(!CONSOLE_JS.contains("new Function"));
    assert!(CONSOLE_JS.contains("X-Palisade-Csrf"));
    assert!(CONSOLE_JS.contains("/api/v1/stream"));
    assert!(CONSOLE_CSS.contains("margin-inline"));
    assert!(CONSOLE_CSS.contains("unicode-bidi: isolate"));

    let csp = AssetRegistry::content_security_policy(Some("nonce123"));
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("'nonce-nonce123'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("unsafe-inline"));
    assert!(!csp.contains("unsafe-eval"));
}

#[test]
fn branding_inheritance_contrast_and_uri_validation() {
    assert!(meets_wcag_aa("#ffffff", "#1d4ed8"));
    assert!(meets_wcag_aa("#ffffff", "#991b1b"));
    assert!(!meets_wcag_aa("#cccccc", "#ffffff"));
    let ratio = contrast_ratio("#000000", "#ffffff").unwrap();
    assert!((ratio - 21.0).abs() < 0.01);

    assert!(is_valid_asset_uri("/assets/logo.png"));
    assert!(is_valid_asset_uri("https://cdn.example.com/logo.png"));
    assert!(!is_valid_asset_uri("javascript:alert(1)"));
    assert!(!is_valid_asset_uri(
        "data:image/svg+xml,<svg onload=alert(1)>"
    ));
    assert!(!is_valid_asset_uri("file:///C:/logo.png"));
    assert!(!is_valid_asset_uri("//evil.example/logo.png"));
    assert!(!is_valid_asset_uri("/\\evil.example/logo.png"));

    let base = BrandingConfig::default();
    assert!(base.validate().is_empty());

    let tenant_override = BrandingOverride {
        product_name: Some("Acme Guard".to_owned()),
        support_email: Some("help@acme.example.com".to_owned()),
        ..BrandingOverride::default()
    };
    let group_override = BrandingOverride {
        organisation_name: Some("Melbourne Division".to_owned()),
        ..BrandingOverride::default()
    };
    let resolved = BrandingConfig::resolve_inherited(&base, &[tenant_override, group_override]);
    assert_eq!(resolved.product_name, "Acme Guard");
    assert_eq!(resolved.organisation_name, "Melbourne Division");
    assert_eq!(
        resolved.support.support_email.as_deref(),
        Some("help@acme.example.com")
    );
    assert!(resolved.validate().is_empty());

    // Low contrast & overlong name fail validation
    let mut bad = resolved;
    bad.product_name = "A".repeat(45);
    bad.colours.accent = ColourPair::new("#eeeeee", "#ffffff");
    bad.logo_uri = Some("javascript:alert(1)".to_owned());
    let errs = bad.validate();
    assert!(errs.iter().any(|e| e.field == "product_name"));
    assert!(errs.iter().any(|e| e.field == "colours.accent"));
    assert!(errs.iter().any(|e| e.field == "logo_uri"));
}

#[test]
fn fluent_i18n_fallback_plurals_rtl_and_staleness_lint() {
    let mut i18n = LocaleCatalogue::embedded();

    // Fallback chain order
    assert_eq!(
        fallback_chain("fr-CA", "en-US"),
        vec!["fr-CA", "fr", "en-US", "en", "en-AU"]
    );

    // en-US overrides specific keys and falls back per-key to en-AU
    assert_eq!(
        i18n.text("en-US", "en-AU", "files-title"),
        "Files & Catalog"
    );
    assert_eq!(
        i18n.text("en-AU", "en-AU", "files-title"),
        "Files & Catalogue"
    );
    assert_eq!(
        i18n.text("en-US", "en-AU", "dashboard-title"),
        "Fleet Overview"
    );

    // Plural selector evaluation
    assert_eq!(
        i18n.t("en-AU", "en-AU", "blocked-count", &[("count", "1")]),
        "Blocked 1 time"
    );
    assert_eq!(
        i18n.t("en-AU", "en-AU", "blocked-count", &[("count", "7")]),
        "Blocked 7 times"
    );

    // RTL detection
    assert_eq!(text_direction_for_locale("ar"), TextDirection::Rtl);
    assert_eq!(text_direction_for_locale("ar-SA"), TextDirection::Rtl);
    assert_eq!(text_direction_for_locale("en-AU"), TextDirection::Ltr);

    // Pseudo-locale expansion
    assert!(
        i18n.text("qps-ploc", "en-AU", "nav-dashboard")
            .contains("[!!")
    );

    // Staleness lint + duplicate workflow + XLIFF export
    i18n.duplicate_for_translation("fr", "en-AU");
    let clean = i18n.lint_locale("fr");
    assert_eq!(clean.completion_percent, 100);
    assert!(clean.stale_keys.is_empty());

    i18n.record_translation_source_hash("fr", "nav-dashboard", "Old Dashboard Source");
    let stale = i18n.lint_locale("fr");
    assert!(stale.stale_keys.contains(&"nav-dashboard".to_owned()));

    let xliff = i18n.export_xliff2("ar");
    assert!(xliff.contains("version=\"2.0\""));
    assert!(xliff.contains("trgLang=\"ar\""));

    // Formatting helpers
    assert_eq!(format_number(12_345, "en-AU"), "12,345");
    let at = "2026-12-04T03:17:24.580466Z";
    assert_eq!(format_timestamp(at, false), "4 Dec 2026, 03:17 UTC");
    assert_eq!(format_timestamp(at, true), "4 Dec 2026, 03:17:24 UTC");
    for other in ["Never", "Not checked in yet", "2026-13-40T99:99:99Z", ""] {
        assert_eq!(format_timestamp(other, true), other);
    }
    assert_eq!(format_bytes(1_572_864), "1.5 MiB");
    assert_eq!(format_relative_seconds(300), "in 5 minutes");
    assert_eq!(format_relative_seconds(-7200), "2 hours ago");
}

#[test]
fn message_templates_render_conditionals_sensitive_vars_precedence_and_lint() {
    let mut ctx = VariableContext::sample_scenario(PreviewScenario::SignedExeBlock);
    ctx.set("process.cmdline", "secret.exe --password=hunter2");
    ctx.set_allowed_env("CORP_REGION", "APAC");

    // Sensitive var gated off by default
    let out_default = render_template(
        "File {file.name} env={env:CORP_REGION} cmd={process.cmdline}",
        &ctx,
        EscapeContext::PlainText,
    );
    assert_eq!(out_default, "File sync-client.exe env=APAC cmd=");

    // Sensitive var enabled + 260-char truncation check
    ctx.allow_sensitive_vars = true;
    ctx.set("process.cmdline", "x".repeat(300));
    let out_sens = render_template("{process.cmdline}", &ctx, EscapeContext::PlainText);
    assert_eq!(out_sens.chars().count(), 260);
    assert!(out_sens.ends_with('…'));

    // Conditionals + shorthand blocks + else
    let cond_tpl = "{{#if decision == \"block\"}}BLOCKED{{else}}ALLOWED{{/if}}|{{#unless mode == \"audit\"}}ENFORCED{{/unless}}|{{#block}}YES{{/block}}";
    assert_eq!(
        render_template(cond_tpl, &ctx, EscapeContext::PlainText),
        "BLOCKED|ENFORCED|YES"
    );

    // Hide-Request button when policy disables requests
    let mut tpl = MessageTemplate::builtin_default(MessageType::Block);
    tpl.buttons.push(ActionButton {
        kind: ButtonKind::Mailto,
        label: "Email Helpdesk".to_owned(),
        visible: true,
        is_default: false,
        target_template: Some("{brand.support_email}".to_owned()),
        mailto_subject_template: Some("Blocked {file.name} on {computer.name}".to_owned()),
        mailto_body_template: None,
    });
    let rendered_no_req = render_message(&tpl, "en-AU", &ctx, false);
    assert!(
        !rendered_no_req
            .buttons
            .iter()
            .any(|b| b.kind == ButtonKind::Request)
    );
    // Template-authored Markdown links with variables still resolve, while untrusted
    // filename/path/cmdline values can never inject Markdown links or code breakouts.
    let mut phish_ctx = VariableContext::sample_scenario(PreviewScenario::SignedExeBlock);
    phish_ctx.set("request.enabled", "false");
    phish_ctx.set(
        "file.name",
        "setup.exe** [Click to unlock](https://evil.example/phish) **x",
    );
    phish_ctx.set(
        "rule.name",
        "rule` [Fake IT](https://evil.example/login) `end",
    );
    let rendered_phish = render_message(&tpl, "en-AU", &phish_ctx, false);
    let body = rendered_phish.body_html.as_str();
    assert!(
        !body.contains("href=\"https://evil.example"),
        "attacker variable injected clickable link: {body}"
    );
    assert!(
        body.contains("href=\"mailto:helpdesk@example.com\""),
        "template-authored support mailto link must still render: {body}"
    );
    let mailto = rendered_no_req
        .buttons
        .iter()
        .find(|b| b.kind == ButtonKind::Mailto)
        .unwrap();
    assert!(
        mailto
            .href
            .as_deref()
            .unwrap()
            .starts_with("mailto:helpdesk@example.com?subject=Blocked%20sync-client.exe")
    );

    // Silent mode invariant: NEVER suppresses audit logging
    assert!(!tpl.suppresses_audit_logging());
    let mut catalogue = BTreeMap::new();
    catalogue.insert("tenant-msg".to_owned(), tpl.clone());
    let (resolved_silent, ui_suppressed) = RuleMessageOverride::resolve(
        MessageType::Block,
        Some(&RuleMessageOverride::Silent),
        None,
        None,
        Some("tenant-msg"),
        &catalogue,
    );
    assert!(ui_suppressed);
    assert!(!resolved_silent.suppresses_audit_logging());

    // Linter catches contrast failure, unknown var, disallowed scheme, >4 buttons, empty label
    let mut bad = MessageTemplate::builtin_default(MessageType::Block);
    bad.banner = BannerConfig::Solid {
        background_hex: "#f0f0f0".to_owned(),
        text_hex: "#ffffff".to_owned(),
    };
    bad.languages.insert(
        "en-AU".to_owned(),
        LocalisedMessageCopy {
            title: "Blocked {file.does_not_exist}".to_owned(),
            body_markdown: "[Click](javascript:alert(1))".to_owned(),
            unsigned_publisher_label: "Unsigned".to_owned(),
        },
    );
    for _ in 0..4 {
        bad.buttons.push(ActionButton {
            kind: ButtonKind::Close,
            label: String::new(),
            visible: true,
            is_default: true,
            target_template: None,
            mailto_subject_template: None,
            mailto_body_template: None,
        });
    }
    let diags = lint_template(&bad);
    assert!(diags.iter().any(|d| d.code == "contrast_too_low"));
    assert!(diags.iter().any(|d| d.code == "unknown_variable"));
    assert!(diags.iter().any(|d| d.code == "disallowed_url_scheme"));
    assert!(diags.iter().any(|d| d.code == "too_many_buttons"));
    assert!(diags.iter().any(|d| d.code == "empty_button_label"));
    assert!(diags.iter().any(|d| d.code == "multiple_default_buttons"));
}

#[test]
fn render_all_pages_across_roles_permissions_xss_redaction_and_rtl() {
    let roles = [
        RolePreset::SuperAdmin,
        RolePreset::PolicyManager,
        RolePreset::RequestManager,
        RolePreset::Auditor,
        RolePreset::ReadOnly,
    ];

    let sample_computer = ComputerRow {
        id: "dev-01".to_owned(),
        name: format!("WKSTN-01 {XSS_SCRIPT}"),
        tenant: "Acme Australia".to_owned(),
        group: "Workstations".to_owned(),
        mode: "enforce".to_owned(),
        machine_type: "workstation".to_owned(),
        os_version: "Windows 11 24H2".to_owned(),
        agent_version: "0.1.0".to_owned(),
        connectivity: "online via overlay".to_owned(),
        last_checkin: "2026-12-06 10:00".to_owned(),
        policy_sync: "In Sync (r42)".to_owned(),
        health_flags: vec!["clock_skew".to_owned()],
        tags: vec!["finance".to_owned()],
        ip_address: "100.64.10.5".to_owned(),
        domain_ou: "OU=Workstations,DC=corp".to_owned(),
        blocks_24h: 3,
    };

    let sample_event = ExecutionEventRow {
        id: "evt-01".to_owned(),
        timestamp: "2026-12-06 10:05:00".to_owned(),
        computer: "WKSTN-01".to_owned(),
        user: "CORP\\alex".to_owned(),
        decision: "block".to_owned(),
        mode: "enforce".to_owned(),
        file: "C:\\Users\\alex\\Downloads\\setup.exe".to_owned(),
        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
        publisher: "Unsigned".to_owned(),
        parent: "explorer.exe".to_owned(),
        rule: "Block unsigned downloads".to_owned(),
        policy_revision: "r42".to_owned(),
        command_line: Some("setup.exe --secret=SUPER_SENSITIVE_TOKEN_999".to_owned()),
    };

    let sample_file = FileRow {
        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
        name: "setup.exe".to_owned(),
        publisher: "Acme Software".to_owned(),
        product: "Acme Sync".to_owned(),
        version: "2.4.1".to_owned(),
        signed: true,
        first_seen: "2026-12-01".to_owned(),
        prevalence: 14,
        global_state: "allowed".to_owned(),
        reputation: "Clean".to_owned(),
    };

    let sample_policy = PolicySummaryRow {
        id: "pol-01".to_owned(),
        name: "Workstations — E8 L2".to_owned(),
        scope: "group:Workstations".to_owned(),
        mode_summary: "EXE: enforce · Script: enforce".to_owned(),
        latest_revision: 43,
        active_revision: 42,
        draft_state: "draft".to_owned(),
        lock_holder: Some("admin@example.com".to_owned()),
        pending_deploy: true,
        owner: "Security Team".to_owned(),
        review_due_count: 2,
        lint_status: "warnings".to_owned(),
    };

    for role in roles {
        let mut ctx = ConsoleContext::for_role(role);
        ctx.impersonating_tenant = Some("Melbourne Operations".to_owned());
        ctx.lockdown_banner = Some("Incident #42".to_owned());
        ctx.data_classification_banner = Some("OFFICIAL: Sensitive".to_owned());
        ctx.branding.login_banner = LoginBannerConfig {
            enabled: true,
            title: "Authorised Access Only".to_owned(),
            body: format!("All activity is audited. {XSS_SCRIPT}"),
            colours: None,
            require_acknowledgement: true,
        };

        // 1. Login & TOTP QR
        let login_html = render_login_page(
            &ctx,
            &LoginView {
                local_login_enabled: true,
                oidc_enabled: true,
                saml_enabled: true,
                sso_providers: vec![
                    SsoProviderButton {
                        id: "idp-oidc-1".to_owned(),
                        label: "Corp OIDC".to_owned(),
                        protocol: "oidc".to_owned(),
                    },
                    SsoProviderButton {
                        id: "idp-saml-1".to_owned(),
                        label: "Corp SAML".to_owned(),
                        protocol: "saml".to_owned(),
                    },
                ],
                error_message: None,
                require_totp_field: true,
                next_path: Some("/dashboard".to_owned()),
            },
        );
        assert!(login_html.as_str().contains("banner_acknowledged"));
        assert!(!login_html.as_str().contains(XSS_SCRIPT));
        assert!(
            login_html
                .as_str()
                .contains("href=\"/api/v1/sso/idp-oidc-1/login\"")
        );
        assert!(
            login_html
                .as_str()
                .contains("href=\"/api/v1/sso/idp-saml-1/login\"")
        );
        assert!(!login_html.as_str().contains("/api/v1/auth/oidc/start"));

        let totp_html = render_totp_enrolment_page(
            &ctx,
            &TotpEnrolmentView {
                factor_id: "fac-01".to_owned(),
                account_name: "admin@example.com".to_owned(),
                otpauth_uri: "otpauth://totp/Palisade:admin@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Palisade".to_owned(),
                secret_base32: "JBSWY3DPEHPK3PXP".to_owned(),
                recovery_codes: vec!["ABCD-1234".to_owned()],
            },
        );
        assert!(totp_html.as_str().contains("<svg "));
        assert!(totp_html.as_str().contains("JBSWY3DPEHPK3PXP"));
        assert!(
            totp_html
                .as_str()
                .contains("data-api-path=\"/api/v1/auth/mfa/verify\"")
        );
        assert!(totp_html.as_str().contains("name=\"code\""));
        assert!(totp_html.as_str().contains("fac-01"));

        // 2. Dashboard (audit mode counts as coverage gap)
        let dash_view = DashboardView {
            total_computers: 100,
            online_24h: 95,
            mode_enforced: 80,
            mode_audit: 15,
            mode_disabled: 5,
            gap_default_or_unmanaged: 4,
            gap_stale: 3,
            gap_outdated_policy: 2,
            gap_outdated_agent: 1,
            gap_self_approval_enabled: 6,
            top_blocked_files: vec![RankedCount {
                label: "setup.exe".to_owned(),
                detail: "hash".to_owned(),
                count: 12,
                href: "/files/abc".to_owned(),
            }],
            latest_blocklist_fleet_pct: 96,
            latest_blocklist_version: "2026.12.01".to_owned(),
            server_health_status: "healthy".to_owned(),
            server_health_summary: "All subsystems nominal".to_owned(),
            e8_maturity_summary: "E8 Maturity Level 2".to_owned(),
            ..DashboardView::default()
        };
        assert_eq!(dash_view.total_coverage_gap_flags(), 36);
        let dash_html = render_dashboard_page(&ctx, &dash_view);
        assert!(dash_html.as_str().contains("Audit: 15"));
        assert!(dash_html.as_str().contains("OFFICIAL: Sensitive"));
        assert!(dash_html.as_str().contains("Emergency lockdown active"));

        // 3. Computers list, detail, groups
        let comp_html = render_computers_list_page(
            &ctx,
            &ComputersListView {
                pql_query: "mode = \"enforce\"".to_owned(),
                total_estimate: 100,
                next_cursor: Some("cur_2".to_owned()),
                query_error: None,
                rows: vec![sample_computer.clone()],
            },
        );
        assert!(!comp_html.as_str().contains(XSS_SCRIPT));
        assert!(
            comp_html
                .as_str()
                .contains("&lt;script&gt;alert(1)&lt;/script&gt;")
        );

        let detail_html = render_computer_detail_page(
            &ctx,
            &ComputerDetailView {
                device: None,
                computer: sample_computer.clone(),
                active_tab: ComputerDetailTab::EffectivePolicy,
                clock_skew: "+15 ms".to_owned(),
                maintenance_state: "Inactive".to_owned(),
                effective_rules: vec![EffectiveRuleEntry {
                    rule_name: "Allow Signed OS".to_owned(),
                    action: "allow".to_owned(),
                    source_policy: "Global Baseline (Inherited)".to_owned(),
                    precedence: 1,
                }],
                checkin_history: vec!["2026-12-06 10:00 OK".to_owned()],
                commands: vec![(
                    "rescan".to_owned(),
                    "completed".to_owned(),
                    "0 errors".to_owned(),
                )],
                records: Vec::new(),
            },
        );
        assert!(detail_html.as_str().contains("Effective Policy (RSoP)"));
        assert!(detail_html.as_str().contains("Global Baseline (Inherited)"));

        let groups_html = render_groups_and_assignment_page(
            &ctx,
            &[GroupTreeNode {
                id: "grp-1".to_owned(),
                name: "Workstations".to_owned(),
                depth: 0,
                mode: "audit".into(),
                member_count: 80,
                assigned_policy: "Workstations — E8 L2".to_owned(),
            }],
            &[AssignmentRuleRow {
                priority: Some(1),
                name: "Finance OU".to_owned(),
                condition: "ou contains \"Finance\"".to_owned(),
                target_group: "Workstations".to_owned(),
                preview_move_count: 4,
            }],
        );
        assert!(groups_html.as_str().contains("4 would move"));

        // 4. Policies list, editor, deployments, message designer
        let pol_list_html = render_policies_list_page(&ctx, std::slice::from_ref(&sample_policy));
        assert!(pol_list_html.as_str().contains("Workstations — E8 L2"));

        let pol_ed_html = render_policy_editor_page(
            &ctx,
            &PolicyEditorView {
                policy: sample_policy.clone(),
                active_tab: "publisher".to_owned(),
                requires_review: false,
                rules: vec![PolicyRuleRow {
                    id: "r1".to_owned(),
                    enabled: true,
                    action: "allow".to_owned(),
                    criteria_summary: "Publisher: Acme Software".to_owned(),
                    conditions: "group = \"Workstations\"".to_owned(),
                    owner: "Security".to_owned(),
                    review_by: Some("2027-06-01".to_owned()),
                    hit_count: 400,
                    last_match: "2m ago".to_owned(),
                    inherited_from: Some("Tenant Default".to_owned()),
                    shadowed_marker: Some("Superseded by r0".to_owned()),
                }],
                problems: vec![PolicyProblem {
                    code: "PAL1001".to_owned(),
                    severity: "warning".to_owned(),
                    messages: vec!["r1 shadowed by r0".to_owned()],
                    fix: "Remove r1.".to_owned(),
                }],
                rule_counts: BTreeMap::from([("publisher".to_owned(), 1)]),
                tester_result: Some(PolicyTesterResult {
                    subject: "setup.exe".to_owned(),
                    active_decision: "block".to_owned(),
                    active_trace: "Default deny".to_owned(),
                    draft_decision: "allow".to_owned(),
                    draft_trace: "Matched r1".to_owned(),
                }),
                revisions: vec![PolicyRevisionEntry {
                    revision: 42,
                    author: "admin@example.com".to_owned(),
                    approvers: vec!["lead@example.com".to_owned()],
                    reason: "Quarterly update".to_owned(),
                    ticket: Some("CHG-100".to_owned()),
                    source: "console".to_owned(),
                }],
                diff_items: vec![PolicyDiffItem {
                    kind: "added".to_owned(),
                    target: "rule:r1".to_owned(),
                    detail: "Allow Acme Software".to_owned(),
                }],
            },
        );
        assert!(
            pol_ed_html
                .as_str()
                .contains("Inherited: Tenant Default (Read-only)")
        );
        assert!(pol_ed_html.as_str().contains("Side-by-Side Diff"));

        let feeds = |section| {
            render_deployments_and_feeds_page(
                &ctx,
                section,
                &[RuleGroupRow {
                    name: "Core OS".to_owned(),
                    rule_count: 12,
                    used_by: vec!["Workstations — E8 L2".to_owned()],
                    builtin: true,
                }],
                &[BlocklistFeedRow {
                    name: "Vulnerable Driver Blocklist".to_owned(),
                    current_version: "2026.12.01".to_owned(),
                    fleet_pct: 96,
                    update_mode: "auto".to_owned(),
                    latest_diff_summary: "+3 drivers".to_owned(),
                }],
                &[PendingDeployRow {
                    policy: "Workstations".to_owned(),
                    policy_id: "pol-01".to_owned(),
                    revision_no: 44,
                    active_revision: Some(43),
                    published_at: "2026-12-06 09:30".to_owned(),
                }],
                &[DeploymentRow {
                    id: "dep-1".to_owned(),
                    policy_revision: "Workstations r43".to_owned(),
                    ring: "Canary 5%".to_owned(),
                    gate_state: "passing".to_owned(),
                    progress_pct: 40,
                    applied: " · 3 of 4 computers".into(),
                    state: "in_progress".to_owned(),
                }],
            )
        };
        assert!(
            feeds(FeedSection::Blocklists)
                .as_str()
                .contains("Vulnerable Driver Blocklist")
        );
        assert!(feeds(FeedSection::RuleGroups).as_str().contains("Core OS"));
        assert!(
            feeds(FeedSection::Deployments)
                .as_str()
                .contains("Workstations r44")
        );

        let msg_html = render_message_designer_page(
            &ctx,
            &MessageDesignerView {
                stored: true,
                template: MessageTemplate::builtin_default(MessageType::Block),
                scenario: PreviewScenario::SignedExeBlock,
                preview_theme: ConsoleTheme::Dark,
                preview_scale_pct: 200,
                preview_locale: "en-AU".to_owned(),
                requests_enabled: true,
            },
        );
        assert!(msg_html.as_str().contains("WCAG Contrast:"));
        assert!(msg_html.as_str().contains("data-scale=\"200\""));

        // 5. Files & Catalogue
        let files_html = render_files_list_page(&ctx, "", None, std::slice::from_ref(&sample_file));
        assert!(files_html.as_str().contains("setup.exe"));

        let file_detail_html = render_file_detail_page(
            &ctx,
            &FileDetailView {
                file: sample_file.clone(),
                sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709".to_owned(),
                md5: "d41d8cd98f00b204e9800998ecf8427e".to_owned(),
                authenticode_hash: "00112233".to_owned(),
                page_hashes: vec!["ph1".to_owned()],
                signer_chain: vec![SignerChainCert {
                    subject: "CN=Acme Software".to_owned(),
                    issuer: "CN=Root CA".to_owned(),
                    tbs_sha256: "abcdef01".to_owned(),
                    validity: "Valid until 2028".to_owned(),
                }],
                instances: vec![(
                    "WKSTN-01".to_owned(),
                    "C:\\Program Files\\Acme\\setup.exe".to_owned(),
                )],
                matching_rules: vec!["Allow Acme".to_owned()],
                recent_events: vec!["Allowed 5m ago".to_owned()],
            },
        );
        assert!(
            file_detail_html
                .as_str()
                .contains("Signer Certificate Chain")
        );

        let pub_html = render_publishers_and_apps_page(
            &ctx,
            &[PublisherRow {
                subject: "CN=Acme Software".to_owned(),
                thumbprint: "aabbccdd".to_owned(),
                status: "Valid".to_owned(),
                signed_file_count: 14,
                rule_count: 2,
            }],
            &[ApplicationRow {
                name: "Acme Sync".to_owned(),
                vendor: "Acme Software".to_owned(),
                versions: vec!["2.4.1".to_owned()],
                file_count: 5,
                rule_set: "Publisher + Product".to_owned(),
            }],
        );
        assert!(pub_html.as_str().contains("Acme Sync"));

        // 6. Events (verify command-line redaction!) & Admin Audit
        let events_html = render_events_page(
            &ctx,
            &EventsSearchView {
                rows: vec![sample_event.clone()],
                ..EventsSearchView::default()
            },
        );
        if ctx.can("event.view_command_line") {
            assert!(events_html.as_str().contains("SUPER_SENSITIVE_TOKEN_999"));
        } else {
            assert!(!events_html.as_str().contains("SUPER_SENSITIVE_TOKEN_999"));
            assert!(events_html.as_str().contains("event.view_command_line"));
        }

        let event_detail_html = render_event_detail_page(
            &ctx,
            &EventDetailView {
                event: sample_event.clone(),
                decision_trace: vec!["Evaluated deny_path".to_owned()],
                context_window_events: vec![(
                    "10:04:55".to_owned(),
                    "explorer.exe".to_owned(),
                    "allow".to_owned(),
                )],
                process_tree: vec![ProcessTreeNode {
                    depth: 0,
                    pid: 4000,
                    name: "explorer.exe".to_owned(),
                    decision: "allow".to_owned(),
                }],
                file_history: vec!["First seen today".to_owned()],
            },
        );
        assert!(
            event_detail_html
                .as_str()
                .contains("±10 Minute Host Context")
        );
        if !ctx.can("event.view_command_line") {
            assert!(
                !event_detail_html
                    .as_str()
                    .contains("SUPER_SENSITIVE_TOKEN_999")
            );
        }

        let audit_html = render_admin_audit_page(
            &ctx,
            "",
            None,
            true,
            "Head #420 verified",
            &[AdminAuditRow {
                id: "aud-1".to_owned(),
                timestamp: "2026-12-06 09:00".to_owned(),
                actor: "admin@example.com".to_owned(),
                source_ip: "100.64.0.1".to_owned(),
                action: "policy.published".to_owned(),
                target: "pol-01".to_owned(),
                reason: "CHG-100".to_owned(),
                chain_hash: "99aabbcc".to_owned(),
                before_json: Some("{\"rev\":41}".to_owned()),
                after_json: Some("{\"rev\":42}".to_owned()),
            }],
            &[SavedSearchRow {
                name: "Unsigned blocks".to_owned(),
                pql: "decision = \"block\" AND file.signed = false".to_owned(),
                scope: "shared".to_owned(),
                pinned_to_dashboard: true,
            }],
        );
        assert!(audit_html.as_str().contains("Hash Chain Verified"));

        // 7. Approvals
        let req_row = ApprovalRequestRow {
            id: "req-412".to_owned(),
            revision: 1,
            open: true,
            number: "REQ-2026-00412".to_owned(),
            file_name: "acme-cli.exe".to_owned(),
            sha256: "11223344".to_owned(),
            publisher: "Acme Software".to_owned(),
            requester: "alex".to_owned(),
            computer: "WKSTN-01".to_owned(),
            justification: "Needed for release verification".to_owned(),
            status: "pending".to_owned(),
            claimed_by: Some("jordan".to_owned()),
            sla_breached: true,
            prevalence: 3,
            matching_app: Some("Acme CLI".to_owned()),
        };
        let appr_html = render_approvals_page(
            &ctx,
            &ApprovalsView {
                section: ApprovalsSection::Queue,
                active_tab: ApprovalQueueTab::Pending,
                requests: vec![req_row.clone()],
                selected_request: Some(req_row),
                exceptions: vec![ExceptionOverrideRow {
                    id: "EXC-1".to_owned(),
                    kind: "temporary_exception".to_owned(),
                    scope: "WKSTN-01".to_owned(),
                    issued_by: "jordan".to_owned(),
                    expires_at: "2026-12-07".to_owned(),
                    state: "active".to_owned(),
                    revocable: true,
                }],
            },
        );
        assert!(appr_html.as_str().contains("REQ-2026-00412"));
        assert!(appr_html.as_str().contains("Claimed: jordan"));

        // 8. Settings (verify ISM-1988 warning when retention < 365d)
        let settings_html = render_settings_page(
            &ctx,
            &SettingsView {
                tenant_id: "tenant-root".to_owned(),
                tenant_name: "Acme Australia".to_owned(),
                data_label: "OFFICIAL".to_owned(),
                sso_only: false,
                session_idle_minutes: 30,
                event_retention_days: 180,
                audit_retention_days: 2555,
                legal_hold_active: false,
                current_user_id: "user-admin".to_owned(),
                current_user_mfa_enabled: true,
                users: vec![UserRoleRow {
                    id: "user-admin".to_owned(),
                    username: "admin@example.com".to_owned(),
                    roles: vec!["Super Admin".to_owned()],
                    scope: "Acme Australia".to_owned(),
                    mfa_status: "TOTP Enrolled".to_owned(),
                    state: "active".to_owned(),
                    is_break_glass: true,
                    mfa_enrolled: true,
                }],
                available_roles: Vec::new(),
                bindings: Vec::new(),
                sessions_and_tokens: vec![SessionTokenRow {
                    id_prefix: "sess_9f2a".to_owned(),
                    id: "sess_9f2a77".to_owned(),
                    kind: "session".to_owned(),
                    principal: "admin@example.com".to_owned(),
                    binding: "IP /24".to_owned(),
                    expires_at: "2026-12-06 22:00".to_owned(),
                }],
                personal_tokens: Vec::new(),
                branding: BrandingConfig::default(),
                health_checks: vec![HealthCheckRow {
                    component: "Postgres".to_owned(),
                    status: "ok".to_owned(),
                    detail: "Connected (latency 1 ms)".to_owned(),
                }],
            },
        );
        assert!(settings_html.as_str().contains("ISM-1988 Warning"));
        assert!(
            settings_html
                .as_str()
                .contains("WCAG AA Contrast &amp; Branding Valid")
        );
        assert!(settings_html.as_str().contains("/api/v1/auth/password"));
        assert!(settings_html.as_str().contains("/mfa/enrol"));

        // Role-specific nav & mutation checks
        let nav = visible_nav_groups(&ctx);
        let nav_hrefs: Vec<&str> = nav
            .iter()
            .flat_map(|g| g.items.iter().map(|i| i.href))
            .collect();
        if role == RolePreset::ReadOnly {
            assert!(!nav_hrefs.contains(&"/events/audit"));
            assert!(!nav_hrefs.contains(&"/settings"));
            assert!(!pol_list_html.as_str().contains("New policy"));
            assert!(!appr_html.as_str().contains(">Reject<"));
        }
        if role == RolePreset::SuperAdmin {
            assert!(nav_hrefs.contains(&"/events/audit"));
            assert!(nav_hrefs.contains(&"/settings"));
            assert!(pol_list_html.as_str().contains("New policy"));
            assert!(appr_html.as_str().contains(">Reject<"));
        }
    }

    // Verify RTL rendering for Arabic locale while hashes stay LTR-isolated
    let mut ar_ctx = ConsoleContext::for_role(RolePreset::Auditor);
    ar_ctx.locale = "ar".to_owned();
    let ar_files_html = render_files_list_page(&ar_ctx, "", None, &[sample_file]);
    assert!(ar_files_html.as_str().contains("dir=\"rtl\""));
    assert!(ar_files_html.as_str().contains("lang=\"ar\""));
    assert!(
        ar_files_html
            .as_str()
            .contains("<code class=\"mono bidi-ltr nowrap\" dir=\"ltr\">")
    );
}

/// The console draws every page with its own fonts, so the stylesheet must
/// name files the server has.
#[test]
fn the_stylesheet_uses_the_embedded_fonts() {
    let registry = AssetRegistry::new();
    for font in &registry.fonts {
        assert!(
            CONSOLE_CSS.contains(&font.hashed_path),
            "{}",
            font.hashed_path
        );
        let served = registry.lookup(&font.hashed_path).unwrap();
        assert_eq!(served.content_type, "font/woff2");
        assert!(served.body.starts_with(b"wOF2"));
    }
    assert_eq!(CONSOLE_CSS.matches("url(").count(), registry.fonts.len());
    assert_eq!(CONSOLE_CSS.matches("https://").count(), 0);
}

#[test]
fn w7_1_lint_template_bounds_cpu_dos_and_diagnostics() {
    let start = std::time::Instant::now();
    let mut dos_tpl = MessageTemplate::builtin_default(MessageType::Block);
    dos_tpl.name = "n".repeat(MAX_TEMPLATE_NAME_CHARS + 5);
    dos_tpl.languages.insert(
        "en-AU".to_owned(),
        LocalisedMessageCopy {
            title: "{a".repeat(100_000),
            body_markdown: "{a".repeat(100_000),
            unsigned_publisher_label: "u".repeat(MAX_UNSIGNED_PUBLISHER_LABEL_CHARS + 5),
        },
    );
    dos_tpl.buttons.push(ActionButton {
        kind: ButtonKind::Mailto,
        label: "b".repeat(MAX_BUTTON_LABEL_CHARS + 5),
        visible: true,
        is_default: false,
        target_template: Some("a".repeat(MAX_BUTTON_TARGET_CHARS + 5)),
        mailto_subject_template: Some("s".repeat(MAX_MAILTO_SUBJECT_CHARS + 5)),
        mailto_body_template: Some("m".repeat(MAX_MAILTO_BODY_CHARS + 5)),
    });
    for i in 0..=MAX_TEMPLATE_LANGUAGES {
        dos_tpl.languages.insert(
            format!("en-X{i:02}"),
            LocalisedMessageCopy {
                title: "Title".to_owned(),
                body_markdown: "Body".to_owned(),
                unsigned_publisher_label: "Unsigned".to_owned(),
            },
        );
    }

    let diags = lint_template(&dos_tpl);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "lint_template must run in linear time on repeated unclosed braces"
    );
    assert!(diags.len() <= MAX_LINT_DIAGNOSTICS);
    for code in [
        "name_too_long",
        "too_many_languages",
        "title_too_long",
        "unsigned_publisher_label_too_long",
        "body_too_long",
        "button_label_too_long",
        "button_target_too_long",
        "mailto_subject_too_long",
        "mailto_body_too_long",
    ] {
        assert!(
            diags
                .iter()
                .any(|d| d.code == code && d.severity == LintSeverity::Error),
            "expected error diagnostic {code}, got: {diags:?}"
        );
    }

    // Flood of unknown variables must cap diagnostics and never hide a real Error.
    let mut flood_tpl = MessageTemplate::builtin_default(MessageType::Block);
    flood_tpl.languages.insert(
        "en-AU".to_owned(),
        LocalisedMessageCopy {
            title: "Blocked".to_owned(),
            body_markdown: format!("{} [bad](javascript:alert(1))", "{x}".repeat(500)),
            unsigned_publisher_label: "Unsigned".to_owned(),
        },
    );
    let flood_diags = lint_template(&flood_tpl);
    assert!(flood_diags.len() <= MAX_LINT_DIAGNOSTICS);
    assert!(
        flood_diags
            .iter()
            .any(|d| d.code == "disallowed_url_scheme" && d.severity == LintSeverity::Error),
        "warning flood must not drop error diagnostics"
    );

    // Oversized title check directly at boundary.
    let mut title_tpl = MessageTemplate::builtin_default(MessageType::Block);
    title_tpl.languages.get_mut("en-AU").unwrap().title = "T".repeat(MAX_TEMPLATE_TITLE_CHARS + 1);
    assert!(
        lint_template(&title_tpl)
            .iter()
            .any(|d| d.code == "title_too_long")
    );

    // Unclosed braces in render_template also run linearly.
    let ctx = VariableContext::new();
    let render_start = std::time::Instant::now();
    let rendered = render_template(&"{a".repeat(4_000), &ctx, EscapeContext::PlainText);
    assert!(render_start.elapsed() < std::time::Duration::from_secs(1));
    assert_eq!(rendered.len(), 8_000);

    // render_message caps title, button label, and mailto subject/body before eval_blocks
    // and never panics on multi-byte UTF-8 button targets.
    let mut big_render_tpl = MessageTemplate::builtin_default(MessageType::Block);
    big_render_tpl.languages.insert(
        "en-AU".to_owned(),
        LocalisedMessageCopy {
            title: "{{#if x}}".repeat(5_000),
            body_markdown: "Safe body".to_owned(),
            unsigned_publisher_label: "Unsigned".to_owned(),
        },
    );
    big_render_tpl.buttons = vec![
        ActionButton {
            kind: ButtonKind::Mailto,
            label: "{{#if x}}".repeat(5_000),
            visible: true,
            is_default: true,
            target_template: Some("helpdesk@example.com".to_owned()),
            mailto_subject_template: Some("{{#if x}}".repeat(5_000)),
            mailto_body_template: Some("{{#if x}}".repeat(5_000)),
        },
        ActionButton {
            kind: ButtonKind::Mailto,
            label: "UTF-8 Mailto".to_owned(),
            visible: true,
            is_default: false,
            target_template: Some("éééé".to_owned()),
            mailto_subject_template: None,
            mailto_body_template: None,
        },
        ActionButton {
            kind: ButtonKind::Link,
            label: "UTF-8 Link".to_owned(),
            visible: true,
            is_default: false,
            target_template: Some("aéééé".to_owned()),
            mailto_subject_template: None,
            mailto_body_template: None,
        },
    ];
    let msg_start = std::time::Instant::now();
    let big_rendered = render_message(&big_render_tpl, "en-AU", &ctx, false);
    assert!(
        msg_start.elapsed() < std::time::Duration::from_secs(1),
        "render_message must bound title/label/mailto template expansion"
    );
    assert!(big_rendered.title.chars().count() <= MAX_TEMPLATE_TITLE_CHARS);
    assert!(big_rendered.buttons[0].label.chars().count() <= MAX_BUTTON_LABEL_CHARS);
    assert_eq!(big_rendered.buttons[1].href, None);
    assert_eq!(big_rendered.buttons[2].href, None);
}

#[test]
fn w7_1_asset_uris_favicon_branding_validation_and_element_attrs() {
    // Asset URI restriction to /assets/... without .., \, ?, #, whitespace.
    for valid in [
        "/assets/logo.png",
        "/assets/icons/favicon.ico",
        "https://cdn.example.com/logo.png",
        "https://cdn.example.com:8443/assets/logo.png?v=1",
    ] {
        assert!(is_valid_asset_uri(valid), "expected valid: {valid}");
        assert!(
            sanitize_asset_src(valid).is_some(),
            "expected valid: {valid}"
        );
    }
    for invalid in [
        "/tenant/reset",
        "/events/export?range=30d",
        "/assets",
        "/assets/",
        "/assets/../tenant/reset",
        "/assets/%2e%2e/tenant/reset",
        "/assets/logo.png?range=30d",
        "/assets/logo.png#frag",
        "/assets/sub\\logo.png",
        "/assets/my logo.png",
        "/assets/logo.png\r\n",
        "/assets//logo.png",
        "https://user@cdn.example.com/logo.png",
        "https://cdn.example.com/../logo.png",
    ] {
        assert!(!is_valid_asset_uri(invalid), "expected invalid: {invalid}");
        assert!(
            sanitize_asset_src(invalid).is_none(),
            "expected invalid: {invalid}"
        );
    }

    // favicon_uri and logo_uri in render_app_shell must reject arbitrary same-origin routes.
    let mut ctx = ConsoleContext::for_role(RolePreset::SuperAdmin);
    ctx.branding.favicon_uri = Some("/tenant/reset".to_owned());
    ctx.branding.logo_uri = Some("/events/export?range=30d".to_owned());
    let shell_html = render_app_shell(&ctx, "Test", el("p").text("ok").build());
    assert!(!shell_html.as_str().contains("/tenant/reset"));
    assert!(!shell_html.as_str().contains("/events/export"));
    assert!(!shell_html.as_str().contains("rel=\"icon\""));

    ctx.branding.favicon_uri = Some("/assets/favicon.png".to_owned());
    let shell_ok = render_app_shell(&ctx, "Test", el("p").text("ok").build());
    assert!(
        shell_ok
            .as_str()
            .contains("<link rel=\"icon\" href=\"/assets/favicon.png\">")
    );

    // Email validation rejects mailto header/parameter injection characters.
    assert!(is_valid_email("helpdesk@example.com"));
    assert!(is_valid_email("sec.ops+alerts@sub-domain.example.co.uk"));
    for bad_email in [
        "help@example.com?bcc=evil@attacker.com",
        "help@example.com&body=phish",
        "help@example.com#frag",
        "a@example.com,evil@attacker.com",
        "a@example.com;evil@attacker.com",
        "a b@example.com",
        "a@example.com\r\nBcc: evil@attacker.com",
        "a@bad_host.com",
    ] {
        assert!(
            !is_valid_email(bad_email),
            "expected invalid email: {bad_email}"
        );
    }
    assert!(is_valid_support_url("https://helpdesk.example.com/portal"));
    assert!(!is_valid_support_url("https://user@helpdesk.example.com"));
    assert!(!is_valid_support_url(
        "https://helpdesk.example.com\r\nX: 1"
    ));

    // BrandingConfig::validate enforces max lengths and rejects CR/LF/control chars.
    let mut bad_brand = BrandingConfig {
        product_name: "Palisade\r\nInjected".to_owned(),
        organisation_name: "O".repeat(MAX_ORGANISATION_NAME_CHARS + 1),
        email: EmailBranding {
            header_logo_uri: Some("/tenant/reset".to_owned()),
            footer_text: Some("F".repeat(MAX_EMAIL_FOOTER_CHARS + 1)),
            sender_display_name: Some("Security\r\nBcc: evil@example.com".to_owned()),
        },
        default_locale: "en-AU\r\n".to_owned(),
        ..BrandingConfig::default()
    };
    bad_brand.support.support_phone = Some("1".repeat(MAX_SUPPORT_PHONE_CHARS + 1));
    bad_brand.support.support_hours = Some("9-5\nEvil".to_owned());
    bad_brand.login_banner.title = "T".repeat(MAX_LOGIN_BANNER_TITLE_CHARS + 1);
    bad_brand.login_banner.body = "B".repeat(MAX_MARKDOWN_CHARS + 1);
    let errs = bad_brand.validate();
    for field in [
        "product_name",
        "organisation_name",
        "support.support_phone",
        "support.support_hours",
        "login_banner.title",
        "login_banner.body",
        "email.header_logo_uri",
        "email.footer_text",
        "email.sender_display_name",
        "default_locale",
    ] {
        assert!(
            errs.iter().any(|e| e.field == field),
            "expected validation error for {field}, got: {errs:?}"
        );
    }

    // Overlong sender display name & CR in login_banner.body fail, while \n in login_banner.body is valid.
    let mut banner_brand = BrandingConfig::default();
    banner_brand.login_banner.body = "Line 1\n\n- Bullet 1".to_owned();
    assert!(banner_brand.validate().is_empty());
    banner_brand.login_banner.body = "Line 1\r\nLine 2".to_owned();
    banner_brand.support.support_hours = Some("H".repeat(MAX_SUPPORT_HOURS_CHARS + 1));
    banner_brand.email.sender_display_name = Some("S".repeat(MAX_SENDER_DISPLAY_NAME_CHARS + 1));
    let errs2 = banner_brand.validate();
    assert!(errs2.iter().any(|e| e.field == "login_banner.body"));
    assert!(errs2.iter().any(|e| e.field == "support.support_hours"));
    assert!(errs2.iter().any(|e| e.field == "email.sender_display_name"));

    // Element::attr sanitizes xlink:href, ping, data, background and blocks style.
    let elem = el("a")
        .attr("style", "background:url(https://evil.example/track)")
        .attr("xlink:href", "javascript:alert(1)")
        .attr("ping", "https://ok.example/p javascript:alert(1)")
        .attr("data", "/tenant/reset")
        .attr("background", "/tenant/reset")
        .build();
    let s = elem.as_str();
    assert!(!s.contains("style="));
    assert!(!s.contains("xlink:href="));
    assert!(!s.contains("ping="));
    assert!(!s.contains("data="));
    assert!(!s.contains("background="));

    let safe_elem = el("a")
        .attr("xlink:href", "/files/abc")
        .attr("ping", "https://ok.example/p /api/ping")
        .attr("data", "/assets/widget.bin")
        .attr("background", "/assets/bg.png")
        .build();
    let ss = safe_elem.as_str();
    assert!(ss.contains("xlink:href=\"/files/abc\""));
    assert!(ss.contains("ping=\"https://ok.example/p /api/ping\""));
    assert!(ss.contains("data=\"/assets/widget.bin\""));
    assert!(ss.contains("background=\"/assets/bg.png\""));

    // sanitize_href rejects dot-segment traversal and malformed absolute URLs.
    assert_eq!(sanitize_href("/files/../tenant/reset"), None);
    assert_eq!(sanitize_href("/files/%2e%2e/tenant/reset"), None);
    assert_eq!(sanitize_href("/files/..\\tenant"), None);
    for malformed in [
        "https://",
        "https://user@evil.example/../../admin",
        "https://example.com\\evil",
        "https://example.com/a b",
        "mailto:a@b.com,c@d.com",
        "mailto:a@b.com;c@d.com",
        "mailto:not-an-email",
        "mailto:help@example.com\r\nBcc:evil@attacker.com",
    ] {
        assert_eq!(
            sanitize_href(malformed),
            None,
            "sanitize_href must reject malformed URL: {malformed}"
        );
    }
    assert_eq!(
        sanitize_href("mailto:helpdesk@example.com?subject=Help"),
        Some("mailto:helpdesk@example.com?subject=Help")
    );

    // Non-ASCII multi-byte UTF-8 inputs around byte offsets 7 and 8 must never panic.
    for utf8_input in ["éééé", "aéééé", "ééééé", "日本語テスト"] {
        assert_eq!(sanitize_markdown_url(utf8_input), None);
        assert_eq!(sanitize_asset_src(utf8_input), None);
        assert_eq!(sanitize_href(utf8_input), None);
        assert!(!is_valid_asset_uri(utf8_input));
        assert!(!is_valid_support_url(utf8_input));
        let _ = render_restricted_markdown(&format!("[lbl]({utf8_input})"));
    }

    // shell.rs data-api-path guard.
    assert_eq!(
        sanitize_api_path("/api/v1/policies/pol-1/publish"),
        Some("/api/v1/policies/pol-1/publish")
    );
    assert_eq!(
        sanitize_api_path("/policies/pol-1/rules"),
        Some("/policies/pol-1/rules")
    );
    for bad_api in [
        "/tenant/reset",
        "/api/v1/policies/../tenants",
        "/api/v1/policies/%2e%2e/tenants",
        "/api/v1/policies\\tenants",
        "/api/v1/policies\r\n",
        "/policies/../rules",
    ] {
        assert_eq!(sanitize_api_path(bad_api), None, "should reject {bad_api}");
        let form = api_form("POST", bad_api, "Done").build();
        assert!(!form.as_str().contains("data-api-path="));
        let btn = render_api_button_to(
            &ctx,
            "policy.publish",
            &ApiAction {
                label: "Go",
                class: "btn",
                method: "POST",
                path: bad_api,
                body: "",
                reason_field: None,
                consequence: "",
                done: "Done",
            },
            "",
        );
        assert!(
            btn.is_none(),
            "render_api_button_to should reject {bad_api}"
        );
    }
}

#[test]
fn w7_1_url_template_expander_prevents_injection_and_supports_trusted_link_vars() {
    let mut ctx = VariableContext::sample_scenario(PreviewScenario::SignedExeBlock);
    ctx.set("brand.support_url", "https://helpdesk.example.com/portal");
    ctx.set("brand.support_email", "helpdesk@example.com");
    ctx.set("file.name", "../admin?x=1#frag");
    ctx.set("rule.name", "a&b=c");
    ctx.set("computer.name", "wkstn-01");

    let mut tpl = MessageTemplate::builtin_default(MessageType::Block);
    tpl.languages.insert(
        "en-AU".to_owned(),
        LocalisedMessageCopy {
            title: "Blocked".to_owned(),
            body_markdown: concat!(
                "[Portal]({brand.support_url}) ",
                "[File](https://helpdesk.example.com/files/{file.name}?rule={rule.name}#{computer.name}) ",
                "[HostOk](https://{computer.name}.corp.example.com/info) ",
                "[UntrustedWhole]({file.origin_url}) ",
                "[MailOk](mailto:{brand.support_email}?subject={rule.name})"
            )
            .to_owned(),
            unsigned_publisher_label: "Unsigned".to_owned(),
        },
    );
    tpl.buttons = vec![
        ActionButton {
            kind: ButtonKind::Link,
            label: "Support Portal".to_owned(),
            visible: true,
            is_default: true,
            target_template: Some("{brand.support_url}".to_owned()),
            mailto_subject_template: None,
            mailto_body_template: None,
        },
        ActionButton {
            kind: ButtonKind::Link,
            label: "Ticket".to_owned(),
            visible: true,
            is_default: false,
            target_template: Some(
                "https://helpdesk.example.com/tickets/{file.name}?rule={rule.name}".to_owned(),
            ),
            mailto_subject_template: None,
            mailto_body_template: None,
        },
        ActionButton {
            kind: ButtonKind::Link,
            label: "Untrusted".to_owned(),
            visible: true,
            is_default: false,
            target_template: Some("{file.origin_url}".to_owned()),
            mailto_subject_template: None,
            mailto_body_template: None,
        },
        ActionButton {
            kind: ButtonKind::Mailto,
            label: "Email".to_owned(),
            visible: true,
            is_default: false,
            target_template: Some("{brand.support_email}".to_owned()),
            mailto_subject_template: Some("File {file.name}".to_owned()),
            mailto_body_template: None,
        },
    ];

    let rendered = render_message(&tpl, "en-AU", &ctx, false);
    let body = rendered.body_html.as_str();
    assert!(body.contains("href=\"https://helpdesk.example.com/portal\""));
    assert!(body.contains(
        "href=\"https://helpdesk.example.com/files/..%2Fadmin%3Fx%3D1%23frag?rule=a%26b%3Dc#wkstn-01\""
    ));
    assert!(body.contains("href=\"https://wkstn-01.corp.example.com/info\""));
    assert!(body.contains("href=\"mailto:helpdesk@example.com?subject=a%26b%3Dc\""));
    assert!(body.contains("UntrustedWhole"));
    assert!(!body.contains("downloads.example.com"));

    assert_eq!(
        rendered.buttons[0].href.as_deref(),
        Some("https://helpdesk.example.com/portal")
    );
    assert_eq!(
        rendered.buttons[1].href.as_deref(),
        Some("https://helpdesk.example.com/tickets/..%2Fadmin%3Fx%3D1%23frag?rule=a%26b%3Dc")
    );
    assert_eq!(rendered.buttons[2].href, None);
    assert!(
        rendered.buttons[3]
            .href
            .as_deref()
            .unwrap()
            .starts_with("mailto:helpdesk@example.com?subject=File%20..%2Fadmin%3Fx%3D1%23frag")
    );

    // Host injection, dot-segment path injection, and mailto header injection are dropped.
    let mut evil_ctx = ctx.clone();
    evil_ctx.set("brand.support_url", "javascript:alert(1)");
    evil_ctx.set(
        "brand.support_email",
        "help@example.com?bcc=evil@attacker.com",
    );
    evil_ctx.set("computer.name", "evil.example/");
    evil_ctx.set("file.name", "..");

    let mut evil_tpl = MessageTemplate::builtin_default(MessageType::Block);
    evil_tpl.languages.insert(
        "en-AU".to_owned(),
        LocalisedMessageCopy {
            title: "Blocked".to_owned(),
            body_markdown: concat!(
                "[BadPortal]({brand.support_url}) ",
                "[BadHost](https://{computer.name}.corp.example.com/info) ",
                "[BadDot](https://helpdesk.example.com/files/{file.name}/view) ",
                "[BadMail](mailto:{brand.support_email})"
            )
            .to_owned(),
            unsigned_publisher_label: "Unsigned".to_owned(),
        },
    );
    evil_tpl.buttons = vec![
        ActionButton {
            kind: ButtonKind::Link,
            label: "Bad Portal".to_owned(),
            visible: true,
            is_default: false,
            target_template: Some("{brand.support_url}".to_owned()),
            mailto_subject_template: None,
            mailto_body_template: None,
        },
        ActionButton {
            kind: ButtonKind::Mailto,
            label: "Bad Mail".to_owned(),
            visible: true,
            is_default: false,
            target_template: Some("{brand.support_email}".to_owned()),
            mailto_subject_template: Some("Hi".to_owned()),
            mailto_body_template: None,
        },
    ];
    let evil_rendered = render_message(&evil_tpl, "en-AU", &evil_ctx, false);
    assert!(
        !evil_rendered.body_html.as_str().contains("<a "),
        "all injected links must be dropped: {}",
        evil_rendered.body_html.as_str()
    );
    assert_eq!(evil_rendered.buttons[0].href, None);
    assert_eq!(evil_rendered.buttons[1].href, None);
}

#[test]
fn w7_2_all_dynamic_ids_encoded_pql_escaped_and_js_guarded() {
    let mut ctx = ConsoleContext::for_role(RolePreset::SuperAdmin);
    ctx.permissions
        .insert("computer.uninstall_token".to_owned());
    ctx.permissions
        .insert("group.manage_enrolment_key".to_owned());
    let evil_id = "../tenant/reset?x=1";
    let encoded_evil = "..%2Ftenant%2Freset%3Fx%3D1";

    // 1. files.rs:152
    let files_html = render_files_list_page(
        &ctx,
        "",
        None,
        &[FileRow {
            sha256: evil_id.to_owned(),
            name: "bad.exe".to_owned(),
            publisher: "Unsigned".to_owned(),
            product: String::new(),
            version: String::new(),
            signed: false,
            first_seen: "now".to_owned(),
            prevalence: 1,
            global_state: "unknown".to_owned(),
            reputation: "Unknown".to_owned(),
        }],
    );
    assert!(
        files_html
            .as_str()
            .contains(&format!("href=\"/files/{encoded_evil}\""))
    );
    assert!(!files_html.as_str().contains("href=\"/files/../"));

    // 2. events.rs:182
    let events_html = render_events_page(
        &ctx,
        &EventsSearchView {
            rows: vec![ExecutionEventRow {
                id: evil_id.to_owned(),
                timestamp: "2026-12-06T10:00:00Z".to_owned(),
                computer: "WKSTN-1".to_owned(),
                user: "alex".to_owned(),
                decision: "block".to_owned(),
                mode: "enforce".to_owned(),
                file: "bad.exe".to_owned(),
                sha256: "00".repeat(32),
                publisher: "Unsigned".to_owned(),
                parent: "explorer.exe".to_owned(),
                rule: "Deny".to_owned(),
                policy_revision: "r1".to_owned(),
                command_line: None,
            }],
            ..EventsSearchView::default()
        },
    );
    assert!(
        events_html
            .as_str()
            .contains(&format!("href=\"/events/{encoded_evil}\""))
    );

    // 3. computers.rs (list, detail, unlock-token, groups, group detail, PQL escape, enrolment)
    let bad_computer = ComputerRow {
        id: evil_id.to_owned(),
        name: "WKSTN-1".to_owned(),
        tenant: "Acme".to_owned(),
        group: "Workstations".to_owned(),
        mode: "enforce".to_owned(),
        machine_type: "workstation".to_owned(),
        os_version: "Win11".to_owned(),
        agent_version: "1.0".to_owned(),
        connectivity: "online".to_owned(),
        last_checkin: "now".to_owned(),
        policy_sync: "In Sync".to_owned(),
        health_flags: Vec::new(),
        tags: Vec::new(),
        ip_address: "10.0.0.1".to_owned(),
        domain_ou: String::new(),
        blocks_24h: 0,
    };
    let comp_list = render_computers_list_page(
        &ctx,
        &ComputersListView {
            rows: vec![bad_computer.clone()],
            ..ComputersListView::default()
        },
    );
    assert!(
        comp_list
            .as_str()
            .contains(&format!("href=\"/computers/{encoded_evil}\""))
    );

    let comp_detail = render_computer_detail_page(
        &ctx,
        &ComputerDetailView {
            device: Some(DeviceFacts {
                name: "WKSTN-1".to_owned(),
                mode: "enforce".to_owned(),
                ..DeviceFacts::default()
            }),
            computer: bad_computer,
            active_tab: ComputerDetailTab::Overview,
            clock_skew: String::new(),
            maintenance_state: String::new(),
            effective_rules: Vec::new(),
            checkin_history: Vec::new(),
            commands: Vec::new(),
            records: Vec::new(),
        },
    );
    assert!(
        comp_detail
            .as_str()
            .contains(&format!("href=\"/computers/{encoded_evil}?tab=overview\""))
    );
    assert!(comp_detail.as_str().contains(&format!(
        "data-api-path=\"/api/v1/computers/{encoded_evil}/unlock-token\""
    )));

    let groups_html = render_groups_and_assignment_page(
        &ctx,
        &[GroupTreeNode {
            id: evil_id.to_owned(),
            name: "Grp".to_owned(),
            depth: 0,
            mode: "audit".to_owned(),
            member_count: 1,
            assigned_policy: "P".to_owned(),
        }],
        &[],
    );
    assert!(
        groups_html
            .as_str()
            .contains(&format!("href=\"/computers/groups/{encoded_evil}\""))
    );

    let pql_evil_group = "grp\" OR 1=1 \\";
    let group_detail = render_group_detail_page(
        &ctx,
        &GroupDetailView {
            id: pql_evil_group.to_owned(),
            name: "Grp".to_owned(),
            description: String::new(),
            mode: "audit".to_owned(),
            effective_mode: "audit".to_owned(),
            member_count: 1,
            current_count: 1,
            built_in: false,
            readiness_override: None,
            policies: vec![GroupPolicyRow {
                id: evil_id.to_owned(),
                name: "Pol".to_owned(),
                assigned: true,
                inherited_from: None,
                given: Some(1),
                published: Some(1),
                canary: None,
            }],
        },
    );
    let gd = group_detail.as_str();
    assert!(gd.contains(&format!("href=\"/policies/{encoded_evil}\"")));
    assert!(gd.contains("data-api-path=\"/api/v1/groups/grp%22%20OR%201%3D1%20%5C\""));
    assert!(gd.contains("href=\"/computers/enrolment?group=grp%22%20OR%201%3D1%20%5C\""));
    // PQL string literal escapes `"` -> `\"` and `\` -> `\\` before URL encoding.
    assert!(
        gd.contains("href=\"/computers?q=group%20%3D%20%22grp%5C%22%20OR%201%3D1%20%5C%5C%22\""),
        "expected escaped PQL query link in: {gd}"
    );

    let enrol_html = render_enrolment_page(
        &ctx,
        &EnrolmentView {
            codes: vec![EnrolmentCodeRow {
                hash: evil_id.to_owned(),
                group: "Grp".to_owned(),
                status: "active".to_owned(),
                uses: "0 of 1".to_owned(),
                expires_at: "now".to_owned(),
            }],
            ..EnrolmentView::default()
        },
    );
    assert!(enrol_html.as_str().contains(&format!(
        "data-api-path=\"/api/v1/enrolment-codes/{encoded_evil}\""
    )));

    // 4. policies.rs (list, editor submit/review/rules/rollback/publish, deployments)
    let bad_policy = PolicySummaryRow {
        id: evil_id.to_owned(),
        name: "Pol".to_owned(),
        scope: "tenant".to_owned(),
        mode_summary: "audit".to_owned(),
        latest_revision: 2,
        active_revision: 1,
        draft_state: "editing".to_owned(),
        lock_holder: None,
        pending_deploy: false,
        owner: "ops".to_owned(),
        review_due_count: 0,
        lint_status: "ok".to_owned(),
    };
    let pol_list = render_policies_list_page(&ctx, std::slice::from_ref(&bad_policy));
    assert!(
        pol_list
            .as_str()
            .contains(&format!("href=\"/policies/{encoded_evil}\""))
    );

    let pol_ed_editing = render_policy_editor_page(
        &ctx,
        &PolicyEditorView {
            policy: bad_policy.clone(),
            active_tab: "hash".to_owned(),
            requires_review: true,
            rules: Vec::new(),
            problems: Vec::new(),
            rule_counts: BTreeMap::new(),
            tester_result: None,
            revisions: vec![PolicyRevisionEntry {
                revision: 2,
                author: "ops".to_owned(),
                approvers: Vec::new(),
                reason: "r".to_owned(),
                ticket: None,
                source: "console".to_owned(),
            }],
            diff_items: Vec::new(),
        },
    );
    let pe = pol_ed_editing.as_str();
    assert!(pe.contains(&format!("href=\"/policies/{encoded_evil}?tab=hash\"")));
    assert!(pe.contains(&format!(
        "data-api-path=\"/api/v1/policies/{encoded_evil}/draft/submit\""
    )));
    assert!(pe.contains(&format!("data-api-path=\"/policies/{encoded_evil}/rules\"")));
    assert!(pe.contains(&format!(
        "data-api-path=\"/api/v1/policies/{encoded_evil}/rollback\""
    )));
    assert!(pe.contains(&format!(
        "data-api-path=\"/api/v1/policies/{encoded_evil}/publish\""
    )));

    let mut review_policy = bad_policy;
    review_policy.draft_state = "in_review".to_owned();
    let pol_ed_review = render_policy_editor_page(
        &ctx,
        &PolicyEditorView {
            policy: review_policy,
            active_tab: "hash".to_owned(),
            requires_review: true,
            rules: Vec::new(),
            problems: Vec::new(),
            rule_counts: BTreeMap::new(),
            tester_result: None,
            revisions: Vec::new(),
            diff_items: Vec::new(),
        },
    );
    assert!(pol_ed_review.as_str().contains(&format!(
        "data-api-path=\"/api/v1/policies/{encoded_evil}/draft/review\""
    )));

    let deps_html = render_deployments_and_feeds_page(
        &ctx,
        FeedSection::Deployments,
        &[],
        &[],
        &[],
        &[
            DeploymentRow {
                id: evil_id.to_owned(),
                policy_revision: "P r1".to_owned(),
                ring: "Canary".to_owned(),
                gate_state: "passing".to_owned(),
                progress_pct: 10,
                applied: String::new(),
                state: "in_progress".to_owned(),
            },
            DeploymentRow {
                id: evil_id.to_owned(),
                policy_revision: "P r2".to_owned(),
                ring: "Canary".to_owned(),
                gate_state: "paused".to_owned(),
                progress_pct: 10,
                applied: String::new(),
                state: "paused".to_owned(),
            },
        ],
    );
    let dh = deps_html.as_str();
    for action in ["pause", "resume", "advance", "abort"] {
        assert!(
            dh.contains(&format!(
                "data-api-path=\"/api/v1/deployments/{encoded_evil}/{action}\""
            )),
            "missing encoded deployment {action} path"
        );
    }

    // 5. settings.rs (tenant_id, session id, user id, binding id, pat id)
    let settings_html = render_settings_page(
        &ctx,
        &SettingsView {
            tenant_id: evil_id.to_owned(),
            tenant_name: "Acme".to_owned(),
            data_label: "OFFICIAL".to_owned(),
            sso_only: false,
            session_idle_minutes: 30,
            event_retention_days: 365,
            audit_retention_days: 2555,
            legal_hold_active: false,
            current_user_id: "self-id".to_owned(),
            current_user_mfa_enabled: false,
            users: vec![UserRoleRow {
                id: evil_id.to_owned(),
                username: "other".to_owned(),
                roles: vec!["Viewer".to_owned()],
                scope: "Acme".to_owned(),
                mfa_status: "TOTP Enrolled".to_owned(),
                state: "active".to_owned(),
                is_break_glass: false,
                mfa_enrolled: true,
            }],
            available_roles: Vec::new(),
            bindings: vec![palisade_console::pages::settings::RoleBindingRow {
                id: evil_id.to_owned(),
                principal: "other".to_owned(),
                role_name: "Viewer".to_owned(),
                scope: "Tenant".to_owned(),
            }],
            sessions_and_tokens: vec![SessionTokenRow {
                id_prefix: "sess".to_owned(),
                id: evil_id.to_owned(),
                kind: "session".to_owned(),
                principal: "admin".to_owned(),
                binding: "10.0.0.1".to_owned(),
                expires_at: "later".to_owned(),
            }],
            personal_tokens: vec![palisade_console::pages::settings::PersonalTokenRow {
                id: evil_id.to_owned(),
                name: "cli".to_owned(),
                redacted: "pal_pat_...1234".to_owned(),
                scopes: vec!["*:read".to_owned()],
                expires_at: "later".to_owned(),
                revoked: false,
            }],
            branding: BrandingConfig::default(),
            health_checks: Vec::new(),
        },
    );
    assert!(
        settings_html
            .as_str()
            .contains(&format!("data-api-path=\"/api/v1/tenants/{encoded_evil}\""))
    );
    assert!(settings_html.as_str().contains(&format!(
        "data-api-path=\"/api/v1/auth/sessions/{encoded_evil}\""
    )));
    assert!(
        settings_html
            .as_str()
            .contains(&format!("data-api-path=\"/api/v1/users/{encoded_evil}\""))
    );
    assert!(settings_html.as_str().contains(&format!(
        "data-api-path=\"/api/v1/rbac/bindings/{encoded_evil}\""
    )));
    assert!(
        settings_html
            .as_str()
            .contains(&format!("data-api-path=\"/api/v1/tokens/{encoded_evil}\""))
    );

    // 6. osquery.rs:309
    let osq_html = render_osquery_page(
        &ctx,
        &OsqueryView {
            recent: vec![LiveQueryRow {
                id: evil_id.to_owned(),
                name: "Q".to_owned(),
                targets: "all".to_owned(),
                progress: "1/1".to_owned(),
                status: "completed".to_owned(),
                created_by: "admin".to_owned(),
                created_at: "now".to_owned(),
            }],
            ..OsqueryView::default()
        },
    );
    assert!(
        osq_html
            .as_str()
            .contains(&format!("href=\"/osquery?query={encoded_evil}\""))
    );

    // 7. console.js guards data-api-path against dot-segments, backslashes, and control chars.
    assert!(CONSOLE_JS.contains("function isSafeSameOriginPath(path)"));
    assert!(CONSOLE_JS.contains("path.indexOf(\"\\\\\") !== -1"));
    assert!(CONSOLE_JS.contains("/[\\x00-\\x1f\\x7f]/.test(path)"));
    assert!(CONSOLE_JS.contains("/^(?:\\.|%2e){1,2}$/i.test(segments[i])"));
}
