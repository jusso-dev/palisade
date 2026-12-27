//! Comprehensive unit & rendering tests for `palisade-console`
//! (#136, #137, #147, #148).

use std::collections::BTreeMap;

use palisade_console::assets::{AssetRegistry, CONSOLE_CSS, CONSOLE_JS};
use palisade_console::branding::{
    BrandingConfig, BrandingOverride, ColourPair, LoginBannerConfig, contrast_ratio,
    is_valid_asset_uri, meets_wcag_aa,
};
use palisade_console::html::{
    el, render_restricted_markdown, sanitize_asset_src, sanitize_href, sanitize_srcset,
};
use palisade_console::i18n::{
    LocaleCatalogue, TextDirection, fallback_chain, format_bytes, format_number,
    format_relative_seconds, format_timestamp, text_direction_for_locale,
};
use palisade_console::messages::{
    ActionButton, BannerConfig, ButtonKind, EscapeContext, LocalisedMessageCopy, MessageTemplate,
    MessageType, PreviewScenario, RuleMessageOverride, VariableContext, lint_template,
    render_message, render_template,
};
use palisade_console::pages::approvals::{
    ApprovalQueueTab, ApprovalRequestRow, ApprovalsSection, ApprovalsView, ExceptionOverrideRow,
    render_approvals_page,
};
use palisade_console::pages::computers::{
    AssignmentRuleRow, ComputerDetailTab, ComputerDetailView, ComputerRow, ComputersListView,
    EffectiveRuleEntry, GroupTreeNode, render_computer_detail_page, render_computers_list_page,
    render_groups_and_assignment_page,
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
use palisade_console::pages::policies::{
    BlocklistFeedRow, DeploymentRow, FeedSection, MessageDesignerView, PendingDeployRow,
    PolicyDiffItem, PolicyEditorView, PolicyProblem, PolicyRevisionEntry, PolicyRuleRow,
    PolicySummaryRow, PolicyTesterResult, RuleGroupRow, render_deployments_and_feeds_page,
    render_message_designer_page, render_policies_list_page, render_policy_editor_page,
};
use palisade_console::pages::settings::{
    HealthCheckRow, SessionTokenRow, SettingsView, UserRoleRow, render_settings_page,
};
use palisade_console::shell::{ConsoleContext, ConsoleTheme, RolePreset, visible_nav_groups};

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
                legal_hold_active: false,
                users: vec![UserRoleRow {
                    username: "admin@example.com".to_owned(),
                    roles: vec!["Super Admin".to_owned()],
                    scope: "Acme Australia".to_owned(),
                    mfa_status: "TOTP Enrolled".to_owned(),
                    state: "active".to_owned(),
                }],
                sessions_and_tokens: vec![SessionTokenRow {
                    id_prefix: "sess_9f2a".to_owned(),
                    id: "sess_9f2a77".to_owned(),
                    kind: "session".to_owned(),
                    principal: "admin@example.com".to_owned(),
                    binding: "IP /24".to_owned(),
                    expires_at: "2026-12-06 22:00".to_owned(),
                }],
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
