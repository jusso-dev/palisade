//! Console & Tenant Settings: Tenant profile & security, Users/Roles/RBAC
//! bindings, Sessions & API Tokens, Privacy & Retention (ISM-1988 365-day
//! check), Branding & Localisation editor (#148), and Server Health (#137, #138).

use serde::{Deserialize, Serialize};

use crate::branding::BrandingConfig;
use crate::html::{Html, bidi_ltr_code, el, url_encode};
use crate::i18n::{LocaleCatalogue, TranslationLintReport};
use crate::shell::{
    ApiAction, ConsoleContext, api_form, form_field, render_api_button, render_app_shell,
    render_badge,
};

/// User & RBAC binding row (#131, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRoleRow {
    /// Username / email.
    pub username: String,
    /// Assigned role names.
    pub roles: Vec<String>,
    /// Tenant/group scope.
    pub scope: String,
    /// MFA status (`TOTP Enrolled`, `SSO MFA`, `Pending`).
    pub mfa_status: String,
    /// Account state (`active`, `disabled`).
    pub state: String,
}

/// Active console session or API token row (#130, #137).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTokenRow {
    /// Session or token ID prefix.
    pub id_prefix: String,
    /// Session ID used to revoke it.
    pub id: String,
    /// Kind (`session` or `api_token`).
    pub kind: String,
    /// Principal username or client name.
    pub principal: String,
    /// Bound IP / scope summary.
    pub binding: String,
    /// Expiry timestamp.
    pub expires_at: String,
}

/// Server health subsystem check (#138).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckRow {
    /// Subsystem name (e.g. `Postgres`, `Migrations`, `Job Runner`, `Agent mTLS`).
    pub component: String,
    /// Status (`ok`, `degraded`, `down`).
    pub status: String,
    /// Diagnostic detail.
    pub detail: String,
}

/// View model for the Settings page (#137, #138, #148, #228).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsView {
    /// Tenant ID used by the management API.
    pub tenant_id: String,
    /// Tenant display name.
    pub tenant_name: String,
    /// Data classification label.
    pub data_label: String,
    /// Whether SSO-only login is enforced.
    pub sso_only: bool,
    /// Idle session timeout in minutes.
    pub session_idle_minutes: u32,
    /// Execution event searchable retention in days (ISM-1988 warns below 365).
    pub event_retention_days: u32,
    /// Legal hold active flag.
    pub legal_hold_active: bool,
    /// Users and RBAC bindings.
    pub users: Vec<UserRoleRow>,
    /// Active sessions and API tokens.
    pub sessions_and_tokens: Vec<SessionTokenRow>,
    /// Current branding configuration being edited (#148).
    pub branding: BrandingConfig,
    /// Server health checks (#138).
    pub health_checks: Vec<HealthCheckRow>,
}

/// Renders the Console & Tenant Settings page including RBAC, Sessions/Tokens,
/// Privacy & Retention, Branding & Localisation editor (#148), and Server Health (#138).
#[must_use]
pub fn render_settings_page(ctx: &ConsoleContext, view: &SettingsView) -> Html {
    let header = el("div")
        .class("page-header")
        .elem(el("h1").class("page-title").text(&ctx.t("settings-title")));

    // Tenant Profile & Login Security
    let tenant_card = el("section")
        .class("card")
        .elem(
            el("div").class("card-header").elem(
                el("h2")
                    .class("card-title")
                    .text("Tenant Profile & Login Security"),
            ),
        )
        .elem(
            el("dl")
                .elem(el("dt").text("Tenant"))
                .elem(el("dd").text(&view.tenant_name))
                .elem(el("dt").text("Data Classification Label"))
                .elem(el("dd").child(render_badge(&view.data_label, "info")))
                .elem(el("dt").text("Authentication Policy"))
                .elem(el("dd").text(&format!(
                    "SSO-only: {} · Idle timeout: {} min",
                    if view.sso_only {
                        "Enabled"
                    } else {
                        "Off (Local + MFA)"
                    },
                    view.session_idle_minutes
                ))),
        )
        .opt_child(ctx.can("tenant.update").then(|| {
            api_form(
                "PATCH",
                &format!("/api/v1/tenants/{}", url_encode(&view.tenant_id)),
                "Tenant settings saved",
            )
            .child(form_field(
                "Display name",
                "display_name",
                &view.tenant_name,
                true,
            ))
            .child(form_field(
                "Data classification label",
                "settings.data_label",
                &view.data_label,
                false,
            ))
            .elem(
                el("label").text("Idle timeout (minutes, 5 to 480)").elem(
                    el("input")
                        .class("input")
                        .attr("type", "number")
                        .attr("name", "settings.idle_timeout_mins")
                        .attr("data-type", "int")
                        .attr("min", "5")
                        .attr("max", "480")
                        .attr("value", &view.session_idle_minutes.to_string()),
                ),
            )
            .elem(
                el("button")
                    .class("btn btn-primary")
                    .attr("type", "submit")
                    .text("Save Tenant Settings"),
            )
            .build()
        }));

    // Users & RBAC Matrix
    let mut u_rows = el("tbody");
    for u in &view.users {
        u_rows = u_rows.elem(
            el("tr")
                .elem(el("td").text(&u.username))
                .elem(el("td").text(&u.roles.join(", ")))
                .elem(el("td").text(&u.scope))
                .elem(el("td").child(render_badge(
                    &u.mfa_status,
                    if u.mfa_status == "TOTP Enrolled" {
                        "ok"
                    } else {
                        "warn"
                    },
                )))
                .elem(el("td").child(render_badge(&u.state, "neutral"))),
        );
    }
    let rbac_card = el("section")
        .class("card")
        .elem(
            el("div").class("card-header").elem(
                el("h2")
                    .class("card-title")
                    .text("Users, Roles & RBAC Bindings"),
            ),
        )
        .elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("User"))
                            .elem(el("th").text("Roles"))
                            .elem(el("th").text("Scope"))
                            .elem(el("th").text("MFA"))
                            .elem(el("th").text("State")),
                    ),
                )
                .elem(u_rows),
        )
        .opt_child(ctx.can("user.invite").then(|| {
            api_form("POST", "/api/v1/users", "User created")
                .elem(el("h3").class("card-title").text("Add a user"))
                .child(form_field("Username", "username", "", true))
                .child(form_field("Display name", "display_name", "", true))
                .child(form_field("Email", "email", "", true))
                .elem(
                    el("label")
                        .text("Initial password (14 characters or more)")
                        .elem(
                            el("input")
                                .class("input")
                                .attr("type", "password")
                                .attr("name", "password")
                                .attr("autocomplete", "new-password")
                                .attr("minlength", "14")
                                .bool_attr("required", true),
                        ),
                )
                .elem(
                    el("p")
                        .class("form-note")
                        .text("A new user has no access until a role is granted."),
                )
                .elem(
                    el("button")
                        .class("btn btn-primary")
                        .attr("type", "submit")
                        .text("Add user"),
                )
                .build()
        }));

    // Sessions & API Tokens
    let mut s_rows = el("tbody");
    for s in &view.sessions_and_tokens {
        s_rows = s_rows.elem(
            el("tr")
                .elem(el("td").child(bidi_ltr_code(&s.id_prefix)))
                .elem(el("td").child(render_badge(&s.kind, "info")))
                .elem(el("td").text(&s.principal))
                .elem(el("td").text(&s.binding))
                .elem(el("td").text(&s.expires_at))
                .elem(el("td").opt_child(render_api_button(
                    ctx,
                    "tenant.view",
                    &ApiAction {
                        label: "Revoke",
                        class: "btn btn-danger-quiet",
                        method: "DELETE",
                        path: &format!("/api/v1/auth/sessions/{}", url_encode(&s.id)),
                        body: "",
                        reason_field: None,
                        consequence: "Whoever uses this session is signed out at once.",
                        done: "Session revoked",
                    },
                ))),
        );
    }
    let sessions_card = el("section")
        .class("card")
        .elem(el("h2").class("card-title").text("Your Sessions"))
        .elem(el("table").class("data-table").elem(s_rows));

    // Privacy & Retention (#228)
    let retention_warning = (view.event_retention_days < 365).then(|| {
        el("p")
            .attr("role", "alert")
            .child(render_badge("ISM-1988 Warning", "warn"))
            .text(" Retention below 365 days does not meet Essential Eight / ISM-1988 12-month searchable log requirements.")
            .build()
    });
    let privacy_card = el("section")
        .class("card")
        .elem(
            el("h2")
                .class("card-title")
                .text(&ctx.t("settings-privacy-title")),
        )
        .elem(el("p").text(&format!(
            "Execution event retention: {} days · Admin audit retention: Forever · Legal hold: {}",
            view.event_retention_days,
            if view.legal_hold_active {
                "Active"
            } else {
                "Off"
            }
        )))
        .opt_child(retention_warning);

    // Branding & Localisation Editor (#148)
    let branding_errors = view.branding.validate();
    let mut lint_reports: Vec<TranslationLintReport> = Vec::new();
    for info in LocaleCatalogue::shipped_locales() {
        lint_reports.push(ctx.i18n.lint_locale(&info.id));
    }
    let mut loc_rows = el("tbody");
    for rep in &lint_reports {
        loc_rows = loc_rows.elem(
            el("tr")
                .elem(el("td").child(bidi_ltr_code(&rep.locale)))
                .elem(el("td").text(&format!(
                    "{}/{} ({}%)",
                    rep.translated_keys, rep.total_source_keys, rep.completion_percent
                )))
                .elem(el("td").text(&rep.missing_keys.len().to_string()))
                .elem(el("td").text(&rep.stale_keys.len().to_string())),
        );
    }

    let branding_status = if branding_errors.is_empty() {
        render_badge("WCAG AA Contrast & Branding Valid", "ok")
    } else {
        render_badge(
            &format!("{} Branding Validation Issues", branding_errors.len()),
            "danger",
        )
    };

    let branding_card = el("section")
        .id("branding")
        .class("card")
        .elem(
            el("div")
                .class("card-header")
                .elem(
                    el("h2")
                        .class("card-title")
                        .text(&ctx.t("settings-branding-title")),
                )
                .child(branding_status),
        )
        .elem(el("p").text(&format!(
            "Product name: {} · Organisation: {} · Default locale: {} · Accent: {} on {}",
            view.branding.product_name,
            view.branding.organisation_name,
            view.branding.default_locale,
            view.branding.colours.accent.foreground,
            view.branding.colours.accent.background
        )))
        .elem(
            el("table")
                .class("data-table")
                .elem(
                    el("thead").elem(
                        el("tr")
                            .elem(el("th").text("Locale"))
                            .elem(el("th").text("Completion"))
                            .elem(el("th").text("Fallback Keys"))
                            .elem(el("th").text("Stale Keys")),
                    ),
                )
                .elem(loc_rows),
        )
        .opt_child(ctx.can("branding.manage").then(|| {
            api_form("PUT", "/api/v1/branding", "Branding saved")
                .attr(
                    "data-api-body",
                    &serde_json::to_string(&view.branding).unwrap_or_default(),
                )
                .child(form_field(
                    "Product name",
                    "product_name",
                    &view.branding.product_name,
                    true,
                ))
                .child(form_field(
                    "Organisation name",
                    "organisation_name",
                    &view.branding.organisation_name,
                    true,
                ))
                .elem(
                    el("button")
                        .class("btn btn-primary")
                        .attr("type", "submit")
                        .text("Save Branding"),
                )
                .build()
        }));

    // Server Health (#138)
    let mut h_rows = el("tbody");
    for h in &view.health_checks {
        let tone = match h.status.as_str() {
            "ok" => "ok",
            "degraded" => "warn",
            _ => "danger",
        };
        h_rows = h_rows.elem(
            el("tr")
                .elem(el("td").text(&h.component))
                .elem(el("td").child(render_badge(&h.status, tone)))
                .elem(el("td").text(&h.detail)),
        );
    }
    let health_card = el("section")
        .id("health")
        .class("card")
        .elem(
            el("h2")
                .class("card-title")
                .text(&ctx.t("settings-health-title")),
        )
        .elem(el("table").class("data-table").elem(h_rows));

    let content = Html::join(&[
        header.build(),
        el("div")
            .class("two-col")
            .elem(tenant_card)
            .elem(privacy_card)
            .build(),
        rbac_card.build(),
        sessions_card.build(),
        branding_card.build(),
        health_card.build(),
    ]);

    render_app_shell(ctx, &ctx.t("settings-title"), content)
}
