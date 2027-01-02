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
    /// User UUIDv7 for row actions (empty when omitted by synthetic views).
    #[serde(default)]
    pub id: String,
    /// Username / email.
    pub username: String,
    /// Assigned role names.
    pub roles: Vec<String>,
    /// Tenant/group scope.
    pub scope: String,
    /// MFA status (`TOTP Enrolled`, `SSO MFA`, `Not enrolled`, `Pending`).
    pub mfa_status: String,
    /// Account state (`active`, `disabled`, `locked`).
    pub state: String,
    /// Whether this account is a protected break-glass administrator.
    #[serde(default)]
    pub is_break_glass: bool,
    /// Whether this account currently has a verified TOTP factor.
    #[serde(default)]
    pub mfa_enrolled: bool,
}

/// Selectable RBAC role option for binding assignment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleOption {
    /// Role ID (`builtin:...` or custom UUIDv7).
    pub id: String,
    /// Human-readable role name.
    pub name: String,
}

/// Active RBAC role binding row rendered in the Settings RBAC section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBindingRow {
    /// Binding UUIDv7.
    pub id: String,
    /// Bound principal display name or username.
    pub principal: String,
    /// Assigned role name.
    pub role_name: String,
    /// Scope label (e.g. `Tenant`, `Tenant + Descendants`).
    pub scope: String,
}

/// Personal Access Token row for the current signed-in user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalTokenRow {
    /// Token UUIDv7.
    pub id: String,
    /// Operator-chosen token label.
    pub name: String,
    /// Redacted token prefix/suffix preview.
    pub redacted: String,
    /// Granted scope strings.
    pub scopes: Vec<String>,
    /// Expiry timestamp string.
    pub expires_at: String,
    /// Whether the token has already been revoked.
    pub revoked: bool,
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
    /// Admin audit retention in days (minimum 2555 = 7 years).
    #[serde(default)]
    pub audit_retention_days: u32,
    /// Legal hold active flag.
    pub legal_hold_active: bool,
    /// Currently signed-in user ID (prevents self-disable/self-delete buttons).
    #[serde(default)]
    pub current_user_id: String,
    /// Whether the currently signed-in user has a verified TOTP factor.
    #[serde(default)]
    pub current_user_mfa_enabled: bool,
    /// Users and RBAC bindings.
    pub users: Vec<UserRoleRow>,
    /// Roles available for binding grants in the acting tenant.
    #[serde(default)]
    pub available_roles: Vec<RoleOption>,
    /// Active role bindings in the acting tenant.
    #[serde(default)]
    pub bindings: Vec<RoleBindingRow>,
    /// Active sessions and API tokens.
    pub sessions_and_tokens: Vec<SessionTokenRow>,
    /// Personal access tokens owned by the current signed-in user.
    #[serde(default)]
    pub personal_tokens: Vec<PersonalTokenRow>,
    /// Current branding configuration being edited (#148).
    pub branding: BrandingConfig,
    /// Server health checks (#138).
    pub health_checks: Vec<HealthCheckRow>,
}

/// Renders the Console & Tenant Settings page including Account Security,
/// RBAC, Sessions/Personal Access Tokens, Privacy & Retention, Branding &
/// Localisation editor (#148), and Server Health (#138).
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

    // Privacy & Retention (#228)
    let audit_days = view.audit_retention_days.max(2555);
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
            "Execution event retention: {} days · Admin audit retention: {} days · Legal hold: {}",
            view.event_retention_days,
            audit_days,
            if view.legal_hold_active {
                "Active"
            } else {
                "Off"
            }
        )))
        .opt_child(retention_warning)
        .opt_child(ctx.can("instance.settings_manage").then(|| {
            api_form(
                "PUT",
                "/api/v1/settings/retention",
                "Retention settings saved",
            )
            .attr(
                "data-api-body",
                r#"{"approvals_days":365,"inventory_days":180,"immutable_archive":true}"#,
            )
            .elem(
                el("label")
                    .text("Execution event retention (days, 90 to 3650)")
                    .elem(
                        el("input")
                            .class("input")
                            .attr("type", "number")
                            .attr("name", "events_days")
                            .attr("data-type", "int")
                            .attr("min", "90")
                            .attr("max", "3650")
                            .attr("value", &view.event_retention_days.to_string()),
                    ),
            )
            .elem(
                el("label")
                    .text("Admin audit retention (days, minimum 2555)")
                    .elem(
                        el("input")
                            .class("input")
                            .attr("type", "number")
                            .attr("name", "audit_days")
                            .attr("data-type", "int")
                            .attr("min", "2555")
                            .attr("value", &audit_days.to_string()),
                    ),
            )
            .elem(
                el("button")
                    .class("btn btn-primary")
                    .attr("type", "submit")
                    .text("Save Retention Policy"),
            )
            .build()
        }));

    // Account Security (Self-service TOTP MFA enrolment & password rotation)
    let mfa_badge = if view.current_user_mfa_enabled {
        render_badge("Authenticator active", "ok")
    } else {
        render_badge("Authenticator not set up", "warn")
    };
    let account_security_card = el("section")
        .id("account-security")
        .class("card")
        .elem(
            el("div")
                .class("card-header")
                .elem(el("h2").class("card-title").text("Account Security"))
                .child(mfa_badge),
        )
        .elem(
            el("p")
                .class("form-note")
                .text("Protect your console account with a TOTP authenticator app and rotate your passphrase regularly."),
        )
        .elem(
            el("form")
                .class("inline-form")
                .attr("method", "post")
                .attr("action", "/mfa/enrol")
                .elem(
                    el("input")
                        .attr("type", "hidden")
                        .attr("name", "csrf_token")
                        .attr("value", &ctx.csrf_token),
                )
                .elem(
                    el("button")
                        .class("btn btn-primary")
                        .attr("type", "submit")
                        .text(if view.current_user_mfa_enabled {
                            "Add TOTP Authenticator"
                        } else {
                            "Enrol TOTP MFA"
                        }),
                ),
        )
        .elem(
            api_form("POST", "/api/v1/auth/password", "Password updated")
                .elem(el("h3").class("card-title").text("Change password"))
                .elem(
                    el("label").text("Current password").elem(
                        el("input")
                            .class("input")
                            .attr("type", "password")
                            .attr("name", "current_password")
                            .attr("autocomplete", "current-password")
                            .bool_attr("required", true),
                    ),
                )
                .elem(
                    el("label")
                        .text("New password (14 characters or more)")
                        .elem(
                            el("input")
                                .class("input")
                                .attr("type", "password")
                                .attr("name", "new_password")
                                .attr("autocomplete", "new-password")
                                .attr("minlength", "14")
                                .bool_attr("required", true),
                        ),
                )
                .elem(
                    el("button")
                        .class("btn btn-primary")
                        .attr("type", "submit")
                        .text("Update password"),
                ),
        );

    // Users & RBAC Matrix
    let show_user_actions =
        ctx.can("user.disable") || ctx.can("user.reset_mfa") || ctx.can("user.delete");
    let mut u_rows = el("tbody");
    for u in &view.users {
        let is_self = !u.id.is_empty() && u.id == view.current_user_id;
        let encoded_uid = url_encode(&u.id);
        let mut row = el("tr")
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
            .elem(el("td").child(render_badge(
                &u.state,
                if u.state == "active" { "ok" } else { "neutral" },
            )));
        if show_user_actions {
            let mut actions = el("td");
            if !u.id.is_empty() {
                if !u.is_break_glass && !is_self {
                    let (label, body, consequence, done) = if u.state == "active" {
                        (
                            "Disable",
                            r#"{"status":"disabled"}"#,
                            "This user will be signed out immediately and their personal tokens revoked.",
                            "User disabled",
                        )
                    } else {
                        (
                            "Enable",
                            r#"{"status":"active"}"#,
                            "This user will be able to sign in again.",
                            "User enabled",
                        )
                    };
                    actions = actions.opt_child(render_api_button(
                        ctx,
                        "user.disable",
                        &ApiAction {
                            label,
                            class: "btn btn-danger-quiet",
                            method: "PATCH",
                            path: &format!("/api/v1/users/{encoded_uid}"),
                            body,
                            reason_field: None,
                            consequence,
                            done,
                        },
                    ));
                }
                if u.mfa_enrolled {
                    actions = actions.opt_child(render_api_button(
                        ctx,
                        "user.reset_mfa",
                        &ApiAction {
                            label: "Reset MFA",
                            class: "btn btn-danger-quiet",
                            method: "POST",
                            path: &format!("/api/v1/users/{encoded_uid}/mfa/reset"),
                            body: "{}",
                            reason_field: None,
                            consequence: "All TOTP factors are removed and active sessions revoked.",
                            done: "MFA reset",
                        },
                    ));
                }
                if !u.is_break_glass && !is_self {
                    actions = actions.opt_child(render_api_button(
                        ctx,
                        "user.delete",
                        &ApiAction {
                            label: "Delete",
                            class: "btn btn-danger-quiet",
                            method: "DELETE",
                            path: &format!("/api/v1/users/{encoded_uid}"),
                            body: "",
                            reason_field: None,
                            consequence: "This account, its role bindings, sessions, and personal tokens will be removed.",
                            done: "User deleted",
                        },
                    ));
                }
            }
            row = row.elem(actions);
        }
        u_rows = u_rows.elem(row);
    }

    let mut u_head_tr = el("tr")
        .elem(el("th").text("User"))
        .elem(el("th").text("Roles"))
        .elem(el("th").text("Scope"))
        .elem(el("th").text("MFA"))
        .elem(el("th").text("State"));
    if show_user_actions {
        u_head_tr = u_head_tr.elem(el("th").text("Actions"));
    }

    let bindings_section = (ctx.can("role_binding.view") && !view.bindings.is_empty()).then(|| {
        let mut b_rows = el("tbody");
        for b in &view.bindings {
            b_rows = b_rows.elem(
                el("tr")
                    .elem(el("td").text(&b.principal))
                    .elem(el("td").text(&b.role_name))
                    .elem(el("td").text(&b.scope))
                    .elem(el("td").opt_child(render_api_button(
                        ctx,
                        "role_binding.manage",
                        &ApiAction {
                            label: "Revoke",
                            class: "btn btn-danger-quiet",
                            method: "DELETE",
                            path: &format!("/api/v1/rbac/bindings/{}", url_encode(&b.id)),
                            body: "",
                            reason_field: None,
                            consequence: "This role binding is removed immediately.",
                            done: "Role binding revoked",
                        },
                    ))),
            );
        }
        el("div")
            .elem(el("h3").class("card-title").text("Active Role Bindings"))
            .elem(
                el("div").class("table-wrap").elem(
                    el("table")
                        .class("data-table")
                        .elem(
                            el("thead").elem(
                                el("tr")
                                    .elem(el("th").text("Principal"))
                                    .elem(el("th").text("Role"))
                                    .elem(el("th").text("Scope"))
                                    .elem(el("th").text("Action")),
                            ),
                        )
                        .elem(b_rows),
                ),
            )
            .build()
    });

    let grant_binding_form = (ctx.can("role_binding.manage")
        && !view.available_roles.is_empty()
        && view.users.iter().any(|u| !u.id.is_empty()))
    .then(|| {
        let mut user_select = el("select")
            .class("input")
            .attr("name", "principal_id")
            .bool_attr("required", true);
        for u in view.users.iter().filter(|u| !u.id.is_empty()) {
            user_select = user_select.elem(el("option").attr("value", &u.id).text(&u.username));
        }
        let mut role_select = el("select")
            .class("input")
            .attr("name", "role_id")
            .bool_attr("required", true);
        for r in &view.available_roles {
            role_select = role_select.elem(el("option").attr("value", &r.id).text(&r.name));
        }
        api_form("POST", "/api/v1/rbac/bindings", "Role granted")
            .elem(el("h3").class("card-title").text("Grant a role"))
            .elem(el("label").text("User").elem(user_select))
            .elem(el("label").text("Role").elem(role_select))
            .elem(
                el("button")
                    .class("btn btn-primary")
                    .attr("type", "submit")
                    .text("Grant role"),
            )
            .build()
    });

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
            el("div").class("table-wrap").elem(
                el("table")
                    .class("data-table")
                    .elem(el("thead").elem(u_head_tr))
                    .elem(u_rows),
            ),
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
        }))
        .opt_child(grant_binding_form)
        .opt_child(bindings_section);

    // Sessions & Personal Access Tokens
    let mut s_rows = el("tbody");
    for s in &view.sessions_and_tokens {
        s_rows = s_rows.elem(
            el("tr")
                .elem(el("td").class("nowrap").child(bidi_ltr_code(&s.id_prefix)))
                .elem(el("td").child(render_badge(&s.kind, "info")))
                .elem(el("td").text(&s.principal))
                .elem(el("td").class("nowrap").text(&s.binding))
                .elem(el("td").class("nowrap").text(&s.expires_at))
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

    let mut pat_rows = el("tbody");
    for p in &view.personal_tokens {
        pat_rows = pat_rows.elem(
            el("tr")
                .elem(el("td").text(&p.name))
                .elem(el("td").class("nowrap").child(bidi_ltr_code(&p.redacted)))
                .elem(el("td").text(&p.scopes.join(", ")))
                .elem(el("td").class("nowrap").text(&p.expires_at))
                .elem(el("td").child(render_badge(
                    if p.revoked { "revoked" } else { "active" },
                    if p.revoked { "neutral" } else { "ok" },
                )))
                .elem(el("td").opt_child((!p.revoked).then(|| {
                    render_api_button(
                        ctx,
                        "api.use",
                        &ApiAction {
                            label: "Revoke",
                            class: "btn btn-danger-quiet",
                            method: "DELETE",
                            path: &format!("/api/v1/tokens/{}", url_encode(&p.id)),
                            body: "",
                            reason_field: None,
                            consequence: "Any script or CLI using this token will stop working immediately.",
                            done: "Token revoked",
                        },
                    )
                }).flatten())),
        );
    }

    let pat_create_form = ctx.can("api_client.manage_own").then(|| {
        let mut scope_fieldset = el("fieldset").elem(el("legend").text("Token scopes"));
        for (scope, label, checked) in [
            ("*:read", "Read all resources (*:read)", true),
            (
                "computer:full",
                "Manage computers & enrolment (computer:full)",
                false,
            ),
            (
                "group:full",
                "Manage groups & enrolment codes (group:full)",
                false,
            ),
            ("policy:full", "Manage policies (policy:full)", false),
            ("rule:full", "Manage rules & hashes (rule:full)", false),
            (
                "approval:full",
                "Manage approvals & overrides (approval:full)",
                false,
            ),
        ] {
            scope_fieldset = scope_fieldset.elem(
                el("label")
                    .elem(
                        el("input")
                            .attr("type", "checkbox")
                            .attr("name", "scopes")
                            .attr("data-type", "list")
                            .attr("value", scope)
                            .bool_attr("checked", checked),
                    )
                    .text(&format!(" {label}")),
            );
        }
        el("div")
            .elem(
                api_form("POST", "/api/v1/tokens", "Personal access token created")
                    .attr("data-api-result", "new-pat-token")
                    .attr("data-api-result-field", "token")
                    .elem(
                        el("h3")
                            .class("card-title")
                            .text("Create Personal Access Token"),
                    )
                    .child(form_field("Token name", "name", "", true))
                    .elem(
                        el("label").text("Expires in (days, 1 to 365)").elem(
                            el("input")
                                .class("input")
                                .attr("type", "number")
                                .attr("name", "expires_in_days")
                                .attr("data-type", "int")
                                .attr("min", "1")
                                .attr("max", "365")
                                .attr("value", "90"),
                        ),
                    )
                    .elem(scope_fieldset)
                    .elem(
                        el("button")
                            .class("btn btn-primary")
                            .attr("type", "submit")
                            .text("Create token"),
                    ),
            )
            .elem(
                el("p")
                    .bool_attr("hidden", true)
                    .text("Token (shown once — copy now): ")
                    .elem(el("code").id("new-pat-token").attr("dir", "ltr"))
                    .text(" ")
                    .elem(
                        el("button")
                            .class("btn")
                            .attr("type", "button")
                            .attr("data-copy", "new-pat-token")
                            .text("Copy"),
                    ),
            )
            .build()
    });

    let sessions_card = el("section")
        .class("card")
        .elem(
            el("h2")
                .class("card-title")
                .text("Your Sessions & Personal Access Tokens"),
        )
        .elem(
            el("div").class("table-wrap").elem(
                el("table")
                    .class("data-table")
                    .elem(
                        el("thead").elem(
                            el("tr")
                                .elem(el("th").text("ID"))
                                .elem(el("th").text("Kind"))
                                .elem(el("th").text("Principal"))
                                .elem(el("th").text("Binding"))
                                .elem(el("th").text("Expires"))
                                .elem(el("th").text("Action")),
                        ),
                    )
                    .elem(s_rows),
            ),
        )
        .opt_child((!view.personal_tokens.is_empty()).then(|| {
            el("div")
                .elem(
                    el("h3")
                        .class("card-title")
                        .text("Your Personal Access Tokens"),
                )
                .elem(
                    el("div").class("table-wrap").elem(
                        el("table")
                            .class("data-table")
                            .elem(
                                el("thead").elem(
                                    el("tr")
                                        .elem(el("th").text("Name"))
                                        .elem(el("th").text("Token"))
                                        .elem(el("th").text("Scopes"))
                                        .elem(el("th").text("Expires"))
                                        .elem(el("th").text("State"))
                                        .elem(el("th").text("Action")),
                                ),
                            )
                            .elem(pat_rows),
                    ),
                )
                .build()
        }))
        .opt_child(pat_create_form);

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
                .elem(el("td").class("nowrap").child(bidi_ltr_code(&rep.locale)))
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
            el("div").class("table-wrap").elem(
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
            ),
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
        .elem(
            el("div")
                .class("table-wrap")
                .elem(el("table").class("data-table").elem(h_rows)),
        );

    let content = Html::join(&[
        header.build(),
        el("div")
            .class("two-col")
            .elem(tenant_card)
            .elem(privacy_card)
            .build(),
        account_security_card.build(),
        rbac_card.build(),
        sessions_card.build(),
        branding_card.build(),
        health_card.build(),
    ]);

    render_app_shell(ctx, &ctx.t("settings-title"), content)
}
