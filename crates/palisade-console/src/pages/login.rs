//! Login, custom tenant banner with acknowledgement, TOTP MFA enrolment with
//! inline SVG QR code (`palisade_proto::pki::qr`), and step-up MFA pages (#130, #136, #148).

use serde::{Deserialize, Serialize};

use crate::html::{Element, Html, bidi_ltr_code, el, render_restricted_markdown, url_encode};
use crate::shell::{ConsoleContext, api_form, render_auth_shell, render_badge, render_qr_svg};

/// Configured SSO identity provider button rendered on the sign-in page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoProviderButton {
    /// Identity connection ID (`GET /api/v1/sso/{id}/login`).
    pub id: String,
    /// Human-readable provider name shown on the sign-in button.
    pub label: String,
    /// Protocol label (`oidc` or `saml`).
    pub protocol: String,
}

/// View model for the console sign-in page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginView {
    /// Whether everyone may sign in with a password. When false (`sso_only`) the
    /// form is still there, folded away as emergency access.
    pub local_login_enabled: bool,
    /// Whether OIDC SSO is configured.
    pub oidc_enabled: bool,
    /// Whether SAML 2.0 SSO is configured.
    pub saml_enabled: bool,
    /// Enabled SSO identity connections linking to `/api/v1/sso/{id}/login`.
    #[serde(default)]
    pub sso_providers: Vec<SsoProviderButton>,
    /// Optional generic authentication error message (never reveals user existence).
    pub error_message: Option<String>,
    /// Whether the user must also supply a 6-digit TOTP code on this form.
    pub require_totp_field: bool,
    /// Optional redirect path after successful login.
    pub next_path: Option<String>,
}

/// Renders the sign-in page with tenant branding, custom login banner + optional
/// acknowledgement checkbox, local/TOTP fields, and SSO buttons (#130, #136, #148).
#[must_use]
pub fn render_login_page(ctx: &ConsoleContext, view: &LoginView) -> Html {
    let mut card = el("div")
        .elem(el("h1").class("page-title").text(&ctx.t_args(
            "auth-sign-in-title",
            &[("product", &ctx.branding.product_name)],
        )))
        .elem(
            el("p")
                .class("page-subtitle")
                .text(&ctx.branding.organisation_name),
        );

    if let Some(err) = &view.error_message {
        card = card.elem(
            el("div")
                .class("card")
                .attr("role", "alert")
                .child(render_badge("Authentication Error", "danger"))
                .elem(el("p").text(err)),
        );
    }

    if ctx.branding.login_banner.enabled {
        let banner_body = render_restricted_markdown(&ctx.branding.login_banner.body);
        card = card.elem(
            el("section")
                .class("card")
                .attr("aria-label", "Security notice")
                .elem(
                    el("h2")
                        .class("card-title")
                        .text(&ctx.branding.login_banner.title),
                )
                .child(banner_body),
        );
    }

    if view.local_login_enabled {
        card = card.elem(password_form(ctx, view, "btn btn-primary"));
    }

    if !view.sso_providers.is_empty() {
        let mut sso_group = el("div").class("btn-group");
        for provider in &view.sso_providers {
            let label = if provider.label.trim().is_empty() {
                if provider.protocol.eq_ignore_ascii_case("saml") {
                    ctx.t("auth-sso-saml")
                } else {
                    ctx.t("auth-sso-oidc")
                }
            } else {
                format!("Sign in with {}", provider.label)
            };
            sso_group = sso_group.elem(
                el("a")
                    .class("btn")
                    .attr(
                        "href",
                        &format!("/api/v1/sso/{}/login", url_encode(&provider.id)),
                    )
                    .text(&label),
            );
        }
        card = card.elem(sso_group);
    } else if view.oidc_enabled || view.saml_enabled {
        card = card.elem(
            el("p")
                .class("hint")
                .text("Single sign-on is enabled; contact your administrator for your identity provider sign-in link."),
        );
    }

    // Break-glass administrators need a way in when the identity provider is
    // down. The page cannot say who is one, so everybody sees the form.
    if !view.local_login_enabled {
        card = card.elem(
            el("details")
                // Only a failed attempt with this form sets an error.
                .bool_attr("open", view.error_message.is_some())
                .elem(el("summary").text("Emergency access"))
                .elem(el("p").class("page-subtitle").text(
                    "For break-glass administrators when single sign-on is unavailable. \
                     Everyone else signs in with single sign-on.",
                ))
                .elem(password_form(ctx, view, "btn")),
        );
    }

    render_auth_shell(ctx, "Sign In", card.build())
}

/// The password and verification code form.
fn password_form(ctx: &ConsoleContext, view: &LoginView, submit_class: &str) -> Element {
    let mut form = el("form")
        .attr("method", "post")
        .attr("action", "/login")
        .elem(
            el("input")
                .attr("type", "hidden")
                .attr("name", "csrf_token")
                .attr("value", &ctx.csrf_token),
        )
        .opt_child(view.next_path.as_deref().map(|next| {
            el("input")
                .attr("type", "hidden")
                .attr("name", "next")
                .attr("value", next)
                .build()
        }))
        .elem(
            el("div")
                .elem(
                    el("label")
                        .attr("for", "login-username")
                        .text(&ctx.t("auth-username")),
                )
                .elem(
                    el("input")
                        .id("login-username")
                        .class("input")
                        .attr("type", "text")
                        .attr("name", "username")
                        .attr("autocomplete", "username")
                        .bool_attr("required", true),
                ),
        )
        .elem(
            el("div")
                .elem(
                    el("label")
                        .attr("for", "login-password")
                        .text(&ctx.t("auth-password")),
                )
                .elem(
                    el("input")
                        .id("login-password")
                        .class("input")
                        .attr("type", "password")
                        .attr("name", "password")
                        .attr("autocomplete", "current-password")
                        .bool_attr("required", true),
                ),
        );

    if view.require_totp_field {
        form = form.elem(
            el("div")
                .elem(
                    el("label")
                        .attr("for", "login-totp")
                        .text(&ctx.t("auth-totp-code")),
                )
                .elem(
                    el("input")
                        .id("login-totp")
                        .class("input")
                        .attr("type", "text")
                        .attr("name", "totp_code")
                        .attr("inputmode", "numeric")
                        .attr("autocomplete", "one-time-code")
                        .attr("pattern", "[0-9]{6}"),
                ),
        );
    }

    if ctx.branding.login_banner.enabled && ctx.branding.login_banner.require_acknowledgement {
        form = form.elem(
            el("label")
                .elem(
                    el("input")
                        .attr("type", "checkbox")
                        .attr("name", "banner_acknowledged")
                        .attr("value", "true")
                        .bool_attr("required", true),
                )
                .text(&format!(" {}", ctx.t("auth-banner-ack"))),
        );
    }

    form.elem(
        el("button")
            .class(submit_class)
            .attr("type", "submit")
            .text(&ctx.t("auth-sign-in-button")),
    )
}

/// View model for RFC 6238 TOTP MFA enrolment (#130, #229).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpEnrolmentView {
    /// Server-assigned pending MFA factor identifier returned by `/api/v1/auth/mfa/enrol`.
    #[serde(default)]
    pub factor_id: String,
    /// Account UPN or username being enrolled.
    pub account_name: String,
    /// Complete `otpauth://totp/...` URI encoded into an inline SVG QR code.
    pub otpauth_uri: String,
    /// Manual Base32 secret key shown in a bidi-isolated code block.
    pub secret_base32: String,
    /// Single-use recovery codes (optional).
    pub recovery_codes: Vec<String>,
}

/// Renders the TOTP enrolment page with a pure-Rust inline SVG QR code
/// generated via `palisade_proto::pki::qr::QrCode` (#130).
#[must_use]
pub fn render_totp_enrolment_page(ctx: &ConsoleContext, view: &TotpEnrolmentView) -> Html {
    let qr_block = match render_qr_svg(
        &view.otpauth_uri,
        &format!("TOTP enrolment QR code for {}", view.account_name),
    ) {
        Ok(svg) => el("div").class("qr-container").child(svg).build(),
        Err(_) => el("p")
            .text("QR code unavailable for this URI; enter the Base32 key manually.")
            .build(),
    };

    let mut card = el("div")
        .elem(
            el("h1")
                .class("page-title")
                .text(&ctx.t("auth-mfa-enrol-title")),
        )
        .elem(
            el("p")
                .class("page-subtitle")
                .text(&ctx.t("auth-mfa-scan-qr")),
        )
        .child(qr_block)
        .elem(
            el("p")
                .text("Manual setup key: ")
                .child(bidi_ltr_code(&view.secret_base32)),
        );

    if !view.recovery_codes.is_empty() {
        let mut ul = el("ul");
        for code in &view.recovery_codes {
            ul = ul.elem(el("li").child(bidi_ltr_code(code)));
        }
        card = card.elem(
            el("section")
                .class("card")
                .elem(el("h2").class("card-title").text("One-Time Recovery Codes"))
                .elem(ul),
        );
    }

    let verify_body = serde_json::json!({ "factor_id": view.factor_id }).to_string();
    card = card.elem(
        api_form("POST", "/api/v1/auth/mfa/verify", "MFA enabled")
            .attr("data-api-body", &verify_body)
            .attr("data-api-next", "/dashboard")
            .elem(
                el("label")
                    .attr("for", "enrol-totp-code")
                    .text(&ctx.t("auth-totp-code")),
            )
            .elem(
                el("input")
                    .id("enrol-totp-code")
                    .class("input")
                    .attr("type", "text")
                    .attr("name", "code")
                    .attr("inputmode", "numeric")
                    .attr("autocomplete", "one-time-code")
                    .attr("pattern", "[0-9]{6}")
                    .bool_attr("required", true),
            )
            .elem(
                el("button")
                    .class("btn btn-primary")
                    .attr("type", "submit")
                    .text("Verify & Enable MFA"),
            ),
    );

    render_auth_shell(ctx, "Enrol MFA", card.build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::RolePreset;

    fn sso_only_view(error_message: Option<&str>) -> LoginView {
        LoginView {
            local_login_enabled: false,
            oidc_enabled: true,
            sso_providers: vec![SsoProviderButton {
                id: "idp-1".to_owned(),
                label: "Corp".to_owned(),
                protocol: "oidc".to_owned(),
            }],
            error_message: error_message.map(str::to_owned),
            require_totp_field: true,
            next_path: Some("/events?q=\"><script>".to_owned()),
            ..LoginView::default()
        }
    }

    fn render(view: &LoginView) -> String {
        render_login_page(&ConsoleContext::for_role(RolePreset::SuperAdmin), view).into_string()
    }

    #[test]
    fn sso_only_keeps_a_folded_emergency_form_after_the_sso_buttons() {
        let page = render(&sso_only_view(None));
        let sso = page.find("/api/v1/sso/idp-1/login").unwrap();
        let details = page
            .find("<details><summary>Emergency access</summary>")
            .unwrap();
        let form = page
            .find("<form method=\"post\" action=\"/login\">")
            .unwrap();
        let end = page.find("</details>").unwrap();
        assert!(sso < details && details < form && form < end, "{page}");
        for id in ["login-username", "login-password", "login-totp"] {
            assert_eq!(page.matches(&format!("id=\"{id}\"")).count(), 1, "{id}");
            assert_eq!(page.matches(&format!("for=\"{id}\"")).count(), 1, "{id}");
        }
        assert!(page.contains("name=\"csrf_token\""));
        assert!(!page.contains("\"><script>"), "{page}");
        assert!(!page.contains(" style=") && !page.contains("<style"));
    }

    #[test]
    fn a_failed_emergency_sign_in_leaves_the_form_open() {
        let page = render(&sso_only_view(Some("Invalid username or password.")));
        assert!(
            page.contains("<details open><summary>Emergency access</summary>"),
            "{page}"
        );
        assert!(page.contains("role=\"alert\""));
    }

    #[test]
    fn the_form_is_not_folded_when_everyone_may_use_it() {
        let page = render(&LoginView {
            local_login_enabled: true,
            ..sso_only_view(None)
        });
        assert!(!page.contains("<details"), "{page}");
        assert_eq!(page.matches("action=\"/login\"").count(), 1);
    }
}
