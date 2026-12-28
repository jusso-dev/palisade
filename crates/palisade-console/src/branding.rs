//! Tenant and computer-group branding configuration, inheritance, asset URI
//! validation, and WCAG 2.1/2.2 AA colour contrast checking (#148).

use serde::{Deserialize, Serialize};

/// Maximum allowed length for a tenant custom `product_name` (#148).
pub const MAX_PRODUCT_NAME_CHARS: usize = 40;

/// Maximum allowed length for `organisation_name`.
pub const MAX_ORGANISATION_NAME_CHARS: usize = 120;

/// Maximum allowed length for `support.support_phone`.
pub const MAX_SUPPORT_PHONE_CHARS: usize = 40;

/// Maximum allowed length for `support.support_hours`.
pub const MAX_SUPPORT_HOURS_CHARS: usize = 120;

/// Maximum allowed length for `login_banner.title`.
pub const MAX_LOGIN_BANNER_TITLE_CHARS: usize = 160;

/// Maximum allowed length for `email.footer_text`.
pub const MAX_EMAIL_FOOTER_CHARS: usize = 500;

/// Maximum allowed length for `email.sender_display_name`.
pub const MAX_SENDER_DISPLAY_NAME_CHARS: usize = 80;

/// Maximum allowed length for `default_locale` (BCP-47 tag).
pub const MAX_LOCALE_CHARS: usize = 35;

/// Maximum allowed logo asset payload size in bytes (256 KiB per #148).
pub const MAX_LOGO_BYTES: usize = 256 * 1024;

/// WCAG 2.1 / 2.2 AA minimum contrast ratio for normal text (4.5:1).
pub const WCAG_AA_NORMAL_RATIO: f64 = 4.5;

/// WCAG 2.1 / 2.2 AA minimum contrast ratio for large text / UI components (3.0:1).
pub const WCAG_AA_LARGE_RATIO: f64 = 3.0;

/// Parsed sRGB colour (`0..=255` per channel).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbColor {
    /// Red channel.
    pub r: u8,
    /// Green channel.
    pub g: u8,
    /// Blue channel.
    pub b: u8,
}

/// Parses a `#RRGGBB` hex colour string into an [`RgbColor`].
#[must_use]
pub fn parse_hex_color(hex: &str) -> Option<RgbColor> {
    let raw = hex.trim().strip_prefix('#')?;
    if raw.len() != 6 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
    let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
    let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
    Some(RgbColor { r, g, b })
}

/// Computes the WCAG 2.1 relative luminance (`0.0..=1.0`) of an sRGB colour.
#[must_use]
pub fn relative_luminance(c: RgbColor) -> f64 {
    fn channel(v: u8) -> f64 {
        let srgb = f64::from(v) / 255.0;
        if srgb <= 0.03928 {
            srgb / 12.92
        } else {
            ((srgb + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b)
}

/// Computes the WCAG 2.1 contrast ratio (`1.0..=21.0`) between two `#RRGGBB` colours.
///
/// Returns `None` if either colour is not a valid `#RRGGBB` hex string.
#[must_use]
pub fn contrast_ratio(fg_hex: &str, bg_hex: &str) -> Option<f64> {
    let fg = parse_hex_color(fg_hex)?;
    let bg = parse_hex_color(bg_hex)?;
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (bright, dark) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    Some((bright + 0.05) / (dark + 0.05))
}

/// Returns `true` if `fg_hex` on `bg_hex` meets WCAG AA contrast (`>= 4.5:1`).
#[must_use]
pub fn meets_wcag_aa(fg_hex: &str, bg_hex: &str) -> bool {
    contrast_ratio(fg_hex, bg_hex).is_some_and(|r| r >= WCAG_AA_NORMAL_RATIO)
}

/// Returns `true` if `fg_hex` on `bg_hex` meets WCAG AA large-text contrast (`>= 3.0:1`).
#[must_use]
pub fn meets_wcag_aa_large(fg_hex: &str, bg_hex: &str) -> bool {
    contrast_ratio(fg_hex, bg_hex).is_some_and(|r| r >= WCAG_AA_LARGE_RATIO)
}

/// Validates a branding asset URI (logo, tray icon, favicon).
///
/// Permits `/assets/...` paths (without `..`, `\`, `?`, `#`, or whitespace) and
/// `https://` URLs. Rejects arbitrary same-origin routes, `javascript:`,
/// `data:`, `file:`, `vbscript:`, protocol-relative `//` or `/\`, and control chars.
#[must_use]
pub fn is_valid_asset_uri(uri: &str) -> bool {
    crate::html::sanitize_asset_src(uri).is_some()
}

/// Validates a support URL (`https://` only, strict host, no whitespace/control chars).
#[must_use]
pub fn is_valid_support_url(url: &str) -> bool {
    crate::html::is_valid_https_url(url)
}

/// Validates a support email address (strict single address without `mailto:`
/// parameter delimiters `?`, `&`, `#`, `,`, `;`, whitespace, or control chars).
#[must_use]
pub fn is_valid_email(email: &str) -> bool {
    if email.chars().any(char::is_control) {
        return false;
    }
    let trimmed = email.trim();
    if trimmed.is_empty() || trimmed.len() > 254 || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let mut parts = trimmed.split('@');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), Some(domain), None) => {
            if local.is_empty()
                || local.len() > 64
                || local.starts_with('.')
                || local.ends_with('.')
                || local.contains("..")
            {
                return false;
            }
            let local_ok = local.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'$'
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'='
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'{'
                            | b'|'
                            | b'}'
                            | b'~'
                            | b'.'
                    )
            });
            local_ok && domain.contains('.') && crate::html::is_valid_ldh_hostname(domain)
        }
        _ => false,
    }
}

/// Colour pair (foreground + background) checked against WCAG AA.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColourPair {
    /// Background colour in `#RRGGBB` format.
    pub background: String,
    /// Foreground / text colour in `#RRGGBB` format.
    pub foreground: String,
}

impl ColourPair {
    /// Creates a new [`ColourPair`].
    #[must_use]
    pub fn new(background: impl Into<String>, foreground: impl Into<String>) -> Self {
        Self {
            background: background.into(),
            foreground: foreground.into(),
        }
    }

    /// Returns the WCAG contrast ratio if both hex codes are valid.
    #[must_use]
    pub fn contrast_ratio(&self) -> Option<f64> {
        contrast_ratio(&self.foreground, &self.background)
    }

    /// Returns `true` if this pair passes WCAG AA (`>= 4.5:1`).
    #[must_use]
    pub fn meets_wcag_aa(&self) -> bool {
        meets_wcag_aa(&self.foreground, &self.background)
    }
}

/// Branding colours for the console accent and default endpoint message banners.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandingColours {
    /// Primary console accent colour pair (accent background + button text).
    pub accent: ColourPair,
    /// Default block dialog banner colour pair (red semantics).
    pub block_banner: ColourPair,
    /// Default prompt dialog banner colour pair (amber semantics).
    pub prompt_banner: ColourPair,
    /// Default elevation dialog banner colour pair (blue semantics).
    pub elevation_banner: ColourPair,
    /// Default approved notification banner colour pair (green semantics).
    pub approved_banner: ColourPair,
}

impl Default for BrandingColours {
    fn default() -> Self {
        Self {
            accent: ColourPair::new("#1d4ed8", "#ffffff"),
            block_banner: ColourPair::new("#991b1b", "#ffffff"),
            prompt_banner: ColourPair::new("#92400e", "#ffffff"),
            elevation_banner: ColourPair::new("#1e40af", "#ffffff"),
            approved_banner: ColourPair::new("#166534", "#ffffff"),
        }
    }
}

/// Organisation support contact channels (feeds `{brand.*}` template variables).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportChannels {
    /// Support email address.
    pub support_email: Option<String>,
    /// Support portal HTTPS URL.
    pub support_url: Option<String>,
    /// Support phone number.
    pub support_phone: Option<String>,
    /// Human-readable support hours (e.g. `Mon–Fri 08:00–18:00 AEST`).
    pub support_hours: Option<String>,
}

/// Console login banner & optional legal acknowledgement (#148, #136).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginBannerConfig {
    /// Whether the login banner is displayed on the sign-in screen.
    pub enabled: bool,
    /// Banner heading.
    pub title: String,
    /// Banner notice body (rendered through restricted Markdown).
    pub body: String,
    /// Banner colour pair.
    pub colours: Option<ColourPair>,
    /// When `true`, users must tick an acknowledgement checkbox before signing in.
    pub require_acknowledgement: bool,
}

/// Email branding defaults for approval and notification emails (#148).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailBranding {
    /// Optional header logo URI.
    pub header_logo_uri: Option<String>,
    /// Footer text appended to outgoing emails.
    pub footer_text: Option<String>,
    /// Display name used in the email `From` header.
    pub sender_display_name: Option<String>,
}

/// Complete resolved branding configuration for a tenant or computer group (#148).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandingConfig {
    /// Display product name (default `"Palisade"`, max 40 chars).
    pub product_name: String,
    /// Organisation display name.
    pub organisation_name: String,
    /// Optional logo URI for endpoint dialogs & console header.
    pub logo_uri: Option<String>,
    /// Optional console-specific logo URI.
    pub console_logo_uri: Option<String>,
    /// Optional favicon URI.
    pub favicon_uri: Option<String>,
    /// Optional tray icon URI.
    pub tray_icon_uri: Option<String>,
    /// When `true`, hides the product logo across surfaces.
    pub suppress_product_logo: bool,
    /// Accent and severity banner colours.
    pub colours: BrandingColours,
    /// Support channels (`{brand.*}`).
    pub support: SupportChannels,
    /// Console login banner configuration.
    pub login_banner: LoginBannerConfig,
    /// Email branding settings.
    pub email: EmailBranding,
    /// Tenant default BCP-47 locale (e.g. `"en-AU"`).
    pub default_locale: String,
}

impl Default for BrandingConfig {
    fn default() -> Self {
        Self {
            product_name: "Palisade".to_owned(),
            organisation_name: "Palisade Security".to_owned(),
            logo_uri: None,
            console_logo_uri: None,
            favicon_uri: None,
            tray_icon_uri: None,
            suppress_product_logo: false,
            colours: BrandingColours::default(),
            support: SupportChannels::default(),
            login_banner: LoginBannerConfig::default(),
            email: EmailBranding::default(),
            default_locale: "en-AU".to_owned(),
        }
    }
}

/// Sparse branding override layer for a child tenant or computer group (#148).
///
/// Any `Some(...)` field overrides the inherited parent value; `None` inherits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandingOverride {
    /// Optional product name override.
    pub product_name: Option<String>,
    /// Optional organisation name override.
    pub organisation_name: Option<String>,
    /// Optional logo URI override.
    pub logo_uri: Option<String>,
    /// Optional console logo URI override.
    pub console_logo_uri: Option<String>,
    /// Optional favicon URI override.
    pub favicon_uri: Option<String>,
    /// Optional tray icon URI override.
    pub tray_icon_uri: Option<String>,
    /// Optional suppress-logo override.
    pub suppress_product_logo: Option<bool>,
    /// Optional accent colour override.
    pub accent: Option<ColourPair>,
    /// Optional block banner colour override.
    pub block_banner: Option<ColourPair>,
    /// Optional prompt banner colour override.
    pub prompt_banner: Option<ColourPair>,
    /// Optional elevation banner colour override.
    pub elevation_banner: Option<ColourPair>,
    /// Optional approved banner colour override.
    pub approved_banner: Option<ColourPair>,
    /// Optional support email override.
    pub support_email: Option<String>,
    /// Optional support URL override.
    pub support_url: Option<String>,
    /// Optional support phone override.
    pub support_phone: Option<String>,
    /// Optional support hours override.
    pub support_hours: Option<String>,
    /// Optional login banner override.
    pub login_banner: Option<LoginBannerConfig>,
    /// Optional default locale override.
    pub default_locale: Option<String>,
}

/// Validation error reported by [`BrandingConfig::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandingValidationError {
    /// Field path that failed validation.
    pub field: String,
    /// Human-readable explanation.
    pub message: String,
}

impl BrandingConfig {
    /// Applies a sparse child override on top of `self` (most specific wins).
    #[must_use]
    pub fn apply_override(&self, child: &BrandingOverride) -> Self {
        let mut out = self.clone();
        if let Some(v) = &child.product_name {
            out.product_name.clone_from(v);
        }
        if let Some(v) = &child.organisation_name {
            out.organisation_name.clone_from(v);
        }
        if let Some(v) = &child.logo_uri {
            out.logo_uri = Some(v.clone());
        }
        if let Some(v) = &child.console_logo_uri {
            out.console_logo_uri = Some(v.clone());
        }
        if let Some(v) = &child.favicon_uri {
            out.favicon_uri = Some(v.clone());
        }
        if let Some(v) = &child.tray_icon_uri {
            out.tray_icon_uri = Some(v.clone());
        }
        if let Some(v) = child.suppress_product_logo {
            out.suppress_product_logo = v;
        }
        if let Some(v) = &child.accent {
            out.colours.accent = v.clone();
        }
        if let Some(v) = &child.block_banner {
            out.colours.block_banner = v.clone();
        }
        if let Some(v) = &child.prompt_banner {
            out.colours.prompt_banner = v.clone();
        }
        if let Some(v) = &child.elevation_banner {
            out.colours.elevation_banner = v.clone();
        }
        if let Some(v) = &child.approved_banner {
            out.colours.approved_banner = v.clone();
        }
        if let Some(v) = &child.support_email {
            out.support.support_email = Some(v.clone());
        }
        if let Some(v) = &child.support_url {
            out.support.support_url = Some(v.clone());
        }
        if let Some(v) = &child.support_phone {
            out.support.support_phone = Some(v.clone());
        }
        if let Some(v) = &child.support_hours {
            out.support.support_hours = Some(v.clone());
        }
        if let Some(v) = &child.login_banner {
            out.login_banner = v.clone();
        }
        if let Some(v) = &child.default_locale {
            out.default_locale.clone_from(v);
        }
        out
    }

    /// Resolves a branding inheritance chain (`parent -> child tenant -> group`),
    /// where later overrides take precedence over earlier ones.
    #[must_use]
    pub fn resolve_inherited(base: &Self, overrides: &[BrandingOverride]) -> Self {
        overrides
            .iter()
            .fold(base.clone(), |acc, layer| acc.apply_override(layer))
    }

    /// Validates product/organisation text fields, lengths, control characters,
    /// asset URIs, support channels, login banner, email branding, locale, and
    /// WCAG AA colour contrast for every configured colour pair.
    #[must_use]
    pub fn validate(&self) -> Vec<BrandingValidationError> {
        let mut errors = Vec::new();
        validate_single_line_text(
            "product_name",
            "Product name",
            &self.product_name,
            MAX_PRODUCT_NAME_CHARS,
            true,
            &mut errors,
        );
        validate_single_line_text(
            "organisation_name",
            "Organisation name",
            &self.organisation_name,
            MAX_ORGANISATION_NAME_CHARS,
            true,
            &mut errors,
        );

        for (field, uri) in [
            ("logo_uri", &self.logo_uri),
            ("console_logo_uri", &self.console_logo_uri),
            ("favicon_uri", &self.favicon_uri),
            ("tray_icon_uri", &self.tray_icon_uri),
            ("email.header_logo_uri", &self.email.header_logo_uri),
        ] {
            if let Some(u) = uri
                && !is_valid_asset_uri(u)
            {
                errors.push(BrandingValidationError {
                    field: field.to_owned(),
                    message: "Asset URI must be a relative /assets/... path or https:// URL"
                        .to_owned(),
                });
            }
        }

        if let Some(email) = &self.support.support_email
            && !is_valid_email(email)
        {
            errors.push(BrandingValidationError {
                field: "support.support_email".to_owned(),
                message: "Support email address is invalid".to_owned(),
            });
        }
        if let Some(url) = &self.support.support_url
            && !is_valid_support_url(url)
        {
            errors.push(BrandingValidationError {
                field: "support.support_url".to_owned(),
                message: "Support URL must use https://".to_owned(),
            });
        }
        if let Some(phone) = &self.support.support_phone {
            validate_single_line_text(
                "support.support_phone",
                "Support phone",
                phone,
                MAX_SUPPORT_PHONE_CHARS,
                false,
                &mut errors,
            );
        }
        if let Some(hours) = &self.support.support_hours {
            validate_single_line_text(
                "support.support_hours",
                "Support hours",
                hours,
                MAX_SUPPORT_HOURS_CHARS,
                false,
                &mut errors,
            );
        }

        validate_single_line_text(
            "login_banner.title",
            "Login banner title",
            &self.login_banner.title,
            MAX_LOGIN_BANNER_TITLE_CHARS,
            false,
            &mut errors,
        );
        if self
            .login_banner
            .body
            .chars()
            .any(|c| c.is_control() && c != '\n')
        {
            errors.push(BrandingValidationError {
                field: "login_banner.body".to_owned(),
                message:
                    "Login banner body must not contain carriage returns or control characters"
                        .to_owned(),
            });
        } else if self
            .login_banner
            .body
            .chars()
            .nth(crate::html::MAX_MARKDOWN_CHARS)
            .is_some()
        {
            errors.push(BrandingValidationError {
                field: "login_banner.body".to_owned(),
                message: format!(
                    "Login banner body exceeds maximum length of {} characters",
                    crate::html::MAX_MARKDOWN_CHARS
                ),
            });
        }

        if let Some(footer) = &self.email.footer_text {
            validate_single_line_text(
                "email.footer_text",
                "Email footer text",
                footer,
                MAX_EMAIL_FOOTER_CHARS,
                false,
                &mut errors,
            );
        }
        if let Some(sender) = &self.email.sender_display_name {
            validate_single_line_text(
                "email.sender_display_name",
                "Email sender display name",
                sender,
                MAX_SENDER_DISPLAY_NAME_CHARS,
                false,
                &mut errors,
            );
        }

        let trimmed_locale = self.default_locale.trim();
        if self.default_locale.chars().any(char::is_control)
            || trimmed_locale.is_empty()
            || trimmed_locale.len() > MAX_LOCALE_CHARS
            || !trimmed_locale
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            errors.push(BrandingValidationError {
                field: "default_locale".to_owned(),
                message: "Default locale must be a valid BCP-47 language tag".to_owned(),
            });
        }

        let pairs: [(&str, &ColourPair); 5] = [
            ("colours.accent", &self.colours.accent),
            ("colours.block_banner", &self.colours.block_banner),
            ("colours.prompt_banner", &self.colours.prompt_banner),
            ("colours.elevation_banner", &self.colours.elevation_banner),
            ("colours.approved_banner", &self.colours.approved_banner),
        ];
        for (field, pair) in pairs {
            validate_colour_pair(field, pair, &mut errors);
        }

        if let Some(pair) = &self.login_banner.colours {
            validate_colour_pair("login_banner.colours", pair, &mut errors);
        }

        errors
    }
}

fn validate_single_line_text(
    field: &str,
    label: &str,
    value: &str,
    max_chars: usize,
    required: bool,
    errors: &mut Vec<BrandingValidationError>,
) {
    if value.chars().any(char::is_control) {
        errors.push(BrandingValidationError {
            field: field.to_owned(),
            message: format!("{label} must not contain newlines or control characters"),
        });
        return;
    }
    let trimmed = value.trim();
    if required && trimmed.is_empty() {
        errors.push(BrandingValidationError {
            field: field.to_owned(),
            message: format!("{label} must not be empty"),
        });
    } else if trimmed.chars().nth(max_chars).is_some() {
        errors.push(BrandingValidationError {
            field: field.to_owned(),
            message: format!("{label} exceeds maximum length of {max_chars} characters"),
        });
    }
}

fn validate_colour_pair(field: &str, pair: &ColourPair, errors: &mut Vec<BrandingValidationError>) {
    match pair.contrast_ratio() {
        None => errors.push(BrandingValidationError {
            field: field.to_owned(),
            message: "Colours must be valid #RRGGBB hex values".to_owned(),
        }),
        Some(ratio) if ratio < WCAG_AA_NORMAL_RATIO => errors.push(BrandingValidationError {
            field: field.to_owned(),
            message: format!(
                "Contrast ratio {ratio:.2}:1 is below WCAG AA minimum ({WCAG_AA_NORMAL_RATIO:.1}:1)"
            ),
        }),
        Some(_) => {}
    }
}
