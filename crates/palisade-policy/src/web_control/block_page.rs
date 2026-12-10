//! The branded block page (#184).
//!
//! [`render`] builds a self-contained HTML page from the policy's
//! [`BlockPage`] settings and one decision. Every value that comes from the
//! request or the policy is HTML-escaped, the message is plain text (no
//! markup passes through), links are limited to `https` and `mailto`, and
//! the logo to `https` or a base64 raster image. The page carries a
//! content security policy that allows no script, so the request button is
//! a plain form post to the agent's local request endpoint.

use super::model::BlockPage;
use super::url::ParsedUrl;

/// The default title.
pub const DEFAULT_TITLE: &str = "Page blocked";
/// The default message.
pub const DEFAULT_MESSAGE: &str =
    "Access to {url} is blocked by your organisation's web policy ({rule}).";

/// What the block page shows for one decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockPageContext<'a> {
    /// The blocked address.
    pub url: &'a str,
    /// The rule's display name, or a description of the default.
    pub rule: &'a str,
    /// The category, if known.
    pub category: Option<&'a str>,
    /// The user's display name.
    pub user: Option<&'a str>,
    /// The device's host name.
    pub host: Option<&'a str>,
    /// Why it was blocked, shown under the message.
    pub reason: Option<&'a str>,
    /// Where the request form posts, if requests are allowed. Must be a
    /// loopback `http` address or `https`.
    pub request_action: Option<&'a str>,
    /// An opaque token the agent uses to tie the request to this decision.
    pub request_token: Option<&'a str>,
}

/// Escapes text for HTML element content and quoted attribute values.
#[must_use]
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '`' => out.push_str("&#96;"),
            c if c.is_control() && c != '\n' => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

/// Replaces `{url}`, `{rule}`, `{category}`, `{user}` and `{host}` in
/// `template`, in one pass: a value that itself contains `{rule}` is not
/// expanded again. Unknown `{...}` are left as written. The result is plain
/// text, to be escaped by the caller.
#[must_use]
pub fn expand(template: &str, ctx: &BlockPageContext<'_>) -> String {
    let mut out = String::with_capacity(template.len().saturating_add(ctx.url.len()));
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let (before, after) = rest.split_at(open);
        out.push_str(before);
        let Some(close) = after.find('}') else {
            out.push_str(after);
            return out;
        };
        let name = after.get(1..close).unwrap_or("");
        let value = match name {
            "url" => Some(ctx.url),
            "rule" => Some(ctx.rule),
            "category" => Some(ctx.category.unwrap_or("uncategorised")),
            "user" => Some(ctx.user.unwrap_or("unknown user")),
            "host" => Some(ctx.host.unwrap_or("this device")),
            _ => None,
        };
        match value {
            Some(v) => out.push_str(v),
            None => out.push_str(after.get(..=close).unwrap_or("")),
        }
        rest = after.get(close.saturating_add(1)..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Whether `colour` is `#rrggbb`.
#[must_use]
pub fn valid_colour(colour: &str) -> bool {
    colour.len() == 7
        && colour.starts_with('#')
        && colour.bytes().skip(1).all(|b| b.is_ascii_hexdigit())
}

/// The link, normalised, if it is `https` or `mailto`.
#[must_use]
pub fn safe_link(link: &str) -> Option<String> {
    let trimmed = link.trim();
    if let Some(address) = trimmed.strip_prefix("mailto:") {
        let ok = !address.is_empty()
            && address.contains('@')
            && address
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'<' | b'>' | b'\\'));
        return ok.then(|| trimmed.to_owned());
    }
    ParsedUrl::parse(trimmed)
        .ok()
        .filter(|u| u.scheme() == "https")
        .map(|u| u.to_string())
}

/// The image address, if it is `https` or a base64 PNG, JPEG, GIF or WebP
/// `data:` address.
#[must_use]
pub fn safe_image(src: &str) -> Option<String> {
    let trimmed = src.trim();
    if let Some(rest) = trimmed.strip_prefix("data:") {
        let (mime, data) = rest.split_once(";base64,")?;
        let ok = matches!(
            mime,
            "image/png" | "image/jpeg" | "image/gif" | "image/webp"
        ) && !data.is_empty()
            && data
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
        return ok.then(|| trimmed.to_owned());
    }
    ParsedUrl::parse(trimmed)
        .ok()
        .filter(|u| u.scheme() == "https")
        .map(|u| u.to_string())
}

fn safe_form_action(action: &str) -> Option<String> {
    let parsed = ParsedUrl::parse(action).ok()?;
    let loopback = parsed.host().ip().is_some_and(|ip| ip.is_loopback());
    match parsed.scheme() {
        "https" => Some(parsed.to_string()),
        "http" if loopback => Some(parsed.to_string()),
        _ => None,
    }
}

/// Renders the block page.
#[must_use]
pub fn render(page: &BlockPage, ctx: &BlockPageContext<'_>) -> String {
    let title = escape_html(&expand(page.title.as_deref().unwrap_or(DEFAULT_TITLE), ctx));
    let message = escape_html(&expand(
        page.message.as_deref().unwrap_or(DEFAULT_MESSAGE),
        ctx,
    ))
    .replace('\n', "<br>");
    let accent = page
        .accent_colour
        .as_deref()
        .filter(|c| valid_colour(c))
        .unwrap_or("#1f4e79");
    let mut html = String::with_capacity(4096);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src https: data:; style-src 'unsafe-inline'; form-action http://127.0.0.1:* https:\">\n",
    );
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    html.push_str("<meta name=\"referrer\" content=\"no-referrer\">\n");
    html.push_str(&format!("<title>{title}</title>\n"));
    html.push_str(&format!(
        "<style>body{{font-family:system-ui,sans-serif;margin:0;background:#f4f5f7;color:#1d1d1f}}\
header{{background:{accent};color:#fff;padding:16px 24px;display:flex;align-items:center;gap:16px}}\
header img{{max-height:40px}}main{{max-width:720px;margin:32px auto;background:#fff;padding:24px 32px;border-radius:8px}}\
dl{{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px}}dt{{font-weight:600}}dd{{margin:0;word-break:break-all}}\
button{{background:{accent};color:#fff;border:0;padding:8px 16px;border-radius:4px;cursor:pointer}}\
textarea{{width:100%;min-height:64px}}</style>\n"
    ));
    html.push_str("</head>\n<body>\n<header>");
    if let Some(logo) = page.logo_url.as_deref().and_then(safe_image) {
        html.push_str(&format!("<img src=\"{}\" alt=\"\">", escape_html(&logo)));
    }
    if let Some(org) = &page.organisation {
        html.push_str(&format!("<span>{}</span>", escape_html(org)));
    }
    html.push_str("</header>\n<main>\n");
    html.push_str(&format!("<h1>{title}</h1>\n<p>{message}</p>\n"));
    html.push_str("<dl>\n");
    html.push_str(&format!(
        "<dt>Address</dt><dd>{}</dd>\n",
        escape_html(ctx.url)
    ));
    html.push_str(&format!(
        "<dt>Rule</dt><dd>{}</dd>\n",
        escape_html(ctx.rule)
    ));
    if let Some(category) = ctx.category {
        html.push_str(&format!(
            "<dt>Category</dt><dd>{}</dd>\n",
            escape_html(category)
        ));
    }
    if let Some(reason) = ctx.reason {
        html.push_str(&format!(
            "<dt>Reason</dt><dd>{}</dd>\n",
            escape_html(reason)
        ));
    }
    if let Some(user) = ctx.user {
        html.push_str(&format!("<dt>User</dt><dd>{}</dd>\n", escape_html(user)));
    }
    if let Some(host) = ctx.host {
        html.push_str(&format!("<dt>Device</dt><dd>{}</dd>\n", escape_html(host)));
    }
    html.push_str("</dl>\n");
    if let Some(action) = ctx.request_action.and_then(safe_form_action) {
        html.push_str(&format!(
            "<form method=\"post\" action=\"{}\">\n",
            escape_html(&action)
        ));
        html.push_str(&format!(
            "<input type=\"hidden\" name=\"url\" value=\"{}\">\n",
            escape_html(ctx.url)
        ));
        if let Some(token) = ctx.request_token {
            html.push_str(&format!(
                "<input type=\"hidden\" name=\"token\" value=\"{}\">\n",
                escape_html(token)
            ));
        }
        html.push_str("<label for=\"justification\">Why do you need access?</label>\n");
        html.push_str(
            "<textarea id=\"justification\" name=\"justification\" maxlength=\"1000\" required></textarea>\n",
        );
        html.push_str("<p><button type=\"submit\">Request access</button></p>\n</form>\n");
    }
    if let Some(help) = page.help_desk_url.as_deref().and_then(safe_link) {
        html.push_str(&format!(
            "<p><a href=\"{}\" rel=\"noopener noreferrer\">Contact the help desk</a></p>\n",
            escape_html(&help)
        ));
    }
    html.push_str("</main>\n</body>\n</html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> BlockPageContext<'static> {
        BlockPageContext {
            url: "https://example.com/blocked/x",
            rule: "Block example",
            category: Some("news"),
            user: Some("CORP\\ada"),
            host: Some("PC-01"),
            reason: None,
            request_action: Some("http://127.0.0.1:47011/web/request"),
            request_token: Some("tok-1"),
        }
    }

    #[test]
    fn expands_every_variable_once() {
        let out = expand("{url}|{rule}|{category}|{user}|{host}|{other}|{", &ctx());
        assert_eq!(
            out,
            "https://example.com/blocked/x|Block example|news|CORP\\ada|PC-01|{other}|{"
        );
        let nested = BlockPageContext {
            rule: "{url}",
            ..ctx()
        };
        assert_eq!(expand("{rule}", &nested), "{url}");
    }

    #[test]
    fn escapes_hostile_values() {
        let page = BlockPage {
            organisation: Some("<b>Org</b>".into()),
            message: Some("<script>alert(1)</script> {url}".into()),
            ..BlockPage::default()
        };
        let evil = BlockPageContext {
            url: "https://e.test/\"><script>x</script>",
            rule: "r' onmouseover='x",
            ..ctx()
        };
        let html = render(&page, &evil);
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<b>Org"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("r&#39; onmouseover=&#39;x"));
        assert!(html.contains("&quot;&gt;&lt;script&gt;"));
    }

    #[test]
    fn unsafe_links_and_logos_are_dropped() {
        let page = BlockPage {
            logo_url: Some("javascript:alert(1)".into()),
            help_desk_url: Some("javascript:alert(1)".into()),
            accent_colour: Some("red;}body{display:none".into()),
            ..BlockPage::default()
        };
        let html = render(
            &page,
            &BlockPageContext {
                request_action: Some("http://evil.test/collect"),
                ..ctx()
            },
        );
        assert!(!html.contains("javascript:"));
        assert!(!html.contains("display:none"));
        assert!(!html.contains("<form"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("help desk"));
    }

    #[test]
    fn link_and_image_checks() {
        assert!(safe_link("mailto:help@example.org").is_some());
        assert!(safe_link("mailto:\"x\"@e").is_none());
        assert!(safe_link("http://example.org").is_none());
        assert!(safe_image("data:image/png;base64,iVBORw0KGgo=").is_some());
        assert!(safe_image("data:image/svg+xml;base64,PHN2Zz4=").is_none());
        assert!(valid_colour("#a1B2c3"));
        assert!(!valid_colour("#a1B2c"));
    }

    #[test]
    fn minimal_context_and_https_request_form() {
        assert_eq!(escape_html("a&b`c\u{7}\n"), "a&amp;b&#96;c\u{fffd}\n");
        let html = render(
            &BlockPage::default(),
            &BlockPageContext {
                url: "https://example.com/",
                rule: "r",
                category: None,
                user: None,
                host: None,
                reason: Some("Denied"),
                request_action: Some("https://requests.example.org/new"),
                request_token: None,
            },
        );
        assert!(html.contains("<title>Page blocked</title>"));
        assert!(html.contains("action=\"https://requests.example.org/new\""));
        assert!(html.contains("<dt>Reason</dt><dd>Denied</dd>"));
        assert!(!html.contains("name=\"token\""));
        assert!(!html.contains("<dt>User</dt>"));
        assert!(!html.contains("<dt>Device</dt>"));
        assert!(!html.contains("<dt>Category</dt>"));
    }
}
