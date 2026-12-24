//! Pure-Rust Fluent (`.ftl`) localisation framework, per-key fallback chain,
//! RTL direction detection, translation completeness/staleness linting, and
//! XLIFF 2.0 / `.ftl` export (#148).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::assets::hex_lower;
use crate::html::escape_html;

/// Authoritative source locale (`en-AU`).
pub const SOURCE_LOCALE: &str = "en-AU";

/// Embedded source Fluent resource (`en-AU`).
pub const FTL_EN_AU: &str = include_str!("../assets/locales/en-AU.ftl");
/// Embedded American English overrides (`en-US`).
pub const FTL_EN_US: &str = include_str!("../assets/locales/en-US.ftl");
/// Embedded pseudo-locale (`qps-ploc`).
pub const FTL_QPS_PLOC: &str = include_str!("../assets/locales/qps-ploc.ftl");
/// Embedded RTL Arabic locale (`ar`).
pub const FTL_AR: &str = include_str!("../assets/locales/ar.ftl");

/// Text direction for layout rendering (`dir="ltr"` vs `dir="rtl"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TextDirection {
    /// Left-to-right writing system.
    Ltr,
    /// Right-to-left writing system (e.g. Arabic, Hebrew, Persian, Urdu).
    Rtl,
}

impl TextDirection {
    /// Returns the HTML `dir` attribute value (`"ltr"` or `"rtl"`).
    #[must_use]
    pub const fn as_html_attr(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }
}

/// Determines the writing direction for a BCP-47 locale tag (#148).
#[must_use]
pub fn text_direction_for_locale(locale: &str) -> TextDirection {
    let primary = primary_language(locale);
    if matches!(
        primary.as_str(),
        "ar" | "he" | "iw" | "fa" | "ur" | "ps" | "sd" | "yi" | "dv"
    ) {
        TextDirection::Rtl
    } else {
        TextDirection::Ltr
    }
}

/// Extracts the lowercase primary language subtag (e.g. `"ar-SA"` -> `"ar"`).
#[must_use]
pub fn primary_language(locale: &str) -> String {
    locale
        .trim()
        .split(['-', '_'])
        .next()
        .unwrap_or("en")
        .to_ascii_lowercase()
}

/// Normalises a BCP-47 locale string (`"en_au"` -> `"en-AU"`, `"ar"` -> `"ar"`).
#[must_use]
pub fn normalize_locale(locale: &str) -> String {
    let parts: Vec<&str> = locale
        .trim()
        .split(['-', '_'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return SOURCE_LOCALE.to_owned();
    }
    let mut out = Vec::with_capacity(parts.len());
    for (idx, part) in parts.iter().enumerate() {
        if idx == 0 {
            out.push(part.to_ascii_lowercase());
        } else if part.len() == 2 && part.bytes().all(|b| b.is_ascii_alphabetic()) {
            out.push(part.to_ascii_uppercase());
        } else if part.len() == 4 && part.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = part.chars();
            let mut titled = String::with_capacity(4);
            if let Some(first) = chars.next() {
                titled.push(first.to_ascii_uppercase());
            }
            for ch in chars {
                titled.push(ch.to_ascii_lowercase());
            }
            out.push(titled);
        } else {
            out.push(part.to_ascii_lowercase());
        }
    }
    out.join("-")
}

/// Builds the ordered per-key locale fallback chain (#148):
/// `user locale -> parent language -> tenant default -> tenant parent -> en-AU`.
#[must_use]
pub fn fallback_chain(user_locale: &str, tenant_default: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let mut push_unique = |loc: String| {
        if !loc.is_empty()
            && !chain
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&loc))
        {
            chain.push(loc);
        }
    };

    let norm_user = normalize_locale(user_locale);
    push_unique(norm_user.clone());
    if let Some((parent, _)) = norm_user.split_once('-') {
        push_unique(parent.to_owned());
    }

    let norm_tenant = normalize_locale(tenant_default);
    push_unique(norm_tenant.clone());
    if let Some((parent, _)) = norm_tenant.split_once('-') {
        push_unique(parent.to_owned());
    }

    push_unique(SOURCE_LOCALE.to_owned());
    chain
}

/// Parses a subset of Project Fluent (`.ftl`) syntax into a `key -> pattern` map.
///
/// Supports comments (`#`), single-line messages (`key = value`), and
/// multiline blocks (including plural `{ $count -> [one] ... *[other] ... }`
/// expressions).
#[must_use]
pub fn parse_ftl(source: &str) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    let mut current_key: Option<String> = None;
    let mut current_val = String::new();

    let flush = |key: &mut Option<String>, val: &mut String, out: &mut BTreeMap<String, String>| {
        if let Some(k) = key.take() {
            out.insert(k, val.trim().to_owned());
            val.clear();
        }
    };

    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if current_key.is_some() && trimmed.is_empty() {
                flush(&mut current_key, &mut current_val, &mut entries);
            }
            continue;
        }
        let is_indented = line.starts_with(' ') || line.starts_with('\t') || trimmed == "}";
        if !is_indented && let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim();
            if !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                flush(&mut current_key, &mut current_val, &mut entries);
                current_key = Some(key.to_owned());
                current_val.push_str(rhs.trim_start());
                continue;
            }
        }
        if current_key.is_some() {
            if !current_val.is_empty() {
                current_val.push('\n');
            }
            current_val.push_str(trimmed);
        }
    }
    flush(&mut current_key, &mut current_val, &mut entries);
    entries
}

/// Evaluates a parsed Fluent pattern with named arguments (`{ $arg }` and
/// `{ $count -> [one] ... *[other] ... }`).
#[must_use]
pub fn format_ftl_pattern(pattern: &str, args: &[(&str, &str)]) -> String {
    let expanded = evaluate_selectors(pattern, args);
    let mut out = String::with_capacity(expanded.len());
    let mut rest = expanded.as_str();
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('}') {
            let expr = after[..end].trim();
            if let Some(var_name) = expr.strip_prefix('$') {
                if let Some((_, val)) = args.iter().find(|(k, _)| *k == var_name) {
                    out.push_str(val);
                }
            } else {
                out.push('{');
                out.push_str(expr);
                out.push('}');
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn evaluate_selectors(pattern: &str, args: &[(&str, &str)]) -> String {
    let trimmed = pattern.trim();
    if !trimmed.starts_with('{') || !trimmed.contains("->") || !trimmed.ends_with('}') {
        return pattern.to_owned();
    }
    let Some(arrow) = trimmed.find("->") else {
        return pattern.to_owned();
    };
    let selector = trimmed[1..arrow].trim();
    let Some(var_name) = selector.strip_prefix('$') else {
        return pattern.to_owned();
    };
    let raw_val = args
        .iter()
        .find(|(k, _)| *k == var_name)
        .map_or("", |(_, v)| *v);
    let plural_category = if raw_val == "1" { "one" } else { "other" };

    let body = &trimmed[arrow + 2..trimmed.len() - 1];
    let mut default_variant = String::new();
    let mut exact_variant = None;
    let mut category_variant = None;

    for line in body.lines() {
        let l = line.trim();
        let (is_default, after_star) = match l.strip_prefix('*') {
            Some(rest) => (true, rest.trim()),
            None => (false, l),
        };
        let Some(after_open) = after_star.strip_prefix('[') else {
            continue;
        };
        let Some(close) = after_open.find(']') else {
            continue;
        };
        let key = after_open[..close].trim();
        let val = after_open[close + 1..].trim();
        if key == raw_val {
            exact_variant = Some(val.to_owned());
        } else if key == plural_category {
            category_variant = Some(val.to_owned());
        }
        if is_default {
            default_variant = val.to_owned();
        }
    }

    exact_variant
        .or(category_variant)
        .unwrap_or(default_variant)
}

/// Metadata for a shipped or custom locale.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleInfo {
    /// Normalised BCP-47 locale tag.
    pub id: String,
    /// Native / human display label.
    pub label: String,
    /// Writing direction.
    pub direction: TextDirection,
    /// Whether this locale is marked experimental or pseudo.
    pub experimental: bool,
}

/// Embedded + extensible Fluent localisation catalogue.
#[derive(Clone, Debug)]
pub struct LocaleCatalogue {
    bundles: BTreeMap<String, BTreeMap<String, String>>,
    /// Optional per-locale recorded source hashes (`key -> sha256(source_value)`)
    /// for staleness detection when `en-AU` changes (#148).
    source_hashes: BTreeMap<String, BTreeMap<String, String>>,
}

impl Default for LocaleCatalogue {
    fn default() -> Self {
        Self::embedded()
    }
}

impl LocaleCatalogue {
    /// Loads all shipped embedded `.ftl` locales (`en-AU`, `en-US`, `qps-ploc`, `ar`).
    #[must_use]
    pub fn embedded() -> Self {
        let mut bundles = BTreeMap::new();
        bundles.insert("en-AU".to_owned(), parse_ftl(FTL_EN_AU));
        bundles.insert("en-US".to_owned(), parse_ftl(FTL_EN_US));
        bundles.insert("qps-ploc".to_owned(), parse_ftl(FTL_QPS_PLOC));
        bundles.insert("ar".to_owned(), parse_ftl(FTL_AR));
        Self {
            bundles,
            source_hashes: BTreeMap::new(),
        }
    }

    /// Lists metadata for shipped locales.
    #[must_use]
    pub fn shipped_locales() -> Vec<LocaleInfo> {
        vec![
            LocaleInfo {
                id: "en-AU".to_owned(),
                label: "English (Australia) — Source".to_owned(),
                direction: TextDirection::Ltr,
                experimental: false,
            },
            LocaleInfo {
                id: "en-US".to_owned(),
                label: "English (United States)".to_owned(),
                direction: TextDirection::Ltr,
                experimental: false,
            },
            LocaleInfo {
                id: "qps-ploc".to_owned(),
                label: "Pseudo-locale (Truncation Test)".to_owned(),
                direction: TextDirection::Ltr,
                experimental: true,
            },
            LocaleInfo {
                id: "ar".to_owned(),
                label: "العربية (Arabic — Experimental RTL)".to_owned(),
                direction: TextDirection::Rtl,
                experimental: true,
            },
        ]
    }

    /// Inserts or updates a tenant-authored translation bundle from `.ftl` text.
    pub fn load_ftl(&mut self, locale: &str, ftl_source: &str) {
        let norm = normalize_locale(locale);
        let parsed = parse_ftl(ftl_source);
        self.bundles.entry(norm).or_default().extend(parsed);
    }

    /// Records the `en-AU` source SHA-256 hash that a translation was authored
    /// against, enabling [`Self::lint_locale`] to flag stale translations (#148).
    pub fn record_translation_source_hash(&mut self, locale: &str, key: &str, source_value: &str) {
        let norm = normalize_locale(locale);
        let digest = source_value_hash(source_value);
        self.source_hashes
            .entry(norm)
            .or_default()
            .insert(key.to_owned(), digest);
    }

    /// Duplicates the `en-AU` (or tenant default) strings into a new locale as
    /// a starting point for the "Add language" translation workflow (#148).
    pub fn duplicate_for_translation(&mut self, new_locale: &str, base_locale: &str) {
        let norm_new = normalize_locale(new_locale);
        let norm_base = normalize_locale(base_locale);
        let source_map = self
            .bundles
            .get(&norm_base)
            .or_else(|| self.bundles.get(SOURCE_LOCALE))
            .cloned()
            .unwrap_or_default();
        let mut hashes = BTreeMap::new();
        for (k, v) in &source_map {
            hashes.insert(k.clone(), source_value_hash(v));
        }
        self.bundles.insert(norm_new.clone(), source_map);
        self.source_hashes.insert(norm_new, hashes);
    }

    /// Resolves a message key using the per-key fallback chain
    /// (`user_locale -> parent -> tenant_default -> en-AU`).
    #[must_use]
    pub fn lookup_raw(&self, user_locale: &str, tenant_default: &str, key: &str) -> Option<&str> {
        for loc in fallback_chain(user_locale, tenant_default) {
            if let Some(bundle) = self.find_bundle(&loc)
                && let Some(val) = bundle.get(key)
            {
                return Some(val.as_str());
            }
        }
        None
    }

    /// Resolves and formats a message key with arguments, falling back to `key`
    /// only if missing even in `en-AU`.
    #[must_use]
    pub fn t(
        &self,
        user_locale: &str,
        tenant_default: &str,
        key: &str,
        args: &[(&str, &str)],
    ) -> String {
        match self.lookup_raw(user_locale, tenant_default, key) {
            Some(pattern) => format_ftl_pattern(pattern, args),
            None => key.to_owned(),
        }
    }

    /// Resolves a message key with no arguments.
    #[must_use]
    pub fn text(&self, user_locale: &str, tenant_default: &str, key: &str) -> String {
        self.t(user_locale, tenant_default, key, &[])
    }

    /// Returns all keys defined in the authoritative `en-AU` source bundle.
    #[must_use]
    pub fn source_keys(&self) -> BTreeSet<String> {
        self.bundles
            .get(SOURCE_LOCALE)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Computes completeness, missing keys, unknown keys, and stale translations
    /// for `locale` compared against `en-AU` (#148).
    #[must_use]
    pub fn lint_locale(&self, locale: &str) -> TranslationLintReport {
        let norm = normalize_locale(locale);
        let source = self.bundles.get(SOURCE_LOCALE);
        let target = self.find_bundle(&norm);
        let recorded = self.source_hashes.get(&norm);

        let mut missing_keys = Vec::new();
        let mut stale_keys = Vec::new();
        let mut extra_keys = Vec::new();
        let mut translated_count = 0usize;
        let total_source_keys = source.map_or(0, BTreeMap::len);

        if let Some(src) = source {
            for (k, src_val) in src {
                match target.and_then(|t| t.get(k)) {
                    None => missing_keys.push(k.clone()),
                    Some(_) => {
                        translated_count += 1;
                        if let Some(rec_hash) = recorded.and_then(|r| r.get(k)) {
                            let current_hash = source_value_hash(src_val);
                            if rec_hash != &current_hash {
                                stale_keys.push(k.clone());
                            }
                        }
                    }
                }
            }
            if let Some(tgt) = target {
                for k in tgt.keys() {
                    if !src.contains_key(k) {
                        extra_keys.push(k.clone());
                    }
                }
            }
        }

        let completion_percent = translated_count
            .saturating_mul(100)
            .checked_div(total_source_keys)
            .map_or(100, |pct| u8::try_from(pct.min(100)).unwrap_or(100));

        TranslationLintReport {
            locale: norm,
            total_source_keys,
            translated_keys: translated_count,
            completion_percent,
            missing_keys,
            stale_keys,
            extra_keys,
        }
    }

    /// Exports a locale's strings as a Fluent (`.ftl`) file.
    #[must_use]
    pub fn export_ftl(&self, locale: &str) -> String {
        let norm = normalize_locale(locale);
        let mut out = format!("# Palisade exported Fluent strings ({norm})\n\n");
        if let Some(bundle) = self.find_bundle(&norm) {
            for (k, v) in bundle {
                let _ = writeln!(out, "{k} = {v}");
            }
        }
        out
    }

    /// Exports a locale's strings as an XLIFF 2.0 XML document for external translators (#148).
    #[must_use]
    pub fn export_xliff2(&self, locale: &str) -> String {
        let norm = normalize_locale(locale);
        let source = self.bundles.get(SOURCE_LOCALE);
        let target = self.find_bundle(&norm);

        let mut out = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xliff version=\"2.0\" xmlns=\"urn:oasis:names:tc:xliff:document:2.0\" srcLang=\"{SOURCE_LOCALE}\" trgLang=\"{}\">\n  <file id=\"palisade-console\">\n",
            escape_html(&norm)
        );
        if let Some(src) = source {
            for (k, src_val) in src {
                let tgt_val = target.and_then(|t| t.get(k)).map_or("", String::as_str);
                let _ = writeln!(
                    out,
                    "    <unit id=\"{}\">\n      <segment>\n        <source>{}</source>\n        <target>{}</target>\n      </segment>\n    </unit>",
                    escape_html(k),
                    escape_html(src_val),
                    escape_html(tgt_val)
                );
            }
        }
        out.push_str("  </file>\n</xliff>\n");
        out
    }

    fn find_bundle(&self, locale: &str) -> Option<&BTreeMap<String, String>> {
        self.bundles
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(locale))
            .map(|(_, v)| v)
    }
}

/// Linter report for a locale translation bundle (#148).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationLintReport {
    /// Locale evaluated.
    pub locale: String,
    /// Total keys present in `en-AU`.
    pub total_source_keys: usize,
    /// Keys translated in this locale.
    pub translated_keys: usize,
    /// Integer completion percentage (`0..=100`).
    pub completion_percent: u8,
    /// Keys missing in this locale (will fall back at runtime).
    pub missing_keys: Vec<String>,
    /// Keys whose `en-AU` source changed after the translation was recorded.
    pub stale_keys: Vec<String>,
    /// Keys present in this locale that do not exist in `en-AU`.
    pub extra_keys: Vec<String>,
}

/// Computes the deterministic SHA-256 hex hash of a source string for staleness tracking.
#[must_use]
pub fn source_value_hash(source: &str) -> String {
    let digest = Sha256::digest(source.as_bytes());
    hex_lower(&digest)
}

/// Formats an integer with locale-aware grouping separators (e.g. `12,345`).
#[must_use]
pub fn format_number(value: u64, locale: &str) -> String {
    let digits = value.to_string();
    let sep = match primary_language(locale).as_str() {
        "de" | "es" | "it" => '.',
        "fr" => '\u{202f}',
        _ => ',',
    };
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}

/// Formats a byte count into a human-readable IEC unit string (e.g. `1.5 MiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        let whole = bytes / GIB;
        let tenths = ((bytes % GIB) * 10) / GIB;
        format!("{whole}.{tenths} GiB")
    } else if bytes >= MIB {
        let whole = bytes / MIB;
        let tenths = ((bytes % MIB) * 10) / MIB;
        format!("{whole}.{tenths} MiB")
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        let tenths = ((bytes % KIB) * 10) / KIB;
        format!("{whole}.{tenths} KiB")
    } else {
        format!("{bytes} B")
    }
}

/// An RFC 3339 UTC time for people: `24 Dec 2026, 03:17 UTC`, with seconds
/// where the order of events matters. Text that is no such time stays as it is.
#[must_use]
pub fn format_timestamp(at: &str, seconds: bool) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts = || {
        let (date, time) = at.strip_suffix('Z')?.split_once('T')?;
        let mut date = date.split('-');
        let (year, month, day) = (date.next()?, date.next()?, date.next()?);
        let month = MONTHS.get(month.parse::<usize>().ok()?.checked_sub(1)?)?;
        let day: u8 = day.parse().ok()?;
        let time = time.get(..if seconds { 8 } else { 5 })?;
        Some(format!("{day} {month} {year}, {time} UTC"))
    };
    parts().unwrap_or_else(|| at.to_owned())
}

/// Formats a signed offset in seconds as a concise relative time string
/// (e.g. `"in 5 minutes"`, `"2 hours ago"`).
#[must_use]
pub fn format_relative_seconds(delta_secs: i64) -> String {
    let future = delta_secs >= 0;
    let abs = delta_secs.unsigned_abs();
    let (count, unit) = if abs < 60 {
        (abs, if abs == 1 { "second" } else { "seconds" })
    } else if abs < 3600 {
        let m = abs / 60;
        (m, if m == 1 { "minute" } else { "minutes" })
    } else if abs < 86_400 {
        let h = abs / 3600;
        (h, if h == 1 { "hour" } else { "hours" })
    } else {
        let d = abs / 86_400;
        (d, if d == 1 { "day" } else { "days" })
    };
    if future {
        format!("in {count} {unit}")
    } else {
        format!("{count} {unit} ago")
    }
}
