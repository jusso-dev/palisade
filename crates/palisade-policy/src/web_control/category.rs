//! URL categories (#184): the pluggable [`UrlCategoryProvider`] trait and
//! the example [`CsvCategoryProvider`].
//!
//! No category data is bundled with Palisade. An integrator supplies a
//! provider: an offline list file, or a REST lookup implemented outside
//! this crate (evaluation never touches the network). Custom categories,
//! defined in the policy as unions of tag lists, are resolved by
//! [`super::CompiledWebPolicy`] itself and need no provider.

use std::collections::{BTreeMap, BTreeSet};

use super::url::{ParsedUrl, domain_matches};

/// Looks up the categories of a web address.
///
/// Implementations must be pure and fast from the caller's point of view:
/// a REST-backed provider answers from its cache and refreshes in the
/// background, returning [`CategoryLookup::Unknown`] on a miss rather
/// than blocking the decision.
pub trait UrlCategoryProvider: Send + Sync {
    /// The provider's name, for traces and events.
    fn name(&self) -> &str;

    /// The categories of `url`, lower-case.
    fn categorise(&self, url: &ParsedUrl) -> CategoryLookup;
}

/// The answer of a [`UrlCategoryProvider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CategoryLookup {
    /// The address's categories. Empty means the provider knows the address
    /// and it has none.
    Known(BTreeSet<String>),
    /// The provider has no answer (not in its list, cache miss, offline).
    Unknown,
}

/// A provider that knows nothing. Category rules never match with it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCategories;

impl UrlCategoryProvider for NoCategories {
    fn name(&self) -> &str {
        "none"
    }
    fn categorise(&self, _: &ParsedUrl) -> CategoryLookup {
        CategoryLookup::Unknown
    }
}

/// Why a category CSV could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvError {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for CsvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for CsvError {}

/// The example offline provider: a CSV of `domain,category[;category...]`.
///
/// ```text
/// # comment
/// domain,categories
/// example.com,news;media
/// games.example.net,games
/// ```
///
/// A header line starting with `domain,` is skipped. Each domain also
/// covers every name under it, and the most specific listed domain wins:
/// with `example.com,news` and `sport.example.com,sport`, the address
/// `https://sport.example.com/` is `sport` only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CsvCategoryProvider {
    entries: BTreeMap<String, BTreeSet<String>>,
}

/// The most lines a category CSV may have.
pub const MAX_CSV_LINES: usize = 1_000_000;

impl CsvCategoryProvider {
    /// Parses the CSV.
    ///
    /// # Errors
    ///
    /// Returns the first malformed line.
    pub fn parse(text: &str) -> Result<Self, CsvError> {
        let mut entries: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index.saturating_add(1);
            if line > MAX_CSV_LINES {
                return Err(CsvError {
                    line,
                    message: format!("more than {MAX_CSV_LINES} lines"),
                });
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if line == 1 && trimmed.to_ascii_lowercase().starts_with("domain,") {
                continue;
            }
            let (domain, categories) = trimmed.split_once(',').ok_or_else(|| CsvError {
                line,
                message: "expected `domain,category`".to_owned(),
            })?;
            let host = super::url::Host::parse(domain.trim()).map_err(|e| CsvError {
                line,
                message: e.to_string(),
            })?;
            let Some(domain) = host.domain() else {
                return Err(CsvError {
                    line,
                    message: "expected a DNS name, not an address".to_owned(),
                });
            };
            let set = entries.entry(domain.to_owned()).or_default();
            for category in categories.split(';') {
                let category = category.trim().to_ascii_lowercase();
                if category.is_empty() || !valid_category_name(&category) {
                    return Err(CsvError {
                        line,
                        message: format!("`{category}` is not a category name"),
                    });
                }
                set.insert(category);
            }
        }
        Ok(Self { entries })
    }

    /// How many domains are listed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no domain is listed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl UrlCategoryProvider for CsvCategoryProvider {
    fn name(&self) -> &str {
        "csv"
    }

    fn categorise(&self, url: &ParsedUrl) -> CategoryLookup {
        let Some(host) = url.host().domain() else {
            return CategoryLookup::Unknown;
        };
        // Most specific first: the host itself, then each parent.
        let mut candidate = host;
        loop {
            if let Some(set) = self.entries.get(candidate) {
                debug_assert!(domain_matches(host, candidate, true));
                return CategoryLookup::Known(set.clone());
            }
            match candidate.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => candidate = parent,
                _ => return CategoryLookup::Unknown,
            }
        }
    }
}

/// Whether `name` is a valid category or tag list name: lower-case ASCII
/// letters, digits, `-` and `_`, 1 to 64 bytes.
#[must_use]
pub fn valid_category_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = "domain,categories\n# example data\nexample.com,news;media\nsport.example.com,sport\ngames.example.net, games \n";

    fn url(s: &str) -> ParsedUrl {
        ParsedUrl::parse(s).unwrap()
    }

    fn set(items: &[&str]) -> CategoryLookup {
        CategoryLookup::Known(items.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn csv_most_specific_domain_wins() {
        let p = CsvCategoryProvider::parse(CSV).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(
            p.categorise(&url("https://example.com/")),
            set(&["media", "news"])
        );
        assert_eq!(
            p.categorise(&url("https://www.example.com/a")),
            set(&["media", "news"])
        );
        assert_eq!(
            p.categorise(&url("https://sport.example.com/")),
            set(&["sport"])
        );
        assert_eq!(
            p.categorise(&url("https://games.example.net/")),
            set(&["games"])
        );
        assert_eq!(
            p.categorise(&url("https://other.test/")),
            CategoryLookup::Unknown
        );
        assert_eq!(
            p.categorise(&url("https://10.0.0.1/")),
            CategoryLookup::Unknown
        );
    }

    #[test]
    fn csv_errors_name_the_line() {
        let e = CsvCategoryProvider::parse("example.com\n").unwrap_err();
        assert_eq!(e.line, 1);
        let e = CsvCategoryProvider::parse("a.test,ok\nb.test,Bad Name\n").unwrap_err();
        assert_eq!(e.line, 2);
        let e = CsvCategoryProvider::parse("10.0.0.1,x\n").unwrap_err();
        assert!(e.message.contains("DNS name"));
    }

    #[test]
    fn the_shipped_example_parses() {
        let text = include_str!("../../../../docs/examples/web/categories.example.csv");
        let p = CsvCategoryProvider::parse(text).unwrap();
        assert!(!p.is_empty());
    }

    #[test]
    fn providers_name_themselves_and_errors_display() {
        assert_eq!(NoCategories.name(), "none");
        assert_eq!(
            NoCategories.categorise(&url("https://example.com/")),
            CategoryLookup::Unknown
        );
        let p = CsvCategoryProvider::parse("").unwrap();
        assert_eq!(p.name(), "csv");
        assert!(p.is_empty());
        let e = CsvCategoryProvider::parse("bad host!,x\n").unwrap_err();
        assert_eq!(e.line, 1);
        assert_eq!(e.to_string(), format!("line 1: {}", e.message));
    }

    #[test]
    fn csv_refuses_more_than_the_line_limit() {
        let text = "\n".repeat(MAX_CSV_LINES + 1);
        let e = CsvCategoryProvider::parse(&text).unwrap_err();
        assert_eq!(e.line, MAX_CSV_LINES + 1);
    }
}
