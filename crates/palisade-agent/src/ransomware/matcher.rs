//! Matching applications and paths.
//!
//! Applications are identified by signing publisher and product, or by image
//! hash, never by path alone (#180, E02): a path is something any process
//! that can write there can claim.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use super::Actor;

/// One application, as authorised apps, behavioural exclusions and the
/// recovery allowlist name it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "by", deny_unknown_fields)]
pub enum AppMatch {
    /// A valid signature from `publisher` on an image whose version resource
    /// names `product`. Both compare case-insensitively and may use `*` and
    /// `?` wildcards.
    Publisher {
        /// The signing publisher.
        publisher: String,
        /// The product name.
        product: String,
    },
    /// The image's SHA-256, as hex.
    Hash {
        /// The SHA-256.
        sha256: String,
    },
}

impl AppMatch {
    /// A publisher and product match.
    #[must_use]
    pub fn publisher(publisher: &str, product: &str) -> Self {
        Self::Publisher {
            publisher: publisher.to_owned(),
            product: product.to_owned(),
        }
    }

    /// Whether `actor` is this application.
    #[must_use]
    pub fn matches(&self, actor: &Actor) -> bool {
        match self {
            Self::Publisher { publisher, product } => {
                actor
                    .publisher
                    .as_deref()
                    .is_some_and(|p| wildcard_ci(publisher, p))
                    && actor
                        .product
                        .as_deref()
                        .is_some_and(|p| wildcard_ci(product, p))
            }
            Self::Hash { sha256 } => actor
                .sha256
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(sha256)),
        }
    }

    /// Why this entry is unusable, if it is: an empty or all-wildcard
    /// publisher would authorise every signed image, and a hash must be 64
    /// hex digits.
    #[must_use]
    pub fn problem(&self) -> Option<&'static str> {
        match self {
            Self::Publisher { publisher, product } => {
                if publisher.trim_matches(['*', '?', ' ']).is_empty() {
                    Some("publisher must name a publisher, not only wildcards")
                } else if product.trim().is_empty() {
                    Some("product must not be empty (use `*` for any product)")
                } else {
                    None
                }
            }
            Self::Hash { sha256 } => (sha256.len() != 64
                || !sha256.bytes().all(|b| b.is_ascii_hexdigit()))
            .then_some("sha256 must be 64 hex digits"),
        }
    }
}

/// Whether any entry of `apps` matches `actor`.
#[must_use]
pub fn any_matches(apps: &[AppMatch], actor: &Actor) -> bool {
    apps.iter().any(|a| a.matches(actor))
}

/// Case-insensitive glob with `*` (any run) and `?` (one character).
#[must_use]
pub fn wildcard_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let t: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let (mut star_p, mut star_t) = (None, 0_usize);
    while let Some(&tc) = t.get(ti) {
        match p.get(pi) {
            Some(&'*') => {
                star_p = Some(pi);
                star_t = ti;
                pi += 1;
            }
            Some(&pc) if pc == '?' || pc == tc => {
                pi += 1;
                ti += 1;
            }
            _ => match star_p {
                Some(sp) => {
                    pi = sp + 1;
                    star_t += 1;
                    ti = star_t;
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}

/// Whether `path` is `folder` or inside it. `folder` may use wildcards
/// within a component (`C:\Users\*\Documents`). Both are normalised first,
/// so `/`, `\\?\` and `..` spellings compare equal.
#[must_use]
pub fn path_under(folder: &str, path: &str) -> bool {
    let folder = palisade_core::path::normalize(folder);
    let path = palisade_core::path::normalize(path);
    let f: Vec<&str> = segments(folder.as_str());
    let p: Vec<&str> = segments(path.without_stream());
    !f.is_empty() && f.len() <= p.len() && f.iter().zip(&p).all(|(f, p)| wildcard_ci(f, p))
}

fn segments(path: &str) -> Vec<&str> {
    path.split('\\').filter(|s| !s.is_empty()).collect()
}
