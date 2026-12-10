//! The credential-store definition file, `credential-targets.yaml` (#181).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::config::CredentialGroup;
use super::pattern::{PathEnv, PathPattern, PatternError};
use crate::dsl::Limits;

/// The built-in definition file.
pub const BUILTIN_TARGETS_YAML: &str = include_str!("../../data/credential-targets.yaml");

/// Largest definition file accepted, in bytes.
pub const MAX_TARGETS_BYTES: usize = 1024 * 1024;

/// One identity allowed to touch a store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerSpec {
    /// Where the image must be installed. Captures bind to the target's.
    pub path: String,
    /// The signer's publisher, if the owner must be one publisher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The product name, if the owner must be one product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
}

/// One store, as written in the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSpec {
    /// A stable dotted ID, for example `browser.profile.logins`.
    pub id: String,
    /// The rule group.
    pub group: CredentialGroup,
    /// What the store is.
    pub description: String,
    /// Path patterns of the store's files.
    pub paths: Vec<String>,
    /// Identities allowed to touch the store.
    #[serde(default)]
    pub owners: Vec<OwnerSpec>,
    /// Shared owner sets, by name.
    #[serde(default)]
    pub owner_sets: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSpec {
    version: String,
    #[serde(default)]
    owner_sets: BTreeMap<String, Vec<OwnerSpec>>,
    targets: Vec<TargetSpec>,
}

/// A compiled owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    /// The install location.
    pub path: PathPattern,
    /// Required publisher.
    pub publisher: Option<String>,
    /// Required product.
    pub product: Option<String>,
}

/// A compiled store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The stable ID.
    pub id: String,
    /// The rule group.
    pub group: CredentialGroup,
    /// What the store is.
    pub description: String,
    /// The store's files.
    pub paths: Vec<PathPattern>,
    /// Who may touch it.
    pub owners: Vec<Owner>,
}

/// The compiled definition file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialTargets {
    /// The pack version, `major.minor.patch`.
    pub version: String,
    /// SHA-256 of the file as loaded, lowercase hex.
    pub sha256: String,
    /// Every store.
    pub targets: Vec<Target>,
}

/// Why a definition file was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetsError {
    /// The file is larger than [`MAX_TARGETS_BYTES`].
    TooLarge,
    /// The YAML or its shape is wrong.
    Parse(String),
    /// `version` is not `major.minor.patch`.
    BadVersion(String),
    /// Two targets share an ID, or an ID is not dotted lowercase.
    BadId(String),
    /// A target has no paths.
    NoPaths(String),
    /// A target names an owner set that does not exist.
    UnknownOwnerSet(String),
    /// A pattern did not compile.
    Pattern {
        /// The target.
        id: String,
        /// The error.
        error: PatternError,
    },
    /// An owner pattern uses a capture its target never sets, which would
    /// let it match anything.
    UnboundCapture {
        /// The target.
        id: String,
        /// The capture.
        capture: String,
    },
}

impl fmt::Display for TargetsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "the definition file is over {MAX_TARGETS_BYTES} bytes"),
            Self::Parse(e) => write!(f, "the definition file is malformed: {e}"),
            Self::BadVersion(v) => write!(f, "`{v}` is not a major.minor.patch version"),
            Self::BadId(id) => write!(f, "target ID `{id}` is invalid or repeated"),
            Self::NoPaths(id) => write!(f, "target `{id}` has no paths"),
            Self::UnknownOwnerSet(s) => write!(f, "owner set `{s}` is not defined"),
            Self::Pattern { id, error } => write!(f, "target `{id}`: {error}"),
            Self::UnboundCapture { id, capture } => write!(
                f,
                "target `{id}`: owner capture `{{{capture}}}` is not set by any store path"
            ),
        }
    }
}

impl std::error::Error for TargetsError {}

fn valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn valid_id(id: &str) -> bool {
    id.split('.').count() >= 2
        && id.split('.').all(|w| {
            let mut b = w.bytes();
            b.next().is_some_and(|c| c.is_ascii_lowercase())
                && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
}

fn captures(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = pattern;
    while let Some(start) = rest.find('{') {
        let after = rest.get(start + 1..).unwrap_or_default();
        let Some(end) = after.find('}') else { break };
        out.push(after.get(..end).unwrap_or_default().to_owned());
        rest = after.get(end + 1..).unwrap_or_default();
    }
    out
}

impl CredentialTargets {
    /// The built-in definitions for a standard install.
    ///
    /// # Panics
    ///
    /// Never: the built-in file is checked by the tests.
    #[must_use]
    #[expect(clippy::expect_used, reason = "the built-in file is checked by tests")]
    pub fn builtin() -> Self {
        Self::parse(BUILTIN_TARGETS_YAML, &PathEnv::default())
            .expect("the built-in credential targets compile")
    }

    /// Parses and compiles a definition file.
    pub fn parse(text: &str, env: &PathEnv) -> Result<Self, TargetsError> {
        if text.len() > MAX_TARGETS_BYTES {
            return Err(TargetsError::TooLarge);
        }
        let limits = Limits {
            max_bytes: MAX_TARGETS_BYTES,
            ..Limits::DEFAULT
        };
        let value = crate::dsl::to_json_value(text, &limits)
            .map_err(|e| TargetsError::Parse(e.to_string()))?;
        let spec: FileSpec =
            serde_json::from_value(value).map_err(|e| TargetsError::Parse(e.to_string()))?;
        if !valid_version(&spec.version) {
            return Err(TargetsError::BadVersion(spec.version));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut targets = Vec::with_capacity(spec.targets.len());
        for t in spec.targets {
            if !valid_id(&t.id) || !seen.insert(t.id.clone()) {
                return Err(TargetsError::BadId(t.id));
            }
            if t.paths.is_empty() {
                return Err(TargetsError::NoPaths(t.id));
            }
            let pattern_err = |error| TargetsError::Pattern {
                id: t.id.clone(),
                error,
            };
            let paths = t
                .paths
                .iter()
                .map(|p| PathPattern::compile(p, env))
                .collect::<Result<Vec<_>, _>>()
                .map_err(pattern_err)?;
            let mut specs = t.owners.clone();
            for set in &t.owner_sets {
                let owners = spec
                    .owner_sets
                    .get(set)
                    .ok_or_else(|| TargetsError::UnknownOwnerSet(set.clone()))?;
                specs.extend(owners.iter().cloned());
            }
            // An owner capture must be bound by *every* store path, or a
            // store path that leaves it unset would let it match anything.
            for o in &specs {
                for cap in captures(&o.path) {
                    let bound = t.paths.iter().all(|p| captures(p).contains(&cap));
                    if !bound {
                        return Err(TargetsError::UnboundCapture {
                            id: t.id.clone(),
                            capture: cap,
                        });
                    }
                }
            }
            let owners = specs
                .into_iter()
                .map(|o| {
                    Ok(Owner {
                        path: PathPattern::compile(&o.path, env)?,
                        publisher: o.publisher,
                        product: o.product,
                    })
                })
                .collect::<Result<Vec<_>, PatternError>>()
                .map_err(|error| TargetsError::Pattern {
                    id: t.id.clone(),
                    error,
                })?;
            targets.push(Target {
                id: t.id,
                group: t.group,
                description: t.description,
                paths,
                owners,
            });
        }
        let mut sha256 = String::with_capacity(64);
        for b in Sha256::digest(text.as_bytes()) {
            use std::fmt::Write as _;
            let _ = write!(sha256, "{b:02x}");
        }
        Ok(Self {
            version: spec.version,
            sha256,
            targets,
        })
    }
}
