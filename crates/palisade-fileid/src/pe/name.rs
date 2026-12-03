//! Name normalisation for matching version-info fields (#45).

#![forbid(unsafe_code)]

use unicode_normalization::UnicodeNormalization;

use crate::fsctx::fold_case;

/// A version-info string with its match forms.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NormalizedName {
    original: String,
    normalized: String,
    folded: String,
}

impl NormalizedName {
    /// Normalises `original` (cut at NUL, trimmed, whitespace-collapsed, NFC, case-folded).
    #[must_use]
    pub fn new(original: &str) -> Self {
        let unpadded = original.split('\0').next().unwrap_or_default();
        let mut collapsed = String::with_capacity(unpadded.len());
        for word in unpadded.split_whitespace() {
            if !collapsed.is_empty() {
                collapsed.push(' ');
            }
            collapsed.push_str(word);
        }
        let normalized: String = collapsed.nfc().collect();
        let folded = fold_case(&normalized);
        Self {
            original: original.to_owned(),
            normalized,
            folded,
        }
    }

    /// The string as the file has it.
    #[must_use]
    pub fn original(&self) -> &str {
        &self.original
    }
    /// Trimmed, whitespace-collapsed, NFC.
    #[must_use]
    pub fn normalized(&self) -> &str {
        &self.normalized
    }
    /// [`Self::normalized`], case-folded for case-insensitive matching.
    #[must_use]
    pub fn folded(&self) -> &str {
        &self.folded
    }
    /// Whether `other` matches this name case-insensitively.
    #[must_use]
    pub fn matches(&self, other: &str) -> bool {
        self.folded == Self::new(other).folded
    }
}
