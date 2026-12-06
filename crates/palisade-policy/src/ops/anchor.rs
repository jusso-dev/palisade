//! Index anchors of single criteria (#42).
//!
//! An anchor is a set of keys guaranteed to intersect an object's facts whenever
//! the criterion matches, using the same normalisation as [`CompiledCriterion::compile`](super::CompiledCriterion::compile).

use crate::context::{normalize_principal, normalize_sid};
use crate::facts::PathVariable;
use crate::model::{Criterion, Field, FieldClass, Operator, SubjectComponent, TbsPosition};

use super::{fold, fold_path_value, is_path_name, normalize_hex, path_value};

/// The keys of one criterion's anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LeafAnchor {
    /// Decoded digests of a hash field, all of the field's length.
    Hash(Field, Vec<Vec<u8>>),
    /// Decoded SHA-256 leaf certificate thumbprints.
    Thumbprint(Vec<[u8; 32]>),
    /// Lower-case hex TBS hashes of the leaf certificate (`position: leaf`, #31).
    LeafTbs(Vec<String>),
    /// Folded text of a text or file-name field, including signer publisher/issuer.
    Text(Field, Vec<String>),
    /// Path prefixes and path variables of `path.full` or `path.directory`.
    Path {
        /// `path.full` or `path.directory`.
        field: Field,
        /// Folded literal prefixes, each ending before a `\` or at its end; never empty.
        prefixes: Vec<String>,
        /// The variables that values start with.
        variables: Vec<PathVariable>,
    },
    /// Canonical SIDs or object IDs of a principal field.
    Principal(Field, Vec<String>),
}

impl LeafAnchor {
    /// Anchor ordering for an `all` node: cheapest fact round first, then most selective.
    pub(crate) fn rank(&self) -> (usize, u8) {
        (
            crate::demand::FactSet::of_field(self.field()).round(),
            self.selectivity(),
        )
    }

    const fn selectivity(&self) -> u8 {
        match self {
            Self::Hash(..) => 0,
            Self::Thumbprint(_) | Self::LeafTbs(_) => 1,
            Self::Text(Field::SignerPublisher, _) => 2,
            Self::Text(..) => 3,
            Self::Principal(..) => 4,
            Self::Path { .. } => 5,
        }
    }

    /// The field the anchor reads.
    pub(crate) const fn field(&self) -> Field {
        match self {
            Self::Hash(field, _)
            | Self::Text(field, _)
            | Self::Path { field, .. }
            | Self::Principal(field, _) => *field,
            Self::Thumbprint(_) => Field::SignerLeafThumbprint,
            Self::LeafTbs(_) => Field::SignerTbsHash,
        }
    }
}

/// The anchor of a criterion, if it has one (`None` if unanchored or uncompilable).
pub(crate) fn leaf_anchor(c: &Criterion) -> Option<LeafAnchor> {
    if !c.operator.is_positive() || !c.operator.applies_to(c.field.class()) {
        return None;
    }
    let field = c.field;
    if field.is_signer() {
        let leaf_tbs = field == Field::SignerTbsHash
            && c.signer.as_deref().and_then(|o| o.position) == Some(TbsPosition::Leaf);
        let probed = leaf_tbs
            || matches!(
                field,
                Field::SignerLeafThumbprint | Field::SignerPublisher | Field::SignerIssuer
            );
        let widened = c.signer.as_deref().is_some_and(|o| {
            o.accept_status.is_some()
                || o.allow_digest_mismatch
                || o.component.is_some_and(|k| k != SubjectComponent::Cn)
        });
        if !probed || widened {
            return None;
        }
    }
    match (field.class(), c.operator) {
        (FieldClass::Digest, Operator::Equals) => Some(LeafAnchor::LeafTbs(
            c.values
                .iter()
                .map(|v| normalize_hex(v).filter(|h| matches!(h.len(), 40 | 64 | 96 | 128)))
                .collect::<Option<_>>()?,
        )),
        (FieldClass::Hash { hex_len }, Operator::Equals) => {
            let digests = c
                .values
                .iter()
                .map(|v| {
                    normalize_hex(v)
                        .filter(|h| h.len() == hex_len)
                        .and_then(|h| decode_hex(&h))
                })
                .collect::<Option<Vec<Vec<u8>>>>()?;
            if field == Field::SignerLeafThumbprint {
                let thumbprints = digests
                    .into_iter()
                    .map(|d| <[u8; 32]>::try_from(d.as_slice()).ok())
                    .collect::<Option<Vec<_>>>()?;
                Some(LeafAnchor::Thumbprint(thumbprints))
            } else {
                Some(LeafAnchor::Hash(field, digests))
            }
        }
        (FieldClass::Text | FieldClass::FileName, Operator::Equals) if is_text_field(field) => {
            Some(LeafAnchor::Text(
                field,
                c.values
                    .iter()
                    .map(|v| {
                        if is_path_name(field) {
                            fold_path_value(v, false)
                        } else {
                            fold(v, false)
                        }
                    })
                    .collect(),
            ))
        }
        (FieldClass::Path, Operator::Equals | Operator::StartsWith | Operator::Wildcard)
            if matches!(field, Field::PathFull | Field::PathDirectory) =>
        {
            let wildcard = c.operator == Operator::Wildcard;
            let (mut prefixes, mut variables) = (Vec::new(), Vec::new());
            for v in &c.values {
                let (variable, text, _) = path_value(v, wildcard).ok()?;
                if let Some(variable) = variable {
                    variables.push(variable);
                    continue;
                }
                let folded = fold_path_value(&text, false);
                let literal = match (wildcard, folded.find(['*', '?', '['])) {
                    (true, Some(end)) => folded[..end].rfind('\\').map(|cut| &folded[..cut])?,
                    _ => trim_separator(&folded),
                };
                if literal.is_empty() {
                    return None;
                }
                prefixes.push(literal.to_owned());
            }
            variables.sort();
            variables.dedup();
            Some(LeafAnchor::Path {
                field,
                prefixes,
                variables,
            })
        }
        (FieldClass::Sid, Operator::Equals) => Some(LeafAnchor::Principal(
            field,
            c.values
                .iter()
                .map(|v| normalize_sid(v))
                .collect::<Option<_>>()?,
        )),
        (FieldClass::PrincipalSet, Operator::MemberOf) => Some(LeafAnchor::Principal(
            field,
            c.values
                .iter()
                .map(|v| normalize_principal(v))
                .collect::<Option<_>>()?,
        )),
        _ => None,
    }
}

const fn is_text_field(field: Field) -> bool {
    matches!(
        field,
        Field::MetaOriginalFilename
            | Field::MetaInternalName
            | Field::MetaFileDescription
            | Field::MetaProductName
            | Field::MetaCompanyName
            | Field::SignerPublisher
            | Field::SignerIssuer
            | Field::PathFileName
            | Field::PathExtension
    )
}

fn trim_separator(s: &str) -> &str {
    s.strip_suffix('\\').unwrap_or(s)
}

/// The bytes of an even number of hex digits in either case.
pub(crate) fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let mut out = vec![0u8; hex.len() / 2];
    decode_hex_into(hex, &mut out).map(|()| out)
}

/// Decodes `hex` into `out` (which must be half its length) without allocating.
pub(crate) fn decode_hex_into(hex: &str, out: &mut [u8]) -> Option<()> {
    let digits = hex.as_bytes();
    if digits.len() != out.len() * 2 {
        return None;
    }
    for (byte, &[hi, lo]) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Some(())
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Prefixes of a folded path fact before each `\` and without a trailing `\`; zero-allocation.
pub(crate) fn probe_prefixes(fact: &str) -> impl Iterator<Item = &str> {
    fact.match_indices('\\')
        .map(move |(i, _)| &fact[..i])
        .chain(core::iter::once(trim_separator(fact)))
        .filter(|p| !p.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SignerOptions;

    fn crit(field: Field, operator: Operator, values: &[&str]) -> Criterion {
        Criterion::new(field, operator, values.iter().copied())
    }

    fn prefixes(anchor: Option<LeafAnchor>) -> Vec<String> {
        match anchor {
            Some(LeafAnchor::Path { prefixes, .. }) => prefixes,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hashes_are_decoded() {
        assert_eq!(
            leaf_anchor(&crit(
                Field::HashSha256,
                Operator::Equals,
                &[&"AB".repeat(32)]
            )),
            Some(LeafAnchor::Hash(Field::HashSha256, vec![vec![0xab; 32]]))
        );
        assert_eq!(
            leaf_anchor(&crit(
                Field::SignerLeafThumbprint,
                Operator::Equals,
                &[&format!("0x{}", "01".repeat(32))]
            )),
            Some(LeafAnchor::Thumbprint(vec![[1; 32]]))
        );
        let mut tbs = crit(Field::SignerTbsHash, Operator::Equals, &[&"AB".repeat(32)]);
        assert_eq!(leaf_anchor(&tbs), None);
        for (pos, want) in [
            (
                TbsPosition::Leaf,
                Some(LeafAnchor::LeafTbs(vec!["ab".repeat(32)])),
            ),
            (TbsPosition::Root, None),
            (TbsPosition::Intermediate, None),
            (TbsPosition::Any, None),
        ] {
            tbs.signer = Some(Box::new(SignerOptions {
                position: Some(pos),
                ..Default::default()
            }));
            assert_eq!(leaf_anchor(&tbs), want, "{pos:?}");
        }
        assert_eq!(
            leaf_anchor(&crit(
                Field::HashSha256,
                Operator::NotEquals,
                &[&"ab".repeat(32)]
            )),
            None
        );
    }

    #[test]
    fn path_prefixes() {
        for (op, val, want) in [
            (Operator::Equals, r"C:\Tools\a.exe", r"C:\TOOLS\A.EXE"),
            (Operator::StartsWith, r"c:\tools\", r"C:\TOOLS"),
            (
                Operator::Wildcard,
                r"C:\Program Files\App*\x.exe",
                r"C:\PROGRAM FILES",
            ),
            (Operator::Wildcard, r"C:\a\b\*.exe", r"C:\A\B"),
            (Operator::Wildcard, r"C:\a\b", r"C:\A\B"),
            (Operator::Equals, r"C:\", "C:"),
        ] {
            assert_eq!(
                prefixes(leaf_anchor(&crit(Field::PathFull, op, &[val]))),
                [want],
                "{val}"
            );
        }
        for (op, val) in [
            (Operator::Wildcard, r"**\cmd.exe"),
            (Operator::Wildcard, r"?:\x\y"),
            (Operator::Wildcard, r"C*"),
            (Operator::EndsWith, r".exe"),
            (Operator::NotEquals, r"C:\a"),
        ] {
            assert_eq!(
                leaf_anchor(&crit(Field::PathFull, op, &[val])),
                None,
                "{val}"
            );
        }
        assert_eq!(
            leaf_anchor(&crit(
                Field::PathDirectory,
                Operator::StartsWith,
                &[r"%PROGRAMFILES%\App"]
            )),
            Some(LeafAnchor::Path {
                field: Field::PathDirectory,
                prefixes: vec![],
                variables: vec![PathVariable::ProgramFiles],
            })
        );
    }

    #[test]
    fn text_and_principals() {
        assert_eq!(
            leaf_anchor(&crit(
                Field::SignerPublisher,
                Operator::Equals,
                &["Example Ltd"]
            )),
            Some(LeafAnchor::Text(
                Field::SignerPublisher,
                vec!["EXAMPLE LTD".into()]
            ))
        );
        let mut cs = crit(Field::MetaProductName, Operator::Equals, &["Suite"]);
        cs.case_sensitive = Some(true);
        assert_eq!(
            leaf_anchor(&cs),
            Some(LeafAnchor::Text(
                Field::MetaProductName,
                vec!["SUITE".into()]
            ))
        );
        assert_eq!(
            leaf_anchor(&crit(Field::UserSid, Operator::Equals, &["s-1-5-032-544"])),
            Some(LeafAnchor::Principal(
                Field::UserSid,
                vec!["S-1-5-32-544".into()]
            ))
        );
        assert_eq!(
            leaf_anchor(&crit(
                Field::UserGroups,
                Operator::MemberOf,
                &["S-1-5-32-544"]
            ))
            .map(|a| a.field()),
            Some(Field::UserGroups)
        );
        for (field, op, val) in [
            (Field::MetaProductName, Operator::Contains, "S"),
            (Field::MetaFileVersion, Operator::Equals, "1.0"),
            (Field::UserGroups, Operator::NotMemberOf, "S-1-5-32-544"),
            (Field::DeviceHostname, Operator::Equals, "h"),
        ] {
            assert_eq!(leaf_anchor(&crit(field, op, &[val])), None, "{field:?}");
        }
    }

    #[test]
    fn probe_prefixes_end_at_separators() {
        for (input, want) in [
            (r"C:\A\B.EXE", &["C:", r"C:\A", r"C:\A\B.EXE"][..]),
            (r"C:\", &["C:", "C:"][..]),
            (
                r"\\SRV\SHARE\X",
                &[r"\", r"\\SRV", r"\\SRV\SHARE", r"\\SRV\SHARE\X"][..],
            ),
        ] {
            assert_eq!(probe_prefixes(input).collect::<Vec<_>>(), want, "{input}");
        }
    }

    #[test]
    fn hex_decoding() {
        assert_eq!(decode_hex("00ffA0"), Some(vec![0, 0xff, 0xa0]));
        assert_eq!(decode_hex("0g"), None);
        let mut out = [0u8; 2];
        assert_eq!(decode_hex_into("abc", &mut out), None);
    }
}
