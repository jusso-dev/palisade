//! Embedded Authenticode signature verification for PowerShell, VBScript, JScript, and WSF scripts.

#![forbid(unsafe_code)]

pub mod jar;
pub mod python_stub;
mod text;

use std::io::Read;
use std::path::Path;

use serde::Serialize;

use crate::authenticode::verify::{Expected, check};
use crate::authenticode::{
    AuthenticodeHashes, AuthenticodeStatus, InvalidReason, ReportWarning, SignatureError,
    SignatureInfo, SignatureKind, SignatureReport, SignatureStatus, SignedMetadata, SigningState,
    TrustConfig, TrustReport, VerifyOptions, asn1, evaluate_trust, pkcs7,
};
use crate::catalog::FileDigests;
use crate::hash::{AlgorithmSet, Digest, FlatHashes, HashAlgorithm};

pub use text::MAX_SIGNATURE_SIZE;
pub(crate) use text::decode_base64;

/// Default maximum script size whose signature is checked (32 MiB).
pub const DEFAULT_MAX_SCRIPT_SIZE: u64 = 32 * 1024 * 1024;

/// A script format, classified by the subject interface package (SIP) that signs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScriptKind {
    /// PowerShell scripts, modules, and data files (`.ps1`, `.psm1`, `.psd1`).
    PowerShell,
    /// PowerShell XML files (`.ps1xml`, `.psc1`, `.cdxml`).
    PowerShellXml,
    /// Managed object format files (`.mof`), signed by the PowerShell SIP.
    Mof,
    /// VBScript (`.vbs`).
    VbScript,
    /// JScript (`.js`).
    JScript,
    /// Windows Script Files (`.wsf`).
    WindowsScriptFile,
    /// Encoded VBScript (`.vbe`); never read, always reported unsigned.
    EncodedVbScript,
    /// Encoded JScript (`.jse`); never read, always reported unsigned.
    EncodedJScript,
    /// Windows Script Components (`.wsc`, `.sct`); never read, always reported unsigned.
    ScriptComponent,
}

impl ScriptKind {
    /// Returns the kind matching a file extension (without the dot, case-insensitive).
    #[must_use]
    pub fn from_extension(ext: &str) -> Option<Self> {
        Some(match ext.to_ascii_lowercase().as_str() {
            "ps1" | "psm1" | "psd1" => Self::PowerShell,
            "ps1xml" | "psc1" | "cdxml" => Self::PowerShellXml,
            "mof" => Self::Mof,
            "vbs" => Self::VbScript,
            "js" => Self::JScript,
            "wsf" => Self::WindowsScriptFile,
            "vbe" => Self::EncodedVbScript,
            "jse" => Self::EncodedJScript,
            "wsc" | "sct" => Self::ScriptComponent,
            _ => return None,
        })
    }

    /// Returns the kind matching `path`'s extension.
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        Self::from_extension(path.extension()?.to_str()?)
    }

    /// Whether the format is an encoded script, which is never read.
    #[must_use]
    pub const fn is_encoded(self) -> bool {
        matches!(self, Self::EncodedVbScript | Self::EncodedJScript)
    }

    /// Whether signatures in this format are verified.
    #[must_use]
    pub const fn signature_supported(self) -> bool {
        self.style().is_some()
    }

    const fn unsupported_warning(self) -> Option<ScriptWarning> {
        match self {
            Self::EncodedVbScript | Self::EncodedJScript => {
                Some(ScriptWarning::UnsupportedEncoding)
            }
            Self::ScriptComponent => Some(ScriptWarning::UnsupportedFormat),
            _ => None,
        }
    }

    const fn style(self) -> Option<&'static Style> {
        match self {
            Self::PowerShell => Some(&POWERSHELL),
            Self::PowerShellXml => Some(&POWERSHELL_XML),
            Self::Mof => Some(&MOF),
            Self::VbScript => Some(&VBSCRIPT),
            Self::JScript => Some(&JSCRIPT),
            Self::WindowsScriptFile => Some(&WSF),
            Self::EncodedVbScript | Self::EncodedJScript | Self::ScriptComponent => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Style {
    begin: &'static str,
    end: &'static str,
    prefix: &'static str,
    suffix: &'static str,
    powershell: bool,
    allows_text_after: bool,
    sip_guid: [u8; 16],
}

impl Style {
    pub(crate) const fn hashes_bom(&self) -> bool {
        self.powershell
    }
    pub(crate) const fn hashes_position(&self) -> bool {
        !self.powershell
    }
    const fn sip_version(&self) -> u32 {
        if self.powershell { 0x0001_0000 } else { 1 }
    }
}

const POWERSHELL_SIP: [u8; 16] = [
    0x1f, 0xcc, 0x3b, 0x60, 0x59, 0x4b, 0x08, 0x4e, 0xb7, 0x24, 0xd2, 0xc6, 0x29, 0x7e, 0xf3, 0x51,
];

const fn ps(
    begin: &'static str,
    end: &'static str,
    prefix: &'static str,
    suffix: &'static str,
) -> Style {
    Style {
        begin,
        end,
        prefix,
        suffix,
        powershell: true,
        allows_text_after: false,
        sip_guid: POWERSHELL_SIP,
    }
}

const fn wsh(
    begin: &'static str,
    end: &'static str,
    prefix: &'static str,
    allows_text_after: bool,
    sip_guid: [u8; 16],
) -> Style {
    Style {
        begin,
        end,
        prefix,
        suffix: "",
        powershell: false,
        allows_text_after,
        sip_guid,
    }
}

const POWERSHELL: Style = ps(
    "# SIG # Begin signature block",
    "# SIG # End signature block",
    "# ",
    "",
);
const POWERSHELL_XML: Style = ps(
    "<!-- SIG # Begin signature block -->",
    "<!-- SIG # End signature block -->",
    "<!-- ",
    " -->",
);
const MOF: Style = ps(
    "/* SIG # Begin signature block */",
    "/* SIG # End signature block */",
    "/* ",
    " */",
);
const VBSCRIPT: Style = wsh(
    "'' SIG '' Begin signature block",
    "'' SIG '' End signature block",
    "'' SIG '' ",
    false,
    [
        0x4e, 0xf0, 0x29, 0x16, 0x99, 0x27, 0xb5, 0x4d, 0x8f, 0xe5, 0xac, 0xe1, 0x0f, 0x17, 0xeb,
        0xab,
    ],
);
const JSCRIPT: Style = wsh(
    "// SIG // Begin signature block",
    "// SIG // End signature block",
    "// SIG // ",
    false,
    [
        0x10, 0xe0, 0xc9, 0x06, 0xce, 0x38, 0xd4, 0x11, 0xa2, 0xa3, 0x00, 0x10, 0x4b, 0xd3, 0x50,
        0x90,
    ],
);
const WSF: Style = wsh(
    "<signature>",
    "</signature>",
    "** SIG ** ",
    true,
    [
        0x70, 0x05, 0x61, 0x1a, 0xce, 0x38, 0xd4, 0x11, 0xa2, 0xa3, 0x00, 0x10, 0x4b, 0xd3, 0x50,
        0x90,
    ],
);

/// How a script's text is encoded, determined by its byte order mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TextEncoding {
    /// No byte order mark.
    NoBom,
    /// UTF-8 with a byte order mark.
    Utf8Bom,
    /// UTF-16LE with a byte order mark.
    Utf16Le,
    /// UTF-16BE with a byte order mark.
    Utf16Be,
}

/// Reason a script's text cannot be decoded or digested without ambiguity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TextIssue {
    /// BOM-less text contains a non-ASCII byte.
    NonAsciiWithoutBom,
    /// BOM-less text contains a NUL byte.
    NulWithoutBom,
    /// UTF-8 BOM text contains invalid UTF-8.
    InvalidUtf8,
    /// UTF-16 text has an odd byte length.
    OddUtf16Length,
    /// UTF-16 text contains an unpaired surrogate.
    UnpairedSurrogate,
    /// File begins with a UTF-32LE byte order mark.
    Utf32Bom,
    /// UTF-16BE text in a PowerShell format that does not sign UTF-16BE.
    Utf16BeNotSigned,
    /// Non-ASCII UTF-8 BOM text in a Windows Script Host format with no defined OS digest.
    NonAsciiUtf8,
}

/// Reason a signature block is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BlockError {
    /// Begin or end marker appears more than once anywhere in the file.
    MultipleBlocks,
    /// End marker present without a begin marker.
    MissingBegin,
    /// Begin marker present without an end marker.
    MissingEnd,
    /// Begin line is not preceded by CRLF.
    NoLineBreakBefore,
    /// Block line (0 is the begin line) does not end in CRLF.
    BadLineEnding {
        /// Line offset from the begin line.
        line: usize,
    },
    /// End line lacks a trailing line break.
    Unterminated,
    /// Data line does not match the format's prefix, base64, and suffix.
    BadLine {
        /// Line offset from the begin line.
        line: usize,
    },
    /// Signature block contains no data lines.
    Empty,
    /// Trailing text follows the end line where none is allowed.
    NotAtEnd,
    /// Decoded signature exceeds [`MAX_SIGNATURE_SIZE`].
    TooLarge,
    /// Joined payload is not strict base64.
    Base64,
    /// Trailing bytes follow the DER SignedData.
    TrailingData,
    /// WSF signature block is not followed by `</job>`.
    OutsideJob,
}

crate::impl_display!(BlockError => {
    Self::MultipleBlocks => "more than one signature block";
    Self::MissingBegin => "a signature block end with no beginning";
    Self::MissingEnd => "a signature block with no end";
    Self::NoLineBreakBefore => "the signature block is not preceded by a CRLF";
    Self::BadLineEnding { line } => "block line {line} does not end in CRLF";
    Self::Unterminated => "the block's end line has no line break";
    Self::BadLine { line } => "block line {line} is not a signature line";
    Self::Empty => "the signature block is empty";
    Self::NotAtEnd => "text follows the signature block";
    Self::TooLarge => "the signature exceeds {MAX_SIGNATURE_SIZE} bytes";
    Self::Base64 => "the signature block is not valid base64";
    Self::TrailingData => "bytes follow the signature in the block";
    Self::OutsideJob => "no </job> follows the signature block";
});

/// Reason a signed script is not validly signed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptInvalidReason {
    /// Script text cannot be decoded unambiguously.
    Text(TextIssue),
    /// Signature block is malformed.
    Block(BlockError),
    /// Decoded signature failed verification.
    Signature(SignatureStatus),
}

/// Overall signing state of a script.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptSigningState {
    /// No signature block (or an unread unsupported format).
    Unsigned,
    /// Signature is cryptographically valid.
    Valid,
    /// Signature is valid but the script content changed after signing.
    DigestMismatch,
    /// Script carries an invalid or malformed signature block.
    Invalid(ScriptInvalidReason),
    /// File exceeds [`ScriptOptions::max_size`] and was not read.
    TooLargeForSignatureCheck {
        /// File size in bytes.
        size: u64,
        /// Configured limit in bytes.
        limit: u64,
    },
}

/// Non-fatal warning recorded during script inspection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScriptWarning {
    /// Encoded script format (`.vbe`, `.jse`) is not read.
    UnsupportedEncoding,
    /// Unsupported script format (`.wsc`, `.sct`) is not read.
    UnsupportedFormat,
    /// Nested signatures were checked as DER but not verified.
    NestedSignaturesIgnored(usize),
}

/// Byte span of a well-formed signature block, including its leading CRLF and trailing line break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct BlockLocation {
    /// File offset in bytes.
    pub offset: u64,
    /// Block length in bytes.
    pub len: u64,
}

/// Options for [`verify_script`] and [`verify_script_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptOptions {
    /// Maximum file size to read; defaults to [`DEFAULT_MAX_SCRIPT_SIZE`].
    pub max_size: u64,
    /// Signature verification options.
    pub verify: VerifyOptions,
}

impl Default for ScriptOptions {
    fn default() -> Self {
        Self {
            max_size: DEFAULT_MAX_SCRIPT_SIZE,
            verify: VerifyOptions::default(),
        }
    }
}

/// Verification report for a script's embedded signature and digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptReport {
    /// Script format used for parsing.
    pub kind: ScriptKind,
    /// File size in bytes.
    pub size: u64,
    /// Detected text encoding, or `None` if not read.
    pub encoding: Option<TextEncoding>,
    /// Text decoding or digest ambiguity issue, if any.
    pub text_issue: Option<TextIssue>,
    /// Overall signing state.
    pub signing_state: ScriptSigningState,
    /// Location of the signature block when well-formed.
    pub block: Option<BlockLocation>,
    /// Authenticode signature report containing at most one [`SignatureKind::Script`] entry.
    pub signatures: SignatureReport,
    /// SIP digests over the script text without the block, when defined.
    pub sip_digests: Option<FlatHashes>,
    /// Whether the script text outside the signature block is empty.
    pub empty_text: bool,
    /// SHA-256 of UTF-8 text without BOM/block and with CRLF/CR normalized to LF.
    pub normalised_hash: Option<Digest>,
    /// Non-fatal warnings encountered during inspection.
    pub warnings: Vec<ScriptWarning>,
}

impl ScriptReport {
    /// Returns the decoded script signature, if present.
    #[must_use]
    pub fn signature(&self) -> Option<&SignatureInfo> {
        self.signatures.signatures.first()
    }

    /// Returns the SIP digests suitable for catalog lookup (empty when [`Self::empty_text`] is true).
    #[must_use]
    pub fn catalog_digests(&self) -> FileDigests {
        if self.empty_text {
            return FileDigests::default();
        }
        let get = |alg| self.sip_digests.as_ref()?.get(alg).cloned();
        FileDigests {
            flat_sha256: get(HashAlgorithm::Sha256),
            flat_sha1: get(HashAlgorithm::Sha1),
            ..FileDigests::default()
        }
    }
}

fn not_read(kind: ScriptKind, options: &ScriptOptions) -> ScriptReport {
    ScriptReport {
        kind,
        size: 0,
        encoding: None,
        text_issue: None,
        signing_state: ScriptSigningState::Unsigned,
        block: None,
        signatures: SignatureReport {
            entries: Vec::new(),
            signatures: Vec::new(),
            primary: None,
            signing_state: SigningState::Unsigned,
            tolerate_digest_mismatch: options.verify.tolerate_digest_mismatch,
            image_status: AuthenticodeStatus::Conformant,
            warnings: Vec::new(),
        },
        sip_digests: None,
        empty_text: false,
        normalised_hash: None,
        warnings: Vec::new(),
    }
}

fn fail(mut report: ScriptReport, why: ScriptInvalidReason) -> ScriptReport {
    report.signatures.signing_state = SigningState::Invalid(InvalidReason::ScriptSignatureBlock);
    report.signing_state = ScriptSigningState::Invalid(why);
    report
}

/// Reads `data` as `kind` and verifies any embedded signature block.
#[must_use]
pub fn verify_script(data: &[u8], kind: ScriptKind, options: &ScriptOptions) -> ScriptReport {
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let mut report = ScriptReport {
        size,
        ..not_read(kind, options)
    };
    let Some(style) = kind.style() else {
        report.warnings.extend(kind.unsupported_warning());
        return report;
    };
    if size > options.max_size {
        report.signing_state = ScriptSigningState::TooLargeForSignatureCheck {
            size,
            limit: options.max_size,
        };
        return report;
    }

    let (text, mut issue) = text::Text::new(data);
    if issue.is_none() && text.encoding == TextEncoding::Utf16Be && style.powershell {
        issue = Some(TextIssue::Utf16BeNotSigned);
    }
    let digest_issue = (issue.is_none()
        && text.encoding == TextEncoding::Utf8Bom
        && !style.powershell
        && !text.is_ascii())
    .then_some(TextIssue::NonAsciiUtf8);
    report.encoding = Some(text.encoding);
    report.text_issue = issue.or(digest_issue);

    let block = match (text.count(style.begin), text.count(style.end)) {
        (0, 0) => None,
        (b, e) if b > 1 || e > 1 => {
            return fail(
                report,
                ScriptInvalidReason::Block(BlockError::MultipleBlocks),
            );
        }
        (0, _) => return fail(report, ScriptInvalidReason::Block(BlockError::MissingBegin)),
        _ => {
            if let Some(issue) = issue {
                return fail(report, ScriptInvalidReason::Text(issue));
            }
            let parsed = text
                .find(style.begin)
                .ok_or(BlockError::MissingEnd)
                .and_then(|at| text.parse_block(at, style))
                .and_then(|block| {
                    if style.allows_text_after && !text.contains_from(block.end, "</job>") {
                        Err(BlockError::OutsideJob)
                    } else {
                        Ok(block)
                    }
                });
            match parsed {
                Ok(block) => Some(block),
                Err(e) => return fail(report, ScriptInvalidReason::Block(e)),
            }
        }
    };
    if issue.is_some() {
        return report;
    }

    let mut digests = text.digests(
        block.as_ref(),
        style,
        AlgorithmSet::SHA256 | AlgorithmSet::SHA1,
    );
    report.empty_text = digests.empty;
    if !digests.empty {
        report.normalised_hash = digests.normalised.clone();
    }
    let Some(block) = block else {
        if !style.allows_text_after && digest_issue.is_none() {
            report.sip_digests = digests.sip;
        }
        return report;
    };
    let start_off = text.byte_offset(block.start);
    report.block = Some(BlockLocation {
        offset: start_off,
        len: text.byte_offset(block.end).saturating_sub(start_off),
    });
    if digest_issue.is_none() {
        report.sip_digests = digests.sip.clone();
    }
    if let Some(issue) = digest_issue {
        return fail(report, ScriptInvalidReason::Text(issue));
    }

    let der = match text::decode_base64(&block.payload) {
        Some(der) if der.len() <= MAX_SIGNATURE_SIZE => der,
        Some(_) => return fail(report, ScriptInvalidReason::Block(BlockError::TooLarge)),
        None => return fail(report, ScriptInvalidReason::Block(BlockError::Base64)),
    };
    let signed = match parse_signature(&der, style) {
        Ok(signed) => signed,
        Err(Parse::Block(e)) => return fail(report, ScriptInvalidReason::Block(e)),
        Err(Parse::Signature(e)) => {
            let status = SignatureStatus::Malformed(e);
            report.signatures.signing_state =
                SigningState::Invalid(InvalidReason::Signature(status.clone()));
            report.signatures.signatures.push(SignatureInfo {
                kind: SignatureKind::Script,
                total: 1,
                ..crate::authenticode::verify::blank(status.clone())
            });
            report.signing_state =
                ScriptSigningState::Invalid(ScriptInvalidReason::Signature(status));
            return report;
        }
    };

    if let Some(alg) = signed
        .indirect
        .digest_alg
        .as_ref()
        .ok()
        .and_then(|a| a.hash_algorithm())
        .filter(|a| digests.sip.as_ref().is_some_and(|d| d.get(*a).is_none()))
    {
        let mut algorithms = AlgorithmSet::SHA256 | AlgorithmSet::SHA1;
        algorithms.insert(alg);
        digests = text.digests(Some(&block), style, algorithms);
    }
    let script_digests = AuthenticodeHashes {
        digests: digests
            .sip
            .as_ref()
            .map(|d| d.digests.clone())
            .unwrap_or_default(),
        hashed_bytes: digests.sip.as_ref().map_or(0, |d| d.size),
        status: AuthenticodeStatus::Conformant,
        page_hashes: None,
        policy_header: None,
    };
    report.sip_digests = digests.sip;

    if !signed.signer.nested.is_empty() {
        report.warnings.push(ScriptWarning::NestedSignaturesIgnored(
            signed.signer.nested.len(),
        ));
    }
    let info = SignatureInfo {
        kind: SignatureKind::Script,
        total: 1,
        ..check(
            &signed,
            &Expected::Digests(&script_digests),
            &options.verify,
        )
    };
    if info.untrusted_signer_attrs {
        report
            .signatures
            .warnings
            .push(ReportWarning::DigestMismatchTolerated { signature: 0 });
    }
    report.signing_state = match &info.status {
        SignatureStatus::Valid => ScriptSigningState::Valid,
        SignatureStatus::DigestMismatch => ScriptSigningState::DigestMismatch,
        other => ScriptSigningState::Invalid(ScriptInvalidReason::Signature(other.clone())),
    };
    let valid = info.status.is_valid();
    report.signatures.signing_state = if valid {
        SigningState::Valid
    } else {
        SigningState::Invalid(InvalidReason::Signature(info.status.clone()))
    };
    report.signatures.primary = valid.then_some(0);
    report.signatures.signatures.push(info);
    report
}

enum Parse {
    Block(BlockError),
    Signature(SignatureError),
}

fn parse_signature<'a>(der: &'a [u8], style: &Style) -> Result<pkcs7::SignedData<'a>, Parse> {
    let (signed, sip, trailing) =
        pkcs7::parse_sip_content_info(der, 0).map_err(Parse::Signature)?;
    if !trailing.is_empty() {
        return Err(Parse::Block(BlockError::TrailingData));
    }
    let mut whole = asn1::Reader::new(der, 0);
    whole
        .read(asn1::tag::SEQUENCE)
        .and_then(|tlv| asn1::validate_strict(&tlv))
        .map_err(|e| Parse::Signature(e.into()))?;
    if sip.guid != style.sip_guid || sip.version != style.sip_version() {
        return Err(Parse::Signature(SignatureError::SipMismatch));
    }
    Ok(signed)
}

/// Reads the regular file at `path` as `kind` within [`ScriptOptions::max_size`] and checks its signature.
pub fn verify_script_file(
    path: &Path,
    kind: ScriptKind,
    options: &ScriptOptions,
) -> std::io::Result<ScriptReport> {
    verify_script_file_with(path, kind, options, || {})
}

fn verify_script_file_with(
    path: &Path,
    kind: ScriptKind,
    options: &ScriptOptions,
    after_path_check: impl FnOnce(),
) -> std::io::Result<ScriptReport> {
    let not_a_file = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file");
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_a_file());
    }
    after_path_check();
    let file = crate::hash::open_without_blocking(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_a_file());
    }
    let size = metadata.len();
    if !kind.signature_supported() {
        return Ok(ScriptReport {
            size,
            ..verify_script(&[], kind, options)
        });
    }
    if size > options.max_size {
        return Ok(ScriptReport {
            size,
            signing_state: ScriptSigningState::TooLargeForSignatureCheck {
                size,
                limit: options.max_size,
            },
            ..not_read(kind, options)
        });
    }
    let mut data = Vec::new();
    file.take(options.max_size.saturating_add(1))
        .read_to_end(&mut data)?;
    Ok(verify_script(&data, kind, options))
}

/// Which trust anchor sets a script signature chain may terminate in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptAnchorPolicy {
    /// Machine root store only, matching OS script verification.
    OsRootStore,
    /// Policy trust bundle only.
    PolicyAnchors,
    /// Either anchor set; policy anchors are tried first.
    #[default]
    Either,
}

/// Candidate trust anchor sets for [`evaluate_script_trust`].
#[derive(Debug, Clone, Copy)]
pub struct ScriptTrustAnchors<'a> {
    /// Policy trust bundle.
    pub policy: &'a TrustConfig,
    /// Machine root store, if available.
    pub os_root_store: Option<&'a TrustConfig>,
}

/// Anchor set in which a trusted script chain terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScriptAnchorSource {
    /// Machine root store.
    OsRootStore,
    /// Policy trust bundle.
    PolicyAnchors,
}

/// Trust evaluation verdict for a script signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptTrust {
    /// Anchor policy applied.
    pub policy: ScriptAnchorPolicy,
    /// Anchor set that trusted the signer, or `None` if untrusted.
    pub anchor: Option<ScriptAnchorSource>,
    /// Underlying trust report from the winning (or first tried) anchor set.
    pub trust: TrustReport,
    /// Signed metadata attributes from the trusted signer, if trusted.
    pub signed_metadata: Option<SignedMetadata>,
    /// `(publisher, product)` pair when both are present and the signer is trusted.
    pub publisher_product: Option<(String, String)>,
}

/// Evaluates trust of `report`'s signature against `anchors` under `policy`.
#[must_use]
pub fn evaluate_script_trust(
    report: &ScriptReport,
    anchors: &ScriptTrustAnchors<'_>,
    policy: ScriptAnchorPolicy,
) -> ScriptTrust {
    let empty = TrustConfig::new();
    let candidates: &[(ScriptAnchorSource, Option<&TrustConfig>)] = match policy {
        ScriptAnchorPolicy::OsRootStore => {
            &[(ScriptAnchorSource::OsRootStore, anchors.os_root_store)]
        }
        ScriptAnchorPolicy::PolicyAnchors => {
            &[(ScriptAnchorSource::PolicyAnchors, Some(anchors.policy))]
        }
        ScriptAnchorPolicy::Either => &[
            (ScriptAnchorSource::PolicyAnchors, Some(anchors.policy)),
            (ScriptAnchorSource::OsRootStore, anchors.os_root_store),
        ],
    };
    let mut first = None;
    for (source, config) in candidates {
        let trust = evaluate_trust(&report.signatures, config.unwrap_or(&empty), None);
        let signed_metadata = trust
            .primary
            .filter(|_| report.signing_state == ScriptSigningState::Valid)
            .and_then(|p| report.signatures.signatures.get(p))
            .and_then(|s| s.signer.as_ref())
            .map(|a| a.signed_metadata.clone());
        if let Some(signed_metadata) = signed_metadata {
            let product = signed_metadata
                .product
                .as_ref()
                .filter(|p| !p.trim().is_empty() && !p.chars().any(char::is_control));
            let publisher_product = trust
                .identity
                .as_ref()
                .and_then(|i| i.publisher_name.as_ref())
                .zip(product)
                .map(|(p, product)| (p.value.clone(), product.clone()));
            return ScriptTrust {
                policy,
                anchor: Some(*source),
                trust,
                signed_metadata: Some(signed_metadata),
                publisher_product,
            };
        }
        first.get_or_insert(trust);
    }
    ScriptTrust {
        policy,
        anchor: None,
        trust: first.unwrap_or_else(|| evaluate_trust(&report.signatures, &empty, None)),
        signed_metadata: None,
        publisher_product: None,
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_fifo_swapped_in_after_the_path_check_is_refused_without_blocking() {
        let dir = std::env::temp_dir().join(format!("palisade-script-swap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("swap.ps1");
        std::fs::write(&path, b"Write-Output 1\r\n").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = path.clone();
        std::thread::spawn(move || {
            let swap = || {
                std::fs::remove_file(&worker).unwrap();
                assert!(
                    std::process::Command::new("mkfifo")
                        .arg(&worker)
                        .status()
                        .unwrap()
                        .success()
                );
            };
            let _ = tx.send(verify_script_file_with(
                &worker,
                ScriptKind::PowerShell,
                &ScriptOptions::default(),
                swap,
            ));
        });
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("verify_script_file blocked on a FIFO swapped in after the path check");
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        assert!(!std::fs::metadata(&path).unwrap().is_file(), "the swap ran");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
