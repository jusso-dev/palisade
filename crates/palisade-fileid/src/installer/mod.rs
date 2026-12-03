//! Windows Installer package parser (`.msi`, `.msp`, `.mst`, `.msm`), Authenticode verification, and normalised hashing.

#![forbid(unsafe_code)]

/// Bounded MS-CFB compound file reader.
pub mod cfb;
/// Windows Installer string pool, stream-name coding, and table reader.
pub mod database;
/// OLE `\u{5}SummaryInformation` property-set reader.
pub mod summary;

use crate::authenticode::pkcs7::Subject;
use crate::authenticode::verify::{Expected, verify_detached};
use crate::authenticode::{
    AuthenticodeHashes, AuthenticodeStatus, SignatureKind, SignatureReport, SignatureStatus,
};
use crate::hash::{AlgorithmSet, Digest, HashAlgorithm, MultiHasher, Sha256Stream};
use crate::pe::version::FileVersionQuad;

use cfb::{CfbError, CompoundFile, Entry};
use database::{Database, TableError, Value};
use summary::{SummaryError, SummaryInfo, pid};

/// Maximum installer package size read (1 GiB).
pub const MAX_INSTALLER_SIZE: u64 = 1024 * 1024 * 1024;
/// Maximum `\u{5}DigitalSignature` stream size read (16 MiB).
pub const MAX_SIGNATURE_SIZE: u64 = 16 * 1024 * 1024;
/// Maximum summary information stream size parsed (1 MiB).
pub const MAX_SUMMARY_SIZE: u64 = 1024 * 1024;
/// Maximum rows extracted from each inventory table.
pub const MAX_INVENTORY_ROWS: usize = 4096;

/// Root CLSID for a Windows Installer database (`000C1084-...`).
pub const CLSID_DATABASE: [u8; 16] = clsid(0x000c_1084);
/// Root CLSID for a Windows Installer patch (`000C1086-...`).
pub const CLSID_PATCH: [u8; 16] = clsid(0x000c_1086);
/// Root CLSID for a Windows Installer transform (`000C1082-...`).
pub const CLSID_TRANSFORM: [u8; 16] = clsid(0x000c_1082);
/// Installer SIP subject GUID in `SPC_SIPINFO` (`000C10F1-...`).
pub const SIP_GUID_MSI: [u8; 16] = clsid(0x000c_10f1);

const fn clsid(first: u32) -> [u8; 16] {
    let b = first.to_le_bytes();
    [
        b[0], b[1], b[2], b[3], 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
    ]
}

const DIGITAL_SIGNATURE: &str = "\u{5}DigitalSignature";
const DIGITAL_SIGNATURE_EX: &str = "\u{5}MsiDigitalSignatureEx";
const SUMMARY_INFORMATION: &str = "\u{5}SummaryInformation";
const DOC_SUMMARY_INFORMATION: &str = "\u{5}DocumentSummaryInformation";
const NORMALISED_TAG: &[u8] = b"palisade-msi-normalised-v1\0";

/// Kind of Windows Installer package determined by root CLSID and tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InstallerKind {
    /// Installer database (`.msi`).
    Msi,
    /// Installer patch (`.msp`).
    Msp,
    /// Installer transform (`.mst`).
    Mst,
    /// Merge module (`.msm`, database with a `ModuleSignature` table).
    Msm,
}

/// Fatal error preventing a file from being parsed as an installer package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InstallerError {
    /// Package size exceeds [`MAX_INSTALLER_SIZE`].
    TooLarge(u64),
    /// Compound file container is invalid or malformed.
    Container(CfbError),
    /// Root storage CLSID is not a Windows Installer type.
    NotInstaller,
}

crate::impl_display_error!(InstallerError => {
    Self::TooLarge(n) => "package of {n} bytes exceeds {MAX_INSTALLER_SIZE}";
    Self::Container(e) => "compound file: {e}";
    Self::NotInstaller => "not a Windows Installer package";
});

/// Non-fatal anomaly observed while parsing an installer package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InstallerWarning {
    /// A database table or catalog failed to parse.
    Table(TableError),
    /// Summary information stream was malformed or oversized.
    Summary(SummaryError),
    /// Package has no summary information stream.
    NoSummary,
    /// String pool contained bytes that decoded lossily in its codepage.
    LossyStrings,
    /// An inventory table exceeded [`MAX_INVENTORY_ROWS`] and was truncated.
    InventoryTruncated(&'static str),
    /// `\u{5}MsiDigitalSignatureEx` present without `\u{5}DigitalSignature`.
    OrphanSignatureEx,
    /// `\u{5}DigitalSignature` is a storage rather than a stream.
    SignatureNotStream,
    /// Signature or `MsiDigitalSignatureEx` stream exceeds size limits.
    SignatureTooLarge,
    /// Unreferenced trailing bytes follow the last CFB sector.
    TrailingData(u64),
}

/// Raw GUID property text and whether it matches `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuidText {
    /// Raw property text as stored.
    pub text: String,
    /// Whether the text is a well-formed braced hex GUID.
    pub well_formed: bool,
}

impl GuidText {
    fn new(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            well_formed: is_braced_guid(text),
        }
    }

    /// Returns the canonical uppercased braced GUID if well-formed.
    #[must_use]
    pub fn canonical(&self) -> Option<String> {
        self.well_formed.then(|| self.text.to_ascii_uppercase())
    }
}

fn is_braced_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 38
        && b.first() == Some(&b'{')
        && b.last() == Some(&b'}')
        && b.iter().enumerate().skip(1).take(36).all(|(i, c)| match i {
            9 | 14 | 19 | 24 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Extracted `Property` table identity rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Properties {
    /// `ProductCode` property.
    pub product_code: Option<GuidText>,
    /// `UpgradeCode` property.
    pub upgrade_code: Option<GuidText>,
    /// `ProductName` property.
    pub product_name: Option<String>,
    /// Raw `ProductVersion` property string.
    pub product_version_text: Option<String>,
    /// Parsed `ProductVersion` quad.
    pub product_version: Option<FileVersionQuad>,
    /// `Manufacturer` property.
    pub manufacturer: Option<String>,
    /// `ProductLanguage` property.
    pub product_language: Option<String>,
    /// `ALLUSERS` property.
    pub all_users: Option<String>,
    /// `MSIINSTALLPERUSER` property.
    pub install_per_user: Option<String>,
    /// `ARPSYSTEMCOMPONENT` property.
    pub arp_system_component: Option<String>,
}

/// Decoded `\u{5}SummaryInformation` fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SummaryFields {
    /// Summary codepage (PID 1).
    pub codepage: Option<i32>,
    /// Title (PID 2).
    pub title: Option<String>,
    /// Subject (PID 3).
    pub subject: Option<String>,
    /// Author (PID 4).
    pub author: Option<String>,
    /// Keywords (PID 5).
    pub keywords: Option<String>,
    /// Comments (PID 6).
    pub comments: Option<String>,
    /// Template (PID 7).
    pub template: Option<String>,
    /// Last author / transforms (PID 8).
    pub last_author: Option<String>,
    /// Revision number / PackageCode / patch or transform codes (PID 9).
    pub revision: Option<String>,
    /// Created FILETIME (PID 12).
    pub created: Option<u64>,
    /// Last saved FILETIME (PID 13).
    pub last_saved: Option<u64>,
    /// Last printed FILETIME (PID 11).
    pub last_printed: Option<u64>,
    /// Minimum installer version (PID 14).
    pub page_count: Option<i32>,
    /// Source image flags (PID 15).
    pub word_count: Option<i32>,
    /// Transform validation and error-suppression flags (PID 16).
    pub char_count: Option<i32>,
    /// Creating application (PID 18).
    pub app_name: Option<String>,
    /// Security level (PID 19).
    pub security: Option<i32>,
}

impl SummaryFields {
    fn from_info(info: &SummaryInfo) -> Self {
        let text = |id| info.text(id).map(str::to_owned);
        Self {
            codepage: info.int(pid::CODEPAGE),
            title: text(pid::TITLE),
            subject: text(pid::SUBJECT),
            author: text(pid::AUTHOR),
            keywords: text(pid::KEYWORDS),
            comments: text(pid::COMMENTS),
            template: text(pid::TEMPLATE),
            last_author: text(pid::LAST_AUTHOR),
            revision: text(pid::REVISION),
            created: info.time(pid::CREATED),
            last_saved: info.time(pid::LAST_SAVED),
            last_printed: info.time(pid::LAST_PRINTED),
            page_count: info.int(pid::PAGE_COUNT),
            word_count: info.int(pid::WORD_COUNT),
            char_count: info.int(pid::CHAR_COUNT),
            app_name: text(pid::APP_NAME),
            security: info.int(pid::SECURITY),
        }
    }

    /// Returns the platform prefix from `template` before `;`.
    #[must_use]
    pub fn platform(&self) -> Option<&str> {
        let p = self
            .template
            .as_deref()?
            .split(';')
            .next()
            .unwrap_or_default();
        (!p.is_empty()).then_some(p)
    }

    /// Returns numeric language IDs from `template` after `;`.
    #[must_use]
    pub fn languages(&self) -> Vec<u16> {
        self.template
            .as_deref()
            .and_then(|t| t.split_once(';'))
            .map(|(_, l)| l.split(',').filter_map(|x| x.trim().parse().ok()).collect())
            .unwrap_or_default()
    }
}

/// Source image flags stored in the summary `word_count` property.
pub mod source_flags {
    /// Short file names.
    pub const SHORT_NAMES: i32 = 0x1;
    /// Compressed source files.
    pub const COMPRESSED: i32 = 0x2;
    /// Administrative installation image.
    pub const ADMIN_IMAGE: i32 = 0x4;
    /// Elevation not required.
    pub const NO_ELEVATION: i32 = 0x8;
}

/// Target and metadata information for a `.msp` patch package.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchInfo {
    /// Patch code GUID (first GUID in summary revision).
    pub patch_code: Option<GuidText>,
    /// Patch GUIDs obsoleted by this patch.
    pub obsoletes: Vec<GuidText>,
    /// Target product codes from summary template.
    pub target_product_codes: Vec<GuidText>,
    /// Transform names from summary last-author.
    pub transforms: Vec<String>,
    /// `MsiPatchMetadata` `Classification`.
    pub classification: Option<String>,
    /// `MsiPatchMetadata` `DisplayName`.
    pub display_name: Option<String>,
    /// `MsiPatchMetadata` `ManufacturerName`.
    pub manufacturer_name: Option<String>,
    /// `MsiPatchMetadata` `TargetProductName`.
    pub target_product_name: Option<String>,
}

/// Transform validation flags stored in the upper 16 bits of summary `char_count`.
pub mod transform_validation {
    /// Language must match.
    pub const LANGUAGE: u32 = 0x0001;
    /// Product code must match.
    pub const PRODUCT: u32 = 0x0002;
    /// Platform must match.
    pub const PLATFORM: u32 = 0x0004;
    /// Major version must match.
    pub const MAJOR_VERSION: u32 = 0x0008;
    /// Major and minor versions must match.
    pub const MINOR_VERSION: u32 = 0x0010;
    /// Major, minor, and update versions must match.
    pub const UPDATE_VERSION: u32 = 0x0020;
    /// Target version must be less than base.
    pub const NEW_LESS_BASE: u32 = 0x0040;
    /// Target version must be less than or equal to base.
    pub const NEW_LESS_EQUAL_BASE: u32 = 0x0080;
    /// Target version must equal base.
    pub const NEW_EQUAL_BASE: u32 = 0x0100;
    /// Target version must be greater than or equal to base.
    pub const NEW_GREATER_EQUAL_BASE: u32 = 0x0200;
    /// Target version must be greater than base.
    pub const NEW_GREATER_BASE: u32 = 0x0400;
    /// Upgrade code must match.
    pub const UPGRADE_CODE: u32 = 0x0800;
}

/// Target and validation information for a `.mst` transform package.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransformInfo {
    /// Original target product code.
    pub target_product_code: Option<GuidText>,
    /// Original target product version.
    pub target_version: Option<String>,
    /// Upgraded product code produced by the transform.
    pub upgraded_product_code: Option<GuidText>,
    /// Upgraded product version produced by the transform.
    pub upgraded_version: Option<String>,
    /// Upgrade code, if present in summary revision.
    pub upgrade_code: Option<GuidText>,
    /// Validation bitmask ([`transform_validation`]).
    pub validation: u32,
    /// Suppressed error-condition bitmask.
    pub error_conditions: u32,
}

/// Embedded `Binary` table entry and stream size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryEntry {
    /// `Binary.Name` key.
    pub name: String,
    /// Byte length of the `Binary.<Name>` stream, if present.
    pub size: Option<u64>,
}

/// Executable kind of a `CustomAction` row decoded from its low type bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CustomActionKind {
    /// Native DLL custom action.
    Dll,
    /// Executable custom action.
    Exe,
    /// JScript custom action.
    JScript,
    /// VBScript custom action.
    VbScript,
    /// Non-executable or nested-install custom action.
    Other,
}

/// Decoded `CustomAction` table row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomAction {
    /// `Action` key.
    pub action: String,
    /// Raw `Type` integer.
    pub raw_type: i32,
    /// Decoded executable kind.
    pub kind: CustomActionKind,
    /// Source location bits (`raw_type & 0x30`).
    pub source_bits: i32,
    /// `Source` column text.
    pub source: Option<String>,
    /// `Target` column text.
    pub target: Option<String>,
    /// Whether the action runs deferred without impersonation (`0x800`).
    pub no_impersonate: bool,
}

impl CustomAction {
    /// Whether this custom action executes code (DLL, EXE, JScript, or VBScript).
    #[must_use]
    pub fn is_executable_content(&self) -> bool {
        !matches!(self.kind, CustomActionKind::Other)
    }
}

/// Embedded cabinet entry from the `Media` table (`#name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedCabinet {
    /// Stream name without the leading `#`.
    pub name: String,
    /// Byte length of the cabinet stream, if present.
    pub size: Option<u64>,
}

/// Inventory of embedded binaries, custom actions, and cabinets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmbeddedContent {
    /// Rows from the `Binary` table.
    pub binaries: Vec<BinaryEntry>,
    /// Rows from the `CustomAction` table.
    pub custom_actions: Vec<CustomAction>,
    /// Embedded cabinet rows from the `Media` table.
    pub cabinets: Vec<EmbeddedCabinet>,
}

impl EmbeddedContent {
    /// Whether any listed custom action runs executable content.
    #[must_use]
    pub fn has_executable_actions(&self) -> bool {
        self.custom_actions
            .iter()
            .any(CustomAction::is_executable_content)
    }
}

/// Strength classification of [`InstallerIdentity::normalised_sha256`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NormalisedHashStrength {
    /// Medium strength (timestamp- and signature-independent content hash).
    Medium,
}

/// Extracted identity, signature report, and hashes for a Windows Installer package.
#[derive(Debug, Clone)]
pub struct InstallerIdentity {
    /// Package kind (`.msi`, `.msp`, `.mst`, `.msm`).
    pub kind: InstallerKind,
    /// Root storage CLSID.
    pub clsid: [u8; 16],
    /// String pool codepage, if read.
    pub codepage: Option<u32>,
    /// `Property` table values (databases and merge modules only).
    pub properties: Properties,
    /// Decoded summary information fields.
    pub summary: SummaryFields,
    /// Database or merge module PackageCode from summary revision.
    pub package_code: Option<GuidText>,
    /// Patch metadata when `kind == InstallerKind::Msp`.
    pub patch: Option<PatchInfo>,
    /// Transform metadata when `kind == InstallerKind::Mst`.
    pub transform: Option<TransformInfo>,
    /// Embedded executable inventory (databases and merge modules only).
    pub embedded: EmbeddedContent,
    /// Embedded Authenticode signature report, if `\u{5}DigitalSignature` stream exists.
    pub signature: Option<SignatureReport>,
    /// MSI content SHA-256 covered by the signature and catalogs.
    pub content_sha256: Digest,
    /// Flat SHA-256 of the entire file.
    pub flat_sha256: Digest,
    /// Timestamp- and signature-independent normalised SHA-256.
    pub normalised_sha256: Digest,
    /// Strength classification of `normalised_sha256`.
    pub normalised_strength: NormalisedHashStrength,
    /// Non-fatal warnings encountered while parsing.
    pub warnings: Vec<InstallerWarning>,
}

impl InstallerIdentity {
    /// Returns the parsed `ProductVersion` quad, if present.
    #[must_use]
    pub fn product_version(&self) -> Option<FileVersionQuad> {
        self.properties.product_version
    }

    /// Whether the embedded signature verified cryptographically against package content.
    #[must_use]
    pub fn signature_valid(&self) -> bool {
        self.signature.as_ref().is_some_and(|r| r.primary.is_some())
    }

    /// Returns target product codes for a patch, or an empty slice otherwise.
    #[must_use]
    pub fn patch_targets(&self) -> &[GuidText] {
        self.patch
            .as_ref()
            .map_or(&[], |p| p.target_product_codes.as_slice())
    }
}

/// Parses a Windows Installer package from memory.
pub fn parse_installer(data: &[u8]) -> Result<InstallerIdentity, InstallerError> {
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if size > MAX_INSTALLER_SIZE {
        return Err(InstallerError::TooLarge(size));
    }
    let cf = CompoundFile::parse(data).map_err(InstallerError::Container)?;
    let clsid = cf.root.clsid;
    let base_kind = match clsid {
        CLSID_DATABASE => InstallerKind::Msi,
        CLSID_PATCH => InstallerKind::Msp,
        CLSID_TRANSFORM => InstallerKind::Mst,
        _ => return Err(InstallerError::NotInstaller),
    };
    let root = cf.root.clone();
    let db = Database::open(cf, &root);
    let mut warnings = Vec::new();
    let is_database = base_kind == InstallerKind::Msi;
    let has_tables = root
        .children
        .iter()
        .any(|c| !c.is_storage && c.name.first() == Some(&0x4840));
    match &db.strings {
        Err(e) if is_database || has_tables => warnings.push(InstallerWarning::Table(e.clone())),
        Ok(p) if p.lossy => warnings.push(InstallerWarning::LossyStrings),
        _ => {}
    }
    if let Some(e) = &db.catalog_error
        && db.strings.is_ok()
        && is_database
    {
        warnings.push(InstallerWarning::Table(e.clone()));
    }

    let kind = if is_database && db.has_table("ModuleSignature") {
        InstallerKind::Msm
    } else {
        base_kind
    };
    if db.cf.trailing_bytes > 0 {
        warnings.push(InstallerWarning::TrailingData(db.cf.trailing_bytes));
    }

    let mut summary_raw: Option<&Entry> = None;
    let summary_stream = root
        .children
        .iter()
        .find(|c| is_special_stream(c, SUMMARY_INFORMATION));
    let summary_info = match summary_stream {
        Some(e) if e.size <= MAX_SUMMARY_SIZE => {
            match summary::parse(&db.cf.stream(e), database::decode) {
                Ok(info) => Some(info),
                Err(err) => {
                    warnings.push(InstallerWarning::Summary(err));
                    summary_raw = Some(e);
                    None
                }
            }
        }
        Some(e) => {
            warnings.push(InstallerWarning::Summary(SummaryError::Header("too large")));
            summary_raw = Some(e);
            None
        }
        None => {
            warnings.push(InstallerWarning::NoSummary);
            None
        }
    };
    let summary_fields = summary_info
        .as_ref()
        .map(SummaryFields::from_info)
        .unwrap_or_default();

    let properties = if is_database {
        read_properties(&db, &mut warnings)
    } else {
        Properties::default()
    };
    let package_code = matches!(kind, InstallerKind::Msi | InstallerKind::Msm)
        .then(|| summary_fields.revision.as_deref().map(GuidText::new))
        .flatten();
    let patch =
        (kind == InstallerKind::Msp).then(|| read_patch(&db, &summary_fields, &mut warnings));
    let transform = (kind == InstallerKind::Mst).then(|| read_transform(&summary_fields));
    let embedded = if is_database {
        read_embedded(&db, &mut warnings)
    } else {
        EmbeddedContent::default()
    };

    let content = content_digests(&db.cf, &root);
    let signature = read_signature(&db.cf, &root, &content, &mut warnings);
    let content_sha256 = content
        .get(HashAlgorithm::Sha256)
        .cloned()
        .unwrap_or_else(|| {
            let mut h = Sha256Stream::default();
            let include_ex = root
                .children
                .iter()
                .any(|c| is_special_stream(c, DIGITAL_SIGNATURE_EX));
            hash_storage(&db.cf, &root, true, include_ex, &mut |c| h.update(c));
            h.finish()
        });
    let summary_for_hash = match (&summary_info, summary_raw) {
        (Some(info), _) => NormalisedSummary::Parsed(info),
        (None, Some(raw)) => NormalisedSummary::Raw(raw),
        (None, None) => NormalisedSummary::Absent,
    };
    let normalised_sha256 = normalised_hash(&db.cf, &root, summary_for_hash);

    Ok(InstallerIdentity {
        kind,
        clsid,
        codepage: db.strings.as_ref().ok().map(|p| p.codepage),
        properties,
        summary: summary_fields,
        package_code,
        patch,
        transform,
        embedded,
        signature,
        content_sha256,
        flat_sha256: crate::hash::sha256_of(data),
        normalised_sha256,
        normalised_strength: NormalisedHashStrength::Medium,
        warnings,
    })
}

fn read_properties(db: &Database<'_>, warnings: &mut Vec<InstallerWarning>) -> Properties {
    let mut out = Properties::default();
    let Some(table) = open_table(db, "Property", warnings) else {
        return out;
    };
    let (Ok(key), Ok(value)) = (
        table.string_column("Property"),
        table.string_column("Value"),
    ) else {
        push_table_warning(warnings, schema("Property", "Property/Value"));
        return out;
    };
    let set = |slot: &mut Option<String>, v: &str| {
        slot.get_or_insert_with(|| v.to_owned());
    };
    for row in table.rows() {
        let (Some(&k), Some(&v)) = (row.get(key), row.get(value)) else {
            continue;
        };
        let (Some(k), Some(v)) = (db.text(k), db.text(v)) else {
            continue;
        };
        match k {
            "ProductCode" => {
                out.product_code.get_or_insert_with(|| GuidText::new(v));
            }
            "UpgradeCode" => {
                out.upgrade_code.get_or_insert_with(|| GuidText::new(v));
            }
            "ProductName" => set(&mut out.product_name, v),
            "ProductVersion" if out.product_version_text.is_none() => {
                out.product_version = parse_product_version(v);
                out.product_version_text = Some(v.to_owned());
            }
            "Manufacturer" => set(&mut out.manufacturer, v),
            "ProductLanguage" => set(&mut out.product_language, v),
            "ALLUSERS" => set(&mut out.all_users, v),
            "MSIINSTALLPERUSER" => set(&mut out.install_per_user, v),
            "ARPSYSTEMCOMPONENT" => set(&mut out.arp_system_component, v),
            _ => {}
        }
    }
    out
}

fn push_table_warning(warnings: &mut Vec<InstallerWarning>, e: TableError) {
    let w = InstallerWarning::Table(e);
    if !warnings.contains(&w) {
        warnings.push(w);
    }
}

/// Parses an MSI `ProductVersion` (`major.minor.build[.revision]`, major/minor <= 255).
#[must_use]
pub fn parse_product_version(text: &str) -> Option<FileVersionQuad> {
    let parts: Vec<&str> = text.split('.').collect();
    if !(1..=4).contains(&parts.len()) {
        return None;
    }
    let mut v = [0_u16; 4];
    for (slot, part) in v.iter_mut().zip(&parts) {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    let [a, b, c, d] = v;
    (a <= 255 && b <= 255).then_some(FileVersionQuad(a, b, c, d))
}

fn guids(list: &str) -> Vec<GuidText> {
    list.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(GuidText::new)
        .collect()
}

fn open_table(
    db: &Database<'_>,
    name: &str,
    warnings: &mut Vec<InstallerWarning>,
) -> Option<database::Table> {
    match db.table(name) {
        Ok(t) => t,
        Err(e) => {
            push_table_warning(warnings, e);
            None
        }
    }
}

fn take_inventory<'a>(
    t: &'a database::Table,
    name: &'static str,
    warnings: &mut Vec<InstallerWarning>,
) -> impl Iterator<Item = &'a [Value]> {
    if t.row_count() > MAX_INVENTORY_ROWS {
        warnings.push(InstallerWarning::InventoryTruncated(name));
    }
    t.rows().take(MAX_INVENTORY_ROWS)
}

fn read_patch(
    db: &Database<'_>,
    summary: &SummaryFields,
    warnings: &mut Vec<InstallerWarning>,
) -> PatchInfo {
    let mut out = PatchInfo::default();
    if let Some(rev) = &summary.revision {
        let mut rest = rev.as_str();
        while rest.len() >= 38 && rest.is_char_boundary(38) {
            let (head, tail) = rest.split_at(38);
            let g = GuidText::new(head);
            if out.patch_code.is_none() {
                out.patch_code = Some(g);
            } else {
                out.obsoletes.push(g);
            }
            rest = tail;
        }
        if out.patch_code.is_none() {
            out.patch_code = Some(GuidText::new(rev));
        }
    }
    if let Some(t) = &summary.template {
        out.target_product_codes = guids(t);
    }
    if let Some(t) = &summary.last_author {
        out.transforms = t
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    if db.strings.is_ok()
        && let Some(table) = open_table(db, "MsiPatchMetadata", warnings)
    {
        if let (Ok(c), Ok(p), Ok(v)) = (
            table.string_column("Company"),
            table.string_column("Property"),
            table.string_column("Value"),
        ) {
            let set = |slot: &mut Option<String>, val: &str| {
                slot.get_or_insert_with(|| val.to_owned());
            };
            for row in take_inventory(&table, "MsiPatchMetadata", warnings) {
                if row.get(c).and_then(|&x| db.text(x)).is_some() {
                    continue;
                }
                let (Some(k), Some(val)) = (
                    row.get(p).and_then(|&x| db.text(x)),
                    row.get(v).and_then(|&x| db.text(x)),
                ) else {
                    continue;
                };
                match k {
                    "Classification" => set(&mut out.classification, val),
                    "DisplayName" => set(&mut out.display_name, val),
                    "ManufacturerName" => set(&mut out.manufacturer_name, val),
                    "TargetProductName" => set(&mut out.target_product_name, val),
                    _ => {}
                }
            }
        } else {
            push_table_warning(
                warnings,
                schema("MsiPatchMetadata", "Company/Property/Value"),
            );
        }
    }
    out
}

fn schema(table: &str, column: &'static str) -> TableError {
    TableError::Schema {
        table: table.into(),
        column,
    }
}

fn read_transform(summary: &SummaryFields) -> TransformInfo {
    let mut out = TransformInfo::default();
    let flags = u32::from_ne_bytes(summary.char_count.unwrap_or(0).to_ne_bytes());
    out.validation = flags >> 16;
    out.error_conditions = flags & 0xffff;
    if let Some(rev) = &summary.revision {
        let mut fields = rev.split(';');
        let split = |s: Option<&str>| -> (Option<GuidText>, Option<String>) {
            let Some(s) = s else { return (None, None) };
            if s.len() >= 38 && s.is_char_boundary(38) {
                let (g, v) = s.split_at(38);
                (
                    Some(GuidText::new(g)),
                    (!v.is_empty()).then(|| v.to_owned()),
                )
            } else {
                (Some(GuidText::new(s)), None)
            }
        };
        (out.target_product_code, out.target_version) = split(fields.next());
        (out.upgraded_product_code, out.upgraded_version) = split(fields.next());
        out.upgrade_code = fields
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(GuidText::new);
    }
    out
}

/// Checks that exactly one `InstallExecuteSequence` row for `action` with `condition` runs before `before`.
#[must_use]
pub fn action_scheduled_before(data: &[u8], action: &str, condition: &str, before: &str) -> bool {
    let positions = || {
        if u64::try_from(data.len()).ok()? > MAX_INSTALLER_SIZE {
            return None;
        }
        let cf = CompoundFile::parse(data).ok()?;
        let root = cf.root.clone();
        let db = Database::open(cf, &root);
        let table = db.table("InstallExecuteSequence").ok()??;
        let (name, guard, seq) = (
            table.string_column("Action").ok()?,
            table.string_column("Condition").ok()?,
            table.int_column("Sequence").ok()?,
        );
        let (mut first, mut last) = (None, None);
        for row in table.rows() {
            let entry = db.text(*row.get(name)?)?;
            if entry != action && entry != before {
                continue;
            }
            let Value::Int(position) = *row.get(seq)? else {
                return None;
            };
            let slot = if entry == action {
                if db.text(*row.get(guard)?) != Some(condition) {
                    return None;
                }
                &mut first
            } else {
                &mut last
            };
            if slot.replace(position).is_some() {
                return None;
            }
        }
        Some((first?, last?))
    };
    positions().is_some_and(|(first, last)| first > 0 && first < last)
}

fn read_embedded(db: &Database<'_>, warnings: &mut Vec<InstallerWarning>) -> EmbeddedContent {
    let mut out = EmbeddedContent::default();
    let stream_size = |name: &str| db.stream_entry(name, false).map(|e| e.size);

    if let Some(t) = open_table(db, "Binary", warnings) {
        match t.string_column("Name") {
            Ok(n) => {
                for row in take_inventory(&t, "Binary", warnings) {
                    if let Some(name) = row.get(n).and_then(|&v| db.text(v)) {
                        out.binaries.push(BinaryEntry {
                            name: name.to_owned(),
                            size: stream_size(&format!("Binary.{name}")),
                        });
                    }
                }
            }
            Err(_) => push_table_warning(warnings, schema("Binary", "Name")),
        }
    }

    if let Some(t) = open_table(db, "CustomAction", warnings) {
        match (
            t.string_column("Action"),
            t.int_column("Type"),
            t.string_column("Source"),
            t.string_column("Target"),
        ) {
            (Ok(a), Ok(ty), Ok(src), Ok(tgt)) => {
                for row in take_inventory(&t, "CustomAction", warnings) {
                    let Some(action) = row.get(a).and_then(|&v| db.text(v)) else {
                        continue;
                    };
                    let raw_type = match row.get(ty) {
                        Some(Value::Int(v)) => *v,
                        _ => 0,
                    };
                    out.custom_actions.push(CustomAction {
                        action: action.to_owned(),
                        raw_type,
                        kind: custom_action_kind(raw_type),
                        source_bits: raw_type & 0x30,
                        source: row.get(src).and_then(|&v| db.text(v)).map(str::to_owned),
                        target: row.get(tgt).and_then(|&v| db.text(v)).map(str::to_owned),
                        no_impersonate: raw_type & 0x800 != 0,
                    });
                }
            }
            _ => push_table_warning(
                warnings,
                schema("CustomAction", "Action/Type/Source/Target"),
            ),
        }
    }

    if let Some(t) = open_table(db, "Media", warnings) {
        match t.string_column("Cabinet") {
            Ok(c) => {
                for row in take_inventory(&t, "Media", warnings) {
                    if let Some(name) = row
                        .get(c)
                        .and_then(|&v| db.text(v))
                        .and_then(|s| s.strip_prefix('#'))
                    {
                        out.cabinets.push(EmbeddedCabinet {
                            name: name.to_owned(),
                            size: stream_size(name),
                        });
                    }
                }
            }
            Err(_) => push_table_warning(warnings, schema("Media", "Cabinet")),
        }
    }
    out
}

/// Decodes a [`CustomActionKind`] from the low three bits of `raw_type`.
#[must_use]
pub fn custom_action_kind(raw_type: i32) -> CustomActionKind {
    match raw_type & 0x07 {
        1 => CustomActionKind::Dll,
        2 => CustomActionKind::Exe,
        5 => CustomActionKind::JScript,
        6 => CustomActionKind::VbScript,
        _ => CustomActionKind::Other,
    }
}

fn hash_order(a: &Entry, b: &Entry) -> std::cmp::Ordering {
    let (ab, bb) = (le_bytes(&a.name), le_bytes(&b.name));
    let n = ab.len().min(bb.len());
    match ab.get(..n).cmp(&bb.get(..n)) {
        std::cmp::Ordering::Equal => bb.len().cmp(&ab.len()),
        other => other,
    }
}

fn le_bytes(name: &[u16]) -> Vec<u8> {
    name.iter().flat_map(|u| u.to_le_bytes()).collect()
}

fn is_special_stream(entry: &Entry, name: &str) -> bool {
    !entry.is_storage && entry.is_named(name)
}

/// Computes the MSI content digests (SHA-1, SHA-256, SHA-384, SHA-512) signed by Authenticode.
#[must_use]
pub fn content_digests(cf: &CompoundFile<'_>, root: &Entry) -> AuthenticodeHashes {
    let mut hasher = MultiHasher::new(AlgorithmSet::ALL);
    let include_ex = root
        .children
        .iter()
        .any(|c| is_special_stream(c, DIGITAL_SIGNATURE_EX));
    hash_storage(cf, root, true, include_ex, &mut |c| hasher.update(c));
    let hashed_bytes = hasher.bytes_hashed();
    let flat = hasher.finalize();
    AuthenticodeHashes {
        digests: HashAlgorithm::ALL
            .iter()
            .filter_map(|&a| flat.get(a).cloned())
            .collect(),
        hashed_bytes,
        status: AuthenticodeStatus::Conformant,
        page_hashes: None,
        policy_header: None,
    }
}

fn hash_storage(
    cf: &CompoundFile<'_>,
    storage: &Entry,
    is_root: bool,
    include_ex: bool,
    sink: &mut dyn FnMut(&[u8]),
) {
    let mut children: Vec<&Entry> = storage.children.iter().collect();
    children.sort_by(|a, b| hash_order(a, b));
    for child in children {
        if is_root && is_special_stream(child, DIGITAL_SIGNATURE) {
            continue;
        }
        if is_root && is_special_stream(child, DIGITAL_SIGNATURE_EX) {
            if include_ex {
                cf.for_each_chunk(child, &mut *sink);
            }
            continue;
        }
        if child.is_storage {
            hash_storage(cf, child, false, include_ex, sink);
        } else {
            cf.for_each_chunk(child, &mut *sink);
        }
    }
    sink(&storage.clsid);
}

/// Computes the `MsiDigitalSignatureEx` metadata digest under `alg`.
#[must_use]
pub fn metadata_digest(root: &Entry, alg: HashAlgorithm) -> Option<Digest> {
    let mut hasher = MultiHasher::new(AlgorithmSet::from(alg));
    prehash_storage(root, true, &mut hasher);
    hasher.finalize().get(alg).cloned()
}

fn prehash_entry(e: &Entry, is_root: bool, hasher: &mut MultiHasher) {
    if !is_root {
        hasher.update(&le_bytes(&e.name));
    }
    if e.is_storage {
        hasher.update(&e.clsid);
    } else {
        hasher.update(e.raw_size.get(..4).unwrap_or_default());
    }
    hasher.update(&e.state_bits);
    if !is_root {
        hasher.update(&e.times);
    }
}

fn prehash_storage(storage: &Entry, is_root: bool, hasher: &mut MultiHasher) {
    prehash_entry(storage, is_root, hasher);
    let mut children: Vec<&Entry> = storage.children.iter().collect();
    children.sort_by(|a, b| hash_order(a, b));
    for child in children {
        if is_root
            && (is_special_stream(child, DIGITAL_SIGNATURE)
                || is_special_stream(child, DIGITAL_SIGNATURE_EX))
        {
            continue;
        }
        if child.is_storage {
            prehash_storage(child, false, hasher);
        } else {
            prehash_entry(child, false, hasher);
        }
    }
}

fn read_signature(
    cf: &CompoundFile<'_>,
    root: &Entry,
    content: &AuthenticodeHashes,
    warnings: &mut Vec<InstallerWarning>,
) -> Option<SignatureReport> {
    let sig = root.children.iter().find(|c| c.is_named(DIGITAL_SIGNATURE));
    let ex = root
        .children
        .iter()
        .find(|c| is_special_stream(c, DIGITAL_SIGNATURE_EX));
    let sig = match sig {
        Some(s) if s.is_storage => {
            warnings.push(InstallerWarning::SignatureNotStream);
            return None;
        }
        Some(s) => s,
        None => {
            if ex.is_some() {
                warnings.push(InstallerWarning::OrphanSignatureEx);
            }
            return None;
        }
    };
    let verify = |der| {
        verify_detached(
            der,
            &Expected::Digests(content),
            Subject::Sip(SIP_GUID_MSI),
            SignatureKind::Msi,
        )
    };
    if sig.size > MAX_SIGNATURE_SIZE || ex.is_some_and(|e| e.size > 64) {
        warnings.push(InstallerWarning::SignatureTooLarge);
        return Some(verify(&[]));
    }
    let der = cf.stream(sig);
    let mut report = verify(&der);
    if let Some(ex) = ex
        && !metadata_backs_every_signature(&report, root, &cf.stream(ex))
    {
        demote(&mut report, SignatureStatus::DigestMismatch);
    }
    Some(report)
}

fn metadata_backs_every_signature(report: &SignatureReport, root: &Entry, stored: &[u8]) -> bool {
    report
        .signatures
        .iter()
        .filter(|s| s.status.is_valid())
        .all(|s| {
            s.digest_alg
                .filter(|a| !a.is_broken())
                .and_then(|a| a.hash_algorithm())
                .and_then(|a| metadata_digest(root, a))
                .is_some_and(|d| d.as_bytes() == stored)
        })
}

fn demote(report: &mut SignatureReport, status: SignatureStatus) {
    for sig in &mut report.signatures {
        if sig.status.is_valid() {
            sig.status = status.clone();
            sig.signer = None;
            sig.digest_match = Some(false);
        }
    }
    report.primary = None;
    if let Some(first) = report.signatures.first() {
        report.signing_state = crate::authenticode::SigningState::Invalid(
            crate::authenticode::InvalidReason::Signature(first.status.clone()),
        );
    }
}

enum NormalisedSummary<'a> {
    Parsed(&'a SummaryInfo),
    Raw(&'a Entry),
    Absent,
}

fn normalised_hash(cf: &CompoundFile<'_>, root: &Entry, summary: NormalisedSummary<'_>) -> Digest {
    let mut h = Sha256Stream::default();
    h.update(NORMALISED_TAG);
    h.update(&root.clsid);
    let mut path = Vec::new();
    normalised_storage(cf, root, true, &mut path, &mut h);
    match summary {
        NormalisedSummary::Parsed(info) => {
            let canon = summary::canonical_without_times(info);
            h.update(b"I");
            h.update(&u64::try_from(canon.len()).unwrap_or(u64::MAX).to_le_bytes());
            h.update(&canon);
        }
        NormalisedSummary::Raw(entry) => {
            h.update(b"R");
            h.update(&entry.size.to_le_bytes());
            cf.for_each_chunk(entry, |c| h.update(c));
        }
        NormalisedSummary::Absent => h.update(b"N"),
    }
    h.finish()
}

fn normalised_storage(
    cf: &CompoundFile<'_>,
    storage: &Entry,
    is_root: bool,
    path: &mut Vec<u8>,
    h: &mut Sha256Stream,
) {
    const SKIP: [&str; 4] = [
        DIGITAL_SIGNATURE,
        DIGITAL_SIGNATURE_EX,
        SUMMARY_INFORMATION,
        DOC_SUMMARY_INFORMATION,
    ];
    let mut children: Vec<&Entry> = storage.children.iter().collect();
    children.sort_by(|a, b| a.name.cmp(&b.name));
    for child in children {
        if is_root && SKIP.iter().any(|n| is_special_stream(child, n)) {
            continue;
        }
        let saved = path.len();
        if !path.is_empty() {
            path.extend_from_slice(&0x2f_u16.to_le_bytes());
        }
        path.extend_from_slice(&le_bytes(&child.name));
        let path_len = u32::try_from(path.len()).unwrap_or(u32::MAX);
        h.update(if child.is_storage { b"S" } else { b"F" });
        h.update(&path_len.to_le_bytes());
        h.update(path);
        if child.is_storage {
            h.update(&child.clsid);
            normalised_storage(cf, child, false, path, h);
        } else {
            h.update(&child.size.to_le_bytes());
            cf.for_each_chunk(child, |c| h.update(c));
        }
        path.truncate(saved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_guids_actions_and_clsids() {
        for (s, want) in [
            ("1.2.3", Some(FileVersionQuad(1, 2, 3, 0))),
            ("255.255.65535.7", Some(FileVersionQuad(255, 255, 65535, 7))),
            ("256.0.0", None),
            ("1..2", None),
            ("1.2.3.4.5", None),
            (" 1.2", None),
        ] {
            assert_eq!(parse_product_version(s), want, "{s}");
        }
        let g = GuidText::new("{12345678-9abc-DEF0-1234-56789ABCDEF0}");
        assert!(g.well_formed);
        assert_eq!(
            g.canonical().as_deref(),
            Some("{12345678-9ABC-DEF0-1234-56789ABCDEF0}")
        );
        assert!(!GuidText::new("12345678-9abc-DEF0-1234-56789ABCDEF0").well_formed);
        assert!(!GuidText::new("{12345678-9abc-DEF0-1234-56789ABCDEFG}").well_formed);
        for (ty, kind) in [
            (1, CustomActionKind::Dll),
            (2, CustomActionKind::Exe),
            (5, CustomActionKind::JScript),
            (6, CustomActionKind::VbScript),
            (34, CustomActionKind::Exe),
            (50, CustomActionKind::Exe),
            (0x401 | 0x800, CustomActionKind::Dll),
            (51, CustomActionKind::Other),
            (19, CustomActionKind::Other),
            (7, CustomActionKind::Other),
        ] {
            assert_eq!(custom_action_kind(ty), kind, "{ty}");
        }
        assert_eq!(
            CLSID_DATABASE,
            [
                0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46
            ]
        );
        assert_eq!(SIP_GUID_MSI[..4], [0xf1, 0x10, 0x0c, 0x00]);
    }

    #[test]
    fn the_metadata_hash_must_match_under_every_valid_signature() {
        use crate::authenticode::DigestAlgorithm::{Md5, Sha1, Sha256};
        use crate::authenticode::verify::blank;
        let cf = CompoundFile::parse(include_bytes!(
            "../../tests/fixtures/installer/product-dse.msi"
        ))
        .unwrap();
        let root = cf.root.clone();
        let stored = cf.stream(
            root.children
                .iter()
                .find(|c| is_special_stream(c, DIGITAL_SIGNATURE_EX))
                .unwrap(),
        );
        let report = |algs: &[(crate::authenticode::DigestAlgorithm, bool)]| SignatureReport {
            entries: Vec::new(),
            signatures: algs
                .iter()
                .map(|&(a, valid)| {
                    let mut s = blank(if valid {
                        SignatureStatus::Valid
                    } else {
                        SignatureStatus::DigestMismatch
                    });
                    s.digest_alg = Some(a);
                    s
                })
                .collect(),
            primary: None,
            signing_state: crate::authenticode::SigningState::Unsigned,
            tolerate_digest_mismatch: false,
            image_status: AuthenticodeStatus::Conformant,
            warnings: Vec::new(),
        };
        for (algs, want) in [
            (&[(Sha256, true)][..], true),
            (&[(Sha256, true), (Sha1, true)], false),
            (&[(Sha1, true), (Sha256, true)], false),
            (&[(Sha256, true), (Sha1, false)], true),
            (&[(Md5, true)], false),
        ] {
            assert_eq!(
                metadata_backs_every_signature(&report(algs), &root, &stored),
                want,
                "{algs:?}"
            );
        }
    }
}
