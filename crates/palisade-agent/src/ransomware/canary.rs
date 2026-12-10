//! Canary (decoy) files (#180).
//!
//! The agent plants decoys in the configured folders. In each folder it
//! plants two of every configured file type: one whose name sorts before
//! ordinary names (`!!!...`) and one whose name sorts after them
//! (`~~~...`), so a process that walks a folder in either order meets a
//! canary first. The names are derived from a per-device secret, so they
//! differ between devices, and the list is kept by the agent with an ACL
//! users cannot read (the OS backend of [`Planter`]).
//!
//! - Modify, rename or delete of a canary by any process but the agent is
//!   an immediate high-severity detection ([`CanarySet::check`]).
//! - Read-only access is logged ([`CanaryCheck::Read`]).
//! - Canaries that are gone are planted again ([`CanarySet::reseed`]).
//! - Canaries are excluded from inventory and learning
//!   ([`CanarySet::is_canary`]) and planted with the not-content-indexed
//!   attribute, so search indexing skips them.
//!
//! The content is a small, valid, benign file of the type, so it opens like
//! any other document: an empty document, a one-cell workbook, a one-page
//! PDF or a one-pixel image.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::platform::Result;
use sha2::{Digest as _, Sha256};

use super::{
    config::{self, Canary, CanaryAttribute},
    fold_path,
    locations::{FileOp, UserFolders},
};

/// The file types canaries can be.
pub const SUPPORTED_TYPES: &[&str] = &["docx", "xlsx", "pdf", "jpg"];

/// The file attributes a canary is planted with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Attributes {
    /// Hidden.
    pub hidden: bool,
    /// System.
    pub system: bool,
    /// Not content indexed: search indexing skips it. Always set.
    pub not_content_indexed: bool,
}

impl From<CanaryAttribute> for Attributes {
    fn from(a: CanaryAttribute) -> Self {
        Self {
            hidden: !matches!(a, CanaryAttribute::Visible),
            system: matches!(a, CanaryAttribute::SystemHidden),
            not_content_indexed: true,
        }
    }
}

/// One canary to plant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Where.
    pub path: String,
    /// Its content.
    pub content: Vec<u8>,
    /// Its attributes.
    pub attributes: Attributes,
}

/// Plants and checks canaries on disk. The OS backend runs as SYSTEM and
/// sets the canary ACL; tests use [`super::memory::MemoryFiles`].
pub trait Planter {
    /// Whether `path` exists with `content`.
    ///
    /// # Errors
    ///
    /// When the file cannot be read.
    fn intact(&self, path: &str, content: &[u8]) -> Result<bool>;
    /// Writes `plan`, replacing anything at its path.
    ///
    /// # Errors
    ///
    /// When it cannot be written.
    fn plant(&mut self, plan: &Plan) -> Result<()>;
}

/// What touching a canary amounts to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanaryCheck {
    /// Not a canary, or the agent touched it.
    NotCanary,
    /// A canary was read: log it.
    Read(String),
    /// A canary was modified, renamed or deleted: detection.
    Tripped {
        /// The canary.
        path: String,
        /// The operation.
        operation: &'static str,
    },
}

/// The planted canaries, by folded path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CanarySet {
    plans: BTreeMap<String, Plan>,
}

impl CanarySet {
    /// Plans the canaries for `config`. `volume_roots` are the roots of the
    /// fixed volumes (`C:\`), `users` the users whose Documents and Desktop
    /// folders get them, and `secret` the per-device secret the names are
    /// derived from.
    #[must_use]
    pub fn plan(
        config: &Canary,
        volume_roots: &[String],
        users: &[UserFolders],
        secret: &[u8],
    ) -> Self {
        let mut folders = Vec::new();
        for folder in &config.folders {
            match folder.as_str() {
                config::VOLUME_ROOTS => folders.extend(volume_roots.iter().cloned()),
                config::DOCUMENTS => {
                    folders.extend(users.iter().filter_map(|u| u.folders.documents.clone()))
                }
                config::DESKTOP => {
                    folders.extend(users.iter().filter_map(|u| u.folders.desktop.clone()));
                }
                config::DOWNLOADS => {
                    folders.extend(users.iter().filter_map(|u| u.folders.downloads.clone()))
                }
                other if !other.starts_with('{') => folders.push(other.to_owned()),
                _ => {}
            }
        }
        let attributes = Attributes::from(config.attribute);
        let mut plans = BTreeMap::new();
        for folder in folders {
            let folder = folder.trim_end_matches(['\\', '/']);
            if folder.is_empty() {
                continue;
            }
            for ext in &config.file_types {
                let Some(content) = content(ext) else {
                    continue;
                };
                for (i, lead) in ["!!!", "~~~"].iter().enumerate() {
                    let stem = stem(secret, folder, ext, i);
                    let name = format!(
                        "{lead}{}{stem}{}.{ext}",
                        config.name_prefix, config.name_suffix
                    );
                    let path = format!("{folder}\\{name}");
                    plans.insert(
                        fold_path(&path),
                        Plan {
                            path,
                            content: content.clone(),
                            attributes,
                        },
                    );
                }
            }
        }
        Self { plans }
    }

    /// The canaries.
    pub fn plans(&self) -> impl Iterator<Item = &Plan> {
        self.plans.values()
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.plans.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plans.is_empty()
    }

    /// Whether `path` is a canary. Inventory and learning skip these.
    #[must_use]
    pub fn is_canary(&self, path: &str) -> bool {
        self.plans.contains_key(&fold_path(path))
    }

    /// What `op` on `path` by a process amounts to. The agent itself never
    /// trips a canary.
    #[must_use]
    pub fn check(&self, path: &str, op: &FileOp, is_agent: bool) -> CanaryCheck {
        if is_agent {
            return CanaryCheck::NotCanary;
        }
        let Some(plan) = self.plans.get(&fold_path(path)) else {
            return CanaryCheck::NotCanary;
        };
        match op {
            FileOp::Read => CanaryCheck::Read(plan.path.clone()),
            other => CanaryCheck::Tripped {
                path: plan.path.clone(),
                operation: other.name(),
            },
        }
    }

    /// Plants every canary that is missing or changed. Returns the paths
    /// planted again, and the ones that could not be checked or planted.
    pub fn reseed<P: Planter + ?Sized>(&self, planter: &mut P) -> Reseed {
        let mut out = Reseed::default();
        for plan in self.plans.values() {
            match planter.intact(&plan.path, &plan.content) {
                Ok(true) => {}
                Ok(false) => match planter.plant(plan) {
                    Ok(()) => out.planted.push(plan.path.clone()),
                    Err(e) => out.failed.push((plan.path.clone(), e.to_string())),
                },
                Err(e) => out.failed.push((plan.path.clone(), e.to_string())),
            }
        }
        out
    }
}

/// What [`CanarySet::reseed`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reseed {
    /// Canaries planted (again).
    pub planted: Vec<String>,
    /// Canaries that could not be checked or planted, with why.
    pub failed: Vec<(String, String)>,
}

/// A name stem unique to the device, folder, type and position: eight
/// letters, so it reads like an ordinary file name.
fn stem(secret: &[u8], folder: &str, ext: &str, index: usize) -> String {
    let mut h = Sha256::new();
    h.update(b"palisade.canary.v1\0");
    h.update(secret);
    h.update(b"\0");
    h.update(fold_path(folder).as_bytes());
    h.update(b"\0");
    h.update(ext.as_bytes());
    h.update(index.to_le_bytes());
    let digest = h.finalize();
    digest
        .iter()
        .take(8)
        .map(|b| char::from(b'a' + b % 26))
        .collect()
}

/// A small, valid, benign file of type `ext`.
#[must_use]
pub fn content(ext: &str) -> Option<Vec<u8>> {
    match ext {
        "pdf" => Some(PDF.to_vec()),
        "jpg" => Some(JPEG.to_vec()),
        "docx" => Some(stored_zip(&[
            ("[Content_Types].xml", DOCX_TYPES.as_bytes()),
            ("_rels/.rels", RELS_DOC.as_bytes()),
            ("word/document.xml", DOCX_BODY.as_bytes()),
        ])),
        "xlsx" => Some(stored_zip(&[
            ("[Content_Types].xml", XLSX_TYPES.as_bytes()),
            ("_rels/.rels", RELS_XL.as_bytes()),
            ("xl/workbook.xml", XLSX_WORKBOOK.as_bytes()),
            ("xl/_rels/workbook.xml.rels", XLSX_WB_RELS.as_bytes()),
            ("xl/worksheets/sheet1.xml", XLSX_SHEET.as_bytes()),
        ])),
        _ => None,
    }
}

/// A ZIP archive of `entries`, stored without compression.
fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = len32(out.len());
        let crc = palisade_core::crc32::checksum(data);
        let size = len32(data.len());
        let name_len = len16(name.len());
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0_u16.to_le_bytes()); // flags
        out.extend_from_slice(&0_u16.to_le_bytes()); // stored
        out.extend_from_slice(&0_u16.to_le_bytes()); // time
        out.extend_from_slice(&0x21_u16.to_le_bytes()); // date: 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20_u16.to_le_bytes()); // made by
        central.extend_from_slice(&20_u16.to_le_bytes()); // needed
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0x21_u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&[0; 8]); // extra, comment, disk, internal attributes
        central.extend_from_slice(&0_u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = len32(out.len());
    let cd_size = len32(central.len());
    let count = len16(entries.len());
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn len16(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

const DOCX_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
const RELS_DOC: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
const DOCX_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Notes</w:t></w:r></w:p></w:body></w:document>"#;
const XLSX_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#;
const RELS_XL: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
const XLSX_WORKBOOK: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
const XLSX_WB_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
const XLSX_SHEET: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Total</t></is></c></row></sheetData></worksheet>"#;

/// A one-page, empty PDF.
const PDF: &[u8] = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n";

/// A one-pixel grey baseline JPEG.
const JPEG: &[u8] = &[
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0xff, 0xdb, 0x00, 0x43, 0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08,
    0x07, 0x07, 0x07, 0x09, 0x09, 0x08, 0x0a, 0x0c, 0x14, 0x0d, 0x0c, 0x0b, 0x0b, 0x0c, 0x19, 0x12,
    0x13, 0x0f, 0x14, 0x1d, 0x1a, 0x1f, 0x1e, 0x1d, 0x1a, 0x1c, 0x1c, 0x20, 0x24, 0x2e, 0x27, 0x20,
    0x22, 0x2c, 0x23, 0x1c, 0x1c, 0x28, 0x37, 0x29, 0x2c, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1f, 0x27,
    0x39, 0x3d, 0x38, 0x32, 0x3c, 0x2e, 0x33, 0x34, 0x32, 0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01,
    0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xff, 0xc4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0xff, 0xc4,
    0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00,
    0x2a, 0x9f, 0xff, 0xd9,
];
