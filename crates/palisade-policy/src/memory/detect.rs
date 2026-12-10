//! Shellcode API-call origin and image-hijack checks (#108).
//!
//! Both are pure functions over what the driver's process-create,
//! thread-create and image-load callbacks (#111) report. The shellcode check
//! is heuristic: it starts with process and remote-thread creation from
//! memory that no image backs, which rarely fires on legitimate software.
//! Just-in-time compilers allocate private executable memory too, so the
//! other APIs are opt-in.

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::plan::ImageRef;

/// A sensitive API call `shellcode_api_guard` checks the origin of.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveApi {
    /// Creating a process.
    ProcessCreate,
    /// Creating a thread in another process.
    RemoteThreadCreate,
    /// Deleting a file.
    FileDelete,
    /// Writing a file.
    FileWrite,
    /// Mapping an image section.
    ImageMap,
}

impl SensitiveApi {
    /// The default set: the origins with the lowest false-positive rate.
    pub const LOW_FALSE_POSITIVE: [Self; 2] = [Self::ProcessCreate, Self::RemoteThreadCreate];

    /// The event name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessCreate => "process_create",
            Self::RemoteThreadCreate => "remote_thread_create",
            Self::FileDelete => "file_delete",
            Self::FileWrite => "file_write",
            Self::ImageMap => "image_map",
        }
    }
}

impl fmt::Display for SensitiveApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What backs the memory a call came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerRegion {
    /// A mapped image section: ordinary code.
    Image,
    /// Private memory (heap, or a direct allocation).
    Private,
    /// A mapped data section that is not an image.
    Mapped,
    /// The thread's stack.
    Stack,
    /// The callback could not tell.
    Unknown,
}

impl CallerRegion {
    /// The event name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Private => "private",
            Self::Mapped => "mapped",
            Self::Stack => "stack",
            Self::Unknown => "unknown",
        }
    }
}

/// The page protection of the calling region.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageProtection {
    /// Executable and read-only.
    ExecuteRead,
    /// Executable and writable.
    ExecuteReadWrite,
    /// Not executable.
    NoExecute,
    /// The callback could not tell.
    Unknown,
}

impl PageProtection {
    /// The event name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExecuteRead => "rx",
            Self::ExecuteReadWrite => "rwx",
            Self::NoExecute => "nx",
            Self::Unknown => "unknown",
        }
    }
}

/// The origin of one sensitive call, from the driver (#111).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiCallOrigin {
    /// The call.
    pub api: SensitiveApi,
    /// What backs the creating thread's start address.
    pub start_region: CallerRegion,
    /// What backs each return address of the call stack, innermost first,
    /// as far as the callback walked it.
    pub stack_regions: Vec<CallerRegion>,
    /// The protection of the first non-image frame, if any.
    pub protection: PageProtection,
}

/// A shellcode-origin finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellcodeFinding {
    /// The call.
    pub api: SensitiveApi,
    /// The first region no image backs.
    pub caller_region: CallerRegion,
    /// Its protection.
    pub protection: PageProtection,
}

/// Classifies a sensitive call. Returns a finding when the call is in
/// `guarded` and the thread's start address, or any return address, lies in
/// memory no image backs. `Unknown` regions are never a finding: the check
/// only reports what it saw.
#[must_use]
pub fn classify_api_call(
    origin: &ApiCallOrigin,
    guarded: &std::collections::BTreeSet<SensitiveApi>,
) -> Option<ShellcodeFinding> {
    if !guarded.contains(&origin.api) {
        return None;
    }
    let suspicious = |r: CallerRegion| {
        matches!(
            r,
            CallerRegion::Private | CallerRegion::Mapped | CallerRegion::Stack
        )
    };
    let region = std::iter::once(origin.start_region)
        .chain(origin.stack_regions.iter().copied())
        .find(|&r| suspicious(r))?;
    Some(ShellcodeFinding {
        api: origin.api,
        caller_region: region,
        protection: origin.protection,
    })
}

/// What the process-create and image-load callbacks saw about a new child.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildImageObservation {
    /// The parent.
    pub parent: ImageRef,
    /// The image path the parent asked for.
    pub requested_path: String,
    /// The hash of the requested file at creation, if read.
    pub requested_sha256: Option<String>,
    /// The file that backs the child's mapped main image section.
    pub mapped_path: String,
    /// The hash of the mapped file, if read.
    pub mapped_sha256: Option<String>,
    /// Whether the main image was unmapped or remapped after creation.
    pub main_image_remapped: bool,
    /// Whether the backing file is part of an uncommitted transaction.
    pub backing_file_transacted: bool,
    /// Whether the backing file was deleted while mapped.
    pub backing_file_deleted: bool,
    /// Whether the main thread's start address lies outside the main image.
    pub entry_outside_image: bool,
}

/// A sign that a child's image is not the one requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HijackIndicator {
    /// The mapped path is not the requested path.
    PathMismatch,
    /// The mapped hash is not the requested hash.
    HashMismatch,
    /// The main image was unmapped or remapped (hollowing).
    ImageRemapped,
    /// The backing file is transacted (doppelganging).
    TransactedFile,
    /// The backing file was deleted while mapped.
    DeletedFile,
    /// The entry point lies outside the main image.
    EntryOutsideImage,
}

impl HijackIndicator {
    /// The event name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathMismatch => "path_mismatch",
            Self::HashMismatch => "hash_mismatch",
            Self::ImageRemapped => "image_remapped",
            Self::TransactedFile => "transacted_file",
            Self::DeletedFile => "deleted_file",
            Self::EntryOutsideImage => "entry_outside_image",
        }
    }
}

/// Every sign that a child's mapped image is not the one requested. Paths
/// compare case-insensitively after folding `/` to `\`; hashes compare only
/// when both sides were read.
#[must_use]
pub fn detect_image_hijack(obs: &ChildImageObservation) -> Vec<HijackIndicator> {
    let norm = |p: &str| palisade_core::upcase::fold(&p.trim().replace('/', "\\"));
    let mut out = Vec::new();
    if norm(&obs.requested_path) != norm(&obs.mapped_path) {
        out.push(HijackIndicator::PathMismatch);
    }
    if let (Some(a), Some(b)) = (&obs.requested_sha256, &obs.mapped_sha256)
        && !a.trim().eq_ignore_ascii_case(b.trim())
    {
        out.push(HijackIndicator::HashMismatch);
    }
    if obs.main_image_remapped {
        out.push(HijackIndicator::ImageRemapped);
    }
    if obs.backing_file_transacted {
        out.push(HijackIndicator::TransactedFile);
    }
    if obs.backing_file_deleted {
        out.push(HijackIndicator::DeletedFile);
    }
    if obs.entry_outside_image {
        out.push(HijackIndicator::EntryOutsideImage);
    }
    out
}
