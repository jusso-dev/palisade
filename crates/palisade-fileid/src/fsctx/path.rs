//! Canonical Windows/NT path normalisation, stream parsing, case folding, and short-name guards (#54).

#![forbid(unsafe_code)]

use std::fmt;

/// Maximum accepted path length in UTF-16 code units (`UNICODE_STRING` limit).
pub const MAX_PATH_UNITS: usize = 32_767;
/// Classic Win32 `MAX_PATH` excluding trailing NUL.
pub const LEGACY_MAX_PATH: usize = 259;

/// Root of a normalised path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Root {
    /// Uppercase ASCII drive letter (`C`).
    Drive(char),
    /// UNC share (`\\server\share`).
    Unc {
        /// Server name.
        server: String,
        /// Share name.
        share: String,
    },
    /// Volume GUID (`\\?\Volume{...}\`), lowercase with braces.
    VolumeGuid(String),
    /// NT device name (e.g. `HarddiskVolume3`).
    NtDevice(String),
    /// Non-volume DOS device (`pipe`, `PhysicalDrive0`, etc.).
    DosDevice(String),
}

/// Alternate or non-default NTFS stream attached to a path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Stream {
    /// Stream name as written (empty for unnamed non-`$DATA` streams).
    pub name: String,
    /// Uppercase stream type (e.g. `"$DATA"`).
    pub kind: String,
}

/// Syntactic prefix style of the original path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Prefix {
    /// Plain Win32 drive or UNC path.
    #[default]
    None,
    /// Literal `\\?\` or `\??\` prefix (no Win32 normalisation).
    Verbatim,
    /// Normalised `\\.\` or forward-slash device prefix.
    Device,
    /// NT object-manager path passed to [`normalize_nt`].
    NtNamespace,
}

/// Metadata preserved from the original spelling that canonical form drops.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct PathNotes {
    /// Prefix form used.
    pub prefix: Prefix,
    /// Trailing dots or spaces were stripped by Win32 normalisation.
    pub trimmed: bool,
    /// Redundant `::$DATA` default stream suffix was removed.
    pub default_stream_suffix: bool,
    /// Directory index stream suffix (`::$INDEX_ALLOCATION` / `:$I30:$INDEX_ALLOCATION`) was removed.
    pub directory_stream_suffix: bool,
    /// Path targets a volume shadow copy (`HarddiskVolumeShadowCopyN`).
    pub is_shadow_copy: bool,
    /// UNC server is a loopback literal (`localhost`, `127.x.x.x`, `::1`).
    pub loopback_server: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ShortNames {
    Candidates(Vec<usize>),
    Verified,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CaseDirs {
    Unchecked,
    Checked(Vec<usize>),
}

/// Normalised Win32 or NT path with short-name and case-sensitivity tracking.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NormalizedPath {
    root: Root,
    components: Vec<String>,
    stream: Option<Stream>,
    notes: PathNotes,
    short_names: ShortNames,
    case_dirs: CaseDirs,
    fold_unknown: bool,
}

/// Error returned when a path cannot be normalised or keyed safely.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathError {
    /// Input path is empty.
    Empty,
    /// Input or canonical path exceeds [`MAX_PATH_UNITS`] UTF-16 units.
    TooLong,
    /// Input contains a NUL character.
    Nul,
    /// Path is relative, rooted (`\dir`), or drive-relative (`C:dir`).
    NotFullyQualified,
    /// Drive letter is not ASCII alphabetic.
    InvalidDrive,
    /// UNC path lacks a server or share.
    MissingShare,
    /// Component is empty, `.`/`..` in literal mode, ambiguous, or carries an illegal stream.
    InvalidComponent(String),
    /// Malformed stream syntax.
    InvalidStream(String),
    /// Final component of a Win32 drive path is a reserved DOS device name.
    ReservedDeviceName(String),
    /// Path names a bare volume or device rather than a file or directory.
    DeviceNotDirectory,
    /// Unsupported NT namespace root (e.g. `\SystemRoot`).
    UnsupportedNtPath(String),
    /// Component may be an unexpanded 8.3 short name.
    UnresolvedShortName(String),
    /// Component resides in a case-sensitive (or unreadable-flag) directory.
    CaseSensitiveDirectory(String),
    /// Volume upcase table is not known to match the standard Windows 7+ table.
    UnknownFold,
}

crate::impl_display_error!(PathError => {
    Self::Empty => "empty path";
    Self::TooLong => "path longer than {MAX_PATH_UNITS} UTF-16 code units";
    Self::Nul => "path contains a NUL character";
    Self::NotFullyQualified => "path is not fully qualified";
    Self::InvalidDrive => "drive is not an ASCII letter";
    Self::MissingShare => "UNC path without a server and share";
    Self::InvalidComponent(c) => "component {c:?} cannot name a file";
    Self::InvalidStream(c) => "invalid stream syntax in {c:?}";
    Self::ReservedDeviceName(c) => "{c:?} is a reserved DOS device name";
    Self::DeviceNotDirectory => "path names a device, not a file";
    Self::UnsupportedNtPath(c) => "unsupported NT path root {c:?}";
    Self::UnresolvedShortName(c) => "component {c:?} may be an 8.3 short name and is not expanded";
    Self::CaseSensitiveDirectory(c) => "component {c:?} is in a case-sensitive directory";
    Self::UnknownFold => "the volume's upcase table is not known to be the standard one";
});

/// OS hook querying per-directory NTFS case sensitivity.
pub trait CaseSensitivityResolver {
    /// Returns whether `dir` is case-sensitive (`None` if unreadable).
    fn is_case_sensitive(&self, dir: &NormalizedPath) -> Option<bool>;
}

/// OS hook expanding 8.3 short names to long names.
pub trait ShortNameResolver {
    /// Returns the long name of `name` inside `parent`, or `None` if unavailable.
    fn long_name(&self, parent: &NormalizedPath, name: &str) -> Option<String>;
}

/// Normalises a Win32 path string (`C:\...`, `\\srv\share\...`, `\\?\...`, `\\.\...`).
pub fn normalize_win32(input: &str) -> Result<NormalizedPath, PathError> {
    check_input(input)?;
    if let Some(rest) = input
        .strip_prefix(r"\\?\")
        .or_else(|| input.strip_prefix(r"\??\"))
    {
        let (comps, ends_sep) = literal_components(rest)?;
        let mut notes = PathNotes {
            prefix: Prefix::Verbatim,
            ..PathNotes::default()
        };
        let (root, used) = identify_device_depth(&comps, 0, 0, &mut notes)?;
        return finish(root, comps, used, ends_sep, notes, false);
    }

    let s = input.replace('/', "\\");
    if let Some(after) = s.strip_prefix(r"\\") {
        if let Some(rest) = after
            .strip_prefix(".\\")
            .or_else(|| after.strip_prefix("?\\"))
        {
            let mut notes = PathNotes {
                prefix: Prefix::Device,
                ..PathNotes::default()
            };
            let w = win32_components(rest, 0, &mut notes)?;
            let (root, used) = identify_device_depth(&w.names, 0, 0, &mut notes)?;
            if matches!(root, Root::Unc { .. }) {
                for i in used.saturating_sub(2)..used {
                    if w.trimmed.get(i).copied().unwrap_or(true) {
                        return Err(PathError::InvalidComponent(
                            w.names.get(i).cloned().unwrap_or_default(),
                        ));
                    }
                }
            }
            let root_dir = used
                .checked_sub(1)
                .and_then(|i| w.sep_after.get(i).copied())
                .unwrap_or(false);
            return finish_with(root, w.names, used, w.ends_sep, root_dir, notes, false);
        }
        if after == "." || after == "?" {
            return Err(PathError::DeviceNotDirectory);
        }
        let mut notes = PathNotes::default();
        let w = win32_components(after, 2, &mut notes)?;
        let (root, used) = unc_root(&w.names, 0, &mut notes)?;
        return finish(root, w.names, used, w.ends_sep, notes, false);
    }

    let mut chars = s.chars();
    match (chars.next(), chars.next(), chars.next()) {
        (Some(letter), Some(':'), Some('\\')) => {
            if !letter.is_ascii_alphabetic() {
                return Err(PathError::InvalidDrive);
            }
            let mut notes = PathNotes::default();
            let w = win32_components(chars.as_str(), 0, &mut notes)?;
            finish(
                Root::Drive(letter.to_ascii_uppercase()),
                w.names,
                0,
                w.ends_sep,
                notes,
                true,
            )
        }
        (Some(letter), Some(':'), _) if !letter.is_ascii_alphabetic() => {
            Err(PathError::InvalidDrive)
        }
        _ => Err(PathError::NotFullyQualified),
    }
}

/// Normalises an NT object-manager path (`\Device\...`, `\??\...`, `\GLOBAL??\...`, `\DosDevices\...`).
pub fn normalize_nt(input: &str) -> Result<NormalizedPath, PathError> {
    check_input(input)?;
    let rest = input
        .strip_prefix('\\')
        .ok_or(PathError::NotFullyQualified)?;
    let (comps, ends_sep) = literal_components(rest)?;
    let mut notes = PathNotes {
        prefix: Prefix::NtNamespace,
        ..PathNotes::default()
    };
    let (root, used) = identify_nt(&comps, 0, 0, &mut notes)?;
    finish(root, comps, used, ends_sep, notes, false)
}

fn check_input(input: &str) -> Result<(), PathError> {
    if input.is_empty() {
        Err(PathError::Empty)
    } else if input.encode_utf16().nth(MAX_PATH_UNITS).is_some() {
        Err(PathError::TooLong)
    } else if input.contains('\0') {
        Err(PathError::Nul)
    } else {
        Ok(())
    }
}

fn literal_components(rest: &str) -> Result<(Vec<String>, bool), PathError> {
    if rest.is_empty() {
        return Err(PathError::Empty);
    }
    let ends_sep = rest.ends_with('\\');
    let body = if ends_sep {
        rest.get(..rest.len() - 1).unwrap_or("")
    } else {
        rest
    };
    let mut comps = Vec::new();
    for part in body.split('\\') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(PathError::InvalidComponent(part.to_owned()));
        }
        comps.push(part.to_owned());
    }
    Ok((comps, ends_sep))
}

struct Win32Components {
    names: Vec<String>,
    trimmed: Vec<bool>,
    sep_after: Vec<bool>,
    ends_sep: bool,
}

fn win32_components(
    rest: &str,
    protected: usize,
    notes: &mut PathNotes,
) -> Result<Win32Components, PathError> {
    let ends_sep = rest.ends_with('\\');
    let parts: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty()).collect();
    let (mut names, mut trimmed, mut sep_after) = (
        Vec::with_capacity(parts.len()),
        Vec::with_capacity(parts.len()),
        Vec::with_capacity(parts.len()),
    );
    let last_index = parts.len().checked_sub(1);
    for (i, &part) in parts.iter().enumerate() {
        let followed_by_sep = Some(i) != last_index || ends_sep;
        if i < protected {
            check_unc_name(part)?;
            names.push(part.to_owned());
            trimmed.push(false);
            sep_after.push(followed_by_sep);
            continue;
        }
        match part {
            "." => {}
            ".." => {
                if names.len() > protected {
                    names.pop();
                    trimmed.pop();
                    sep_after.pop();
                }
            }
            name => {
                if followed_by_sep && name.ends_with("..") {
                    return Err(PathError::InvalidComponent(name.to_owned()));
                }
                let mut owned = name.to_owned();
                let mut was_trimmed = false;
                if followed_by_sep && owned.ends_with('.') {
                    owned.pop();
                    notes.trimmed = true;
                    was_trimmed = true;
                }
                names.push(owned);
                trimmed.push(was_trimmed);
                sep_after.push(followed_by_sep);
            }
        }
    }
    if !ends_sep
        && names.len() > protected
        && let Some(last) = names.last_mut()
    {
        let kept = last.trim_end_matches(['.', ' ']).len();
        if kept != last.len() {
            last.truncate(kept);
            notes.trimmed = true;
            if let Some(t) = trimmed.last_mut() {
                *t = true;
            }
        }
        if last.is_empty() {
            names.pop();
            trimmed.pop();
            sep_after.pop();
        }
    }
    for c in names.iter().skip(protected) {
        if c == "." || c == ".." {
            return Err(PathError::InvalidComponent(c.clone()));
        }
    }
    Ok(Win32Components {
        names,
        trimmed,
        sep_after,
        ends_sep,
    })
}

fn unc_root(
    comps: &[String],
    at: usize,
    notes: &mut PathNotes,
) -> Result<(Root, usize), PathError> {
    let (Some(server), Some(share)) = (comps.get(at), comps.get(at + 1)) else {
        return Err(PathError::MissingShare);
    };
    check_unc_name(server)?;
    check_unc_name(share)?;
    if server == "?" || (server.contains(':') && !server.starts_with('[')) {
        return Err(PathError::InvalidComponent(server.clone()));
    }
    if share.contains(':') {
        return Err(PathError::InvalidComponent(share.clone()));
    }
    notes.loopback_server = is_loopback(server);
    Ok((
        Root::Unc {
            server: server.clone(),
            share: share.clone(),
        },
        at + 2,
    ))
}

fn check_unc_name(name: &str) -> Result<(), PathError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.ends_with(['.', ' '])
        || name.contains('/')
    {
        return Err(PathError::InvalidComponent(name.to_owned()));
    }
    Ok(())
}

fn is_loopback(server: &str) -> bool {
    let s = server.to_ascii_lowercase();
    matches!(
        s.as_str(),
        "localhost" | "::1" | "[::1]" | "0--1.ipv6-literal.net"
    ) || s.strip_prefix("127.").is_some_and(|rest| {
        rest.split('.').count() == 3
            && rest
                .split('.')
                .all(|o| !o.is_empty() && o.len() <= 3 && o.bytes().all(|b| b.is_ascii_digit()))
    })
}

const MAX_NT_NESTING: u8 = 8;

fn identify_device_depth(
    comps: &[String],
    at: usize,
    depth: u8,
    notes: &mut PathNotes,
) -> Result<(Root, usize), PathError> {
    let name = comps.get(at).ok_or(PathError::DeviceNotDirectory)?;
    if let [letter, b':'] = name.as_bytes() {
        return if letter.is_ascii_alphabetic() {
            Ok((Root::Drive(char::from(letter.to_ascii_uppercase())), at + 1))
        } else {
            Err(PathError::InvalidDrive)
        };
    }
    if name.eq_ignore_ascii_case("UNC") {
        return unc_root(comps, at + 1, notes);
    }
    if name.eq_ignore_ascii_case("GLOBALROOT") {
        return identify_nt(comps, at + 1, depth + 1, notes);
    }
    if let Some(guid) = volume_guid(name) {
        return Ok((Root::VolumeGuid(guid), at + 1));
    }
    if digits_after(name, "HarddiskVolume") || is_shadow_copy(name) {
        notes.is_shadow_copy = is_shadow_copy(name);
        return Ok((Root::NtDevice(name.clone()), at + 1));
    }
    if name.contains(':') {
        return Err(PathError::InvalidComponent(name.clone()));
    }
    Ok((Root::DosDevice(name.clone()), at + 1))
}

fn identify_nt(
    comps: &[String],
    at: usize,
    depth: u8,
    notes: &mut PathNotes,
) -> Result<(Root, usize), PathError> {
    if depth > MAX_NT_NESTING {
        return Err(PathError::UnsupportedNtPath("too deeply nested".to_owned()));
    }
    let first = comps.get(at).ok_or(PathError::DeviceNotDirectory)?;
    if first == "??"
        || first.eq_ignore_ascii_case("GLOBAL??")
        || first.eq_ignore_ascii_case("DosDevices")
    {
        return identify_device_depth(comps, at + 1, depth + 1, notes);
    }
    if first.eq_ignore_ascii_case("Device") {
        let device = comps.get(at + 1).ok_or(PathError::DeviceNotDirectory)?;
        if device.eq_ignore_ascii_case("Mup") || device.eq_ignore_ascii_case("LanmanRedirector") {
            let mut i = at + 2;
            while comps.get(i).is_some_and(|c| c.starts_with(';')) {
                i += 1;
            }
            return unc_root(comps, i, notes);
        }
        if device.contains(':') {
            return Err(PathError::InvalidComponent(device.clone()));
        }
        notes.is_shadow_copy = is_shadow_copy(device);
        return Ok((Root::NtDevice(device.clone()), at + 2));
    }
    Err(PathError::UnsupportedNtPath(first.clone()))
}

fn volume_guid(name: &str) -> Option<String> {
    if !name.get(..6)?.eq_ignore_ascii_case("Volume") {
        return None;
    }
    let guid = name.get(6..)?;
    let groups: Vec<&str> = guid
        .strip_prefix('{')?
        .strip_suffix('}')?
        .split('-')
        .collect();
    let lens = [8, 4, 4, 4, 12];
    (groups.len() == lens.len()
        && groups
            .iter()
            .zip(lens)
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit())))
    .then(|| guid.to_ascii_lowercase())
}

fn digits_after(name: &str, prefix: &str) -> bool {
    name.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        && name
            .get(prefix.len()..)
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

fn is_shadow_copy(name: &str) -> bool {
    digits_after(name, "HarddiskVolumeShadowCopy")
}

fn is_reserved_device_name(component: &str) -> bool {
    let upper = component
        .split(['.', ':'])
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let mut chars = upper.chars();
            let head: String = chars.by_ref().take(3).collect();
            let rest: Vec<char> = chars.collect();
            (head == "COM" || head == "LPT")
                && matches!(rest.as_slice(), [d] if d.is_ascii_digit() || matches!(d, '\u{b9}' | '\u{b2}' | '\u{b3}'))
        }
    }
}

/// Returns whether a path component matches an NTFS-generated 8.3 short-name shape (`~` in 1..=8 base, <=3 ext).
#[must_use]
pub fn is_short_name_candidate(component: &str) -> bool {
    let (base, ext) = match component.rsplit_once('.') {
        Some((b, e)) => (b, Some(e)),
        None => (component, None),
    };
    (1..=8).contains(&base.chars().count())
        && base.contains('~')
        && !base.contains('.')
        && ext.is_none_or(|e| e.chars().count() <= 3)
}

fn split_stream(comp: &str, notes: &mut PathNotes) -> Result<(String, Option<Stream>), PathError> {
    let parts: Vec<&str> = comp.split(':').collect();
    let bad = || PathError::InvalidStream(comp.to_owned());
    let (name, stream, kind) = match parts.as_slice() {
        [name] => return Ok(((*name).to_owned(), None)),
        [name, stream] => (*name, *stream, None),
        [name, stream, kind] => (*name, *stream, Some(*kind)),
        _ => return Err(bad()),
    };
    if name.is_empty() {
        return Err(bad());
    }
    let kind = match kind {
        None => {
            if stream.is_empty() {
                return Err(bad());
            }
            "$DATA".to_owned()
        }
        Some(k) if k.len() >= 2 && k.starts_with('$') => k.to_ascii_uppercase(),
        Some(_) => return Err(bad()),
    };
    if stream.is_empty() && kind == "$DATA" {
        notes.default_stream_suffix = true;
        return Ok((name.to_owned(), None));
    }
    if is_directory_index(stream, &kind) {
        notes.directory_stream_suffix = true;
        return Ok((name.to_owned(), None));
    }
    Ok((
        name.to_owned(),
        Some(Stream {
            name: stream.to_owned(),
            kind,
        }),
    ))
}

fn is_directory_index(stream: &str, kind: &str) -> bool {
    kind == "$INDEX_ALLOCATION" && (stream.is_empty() || stream.eq_ignore_ascii_case("$I30"))
}

fn finish(
    root: Root,
    comps: Vec<String>,
    used: usize,
    ends_sep: bool,
    notes: PathNotes,
    drive_win32: bool,
) -> Result<NormalizedPath, PathError> {
    finish_with(root, comps, used, ends_sep, ends_sep, notes, drive_win32)
}

fn finish_with(
    root: Root,
    comps: Vec<String>,
    used: usize,
    ends_sep: bool,
    root_dir: bool,
    mut notes: PathNotes,
    drive_win32: bool,
) -> Result<NormalizedPath, PathError> {
    let mut rest: Vec<String> = comps.into_iter().skip(used).collect();
    if rest.is_empty() && !root_dir && !drive_win32 && !matches!(root, Root::Unc { .. }) {
        return Err(PathError::DeviceNotDirectory);
    }
    let last = rest.len().checked_sub(1);
    let mut stream = None;
    for (i, comp) in rest.iter_mut().enumerate() {
        if Some(i) == last {
            let (name, s) = split_stream(comp, &mut notes)?;
            stream = s;
            *comp = name;
        } else if comp.contains(':') {
            let parts: Vec<&str> = comp.split(':').collect();
            let ok = matches!(
                parts.as_slice(),
                [name, s, kind] if !name.is_empty() && is_directory_index(s, &kind.to_ascii_uppercase())
            );
            if !ok {
                return Err(PathError::InvalidComponent(comp.clone()));
            }
            notes.directory_stream_suffix = true;
            *comp = parts.first().copied().unwrap_or("").to_owned();
        }
        if comp == "." || comp == ".." || comp.is_empty() {
            return Err(PathError::InvalidComponent(comp.clone()));
        }
    }
    if ends_sep && stream.is_some() {
        return Err(PathError::InvalidStream(
            rest.last().cloned().unwrap_or_default(),
        ));
    }
    if drive_win32
        && let Some(last) = rest.last()
        && is_reserved_device_name(last)
    {
        return Err(PathError::ReservedDeviceName(last.clone()));
    }
    let candidates: Vec<usize> = rest
        .iter()
        .enumerate()
        .filter(|(_, c)| is_short_name_candidate(c))
        .map(|(i, _)| i)
        .collect();
    let path = NormalizedPath {
        root,
        components: rest,
        stream,
        notes,
        short_names: if candidates.is_empty() {
            ShortNames::Verified
        } else {
            ShortNames::Candidates(candidates)
        },
        case_dirs: CaseDirs::Unchecked,
        fold_unknown: false,
    };
    path.check_length()?;
    Ok(path)
}

/// Upper-cases a string using the standard Windows 7+ NTFS `$UpCase` table.
#[must_use]
pub fn fold_case(s: &str) -> String {
    palisade_core::upcase::fold_with_table(s, None)
}

/// Upper-cases a string using the supplied validated volume `$UpCase` table,
/// or the standard Windows 7+ table when `table` is `None` (#397).
#[must_use]
pub fn fold_case_with_table(s: &str, table: Option<&palisade_core::upcase::UpcaseTable>) -> String {
    palisade_core::upcase::fold_with_table(s, table)
}

impl NormalizedPath {
    /// Path root.
    #[must_use]
    pub fn root(&self) -> &Root {
        &self.root
    }
    /// Path components after the root (original case preserved).
    #[must_use]
    pub fn components(&self) -> &[String] {
        &self.components
    }
    /// Attached named or non-default stream, if any.
    #[must_use]
    pub fn stream(&self) -> Option<&Stream> {
        self.stream.as_ref()
    }
    /// Normalisation notes from parsing.
    #[must_use]
    pub fn notes(&self) -> &PathNotes {
        &self.notes
    }
    /// Final component name, if any.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        self.components.last().map(String::as_str)
    }

    /// Component indexes that may still be unexpanded 8.3 short names.
    #[must_use]
    pub fn short_name_candidates(&self) -> &[usize] {
        match &self.short_names {
            ShortNames::Candidates(c) => c,
            ShortNames::Verified => &[],
        }
    }

    /// Returns whether this path resides on a volume shadow copy.
    #[must_use]
    pub fn is_shadow_copy(&self) -> bool {
        self.notes.is_shadow_copy
    }

    /// Returns whether the Win32 form exceeds [`LEGACY_MAX_PATH`] UTF-16 code units.
    #[must_use]
    pub fn is_long(&self) -> bool {
        self.to_win32_string().encode_utf16().count() > LEGACY_MAX_PATH
    }

    /// Parent directory path without stream, or `None` at the root.
    #[must_use]
    pub fn parent(&self) -> Option<Result<Self, PathError>> {
        self.components
            .len()
            .checked_sub(1)
            .map(|n| self.checked_prefix_of(n))
    }

    /// Lazy iterator of ancestor directories from immediate parent up to the volume root.
    pub fn ancestors(&self) -> impl Iterator<Item = Result<Self, PathError>> + '_ {
        (0..self.components.len())
            .rev()
            .map(|n| self.checked_prefix_of(n))
    }

    fn checked_prefix_of(&self, n: usize) -> Result<Self, PathError> {
        let prefix = self.prefix_of(n);
        prefix.check_length()?;
        Ok(prefix)
    }

    fn check_length(&self) -> Result<(), PathError> {
        if self
            .to_win32_string()
            .encode_utf16()
            .nth(MAX_PATH_UNITS)
            .is_some()
        {
            return Err(PathError::TooLong);
        }
        Ok(())
    }

    fn prefix_of(&self, n: usize) -> Self {
        let short_names = match &self.short_names {
            ShortNames::Candidates(c) => {
                let kept: Vec<usize> = c.iter().copied().filter(|i| *i < n).collect();
                if kept.is_empty() {
                    ShortNames::Verified
                } else {
                    ShortNames::Candidates(kept)
                }
            }
            ShortNames::Verified => ShortNames::Verified,
        };
        let case_dirs = match &self.case_dirs {
            CaseDirs::Checked(c) => {
                CaseDirs::Checked(c.iter().copied().filter(|i| *i < n).collect())
            }
            CaseDirs::Unchecked => CaseDirs::Unchecked,
        };
        Self {
            root: self.root.clone(),
            components: self.components.iter().take(n).cloned().collect(),
            stream: None,
            notes: PathNotes {
                default_stream_suffix: false,
                directory_stream_suffix: false,
                trimmed: false,
                ..self.notes.clone()
            },
            short_names,
            case_dirs,
            fold_unknown: self.fold_unknown,
        }
    }

    /// Expands 8.3 short-name candidates left-to-right via `resolver`, reverting on overflow.
    pub fn resolve_short_names(
        &mut self,
        resolver: &dyn ShortNameResolver,
    ) -> Result<(), PathError> {
        let ShortNames::Candidates(candidates) = &self.short_names else {
            return Ok(());
        };
        let original = self.clone();
        let candidates = candidates.clone();
        let mut unresolved = Vec::new();
        for i in candidates {
            if !unresolved.is_empty() {
                unresolved.push(i);
                continue;
            }
            let parent = Self {
                short_names: ShortNames::Verified,
                ..self.prefix_of(i)
            };
            let Some(current) = self.components.get(i) else {
                continue;
            };
            match resolver.long_name(&parent, current) {
                Some(long) if is_plain_name(&long) => {
                    if let Some(slot) = self.components.get_mut(i) {
                        *slot = long;
                    }
                }
                _ => unresolved.push(i),
            }
        }
        self.short_names = if unresolved.is_empty() {
            ShortNames::Verified
        } else {
            ShortNames::Candidates(unresolved)
        };
        if let Err(e) = self.check_length() {
            *self = original;
            return Err(e);
        }
        Ok(())
    }

    /// Queries per-directory case sensitivity via `resolver` (unreadable directories fail closed).
    pub fn resolve_case_sensitivity(&mut self, resolver: &dyn CaseSensitivityResolver) {
        let sensitive = (0..self.components.len())
            .filter(|&i| {
                resolver
                    .is_case_sensitive(&self.prefix_of(i))
                    .unwrap_or(true)
            })
            .collect();
        self.case_dirs = CaseDirs::Checked(sensitive);
    }

    /// Returns whether [`Self::resolve_case_sensitivity`] (or setter) has run.
    #[must_use]
    pub fn case_sensitivity_checked(&self) -> bool {
        matches!(self.case_dirs, CaseDirs::Checked(_))
    }

    /// Component indexes inside case-sensitive or unreadable directories.
    #[must_use]
    pub fn case_sensitive_components(&self) -> &[usize] {
        match &self.case_dirs {
            CaseDirs::Checked(c) => c,
            CaseDirs::Unchecked => &[],
        }
    }

    /// Applies pre-recorded case-sensitive component indexes, ignoring out-of-range values.
    pub fn set_case_sensitive_components(&mut self, sensitive: &[usize]) {
        let n = self.components.len();
        self.case_dirs = CaseDirs::Checked(sensitive.iter().copied().filter(|i| *i < n).collect());
    }

    /// Marks the backing volume's upcase table as non-standard or unknown.
    pub fn mark_fold_unknown(&mut self) {
        self.fold_unknown = true;
    }

    /// Returns whether [`Self::mark_fold_unknown`] has been set.
    #[must_use]
    pub fn fold_unknown(&self) -> bool {
        self.fold_unknown
    }

    #[cfg(all(windows, feature = "os-trust"))]
    pub(crate) fn mark_long_names_verified(&mut self) {
        self.short_names = ShortNames::Verified;
    }

    /// Renders canonical Win32 syntax (using `\\?\` when required to preserve literal semantics).
    #[must_use]
    pub fn to_win32_string(&self) -> String {
        let mut tail = self.components.join("\\");
        if let Some(s) = &self.stream {
            tail.push(':');
            tail.push_str(&s.name);
            if s.kind != "$DATA" {
                tail.push(':');
                tail.push_str(&s.kind);
            }
        }
        match &self.root {
            Root::Drive(d) if self.needs_literal(true) => format!(r"\\?\{d}:\{tail}"),
            Root::Drive(d) => format!(r"{d}:\{tail}"),
            Root::Unc { server, share } => {
                let sep = if tail.is_empty() { "" } else { "\\" };
                if self.needs_literal(false) {
                    format!(r"\\?\UNC\{server}\{share}{sep}{tail}")
                } else {
                    format!(r"\\{server}\{share}{sep}{tail}")
                }
            }
            Root::VolumeGuid(g) => format!(r"\\?\Volume{g}\{tail}"),
            Root::NtDevice(d) => format!(r"\\?\GLOBALROOT\Device\{d}\{tail}"),
            Root::DosDevice(d) => format!(r"\\?\{d}\{tail}"),
        }
    }

    fn needs_literal(&self, drive: bool) -> bool {
        let n = self.components.len();
        let mut last_full = self.components.last().cloned().unwrap_or_default();
        if let Some(s) = &self.stream {
            last_full.push(':');
            last_full.push_str(&s.name);
            if s.kind != "$DATA" {
                last_full.push(':');
                last_full.push_str(&s.kind);
            }
        }
        self.components
            .iter()
            .take(n.saturating_sub(1))
            .any(|c| c.contains('/') || c.ends_with('.'))
            || (n > 0
                && (last_full.contains('/')
                    || last_full.ends_with('.')
                    || last_full.ends_with(' ')
                    || (drive
                        && self
                            .components
                            .last()
                            .is_some_and(|c| is_reserved_device_name(c)))))
    }

    /// Standard-table case-folded key for display/comparison (ignores fold-unknown and case-sensitive flags).
    #[must_use]
    pub fn case_folded(&self) -> String {
        let mut key = root_key(&self.root);
        if !(matches!(self.root, Root::Unc { .. }) && self.components.is_empty()) {
            key.push('\\');
        }
        for (i, c) in self.components.iter().enumerate() {
            if i > 0 {
                key.push('\\');
            }
            key.push_str(&fold_case(c));
        }
        if let Some(s) = &self.stream {
            key.push(':');
            key.push_str(&fold_case(&s.name));
            if s.kind != "$DATA" {
                key.push(':');
                key.push_str(&s.kind);
            }
        }
        key
    }

    /// Fails with [`PathError::UnresolvedShortName`] if any short-name candidate remains.
    pub fn require_long_names(&self) -> Result<(), PathError> {
        if let Some(i) = self.short_name_candidates().first() {
            return Err(PathError::UnresolvedShortName(
                self.components.get(*i).cloned().unwrap_or_default(),
            ));
        }
        Ok(())
    }

    /// Returns [`Self::case_folded`] only when long-name verified, standard-fold, and case-insensitive.
    pub fn match_key(&self) -> Result<String, PathError> {
        self.require_long_names()?;
        if self.fold_unknown {
            return Err(PathError::UnknownFold);
        }
        if let Some(i) = self.case_sensitive_components().first() {
            return Err(PathError::CaseSensitiveDirectory(
                self.components.get(*i).cloned().unwrap_or_default(),
            ));
        }
        Ok(self.case_folded())
    }

    /// Replaces leading `prefix` with `onto`, preserving stream and tracking short-name positions.
    #[must_use]
    pub fn rebase(&self, prefix: &Self, onto: &Self) -> Option<Result<Self, PathError>> {
        if !self.starts_with(prefix) || onto.stream.is_some() {
            return None;
        }
        let (skip, base) = (prefix.components.len(), onto.components.len());
        let mut components = onto.components.clone();
        components.extend(self.components.iter().skip(skip).cloned());
        if components.is_empty() && self.stream.is_some() {
            return None;
        }
        let mut candidates = match &onto.short_names {
            ShortNames::Candidates(c) => c.clone(),
            ShortNames::Verified => Vec::new(),
        };
        if let ShortNames::Candidates(c) = &self.short_names {
            candidates.extend(c.iter().filter(|&&i| i >= skip).map(|i| i - skip + base));
        }
        let path = Self {
            root: onto.root.clone(),
            components,
            stream: self.stream.clone(),
            notes: onto.notes.clone(),
            short_names: if candidates.is_empty() {
                ShortNames::Verified
            } else {
                ShortNames::Candidates(candidates)
            },
            case_dirs: CaseDirs::Unchecked,
            fold_unknown: onto.fold_unknown,
        };
        Some(path.check_length().map(|()| path))
    }

    /// Returns whether `prefix` is this path or an ancestor directory (respecting case-sensitive/unknown-fold flags).
    #[must_use]
    pub fn starts_with(&self, prefix: &Self) -> bool {
        let exact = |i: &usize| {
            self.fold_unknown
                || prefix.fold_unknown
                || self.case_sensitive_components().contains(i)
                || prefix.case_sensitive_components().contains(i)
        };
        prefix.stream.is_none()
            && root_key(&self.root) == root_key(&prefix.root)
            && prefix.components.len() <= self.components.len()
            && prefix
                .components
                .iter()
                .zip(&self.components)
                .enumerate()
                .all(|(i, (a, b))| {
                    if exact(&i) {
                        a == b
                    } else {
                        fold_case(a) == fold_case(b)
                    }
                })
    }

    /// Returns whether `self` is `dir` itself (without an alternate data stream) or a descendant
    /// inside `dir`.
    ///
    /// Unlike [`Self::starts_with`], an alternate data stream attached directly to `dir`
    /// (`<dir>:stream`) returns `false` because its parent directory is `dir`'s parent rather
    /// than `dir`.
    #[must_use]
    pub fn is_within_dir(&self, dir: &Self) -> bool {
        self.starts_with(dir)
            && (self.components.len() > dir.components.len() || self.stream.is_none())
    }
}

fn root_key(root: &Root) -> String {
    match root {
        Root::Drive(d) => format!("{d}:"),
        Root::Unc { server, share } => fold_case(&format!(r"\\{server}\{share}")),
        Root::VolumeGuid(g) => format!("VOLUME{g}"),
        Root::NtDevice(d) => fold_case(&format!(r"\DEVICE\{d}")),
        Root::DosDevice(d) => fold_case(&format!(r"\\.\{d}")),
    }
}

fn is_plain_name(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains(['\\', '/', ':', '\0'])
}

impl fmt::Display for NormalizedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_win32_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> NormalizedPath {
        normalize_win32(s).unwrap()
    }
    fn w(s: &str) -> String {
        n(s).to_win32_string()
    }
    fn key(s: &str) -> String {
        n(s).case_folded()
    }

    #[test]
    fn win32_literal_device_unc_and_nt_paths() {
        for (inp, want) in [
            (
                r"C:\Windows\System32\cmd.exe",
                r"C:\Windows\System32\cmd.exe",
            ),
            (r"c:\windows", r"C:\windows"),
            (r"C:\", r"C:\"),
            (
                r"C:/Windows//System32\\\cmd.exe",
                r"C:\Windows\System32\cmd.exe",
            ),
            (r"C:\a\.\b\..\c", r"C:\a\c"),
            (r"C:\..\..\a", r"C:\a"),
            (r"C:\a\b\..", r"C:\a"),
            (r"C:\a\.", r"C:\a"),
            (r"C:\a\...", r"C:\a"),
            (r"C:\dir\cmd.exe. . ", r"C:\dir\cmd.exe"),
            (
                r"C:\Windows.\System32\cmd.exe",
                r"C:\Windows\System32\cmd.exe",
            ),
            (r"C:\dir \x", r"C:\dir \x"),
            (r"C:\dir. \", r"\\?\C:\dir. "),
            (r"C:\dir. \.", r"C:\dir"),
            (r"C:\dir. \x\..", r"C:\dir"),
            (r"\\?\C:\dir\cmd.exe.", r"\\?\C:\dir\cmd.exe."),
            (r"\\Server\Share\a\..\..\..\b", r"\\Server\Share\b"),
            (r"\\server\share", r"\\server\share"),
        ] {
            assert_eq!(w(inp), want, "{inp}");
        }
        assert!(n(r"C:\dir\cmd.exe.").notes().trimmed);
        assert!(matches!(
            normalize_win32(r"C:\a\...\b"),
            Err(PathError::InvalidComponent(_))
        ));

        let lit = n(r"\\?\C:\dir\cmd.exe.");
        assert_eq!(lit.components(), ["dir", "cmd.exe."]);
        assert_ne!(lit.case_folded(), key(r"C:\dir\cmd.exe"));
        assert_eq!(key(r"\\?\C:\dir\cmd.exe"), key(r"c:\DIR\CMD.EXE"));
        assert_eq!(key(r"\??\C:\dir\cmd.exe"), key(r"C:\dir\cmd.exe"));
        assert_eq!(n(r"\\?\C:\a/b").components(), ["a/b"]);
        for bad in [r"\\?\C:\a\..\b", r"\\?\C:\a\.\b", r"\\?\C:\a\\b", r"\\?\"] {
            assert!(normalize_win32(bad).is_err(), "{bad}");
        }

        for (a, b) in [
            (r"\\.\C:\a\..\b", r"C:\b"),
            (r"//?/C:/a/b.", r"C:\a\b"),
            (r"\\.\X:\..\C:\a", r"C:\a"),
            (r"\\?\UNC\server\share\b", r"\\SERVER\share\B"),
            (r"\\.\UNC\server\share\b", r"\\server\share\b"),
            (r"//server/share/b", r"\\server\share\b"),
        ] {
            assert_eq!(key(a), key(b), "{a} vs {b}");
        }
        for empty_dev in [r"\\.\C:\", r"\\.\C:\.", r"\\.\C:\a\.."] {
            assert!(n(empty_dev).components().is_empty(), "{empty_dev}");
        }
        for vol in [
            r"\\.\GLOBALROOT\Device\HarddiskVolume3",
            r"//?/GLOBALROOT/Device/HarddiskVolume3",
            r"\\.\GLOBALROOT\??\C:",
            r"\\.\.\C:",
            r"\\.\X:\..\C:",
            r"\\.\C:",
            r"\\?\C:",
        ] {
            assert_eq!(
                normalize_win32(vol),
                Err(PathError::DeviceNotDirectory),
                "{vol}"
            );
        }
        assert!(normalize_win32(r"\\.\GLOBALROOT\Device\HarddiskVolume3\").is_ok());
        assert_eq!(n(r"\\.\pipe\name").root(), &Root::DosDevice("pipe".into()));
        for (dev, plain) in [
            (r"\\.\C:\dir\file.txt:evil.exe", r"C:\dir\file.txt:evil.exe"),
            (r"//?/C:/file.txt:evil.exe", r"C:\file.txt:evil.exe"),
            (r"\\.\UNC\server\share\f.txt:s", r"\\server\share\f.txt:s"),
        ] {
            let p = n(dev);
            assert!(
                p.stream().is_some() && p.case_folded() == key(plain),
                "{dev}"
            );
        }

        assert_eq!(normalize_win32(r"\\server"), Err(PathError::MissingShare));
        for bad in [
            r"\\server.\share\x",
            r"\\server\share \x",
            r"\\server\..\x",
            r"\\\?\share\x",
            r"\\\.\share\x",
            r"\\?\UNC\server.\share\x",
            r"\\?\UNC\server\share \x",
            r"\\?\UNC\srv/a\share\x",
            r"\\.\UNC\server.\share\x",
            r"\\.\UNC\server \share\x",
            r"\\.\unc\server\share.\x",
            r"\\.\.\UNC\server.\share\x",
            r"\\.\UNC.\server.\share\x",
            r"\\.\X\..\UNC\server.\share\x",
            r"\\.\UNC\a\b\..\..\server.\share\x",
            r"\\.\.\UNC\server\share ",
            r"\\.\GLOBALROOT\Device\Mup\server.\share\x",
        ] {
            assert!(
                matches!(normalize_win32(bad), Err(PathError::InvalidComponent(_))),
                "{bad}"
            );
        }
        assert!(n(r"\\localhost\c$\x").notes().loopback_server);
        assert!(n(r"\\127.0.0.1\c$\x").notes().loopback_server);
        assert!(!n(r"\\127.0.0.1x\c$\x").notes().loopback_server);
        assert!(normalize_win32(r"\\server\share\CON").is_ok());

        let gp = n(r"\\?\Volume{B75E2C83-0000-0000-0000-602F00000000}\Dir\f.exe");
        assert_eq!(
            gp.root(),
            &Root::VolumeGuid("{b75e2c83-0000-0000-0000-602f00000000}".into())
        );
        assert_eq!(n(&gp.to_win32_string()), gp);
        let nt = normalize_nt(r"\Device\HarddiskVolume3\Windows\x.exe").unwrap();
        assert_eq!(nt.root(), &Root::NtDevice("HarddiskVolume3".into()));
        assert_eq!(
            nt.case_folded(),
            key(r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows\x.exe")
        );
        assert_eq!(nt.case_folded(), key(r"\\.\HarddiskVolume3\Windows\x.exe"));
        for (raw, want) in [
            (r"\??\C:\x", r"C:\x"),
            (r"\GLOBAL??\C:\x", r"C:\x"),
            (r"\Device\Mup\server\share\x", r"\\server\share\x"),
            (
                r"\Device\Mup\;LanmanRedirector\;Z:000000000001a2b3\server\share\x",
                r"\\server\share\x",
            ),
        ] {
            assert_eq!(normalize_nt(raw).unwrap().case_folded(), key(want), "{raw}");
        }
        for bad in [
            r"\Device\Mup\server.\share\x",
            r"\Device\Mup\server\share \x",
            r"\Device\Mup\srv/a\share\x",
        ] {
            assert!(
                matches!(normalize_nt(bad), Err(PathError::InvalidComponent(_))),
                "{bad}"
            );
        }
        assert!(matches!(
            normalize_nt(r"\SystemRoot\System32\x.sys"),
            Err(PathError::UnsupportedNtPath(_))
        ));
        assert_eq!(
            normalize_nt(r"\Device\HarddiskVolume3"),
            Err(PathError::DeviceNotDirectory)
        );
        assert!(normalize_nt(r"\Device\HarddiskVolume3\").is_ok());
        assert!(
            normalize_nt(r"\Device\HarddiskVolumeShadowCopy2\Windows\x.exe")
                .unwrap()
                .is_shadow_copy()
        );
        assert!(n(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\x").is_shadow_copy());
        assert!(normalize_win32(&format!(r"\\?\{}C:\x", r"GLOBALROOT\??\".repeat(20))).is_err());
    }

    #[test]
    fn errors_lengths_streams_devices_and_folding() {
        for p in [r"dir\file", r"\dir\file", r"C:dir", "C:", r"..\x", "file"] {
            assert_eq!(normalize_win32(p), Err(PathError::NotFullyQualified), "{p}");
        }
        assert_eq!(normalize_win32(r"1:\x"), Err(PathError::InvalidDrive));
        assert_eq!(normalize_win32(""), Err(PathError::Empty));
        assert_eq!(normalize_win32("C:\\a\0b"), Err(PathError::Nul));
        assert_eq!(normalize_nt(r"Device\x"), Err(PathError::NotFullyQualified));

        assert!(n(&format!(r"C:\{}", "a".repeat(MAX_PATH_UNITS - 3))).is_long());
        assert_eq!(
            normalize_win32(&format!(r"C:\{}", "a".repeat(MAX_PATH_UNITS - 2))),
            Err(PathError::TooLong)
        );
        assert_eq!(
            normalize_nt(&format!(
                r"\Device\HarddiskVolume3\{}",
                "a".repeat(MAX_PATH_UNITS - 30)
            )),
            Err(PathError::TooLong)
        );
        assert_eq!(
            normalize_win32(&format!(r"C:\{}. \", "a".repeat(MAX_PATH_UNITS - 6))),
            Err(PathError::TooLong)
        );

        let p = n(r"C:\dir\file.txt:evil.exe");
        assert_eq!(
            (p.file_name(), p.stream()),
            (
                Some("file.txt"),
                Some(&Stream {
                    name: "evil.exe".into(),
                    kind: "$DATA".into()
                })
            )
        );
        assert_ne!(p.case_folded(), key(r"C:\dir\file.txt"));
        assert_eq!(p.case_folded(), key(r"C:\dir\file.txt:evil.exe:$data"));
        let d = n(r"C:\dir\file.exe::$DATA");
        assert!(d.notes().default_stream_suffix && d.case_folded() == key(r"C:\dir\file.exe"));
        let idx = n(r"C:\Windows\Tasks::$INDEX_ALLOCATION\x.exe");
        assert!(
            idx.notes().directory_stream_suffix
                && idx.case_folded() == key(r"C:\Windows\Tasks\x.exe")
        );
        assert_eq!(
            key(r"C:\Windows\Tasks:$I30:$INDEX_ALLOCATION"),
            key(r"C:\Windows\Tasks")
        );
        assert_eq!(key(r"C:\f.txt:s."), key(r"C:\f.txt:s"));
        for bad in [
            r"C:\dir\f:a:b:c",
            r"C:\dir\f:",
            r"C:\dir\:s",
            r"C:\dir\f:s:DATA",
            r"C:\dir:s\f",
            r"C:\dir:$I30\f",
        ] {
            assert!(normalize_win32(bad).is_err(), "{bad}");
        }
        let typed = n(r"C:\f::$EA");
        assert_eq!(
            (
                typed.stream().unwrap().kind.as_str(),
                n(&typed.to_win32_string())
            ),
            ("$EA", typed.clone())
        );

        for dev in [
            r"C:\dir\CON",
            r"C:\dir\nul.txt",
            r"C:\dir\COM1:x",
            r"C:\dir\lpt9  .log",
            "C:\\dir\\COM\u{b9}",
            r"C:\dir\CONIN$",
        ] {
            assert!(
                matches!(normalize_win32(dev), Err(PathError::ReservedDeviceName(_))),
                "{dev}"
            );
        }
        assert!(
            normalize_win32(r"C:\CON\x").is_ok()
                && normalize_win32(r"C:\CONSOLE").is_ok()
                && normalize_win32(r"C:\COM10").is_ok()
        );
        assert_eq!(w(r"\\?\C:\dir\CON"), r"\\?\C:\dir\CON");

        for (inp, want) in [
            ("Straße.exe", "STRAßE.EXE"),
            ("ǆ", "Ǆ"),
            ("ﬁ", "ﬁ"),
            ("é", "É"),
            ("\u{10428}", "\u{10428}"),
            ("\u{1F80}", "\u{1F88}"),
            ("\u{1FF3}", "\u{1FFC}"),
            ("\u{149}", "\u{149}"),
        ] {
            assert_eq!(fold_case(inp), want);
        }
        assert_eq!(key("C:\\\u{1F80}.exe"), key("C:\\\u{1F88}.EXE"));
        assert_ne!(key("C:\\\u{17F}etup.exe"), key(r"C:\SETUP.EXE"));
        assert_ne!(key("C:\\\u{212A}ey.exe"), key(r"C:\KEY.EXE"));
        assert_eq!(key(r"C:\Ünïcode\Ä.exe"), key(r"c:\üNÏCODE\ä.EXE"));

        let (upper, mixed, dotless) = (
            n(r"\\?\C:\CONIN$"),
            n(r"\\?\C:\CoNiN$"),
            n("C:\\CON\u{131}N$"),
        );
        assert!(
            upper.starts_with(&mixed)
                && mixed.starts_with(&upper)
                && upper.match_key() == mixed.match_key()
        );
        assert_eq!(upper.match_key().unwrap(), r"C:\CONIN$");
        assert_eq!(dotless.to_win32_string(), "C:\\CON\u{131}N$");
        assert!(!upper.starts_with(&dotless) && upper.match_key() != dotless.match_key());
        assert_ne!(key(r"\\?\C:\x.exe."), key(r"C:\x.exe"));
        assert_eq!(
            (key(r"\\srv\share"), key(r"\\srv\share\a"), key(r"C:\")),
            (
                r"\\SRV\SHARE".into(),
                r"\\SRV\SHARE\A".into(),
                r"C:\".into()
            )
        );
        assert_eq!(
            (key(r"C:\f.txt:s:$DATA"), key(r"C:\f.txt:s:$BITMAP")),
            (r"C:\F.TXT:S".into(), r"C:\F.TXT:S:$BITMAP".into())
        );
    }

    struct Table;
    impl ShortNameResolver for Table {
        fn long_name(&self, parent: &NormalizedPath, name: &str) -> Option<String> {
            match (parent.to_win32_string().as_str(), name) {
                (r"C:\", "PROGRA~1") => Some("Program Files".into()),
                (r"C:\Program Files", "MYAPP~1") => Some("My Application".into()),
                (r"C:\Program Files", "bad~1") => Some(r"..\x".into()),
                _ => None,
            }
        }
    }
    struct Overlong;
    impl ShortNameResolver for Overlong {
        fn long_name(&self, _: &NormalizedPath, name: &str) -> Option<String> {
            (name == "PROGRA~1").then(|| "P".repeat(MAX_PATH_UNITS))
        }
    }
    struct CaseTable(&'static [&'static str], Option<&'static str>);
    impl CaseSensitivityResolver for CaseTable {
        fn is_case_sensitive(&self, dir: &NormalizedPath) -> Option<bool> {
            let k = dir.case_folded();
            if self.1 == Some(k.as_str()) {
                return None;
            }
            Some(self.0.contains(&k.as_str()))
        }
    }

    #[test]
    fn short_names_rebase_ancestors_case_and_fold() {
        for (c, want) in [
            ("PROGRA~1", true),
            ("progra~1", true),
            ("AB12C~10.TXT", true),
            ("PROGRA~1.X~1", true),
            ("LONGNA~1.A~B", true),
            ("Program Files", false),
            ("README.TXT", false),
            ("LONGNAME~1", false),
            ("ABC~1.TEXT", false),
        ] {
            assert_eq!(is_short_name_candidate(c), want, "{c}");
        }
        let mut p = n(r"C:\PROGRA~1\MYAPP~1\app.exe");
        assert_eq!(p.short_name_candidates(), [0, 1]);
        assert!(matches!(
            p.match_key(),
            Err(PathError::UnresolvedShortName(_))
        ));
        p.resolve_short_names(&Table).unwrap();
        assert_eq!(
            p.match_key().unwrap(),
            key(r"C:\Program Files\My Application\app.exe")
        );
        for (raw, rem) in [
            (r"C:\PROGRA~1\OTHER~1\app.exe", &[1][..]),
            (r"C:\NOSUCH~1\PROGRA~1\x", &[0, 1]),
            (r"C:\PROGRA~1\bad~1", &[1]),
        ] {
            let mut q = n(raw);
            q.resolve_short_names(&Table).unwrap();
            assert_eq!(q.short_name_candidates(), rem, "{raw}");
            assert!(q.match_key().is_err());
        }
        let mut over = n(r"C:\PROGRA~1\x.exe");
        let before = over.clone();
        assert_eq!(over.resolve_short_names(&Overlong), Err(PathError::TooLong));
        assert_eq!(over, before);

        let p = n(r"Z:\Tools\PROGRA~1\a.exe:ads");
        let r = p
            .rebase(&n(r"Z:\"), &n(r"\\srv\share\dir"))
            .unwrap()
            .unwrap();
        assert_eq!(
            (r.to_win32_string(), r.short_name_candidates()),
            (r"\\srv\share\dir\Tools\PROGRA~1\a.exe:ads".into(), &[2][..])
        );
        assert!(
            p.rebase(&n(r"Y:\"), &n(r"\\srv\share")).is_none()
                && p.rebase(&n(r"Z:\"), &n(r"\\srv\share\x:s")).is_none()
        );
        let s = n(r"C:\dir:ads");
        assert!(
            s.rebase(&n(r"C:\dir"), &n(r"D:\")).is_none()
                && s.rebase(&n(r"C:\dir"), &n(r"\\srv\share")).is_none()
        );
        assert_eq!(
            s.rebase(&n(r"C:\dir"), &n(r"D:\x"))
                .unwrap()
                .unwrap()
                .to_win32_string(),
            r"D:\x:ads"
        );
        assert_eq!(
            s.rebase(&n(r"C:\"), &n(r"D:\"))
                .unwrap()
                .unwrap()
                .to_win32_string(),
            r"D:\dir:ads"
        );
        assert_eq!(
            n(r"C:\dir")
                .rebase(&n(r"C:\dir"), &n(r"D:\"))
                .unwrap()
                .unwrap()
                .to_win32_string(),
            r"D:\"
        );
        assert_eq!(
            n(r"Z:\a.exe")
                .rebase(&n(r"Z:\"), &n(r"\\srv\share\LONGNA~1"))
                .unwrap()
                .unwrap()
                .short_name_candidates(),
            &[0]
        );
        let deep = n(&format!(r"\\srv\share\{}", "x".repeat(32_700)));
        assert_eq!(n(r"Z:\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.exe").rebase(&n(r"Z:\"), &deep), Some(Err(PathError::TooLong)));

        let mut at_lim = String::from(r"C:\");
        let tail = r"dir \x";
        while at_lim.len() + tail.len() < MAX_PATH_UNITS {
            let chunk = (MAX_PATH_UNITS - at_lim.len() - tail.len())
                .saturating_sub(1)
                .clamp(1, 200);
            at_lim.push_str(&"a".repeat(chunk));
            at_lim.push('\\');
        }
        at_lim.push_str(tail);
        assert_eq!(at_lim.encode_utf16().count(), MAX_PATH_UNITS);
        let p = n(&at_lim);
        assert_eq!(p.parent(), Some(Err(PathError::TooLong)));
        let mut ancs = p.ancestors();
        assert_eq!(ancs.next(), Some(Err(PathError::TooLong)));
        let rest: Vec<_> = ancs.map(Result::unwrap).collect();
        assert_eq!(
            rest.last().map(NormalizedPath::to_win32_string).as_deref(),
            Some(r"C:\")
        );
        for a in &rest {
            assert_eq!(normalize_win32(&a.to_win32_string()).as_ref(), Ok(a));
        }
        assert_eq!(
            n(r"C:\a\b\c\d")
                .ancestors()
                .take(1)
                .map(|a| a.unwrap().to_win32_string())
                .collect::<Vec<_>>(),
            [r"C:\a\b\c"]
        );

        let p = n(r"C:\Program Files\App\app.exe:s");
        assert_eq!(
            p.ancestors()
                .map(|a| a.unwrap().to_win32_string())
                .collect::<Vec<_>>(),
            [r"C:\Program Files\App", r"C:\Program Files", r"C:\"]
        );
        assert_eq!(
            p.parent().unwrap().unwrap().to_win32_string(),
            r"C:\Program Files\App"
        );
        assert!(n(r"C:\").parent().is_none());
        let pf = n(r"c:\program files");
        assert!(
            p.starts_with(&pf)
                && p.is_within_dir(&pf)
                && !pf.starts_with(&p)
                && !n(r"C:\Program FilesX\a").starts_with(&pf)
                && !n(r"D:\Program Files\a").starts_with(&pf)
        );
        // Directory-attached ADS is not contained within the directory itself,
        // while still contained within the directory's parent and usable with rebase.
        let dir_ads = n(r"C:\Program Files:payload.exe");
        assert!(dir_ads.starts_with(&pf));
        assert!(!dir_ads.is_within_dir(&pf));
        assert!(dir_ads.is_within_dir(&n(r"C:\")));
        assert!(pf.is_within_dir(&pf));

        let mut cs = n(r"C:\Src\Tool\run.exe");
        assert!(!cs.case_sensitivity_checked() && cs.case_sensitive_components().is_empty());
        let mut ok = cs.clone();
        ok.resolve_case_sensitivity(&CaseTable(&[], None));
        assert!(
            ok.case_sensitivity_checked()
                && ok.case_sensitive_components().is_empty()
                && ok.match_key().unwrap() == r"C:\SRC\TOOL\RUN.EXE"
        );
        cs.resolve_case_sensitivity(&CaseTable(&[r"C:\SRC"], None));
        assert_eq!(cs.case_sensitive_components(), [1]);
        assert_eq!(
            cs.match_key(),
            Err(PathError::CaseSensitiveDirectory("Tool".into()))
        );
        assert!(
            PathError::CaseSensitiveDirectory("Tool".into())
                .to_string()
                .contains("case-sensitive")
        );
        assert_eq!(cs.case_folded(), r"C:\SRC\TOOL\RUN.EXE");
        let par = cs.parent().unwrap().unwrap();
        assert_eq!(par.case_sensitive_components(), [1]);
        let gp = par.parent().unwrap().unwrap();
        assert!(gp.case_sensitivity_checked() && gp.match_key().is_ok());
        assert!(cs.starts_with(&n(r"c:\src\Tool")) && !cs.starts_with(&n(r"C:\SRC\TOOL")));
        let mut pref = n(r"C:\Src\TOOL");
        pref.resolve_case_sensitivity(&CaseTable(&[r"C:\SRC"], None));
        assert!(!n(r"C:\Src\tool\x").starts_with(&pref) && n(r"C:\SRC\TOOL\x").starts_with(&pref));
        let mut unread = n(r"C:\Src\Tool\run.exe");
        unread.resolve_case_sensitivity(&CaseTable(&[], Some(r"C:\")));
        assert_eq!(unread.case_sensitive_components(), [0]);
        assert!(unread.match_key().is_err());
        let mut set = n(r"C:\Src\Tool\run.exe");
        set.set_case_sensitive_components(&[2, 7]);
        assert_eq!(set.case_sensitive_components(), [2]);
        assert!(
            !cs.rebase(&n(r"C:\Src"), &n(r"D:\"))
                .unwrap()
                .unwrap()
                .case_sensitivity_checked()
        );

        let mut file = n(r"E:\Tools\run.exe");
        assert!(!file.fold_unknown() && file.match_key().unwrap() == r"E:\TOOLS\RUN.EXE");
        file.mark_fold_unknown();
        assert!(
            file.fold_unknown()
                && file.match_key() == Err(PathError::UnknownFold)
                && file.case_folded() == r"E:\TOOLS\RUN.EXE"
        );
        assert!(PathError::UnknownFold.to_string().contains("upcase"));
        let mut short = n(r"E:\TOOLS~1\run.exe");
        short.mark_fold_unknown();
        assert!(matches!(
            short.match_key(),
            Err(PathError::UnresolvedShortName(_))
        ));
        assert!(file.starts_with(&n(r"E:\Tools")) && !file.starts_with(&n(r"e:\tools")));
        let mut pf_u = n(r"E:\TOOLS");
        pf_u.mark_fold_unknown();
        assert!(!n(r"E:\tools\x").starts_with(&pf_u) && n(r"E:\TOOLS\x").starts_with(&pf_u));
        assert!(file.parent().unwrap().unwrap().fold_unknown());
        let onto = n(r"\\srv\share");
        assert!(
            !file
                .rebase(&n(r"E:\Tools"), &onto)
                .unwrap()
                .unwrap()
                .fold_unknown()
        );
        let mut onto_u = onto;
        onto_u.mark_fold_unknown();
        assert!(
            n(r"E:\Tools\run.exe")
                .rebase(&n(r"E:\Tools"), &onto_u)
                .unwrap()
                .unwrap()
                .fold_unknown()
        );
    }
}
