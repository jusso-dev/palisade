//! Security descriptor parsing, owner classification, and conservative non-admin writability evaluation (#54).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use palisade_core::bytes::{u16_le, u32_le};

use super::sid::{Sid, SidError, well_known};

/// Win32 file/directory access mask bits (`winnt.h`).
pub mod mask {
    /// `FILE_WRITE_DATA` (directory: `FILE_ADD_FILE`).
    pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
    /// `FILE_APPEND_DATA` (directory: `FILE_ADD_SUBDIRECTORY`).
    pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
    /// `FILE_WRITE_EA`.
    pub const FILE_WRITE_EA: u32 = 0x0000_0010;
    /// `FILE_DELETE_CHILD` (directories only).
    pub const FILE_DELETE_CHILD: u32 = 0x0000_0040;
    /// `FILE_WRITE_ATTRIBUTES`.
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    /// `DELETE`.
    pub const DELETE: u32 = 0x0001_0000;
    /// `READ_CONTROL`.
    pub const READ_CONTROL: u32 = 0x0002_0000;
    /// `WRITE_DAC`.
    pub const WRITE_DAC: u32 = 0x0004_0000;
    /// `WRITE_OWNER`.
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    /// `GENERIC_ALL`.
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    /// `GENERIC_WRITE`.
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// `FILE_GENERIC_WRITE`.
    pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    /// `FILE_ALL_ACCESS`.
    pub const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
}

/// Target object kind for ACL evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    /// Regular file or alternate data stream.
    File,
    /// Directory.
    Directory,
    /// A directory above the one that holds the target. Rights to add files or
    /// folders there do not reach the target: every standard installation of
    /// the operating system lets users create folders in the root of `C:`.
    /// Rights to delete or rename what is there, or to change the permissions,
    /// do, because they let a user put another folder in the target's path.
    Ancestor,
}

impl ObjectKind {
    /// What the directory `depth` levels above a target of this kind is, where
    /// 0 is its parent. A file can load what is beside it, so all rights on
    /// its parent count.
    pub(super) const fn above(self, depth: usize) -> Self {
        match (self, depth) {
            (Self::File, 0) => Self::Directory,
            _ => Self::Ancestor,
        }
    }
}

/// Bitmask of write-type access rights tracked by the evaluator.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct WriteRights(u32);

impl WriteRights {
    /// No write rights.
    pub const NONE: Self = Self(0);
    /// Write file data / add file to directory.
    pub const WRITE_DATA: Self = Self(mask::FILE_WRITE_DATA);
    /// Append file data / add subdirectory.
    pub const APPEND_DATA: Self = Self(mask::FILE_APPEND_DATA);
    /// Write extended attributes.
    pub const WRITE_EA: Self = Self(mask::FILE_WRITE_EA);
    /// Delete any child of a directory.
    pub const DELETE_CHILD: Self = Self(mask::FILE_DELETE_CHILD);
    /// Modify basic file attributes.
    pub const WRITE_ATTRIBUTES: Self = Self(mask::FILE_WRITE_ATTRIBUTES);
    /// Delete or rename object.
    pub const DELETE: Self = Self(mask::DELETE);
    /// Modify the DACL.
    pub const WRITE_DAC: Self = Self(mask::WRITE_DAC);
    /// Change the object owner.
    pub const WRITE_OWNER: Self = Self(mask::WRITE_OWNER);

    /// Union of all tracked write-type rights.
    pub const ALL: Self = Self(
        mask::FILE_WRITE_DATA
            | mask::FILE_APPEND_DATA
            | mask::FILE_WRITE_EA
            | mask::FILE_DELETE_CHILD
            | mask::FILE_WRITE_ATTRIBUTES
            | mask::DELETE
            | mask::WRITE_DAC
            | mask::WRITE_OWNER,
    );
    /// Rights permitting permission changes (`WRITE_DAC | WRITE_OWNER`).
    pub const CHANGE_PERMISSIONS: Self = Self(mask::WRITE_DAC | mask::WRITE_OWNER);
    /// Rights blocking owner-based trust (write, append, delete, `WRITE_DAC`, `WRITE_OWNER`).
    pub const OWNER_TRUST_BLOCKING: Self = Self(
        mask::FILE_WRITE_DATA
            | mask::FILE_APPEND_DATA
            | mask::DELETE
            | mask::WRITE_DAC
            | mask::WRITE_OWNER,
    );

    /// Rights applicable to `kind` (omits `DELETE_CHILD` for files).
    #[must_use]
    pub const fn relevant(kind: ObjectKind) -> Self {
        match kind {
            ObjectKind::File => Self(Self::ALL.0 & !mask::FILE_DELETE_CHILD),
            ObjectKind::Directory => Self::ALL,
            ObjectKind::Ancestor => {
                Self(mask::FILE_DELETE_CHILD | mask::DELETE | mask::WRITE_DAC | mask::WRITE_OWNER)
            }
        }
    }

    /// Extracts tracked write rights from a raw Win32 access mask.
    #[must_use]
    pub const fn from_mask(access_mask: u32) -> Self {
        Self(access_mask & Self::ALL.0)
    }
    /// Underlying raw access-mask bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
    /// Returns whether no rights are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    /// Returns whether every right in `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    /// Returns whether any right in `other` is set.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
    /// Bitwise union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    /// Bitwise intersection.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
    /// Bitwise difference (`self \ other`).
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Win32 right names for each set bit, in bit order.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        const NAMES: [(u32, &str); 8] = [
            (mask::FILE_WRITE_DATA, "FILE_WRITE_DATA"),
            (mask::FILE_APPEND_DATA, "FILE_APPEND_DATA"),
            (mask::FILE_WRITE_EA, "FILE_WRITE_EA"),
            (mask::FILE_DELETE_CHILD, "FILE_DELETE_CHILD"),
            (mask::FILE_WRITE_ATTRIBUTES, "FILE_WRITE_ATTRIBUTES"),
            (mask::DELETE, "DELETE"),
            (mask::WRITE_DAC, "WRITE_DAC"),
            (mask::WRITE_OWNER, "WRITE_OWNER"),
        ];
        NAMES
            .iter()
            .filter(|(bit, _)| self.0 & bit != 0)
            .map(|(_, name)| *name)
            .collect()
    }
}

impl fmt::Debug for WriteRights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WriteRights({self})")
    }
}

impl fmt::Display for WriteRights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            f.write_str("none")
        } else {
            f.write_str(&self.names().join("|"))
        }
    }
}

/// ACE header flags (`AceFlags`).
pub mod ace_flags {
    /// Inherited by child files.
    pub const OBJECT_INHERIT: u8 = 0x01;
    /// Inherited by child directories.
    pub const CONTAINER_INHERIT: u8 = 0x02;
    /// Inherited by immediate children only.
    pub const NO_PROPAGATE_INHERIT: u8 = 0x04;
    /// Applies only to child objects, not this object.
    pub const INHERIT_ONLY: u8 = 0x08;
    /// Inherited from a parent object.
    pub const INHERITED: u8 = 0x10;
}

/// Modelled ACE kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AceKind {
    /// `ACCESS_ALLOWED_ACE` (0).
    Allow,
    /// `ACCESS_DENIED_ACE` (1).
    Deny,
    /// Callback/conditional allow ACE (9, 11).
    AllowConditional,
    /// Callback/conditional deny ACE (10, 12).
    DenyConditional,
    /// Object allow ACE (5).
    AllowObject,
    /// Object deny ACE (6).
    DenyObject,
    /// Unrecognised ACE type (fail-closed).
    Unknown(u8),
}

impl AceKind {
    fn is_allow(self) -> bool {
        matches!(
            self,
            Self::Allow | Self::AllowConditional | Self::AllowObject
        )
    }
    fn is_deny(self) -> bool {
        matches!(self, Self::Deny | Self::DenyConditional | Self::DenyObject)
    }
}

/// Single parsed DACL entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ace {
    /// ACE kind.
    pub kind: AceKind,
    /// Header flags ([`ace_flags`]).
    pub flags: u8,
    /// Raw access mask (`0` for [`AceKind::Unknown`]).
    pub mask: u32,
    /// Trustee SID (`None` only for [`AceKind::Unknown`]).
    pub sid: Option<Sid>,
}

impl Ace {
    /// Constructs an unconditional allow ACE with no flags.
    #[must_use]
    pub fn allow(sid: Sid, mask: u32) -> Self {
        Self {
            kind: AceKind::Allow,
            flags: 0,
            mask,
            sid: Some(sid),
        }
    }

    /// Constructs an unconditional deny ACE with no flags.
    #[must_use]
    pub fn deny(sid: Sid, mask: u32) -> Self {
        Self {
            kind: AceKind::Deny,
            flags: 0,
            mask,
            sid: Some(sid),
        }
    }

    /// Replaces the ACE header flags.
    #[must_use]
    pub fn with_flags(mut self, flags: u8) -> Self {
        self.flags = flags;
        self
    }

    /// Returns whether this ACE applies to the object itself (not inherit-only).
    #[must_use]
    pub fn applies_to_object(&self) -> bool {
        self.flags & ace_flags::INHERIT_ONLY == 0
    }

    /// Returns whether this ACE was inherited.
    #[must_use]
    pub fn is_inherited(&self) -> bool {
        self.flags & ace_flags::INHERITED != 0
    }
}

/// Parsed security descriptor fields relevant to owner and DACL evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecurityDescriptor {
    /// Owner SID, if present.
    pub owner: Option<Sid>,
    /// Primary group SID, if present.
    pub group: Option<Sid>,
    /// DACL entries in stored order (`None` = absent/NULL DACL granting everyone full access).
    pub dacl: Option<Vec<Ace>>,
    /// Raw `SECURITY_DESCRIPTOR_CONTROL` flags.
    pub control: u16,
}

/// `SECURITY_DESCRIPTOR_CONTROL` bit constants.
pub mod control {
    /// `SE_DACL_PRESENT`.
    pub const DACL_PRESENT: u16 = 0x0004;
    /// `SE_DACL_PROTECTED`.
    pub const DACL_PROTECTED: u16 = 0x1000;
    /// `SE_SELF_RELATIVE`.
    pub const SELF_RELATIVE: u16 = 0x8000;
}

/// Maximum accepted security descriptor size (1 MiB).
pub const MAX_DESCRIPTOR_BYTES: usize = 1 << 20;

impl SecurityDescriptor {
    /// Creates a descriptor with the given owner and optional DACL.
    #[must_use]
    pub fn new(owner: Option<Sid>, dacl: Option<Vec<Ace>>) -> Self {
        let control = if dacl.is_some() {
            control::SELF_RELATIVE | control::DACL_PRESENT
        } else {
            control::SELF_RELATIVE
        };
        Self {
            owner,
            group: None,
            dacl,
            control,
        }
    }

    /// Serialises to self-relative binary format (`None` if ACL > 64 KiB or contains unknown ACEs).
    #[must_use]
    pub fn to_self_relative(&self) -> Option<Vec<u8>> {
        let owner = self.owner.map(|s| s.to_bytes()).unwrap_or_default();
        let group = self.group.map(|s| s.to_bytes()).unwrap_or_default();
        let dacl = match &self.dacl {
            Some(aces) => Some(write_acl(aces)?),
            None => None,
        };
        let mut out = vec![0u8; 20];
        let mut ctrl = self.control | control::SELF_RELATIVE;
        if dacl.is_some() {
            ctrl |= control::DACL_PRESENT;
        }
        let put = |out: &mut Vec<u8>, at: usize, part: &[u8]| -> Option<()> {
            if part.is_empty() {
                return Some(());
            }
            let offset = u32::try_from(out.len()).ok()?;
            out.get_mut(at..at + 4)?
                .copy_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(part);
            Some(())
        };
        put(&mut out, 4, &owner)?;
        put(&mut out, 8, &group)?;
        if let Some(d) = &dacl {
            put(&mut out, 16, d)?;
        }
        *out.get_mut(0)? = 1;
        out.get_mut(2..4)?.copy_from_slice(&ctrl.to_le_bytes());
        Some(out)
    }

    /// Parses a self-relative revision-1 `SECURITY_DESCRIPTOR` with strict bounds checks.
    pub fn from_self_relative(bytes: &[u8]) -> Result<Self, DescriptorError> {
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(DescriptorError::TooLarge);
        }
        let header = bytes.get(..20).ok_or(DescriptorError::Truncated)?;
        let revision = *header.first().ok_or(DescriptorError::Truncated)?;
        if revision != 1 {
            return Err(DescriptorError::UnsupportedRevision(revision));
        }
        let ctrl = u16_le(header, 2).ok_or(DescriptorError::Truncated)?;
        if ctrl & control::SELF_RELATIVE == 0 {
            return Err(DescriptorError::NotSelfRelative);
        }
        let owner = read_sid_at(bytes, u32_le(header, 4).ok_or(DescriptorError::Truncated)?)?;
        let group = read_sid_at(bytes, u32_le(header, 8).ok_or(DescriptorError::Truncated)?)?;
        let dacl_offset = u32_le(header, 16).ok_or(DescriptorError::Truncated)?;
        let dacl = if ctrl & control::DACL_PRESENT == 0 {
            if dacl_offset != 0 {
                return Err(DescriptorError::BadOffset);
            }
            None
        } else if dacl_offset == 0 {
            None
        } else {
            Some(read_acl(bytes, dacl_offset)?)
        };
        Ok(Self {
            owner,
            group,
            dacl,
            control: ctrl,
        })
    }
}

fn write_acl(aces: &[Ace]) -> Option<Vec<u8>> {
    let (mut body, mut count) = (Vec::new(), 0u16);
    for ace in aces {
        let ace_type = match ace.kind {
            AceKind::Allow => 0x00,
            AceKind::Deny => 0x01,
            AceKind::AllowConditional => 0x09,
            AceKind::DenyConditional => 0x0A,
            AceKind::AllowObject => 0x05,
            AceKind::DenyObject => 0x06,
            AceKind::Unknown(_) => return None,
        };
        let sid = ace.sid?.to_bytes();
        let mut entry = vec![ace_type, ace.flags, 0, 0];
        entry.extend_from_slice(&ace.mask.to_le_bytes());
        if matches!(ace.kind, AceKind::AllowObject | AceKind::DenyObject) {
            entry.extend_from_slice(&0u32.to_le_bytes());
        }
        entry.extend_from_slice(&sid);
        while entry.len() % 4 != 0 {
            entry.push(0);
        }
        let size = u16::try_from(entry.len()).ok()?;
        entry.get_mut(2..4)?.copy_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&entry);
        count = count.checked_add(1)?;
    }
    let size = u16::try_from(body.len().checked_add(8)?).ok()?;
    let rev = if aces
        .iter()
        .any(|a| matches!(a.kind, AceKind::AllowObject | AceKind::DenyObject))
    {
        4
    } else {
        2
    };
    let mut out = vec![rev, 0];
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&body);
    Some(out)
}

/// Rebuilds a validated, 4-byte-aligned, SACL-free self-relative descriptor for OS access checks.
pub fn sanitized_self_relative(bytes: &[u8]) -> Result<Vec<u8>, DescriptorError> {
    let sd = SecurityDescriptor::from_self_relative(bytes)?;
    let header = bytes.get(..20).ok_or(DescriptorError::Truncated)?;
    let dacl_offset = to_index(u32_le(header, 16).ok_or(DescriptorError::Truncated)?)?;
    let dacl_bytes = if sd.dacl.is_some() && dacl_offset != 0 {
        let size = usize::from(u16_le(bytes, dacl_offset + 2).ok_or(DescriptorError::Truncated)?);
        Some(
            bytes
                .get(
                    dacl_offset
                        ..dacl_offset
                            .checked_add(size)
                            .ok_or(DescriptorError::BadAcl)?,
                )
                .ok_or(DescriptorError::Truncated)?,
        )
    } else {
        None
    };
    let owner = sd.owner.unwrap_or(well_known::NULL).to_bytes();
    let group = sd.group.or(sd.owner).unwrap_or(well_known::NULL).to_bytes();
    let mut out = vec![0_u8; 20];
    let ctrl = (sd.control & !0x0010) | control::SELF_RELATIVE | control::DACL_PRESENT;
    let put = |out: &mut Vec<u8>, at: usize, part: &[u8]| -> Result<(), DescriptorError> {
        let offset = u32::try_from(out.len()).map_err(|_| DescriptorError::BadOffset)?;
        out.get_mut(at..at + 4)
            .ok_or(DescriptorError::BadOffset)?
            .copy_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(part);
        Ok(())
    };
    put(&mut out, 4, &owner)?;
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    put(&mut out, 8, &group)?;
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    if let Some(d) = dacl_bytes {
        put(&mut out, 16, d)?;
    }
    if let Some(b) = out.get_mut(0) {
        *b = 1;
    }
    out.get_mut(2..4)
        .ok_or(DescriptorError::Truncated)?
        .copy_from_slice(&ctrl.to_le_bytes());
    Ok(out)
}

fn to_index(offset: u32) -> Result<usize, DescriptorError> {
    usize::try_from(offset).map_err(|_| DescriptorError::BadOffset)
}

fn read_sid_at(bytes: &[u8], offset: u32) -> Result<Option<Sid>, DescriptorError> {
    if offset == 0 {
        return Ok(None);
    }
    let start = to_index(offset)?;
    if start < 20 {
        return Err(DescriptorError::BadOffset);
    }
    let (sid, _) = Sid::from_bytes(bytes.get(start..).ok_or(DescriptorError::BadOffset)?)
        .map_err(DescriptorError::Sid)?;
    Ok(Some(sid))
}

fn read_acl(bytes: &[u8], offset: u32) -> Result<Vec<Ace>, DescriptorError> {
    let start = to_index(offset)?;
    if start < 20 || start % 4 != 0 {
        return Err(DescriptorError::BadOffset);
    }
    let header = bytes
        .get(start..start.checked_add(8).ok_or(DescriptorError::BadOffset)?)
        .ok_or(DescriptorError::Truncated)?;
    let rev = *header.first().ok_or(DescriptorError::Truncated)?;
    if rev != 2 && rev != 4 {
        return Err(DescriptorError::UnsupportedAclRevision(rev));
    }
    let acl_size = usize::from(u16_le(header, 2).ok_or(DescriptorError::Truncated)?);
    let ace_count = usize::from(u16_le(header, 4).ok_or(DescriptorError::Truncated)?);
    if acl_size < 8 {
        return Err(DescriptorError::BadAcl);
    }
    let acl = bytes
        .get(start..start.checked_add(acl_size).ok_or(DescriptorError::BadAcl)?)
        .ok_or(DescriptorError::Truncated)?;
    if ace_count > (acl_size - 8) / 8 {
        return Err(DescriptorError::BadAcl);
    }
    let (mut aces, mut pos) = (Vec::with_capacity(ace_count), 8usize);
    for _ in 0..ace_count {
        let ace_type = *acl.get(pos).ok_or(DescriptorError::Truncated)?;
        let flags = *acl.get(pos + 1).ok_or(DescriptorError::Truncated)?;
        let size = usize::from(u16_le(acl, pos + 2).ok_or(DescriptorError::Truncated)?);
        if size < 8 || size % 4 != 0 {
            return Err(DescriptorError::BadAce);
        }
        let end = pos.checked_add(size).ok_or(DescriptorError::BadAce)?;
        aces.push(parse_ace(
            ace_type,
            flags,
            acl.get(pos..end).ok_or(DescriptorError::BadAce)?,
        )?);
        pos = end;
    }
    Ok(aces)
}

fn parse_ace(ace_type: u8, flags: u8, body: &[u8]) -> Result<Ace, DescriptorError> {
    let kind = match ace_type {
        0x00 => AceKind::Allow,
        0x01 => AceKind::Deny,
        0x05 => AceKind::AllowObject,
        0x06 => AceKind::DenyObject,
        0x09 | 0x0B => AceKind::AllowConditional,
        0x0A | 0x0C => AceKind::DenyConditional,
        other => {
            return Ok(Ace {
                kind: AceKind::Unknown(other),
                flags,
                mask: 0,
                sid: None,
            });
        }
    };
    let mask = u32_le(body, 4).ok_or(DescriptorError::Truncated)?;
    let sid_start = if matches!(ace_type, 0x05 | 0x06 | 0x0B | 0x0C) {
        let obj_flags = u32_le(body, 8).ok_or(DescriptorError::Truncated)?;
        12 + usize::from(obj_flags & 0x1 != 0) * 16 + usize::from(obj_flags & 0x2 != 0) * 16
    } else {
        8
    };
    let (sid, _) = Sid::from_bytes(body.get(sid_start..).ok_or(DescriptorError::BadAce)?)
        .map_err(DescriptorError::Sid)?;
    Ok(Ace {
        kind,
        flags,
        mask,
        sid: Some(sid),
    })
}

/// Error returned while parsing a binary security descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DescriptorError {
    /// Input ended mid-structure.
    Truncated,
    /// Input exceeded [`MAX_DESCRIPTOR_BYTES`].
    TooLarge,
    /// Security descriptor revision is not 1.
    UnsupportedRevision(u8),
    /// `SE_SELF_RELATIVE` flag is not set.
    NotSelfRelative,
    /// Offset is misaligned, out of bounds, or inconsistent with flags.
    BadOffset,
    /// ACL revision is not 2 or 4.
    UnsupportedAclRevision(u8),
    /// ACL size or ACE count is invalid.
    BadAcl,
    /// ACE size is invalid or overruns the ACL.
    BadAce,
    /// Embedded SID is malformed.
    Sid(SidError),
}

crate::impl_display_error!(DescriptorError => {
    Self::Truncated => "security descriptor ends early";
    Self::TooLarge => "security descriptor larger than {MAX_DESCRIPTOR_BYTES} bytes";
    Self::UnsupportedRevision(r) => "unsupported security descriptor revision {r}";
    Self::NotSelfRelative => "security descriptor is not self-relative";
    Self::BadOffset => "security descriptor offset out of range";
    Self::UnsupportedAclRevision(r) => "unsupported ACL revision {r}";
    Self::BadAcl => "ACL size or ACE count is inconsistent";
    Self::BadAce => "ACE size is invalid";
    Self::Sid(e) => "bad SID in security descriptor: {e}";
});

/// Exact set of SIDs treated as administrators during writability evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSids(BTreeSet<Sid>);

impl AdminSids {
    /// Exact list documented by the OS for runtime path-rule protection (excluding TrustedInstaller).
    #[must_use]
    pub fn os_documented() -> Self {
        Self(
            [
                well_known::CREATOR_OWNER,
                well_known::LOCAL_SYSTEM,
                well_known::LOCAL_SERVICE,
                well_known::NETWORK_SERVICE,
                well_known::ADMINISTRATORS,
                well_known::SERVER_OPERATORS,
                well_known::PRINT_OPERATORS,
                well_known::BACKUP_OPERATORS,
                well_known::REMOTE_DESKTOP_MANAGEMENT_SERVERS,
                well_known::PERFORMANCE_LOG_USERS,
                well_known::WEB_WORKERS,
                well_known::OS_APP_CAPABILITY_1,
                well_known::OS_APP_CAPABILITY_2,
            ]
            .into_iter()
            .collect(),
        )
    }

    /// Creates an explicit admin SID set.
    #[must_use]
    pub fn from_sids(sids: impl IntoIterator<Item = Sid>) -> Self {
        Self(sids.into_iter().collect())
    }

    /// Returns a copy with `sid` inserted.
    #[must_use]
    pub fn with(mut self, sid: Sid) -> Self {
        self.0.insert(sid);
        self
    }

    /// Built-in default administrators plus additional policy-configured SIDs (#328).
    #[must_use]
    pub fn with_extra(extra: impl IntoIterator<Item = Sid>) -> Self {
        let mut set = Self::default();
        set.0.extend(extra);
        set
    }

    /// Returns whether `sid` is in the admin set.
    #[must_use]
    pub fn contains(&self, sid: &Sid) -> bool {
        self.0.contains(sid)
    }
    /// Iterates over admin SIDs in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = &Sid> {
        self.0.iter()
    }
}

impl Default for AdminSids {
    fn default() -> Self {
        Self::os_documented().with(well_known::TRUSTED_INSTALLER)
    }
}

/// Configuration for [`evaluate`] and [`assess_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationOptions {
    /// SIDs exempted as administrators.
    pub admins: AdminSids,
    /// Group SIDs forming the synthetic standard user token.
    pub standard_user: Vec<Sid>,
}

impl Default for EvaluationOptions {
    fn default() -> Self {
        Self {
            admins: AdminSids::default(),
            standard_user: vec![
                well_known::EVERYONE,
                well_known::AUTHENTICATED_USERS,
                well_known::USERS,
                well_known::INTERACTIVE,
                well_known::LOCAL,
            ],
        }
    }
}

/// Non-administrator principal holding write rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Principal {
    /// Explicit SID from the DACL or owner.
    Sid(Sid),
    /// Unknown owner, unreadable descriptor, or unrecognised ACE type.
    Unknown,
}

crate::impl_display!(Principal => {
    Self::Sid(s) => "{s}";
    Self::Unknown => "unknown principal";
});

/// Write rights held by one non-administrator principal on an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalRights {
    /// Principal identity.
    pub principal: Principal,
    /// All possibly held write rights.
    pub rights: WriteRights,
    /// Uncertain subset of `rights`.
    pub uncertain: WriteRights,
    /// True if the principal is the owner with unreplaced implicit `WRITE_DAC`.
    pub implicit_owner_rights: bool,
}

/// Per-object writability evaluation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectWritability {
    /// Evaluated object kind.
    pub kind: ObjectKind,
    /// Union of write rights possibly held by any non-administrator.
    pub rights: WriteRights,
    /// Subset of `rights` not held with certainty by any non-administrator.
    pub uncertain: WriteRights,
    /// Write rights held by the synthetic standard user.
    pub standard_user: WriteRights,
    /// Uncertain subset of `standard_user`.
    pub standard_user_uncertain: WriteRights,
    /// Non-admin principals with non-empty write rights, sorted (Unknown last).
    pub principals: Vec<PrincipalRights>,
    /// True if explicit ACEs violate canonical ordering.
    pub non_canonical: bool,
    /// True if the descriptor was unreadable (fail-closed).
    pub unreadable: bool,
    /// Outcome of any merged OS access check.
    pub os_check: OsCheck,
}

/// Status and delta of the optional Windows `AuthzAccessCheck` cross-check (#332).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OsCheck {
    /// No OS check was requested.
    #[default]
    NotRun,
    /// OS check was requested but failed; portable result stands.
    Unavailable,
    /// OS check completed and its grants were unioned into the result.
    Ran {
        /// Write rights granted to the synthetic standard user by the OS.
        granted: WriteRights,
        /// Rights granted by the OS that the portable evaluator missed.
        missed: WriteRights,
    },
}

impl ObjectWritability {
    /// Returns whether any non-administrator may hold any tracked write right.
    #[must_use]
    pub fn user_writable(&self) -> bool {
        !self.rights.is_empty()
    }

    /// Fail-closed result for an unreadable security descriptor.
    #[must_use]
    pub fn unreadable(kind: ObjectKind) -> Self {
        let all = WriteRights::relevant(kind);
        Self {
            kind,
            rights: all,
            uncertain: all,
            standard_user: all,
            standard_user_uncertain: all,
            principals: vec![PrincipalRights {
                principal: Principal::Unknown,
                rights: all,
                uncertain: all,
                implicit_owner_rights: false,
            }],
            non_canonical: false,
            unreadable: true,
            os_check: OsCheck::NotRun,
        }
    }

    /// Unions OS access-check grants for the synthetic standard user into this result (never removes rights).
    pub fn merge_os_check(&mut self, os: Option<WriteRights>) {
        let Some(granted) = os else {
            self.os_check = OsCheck::Unavailable;
            return;
        };
        let granted = granted.intersection(WriteRights::relevant(self.kind));
        let missed = granted.difference(self.standard_user);
        self.standard_user = self.standard_user.union(granted);
        self.standard_user_uncertain = self.standard_user_uncertain.difference(granted);
        self.rights = self.rights.union(granted);
        self.uncertain = self.uncertain.difference(granted);
        if !missed.is_empty() {
            match self
                .principals
                .iter_mut()
                .find(|p| p.principal == Principal::Unknown)
            {
                Some(p) => {
                    p.rights = p.rights.union(missed);
                    p.uncertain = p.uncertain.difference(missed);
                }
                None => self.principals.push(PrincipalRights {
                    principal: Principal::Unknown,
                    rights: missed,
                    uncertain: WriteRights::NONE,
                    implicit_owner_rights: false,
                }),
            }
        }
        self.os_check = OsCheck::Ran { granted, missed };
    }
}

fn map_generic_allow(mut m: u32) -> u32 {
    if m & mask::GENERIC_ALL != 0 {
        m |= mask::FILE_ALL_ACCESS;
    }
    if m & mask::GENERIC_WRITE != 0 {
        m |= mask::FILE_GENERIC_WRITE;
    }
    m
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Walk {
    Possible,
    Definite,
}

fn ace_effect(ace: &Ace, sid: &Sid, mode: Walk) -> (u32, u32) {
    let possible = mode == Walk::Possible;
    match ace.kind {
        AceKind::Allow if possible => (map_generic_allow(ace.mask), 0),
        AceKind::Allow => (ace.mask, 0),
        AceKind::AllowConditional | AceKind::AllowObject if possible => {
            (map_generic_allow(ace.mask), 0)
        }
        AceKind::Deny if !possible || *sid != well_known::OWNER_RIGHTS => (0, ace.mask),
        AceKind::DenyConditional | AceKind::DenyObject if !possible => (0, ace.mask),
        _ => (0, 0),
    }
}

const TRACKED_BITS: [u32; 8] = [
    mask::FILE_WRITE_DATA,
    mask::FILE_APPEND_DATA,
    mask::FILE_WRITE_EA,
    mask::FILE_DELETE_CHILD,
    mask::FILE_WRITE_ATTRIBUTES,
    mask::DELETE,
    mask::WRITE_DAC,
    mask::WRITE_OWNER,
];

type FirstTouch = [Option<(usize, bool)>; TRACKED_BITS.len()];

struct DaclIndex {
    by_sid: HashMap<Sid, [FirstTouch; 2]>,
}

impl DaclIndex {
    fn new(aces: &[Ace]) -> Self {
        let mut by_sid: HashMap<Sid, [FirstTouch; 2]> = HashMap::new();
        for (pos, ace) in aces.iter().enumerate() {
            if !ace.applies_to_object() {
                continue;
            }
            let Some(sid) = &ace.sid else { continue };
            let entry = by_sid.entry(*sid).or_default();
            for (mode, touch) in [Walk::Definite, Walk::Possible].into_iter().zip(entry) {
                let (grant, deny) = ace_effect(ace, sid, mode);
                for (bit, first) in TRACKED_BITS.iter().zip(touch.iter_mut()) {
                    if first.is_none() {
                        if grant & bit != 0 {
                            *first = Some((pos, true));
                        } else if deny & bit != 0 {
                            *first = Some((pos, false));
                        }
                    }
                }
            }
        }
        Self { by_sid }
    }

    fn granted(&self, token: &[Sid], mode: Walk) -> u32 {
        let m = usize::from(mode == Walk::Possible);
        let mut out = 0;
        for (i, bit) in TRACKED_BITS.iter().enumerate() {
            let first = token
                .iter()
                .filter_map(|s| self.by_sid.get(s))
                .filter_map(|e| e.get(m).and_then(|t| t.get(i)).copied().flatten())
                .min_by_key(|&(pos, _)| pos);
            if let Some((_, true)) = first {
                out |= bit;
            }
        }
        out
    }

    fn token_rights(&self, token: &[Sid], relevant: WriteRights) -> (WriteRights, WriteRights) {
        let definite =
            WriteRights::from_mask(self.granted(token, Walk::Definite)).intersection(relevant);
        let possible =
            WriteRights::from_mask(self.granted(token, Walk::Possible)).intersection(relevant);
        (possible.union(definite), possible.difference(definite))
    }
}

#[cfg(test)]
fn walk(aces: &[Ace], in_token: &dyn Fn(&Sid) -> bool, mode: Walk) -> u32 {
    let (mut granted, mut denied) = (0u32, 0u32);
    for ace in aces.iter().filter(|a| a.applies_to_object()) {
        let Some(sid) = &ace.sid else { continue };
        if !in_token(sid) {
            continue;
        }
        let (grant, deny) = ace_effect(ace, sid, mode);
        granted |= grant & !denied;
        denied |= deny & !granted;
    }
    granted
}

fn is_non_canonical(aces: &[Ace]) -> bool {
    let (mut seen_inherited, mut seen_explicit_allow) = (false, false);
    for ace in aces {
        if ace.is_inherited() {
            seen_inherited = true;
        } else if seen_inherited || (ace.kind.is_deny() && seen_explicit_allow) {
            return true;
        } else if ace.kind.is_allow() {
            seen_explicit_allow = true;
        }
    }
    false
}

/// Evaluates write-type rights possibly held by non-administrators on one object.
#[must_use]
pub fn evaluate(
    sd: &SecurityDescriptor,
    kind: ObjectKind,
    options: &EvaluationOptions,
) -> ObjectWritability {
    let relevant = WriteRights::relevant(kind);
    let admins = &options.admins;
    let Some(aces) = &sd.dacl else {
        return ObjectWritability {
            kind,
            rights: relevant,
            uncertain: WriteRights::NONE,
            standard_user: relevant,
            standard_user_uncertain: WriteRights::NONE,
            principals: vec![PrincipalRights {
                principal: Principal::Sid(well_known::EVERYONE),
                rights: relevant,
                uncertain: WriteRights::NONE,
                implicit_owner_rights: false,
            }],
            non_canonical: false,
            unreadable: false,
            os_check: OsCheck::NotRun,
        };
    };

    let owner = sd.owner.filter(|o| !admins.contains(o));
    let owner_rights_ace = aces.iter().any(|a| {
        a.applies_to_object() && a.kind == AceKind::Allow && a.sid == Some(well_known::OWNER_RIGHTS)
    });

    let mut candidates: BTreeSet<Sid> = aces
        .iter()
        .filter(|a| a.applies_to_object() && a.kind.is_allow())
        .filter_map(|a| a.sid)
        .filter(|s| {
            !admins.contains(s)
                && !well_known::is_creator_placeholder(s)
                && *s != well_known::OWNER_RIGHTS
        })
        .collect();
    if let Some(o) = owner {
        candidates.insert(o);
    }

    let index = DaclIndex::new(aces);
    let mut principals = Vec::new();
    for sid in candidates {
        let is_owner = owner == Some(sid);
        let everyone_variants: &[bool] = if sid == well_known::ANONYMOUS {
            &[false]
        } else if sid == well_known::NETWORK {
            &[true, false]
        } else {
            &[true]
        };
        let (mut rights, mut definite) = (WriteRights::NONE, WriteRights::NONE);
        for &with_everyone in everyone_variants {
            let mut token = vec![sid];
            if with_everyone {
                token.push(well_known::EVERYONE);
            }
            if is_owner {
                token.push(well_known::OWNER_RIGHTS);
            }
            let (r, u) = index.token_rights(&token, relevant);
            rights = rights.union(r);
            definite = definite.union(r.difference(u));
        }
        let mut uncertain = rights.difference(definite);
        let implicit = is_owner && !owner_rights_ace;
        if implicit {
            rights = rights.union(WriteRights::WRITE_DAC);
            uncertain = uncertain.difference(WriteRights::WRITE_DAC);
        }
        if !rights.is_empty() {
            principals.push(PrincipalRights {
                principal: Principal::Sid(sid),
                rights,
                uncertain,
                implicit_owner_rights: implicit,
            });
        }
    }

    let mut unknown = WriteRights::NONE;
    if sd.owner.is_none() {
        let (r, _) = index.token_rights(&[well_known::OWNER_RIGHTS], relevant);
        unknown = r.union(if owner_rights_ace {
            WriteRights::NONE
        } else {
            WriteRights::WRITE_DAC
        });
    }
    if aces
        .iter()
        .any(|a| a.applies_to_object() && matches!(a.kind, AceKind::Unknown(_)))
    {
        unknown = relevant;
    }
    if !unknown.is_empty() {
        principals.push(PrincipalRights {
            principal: Principal::Unknown,
            rights: unknown,
            uncertain: unknown,
            implicit_owner_rights: false,
        });
    }

    let standard: BTreeSet<Sid> = options.standard_user.iter().copied().collect();
    let standard_is_owner = owner.is_some_and(|o| standard.contains(&o));
    let mut standard_token: Vec<Sid> = standard
        .iter()
        .copied()
        .filter(|s| !admins.contains(s))
        .collect();
    if standard_is_owner {
        standard_token.push(well_known::OWNER_RIGHTS);
    }
    let (mut standard_user, mut standard_uncertain) = index.token_rights(&standard_token, relevant);
    if standard_is_owner && !owner_rights_ace {
        standard_user = standard_user.union(WriteRights::WRITE_DAC);
        standard_uncertain = standard_uncertain.difference(WriteRights::WRITE_DAC);
    }
    let unknown_new = unknown.difference(standard_user);
    standard_user = standard_user.union(unknown);
    standard_uncertain = standard_uncertain.union(unknown_new);

    let (mut rights, mut uncertain) = (standard_user, standard_uncertain);
    for p in &principals {
        rights = rights.union(p.rights);
        uncertain = uncertain.union(p.uncertain);
    }
    let definite = principals
        .iter()
        .map(|p| p.rights.difference(p.uncertain))
        .fold(
            standard_user.difference(standard_uncertain),
            WriteRights::union,
        );
    uncertain = uncertain.difference(definite);

    ObjectWritability {
        kind,
        rights,
        uncertain,
        standard_user,
        standard_user_uncertain: standard_uncertain,
        principals,
        non_canonical: is_non_canonical(aces),
        unreadable: false,
        os_check: OsCheck::NotRun,
    }
}

/// Ancestor directory paired with its optional descriptor for [`assess_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    /// Directory path for reporting.
    pub path: String,
    /// Directory descriptor (`None` if unreadable; treated as writable).
    pub descriptor: Option<SecurityDescriptor>,
}

/// Combined writability assessment of an object and all its ancestor directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writability {
    /// Target object writability.
    pub target: ObjectWritability,
    /// Ancestor directory writabilities in caller order (parent first).
    pub ancestors: Vec<ObjectWritability>,
    /// True if the target object itself is user-writable.
    pub file_user_writable: bool,
    /// Nearest user-writable ancestor path, if any.
    pub first_user_writable_ancestor: Option<String>,
    /// True if any non-administrator may change permissions on target or any ancestor.
    pub change_perms_by_non_admin: bool,
    /// Deduplicated sorted list of non-admin principals with write rights anywhere along the path.
    pub principals_with_write: Vec<Principal>,
    /// Target write rights that invalidate owner-based trust.
    pub owner_trust_blockers: WriteRights,
}

impl Writability {
    /// Returns whether a non-administrator can change the target, what is
    /// beside it, or which folders its path leads through.
    #[must_use]
    pub fn path_user_writable(&self) -> bool {
        self.file_user_writable || self.first_user_writable_ancestor.is_some()
    }
}

/// Assesses writability of `target` (`None` if unreadable) and all `ancestors` up to the root.
#[must_use]
pub fn assess_path(
    target: Option<&SecurityDescriptor>,
    kind: ObjectKind,
    ancestors: &[Ancestor],
    options: &EvaluationOptions,
) -> Writability {
    let target_w = target.map_or_else(
        || ObjectWritability::unreadable(kind),
        |sd| evaluate(sd, kind, options),
    );
    let ancestor_w: Vec<ObjectWritability> = ancestors
        .iter()
        .enumerate()
        .map(|(depth, a)| {
            a.descriptor.as_ref().map_or_else(
                || ObjectWritability::unreadable(kind.above(depth)),
                |sd| evaluate(sd, kind.above(depth), options),
            )
        })
        .collect();
    let first_user_writable_ancestor = ancestors
        .iter()
        .zip(&ancestor_w)
        .find(|(_, w)| w.user_writable())
        .map(|(a, _)| a.path.clone());
    let change_perms_by_non_admin = std::iter::once(&target_w)
        .chain(&ancestor_w)
        .any(|w| w.rights.intersects(WriteRights::CHANGE_PERMISSIONS));
    let principals_with_write: Vec<Principal> = std::iter::once(&target_w)
        .chain(&ancestor_w)
        .flat_map(|w| w.principals.iter().map(|p| p.principal))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Writability {
        file_user_writable: target_w.user_writable(),
        owner_trust_blockers: target_w
            .rights
            .intersection(WriteRights::OWNER_TRUST_BLOCKING),
        target: target_w,
        ancestors: ancestor_w,
        first_user_writable_ancestor,
        change_perms_by_non_admin,
        principals_with_write,
    }
}

/// Trust classification of a file's owner SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OwnerTrustClass {
    /// `SYSTEM`, `BUILTIN\Administrators`, or `TrustedInstaller`.
    AdminEquivalent,
    /// Any other known owner SID.
    NonAdmin,
    /// Unknown or unsupported owner.
    Unknown,
}

/// File owner metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerInfo {
    /// Owner SID, if known.
    pub owner_sid: Option<Sid>,
    /// True when the backing file system/location reliably records owners.
    pub owner_supported: bool,
    /// Owner trust class.
    pub owner_trust_class: OwnerTrustClass,
    /// Resolved account name (`DOMAIN\name`), if looked up.
    pub owner_name: Option<String>,
}

impl OwnerInfo {
    /// Classifies an owner SID from a volume that supports owners.
    #[must_use]
    pub fn from_owner(owner: Option<Sid>) -> Self {
        let owner_trust_class = match owner {
            None => OwnerTrustClass::Unknown,
            Some(
                well_known::LOCAL_SYSTEM
                | well_known::ADMINISTRATORS
                | well_known::TRUSTED_INSTALLER,
            ) => OwnerTrustClass::AdminEquivalent,
            Some(_) => OwnerTrustClass::NonAdmin,
        };
        Self {
            owner_sid: owner,
            owner_supported: true,
            owner_trust_class,
            owner_name: None,
        }
    }

    /// Creates an [`OwnerInfo`] for a volume/location without reliable owner support.
    #[must_use]
    pub fn unsupported() -> Self {
        Self {
            owner_sid: None,
            owner_supported: false,
            owner_trust_class: OwnerTrustClass::Unknown,
            owner_name: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use well_known as wk;

    const RX: u32 = 0x0012_00A9;
    const MODIFY: u32 = 0x0013_01BF;
    const POOL: [Sid; 6] = [
        wk::EVERYONE,
        wk::USERS,
        wk::AUTHENTICATED_USERS,
        wk::OWNER_RIGHTS,
        wk::GUESTS,
        wk::NETWORK,
    ];

    fn user(rid: u32) -> Sid {
        Sid::new(5, &[21, 1, 2, 3, rid]).unwrap()
    }
    fn sd(owner: Sid, aces: Vec<Ace>) -> SecurityDescriptor {
        SecurityDescriptor::new(Some(owner), Some(aces))
    }
    fn eval_file(d: &SecurityDescriptor) -> ObjectWritability {
        evaluate(d, ObjectKind::File, &EvaluationOptions::default())
    }
    fn ace(kind: AceKind, mask: u32, sid: Option<Sid>) -> Ace {
        Ace {
            kind,
            flags: 0,
            mask,
            sid,
        }
    }

    fn arb_ace() -> impl proptest::strategy::Strategy<Value = Ace> {
        use proptest::prelude::*;
        let kinds = prop_oneof![
            Just(AceKind::Allow),
            Just(AceKind::Deny),
            Just(AceKind::AllowConditional),
            Just(AceKind::DenyConditional),
            Just(AceKind::AllowObject),
            Just(AceKind::DenyObject),
            Just(AceKind::Unknown(0x04)),
        ];
        let bits = prop::collection::vec(
            prop::sample::select(vec![
                mask::FILE_WRITE_DATA,
                mask::FILE_APPEND_DATA,
                mask::FILE_WRITE_EA,
                mask::FILE_DELETE_CHILD,
                mask::FILE_WRITE_ATTRIBUTES,
                mask::DELETE,
                mask::WRITE_DAC,
                mask::WRITE_OWNER,
                mask::GENERIC_WRITE,
                mask::GENERIC_ALL,
            ]),
            0..4,
        );
        (
            kinds,
            prop::sample::select(vec![0u8, ace_flags::INHERIT_ONLY, ace_flags::INHERITED]),
            bits,
            prop::sample::select(POOL.to_vec()),
        )
            .prop_map(|(kind, flags, bits, sid)| Ace {
                kind,
                flags,
                mask: if matches!(kind, AceKind::Unknown(_)) {
                    0
                } else {
                    bits.into_iter().fold(0, |m, b| m | b)
                },
                sid: (!matches!(kind, AceKind::Unknown(_))).then_some(sid),
            })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

        #[test]
        fn index_matches_the_ordered_walk(
            aces in proptest::collection::vec(arb_ace(), 0..24),
            token in proptest::sample::subsequence(POOL.to_vec(), 0..=POOL.len()),
        ) {
            let index = DaclIndex::new(&aces);
            for mode in [Walk::Definite, Walk::Possible] {
                let in_token = |s: &Sid| token.contains(s);
                proptest::prop_assert_eq!(
                    index.granted(&token, mode) & WriteRights::ALL.bits(),
                    walk(&aces, &in_token, mode) & WriteRights::ALL.bits(),
                );
            }
        }
    }

    #[test]
    fn users_modify_is_user_writable() {
        let w = eval_file(&sd(wk::ADMINISTRATORS, vec![Ace::allow(wk::USERS, MODIFY)]));
        assert!(w.user_writable());
        assert!(
            w.rights.contains(WriteRights::WRITE_DATA) && w.rights.contains(WriteRights::DELETE)
        );
        assert!(
            !w.rights.intersects(WriteRights::CHANGE_PERMISSIONS) && w.standard_user == w.rights
        );
        assert_eq!(
            (w.principals.len(), w.principals[0].principal),
            (1, Principal::Sid(wk::USERS))
        );
    }

    #[test]
    fn dacl_evaluation_rules_and_edge_cases() {
        let sys = sd(
            wk::TRUSTED_INSTALLER,
            vec![
                Ace::allow(wk::TRUSTED_INSTALLER, mask::FILE_ALL_ACCESS),
                Ace::allow(wk::ADMINISTRATORS, RX),
                Ace::allow(wk::LOCAL_SYSTEM, RX),
                Ace::allow(wk::USERS, RX),
            ],
        );
        let w = eval_file(&sys);
        assert!(!w.user_writable() && w.principals.is_empty());
        assert!(
            evaluate(
                &sys,
                ObjectKind::File,
                &EvaluationOptions {
                    admins: AdminSids::os_documented(),
                    ..Default::default()
                }
            )
            .user_writable()
        );

        assert!(
            !eval_file(&sd(
                wk::ADMINISTRATORS,
                vec![
                    Ace::deny(wk::EVERYONE, mask::FILE_WRITE_DATA | mask::FILE_APPEND_DATA),
                    Ace::allow(wk::USERS, mask::FILE_WRITE_DATA | mask::FILE_APPEND_DATA),
                ]
            ))
            .user_writable()
        );
        let w = eval_file(&sd(
            wk::ADMINISTRATORS,
            vec![
                Ace::allow(wk::USERS, mask::FILE_WRITE_DATA),
                Ace::deny(wk::EVERYONE, mask::FILE_WRITE_DATA),
            ],
        ));
        assert_eq!((w.rights, w.non_canonical), (WriteRights::WRITE_DATA, true));

        let w = eval_file(&sd(
            wk::ADMINISTRATORS,
            vec![
                Ace::deny(wk::AUTHENTICATED_USERS, mask::FILE_WRITE_DATA),
                Ace::allow(wk::USERS, mask::FILE_WRITE_DATA),
            ],
        ));
        assert_eq!(
            (w.rights, w.standard_user),
            (WriteRights::WRITE_DATA, WriteRights::NONE)
        );

        assert!(
            !eval_file(&sd(
                wk::ADMINISTRATORS,
                vec![
                    Ace::allow(wk::USERS, MODIFY)
                        .with_flags(ace_flags::INHERIT_ONLY | ace_flags::OBJECT_INHERIT),
                    Ace::allow(wk::CREATOR_OWNER, mask::FILE_ALL_ACCESS),
                ]
            ))
            .user_writable()
        );

        let u = user(1001);
        let w = eval_file(&sd(u, vec![Ace::allow(wk::USERS, RX)]));
        assert_eq!(
            (w.rights, w.principals[0].implicit_owner_rights),
            (WriteRights::WRITE_DAC, true)
        );
        assert_eq!(
            eval_file(&sd(u, vec![Ace::deny(u, mask::WRITE_DAC)])).rights,
            WriteRights::WRITE_DAC
        );
        assert!(!eval_file(&sd(u, vec![Ace::allow(wk::OWNER_RIGHTS, RX)])).user_writable());
        let w = eval_file(&sd(
            u,
            vec![Ace::allow(wk::OWNER_RIGHTS, mask::FILE_WRITE_DATA)],
        ));
        assert_eq!(
            (w.rights, w.principals[0].implicit_owner_rights),
            (WriteRights::WRITE_DATA, false)
        );
        assert!(
            !eval_file(&sd(
                wk::ADMINISTRATORS,
                vec![Ace::allow(wk::OWNER_RIGHTS, mask::FILE_ALL_ACCESS)]
            ))
            .user_writable()
        );

        let w = eval_file(&sd(
            u,
            vec![
                Ace::deny(wk::OWNER_RIGHTS, mask::FILE_WRITE_DATA | mask::WRITE_DAC),
                Ace::allow(u, mask::FILE_WRITE_DATA),
            ],
        ));
        assert_eq!(
            (w.rights, w.principals[0].implicit_owner_rights),
            (WriteRights::WRITE_DATA.union(WriteRights::WRITE_DAC), true)
        );
        let w = eval_file(&sd(
            u,
            vec![ace(AceKind::AllowConditional, RX, Some(wk::OWNER_RIGHTS))],
        ));
        assert_eq!(
            (w.rights, w.uncertain),
            (WriteRights::WRITE_DAC, WriteRights::NONE)
        );
        let w = eval_file(&SecurityDescriptor::new(
            None,
            Some(vec![Ace::allow(wk::OWNER_RIGHTS, mask::FILE_WRITE_DATA)]),
        ));
        assert_eq!(
            (w.rights, w.uncertain, w.principals[0].principal),
            (
                WriteRights::WRITE_DATA,
                WriteRights::WRITE_DATA,
                Principal::Unknown
            )
        );
        assert_eq!(
            eval_file(&SecurityDescriptor::new(None, Some(vec![]))).rights,
            WriteRights::WRITE_DAC
        );
        assert_eq!(
            eval_file(&sd(wk::USERS, vec![Ace::allow(wk::USERS, RX)])).standard_user,
            WriteRights::WRITE_DAC
        );
        assert_eq!(
            eval_file(&sd(
                wk::USERS,
                vec![Ace::allow(wk::OWNER_RIGHTS, mask::FILE_WRITE_DATA)]
            ))
            .standard_user,
            WriteRights::WRITE_DATA
        );
        let unk = sd(
            wk::ADMINISTRATORS,
            vec![ace(AceKind::Unknown(0x13), 0, None)],
        );
        assert_eq!(unk.to_self_relative(), None);
        let w = eval_file(&unk);
        assert_eq!(
            (w.standard_user, w.uncertain, w.principals[0].principal),
            (
                WriteRights::relevant(ObjectKind::File),
                w.rights,
                Principal::Unknown
            )
        );
        assert!(
            eval_file(&SecurityDescriptor::new(
                None,
                Some(vec![
                    Ace::deny(wk::EVERYONE, mask::FILE_WRITE_DATA),
                    Ace::allow(wk::OWNER_RIGHTS, mask::FILE_WRITE_DATA),
                ])
            ))
            .rights
            .contains(WriteRights::WRITE_DATA)
        );

        let null = SecurityDescriptor::new(Some(wk::ADMINISTRATORS), None);
        assert_eq!(
            eval_file(&null).rights,
            WriteRights::relevant(ObjectKind::File)
        );
        assert_eq!(
            evaluate(&null, ObjectKind::Directory, &EvaluationOptions::default()).rights,
            WriteRights::ALL
        );
        assert!(!eval_file(&sd(wk::LOCAL_SYSTEM, vec![])).user_writable());

        let gw = eval_file(&sd(
            wk::ADMINISTRATORS,
            vec![Ace::allow(wk::USERS, mask::GENERIC_WRITE)],
        ));
        assert!(
            gw.rights.contains(WriteRights::WRITE_DATA)
                && gw.rights.contains(WriteRights::WRITE_ATTRIBUTES)
                && gw.uncertain == gw.rights
        );
        let gw2 = eval_file(&sd(
            wk::ADMINISTRATORS,
            vec![
                Ace::allow(wk::USERS, mask::GENERIC_WRITE),
                Ace::allow(wk::USERS, mask::FILE_WRITE_DATA),
            ],
        ));
        assert!(
            !gw2.uncertain.contains(WriteRights::WRITE_DATA)
                && gw2.uncertain.contains(WriteRights::WRITE_ATTRIBUTES)
        );
        assert_eq!(
            eval_file(&sd(
                wk::ADMINISTRATORS,
                vec![
                    Ace::deny(wk::USERS, mask::GENERIC_WRITE),
                    Ace::allow(wk::USERS, mask::FILE_WRITE_DATA)
                ]
            ))
            .rights,
            WriteRights::WRITE_DATA
        );

        let cond = ace(
            AceKind::AllowConditional,
            mask::FILE_WRITE_DATA,
            Some(wk::USERS),
        );
        let w = eval_file(&sd(wk::ADMINISTRATORS, vec![cond.clone()]));
        assert_eq!(
            (w.rights, w.uncertain),
            (WriteRights::WRITE_DATA, WriteRights::WRITE_DATA)
        );
        assert_eq!(
            eval_file(&sd(
                wk::ADMINISTRATORS,
                vec![cond, Ace::allow(user(7), mask::FILE_WRITE_DATA)]
            ))
            .uncertain,
            WriteRights::NONE
        );
        let w = eval_file(&sd(
            wk::ADMINISTRATORS,
            vec![
                ace(
                    AceKind::DenyConditional,
                    mask::FILE_WRITE_DATA,
                    Some(wk::USERS),
                ),
                Ace::allow(wk::USERS, mask::FILE_WRITE_DATA),
            ],
        ));
        assert_eq!(
            (w.rights, w.uncertain),
            (WriteRights::WRITE_DATA, WriteRights::WRITE_DATA)
        );
        let w = eval_file(&sd(
            wk::ADMINISTRATORS,
            vec![
                Ace::allow(wk::USERS, mask::FILE_WRITE_DATA),
                ace(
                    AceKind::DenyConditional,
                    mask::FILE_WRITE_DATA,
                    Some(wk::USERS),
                ),
            ],
        ));
        assert_eq!(
            (w.rights, w.uncertain),
            (WriteRights::WRITE_DATA, WriteRights::NONE)
        );
        assert_eq!(
            eval_file(&sd(
                wk::ADMINISTRATORS,
                vec![
                    ace(AceKind::DenyObject, mask::FILE_WRITE_DATA, Some(wk::USERS)),
                    Ace::allow(wk::USERS, mask::FILE_WRITE_DATA)
                ]
            ))
            .uncertain,
            WriteRights::WRITE_DATA
        );

        let dc = sd(
            wk::ADMINISTRATORS,
            vec![Ace::allow(wk::USERS, mask::FILE_DELETE_CHILD)],
        );
        assert!(!eval_file(&dc).user_writable());
        assert_eq!(
            evaluate(&dc, ObjectKind::Directory, &EvaluationOptions::default()).rights,
            WriteRights::DELETE_CHILD
        );

        assert_eq!(
            eval_file(&sd(
                wk::ADMINISTRATORS,
                vec![
                    Ace::deny(wk::EVERYONE, mask::FILE_WRITE_DATA),
                    Ace::allow(wk::ANONYMOUS, mask::FILE_WRITE_DATA)
                ]
            ))
            .rights,
            WriteRights::WRITE_DATA
        );
        let net = sd(
            wk::ADMINISTRATORS,
            vec![
                Ace::deny(wk::EVERYONE, mask::FILE_WRITE_DATA),
                Ace::allow(wk::NETWORK, mask::FILE_WRITE_DATA),
            ],
        );
        let wn = eval_file(&net);
        assert_eq!(
            (wn.rights, wn.uncertain),
            (WriteRights::WRITE_DATA, WriteRights::NONE)
        );
        assert!(
            wn.principals
                .iter()
                .any(|p| p.principal == Principal::Sid(wk::NETWORK))
        );
        assert!(
            assess_path(
                Some(&net),
                ObjectKind::File,
                &[],
                &EvaluationOptions::default()
            )
            .owner_trust_blockers
            .contains(WriteRights::WRITE_DATA)
        );
        assert!(
            !eval_file(&sd(
                wk::ADMINISTRATORS,
                vec![
                    Ace::deny(wk::NETWORK, mask::FILE_WRITE_DATA),
                    Ace::allow(wk::NETWORK, mask::FILE_WRITE_DATA)
                ]
            ))
            .user_writable()
        );

        let idx = DaclIndex::new(&[
            Ace::deny(wk::GUESTS, mask::FILE_WRITE_DATA),
            Ace::allow(wk::USERS, mask::FILE_WRITE_DATA | mask::DELETE),
            Ace::allow(wk::GUESTS, mask::DELETE),
        ]);
        assert_eq!(idx.granted(&[wk::NETWORK], Walk::Possible), 0);
        assert_eq!(
            idx.granted(&[wk::USERS, wk::USERS], Walk::Possible),
            mask::FILE_WRITE_DATA | mask::DELETE
        );
        assert_eq!(
            idx.granted(&[wk::USERS, wk::GUESTS], Walk::Definite),
            mask::DELETE
        );

        let big = eval_file(&sd(
            wk::ADMINISTRATORS,
            (0..2000)
                .map(|rid| Ace::allow(user(1000 + rid), mask::FILE_WRITE_DATA))
                .collect(),
        ));
        assert_eq!(
            (
                big.principals.len(),
                big.rights,
                big.standard_user.is_empty()
            ),
            (2000, WriteRights::WRITE_DATA, true)
        );

        assert_eq!(WriteRights::NONE.to_string(), "none");
        assert_eq!(
            WriteRights::CHANGE_PERMISSIONS.to_string(),
            "WRITE_DAC|WRITE_OWNER"
        );
    }

    #[test]
    fn assess_path_reports_first_writable_ancestor() {
        let locked = sd(wk::ADMINISTRATORS, vec![Ace::allow(wk::USERS, RX)]);
        let open = sd(
            wk::ADMINISTRATORS,
            vec![Ace::allow(wk::AUTHENTICATED_USERS, mask::FILE_DELETE_CHILD)],
        );
        let w = assess_path(
            Some(&locked),
            ObjectKind::File,
            &[
                Ancestor {
                    path: r"C:\Program Files\App".into(),
                    descriptor: Some(locked.clone()),
                },
                Ancestor {
                    path: r"C:\Program Files".into(),
                    descriptor: Some(open),
                },
                Ancestor {
                    path: r"C:\".into(),
                    descriptor: None,
                },
            ],
            &EvaluationOptions::default(),
        );
        assert!(
            !w.file_user_writable
                && w.first_user_writable_ancestor.as_deref() == Some(r"C:\Program Files")
                && w.path_user_writable()
        );
        assert!(
            w.change_perms_by_non_admin
                && w.principals_with_write.contains(&Principal::Unknown)
                && w.owner_trust_blockers.is_empty()
        );
    }

    #[test]
    fn creating_folders_in_the_drive_root_does_not_make_the_system_writable() {
        // The permissions of `C:\` on every standard installation: users may
        // create folders, and what they create is theirs to change.
        let root = sd(
            wk::TRUSTED_INSTALLER,
            vec![
                Ace {
                    flags: ace_flags::INHERIT_ONLY,
                    ..Ace::allow(wk::AUTHENTICATED_USERS, MODIFY)
                },
                Ace::allow(wk::AUTHENTICATED_USERS, mask::FILE_APPEND_DATA),
                Ace::allow(wk::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
                Ace::allow(wk::USERS, RX),
            ],
        );
        let locked = sd(wk::TRUSTED_INSTALLER, vec![Ace::allow(wk::USERS, RX)]);
        let above = |chain: &[&SecurityDescriptor]| -> Vec<Ancestor> {
            let ancestor = |sd: &&SecurityDescriptor| Ancestor {
                path: "dir".into(),
                descriptor: Some((*sd).clone()),
            };
            chain.iter().map(ancestor).collect()
        };
        let writable = |target, kind, chain: &[&SecurityDescriptor]| {
            let options = EvaluationOptions::default();
            assess_path(Some(target), kind, &above(chain), &options).path_user_writable()
        };
        // C:\Windows\kernel32.dll, and the folder C:\Windows itself.
        assert!(!writable(&locked, ObjectKind::File, &[&locked, &root]));
        assert!(!writable(&locked, ObjectKind::Directory, &[&root]));
        // C:\tool.exe: a user can create the folder C:\tool.exe.local.
        assert!(writable(&locked, ObjectKind::File, &[&root]));
        // Whoever can rename a folder above can replace what is in it.
        for right in [
            mask::DELETE,
            mask::FILE_DELETE_CHILD,
            mask::WRITE_DAC,
            mask::WRITE_OWNER,
        ] {
            let open = sd(wk::ADMINISTRATORS, vec![Ace::allow(wk::USERS, right)]);
            assert!(writable(&locked, ObjectKind::File, &[&locked, &open]));
        }
    }

    #[test]
    fn owner_trust_blockers_follow_the_threat_model() {
        let d1 = sd(
            wk::ADMINISTRATORS,
            vec![Ace::allow(
                wk::USERS,
                mask::FILE_WRITE_DATA | mask::FILE_WRITE_EA,
            )],
        );
        assert_eq!(
            assess_path(
                Some(&d1),
                ObjectKind::File,
                &[],
                &EvaluationOptions::default()
            )
            .owner_trust_blockers,
            WriteRights::WRITE_DATA
        );
        assert_eq!(
            OwnerInfo::from_owner(d1.owner).owner_trust_class,
            OwnerTrustClass::AdminEquivalent
        );
        let d2 = sd(
            wk::ADMINISTRATORS,
            vec![Ace::allow(wk::USERS, mask::FILE_WRITE_ATTRIBUTES)],
        );
        let w2 = assess_path(
            Some(&d2),
            ObjectKind::File,
            &[],
            &EvaluationOptions::default(),
        );
        assert!(w2.file_user_writable && w2.owner_trust_blockers.is_empty());
    }

    #[test]
    fn assess_path_owners_binary_roundtrip_and_sanitization() {
        let locked = sd(wk::ADMINISTRATORS, vec![Ace::allow(wk::USERS, RX)]);
        for (sid, class) in [
            (
                Some(wk::TRUSTED_INSTALLER),
                OwnerTrustClass::AdminEquivalent,
            ),
            (Some(wk::LOCAL_SYSTEM), OwnerTrustClass::AdminEquivalent),
            (Some(wk::BACKUP_OPERATORS), OwnerTrustClass::NonAdmin),
            (None, OwnerTrustClass::Unknown),
        ] {
            assert_eq!(OwnerInfo::from_owner(sid).owner_trust_class, class);
        }
        assert_eq!(
            (
                OwnerInfo::unsupported().owner_supported,
                OwnerInfo::unsupported().owner_trust_class
            ),
            (false, OwnerTrustClass::Unknown)
        );

        let mut rt = sd(
            wk::ADMINISTRATORS,
            vec![
                Ace::deny(user(5), mask::FILE_WRITE_DATA).with_flags(ace_flags::INHERITED),
                Ace::allow(wk::USERS, RX)
                    .with_flags(ace_flags::INHERITED | ace_flags::OBJECT_INHERIT),
                ace(
                    AceKind::AllowConditional,
                    mask::FILE_WRITE_DATA,
                    Some(wk::AUTHENTICATED_USERS),
                ),
                ace(AceKind::AllowObject, mask::DELETE, Some(wk::INTERACTIVE)),
            ],
        );
        rt.group = Some(wk::LOCAL_SYSTEM);
        assert_eq!(
            SecurityDescriptor::from_self_relative(&rt.to_self_relative().unwrap()),
            Ok(rt)
        );
        let null = SecurityDescriptor::new(Some(wk::LOCAL_SYSTEM), None);
        assert_eq!(
            SecurityDescriptor::from_self_relative(&null.to_self_relative().unwrap()),
            Ok(null)
        );
        let mut pnull = SecurityDescriptor::new(Some(wk::LOCAL_SYSTEM), None);
        pnull.control |= control::DACL_PRESENT;
        let bytes = pnull.to_self_relative().unwrap();
        assert_eq!(&bytes[16..20], &[0, 0, 0, 0]);
        let parsed = SecurityDescriptor::from_self_relative(&bytes).unwrap();
        assert_eq!(parsed, pnull);
        assert!(parsed.control & control::DACL_PRESENT != 0 && eval_file(&parsed).user_writable());

        let d = sd(
            wk::ADMINISTRATORS,
            vec![
                Ace::allow(wk::USERS, MODIFY),
                Ace::deny(wk::GUESTS, mask::FILE_WRITE_DATA),
            ],
        );
        let mut raw = d.to_self_relative().unwrap();
        let c = u16::from_le_bytes([raw[2], raw[3]]) | 0x0010;
        raw[2..4].copy_from_slice(&c.to_le_bytes());
        raw[12..16].copy_from_slice(&0x1000_0000_u32.to_le_bytes());
        let clean = sanitized_self_relative(&raw).unwrap();
        assert_eq!(
            (
                u32::from_le_bytes(clean[12..16].try_into().unwrap()),
                u16::from_le_bytes([clean[2], clean[3]]) & 0x0010
            ),
            (0, 0)
        );
        let back = SecurityDescriptor::from_self_relative(&clean).unwrap();
        assert_eq!(
            (back.owner, back.group, back.dacl),
            (Some(wk::ADMINISTRATORS), Some(wk::ADMINISTRATORS), d.dacl)
        );
        for at in [4, 8, 16] {
            assert_eq!(
                u32::from_le_bytes(clean[at..at + 4].try_into().unwrap()) % 4,
                0
            );
        }
        let bare = sanitized_self_relative(
            &SecurityDescriptor::new(None, None)
                .to_self_relative()
                .unwrap(),
        )
        .unwrap();
        let bsd = SecurityDescriptor::from_self_relative(&bare).unwrap();
        assert_eq!(
            (bsd.owner.as_ref(), bsd.dacl.as_ref()),
            (Some(&wk::NULL), None)
        );
        assert!(
            bsd.control & control::DACL_PRESENT != 0
                && eval_file(&bsd).rights == WriteRights::relevant(ObjectKind::File)
        );
        assert!(sanitized_self_relative(b"junk").is_err());

        let hand = [
            &[1u8, 0, 0x04, 0x80][..],
            &20u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &36u32.to_le_bytes(),
            &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0],
            &[2, 0, 32, 0, 1, 0, 0, 0, 0, 0, 24, 0],
            &MODIFY.to_le_bytes(),
            &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0],
        ]
        .concat();
        let hd = SecurityDescriptor::from_self_relative(&hand).unwrap();
        assert_eq!(
            (hd.owner, hd.dacl.clone(), eval_file(&hd).user_writable()),
            (
                Some(wk::ADMINISTRATORS),
                Some(vec![Ace::allow(wk::USERS, MODIFY)]),
                true
            )
        );

        let good = locked.to_self_relative().unwrap();
        let dacl = usize::try_from(u32::from_le_bytes(good[16..20].try_into().unwrap())).unwrap();
        assert_eq!(
            SecurityDescriptor::from_self_relative(&good[..10]),
            Err(DescriptorError::Truncated)
        );
        assert_eq!(
            SecurityDescriptor::from_self_relative(&vec![0u8; MAX_DESCRIPTOR_BYTES + 1]),
            Err(DescriptorError::TooLarge)
        );
        for (mutator, want) in [
            (
                (|b: &mut Vec<u8>| b[0] = 2) as fn(&mut Vec<u8>),
                DescriptorError::UnsupportedRevision(2),
            ),
            (|b| b[3] &= 0x7F, DescriptorError::NotSelfRelative),
            (
                |b| b[4..8].copy_from_slice(&4u32.to_le_bytes()),
                DescriptorError::BadOffset,
            ),
            (|b| b[2] &= !0x04, DescriptorError::BadOffset),
        ] {
            let mut b = good.clone();
            mutator(&mut b);
            assert_eq!(SecurityDescriptor::from_self_relative(&b), Err(want));
        }
        let mut b = good.clone();
        b[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(SecurityDescriptor::from_self_relative(&b).is_err());
        let mut b = good.clone();
        b[dacl + 4..dacl + 6].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            SecurityDescriptor::from_self_relative(&b),
            Err(DescriptorError::BadAcl)
        );
        let mut b = good.clone();
        b[dacl + 10] = 7;
        assert_eq!(
            SecurityDescriptor::from_self_relative(&b),
            Err(DescriptorError::BadAce)
        );
        let mut b = good;
        b[dacl + 8] = 0x11;
        let uk = SecurityDescriptor::from_self_relative(&b).unwrap();
        assert!(
            matches!(uk.dacl.as_ref().unwrap()[0].kind, AceKind::Unknown(0x11))
                && eval_file(&uk).user_writable()
        );

        for flags in [0x80, 0x80 | 0x04] {
            assert_eq!(
                SecurityDescriptor::from_self_relative(&[&[1, 0, 0, flags][..], &[0; 16]].concat())
                    .unwrap()
                    .dacl,
                None
            );
        }
        let mis = [
            &[1u8, 0, 0x04, 0x80][..],
            &20u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &38u32.to_le_bytes(),
            &[
                1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0,
            ],
        ]
        .concat();
        assert_eq!(
            SecurityDescriptor::from_self_relative(&mis),
            Err(DescriptorError::BadOffset)
        );
        let aligned = [
            &[1u8, 0, 0x04, 0x80][..],
            &20u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &36u32.to_le_bytes(),
            &[
                1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0, 2, 0, 16, 0, 0, 0, 0, 0,
            ],
            &[0; 8],
        ]
        .concat();
        assert_eq!(
            SecurityDescriptor::from_self_relative(&aligned)
                .unwrap()
                .dacl,
            Some(vec![])
        );
    }
}
