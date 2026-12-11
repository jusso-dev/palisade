//! Optical burn detection (#178).
//!
//! Burning a disc goes around volume write blocks: the burning tool sends
//! SCSI commands straight to the drive, through the OS burning API or
//! raw SCSI pass-through. The filter classifies each command descriptor
//! block (CDB) here and refuses the write ones when optical writes are
//! denied for the calling program.

/// SCSI operation codes that write to, or prepare, optical media.
pub const OPTICAL_WRITE_OPCODES: [u8; 13] = [
    0x04, // FORMAT UNIT
    0x0A, // WRITE(6)
    0x2A, // WRITE(10)
    0x2E, // WRITE AND VERIFY(10)
    0x35, // SYNCHRONIZE CACHE(10), closes the burn
    0x53, // RESERVE TRACK
    0x54, // SEND OPC INFORMATION
    0x55, // MODE SELECT(10), sets the write parameters page
    0x5B, // CLOSE TRACK/SESSION
    0x5D, // SEND CUE SHEET
    0xA1, // BLANK
    0xAA, // WRITE(12)
    0xBF, // SEND DISC STRUCTURE
];

/// Whether a CDB writes to or prepares optical media.
///
/// An empty CDB is not a write.
#[must_use]
pub fn is_optical_write_cdb(cdb: &[u8]) -> bool {
    cdb.first()
        .is_some_and(|op| OPTICAL_WRITE_OPCODES.contains(op))
}

/// Pass-through control codes the filter inspects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassThroughIoctl {
    /// `IOCTL_SCSI_PASS_THROUGH`.
    ScsiPassThrough,
    /// `IOCTL_SCSI_PASS_THROUGH_DIRECT`.
    ScsiPassThroughDirect,
    /// `IOCTL_SCSI_PASS_THROUGH_EX`.
    ScsiPassThroughEx,
    /// `IOCTL_SCSI_PASS_THROUGH_DIRECT_EX`.
    ScsiPassThroughDirectEx,
}

impl PassThroughIoctl {
    /// Maps a Windows I/O control code; `None` for anything else.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0x0004_D004 => Some(Self::ScsiPassThrough),
            0x0004_D014 => Some(Self::ScsiPassThroughDirect),
            0x0004_D040 => Some(Self::ScsiPassThroughEx),
            0x0004_D044 => Some(Self::ScsiPassThroughDirectEx),
            _ => None,
        }
    }
}

/// Whether a pass-through request to an optical drive must be refused:
/// the control code is a pass-through, the CDB writes, and optical writes
/// are denied for the caller.
#[must_use]
pub fn block_pass_through(ioctl_code: u32, cdb: &[u8], optical_write_denied: bool) -> bool {
    optical_write_denied
        && PassThroughIoctl::from_code(ioctl_code).is_some()
        && is_optical_write_cdb(cdb)
}
