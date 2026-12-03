//! Bounds-checked little-endian slice readers shared across binary parsers.

/// Reads a little-endian `u16` at byte offset `at`, or `None` if out of bounds.
#[must_use]
pub fn u16_le(data: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let slice = data.get(at..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// Reads a little-endian `u32` at byte offset `at`, or `None` if out of bounds.
#[must_use]
pub fn u32_le(data: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let slice = data.get(at..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Reads a little-endian `u64` at byte offset `at`, or `None` if out of bounds.
#[must_use]
pub fn u64_le(data: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    let slice = data.get(at..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
