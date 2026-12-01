//! Negotiated RFC 8878 compression for authenticated upload routes (#62).
//! Full and decompressed bodies share the same route limits.

use super::{ingest, inventory, repo};
use ruzstd::{
    decoding::StreamingDecoder,
    encoding::{CompressionLevel, compress_to_vec},
};
use std::io::{self, Read};

/// The largest encoded or decoded JSON body across supported upload routes.
pub const MAX_UPLOAD: usize = 4 * 1024 * 1024;

/// Select only the existing bounded data upload endpoints.
#[must_use]
pub fn limit(path: &str) -> Option<usize> {
    match path {
        ingest::PATH_EVENTS => Some(ingest::MAX_EVENTS_BODY),
        inventory::PATH_INVENTORY => Some(inventory::MAX_INVENTORY_BODY),
        repo::PATH_REPO_FILE => Some(repo::MAX_CHUNK_BODY),
        repo::PATH_REPO_HAVE | repo::PATH_REPO_IDENTITIES => Some(repo::MAX_REPO_BODY),
        repo::PATH_REPO_FILE_REFUSED | repo::PATH_REPO_IDENTITY_UNAVAILABLE => {
            Some(repo::MAX_CHUNK_REPLY)
        }
        _ => None,
    }
}

/// Compress only when the frame is smaller and the upload meets the route bounds.
#[must_use]
pub fn encode(body: &[u8], limit: usize) -> Option<Vec<u8>> {
    if !(1024..=limit.min(MAX_UPLOAD)).contains(&body.len()) {
        return None;
    }
    let wire = compress_to_vec(body, CompressionLevel::Fastest);
    (wire.len() < body.len()).then_some(wire)
}

/// Decode one complete frame with bounded output and decoder window.
///
/// # Errors
///
/// Refuses malformed, truncated, concatenated, oversized or trailing data.
pub fn decode(wire: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    decode_frame(wire, limit.min(MAX_UPLOAD), MAX_UPLOAD)
}

/// Read exactly one frame within a caller-specific byte limit and window budget.
pub(crate) fn decode_frame(wire: &[u8], limit: usize, window: usize) -> io::Result<Vec<u8>> {
    if wire.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encoded upload too large",
        ));
    }
    let mut decoder = StreamingDecoder::new_with_max_window_size(wire, window as u64)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut clear = Vec::new();
    decoder
        .by_ref()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut clear)?;
    let (trailing, frame) = decoder.into_parts();
    if clear.len() > limit
        || !trailing.is_empty()
        || !frame.is_finished()
        || frame
            .get_checksum_from_data()
            .is_some_and(|value| Some(value) != frame.get_calculated_checksum())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized or trailing upload data",
        ));
    }
    Ok(clear)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_one_bounded_frame_round_trips() {
        let data = vec![b'x'; 8000];
        let wire = encode(&data, 8000).unwrap();
        assert_eq!(decode(&wire, 8000).unwrap(), data);
        assert!(decode(&wire, 7999).is_err());
        assert!(decode(wire.get(..wire.len() - 1).unwrap(), 8000).is_err());
        assert!(decode(&[wire.as_slice(), wire.as_slice()].concat(), 8000).is_err());
        assert!(encode(b"small", 8000).is_none());
        assert!(limit(super::super::PATH_CHECKIN).is_none());
    }
}
