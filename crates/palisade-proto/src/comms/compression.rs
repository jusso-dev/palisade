//! Negotiated RFC 8878 compression for authenticated upload routes (#62).

use super::{ingest, inventory, repo};
use ruzstd::{
    decoding::StreamingDecoder,
    encoding::{CompressionLevel, compress_to_vec},
};
use std::io::{self, Read};

/// The largest encoded or decoded JSON body across supported upload routes.
pub const MAX_UPLOAD: usize = 4 * 1024 * 1024;
/// Minimum zstd decoder window budget matching `ruzstd`'s fixed 128 KiB encoder window.
const MIN_DECODE_WINDOW: usize = 128 * 1024;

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
    let effective_window = window.min(limit.max(MIN_DECODE_WINDOW));
    let mut decoder = StreamingDecoder::new_with_max_window_size(wire, effective_window as u64)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if decoder.decoder.content_size() > limit as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "declared decompressed upload size exceeds limit",
        ));
    }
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

        // Small route limits (e.g. 4 KiB) still round-trip encoder's 128 KiB window.
        let small = vec![b'a'; 4096];
        let small_wire = encode(&small, 4096).unwrap();
        assert_eq!(decode(&small_wire, 4096).unwrap(), small);
    }

    #[test]
    fn rejects_large_declared_window_and_oversized_content_size_before_decoding() {
        // Zstd magic (LE 0xFD2FB528), FHD = 0x00 (window descriptor present, no FCS),
        // WD = 0x60 => exponent = 12, mantissa = 0 => window = 1 << 22 = 4 MiB,
        // followed by 33 non-last 128 KiB RLE blocks (4 bytes each) + empty last raw block.
        let mut bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x60];
        // RLE block header: last=0, type=1 (RLE), size=131072 => (131072 << 3) | (1 << 1) = 0x10_0002.
        for _ in 0..33 {
            bomb.extend_from_slice(&[0x02, 0x00, 0x10, 0x41]);
        }
        // Final empty raw block: last=1, type=0, size=0 => [0x01, 0x00, 0x00].
        bomb.extend_from_slice(&[0x01, 0x00, 0x00]);
        assert!(bomb.len() < 4096);
        let err = decode(&bomb, 4096).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Single-segment frame declaring content_size = 5000 (> limit 4096), rejected on header.
        // FHD = 0x60 (FCS_Flag=1 -> 2 bytes + 256, Single_Segment=1), FCS_raw = 5000 - 256 = 4744 = 0x1288.
        let oversized_fcs = vec![0x28, 0xB5, 0x2F, 0xFD, 0x60, 0x88, 0x12, 0x01, 0x00, 0x00];
        let err = decode(&oversized_fcs, 4096).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string()
                .contains("declared decompressed upload size")
        );
    }
}
