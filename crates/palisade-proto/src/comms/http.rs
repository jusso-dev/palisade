//! The HTTP/1.1 response head, as the agent reads it from the server and from a proxy (#62).

/// The longest response head accepted, in bytes.
pub const MAX_HEAD: usize = 8 * 1024;
/// Most header lines accepted.
pub const MAX_HEADERS: usize = 64;

/// A parsed response head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The status code, 100 to 599.
    pub status: u16,
    /// How many bytes the head took, including the blank line.
    pub head_len: usize,
    /// `Content-Length`, if present.
    pub content_length: Option<u64>,
    /// `Retry-After` in seconds, if present in that form.
    pub retry_after: Option<u32>,
    /// The authenticated server explicitly accepts zstd request bodies.
    pub accepts_zstd: bool,
    /// The authenticated server accepts chain-v1 event batches.
    pub summary_chain: bool,
    /// The server accepts class defaults in the next check-in.
    pub class_modes: bool,
    /// The server offers the authenticated gRPC nudge stream.
    pub push: bool,
    /// Whether a `Transfer-Encoding` header is present.
    pub transfer_encoding: bool,
}

/// A head that is not a well-formed HTTP/1.x response head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadError {
    /// More input is needed: the blank line has not arrived yet.
    Incomplete,
    /// The head is longer than [`MAX_HEAD`] or has more than [`MAX_HEADERS`] lines.
    TooLarge,
    /// The status line or a header line is malformed, or the framing headers are ambiguous.
    Malformed,
}

crate::impl_display_error!(HeadError {
    Self::Incomplete => "the response head is incomplete",
    Self::TooLarge => "the response head is too large",
    Self::Malformed => "the response is not a well-formed HTTP/1.x response",
});

/// Parses the response head at the start of `input`.
pub fn parse_head(input: &[u8]) -> Result<Head, HeadError> {
    let window = input.get(..input.len().min(MAX_HEAD)).unwrap_or_default();
    let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(if input.len() >= MAX_HEAD {
            HeadError::TooLarge
        } else {
            HeadError::Incomplete
        });
    };
    let head = window.get(..end).ok_or(HeadError::Malformed)?;
    let mut lines = CrlfLines(Some(head));
    let status_line = lines.next().ok_or(HeadError::Malformed)?;
    let status = parse_status_line(status_line)?;
    let mut out = Head {
        status,
        head_len: end + 4,
        content_length: None,
        retry_after: None,
        accepts_zstd: false,
        summary_chain: false,
        class_modes: false,
        push: false,
        transfer_encoding: false,
    };
    for (count, line) in lines.enumerate() {
        if count >= MAX_HEADERS {
            return Err(HeadError::TooLarge);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(HeadError::Malformed)?;
        let name = line.get(..colon).ok_or(HeadError::Malformed)?;
        if name.is_empty() || !name.iter().all(|&b| is_token(b)) {
            return Err(HeadError::Malformed);
        }
        let value = line.get(colon + 1..).unwrap_or_default();
        if value.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
            return Err(HeadError::Malformed);
        }
        let value = trim(value);
        if name.eq_ignore_ascii_case(b"content-length") {
            if out.content_length.is_some() {
                return Err(HeadError::Malformed);
            }
            out.content_length = Some(decimal(value).ok_or(HeadError::Malformed)?);
        } else if name.eq_ignore_ascii_case(b"accept-encoding") {
            // Explicit tokens only. An encoding with a quality parameter is
            // omitted conservatively, including "zstd;q=0".
            out.accepts_zstd |= value
                .split(|&b| b == b',')
                .any(|v| trim(v).eq_ignore_ascii_case(b"zstd"));
        } else if name.eq_ignore_ascii_case(super::ingest::summary_chain::HEADER.as_bytes()) {
            out.summary_chain |= value == super::ingest::summary_chain::VERSION.as_bytes();
        } else if name.eq_ignore_ascii_case(super::CLASS_MODES_HEADER.as_bytes()) {
            out.class_modes |= value == super::CLASS_MODES_VERSION.as_bytes();
        } else if name.eq_ignore_ascii_case(b"palisade-push") {
            out.push |= value.eq_ignore_ascii_case(b"grpc");
        } else if name.eq_ignore_ascii_case(b"retry-after") {
            out.retry_after = decimal(value).and_then(|v| u32::try_from(v).ok());
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            out.transfer_encoding = true;
        }
    }
    // RFC 9112 §6.3: reject messages carrying both Transfer-Encoding and Content-Length.
    if out.content_length.is_some() && out.transfer_encoding {
        return Err(HeadError::Malformed);
    }
    // RFC 9110 §8.6 / RFC 9112 §6.1: 1xx and 204 responses MUST NOT carry framing headers.
    if ((100..200).contains(&out.status) || out.status == 204)
        && (out.content_length.is_some() || out.transfer_encoding)
    {
        return Err(HeadError::Malformed);
    }
    Ok(out)
}

/// A decimal number of 1 to 19 digits.
fn decimal(value: &[u8]) -> Option<u64> {
    if value.is_empty() || value.len() > 19 || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    value.iter().try_fold(0u64, |n, &d| {
        n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
    })
}

fn trim(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |i| i + 1);
    value.get(start..end).unwrap_or_default()
}

/// The lines of a head, split on CRLF.
struct CrlfLines<'a>(Option<&'a [u8]>);

impl<'a> Iterator for CrlfLines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.0?;
        match rest.windows(2).position(|w| w == b"\r\n") {
            Some(i) => {
                self.0 = rest.get(i + 2..);
                rest.get(..i)
            }
            None => {
                self.0 = None;
                Some(rest)
            }
        }
    }
}

fn parse_status_line(line: &[u8]) -> Result<u16, HeadError> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or(HeadError::Malformed)?;
    let (digits, reason) = rest.split_at_checked(3).ok_or(HeadError::Malformed)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(HeadError::Malformed);
    }
    if !(reason.is_empty() || reason.first() == Some(&b' ')) {
        return Err(HeadError::Malformed);
    }
    if reason.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
        return Err(HeadError::Malformed);
    }
    let status = digits
        .iter()
        .fold(0u16, |n, &d| n * 10 + u16::from(d - b'0'));
    if !(100..=599).contains(&status) {
        return Err(HeadError::Malformed);
    }
    Ok(status)
}

/// An RFC 9110 `tchar`.
const fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cl_te_smuggling_and_framed_bodyless_responses() {
        for bad in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 199 Info\r\nContent-Length: 4\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert_eq!(
                parse_head(bad),
                Err(HeadError::Malformed),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Bodyless 1xx and 204 without framing headers remain valid.
        let h100 = parse_head(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        assert_eq!(
            (h100.status, h100.content_length, h100.transfer_encoding),
            (100, None, false)
        );
        let h204 = parse_head(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert_eq!(
            (h204.status, h204.content_length, h204.transfer_encoding),
            (204, None, false)
        );
        // 304 may still carry Content-Length.
        let h304 = parse_head(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n").unwrap();
        assert_eq!(
            (h304.status, h304.content_length, h304.transfer_encoding),
            (304, Some(10), false)
        );
    }
}
