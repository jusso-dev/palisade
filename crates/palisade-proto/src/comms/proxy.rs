//! HTTP `CONNECT` tunnels through an explicit proxy (#62): the request the agent sends and the parser for the proxy's reply.

use std::net::Ipv6Addr;

use super::http::{HeadError, parse_head};
pub use super::http::{MAX_HEAD, MAX_HEADERS};

/// Returns whether `host` is a non-empty RFC 3986 `reg-name` (which is a superset of `IPv4address`).
fn is_valid_reg_name(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let bytes = host.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let Some(&hi) = bytes.get(i + 1) else {
                return false;
            };
            let Some(&lo) = bytes.get(i + 2) else {
                return false;
            };
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return false;
            }
            i += 3;
            continue;
        }
        let valid = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            );
        if !valid {
            return false;
        }
        i += 1;
    }
    true
}

/// The `CONNECT` request for `host:port`, with an optional `Proxy-Authorization` value (for example `Basic <base64>`).
pub fn connect_request(
    host: &str,
    port: u16,
    authorization: Option<&str>,
) -> Result<Vec<u8>, ProxyError> {
    if port == 0 || host.is_empty() {
        return Err(ProxyError::BadTarget);
    }
    let authority = if host.contains(':') {
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(ProxyError::BadTarget);
        }
        format!("[{host}]:{port}")
    } else {
        if !is_valid_reg_name(host) {
            return Err(ProxyError::BadTarget);
        }
        format!("{host}:{port}")
    };
    let mut out = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = authorization {
        if !auth.bytes().all(|b| b.is_ascii_graphic() || b == b' ') || auth.is_empty() {
            return Err(ProxyError::BadTarget);
        }
        out.push_str("Proxy-Authorization: ");
        out.push_str(auth);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    Ok(out.into_bytes())
}

/// What the proxy answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectReply {
    /// The HTTP status code.
    pub status: u16,
    /// How many bytes of the input the head took, including the blank line.
    pub head_len: usize,
}

impl ConnectReply {
    /// Whether the tunnel is open: a `2xx` status.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

/// A reply that is not a well-formed HTTP/1.x response head, or a request that cannot be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyError {
    /// More input is needed: the blank line has not arrived yet.
    Incomplete,
    /// The head is longer than [`MAX_HEAD`] or has more than [`MAX_HEADERS`] lines.
    TooLarge,
    /// The status line or a header line is malformed.
    Malformed,
    /// The target host or authorisation cannot be written into a request.
    BadTarget,
}

crate::impl_display_error!(ProxyError {
    Self::Incomplete => "the proxy reply is incomplete",
    Self::TooLarge => "the proxy reply head is too large",
    Self::Malformed => "the proxy reply is not an HTTP/1.x response",
    Self::BadTarget => "the proxy target cannot be written into a request",
});

/// Parses the reply head at the start of `input` with [`super::http::parse_head`].
pub fn parse_reply(input: &[u8]) -> Result<ConnectReply, ProxyError> {
    match parse_head(input) {
        Ok(head) => {
            // RFC 9110 §9.3.6: a 2xx response to CONNECT MUST NOT contain
            // Transfer-Encoding or Content-Length.
            if (200..300).contains(&head.status)
                && (head.content_length.is_some() || head.transfer_encoding)
            {
                return Err(ProxyError::Malformed);
            }
            Ok(ConnectReply {
                status: head.status,
                head_len: head.head_len,
            })
        }
        Err(HeadError::Incomplete) => Err(ProxyError::Incomplete),
        Err(HeadError::TooLarge) => Err(ProxyError::TooLarge),
        Err(HeadError::Malformed) => Err(ProxyError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_rejects_zero_port_and_malformed_hosts() {
        assert_eq!(
            connect_request("palisade.example", 0, None),
            Err(ProxyError::BadTarget)
        );
        assert_eq!(connect_request("::1", 0, None), Err(ProxyError::BadTarget));

        for ok_host in [
            "palisade.example",
            "192.0.2.1",
            "host-01.internal_net",
            "a%20b.example",
            "::1",
            "2001:db8::1",
            "::ffff:192.0.2.1",
        ] {
            assert!(
                connect_request(ok_host, 443, None).is_ok(),
                "expected valid host {ok_host:?}"
            );
        }

        for bad_host in [
            "",
            "[::1]",
            "host:443",
            "not:an:ipv6",
            "fe80::1%eth0",
            "host[1]",
            "host]1",
            "host?query",
            "host#frag",
            "host\\path",
            "host/path",
            "user@host",
            "host%",
            "host%2",
            "host%zz",
            "host name",
            "host\tname",
            "host\r\nX: y",
            "host\x00",
        ] {
            assert_eq!(
                connect_request(bad_host, 443, None),
                Err(ProxyError::BadTarget),
                "expected rejection for host {bad_host:?}"
            );
        }
    }

    #[test]
    fn connect_2xx_replies_reject_framing_headers() {
        for bad in [
            &b"HTTP/1.1 200 Connection established\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200 Connection established\r\nContent-Length: 5\r\n\r\nhello",
            b"HTTP/1.1 200 Connection established\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 201 Created\r\nContent-Length: 1\r\n\r\nx",
            b"HTTP/1.1 299 Custom\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 407 Proxy Auth\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert_eq!(
                parse_reply(bad),
                Err(ProxyError::Malformed),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Non-2xx replies may carry a single valid framing header.
        let denied_cl =
            parse_reply(b"HTTP/1.1 407 Proxy Auth\r\nContent-Length: 4\r\n\r\nnope").unwrap();
        assert!(!denied_cl.is_open() && denied_cl.status == 407);
        let denied_te =
            parse_reply(b"HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        assert!(!denied_te.is_open() && denied_te.status == 502);
    }
}
