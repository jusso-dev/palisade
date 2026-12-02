//! Outbound Windows proxy authentication after an anonymous CONNECT returned
//! 407. Only the forward proxy chosen by the administrator can reach this path.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Method, Request, body::Bytes, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use palisade_proto::comms::proxy::{MAX_HEAD, MAX_HEADERS};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::transport::TransportError;
#[cfg(windows)]
use super::transport::{Endpoint, Proxy, connect_tcp};
#[cfg(windows)]
use crate::ffi::proxy::ProxySspi;

/// Find the selected challenge across repeated fields and comma-separated
/// challenges. Commas inside quoted realms or escaped quotes are not delimiters.
fn challenge<'a>(fields: impl Iterator<Item = &'a str>, scheme: &str) -> Option<&'a str> {
    for field in fields {
        let (mut quoted, mut escaped) = (false, false);
        for item in field.split(|c| {
            if escaped {
                escaped = false;
            } else if quoted && c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = !quoted;
            } else if !quoted && c == ',' {
                return true;
            }
            false
        }) {
            let (name, token) = item
                .trim()
                .split_once([' ', '\t'])
                .unwrap_or((item.trim(), ""));
            if name.eq_ignore_ascii_case(scheme) {
                return Some(token.trim());
            }
        }
    }
    None
}

/// The transport has already validated the status line and bounded every
/// header. Consider only a bare scheme in the initial 407 from that socket.
fn offered(head: &[u8]) -> Option<&'static str> {
    let fields = head.split(|&b| b == b'\n').filter_map(|line| {
        let line = std::str::from_utf8(line).ok()?;
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("Proxy-Authenticate")
            .then_some(value)
    });
    ["Negotiate", "NTLM"]
        .into_iter()
        .find(|s| challenge(fields.clone(), s) == Some(""))
}

fn refused(reason: &str) -> TransportError {
    TransportError::Connect(format!("proxy authentication: {reason}"))
}

#[cfg(windows)]
async fn sspi<T: Send + 'static>(
    call: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T, TransportError> {
    // Cancellation cannot interrupt a synchronous LSA call. Bound even
    // calls whose route timed out by keeping the permit inside the worker.
    static WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = WORKERS
        .acquire()
        .await
        .map_err(|_| refused("worker unavailable"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        call()
    })
    .await
    .map_err(|_| refused("worker stopped"))?
    .map_err(|e| refused(&e.to_string()))
}

#[cfg(windows)]
pub(super) async fn authenticate(
    server: &Endpoint,
    proxy: &Proxy,
    initial: &[u8],
) -> Result<TcpStream, TransportError> {
    let scheme = offered(initial).ok_or_else(|| refused("no supported challenge"))?;
    let tcp = connect_tcp(&proxy.host, proxy.port)
        .await
        .map_err(|e| refused(&e.to_string()))?;
    let host = proxy.host.clone();
    let context = sspi(move || ProxySspi::new(scheme, &host)).await?;
    exchange(
        tcp,
        &server.authority(),
        scheme,
        context,
        async |mut context, input| {
            sspi(move || {
                let (token, done) = context.step(input)?;
                Ok((context, token, done))
            })
            .await
        },
    )
    .await
}

async fn exchange<S>(
    tcp: TcpStream,
    authority: &str,
    scheme: &str,
    mut context: S,
    step: impl AsyncFn(S, Vec<u8>) -> Result<(S, Zeroizing<Vec<u8>>, bool), TransportError>,
) -> Result<TcpStream, TransportError> {
    let (mut sender, connection) = http1::Builder::new()
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_HEAD)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(tcp))
        .await
        .map_err(|_| refused("cannot start CONNECT"))?;
    let exchange = async move {
        let mut input = Vec::new();
        for _ in 0..5 {
            let (next, token, done) = step(context, input).await?;
            context = next;
            if token.is_empty() {
                return Err(refused("empty outbound token"));
            }
            let mut value = Zeroizing::new(format!("{scheme} "));
            STANDARD.encode_string(&*token, &mut value);
            let mut auth = header::HeaderValue::from_str(&value)
                .map_err(|_| refused("invalid outbound header"))?;
            auth.set_sensitive(true);
            let request = Request::builder()
                .method(Method::CONNECT)
                .uri(authority)
                .header(header::HOST, authority)
                .header(header::PROXY_AUTHORIZATION, auth)
                .body(Empty::new())
                .map_err(|_| refused("invalid CONNECT target"))?;
            sender
                .ready()
                .await
                .map_err(|_| refused("connection closed"))?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| refused("CONNECT failed"))?;
            let success = response.status().is_success();
            if !success && response.status() != hyper::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                return Err(refused("CONNECT refused"));
            }
            let fields = response.headers().get_all(header::PROXY_AUTHENTICATE);
            let peer = challenge(fields.iter().filter_map(|v| v.to_str().ok()), scheme);
            if success && done && peer.is_none_or(str::is_empty) {
                return Ok(());
            }
            let peer = peer
                .filter(|p| !p.is_empty())
                .ok_or_else(|| refused("missing continuation"))?;
            input = STANDARD
                .decode(peer)
                .map_err(|_| refused("invalid challenge encoding"))?;
            if success {
                // A Negotiate proxy can finish the context in the 2xx head.
                let (_, out, complete) = step(context, input).await?;
                return if complete && out.is_empty() {
                    Ok(())
                } else {
                    Err(refused("incomplete final token"))
                };
            }
            if done {
                return Err(refused("service identity rejected"));
            }
            // Keep authentication connection-bound, including through a
            // length-framed or chunked 407 response body.
            Limited::new(response.into_body(), 64 * 1024)
                .collect()
                .await
                .map_err(|_| refused("invalid or oversized 407 body"))?;
        }
        Err(refused("too many challenge rounds"))
    };
    let driver = async {
        connection
            .without_shutdown()
            .await
            .map_err(|_| refused("proxy connection failed"))
    };
    let (parts, ()) = tokio::try_join!(driver, exchange)?;
    // No TLS bytes can legitimately precede the agent's ClientHello.
    if !parts.read_buf.is_empty() {
        return Err(refused("unexpected data after CONNECT"));
    }
    Ok(parts.io.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_proxy_challenges_offer_integrated_authentication() {
        assert_eq!(offered(b"HTTP/1.1 407 Unauthorized\r\nProxy-Authenticate: Basic realm=\"quoted, NTLM, realm\"\r\nWWW-Authenticate: Negotiate\r\n\r\n"), None);
        assert_eq!(offered(b"HTTP/1.1 407 Unauthorized\r\nProxy-Authenticate: Basic realm=\"proxy\", ntlm\r\nproxy-authenticate: NEGOTIATE\r\n\r\n"), Some("Negotiate"));
        assert_eq!(offered(b"Proxy-Authenticate: NTLM\r\n"), Some("NTLM"));
        assert_eq!(offered(b"Proxy-Authenticate: NTLM initial-data\r\n"), None);
        assert_eq!(
            challenge(["Negotiate synthetic, NTLM"].into_iter(), "Negotiate"),
            Some("synthetic")
        );
    }

    #[tokio::test]
    async fn chunked_challenge_and_tunnel_bytes_share_one_connection() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // This peer discards request headers. The client step below uses
        // fixed test bytes and never calls the operating system.
        let peer = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            for reply in [
                &b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM AQ==\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"[..],
                b"HTTP/1.1 200 Connection established\r\n\r\n",
            ] {
                let expected = b"CONNECT origin.example:443 HTTP/1.1\r\n";
                let mut line = [0u8; b"CONNECT origin.example:443 HTTP/1.1\r\n".len()];
                socket.read_exact(&mut line).await.unwrap();
                assert_eq!(&line, expected);
                let mut tail = [0u8; 4];
                let mut bytes = 0;
                while tail != *b"\r\n\r\n" {
                    assert!(bytes < MAX_HEAD);
                    tail.rotate_left(1);
                    tail[3] = socket.read_u8().await.unwrap();
                    bytes += 1;
                }
                socket.write_all(reply).await.unwrap();
            }
            assert_eq!(socket.read_u8().await.unwrap(), 42);
        };
        let client = async {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tunnel = exchange(
                tcp,
                "origin.example:443",
                "NTLM",
                0,
                async |round, input| {
                    match round {
                        0 => assert!(input.is_empty()),
                        1 => assert_eq!(input, [1]),
                        _ => panic!("unexpected extra round"),
                    }
                    Ok((round + 1, Zeroizing::new(vec![2]), round == 1))
                },
            )
            .await
            .unwrap();
            tunnel.write_u8(42).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(peer, client) })
            .await
            .unwrap();
    }
}
