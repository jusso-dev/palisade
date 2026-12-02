//! Machine WinHTTP/PAC results are destination-specific and credential-free.
#[cfg(windows)]
use super::transport::Endpoint;
use super::transport::{Proxy, TransportError};

fn choose(
    host: &str,
    proxy_list: &str,
    bypass_list: &str,
) -> Result<Option<Proxy>, TransportError> {
    // Machine bypass entries are exact names or leading wildcards. NO_PROXY
    // has different suffix rules and is applied separately by the transport.
    let host = host.to_ascii_lowercase();
    let bypass = bypass_list
        .split(|c: char| c == ';' || c.is_ascii_whitespace())
        .filter(|entry| !entry.is_empty())
        .any(|entry| {
            let entry = entry.to_ascii_lowercase();
            if entry == "<local>" {
                !host.contains(['.', ':'])
            } else if let Some(suffix) = entry.strip_prefix('*') {
                host.ends_with(suffix)
            } else {
                host == entry
            }
        });
    if bypass {
        return Ok(None);
    }
    let mut general = None;
    let mut https = None;
    for record in proxy_list
        .split(|c: char| c == ';' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
    {
        if let Some((scheme, proxy)) = record.split_once('=') {
            if scheme.eq_ignore_ascii_case("https") {
                https.get_or_insert(proxy);
            }
        } else {
            general.get_or_insert(record);
        }
    }
    let Some(address) = https.or(general) else {
        return Ok(None);
    };
    // WinHTTP's bare host[:port] denotes an HTTP CONNECT proxy. Do not
    // downgrade a different scheme or accept credentials embedded in settings.
    let authority = address.strip_prefix("http://").unwrap_or(address);
    if authority.contains(['/', '@', '?', '#']) {
        return Err(TransportError::Connect(
            "invalid WinHTTP proxy authority".into(),
        ));
    }
    let port = if authority
        .rsplit_once(']')
        .map_or_else(|| !authority.contains(':'), |(_, tail)| tail.is_empty())
    {
        ":80"
    } else {
        ""
    };
    Proxy::parse(&format!("http://{authority}{port}"))
        .map(Some)
        .map_err(|_| TransportError::Connect("invalid WinHTTP proxy authority".into()))
}

#[cfg(windows)]
#[derive(Default)]
pub(super) struct Resolver {
    pac: std::sync::Mutex<Option<String>>,
    cache: std::sync::Mutex<Vec<Entry>>,
    // An interrupted caller cannot leave arbitrarily many blocking PAC evaluations.
    worker: std::sync::Arc<tokio::sync::Mutex<()>>,
}

#[cfg(windows)]
struct Entry {
    server: Endpoint,
    pac: Option<String>,
    at: tokio::time::Instant,
    proxy: Option<Proxy>,
}

#[cfg(windows)]
impl Resolver {
    pub(super) fn configure(&self, pac: Option<String>) {
        *self.pac.lock().unwrap_or_else(|e| e.into_inner()) = pac;
    }

    pub(super) fn network_changed(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub(super) async fn resolve(&self, server: &Endpoint) -> Result<Option<Proxy>, TransportError> {
        let permit = self.worker.clone().lock_owned().await;
        let pac = self.pac.lock().unwrap_or_else(|e| e.into_inner()).clone();
        {
            let mut entries = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            entries.retain(|e| e.at.elapsed() < std::time::Duration::from_secs(60));
            if let Some(hit) = entries.iter().find(|e| &e.server == server && e.pac == pac) {
                return Ok(hit.proxy.clone());
            }
        }
        let target = server.to_string();
        let script = pac.clone();
        let raw = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            crate::ffi::proxy::resolve(&target, script.as_deref())
        })
        .await
        .map_err(|_| TransportError::Connect("WinHTTP worker stopped".into()))?
        .map_err(|e| TransportError::Connect(format!("WinHTTP proxy resolution: {e}")))?;
        let result = raw
            .map(|(list, bypass)| choose(&server.host, &list, &bypass))
            .transpose()?
            .flatten();
        let mut entries = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= 5 {
            entries.remove(0);
        }
        entries.push(Entry {
            server: server.clone(),
            pac,
            at: tokio::time::Instant::now(),
            proxy: result.clone(),
        });
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn winhttp_selects_the_https_destination_and_preserves_machine_bypass() {
        let list = "http=external:8080;https=proxy.corp:3128";
        assert_eq!(
            choose("host.corp", list, "<local>;*.test").unwrap(),
            Some(Proxy::parse("http://proxy.corp:3128").unwrap())
        );
        assert!(choose("printer", list, "<local>").unwrap().is_none());
        assert!(choose("host.test", list, "*.test").unwrap().is_none());
        assert!(
            choose("dept-server.corp", list, "*Server.CORP")
                .unwrap()
                .is_none()
        );
        assert!(
            choose("child.server.corp", list, "server.corp")
                .unwrap()
                .is_some()
        );
        assert_eq!(choose("host", "proxy.corp", "").unwrap().unwrap().port, 80);
        assert!(choose("host", "https://other:443", "").is_err());
        assert!(choose("host", "a@b:80", "").is_err());
    }
}
