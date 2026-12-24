use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig};
use url::{Host, Url};
use vault_protocol::{Call, ErrorCode, Failure, Hash, Info, MAX_BODY, RegisterPush};

use crate::Error;

/// Sends requests to one server.
pub trait Transport: Send + Sync {
    /// Sends a GET request if there is no body, and a POST request otherwise.
    /// Returns the status and the body of the response.
    fn send(
        &self,
        path: &str,
        token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), Error>;
}

/// Uses the certificate store of the operating system, so that servers can
/// have certificates from a private authority.
pub struct Http {
    server: String,
    agent: ureq::Agent,
}

impl Http {
    pub fn new(server: &str) -> Result<Http, Error> {
        let server = parse_address(server).ok_or(Error::InsecureServer)?;
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(120)))
            .tls_config(tls)
            .build()
            .new_agent();
        Ok(Http {
            server: server.as_str().trim_end_matches('/').to_owned(),
            agent,
        })
    }
}

/// Unencrypted connections are only allowed within the same machine. Addresses
/// come from links and QR codes too, so nothing in them may hide the host.
fn parse_address(server: &str) -> Option<Url> {
    let url = Url::parse(server.trim()).ok()?;
    let is_local = match url.host()? {
        Host::Domain(name) => name == "localhost",
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    };
    let is_plain = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    let is_secure = url.scheme() == "https" || url.scheme() == "http" && is_local;
    (is_plain && is_secure).then_some(url)
}

impl Transport for Http {
    fn send(
        &self,
        path: &str,
        token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), Error> {
        let url = format!("{}{path}", self.server);
        let result = match body {
            None => self.agent.get(&url).call(),
            Some(body) => {
                let mut request = self
                    .agent
                    .post(&url)
                    .header("Content-Type", "application/json");
                if let Some(token) = token {
                    request = request.header("Authorization", format!("Bearer {token}"));
                }
                request.send(body)
            }
        };
        let mut response = result.map_err(|e| Error::Network(e.to_string()))?;
        let body = response
            .body_mut()
            .with_config()
            .limit(4 * MAX_BODY as u64)
            .read_to_vec()
            .map_err(|e| Error::Network(e.to_string()))?;
        Ok((response.status().as_u16(), body))
    }
}

pub(crate) fn call<C: Call>(
    transport: &dyn Transport,
    token: Option<&Hash>,
    request: &C,
) -> Result<C::Response, Error> {
    let body = serde_json::to_vec(request).map_err(|_| Error::Response)?;
    let token = token.map(Hash::to_string);
    let (status, body) = transport.send(C::PATH, token.as_deref(), Some(&body))?;
    parse(status, &body)
}

/// Asks a relay for a handle for this device. See [`crate::Client::set_push`].
pub fn push_handle(relay: &str, token: String, sandbox: bool) -> Result<String, Error> {
    let request = RegisterPush { token, sandbox };
    Ok(call(&Http::new(relay)?, None, &request)?.handle)
}

/// Asks a server for its version and whether it accepts registrations.
pub fn server_info(server: &str) -> Result<Info, Error> {
    let (status, body) = Http::new(server)?.send("/api/info", None, None)?;
    parse(status, &body)
}

fn parse<T: for<'de> serde::Deserialize<'de>>(status: u16, body: &[u8]) -> Result<T, Error> {
    if status == 200 {
        return serde_json::from_slice(body).map_err(|_| Error::Response);
    }
    let failure: Result<Failure, _> = serde_json::from_slice(body);
    match (status, failure) {
        (_, Ok(failure)) => Err(Error::Refused(failure.error)),
        (429, _) => Err(Error::Refused(ErrorCode::TooManyRequests)),
        (502..=504, _) => Err(Error::Network(format!("status {status}"))),
        _ => Err(Error::Response),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_key_exchange_is_offered_first() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let first = provider.kx_groups.first().map(|group| group.name());
        assert_eq!(first, Some(rustls::NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn only_local_servers_may_be_unencrypted() {
        for server in [
            "https://vault.example.org",
            "http://localhost:8080/",
            "http://127.0.0.1",
            "http://[::1]:80",
            "https://example.org:8443/vault/",
        ] {
            assert!(Http::new(server).is_ok(), "{server}");
        }
        for server in [
            "http://vault.example.org",
            "http://localhost.example.org",
            "http://localhost:x@example.org",
            "vault.example.org",
            "ftp://localhost",
            "https://vault.example.org@example.com",
            r"https://vault.example.org\@example.com?x",
            "https://example.org/?x",
            "https://example.org/#x",
            "https://",
        ] {
            assert!(Http::new(server).is_err(), "{server}");
        }
    }
}
