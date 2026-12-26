use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use serde::Deserialize;
use ureq::tls::{RootCerts, TlsConfig};
use url::Url;

use crate::{Error, Keys, check_address, encode};

const MAX_RESPONSE: u64 = 1 << 20;

/// An identity provider and where it offers what.
pub struct Provider {
    issuer: String,
    endpoints: Endpoints,
    agent: ureq::Agent,
}

#[derive(Deserialize)]
struct Endpoints {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Deserialize)]
struct Failure {
    error: String,
}

fn agent() -> ureq::Agent {
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(15)))
        .tls_config(tls)
        .build()
        .new_agent()
}

fn read(
    response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<(u16, Vec<u8>), Error> {
    let network = |e: ureq::Error| Error::Network(e.to_string());
    let mut response = response.map_err(network)?;
    let body = response.body_mut().with_config().limit(MAX_RESPONSE);
    let body = body.read_to_vec().map_err(network)?;
    Ok((response.status().as_u16(), body))
}

impl Provider {
    /// Asks an identity provider for its addresses.
    pub fn discover(issuer: &str) -> Result<Provider, Error> {
        check_address(issuer)?;
        let agent = agent();
        let base = issuer.trim_end_matches('/');
        let address = format!("{base}/.well-known/openid-configuration");
        let (status, body) = read(agent.get(&address).call())?;
        if status != 200 {
            return Err(Error::Response);
        }
        let endpoints: Endpoints = serde_json::from_slice(&body).map_err(|_| Error::Response)?;
        // Otherwise one provider could answer for another one.
        if endpoints.issuer != issuer {
            return Err(Error::Response);
        }
        for address in [
            &endpoints.authorization_endpoint,
            &endpoints.token_endpoint,
            &endpoints.jwks_uri,
        ] {
            check_address(address)?;
        }
        Ok(Provider {
            issuer: issuer.to_owned(),
            endpoints,
            agent,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The keys that the provider currently signs with.
    pub fn keys(&self) -> Result<Keys, Error> {
        let (status, body) = read(self.agent.get(&self.endpoints.jwks_uri).call())?;
        if status != 200 {
            return Err(Error::Response);
        }
        Keys::parse(&body)
    }

    /// Starts a login. The app opens the address in a browser.
    pub fn log_in(self, client_id: &str, redirect_uri: &str, nonce: &str) -> Result<Login, Error> {
        let random = || -> Result<String, Error> {
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes).map_err(|e| Error::Network(e.to_string()))?;
            Ok(encode(&bytes))
        };
        let (state, verifier) = (random()?, random()?);
        let challenge = encode(digest(&SHA256, verifier.as_bytes()).as_ref());
        let mut url = check_address(&self.endpoints.authorization_endpoint)?;
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("scope", "openid email profile"),
            ("state", &state),
            ("nonce", nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        Ok(Login {
            provider: self,
            client_id: client_id.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            state,
            verifier,
            url: url.into(),
        })
    }
}

/// A login that is open in the browser.
pub struct Login {
    provider: Provider,
    client_id: String,
    redirect_uri: String,
    state: String,
    verifier: String,
    url: String,
}

impl Login {
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Exchanges the address that the browser was sent to for an ID token. The
    /// token is not verified yet.
    pub fn finish(&self, callback: &str) -> Result<String, Error> {
        let callback = Url::parse(callback).map_err(|_| Error::WrongLogin)?;
        let find = |name: &str| {
            let mut pairs = callback.query_pairs();
            let (_, value) = pairs.find(|(key, _)| key == name)?;
            Some(value.into_owned())
        };
        if find("state").as_ref() != Some(&self.state) {
            return Err(Error::WrongLogin);
        }
        // Protects against a mix-up of two providers, see RFC 9207. Providers
        // that announce the parameter always have to send it.
        let endpoints = &self.provider.endpoints;
        let is_expected = match find("iss") {
            Some(issuer) => issuer == self.provider.issuer,
            None => !endpoints.authorization_response_iss_parameter_supported,
        };
        if !is_expected {
            return Err(Error::WrongLogin);
        }
        if let Some(error) = find("error") {
            return Err(Error::Refused(error));
        }
        let code = find("code").ok_or(Error::Response)?;
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", &self.client_id),
            ("redirect_uri", &self.redirect_uri),
            ("code_verifier", &self.verifier),
        ];
        let endpoint = &self.provider.endpoints.token_endpoint;
        let (status, body) = read(self.provider.agent.post(endpoint).send_form(form))?;
        if status != 200 {
            let failure: Result<Failure, _> = serde_json::from_slice(&body);
            return Err(failure.map_or(Error::Response, |f| Error::Refused(f.error)));
        }
        let response: TokenResponse = serde_json::from_slice(&body).map_err(|_| Error::Response)?;
        Ok(response.id_token)
    }
}
