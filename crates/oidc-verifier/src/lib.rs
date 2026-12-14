//! Offline verification of OIDC access tokens for a resource server (an API behind our Rauthy).
//!
//! The app signs the user in at the identity provider and calls the API with
//! `Authorization: Bearer <access token>`. [`OidcVerifier`] checks the token against the issuer's
//! JWKS: signature (EdDSA or RS256, never `none`), `iss`, `aud`, `exp`, `nbf`, and an optional
//! deny list of subjects. It holds no secret and makes no call per request.
//!
//! The JWKS is fetched at start, refetched when a token names an unknown `kid` (Rauthy rotates
//! signing keys monthly by default) at most once a minute, and refreshed hourly.

use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use http::{HeaderMap, header};
pub use jsonwebtoken::Algorithm;
pub use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use thiserror::Error;

/// A token larger than this is refused before parsing.
const MAX_TOKEN_BYTES: usize = 16 * 1024;
/// Minimum spacing between JWKS fetches triggered by an unknown `kid`.
const UNKNOWN_KID_REFETCH: Duration = Duration::from_secs(60);
/// Background refresh interval.
const JWKS_MAX_AGE: Duration = Duration::from_secs(60 * 60);

/// Verification settings (`OIDC_*` environment).
#[derive(Clone)]
pub struct OidcConfig {
    /// Exact `iss` value (copied from the discovery document, trailing `/` included).
    pub issuer: String,
    /// JWKS URL.
    pub jwks_url: String,
    /// Accepted `aud` values: one per client that may call (iPad app, web app, …). A token
    /// passes when its `aud` contains any of them.
    pub audiences: Vec<String>,
    /// Accepted signature algorithms.
    pub algorithms: Vec<Algorithm>,
    /// Clock skew allowance for `exp` / `nbf`.
    pub leeway_secs: u64,
    /// Subjects refused even with a valid token (a disabled user whose token has not expired).
    pub denied_subjects: Vec<String>,
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("jwks_url", &self.jwks_url)
            .field("audiences", &self.audiences)
            .field("algorithms", &self.algorithms)
            .field("denied_subjects", &self.denied_subjects.len())
            .finish()
    }
}

/// Why a token was refused. The message goes back to the caller, so it names the check only.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum OidcFailure {
    /// No `Authorization: Bearer` header.
    #[error("missing bearer token")]
    MissingToken,
    /// Malformed, wrong signature, wrong `iss` / `aud`, expired or not yet valid.
    #[error("token rejected")]
    Rejected,
    /// Signed with a key the issuer does not publish.
    #[error("token signed by an unknown key")]
    UnknownKey,
    /// The JWKS could not be fetched: the caller's token may be fine (answer 503, not 401).
    #[error("signing keys unavailable")]
    KeysUnavailable,
    /// The subject is on the deny list.
    #[error("access revoked for this account")]
    Revoked,
}

/// The verified caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcSubject {
    /// Rauthy user id (`sub`).
    pub subject: String,
    /// The account's email, only when the token marks it verified (`email_verified: true`).
    pub verified_email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
}

struct KeyCache {
    keys: HashMap<String, (Algorithm, DecodingKey)>,
    fetched_at: Option<Instant>,
}

/// Verifies OIDC access tokens. Share one per process (it caches the JWKS).
pub struct OidcVerifier {
    config: OidcConfig,
    http: reqwest::Client,
    cache: RwLock<KeyCache>,
}

impl OidcVerifier {
    /// Creates the verifier; keys are fetched on first use.
    pub fn new(config: OidcConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            config,
            http,
            cache: RwLock::new(KeyCache {
                keys: HashMap::new(),
                fetched_at: None,
            }),
        }
    }

    /// Installs keys directly (tests, or a pre-fetched JWKS at start).
    pub fn install_jwks(&self, jwks: &JwkSet) {
        let keys = Self::decode_jwks(jwks);
        if let Ok(mut cache) = self.cache.write() {
            cache.keys = keys;
            cache.fetched_at = Some(Instant::now());
        }
    }

    fn decode_jwks(jwks: &JwkSet) -> HashMap<String, (Algorithm, DecodingKey)> {
        let mut out = HashMap::new();
        for jwk in &jwks.keys {
            let Some(kid) = jwk.common.key_id.clone() else {
                continue;
            };
            let Ok(key) = DecodingKey::from_jwk(jwk) else {
                continue;
            };
            let alg = match &jwk.algorithm {
                jsonwebtoken::jwk::AlgorithmParameters::OctetKeyPair(_) => Algorithm::EdDSA,
                jsonwebtoken::jwk::AlgorithmParameters::RSA(_) => Algorithm::RS256,
                _ => continue,
            };
            out.insert(kid, (alg, key));
        }
        out
    }

    async fn refresh(&self, force: bool) -> Result<(), OidcFailure> {
        let due = {
            let cache = self
                .cache
                .read()
                .map_err(|_| OidcFailure::KeysUnavailable)?;
            match cache.fetched_at {
                None => true,
                Some(t) if force => t.elapsed() >= UNKNOWN_KID_REFETCH,
                Some(t) => t.elapsed() >= JWKS_MAX_AGE,
            }
        };
        if !due {
            return Ok(());
        }
        let jwks: JwkSet = self
            .http
            .get(&self.config.jwks_url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|err| {
                tracing::warn!(error = %err, "JWKS fetch failed");
                OidcFailure::KeysUnavailable
            })?
            .json()
            .await
            .map_err(|_| OidcFailure::KeysUnavailable)?;
        self.install_jwks(&jwks);
        Ok(())
    }

    fn key_for(&self, kid: &str) -> Option<(Algorithm, DecodingKey)> {
        self.cache.read().ok()?.keys.get(kid).cloned()
    }

    /// Verifies the request's bearer token.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<OidcSubject, OidcFailure> {
        let token = bearer(headers).ok_or(OidcFailure::MissingToken)?;
        if token.len() > MAX_TOKEN_BYTES {
            return Err(OidcFailure::Rejected);
        }
        let head = decode_header(token).map_err(|_| OidcFailure::Rejected)?;
        let kid = head.kid.ok_or(OidcFailure::Rejected)?;
        if !self.config.algorithms.contains(&head.alg) {
            return Err(OidcFailure::Rejected);
        }
        // Background refresh; an unknown kid forces one (rate-limited).
        let _ = self.refresh(false).await;
        let (alg, key) = match self.key_for(&kid) {
            Some(found) => found,
            None => {
                self.refresh(true).await?;
                self.key_for(&kid).ok_or(OidcFailure::UnknownKey)?
            }
        };
        if alg != head.alg {
            return Err(OidcFailure::Rejected);
        }
        let mut validation = Validation::new(alg);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        if self.config.audiences.is_empty() {
            return Err(OidcFailure::Rejected);
        }
        validation.set_audience(&self.config.audiences);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = self.config.leeway_secs;
        let data = decode::<Claims>(token, &key, &validation).map_err(|err| {
            tracing::debug!(error = %err, "OIDC token rejected");
            OidcFailure::Rejected
        })?;
        if self
            .config
            .denied_subjects
            .iter()
            .any(|s| s == &data.claims.sub)
        {
            return Err(OidcFailure::Revoked);
        }
        let verified_email = match (data.claims.email, data.claims.email_verified) {
            (Some(email), Some(true)) => Some(email),
            _ => None,
        };
        Ok(OidcSubject {
            subject: data.claims.sub,
            verified_email,
        })
    }
}

/// `Authorization: Bearer <token>`, trimmed; `None` when absent or another scheme.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    const ISS: &str = "https://auth.example.test/auth/v1/";
    const AUD: &str = "flightdeck-ipad";

    struct Fixture {
        auth: OidcVerifier,
        encoding: EncodingKey,
    }

    fn fixture(denied: &[&str]) -> Fixture {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pair");
        let x = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            pair.public_key().as_ref(),
        );
        let jwks: JwkSet = serde_json::from_value(json!({
            "keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k1", "alg": "EdDSA", "use": "sig"}]
        }))
        .expect("jwks");
        let auth = OidcVerifier::new(OidcConfig {
            issuer: ISS.to_owned(),
            jwks_url: "http://127.0.0.1:9/jwks".to_owned(),
            audiences: vec![AUD.to_owned(), "flightdeck-web".to_owned()],
            algorithms: vec![Algorithm::EdDSA],
            leeway_secs: 0,
            denied_subjects: denied.iter().map(|s| (*s).to_owned()).collect(),
        });
        auth.install_jwks(&jwks);
        Fixture {
            auth,
            encoding: EncodingKey::from_ed_der(pkcs8.as_ref()),
        }
    }

    fn token(f: &Fixture, kid: &str, claims: serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(kid.to_owned());
        encode(&header, &claims, &f.encoding).expect("encode")
    }

    fn headers(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().expect("header"),
        );
        h
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn good() -> serde_json::Value {
        json!({"iss": ISS, "aud": [AUD], "sub": "user-1", "exp": now() + 300, "nbf": now() - 5})
    }

    #[tokio::test]
    async fn accepts_a_valid_token() {
        let f = fixture(&[]);
        let t = token(&f, "k1", good());
        assert_eq!(
            f.auth.authenticate(&headers(&t)).await,
            Ok(OidcSubject {
                subject: "user-1".into(),
                verified_email: None
            })
        );
    }

    #[tokio::test]
    async fn accepts_any_configured_audience() {
        let f = fixture(&[]);
        for aud in [
            json!([AUD]),
            json!("flightdeck-web"),
            json!(["other", "flightdeck-web"]),
        ] {
            let t = token(
                &f,
                "k1",
                json!({"iss": ISS, "aud": aud, "sub": "user-1", "exp": now() + 300}),
            );
            assert!(f.auth.authenticate(&headers(&t)).await.is_ok(), "aud {aud}");
        }
    }

    #[tokio::test]
    async fn email_only_when_verified() {
        let f = fixture(&[]);
        let base = json!({"iss": ISS, "aud": AUD, "sub": "u", "exp": now() + 300, "email": "a@example.test"});
        let mut verified = base.clone();
        verified["email_verified"] = json!(true);
        let got = f
            .auth
            .authenticate(&headers(&token(&f, "k1", verified)))
            .await
            .unwrap();
        assert_eq!(got.verified_email.as_deref(), Some("a@example.test"));
        let got = f
            .auth
            .authenticate(&headers(&token(&f, "k1", base)))
            .await
            .unwrap();
        assert_eq!(got.verified_email, None);
    }

    #[tokio::test]
    async fn rejects_wrong_audience_issuer_and_expiry() {
        let f = fixture(&[]);
        for patch in [
            json!({"aud": ["other-client"]}),
            json!({"iss": "https://evil.test/"}),
            json!({"exp": now() - 60}),
            json!({"nbf": now() + 600}),
        ] {
            let mut claims = good();
            for (k, v) in patch.as_object().expect("obj") {
                claims[k] = v.clone();
            }
            let t = token(&f, "k1", claims);
            assert_eq!(
                f.auth.authenticate(&headers(&t)).await,
                Err(OidcFailure::Rejected),
                "{patch}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_unknown_kid_when_keys_cannot_be_refetched() {
        let f = fixture(&[]);
        let t = token(&f, "k-unknown", good());
        // The JWKS URL is unreachable, and the cache is too fresh to refetch anyway.
        let err = f
            .auth
            .authenticate(&headers(&t))
            .await
            .expect_err("unknown kid");
        assert!(
            matches!(err, OidcFailure::UnknownKey | OidcFailure::KeysUnavailable),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn rejects_alg_none_and_garbage() {
        let f = fixture(&[]);
        let none = format!(
            "{}.{}.",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                br#"{"alg":"none","kid":"k1"}"#
            ),
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                good().to_string()
            ),
        );
        assert_eq!(
            f.auth.authenticate(&headers(&none)).await,
            Err(OidcFailure::Rejected)
        );
        assert_eq!(
            f.auth.authenticate(&headers("not-a-jwt")).await,
            Err(OidcFailure::Rejected)
        );
        assert_eq!(
            f.auth.authenticate(&HeaderMap::new()).await,
            Err(OidcFailure::MissingToken)
        );
    }

    #[tokio::test]
    async fn denied_subject_is_revoked() {
        let f = fixture(&["user-1"]);
        let t = token(&f, "k1", good());
        assert_eq!(
            f.auth.authenticate(&headers(&t)).await,
            Err(OidcFailure::Revoked)
        );
    }
}
