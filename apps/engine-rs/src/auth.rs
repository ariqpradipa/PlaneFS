//! Better Auth JWKS JWT Verifier (supports EdDSA / Ed25519 and RS256, with optional dev bypass).

use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, warn};

use crate::routes::AppState;

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub jwks_url: Option<String>,
    pub dev_no_auth: bool,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub jwks_cache_ttl: Duration,
}

impl AuthConfig {
    pub fn from_env() -> Self {
        let is_production = std::env::var("PLANEFS_ENV")
            .or_else(|_| std::env::var("RUST_ENV"))
            .or_else(|_| std::env::var("NODE_ENV"))
            .map(|v| v.trim().eq_ignore_ascii_case("production"))
            .unwrap_or(false);
        let raw_dev_no_auth = std::env::var("PLANEFS_DEV_NO_AUTH")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if raw_dev_no_auth && is_production {
            panic!("SECURITY FATAL: PLANEFS_DEV_NO_AUTH cannot be enabled when PLANEFS_ENV/RUST_ENV/NODE_ENV=production");
        }
        let dev_no_auth = raw_dev_no_auth;
        let jwks_url = std::env::var("PLANEFS_JWKS_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let issuer = std::env::var("PLANEFS_JWT_ISSUER")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let audience = std::env::var("PLANEFS_JWT_AUDIENCE")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let ttl_secs = std::env::var("PLANEFS_JWKS_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(300);

        Self {
            jwks_url,
            dev_no_auth,
            issuer,
            audience,
            jwks_cache_ttl: Duration::from_secs(ttl_secs),
        }
    }

    pub fn dev_bypass() -> Self {
        Self {
            jwks_url: None,
            dev_no_auth: true,
            issuer: None,
            audience: None,
            jwks_cache_ttl: Duration::from_secs(300),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedClaims {
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

struct CachedJwks {
    set: JwkSet,
    fetched_at: Instant,
}

pub struct JwksVerifier {
    config: AuthConfig,
    http: reqwest::Client,
    cache: RwLock<Option<CachedJwks>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    MissingToken,
    NotConfigured,
    JwksFetchFailed(String),
    InvalidToken(String),
}

impl JwksVerifier {
    pub fn new(config: AuthConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client");
        Self {
            config,
            http,
            cache: RwLock::new(None),
        }
    }

    /// Creates a verifier pre-seeded with a static JWKS (ideal for unit tests or air-gapped deployments).
    pub fn from_static_jwks(jwks: JwkSet, config: AuthConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client");
        Self {
            config,
            http,
            cache: RwLock::new(Some(CachedJwks {
                set: jwks,
                fetched_at: Instant::now(),
            })),
        }
    }

    pub fn is_dev_no_auth(&self) -> bool {
        self.config.dev_no_auth
    }

    async fn get_jwks(&self, force_refresh: bool) -> Result<JwkSet, AuthError> {
        if !force_refresh {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.as_ref() {
                // If no remote URL is configured (static JWKS), always return cached set.
                if self.config.jwks_url.is_none()
                    || cached.fetched_at.elapsed() < self.config.jwks_cache_ttl
                {
                    return Ok(cached.set.clone());
                }
            }
        }

        let Some(url) = self.config.jwks_url.as_deref() else {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.as_ref() {
                return Ok(cached.set.clone());
            }
            return Err(AuthError::NotConfigured);
        };

        debug!(url = %url, "fetching Better Auth JWKS");
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| AuthError::JwksFetchFailed(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(AuthError::JwksFetchFailed(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status()
            )));
        }

        let set: JwkSet = resp
            .json()
            .await
            .map_err(|e| AuthError::JwksFetchFailed(format!("invalid JWKS JSON: {e}")))?;

        let mut guard = self.cache.write().await;
        *guard = Some(CachedJwks {
            set: set.clone(),
            fetched_at: Instant::now(),
        });
        Ok(set)
    }

    pub async fn verify_bearer(&self, token: &str) -> Result<VerifiedClaims, AuthError> {
        let header = decode_header(token)
            .map_err(|e| AuthError::InvalidToken(format!("malformed JWT header: {e}")))?;

        let alg = match header.alg {
            Algorithm::EdDSA | Algorithm::RS256 => header.alg,
            other => {
                return Err(AuthError::InvalidToken(format!(
                    "unsupported JWT algorithm: {other:?}"
                )));
            }
        };

        let mut jwks = self.get_jwks(false).await?;
        let mut candidate_keys = select_candidate_keys(&jwks, header.kid.as_deref(), alg);

        // If a rotated `kid` wasn't in our cached JWKS, force-refresh once.
        if candidate_keys.is_empty() && self.config.jwks_url.is_some() {
            jwks = self.get_jwks(true).await?;
            candidate_keys = select_candidate_keys(&jwks, header.kid.as_deref(), alg);
        }

        if candidate_keys.is_empty() {
            return Err(AuthError::InvalidToken(
                "no matching JWK found for token".to_string(),
            ));
        }

        let mut validation = Validation::new(alg);
        validation.validate_exp = true;
        validation.leeway = 30;
        if let Some(ref iss) = self.config.issuer {
            validation.set_issuer(&[iss.as_str()]);
        }
        if let Some(ref aud) = self.config.audience {
            validation.set_audience(&[aud.as_str()]);
            validation.validate_aud = true;
        } else {
            validation.validate_aud = false;
        }

        let mut last_err = String::from("signature verification failed");
        for jwk in candidate_keys {
            match decoding_key_from_jwk(jwk, alg) {
                Ok(key) => match decode::<VerifiedClaims>(token, &key, &validation) {
                    Ok(data) => return Ok(data.claims),
                    Err(e) => last_err = e.to_string(),
                },
                Err(e) => last_err = e,
            }
        }

        Err(AuthError::InvalidToken(last_err))
    }
}

fn select_candidate_keys<'a>(jwks: &'a JwkSet, kid: Option<&str>, alg: Algorithm) -> Vec<&'a Jwk> {
    if let Some(kid) = kid {
        let exact: Vec<&Jwk> = jwks
            .keys
            .iter()
            .filter(|k| k.common.key_id.as_deref() == Some(kid) && jwk_matches_alg(k, alg))
            .collect();
        if !exact.is_empty() {
            return exact;
        }
    }
    jwks.keys
        .iter()
        .filter(|k| jwk_matches_alg(k, alg))
        .collect()
}

fn jwk_matches_alg(jwk: &Jwk, alg: Algorithm) -> bool {
    match (&jwk.algorithm, alg) {
        (AlgorithmParameters::OctetKeyPair(okp), Algorithm::EdDSA) => {
            matches!(okp.curve, jsonwebtoken::jwk::EllipticCurve::Ed25519)
        }
        (AlgorithmParameters::RSA(_), Algorithm::RS256) => true,
        _ => false,
    }
}

fn decoding_key_from_jwk(jwk: &Jwk, alg: Algorithm) -> Result<DecodingKey, String> {
    match (&jwk.algorithm, alg) {
        (AlgorithmParameters::OctetKeyPair(okp), Algorithm::EdDSA) => {
            DecodingKey::from_ed_components(&okp.x).map_err(|e| e.to_string())
        }
        (AlgorithmParameters::RSA(rsa), Algorithm::RS256) => {
            DecodingKey::from_rsa_components(&rsa.n, &rsa.e).map_err(|e| e.to_string())
        }
        _ => Err("JWK key type does not match JWT algorithm".to_string()),
    }
}

/// Axum middleware protecting `/v1/*` routes using Better Auth JWKS JWTs.
pub async fn require_auth(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    if state.auth.is_dev_no_auth() {
        req.extensions_mut().insert(VerifiedClaims {
            sub: Some("dev-bypass".to_string()),
            iss: None,
            exp: None,
            email: None,
            role: Some("admin".to_string()),
        });
        return next.run(req).await;
    }

    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(token) = token else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing Authorization: Bearer <jwt> header" })),
        )
            .into_response();
    };

    match state.auth.verify_bearer(token).await {
        Ok(claims) => {
            req.extensions_mut().insert(claims);
            next.run(req).await
        }
        Err(AuthError::NotConfigured) => {
            warn!("PLANEFS_JWKS_URL is not configured and PLANEFS_DEV_NO_AUTH is disabled");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "Engine auth not configured (set PLANEFS_JWKS_URL or PLANEFS_DEV_NO_AUTH=1)" })),
            )
                .into_response()
        }
        Err(err) => {
            let msg = match err {
                AuthError::MissingToken => "Missing bearer token".to_string(),
                AuthError::NotConfigured => "Engine auth not configured".to_string(),
                AuthError::JwksFetchFailed(e) => format!("Failed to fetch JWKS: {e}"),
                AuthError::InvalidToken(e) => format!("Invalid JWT: {e}"),
            };
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": msg }))).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn verifies_eddsa_jwt_from_static_jwks_and_rejects_expired() {
        // Test Ed25519 PKCS#8 DER (RFC 8410 Section 10.3 standard test key)
        // Seed: 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
        // Public key: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
        let pkcs8_prefix = hex::decode("302e020100300506032b657004220420").unwrap();
        let seed =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let mut pkcs8_der = pkcs8_prefix;
        pkcs8_der.extend_from_slice(&seed);

        let pub_bytes =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let x_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &pub_bytes,
        );

        let jwks: JwkSet = serde_json::from_value(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "kid": "planefs-test-ed25519",
                "x": x_b64
            }]
        }))
        .unwrap();

        let verifier = JwksVerifier::from_static_jwks(
            jwks,
            AuthConfig {
                jwks_url: None,
                dev_no_auth: false,
                issuer: Some("https://planefs.example.com".to_string()),
                audience: None,
                jwks_cache_ttl: Duration::from_secs(300),
            },
        );

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("planefs-test-ed25519".to_string());

        let enc_key = EncodingKey::from_ed_der(&pkcs8_der);
        let valid_token = encode(
            &header,
            &VerifiedClaims {
                sub: Some("user_123".to_string()),
                iss: Some("https://planefs.example.com".to_string()),
                exp: Some(now + 300),
                email: Some("admin@planefs.dev".to_string()),
                role: Some("admin".to_string()),
            },
            &enc_key,
        )
        .unwrap();

        let verified = verifier.verify_bearer(&valid_token).await.unwrap();
        assert_eq!(verified.sub.as_deref(), Some("user_123"));
        assert_eq!(verified.role.as_deref(), Some("admin"));

        // Expired token must fail
        let expired_token = encode(
            &header,
            &VerifiedClaims {
                sub: Some("user_123".to_string()),
                iss: Some("https://planefs.example.com".to_string()),
                exp: Some(now - 120),
                email: None,
                role: None,
            },
            &enc_key,
        )
        .unwrap();

        assert!(matches!(
            verifier.verify_bearer(&expired_token).await,
            Err(AuthError::InvalidToken(_))
        ));
    }
}
