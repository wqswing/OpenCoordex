//! Enterprise IdP authentication for the public gateway surface.
//!
//! This module provides the [`AuthConfig`] loader and the JWT verification used
//! to protect `/v1/chat`, `/v1/intent` and `/v1/webhook`. It deliberately does
//! NOT create local user tables, session stores, or password logins: identity
//! always comes from the customer's own IdP (OIDC / SAML-bridged-to-OIDC /
//! LDAP-bridged-to-OIDC). See `docs/gateway-auth.md` for operator docs.
//!
//! Modes:
//! - [`AuthMode::Disabled`]: explicit opt-out, no token required. Local dev and
//!   tests only. Must be set explicitly; it is never the implicit default.
//! - [`AuthMode::Hmac`]: Bearer JWT verified with a static secret (HS256).
//!   Tests and local development only.
//! - [`AuthMode::Jwks`]: production mode. Bearer OIDC JWT verified against the
//!   enterprise IdP's JWKS endpoint (signature, `exp`, `iss`, `aud`).
//!
//! Failure semantics (never fail open):
//! - Missing or illegal configuration ([`AuthConfig::from_env`]) returns an
//!   error so startup aborts instead of serving unauthenticated traffic.
//! - A missing/invalid Bearer token maps to `401`.
//! - A configuration/infrastructure problem that makes verification impossible
//!   (unreachable JWKS endpoint, broken JWK material, unconfigured secret)
//!   maps to `503` with the reason in the body.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    extract::State,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use secrecy::{ExposeSecret, Secret};
use serde::Deserialize;
use tokio::sync::RwLock;

use crate::server::AppState;

/// How long fetched JWKS documents are cached before re-fetch.
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Environment variable selecting the auth mode (`disabled` | `hmac` | `jwks`).
pub const ENV_AUTH_MODE: &str = "GATEWAY_AUTH_MODE";
/// Static secret for `hmac` mode.
pub const ENV_AUTH_HMAC_SECRET: &str = "GATEWAY_AUTH_HMAC_SECRET";
/// JWKS document URL for `jwks` mode.
pub const ENV_AUTH_JWKS_URL: &str = "GATEWAY_AUTH_JWKS_URL";
/// Expected token issuer (`iss` claim). Required for `jwks`, optional for `hmac`.
pub const ENV_AUTH_ISSUER: &str = "GATEWAY_AUTH_ISSUER";
/// Expected token audience (`aud` claim). Required for `jwks`, optional for `hmac`.
pub const ENV_AUTH_AUDIENCE: &str = "GATEWAY_AUTH_AUDIENCE";
/// Optional TOML config file with the same keys (lowercase, without prefix).
pub const ENV_AUTH_CONFIG_FILE: &str = "GATEWAY_AUTH_CONFIG_FILE";

// =============================================================================
// Configuration
// =============================================================================

/// Gateway authentication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// No authentication. Explicit opt-out for local dev/tests only.
    Disabled,
    /// Bearer JWT verified with a static HMAC secret. Tests/local only.
    Hmac,
    /// Bearer OIDC JWT verified against an enterprise IdP JWKS endpoint.
    Jwks,
}

impl AuthMode {
    /// Parse a mode name (case-insensitive, surrounding whitespace ignored).
    pub fn parse(s: &str) -> Result<Self, AuthConfigError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(Self::Disabled),
            "hmac" => Ok(Self::Hmac),
            "jwks" => Ok(Self::Jwks),
            other => Err(AuthConfigError::Invalid(format!(
                "{ENV_AUTH_MODE} has illegal value '{other}' (expected disabled|hmac|jwks)"
            ))),
        }
    }
}

impl std::fmt::Display for AuthMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "disabled"),
            Self::Hmac => write!(f, "hmac"),
            Self::Jwks => write!(f, "jwks"),
        }
    }
}

/// Error loading [`AuthConfig`]. Any variant must abort startup, never be
/// swallowed into an open default.
#[derive(Debug, Clone)]
pub enum AuthConfigError {
    /// A required variable/key is missing.
    Missing(String),
    /// A value is present but illegal.
    Invalid(String),
    /// The config file cannot be read or parsed.
    File(String),
}

impl std::fmt::Display for AuthConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(msg) => write!(f, "gateway auth misconfigured, missing: {msg}"),
            Self::Invalid(msg) => write!(f, "gateway auth misconfigured, invalid: {msg}"),
            Self::File(msg) => write!(f, "gateway auth config file error: {msg}"),
        }
    }
}

impl std::error::Error for AuthConfigError {}

/// File-backed form of the auth settings (TOML), merged under env vars.
#[derive(Debug, Deserialize, Default)]
struct AuthFileConfig {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    hmac_secret: Option<String>,
    #[serde(default)]
    jwks_url: Option<String>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    audience: Option<String>,
}

/// Gateway authentication configuration.
///
/// Load with [`AuthConfig::from_env`] (reads `GATEWAY_AUTH_CONFIG_FILE` first,
/// then `GATEWAY_AUTH_*` environment variables which take precedence).
/// Missing or illegal settings return [`AuthConfigError`] so the caller fails
/// startup instead of serving traffic without authentication.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Active mode.
    pub mode: AuthMode,
    /// Static HMAC secret (`hmac` mode).
    pub hmac_secret: Option<Secret<String>>,
    /// JWKS document URL (`jwks` mode).
    pub jwks_url: Option<String>,
    /// Expected `iss` claim (`jwks` required, `hmac` optional).
    pub issuer: Option<String>,
    /// Expected `aud` claim (`jwks` required, `hmac` optional).
    pub audience: Option<String>,
    pub(crate) jwks_cache: Arc<RwLock<Option<JwksCache>>>,
}

impl AuthConfig {
    /// Explicitly unauthenticated config for local dev and tests.
    pub fn disabled() -> Self {
        Self {
            mode: AuthMode::Disabled,
            hmac_secret: None,
            jwks_url: None,
            issuer: None,
            audience: None,
            jwks_cache: Arc::new(RwLock::new(None)),
        }
    }

    /// HMAC config with a static secret.
    pub fn hmac(secret: impl Into<String>) -> Self {
        Self {
            mode: AuthMode::Hmac,
            hmac_secret: Some(Secret::new(secret.into())),
            jwks_url: None,
            issuer: None,
            audience: None,
            jwks_cache: Arc::new(RwLock::new(None)),
        }
    }

    /// JWKS config pointing at an enterprise IdP.
    pub fn jwks(
        jwks_url: impl Into<String>,
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self {
            mode: AuthMode::Jwks,
            hmac_secret: None,
            jwks_url: Some(jwks_url.into()),
            issuer: Some(issuer.into()),
            audience: Some(audience.into()),
            jwks_cache: Arc::new(RwLock::new(None)),
        }
    }

    /// Load from `GATEWAY_AUTH_CONFIG_FILE` (optional TOML) merged with
    /// `GATEWAY_AUTH_*` environment variables (which win on conflict).
    ///
    /// # Errors
    /// Returns [`AuthConfigError`] when the mode is missing/illegal or when a
    /// mode-required setting is absent. Callers must treat this as fatal.
    pub fn from_env() -> Result<Self, AuthConfigError> {
        let mut vars: HashMap<String, String> = HashMap::new();

        if let Ok(path) = std::env::var(ENV_AUTH_CONFIG_FILE) {
            let path = path.trim();
            if !path.is_empty() {
                let content = std::fs::read_to_string(path)
                    .map_err(|e| AuthConfigError::File(format!("cannot read {path}: {e}")))?;
                let file_cfg: AuthFileConfig = toml::from_str(&content)
                    .map_err(|e| AuthConfigError::File(format!("cannot parse {path}: {e}")))?;
                if let Some(v) = file_cfg.mode {
                    vars.insert(ENV_AUTH_MODE.to_string(), v);
                }
                if let Some(v) = file_cfg.hmac_secret {
                    vars.insert(ENV_AUTH_HMAC_SECRET.to_string(), v);
                }
                if let Some(v) = file_cfg.jwks_url {
                    vars.insert(ENV_AUTH_JWKS_URL.to_string(), v);
                }
                if let Some(v) = file_cfg.issuer {
                    vars.insert(ENV_AUTH_ISSUER.to_string(), v);
                }
                if let Some(v) = file_cfg.audience {
                    vars.insert(ENV_AUTH_AUDIENCE.to_string(), v);
                }
            }
        }

        for key in [
            ENV_AUTH_MODE,
            ENV_AUTH_HMAC_SECRET,
            ENV_AUTH_JWKS_URL,
            ENV_AUTH_ISSUER,
            ENV_AUTH_AUDIENCE,
        ] {
            if let Ok(v) = std::env::var(key) {
                if !v.trim().is_empty() {
                    vars.insert(key.to_string(), v);
                }
            }
        }

        Self::from_map(&vars)
    }

    /// Build from an explicit key/value map (keys are the `GATEWAY_AUTH_*`
    /// names). [`AuthConfig::from_env`] delegates to this; tests use it
    /// directly to avoid mutating the process environment.
    ///
    /// # Errors
    /// Missing mode, illegal mode, or absent mode-required settings.
    pub fn from_map(vars: &HashMap<String, String>) -> Result<Self, AuthConfigError> {
        let get = |key: &str| {
            vars.get(key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let mode_raw = get(ENV_AUTH_MODE).ok_or_else(|| {
            AuthConfigError::Missing(format!(
                "{ENV_AUTH_MODE} (expected disabled|hmac|jwks); refusing to start without explicit auth mode"
            ))
        })?;
        let mode = AuthMode::parse(&mode_raw)?;
        let mut cfg = match mode {
            AuthMode::Disabled => Self::disabled(),
            AuthMode::Hmac => {
                let secret = get(ENV_AUTH_HMAC_SECRET).ok_or_else(|| {
                    AuthConfigError::Missing(format!(
                        "{ENV_AUTH_HMAC_SECRET} (required for {ENV_AUTH_MODE}=hmac)"
                    ))
                })?;
                Self {
                    mode,
                    hmac_secret: Some(Secret::new(secret)),
                    jwks_url: None,
                    issuer: get(ENV_AUTH_ISSUER),
                    audience: get(ENV_AUTH_AUDIENCE),
                    jwks_cache: Arc::new(RwLock::new(None)),
                }
            }
            AuthMode::Jwks => {
                let jwks_url = get(ENV_AUTH_JWKS_URL).ok_or_else(|| {
                    AuthConfigError::Missing(format!(
                        "{ENV_AUTH_JWKS_URL} (required for {ENV_AUTH_MODE}=jwks)"
                    ))
                })?;
                let issuer = get(ENV_AUTH_ISSUER).ok_or_else(|| {
                    AuthConfigError::Missing(format!(
                        "{ENV_AUTH_ISSUER} (required for {ENV_AUTH_MODE}=jwks)"
                    ))
                })?;
                let audience = get(ENV_AUTH_AUDIENCE).ok_or_else(|| {
                    AuthConfigError::Missing(format!(
                        "{ENV_AUTH_AUDIENCE} (required for {ENV_AUTH_MODE}=jwks)"
                    ))
                })?;
                Self {
                    mode,
                    hmac_secret: None,
                    jwks_url: Some(jwks_url),
                    issuer: Some(issuer),
                    audience: Some(audience),
                    jwks_cache: Arc::new(RwLock::new(None)),
                }
            }
        };
        // Normalize whitespace on optional filters.
        if let Some(i) = cfg.issuer.as_ref().filter(|s| s.trim().is_empty()) {
            let _ = i;
            cfg.issuer = None;
        }
        if let Some(a) = cfg.audience.as_ref().filter(|s| s.trim().is_empty()) {
            let _ = a;
            cfg.audience = None;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Re-check invariants (also enforced by [`AuthConfig::from_map`]).
    /// [`crate::server::GatewayServer::run`] calls this before binding so an
    /// invalid config aborts startup.
    ///
    /// # Errors
    /// Empty HMAC secret, missing/invalid JWKS settings.
    pub fn validate(&self) -> Result<(), AuthConfigError> {
        match self.mode {
            AuthMode::Disabled => Ok(()),
            AuthMode::Hmac => match &self.hmac_secret {
                Some(s) if !s.expose_secret().trim().is_empty() => Ok(()),
                _ => Err(AuthConfigError::Invalid(
                    "hmac mode requires a non-empty hmac_secret".to_string(),
                )),
            },
            AuthMode::Jwks => {
                let url = self.jwks_url.as_deref().filter(|s| !s.trim().is_empty());
                let issuer = self.issuer.as_deref().filter(|s| !s.trim().is_empty());
                let audience = self.audience.as_deref().filter(|s| !s.trim().is_empty());
                let url = url.ok_or_else(|| {
                    AuthConfigError::Invalid("jwks mode requires a non-empty jwks_url".to_string())
                })?;
                if url::Url::parse(url).is_err() {
                    return Err(AuthConfigError::Invalid(format!(
                        "jwks_url is not a valid URL: '{url}'"
                    )));
                }
                if issuer.is_none() {
                    return Err(AuthConfigError::Invalid(
                        "jwks mode requires a non-empty issuer".to_string(),
                    ));
                }
                if audience.is_none() {
                    return Err(AuthConfigError::Invalid(
                        "jwks mode requires a non-empty audience".to_string(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Verify a raw Bearer token and map its claims to an [`AuthUser`].
    ///
    /// # Errors
    /// - [`AuthError::Invalid`]: token is missing claims, expired, wrongly
    ///   signed, or otherwise unacceptable (caller maps to `401`).
    /// - [`AuthError::Misconfigured`]: verification is impossible due to
    ///   server/IdP configuration or infrastructure (caller maps to `503`).
    pub async fn verify_token(&self, token: &str) -> Result<AuthUser, AuthError> {
        if token.trim().is_empty() {
            return Err(AuthError::Invalid("empty bearer token".to_string()));
        }
        match self.mode {
            AuthMode::Disabled => Err(AuthError::Invalid(
                "gateway auth is disabled; no token is expected".to_string(),
            )),
            AuthMode::Hmac => self.verify_hmac(token),
            AuthMode::Jwks => self.verify_jwks(token).await,
        }
    }

    /// Verify with the static HMAC secret.
    fn verify_hmac(&self, token: &str) -> Result<AuthUser, AuthError> {
        let secret = self
            .hmac_secret
            .as_ref()
            .filter(|s| !s.expose_secret().trim().is_empty())
            .ok_or_else(|| AuthError::Misconfigured("hmac_secret is not configured".to_string()))?;
        let mut validation = Validation::new(Algorithm::HS256);
        if let Some(iss) = self.issuer.as_deref().filter(|s| !s.is_empty()) {
            validation.set_issuer(&[iss]);
        }
        // `aud` is checked manually below (string and array forms); the
        // library would reject any aud-bearing token when unconfigured.
        validation.validate_aud = false;
        let key = DecodingKey::from_secret(secret.expose_secret().as_bytes());
        let data = decode::<GatewayClaims>(token, &key, &validation)
            .map_err(|e| AuthError::Invalid(format!("HMAC token rejected: {e}")))?;
        self.finish(data.claims)
    }

    /// Verify an OIDC JWT against the enterprise IdP JWKS endpoint.
    async fn verify_jwks(&self, token: &str) -> Result<AuthUser, AuthError> {
        let (jwks_url, issuer, audience) = match (
            self.jwks_url.as_deref(),
            self.issuer.as_deref(),
            self.audience.as_deref(),
        ) {
            (Some(u), Some(i), Some(a))
                if !u.trim().is_empty() && !i.trim().is_empty() && !a.trim().is_empty() =>
            {
                (u, i, a)
            }
            _ => {
                return Err(AuthError::Misconfigured(
                    "jwks_url/issuer/audience are not configured".to_string(),
                ));
            }
        };

        let header = decode_header(token)
            .map_err(|e| AuthError::Invalid(format!("invalid token header: {e}")))?;
        let kid = header
            .kid
            .clone()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| AuthError::Invalid("token header is missing kid".to_string()))?;
        match header.alg {
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => {}
            Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => {}
            other => {
                return Err(AuthError::Invalid(format!(
                    "unsupported JWT alg {other:?} for jwks mode"
                )));
            }
        }

        let entry = self.jwks_entry(jwks_url, &kid).await?;
        let key = entry.decoding_key(header.alg)?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[issuer]);
        // `aud` is checked manually below (string and array forms); the
        // library would reject any aud-bearing token when unconfigured.
        validation.validate_aud = false;
        let data = decode::<GatewayClaims>(token, &key, &validation)
            .map_err(|e| AuthError::Invalid(format!("JWKS token rejected: {e}")))?;
        let claims = data.claims;
        if !claims.audience_matches(audience) {
            return Err(AuthError::Invalid(format!(
                "token audience does not include '{audience}'"
            )));
        }
        Ok(AuthUser::from_claims(claims.user_id()?, claims.roles()))
    }

    /// Shared tail of verification: enforce `sub`, enforce optional `aud`
    /// filter (HMAC path), map roles.
    fn finish(&self, claims: GatewayClaims) -> Result<AuthUser, AuthError> {
        if let Some(expected) = self.audience.as_deref().filter(|s| !s.is_empty()) {
            if !claims.audience_matches(expected) {
                return Err(AuthError::Invalid(format!(
                    "token audience does not include '{expected}'"
                )));
            }
        }
        Ok(AuthUser::from_claims(claims.user_id()?, claims.roles()))
    }

    /// Resolve the [`JwkEntry`] for `kid`, refreshing the cached JWKS document
    /// when the cache is stale or the `kid` is unknown.
    async fn jwks_entry(&self, jwks_url: &str, kid: &str) -> Result<JwkEntry, AuthError> {
        {
            let cache = self.jwks_cache.read().await;
            if let Some(doc) = cache.as_ref() {
                if doc.fetched_at.elapsed() < JWKS_CACHE_TTL {
                    if let Some(entry) = doc.keys.get(kid) {
                        return Ok(entry.clone());
                    }
                    // Fresh cache but unknown kid: fall through to one refresh.
                }
            }
        }

        let keys = fetch_jwks(jwks_url)
            .await
            .map_err(AuthError::Misconfigured)?;
        let entry = keys.get(kid).cloned().ok_or_else(|| {
            AuthError::Invalid(format!("token kid '{kid}' is not published by the IdP"))
        })?;
        {
            let mut cache = self.jwks_cache.write().await;
            *cache = Some(JwksCache {
                fetched_at: Instant::now(),
                keys,
            });
        }
        Ok(entry)
    }
}

// =============================================================================
// Claims and roles mapping
// =============================================================================

/// Keycloak-style `realm_access` wrapper.
#[derive(Debug, Clone, Deserialize)]
pub struct RealmAccess {
    /// Roles nested under `realm_access`.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// The `aud` claim can be a single string or an array (both per OIDC Core).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ClaimAud {
    /// Single audience value.
    One(String),
    /// Multiple audience values.
    Many(Vec<String>),
}

/// JWT claims consumed by the gateway.
///
/// `exp` is mandatory and enforced by `jsonwebtoken` (missing or expired
/// tokens are rejected). Roles are resolved with the priority
/// `roles` > `realm_access.roles` (Keycloak) > `groups` (Auth0/Entra ID style);
/// see `docs/gateway-auth.md`.
#[derive(Debug, Clone, Deserialize)]
pub struct GatewayClaims {
    /// Subject: stable enterprise user id (e.g. IdP `sub`).
    #[serde(default)]
    pub sub: String,
    /// Issuer, checked against the configured value.
    #[serde(default)]
    pub iss: Option<String>,
    /// Audience, checked against the configured value.
    #[serde(default)]
    pub aud: Option<ClaimAud>,
    /// Direct roles claim.
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    /// Keycloak `realm_access.roles`.
    #[serde(default)]
    pub realm_access: Option<RealmAccess>,
    /// Group memberships (used as roles by several IdPs).
    #[serde(default)]
    pub groups: Option<Vec<String>>,
}

impl GatewayClaims {
    /// Resolve roles with priority `roles` > `realm_access.roles` > `groups`.
    /// Values are trimmed, empties dropped, duplicates removed (order kept).
    pub fn roles(&self) -> Vec<String> {
        let pick = |v: &Vec<String>| {
            let out: Vec<String> = v
                .iter()
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty())
                .collect();
            if out.is_empty() {
                None
            } else {
                Some(out)
            }
        };
        let mut roles = self
            .roles
            .as_ref()
            .and_then(pick)
            .or_else(|| self.realm_access.as_ref().and_then(|ra| pick(&ra.roles)))
            .or_else(|| self.groups.as_ref().and_then(pick))
            .unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        roles.retain(|r| seen.insert(r.clone()));
        roles
    }

    /// Whether `aud` contains the expected audience.
    pub fn audience_matches(&self, expected: &str) -> bool {
        match &self.aud {
            None => false,
            Some(ClaimAud::One(a)) => a.trim() == expected,
            Some(ClaimAud::Many(list)) => list.iter().any(|a| a.trim() == expected),
        }
    }

    /// Validated subject.
    fn user_id(&self) -> Result<String, AuthError> {
        let id = self.sub.trim().to_string();
        if id.is_empty() {
            return Err(AuthError::Invalid(
                "token is missing the sub claim".to_string(),
            ));
        }
        Ok(id)
    }
}

// =============================================================================
// Authenticated principal
// =============================================================================

/// Authenticated enterprise principal extracted from a verified JWT.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AuthUser {
    /// Enterprise user id (`sub` claim).
    pub user_id: String,
    /// Roles mapped from the token (`roles` / `realm_access.roles` / `groups`).
    pub roles: Vec<String>,
    /// True when roles contain `admin` or `superuser`.
    pub is_admin: bool,
}

impl AuthUser {
    /// Build from a validated subject and role list.
    pub fn from_claims(user_id: String, roles: Vec<String>) -> Self {
        let is_admin = roles.iter().any(|r| r == "admin" || r == "superuser");
        Self {
            user_id,
            roles,
            is_admin,
        }
    }

    /// Convert to the workspace RBAC type for downstream handlers.
    pub fn to_user_roles(&self) -> multi_agent_governance::rbac::UserRoles {
        multi_agent_governance::rbac::UserRoles {
            user_id: self.user_id.clone(),
            roles: self.roles.clone(),
            is_admin: self.is_admin,
        }
    }

    /// Convert to the workspace user-context type for downstream handlers.
    pub fn to_user_context(&self) -> multi_agent_governance::rbac::UserContext {
        multi_agent_governance::rbac::UserContext {
            user_id: self.user_id.clone(),
            roles: self.roles.clone(),
            permissions: self.roles.clone(),
            session_id: None,
        }
    }
}

/// Verification failure.
#[derive(Debug, Clone)]
pub enum AuthError {
    /// Token is unacceptable (expired, wrong signature, wrong iss/aud, ...).
    /// Always maps to `401`.
    Invalid(String),
    /// Verification is impossible (unconfigured secret, unreachable/broken
    /// JWKS, ...). Always maps to `503` with the reason exposed.
    Misconfigured(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(msg) => write!(f, "invalid token: {msg}"),
            Self::Misconfigured(msg) => write!(f, "auth misconfigured: {msg}"),
        }
    }
}

impl std::error::Error for AuthError {}

// =============================================================================
// JWKS fetching
// =============================================================================

/// Cached JWKS document.
#[derive(Debug)]
pub(crate) struct JwksCache {
    fetched_at: Instant,
    keys: HashMap<String, JwkEntry>,
}

/// Single JWK entry (only the fields the gateway needs).
#[derive(Debug, Clone, Deserialize)]
struct JwkEntry {
    #[serde(default)]
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    // RSA components (base64url).
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    // Symmetric key material (base64url).
    #[serde(default)]
    k: Option<String>,
}

impl JwkEntry {
    /// Build a `jsonwebtoken` decoding key for this entry.
    fn decoding_key(&self, alg: Algorithm) -> Result<DecodingKey, AuthError> {
        match self.kty.as_str() {
            "RSA" => {
                if !matches!(alg, Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512) {
                    return Err(AuthError::Invalid(format!(
                        "RSA key cannot verify alg {alg:?}"
                    )));
                }
                let (n, e) = match (self.n.as_deref(), self.e.as_deref()) {
                    (Some(n), Some(e)) if !n.is_empty() && !e.is_empty() => (n, e),
                    _ => {
                        return Err(AuthError::Misconfigured(
                            "RSA JWK entry is missing n/e components".to_string(),
                        ));
                    }
                };
                DecodingKey::from_rsa_components(n, e)
                    .map_err(|e| AuthError::Misconfigured(format!("broken RSA JWK: {e}")))
            }
            "oct" => {
                if !matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
                    return Err(AuthError::Invalid(format!(
                        "oct key cannot verify alg {alg:?}"
                    )));
                }
                let k = self.k.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
                    AuthError::Misconfigured("oct JWK entry is missing k".to_string())
                })?;
                use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
                let secret = URL_SAFE_NO_PAD.decode(k).map_err(|e| {
                    AuthError::Misconfigured(format!("oct JWK k is not base64url: {e}"))
                })?;
                Ok(DecodingKey::from_secret(&secret))
            }
            other => Err(AuthError::Invalid(format!("unsupported JWK kty '{other}'"))),
        }
    }
}

/// JWKS document shape served by OIDC IdPs.
#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

/// Fetch and index a JWKS document by `kid`.
async fn fetch_jwks(url: &str) -> Result<HashMap<String, JwkEntry>, String> {
    let resp = reqwest::Client::new()
        .get(url)
        .send()
        .await
        .map_err(|e| format!("cannot reach JWKS endpoint: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("JWKS endpoint returned {}", resp.status()));
    }
    let doc: JwksDocument = resp
        .json()
        .await
        .map_err(|e| format!("JWKS document is not valid JSON: {e}"))?;
    let mut keys = HashMap::new();
    for entry in doc.keys {
        if let Some(kid) = entry.kid.clone().filter(|k| !k.trim().is_empty()) {
            keys.insert(kid, entry);
        }
    }
    if keys.is_empty() {
        return Err("JWKS document contains no usable keys".to_string());
    }
    Ok(keys)
}

// =============================================================================
// Middleware
// =============================================================================

/// Extract a raw Bearer token from the `Authorization` header.
fn extract_bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = value.strip_prefix("Bearer ")?;
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    Some(token.to_string())
}

fn auth_failure(status: StatusCode, error: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": error, "message": message })),
    )
        .into_response()
}

/// Enterprise auth middleware for the public gateway routes.
///
/// - `Disabled` mode passes requests through.
/// - A config load failure ([`AppState::auth_init_error]`) returns `503`.
/// - Missing/invalid tokens return `401`; verification infrastructure
///   failures return `503`. Verified principals are inserted as
///   [`AuthUser`], [`multi_agent_governance::rbac::UserRoles`] and
///   [`multi_agent_governance::rbac::UserContext`] extensions.
pub(crate) async fn gateway_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if let Some(reason) = state.auth_init_error.as_deref() {
        return auth_failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_misconfigured",
            &format!("gateway auth misconfigured: {reason}"),
        );
    }
    if state.auth_config.mode == AuthMode::Disabled {
        return next.run(req).await;
    }
    let token = match extract_bearer(req.headers()) {
        Some(t) => t,
        None => {
            return auth_failure(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing or invalid authorization header (expected 'Bearer <jwt>')",
            );
        }
    };
    match state.auth_config.verify_token(&token).await {
        Ok(user) => {
            let mut req = req;
            req.extensions_mut().insert(user.clone());
            req.extensions_mut().insert(user.to_user_roles());
            req.extensions_mut().insert(user.to_user_context());
            next.run(req).await
        }
        Err(AuthError::Misconfigured(reason)) => auth_failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_misconfigured",
            &format!("cannot verify token: {reason}"),
        ),
        Err(AuthError::Invalid(reason)) => auth_failure(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            &format!("invalid token: {reason}"),
        ),
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    /// Serializes process-environment mutation. All tests that call
    /// `std::env::set_var/remove_var` must hold this lock.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn hmac_token(
        secret: &str,
        sub: &str,
        roles: Option<Vec<&str>>,
        realm_roles: Option<Vec<&str>>,
        groups: Option<Vec<&str>>,
        aud: Option<serde_json::Value>,
        exp_offset_secs: i64,
    ) -> String {
        let now = chrono::Utc::now().timestamp();
        let mut claims = serde_json::json!({
            "sub": sub,
            "iss": "test-issuer",
            "exp": now + exp_offset_secs,
        });
        if let Some(r) = roles {
            claims["roles"] = serde_json::json!(r);
        }
        if let Some(r) = realm_roles {
            claims["realm_access"] = serde_json::json!({ "roles": r });
        }
        if let Some(g) = groups {
            claims["groups"] = serde_json::json!(g);
        }
        if let Some(a) = aud {
            claims["aud"] = a;
        }
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("mint test token")
    }

    // ---- config loading ----------------------------------------------------

    #[test]
    fn test_from_map_missing_mode_fails() {
        let cfg = AuthConfig::from_map(&vars(&[]));
        assert!(matches!(cfg, Err(AuthConfigError::Missing(_))));
    }

    #[test]
    fn test_from_map_illegal_mode_fails() {
        let cfg = AuthConfig::from_map(&vars(&[(ENV_AUTH_MODE, "oauth2")]));
        assert!(matches!(cfg, Err(AuthConfigError::Invalid(_))));
    }

    #[test]
    fn test_from_map_hmac_requires_secret() {
        let cfg = AuthConfig::from_map(&vars(&[(ENV_AUTH_MODE, "hmac")]));
        assert!(matches!(cfg, Err(AuthConfigError::Missing(_))));
    }

    #[test]
    fn test_from_map_jwks_requires_url_issuer_audience() {
        let base = vec![(ENV_AUTH_MODE, "jwks")];
        assert!(matches!(
            AuthConfig::from_map(&vars(&base)),
            Err(AuthConfigError::Missing(_))
        ));
        let mut m = vars(&base);
        m.insert(
            ENV_AUTH_JWKS_URL.to_string(),
            "https://idp.example/jwks".to_string(),
        );
        assert!(matches!(
            AuthConfig::from_map(&m),
            Err(AuthConfigError::Missing(_))
        ));
        m.insert(
            ENV_AUTH_ISSUER.to_string(),
            "https://idp.example".to_string(),
        );
        assert!(matches!(
            AuthConfig::from_map(&m),
            Err(AuthConfigError::Missing(_))
        ));
        m.insert(ENV_AUTH_AUDIENCE.to_string(), "gateway".to_string());
        assert!(AuthConfig::from_map(&m).is_ok());
    }

    #[test]
    fn test_from_map_jwks_rejects_bad_url() {
        let cfg = AuthConfig::from_map(&vars(&[
            (ENV_AUTH_MODE, "jwks"),
            (ENV_AUTH_JWKS_URL, "not a url"),
            (ENV_AUTH_ISSUER, "https://idp.example"),
            (ENV_AUTH_AUDIENCE, "gateway"),
        ]));
        assert!(matches!(cfg, Err(AuthConfigError::Invalid(_))));
    }

    #[test]
    fn test_hmac_empty_secret_fails_validation() {
        assert!(AuthConfig::hmac("").validate().is_err());
        assert!(AuthConfig::hmac("s3cret").validate().is_ok());
    }

    #[test]
    fn test_from_env_missing_mode_is_fatal() {
        let _guard = ENV_LOCK.lock().unwrap();
        let saved: Vec<(&str, Option<String>)> = [
            ENV_AUTH_MODE,
            ENV_AUTH_HMAC_SECRET,
            ENV_AUTH_JWKS_URL,
            ENV_AUTH_ISSUER,
            ENV_AUTH_AUDIENCE,
            ENV_AUTH_CONFIG_FILE,
        ]
        .iter()
        .map(|k| (*k, std::env::var(k).ok()))
        .collect();
        for key in [
            ENV_AUTH_MODE,
            ENV_AUTH_HMAC_SECRET,
            ENV_AUTH_JWKS_URL,
            ENV_AUTH_ISSUER,
            ENV_AUTH_AUDIENCE,
            ENV_AUTH_CONFIG_FILE,
        ] {
            std::env::remove_var(key);
        }
        let result = AuthConfig::from_env();
        for (k, v) in saved {
            if let Some(val) = v {
                std::env::set_var(k, val);
            }
        }
        assert!(matches!(result, Err(AuthConfigError::Missing(_))));
    }

    #[test]
    fn test_from_env_illegal_mode_is_fatal() {
        let _guard = ENV_LOCK.lock().unwrap();
        let saved_mode = std::env::var(ENV_AUTH_MODE).ok();
        let saved_file = std::env::var(ENV_AUTH_CONFIG_FILE).ok();
        std::env::remove_var(ENV_AUTH_CONFIG_FILE);
        std::env::set_var(ENV_AUTH_MODE, "banana");
        let result = AuthConfig::from_env();
        match saved_mode {
            Some(v) => std::env::set_var(ENV_AUTH_MODE, v),
            None => std::env::remove_var(ENV_AUTH_MODE),
        }
        if let Some(v) = saved_file {
            std::env::set_var(ENV_AUTH_CONFIG_FILE, v);
        }
        assert!(matches!(result, Err(AuthConfigError::Invalid(_))));
    }

    // ---- HMAC verification ---------------------------------------------------

    #[tokio::test]
    async fn test_hmac_valid_token_maps_roles() {
        let cfg = AuthConfig::hmac("test-secret");
        let token = hmac_token(
            "test-secret",
            "alice",
            Some(vec!["admin", "analyst", "admin"]),
            None,
            None,
            None,
            3600,
        );
        let user = cfg.verify_token(&token).await.expect("valid token");
        assert_eq!(user.user_id, "alice");
        assert_eq!(user.roles, vec!["admin", "analyst"]);
        assert!(user.is_admin);
    }

    #[tokio::test]
    async fn test_hmac_realm_access_and_groups_mapping() {
        let cfg = AuthConfig::hmac("test-secret");
        let keycloak = hmac_token(
            "test-secret",
            "bob",
            None,
            Some(vec!["viewer"]),
            Some(vec!["ignored-group"]),
            None,
            3600,
        );
        let user = cfg.verify_token(&keycloak).await.expect("valid token");
        assert_eq!(user.roles, vec!["viewer"]);
        assert!(!user.is_admin);

        let grouped = hmac_token(
            "test-secret",
            "carol",
            None,
            None,
            Some(vec!["superuser"]),
            None,
            3600,
        );
        let user = cfg.verify_token(&grouped).await.expect("valid token");
        assert_eq!(user.roles, vec!["superuser"]);
        assert!(user.is_admin);
    }

    #[tokio::test]
    async fn test_hmac_expired_token_is_invalid() {
        let cfg = AuthConfig::hmac("test-secret");
        // Library leeway is 60s; go well past it.
        let token = hmac_token(
            "test-secret",
            "alice",
            Some(vec!["admin"]),
            None,
            None,
            None,
            -120,
        );
        assert!(matches!(
            cfg.verify_token(&token).await,
            Err(AuthError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn test_hmac_wrong_secret_is_invalid() {
        let cfg = AuthConfig::hmac("correct-secret");
        let token = hmac_token(
            "other-secret",
            "alice",
            Some(vec!["admin"]),
            None,
            None,
            None,
            3600,
        );
        assert!(matches!(
            cfg.verify_token(&token).await,
            Err(AuthError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn test_hmac_garbage_is_invalid() {
        let cfg = AuthConfig::hmac("test-secret");
        for bad in ["", "   ", "not-a-jwt", "a.b.c"] {
            assert!(
                matches!(cfg.verify_token(bad).await, Err(AuthError::Invalid(_))),
                "expected Invalid for {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_hmac_issuer_audience_filters() {
        let mut cfg = AuthConfig::hmac("test-secret");
        cfg.issuer = Some("https://idp.example".to_string());
        cfg.audience = Some("gateway".to_string());

        // Token carries iss=test-issuer, no aud -> both filters reject.
        let token = hmac_token(
            "test-secret",
            "alice",
            Some(vec!["admin"]),
            None,
            None,
            None,
            3600,
        );
        assert!(matches!(
            cfg.verify_token(&token).await,
            Err(AuthError::Invalid(_))
        ));

        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "sub": "alice",
            "iss": "https://idp.example",
            "aud": ["gateway", "other"],
            "roles": ["admin"],
            "exp": now + 3600,
        });
        let token = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret("test-secret".as_bytes()),
        )
        .unwrap();
        let user = cfg.verify_token(&token).await.expect("valid token");
        assert_eq!(user.user_id, "alice");
    }

    #[tokio::test]
    async fn test_hmac_missing_secret_is_misconfigured() {
        let mut cfg = AuthConfig::hmac("test-secret");
        cfg.hmac_secret = None;
        let token = hmac_token(
            "test-secret",
            "alice",
            Some(vec!["admin"]),
            None,
            None,
            None,
            3600,
        );
        assert!(matches!(
            cfg.verify_token(&token).await,
            Err(AuthError::Misconfigured(_))
        ));
    }

    // ---- JWKS verification ---------------------------------------------------

    /// Serve one JWKS document on loopback; returns the URL.
    async fn serve_jwks(doc: serde_json::Value) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let body = serde_json::to_string(&doc).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}/jwks")
    }

    fn oct_jwks(secret: &str, kid: &str) -> serde_json::Value {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        serde_json::json!({
            "keys": [{
                "kty": "oct",
                "kid": kid,
                "k": URL_SAFE_NO_PAD.encode(secret.as_bytes()),
            }]
        })
    }

    fn oct_token(secret: &str, kid: &str, sub: &str, aud: &str, exp_offset: i64) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "sub": sub,
            "iss": "https://idp.example",
            "aud": aud,
            "roles": ["analyst"],
            "exp": now + exp_offset,
        });
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(kid.to_string());
        encode(
            &header,
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_jwks_oct_roundtrip() {
        let url = serve_jwks(oct_jwks("jwks-secret", "sym-1")).await;
        let cfg = AuthConfig::jwks(&url, "https://idp.example", "gateway");
        let token = oct_token("jwks-secret", "sym-1", "dave", "gateway", 3600);
        let user = cfg.verify_token(&token).await.expect("valid token");
        assert_eq!(user.user_id, "dave");
        assert_eq!(user.roles, vec!["analyst"]);
        assert!(!user.is_admin);
    }

    #[tokio::test]
    async fn test_jwks_unknown_kid_is_invalid() {
        let url = serve_jwks(oct_jwks("jwks-secret", "sym-1")).await;
        let cfg = AuthConfig::jwks(&url, "https://idp.example", "gateway");
        let token = oct_token("jwks-secret", "sym-9", "dave", "gateway", 3600);
        assert!(matches!(
            cfg.verify_token(&token).await,
            Err(AuthError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn test_jwks_wrong_audience_is_invalid() {
        let url = serve_jwks(oct_jwks("jwks-secret", "sym-1")).await;
        let cfg = AuthConfig::jwks(&url, "https://idp.example", "gateway");
        let token = oct_token("jwks-secret", "sym-1", "dave", "other-app", 3600);
        assert!(matches!(
            cfg.verify_token(&token).await,
            Err(AuthError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn test_jwks_expired_is_invalid() {
        let url = serve_jwks(oct_jwks("jwks-secret", "sym-1")).await;
        let cfg = AuthConfig::jwks(&url, "https://idp.example", "gateway");
        let token = oct_token("jwks-secret", "sym-1", "dave", "gateway", -120);
        assert!(matches!(
            cfg.verify_token(&token).await,
            Err(AuthError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn test_jwks_unreachable_is_misconfigured() {
        // Port 9 (discard) on loopback refuses connections: fast failure.
        let cfg = AuthConfig::jwks("http://127.0.0.1:9/jwks", "https://idp.example", "gateway");
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("sym-1".to_string());
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "sub": "dave",
            "iss": "https://idp.example",
            "aud": "gateway",
            "exp": now + 3600,
        });
        let token = encode(
            &header,
            &claims,
            &EncodingKey::from_secret("whatever".as_bytes()),
        )
        .unwrap();
        assert!(matches!(
            cfg.verify_token(&token).await,
            Err(AuthError::Misconfigured(_))
        ));
    }

    // RSA round-trip against a generated test keypair. The placeholders below
    // are replaced with real key material by scripts/inject_test_keys.py during
    // development (test-only key, never used outside unit tests).
    #[cfg(test)]
    mod rsa_vectors {
        pub const PRIVATE_PEM: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIEpQIBAAKCAQEAxq2zIkjQyZxxAW8Blt33SNUL4irlZT0dNmwbnD5iupKS9rka
RxzDEXn8L4sIcioMTRTGsO2qi+SDNdk+Zin08xIXS+URLxp6Lw51rVI8fOsxNUiB
c/Zcz/2j2O3vWxvzyKUsk/4e5gWR4m0PD6Y3gmcwCaB1HfnLdjWYgiUPyBmM5Enq
8VB3B/Jpw+XKQ3snwuhiPfos71cMjPVWEiBzzshxXMQiM+kwEBOykQwNN6SdptBJ
I62IJBl9Cctfu7NBj3miZmoat0xWyy7wWvPo2JiHVlPWBogtkv8MSUs5Nw/JCT7N
98PP4AeVoCsBOOM8lDn2G7wsUOyxHedrGdknwQIDAQABAoIBAQCeSHxScBiGxq/x
KHLnsubzi2fwQ6SGR24ikXZdwAYABg43qbiZtvxhzAFyDx4ndgBe2JKDGpWo5eDy
4aSo1/xiOqN8v341PK7jFm4CK2YtT2LgxGb97+R5f+UtSkJLH7XUwGMHdIlBUGat
MZ2yJgZLSdInmUI1I3FJN+HMraIpE2nMiwRkjLUs5tUpGEdyaVktyaExVd0+fs7n
b7JhKVlQi8XqyRz9OSwGreiVAc1uVKGOFg3/5t5QIxrrBt7t+Op5O+aHXmvE6ul1
7X72ohaGezcpc/QGM//qugElaHfWD28MEJrxnIc8r0vh4ZRvEz2VpThBf+57VUjW
rz5unnnRAoGBAPGZudxXSrjWoNYgPFISIL35gLdDKV6qmgAhOw78k7WiCdiUT7vk
kh6kSyc2X8oCxHG+vvOGXQlLl0IMrhgYuVqx6NcRMAtzpEyrVFENcoA1zW+5KgbQ
y+EsggLXepZ8DBV4QV14aRdMPsJJ79YqSVEuL7CmZlPlsEatFF056bDvAoGBANKF
FPwmB5P6nqmqEXOXHiWAMqkkKcE0dcAyOyk/5OhpFh1Zl0B8YQtrnfMv8g0JXYjB
9nwVl7x+Aqge+eO6KKLHzcoy8JONheH+Um4EK3Y0chpbOx6wLOHuX3tRF/qy+hsG
IuJgIlTSqzpLwD8J72MMmBQyyiqUIP8zVt0C4VJPAoGAW9k4aocZFioqXR1GMWFI
51A6WfGDgcTT5Sa9ABaPxSaEHb1Mjr73ugR1ucOXKQJiUmfUyloTdpwxNeACM5D6
rnsibNjQ7hmZpbggxuuY0xshLc80JgEs8T7tck0fAqTIJ0VffDxxn3TSCyT2s/HB
i8ZGRR8NmemhWU0lh8ejiysCgYEAu+B5Me7epHnuT4yvtnEPPniCveDAQuUGkVhC
5DVZnPDsA5WJHsvh78dDV11ar7fD+eDgkSzUFix/QnsimNHyohOe3O1JNuX+rgnC
ltyxzPRRQKRaxrCD3b5XCD7/H4XLH4MCbvVMrla06XnhQGEle0gqERyiwA0ixZ6T
zvpbDJECgYEAu0xZ177zunCnzRTKUUds0KJzdc7GGLyguU2xJ4wCzBjNm80ifz5q
lhQpO9n7pAjfynUFw1qvKJPY8jY8GsxkAv405mYPHeQv9sxBUjGhMedeVOlsMCJh
0WNEKsKFEEkuvltZy/1eTcfucWjvw2AeNXlR3dYwWChPEzaNvW0/ado=
-----END RSA PRIVATE KEY-----
";
        pub const N: &str = "xq2zIkjQyZxxAW8Blt33SNUL4irlZT0dNmwbnD5iupKS9rkaRxzDEXn8L4sIcioMTRTGsO2qi-SDNdk-Zin08xIXS-URLxp6Lw51rVI8fOsxNUiBc_Zcz_2j2O3vWxvzyKUsk_4e5gWR4m0PD6Y3gmcwCaB1HfnLdjWYgiUPyBmM5Enq8VB3B_Jpw-XKQ3snwuhiPfos71cMjPVWEiBzzshxXMQiM-kwEBOykQwNN6SdptBJI62IJBl9Cctfu7NBj3miZmoat0xWyy7wWvPo2JiHVlPWBogtkv8MSUs5Nw_JCT7N98PP4AeVoCsBOOM8lDn2G7wsUOyxHedrGdknwQ";
        pub const E: &str = "AQAB";
    }

    #[tokio::test]
    async fn test_jwks_rsa_roundtrip_and_roles() {
        use rsa_vectors as v;
        if v::PRIVATE_PEM.starts_with("__TEST_") {
            eprintln!("skipping RSA test: test key not injected");
            return;
        }
        let doc = serde_json::json!({
            "keys": [{ "kty": "RSA", "kid": "rsa-1", "n": v::N, "e": v::E }]
        });
        let url = serve_jwks(doc).await;
        let cfg = AuthConfig::jwks(&url, "https://idp.example", "gateway");
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "sub": "erin",
            "iss": "https://idp.example",
            "aud": "gateway",
            "realm_access": { "roles": ["admin"] },
            "exp": now + 3600,
        });
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("rsa-1".to_string());
        let key = EncodingKey::from_rsa_pem(v::PRIVATE_PEM.as_bytes()).expect("test key");
        let token = encode(&header, &claims, &key).unwrap();
        let user = cfg.verify_token(&token).await.expect("valid RSA token");
        assert_eq!(user.user_id, "erin");
        assert_eq!(user.roles, vec!["admin"]);
        assert!(user.is_admin);

        // Tampered signature must be rejected.
        let mut bad = token.clone();
        bad.pop();
        bad.push('x');
        assert!(matches!(
            cfg.verify_token(&bad).await,
            Err(AuthError::Invalid(_))
        ));
    }

    // ---- startup refusal ------------------------------------------------------

    #[tokio::test]
    async fn test_invalid_auth_config_fails_startup() {
        // Programmatic invalid config (no env involved): `run` must refuse
        // before binding.
        let server = crate::server::GatewayServer::new(
            crate::server::GatewayConfig::default(),
            Arc::new(crate::DefaultRouter::new()),
            Arc::new(crate::InMemorySemanticCache::new(Arc::new(
                multi_agent_model_gateway::MockLlmClient::new("dummy"),
            ))),
        )
        .with_auth_config(AuthConfig::hmac(""));
        let err = server.run().await.expect_err("run must fail");
        assert!(err.to_string().contains("auth"), "unexpected error: {err}");
    }
}
