use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::config::{AppConfig, CpAuthMode};
use crate::error::AppError;
use crate::model::{AuditActorType, Capability, DlpPolicy};

pub const HEADER_SERVICE_KEY: &str = "x-service-key";
pub const HEADER_TENANT_ID: &str = "x-tenant-id";
pub const HEADER_ACTOR_ID: &str = "x-actor-id";
pub const HEADER_ACTOR_TYPE: &str = "x-actor-type";
pub const HEADER_SESSION_ID: &str = "x-session-id";
pub const WOPI_TOKEN_ISSUER: &str = "filebase-wopi";
pub const FILEBASE_AUDIENCE: &str = "filebase";
pub const FILEBASE_CAP_TYP: &str = "cp.cap.filebase";
const JWKS_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ed25519PublicJwk {
    pub kty: String,
    pub crv: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    pub x: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<Ed25519PublicJwk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WopiTokenClaims {
    pub iss: String,
    pub jti: String,
    #[serde(default)]
    pub source_jti: Option<String>,
    #[serde(default)]
    pub source_iat: Option<i64>,
    #[serde(default)]
    pub source_authz_epoch: Option<i64>,
    pub tenant_id: String,
    pub actor_id: String,
    #[serde(default)]
    pub actor_display_name: Option<String>,
    #[serde(default)]
    pub dsh_session_id: Option<String>,
    pub project_id: Uuid,
    pub artifact_id: Uuid,
    pub can_write: bool,
    #[serde(default)]
    pub dlp: DlpPolicy,
    pub exp: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityClaims {
    pub iss: String,
    #[serde(default)]
    pub aud: Option<serde_json::Value>,
    #[serde(default)]
    pub typ: Option<String>,
    pub jti: String,
    #[serde(default)]
    pub sub: Option<String>,
    pub tenant_id: String,
    #[serde(default)]
    pub actor_id: String,
    #[serde(default)]
    pub actor_display_name: Option<String>,
    #[serde(default)]
    pub actor_type: Option<String>,
    #[serde(default)]
    pub authz_epoch: Option<i64>,
    #[serde(default)]
    pub dsh_session_id: Option<String>,
    pub allowed_projects: Vec<Uuid>,
    pub caps: Vec<Capability>,
    #[serde(default)]
    pub dlp: DlpPolicy,
    #[serde(default)]
    pub iat: i64,
    pub exp: usize,
}

impl CapabilityClaims {
    pub fn effective_actor_id(&self) -> &str {
        let aid = self.actor_id.trim();
        if !aid.is_empty() {
            aid
        } else {
            self.sub.as_deref().map(str::trim).unwrap_or("")
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum RequestPrincipal {
    Trusted {
        tenant_id: String,
        actor_id: String,
        session_id: Option<String>,
    },
    Capability(CapabilityClaims),
}

impl RequestPrincipal {
    pub fn tenant_id(&self) -> &str {
        match self {
            Self::Trusted { tenant_id, .. } => tenant_id,
            Self::Capability(claims) => &claims.tenant_id,
        }
    }

    pub fn actor_id(&self) -> &str {
        match self {
            Self::Trusted { actor_id, .. } => actor_id,
            Self::Capability(claims) => claims.effective_actor_id(),
        }
    }

    pub fn jti(&self) -> Option<&str> {
        match self {
            Self::Trusted { .. } => None,
            Self::Capability(claims) => Some(&claims.jti),
        }
    }

    pub fn iat(&self) -> Option<i64> {
        match self {
            Self::Trusted { .. } => None,
            Self::Capability(claims) => Some(claims.iat),
        }
    }

    pub fn authz_epoch(&self) -> Option<i64> {
        match self {
            Self::Trusted { .. } => None,
            Self::Capability(claims) => claims.authz_epoch,
        }
    }

    pub fn session_id(&self) -> Option<&str> {
        match self {
            Self::Trusted { session_id, .. } => session_id.as_deref(),
            Self::Capability(claims) => claims.dsh_session_id.as_deref(),
        }
    }

    pub fn dlp(&self) -> Option<&DlpPolicy> {
        match self {
            Self::Trusted { .. } => None,
            Self::Capability(claims) => Some(&claims.dlp),
        }
    }

    pub fn allowed_projects(&self) -> Option<&[Uuid]> {
        match self {
            Self::Trusted { .. } => None,
            Self::Capability(claims) => Some(&claims.allowed_projects),
        }
    }

    pub fn actor_type(&self) -> AuditActorType {
        match self {
            Self::Trusted { .. } => AuditActorType::Service,
            Self::Capability(claims) => match claims
                .actor_type
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("agent_runtime" | "agent" | "sandbox") => AuditActorType::Agent,
                Some("service_account" | "service") => AuditActorType::Service,
                Some("system") => AuditActorType::System,
                _ => AuditActorType::User,
            },
        }
    }

    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Trusted { .. })
    }

    pub fn require_project_cap(&self, project_id: Uuid, cap: Capability) -> Result<(), AppError> {
        match self {
            Self::Trusted { .. } => Ok(()),
            Self::Capability(claims) => {
                let required_perm = cap.as_perm_code().to_owned();
                if !claims.allowed_projects.contains(&project_id) {
                    return Err(AppError::ForbiddenWithPerm {
                        required_perm,
                        message: format!("project {project_id} is outside allowed_projects"),
                    });
                }
                if !claims.caps.contains(&cap) {
                    return Err(AppError::ForbiddenWithPerm {
                        required_perm,
                        message: format!("missing capability {cap:?} for project {project_id}"),
                    });
                }
                if cap == Capability::Download && !claims.dlp.allow_download {
                    return Err(AppError::ForbiddenWithPerm {
                        required_perm,
                        message: "download blocked by dlp policy".to_owned(),
                    });
                }
                Ok(())
            }
        }
    }
}

struct JwksCache {
    keys: Vec<Ed25519PublicJwk>,
    fetched_at: Option<Instant>,
}

#[derive(Clone)]
pub struct AuthVerifier {
    trusted_service_key: String,
    jwt_secret: String,
    mode: CpAuthMode,
    jwks_url: Option<String>,
    static_jwks: Vec<Ed25519PublicJwk>,
    expected_issuer: String,
    http: reqwest::Client,
    jwks_cache: Arc<RwLock<JwksCache>>,
}

impl AuthVerifier {
    pub fn new(trusted_service_key: impl Into<String>, jwt_secret: impl Into<String>) -> Self {
        Self {
            trusted_service_key: trusted_service_key.into(),
            jwt_secret: jwt_secret.into(),
            mode: CpAuthMode::Standalone,
            jwks_url: None,
            static_jwks: Vec::new(),
            expected_issuer: "control-plane".to_owned(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            jwks_cache: Arc::new(RwLock::new(JwksCache {
                keys: Vec::new(),
                fetched_at: None,
            })),
        }
    }

    pub fn from_config(cfg: &AppConfig) -> Self {
        Self {
            trusted_service_key: cfg.trusted_service_key.clone(),
            jwt_secret: cfg.capability_jwt_secret.clone(),
            mode: cfg.cp_auth_mode,
            jwks_url: cfg.cp_jwks_url.clone(),
            static_jwks: Vec::new(),
            expected_issuer: cfg.cp_expected_issuer.clone(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            jwks_cache: Arc::new(RwLock::new(JwksCache {
                keys: Vec::new(),
                fetched_at: None,
            })),
        }
    }

    pub fn with_mode(mut self, mode: CpAuthMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_static_jwks(mut self, keys: Vec<Ed25519PublicJwk>) -> Self {
        self.static_jwks = keys.clone();
        self.jwks_cache = Arc::new(RwLock::new(JwksCache {
            keys,
            fetched_at: Some(Instant::now()),
        }));
        self
    }

    pub fn mode(&self) -> CpAuthMode {
        self.mode
    }

    /// Authenticate an internal service call requiring only a valid `X-Service-Key`.
    pub fn verify_service_key_only(&self, headers: &HeaderMap) -> Result<(), AppError> {
        let service_key = header_str(headers, HEADER_SERVICE_KEY)
            .ok_or_else(|| AppError::Unauthorized("missing x-service-key".to_owned()))?;
        if !constant_time_eq(service_key.as_bytes(), self.trusted_service_key.as_bytes()) {
            return Err(AppError::Unauthorized("invalid service key".to_owned()));
        }
        Ok(())
    }

    /// Synchronous header auth (Trusted headers or legacy HS256 in standalone/dual mode).
    pub fn authenticate_headers(&self, headers: &HeaderMap) -> Result<RequestPrincipal, AppError> {
        if let Some(principal) = self.try_authenticate_trusted(headers)? {
            return Ok(principal);
        }
        let token = extract_bearer(headers)?;
        if self.mode == CpAuthMode::Jwks {
            return Err(AppError::Unauthorized(
                "jwks mode requires async Ed25519 verification".to_owned(),
            ));
        }
        let claims = self.verify_capability_jwt(token)?;
        Ok(RequestPrincipal::Capability(claims))
    }

    /// Full HANDOFF v1.1 header auth supporting Trusted headers + Ed25519 JWKS (`standalone|dual|jwks`).
    pub async fn authenticate_headers_async(
        &self,
        headers: &HeaderMap,
    ) -> Result<RequestPrincipal, AppError> {
        if let Some(principal) = self.try_authenticate_trusted(headers)? {
            return Ok(principal);
        }
        let token = extract_bearer(headers)?;
        let header = decode_header(token)
            .map_err(|err| AppError::Unauthorized(format!("malformed jwt header: {err}")))?;

        match (header.alg, self.mode) {
            (Algorithm::EdDSA, CpAuthMode::Jwks | CpAuthMode::Dual) => {
                let kid = header.kid.as_deref().ok_or_else(|| {
                    AppError::Unauthorized("EdDSA token missing kid header".to_owned())
                })?;
                let claims = self.verify_eddsa_capability_jwt(token, kid).await?;
                Ok(RequestPrincipal::Capability(claims))
            }
            (Algorithm::HS256, CpAuthMode::Standalone | CpAuthMode::Dual) => {
                let claims = self.verify_capability_jwt(token)?;
                Ok(RequestPrincipal::Capability(claims))
            }
            (Algorithm::EdDSA, CpAuthMode::Standalone) => Err(AppError::Unauthorized(
                "standalone mode does not accept EdDSA tokens".to_owned(),
            )),
            (Algorithm::HS256, CpAuthMode::Jwks) => Err(AppError::Unauthorized(
                "jwks mode rejects HS256 tokens; use control-plane EdDSA token".to_owned(),
            )),
            (other, _) => Err(AppError::Unauthorized(format!(
                "unsupported jwt algorithm: {other:?}"
            ))),
        }
    }

    fn try_authenticate_trusted(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<RequestPrincipal>, AppError> {
        let Some(service_key) = header_str(headers, HEADER_SERVICE_KEY) else {
            return Ok(None);
        };
        if !constant_time_eq(service_key.as_bytes(), self.trusted_service_key.as_bytes()) {
            return Err(AppError::Unauthorized("invalid service key".to_owned()));
        }
        let tenant_id = header_str(headers, HEADER_TENANT_ID)
            .ok_or_else(|| AppError::Unauthorized("missing x-tenant-id".to_owned()))?
            .to_owned();
        let actor_id = header_str(headers, HEADER_ACTOR_ID)
            .ok_or_else(|| AppError::Unauthorized("missing x-actor-id".to_owned()))?
            .to_owned();
        let session_id = header_str(headers, HEADER_SESSION_ID).map(ToOwned::to_owned);
        Ok(Some(RequestPrincipal::Trusted {
            tenant_id,
            actor_id,
            session_id,
        }))
    }

    async fn get_jwks_for_kid(&self, kid: &str) -> Result<Vec<Ed25519PublicJwk>, AppError> {
        let needs_refresh = {
            let cache = self.jwks_cache.read().await;
            let has_kid = cache.keys.iter().any(|k| k.kid == kid);
            let expired = cache
                .fetched_at
                .map(|t| t.elapsed() >= JWKS_CACHE_TTL)
                .unwrap_or(true);
            (!has_kid || expired) && self.jwks_url.is_some()
        };
        if needs_refresh {
            self.refresh_jwks().await
        } else {
            Ok(self.jwks_cache.read().await.keys.clone())
        }
    }

    pub async fn refresh_jwks(&self) -> Result<Vec<Ed25519PublicJwk>, AppError> {
        let Some(url) = &self.jwks_url else {
            return Ok(self.static_jwks.clone());
        };
        let doc = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|err| AppError::Internal(format!("jwks fetch failed: {err}")))?
            .error_for_status()
            .map_err(|err| AppError::Internal(format!("jwks http error: {err}")))?
            .json::<JwksDocument>()
            .await
            .map_err(|err| AppError::Internal(format!("invalid jwks json: {err}")))?;

        let mut combined = self.static_jwks.clone();
        for key in doc.keys {
            if !combined.iter().any(|existing| existing.kid == key.kid) {
                combined.push(key);
            }
        }
        let mut cache = self.jwks_cache.write().await;
        cache.keys = combined.clone();
        cache.fetched_at = Some(Instant::now());
        Ok(combined)
    }

    async fn verify_eddsa_capability_jwt(
        &self,
        token: &str,
        kid: &str,
    ) -> Result<CapabilityClaims, AppError> {
        let keys = self.get_jwks_for_kid(kid).await?;
        let jwk = keys
            .iter()
            .find(|k| k.kid == kid && k.kty == "OKP" && k.crv == "Ed25519")
            .ok_or_else(|| AppError::Unauthorized(format!("unknown jwk kid '{kid}'")))?;

        let decoding_key = DecodingKey::from_ed_components(&jwk.x)
            .map_err(|err| AppError::Unauthorized(format!("invalid ed25519 jwk: {err}")))?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = true;
        validation.set_issuer(&[self.expected_issuer.as_str()]);
        validation.set_audience(&[FILEBASE_AUDIENCE]);

        let data = decode::<CapabilityClaims>(token, &decoding_key, &validation)
            .map_err(|err| AppError::Unauthorized(format!("invalid ed25519 token: {err}")))?;
        let claims = data.claims;

        if let Some(typ) = claims.typ.as_deref()
            && typ != FILEBASE_CAP_TYP
        {
            return Err(AppError::Unauthorized(format!(
                "unexpected token typ '{typ}', expected '{FILEBASE_CAP_TYP}'"
            )));
        }
        if claims.effective_actor_id().is_empty() {
            return Err(AppError::Unauthorized(
                "capability token missing sub/actor_id".to_owned(),
            ));
        }
        Ok(claims)
    }

    pub fn verify_trusted_only(&self, headers: &HeaderMap) -> Result<RequestPrincipal, AppError> {
        match self.authenticate_headers(headers)? {
            principal @ RequestPrincipal::Trusted { .. } => Ok(principal),
            RequestPrincipal::Capability(_) => Err(AppError::Forbidden(
                "internal endpoint requires trusted service key".to_owned(),
            )),
        }
    }

    pub fn verify_capability_jwt(&self, token: &str) -> Result<CapabilityClaims, AppError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        validation.validate_aud = false;
        let key = DecodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|err| AppError::Internal(format!("invalid jwt secret: {err}")))?;
        let data = decode::<CapabilityClaims>(token, &key, &validation)
            .map_err(|err| AppError::Unauthorized(format!("invalid capability token: {err}")))?;
        Ok(data.claims)
    }

    pub fn sign_capability_jwt(&self, claims: &CapabilityClaims) -> Result<String, AppError> {
        let key = EncodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|err| AppError::Internal(format!("invalid jwt secret: {err}")))?;
        encode(&Header::new(Algorithm::HS256), claims, &key)
            .map_err(|err| AppError::Internal(format!("failed to sign token: {err}")))
    }

    pub fn sign_wopi_jwt(&self, claims: &WopiTokenClaims) -> Result<String, AppError> {
        let key = EncodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|err| AppError::Internal(format!("invalid jwt secret: {err}")))?;
        encode(&Header::new(Algorithm::HS256), claims, &key)
            .map_err(|err| AppError::Internal(format!("failed to sign wopi token: {err}")))
    }

    pub fn verify_wopi_jwt(&self, token: &str) -> Result<WopiTokenClaims, AppError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        validation.set_issuer(&[WOPI_TOKEN_ISSUER]);
        let key = DecodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|err| AppError::Internal(format!("invalid jwt secret: {err}")))?;
        let data = decode::<WopiTokenClaims>(token, &key, &validation)
            .map_err(|err| AppError::Unauthorized(format!("invalid wopi token: {err}")))?;
        Ok(data.claims)
    }
}

fn extract_bearer(headers: &HeaderMap) -> Result<&str, AppError> {
    let authz = header_str(headers, axum::http::header::AUTHORIZATION.as_str())
        .ok_or_else(|| AppError::Unauthorized("missing authorization header".to_owned()))?;
    authz
        .strip_prefix("Bearer ")
        .or_else(|| authz.strip_prefix("bearer "))
        .ok_or_else(|| AppError::Unauthorized("expected Bearer token".to_owned()))
}

fn header_str<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use chrono::{Duration, Utc};

    const TEST_ED_PRIV_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIGnJ01IWthr+l2E2h+v1RpLEDuYUITJYgtYsUWN/KeWh
-----END PRIVATE KEY-----
";
    const TEST_ED_JWK_X: &str = "3s-M8Q-eWpbIveskZcpUHctOZbHrb-u8NA6wQWpwECc";

    fn verifier() -> AuthVerifier {
        AuthVerifier::new("svc-secret-123", "jwt-secret-456")
    }

    fn test_jwk(kid: &str) -> Ed25519PublicJwk {
        Ed25519PublicJwk {
            kty: "OKP".to_owned(),
            crv: "Ed25519".to_owned(),
            alg: "EdDSA".to_owned(),
            key_use: "sig".to_owned(),
            kid: kid.to_owned(),
            x: TEST_ED_JWK_X.to_owned(),
        }
    }

    fn sample_claims(project_id: Uuid, exp_offset_secs: i64, allow_dl: bool) -> CapabilityClaims {
        CapabilityClaims {
            iss: "control-plane".to_owned(),
            aud: Some(serde_json::json!("filebase")),
            typ: Some(FILEBASE_CAP_TYP.to_owned()),
            jti: "tok_test_001".to_owned(),
            sub: Some("u_alice".to_owned()),
            tenant_id: "t_acme".to_owned(),
            actor_id: "u_alice".to_owned(),
            actor_display_name: Some("Alice".to_owned()),
            actor_type: Some("human".to_owned()),
            authz_epoch: Some(3),
            dsh_session_id: Some("sess_1".to_owned()),
            allowed_projects: vec![project_id],
            caps: vec![Capability::Read, Capability::Preview, Capability::Download],
            dlp: DlpPolicy {
                allow_download: allow_dl,
                allow_print: false,
                allow_copy: false,
                watermark: Some("Alice".to_owned()),
            },
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::seconds(exp_offset_secs)).timestamp() as usize,
        }
    }

    #[test]
    fn valid_jwt_allows_scoped_project_and_blocks_cross_project() {
        let v = verifier();
        let allowed_proj = Uuid::new_v4();
        let other_proj = Uuid::new_v4();
        let token = v
            .sign_capability_jwt(&sample_claims(allowed_proj, 300, true))
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let principal = v.authenticate_headers(&headers).unwrap();
        assert_eq!(principal.tenant_id(), "t_acme");
        assert!(
            principal
                .require_project_cap(allowed_proj, Capability::Read)
                .is_ok()
        );
        let err = principal
            .require_project_cap(other_proj, Capability::Read)
            .unwrap_err();
        assert_eq!(err.required_perm(), Some("filebase.artifact:read"));
        let err = principal
            .require_project_cap(allowed_proj, Capability::Delete)
            .unwrap_err();
        assert_eq!(err.required_perm(), Some("filebase.artifact:delete"));
    }

    #[test]
    fn dlp_blocks_download_even_with_download_cap() {
        let proj = Uuid::new_v4();
        let principal = RequestPrincipal::Capability(sample_claims(proj, 300, false));
        let err = principal
            .require_project_cap(proj, Capability::Download)
            .unwrap_err();
        assert_eq!(err.required_perm(), Some("filebase.artifact:download"));
        assert!(
            principal
                .require_project_cap(proj, Capability::Preview)
                .is_ok()
        );
    }

    #[test]
    fn expired_jwt_is_rejected() {
        let v = verifier();
        let token = v
            .sign_capability_jwt(&sample_claims(Uuid::new_v4(), -120, true))
            .unwrap();
        assert!(v.verify_capability_jwt(&token).is_err());
    }

    #[test]
    fn trusted_headers_require_exact_service_key() {
        let v = verifier();
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_SERVICE_KEY, HeaderValue::from_static("wrong-key"));
        headers.insert(HEADER_TENANT_ID, HeaderValue::from_static("t_acme"));
        headers.insert(HEADER_ACTOR_ID, HeaderValue::from_static("u_admin"));
        assert!(v.authenticate_headers(&headers).is_err());
        assert!(v.verify_service_key_only(&headers).is_err());

        headers.insert(
            HEADER_SERVICE_KEY,
            HeaderValue::from_static("svc-secret-123"),
        );
        let principal = v.verify_trusted_only(&headers).unwrap();
        assert_eq!(principal.tenant_id(), "t_acme");
        assert_eq!(principal.actor_id(), "u_admin");
        assert!(
            principal
                .require_project_cap(Uuid::new_v4(), Capability::Delete)
                .is_ok()
        );

        let mut svc_only = HeaderMap::new();
        svc_only.insert(
            HEADER_SERVICE_KEY,
            HeaderValue::from_static("svc-secret-123"),
        );
        assert!(v.verify_service_key_only(&svc_only).is_ok());
    }

    #[tokio::test]
    async fn ed25519_jwks_and_dual_mode_enforced() {
        let kid = "cp-ed25519-test-1";
        let proj = Uuid::new_v4();
        let enc_key = EncodingKey::from_ed_pem(TEST_ED_PRIV_PEM).unwrap();
        let mut hdr = Header::new(Algorithm::EdDSA);
        hdr.kid = Some(kid.to_owned());

        let valid_ed_jwt = encode(&hdr, &sample_claims(proj, 300, true), &enc_key).unwrap();
        let mut wrong_aud_claims = sample_claims(proj, 300, true);
        wrong_aud_claims.aud = Some(serde_json::json!("mem0"));
        let wrong_aud_jwt = encode(&hdr, &wrong_aud_claims, &enc_key).unwrap();

        let hs_tok = verifier()
            .sign_capability_jwt(&sample_claims(proj, 300, true))
            .unwrap();

        let jwks_verifier = verifier()
            .with_mode(CpAuthMode::Jwks)
            .with_static_jwks(vec![test_jwk(kid)]);

        let mut h_ed = HeaderMap::new();
        h_ed.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {valid_ed_jwt}")).unwrap(),
        );
        let p = jwks_verifier
            .authenticate_headers_async(&h_ed)
            .await
            .unwrap();
        assert_eq!(p.actor_id(), "u_alice");
        assert_eq!(p.authz_epoch(), Some(3));

        let mut h_wrong_aud = HeaderMap::new();
        h_wrong_aud.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {wrong_aud_jwt}")).unwrap(),
        );
        assert!(
            jwks_verifier
                .authenticate_headers_async(&h_wrong_aud)
                .await
                .is_err()
        );

        let mut h_hs = HeaderMap::new();
        h_hs.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {hs_tok}")).unwrap(),
        );
        assert!(
            jwks_verifier
                .authenticate_headers_async(&h_hs)
                .await
                .is_err()
        );

        let dual_verifier = verifier()
            .with_mode(CpAuthMode::Dual)
            .with_static_jwks(vec![test_jwk(kid)]);
        assert!(
            dual_verifier
                .authenticate_headers_async(&h_ed)
                .await
                .is_ok()
        );
        assert!(
            dual_verifier
                .authenticate_headers_async(&h_hs)
                .await
                .is_ok()
        );
    }

    fn sample_wopi_claims(
        project_id: Uuid,
        artifact_id: Uuid,
        exp_offset_secs: i64,
    ) -> WopiTokenClaims {
        WopiTokenClaims {
            iss: WOPI_TOKEN_ISSUER.to_owned(),
            jti: "wopi_jti_001".to_owned(),
            source_jti: Some("tok_src_001".to_owned()),
            source_iat: Some(Utc::now().timestamp()),
            source_authz_epoch: Some(3),
            tenant_id: "t_acme".to_owned(),
            actor_id: "u_alice".to_owned(),
            actor_display_name: Some("Alice".to_owned()),
            dsh_session_id: Some("sess_1".to_owned()),
            project_id,
            artifact_id,
            can_write: true,
            dlp: DlpPolicy::default(),
            exp: (Utc::now() + Duration::seconds(exp_offset_secs)).timestamp() as usize,
        }
    }

    #[test]
    fn wopi_jwt_roundtrip_and_isolation_from_capability_jwt() {
        let v = verifier();
        let proj = Uuid::new_v4();
        let art = Uuid::new_v4();
        let wopi_tok = v
            .sign_wopi_jwt(&sample_wopi_claims(proj, art, 300))
            .unwrap();
        let verified = v.verify_wopi_jwt(&wopi_tok).unwrap();
        assert_eq!(verified.iss, WOPI_TOKEN_ISSUER);
        assert_eq!(verified.artifact_id, art);
        assert_eq!(verified.source_jti.as_deref(), Some("tok_src_001"));
        assert_eq!(verified.source_authz_epoch, Some(3));

        let expired = v
            .sign_wopi_jwt(&sample_wopi_claims(proj, art, -120))
            .unwrap();
        assert!(v.verify_wopi_jwt(&expired).is_err());

        let cap_tok = v
            .sign_capability_jwt(&sample_claims(proj, 300, true))
            .unwrap();
        assert!(v.verify_wopi_jwt(&cap_tok).is_err());
    }
}
