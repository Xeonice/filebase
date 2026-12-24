use axum::http::HeaderMap;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AppError;
use crate::model::{AuditActorType, Capability, DlpPolicy};

pub const HEADER_SERVICE_KEY: &str = "x-service-key";
pub const HEADER_TENANT_ID: &str = "x-tenant-id";
pub const HEADER_ACTOR_ID: &str = "x-actor-id";
pub const HEADER_SESSION_ID: &str = "x-session-id";
pub const WOPI_TOKEN_ISSUER: &str = "filebase-wopi";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WopiTokenClaims {
    pub iss: String,
    pub jti: String,
    #[serde(default)]
    pub source_jti: Option<String>,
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
    pub jti: String,
    pub tenant_id: String,
    pub actor_id: String,
    #[serde(default)]
    pub actor_display_name: Option<String>,
    #[serde(default)]
    pub dsh_session_id: Option<String>,
    pub allowed_projects: Vec<Uuid>,
    pub caps: Vec<Capability>,
    #[serde(default)]
    pub dlp: DlpPolicy,
    pub exp: usize,
}

#[derive(Debug, Clone)]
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
            Self::Capability(claims) => &claims.actor_id,
        }
    }

    pub fn jti(&self) -> Option<&str> {
        match self {
            Self::Trusted { .. } => None,
            Self::Capability(claims) => Some(&claims.jti),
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
            Self::Capability(_) => AuditActorType::User,
        }
    }

    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Trusted { .. })
    }

    pub fn require_project_cap(&self, project_id: Uuid, cap: Capability) -> Result<(), AppError> {
        match self {
            Self::Trusted { .. } => Ok(()),
            Self::Capability(claims) => {
                if !claims.allowed_projects.contains(&project_id) {
                    return Err(AppError::Forbidden(format!(
                        "project {project_id} is outside allowed_projects"
                    )));
                }
                if !claims.caps.contains(&cap) {
                    return Err(AppError::Forbidden(format!(
                        "missing capability {cap:?} for project {project_id}"
                    )));
                }
                if cap == Capability::Download && !claims.dlp.allow_download {
                    return Err(AppError::Forbidden(
                        "download blocked by dlp policy".to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone)]
pub struct AuthVerifier {
    trusted_service_key: String,
    jwt_secret: String,
}

impl AuthVerifier {
    pub fn new(trusted_service_key: impl Into<String>, jwt_secret: impl Into<String>) -> Self {
        Self {
            trusted_service_key: trusted_service_key.into(),
            jwt_secret: jwt_secret.into(),
        }
    }

    /// Authenticate either an internal trusted service-to-service request
    /// or a short-lived capability JWT issued by the upper control plane.
    pub fn authenticate_headers(&self, headers: &HeaderMap) -> Result<RequestPrincipal, AppError> {
        if let Some(service_key) = header_str(headers, HEADER_SERVICE_KEY) {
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
            return Ok(RequestPrincipal::Trusted {
                tenant_id,
                actor_id,
                session_id,
            });
        }

        let authz = header_str(headers, axum::http::header::AUTHORIZATION.as_str())
            .ok_or_else(|| AppError::Unauthorized("missing authorization header".to_owned()))?;
        let token = authz
            .strip_prefix("Bearer ")
            .or_else(|| authz.strip_prefix("bearer "))
            .ok_or_else(|| AppError::Unauthorized("expected Bearer token".to_owned()))?;
        let claims = self.verify_capability_jwt(token)?;
        Ok(RequestPrincipal::Capability(claims))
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

    fn verifier() -> AuthVerifier {
        AuthVerifier::new("svc-secret-123", "jwt-secret-456")
    }

    fn sample_claims(project_id: Uuid, exp_offset_secs: i64, allow_dl: bool) -> CapabilityClaims {
        CapabilityClaims {
            iss: "control-plane".to_owned(),
            jti: "tok_test_001".to_owned(),
            tenant_id: "t_acme".to_owned(),
            actor_id: "u_alice".to_owned(),
            actor_display_name: Some("Alice".to_owned()),
            dsh_session_id: Some("sess_1".to_owned()),
            allowed_projects: vec![project_id],
            caps: vec![Capability::Read, Capability::Preview, Capability::Download],
            dlp: DlpPolicy {
                allow_download: allow_dl,
                allow_print: false,
                allow_copy: false,
                watermark: Some("Alice".to_owned()),
            },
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
        assert!(
            principal
                .require_project_cap(other_proj, Capability::Read)
                .is_err()
        );
        assert!(
            principal
                .require_project_cap(allowed_proj, Capability::Delete)
                .is_err()
        );
    }

    #[test]
    fn dlp_blocks_download_even_with_download_cap() {
        let proj = Uuid::new_v4();
        let principal = RequestPrincipal::Capability(sample_claims(proj, 300, false));
        assert!(
            principal
                .require_project_cap(proj, Capability::Download)
                .is_err()
        );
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
