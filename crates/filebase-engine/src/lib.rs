pub mod artifacts;
pub mod audit;
pub mod auth;
pub mod projects;

use axum::http::HeaderMap;
use deadpool_redis::Pool as RedisPool;
use filebase_core::{AppConfig, AppError, AuditActorType, AuthVerifier, RequestPrincipal};
use filebase_storage::S3Storage;
use sqlx::PgPool;
use uuid::Uuid;

pub use auth::{RevocationInput, RevokeTokenResponse};

#[derive(Clone)]
pub struct FilebaseEngine {
    pub config: AppConfig,
    pub auth: AuthVerifier,
    pub db: PgPool,
    pub redis: RedisPool,
    pub s3: S3Storage,
}

impl FilebaseEngine {
    pub fn new(
        config: AppConfig,
        auth: AuthVerifier,
        db: PgPool,
        redis: RedisPool,
        s3: S3Storage,
    ) -> Self {
        Self {
            config,
            auth,
            db,
            redis,
            s3,
        }
    }

    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        actor_type_override: Option<AuditActorType>,
    ) -> Result<AuthContext, AppError> {
        auth::authenticate(self, headers, actor_type_override).await
    }

    pub async fn revoke_jti(
        &self,
        headers: &HeaderMap,
        jti: &str,
        ttl_secs: u64,
    ) -> Result<RevokeTokenResponse, AppError> {
        auth::revoke_jti(self, headers, jti, ttl_secs).await
    }

    pub async fn apply_revocation(
        &self,
        headers: &HeaderMap,
        input: RevocationInput,
    ) -> Result<RevokeTokenResponse, AppError> {
        auth::apply_revocation(self, headers, input).await
    }
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub principal: RequestPrincipal,
    pub request_id: String,
    pub actor_type_override: Option<AuditActorType>,
}

impl AuthContext {
    pub fn tenant_id(&self) -> &str {
        self.principal.tenant_id()
    }

    pub fn actor_id(&self) -> &str {
        self.principal.actor_id()
    }

    pub fn session_id(&self) -> Option<&str> {
        self.principal.session_id()
    }

    pub fn actor_type(&self) -> AuditActorType {
        self.actor_type_override
            .unwrap_or_else(|| self.principal.actor_type())
    }
}

pub(crate) fn extract_request_id(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::now_v7().to_string())
}
