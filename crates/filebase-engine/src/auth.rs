use axum::http::HeaderMap;
use deadpool_redis::redis::AsyncCommands;
use filebase_core::{AppError, AuditActorType, AuditOutcome};
use serde::Serialize;

use crate::audit::{AuditWrite, record_audit};
use crate::{AuthContext, FilebaseEngine, extract_request_id};

const REVOKED_KEY_PREFIX: &str = "filebase:revoked:jti:";

#[derive(Debug, Clone, Serialize)]
pub struct RevokeTokenResponse {
    pub revoked: bool,
    pub jti: String,
    pub ttl_secs: u64,
}

pub async fn is_jti_revoked(engine: &FilebaseEngine, jti: &str) -> Result<bool, AppError> {
    let key = format!("{REVOKED_KEY_PREFIX}{jti}");
    let mut conn = engine
        .redis
        .get()
        .await
        .map_err(|err| AppError::Internal(format!("redis connection failed: {err}")))?;
    let revoked: Option<String> = conn
        .get(&key)
        .await
        .map_err(|err| AppError::Internal(format!("redis get revocation failed: {err}")))?;
    Ok(revoked.is_some())
}

pub async fn authenticate(
    engine: &FilebaseEngine,
    headers: &HeaderMap,
    actor_type_override: Option<AuditActorType>,
) -> Result<AuthContext, AppError> {
    let request_id = extract_request_id(headers);
    let principal = engine.auth.authenticate_headers(headers)?;

    if let Some(jti) = principal.jti()
        && is_jti_revoked(engine, jti).await?
    {
        let actor_type = actor_type_override.unwrap_or_else(|| principal.actor_type());
        let _ = record_audit(
            &engine.db,
            AuditWrite {
                tenant_id: principal.tenant_id(),
                actor_id: Some(principal.actor_id()),
                actor_type,
                dsh_session_id: principal.session_id(),
                agent_run_id: None,
                request_id: &request_id,
                action: "auth.token_revoked",
                resource_type: "token",
                resource_id: jti,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Denied,
                details: serde_json::json!({ "reason": "jti revoked in redis" }),
            },
        )
        .await;
        return Err(AppError::Unauthorized(
            "capability token has been revoked".to_owned(),
        ));
    }

    Ok(AuthContext {
        principal,
        request_id,
        actor_type_override,
    })
}

pub async fn revoke_jti(
    engine: &FilebaseEngine,
    headers: &HeaderMap,
    jti: &str,
    ttl_secs: u64,
) -> Result<RevokeTokenResponse, AppError> {
    let request_id = extract_request_id(headers);
    let principal = engine.auth.verify_trusted_only(headers)?;
    let jti = jti.trim();
    if jti.is_empty() {
        return Err(AppError::BadRequest("jti cannot be empty".to_owned()));
    }

    let ttl = ttl_secs.clamp(60, 86_400);
    let key = format!("{REVOKED_KEY_PREFIX}{jti}");
    let mut conn = engine
        .redis
        .get()
        .await
        .map_err(|err| AppError::Internal(format!("redis connection failed: {err}")))?;
    conn.set_ex::<_, _, ()>(&key, "1", ttl)
        .await
        .map_err(|err| AppError::Internal(format!("redis set_ex failed: {err}")))?;

    record_audit(
        &engine.db,
        AuditWrite {
            tenant_id: principal.tenant_id(),
            actor_id: Some(principal.actor_id()),
            actor_type: AuditActorType::Service,
            dsh_session_id: principal.session_id(),
            agent_run_id: None,
            request_id: &request_id,
            action: "token.revoked",
            resource_type: "token",
            resource_id: jti,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({ "ttl_secs": ttl }),
        },
    )
    .await?;

    Ok(RevokeTokenResponse {
        revoked: true,
        jti: jti.to_owned(),
        ttl_secs: ttl,
    })
}
