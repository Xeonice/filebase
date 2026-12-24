use axum::http::HeaderMap;
use chrono::Utc;
use deadpool_redis::redis::AsyncCommands;
use filebase_core::{AppError, AuditActorType, AuditOutcome};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditWrite, record_audit};
use crate::{AuthContext, FilebaseEngine, extract_request_id};

const LEGACY_REVOKED_JTI_PREFIX: &str = "filebase:revoked:jti:";
const DEFAULT_REVOKE_TTL_SECS: u64 = 86_400;

pub fn key_jti(jti: &str) -> String {
    format!("revoke:jti:{jti}")
}

pub fn key_actor(tenant_id: &str, actor_id: &str) -> String {
    format!("revoke:actor:{tenant_id}:{actor_id}")
}

pub fn key_proj(tenant_id: &str, actor_id: &str, project_id: &str) -> String {
    format!("revoke:proj:{tenant_id}:{actor_id}:{project_id}")
}

pub fn key_epoch(tenant_id: &str, actor_id: &str) -> String {
    format!("revoke:epoch:{tenant_id}:{actor_id}")
}

pub fn key_cp_authz_epoch(actor_id: &str) -> String {
    format!("cp:authz_epoch:{actor_id}")
}

/// Unified revocation payload supporting both legacy `{ jti, ttl_secs }` and
/// Control Plane HANDOFF v1.1 `RevocationPayload`.
#[derive(Debug, Clone, Deserialize)]
pub struct RevocationInput {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub actor_id: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub min_authz_epoch: Option<i64>,
    #[serde(default)]
    pub revoke_before: Option<i64>,
    #[serde(default)]
    pub pause_sandboxes: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RevokeTokenResponse {
    pub revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_authz_epoch: Option<i64>,
    pub keys_written: Vec<String>,
    pub ttl_secs: u64,
}

pub async fn is_jti_revoked(engine: &FilebaseEngine, jti: &str) -> Result<bool, AppError> {
    let mut conn = engine
        .redis
        .get()
        .await
        .map_err(|err| AppError::Internal(format!("redis connection failed: {err}")))?;
    let canonical: Option<String> = conn
        .get(key_jti(jti))
        .await
        .map_err(|err| AppError::Internal(format!("redis get revocation failed: {err}")))?;
    if canonical.is_some() {
        return Ok(true);
    }
    let legacy: Option<String> = conn
        .get(format!("{LEGACY_REVOKED_JTI_PREFIX}{jti}"))
        .await
        .map_err(|err| AppError::Internal(format!("redis get legacy revocation failed: {err}")))?;
    Ok(legacy.is_some())
}

/// Consensus C revocation check against shared Redis keys:
/// `revoke:jti:{jti}`, `cp:authz_epoch:{actor}`, `revoke:actor:{tenant}:{actor}`,
/// `revoke:proj:{tenant}:{actor}:{proj}`, and `revoke:epoch:{tenant}:{actor}`
/// (plus legacy `filebase:revoked:jti:{jti}`).
pub async fn check_revoked(
    engine: &FilebaseEngine,
    tenant_id: &str,
    actor_id: &str,
    project_id: Option<&str>,
    iat: Option<i64>,
    authz_epoch: Option<i64>,
    jti: Option<&str>,
) -> Result<Option<String>, AppError> {
    let mut conn = engine
        .redis
        .get()
        .await
        .map_err(|err| AppError::Internal(format!("redis connection failed: {err}")))?;

    if let Some(j) = jti.map(str::trim).filter(|s| !s.is_empty()) {
        let canonical: Option<String> = conn
            .get(key_jti(j))
            .await
            .map_err(|err| AppError::Internal(format!("redis get jti revocation failed: {err}")))?;
        if canonical.is_some() {
            return Ok(Some(format!("jti {j} revoked in redis")));
        }
        let legacy: Option<String> = conn
            .get(format!("{LEGACY_REVOKED_JTI_PREFIX}{j}"))
            .await
            .map_err(|err| {
                AppError::Internal(format!("redis get legacy jti revocation failed: {err}"))
            })?;
        if legacy.is_some() {
            return Ok(Some(format!("jti {j} revoked in redis (legacy)")));
        }
    }

    let tid = tenant_id.trim();
    let aid = actor_id.trim();
    if !aid.is_empty() {
        let tenants = if tid.is_empty() {
            vec!["_"]
        } else {
            vec![tid, "_"]
        };
        if let Some(epoch) = authz_epoch {
            let cp_ep: Option<i64> = conn.get(key_cp_authz_epoch(aid)).await.map_err(|err| {
                AppError::Internal(format!("redis get cp:authz_epoch revocation failed: {err}"))
            })?;
            if let Some(min_epoch) = cp_ep
                && epoch < min_epoch
            {
                return Ok(Some(format!(
                    "actor {aid} authz_epoch {epoch} < cp:authz_epoch {min_epoch}"
                )));
            }
            for t in &tenants {
                let min_ep: Option<i64> = conn.get(key_epoch(t, aid)).await.map_err(|err| {
                    AppError::Internal(format!("redis get epoch revocation failed: {err}"))
                })?;
                if let Some(min_epoch) = min_ep
                    && epoch < min_epoch
                {
                    return Ok(Some(format!(
                        "actor {aid} authz_epoch {epoch} < {min_epoch}"
                    )));
                }
            }
        }
        if let Some(issued_at) = iat {
            for t in &tenants {
                let cutoff: Option<i64> = conn.get(key_actor(t, aid)).await.map_err(|err| {
                    AppError::Internal(format!("redis get actor revocation failed: {err}"))
                })?;
                if let Some(c) = cutoff
                    && issued_at < c
                {
                    return Ok(Some(format!("actor {aid} revoked before {c}")));
                }
            }
            if let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty())
                && !tid.is_empty()
            {
                let cutoff: Option<i64> =
                    conn.get(key_proj(tid, aid, pid)).await.map_err(|err| {
                        AppError::Internal(format!("redis get project revocation failed: {err}"))
                    })?;
                if let Some(c) = cutoff
                    && issued_at < c
                {
                    return Ok(Some(format!(
                        "actor {aid} revoked on project {pid} before {c}"
                    )));
                }
            }
        }
    }

    Ok(None)
}

pub async fn authenticate(
    engine: &FilebaseEngine,
    headers: &HeaderMap,
    actor_type_override: Option<AuditActorType>,
) -> Result<AuthContext, AppError> {
    let request_id = extract_request_id(headers);
    let principal = engine.auth.authenticate_headers_async(headers).await?;

    if !principal.is_trusted()
        && let Some(reason) = check_revoked(
            engine,
            principal.tenant_id(),
            principal.actor_id(),
            None,
            principal.iat(),
            principal.authz_epoch(),
            principal.jti(),
        )
        .await?
    {
        let actor_type = actor_type_override.unwrap_or_else(|| principal.actor_type());
        let res_id = principal.jti().unwrap_or_else(|| principal.actor_id());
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
                resource_id: res_id,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Denied,
                details: serde_json::json!({ "reason": reason }),
            },
        )
        .await;
        return Err(AppError::Unauthorized(reason));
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
    apply_revocation(
        engine,
        headers,
        RevocationInput {
            tenant_id: None,
            actor_id: None,
            project_id: None,
            jti: Some(jti.to_owned()),
            min_authz_epoch: None,
            revoke_before: None,
            pause_sandboxes: false,
            reason: Some("manual_jti_revoke".to_owned()),
            ttl_secs: Some(ttl_secs),
        },
    )
    .await
}

pub async fn apply_revocation(
    engine: &FilebaseEngine,
    headers: &HeaderMap,
    input: RevocationInput,
) -> Result<RevokeTokenResponse, AppError> {
    let request_id = extract_request_id(headers);
    engine.auth.verify_service_key_only(headers)?;

    let jti = input
        .jti
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let actor_id = input
        .actor_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let project_id = input
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if jti.is_none() && actor_id.is_none() {
        return Err(AppError::BadRequest(
            "revocation request requires at least 'jti' or 'actor_id'".to_owned(),
        ));
    }

    let hdr_tenant = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let tenant_key = input
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(hdr_tenant)
        .unwrap_or("_");
    let hdr_actor = headers
        .get("x-actor-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("control-plane");

    let ttl = input
        .ttl_secs
        .unwrap_or(DEFAULT_REVOKE_TTL_SECS)
        .clamp(60, 86_400);
    let cutoff = input
        .revoke_before
        .unwrap_or_else(|| Utc::now().timestamp());
    let mut keys_written = Vec::new();

    let mut conn = engine
        .redis
        .get()
        .await
        .map_err(|err| AppError::Internal(format!("redis connection failed: {err}")))?;

    if let Some(ref j) = jti {
        let k = key_jti(j);
        conn.set_ex::<_, _, ()>(&k, "1", ttl)
            .await
            .map_err(|err| AppError::Internal(format!("redis set_ex jti failed: {err}")))?;
        keys_written.push(k);
    }

    if let Some(ref aid) = actor_id {
        if let Some(ref pid) = project_id {
            let k = key_proj(tenant_key, aid, pid);
            let existing: Option<i64> = conn.get(&k).await.ok().flatten();
            let eff = existing.map_or(cutoff, |prev| prev.max(cutoff));
            conn.set_ex::<_, _, ()>(&k, eff, ttl)
                .await
                .map_err(|err| AppError::Internal(format!("redis set_ex proj failed: {err}")))?;
            keys_written.push(k);
        } else {
            let k = key_actor(tenant_key, aid);
            let existing: Option<i64> = conn.get(&k).await.ok().flatten();
            let eff = existing.map_or(cutoff, |prev| prev.max(cutoff));
            conn.set_ex::<_, _, ()>(&k, eff, ttl)
                .await
                .map_err(|err| AppError::Internal(format!("redis set_ex actor failed: {err}")))?;
            keys_written.push(k);

            if let Some(min_epoch) = input.min_authz_epoch {
                let ek = key_epoch(tenant_key, aid);
                let prev_ep: Option<i64> = conn.get(&ek).await.ok().flatten();
                let eff_ep = prev_ep.map_or(min_epoch, |prev| prev.max(min_epoch));
                conn.set_ex::<_, _, ()>(&ek, eff_ep, ttl)
                    .await
                    .map_err(|err| {
                        AppError::Internal(format!("redis set_ex epoch failed: {err}"))
                    })?;
                keys_written.push(ek);
            }
        }
    }

    let resource_id = jti.as_deref().or(actor_id.as_deref()).unwrap_or("unknown");
    let _ = record_audit(
        &engine.db,
        AuditWrite {
            tenant_id: tenant_key,
            actor_id: Some(hdr_actor),
            actor_type: AuditActorType::Service,
            dsh_session_id: None,
            agent_run_id: None,
            request_id: &request_id,
            action: "token.revoked",
            resource_type: "token",
            resource_id,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "actor_id": actor_id,
                "project_id": project_id,
                "min_authz_epoch": input.min_authz_epoch,
                "revoke_before": cutoff,
                "reason": input.reason,
                "keys_written": keys_written,
                "ttl_secs": ttl
            }),
        },
    )
    .await;

    Ok(RevokeTokenResponse {
        revoked: true,
        jti,
        actor_id,
        project_id,
        min_authz_epoch: input.min_authz_epoch,
        keys_written,
        ttl_secs: ttl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_revocation_key_formats_match_control_plane() {
        assert_eq!(key_jti("fb_123"), "revoke:jti:fb_123");
        assert_eq!(key_actor("t1", "u1"), "revoke:actor:t1:u1");
        assert_eq!(key_proj("t1", "u1", "p1"), "revoke:proj:t1:u1:p1");
        assert_eq!(key_epoch("t1", "u1"), "revoke:epoch:t1:u1");
        assert_eq!(key_cp_authz_epoch("u1"), "cp:authz_epoch:u1");
    }
}
