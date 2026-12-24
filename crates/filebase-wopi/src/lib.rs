pub mod lock;
pub mod session;

use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use filebase_core::{AppError, AuditActorType, AuditOutcome, WopiTokenClaims};
use filebase_engine::FilebaseEngine;
use filebase_engine::artifacts::{
    create_wopi_relative_artifact, fetch_artifact_for_tenant, fetch_version_with_blob,
    save_wopi_version,
};
use filebase_engine::audit::{AuditWrite, record_audit};
use filebase_engine::auth::check_revoked;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::lock::LockOutcome;

pub const HEADER_WOPI_OVERRIDE: &str = "x-wopi-override";
pub const HEADER_WOPI_LOCK: &str = "x-wopi-lock";
pub const HEADER_WOPI_OLD_LOCK: &str = "x-wopi-oldlock";
pub const HEADER_WOPI_ITEM_VERSION: &str = "x-wopi-itemversion";
pub const HEADER_WOPI_SUGGESTED_TARGET: &str = "x-wopi-suggestedtarget";
pub const HEADER_WOPI_RELATIVE_TARGET: &str = "x-wopi-relativetarget";

#[derive(Debug, Default, Deserialize)]
struct WopiQuery {
    access_token: Option<String>,
}

/// Collabora Online CheckFileInfo payload (with locks + DLP controls).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CheckFileInfoResponse {
    pub base_file_name: String,
    pub owner_id: String,
    pub size: u64,
    pub version: String,
    #[serde(rename = "SHA256")]
    pub sha256: String,
    pub user_id: String,
    pub user_friendly_name: String,
    pub user_can_write: bool,
    pub supports_locks: bool,
    pub supports_get_lock: bool,
    pub supports_update: bool,
    pub disable_export: bool,
    pub disable_print: bool,
    pub disable_copy: bool,
    pub user_can_not_write_relative: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark_text: Option<String>,
}

/// Standard WOPI routes mounted at `/wopi` for Collabora Online (MPL 2.0).
/// Disables Axum's default 2 MB body limit while explicitly enforcing `max_upload_bytes`.
pub fn router(engine: FilebaseEngine) -> Router {
    Router::new()
        .route("/files/{id}", get(check_file_info).post(handle_wopi_post))
        .route("/files/{id}/contents", get(get_file).post(put_file))
        .layer(DefaultBodyLimit::disable())
        .with_state(engine)
}

async fn authenticate_wopi(
    engine: &FilebaseEngine,
    artifact_id: Uuid,
    query: &WopiQuery,
    headers: &HeaderMap,
) -> Result<(WopiTokenClaims, String), AppError> {
    let request_id = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::now_v7().to_string());

    let token = query
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| {
                    s.strip_prefix("Bearer ")
                        .or_else(|| s.strip_prefix("bearer "))
                })
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| AppError::Unauthorized("missing wopi access_token".to_owned()))?;

    let claims = engine.auth.verify_wopi_jwt(token)?;
    if claims.artifact_id != artifact_id {
        return Err(AppError::Forbidden(
            "wopi token is not scoped to this artifact".to_owned(),
        ));
    }

    if let Some(reason) = check_revoked(
        engine,
        &claims.tenant_id,
        &claims.actor_id,
        Some(&claims.project_id.to_string()),
        claims.source_iat,
        claims.source_authz_epoch,
        Some(&claims.jti),
    )
    .await?
    {
        audit_revoked(engine, &claims, &request_id, &claims.jti).await;
        return Err(AppError::Unauthorized(reason));
    }
    if let Some(src_jti) = claims.source_jti.as_deref()
        && let Some(reason) = check_revoked(
            engine,
            &claims.tenant_id,
            &claims.actor_id,
            Some(&claims.project_id.to_string()),
            claims.source_iat,
            claims.source_authz_epoch,
            Some(src_jti),
        )
        .await?
    {
        audit_revoked(engine, &claims, &request_id, src_jti).await;
        return Err(AppError::Unauthorized(reason));
    }

    Ok((claims, request_id))
}

async fn audit_revoked(
    engine: &FilebaseEngine,
    claims: &WopiTokenClaims,
    request_id: &str,
    revoked_jti: &str,
) {
    let _ = record_audit(
        &engine.db,
        AuditWrite {
            tenant_id: &claims.tenant_id,
            actor_id: Some(&claims.actor_id),
            actor_type: AuditActorType::User,
            dsh_session_id: claims.dsh_session_id.as_deref(),
            agent_run_id: None,
            request_id,
            action: "auth.token_revoked",
            resource_type: "token",
            resource_id: revoked_jti,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Denied,
            details: serde_json::json!({
                "surface": "wopi",
                "artifact_id": claims.artifact_id
            }),
        },
    )
    .await;
}

async fn check_file_info(
    State(engine): State<FilebaseEngine>,
    Path(id): Path<Uuid>,
    Query(query): Query<WopiQuery>,
    headers: HeaderMap,
) -> Result<Json<CheckFileInfoResponse>, AppError> {
    let (claims, _request_id) = authenticate_wopi(&engine, id, &query, &headers).await?;
    let artifact = fetch_artifact_for_tenant(&engine.db, &claims.tenant_id, id, false).await?;
    let version_id = artifact
        .current_version_id
        .ok_or_else(|| AppError::NotFound(format!("artifact {id} has no versions")))?;
    let (version, _s3_key, av_status) =
        fetch_version_with_blob(&engine.db, &claims.tenant_id, version_id).await?;
    if av_status == "infected" {
        return Err(AppError::Forbidden(
            "artifact blob is flagged as infected".to_owned(),
        ));
    }

    let friendly_name = claims
        .actor_display_name
        .clone()
        .unwrap_or_else(|| claims.actor_id.clone());

    Ok(Json(CheckFileInfoResponse {
        base_file_name: artifact.name,
        owner_id: artifact.created_by,
        size: version.size_bytes.max(0) as u64,
        version: format!("v{}", version.version_no),
        sha256: version.sha256,
        user_id: claims.actor_id,
        user_friendly_name: friendly_name,
        user_can_write: claims.can_write,
        supports_locks: true,
        supports_get_lock: true,
        supports_update: true,
        disable_export: !claims.dlp.allow_download,
        disable_print: !claims.dlp.allow_print,
        disable_copy: !claims.dlp.allow_copy,
        user_can_not_write_relative: !claims.can_write,
        watermark_text: claims.dlp.non_empty_watermark(),
    }))
}

async fn get_file(
    State(engine): State<FilebaseEngine>,
    Path(id): Path<Uuid>,
    Query(query): Query<WopiQuery>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (claims, _request_id) = authenticate_wopi(&engine, id, &query, &headers).await?;
    let artifact = fetch_artifact_for_tenant(&engine.db, &claims.tenant_id, id, false).await?;
    let version_id = artifact
        .current_version_id
        .ok_or_else(|| AppError::NotFound(format!("artifact {id} has no versions")))?;
    let (version, s3_key, av_status) =
        fetch_version_with_blob(&engine.db, &claims.tenant_id, version_id).await?;
    if av_status == "infected" {
        return Err(AppError::Forbidden(
            "artifact blob is flagged as infected".to_owned(),
        ));
    }

    let obj = engine.s3.get_object_stream(&s3_key).await?;
    let byte_stream = stream::unfold(obj.body, |mut s| async move {
        match s.next().await {
            Some(Ok(chunk)) => Some((Ok::<_, std::io::Error>(chunk), s)),
            Some(Err(err)) => Some((Err(std::io::Error::other(err.to_string())), s)),
            None => None,
        }
    });

    let content_type = obj
        .content_type
        .unwrap_or_else(|| version.mime_type.clone());
    let mut resp = Response::new(Body::from_stream(byte_stream));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    if let Ok(cl) = HeaderValue::from_str(&obj.content_length.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, cl);
    }
    if let Ok(ver) = HeaderValue::from_str(&format!("v{}", version.version_no)) {
        resp.headers_mut().insert(HEADER_WOPI_ITEM_VERSION, ver);
    }
    Ok(resp)
}

async fn handle_wopi_post(
    State(engine): State<FilebaseEngine>,
    Path(id): Path<Uuid>,
    Query(query): Query<WopiQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, AppError> {
    let (claims, request_id) = authenticate_wopi(&engine, id, &query, &headers).await?;
    let op = header_val(&headers, HEADER_WOPI_OVERRIDE)
        .unwrap_or("UNKNOWN")
        .to_ascii_uppercase();

    match op.as_str() {
        "GET_LOCK" => {
            let current = lock::get_lock(&engine, &claims.tenant_id, id)
                .await?
                .unwrap_or_default();
            Ok(empty_with_lock(StatusCode::OK, &current))
        }
        "LOCK" => {
            if !claims.can_write {
                return Err(AppError::Forbidden("wopi token is read-only".to_owned()));
            }
            let new_lock = header_val(&headers, HEADER_WOPI_LOCK)
                .ok_or_else(|| AppError::BadRequest("missing X-WOPI-Lock header".to_owned()))?;
            if let Some(old_lock) = header_val(&headers, HEADER_WOPI_OLD_LOCK) {
                let outcome = lock::unlock_and_relock(
                    &engine,
                    &claims.tenant_id,
                    id,
                    old_lock,
                    new_lock,
                    &claims.actor_id,
                )
                .await?;
                Ok(lock_outcome_response(outcome, new_lock))
            } else {
                let outcome =
                    lock::lock(&engine, &claims.tenant_id, id, new_lock, &claims.actor_id).await?;
                Ok(lock_outcome_response(outcome, new_lock))
            }
        }
        "REFRESH_LOCK" => {
            if !claims.can_write {
                return Err(AppError::Forbidden("wopi token is read-only".to_owned()));
            }
            let lock_id = header_val(&headers, HEADER_WOPI_LOCK)
                .ok_or_else(|| AppError::BadRequest("missing X-WOPI-Lock header".to_owned()))?;
            let outcome = lock::refresh_lock(&engine, &claims.tenant_id, id, lock_id).await?;
            Ok(lock_outcome_response(outcome, lock_id))
        }
        "UNLOCK" => {
            if !claims.can_write {
                return Err(AppError::Forbidden("wopi token is read-only".to_owned()));
            }
            let lock_id = header_val(&headers, HEADER_WOPI_LOCK)
                .ok_or_else(|| AppError::BadRequest("missing X-WOPI-Lock header".to_owned()))?;
            let outcome = lock::unlock(&engine, &claims.tenant_id, id, lock_id).await?;
            Ok(match outcome {
                LockOutcome::Ok => empty_with_lock(StatusCode::OK, ""),
                LockOutcome::Conflict { current_lock } => {
                    empty_with_lock(StatusCode::CONFLICT, &current_lock)
                }
            })
        }
        "PUT_RELATIVE" => {
            if !claims.can_write {
                return Err(AppError::Forbidden("wopi token is read-only".to_owned()));
            }
            let base_artifact =
                fetch_artifact_for_tenant(&engine.db, &claims.tenant_id, id, false).await?;
            let target_name = header_val(&headers, HEADER_WOPI_RELATIVE_TARGET)
                .or_else(|| header_val(&headers, HEADER_WOPI_SUGGESTED_TARGET))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("copy-of-{}", base_artifact.name));
            let bytes = read_body_limited(body, engine.config.max_upload_bytes).await?;
            let saved = create_wopi_relative_artifact(
                &engine,
                &claims.tenant_id,
                &claims.actor_id,
                claims.dsh_session_id.as_deref(),
                &request_id,
                id,
                &target_name,
                bytes,
            )
            .await?;
            let new_url = format!(
                "{}/wopi/files/{}",
                engine.config.wopi_base_url.trim_end_matches('/'),
                saved.artifact.id
            );
            Ok((
                StatusCode::OK,
                Json(serde_json::json!({
                    "Name": saved.artifact.name,
                    "Url": new_url,
                    "ArtifactId": saved.artifact.id,
                    "Version": format!("v{}", saved.version.version_no)
                })),
            )
                .into_response())
        }
        other => Err(AppError::BadRequest(format!(
            "unsupported X-WOPI-Override operation '{other}'"
        ))),
    }
}

async fn put_file(
    State(engine): State<FilebaseEngine>,
    Path(id): Path<Uuid>,
    Query(query): Query<WopiQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, AppError> {
    let (claims, request_id) = authenticate_wopi(&engine, id, &query, &headers).await?;
    if !claims.can_write {
        return Err(AppError::Forbidden("wopi token is read-only".to_owned()));
    }
    let artifact = fetch_artifact_for_tenant(&engine.db, &claims.tenant_id, id, false).await?;
    let current_size = if let Some(vid) = artifact.current_version_id {
        fetch_version_with_blob(&engine.db, &claims.tenant_id, vid)
            .await
            .map(|(v, _, _)| v.size_bytes)
            .unwrap_or(0)
    } else {
        0
    };
    let req_lock = header_val(&headers, HEADER_WOPI_LOCK);
    match lock::verify_lock_for_put(&engine, &claims.tenant_id, id, req_lock, current_size).await? {
        LockOutcome::Ok => {}
        LockOutcome::Conflict { current_lock } => {
            return Ok(empty_with_lock(StatusCode::CONFLICT, &current_lock));
        }
    }

    let bytes = read_body_limited(body, engine.config.max_upload_bytes).await?;
    let mime_type = header_val(&headers, header::CONTENT_TYPE.as_str());
    let saved = save_wopi_version(
        &engine,
        &claims.tenant_id,
        &claims.actor_id,
        claims.dsh_session_id.as_deref(),
        &request_id,
        id,
        bytes,
        mime_type,
    )
    .await?;

    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ver) = HeaderValue::from_str(&format!("v{}", saved.version.version_no)) {
        resp.headers_mut().insert(HEADER_WOPI_ITEM_VERSION, ver);
    }
    Ok(resp)
}

async fn read_body_limited(body: Body, max_bytes: u64) -> Result<Vec<u8>, AppError> {
    let limit = max_bytes.min(usize::MAX as u64) as usize;
    let bytes = to_bytes(body, limit).await.map_err(|err| {
        AppError::BadRequest(format!(
            "failed to read request body (limit {max_bytes} bytes): {err}"
        ))
    })?;
    Ok(bytes.to_vec())
}

fn header_val<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn lock_outcome_response(outcome: LockOutcome, acquired_lock: &str) -> Response {
    match outcome {
        LockOutcome::Ok => empty_with_lock(StatusCode::OK, acquired_lock),
        LockOutcome::Conflict { current_lock } => {
            empty_with_lock(StatusCode::CONFLICT, &current_lock)
        }
    }
}

fn empty_with_lock(status: StatusCode, lock_id: &str) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    if let Ok(val) = HeaderValue::from_str(lock_id) {
        resp.headers_mut().insert(HEADER_WOPI_LOCK, val);
    }
    resp
}
