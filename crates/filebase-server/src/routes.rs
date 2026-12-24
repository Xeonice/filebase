use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use filebase_core::AppError;
use filebase_engine::artifacts::{
    CompleteUploadInput, InitUploadInput, ListArtifactsQuery, ReadTextQuery, RequestRenditionInput,
    SaveAgentOutputInput, complete_upload, get_artifact_detail, get_download_url, get_preview_url,
    get_rendition_preview_url, init_upload, list_artifact_renditions, list_artifact_versions,
    list_artifacts, read_artifact_text, request_rendition, restore_artifact, save_agent_output,
    soft_delete_artifact,
};
use filebase_engine::audit::{ListAuditQuery, list_audit_events};
use filebase_engine::projects::{
    CreateFolderInput, CreateProjectInput, UpdateProjectInput, create_folder, create_project,
    get_project, list_folders, list_projects, revoke_project_sync, update_project,
};
use filebase_engine::{FilebaseEngine, RevocationInput};
use filebase_wopi::session::{OpenWopiSessionInput, open_wopi_session};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Default, Deserialize)]
struct ListProjectsQuery {
    #[serde(default)]
    include_archived: bool,
}

#[derive(Debug, Default, Deserialize)]
struct PresignUrlRequest {
    ttl_secs: Option<u64>,
}

pub fn api_router(engine: FilebaseEngine) -> Router {
    Router::new()
        .route("/internal/tokens/revoke", post(revoke_token))
        .route("/internal/projects", post(post_project))
        .route(
            "/internal/projects/{project_id}",
            patch(patch_internal_project),
        )
        .route(
            "/internal/projects/{project_id}/revoke-sync",
            post(post_revoke_project_sync),
        )
        .route("/api/v1/audit-events", get(get_audit_events))
        .route("/api/v1/projects", get(get_projects).post(post_project))
        .route("/api/v1/projects/{project_id}", get(get_project_by_id))
        .route(
            "/api/v1/projects/{project_id}/folders",
            get(get_folders).post(post_folder),
        )
        .route(
            "/api/v1/projects/{project_id}/uploads/init",
            post(post_upload_init),
        )
        .route(
            "/api/v1/projects/{project_id}/uploads/complete",
            post(post_upload_complete),
        )
        .route(
            "/api/v1/projects/{project_id}/artifacts",
            get(get_artifacts),
        )
        .route(
            "/api/v1/projects/{project_id}/agent-outputs",
            post(post_agent_output),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}",
            get(get_artifact).delete(delete_artifact),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}/versions",
            get(get_artifact_versions),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}/text",
            get(get_artifact_text),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}/preview-url",
            post(post_preview_url),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}/download-url",
            post(post_download_url),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}/restore",
            post(post_restore_artifact),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}/renditions",
            get(get_artifact_renditions).post(post_request_rendition),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}/renditions/{rendition_id}/preview-url",
            post(post_rendition_preview_url),
        )
        .route(
            "/api/v1/artifacts/{artifact_id}/wopi-session",
            post(post_open_wopi_session),
        )
        .with_state(engine)
}

async fn revoke_token(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Json(payload): Json<RevocationInput>,
) -> Result<Json<serde_json::Value>, AppError> {
    let resp = engine.apply_revocation(&headers, payload).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn patch_internal_project(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    Json(input): Json<UpdateProjectInput>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let project = update_project(&engine, &ctx, project_id, input).await?;
    Ok(Json(serde_json::json!({ "project": project })))
}

async fn get_audit_events(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Query(query): Query<ListAuditQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let events = list_audit_events(&engine, &ctx, query).await?;
    Ok(Json(serde_json::json!({ "events": events })))
}

async fn post_project(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Json(input): Json<CreateProjectInput>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let project = create_project(&engine, &ctx, input).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "project": project })),
    ))
}

async fn get_projects(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Query(query): Query<ListProjectsQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let projects = list_projects(&engine, &ctx, query.include_archived).await?;
    Ok(Json(serde_json::json!({
        "tenant_id": ctx.tenant_id(),
        "actor_id": ctx.actor_id(),
        "projects": projects
    })))
}

async fn get_project_by_id(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let project = get_project(&engine, &ctx, project_id).await?;
    Ok(Json(serde_json::json!({ "project": project })))
}

async fn post_folder(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    Json(input): Json<CreateFolderInput>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let folder = create_folder(&engine, &ctx, project_id, input).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "folder": folder })),
    ))
}

async fn get_folders(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let folders = list_folders(&engine, &ctx, project_id).await?;
    Ok(Json(serde_json::json!({ "folders": folders })))
}

async fn post_upload_init(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    Json(input): Json<InitUploadInput>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let resp = init_upload(&engine, &ctx, project_id, input).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn post_upload_complete(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    Json(input): Json<CompleteUploadInput>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let resp = complete_upload(&engine, &ctx, project_id, input).await?;
    Ok((
        StatusCode::CREATED,
        Json(
            serde_json::to_value(resp)
                .map_err(|err| AppError::Internal(format!("serialization error: {err}")))?,
        ),
    ))
}

async fn get_artifacts(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    Query(query): Query<ListArtifactsQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let artifacts = list_artifacts(&engine, &ctx, project_id, query).await?;
    Ok(Json(serde_json::json!({ "artifacts": artifacts })))
}

async fn post_agent_output(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    Json(input): Json<SaveAgentOutputInput>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let resp = save_agent_output(&engine, &ctx, project_id, input).await?;
    Ok((
        StatusCode::CREATED,
        Json(
            serde_json::to_value(resp)
                .map_err(|err| AppError::Internal(format!("serialization error: {err}")))?,
        ),
    ))
}

async fn get_artifact(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let detail = get_artifact_detail(&engine, &ctx, artifact_id).await?;
    Ok(Json(serde_json::to_value(detail).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn delete_artifact(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let resp = soft_delete_artifact(&engine, &ctx, artifact_id).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn get_artifact_versions(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let versions = list_artifact_versions(&engine, &ctx, artifact_id).await?;
    Ok(Json(serde_json::json!({ "versions": versions })))
}

async fn get_artifact_text(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
    Query(query): Query<ReadTextQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let resp = read_artifact_text(&engine, &ctx, artifact_id, query).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn post_preview_url(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
    body: Option<Json<PresignUrlRequest>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let ttl = body.and_then(|b| b.0.ttl_secs);
    let resp = get_preview_url(&engine, &ctx, artifact_id, ttl).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn post_download_url(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
    body: Option<Json<PresignUrlRequest>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let ttl = body.and_then(|b| b.0.ttl_secs);
    let resp = get_download_url(&engine, &ctx, artifact_id, ttl).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn post_restore_artifact(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let resp = restore_artifact(&engine, &ctx, artifact_id).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn get_artifact_renditions(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let renditions = list_artifact_renditions(&engine, &ctx, artifact_id).await?;
    Ok(Json(serde_json::json!({ "renditions": renditions })))
}

async fn post_rendition_preview_url(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path((artifact_id, rendition_id)): Path<(Uuid, Uuid)>,
    body: Option<Json<PresignUrlRequest>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let ttl = body.and_then(|b| b.0.ttl_secs);
    let resp = get_rendition_preview_url(&engine, &ctx, artifact_id, rendition_id, ttl).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn post_request_rendition(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
    Json(input): Json<RequestRenditionInput>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let rendition = request_rendition(&engine, &ctx, artifact_id, input).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "rendition": rendition })),
    ))
}

async fn post_open_wopi_session(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(artifact_id): Path<Uuid>,
    body: Option<Json<OpenWopiSessionInput>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let input = body.map(|b| b.0).unwrap_or_default();
    let resp = open_wopi_session(&engine, &ctx, artifact_id, input).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}

async fn post_revoke_project_sync(
    State(engine): State<FilebaseEngine>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctx = engine.authenticate(&headers, None).await?;
    let resp = revoke_project_sync(&engine, &ctx, project_id).await?;
    Ok(Json(serde_json::to_value(resp).map_err(|err| {
        AppError::Internal(format!("serialization error: {err}"))
    })?))
}
