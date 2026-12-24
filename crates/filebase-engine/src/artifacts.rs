use std::collections::HashMap;

use chrono::{DateTime, Utc};
use filebase_core::{
    AppError, Artifact, ArtifactCategory, ArtifactOrigin, ArtifactRendition, ArtifactVersion,
    AuditOutcome, Capability, RenditionKind,
};
use filebase_storage::S3Storage;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, QueryBuilder, Row, Transaction};
use uuid::Uuid;

use crate::audit::{AuditWrite, record_audit, record_audit_in_tx};
use crate::{AuthContext, FilebaseEngine};

const PRESIGN_PUT_TTL_SECS: u64 = 900;
const PRESIGN_GET_DEFAULT_TTL_SECS: u64 = 300;
const PRESIGN_GET_MAX_TTL_SECS: u64 = 300;
const READ_TEXT_DEFAULT_MAX_BYTES: u64 = 65_536;
const READ_TEXT_HARD_MAX_BYTES: u64 = 262_144;

#[derive(Debug, Deserialize)]
pub struct InitUploadInput {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default = "default_mime")]
    pub mime_type: String,
    pub folder_id: Option<Uuid>,
    pub artifact_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct InitUploadResponse {
    pub upload_mode: &'static str,
    pub blob_exists: bool,
    pub s3_key: String,
    pub sha256: String,
    pub upload_url: Option<String>,
    pub expires_in_secs: u64,
    pub max_upload_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct CompleteUploadInput {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default = "default_mime")]
    pub mime_type: String,
    pub folder_id: Option<Uuid>,
    pub artifact_id: Option<Uuid>,
    pub origin: Option<ArtifactOrigin>,
    pub category: Option<ArtifactCategory>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub dsh_session_id: Option<String>,
    pub agent_run_id: Option<String>,
    pub prompt_ref: Option<String>,
    pub sync_to_openviking: Option<bool>,
    pub dlp_policy: Option<serde_json::Value>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Serialize)]
pub struct ArtifactMutationResponse {
    pub artifact: Artifact,
    pub version: ArtifactVersion,
    pub deduplicated: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct ListArtifactsQuery {
    pub folder_id: Option<Uuid>,
    pub category: Option<String>,
    pub origin: Option<String>,
    pub q: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct RenditionSummary {
    pub id: Uuid,
    pub kind: String,
    pub status: String,
    pub parser_engine: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ArtifactWithRenditions {
    #[serde(flatten)]
    pub artifact: Artifact,
    pub renditions: Vec<RenditionSummary>,
}

#[derive(Debug, Serialize)]
pub struct ArtifactDetailResponse {
    pub artifact: Artifact,
    pub current_version: Option<ArtifactVersion>,
    pub renditions: Vec<ArtifactRendition>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ReadTextQuery {
    pub prefer_rendition: Option<String>,
    pub offset_bytes: Option<u64>,
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ReadTextResponse {
    pub artifact_id: Uuid,
    pub version_id: Uuid,
    pub version_no: i32,
    pub source: String,
    pub offset_bytes: u64,
    pub returned_bytes: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    pub content_text: String,
}

#[derive(Debug, Serialize)]
pub struct PresignedUrlResponse {
    pub artifact_id: Uuid,
    pub version_id: Uuid,
    pub version_no: i32,
    pub sha256: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub url: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct SaveAgentOutputInput {
    pub name: String,
    pub content_text: String,
    pub mime_type: Option<String>,
    pub folder_id: Option<Uuid>,
    pub dsh_session_id: String,
    pub agent_run_id: String,
    pub prompt_ref: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub sync_to_openviking: Option<bool>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Serialize)]
pub struct DeleteRestoreResponse {
    pub artifact_id: Uuid,
    pub deleted_at: Option<DateTime<Utc>>,
    pub purge_after: Option<DateTime<Utc>>,
    pub openviking_status: String,
}

#[derive(Debug, Deserialize)]
pub struct RequestRenditionInput {
    pub kind: String,
    pub parser_engine: Option<String>,
}

fn default_mime() -> String {
    "application/octet-stream".to_owned()
}

pub(crate) async fn require_project_cap_audited(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
    cap: Capability,
    action: &str,
    resource_type: &str,
    resource_id: &str,
) -> Result<(), AppError> {
    if !ctx.principal.is_trusted()
        && let Some(reason) = crate::auth::check_revoked(
            engine,
            ctx.tenant_id(),
            ctx.actor_id(),
            Some(&project_id.to_string()),
            ctx.principal.iat(),
            ctx.principal.authz_epoch(),
            ctx.principal.jti(),
        )
        .await?
    {
        let _ = record_audit(
            &engine.db,
            AuditWrite {
                tenant_id: ctx.tenant_id(),
                actor_id: Some(ctx.actor_id()),
                actor_type: ctx.actor_type(),
                dsh_session_id: ctx.session_id(),
                agent_run_id: None,
                request_id: &ctx.request_id,
                action: "auth.token_revoked",
                resource_type,
                resource_id,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Denied,
                details: serde_json::json!({
                    "project_id": project_id,
                    "reason": reason
                }),
            },
        )
        .await;
        return Err(AppError::Unauthorized(reason));
    }

    if let Err(err) = ctx.principal.require_project_cap(project_id, cap) {
        let _ = record_audit(
            &engine.db,
            AuditWrite {
                tenant_id: ctx.tenant_id(),
                actor_id: Some(ctx.actor_id()),
                actor_type: ctx.actor_type(),
                dsh_session_id: ctx.session_id(),
                agent_run_id: None,
                request_id: &ctx.request_id,
                action,
                resource_type,
                resource_id,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Denied,
                details: serde_json::json!({
                    "project_id": project_id,
                    "required_cap": format!("{cap:?}"),
                    "required_perm": err.required_perm(),
                    "reason": err.to_string()
                }),
            },
        )
        .await;
        return Err(err);
    }
    Ok(())
}

pub async fn init_upload(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
    input: InitUploadInput,
) -> Result<InitUploadResponse, AppError> {
    let pid_str = project_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        project_id,
        Capability::Upload,
        "access.denied",
        "project",
        &pid_str,
    )
    .await?;

    let name = input.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest(
            "artifact name cannot be empty".to_owned(),
        ));
    }
    if input.size_bytes > engine.config.max_upload_bytes {
        return Err(AppError::BadRequest(format!(
            "size_bytes {} exceeds max_upload_bytes {}",
            input.size_bytes, engine.config.max_upload_bytes
        )));
    }
    let sha256 = normalize_sha256(&input.sha256)?;
    ensure_project_active(&engine.db, ctx.tenant_id(), project_id).await?;
    if let Some(folder_id) = input.folder_id {
        ensure_folder_active(&engine.db, ctx.tenant_id(), project_id, folder_id).await?;
    }
    if let Some(artifact_id) = input.artifact_id {
        ensure_artifact_in_project(&engine.db, ctx.tenant_id(), project_id, artifact_id).await?;
    }

    let s3_key = S3Storage::tenant_blob_key(ctx.tenant_id(), &sha256)?;
    if let Some(row) = sqlx::query(
        r#"
        SELECT size_bytes, s3_key, av_scan_status
        FROM storage_blobs
        WHERE tenant_id = $1 AND sha256 = $2
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(&sha256)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to check blob dedup: {err}")))?
    {
        let av_status: String = row.get("av_scan_status");
        if av_status == "infected" {
            let _ = record_audit(
                &engine.db,
                AuditWrite {
                    tenant_id: ctx.tenant_id(),
                    actor_id: Some(ctx.actor_id()),
                    actor_type: ctx.actor_type(),
                    dsh_session_id: ctx.session_id(),
                    agent_run_id: None,
                    request_id: &ctx.request_id,
                    action: "upload.blocked_infected",
                    resource_type: "blob",
                    resource_id: &sha256,
                    artifact_sha256: Some(&sha256),
                    version_no: None,
                    outcome: AuditOutcome::Denied,
                    details: serde_json::json!({ "project_id": project_id }),
                },
            )
            .await;
            return Err(AppError::Forbidden(
                "blob is flagged as infected and cannot be uploaded".to_owned(),
            ));
        }
        let existing_size = row.get::<i64, _>("size_bytes").max(0) as u64;
        if existing_size != input.size_bytes {
            return Err(AppError::Conflict(format!(
                "sha256 {sha256} already exists with different size ({existing_size} vs {})",
                input.size_bytes
            )));
        }
        let existing_key: String = row.get("s3_key");
        return Ok(InitUploadResponse {
            upload_mode: "deduplicated",
            blob_exists: true,
            s3_key: existing_key,
            sha256,
            upload_url: None,
            expires_in_secs: 0,
            max_upload_bytes: engine.config.max_upload_bytes,
        });
    }

    let upload_url = engine
        .s3
        .presign_put(&s3_key, input.mime_type.trim(), PRESIGN_PUT_TTL_SECS)
        .await?;

    Ok(InitUploadResponse {
        upload_mode: "direct_s3",
        blob_exists: false,
        s3_key,
        sha256,
        upload_url: Some(upload_url),
        expires_in_secs: PRESIGN_PUT_TTL_SECS,
        max_upload_bytes: engine.config.max_upload_bytes,
    })
}

pub async fn complete_upload(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
    input: CompleteUploadInput,
) -> Result<ArtifactMutationResponse, AppError> {
    let pid_str = project_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        project_id,
        Capability::Upload,
        "access.denied",
        "project",
        &pid_str,
    )
    .await?;

    let name = input.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest(
            "artifact name cannot be empty".to_owned(),
        ));
    }
    if input.size_bytes > engine.config.max_upload_bytes {
        return Err(AppError::BadRequest(format!(
            "size_bytes {} exceeds max_upload_bytes {}",
            input.size_bytes, engine.config.max_upload_bytes
        )));
    }
    let sha256 = normalize_sha256(&input.sha256)?;
    let mime_type = input.mime_type.trim();
    let mime_type = if mime_type.is_empty() {
        "application/octet-stream"
    } else {
        mime_type
    };
    let s3_key = S3Storage::tenant_blob_key(ctx.tenant_id(), &sha256)?;

    let existing_blob = sqlx::query(
        r#"
        SELECT size_bytes, s3_key, av_scan_status
        FROM storage_blobs
        WHERE tenant_id = $1 AND sha256 = $2
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(&sha256)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to check existing blob: {err}")))?;

    let deduplicated = if let Some(row) = existing_blob {
        let av_status: String = row.get("av_scan_status");
        if av_status == "infected" {
            return Err(AppError::Forbidden(
                "blob is flagged as infected".to_owned(),
            ));
        }
        let existing_size = row.get::<i64, _>("size_bytes").max(0) as u64;
        if existing_size != input.size_bytes {
            return Err(AppError::Conflict(format!(
                "sha256 {sha256} already exists with different size ({existing_size} vs {})",
                input.size_bytes
            )));
        }
        true
    } else {
        // Zero-proxy verification: only HEAD the uploaded object in RustFS, never read its body.
        let head = engine.s3.head_object(&s3_key).await?.ok_or_else(|| {
            AppError::BadRequest(format!("object {s3_key} has not been uploaded to storage"))
        })?;
        if head.content_length != input.size_bytes {
            return Err(AppError::BadRequest(format!(
                "uploaded object size mismatch: expected {}, actual {}",
                input.size_bytes, head.content_length
            )));
        }
        false
    };

    if let Some(folder_id) = input.folder_id {
        ensure_folder_active(&engine.db, ctx.tenant_id(), project_id, folder_id).await?;
    }

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let sync_default = sqlx::query_scalar::<_, bool>(
        "SELECT sync_to_openviking_default FROM projects WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL",
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to fetch project: {err}")))?
    .ok_or_else(|| AppError::NotFound(format!("project {project_id} not found")))?;

    let blob_id = upsert_storage_blob(
        &mut tx,
        ctx.tenant_id(),
        &sha256,
        input.size_bytes as i64,
        mime_type,
        engine.s3.bucket(),
        &s3_key,
    )
    .await?;

    let (artifact, version, audit_action) = if let Some(artifact_id) = input.artifact_id {
        let locked = sqlx::query(
            r#"
            SELECT id, sync_to_openviking, openviking_uri
            FROM artifacts
            WHERE tenant_id = $1 AND project_id = $2 AND id = $3 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(ctx.tenant_id())
        .bind(project_id)
        .bind(artifact_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to lock artifact: {err}")))?
        .ok_or_else(|| AppError::NotFound(format!("artifact {artifact_id} not found")))?;

        let prev_sync: bool = locked.get("sync_to_openviking");
        let sync_ov = input.sync_to_openviking.unwrap_or(prev_sync);
        let ov_uri = locked
            .get::<Option<String>, _>("openviking_uri")
            .or_else(|| {
                sync_ov.then(|| default_openviking_uri(ctx.tenant_id(), project_id, artifact_id))
            });
        let ov_status = if sync_ov { "pending" } else { "disabled" };

        let next_version = sqlx::query_scalar::<_, i32>(
            "SELECT COALESCE(MAX(version_no), 0) + 1 FROM artifact_versions WHERE tenant_id = $1 AND artifact_id = $2",
        )
        .bind(ctx.tenant_id())
        .bind(artifact_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to compute version_no: {err}")))?;

        let version = insert_artifact_version(
            &mut tx,
            ctx.tenant_id(),
            artifact_id,
            next_version,
            blob_id,
            input.size_bytes as i64,
            mime_type,
            &sha256,
            "upload",
            input.comment.trim(),
            ctx.actor_id(),
        )
        .await?;

        let art_row = sqlx::query(
            r#"
            UPDATE artifacts
            SET name = $4,
                current_version_id = $5,
                sync_to_openviking = $6,
                openviking_uri = $7,
                openviking_status = $8,
                updated_at = now()
            WHERE tenant_id = $1 AND project_id = $2 AND id = $3
            RETURNING
                id, tenant_id, project_id, folder_id, name, origin, category,
                current_version_id, tags, dsh_session_id, agent_run_id, prompt_ref,
                sync_to_openviking, openviking_uri, openviking_status, dlp_policy,
                created_by, deleted_at, purge_after, created_at, updated_at
            "#,
        )
        .bind(ctx.tenant_id())
        .bind(project_id)
        .bind(artifact_id)
        .bind(name)
        .bind(version.id)
        .bind(sync_ov)
        .bind(&ov_uri)
        .bind(ov_status)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to update artifact: {err}")))?;

        (map_artifact(&art_row)?, version, "artifact.version_created")
    } else {
        let artifact_id = Uuid::now_v7();
        let origin = input.origin.unwrap_or(ArtifactOrigin::UserUpload);
        let category = input.category.unwrap_or(ArtifactCategory::Source);
        let sync_ov = input.sync_to_openviking.unwrap_or(sync_default);
        let ov_uri =
            sync_ov.then(|| default_openviking_uri(ctx.tenant_id(), project_id, artifact_id));
        let ov_status = if sync_ov { "pending" } else { "disabled" };
        let session_id = input
            .dsh_session_id
            .as_deref()
            .or_else(|| ctx.session_id())
            .map(ToOwned::to_owned);

        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, tenant_id, project_id, folder_id, name, origin, category,
                tags, dsh_session_id, agent_run_id, prompt_ref,
                sync_to_openviking, openviking_uri, openviking_status, dlp_policy, created_by
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11,
                $12, $13, $14, $15, $16
            )
            "#,
        )
        .bind(artifact_id)
        .bind(ctx.tenant_id())
        .bind(project_id)
        .bind(input.folder_id)
        .bind(name)
        .bind(origin.as_str())
        .bind(category.as_str())
        .bind(&input.tags)
        .bind(&session_id)
        .bind(input.agent_run_id.as_deref())
        .bind(input.prompt_ref.as_deref())
        .bind(sync_ov)
        .bind(&ov_uri)
        .bind(ov_status)
        .bind(&input.dlp_policy)
        .bind(ctx.actor_id())
        .execute(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to insert artifact: {err}")))?;

        let version = insert_artifact_version(
            &mut tx,
            ctx.tenant_id(),
            artifact_id,
            1,
            blob_id,
            input.size_bytes as i64,
            mime_type,
            &sha256,
            "upload",
            input.comment.trim(),
            ctx.actor_id(),
        )
        .await?;

        let art_row = sqlx::query(
            r#"
            UPDATE artifacts
            SET current_version_id = $3, updated_at = now()
            WHERE tenant_id = $1 AND id = $2
            RETURNING
                id, tenant_id, project_id, folder_id, name, origin, category,
                current_version_id, tags, dsh_session_id, agent_run_id, prompt_ref,
                sync_to_openviking, openviking_uri, openviking_status, dlp_policy,
                created_by, deleted_at, purge_after, created_at, updated_at
            "#,
        )
        .bind(ctx.tenant_id())
        .bind(artifact_id)
        .bind(version.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to link current version: {err}")))?;

        (map_artifact(&art_row)?, version, "artifact.uploaded")
    };

    if artifact.sync_to_openviking {
        insert_outbox_event(
            &mut tx,
            ctx.tenant_id(),
            "openviking.sync_requested",
            artifact.id,
            serde_json::json!({
                "tenant_id": ctx.tenant_id(),
                "project_id": project_id,
                "artifact_id": artifact.id,
                "version_id": version.id,
                "version_no": version.version_no,
                "sha256": sha256,
                "s3_key": s3_key,
                "openviking_uri": artifact.openviking_uri
            }),
        )
        .await?;
    }

    if engine.config.auto_rendition_on_upload {
        let auto_target = if mime_type.eq_ignore_ascii_case("application/pdf") {
            Some((RenditionKind::ParsedMarkdown, "mineru"))
        } else if mime_type.starts_with("audio/") || mime_type.starts_with("video/") {
            Some((RenditionKind::Transcript, "docling"))
        } else {
            None
        };
        if let Some((kind, parser_engine)) = auto_target {
            let rid = sqlx::query_scalar::<_, Uuid>(
                r#"
                INSERT INTO artifact_renditions (
                    id, tenant_id, artifact_id, version_id, kind, status, parser_engine
                ) VALUES ($1, $2, $3, $4, $5, 'pending', $6)
                ON CONFLICT (version_id, kind, parser_engine)
                DO UPDATE SET status = 'pending', updated_at = now()
                RETURNING id
                "#,
            )
            .bind(Uuid::now_v7())
            .bind(ctx.tenant_id())
            .bind(artifact.id)
            .bind(version.id)
            .bind(kind.as_str())
            .bind(parser_engine)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| {
                AppError::Internal(format!("failed to auto-enqueue rendition: {err}"))
            })?;

            insert_outbox_event(
                &mut tx,
                ctx.tenant_id(),
                "rendition.requested",
                artifact.id,
                serde_json::json!({
                    "tenant_id": ctx.tenant_id(),
                    "project_id": project_id,
                    "artifact_id": artifact.id,
                    "version_id": version.id,
                    "rendition_id": rid,
                    "kind": kind.as_str(),
                    "parser_engine": parser_engine
                }),
            )
            .await?;
        }
    }

    let aid_str = artifact.id.to_string();
    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: artifact
                .dsh_session_id
                .as_deref()
                .or_else(|| ctx.session_id()),
            agent_run_id: artifact.agent_run_id.as_deref(),
            request_id: &ctx.request_id,
            action: audit_action,
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: Some(&sha256),
            version_no: Some(version.version_no),
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "project_id": project_id,
                "name": artifact.name,
                "size_bytes": version.size_bytes,
                "deduplicated": deduplicated
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(ArtifactMutationResponse {
        artifact,
        version,
        deduplicated,
    })
}

pub async fn list_artifacts(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
    query: ListArtifactsQuery,
) -> Result<Vec<ArtifactWithRenditions>, AppError> {
    let pid_str = project_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        project_id,
        Capability::Read,
        "access.denied",
        "project",
        &pid_str,
    )
    .await?;

    let proj_exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE tenant_id = $1 AND id = $2)",
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .fetch_one(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to verify project: {err}")))?;
    if !proj_exists {
        return Err(AppError::NotFound(format!(
            "project {project_id} not found"
        )));
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let mut qb = QueryBuilder::<Postgres>::new(
        r#"
        SELECT
            id, tenant_id, project_id, folder_id, name, origin, category,
            current_version_id, tags, dsh_session_id, agent_run_id, prompt_ref,
            sync_to_openviking, openviking_uri, openviking_status, dlp_policy,
            created_by, deleted_at, purge_after, created_at, updated_at
        FROM artifacts
        WHERE tenant_id = "#,
    );
    qb.push_bind(ctx.tenant_id())
        .push(" AND project_id = ")
        .push_bind(project_id)
        .push(" AND deleted_at IS NULL");

    if let Some(folder_id) = query.folder_id {
        qb.push(" AND folder_id = ").push_bind(folder_id);
    }
    if let Some(cat_raw) = query
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let cat = ArtifactCategory::parse(cat_raw)
            .ok_or_else(|| AppError::BadRequest(format!("invalid category: {cat_raw}")))?;
        qb.push(" AND category = ").push_bind(cat.as_str());
    }
    if let Some(origin_raw) = query
        .origin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let origin = ArtifactOrigin::parse(origin_raw)
            .ok_or_else(|| AppError::BadRequest(format!("invalid origin: {origin_raw}")))?;
        qb.push(" AND origin = ").push_bind(origin.as_str());
    }
    if let Some(q) = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let pattern = format!("%{q}%");
        qb.push(" AND name ILIKE ").push_bind(pattern);
    }
    qb.push(" ORDER BY updated_at DESC LIMIT ")
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);

    let rows = qb
        .build()
        .fetch_all(&engine.db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to list artifacts: {err}")))?;

    let mut artifacts = Vec::with_capacity(rows.len());
    let mut version_ids = Vec::new();
    for row in &rows {
        let art = map_artifact(row)?;
        if let Some(vid) = art.current_version_id {
            version_ids.push(vid);
        }
        artifacts.push(art);
    }

    let mut renditions_by_ver: HashMap<Uuid, Vec<RenditionSummary>> = HashMap::new();
    if !version_ids.is_empty() {
        let rrows = sqlx::query(
            r#"
            SELECT id, version_id, kind, status, parser_engine, updated_at
            FROM artifact_renditions
            WHERE tenant_id = $1 AND version_id = ANY($2)
            ORDER BY kind ASC, updated_at DESC
            "#,
        )
        .bind(ctx.tenant_id())
        .bind(&version_ids)
        .fetch_all(&engine.db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to fetch renditions: {err}")))?;

        for rr in rrows {
            let vid: Uuid = rr.get("version_id");
            renditions_by_ver
                .entry(vid)
                .or_default()
                .push(RenditionSummary {
                    id: rr.get("id"),
                    kind: rr.get("kind"),
                    status: rr.get("status"),
                    parser_engine: rr.get("parser_engine"),
                    updated_at: rr.get("updated_at"),
                });
        }
    }

    Ok(artifacts
        .into_iter()
        .map(|artifact| {
            let renditions = artifact
                .current_version_id
                .and_then(|vid| renditions_by_ver.remove(&vid))
                .unwrap_or_default();
            ArtifactWithRenditions {
                artifact,
                renditions,
            }
        })
        .collect())
}

pub async fn get_artifact_detail(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
) -> Result<ArtifactDetailResponse, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, true).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        Capability::Read,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    let current_version = if let Some(vid) = artifact.current_version_id {
        let vrow = sqlx::query(
            r#"
            SELECT id, tenant_id, artifact_id, version_no, blob_id, size_bytes,
                   mime_type, sha256, source_kind, comment, created_by, created_at
            FROM artifact_versions
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(ctx.tenant_id())
        .bind(vid)
        .fetch_optional(&engine.db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to fetch current version: {err}")))?;
        vrow.as_ref().map(map_version)
    } else {
        None
    };

    let renditions = if let Some(vid) = artifact.current_version_id {
        let rrows = sqlx::query(
            r#"
            SELECT id, tenant_id, artifact_id, version_id, kind, status, parser_engine,
                   parser_version, blob_id, metadata, created_at, updated_at
            FROM artifact_renditions
            WHERE tenant_id = $1 AND version_id = $2
            ORDER BY kind ASC, updated_at DESC
            "#,
        )
        .bind(ctx.tenant_id())
        .bind(vid)
        .fetch_all(&engine.db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to fetch renditions: {err}")))?;
        rrows.iter().map(map_rendition).collect()
    } else {
        Vec::new()
    };

    Ok(ArtifactDetailResponse {
        artifact,
        current_version,
        renditions,
    })
}

pub async fn list_artifact_versions(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
) -> Result<Vec<ArtifactVersion>, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, true).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        Capability::Read,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    let rows = sqlx::query(
        r#"
        SELECT id, tenant_id, artifact_id, version_no, blob_id, size_bytes,
               mime_type, sha256, source_kind, comment, created_by, created_at
        FROM artifact_versions
        WHERE tenant_id = $1 AND artifact_id = $2
        ORDER BY version_no DESC
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(artifact_id)
    .fetch_all(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to list versions: {err}")))?;

    Ok(rows.iter().map(map_version).collect())
}

pub async fn read_artifact_text(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
    input: ReadTextQuery,
) -> Result<ReadTextResponse, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, false).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        Capability::Read,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    let version_id = artifact
        .current_version_id
        .ok_or_else(|| AppError::NotFound(format!("artifact {artifact_id} has no versions")))?;
    let (version, blob_key, av_status) =
        fetch_version_with_blob(&engine.db, ctx.tenant_id(), version_id).await?;
    if av_status == "infected" {
        return Err(AppError::Forbidden(
            "artifact blob is flagged as infected".to_owned(),
        ));
    }

    let mut source = "original".to_owned();
    let mut target_key = blob_key;
    if let Some(kind_raw) = input
        .prefer_rendition
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let kind = RenditionKind::parse(kind_raw)
            .ok_or_else(|| AppError::BadRequest(format!("invalid rendition kind: {kind_raw}")))?;
        let r_blob = sqlx::query(
            r#"
            SELECT b.s3_key, b.av_scan_status
            FROM artifact_renditions r
            JOIN storage_blobs b ON b.id = r.blob_id
            WHERE r.tenant_id = $1 AND r.version_id = $2 AND r.kind = $3 AND r.status = 'ready'
            ORDER BY r.updated_at DESC
            LIMIT 1
            "#,
        )
        .bind(ctx.tenant_id())
        .bind(version_id)
        .bind(kind.as_str())
        .fetch_optional(&engine.db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to fetch rendition blob: {err}")))?;

        if let Some(rr) = r_blob {
            let r_av: String = rr.get("av_scan_status");
            if r_av != "infected" {
                target_key = rr.get("s3_key");
                source = format!("rendition:{}", kind.as_str());
            }
        }
    }

    let offset_bytes = input.offset_bytes.unwrap_or(0);
    let max_bytes = input
        .max_bytes
        .unwrap_or(READ_TEXT_DEFAULT_MAX_BYTES)
        .clamp(1, READ_TEXT_HARD_MAX_BYTES);

    let read = engine
        .s3
        .get_range_bytes(&target_key, offset_bytes, max_bytes)
        .await?;
    let returned_bytes = read.bytes.len();
    let content_text = String::from_utf8_lossy(&read.bytes).into_owned();

    record_audit(
        &engine.db,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "dsh.artifact_referenced",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: Some(&version.sha256),
            version_no: Some(version.version_no),
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "source": source,
                "offset_bytes": offset_bytes,
                "returned_bytes": returned_bytes,
                "total_bytes": read.total_bytes,
                "truncated": read.truncated
            }),
        },
    )
    .await?;

    Ok(ReadTextResponse {
        artifact_id,
        version_id,
        version_no: version.version_no,
        source,
        offset_bytes: read.offset_bytes,
        returned_bytes,
        total_bytes: read.total_bytes,
        truncated: read.truncated,
        content_text,
    })
}

pub async fn get_preview_url(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
    ttl_secs: Option<u64>,
) -> Result<PresignedUrlResponse, AppError> {
    presign_artifact_get(
        engine,
        ctx,
        artifact_id,
        Capability::Preview,
        "artifact.previewed",
        ttl_secs,
        false,
    )
    .await
}

pub async fn get_download_url(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
    ttl_secs: Option<u64>,
) -> Result<PresignedUrlResponse, AppError> {
    presign_artifact_get(
        engine,
        ctx,
        artifact_id,
        Capability::Download,
        "artifact.downloaded",
        ttl_secs,
        true,
    )
    .await
}

async fn presign_artifact_get(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
    cap: Capability,
    action: &str,
    ttl_secs: Option<u64>,
    check_artifact_dlp_download: bool,
) -> Result<PresignedUrlResponse, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, false).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        cap,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    if check_artifact_dlp_download
        && !ctx.principal.is_trusted()
        && artifact
            .dlp_policy
            .as_ref()
            .and_then(|p| p.get("allow_download"))
            .and_then(serde_json::Value::as_bool)
            == Some(false)
    {
        let _ = record_audit(
            &engine.db,
            AuditWrite {
                tenant_id: ctx.tenant_id(),
                actor_id: Some(ctx.actor_id()),
                actor_type: ctx.actor_type(),
                dsh_session_id: ctx.session_id(),
                agent_run_id: None,
                request_id: &ctx.request_id,
                action: "access.denied",
                resource_type: "artifact",
                resource_id: &aid_str,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Denied,
                details: serde_json::json!({
                    "project_id": artifact.project_id,
                    "reason": "download blocked by artifact dlp_policy"
                }),
            },
        )
        .await;
        return Err(AppError::Forbidden(
            "download blocked by artifact dlp policy".to_owned(),
        ));
    }

    let version_id = artifact
        .current_version_id
        .ok_or_else(|| AppError::NotFound(format!("artifact {artifact_id} has no versions")))?;
    let (version, s3_key, av_status) =
        fetch_version_with_blob(&engine.db, ctx.tenant_id(), version_id).await?;
    if av_status == "infected" {
        let _ = record_audit(
            &engine.db,
            AuditWrite {
                tenant_id: ctx.tenant_id(),
                actor_id: Some(ctx.actor_id()),
                actor_type: ctx.actor_type(),
                dsh_session_id: ctx.session_id(),
                agent_run_id: None,
                request_id: &ctx.request_id,
                action: "access.denied",
                resource_type: "artifact",
                resource_id: &aid_str,
                artifact_sha256: Some(&version.sha256),
                version_no: Some(version.version_no),
                outcome: AuditOutcome::Denied,
                details: serde_json::json!({ "reason": "blob flagged as infected" }),
            },
        )
        .await;
        return Err(AppError::Forbidden(
            "artifact blob is flagged as infected".to_owned(),
        ));
    }

    let ttl = ttl_secs
        .unwrap_or(PRESIGN_GET_DEFAULT_TTL_SECS)
        .clamp(30, PRESIGN_GET_MAX_TTL_SECS);
    let url = engine.s3.presign_get(&s3_key, ttl).await?;

    record_audit(
        &engine.db,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action,
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: Some(&version.sha256),
            version_no: Some(version.version_no),
            outcome: AuditOutcome::Success,
            details: serde_json::json!({ "ttl_secs": ttl }),
        },
    )
    .await?;

    Ok(PresignedUrlResponse {
        artifact_id,
        version_id,
        version_no: version.version_no,
        sha256: version.sha256,
        mime_type: version.mime_type,
        size_bytes: version.size_bytes,
        url,
        expires_in_secs: ttl,
    })
}

pub async fn save_agent_output(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
    input: SaveAgentOutputInput,
) -> Result<ArtifactMutationResponse, AppError> {
    let pid_str = project_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        project_id,
        Capability::AgentWrite,
        "access.denied",
        "project",
        &pid_str,
    )
    .await?;

    let name = input.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest(
            "artifact name cannot be empty".to_owned(),
        ));
    }
    let dsh_session_id = input.dsh_session_id.trim();
    let agent_run_id = input.agent_run_id.trim();
    if dsh_session_id.is_empty() || agent_run_id.is_empty() {
        return Err(AppError::BadRequest(
            "dsh_session_id and agent_run_id are required".to_owned(),
        ));
    }

    let bytes = input.content_text.into_bytes();
    let size_u64 = bytes.len() as u64;
    if size_u64 > engine.config.max_upload_bytes {
        return Err(AppError::BadRequest(format!(
            "content size {size_u64} exceeds max_upload_bytes {}",
            engine.config.max_upload_bytes
        )));
    }
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let mime_type = input
        .mime_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("text/markdown; charset=utf-8");
    let s3_key = S3Storage::tenant_blob_key(ctx.tenant_id(), &sha256)?;

    if let Some(folder_id) = input.folder_id {
        ensure_folder_active(&engine.db, ctx.tenant_id(), project_id, folder_id).await?;
    }

    let existing = sqlx::query_scalar::<_, String>(
        "SELECT av_scan_status FROM storage_blobs WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(ctx.tenant_id())
    .bind(&sha256)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to check existing blob: {err}")))?;

    let deduplicated = match existing.as_deref() {
        Some("infected") => {
            return Err(AppError::Forbidden(
                "blob is flagged as infected".to_owned(),
            ));
        }
        Some(_) => true,
        None => {
            engine.s3.put_bytes(&s3_key, mime_type, bytes).await?;
            false
        }
    };

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let sync_default = sqlx::query_scalar::<_, bool>(
        "SELECT sync_to_openviking_default FROM projects WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL",
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to fetch project: {err}")))?
    .ok_or_else(|| AppError::NotFound(format!("project {project_id} not found")))?;

    let blob_id = upsert_storage_blob(
        &mut tx,
        ctx.tenant_id(),
        &sha256,
        size_u64 as i64,
        mime_type,
        engine.s3.bucket(),
        &s3_key,
    )
    .await?;

    let artifact_id = Uuid::now_v7();
    let sync_ov = input.sync_to_openviking.unwrap_or(sync_default);
    let ov_uri = sync_ov.then(|| default_openviking_uri(ctx.tenant_id(), project_id, artifact_id));
    let ov_status = if sync_ov { "pending" } else { "disabled" };

    sqlx::query(
        r#"
        INSERT INTO artifacts (
            id, tenant_id, project_id, folder_id, name, origin, category,
            tags, dsh_session_id, agent_run_id, prompt_ref,
            sync_to_openviking, openviking_uri, openviking_status, created_by
        ) VALUES (
            $1, $2, $3, $4, $5, 'agent_output', 'deliverable',
            $6, $7, $8, $9,
            $10, $11, $12, $13
        )
        "#,
    )
    .bind(artifact_id)
    .bind(ctx.tenant_id())
    .bind(project_id)
    .bind(input.folder_id)
    .bind(name)
    .bind(&input.tags)
    .bind(dsh_session_id)
    .bind(agent_run_id)
    .bind(input.prompt_ref.as_deref())
    .bind(sync_ov)
    .bind(&ov_uri)
    .bind(ov_status)
    .bind(ctx.actor_id())
    .execute(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to insert agent artifact: {err}")))?;

    let version = insert_artifact_version(
        &mut tx,
        ctx.tenant_id(),
        artifact_id,
        1,
        blob_id,
        size_u64 as i64,
        mime_type,
        &sha256,
        "agent_write",
        input.comment.trim(),
        ctx.actor_id(),
    )
    .await?;

    let art_row = sqlx::query(
        r#"
        UPDATE artifacts
        SET current_version_id = $3, updated_at = now()
        WHERE tenant_id = $1 AND id = $2
        RETURNING
            id, tenant_id, project_id, folder_id, name, origin, category,
            current_version_id, tags, dsh_session_id, agent_run_id, prompt_ref,
            sync_to_openviking, openviking_uri, openviking_status, dlp_policy,
            created_by, deleted_at, purge_after, created_at, updated_at
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(artifact_id)
    .bind(version.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to link agent version: {err}")))?;

    let artifact = map_artifact(&art_row)?;
    insert_outbox_event(
        &mut tx,
        ctx.tenant_id(),
        "agent.output_archived",
        artifact.id,
        serde_json::json!({
            "tenant_id": ctx.tenant_id(),
            "project_id": project_id,
            "artifact_id": artifact.id,
            "version_id": version.id,
            "dsh_session_id": dsh_session_id,
            "agent_run_id": agent_run_id,
            "sha256": sha256,
            "s3_key": s3_key
        }),
    )
    .await?;

    if sync_ov {
        insert_outbox_event(
            &mut tx,
            ctx.tenant_id(),
            "openviking.sync_requested",
            artifact.id,
            serde_json::json!({
                "tenant_id": ctx.tenant_id(),
                "project_id": project_id,
                "artifact_id": artifact.id,
                "version_id": version.id,
                "version_no": version.version_no,
                "sha256": sha256,
                "s3_key": s3_key,
                "openviking_uri": artifact.openviking_uri
            }),
        )
        .await?;
    }

    let aid_str = artifact.id.to_string();
    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: Some(dsh_session_id),
            agent_run_id: Some(agent_run_id),
            request_id: &ctx.request_id,
            action: "agent.output_archived",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: Some(&sha256),
            version_no: Some(1),
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "project_id": project_id,
                "name": artifact.name,
                "size_bytes": version.size_bytes,
                "prompt_ref": artifact.prompt_ref,
                "deduplicated": deduplicated
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(ArtifactMutationResponse {
        artifact,
        version,
        deduplicated,
    })
}

pub async fn soft_delete_artifact(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
) -> Result<DeleteRestoreResponse, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, true).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        Capability::Delete,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    if artifact.deleted_at.is_some() {
        return Ok(DeleteRestoreResponse {
            artifact_id,
            deleted_at: artifact.deleted_at,
            purge_after: artifact.purge_after,
            openviking_status: artifact.openviking_status,
        });
    }

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let row = sqlx::query(
        r#"
        UPDATE artifacts
        SET deleted_at = now(),
            purge_after = now() + make_interval(days => $3),
            openviking_status = CASE WHEN sync_to_openviking THEN 'pending' ELSE openviking_status END,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2
        RETURNING deleted_at, purge_after, openviking_status, sync_to_openviking, openviking_uri
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(artifact_id)
    .bind(engine.config.soft_delete_days as i32)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to soft-delete artifact: {err}")))?;

    let deleted_at: Option<DateTime<Utc>> = row.get("deleted_at");
    let purge_after: Option<DateTime<Utc>> = row.get("purge_after");
    let openviking_status: String = row.get("openviking_status");
    let sync_ov: bool = row.get("sync_to_openviking");
    let ov_uri: Option<String> = row.get("openviking_uri");

    insert_outbox_event(
        &mut tx,
        ctx.tenant_id(),
        "artifact.deleted",
        artifact_id,
        serde_json::json!({
            "tenant_id": ctx.tenant_id(),
            "project_id": artifact.project_id,
            "artifact_id": artifact_id,
            "sync_to_openviking": sync_ov,
            "openviking_uri": ov_uri,
            "purge_after": purge_after
        }),
    )
    .await?;

    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "artifact.deleted",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "project_id": artifact.project_id,
                "purge_after": purge_after,
                "sync_to_openviking": sync_ov
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(DeleteRestoreResponse {
        artifact_id,
        deleted_at,
        purge_after,
        openviking_status,
    })
}

pub async fn restore_artifact(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
) -> Result<DeleteRestoreResponse, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, true).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        Capability::Delete,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let row = sqlx::query(
        r#"
        UPDATE artifacts
        SET deleted_at = NULL,
            purge_after = NULL,
            openviking_status = CASE WHEN sync_to_openviking THEN 'pending' ELSE openviking_status END,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2
        RETURNING deleted_at, purge_after, openviking_status, sync_to_openviking, openviking_uri
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(artifact_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to restore artifact: {err}")))?;

    let deleted_at: Option<DateTime<Utc>> = row.get("deleted_at");
    let purge_after: Option<DateTime<Utc>> = row.get("purge_after");
    let openviking_status: String = row.get("openviking_status");
    let sync_ov: bool = row.get("sync_to_openviking");
    let ov_uri: Option<String> = row.get("openviking_uri");

    insert_outbox_event(
        &mut tx,
        ctx.tenant_id(),
        "artifact.restored",
        artifact_id,
        serde_json::json!({
            "tenant_id": ctx.tenant_id(),
            "project_id": artifact.project_id,
            "artifact_id": artifact_id,
            "sync_to_openviking": sync_ov,
            "openviking_uri": ov_uri
        }),
    )
    .await?;

    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "artifact.restored",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "project_id": artifact.project_id,
                "sync_to_openviking": sync_ov
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(DeleteRestoreResponse {
        artifact_id,
        deleted_at,
        purge_after,
        openviking_status,
    })
}

pub async fn request_rendition(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
    input: RequestRenditionInput,
) -> Result<ArtifactRendition, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, false).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        Capability::Read,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    let kind = RenditionKind::parse(&input.kind)
        .ok_or_else(|| AppError::BadRequest(format!("invalid rendition kind: {}", input.kind)))?;
    let parser_engine = input
        .parser_engine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(match kind {
            RenditionKind::ParsedMarkdown => "mineru",
            RenditionKind::Transcript => "docling",
            RenditionKind::PdfPreview => "collabora",
            RenditionKind::Thumbnail | RenditionKind::TranscodedMp4 | RenditionKind::Keyframes => {
                "ffmpeg"
            }
        });
    let version_id = artifact
        .current_version_id
        .ok_or_else(|| AppError::NotFound(format!("artifact {artifact_id} has no versions")))?;

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let row = sqlx::query(
        r#"
        INSERT INTO artifact_renditions (
            id, tenant_id, artifact_id, version_id, kind, status, parser_engine
        ) VALUES ($1, $2, $3, $4, $5, 'pending', $6)
        ON CONFLICT (version_id, kind, parser_engine)
        DO UPDATE SET status = 'pending', updated_at = now()
        RETURNING
            id, tenant_id, artifact_id, version_id, kind, status, parser_engine,
            parser_version, blob_id, metadata, created_at, updated_at
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(ctx.tenant_id())
    .bind(artifact_id)
    .bind(version_id)
    .bind(kind.as_str())
    .bind(parser_engine)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to upsert rendition: {err}")))?;

    let rendition = map_rendition(&row);
    insert_outbox_event(
        &mut tx,
        ctx.tenant_id(),
        "rendition.requested",
        artifact_id,
        serde_json::json!({
            "tenant_id": ctx.tenant_id(),
            "project_id": artifact.project_id,
            "artifact_id": artifact_id,
            "version_id": version_id,
            "rendition_id": rendition.id,
            "kind": rendition.kind,
            "parser_engine": rendition.parser_engine
        }),
    )
    .await?;

    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "rendition.requested",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "rendition_id": rendition.id,
                "kind": rendition.kind,
                "parser_engine": rendition.parser_engine
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(rendition)
}

pub async fn list_artifact_renditions(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
) -> Result<Vec<ArtifactRendition>, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, false).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        Capability::Read,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    let Some(version_id) = artifact.current_version_id else {
        return Ok(Vec::new());
    };

    let rows = sqlx::query(
        r#"
        SELECT id, tenant_id, artifact_id, version_id, kind, status, parser_engine,
               parser_version, blob_id, metadata, created_at, updated_at
        FROM artifact_renditions
        WHERE tenant_id = $1 AND artifact_id = $2 AND version_id = $3
        ORDER BY kind ASC, updated_at DESC
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(artifact_id)
    .bind(version_id)
    .fetch_all(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to list renditions: {err}")))?;

    Ok(rows.iter().map(map_rendition).collect())
}

pub async fn get_rendition_preview_url(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    artifact_id: Uuid,
    rendition_id: Uuid,
    ttl_secs: Option<u64>,
) -> Result<PresignedUrlResponse, AppError> {
    let artifact =
        fetch_artifact_for_tenant(&engine.db, ctx.tenant_id(), artifact_id, false).await?;
    let aid_str = artifact_id.to_string();
    require_project_cap_audited(
        engine,
        ctx,
        artifact.project_id,
        Capability::Preview,
        "access.denied",
        "artifact",
        &aid_str,
    )
    .await?;

    let row = sqlx::query(
        r#"
        SELECT
            r.status, r.kind, r.version_id,
            v.version_no,
            b.s3_key, b.sha256, b.mime_type, b.size_bytes, b.av_scan_status
        FROM artifact_renditions r
        JOIN artifact_versions v ON v.id = r.version_id
        LEFT JOIN storage_blobs b ON b.id = r.blob_id
        WHERE r.tenant_id = $1 AND r.artifact_id = $2 AND r.id = $3
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(artifact_id)
    .bind(rendition_id)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to fetch rendition preview: {err}")))?
    .ok_or_else(|| AppError::NotFound(format!("rendition {rendition_id} not found")))?;

    let status: String = row.get("status");
    if status != "ready" {
        return Err(AppError::Conflict(format!(
            "rendition {rendition_id} is not ready (status={status})"
        )));
    }
    let Some(s3_key) = row.get::<Option<String>, _>("s3_key") else {
        return Err(AppError::NotFound(format!(
            "rendition {rendition_id} has no backing blob"
        )));
    };
    let av_status: String = row.get("av_scan_status");
    if av_status == "infected" {
        return Err(AppError::Forbidden(
            "rendition blob is flagged as infected".to_owned(),
        ));
    }

    let version_id: Uuid = row.get("version_id");
    let version_no: i32 = row.get("version_no");
    let kind: String = row.get("kind");
    let sha256: String = row.get::<String, _>("sha256").trim().to_owned();
    let mime_type: String = row.get("mime_type");
    let size_bytes: i64 = row.get("size_bytes");
    let ttl = ttl_secs
        .unwrap_or(PRESIGN_GET_DEFAULT_TTL_SECS)
        .clamp(30, PRESIGN_GET_MAX_TTL_SECS);
    let url = engine.s3.presign_get(&s3_key, ttl).await?;

    record_audit(
        &engine.db,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "rendition.previewed",
            resource_type: "rendition",
            resource_id: &rendition_id.to_string(),
            artifact_sha256: Some(&sha256),
            version_no: Some(version_no),
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "artifact_id": artifact_id,
                "kind": kind,
                "ttl_secs": ttl
            }),
        },
    )
    .await?;

    Ok(PresignedUrlResponse {
        artifact_id,
        version_id,
        version_no,
        sha256,
        mime_type,
        size_bytes,
        url,
        expires_in_secs: ttl,
    })
}

fn normalize_sha256(raw: &str) -> Result<String, AppError> {
    let digest = raw.trim().to_ascii_lowercase();
    if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::BadRequest(
            "sha256 must be exactly 64 hex characters".to_owned(),
        ));
    }
    Ok(digest)
}

fn default_openviking_uri(_tenant_id: &str, project_id: Uuid, artifact_id: Uuid) -> String {
    format!("viking://resources/projects/{project_id}/{artifact_id}")
}

async fn ensure_project_active(
    db: &sqlx::PgPool,
    tenant_id: &str,
    project_id: Uuid,
) -> Result<(), AppError> {
    let ok = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(project_id)
    .fetch_one(db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to verify project: {err}")))?;
    if !ok {
        return Err(AppError::NotFound(format!(
            "project {project_id} not found"
        )));
    }
    Ok(())
}

async fn ensure_folder_active(
    db: &sqlx::PgPool,
    tenant_id: &str,
    project_id: Uuid,
    folder_id: Uuid,
) -> Result<(), AppError> {
    let ok = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM folders WHERE tenant_id = $1 AND project_id = $2 AND id = $3 AND deleted_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(folder_id)
    .fetch_one(db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to verify folder: {err}")))?;
    if !ok {
        return Err(AppError::NotFound(format!("folder {folder_id} not found")));
    }
    Ok(())
}

async fn ensure_artifact_in_project(
    db: &sqlx::PgPool,
    tenant_id: &str,
    project_id: Uuid,
    artifact_id: Uuid,
) -> Result<(), AppError> {
    let ok = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM artifacts WHERE tenant_id = $1 AND project_id = $2 AND id = $3 AND deleted_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(artifact_id)
    .fetch_one(db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to verify artifact: {err}")))?;
    if !ok {
        return Err(AppError::NotFound(format!(
            "artifact {artifact_id} not found"
        )));
    }
    Ok(())
}

pub async fn fetch_artifact_for_tenant(
    db: &sqlx::PgPool,
    tenant_id: &str,
    artifact_id: Uuid,
    include_deleted: bool,
) -> Result<Artifact, AppError> {
    let sql = if include_deleted {
        r#"
        SELECT
            id, tenant_id, project_id, folder_id, name, origin, category,
            current_version_id, tags, dsh_session_id, agent_run_id, prompt_ref,
            sync_to_openviking, openviking_uri, openviking_status, dlp_policy,
            created_by, deleted_at, purge_after, created_at, updated_at
        FROM artifacts
        WHERE tenant_id = $1 AND id = $2
        "#
    } else {
        r#"
        SELECT
            id, tenant_id, project_id, folder_id, name, origin, category,
            current_version_id, tags, dsh_session_id, agent_run_id, prompt_ref,
            sync_to_openviking, openviking_uri, openviking_status, dlp_policy,
            created_by, deleted_at, purge_after, created_at, updated_at
        FROM artifacts
        WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL
        "#
    };
    let row = sqlx::query(sql)
        .bind(tenant_id)
        .bind(artifact_id)
        .fetch_optional(db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to fetch artifact: {err}")))?
        .ok_or_else(|| AppError::NotFound(format!("artifact {artifact_id} not found")))?;
    map_artifact(&row)
}

pub async fn fetch_version_with_blob(
    db: &sqlx::PgPool,
    tenant_id: &str,
    version_id: Uuid,
) -> Result<(ArtifactVersion, String, String), AppError> {
    let row = sqlx::query(
        r#"
        SELECT
            v.id, v.tenant_id, v.artifact_id, v.version_no, v.blob_id, v.size_bytes,
            v.mime_type, v.sha256, v.source_kind, v.comment, v.created_by, v.created_at,
            b.s3_key, b.av_scan_status
        FROM artifact_versions v
        JOIN storage_blobs b ON b.id = v.blob_id
        WHERE v.tenant_id = $1 AND v.id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(version_id)
    .fetch_optional(db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to fetch version+blob: {err}")))?
    .ok_or_else(|| AppError::NotFound(format!("version {version_id} not found")))?;
    Ok((
        map_version(&row),
        row.get("s3_key"),
        row.get("av_scan_status"),
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn save_wopi_version(
    engine: &FilebaseEngine,
    tenant_id: &str,
    actor_id: &str,
    session_id: Option<&str>,
    request_id: &str,
    artifact_id: Uuid,
    bytes: Vec<u8>,
    mime_type: Option<&str>,
) -> Result<ArtifactMutationResponse, AppError> {
    let size_u64 = bytes.len() as u64;
    if size_u64 > engine.config.max_upload_bytes {
        return Err(AppError::BadRequest(format!(
            "content size {size_u64} exceeds max_upload_bytes {}",
            engine.config.max_upload_bytes
        )));
    }
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let s3_key = S3Storage::tenant_blob_key(tenant_id, &sha256)?;

    let artifact_pre = fetch_artifact_for_tenant(&engine.db, tenant_id, artifact_id, false).await?;
    let resolved_mime = if let Some(m) = mime_type.map(str::trim).filter(|s| !s.is_empty()) {
        m.to_owned()
    } else if let Some(vid) = artifact_pre.current_version_id {
        fetch_version_with_blob(&engine.db, tenant_id, vid)
            .await
            .map(|(v, _, _)| v.mime_type)
            .unwrap_or_else(|_| default_mime())
    } else {
        default_mime()
    };

    let existing_blob = sqlx::query_scalar::<_, String>(
        "SELECT av_scan_status FROM storage_blobs WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant_id)
    .bind(&sha256)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to check existing blob: {err}")))?;

    let deduplicated = match existing_blob.as_deref() {
        Some("infected") => {
            return Err(AppError::Forbidden(
                "blob is flagged as infected".to_owned(),
            ));
        }
        Some(_) => true,
        None => {
            engine.s3.put_bytes(&s3_key, &resolved_mime, bytes).await?;
            false
        }
    };

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let blob_id = upsert_storage_blob(
        &mut tx,
        tenant_id,
        &sha256,
        size_u64 as i64,
        &resolved_mime,
        engine.s3.bucket(),
        &s3_key,
    )
    .await?;

    let locked = sqlx::query(
        r#"
        SELECT id, project_id, sync_to_openviking, openviking_uri
        FROM artifacts
        WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL
        FOR UPDATE
        "#,
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to lock artifact: {err}")))?
    .ok_or_else(|| AppError::NotFound(format!("artifact {artifact_id} not found")))?;

    let project_id: Uuid = locked.get("project_id");
    let sync_ov: bool = locked.get("sync_to_openviking");
    let ov_uri = locked
        .get::<Option<String>, _>("openviking_uri")
        .or_else(|| sync_ov.then(|| default_openviking_uri(tenant_id, project_id, artifact_id)));
    let ov_status = if sync_ov { "pending" } else { "disabled" };

    let next_version = sqlx::query_scalar::<_, i32>(
        "SELECT COALESCE(MAX(version_no), 0) + 1 FROM artifact_versions WHERE tenant_id = $1 AND artifact_id = $2",
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to compute version_no: {err}")))?;

    let version = insert_artifact_version(
        &mut tx,
        tenant_id,
        artifact_id,
        next_version,
        blob_id,
        size_u64 as i64,
        &resolved_mime,
        &sha256,
        "wopi_save",
        "Saved via Collabora Online WOPI",
        actor_id,
    )
    .await?;

    let art_row = sqlx::query(
        r#"
        UPDATE artifacts
        SET current_version_id = $3,
            openviking_uri = $4,
            openviking_status = $5,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2
        RETURNING
            id, tenant_id, project_id, folder_id, name, origin, category,
            current_version_id, tags, dsh_session_id, agent_run_id, prompt_ref,
            sync_to_openviking, openviking_uri, openviking_status, dlp_policy,
            created_by, deleted_at, purge_after, created_at, updated_at
        "#,
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .bind(version.id)
    .bind(&ov_uri)
    .bind(ov_status)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to update artifact: {err}")))?;

    let artifact = map_artifact(&art_row)?;
    insert_outbox_event(
        &mut tx,
        tenant_id,
        "wopi.saved",
        artifact.id,
        serde_json::json!({
            "tenant_id": tenant_id,
            "project_id": project_id,
            "artifact_id": artifact.id,
            "version_id": version.id,
            "version_no": version.version_no,
            "sha256": sha256,
            "s3_key": s3_key
        }),
    )
    .await?;

    if sync_ov {
        insert_outbox_event(
            &mut tx,
            tenant_id,
            "openviking.sync_requested",
            artifact.id,
            serde_json::json!({
                "tenant_id": tenant_id,
                "project_id": project_id,
                "artifact_id": artifact.id,
                "version_id": version.id,
                "version_no": version.version_no,
                "sha256": sha256,
                "s3_key": s3_key,
                "openviking_uri": artifact.openviking_uri
            }),
        )
        .await?;
    }

    let aid_str = artifact.id.to_string();
    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id,
            actor_id: Some(actor_id),
            actor_type: filebase_core::AuditActorType::User,
            dsh_session_id: session_id,
            agent_run_id: None,
            request_id,
            action: "artifact.wopi_saved",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: Some(&sha256),
            version_no: Some(version.version_no),
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "project_id": project_id,
                "size_bytes": version.size_bytes,
                "deduplicated": deduplicated
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(ArtifactMutationResponse {
        artifact,
        version,
        deduplicated,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn create_wopi_relative_artifact(
    engine: &FilebaseEngine,
    tenant_id: &str,
    actor_id: &str,
    session_id: Option<&str>,
    request_id: &str,
    base_artifact_id: Uuid,
    target_name: &str,
    bytes: Vec<u8>,
) -> Result<ArtifactMutationResponse, AppError> {
    let name = target_name.trim();
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return Err(AppError::BadRequest(
            "invalid target file name for PUT_RELATIVE".to_owned(),
        ));
    }
    let size_u64 = bytes.len() as u64;
    if size_u64 > engine.config.max_upload_bytes {
        return Err(AppError::BadRequest(format!(
            "content size {size_u64} exceeds max_upload_bytes {}",
            engine.config.max_upload_bytes
        )));
    }
    let base = fetch_artifact_for_tenant(&engine.db, tenant_id, base_artifact_id, false).await?;
    let mime_type = if let Some(vid) = base.current_version_id {
        fetch_version_with_blob(&engine.db, tenant_id, vid)
            .await
            .map(|(v, _, _)| v.mime_type)
            .unwrap_or_else(|_| default_mime())
    } else {
        default_mime()
    };

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let s3_key = S3Storage::tenant_blob_key(tenant_id, &sha256)?;
    let existing = sqlx::query_scalar::<_, String>(
        "SELECT av_scan_status FROM storage_blobs WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant_id)
    .bind(&sha256)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to check existing blob: {err}")))?;

    let deduplicated = match existing.as_deref() {
        Some("infected") => {
            return Err(AppError::Forbidden(
                "blob is flagged as infected".to_owned(),
            ));
        }
        Some(_) => true,
        None => {
            engine.s3.put_bytes(&s3_key, &mime_type, bytes).await?;
            false
        }
    };

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let blob_id = upsert_storage_blob(
        &mut tx,
        tenant_id,
        &sha256,
        size_u64 as i64,
        &mime_type,
        engine.s3.bucket(),
        &s3_key,
    )
    .await?;

    let artifact_id = Uuid::now_v7();
    let sync_ov = base.sync_to_openviking;
    let ov_uri = sync_ov.then(|| default_openviking_uri(tenant_id, base.project_id, artifact_id));
    let ov_status = if sync_ov { "pending" } else { "disabled" };

    sqlx::query(
        r#"
        INSERT INTO artifacts (
            id, tenant_id, project_id, folder_id, name, origin, category,
            tags, dsh_session_id, sync_to_openviking, openviking_uri,
            openviking_status, dlp_policy, created_by
        ) VALUES (
            $1, $2, $3, $4, $5, 'user_upload', 'deliverable',
            $6, $7, $8, $9,
            $10, $11, $12
        )
        "#,
    )
    .bind(artifact_id)
    .bind(tenant_id)
    .bind(base.project_id)
    .bind(base.folder_id)
    .bind(name)
    .bind(&base.tags)
    .bind(session_id)
    .bind(sync_ov)
    .bind(&ov_uri)
    .bind(ov_status)
    .bind(&base.dlp_policy)
    .bind(actor_id)
    .execute(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to insert relative artifact: {err}")))?;

    let version = insert_artifact_version(
        &mut tx,
        tenant_id,
        artifact_id,
        1,
        blob_id,
        size_u64 as i64,
        &mime_type,
        &sha256,
        "wopi_save",
        "Created via Collabora Online WOPI PUT_RELATIVE",
        actor_id,
    )
    .await?;

    let art_row = sqlx::query(
        r#"
        UPDATE artifacts
        SET current_version_id = $3, updated_at = now()
        WHERE tenant_id = $1 AND id = $2
        RETURNING
            id, tenant_id, project_id, folder_id, name, origin, category,
            current_version_id, tags, dsh_session_id, agent_run_id, prompt_ref,
            sync_to_openviking, openviking_uri, openviking_status, dlp_policy,
            created_by, deleted_at, purge_after, created_at, updated_at
        "#,
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .bind(version.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to link relative version: {err}")))?;

    let artifact = map_artifact(&art_row)?;
    insert_outbox_event(
        &mut tx,
        tenant_id,
        "wopi.put_relative",
        artifact.id,
        serde_json::json!({
            "tenant_id": tenant_id,
            "project_id": artifact.project_id,
            "base_artifact_id": base_artifact_id,
            "artifact_id": artifact.id,
            "version_id": version.id,
            "sha256": sha256
        }),
    )
    .await?;

    if sync_ov {
        insert_outbox_event(
            &mut tx,
            tenant_id,
            "openviking.sync_requested",
            artifact.id,
            serde_json::json!({
                "tenant_id": tenant_id,
                "project_id": artifact.project_id,
                "artifact_id": artifact.id,
                "version_id": version.id,
                "version_no": version.version_no,
                "sha256": sha256,
                "s3_key": s3_key,
                "openviking_uri": artifact.openviking_uri
            }),
        )
        .await?;
    }

    let aid_str = artifact.id.to_string();
    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id,
            actor_id: Some(actor_id),
            actor_type: filebase_core::AuditActorType::User,
            dsh_session_id: session_id,
            agent_run_id: None,
            request_id,
            action: "artifact.wopi_put_relative",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: Some(&sha256),
            version_no: Some(1),
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "project_id": artifact.project_id,
                "base_artifact_id": base_artifact_id,
                "name": artifact.name,
                "deduplicated": deduplicated
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(ArtifactMutationResponse {
        artifact,
        version,
        deduplicated,
    })
}

pub async fn upsert_storage_blob(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    sha256: &str,
    size_bytes: i64,
    mime_type: &str,
    s3_bucket: &str,
    s3_key: &str,
) -> Result<Uuid, AppError> {
    let row = sqlx::query(
        r#"
        INSERT INTO storage_blobs (
            id, tenant_id, sha256, size_bytes, mime_type, s3_bucket, s3_key, ref_count
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, 1)
        ON CONFLICT (tenant_id, sha256)
        DO UPDATE SET ref_count = storage_blobs.ref_count + 1
        RETURNING id, size_bytes, av_scan_status
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(sha256)
    .bind(size_bytes)
    .bind(mime_type)
    .bind(s3_bucket)
    .bind(s3_key)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to upsert storage_blob: {err}")))?;

    let av_status: String = row.get("av_scan_status");
    if av_status == "infected" {
        return Err(AppError::Forbidden(
            "blob is flagged as infected".to_owned(),
        ));
    }
    let existing_size: i64 = row.get("size_bytes");
    if existing_size != size_bytes {
        return Err(AppError::Conflict(format!(
            "sha256 {sha256} already exists with different size ({existing_size} vs {size_bytes})"
        )));
    }
    Ok(row.get("id"))
}

#[allow(clippy::too_many_arguments)]
async fn insert_artifact_version(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    artifact_id: Uuid,
    version_no: i32,
    blob_id: Uuid,
    size_bytes: i64,
    mime_type: &str,
    sha256: &str,
    source_kind: &str,
    comment: &str,
    created_by: &str,
) -> Result<ArtifactVersion, AppError> {
    let row = sqlx::query(
        r#"
        INSERT INTO artifact_versions (
            id, tenant_id, artifact_id, version_no, blob_id, size_bytes,
            mime_type, sha256, source_kind, comment, created_by
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        RETURNING
            id, tenant_id, artifact_id, version_no, blob_id, size_bytes,
            mime_type, sha256, source_kind, comment, created_by, created_at
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(artifact_id)
    .bind(version_no)
    .bind(blob_id)
    .bind(size_bytes)
    .bind(mime_type)
    .bind(sha256)
    .bind(source_kind)
    .bind(comment)
    .bind(created_by)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to insert artifact_version: {err}")))?;
    Ok(map_version(&row))
}

pub async fn insert_outbox_event(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    event_type: &str,
    aggregate_id: Uuid,
    payload: serde_json::Value,
) -> Result<(), AppError> {
    sqlx::query(
        r#"
        INSERT INTO outbox_events (tenant_id, event_type, aggregate_id, payload)
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(tenant_id)
    .bind(event_type)
    .bind(aggregate_id)
    .bind(payload)
    .execute(&mut **tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to insert outbox event: {err}")))?;
    Ok(())
}

fn map_artifact(row: &sqlx::postgres::PgRow) -> Result<Artifact, AppError> {
    let origin_raw: String = row.get("origin");
    let category_raw: String = row.get("category");
    let origin = ArtifactOrigin::parse(&origin_raw)
        .ok_or_else(|| AppError::Internal(format!("invalid origin in db: {origin_raw}")))?;
    let category = ArtifactCategory::parse(&category_raw)
        .ok_or_else(|| AppError::Internal(format!("invalid category in db: {category_raw}")))?;
    Ok(Artifact {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        project_id: row.get("project_id"),
        folder_id: row.get("folder_id"),
        name: row.get("name"),
        origin,
        category,
        current_version_id: row.get("current_version_id"),
        tags: row.get("tags"),
        dsh_session_id: row.get("dsh_session_id"),
        agent_run_id: row.get("agent_run_id"),
        prompt_ref: row.get("prompt_ref"),
        sync_to_openviking: row.get("sync_to_openviking"),
        openviking_uri: row.get("openviking_uri"),
        openviking_status: row.get("openviking_status"),
        dlp_policy: row.get("dlp_policy"),
        created_by: row.get("created_by"),
        deleted_at: row.get("deleted_at"),
        purge_after: row.get("purge_after"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

fn map_version(row: &sqlx::postgres::PgRow) -> ArtifactVersion {
    let sha: String = row.get("sha256");
    ArtifactVersion {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        artifact_id: row.get("artifact_id"),
        version_no: row.get("version_no"),
        blob_id: row.get("blob_id"),
        size_bytes: row.get("size_bytes"),
        mime_type: row.get("mime_type"),
        sha256: sha.trim().to_owned(),
        source_kind: row.get("source_kind"),
        comment: row.get("comment"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
    }
}

fn map_rendition(row: &sqlx::postgres::PgRow) -> ArtifactRendition {
    ArtifactRendition {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        artifact_id: row.get("artifact_id"),
        version_id: row.get("version_id"),
        kind: row.get("kind"),
        status: row.get("status"),
        parser_engine: row.get("parser_engine"),
        parser_version: row.get("parser_version"),
        blob_id: row.get("blob_id"),
        metadata: row.get("metadata"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}
