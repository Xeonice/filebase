use chrono::{DateTime, Utc};
use filebase_core::{AppError, AuditOutcome, Capability, Folder, Project};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::audit::{AuditWrite, record_audit_in_tx};
use crate::{AuthContext, FilebaseEngine};

#[derive(Debug, Deserialize)]
pub struct CreateProjectInput {
    pub id: Option<Uuid>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub sync_to_openviking_default: Option<bool>,
    pub dlp_defaults: Option<serde_json::Value>,
    #[serde(default)]
    pub archived: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateProjectInput {
    pub name: Option<String>,
    pub description: Option<String>,
    pub sync_to_openviking_default: Option<bool>,
    pub dlp_defaults: Option<serde_json::Value>,
    pub archived: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct CreateFolderInput {
    pub parent_id: Option<Uuid>,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct RevokeProjectSyncResponse {
    pub project_id: Uuid,
    pub affected_artifacts: u64,
    pub queued_event: &'static str,
}

pub async fn create_project(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    input: CreateProjectInput,
) -> Result<Project, AppError> {
    if !ctx.principal.is_trusted() {
        return Err(AppError::Forbidden(
            "creating projects requires trusted service key".to_owned(),
        ));
    }
    let name = input.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest(
            "project name cannot be empty".to_owned(),
        ));
    }
    let id = input.id.unwrap_or_else(Uuid::now_v7);
    let default_dlp = || {
        serde_json::json!({
            "allow_download": true,
            "allow_print": false,
            "allow_copy": false,
            "watermark": true
        })
    };
    let archived_at = input.archived.and_then(|a| a.then(Utc::now));

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let existing_tenant =
        sqlx::query_scalar::<_, String>("SELECT tenant_id FROM projects WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| {
                AppError::Internal(format!("failed to check existing project: {err}"))
            })?;

    let (row, audit_action) = match existing_tenant {
        Some(owner_tenant) if owner_tenant != ctx.tenant_id() => {
            return Err(AppError::Conflict(format!(
                "project id {id} already belongs to another tenant"
            )));
        }
        Some(_) => {
            let row = sqlx::query(
                r#"
                UPDATE projects
                SET name = $3,
                    description = $4,
                    sync_to_openviking_default = COALESCE($5, sync_to_openviking_default),
                    dlp_defaults = COALESCE($6, dlp_defaults),
                    archived_at = CASE
                        WHEN $7::boolean IS TRUE THEN COALESCE(archived_at, now())
                        WHEN $7::boolean IS FALSE THEN NULL
                        ELSE archived_at
                    END,
                    updated_at = now()
                WHERE tenant_id = $1 AND id = $2
                RETURNING
                    id, tenant_id, name, description, sync_to_openviking_default,
                    dlp_defaults, created_by, archived_at, created_at, updated_at
                "#,
            )
            .bind(ctx.tenant_id())
            .bind(id)
            .bind(name)
            .bind(input.description.trim())
            .bind(input.sync_to_openviking_default)
            .bind(input.dlp_defaults)
            .bind(input.archived)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_conflict_or_internal)?;
            (row, "project.synced")
        }
        None => {
            let row = sqlx::query(
                r#"
                INSERT INTO projects (
                    id, tenant_id, name, description, sync_to_openviking_default,
                    dlp_defaults, created_by, archived_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                RETURNING
                    id, tenant_id, name, description, sync_to_openviking_default,
                    dlp_defaults, created_by, archived_at, created_at, updated_at
                "#,
            )
            .bind(id)
            .bind(ctx.tenant_id())
            .bind(name)
            .bind(input.description.trim())
            .bind(input.sync_to_openviking_default.unwrap_or(false))
            .bind(input.dlp_defaults.unwrap_or_else(default_dlp))
            .bind(ctx.actor_id())
            .bind(archived_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_conflict_or_internal)?;
            (row, "project.created")
        }
    };

    let project = map_project(&row);
    let project_id_str = project.id.to_string();
    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: audit_action,
            resource_type: "project",
            resource_id: &project_id_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "name": project.name,
                "archived": project.archived_at.is_some(),
                "sync_to_openviking_default": project.sync_to_openviking_default
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(project)
}

pub async fn update_project(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
    input: UpdateProjectInput,
) -> Result<Project, AppError> {
    if !ctx.principal.is_trusted() {
        return Err(AppError::Forbidden(
            "updating projects requires trusted service key".to_owned(),
        ));
    }

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let existing = sqlx::query(
        r#"
        SELECT
            id, tenant_id, name, description, sync_to_openviking_default,
            dlp_defaults, created_by, archived_at, created_at, updated_at
        FROM projects
        WHERE tenant_id = $1 AND id = $2
        FOR UPDATE
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to fetch project: {err}")))?
    .ok_or_else(|| AppError::NotFound(format!("project {project_id} not found")))?;

    let cur = map_project(&existing);
    let next_name = match input.name.as_deref().map(str::trim) {
        Some(n) if !n.is_empty() => n.to_owned(),
        Some(_) => {
            return Err(AppError::BadRequest(
                "project name cannot be empty".to_owned(),
            ));
        }
        None => cur.name,
    };
    let next_desc = input
        .description
        .map(|d| d.trim().to_owned())
        .unwrap_or(cur.description);
    let next_sync = input
        .sync_to_openviking_default
        .unwrap_or(cur.sync_to_openviking_default);
    let next_dlp = input.dlp_defaults.unwrap_or(cur.dlp_defaults);

    let row = sqlx::query(
        r#"
        UPDATE projects
        SET name = $3,
            description = $4,
            sync_to_openviking_default = $5,
            dlp_defaults = $6,
            archived_at = CASE
                WHEN $7::boolean IS TRUE THEN COALESCE(archived_at, now())
                WHEN $7::boolean IS FALSE THEN NULL
                ELSE archived_at
            END,
            updated_at = now()
        WHERE tenant_id = $1 AND id = $2
        RETURNING
            id, tenant_id, name, description, sync_to_openviking_default,
            dlp_defaults, created_by, archived_at, created_at, updated_at
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .bind(&next_name)
    .bind(&next_desc)
    .bind(next_sync)
    .bind(next_dlp)
    .bind(input.archived)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_pg_conflict_or_internal)?;

    let project = map_project(&row);
    let pid_str = project.id.to_string();
    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "project.updated",
            resource_type: "project",
            resource_id: &pid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "name": project.name,
                "archived": project.archived_at.is_some(),
                "sync_to_openviking_default": project.sync_to_openviking_default
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(project)
}

pub async fn list_projects(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    include_archived: bool,
) -> Result<Vec<Project>, AppError> {
    let filtered_projects: Vec<Uuid>;
    let mut qb = QueryBuilder::<Postgres>::new(
        r#"
        SELECT
            id, tenant_id, name, description, sync_to_openviking_default,
            dlp_defaults, created_by, archived_at, created_at, updated_at
        FROM projects
        WHERE tenant_id = "#,
    );
    qb.push_bind(ctx.tenant_id());
    if !include_archived {
        qb.push(" AND archived_at IS NULL");
    }
    if let Some(allowed) = ctx.principal.allowed_projects() {
        if ctx.principal.is_trusted() {
            filtered_projects = allowed.to_vec();
        } else {
            let mut active = Vec::with_capacity(allowed.len());
            for pid in allowed {
                if crate::auth::check_revoked(
                    engine,
                    ctx.tenant_id(),
                    ctx.actor_id(),
                    Some(&pid.to_string()),
                    ctx.principal.iat(),
                    ctx.principal.authz_epoch(),
                    ctx.principal.jti(),
                )
                .await?
                .is_none()
                {
                    active.push(*pid);
                }
            }
            filtered_projects = active;
        }
        if filtered_projects.is_empty() {
            return Ok(Vec::new());
        }
        qb.push(" AND id = ANY(")
            .push_bind(filtered_projects.as_slice())
            .push(")");
    }
    qb.push(" ORDER BY created_at DESC");

    let rows = qb
        .build()
        .fetch_all(&engine.db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to list projects: {err}")))?;

    Ok(rows.iter().map(map_project).collect())
}

pub async fn get_project(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
) -> Result<Project, AppError> {
    let pid_str = project_id.to_string();
    crate::artifacts::require_project_cap_audited(
        engine,
        ctx,
        project_id,
        Capability::Read,
        "access.denied",
        "project",
        &pid_str,
    )
    .await?;

    let row = sqlx::query(
        r#"
        SELECT
            id, tenant_id, name, description, sync_to_openviking_default,
            dlp_defaults, created_by, archived_at, created_at, updated_at
        FROM projects
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to fetch project: {err}")))?
    .ok_or_else(|| AppError::NotFound(format!("project {project_id} not found")))?;

    Ok(map_project(&row))
}

pub async fn create_folder(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
    input: CreateFolderInput,
) -> Result<Folder, AppError> {
    let pid_str = project_id.to_string();
    crate::artifacts::require_project_cap_audited(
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
    if name.is_empty() || name.contains('/') {
        return Err(AppError::BadRequest(
            "folder name must be non-empty and cannot contain '/'".to_owned(),
        ));
    }

    let proj_exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL)",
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

    let segment = sanitize_path_segment(name);
    let path_ltree = match input.parent_id {
        Some(parent_id) => {
            let parent_path = sqlx::query_scalar::<_, String>(
                r#"
                SELECT path_ltree FROM folders
                WHERE tenant_id = $1 AND project_id = $2 AND id = $3 AND deleted_at IS NULL
                "#,
            )
            .bind(ctx.tenant_id())
            .bind(project_id)
            .bind(parent_id)
            .fetch_optional(&engine.db)
            .await
            .map_err(|err| AppError::Internal(format!("failed to fetch parent folder: {err}")))?
            .ok_or_else(|| AppError::NotFound(format!("parent folder {parent_id} not found")))?;
            format!("{parent_path}.{segment}")
        }
        None => segment,
    };

    let folder_id = Uuid::now_v7();
    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let row = sqlx::query(
        r#"
        INSERT INTO folders (id, tenant_id, project_id, parent_id, name, path_ltree, created_by)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING
            id, tenant_id, project_id, parent_id, name, path_ltree,
            created_by, deleted_at, created_at, updated_at
        "#,
    )
    .bind(folder_id)
    .bind(ctx.tenant_id())
    .bind(project_id)
    .bind(input.parent_id)
    .bind(name)
    .bind(&path_ltree)
    .bind(ctx.actor_id())
    .fetch_one(&mut *tx)
    .await
    .map_err(map_pg_conflict_or_internal)?;

    let folder = map_folder(&row);
    let fid_str = folder.id.to_string();
    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "folder.created",
            resource_type: "folder",
            resource_id: &fid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "project_id": project_id,
                "parent_id": folder.parent_id,
                "name": folder.name,
                "path_ltree": folder.path_ltree
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(folder)
}

pub async fn list_folders(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
) -> Result<Vec<Folder>, AppError> {
    let pid_str = project_id.to_string();
    crate::artifacts::require_project_cap_audited(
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

    let rows = sqlx::query(
        r#"
        SELECT
            id, tenant_id, project_id, parent_id, name, path_ltree,
            created_by, deleted_at, created_at, updated_at
        FROM folders
        WHERE tenant_id = $1 AND project_id = $2 AND deleted_at IS NULL
        ORDER BY path_ltree ASC, name ASC
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .fetch_all(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to list folders: {err}")))?;

    Ok(rows.iter().map(map_folder).collect())
}

pub async fn revoke_project_sync(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    project_id: Uuid,
) -> Result<RevokeProjectSyncResponse, AppError> {
    if !ctx.principal.is_trusted() {
        return Err(AppError::Forbidden(
            "revoking project sync requires trusted service key".to_owned(),
        ));
    }

    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin tx: {err}")))?;

    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE tenant_id = $1 AND id = $2)",
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to verify project: {err}")))?;
    if !exists {
        return Err(AppError::NotFound(format!(
            "project {project_id} not found"
        )));
    }

    sqlx::query(
        r#"
        UPDATE projects
        SET sync_to_openviking_default = false, updated_at = now()
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .execute(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to update project sync flag: {err}")))?;

    let affected = sqlx::query(
        r#"
        UPDATE artifacts
        SET sync_to_openviking = false,
            openviking_status = 'pending',
            updated_at = now()
        WHERE tenant_id = $1 AND project_id = $2
          AND (sync_to_openviking = true OR openviking_status IN ('pending', 'synced', 'failed'))
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .execute(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to mark artifacts pending purge: {err}")))?
    .rows_affected();

    let project_uri = format!("viking://resources/projects/{project_id}");
    sqlx::query(
        r#"
        INSERT INTO outbox_events (tenant_id, event_type, aggregate_id, payload)
        VALUES ($1, 'project.revoked', $2, $3)
        "#,
    )
    .bind(ctx.tenant_id())
    .bind(project_id)
    .bind(serde_json::json!({
        "tenant_id": ctx.tenant_id(),
        "project_id": project_id,
        "openviking_uri": project_uri,
        "affected_artifacts": affected
    }))
    .execute(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to insert project.revoked outbox: {err}")))?;

    let pid_str = project_id.to_string();
    record_audit_in_tx(
        &mut tx,
        AuditWrite {
            tenant_id: ctx.tenant_id(),
            actor_id: Some(ctx.actor_id()),
            actor_type: ctx.actor_type(),
            dsh_session_id: ctx.session_id(),
            agent_run_id: None,
            request_id: &ctx.request_id,
            action: "project.sync_revoked",
            resource_type: "project",
            resource_id: &pid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({
                "affected_artifacts": affected,
                "openviking_uri": project_uri
            }),
        },
    )
    .await?;

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit tx: {err}")))?;

    Ok(RevokeProjectSyncResponse {
        project_id,
        affected_artifacts: affected,
        queued_event: "project.revoked",
    })
}

fn sanitize_path_segment(name: &str) -> String {
    let out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "dir".to_owned()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn map_project(row: &sqlx::postgres::PgRow) -> Project {
    Project {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        name: row.get("name"),
        description: row.get("description"),
        sync_to_openviking_default: row.get("sync_to_openviking_default"),
        dlp_defaults: row.get("dlp_defaults"),
        created_by: row.get("created_by"),
        archived_at: row.get::<Option<DateTime<Utc>>, _>("archived_at"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn map_folder(row: &sqlx::postgres::PgRow) -> Folder {
    Folder {
        id: row.get("id"),
        tenant_id: row.get("tenant_id"),
        project_id: row.get("project_id"),
        parent_id: row.get("parent_id"),
        name: row.get("name"),
        path_ltree: row.get("path_ltree"),
        created_by: row.get("created_by"),
        deleted_at: row.get::<Option<DateTime<Utc>>, _>("deleted_at"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn map_pg_conflict_or_internal(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(db_err) = &err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::Conflict(format!("duplicate record: {}", db_err.message()));
    }
    AppError::Internal(format!("database error: {err}"))
}
