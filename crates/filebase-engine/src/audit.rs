use chrono::{DateTime, Utc};
use filebase_core::{AppError, AuditActorType, AuditEventRecord, AuditOutcome};
use serde::Deserialize;
use sqlx::{PgPool, Postgres, QueryBuilder, Row, Transaction};
use uuid::Uuid;

use crate::{AuthContext, FilebaseEngine};

pub struct AuditWrite<'a> {
    pub tenant_id: &'a str,
    pub actor_id: Option<&'a str>,
    pub actor_type: AuditActorType,
    pub dsh_session_id: Option<&'a str>,
    pub agent_run_id: Option<&'a str>,
    pub request_id: &'a str,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: &'a str,
    pub artifact_sha256: Option<&'a str>,
    pub version_no: Option<i32>,
    pub outcome: AuditOutcome,
    pub details: serde_json::Value,
}

#[derive(Debug, Default, Deserialize)]
pub struct ListAuditQuery {
    pub action: Option<String>,
    pub resource_id: Option<String>,
    pub outcome: Option<String>,
    pub limit: Option<i64>,
}

pub async fn record_audit(db: &PgPool, entry: AuditWrite<'_>) -> Result<(), AppError> {
    sqlx::query(
        r#"
        INSERT INTO audit_events (
            tenant_id, actor_id, actor_type, dsh_session_id, agent_run_id,
            request_id, action, resource_type, resource_id,
            artifact_sha256, version_no, outcome, details
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        "#,
    )
    .bind(entry.tenant_id)
    .bind(entry.actor_id)
    .bind(entry.actor_type.as_str())
    .bind(entry.dsh_session_id)
    .bind(entry.agent_run_id)
    .bind(entry.request_id)
    .bind(entry.action)
    .bind(entry.resource_type)
    .bind(entry.resource_id)
    .bind(entry.artifact_sha256)
    .bind(entry.version_no)
    .bind(entry.outcome.as_str())
    .bind(entry.details)
    .execute(db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to insert audit event: {err}")))?;
    Ok(())
}

pub async fn record_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    entry: AuditWrite<'_>,
) -> Result<(), AppError> {
    sqlx::query(
        r#"
        INSERT INTO audit_events (
            tenant_id, actor_id, actor_type, dsh_session_id, agent_run_id,
            request_id, action, resource_type, resource_id,
            artifact_sha256, version_no, outcome, details
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        "#,
    )
    .bind(entry.tenant_id)
    .bind(entry.actor_id)
    .bind(entry.actor_type.as_str())
    .bind(entry.dsh_session_id)
    .bind(entry.agent_run_id)
    .bind(entry.request_id)
    .bind(entry.action)
    .bind(entry.resource_type)
    .bind(entry.resource_id)
    .bind(entry.artifact_sha256)
    .bind(entry.version_no)
    .bind(entry.outcome.as_str())
    .bind(entry.details)
    .execute(&mut **tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to insert audit event in tx: {err}")))?;
    Ok(())
}

pub async fn list_audit_events(
    engine: &FilebaseEngine,
    ctx: &AuthContext,
    query: ListAuditQuery,
) -> Result<Vec<AuditEventRecord>, AppError> {
    if !ctx.principal.is_trusted() {
        return Err(AppError::Forbidden(
            "audit query requires trusted service key".to_owned(),
        ));
    }
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let mut qb = QueryBuilder::<Postgres>::new(
        r#"
        SELECT
            id, tenant_id, occurred_at, actor_id, actor_type, dsh_session_id,
            agent_run_id, request_id, action, resource_type, resource_id,
            artifact_sha256, version_no, outcome, details, forwarded_at
        FROM audit_events
        WHERE tenant_id = "#,
    );
    qb.push_bind(ctx.tenant_id());
    if let Some(action) = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        qb.push(" AND action = ").push_bind(action);
    }
    if let Some(resource_id) = query
        .resource_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        qb.push(" AND resource_id = ").push_bind(resource_id);
    }
    if let Some(outcome) = query
        .outcome
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        qb.push(" AND outcome = ").push_bind(outcome);
    }
    qb.push(" ORDER BY occurred_at DESC LIMIT ")
        .push_bind(limit);

    let rows = qb
        .build()
        .fetch_all(&engine.db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to list audit events: {err}")))?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let sha: Option<String> = row.get("artifact_sha256");
            AuditEventRecord {
                id: row.get::<Uuid, _>("id"),
                tenant_id: row.get("tenant_id"),
                occurred_at: row.get::<DateTime<Utc>, _>("occurred_at"),
                actor_id: row.get("actor_id"),
                actor_type: row.get("actor_type"),
                dsh_session_id: row.get("dsh_session_id"),
                agent_run_id: row.get("agent_run_id"),
                request_id: row.get("request_id"),
                action: row.get("action"),
                resource_type: row.get("resource_type"),
                resource_id: row.get("resource_id"),
                artifact_sha256: sha.map(|s| s.trim().to_owned()),
                version_no: row.get("version_no"),
                outcome: row.get("outcome"),
                details: row.get("details"),
                forwarded_at: row.get("forwarded_at"),
            }
        })
        .collect())
}
