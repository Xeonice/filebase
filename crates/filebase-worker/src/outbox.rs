use std::sync::Arc;

use anyhow::Context;
use chrono::{DateTime, Utc};
use filebase_core::{AuditActorType, AuditOutcome};
use filebase_engine::audit::{AuditWrite, record_audit};
use filebase_storage::S3Storage;
use futures_util::future::join_all;
use sqlx::{PgPool, Row};
use tracing::{info, warn};
use uuid::Uuid;

use crate::openviking::OpenVikingClient;
use crate::rendition::{RunnerRegistry, execute_rendition_job};

pub const MAX_RETRIES: i32 = 5;

#[derive(Debug, Clone)]
pub struct ClaimedEvent {
    pub id: Uuid,
    pub tenant_id: String,
    pub event_type: String,
    pub aggregate_id: Uuid,
    pub payload: serde_json::Value,
    pub retry_count: i32,
}

#[derive(Debug, Default)]
pub struct BatchStats {
    pub claimed: usize,
    pub succeeded: usize,
    pub retried: usize,
    pub dead_lettered: usize,
}

pub fn retry_backoff_secs(retry_count: i32) -> i32 {
    let exp = retry_count.clamp(0, 10) as u32;
    (5u64.saturating_mul(1u64 << exp)).min(300) as i32
}

/// Claim pending outbox events in a short transaction and immediately release DB locks
/// before performing external S3/OpenViking/Runner network calls.
pub async fn claim_pending_events(db: &PgPool, limit: i64) -> anyhow::Result<Vec<ClaimedEvent>> {
    let mut tx = db.begin().await?;
    let rows = sqlx::query(
        r#"
        SELECT id, tenant_id, event_type, aggregate_id, payload, retry_count
        FROM outbox_events
        WHERE status = 'pending' AND next_retry_at <= now()
        ORDER BY created_at ASC
        LIMIT $1
        FOR UPDATE SKIP LOCKED
        "#,
    )
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;

    if rows.is_empty() {
        tx.commit().await?;
        return Ok(Vec::new());
    }

    let mut events = Vec::with_capacity(rows.len());
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.try_get("id")?;
        ids.push(id);
        events.push(ClaimedEvent {
            id,
            tenant_id: row.try_get("tenant_id")?,
            event_type: row.try_get("event_type")?,
            aggregate_id: row.try_get("aggregate_id")?,
            payload: row.try_get("payload")?,
            retry_count: row.try_get("retry_count")?,
        });
    }

    sqlx::query("UPDATE outbox_events SET status = 'processing' WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(events)
}

/// Process claimed events concurrently so I/O & FFmpeg tasks are not blocked by GPU work,
/// while MinerU & Docling serialize cleanly behind `runners.gpu_gate`.
pub async fn process_batch(
    db: &PgPool,
    s3: &S3Storage,
    ov: Option<&Arc<dyn OpenVikingClient>>,
    runners: &Arc<RunnerRegistry>,
    limit: i64,
) -> anyhow::Result<BatchStats> {
    let events = claim_pending_events(db, limit).await?;
    let mut stats = BatchStats {
        claimed: events.len(),
        ..Default::default()
    };

    let outcomes = join_all(events.into_iter().map(|event| async move {
        match process_event(db, s3, ov, runners, &event).await {
            Ok(()) => {
                mark_done(db, event.id).await?;
                Ok::<_, anyhow::Error>(0u8)
            }
            Err(err) => {
                let err_msg = err.to_string();
                warn!(
                    event_id = %event.id,
                    event_type = %event.event_type,
                    retry_count = event.retry_count,
                    error = %err_msg,
                    "outbox event processing failed"
                );
                let max_retries = if event.event_type == "rendition.requested" {
                    runners.max_retries
                } else {
                    MAX_RETRIES
                };
                let dead = mark_retry_or_dead_letter(db, &event, &err_msg, max_retries).await?;
                Ok(if dead { 2u8 } else { 1u8 })
            }
        }
    }))
    .await;

    for outcome in outcomes {
        match outcome? {
            0 => stats.succeeded += 1,
            1 => stats.retried += 1,
            _ => stats.dead_lettered += 1,
        }
    }

    Ok(stats)
}

async fn process_event(
    db: &PgPool,
    s3: &S3Storage,
    ov: Option<&Arc<dyn OpenVikingClient>>,
    runners: &Arc<RunnerRegistry>,
    event: &ClaimedEvent,
) -> anyhow::Result<()> {
    match event.event_type.as_str() {
        "openviking.sync_requested" | "artifact.restored" => {
            handle_openviking_sync(db, s3, ov, event).await
        }
        "artifact.deleted" => handle_artifact_deleted(db, ov, event).await,
        "project.revoked" => handle_project_revoked(db, ov, event).await,
        "rendition.requested" => execute_rendition_job(db, s3, runners, event).await,
        "wopi.saved" | "wopi.put_relative" | "agent.output_archived" => Ok(()),
        other => {
            info!(event_id = %event.id, event_type = %other, "ignoring unrecognized outbox event");
            Ok(())
        }
    }
}

async fn handle_openviking_sync(
    db: &PgPool,
    s3: &S3Storage,
    ov: Option<&Arc<dyn OpenVikingClient>>,
    event: &ClaimedEvent,
) -> anyhow::Result<()> {
    let artifact_id = payload_uuid(&event.payload, "artifact_id").unwrap_or(event.aggregate_id);
    let Some(ov_client) = ov else {
        info!(%artifact_id, "OpenViking not configured; skipping sync event");
        return Ok(());
    };

    let row = sqlx::query(
        r#"
        SELECT name, current_version_id, sync_to_openviking, openviking_uri, deleted_at
        FROM artifacts
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(&event.tenant_id)
    .bind(artifact_id)
    .fetch_optional(db)
    .await?;

    let Some(row) = row else {
        return Ok(());
    };
    let deleted_at: Option<DateTime<Utc>> = row.get("deleted_at");
    let sync_ov: bool = row.get("sync_to_openviking");
    if deleted_at.is_some() || !sync_ov {
        return Ok(());
    }
    let name: String = row.get("name");
    let Some(version_id) = row.get::<Option<Uuid>, _>("current_version_id") else {
        return Ok(());
    };
    let Some(ov_uri) = row.get::<Option<String>, _>("openviking_uri") else {
        return Ok(());
    };

    // Prefer ready parsed_markdown/transcript rendition over raw binary blob.
    let rendition_key = sqlx::query_scalar::<_, String>(
        r#"
        SELECT b.s3_key
        FROM artifact_renditions r
        JOIN storage_blobs b ON b.id = r.blob_id
        WHERE r.tenant_id = $1
          AND r.version_id = $2
          AND r.status = 'ready'
          AND r.kind IN ('parsed_markdown', 'transcript')
          AND b.av_scan_status <> 'infected'
        ORDER BY CASE WHEN r.kind = 'parsed_markdown' THEN 0 ELSE 1 END, r.updated_at DESC
        LIMIT 1
        "#,
    )
    .bind(&event.tenant_id)
    .bind(version_id)
    .fetch_optional(db)
    .await?;

    let s3_key = match rendition_key {
        Some(k) => k,
        None => {
            let blob_row = sqlx::query(
                r#"
                SELECT b.s3_key, b.av_scan_status
                FROM artifact_versions v
                JOIN storage_blobs b ON b.id = v.blob_id
                WHERE v.tenant_id = $1 AND v.id = $2
                "#,
            )
            .bind(&event.tenant_id)
            .bind(version_id)
            .fetch_optional(db)
            .await?;
            let Some(blob_row) = blob_row else {
                return Ok(());
            };
            let av_status: String = blob_row.get("av_scan_status");
            if av_status == "infected" {
                anyhow::bail!("refusing to sync infected blob for artifact {artifact_id}");
            }
            blob_row.get("s3_key")
        }
    };

    let source_url = s3.presign_get_internal(&s3_key, 300).await?;
    ov_client
        .upsert_resource(&event.tenant_id, "system", &ov_uri, &source_url, &name)
        .await?;

    sqlx::query(
        "UPDATE artifacts SET openviking_status = 'synced', updated_at = now() WHERE tenant_id = $1 AND id = $2",
    )
    .bind(&event.tenant_id)
    .bind(artifact_id)
    .execute(db)
    .await?;

    let aid_str = artifact_id.to_string();
    let req_id = event.id.to_string();
    record_audit(
        db,
        AuditWrite {
            tenant_id: &event.tenant_id,
            actor_id: Some("filebase-worker"),
            actor_type: AuditActorType::System,
            dsh_session_id: None,
            agent_run_id: None,
            request_id: &req_id,
            action: "openviking.synced",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({ "openviking_uri": ov_uri, "s3_key": s3_key }),
        },
    )
    .await?;

    Ok(())
}

async fn handle_artifact_deleted(
    db: &PgPool,
    ov: Option<&Arc<dyn OpenVikingClient>>,
    event: &ClaimedEvent,
) -> anyhow::Result<()> {
    let artifact_id = payload_uuid(&event.payload, "artifact_id").unwrap_or(event.aggregate_id);
    let sync_ov = event
        .payload
        .get("sync_to_openviking")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let ov_uri = event
        .payload
        .get("openviking_uri")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);

    if !sync_ov {
        return Ok(());
    }
    let Some(ov_uri) = ov_uri else {
        return Ok(());
    };
    let Some(ov_client) = ov else {
        info!(%artifact_id, "OpenViking not configured; skipping delete sync");
        return Ok(());
    };

    ov_client
        .delete_resource(&event.tenant_id, "system", &ov_uri)
        .await?;

    sqlx::query(
        "UPDATE artifacts SET openviking_status = 'deleted', updated_at = now() WHERE tenant_id = $1 AND id = $2",
    )
    .bind(&event.tenant_id)
    .bind(artifact_id)
    .execute(db)
    .await?;

    let aid_str = artifact_id.to_string();
    let req_id = event.id.to_string();
    record_audit(
        db,
        AuditWrite {
            tenant_id: &event.tenant_id,
            actor_id: Some("filebase-worker"),
            actor_type: AuditActorType::System,
            dsh_session_id: None,
            agent_run_id: None,
            request_id: &req_id,
            action: "openviking.deleted",
            resource_type: "artifact",
            resource_id: &aid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({ "openviking_uri": ov_uri }),
        },
    )
    .await?;

    Ok(())
}

async fn handle_project_revoked(
    db: &PgPool,
    ov: Option<&Arc<dyn OpenVikingClient>>,
    event: &ClaimedEvent,
) -> anyhow::Result<()> {
    let project_id = payload_uuid(&event.payload, "project_id").unwrap_or(event.aggregate_id);
    let project_uri = event
        .payload
        .get("openviking_uri")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("viking://resources/projects/{project_id}"));

    if let Some(ov_client) = ov {
        ov_client
            .delete_resource(&event.tenant_id, "system", &project_uri)
            .await?;
    }

    sqlx::query(
        r#"
        UPDATE artifacts
        SET openviking_status = 'deleted', updated_at = now()
        WHERE tenant_id = $1 AND project_id = $2
          AND openviking_status IN ('pending', 'synced', 'failed')
        "#,
    )
    .bind(&event.tenant_id)
    .bind(project_id)
    .execute(db)
    .await?;

    let pid_str = project_id.to_string();
    let req_id = event.id.to_string();
    record_audit(
        db,
        AuditWrite {
            tenant_id: &event.tenant_id,
            actor_id: Some("filebase-worker"),
            actor_type: AuditActorType::System,
            dsh_session_id: None,
            agent_run_id: None,
            request_id: &req_id,
            action: "openviking.project_purged",
            resource_type: "project",
            resource_id: &pid_str,
            artifact_sha256: None,
            version_no: None,
            outcome: AuditOutcome::Success,
            details: serde_json::json!({ "openviking_uri": project_uri }),
        },
    )
    .await?;

    Ok(())
}

async fn mark_done(db: &PgPool, id: Uuid) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE outbox_events SET status = 'done', processed_at = now(), last_error = NULL WHERE id = $1",
    )
    .bind(id)
    .execute(db)
    .await?;
    Ok(())
}

async fn mark_retry_or_dead_letter(
    db: &PgPool,
    event: &ClaimedEvent,
    error_msg: &str,
    max_retries: i32,
) -> anyhow::Result<bool> {
    let next_retry = event.retry_count + 1;
    if next_retry >= max_retries {
        sqlx::query(
            r#"
            UPDATE outbox_events
            SET status = 'dead_letter',
                retry_count = $2,
                last_error = $3,
                processed_at = now()
            WHERE id = $1
            "#,
        )
        .bind(event.id)
        .bind(next_retry)
        .bind(error_msg)
        .execute(db)
        .await?;

        if event.event_type == "rendition.requested"
            && let Some(rendition_id) = payload_uuid(&event.payload, "rendition_id")
        {
            let _ = sqlx::query(
                r#"
                UPDATE artifact_renditions
                SET status = 'skipped',
                    metadata = jsonb_set(
                        jsonb_set(metadata, '{reason}', '"runner_unavailable"'::jsonb),
                        '{last_error}',
                        to_jsonb($3::text)
                    ),
                    updated_at = now()
                WHERE tenant_id = $1 AND id = $2
                "#,
            )
            .bind(&event.tenant_id)
            .bind(rendition_id)
            .bind(error_msg)
            .execute(db)
            .await;

            let rid_str = rendition_id.to_string();
            let req_id = event.id.to_string();
            let _ = record_audit(
                db,
                AuditWrite {
                    tenant_id: &event.tenant_id,
                    actor_id: Some("filebase-worker"),
                    actor_type: AuditActorType::System,
                    dsh_session_id: None,
                    agent_run_id: None,
                    request_id: &req_id,
                    action: "rendition.degraded",
                    resource_type: "rendition",
                    resource_id: &rid_str,
                    artifact_sha256: None,
                    version_no: None,
                    outcome: AuditOutcome::Error,
                    details: serde_json::json!({
                        "reason": "runner_unavailable",
                        "retry_count": next_retry,
                        "error": error_msg
                    }),
                },
            )
            .await;
            return Ok(true);
        }

        if matches!(
            event.event_type.as_str(),
            "openviking.sync_requested" | "artifact.restored" | "artifact.deleted"
        ) {
            let aid = payload_uuid(&event.payload, "artifact_id").unwrap_or(event.aggregate_id);
            let _ = sqlx::query(
                "UPDATE artifacts SET openviking_status = 'failed', updated_at = now() WHERE tenant_id = $1 AND id = $2",
            )
            .bind(&event.tenant_id)
            .bind(aid)
            .execute(db)
            .await;
        }

        let eid = event.id.to_string();
        let _ = record_audit(
            db,
            AuditWrite {
                tenant_id: &event.tenant_id,
                actor_id: Some("filebase-worker"),
                actor_type: AuditActorType::System,
                dsh_session_id: None,
                agent_run_id: None,
                request_id: &eid,
                action: "outbox.dead_letter",
                resource_type: "outbox_event",
                resource_id: &eid,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Error,
                details: serde_json::json!({
                    "event_type": event.event_type,
                    "retry_count": next_retry,
                    "error": error_msg
                }),
            },
        )
        .await;
        return Ok(true);
    }

    let backoff_secs = retry_backoff_secs(event.retry_count);
    sqlx::query(
        r#"
        UPDATE outbox_events
        SET status = 'pending',
            retry_count = $2,
            last_error = $3,
            next_retry_at = now() + make_interval(secs => $4)
        WHERE id = $1
        "#,
    )
    .bind(event.id)
    .bind(next_retry)
    .bind(error_msg)
    .bind(backoff_secs)
    .execute(db)
    .await?;
    Ok(false)
}

/// Push cursor forwarding unforwarded `audit_events` rows to Control Plane `POST /internal/v1/audit/ingest`.
pub async fn forward_unforwarded_audits(
    db: &PgPool,
    http: &reqwest::Client,
    webhook_url: &str,
    service_key: &str,
) -> anyhow::Result<usize> {
    let rows = sqlx::query(
        r#"
        SELECT
            id, tenant_id, occurred_at, actor_id, actor_type, dsh_session_id,
            agent_run_id, request_id, action, resource_type, resource_id,
            artifact_sha256, version_no, outcome, details
        FROM audit_events
        WHERE forwarded_at IS NULL
        ORDER BY occurred_at ASC
        LIMIT 100
        "#,
    )
    .fetch_all(db)
    .await?;

    if rows.is_empty() {
        return Ok(0);
    }

    let mut payload_events = Vec::with_capacity(rows.len());
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.get("id");
        let occurred_at: DateTime<Utc> = row.get("occurred_at");
        let actor_type: String = row.get("actor_type");
        let actor_kind = match actor_type.as_str() {
            "user" => "human",
            "agent" => "agent_runtime",
            "service" => "service_account",
            _ => "system",
        };
        let actor_id = row
            .get::<Option<String>, _>("actor_id")
            .unwrap_or_else(|| "system".to_owned());
        let details: serde_json::Value = row.get("details");
        let project_id = details
            .get("project_id")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let sha: Option<String> = row.get("artifact_sha256");
        keys.push((id, occurred_at));
        payload_events.push(serde_json::json!({
            "id": id.to_string(),
            "occurred_at": occurred_at.to_rfc3339(),
            "tenant_id": row.get::<String, _>("tenant_id"),
            "project_id": project_id,
            "actor_id": actor_id,
            "actor_kind": actor_kind,
            "request_id": row.get::<String, _>("request_id"),
            "action": row.get::<String, _>("action"),
            "resource_type": row.get::<String, _>("resource_type"),
            "resource_id": row.get::<String, _>("resource_id"),
            "outcome": row.get::<String, _>("outcome"),
            "details": {
                "dsh_session_id": row.get::<Option<String>, _>("dsh_session_id"),
                "agent_run_id": row.get::<Option<String>, _>("agent_run_id"),
                "artifact_sha256": sha.map(|s| s.trim().to_owned()),
                "version_no": row.get::<Option<i32>, _>("version_no"),
                "meta": details
            }
        }));
    }

    let mut req = http.post(webhook_url).json(&serde_json::json!({
        "source_service": "filebase",
        "events": payload_events
    }));
    if !service_key.trim().is_empty() {
        req = req.header("X-Service-Key", service_key.trim());
    }
    let resp = req.send().await.context("audit webhook push failed")?;
    if !resp.status().is_success() {
        anyhow::bail!("audit webhook returned HTTP {}", resp.status());
    }

    for (id, occurred_at) in &keys {
        sqlx::query(
            "UPDATE audit_events SET forwarded_at = now() WHERE id = $1 AND occurred_at = $2",
        )
        .bind(id)
        .bind(occurred_at)
        .execute(db)
        .await?;
    }

    Ok(keys.len())
}

fn payload_uuid(payload: &serde_json::Value, key: &str) -> Option<Uuid> {
    payload
        .get(key)
        .and_then(serde_json::Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_scales_exponentially_and_caps() {
        assert_eq!(retry_backoff_secs(0), 5);
        assert_eq!(retry_backoff_secs(1), 10);
        assert_eq!(retry_backoff_secs(2), 20);
        assert_eq!(retry_backoff_secs(6), 300);
        assert_eq!(retry_backoff_secs(20), 300);
    }
}
