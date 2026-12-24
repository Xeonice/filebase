use std::collections::HashSet;
use std::sync::Arc;

use filebase_core::{AuditActorType, AuditOutcome};
use filebase_engine::audit::{AuditWrite, record_audit};
use sqlx::{PgPool, Row};
use tracing::info;
use uuid::Uuid;

use crate::openviking::OpenVikingClient;

#[derive(Debug, Default)]
pub struct ReconcileReport {
    pub checked_projects: usize,
    pub purged_orphans: usize,
    pub purged_deleted_artifacts: usize,
}

/// Daily defense-in-depth reconciliation against OpenViking:
/// 1) Removes orphan URIs under `viking://resources/projects/<project_id>` not backed by an active artifact.
/// 2) Deletes any soft-deleted PG artifacts whose `openviking_status` was not yet marked `'deleted'`.
pub async fn reconcile_openviking(
    db: &PgPool,
    ov: &Arc<dyn OpenVikingClient>,
) -> anyhow::Result<ReconcileReport> {
    let mut report = ReconcileReport::default();

    let project_rows = sqlx::query(
        r#"
        SELECT DISTINCT tenant_id, project_id
        FROM artifacts
        WHERE openviking_uri IS NOT NULL OR sync_to_openviking = true
        "#,
    )
    .fetch_all(db)
    .await?;

    for prow in project_rows {
        let tenant_id: String = prow.get("tenant_id");
        let project_id: Uuid = prow.get("project_id");
        let dir_uri = format!("viking://resources/projects/{project_id}");
        report.checked_projects += 1;

        let remote_children = ov.list_children(&tenant_id, "system", &dir_uri).await?;
        if remote_children.is_empty() {
            continue;
        }

        let active_rows = sqlx::query_scalar::<_, String>(
            r#"
            SELECT openviking_uri
            FROM artifacts
            WHERE tenant_id = $1
              AND project_id = $2
              AND deleted_at IS NULL
              AND sync_to_openviking = true
              AND openviking_uri IS NOT NULL
            "#,
        )
        .bind(&tenant_id)
        .bind(project_id)
        .fetch_all(db)
        .await?;

        let expected: HashSet<String> = active_rows
            .into_iter()
            .map(|u| u.trim_end_matches('/').to_owned())
            .collect();

        for child_uri in remote_children {
            let norm = child_uri.trim_end_matches('/');
            if !expected.contains(norm) {
                info!(%tenant_id, %project_id, uri = %norm, "purging orphan OpenViking URI");
                ov.delete_resource(&tenant_id, "system", norm).await?;
                report.purged_orphans += 1;

                let req_id = format!("reconcile_{}", Uuid::now_v7());
                record_audit(
                    db,
                    AuditWrite {
                        tenant_id: &tenant_id,
                        actor_id: Some("filebase-worker"),
                        actor_type: AuditActorType::System,
                        dsh_session_id: None,
                        agent_run_id: None,
                        request_id: &req_id,
                        action: "openviking.reconcile_purged",
                        resource_type: "openviking_uri",
                        resource_id: norm,
                        artifact_sha256: None,
                        version_no: None,
                        outcome: AuditOutcome::Success,
                        details: serde_json::json!({
                            "project_id": project_id,
                            "reason": "orphan_in_openviking"
                        }),
                    },
                )
                .await?;
            }
        }
    }

    let stale_deleted = sqlx::query(
        r#"
        SELECT id, tenant_id, project_id, openviking_uri
        FROM artifacts
        WHERE deleted_at IS NOT NULL
          AND openviking_status IN ('pending', 'synced', 'failed')
          AND openviking_uri IS NOT NULL
        "#,
    )
    .fetch_all(db)
    .await?;

    for row in stale_deleted {
        let artifact_id: Uuid = row.get("id");
        let tenant_id: String = row.get("tenant_id");
        let project_id: Uuid = row.get("project_id");
        let ov_uri: String = row.get("openviking_uri");

        ov.delete_resource(&tenant_id, "system", &ov_uri).await?;
        sqlx::query(
            "UPDATE artifacts SET openviking_status = 'deleted', updated_at = now() WHERE tenant_id = $1 AND id = $2",
        )
        .bind(&tenant_id)
        .bind(artifact_id)
        .execute(db)
        .await?;
        report.purged_deleted_artifacts += 1;

        let aid_str = artifact_id.to_string();
        let req_id = format!("reconcile_{}", Uuid::now_v7());
        record_audit(
            db,
            AuditWrite {
                tenant_id: &tenant_id,
                actor_id: Some("filebase-worker"),
                actor_type: AuditActorType::System,
                dsh_session_id: None,
                agent_run_id: None,
                request_id: &req_id,
                action: "openviking.reconcile_purged",
                resource_type: "artifact",
                resource_id: &aid_str,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Success,
                details: serde_json::json!({
                    "project_id": project_id,
                    "openviking_uri": ov_uri,
                    "reason": "soft_deleted_artifact_stale_status"
                }),
            },
        )
        .await?;
    }

    Ok(report)
}
