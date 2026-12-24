use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use filebase_core::{AppConfig, AuditActorType, AuditOutcome};
use filebase_engine::artifacts::{insert_outbox_event, upsert_storage_blob};
use filebase_engine::audit::{AuditWrite, record_audit, record_audit_in_tx};
use filebase_storage::S3Storage;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use tokio::sync::Semaphore;
use tracing::info;
use uuid::Uuid;

use crate::outbox::ClaimedEvent;

#[derive(Debug, Clone, Serialize)]
pub struct RenditionJobRequest {
    pub job_id: Uuid,
    pub kind: String,
    pub input_url: String,
    pub output_upload_url: String,
    pub mime_type: String,
    pub options: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RenditionJobResult {
    pub status: String,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub parser_version: Option<String>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Pluggable HTTP runner contract for MinerU (GPU), Docling (GPU), and FFmpeg (optional).
#[async_trait]
pub trait RenditionRunner: Send + Sync {
    async fn run_job(&self, req: &RenditionJobRequest) -> anyhow::Result<RenditionJobResult>;
}

pub struct HttpRenditionRunner {
    http: reqwest::Client,
    base_url: String,
}

impl HttpRenditionRunner {
    pub fn new(base_url: String, timeout_secs: u64) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(5)))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
        }
    }
}

#[async_trait]
impl RenditionRunner for HttpRenditionRunner {
    async fn run_job(&self, req: &RenditionJobRequest) -> anyhow::Result<RenditionJobResult> {
        let resp = self
            .http
            .post(format!("{}/v1/jobs", self.base_url))
            .json(req)
            .send()
            .await
            .context("rendition runner request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("rendition runner returned HTTP {status}: {body}");
        }
        resp.json::<RenditionJobResult>()
            .await
            .context("invalid rendition runner response JSON")
    }
}

pub struct RunnerRegistry {
    pub mineru: Option<Arc<dyn RenditionRunner>>,
    pub docling: Option<Arc<dyn RenditionRunner>>,
    pub ffmpeg: Option<Arc<dyn RenditionRunner>>,
    /// Global semaphore preventing MinerU & Docling from overlapping on a 16 GB single GPU.
    pub gpu_gate: Arc<Semaphore>,
    pub max_retries: i32,
}

impl RunnerRegistry {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let timeout = cfg.rendition_timeout_secs;
        Self {
            mineru: cfg.mineru_runner_url.clone().map(|url| {
                Arc::new(HttpRenditionRunner::new(url, timeout)) as Arc<dyn RenditionRunner>
            }),
            docling: cfg.docling_runner_url.clone().map(|url| {
                Arc::new(HttpRenditionRunner::new(url, timeout)) as Arc<dyn RenditionRunner>
            }),
            ffmpeg: cfg.ffmpeg_runner_url.clone().map(|url| {
                Arc::new(HttpRenditionRunner::new(url, timeout)) as Arc<dyn RenditionRunner>
            }),
            gpu_gate: Arc::new(Semaphore::new(cfg.gpu_max_concurrency.max(1))),
            max_retries: cfg.rendition_max_retries.max(1),
        }
    }

    /// Resolve the runner implementation and whether execution must hold the global GPU semaphore.
    pub fn resolve(
        &self,
        kind: &str,
        parser_engine: &str,
    ) -> (Option<Arc<dyn RenditionRunner>>, bool) {
        match parser_engine.trim().to_ascii_lowercase().as_str() {
            "mineru" => (self.mineru.clone(), true),
            "docling" | "faster-whisper" | "whisper" => (self.docling.clone(), true),
            "ffmpeg" => (self.ffmpeg.clone(), false),
            _ => match kind.trim().to_ascii_lowercase().as_str() {
                "parsed_markdown" => (self.mineru.clone().or_else(|| self.docling.clone()), true),
                "transcript" => (self.docling.clone(), true),
                "thumbnail" | "transcoded_mp4" | "keyframes" => (self.ffmpeg.clone(), false),
                _ => (None, false),
            },
        }
    }
}

pub fn output_format_for_kind(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "parsed_markdown" | "transcript" => ("md", "text/markdown; charset=utf-8"),
        "pdf_preview" => ("pdf", "application/pdf"),
        "thumbnail" => ("webp", "image/webp"),
        "transcoded_mp4" => ("mp4", "video/mp4"),
        "keyframes" => ("json", "application/json"),
        _ => ("bin", "application/octet-stream"),
    }
}

fn default_options_for_kind(kind: &str) -> serde_json::Value {
    match kind {
        "parsed_markdown" => serde_json::json!({
            "ocr_lang": "ch,en",
            "extract_tables": true,
            "extract_formulas": true
        }),
        "transcript" => serde_json::json!({
            "timestamps": true,
            "format": "markdown_vtt"
        }),
        "thumbnail" => serde_json::json!({
            "max_width": 640,
            "format": "webp"
        }),
        "transcoded_mp4" => serde_json::json!({
            "video_codec": "h264",
            "audio_codec": "aac",
            "faststart": true
        }),
        _ => serde_json::json!({}),
    }
}

fn normalize_valid_sha256(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

pub async fn execute_rendition_job(
    db: &PgPool,
    s3: &S3Storage,
    runners: &Arc<RunnerRegistry>,
    event: &ClaimedEvent,
) -> anyhow::Result<()> {
    let Some(rendition_id) = event
        .payload
        .get("rendition_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        return Ok(());
    };

    let row = sqlx::query(
        r#"
        SELECT
            r.id, r.artifact_id, r.version_id, r.kind, r.parser_engine,
            a.project_id, a.sync_to_openviking, a.openviking_uri, a.deleted_at,
            v.mime_type AS src_mime,
            b.s3_key AS src_key,
            b.av_scan_status AS src_av
        FROM artifact_renditions r
        JOIN artifacts a ON a.id = r.artifact_id AND a.tenant_id = r.tenant_id
        JOIN artifact_versions v ON v.id = r.version_id AND v.tenant_id = r.tenant_id
        JOIN storage_blobs b ON b.id = v.blob_id
        WHERE r.tenant_id = $1 AND r.id = $2
        "#,
    )
    .bind(&event.tenant_id)
    .bind(rendition_id)
    .fetch_optional(db)
    .await?;

    let Some(row) = row else {
        return Ok(());
    };
    let deleted_at: Option<DateTime<Utc>> = row.get("deleted_at");
    if deleted_at.is_some() {
        return Ok(());
    }

    let artifact_id: Uuid = row.get("artifact_id");
    let version_id: Uuid = row.get("version_id");
    let project_id: Uuid = row.get("project_id");
    let kind: String = row.get("kind");
    let parser_engine: String = row.get("parser_engine");
    let sync_ov: bool = row.get("sync_to_openviking");
    let ov_uri: Option<String> = row.get("openviking_uri");
    let src_mime: String = row.get("src_mime");
    let src_key: String = row.get("src_key");
    let src_av: String = row.get("src_av");
    let rid_str = rendition_id.to_string();
    let req_id = event.id.to_string();

    if src_av == "infected" {
        sqlx::query(
            r#"
            UPDATE artifact_renditions
            SET status = 'failed',
                metadata = jsonb_set(metadata, '{reason}', '"source_blob_infected"'::jsonb),
                updated_at = now()
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(&event.tenant_id)
        .bind(rendition_id)
        .execute(db)
        .await?;
        let _ = record_audit(
            db,
            AuditWrite {
                tenant_id: &event.tenant_id,
                actor_id: Some("filebase-worker"),
                actor_type: AuditActorType::System,
                dsh_session_id: None,
                agent_run_id: None,
                request_id: &req_id,
                action: "rendition.failed",
                resource_type: "rendition",
                resource_id: &rid_str,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Denied,
                details: serde_json::json!({ "artifact_id": artifact_id, "reason": "source_blob_infected" }),
            },
        )
        .await;
        return Ok(());
    }

    let (runner_opt, requires_gpu) = runners.resolve(&kind, &parser_engine);
    let Some(runner) = runner_opt else {
        sqlx::query(
            r#"
            UPDATE artifact_renditions
            SET status = 'skipped',
                metadata = jsonb_set(metadata, '{reason}', '"runner_not_configured"'::jsonb),
                updated_at = now()
            WHERE tenant_id = $1 AND id = $2 AND status IN ('pending', 'processing')
            "#,
        )
        .bind(&event.tenant_id)
        .bind(rendition_id)
        .execute(db)
        .await?;
        let _ = record_audit(
            db,
            AuditWrite {
                tenant_id: &event.tenant_id,
                actor_id: Some("filebase-worker"),
                actor_type: AuditActorType::System,
                dsh_session_id: None,
                agent_run_id: None,
                request_id: &req_id,
                action: "rendition.skipped",
                resource_type: "rendition",
                resource_id: &rid_str,
                artifact_sha256: None,
                version_no: None,
                outcome: AuditOutcome::Success,
                details: serde_json::json!({
                    "artifact_id": artifact_id,
                    "kind": kind,
                    "parser_engine": parser_engine,
                    "reason": "runner_not_configured"
                }),
            },
        )
        .await;
        return Ok(());
    };

    sqlx::query(
        "UPDATE artifact_renditions SET status = 'processing', updated_at = now() WHERE tenant_id = $1 AND id = $2",
    )
    .bind(&event.tenant_id)
    .bind(rendition_id)
    .execute(db)
    .await?;

    let (ext, output_mime) = output_format_for_kind(&kind);
    let input_url = s3.presign_get_internal(&src_key, 900).await?;
    let output_key = S3Storage::tenant_rendition_key(&event.tenant_id, rendition_id, ext)?;
    let output_upload_url = s3
        .presign_put_internal(&output_key, output_mime, 900)
        .await?;

    let job_req = RenditionJobRequest {
        job_id: rendition_id,
        kind: kind.clone(),
        input_url,
        output_upload_url,
        mime_type: src_mime,
        options: default_options_for_kind(&kind),
    };

    let run_result = if requires_gpu {
        let _permit = runners
            .gpu_gate
            .acquire()
            .await
            .context("gpu semaphore closed")?;
        info!(%rendition_id, %kind, %parser_engine, "acquired GPU gate for rendition job");
        runner.run_job(&job_req).await
    } else {
        runner.run_job(&job_req).await
    };

    let result = match run_result {
        Ok(res) => res,
        Err(err) => {
            let _ = sqlx::query(
                "UPDATE artifact_renditions SET status = 'pending', updated_at = now() WHERE tenant_id = $1 AND id = $2",
            )
            .bind(&event.tenant_id)
            .bind(rendition_id)
            .execute(db)
            .await;
            return Err(err);
        }
    };

    match result.status.trim().to_ascii_lowercase().as_str() {
        "ready" => {
            let head = s3.head_object(&output_key).await?.ok_or_else(|| {
                anyhow::anyhow!("runner reported ready but object {output_key} missing")
            })?;
            let reported_sha = normalize_valid_sha256(result.sha256.as_deref());
            let (sha256, size_bytes) = if let Some(sha) = reported_sha
                && result.size_bytes.is_none_or(|sz| sz == head.content_length)
            {
                (sha, head.content_length)
            } else {
                s3.compute_sha256_streaming(&output_key).await?
            };

            let mut tx = db.begin().await?;
            let blob_id = upsert_storage_blob(
                &mut tx,
                &event.tenant_id,
                &sha256,
                size_bytes as i64,
                output_mime,
                s3.bucket(),
                &output_key,
            )
            .await?;

            sqlx::query(
                r#"
                UPDATE artifact_renditions
                SET status = 'ready',
                    blob_id = $3,
                    parser_version = COALESCE($4, parser_version),
                    metadata = $5,
                    updated_at = now()
                WHERE tenant_id = $1 AND id = $2
                "#,
            )
            .bind(&event.tenant_id)
            .bind(rendition_id)
            .bind(blob_id)
            .bind(result.parser_version.as_deref())
            .bind(&result.metadata)
            .execute(&mut *tx)
            .await?;

            if sync_ov && matches!(kind.as_str(), "parsed_markdown" | "transcript") {
                insert_outbox_event(
                    &mut tx,
                    &event.tenant_id,
                    "openviking.sync_requested",
                    artifact_id,
                    serde_json::json!({
                        "tenant_id": event.tenant_id,
                        "project_id": project_id,
                        "artifact_id": artifact_id,
                        "version_id": version_id,
                        "rendition_id": rendition_id,
                        "sha256": sha256,
                        "s3_key": output_key,
                        "openviking_uri": ov_uri,
                        "source_kind": format!("rendition:{kind}")
                    }),
                )
                .await?;
            }

            record_audit_in_tx(
                &mut tx,
                AuditWrite {
                    tenant_id: &event.tenant_id,
                    actor_id: Some("filebase-worker"),
                    actor_type: AuditActorType::System,
                    dsh_session_id: None,
                    agent_run_id: None,
                    request_id: &req_id,
                    action: "rendition.completed",
                    resource_type: "rendition",
                    resource_id: &rid_str,
                    artifact_sha256: Some(&sha256),
                    version_no: None,
                    outcome: AuditOutcome::Success,
                    details: serde_json::json!({
                        "artifact_id": artifact_id,
                        "kind": kind,
                        "parser_engine": parser_engine,
                        "size_bytes": size_bytes,
                        "s3_key": output_key,
                        "requires_gpu": requires_gpu
                    }),
                },
            )
            .await?;

            tx.commit().await?;
            Ok(())
        }
        "skipped" => {
            sqlx::query(
                r#"
                UPDATE artifact_renditions
                SET status = 'skipped',
                    parser_version = COALESCE($3, parser_version),
                    metadata = $4,
                    updated_at = now()
                WHERE tenant_id = $1 AND id = $2
                "#,
            )
            .bind(&event.tenant_id)
            .bind(rendition_id)
            .bind(result.parser_version.as_deref())
            .bind(&result.metadata)
            .execute(db)
            .await?;
            let _ = record_audit(
                db,
                AuditWrite {
                    tenant_id: &event.tenant_id,
                    actor_id: Some("filebase-worker"),
                    actor_type: AuditActorType::System,
                    dsh_session_id: None,
                    agent_run_id: None,
                    request_id: &req_id,
                    action: "rendition.skipped",
                    resource_type: "rendition",
                    resource_id: &rid_str,
                    artifact_sha256: None,
                    version_no: None,
                    outcome: AuditOutcome::Success,
                    details: serde_json::json!({
                        "artifact_id": artifact_id,
                        "kind": kind,
                        "metadata": result.metadata
                    }),
                },
            )
            .await;
            Ok(())
        }
        other => {
            sqlx::query(
                r#"
                UPDATE artifact_renditions
                SET status = 'failed',
                    parser_version = COALESCE($3, parser_version),
                    metadata = $4,
                    updated_at = now()
                WHERE tenant_id = $1 AND id = $2
                "#,
            )
            .bind(&event.tenant_id)
            .bind(rendition_id)
            .bind(result.parser_version.as_deref())
            .bind(&result.metadata)
            .execute(db)
            .await?;
            let _ = record_audit(
                db,
                AuditWrite {
                    tenant_id: &event.tenant_id,
                    actor_id: Some("filebase-worker"),
                    actor_type: AuditActorType::System,
                    dsh_session_id: None,
                    agent_run_id: None,
                    request_id: &req_id,
                    action: "rendition.failed",
                    resource_type: "rendition",
                    resource_id: &rid_str,
                    artifact_sha256: None,
                    version_no: None,
                    outcome: AuditOutcome::Error,
                    details: serde_json::json!({
                        "artifact_id": artifact_id,
                        "kind": kind,
                        "status": other,
                        "metadata": result.metadata
                    }),
                },
            )
            .await;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TrackingMockRunner {
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        delay_ms: u64,
    }

    #[async_trait]
    impl RenditionRunner for TrackingMockRunner {
        async fn run_job(&self, _req: &RenditionJobRequest) -> anyhow::Result<RenditionJobResult> {
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(RenditionJobResult {
                status: "ready".to_owned(),
                size_bytes: Some(12),
                sha256: None,
                parser_version: Some("mock-1.0".to_owned()),
                metadata: serde_json::json!({}),
            })
        }
    }

    #[test]
    fn routes_engines_and_gpu_flags_correctly() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let mock = Arc::new(TrackingMockRunner {
            in_flight,
            max_in_flight,
            delay_ms: 1,
        }) as Arc<dyn RenditionRunner>;
        let reg = RunnerRegistry {
            mineru: Some(mock.clone()),
            docling: Some(mock.clone()),
            ffmpeg: Some(mock),
            gpu_gate: Arc::new(Semaphore::new(1)),
            max_retries: 3,
        };
        assert!(reg.resolve("parsed_markdown", "mineru").1);
        assert!(reg.resolve("transcript", "docling").1);
        assert!(reg.resolve("transcript", "faster-whisper").1);
        assert!(!reg.resolve("thumbnail", "ffmpeg").1);
        assert!(!reg.resolve("transcoded_mp4", "ffmpeg").1);
    }

    #[tokio::test]
    async fn gpu_semaphore_serializes_concurrent_runners() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(1));
        let mineru = Arc::new(TrackingMockRunner {
            in_flight: in_flight.clone(),
            max_in_flight: max_in_flight.clone(),
            delay_ms: 60,
        });
        let docling = Arc::new(TrackingMockRunner {
            in_flight: in_flight.clone(),
            max_in_flight: max_in_flight.clone(),
            delay_ms: 60,
        });
        let req = RenditionJobRequest {
            job_id: Uuid::new_v4(),
            kind: "parsed_markdown".to_owned(),
            input_url: "http://example.invalid/in".to_owned(),
            output_upload_url: "http://example.invalid/out".to_owned(),
            mime_type: "application/pdf".to_owned(),
            options: serde_json::json!({}),
        };

        let g1 = gate.clone();
        let g2 = gate.clone();
        let r1 = req.clone();
        let r2 = req.clone();
        let (a, b) = tokio::join!(
            async move {
                let _p = g1.acquire().await.unwrap();
                mineru.run_job(&r1).await.unwrap()
            },
            async move {
                let _p = g2.acquire().await.unwrap();
                docling.run_job(&r2).await.unwrap()
            }
        );
        assert_eq!(a.status, "ready");
        assert_eq!(b.status, "ready");
        assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);
    }
}
