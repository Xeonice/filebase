mod openviking;
mod outbox;
mod reconcile;
mod rendition;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use filebase_core::AppConfig;
use filebase_storage::S3Storage;
use sqlx::postgres::PgPoolOptions;
use tracing::{info, warn};

use crate::openviking::{HttpOpenVikingClient, OpenVikingClient};
use crate::rendition::RunnerRegistry;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let run_once = std::env::args().any(|arg| arg == "--once");
    let reconcile_once = std::env::args().any(|arg| arg == "--reconcile-once");

    let config = AppConfig::from_env();
    let runners = Arc::new(RunnerRegistry::from_config(&config));

    let ov_client: Option<Arc<dyn OpenVikingClient>> =
        config.openviking_base_url.clone().map(|url| {
            Arc::new(HttpOpenVikingClient::new(
                url,
                config.openviking_api_key.clone(),
            )) as Arc<dyn OpenVikingClient>
        });

    let s3 = S3Storage::from_config(&config);
    let http = reqwest::Client::new();

    info!(
        gpu_max_concurrency = config.gpu_max_concurrency,
        rendition_timeout_secs = config.rendition_timeout_secs,
        rendition_max_retries = config.rendition_max_retries,
        mineru_configured = runners.mineru.is_some(),
        docling_configured = runners.docling.is_some(),
        ffmpeg_configured = runners.ffmpeg.is_some(),
        poll_interval_ms = config.outbox_poll_interval_ms,
        reconcile_interval_secs = config.openviking_reconcile_interval_secs,
        openviking_configured = ov_client.is_some(),
        audit_webhook_configured = config.audit_webhook_url.is_some(),
        run_once,
        reconcile_once,
        "starting filebase-worker"
    );

    let db = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .context("failed to connect to PostgreSQL")?;

    if run_once || reconcile_once {
        if run_once {
            let stats = outbox::process_batch(&db, &s3, ov_client.as_ref(), &runners, 50).await?;
            info!(
                claimed = stats.claimed,
                succeeded = stats.succeeded,
                retried = stats.retried,
                dead_lettered = stats.dead_lettered,
                "outbox --once pass completed"
            );
            if let Some(webhook_url) = config.audit_webhook_url.as_deref() {
                let forwarded = outbox::forward_unforwarded_audits(
                    &db,
                    &http,
                    webhook_url,
                    &config.trusted_service_key,
                )
                .await?;
                info!(forwarded, "audit webhook --once pass completed");
            }
        }
        if reconcile_once {
            if let Some(ov) = ov_client.as_ref() {
                let report = reconcile::reconcile_openviking(&db, ov).await?;
                info!(
                    checked_projects = report.checked_projects,
                    purged_orphans = report.purged_orphans,
                    purged_deleted_artifacts = report.purged_deleted_artifacts,
                    "openviking --reconcile-once pass completed"
                );
            } else {
                info!("openviking not configured; skipping --reconcile-once");
            }
        }
        return Ok(());
    }

    let mut poll_interval =
        tokio::time::interval(Duration::from_millis(config.outbox_poll_interval_ms));
    let reconcile_secs = config.openviking_reconcile_interval_secs.max(60);
    let mut reconcile_interval = tokio::time::interval(Duration::from_secs(reconcile_secs));
    // Skip immediate startup reconcile tick unless requested via --reconcile-once.
    reconcile_interval.tick().await;

    loop {
        tokio::select! {
            _ = poll_interval.tick() => {
                match outbox::process_batch(&db, &s3, ov_client.as_ref(), &runners, 20).await {
                    Ok(stats) if stats.claimed > 0 => {
                        info!(
                            claimed = stats.claimed,
                            succeeded = stats.succeeded,
                            retried = stats.retried,
                            dead_lettered = stats.dead_lettered,
                            "processed outbox batch"
                        );
                    }
                    Ok(_) => {}
                    Err(err) => warn!(error = %err, "outbox poll iteration failed"),
                }
                if let Some(webhook_url) = config.audit_webhook_url.as_deref()
                    && let Err(err) = outbox::forward_unforwarded_audits(
                        &db,
                        &http,
                        webhook_url,
                        &config.trusted_service_key,
                    )
                    .await
                {
                    warn!(error = %err, "audit forwarding failed");
                }
            }
            _ = reconcile_interval.tick(), if ov_client.is_some() => {
                if let Some(ov) = ov_client.as_ref() {
                    match reconcile::reconcile_openviking(&db, ov).await {
                        Ok(report) => info!(
                            checked_projects = report.checked_projects,
                            purged_orphans = report.purged_orphans,
                            purged_deleted_artifacts = report.purged_deleted_artifacts,
                            "periodic openviking reconciliation completed"
                        ),
                        Err(err) => warn!(error = %err, "periodic openviking reconciliation failed"),
                    }
                }
            }
            _ = shutdown_signal() => {
                info!("filebase-worker shutting down");
                break;
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
