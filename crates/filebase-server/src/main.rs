mod routes;

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use anyhow::Context;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use deadpool_redis::redis::AsyncCommands;
use deadpool_redis::{Config as RedisConfig, Runtime};
use filebase_core::{AppConfig, AuthVerifier};
use filebase_engine::FilebaseEngine;
use filebase_storage::S3Storage;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let healthcheck = std::env::args().any(|arg| arg == "--healthcheck");
    let migrate_only = std::env::args().any(|arg| arg == "--migrate-only");
    let config = AppConfig::from_env();

    if healthcheck {
        run_healthcheck(&config.bind_addr)?;
        return Ok(());
    }

    init_tracing();

    if is_weak_secret_placeholder(&config.trusted_service_key) {
        warn!("TRUSTED_SERVICE_KEY uses a placeholder value; rotate before production use");
    }
    if is_weak_secret_placeholder(&config.capability_jwt_secret) {
        warn!("CAPABILITY_JWT_SECRET uses a placeholder value; rotate before production use");
    }

    info!(
        bind_addr = %config.bind_addr,
        migrate_only,
        cp_auth_mode = config.cp_auth_mode.as_str(),
        cp_jwks_url = ?config.cp_jwks_url,
        max_upload_bytes = config.max_upload_bytes,
        soft_delete_days = config.soft_delete_days,
        audit_retention_days = config.audit_retention_days,
        "starting filebase-server"
    );

    let db = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .context("failed to connect to PostgreSQL")?;

    sqlx::migrate!("../../migrations")
        .run(&db)
        .await
        .context("failed to run PostgreSQL migrations")?;
    ensure_audit_partitions(&db).await;
    info!("PostgreSQL migrations are up to date");

    if migrate_only {
        return Ok(());
    }

    let redis = RedisConfig::from_url(&config.redis_url)
        .create_pool(Some(Runtime::Tokio1))
        .context("failed to create Redis pool")?;

    let s3 = S3Storage::from_config(&config);
    if let Err(err) = s3.ensure_bucket().await {
        warn!(error = %err, bucket = %s3.bucket(), "failed to ensure S3 bucket on startup");
    }

    let mcp_allowed_hosts = config.mcp_allowed_hosts.clone();
    let bind_addr = config.bind_addr.clone();
    let auth = AuthVerifier::from_config(&config);
    let engine = FilebaseEngine::new(config, auth, db, redis, s3);

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(engine.clone())
        .merge(routes::api_router(engine.clone()))
        .nest("/wopi", filebase_wopi::router(engine.clone()))
        .nest_service(
            "/mcp",
            filebase_mcp::streamable_http_service(engine, mcp_allowed_hosts),
        )
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());

    let addr: SocketAddr = bind_addr.parse().context("invalid FILEBASE_BIND_ADDR")?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind {addr}"))?;
    info!(%addr, "filebase-server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server exited with error")?;

    Ok(())
}

async fn ensure_audit_partitions(db: &sqlx::PgPool) {
    let sql = r#"
        SELECT
            ensure_audit_events_partition((now() AT TIME ZONE 'UTC')::date),
            ensure_audit_events_partition(((now() AT TIME ZONE 'UTC') + INTERVAL '1 month')::date)
    "#;
    if let Err(err) = sqlx::query(sql).execute(db).await {
        warn!(error = %err, "failed to ensure audit_events partitions on startup");
    }
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "filebase-server"
    }))
}

async fn readyz(State(engine): State<FilebaseEngine>) -> (StatusCode, Json<serde_json::Value>) {
    let pg_ok = sqlx::query("SELECT 1").execute(&engine.db).await.is_ok();

    let redis_ok = match engine.redis.get().await {
        Ok(mut conn) => conn
            .get::<_, Option<String>>("__filebase_readyz__")
            .await
            .is_ok(),
        Err(_) => false,
    };

    let s3_ok = engine.s3.head_bucket().await.is_ok();
    let all_ok = pg_ok && redis_ok && s3_ok;
    let code = if all_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        code,
        Json(serde_json::json!({
            "status": if all_ok { "ready" } else { "degraded" },
            "checks": {
                "postgres": pg_ok,
                "redis": redis_ok,
                "rustfs_s3": s3_ok
            }
        })),
    )
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tower_http=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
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
    info!("shutdown signal received");
}

fn is_weak_secret_placeholder(secret: &str) -> bool {
    let trimmed = secret.trim();
    trimmed.is_empty()
        || trimmed.starts_with("dev-")
        || trimmed.starts_with("change-me-")
        || trimmed.len() < 12
}

fn run_healthcheck(bind_addr: &str) -> anyhow::Result<()> {
    let port = bind_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .with_context(|| format!("healthcheck probe failed for {addr}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_weak_or_placeholder_secrets() {
        assert!(is_weak_secret_placeholder("dev-trusted-service-key"));
        assert!(is_weak_secret_placeholder(
            "change-me-capability-jwt-secret"
        ));
        assert!(is_weak_secret_placeholder("short"));
        assert!(!is_weak_secret_placeholder("k9xQ4mP2vL8nR5wT1zY7bH3c"));
    }
}
