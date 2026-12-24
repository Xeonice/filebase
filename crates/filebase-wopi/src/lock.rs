use chrono::{DateTime, Duration, Utc};
use deadpool_redis::redis::AsyncCommands;
use filebase_core::AppError;
use filebase_engine::FilebaseEngine;
use sqlx::Row;
use uuid::Uuid;

pub const WOPI_LOCK_TTL_SECS: i64 = 1_800;
const REDIS_LOCK_PREFIX: &str = "filebase:wopi:lock:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockOutcome {
    Ok,
    Conflict { current_lock: String },
}

fn redis_key(artifact_id: Uuid) -> String {
    format!("{REDIS_LOCK_PREFIX}{artifact_id}")
}

async fn set_redis_lock(engine: &FilebaseEngine, artifact_id: Uuid, lock_id: &str, ttl_secs: u64) {
    if let Ok(mut conn) = engine.redis.get().await {
        let _: Result<(), _> = conn
            .set_ex(redis_key(artifact_id), lock_id, ttl_secs.max(1))
            .await;
    }
}

async fn del_redis_lock(engine: &FilebaseEngine, artifact_id: Uuid) {
    if let Ok(mut conn) = engine.redis.get().await {
        let _: Result<(), _> = conn.del(redis_key(artifact_id)).await;
    }
}

pub async fn get_lock(
    engine: &FilebaseEngine,
    tenant_id: &str,
    artifact_id: Uuid,
) -> Result<Option<String>, AppError> {
    if let Ok(mut conn) = engine.redis.get().await
        && let Ok(Some(cached)) = conn.get::<_, Option<String>>(redis_key(artifact_id)).await
    {
        return Ok(Some(cached));
    }

    let row = sqlx::query(
        r#"
        SELECT lock_id, expires_at
        FROM wopi_locks
        WHERE tenant_id = $1 AND artifact_id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to read wopi lock: {err}")))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let expires_at: DateTime<Utc> = row.get("expires_at");
    let now = Utc::now();
    if expires_at <= now {
        let _ = sqlx::query(
            "DELETE FROM wopi_locks WHERE tenant_id = $1 AND artifact_id = $2 AND expires_at <= now()",
        )
        .bind(tenant_id)
        .bind(artifact_id)
        .execute(&engine.db)
        .await;
        del_redis_lock(engine, artifact_id).await;
        return Ok(None);
    }

    let lock_id: String = row.get("lock_id");
    let rem_secs = (expires_at - now).num_seconds().max(1) as u64;
    set_redis_lock(engine, artifact_id, &lock_id, rem_secs).await;
    Ok(Some(lock_id))
}

pub async fn lock(
    engine: &FilebaseEngine,
    tenant_id: &str,
    artifact_id: Uuid,
    lock_id: &str,
    actor_id: &str,
) -> Result<LockOutcome, AppError> {
    let expires_at = Utc::now() + Duration::seconds(WOPI_LOCK_TTL_SECS);
    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin lock tx: {err}")))?;

    sqlx::query("DELETE FROM wopi_locks WHERE artifact_id = $1 AND expires_at <= now()")
        .bind(artifact_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to purge expired wopi lock: {err}")))?;

    let existing =
        sqlx::query("SELECT tenant_id, lock_id FROM wopi_locks WHERE artifact_id = $1 FOR UPDATE")
            .bind(artifact_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| AppError::Internal(format!("failed to select wopi lock: {err}")))?;

    let outcome = match existing {
        None => {
            let inserted = sqlx::query(
                r#"
                INSERT INTO wopi_locks (artifact_id, tenant_id, lock_id, holder_actor_id, expires_at, updated_at)
                VALUES ($1, $2, $3, $4, $5, now())
                ON CONFLICT (artifact_id) DO NOTHING
                "#,
            )
            .bind(artifact_id)
            .bind(tenant_id)
            .bind(lock_id)
            .bind(actor_id)
            .bind(expires_at)
            .execute(&mut *tx)
            .await
            .map_err(|err| AppError::Internal(format!("failed to insert wopi lock: {err}")))?;

            if inserted.rows_affected() == 1 {
                LockOutcome::Ok
            } else {
                let raced = sqlx::query_scalar::<_, String>(
                    "SELECT lock_id FROM wopi_locks WHERE artifact_id = $1 FOR UPDATE",
                )
                .bind(artifact_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| AppError::Internal(format!("failed to re-read wopi lock: {err}")))?
                .unwrap_or_default();
                LockOutcome::Conflict {
                    current_lock: raced,
                }
            }
        }
        Some(row) => {
            let row_tenant: String = row.get("tenant_id");
            let current: String = row.get("lock_id");
            if row_tenant == tenant_id && current == lock_id {
                sqlx::query(
                    r#"
                    UPDATE wopi_locks
                    SET holder_actor_id = $3, expires_at = $4, updated_at = now()
                    WHERE tenant_id = $1 AND artifact_id = $2
                    "#,
                )
                .bind(tenant_id)
                .bind(artifact_id)
                .bind(actor_id)
                .bind(expires_at)
                .execute(&mut *tx)
                .await
                .map_err(|err| AppError::Internal(format!("failed to extend wopi lock: {err}")))?;
                LockOutcome::Ok
            } else {
                LockOutcome::Conflict {
                    current_lock: current,
                }
            }
        }
    };

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit lock tx: {err}")))?;

    match &outcome {
        LockOutcome::Ok => {
            set_redis_lock(engine, artifact_id, lock_id, WOPI_LOCK_TTL_SECS as u64).await;
        }
        LockOutcome::Conflict { current_lock } if !current_lock.is_empty() => {
            set_redis_lock(engine, artifact_id, current_lock, WOPI_LOCK_TTL_SECS as u64).await;
        }
        _ => {}
    }

    Ok(outcome)
}

pub async fn unlock_and_relock(
    engine: &FilebaseEngine,
    tenant_id: &str,
    artifact_id: Uuid,
    old_lock_id: &str,
    new_lock_id: &str,
    actor_id: &str,
) -> Result<LockOutcome, AppError> {
    let expires_at = Utc::now() + Duration::seconds(WOPI_LOCK_TTL_SECS);
    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin relock tx: {err}")))?;

    sqlx::query("DELETE FROM wopi_locks WHERE artifact_id = $1 AND expires_at <= now()")
        .bind(artifact_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to purge expired wopi lock: {err}")))?;

    let existing = sqlx::query_scalar::<_, String>(
        "SELECT lock_id FROM wopi_locks WHERE tenant_id = $1 AND artifact_id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to read wopi lock: {err}")))?;

    let outcome = match existing {
        Some(current) if current == old_lock_id => {
            sqlx::query(
                r#"
                UPDATE wopi_locks
                SET lock_id = $3, holder_actor_id = $4, expires_at = $5, updated_at = now()
                WHERE tenant_id = $1 AND artifact_id = $2
                "#,
            )
            .bind(tenant_id)
            .bind(artifact_id)
            .bind(new_lock_id)
            .bind(actor_id)
            .bind(expires_at)
            .execute(&mut *tx)
            .await
            .map_err(|err| AppError::Internal(format!("failed to relock wopi lock: {err}")))?;
            LockOutcome::Ok
        }
        other => LockOutcome::Conflict {
            current_lock: other.unwrap_or_default(),
        },
    };

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit relock tx: {err}")))?;

    if matches!(outcome, LockOutcome::Ok) {
        set_redis_lock(engine, artifact_id, new_lock_id, WOPI_LOCK_TTL_SECS as u64).await;
    }

    Ok(outcome)
}

pub async fn refresh_lock(
    engine: &FilebaseEngine,
    tenant_id: &str,
    artifact_id: Uuid,
    lock_id: &str,
) -> Result<LockOutcome, AppError> {
    let expires_at = Utc::now() + Duration::seconds(WOPI_LOCK_TTL_SECS);
    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin refresh tx: {err}")))?;

    sqlx::query("DELETE FROM wopi_locks WHERE artifact_id = $1 AND expires_at <= now()")
        .bind(artifact_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to purge expired wopi lock: {err}")))?;

    let existing = sqlx::query_scalar::<_, String>(
        "SELECT lock_id FROM wopi_locks WHERE tenant_id = $1 AND artifact_id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to read wopi lock: {err}")))?;

    let outcome = match existing {
        Some(current) if current == lock_id => {
            sqlx::query(
                r#"
                UPDATE wopi_locks
                SET expires_at = $3, updated_at = now()
                WHERE tenant_id = $1 AND artifact_id = $2
                "#,
            )
            .bind(tenant_id)
            .bind(artifact_id)
            .bind(expires_at)
            .execute(&mut *tx)
            .await
            .map_err(|err| AppError::Internal(format!("failed to refresh wopi lock: {err}")))?;
            LockOutcome::Ok
        }
        other => LockOutcome::Conflict {
            current_lock: other.unwrap_or_default(),
        },
    };

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit refresh tx: {err}")))?;

    if matches!(outcome, LockOutcome::Ok) {
        set_redis_lock(engine, artifact_id, lock_id, WOPI_LOCK_TTL_SECS as u64).await;
    }

    Ok(outcome)
}

pub async fn unlock(
    engine: &FilebaseEngine,
    tenant_id: &str,
    artifact_id: Uuid,
    lock_id: &str,
) -> Result<LockOutcome, AppError> {
    let mut tx = engine
        .db
        .begin()
        .await
        .map_err(|err| AppError::Internal(format!("failed to begin unlock tx: {err}")))?;

    sqlx::query("DELETE FROM wopi_locks WHERE artifact_id = $1 AND expires_at <= now()")
        .bind(artifact_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| AppError::Internal(format!("failed to purge expired wopi lock: {err}")))?;

    let existing = sqlx::query_scalar::<_, String>(
        "SELECT lock_id FROM wopi_locks WHERE tenant_id = $1 AND artifact_id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| AppError::Internal(format!("failed to read wopi lock: {err}")))?;

    let outcome = match existing {
        Some(current) if current == lock_id => {
            sqlx::query("DELETE FROM wopi_locks WHERE tenant_id = $1 AND artifact_id = $2")
                .bind(tenant_id)
                .bind(artifact_id)
                .execute(&mut *tx)
                .await
                .map_err(|err| AppError::Internal(format!("failed to delete wopi lock: {err}")))?;
            LockOutcome::Ok
        }
        other => LockOutcome::Conflict {
            current_lock: other.unwrap_or_default(),
        },
    };

    tx.commit()
        .await
        .map_err(|err| AppError::Internal(format!("failed to commit unlock tx: {err}")))?;

    if matches!(outcome, LockOutcome::Ok) {
        del_redis_lock(engine, artifact_id).await;
    }

    Ok(outcome)
}

pub async fn verify_lock_for_put(
    engine: &FilebaseEngine,
    tenant_id: &str,
    artifact_id: Uuid,
    req_lock: Option<&str>,
    current_size_bytes: i64,
) -> Result<LockOutcome, AppError> {
    sqlx::query("DELETE FROM wopi_locks WHERE artifact_id = $1 AND expires_at <= now()")
        .bind(artifact_id)
        .execute(&engine.db)
        .await
        .map_err(|err| AppError::Internal(format!("failed to purge expired wopi lock: {err}")))?;

    let existing = sqlx::query_scalar::<_, String>(
        "SELECT lock_id FROM wopi_locks WHERE tenant_id = $1 AND artifact_id = $2",
    )
    .bind(tenant_id)
    .bind(artifact_id)
    .fetch_optional(&engine.db)
    .await
    .map_err(|err| AppError::Internal(format!("failed to check wopi lock: {err}")))?;

    match existing {
        Some(current) => {
            if req_lock == Some(current.as_str()) {
                Ok(LockOutcome::Ok)
            } else {
                Ok(LockOutcome::Conflict {
                    current_lock: current,
                })
            }
        }
        None => {
            if current_size_bytes == 0 {
                Ok(LockOutcome::Ok)
            } else {
                Ok(LockOutcome::Conflict {
                    current_lock: String::new(),
                })
            }
        }
    }
}
