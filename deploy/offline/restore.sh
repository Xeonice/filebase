#!/usr/bin/env bash
set -euo pipefail

# 单机备份还原脚本：校验 SHA256SUMS 后静默服务、重置 schema 与 RustFS 隐藏目录并完整还原
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$SCRIPT_DIR/../docker-compose}"
ENV_FILE="${ENV_FILE:-$COMPOSE_DIR/.env}"

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <backup-dir> [--yes]" >&2
  exit 1
fi

RAW_BACKUP_DIR="$1"
ASSUME_YES="${2:-}"

if [[ ! -d "$RAW_BACKUP_DIR" || ! -f "$RAW_BACKUP_DIR/postgres.dump" || ! -f "$RAW_BACKUP_DIR/SHA256SUMS" ]]; then
  echo "[restore] invalid backup directory: $RAW_BACKUP_DIR" >&2
  exit 1
fi
BACKUP_DIR="$(cd "$RAW_BACKUP_DIR" && pwd)"

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

PG_USER="${POSTGRES_USER:-filebase}"
PG_DB="${POSTGRES_DB:-filebase}"
PG_CONTAINER="${PG_CONTAINER:-}"
RUSTFS_CONTAINER="${RUSTFS_CONTAINER:-}"
RUSTFS_VOLUME="${RUSTFS_VOLUME:-filebase_rustfs-data}"
HELPER_IMAGE="${HELPER_IMAGE:-postgres:16-alpine}"

if [[ "$ASSUME_YES" != "--yes" ]]; then
  read -r -p "[restore] This will OVERWRITE PostgreSQL '$PG_DB' and RustFS volume '$RUSTFS_VOLUME'. Continue? [y/N] " ans
  if [[ "$ans" != "y" && "$ans" != "Y" ]]; then
    echo "[restore] cancelled."
    exit 0
  fi
fi

echo "[restore] verifying SHA256SUMS"
(
  cd "$BACKUP_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS
  else
    shasum -a 256 -c SHA256SUMS
  fi
)

if [[ -z "$PG_CONTAINER" ]]; then
  echo "[restore] stopping filebase-server and filebase-worker before restore"
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" stop filebase-server filebase-worker
fi

echo "[restore] resetting public schema and restoring PostgreSQL database '$PG_DB'"
if [[ -n "$PG_CONTAINER" ]]; then
  docker exec -i "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DB" -v ON_ERROR_STOP=1 \
    -c "DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;"
  docker exec -i "$PG_CONTAINER" pg_restore -U "$PG_USER" -d "$PG_DB" \
    --no-owner --no-privileges --exit-on-error < "$BACKUP_DIR/postgres.dump"
else
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" exec -T postgres \
    psql -U "$PG_USER" -d "$PG_DB" -v ON_ERROR_STOP=1 \
    -c "DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;"
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" exec -T postgres \
    pg_restore -U "$PG_USER" -d "$PG_DB" --no-owner --no-privileges --exit-on-error \
    < "$BACKUP_DIR/postgres.dump"
fi

echo "[restore] restoring RustFS volume '$RUSTFS_VOLUME' (including hidden metadata)"
if [[ -n "$RUSTFS_CONTAINER" ]]; then
  docker stop "$RUSTFS_CONTAINER" >/dev/null
  docker run --rm \
    -v "$RUSTFS_VOLUME:/dst" \
    -v "$BACKUP_DIR/rustfs:/src:ro" \
    "$HELPER_IMAGE" sh -c "find /dst -mindepth 1 -delete && cp -a /src/. /dst/"
  docker start "$RUSTFS_CONTAINER" >/dev/null
else
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" stop rustfs
  docker run --rm \
    -v "$RUSTFS_VOLUME:/dst" \
    -v "$BACKUP_DIR/rustfs:/src:ro" \
    "$HELPER_IMAGE" sh -c "find /dst -mindepth 1 -delete && cp -a /src/. /dst/"
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" start rustfs
  echo "[restore] restarting filebase-server and filebase-worker"
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" start filebase-server filebase-worker
fi

echo "[restore] done. Run './deploy/offline/doctor.sh' or 'curl -k https://<domain>/readyz' to verify."
