#!/usr/bin/env bash
set -euo pipefail

# 挂载目录模式单机备份脚本（本地目录 / 外挂盘 / 公司 NAS 均可，改 .env 中 FILEBASE_BACKUP_DIR 即切换）
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$SCRIPT_DIR/../docker-compose}"
ENV_FILE="${ENV_FILE:-$COMPOSE_DIR/.env}"

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

BACKUP_ROOT="${FILEBASE_BACKUP_DIR:-$COMPOSE_DIR/backups}"
mkdir -p "$BACKUP_ROOT"
BACKUP_ROOT="$(cd "$BACKUP_ROOT" && pwd)"

KEEP_DAYS="${BACKUP_KEEP_DAYS:-14}"
PG_USER="${POSTGRES_USER:-filebase}"
PG_DB="${POSTGRES_DB:-filebase}"
PG_CONTAINER="${PG_CONTAINER:-}"
RUSTFS_VOLUME="${RUSTFS_VOLUME:-filebase_rustfs-data}"
HELPER_IMAGE="${HELPER_IMAGE:-postgres:16-alpine}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="$BACKUP_ROOT/$STAMP"

mkdir -p "$DEST/rustfs"

echo "[backup] dumping PostgreSQL database '$PG_DB' -> $DEST/postgres.dump"
if [[ -n "$PG_CONTAINER" ]]; then
  docker exec -i "$PG_CONTAINER" pg_dump -U "$PG_USER" -d "$PG_DB" -Fc > "$DEST/postgres.dump"
else
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" exec -T postgres \
    pg_dump -U "$PG_USER" -d "$PG_DB" -Fc > "$DEST/postgres.dump"
fi

echo "[backup] syncing RustFS volume '$RUSTFS_VOLUME' -> $DEST/rustfs/"
docker run --rm \
  -v "$RUSTFS_VOLUME:/src:ro" \
  -v "$DEST/rustfs:/dst" \
  "$HELPER_IMAGE" sh -c "cp -a /src/. /dst/"

cat > "$DEST/MANIFEST.json" <<EOF
{
  "timestamp_utc": "$STAMP",
  "database": "$PG_DB",
  "pg_user": "$PG_USER",
  "rustfs_volume": "$RUSTFS_VOLUME",
  "helper_image": "$HELPER_IMAGE"
}
EOF

echo "[backup] writing SHA256SUMS"
(
  cd "$DEST"
  if command -v sha256sum >/dev/null 2>&1; then
    find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
  else
    find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS
  fi
)

echo "[backup] pruning backups older than $KEEP_DAYS days in $BACKUP_ROOT"
find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d ! -name audit-archive -mtime "+$KEEP_DAYS" -exec rm -rf {} +

echo "[backup] done: $DEST"
