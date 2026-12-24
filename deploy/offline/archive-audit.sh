#!/usr/bin/env bash
set -euo pipefail

# 月度 audit_events 分区归档导出脚本（gzip CSV + SHA-256 校验文件）
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$SCRIPT_DIR/../docker-compose}"
ENV_FILE="${ENV_FILE:-$COMPOSE_DIR/.env}"

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

MONTH="$(date -u +%Y-%m)"
if [[ "${1:-}" == "--month" && $# -ge 2 ]]; then
  MONTH="$2"
elif [[ $# -ge 1 ]]; then
  MONTH="$1"
fi

if [[ ! "$MONTH" =~ ^[0-9]{4}-[0-9]{2}$ ]]; then
  echo "Usage: $0 [--month YYYY-MM]" >&2
  exit 1
fi

YEAR="${MONTH%-*}"
MON_NUM=$((10#${MONTH#*-}))
if [[ "$MON_NUM" -lt 1 || "$MON_NUM" -gt 12 ]]; then
  echo "[archive-audit] invalid month: $MONTH" >&2
  exit 1
fi

if [[ "$MON_NUM" -eq 12 ]]; then
  NEXT_YEAR=$((YEAR + 1))
  NEXT_MONTH="01"
else
  NEXT_YEAR="$YEAR"
  NEXT_MONTH="$(printf "%02d" $((MON_NUM + 1)))"
fi

START_TS="${YEAR}-${MONTH#*-}-01T00:00:00Z"
END_TS="${NEXT_YEAR}-${NEXT_MONTH}-01T00:00:00Z"

BACKUP_ROOT="${FILEBASE_BACKUP_DIR:-$COMPOSE_DIR/backups}"
mkdir -p "$BACKUP_ROOT/audit-archive"
ARCHIVE_DIR="$(cd "$BACKUP_ROOT/audit-archive" && pwd)"

PG_USER="${POSTGRES_USER:-filebase}"
PG_DB="${POSTGRES_DB:-filebase}"
PG_CONTAINER="${PG_CONTAINER:-}"
OUT_NAME="audit_events_${YEAR}_${MONTH#*-}.csv.gz"
OUT_PATH="$ARCHIVE_DIR/$OUT_NAME"

SQL="\\copy (SELECT * FROM audit_events WHERE occurred_at >= '${START_TS}' AND occurred_at < '${END_TS}' ORDER BY occurred_at ASC) TO STDOUT WITH CSV HEADER"

echo "[archive-audit] exporting [$START_TS, $END_TS) -> $OUT_PATH"
if [[ -n "$PG_CONTAINER" ]]; then
  docker exec -i "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DB" -c "$SQL" | gzip > "$OUT_PATH"
else
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" exec -T postgres \
    psql -U "$PG_USER" -d "$PG_DB" -c "$SQL" | gzip > "$OUT_PATH"
fi

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$ARCHIVE_DIR" && sha256sum "$OUT_NAME" > "${OUT_NAME}.sha256")
else
  (cd "$ARCHIVE_DIR" && shasum -a 256 "$OUT_NAME" > "${OUT_NAME}.sha256")
fi

echo "[archive-audit] done: $OUT_PATH (${OUT_PATH}.sha256)"
