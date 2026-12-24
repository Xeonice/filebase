#!/usr/bin/env bash
set -euo pipefail

# Filebase 单机日常巡检脚本（对应 docs/04-deployment-ha-roadmap.md §2.3 四项检查）
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$SCRIPT_DIR/../docker-compose}"
ENV_FILE="${ENV_FILE:-$COMPOSE_DIR/.env}"

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

PG_USER="${POSTGRES_USER:-filebase}"
PG_DB="${POSTGRES_DB:-filebase}"
PG_CONTAINER="${PG_CONTAINER:-}"
BACKUP_ROOT="${FILEBASE_BACKUP_DIR:-$COMPOSE_DIR/backups}"
FAILURES=0

echo "=== Filebase Doctor ==="

# 1. Disk usage check
DISK_TARGET="$COMPOSE_DIR"
[[ -d "$BACKUP_ROOT" ]] && DISK_TARGET="$BACKUP_ROOT"
DISK_PCT="$(df -P "$DISK_TARGET" | awk 'NR==2 {gsub(/%/,"",$5); print $5}')"
echo "[1/4] Disk usage ($DISK_TARGET): ${DISK_PCT}%"
if [[ "${DISK_PCT:-0}" -ge 80 ]]; then
  echo "  WARNING: disk usage >= 80%"
fi

# 2. Container & GPU status
echo "[2/4] Container status:"
if [[ -n "$PG_CONTAINER" ]]; then
  docker ps --filter "name=$PG_CONTAINER" --format "  - {{.Names}}: {{.Status}}"
else
  docker compose -f "$COMPOSE_DIR/docker-compose.yml" ps --format "  - {{.Name}}: {{.Status}}" || true
fi
if command -v nvidia-smi >/dev/null 2>&1; then
  echo "  GPU: $(nvidia-smi --query-gpu=name,memory.used,memory.total --format=csv,noheader | head -n 1)"
else
  echo "  GPU: nvidia-smi not available (CPU/dev host)"
fi

# 3. Outbox dead_letter count
echo "[3/4] Outbox dead_letter count:"
if [[ -n "$PG_CONTAINER" ]]; then
  DEAD_COUNT="$(docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DB" -t -A -c "SELECT count(*) FROM outbox_events WHERE status = 'dead_letter';" | tr -d '[:space:]')"
else
  DEAD_COUNT="$(docker compose -f "$COMPOSE_DIR/docker-compose.yml" exec -T postgres psql -U "$PG_USER" -d "$PG_DB" -t -A -c "SELECT count(*) FROM outbox_events WHERE status = 'dead_letter';" | tr -d '[:space:]')"
fi
echo "  dead_letter = ${DEAD_COUNT:-unknown}"
if [[ "${DEAD_COUNT:-1}" -gt 0 ]]; then
  echo "  ERROR: dead_letter events detected"
  FAILURES=$((FAILURES + 1))
fi

# 4. Latest backup integrity
echo "[4/4] Latest backup checksum:"
if [[ -d "$BACKUP_ROOT" ]]; then
  LATEST="$(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d ! -name audit-archive | sort | tail -n 1 || true)"
  if [[ -n "$LATEST" && -f "$LATEST/SHA256SUMS" ]]; then
    (
      cd "$LATEST"
      if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c --quiet SHA256SUMS
      else
        shasum -a 256 -c --quiet SHA256SUMS
      fi
    )
    echo "  OK: $LATEST"
  else
    echo "  INFO: no timestamped backups found yet in $BACKUP_ROOT"
  fi
else
  echo "  INFO: backup dir not created yet ($BACKUP_ROOT)"
fi

if [[ "$FAILURES" -gt 0 ]]; then
  echo "=== Doctor FAILED ($FAILURES issues) ==="
  exit 1
fi
echo "=== Doctor OK ==="
