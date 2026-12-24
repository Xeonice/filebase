#!/usr/bin/env bash
set -euo pipefail

# 全离线环境镜像导入脚本（含 SHA-256 校验与字体/密钥前置检查）
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$SCRIPT_DIR/../docker-compose}"
IN_FILE="${1:-./filebase-offline-images.tar.gz}"

if [[ ! -f "$IN_FILE" ]]; then
  echo "[load] archive not found: $IN_FILE" >&2
  exit 1
fi

if [[ -f "${IN_FILE}.sha256" ]]; then
  echo "[load] verifying ${IN_FILE}.sha256"
  IN_DIR="$(cd "$(dirname "$IN_FILE")" && pwd)"
  BASE_NAME="$(basename "$IN_FILE")"
  (
    cd "$IN_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c "${BASE_NAME}.sha256"
    else
      shasum -a 256 -c "${BASE_NAME}.sha256"
    fi
  )
else
  echo "[load] warning: ${IN_FILE}.sha256 not found; skipping checksum check"
fi

echo "[load] importing images from $IN_FILE"
gzip -dc "$IN_FILE" | docker load

FONTS_DIR="$COMPOSE_DIR/fonts"
if [[ -d "$FONTS_DIR" ]]; then
  FONT_COUNT="$(find "$FONTS_DIR" -maxdepth 2 \( -iname '*.ttf' -o -iname '*.otf' -o -iname '*.ttc' \) | wc -l | tr -d ' ')"
  if [[ "$FONT_COUNT" -eq 0 ]]; then
    echo "[load] warning: no CJK fonts (.ttf/.otf/.ttc) found in $FONTS_DIR; Collabora may show boxes for Chinese text"
  fi
fi

if [[ -f "$COMPOSE_DIR/.env" ]] && grep -q "change-me-" "$COMPOSE_DIR/.env"; then
  echo "[load] warning: $COMPOSE_DIR/.env still contains 'change-me-' placeholder secrets"
fi

echo "[load] done. Next steps:"
echo "  1. Ensure Chinese fonts exist in $FONTS_DIR"
echo "  2. Ensure GPU model weights exist in $COMPOSE_DIR/models/ (if using docker-compose.gpu.yml)"
echo "  3. Copy .env.example to .env, set strong secrets, and run 'docker compose up -d'"
