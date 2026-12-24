#!/usr/bin/env bash
set -euo pipefail

# 全离线交付镜像打包脚本
# 用法: ./pack-offline.sh [output.tar.gz] [--with-gpu] [--with-media] [--with-plugin] [--dry-run]
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_DIR="${COMPOSE_DIR:-$SCRIPT_DIR/../docker-compose}"

OUT_FILE="./filebase-offline-images.tar.gz"
WITH_GPU=0
WITH_MEDIA=0
WITH_PLUGIN=0
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --with-gpu) WITH_GPU=1 ;;
    --with-media) WITH_MEDIA=1 ;;
    --with-plugin) WITH_PLUGIN=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      echo "Usage: $0 [output.tar.gz] [--with-gpu] [--with-media] [--with-plugin] [--dry-run]"
      exit 0
      ;;
    *) OUT_FILE="$arg" ;;
  esac
done

if [[ -n "${IMAGES_OVERRIDE:-}" ]]; then
  read -r -a IMAGES <<< "$IMAGES_OVERRIDE"
else
  IMAGES=(
    "filebase-server:local"
    "filebase-worker:local"
    "caddy:2-alpine"
    "postgres:16-alpine"
    "redis:7-alpine"
    "rustfs/rustfs:latest"
    "collabora/code:latest"
  )
  if [[ "$WITH_GPU" -eq 1 ]]; then
    IMAGES+=(
      "${MINERU_IMAGE:-filebase-mineru-runner:local}"
      "${DOCLING_IMAGE:-filebase-docling-runner:local}"
    )
  fi
  if [[ "$WITH_MEDIA" -eq 1 ]]; then
    IMAGES+=("${FFMPEG_IMAGE:-filebase-ffmpeg-runner:local}")
  fi
fi

echo "[pack] images selected (${#IMAGES[@]}):"
for img in "${IMAGES[@]}"; do
  echo "  - $img"
done

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[pack] dry-run complete."
  exit 0
fi

for img in "${IMAGES[@]}"; do
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    echo "[pack] missing local image: $img (pull or build it first)" >&2
    exit 1
  fi
done

OUT_DIR="$(cd "$(dirname "$OUT_FILE")" && pwd)"
OUT_PATH="$OUT_DIR/$(basename "$OUT_FILE")"

echo "[pack] saving images -> $OUT_PATH"
docker save "${IMAGES[@]}" | gzip > "$OUT_PATH"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && sha256sum "$(basename "$OUT_PATH")" > "$(basename "$OUT_PATH").sha256")
else
  (cd "$OUT_DIR" && shasum -a 256 "$(basename "$OUT_PATH")" > "$(basename "$OUT_PATH").sha256")
fi

if [[ "$WITH_PLUGIN" -eq 1 ]]; then
  echo "[pack] packaging @filebase/dsh-plugin-filebase -> $OUT_DIR"
  (
    cd "$REPO_ROOT/plugins/dsh-plugin-filebase"
    pnpm build >/dev/null
    npm pack --pack-destination "$OUT_DIR" >/dev/null
  )
fi

echo "[pack] saved: $OUT_PATH"
echo "[pack] checksum: ${OUT_PATH}.sha256"
echo "[pack] reminder: also copy $COMPOSE_DIR (including fonts/ and models/ if GPU enabled)."
