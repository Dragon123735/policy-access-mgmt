#!/usr/bin/env bash
# Runs the real UI in Chromium (Playwright container) against a RUNNING stack and writes docs/screenshots/*.png.
# Usage: scripts/screenshots.sh        (stack must be up: docker compose up --build -d)
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="${PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.49.1-jammy}"
mkdir -p docs/screenshots
docker run --rm --ipc=host \
  --add-host=host.docker.internal:host-gateway \
  -e BASE_URL="${BASE_URL:-http://host.docker.internal:8081}" -e OUT_DIR=/out \
  -v "$PWD/e2e:/e2e" -v "$PWD/docs/screenshots:/out" \
  "$IMAGE" bash -c 'cp -r /e2e /work && cd /work && npm install --no-audit --no-fund --silent && node screenshots.js'
