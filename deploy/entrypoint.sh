#!/bin/sh
set -eu

PROJECT_DIR="${AGENTOS_PROJECT:-/data/agentos/project}"
if [ ! -f "${PROJECT_DIR}/agentos.config.yaml" ]; then
  agentos init "${PROJECT_DIR}" --no-admin >/dev/null
fi

exec uvicorn agentos_server.app:create_app --factory --host 0.0.0.0 --port "${AGENTOS_PORT:-8000}"
