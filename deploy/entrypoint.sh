#!/bin/sh
set -eu

# AGENTOS_ROLE selects the process (6.6-pre):
#   api    (default) HTTP API + UI via uvicorn; scheduler runs here only.
#   worker           python -m agentos_server.worker (= `agentos worker`): leases flow jobs from Redis, no HTTP port, no scheduler.
ROLE="${AGENTOS_ROLE:-api}"
PROJECT_DIR="${AGENTOS_PROJECT:-/data/agentos/project}"

case "${ROLE}" in
  api|worker) ;;
  *)
    echo "AGENTOS_ROLE must be 'api' or 'worker'" >&2
    exit 64
    ;;
esac

# Local project scaffold only (config files); data lives in Mongo. Migrations run in the API / migration Job.
if [ ! -f "${PROJECT_DIR}/agentos.config.yaml" ]; then
  agentos init "${PROJECT_DIR}" --no-admin >/dev/null
fi

case "${ROLE}" in
  api)
    exec uvicorn agentos_server.app:create_app --factory --host 0.0.0.0 --port "${AGENTOS_PORT:-8000}"
    ;;
  worker)
    # No HTTP port, no scheduler; refuses to start if migrations are pending or Redis/Mongo are missing.
    exec python -m agentos_server.worker --project "${PROJECT_DIR}"
    ;;
esac
