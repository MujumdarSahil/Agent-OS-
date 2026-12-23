# Stage 1: Build React UI
FROM node:20-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0 AS ui-builder

WORKDIR /build/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

# Stage 2: Slim Python runtime
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    AGENTOS_PROJECT=/data/agentos/project \
    AGENTOS_DATA_DIR=/data/agentos/data \
    AGENTOS_MASTER_KEY_FILE=/data/agentos/master.key \
    AGENTOS_VAULT_PATH=/data/agentos/vault.json \
    AGENTOS_API_TOKEN_FILE=/data/agentos/api.token \
    AGENTOS_PORT=8000

RUN groupadd --gid 10001 agentos \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/sh agentos

WORKDIR /app
COPY pyproject.toml README.md ./
COPY agentos ./agentos
COPY agentos_server ./agentos_server
COPY apps/swe ./apps/swe
COPY deploy/entrypoint.sh ./deploy/entrypoint.sh
COPY --from=ui-builder /build/ui/dist ./agentos_server/static

RUN pip install --no-cache-dir ".[platform]" \
    && mkdir -p /data/agentos/project /data/agentos/data \
    && chown -R 10001:10001 /app /data/agentos \
    && chmod +x /app/deploy/entrypoint.sh

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3).read()"]

ENTRYPOINT ["/app/deploy/entrypoint.sh"]
