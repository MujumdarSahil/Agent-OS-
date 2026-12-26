# Stage 1: Build React UI
FROM node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS ui-builder

WORKDIR /build/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

# Stage 2: Slim Python runtime
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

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
