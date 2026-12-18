# P2 artifact image: everything needed to rebuild the paper's MOCK numbers, nothing else.
# - Base image pinned by digest (same as deploy/Dockerfile).
# - Python packages installed ONLY from the hash-locked requirements.lock (pip --require-hashes).
# - The repository is NOT baked in: it is mounted at /work at run time (PYTHONPATH=/work), so the image is the
#   environment and the commit you check out is the code under test.
# - No keys, no AgentOS home: AGENTOS_FORBID_REAL_HOME=1 and every AgentOS path points into /tmp.
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/work \
    HOME=/tmp \
    MPLCONFIGDIR=/tmp/mpl \
    SOURCE_DATE_EPOCH=1767225600 \
    AGENTOS_FORBID_REAL_HOME=1 \
    AGENTOS_MOCK_LLM=1 \
    LITELLM_LOCAL_MODEL_COST_MAP=True \
    CREWAI_TELEMETRY_OPT_OUT=1 \
    OTEL_SDK_DISABLED=true

# make: runs the Makefile targets; git: the drift check compares regenerated files with the checked-out commit
RUN apt-get update \
    && apt-get install -y --no-install-recommends make git \
    && rm -rf /var/lib/apt/lists/*

COPY paper/artifact/requirements.lock /tmp/requirements.lock
RUN pip install --require-hashes --no-deps -r /tmp/requirements.lock \
    && pip check \
    && git config --system --add safe.directory /work

WORKDIR /work
