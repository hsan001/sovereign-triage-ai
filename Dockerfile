# Multi-stage non-root Dockerfile for S-TCAI (DESC ISR v2.0 & Sovereign Deployment)
# Stage 1: Build virtual environment and wheels
FROM python:3.12-slim AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN python -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir --upgrade pip && \
    /opt/venv/bin/pip install --no-cache-dir .

# Stage 2: Runtime image running strictly as non-root UID 10001
FROM python:3.12-slim AS runner

WORKDIR /app

# Create dedicated unprivileged service account
RUN groupadd -g 10001 stcai && \
    useradd -u 10001 -g stcai -s /sbin/nologin -M -d /app stcai && \
    chown -R stcai:stcai /app

COPY --from=builder --chown=stcai:stcai /opt/venv /opt/venv
COPY --chown=stcai:stcai src/ /app/src/
COPY --chown=stcai:stcai pyproject.toml README.md /app/

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001

ENTRYPOINT ["python", "-m", "stcai.cli"]
CMD ["--help"]
