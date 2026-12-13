# ==============================================================================
# Production Multi-Stage Dockerfile for Bulk Mail Management System (BMS)
#
# Stage 1: Build the frontend single-page application
# Stage 2: Hardened, non-root Python 3.12 runtime serving both API and static UI
# ==============================================================================

# Stage 1: Frontend Build
FROM node:22-alpine AS frontend-builder

WORKDIR /build/frontend

# Install dependencies with lockfile immutability
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --prefer-offline --no-audit

# Build static assets
COPY frontend/ ./
RUN npm run build

# Install locked Linux wheels in a build-only environment.
FROM python:3.12-alpine AS dependencies
COPY --from=ghcr.io/astral-sh/uv:0.11.3 /uv /usr/local/bin/uv
WORKDIR /build/backend
COPY backend/pyproject.toml backend/uv.lock ./
RUN UV_PROJECT_ENVIRONMENT=/opt/venv uv sync --frozen --no-dev --no-install-project --python /usr/local/bin/python

FROM python:3.12-alpine AS production
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    APP_ENV=production \
    DEBUG=false \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH=/app/backend
RUN apk upgrade --no-cache && \
    python -m pip uninstall -y pip && \
    rm -rf /usr/local/lib/python3.12/ensurepip && \
    addgroup -S -g 10001 bms && adduser -S -D -u 10001 -G bms bms
WORKDIR /app
COPY --from=dependencies /opt/venv /opt/venv

# Copy application code, database migrations, and scripts
COPY backend/app/ /app/backend/app/
COPY backend/migrations/ /app/backend/migrations/
COPY backend/alembic.ini /app/backend/alembic.ini
COPY backend/scripts/ /app/backend/scripts/

# Copy compiled frontend assets from builder stage
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

# Source directories can carry a restrictive provisioning umask into the build context.
RUN chmod -R u=rwX,go=rX /app/backend /app/frontend

# Switch to non-root user
USER bms:bms

EXPOSE 8000

# Health check hits readiness so a container with an unreachable database is not reported healthy.
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/ready',timeout=2).close()"]

# Production entrypoint
WORKDIR /app/backend
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*", "--no-server-header"]
