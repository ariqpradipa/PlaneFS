# syntax=docker/dockerfile:1.7
# Multi-stage single-container PlaneFS Bun S3/WebDAV/API server + Vite React Web UI
# Uses pnpm --frozen-lockfile in builder for exact lockfile determinism, then runs on minimal oven/bun:1-alpine.

FROM node:22-alpine AS builder
WORKDIR /app

RUN corepack enable

# Copy workspace manifests first for deterministic dependency caching
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/contracts/package.json packages/contracts/tsconfig.json ./packages/contracts/
COPY packages/core/package.json packages/core/tsconfig.json ./packages/core/
COPY apps/server/package.json apps/server/tsconfig.json ./apps/server/
COPY apps/web/package.json apps/web/tsconfig.json apps/web/tsconfig.app.json ./apps/web/
COPY apps/cli/package.json apps/cli/tsconfig.json ./apps/cli/
COPY apps/worker/package.json apps/worker/tsconfig.json ./apps/worker/

RUN pnpm install --frozen-lockfile

# Copy full workspace source & build production Vite static Console bundle -> /app/apps/web/dist
COPY packages ./packages
COPY apps/server ./apps/server
COPY apps/web ./apps/web
COPY apps/cli ./apps/cli

RUN pnpm --filter @planefs/web build

FROM oven/bun:1-alpine AS runtime
WORKDIR /app

RUN apk add --no-cache ca-certificates curl && \
    addgroup -S planefs && adduser -S -G planefs planefs && \
    mkdir -p /app/data/cache && chown -R planefs:planefs /app/data

COPY --from=builder --chown=planefs:planefs /app/package.json /app/tsconfig.base.json ./
COPY --from=builder --chown=planefs:planefs /app/node_modules ./node_modules
COPY --from=builder --chown=planefs:planefs /app/packages ./packages
COPY --from=builder --chown=planefs:planefs /app/apps/server ./apps/server
COPY --from=builder --chown=planefs:planefs /app/apps/web/dist ./apps/web/dist
COPY --from=builder --chown=planefs:planefs /app/apps/cli ./apps/cli

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=9000 \
    SQLITE_PATH=/app/data/planefs.db \
    LOCAL_CACHE_DIR=/app/data/cache \
    PLANEFS_WEB_DIST=/app/apps/web/dist \
    PLANEFS_PASSWORD_ALGO=pbkdf2

USER planefs
EXPOSE 9000
VOLUME ["/app/data"]

HEALTHCHECK --interval=20s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:9000/_planefs/healthz || exit 1

CMD ["bun", "run", "apps/server/src/index.ts"]
