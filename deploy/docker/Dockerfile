# syntax=docker/dockerfile:1.7
# Multi-stage single-container TeleFS Bun S3/API server + Vite React Web UI

FROM oven/bun:1-alpine AS builder
WORKDIR /app

# Copy workspace manifests first for deterministic layer caching
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/contracts/package.json packages/contracts/tsconfig.json ./packages/contracts/
COPY packages/core/package.json packages/core/tsconfig.json ./packages/core/
COPY apps/server/package.json apps/server/tsconfig.json ./apps/server/
COPY apps/web/package.json apps/web/tsconfig.json apps/web/tsconfig.app.json ./apps/web/
COPY apps/cli/package.json apps/cli/tsconfig.json ./apps/cli/
COPY apps/worker/package.json apps/worker/tsconfig.json ./apps/worker/

# Install pnpm via bunx/npm or Bun workspace install
RUN bun install --frozen-lockfile || bun install

# Copy full workspace source
COPY packages ./packages
COPY apps/server ./apps/server
COPY apps/web ./apps/web
COPY apps/cli ./apps/cli

# Build production Vite static bundle -> /app/apps/web/dist
RUN cd /app/apps/web && bun run build

FROM oven/bun:1-alpine AS runtime
WORKDIR /app

RUN apk add --no-cache ca-certificates curl && \
    addgroup -S telefs && adduser -S -G telefs telefs && \
    mkdir -p /app/data/cache && chown -R telefs:telefs /app/data

COPY --from=builder --chown=telefs:telefs /app/package.json /app/tsconfig.base.json ./
COPY --from=builder --chown=telefs:telefs /app/node_modules ./node_modules
COPY --from=builder --chown=telefs:telefs /app/packages ./packages
COPY --from=builder --chown=telefs:telefs /app/apps/server ./apps/server
COPY --from=builder --chown=telefs:telefs /app/apps/web/dist ./apps/web/dist
COPY --from=builder --chown=telefs:telefs /app/apps/cli ./apps/cli

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=9000 \
    SQLITE_PATH=/app/data/telefs.db \
    LOCAL_CACHE_DIR=/app/data/cache \
    TELEFS_WEB_DIST=/app/apps/web/dist \
    TELEFS_PASSWORD_ALGO=pbkdf2

USER telefs
EXPOSE 9000
VOLUME ["/app/data"]

HEALTHCHECK --interval=20s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:9000/_telefs/api/v1/system/status || exit 1

CMD ["bun", "run", "apps/server/src/index.ts"]
