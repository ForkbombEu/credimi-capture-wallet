# Capture services image for Coolify (or any single-container host).
# Required at runtime: SERVICES_BASE_URL (public HTTPS origin) and a persistent volume on /data.
FROM node:26-bookworm-slim

WORKDIR /app
# Node 25+ no longer bundles corepack; install the pnpm version pinned in package.json.
RUN npm install -g pnpm@10.11.0

COPY package.json pnpm-lock.yaml ./
# Dev dependencies stay installed: the service runs its TypeScript sources through tsx.
RUN pnpm install --frozen-lockfile

COPY tsconfig.json ./
COPY src ./src

# Owned by `node`, so a fresh named volume mounted here inherits writable ownership.
RUN mkdir /data && chown node:node /data
USER node

ENV NODE_ENV=production \
    PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + process.env.PORT + '/healthz').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"

# `init` without --force is idempotent: it provisions only missing key material and keeps an
# existing /data/config.yaml, so it is safe on every start.
CMD ["sh", "-c", "node_modules/.bin/tsx src/cli.ts init --services-base-url \"${SERVICES_BASE_URL:?SERVICES_BASE_URL must be set to the public HTTPS origin}\" --data-dir /data && exec node_modules/.bin/tsx src/cli.ts serve --data-dir /data"]
