# Capture services image for Coolify (or any single-container host).
# Required at runtime: SERVICES_BASE_URL (public HTTPS origin) and a persistent volume on /data.
FROM node:26-bookworm-slim AS base
WORKDIR /app
# Node 25+ no longer bundles corepack; install the pnpm version pinned in package.json.
RUN npm install -g pnpm@10.11.0
COPY package.json pnpm-lock.yaml ./

# Compile with tsc so the runtime image needs no TypeScript loader (tsx pulls in esbuild's Go binary).
FROM base AS build
RUN pnpm install --frozen-lockfile
COPY tsconfig.json ./
COPY src ./src
RUN pnpm build

FROM base AS deps
RUN pnpm install --prod --frozen-lockfile

FROM node:26-bookworm-slim
# Pick up Debian security fixes newer than the base image, and drop the bundled npm (its vendored
# tar/glob/minimatch carry advisories) since the service runs on node alone.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
  && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
WORKDIR /app
# package.json marks the compiled output as ESM.
COPY package.json ./
COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/dist/src ./dist/src
# pid-data.ts resolves the portrait relative to its module; UI routes read these from the working directory.
COPY src/pid_portrait.jpg ./dist/src/
COPY src/design ./src/design
COPY README.md ./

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
CMD ["sh", "-c", "node dist/src/cli.js init --services-base-url \"${SERVICES_BASE_URL:?SERVICES_BASE_URL must be set to the public HTTPS origin}\" --data-dir /data && exec node dist/src/cli.js serve --data-dir /data"]
