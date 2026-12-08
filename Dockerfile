# Gateway Access portal container image (Linux).
# Build and run it with docker compose (see docker-compose.yml and docs/admin/admin-guide.md).
# For production, pin the base image by digest, for example node:24-bookworm-slim@sha256:<digest>.
FROM node:24-bookworm-slim

ENV NODE_ENV=production \
    GATEWAY_DATA_DIR=/app/data

# Fixed, unprivileged account. The host's ./data folder must be owned by this UID (the installer does this).
RUN groupadd --system --gid 10001 gwportal \
    && useradd --system --uid 10001 --gid gwportal --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin gwportal

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# Keep runtime data and host configuration out of every image layer.
COPY --chown=root:root server.js Configure-Enrollment.js Generate-GatewayBootstrap.js Import-Enrollment.js ./
COPY --chown=root:root public/portal.css ./public/
COPY --chown=root:root gateway/connector.sh gateway/gateway-enrollment.sh gateway/gateway-bootstrap.sh.in ./gateway/
COPY --chown=root:root lib/*.js ./lib/
COPY --chown=root:root lib/browser/*.js ./lib/browser/
COPY --chown=root:root lib/views/*.js lib/views/*.html ./lib/views/

# The standalone installer retrieves these deployment templates from the prebuilt image.
COPY --chown=root:root docker-compose.yml ./deploy/docker-compose.yml
COPY --chown=root:root proxy/nginx.conf ./deploy/proxy/nginx.conf
COPY --chown=root:root proxy/templates/portal.conf.template ./deploy/proxy/templates/portal.conf.template

RUN mkdir -p /app/data /app/config && chown gwportal:gwportal /app/data && chmod 700 /app/data

USER 10001:10001
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD node -e "require('node:net').connect(Number(process.env.PORTAL_PORT || 8080), '127.0.0.1').on('connect', () => process.exit(0)).on('error', () => process.exit(1))"

# umask 077 keeps every file the portal creates (database, WAL, bundles) private to its account.
CMD ["sh", "-c", "umask 077 && exec node server.js"]
