# Build stage
FROM node:22.23.3-alpine AS builder

WORKDIR /app

COPY package*.json .npmrc ./
RUN npm ci

COPY . .

# Same-origin API in production: nginx proxies /api → backend, and the client
# appends /api/v1 or /api/v2 itself, so this must be EMPTY (a value of "/api"
# yielded the /api/api/... double prefix that 404'd every request).
ARG VITE_API_URL=
ENV VITE_API_URL=${VITE_API_URL}

# Build identity for /version.json (@cloistr/vite-config buildVersionPlugin).
# The shared kaniko template passes the three CI_* values as build-args.
# CI=true makes the build refuse to finish without a commit instead of writing
# "unknown". Declared after `npm ci` on purpose: CI=true changes how npm
# installs, and a per-commit ARG before the install would break its layer cache.
# The build context is ui/, which has no .git, so a local build must pass
# --build-arg CI_COMMIT_SHA=... (or --build-arg CI= to build anyway).
ARG CI=true
ARG CI_COMMIT_SHA
ARG CI_COMMIT_REF_NAME
ARG CI_PIPELINE_ID

RUN npm run build

# Runtime stage - use unprivileged nginx for OpenShift compatibility
FROM nginxinc/nginx-unprivileged:1.31-alpine

# Copy app files
COPY --from=builder /app/dist /usr/share/nginx/html

# Server config is a template: the base image's entrypoint renders
# /etc/nginx/templates/*.template into /etc/nginx/conf.d/ at container start,
# which is what lets /config.js carry per-environment service hosts.
COPY nginx.conf.template /etc/nginx/templates/default.conf.template

# Remove the base image's welcome-page server so a failed render is loud. If
# the template cannot be rendered into conf.d (e.g. a read-only root
# filesystem with no writable mount there), the stock default.conf would
# otherwise let the pod pass its "/" probes while serving the nginx welcome
# page. Without it the container exits instead (verified with --read-only:
# exit 1, nothing served). Runs as the image's nginx user, which owns conf.d,
# so no root step is needed.
RUN rm /etc/nginx/conf.d/default.conf

# Fail closed: the image carries NO environment's service hosts. Every
# deployment (production and staging alike) supplies them through its
# cloistr-config ConfigMap. A deployment that sets nothing serves a /config.js
# with empty values, so the page shows a configuration error instead of quietly
# talking to production. They are empty strings, not unset: envsubst leaves an
# unset variable as a literal ${NAME} placeholder in the rendered page.
#
# CLOISTR_BACKEND_URL keeps a default because it is not an environment's host:
# it is the bare in-namespace Service name, which 16-backend-host.envsh
# qualifies with the pod's own namespace, so it is correct anywhere.
#
# The filter is load-bearing: without it envsubst would also replace nginx's
# own $uri, $host and friends.
ENV CLOISTR_RELAY_URL= \
    CLOISTR_SIGNER_URL= \
    CLOISTR_BLOSSOM_URL= \
    CLOISTR_DISCOVERY_URL= \
    CLOISTR_APP_URL= \
    CLOISTR_ENVIRONMENT= \
    CLOISTR_BASE_DOMAIN= \
    CLOISTR_BACKEND_URL=http://cloistr-email-backend \
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
    NGINX_ENVSUBST_FILTER="^(CLOISTR_|NGINX_LOCAL_RESOLVERS$)"

# Runs between the base image's resolver step (15) and template render (20).
COPY 16-backend-host.envsh /docker-entrypoint.d/16-backend-host.envsh

EXPOSE 8080

# 127.0.0.1, not localhost: in this image localhost resolves to ::1 and nginx
# listens on IPv4 only, so a localhost probe is always refused.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --quiet --tries=1 --spider http://127.0.0.1:8080/config.js || exit 1

CMD ["nginx", "-g", "daemon off;"]
