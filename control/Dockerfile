# syntax=docker/dockerfile:1.7
FROM node:24-alpine AS frontend
WORKDIR /src
COPY frontend/package*.json ./
RUN npm ci
COPY frontend ./
RUN npm run build

FROM golang:1.26.11-alpine AS backend
RUN apk add --no-cache build-base
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG JOLT_VERSION=development
ARG JOLT_COMMIT=unknown
ARG JOLT_BUILD_DATE=unknown
RUN CGO_ENABLED=1 CGO_CFLAGS="-D_LARGEFILE64_SOURCE" GOOS=linux \
    go build -trimpath \
    -ldflags="-s -w -X github.com/jfxdev/jolt/control/internal/buildinfo.Version=${JOLT_VERSION} -X github.com/jfxdev/jolt/control/internal/buildinfo.Commit=${JOLT_COMMIT} -X github.com/jfxdev/jolt/control/internal/buildinfo.Date=${JOLT_BUILD_DATE}" \
    -o /out/jolt-control ./cmd/jolt-control
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/jolt-mcp ./cmd/jolt-mcp

FROM alpine:3.22
ARG JOLT_VERSION=development
ARG JOLT_COMMIT=unknown
ARG JOLT_BUILD_DATE=unknown
LABEL org.opencontainers.image.version="${JOLT_VERSION}" \
      org.opencontainers.image.revision="${JOLT_COMMIT}" \
      org.opencontainers.image.created="${JOLT_BUILD_DATE}"
# The base tag lags behind security fixes published for the same release.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates libgcc su-exec
COPY --from=backend /out/jolt-control /usr/local/bin/jolt-control
COPY --from=backend /out/jolt-mcp /usr/local/bin/jolt-mcp
COPY --from=frontend /src/dist /opt/jolt-control/frontend
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh
ENV CONTROL_TOWER_DATA_DIR=/var/lib/jolt-control
ENV CONTROL_TOWER_STATIC_DIR=/opt/jolt-control/frontend
EXPOSE 8090 8091 8092
VOLUME ["/var/lib/jolt-control"]
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["/usr/local/bin/jolt-control"]
