# Workspaces service — multi-arch standalone build.
#
# Build:
#   docker build -t workspaces .
#
# Run:
#   docker run -p 8080:8080 -p 9090:9090 \
#     -e GATEWAY_POSTGRES_DSN=postgres://... workspaces

FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine3.23 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown

WORKDIR /app

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY cmd/    ./cmd/
COPY workspaceserver/ ./workspaceserver/
COPY internal/ ./internal/
COPY pkg/    ./pkg/
COPY gen/    ./gen/

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,id=workspace-go-build-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build \
      -ldflags="-s -w -X main.version=$VERSION -X main.commit=$COMMIT" \
      -o /bin/workspace \
      ./cmd/workspace

FROM scratch AS server

COPY --from=builder /bin/workspace /bin/workspace
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# Connect/HTTP on 8080, Prometheus metrics on 9090.
EXPOSE 8080 9090

USER 65532:65532
ENTRYPOINT ["/bin/workspace"]
