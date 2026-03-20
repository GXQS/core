# ── Stage 1: builder ────────────────────────────────────────────────────────
FROM golang:1.25-alpine AS builder

# Install build tools needed by CGO dependencies (circl uses pure-Go, so
# we only need git for module resolution).
RUN apk add --no-cache git ca-certificates

WORKDIR /src

# Cache module downloads before copying the full source tree so that the layer
# is reused when only source files change.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .

# Accept the target platform injected by `docker build --platform` /
# `docker buildx build`.  Falling back to the builder's native OS/arch keeps
# plain `docker build` working without explicit flags.
ARG TARGETOS=linux
ARG TARGETARCH=amd64

# Build the gxqsd binary with full optimisations and no debug symbols.
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" \
    -o /out/gxqsd ./cmd/gxqsd

# Build the in-image health-check probe (used as Docker HEALTHCHECK CMD so
# that no shell or wget is needed in the distroless runner).
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" \
    -o /out/healthcheck ./cmd/healthcheck

# ── Stage 2: runner ──────────────────────────────────────────────────────────
FROM gcr.io/distroless/static-debian12:nonroot AS runner

# Copy CA certificates so outbound TLS connections work.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

COPY --from=builder /out/gxqsd      /usr/local/bin/gxqsd
COPY --from=builder /out/healthcheck /usr/local/bin/healthcheck

# P2P port
EXPOSE 26656
# HTTP API port
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/gxqsd"]
