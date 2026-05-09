FROM golang:1.25.10 AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-buildid= -s -w" -o /out/gxqsd ./cmd/gxqsd

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /out/gxqsd /usr/local/bin/gxqsd

EXPOSE 8545 9000
ENTRYPOINT ["/usr/local/bin/gxqsd"]
CMD ["-validator", "-chain-id", "1", "-rpc-addr", "0.0.0.0:8545", "-p2p-addr", "0.0.0.0:9000", "-moniker", "docker-validator"]
