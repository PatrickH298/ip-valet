# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Build context: this directory (api/).
#   docker build -t ip-valet-api \
#     --build-arg VERSION=0.1.0 --build-arg COMMIT=$(git rev-parse --short HEAD) \
#     --build-arg DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) .

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w \
        -X github.com/PatrickH298/ip-valet/api/internal/app.Version=${VERSION} \
        -X github.com/PatrickH298/ip-valet/api/internal/app.Commit=${COMMIT} \
        -X github.com/PatrickH298/ip-valet/api/internal/app.Date=${DATE}" \
      -o /out/ipvalet-api ./cmd/ipvalet-api

# Static, non-root, no shell; the server needs no writable filesystem. It runs
# as uid 65532 unless started as another user (docker run --user, Compose user:).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/ipvalet-api /usr/local/bin/ipvalet-api
USER nonroot:nonroot
# Everything, behind a TLS-terminating proxy: the client and worker APIs, the
# admin API at /v1/admin/ and metrics at /metrics (let the proxy limit those two).
EXPOSE 8080
# The image has no shell or curl: the program asks its own /readyz, which also
# needs the database.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --start-interval=2s --retries=3 \
	CMD ["/usr/local/bin/ipvalet-api", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ipvalet-api"]
CMD ["serve"]
