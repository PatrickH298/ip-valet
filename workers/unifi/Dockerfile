# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Build context: this directory (workers/unifi/).
#   docker build -t ip-valet-unifi \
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
        -X github.com/PatrickH298/ip-valet/workers/unifi/internal/app.Version=${VERSION} \
        -X github.com/PatrickH298/ip-valet/workers/unifi/internal/app.Commit=${COMMIT} \
        -X github.com/PatrickH298/ip-valet/workers/unifi/internal/app.Date=${DATE}" \
      -o /out/ipvalet-unifi ./cmd/ipvalet-unifi \
 && mkdir -p /out/root/data && chmod 0777 /out/root/data

# Static, non-root, no shell. The only writable path is /data, which holds
# the cached desired state. It runs as uid 65532 unless started as another
# user (docker run --user, Compose user:). /data is writable by any user, so
# that a new named volume, which copies its owner and mode from the image,
# works for whichever one the container runs as; the files in it are private
# to their owner.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/ipvalet-unifi /usr/local/bin/ipvalet-unifi
# data is copied as an entry of its parent, which keeps its mode on every
# BuildKit version; some ignore COPY --chmod on the directory a COPY creates.
COPY --from=build --chown=65532:65532 /out/root/ /
USER nonroot:nonroot
VOLUME ["/data"]
# The worker serves /healthz on 127.0.0.1:8093 (IPVALET_UNIFI_HEALTH_ADDR):
# healthy while, within three sync intervals (at least 5m), a sync succeeded
# and the API gave the worker its desired state.
HEALTHCHECK --interval=30s --timeout=10s --start-period=1m --start-interval=5s --retries=3 \
	CMD ["/usr/local/bin/ipvalet-unifi", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ipvalet-unifi"]
CMD ["run"]
