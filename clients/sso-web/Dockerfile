# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Build context: this directory (clients/sso-web/).
#   docker build -t ip-valet-sso-web \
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
        -X github.com/PatrickH298/ip-valet/clients/sso-web/internal/app.Version=${VERSION} \
        -X github.com/PatrickH298/ip-valet/clients/sso-web/internal/app.Commit=${COMMIT} \
        -X github.com/PatrickH298/ip-valet/clients/sso-web/internal/app.Date=${DATE}" \
      -o /out/ipvalet-sso-web ./cmd/ipvalet-sso-web

# Static, non-root, no shell; the site needs no writable filesystem (sessions
# live in memory). It runs as uid 65532 unless started as another user
# (docker run --user, Compose user:).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/ipvalet-sso-web /usr/local/bin/ipvalet-sso-web
USER nonroot:nonroot
# The site; address detection on its own port (optional).
EXPOSE 8091 8092
# The image has no shell or curl: the program asks its own /healthz.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --start-interval=2s --retries=3 \
	CMD ["/usr/local/bin/ipvalet-sso-web", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ipvalet-sso-web"]
CMD ["serve"]
