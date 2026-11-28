# ip-valet API server

The ip-valet API server is one Go binary. It owns the Postgres database and
serves the client, worker and admin HTTP APIs. The contract that workers and
clients build against is [`spec/openapi.yaml`](../spec/openapi.yaml). The
[design doc](../docs/design.md) explains the model, and the
[implementation spec](../docs/api-server-spec.md) describes this server in
detail.

It serves plain HTTP on one port; for TLS, put a reverse proxy in front of
it. The path tells the parts apart: the admin API is under `/v1/admin/` and
metrics are at `/metrics`, so the proxy can limit who reaches each
([Deployment](../deploy/README.md#exposing-the-api) has examples). All
configuration comes from environment variables, and the server reads no config
file. It creates its database on first start if the database does not exist
and its role may create databases, then runs its migrations.

## Commands

```
ipvalet-api [command]
```

| Command | Does |
| --- | --- |
| `serve` (default) | Runs migrations, then serves HTTP until SIGTERM or SIGINT |
| `migrate` | Runs migrations and exits |
| `create-admin-key --name <name> [--expires <duration>]` | Inserts an admin key and prints the full key once to stdout |
| `hash-key` | Reads a key on stdin and prints the value for `IPVALET_ADMIN_KEY_HASH` |
| `healthcheck` | Exits 0 if the server running here answers `/readyz` on `IPVALET_LISTEN_ADDR`, for the image's `HEALTHCHECK` |
| `version` | Prints the version, commit and build date |

Migrations run under a Postgres session advisory lock, so several instances can
start at once.

### Getting the first admin key

You can get the first admin key in either of two ways, and you can use both:

1. Run `create-admin-key` inside the container:

   ```bash
   docker compose exec api ipvalet-api create-admin-key --name bootstrap
   ```

   The key is stored hashed. It can be listed and revoked through the API.

2. Supply a key at startup with `IPVALET_ADMIN_KEY`, `IPVALET_ADMIN_KEY_FILE`
   (the same, read from a file such as a Docker secret) or
   `IPVALET_ADMIN_KEY_HASH`. Any random key in the
   `ipv_<16 base32>_<52 base32>` format works, for example:

   ```bash
   KEY=$(printf 'ipv_%s_%s\n' \
     "$(head -c10 /dev/urandom | base32 | tr -d '=\n' | tr A-Z a-z)" \
     "$(head -c32 /dev/urandom | base32 -w0 | tr -d '=' | tr A-Z a-z)")
   ```

   To keep the key itself off the server host, give the server only its hash:

   ```bash
   echo "$KEY" | ipvalet-api hash-key   # prints <keyid>:<sha256 hex> for IPVALET_ADMIN_KEY_HASH
   ```

   This key is held in memory only. It cannot be listed or revoked through
   the API; to rotate it, change the variable and restart. Its audit actor is
   `admin:env`.

## Environment variables

Every variable except `IPVALET_DATABASE_URL` has a built-in default. A variable
marked *secret* also accepts a `_FILE` variant (for example `IPVALET_DATABASE_URL_FILE`) naming a file whose
contents are the value, with one trailing newline trimmed. Setting both a
variable and its `_FILE` variant is a startup error. An invalid value stops the
server at startup, and the error message names the variable.

Durations use Go syntax (`90s`, `15m`, `36h`) plus a `d` suffix for whole days
(`30d`).

| Variable | Default | Meaning |
| --- | --- | --- |
| `IPVALET_DATABASE_URL` *(secret)* | required | Postgres connection string (Postgres 16 or newer). A database that does not exist is created, if the role may create databases |
| `IPVALET_DB_MAX_CONNS` | `10` | Pool size; one more connection is held for `LISTEN` |
| `IPVALET_LISTEN_ADDR` | `:8080` | Address the server listens on (plain HTTP), for everything: the client, worker and admin APIs, health and metrics |
| `IPVALET_METRICS` | `false` | Serve Prometheus metrics at `/metrics`. They need no key, so let only your Prometheus reach them |
| `IPVALET_ADMIN_KEY` *(secret)* | unset | An admin key accepted in addition to database keys |
| `IPVALET_ADMIN_KEY_HASH` | unset | Alternative to `IPVALET_ADMIN_KEY`: `<keyid>:<hex sha256 of secret>` from `hash-key`. Setting both is an error. |
| `IPVALET_DEFAULT_TTL` | `30d` | Max TTL of the TTL rule seeded into each new realm |
| `IPVALET_DEFAULT_PREFIX_V4` | `32` | Shortest IPv4 prefix length in the seeded prefix rule |
| `IPVALET_DEFAULT_PREFIX_V6` | `64` | Shortest IPv6 prefix length in the seeded prefix rule |
| `IPVALET_AUTH_FAILURES_PER_MINUTE` | `10` | Failed authentications allowed per client network (IPv4 address or IPv6 /64) per minute; after that its requests get 429 until the budget refills. `0` = off |
| `IPVALET_TRUSTED_PROXIES` | `*` | Peers whose `X-Forwarded-For` names the client, for logs, the audit log and the failed-authentication throttle: `*` (every peer; a request can then name any address), `none` (no peer; the connection's address is the client), or comma-separated IPs and CIDR prefixes |
| `IPVALET_MAX_STREAMS_PER_KEY` | `4` | Open event streams allowed per key, per API instance |
| `IPVALET_RETENTION_ENTRIES` | `90d` | Purge deleted or expired entries this long after they ended |
| `IPVALET_RETENTION_AUDIT` | `365d` | Purge audit rows older than this |
| `IPVALET_PURGE_INTERVAL` | `1h` | How often the purge job runs |
| `IPVALET_SSE_HEARTBEAT` | `20s` | Interval between SSE `: ping` comments |
| `IPVALET_CLIENT_EVENTS_RECHECK` | `30s` | How often client event streams re-evaluate state (catches expiries) |
| `IPVALET_MAX_BODY_BYTES` | `65536` | Request body limit. The largest valid worker status report (200 rejections) is about 59 KB; below 61440 the server logs a warning at startup |
| `IPVALET_SHUTDOWN_TIMEOUT` | `15s` | Grace period for in-flight requests on shutdown |
| `IPVALET_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

`IPVALET_DEFAULT_*` values are used only when a new realm is seeded. Changing
them later does not alter existing rules.

`IPVALET_ADMIN_LISTEN_ADDR` and `IPVALET_METRICS_ADDR`, from when the admin
API and metrics had ports of their own, are ignored with a warning at start.
Metrics are now off unless `IPVALET_METRICS` is `true`.

## Endpoints without authentication

- `GET /healthz` returns 200 `ok` whenever the process is serving.
- `GET /readyz` returns 200 when `SELECT 1` succeeds within 2 s and the
  `LISTEN` connection is up. Otherwise it returns 503. The database check is
  reused for a second, so probes cost at most one query per second. The
  image's healthcheck asks it.
- `GET /metrics` returns Prometheus metrics when `IPVALET_METRICS` is
  `true` (it is off by default). They name realms and workers, so let only
  your Prometheus reach them.

Logs are JSON on stdout: one access line per request with the method, route
pattern, status, duration, actor, the person an admin key acted for
(`IPValet-On-Behalf-Of`), client address and request id. Keys, the `Authorization`
header and request bodies are never logged. Every response carries an
`X-Request-Id` header.

## Container image

```bash
docker build -t ip-valet-api \
  --build-arg VERSION=0.1.0 \
  --build-arg COMMIT="$(git rev-parse --short HEAD)" \
  --build-arg DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  api/
```

The image is built from `gcr.io/distroless/static-debian12:nonroot`. It runs as
a non-root user, uid and gid 65532, or as any other you give it (`docker run
--user 1000:1000`, or `user:` in Compose). It needs no writable filesystem
and exposes 8080. Its healthcheck runs `ipvalet-api healthcheck`, as the
image has no shell. For a Compose setup with Postgres and the dashboard, see
[`deploy/`](../deploy/README.md).

## Development

You need Go 1.27 or newer, plus a Postgres 16 or newer that the tests can
create databases in.

```bash
cd api
go build ./...
go vet ./...
staticcheck ./...
```

```bash
IPVALET_TEST_DATABASE_URL='postgres://postgres@localhost:5432/postgres?sslmode=disable' go test ./...
```

CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) runs the same
checks plus gofmt, `go mod tidy -diff` and govulncheck, then builds and
smoke-tests the image. Pushes to `main` and `api/vX.Y.Z` tags publish it to
`ghcr.io`. An API change also runs the dashboard's tests, which drive the
dashboard against this server.

`IPVALET_TEST_DATABASE_URL` must be a `postgres://` URL for a role that can
create databases. Each test creates its own database and drops it afterwards.
If the variable is unset, the tests that need Postgres are skipped (in CI they fail instead). A throwaway
server for local runs:

```bash
docker run --rm -d -p 5432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16
```

The acceptance tests in `internal/acceptance` cover every item in the
implementation spec's acceptance list. They also check every request the
server accepted, and every response it sent, against `spec/openapi.yaml`.
`internal/httpapi` checks that the spec and the route table list the same
operations. Set `IPVALET_TEST_LOG=1` to see server logs while tests run.

### Layout

```
api/
├── cmd/ipvalet-api/       subcommand dispatch
├── migrations/            goose SQL migrations, embedded
└── internal/
    ├── app/               wiring, serve/shutdown, subcommands
    ├── config/            environment parsing and validation
    ├── db/                pool, migrations, transactions, queries, LISTEN loop
    ├── auth/              key format, hashing, authentication, failed-authentication throttle
    ├── rules/             names, TTLs, prefix normalisation, rule evaluation, seeding, warnings
    ├── state/             applied state, desired-state ETag
    ├── events/            SSE hub
    ├── httpapi/           handlers: client, worker, admin, health
    ├── metrics/           Prometheus metrics and the scrape-time collector
    ├── jobs/              purge
    ├── testutil/          test harness (disposable databases, instances)
    └── acceptance/        acceptance tests
```

## Licence

AGPL-3.0. Workers and clients that talk to the API over HTTP are separate
programs and are not bound by it.
