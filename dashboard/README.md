# ip-valet admin dashboard

A web interface for the ip-valet admin API: realms and their rules, workers
and their subscriptions, clients, keys, entries, the audit log and worker
health. It is one Go binary that calls the API server's admin API
(`/v1/admin/`) with its own admin key. The only data it keeps is its own
login, and none when people sign in with OpenID Connect. The
[dashboard design](../docs/dashboard.md) explains how it works and why.

Pages are server-rendered HTML with no JavaScript. Anything that changes
existing entries shows what it will do and asks first: rule changes,
subscription and worker changes (through the API's impact check), and
deletions.

## Commands

```
ipvalet-dashboard [command]
```

| Command | Does |
| --- | --- |
| `serve` (default) | Serves the dashboard until SIGTERM or SIGINT |
| `reset-login` | Deletes the saved local login, so the dashboard starts again from the default login; restart it afterwards |
| `healthcheck` | Exits 0 if the dashboard running here answers `/healthz` on `IPVALET_DASHBOARD_LISTEN_ADDR`, for the image's `HEALTHCHECK` |
| `version` | Prints the version, commit and build date |

## Signing in

People sign in one of two ways:

- **The dashboard's own login** (the default): one user name and password,
  changed on the Account page.
- **OpenID Connect**, with a provider such as authentik: people sign in with
  their own accounts, and only the users and groups you allow get in. See
  [below](#signing-in-with-openid-connect).

### The dashboard's own login

**On first boot it is form sign-in with user name `admin` and password
`admin`.** Signing in with it leads to the Account page,
and the dashboard cannot be used until you choose a new password there.

The Account page (your user name, top right) changes the user name, the
password and the sign-in method:

- **Sign-in page** (`form`, the default): a session cookie follows. Sessions
  are kept in memory, so a restart signs you out.
- **HTTP basic auth** (`basic`): the browser asks for the user name and
  password. Browsers offer no sign-out.

Every change needs the current password, and saving signs out every other
session. The login is saved as `login.json` (a bcrypt hash, never the password)
in `IPVALET_DASHBOARD_DATA_DIR`, which must be writable and should be a
persistent volume.

**Lost the password?** Run `reset-login` where the dashboard runs, then restart
it; the login is `admin` / `admin` again:

```bash
docker compose exec dashboard ipvalet-dashboard reset-login
```

```bash
docker compose restart dashboard
```

The API's audit log records each change made through the dashboard under the
login's user name (`on_behalf_of`), next to the dashboard's key. Failed sign-ins
are throttled per client network (10 a minute by default), and form posts from
other sites are refused.

### Signing in with OpenID Connect

Set `IPVALET_DASHBOARD_OIDC_ISSUER`, and the dashboard signs people in through
that provider instead of its own login: the sign-in form, basic auth and the
Account page are gone. Register the dashboard at the provider as a client
whose redirect URI is the dashboard's public URL followed by `/auth/callback`,
then set:

```yaml
IPVALET_DASHBOARD_PUBLIC_URL: https://ipvalet-admin.example.com
IPVALET_DASHBOARD_OIDC_ISSUER: https://auth.example.com/application/o/ip-valet-dashboard/
IPVALET_DASHBOARD_OIDC_CLIENT_ID: <the client id>
IPVALET_DASHBOARD_OIDC_CLIENT_SECRET: <the client secret>
IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS: ipvalet-admins
```

[The authentik guide](docs/authentik.md) goes through it step by step.

- **Who gets in.** Only members of the groups in
  `IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS` and the users named in
  `IPVALET_DASHBOARD_OIDC_ALLOWED_USERS`. At least one of the two must be set.
  Both are comma-separated, and names compare exactly, so `Admins` is not
  `admins`. Everyone let in is a full admin. Anyone else who signs in at the
  provider gets a page saying their account may not use the dashboard, and
  the log records the user name and groups the provider sent.
- **Names and groups** come from the `preferred_username` and `groups` claims,
  as authentik sends them, from the ID token or else the userinfo endpoint.
  Other providers may need `IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM` and
  `IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM`. When the user name is the `email`
  claim, an address the provider marks unverified is refused (authentik's
  default mapping marks every address so; keep `preferred_username` there).
- **The audit log** records each change under the person's user name.
- **Sessions** work as with the local login: a cookie, sessions in memory,
  ending after `IPVALET_DASHBOARD_SESSION_IDLE` without use or
  `IPVALET_DASHBOARD_SESSION_MAX` in all. Who may sign in is checked when they
  sign in, so someone taken out of an allowed group at the provider keeps
  their session until it ends. Restarting the dashboard ends every session.
- **Sign out** ends the dashboard session. The person may still be signed in
  at the provider; set `IPVALET_DASHBOARD_OIDC_LOGOUT_URL` to the provider's
  sign-out page to send them there afterwards. authentik's end-session page
  then offers to log out of authentik too.
- **If the provider is down,** nobody can sign in. Unset
  `IPVALET_DASHBOARD_OIDC_ISSUER` and restart the dashboard to use its own
  login again. The other OpenID Connect settings can stay; they are ignored,
  with a warning, until the issuer is back.

The sign-in uses the authorization code flow with PKCE, a state and a nonce,
and accepts only ID tokens signed with the provider's published keys (not
HS256). The dashboard must reach the provider at its issuer URL, and with a
private CA, `SSL_CERT_FILE` must name a bundle that includes it.

## Environment variables

Only `IPVALET_DASHBOARD_API_URL` and `IPVALET_DASHBOARD_API_KEY` are required,
and with OpenID Connect the public URL, client id and allowed users or groups. A
variable marked *secret* also accepts a `_FILE` variant naming a file that holds
the value, such as a Docker secret. An invalid value stops the dashboard at startup, and the error
names the variable.

| Variable | Default | Meaning |
| --- | --- | --- |
| `IPVALET_DASHBOARD_API_URL` | required | The API server, for example `http://api:8080`. A reverse proxy in between must let the dashboard reach `/v1/admin/` |
| `IPVALET_DASHBOARD_API_KEY` *(secret)* | required | The admin key the dashboard uses; give it its own, with an expiry |
| `IPVALET_DASHBOARD_DATA_DIR` | `/data` | Writable directory for the dashboard's own login (`login.json`); keep it on a persistent volume. Not used with OpenID Connect |
| `IPVALET_DASHBOARD_LISTEN_ADDR` | `:8090` | Address the dashboard listens on (plain HTTP) |
| `IPVALET_DASHBOARD_SECURE_COOKIES` | `auto` | When cookies are marked `Secure` (a session cookie then takes the `__Host-` prefix): `auto` (when the browser came over HTTPS, directly or as `X-Forwarded-Proto` from a trusted proxy says), `true` (always; browsers then keep them only over HTTPS and on `http://localhost`) or `false` (never) |
| `IPVALET_DASHBOARD_SESSION_IDLE` | `30m` | Idle time that ends a session |
| `IPVALET_DASHBOARD_SESSION_MAX` | `12h` | Longest a session lasts |
| `IPVALET_DASHBOARD_LOGIN_FAILURES_PER_MINUTE` | `10` | Failed sign-ins allowed per IPv4 address or IPv6 /64 per minute; `0` = off |
| `IPVALET_DASHBOARD_TRUSTED_PROXIES` | `*` | Peers whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed: `*` (every peer), `none`, or comma-separated IPs and CIDR prefixes |
| `IPVALET_DASHBOARD_API_TIMEOUT` | `10s` | Timeout for each API call |
| `IPVALET_DASHBOARD_API_CLIENT_CERT` *(or `_FILE`)* | none | Client certificate (PEM, with any intermediates) to present to an ingress in front of the API that requires one (mutual TLS). Needs an `https://` API URL. Read from a file, it is reloaded when the file changes |
| `IPVALET_DASHBOARD_API_CLIENT_KEY` *(secret)* | none | The client certificate's private key (PEM); set with the certificate |
| `IPVALET_DASHBOARD_API_CA` *(or `_FILE`)* | the system's | CA certificates (PEM) that sign the API's (or its ingress')'s server certificate, used instead of the system's. Leave unset for a public certificate; not the CA of the client certificate |
| `IPVALET_DASHBOARD_PUBLIC_URL` | none | Where people open the dashboard, such as `https://ipvalet-admin.example.com`, without a path. Required with OpenID Connect: the provider sends people back to it at `/auth/callback` |
| `IPVALET_DASHBOARD_OIDC_ISSUER` | none | Turns on sign-in with OpenID Connect: the provider's issuer URL, exactly as the provider writes it, trailing slash included |
| `IPVALET_DASHBOARD_OIDC_CLIENT_ID` | required with the issuer | The client id registered at the provider |
| `IPVALET_DASHBOARD_OIDC_CLIENT_SECRET` *(secret)* | none | The client secret. Leave unset for a public client; PKCE is always used |
| `IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS` | none | Comma-separated groups whose members may sign in |
| `IPVALET_DASHBOARD_OIDC_ALLOWED_USERS` | none | Comma-separated user names that may sign in. With the issuer, this or the groups is required |
| `IPVALET_DASHBOARD_OIDC_SCOPES` | `openid profile email` | Scopes requested, separated by spaces or commas; must include `openid` |
| `IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM` | `preferred_username` | The claim that holds a person's user name |
| `IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM` | `groups` | The claim that lists a person's groups. A dotted name, such as `realm_access.roles` for Keycloak realm roles, reaches into nested claims |
| `IPVALET_DASHBOARD_OIDC_LOGOUT_URL` | none | The provider's sign-out page, where Sign out leads after ending the dashboard session |
| `IPVALET_DASHBOARD_TIMEZONE` | `UTC` | IANA time zone for displayed times |
| `IPVALET_DASHBOARD_SHUTDOWN_TIMEOUT` | `15s` | Grace period for in-flight requests on shutdown |
| `IPVALET_DASHBOARD_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

At startup the dashboard calls the API. A refused key, a wrong path in the
URL, or a reverse proxy that refuses it `/v1/admin/` stops it, with an error
that says which. An API server that is not up yet is only a warning; pages
say so until it answers.

`GET /healthz` returns 200 `ok` without signing in. Logs are JSON on stdout:
one line per request with the path, status, duration, user and client address.
Passwords, cookies and keys are never logged.

## Container image

```bash
docker build -t ip-valet-dashboard \
  --build-arg VERSION=0.1.0 \
  --build-arg COMMIT="$(git rev-parse --short HEAD)" \
  --build-arg DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  dashboard/
```

The image is built from `gcr.io/distroless/static-debian12:nonroot`. It runs as
a non-root user, uid and gid 65532, or as any other you give it (`docker run
--user 1000:1000`, or `user:` in Compose), and exposes 8090. Its healthcheck
runs `ipvalet-dashboard healthcheck`, as the image has no shell. Its only
writable path is `/data`, a volume any user can write to; the login file
there is readable only by the user that wrote it. A host folder mounted there
instead must belong to the dashboard's user. The
[Compose example](../deploy/README.md#running-as-another-user) runs it next to
the API server and covers changing the user.

## Development

You need Go 1.27 or newer and, for the end-to-end tests, a Postgres 16 or newer
that the tests can create a database in. The tests build the API server from
`../api`, start it, and drive the dashboard against it.

```bash
cd dashboard
go vet ./...
IPVALET_TEST_DATABASE_URL='postgres://postgres@localhost:5432/postgres?sslmode=disable' go test ./...
```

Without `IPVALET_TEST_DATABASE_URL` the end-to-end tests are skipped; in CI
they fail instead. Set `IPVALET_TEST_LOG=1` to see the API server's and the
dashboard's logs.

```
dashboard/
├── cmd/ipvalet-dashboard/   entry point
└── internal/
    ├── app/                 wiring, serve, commands
    ├── config/              environment parsing and validation
    ├── auth/                the local login and its store, OpenID Connect, sessions, throttle
    ├── seal/                signed values carried by the browser (sign-in state)
    ├── oidctest/            an OpenID Connect provider for tests
    ├── api/                 client for the admin API
    ├── web/                 handlers, templates, stylesheet
    └── e2e/                 end-to-end tests against a real API server
```

## Licence

AGPL-3.0, like the API server.
