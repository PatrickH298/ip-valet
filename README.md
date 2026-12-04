# ip-valet

Simple IP registration service: people register the addresses they connect
from, and ip-valet keeps firewall allow-lists in step, removing each address
again when its time is up.

> [!WARNING]
> **This is a work in progress.** The components run and are tested, but
> nothing has been released yet. The APIs, configuration and data model may
> still change without notice, and images are built only from `main`. Try it,
> but expect rough edges, and do not rely on it yet for anything that matters.

## What it does

A typical day with ip-valet:

1. Someone opens the registration site and signs in with their organisation's
   account (OpenID Connect or SAML).
2. The site detects their IPv4 and IPv6 addresses. One click registers them in
   every realm their user and groups allow, for as long as the rules allow.
3. The API server checks each address against the realm's rules (allowed
   ranges, subnet sizes, lifetimes, how many addresses each person may hold),
   and records it.
4. A worker, such as the UniFi worker, picks the change up within seconds and
   puts the address into a firewall list that the firewall's policies use.
5. When the address expires, or the person revokes it, the worker takes it out
   again. Workers enforce expiry on their own, so it happens even while the API
   is down.

Admins manage realms, rules, workers, clients and keys in the admin
dashboard. Every change, including each address a worker refuses and why, is
in the audit log.

## How it fits together

```
  people ──▶ sso-web ──────▶ API server ◀────── UniFi worker ──────▶ UniFi console
            (a client)           │   ▲          (a worker)            (traffic lists)
                                 ▼   │
                            Postgres  admin dashboard
```

Every arrow is a connection its source opens: clients and workers never
accept inbound connections, and only the API server touches the database.

| Component | What it is | Image |
| --- | --- | --- |
| [API server](api/README.md) | Validates and stores entries, enforces each realm's rules, routes entries to workers and tracks what each has applied | `ghcr.io/patrickh298/ip-valet-api` |
| [Admin dashboard](dashboard/README.md) | Web interface for the admin API: realms and rules, workers and subscriptions, clients and keys, entries, health and the audit log. Its own login, or sign-in with OpenID Connect for allowed users and groups | `ghcr.io/patrickh298/ip-valet-dashboard` |
| [SSO web client](clients/sso-web/README.md) | The registration site: sign-in with OpenID Connect or SAML, address detection for both families, registration and revocation | `ghcr.io/patrickh298/ip-valet-sso-web` |
| [UniFi worker](workers/unifi/README.md) | Keeps UniFi traffic matching lists in line with the entries it is subscribed to | `ghcr.io/patrickh298/ip-valet-unifi` |
| Postgres | The source of truth | `postgres:16` (or newer) |

New firewalls and new ways of registering are added as further workers and
clients. Both speak a published HTTP API ([OpenAPI](spec/openapi.yaml)), so
they can be written in any language and live in their own repositories.

### The main ideas

- **Realm:** a set of addresses with its own rules, for example `office` or
  `vpn`. A user is identified by realm and user name.
- **Rules:** four ordered lists per realm, decided by the first matching rule,
  like a firewall:
  - which addresses are accepted;
  - how wide a subnet may be;
  - how long an entry may live;
  - how many addresses a person may hold.

  Changing a rule applies to existing entries too: none is ever left in place
  that breaks one.
- **Client:** something that registers addresses on people's behalf, with a key
  bound to one or more realms. sso-web is one; a chat bot could be another.
- **Worker:** something that applies entries somewhere. An admin subscribes it
  to realms, users or groups; it fetches what it should hold and reports what
  it applied.
- **Entry:** one address for one user in one group of a realm, with an expiry.
  Its state shows whether every worker that should hold it has applied it.

The [design](docs/design.md) explains the trust model, the rules, the worker
protocol and how applied state is worked out.

## Getting started

[`deploy/`](deploy/README.md) holds a Compose example that runs everything:
Postgres, the API server, the dashboard, the UniFi worker and sso-web. Each
container runs without root, with a read-only filesystem and no Linux
capabilities. The guide covers:

- the first start: an admin key, the dashboard login, then the worker and
  the registration site;
- using Docker secrets instead of environment variables;
- running the containers as another user;
- reverse proxies and client addresses.

```bash
cd deploy
```

```bash
cp compose.example.yaml compose.yaml
```

Then set a database password in `compose.yaml` and carry on with
[the steps in deploy/README.md](deploy/README.md#first-start).

To connect sso-web to authentik, see
[sso-web's authentik guide](clients/sso-web/docs/authentik.md). To sign in to
the dashboard with authentik, see
[the dashboard's authentik guide](dashboard/docs/authentik.md).

## Documentation

- [Design](docs/design.md): components, trust model, rules, the worker protocol
  and applied state
- [API server implementation spec](docs/api-server-spec.md)
- [OpenAPI contract](spec/openapi.yaml) for clients, workers and admins
- [Admin dashboard design](docs/dashboard.md)
- [SSO web client design](docs/sso-web.md)
- [Deployment](deploy/README.md)

Each component's README covers its configuration, commands and development.

## Repository layout

```
ip-valet/
├── api/                 API server (Go module, own image and version)
├── dashboard/           admin dashboard
├── clients/sso-web/     registration site with OpenID Connect or SAML sign-in
├── workers/unifi/       UniFi worker
├── spec/openapi.yaml    the HTTP contract
├── docs/                design notes and the API server spec
├── deploy/              Compose example and deployment guide
├── .github/             CI
└── renovate.json        dependency updates (Renovate)
```

Each component is its own Go module, with its own image and its own version.

## Images and releases

**Images.** CI builds each component's image on every pull request, and
publishes it to GitHub Container Registry:

- on every push to `main`, tagged `main` and `sha-<commit>`;
- weekly, so base-image fixes arrive even when the code has not changed.

**Releases.** None yet. When there are, they will use per-component tags,
such as `api/v0.1.0` or `workers/unifi/v0.1.0`, so a fix to one component does
not republish the others.

## Development

You need Go 1.27 or newer, and Postgres 16 or newer for the end-to-end tests.
For example, for the API server:

```bash
cd api
```

```bash
IPVALET_TEST_DATABASE_URL='postgres://postgres@localhost:5432/postgres?sslmode=disable' go test ./...
```

- **End-to-end tests:** the dashboard, worker and sso-web tests build the API
  server from `api/` and run against it.
- **Checks:** CI runs gofmt, `go vet`, staticcheck, govulncheck and the race
  detector for every component a change touches. It ends in one job,
  `CI summary`, which is the check to require on `main`.

## Contributing

Every commit must carry a `Signed-off-by` line: the
[Developer Certificate of Origin](https://developercertificate.org/). CI
checks this on pull requests. `git commit -s` adds the line.

## License

[GNU Affero General Public License v3.0](LICENSE).

Workers and clients that talk to the API over HTTP are separate programs and
are not bound by it.
