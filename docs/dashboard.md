# ip-valet Admin Dashboard Design

The admin dashboard is a web interface for the admin API. People use it to
manage realms, rules, workers, subscriptions, clients and keys, to browse
entries and the audit log, and to see at a glance whether every worker is
keeping up. It adds no capability the admin API lacks: everything it does,
it does through that API.

## Shape

```
browser ──HTTP(S)──▶ [reverse proxy] ──▶ dashboard ──HTTP──▶ API server (:8080), /v1/admin/
                                         (:8090)             IPValet-On-Behalf-Of: <user>
```

A reverse proxy in front is optional; the dashboard serves plain HTTP itself.

- **A separate component.** `dashboard/` in the repository is its own Go
  module, binary (`ipvalet-dashboard`), image
  (`ghcr.io/patrickh298/ip-valet-dashboard`) and version (tags
  `dashboard/vX.Y.Z`), like the workers and clients. The API server stays an
  API.
- **The admin key stays on the server.** The dashboard holds one admin key and
  calls the admin API from the server side. Browsers never see the key; they
  hold only a session cookie, or send a password with basic auth.
- **Who did what.** Every API call carries `IPValet-On-Behalf-Of` with the
  signed-in user's name, so the audit log records the person (`on_behalf_of`)
  next to the dashboard's key (`actor`).
- **Almost no state of its own.** No database. The one thing it keeps is its
  own login, in a small file in its data directory, and nothing with OpenID
  Connect. Sessions live in memory, so a restart signs everyone out.
- **Server-rendered HTML.** Pages are Go `html/template`, forms are plain HTML
  forms, and v1 uses no JavaScript. That allows a strict Content Security
  Policy and needs no front-end build. htmx can be added later for progressive
  enhancement where it helps.

## Signing in

People sign in with the dashboard's own login or, when it is configured, with
OpenID Connect, which replaces the own login. Every signed-in person is a full
admin.

Both are providers of one interface: identify the person on a request,
challenge a request with nobody signed in (a redirect to sign in, or a 401
with `WWW-Authenticate`), register their own routes, and say whether pages
offer Sign out. Pages never depend on which one is in use, except that the
Account page exists only for the own login.

### The dashboard's own login

Without OpenID Connect, the dashboard has **one login**: a user name, a
password and a sign-in method.

**First boot.** The login starts as the default:

| Method | User name | Password |
| --- | --- | --- |
| `form` | `admin` | `admin` |

Signing in with the default login leads straight to the Account page, and every
other page redirects there until a new password is chosen. The sign-in page
says that the default login is in use, and the server logs a warning at startup
for as long as it is.

**The Account page** changes the user name, the password and the sign-in
method. Every change needs the current password. A new password must be at
least 10 characters, at most 72 bytes (bcrypt's limit) and differ from the user
name. Saving signs out every other session; with form sign-in, the person who
saved gets a new session, and with basic auth their browser asks for the new
credentials.

| Method | How it works | Sign out |
| --- | --- | --- |
| `form` (default) | A sign-in page posts the user name and password. A session cookie follows. | A button; the session is deleted on the server. |
| `basic` | HTTP basic auth on every request. Successful checks are remembered in memory for 5 minutes, so bcrypt does not run on every page; a password change forgets them at once. | Not possible: browsers keep basic-auth credentials until they are closed. |

**Where the login is kept.** `login.json` in the data directory
(`IPVALET_DASHBOARD_DATA_DIR`, default `/data`): the method, the user name and a
bcrypt hash (cost 12) of the password, written atomically with mode 0600. The
directory must be writable, or the dashboard does not start. With no file, the
login is the default one; the default is not written to disk. A file that is
present but unreadable stops the dashboard rather than falling back to the
default.

**Lost password.** `ipvalet-dashboard reset-login` deletes the saved login.
After a restart the login is `admin` / `admin` again, and the first sign-in
asks for a new password.

**Sessions.** Each session has a random 256-bit id, kept in memory with the
user name and timestamps. It ends after 30 minutes idle or 12 hours in all
(both configurable), on sign-out, and when the login changes. A new id is
issued at every sign-in. The cookie is `HttpOnly` and `SameSite=Lax`.
`IPVALET_DASHBOARD_SECURE_COOKIES` decides when it is also `Secure`, with the
`__Host-` prefix: `auto` (the default) does so when the browser reached the
dashboard over HTTPS (TLS to the dashboard, `X-Forwarded-Proto: https` from a
trusted proxy, or an `https` origin on the form post), so plain HTTP and HTTPS
both work; `true` always does, and the sign-in page then explains when a
plain-HTTP page elsewhere than localhost cannot keep the cookie; `false` never
does. Over plain HTTP, the password and the cookie cross the network
unencrypted.

### OpenID Connect

`IPVALET_DASHBOARD_OIDC_ISSUER` turns it on. The own login is then not read,
and its form, basic auth and Account page are gone.

**The flow.** The authorization code flow with PKCE (S256), a state and a
nonce. A request with nobody signed in is redirected to `/auth/login` at the
public URL (`IPVALET_DASHBOARD_PUBLIC_URL`), so the round trip begins and ends
on the host the provider returns to. That handler puts the state, nonce, PKCE
verifier and the page asked for in a cookie (`__Host-ipvalet-oidc` over HTTPS,
`HttpOnly`, `SameSite=Lax`, ten minutes), signed with a key that is random
per process, and sends the browser to the provider. The provider returns to
`/auth/callback`, which removes the cookie, checks the state, exchanges the
code with the verifier and checks the ID token: the signature against the
provider's published keys (not HS256), issuer, audience, expiry and nonce.
The user name and groups come from the ID token, or from the userinfo
endpoint when it lacks them (its subject must be the token's). Discovery
happens at start and is retried at sign-in until it works, so a provider that
starts later is not fatal.

**Who gets in.** Only users named in `IPVALET_DASHBOARD_OIDC_ALLOWED_USERS` and
members of a group in `IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS`. The dashboard
does not start with neither set, so it never lets in everyone the provider
knows. Names compare exactly. A user name must also be one the audit log can
carry (no colon, no control characters), and when it is the `email` claim,
the provider must not mark the address unverified. Anyone refused gets a page
that says so, and the log records the user name, the groups the provider sent
and why.

**After sign-in.** A session like the own login's, under the user name, which
`IPValet-On-Behalf-Of` carries to the audit log. Who may sign in is checked
only then: someone taken out of an allowed group at the provider keeps their
session until it ends (30 minutes idle, 12 hours in all, by default), and the
allow lists change with a restart, which ends every session.

**Sign out** deletes the session and leads to a signed-out page, or to the
provider's sign-out page when `IPVALET_DASHBOARD_OIDC_LOGOUT_URL` is set (the
Content Security Policy then lets forms lead to that origin). Without it, the
person may still be signed in at the provider, which the page says.

**When the provider is down.** Nobody can sign in. Unsetting the issuer and
restarting brings back the own login; the other OpenID Connect settings are
then ignored with a warning rather than refused, so that one change is
enough.

### Brute force

Failed sign-ins with the own login, and wrong current passwords on the Account
page, are throttled per client network (an IPv4 address or IPv6 /64), 10 a
minute by default, as the API server does. Failures are not counted per user
name, since that would let anyone lock out the login. A wrong user name costs
the same bcrypt comparison as a wrong password. The client address comes from
`X-Forwarded-For` when the peer is a trusted proxy:
`IPVALET_DASHBOARD_TRUSTED_PROXIES` is `*` (every peer) by default, `none`, or a
list of addresses and prefixes.

## Browser security

- **Cross-site requests.** Every state-changing request (POST) goes through Go's
  `http.CrossOriginProtection`, which refuses cross-origin requests using
  `Sec-Fetch-Site` and `Origin`. It applies to both methods: basic-auth
  credentials, like cookies, are sent automatically.
- **Headers.** `Content-Security-Policy: default-src 'none'; style-src 'self';
  img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none';
  base-uri 'none'`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: same-origin`, and
  `Cache-Control: no-store` on every page, since pages hold entries, keys and
  audit data.
- **New keys.** A key's secret appears once, on the page that answers the
  create form. It is never put in a redirect, cookie or log.
- **Escaping.** Everything from the API is escaped by `html/template`.

## Pages

| Page | Shows | Actions |
| --- | --- | --- |
| Overview | API readiness, the current revision, each worker's lag, last report, last error, rejections and open streams; keys expiring soon or unused | |
| Realms | Realms; per realm, its four rule lists in order | Create and delete realms; add, edit, move and delete rules |
| Workers | Workers with health; per worker, its details, subscriptions, rejections and keys | Create, edit and delete workers; add and delete subscriptions; create and revoke worker keys |
| Clients | Clients and their realms; per client, its keys | Create, edit and delete clients; create and revoke client keys |
| Keys | Every key, filterable by kind | Create admin keys; revoke any key |
| Entries | Entries across realms, filterable by realm, user, group, prefix, state, client and worker, optionally including ended ones, with when each was registered and when it expires; per entry, its state on each worker and who added it | Add an entry for any realm, user and groups (through the realm's rules, with each refused group's reason); delete any entry, from the list or its page |
| Audit | The audit log, filterable by time, actor, person, realm and action | |
| Account | The own login (not with OpenID Connect) | Change the user name, password and sign-in method |

Lists page with the API's cursors. Times are shown in
`IPVALET_DASHBOARD_TIMEZONE` (default UTC) and also as relative times.

**Confirming changes.** Nothing destructive happens in one click.

- **Impact-checked changes** (rules, subscription deletion, worker family
  changes and deletion): the dashboard sends the change without `confirm`. If
  the API answers 409 `confirmation_required`, the dashboard shows the impact
  (each affected entry and whether it will be removed or shortened) with a
  Confirm button, which repeats the change with `confirm=true`. Deletions are
  always previewed first with `dry_run=true`, even when they affect nothing.
- **Other deletions and revocations** (realms, clients, entries, keys) go
  through a confirmation page. For a realm, that page also counts the live
  entries the deletion will remove, which the design doc leaves to the
  dashboard.
- **Warnings** the API returns, such as `rule_shadowed`, are shown after the
  change.

## Configuration

Environment variables only, as for the API server. Secrets also accept a
`_FILE` variant naming a file that holds the value, such as a Docker secret.

| Variable | Default | Meaning |
| --- | --- | --- |
| `IPVALET_DASHBOARD_LISTEN_ADDR` | `:8090` | Address the dashboard listens on (plain HTTP) |
| `IPVALET_DASHBOARD_API_URL` | required | The API server, for example `http://api:8080`. A reverse proxy in between must let the dashboard reach `/v1/admin/` |
| `IPVALET_DASHBOARD_API_KEY` *(secret)* | required | The admin key the dashboard uses |
| `IPVALET_DASHBOARD_API_TIMEOUT` | `10s` | Timeout for each API call |
| `IPVALET_DASHBOARD_DATA_DIR` | `/data` | Writable directory that holds the own login (`login.json`); not used with OpenID Connect |
| `IPVALET_DASHBOARD_PUBLIC_URL` | none | Where people open the dashboard; required with OpenID Connect, whose redirect URI is this followed by `/auth/callback` |
| `IPVALET_DASHBOARD_OIDC_ISSUER` | none | The provider's issuer URL; turns on OpenID Connect |
| `IPVALET_DASHBOARD_OIDC_CLIENT_ID` | required with the issuer | The client id at the provider |
| `IPVALET_DASHBOARD_OIDC_CLIENT_SECRET` *(secret)* | none | The client secret; unset for a public client |
| `IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS` | none | Comma-separated groups whose members may sign in |
| `IPVALET_DASHBOARD_OIDC_ALLOWED_USERS` | none | Comma-separated user names that may sign in; this or the groups is required |
| `IPVALET_DASHBOARD_OIDC_SCOPES` | `openid profile email` | Scopes requested |
| `IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM` | `preferred_username` | The claim holding the user name |
| `IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM` | `groups` | The claim holding the groups |
| `IPVALET_DASHBOARD_OIDC_LOGOUT_URL` | none | The provider's sign-out page, where Sign out leads |
| `IPVALET_DASHBOARD_SECURE_COOKIES` | `auto` | When cookies are `Secure`: `auto` (over HTTPS), `true` or `false` |
| `IPVALET_DASHBOARD_SESSION_IDLE` | `30m` | Idle time that ends a session |
| `IPVALET_DASHBOARD_SESSION_MAX` | `12h` | Longest a session lasts |
| `IPVALET_DASHBOARD_LOGIN_FAILURES_PER_MINUTE` | `10` | Failed sign-ins allowed per client network per minute; `0` = off |
| `IPVALET_DASHBOARD_TRUSTED_PROXIES` | `*` | Peers whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed: `*`, `none`, or IPs and CIDR prefixes |
| `IPVALET_DASHBOARD_TIMEZONE` | `UTC` | IANA time zone for displayed times |
| `IPVALET_DASHBOARD_SHUTDOWN_TIMEOUT` | `15s` | Grace period for in-flight requests on shutdown |
| `IPVALET_DASHBOARD_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

## Deployment

The dashboard is in the Compose example, on the same network as the API, with
its API key as an environment variable (or, commented out, a Docker secret), a
named volume at `/data` for its login, a read-only filesystem otherwise, and no
capabilities. Where its port is published, and whether a proxy sits in front,
is the deployer's choice. To sign in with authentik, the dashboard is an
OpenID Connect client of its own; see
[the dashboard's authentik guide](../dashboard/docs/authentik.md).

The dashboard's admin key should be its own named key with an expiry, created
for it with `create-admin-key`, so that it can be revoked on its own and its
changes are recognisable in the audit log.

## Deferred

- Roles, such as read-only users, from provider groups.
- Checking group membership again during a session (with refresh tokens).
- Live updates (server-sent events from the API) and JavaScript enhancements.
