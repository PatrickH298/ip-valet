# Signing in to the dashboard with authentik

This guide connects the admin dashboard to [authentik](https://goauthentik.io)
over OpenID Connect. Admins sign in with their authentik accounts instead of
the dashboard's own login. Only members of the group you choose get in, and
the audit log records each change under the person's authentik username.

The names below are placeholders; use your own:

| | Example |
| --- | --- |
| authentik | `https://auth.example.com` |
| The dashboard | `https://ipvalet-admin.example.com` |
| Application slug | `ip-valet-dashboard` |
| Group of dashboard admins | `ipvalet-admins` |

If sso-web already signs people in with authentik, give the dashboard its own
application and provider anyway. It has its own redirect URI, and it should
be open to admins only.

authentik's labels move a little between releases. If a field is named
slightly differently in your version, go by what it does.

## 1. A group for dashboard admins

Under **Directory → Groups**, create `ipvalet-admins` and add the people who
may run the dashboard. Everyone the dashboard lets in is a full admin.

The dashboard compares group names exactly, so `ipvalet-admins` and
`IPvalet-Admins` are different groups.

## 2. The provider and application

In the admin interface, go to **Applications → Applications** and choose
**Create with provider** (on older versions, create the provider under
**Applications → Providers** first, then the application).

**Application**

- **Name:** `ip-valet dashboard`
- **Slug:** `ip-valet-dashboard`. The slug is part of the issuer URL below.
- **Launch URL** (optional): `https://ipvalet-admin.example.com`, so the
  dashboard opens from people's authentik library.

**Provider:** OAuth2/OpenID Provider

- **Authorization flow:** `default-provider-authorization-implicit-consent`
  signs people straight in. The explicit-consent flow asks them once.
- **Client type:** Confidential.
- **Client ID** and **Client Secret:** keep the generated values for step 3.
- **Redirect URIs:** one entry, matching mode *Strict*:
  `https://ipvalet-admin.example.com/auth/callback`
- **Signing Key:** choose a key, such as *authentik Self-signed
  Certificate*. **This is required.** Without one, authentik signs ID tokens
  with the client secret (HS256), and the dashboard refuses them: it only
  accepts tokens it can check against authentik's published keys.
- **Encryption Key:** leave empty. The dashboard cannot read encrypted ID
  tokens.
- **Scopes** (under advanced protocol settings): keep the default `openid`,
  `email` and `profile` mappings. authentik's `profile` mapping carries what
  the dashboard reads:
  - `preferred_username`: the authentik username;
  - `groups`: the names of the user's groups.
- **Include claims in id_token:** on is simplest. Off works too, because the
  dashboard then reads the claims from authentik's userinfo endpoint.
- **Subject mode** and **issuer mode:** leave the defaults. Each provider then
  has its own issuer, based on the slug.

When the provider is saved, its overview page shows the **OpenID
Configuration Issuer**, for example:

```
https://auth.example.com/application/o/ip-valet-dashboard/
```

### Bind the group to the application (recommended)

On the application's **Policy / Group / User Bindings** tab, bind
`ipvalet-admins`. authentik then turns everyone else away before they reach
the dashboard, and shows the application only to admins. The dashboard
checks the group itself either way.

## 3. The dashboard

In the `dashboard` service of `compose.yaml`:

```yaml
      # Where people open the dashboard, without a trailing slash.
      IPVALET_DASHBOARD_PUBLIC_URL: https://ipvalet-admin.example.com
      # Exactly as the provider's overview page shows it, trailing slash included.
      IPVALET_DASHBOARD_OIDC_ISSUER: https://auth.example.com/application/o/ip-valet-dashboard/
      IPVALET_DASHBOARD_OIDC_CLIENT_ID: <the Client ID>
      IPVALET_DASHBOARD_OIDC_CLIENT_SECRET: <the Client Secret>
      # Who may sign in. Comma-separated; group names may contain spaces.
      IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS: ipvalet-admins

      # Optional: after Sign out, authentik's end-session page, which offers
      # to log out of authentik too. Keep the trailing slash.
      IPVALET_DASHBOARD_OIDC_LOGOUT_URL: https://auth.example.com/application/o/ip-valet-dashboard/end-session/
```

The claims and scopes the dashboard uses by default already match
authentik's, so leave `IPVALET_DASHBOARD_OIDC_SCOPES`,
`IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM` and `IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM`
unset. In particular, keep the username rather than the email address:
authentik's default `email` mapping marks every address unverified
(`email_verified: false`), and the dashboard does not take an unverified
address as a user name.

To let in a particular person whatever their groups, name them in
`IPVALET_DASHBOARD_OIDC_ALLOWED_USERS` by authentik username, for example
`IPVALET_DASHBOARD_OIDC_ALLOWED_USERS: patrick`. You may set either list or
both, but not neither.

The client secret can come from a file instead
(`IPVALET_DASHBOARD_OIDC_CLIENT_SECRET_FILE`), like the other secrets; see
[deploy/README.md](../../deploy/README.md#using-secrets-instead-of-environment-variables).

### The dashboard must reach authentik at its public URL

The dashboard calls authentik directly, for discovery, the token exchange,
its signing keys and userinfo. It must use the issuer URL people see:

- authentik builds the issuer from the address it is reached at, so an
  internal name such as `http://authentik-server:9000` would give a different
  issuer, which the dashboard rejects.
- That internal issuer would also name sign-in pages that browsers cannot
  open.

So the container must resolve `auth.example.com` and reach it, usually
through your reverse proxy. When authentik runs on the same host, two ways to
do that are:

- an `extra_hosts` entry pointing the name at the host:
  `"auth.example.com:host-gateway"`;
- or putting the dashboard on the reverse proxy's network, with the name as
  an alias there.

If authentik's certificate comes from a private CA, mount a CA bundle that
includes it, and point `SSL_CERT_FILE` at it.

### People must open the dashboard at its public URL

The dashboard sends people to `IPVALET_DASHBOARD_PUBLIC_URL` to sign in, and
authentik sends them back there, so publish the dashboard at that address,
usually behind the same reverse proxy. Someone who opens it at another
address, such as the host's IP and port 8090, is moved to the public URL to
sign in.

## 4. Start and sign in

```bash
docker compose up -d dashboard
```

The log says `signing in with OpenID Connect`, with the issuer and the
allowed groups. A warning `the OpenID Connect provider is not answering yet`
means the dashboard could not reach authentik; see above.

Open `https://ipvalet-admin.example.com`. The dashboard sends you to
authentik, and back again signed in, with your authentik username at the top
right.

## If authentik is down

Nobody can sign in to the dashboard while authentik is unavailable. To get
in anyway, comment out `IPVALET_DASHBOARD_OIDC_ISSUER` and run
`docker compose up -d dashboard`. The dashboard's own login is back: the one
you set before, or `admin` / `admin` if you never did (it then asks for a new
password). The other OpenID Connect settings can stay; they are ignored, with
a warning, until you put the issuer back.

## When it does not work

| What you see | Where | Fix |
| --- | --- | --- |
| *Redirect URI Error* | authentik | The redirect URI must be exactly `https://ipvalet-admin.example.com/auth/callback`, and `IPVALET_DASHBOARD_PUBLIC_URL` exactly `https://ipvalet-admin.example.com`. |
| *… could not be reached*, and `cannot reach the OpenID Connect provider` | page, dashboard log | The container cannot reach the issuer URL; see above. `did not match the issuer URL returned by provider` means `IPVALET_DASHBOARD_OIDC_ISSUER` differs from authentik's, often by the trailing slash or the host. |
| *The answer from … could not be used*, and `verifying the ID token` | page, dashboard log | Select a **Signing Key** in the provider, and clear the **Encryption Key**. |
| *… did not sign you in* | page | authentik said no, often because the application's bindings do not include the person. The page and the log have authentik's reason. |
| *… this account may not use the dashboard* | page | The dashboard logs `sign-in refused` with the username and the groups authentik sent. Compare them with `IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS`; names must match exactly. If the log says `the provider sent no "groups" claim`, the provider's scopes lack the default `profile` mapping. |
| *This sign-in was started too long ago, or in another browser* | page | Sign in again. If it happens every time, the browser is not keeping the dashboard's cookies across the trip to authentik: check that `IPVALET_DASHBOARD_PUBLIC_URL` is the address in the browser. |
| After Sign out, signing in again asks for no password | browser | You are still signed in at authentik. With `IPVALET_DASHBOARD_OIDC_LOGOUT_URL` set, Sign out leads to authentik's page, where **Log out of authentik** ends that session too. |
| *Not Found* at authentik after Sign out | authentik | `IPVALET_DASHBOARD_OIDC_LOGOUT_URL` must end in `/end-session/`, trailing slash included. |
