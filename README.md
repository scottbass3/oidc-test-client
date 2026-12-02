# oidc-test-client

A browser-based debugger for OIDC providers and OAuth2 authorization servers.

## Features

- **Config**: Set provider URLs, client credentials, scopes
- **Discovery**: Fetch and inspect `/.well-known/openid-configuration`
- **Authorize**: Build authorization URLs with full parameter control + PKCE (S256/plain)
- **Token Exchange**: Exchange authorization codes for tokens
- **Token Refresh**: Refresh access tokens
- **UserInfo**: Call the userinfo endpoint
- **Introspect**: Token introspection
- **JWT Decode**: Inspect JWT header/payload/claims (no signature verification)
- **Full Flow**: Complete browser-redirected auth code flow
- **Logout**: RP-initiated logout from a flow of the history, its id_token as `id_token_hint`
- **Locked mode**: for an instance several people share, see [Locked mode](#locked-mode)

All operations show the raw HTTP request and response for easy debugging.

## Quick Start

### Docker Compose

```bash
docker compose up
```

Then open http://localhost:8080.

### Local (requires Go 1.22+)

```bash
go run ./cmd/
```

## Configuration

Settings are saved to `config.json` in the working directory and persist across restarts.

### Environment Variables

| Variable | Description |
|---|---|
| `PORT` | Listen port (default: `8080`) |
| `CONFIG_FILE` | Path to config JSON (default: `config.json`) |
| `OIDC_ISSUER_URL` | Provider issuer URL |
| `OIDC_CLIENT_ID` | Client ID |
| `OIDC_CLIENT_SECRET` | Client secret |
| `OIDC_REDIRECT_URI` | Redirect URI (default outside locked mode: the callback of the address the client is reached at, see [Auth Callback](#auth-callback)) |
| `OIDC_AUTH_URL` | Authorization endpoint (overrides discovery) |
| `OIDC_TOKEN_URL` | Token endpoint (overrides discovery) |
| `OIDC_USERINFO_URL` | UserInfo endpoint (overrides discovery) |
| `OIDC_INTROSPECTION_URL` | Introspection endpoint (overrides discovery) |
| `OIDC_JWKS_URI` | JWKS URI (overrides discovery) |
| `OIDC_END_SESSION_URL` | End session endpoint, for the logout (overrides discovery) |
| `OIDC_POST_LOGOUT_REDIRECT_URI` | Where the provider sends the browser back after the logout, with `state` (optional) |
| `LOCKED` | `true` for a shared deployment, see [Locked mode](#locked-mode) (default: `false`) |
| `SESSION_TTL` | Locked mode: how long a browser's session, with its history, outlives its last request (default: `12h`) |
| `TRUSTED_PROXIES` | Addresses and networks of the reverse proxies whose `X-Forwarded-*` headers are taken, such as `10.0.0.1, 172.16.0.0/12`, see [Behind a reverse proxy](#behind-a-reverse-proxy) (default: none) |

## Locked mode

By default the client trusts whoever opens it: one configuration and one history for everyone, the client secret shown in the Config tab, and requests sent to any URL typed in a form. That suits a local instance. For an instance several people share, registered at the provider like a real client, set `LOCKED=true`:

- **The provider and the client are fixed.** The endpoints, the client ID and secret and the redirect URIs come from the `OIDC_*` variables only: the config file is neither read nor written, and discovery shows the provider's document without updating anything. `POST /api/config` is refused (403) when it changes one of them, and the URLs and client credentials in the body of the other requests are ignored: the server only calls the configured endpoints. Extra parameters cannot replace what the client sets itself either (`client_id`, `redirect_uri`, `state`, `nonce`, the `request` and `request_uri` request objects that would carry other values for them, and at the token endpoint the grant and the client authentication). Set every endpoint you need, as none comes from discovery.
- **The secret stays on the server.** `/api/config` leaves it out.
- **One session per browser**, named by a random cookie (`HttpOnly`, `Secure`, `SameSite=Lax`). It holds the history, the pending `state`s and the settings a tester tunes in the Config tab: scopes, response type and mode, PKCE, extra parameters. A callback is only accepted with a `state` its own session started, and the logout only uses the session's flows. Sessions live in memory: they are dropped `SESSION_TTL` after their last request, and on restart. Saving some settings keeps the others. `response_mode=form_post` is refused, also as an extra parameter, as the provider's cross-site POST would come without the cookie.
- **Requests are checked and bounded.** A `POST` to `/api/*` must come from the client's own page, as `application/json`, so another site cannot change a tester's session. The server keeps at most 1000 sessions (past that, a new one takes the place of the one that loses least: an empty one first, one with a flow that signed in last, as failed flows take no sign-in to record, the least recently used among equals) and 20 pending `state`s in each, and reads at most 64 KiB of a request body.
- **Security headers**: `Content-Security-Policy: default-src 'self'; base-uri 'self'; frame-ancestors 'none'`, `Referrer-Policy: same-origin`, and `Cache-Control: no-store` on the page, `/api/*` and `/auth/*`.

The cookie is `Secure`, so serve the client over HTTPS (browsers also accept it on `http://localhost`). Locked mode does not decide who may open the page: put the client behind a reverse proxy that does, see [Behind a reverse proxy](#behind-a-reverse-proxy).

## Behind a reverse proxy

The proxy in front of the client, which a shared instance needs anyway for HTTPS, also tells it where the browser reached it. List the proxy in `TRUSTED_PROXIES`, and have it:

- **set** `X-Forwarded-Proto`, `X-Forwarded-Host` and, to serve the client under a path of a host, `X-Forwarded-Prefix`, replacing whatever the browser sent in them: the client takes them as they come from a trusted address;
- **strip** the prefix from the path it forwards: `https://example.com/auth/client/api/config` reaches the client as `/api/config`.

The client then needs no other setting for its address. Its page is relative, its `<base>` and its redirects name the prefix, so it also works at the address without the last `/`, and each prefix of a host has a session cookie of its own. The `X-Forwarded-Host` is the host a request's `Origin` is checked against. Headers from any other address are ignored, and a prefix that is not a plain path (`/` and the unreserved characters) is left out.

nginx:

```nginx
location /auth/client/ {
    proxy_pass http://oidc-test-client:8080/;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $http_host;
    proxy_set_header X-Forwarded-Prefix /auth/client;
}
```

When TLS ends before nginx, at a load balancer, `$scheme` is `http`: pass on the balancer's `$http_x_forwarded_proto` instead.

Caddy:

```caddy
redir /auth/client /auth/client/
handle_path /auth/client/* {
    reverse_proxy oidc-test-client:8080 {
        header_up X-Forwarded-Prefix /auth/client
    }
}
```

Traefik: a `StripPrefix` middleware sets `X-Forwarded-Prefix` itself.

Register the redirect URI at the provider, here `https://example.com/auth/client/auth/callback`. In locked mode, set `OIDC_REDIRECT_URI` to it; otherwise it is the default. When `OIDC_REDIRECT_URI` is not the callback of the address the proxy names, the client logs it once.

## Startup Script

Mount a shell script at `/startup.sh` (or set `STARTUP_SCRIPT`) to run setup logic before the app starts. The script is **sourced**, so environment variables it sets propagate to the app:

```bash
# my-startup.sh — register a dynamic client and export credentials
RESP=$(curl -s -X POST "$OIDC_ISSUER_URL/connect/register" \
  -H "Content-Type: application/json" \
  -d '{"client_name":"test","redirect_uris":["http://localhost:8080/auth/callback"]}')

export OIDC_CLIENT_ID=$(echo "$RESP" | jq -r .client_id)
export OIDC_CLIENT_SECRET=$(echo "$RESP" | jq -r .client_secret)
```

Mount it in `docker-compose.yml`:

```yaml
services:
  oidc-test-client:
    volumes:
      - ./my-startup.sh:/startup.sh:ro
    environment:
      OIDC_ISSUER_URL: https://accounts.example.com
```

## Auth Callback

For the Full Flow tab, set your redirect URI to:

```
http://<host>:<port>/auth/callback
```

Behind a proxy, that is the public address of the client followed by `auth/callback`. The Full Flow tab shows it, and so does the empty redirect URI field of the Config tab.

Outside locked mode, it is the redirect URI used when none is set: computed for each flow from the address the browser reached the client at, and never saved. A flow's code is exchanged with the redirect URI the flow started with. In locked mode, `OIDC_REDIRECT_URI` is required, as the configuration comes from the environment only.

The callback endpoint exchanges the authorization code for tokens and displays the result.

## Logout

In the History tab, **Logout →** sends the browser to the end session endpoint with the flow's `id_token` as `id_token_hint` (OpenID Connect RP-Initiated Logout). With a post logout redirect URI configured, and registered at the provider, it adds `post_logout_redirect_uri` and a `state`, kept on the flow; set it to the client's root to land back on the History tab, which checks the `state` that comes back against it:

```
http://<host>:<port>/
```

`POST /auth/logout` with a `flow=<id>` form field does the same for a flow of the history, or, without `flow`, for the newest one that has an `id_token`. It refuses requests from another site (`Sec-Fetch-Site`, or `Origin` for browsers without it).

