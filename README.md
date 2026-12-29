# lunchmoney-mcp-server-oauth

[![Latest release](https://img.shields.io/github/v/release/Squixx/lunchmoney-mcp-server-oauth?sort=semver&color=blue)](https://github.com/Squixx/lunchmoney-mcp-server-oauth/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/Squixx/lunchmoney-mcp-server-oauth/image.yml?branch=main&label=build)](https://github.com/Squixx/lunchmoney-mcp-server-oauth/actions/workflows/image.yml)
[![Container image](https://img.shields.io/badge/ghcr.io-lunchmoney--mcp-2496ED?logo=docker&logoColor=white)](https://github.com/Squixx/lunchmoney-mcp-server-oauth/pkgs/container/lunchmoney-mcp)
[![License: MIT](https://img.shields.io/github/license/Squixx/lunchmoney-mcp-server-oauth?color=green)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

Self-hostable **remote MCP server** for [Lunch Money](https://lunchmoney.app)
with a **built-in OAuth 2.1 authorization server** — so it works as a
[claude.ai custom connector](https://claude.com/docs/connectors) on
**Claude mobile, web, and desktop**, as well as Claude Code and any other
Streamable-HTTP MCP client.

Wraps [@akutishevsky/lunchmoney-mcp](https://github.com/akutishevsky/lunchmoney-mcp)
(40+ tools covering transactions, budgets, categories, recurring items,
assets, crypto, tags) and serves it over HTTP.

## Why this exists

If you want Claude on your phone to see your Lunch Money data, your options
were all bad:

| Option | Problem |
|--------|---------|
| stdio MCP servers (most community servers) | Local-only; Claude mobile can't use them |
| HTTP server + static bearer token | claude.ai custom connectors have **no field for a static header** — OAuth is the only supported auth ([anthropics/claude-ai-mcp#112](https://github.com/anthropics/claude-ai-mcp/issues/112)) |
| Hosted MCP platforms | You hand a third party your Lunch Money API token — full read/write access to your finances |
| No auth | Your finances, public |

This server closes the gap: it implements the minimal OAuth 2.1 surface
Claude needs (RFC 8414 + RFC 9728 discovery, RFC 7591 dynamic client
registration, authorization-code grant with mandatory S256 PKCE, refresh
tokens), with a single shared secret as the consent "login". Your
API token never leaves your box.

## How it works

1. You add `https://lm.example.com/mcp` as a custom connector in Claude.
2. Claude discovers the OAuth metadata, registers itself as a client, and
   opens a browser to the consent page.
3. You paste your `MCP_AUTH_TOKEN` (a secret you generated) once.
4. Claude receives access + refresh tokens and keeps them fresh on its own,
   across all your Claude surfaces.

**Stateless by design**: every artifact the server issues — client IDs,
authorization codes, access and refresh tokens — is an HMAC-signed blob
keyed off `MCP_AUTH_TOKEN` via HKDF. There is no database and no session
store, which means:

- container restarts don't log Claude out
- the container runs with a read-only filesystem
- **rotating `MCP_AUTH_TOKEN` instantly revokes every client and token** —
  that's your kill switch

| Artifact | Lifetime |
|----------|----------|
| authorization code | 2 min, single-use |
| access token | 1 hour |
| refresh token | 90 days from issue; a refresh issues a new one but does not invalidate the old one |

## Scopes

Every token carries one of two scopes. **The password decides the ceiling;
the client's `scope` request can only narrow it.**

| Consent password | Client asks for | Token gets |
|------------------|-----------------|------------|
| `MCP_AUTH_TOKEN` | nothing, or `lunchmoney:full` | `lunchmoney:full` |
| `MCP_AUTH_TOKEN` | `lunchmoney:limited` | `lunchmoney:limited` |
| `MCP_LIMITED_TOKEN` | anything | `lunchmoney:limited` |

Claude's connector asks for no scope, so it gets full access as before.
Refresh keeps the scope, and a token without a valid scope is rejected.

`lunchmoney:limited` is for an agent that reads untrusted text: it can
organise the books but not change what happened.

- **Allowed:** every `get_*` tool; `update_transaction` and
  `update_transactions_bulk` with only `payee`, `notes`, `category_id`,
  `tag_ids`, `additional_tag_ids`, `status`, `recurring_id` and
  `custom_metadata`; `split_transaction` (children must add up to the
  parent, so child amounts and dates are allowed) and
  `unsplit_transaction`; `create_transaction_group`; create/update
  categories and tags; `upsert_budget` and `remove_budget`;
  `trigger_plaid_fetch`.
- **Not allowed:** a transaction's `amount`, `date`, `currency`,
  `external_id` or account; `create_transactions`; every `delete_*`;
  manual accounts, crypto, balance history, settings and attachments.

Disallowed tools are removed from `tools/list` for a limited token. A call
with a disallowed field is rejected (JSON-RPC `-32602`) before Lunch Money
sees it, not silently stripped. Both checks are allowlists in `scope.mjs`,
so a tool or field a new upstream version adds stays out of the limited
scope until it is listed there.

## Quick start

```sh
# 1. Secrets
cp docker-compose.example.yml docker-compose.yml
cat > .env <<EOF
LUNCHMONEY_API_TOKEN=<lunchmoney.app -> Settings -> Developers>
LUNCHMONEY_MCP_TOKEN=$(openssl rand -base64 48)
EOF

# 2. Set BASE_URL in docker-compose.yml to your public https URL, then:
docker compose up -d

# 3. Put a TLS reverse proxy in front (see below), then add the connector
#    in Claude: Settings -> Connectors -> Add custom connector ->
#    https://lm.example.com/mcp
```

The image is multi-arch (amd64/arm64), built on Google's distroless Node 26 (Debian 13)
(no shell, no package manager, runs as non-root uid 65532), published by
[CI](.github/workflows/image.yml) from this repo:
`ghcr.io/squixx/lunchmoney-mcp`.

## Reverse proxy requirements

The server speaks plain HTTP and **must** sit behind a TLS-terminating
reverse proxy. Recommendations:

- **Forward only what's needed**: `/mcp`, `/authorize`, `/consent`,
  `/token`, `/register`, `/.well-known/oauth-authorization-server*`,
  `/.well-known/oauth-protected-resource*`. 404 everything else at the
  edge.
- **Rate-limit the auth endpoints** hard (e.g. 20 req/min per IP on
  `/register`, `/authorize`, `/consent`, `/token`) and `/mcp` loosely
  (Claude bursts several tool calls per turn — 20 req/s is comfortable).
- Don't strip or rewrite the `Authorization` header.

<details>
<summary>Caddy example</summary>

```caddyfile
lm.example.com {
        @allowed path /mcp /authorize /consent /token /register /.well-known/oauth-authorization-server* /.well-known/oauth-protected-resource*
        handle @allowed {
                reverse_proxy lunchmoney-mcp:3000
        }
        respond "Not Found" 404
}
```

(Add rate limiting with your module of choice, e.g. `mholt/caddy-ratelimit`.)
</details>

## Environment

| Variable               | Required | Default | Notes                                             |
|------------------------|----------|---------|---------------------------------------------------|
| `LUNCHMONEY_API_TOKEN` | yes      | —       | From Lunch Money → Settings → Developers          |
| `MCP_AUTH_TOKEN`       | yes      | —       | OAuth consent password **and** HKDF seed for the token-signing key. Min 32 chars; use `openssl rand -base64 48` |
| `MCP_LIMITED_TOKEN`    | no       | —       | Second consent password that only ever grants `lunchmoney:limited` (see *Scopes*). Min 32 chars, must differ from `MCP_AUTH_TOKEN` |
| `ALLOWED_REDIRECT_URIS` | no      | —       | Extra OAuth redirect URIs, comma-separated exact `https` URIs, added to the built-in `https://claude.ai/api/mcp/auth_callback`. See below |
| `BASE_URL`             | yes      | —       | Public URL the OAuth issuer advertises            |
| `PORT`                 | no       | `3000`  | Listen port                                       |

The process exits non-zero at startup if anything required is missing
or a value is invalid.

> **Hosted clients other than Claude need configuration (since 0.9.0).**
> Only the claude.ai callback and loopback `http` redirects (`localhost`,
> `127.0.0.1`, `[::1]`, any port: Claude Code, MCP Inspector) work out of the
> box. Any other client with an `https` callback is refused, including one that
> connected before the upgrade as soon as it has to authorize again. Add its
> exact callback URL, for example
> `ALLOWED_REDIRECT_URIS=https://client.example.com/oauth/callback`. There are
> no wildcards. Only list callbacks of services you trust: whoever runs one
> receives the access you approve.

### Hermes Agent

Whether [Hermes](https://github.com/NousResearch/hermes-agent) needs
`ALLOWED_REDIRECT_URIS` depends on where you start the login:

| Login from | Redirect URI Hermes registers | Setting needed |
|------------|-------------------------------|----------------|
| Terminal (`hermes mcp login lunchmoney`) or the desktop app | `http://127.0.0.1:<port>/callback` | none |
| Web dashboard with a public `https` URL | `https://<dashboard host>/api/mcp/oauth/callback/<server name>` | that exact URL |

Add the server to Hermes' `config.yaml`:

```yaml
mcp_servers:
  lunchmoney:
    url: "https://lm.example.com/mcp"
    auth: oauth
    oauth:
      scope: "lunchmoney:limited"  # optional, leave out for full access
```

An agent that reads untrusted text is safer with the limited scope. Enter
`MCP_LIMITED_TOKEN` on the consent page to enforce it (see *Scopes*).

**Terminal login.** If Hermes runs on another machine, the browser ends on a
connection error after you approve. Copy the full URL from the address bar and
paste it at the Hermes prompt.

**Dashboard login:**

1. Set `HERMES_DASHBOARD_PUBLIC_URL=https://hermes.example.com` for Hermes (or
   `dashboard.public_url` in `config.yaml`), so it builds the callback from its
   public URL.
2. Allow that callback on this server and recreate the container. The last part
   is the name under `mcp_servers`, so renaming the entry changes the URL:

   ```sh
   ALLOWED_REDIRECT_URIS=https://hermes.example.com/api/mcp/oauth/callback/lunchmoney
   ```
3. Start the login from the dashboard and check that the consent page shows
   `hermes.example.com`.

A dashboard opened over plain `http` on a LAN address can't be allowed: only
`https` and loopback URIs are accepted. Use the terminal login there. If you set
`oauth.redirect_uri` in Hermes, that value is used instead and is the one to
allow.

## Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| `GET`  | `/healthz` | Liveness (unauthenticated, reveals nothing) |
| `GET`  | `/.well-known/oauth-authorization-server[/mcp]` | RFC 8414 metadata |
| `GET`  | `/.well-known/oauth-protected-resource[/mcp]` | RFC 9728 metadata |
| `POST` | `/register` | RFC 7591 dynamic client registration |
| `GET`  | `/authorize` | Consent form |
| `POST` | `/consent` | Password check → authorization code |
| `POST` | `/token` | Code exchange (PKCE) + refresh grant |
| `POST` | `/mcp` | MCP JSON-RPC (stateless Streamable HTTP, Bearer auth) |

## Security model & limitations

Honest list — read before exposing your finances to the internet:

- **Single-user.** Anyone with `MCP_AUTH_TOKEN` gets full read/write
  access to your Lunch Money account; anyone with `MCP_LIMITED_TOKEN` gets
  the limited scope. There are no per-client permissions and no user
  accounts. This is a personal server.
- The limited scope is enforced here, not by Lunch Money: the API token
  behind it can still do everything. It narrows what an MCP client can ask
  for. It does not protect against someone with access to the container.
- `MCP_LIMITED_TOKEN` is not the signing seed. Rotating it stops new
  limited consents but leaves issued limited tokens valid until they
  expire; to revoke those, rotate `MCP_AUTH_TOKEN` (which revokes
  everything).
- Dynamic client registration is open to anyone, but only for allowed
  redirect URIs: the claude.ai callback, loopback `http`, and what you list
  in `ALLOWED_REDIRECT_URIS`. Without that limit anyone could register a
  client that sends your approval to their own server. The list is checked
  at registration, on the consent page and again before a code is issued, so
  client IDs registered under a wider list stop working. Registering grants
  nothing by itself, and client IDs are self-signed blobs (nothing is
  stored, so registration spam costs nothing).
- The consent page shows the host that will receive access. **Check it
  before you enter the password**, and only approve a connection you started
  yourself. The client name next to it is whatever the client claims to be.
- The allowlist does not touch tokens that were already issued. If you may
  have approved an unknown client before 0.9.0, rotate `MCP_AUTH_TOKEN`.
- PKCE S256 is mandatory; redirect URIs must match registration exactly.
- Consent password comparison is constant-time, with a 750 ms delay on
  failure — but your real brute-force defense is the secret's entropy
  (256+ bits) plus edge rate limiting.
- Authorization codes are replay-guarded in memory only: a container
  restart inside a code's 2-minute lifetime would allow one replay.
  Accepted for a single-user server behind TLS.
- Refresh tokens are bound to the client they were issued to, but they are
  not single-use. A refresh issues a new token and leaves the old one valid
  for up to 90 days from its issue, so a leaked refresh token (with its
  client ID) keeps working and reuse is not detected. The only way to
  revoke issued tokens is rotating `MCP_AUTH_TOKEN`, which revokes
  everything.
- The Lunch Money API token sits in the container's environment. Anyone
  with Docker host access owns your data anyway.
- MCP prompt-injection caveat: any tool-using LLM can be manipulated by
  data it reads. Transaction payees/notes are attacker-influenceable
  strings (anyone who sends you a payment names the payee). Claude
  processes those through the same context that can call write tools.
  Consider Lunch Money's data sensitivity before enabling write-heavy
  workflows, and give agents that read the open web the limited scope.

## Versioning & releases

Semver, **independent of the upstream tools package** (encoding the upstream
version in the tag breaks semver tooling — `2.1.0-1` sorts *before* `2.1.0`
as a prerelease, and four segments aren't semver at all):

| Bump | When |
|------|------|
| **major** | Breaking wrapper contract: env var renames, endpoint changes, token-format changes that force reconfiguration |
| **minor** | `@akutishevsky/lunchmoney-mcp` upgrade (the tool surface Claude sees changed), or new wrapper features |
| **patch** | Wrapper fixes and other dependency bumps |

Mechanics:

- The image tag **is** the `package.json` version; CI publishes it and
  creates a matching git tag + GitHub Release on the first build of each
  version.
- Only changes that actually reach the container trigger a build, a ghcr
  push and a release: the app sources, `package.json`, the lockfile,
  `pnpm-workspace.yaml`, the `Dockerfile`, `.dockerignore` and the build
  workflow itself. A push to `main` touching only docs, examples, tests or
  Renovate config is a no-op — the published image is already correct, so
  nothing is rebuilt, re-pushed or released.
- Renovate PRs bump the version automatically in the same PR
  (`bumpVersion` in `renovate.json`), so every dependency change publishes
  a new tag that downstream version pins can track.
- CI rejects PRs that change image contents without a version bump.
- The upstream tools version an image carries is exposed as the OCI label
  `app.lunchmoney-mcp.upstream-version` and stated in each release's notes.
- The weekly scheduled rebuild republishes the **same** version with a fresh
  Alpine builder — pull to refresh; no release is created. The distroless
  runtime is pinned by digest, so its patches (including Node itself) arrive
  only through Renovate's digest PRs.

## Development

```sh
npm install -g corepack   # Node 25+ no longer bundles it
corepack enable
pnpm install --frozen-lockfile
pnpm test          # boots a throwaway server, runs the full OAuth dance
                   # + authenticated MCP initialize/tools/list (no Lunch
                   # Money API calls)
LUNCHMONEY_API_TOKEN=<token> MCP_AUTH_TOKEN=$(openssl rand -base64 48) \
  BASE_URL=http://localhost:3000 pnpm start
```

Supply-chain posture: committed lockfile + `--frozen-lockfile` everywhere,
pnpm `minimumReleaseAge: 1440` (24 h cool-off on new releases), dependency
install scripts disabled, Corepack strict pinning (pnpm pinned by sha512),
`pnpm audit` gating CI, weekly image rebuilds for base-image patches.

Audit findings are fixed without a human in the loop. On a PR, the audit
only fails for advisories the PR itself introduces, so a newly published
advisory against `main` never blocks unrelated PRs. Every 6 hours
[`audit-autofix.yml`](.github/workflows/audit-autofix.yml) audits `main`; on a
finding it pins the patched version with a pnpm override, bumps the patch
version and opens an `autofix/audit` PR, which merges once the full CI gate
is green: through GitHub auto-merge when the repo allows it, otherwise the
workflow merges it itself as soon as `audit` and `build` pass on the PR's
head commit (it re-runs whenever CI finishes on that branch). Renovate's own
security PRs automerge the same way. Setup: an `autofix` environment
restricted to `main`, holding an `AUTOFIX_TOKEN` secret (fine-grained PAT,
this repo only, Contents + Pull requests read/write), and branch protection
on `main` requiring the `audit` and `build` checks. "Allow auto-merge" is
optional.

## Contributing

Contributions are welcome — issues and pull requests both. This is a small,
single-purpose project, so the bar is just: keep it self-contained, keep the
security posture, and keep it honest about its limitations.

- **Found a bug or have an idea?** Open an [issue](https://github.com/Squixx/lunchmoney-mcp-server-oauth/issues).
- **Sending a PR?** Run `pnpm test` first — it drives the full OAuth flow plus
  an authenticated MCP round-trip and must pass. CI runs the same checks
  (`pnpm audit`, smoke test, multi-arch build) on every PR, plus a secret scan
  and a security scan that fails only on what the PR adds.
- Dependency and image bumps are handled by Renovate; you don't need to touch
  versions by hand (see [Versioning & releases](#versioning--releases)).

See [CONTRIBUTING.md](CONTRIBUTING.md) for the short version of the workflow.

## Credits

- [@akutishevsky/lunchmoney-mcp](https://github.com/akutishevsky/lunchmoney-mcp) — the actual MCP tool implementations this wraps
- [Lunch Money](https://lunchmoney.app) — and its [developer API](https://lunchmoney.dev)

## License

[MIT](LICENSE) © Squixx. Not affiliated with or endorsed by Lunch Money.
