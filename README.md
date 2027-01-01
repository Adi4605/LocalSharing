# LocalSharing

CLI that shares a localhost app by link so clients can click elements and leave comments.

## Requirements

- Node.js 20+
- Zero runtime dependencies for the CLI (`pg` is only needed by the hosted relay server)
- Docker (only for the full local Postgres + relay + dashboard demo)

## Quick Start: Try Everything Locally (Windows / Mac / Linux)

1. **Clone and start Postgres**

   ```sh
   git clone https://github.com/Adi4605/LocalSharing.git
   cd LocalSharing
   docker run -d --name localsharing-pg \
     -e POSTGRES_USER=localsharing -e POSTGRES_PASSWORD=localdev -e POSTGRES_DB=localsharing \
     -p 127.0.0.1:5439:5432 postgres:16-alpine
   ```

   On PowerShell, put that `docker run` command on one line.

2. **Start the local stack** (migrations, sample app, relay, dashboard, tunnel)

   ```sh
   node scripts/dev-local.js --project my-site
   ```

   `scripts/dev-local.js` refuses to run when `NODE_ENV=production`. It uses `*.lvh.me` (which resolves to `127.0.0.1` without editing your `hosts` file).

3. **Open the printed URLs**

   - **Share URL** (`SHARE_URL`, e.g. `http://<slug>.lvh.me:8080`): enter `SHARE_PASSWORD` (default `local-demo-pass`). Click **Add comment** in the bottom-right corner, click any element on the page, and save your comment.
   - **Dashboard** (`DASHBOARD_URL`, `http://app.lvh.me:8081`): sign in with the printed `DEV_API_TOKEN`. View projects, live links, and comments, click **Open & highlight** to jump directly to a commented element, or resolve/reopen/delete/revoke.
   - **Health check**: `http://127.0.0.1:8080/healthz`

4. **Stop**: press `Ctrl+C` in the terminal running `dev-local.js` (and `docker stop localsharing-pg` when done).

## Using the CLI Against a Hosted Relay

```sh
share login --relay https://relay.share.example.com
share 3000 --project my-site --expires 2h
```

Flags:

- `--project <name>` — groups links and comments across restarts (defaults to the current folder name).
- `--expires <duration>` — default `2h` (supports `ms`, `s`, `m`, `h`, `d`).
- `--password <password>` — optional; a random password is generated and printed by default.
- `--relay <url>` / `--relay-token <token>` — connects to a custom relay (`share login` saves your token to `~/.localsharing/credentials.json` with `0600` permissions).

Without `--relay`, `share <port>` falls back to the `cloudflared` quick-tunnel adapter (requires `cloudflared` in `PATH`) and saves comments locally to `comments.json` (gitignored) with a local-only `127.0.0.1` dashboard.

## Optional: Local GitHub OAuth

1. Create a GitHub OAuth App (Settings → Developer settings → OAuth Apps):
   - Homepage URL: `http://app.lvh.me:8081`
   - Callback URL: `http://relay.lvh.me:8080/auth/github/callback`
2. Restart `dev-local.js` with `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` set:

   ```powershell
   $env:GITHUB_CLIENT_ID="your-client-id"
   $env:GITHUB_CLIENT_SECRET="your-client-secret"
   node scripts/dev-local.js --project my-site
   ```

3. Log in from another terminal:

   ```sh
   node src/cli.js login --relay http://relay.lvh.me:8080
   ```

## Security Notes

- All proxied HTTP requests, comment endpoints, and WebSockets require password login (timing-safe check) and expire automatically with `410 Gone`; active WebSockets close on expiry.
- Logins are rate-limited per client IP and globally; session cookies are `HttpOnly`, `SameSite=Lax`, and stripped before forwarding upstream.
- Comments are validated, size- and count-limited, and rendered strictly as text (`textContent`) with no HTML injection.
- Dashboards run on a separate origin from shared sites with `Host`, `Origin`, `Sec-Fetch-Site`, CSRF token, CSP, and `X-Frame-Options: DENY` protections.
- API tokens are stored hashed (SHA-256) and revoking a token immediately disconnects its active tunnels.

## More Docs & Tests

- Architecture: [ARCHITECTURE.md](ARCHITECTURE.md)
- Production deployment (Docker, wildcard TLS, backups): [DEPLOY.md](DEPLOY.md)
- Run tests: `npm test` (pass `DATABASE_URL=...` to include live Postgres tests)
