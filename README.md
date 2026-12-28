# LocalSharing

CLI that shares a localhost app by link so clients can click elements and leave comments.

## Requirements

- Node.js 20+
- `cloudflared` in `PATH` (prototype tunnel backend, isolated behind `src/tunnel.js`)

## Usage

```sh
node src/cli.js <port> [--expires <duration>] [--password <password>]
```

- `--expires` defaults to `2h` (supports `ms`, `s`, `m`, `h`, `d`).
- `--password` defaults to a cryptographically random password printed at startup.
- Press `Ctrl+C` to shut down the tunnel, proxy, and dashboard cleanly.

## What starts

- **Reverse proxy** on `127.0.0.1:<random>` forwarding HTTP and WebSockets to `<port>` with `Host` rewritten.
- **Public tunnel** pointing only to the proxy (never the dashboard).
- **Comments dashboard** on a separate `127.0.0.1:<random>` port with resolve/reopen/delete.
- **Comments file** saved locally to `comments.json` (gitignored).

## Security

- All proxied HTTP requests, comment endpoints, and WebSockets require password login (timing-safe check) and expire automatically with `410 Gone`; active WebSockets are closed on expiry.
- Logins are rate-limited per client IP and globally; session cookies are `HttpOnly`, `SameSite=Lax`, and stripped before forwarding upstream.
- Comments are validated, size- and count-limited, and rendered strictly as text (`textContent`) with no HTML injection.
- The local dashboard validates `Host`, `Origin`, and `Sec-Fetch-Site` to block DNS rebinding and cross-origin CSRF, and serves strict CSP + `X-Frame-Options: DENY`.

## Tests

```sh
npm test
```
