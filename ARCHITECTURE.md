# Architecture

LocalSharing moves from the single-process `cloudflared` prototype to a hosted multi-tenant relay while keeping the CLI's swappable tunnel interface (`src/tunnel.js`).

## Components

- **CLI (`share <port>`)**: Runs the local HTTP/WS reverse proxy (rewriting `Host`, injecting the comment script), authenticates to the relay with a device/API token, maintains one outbound WebSocket tunnel, and displays the share URL, password, and dashboard link.
- **Relay Server (Node 20+, WebSockets)**: Terminates public TLS (`*.share.example.com`) behind a reverse proxy/edge, enforces share auth (`HttpOnly; SameSite=Lax; Secure` session cookies, per-IP + global login rate limits) and expiry (`410 Gone`), injects/serves the comment widget, validates and stores comments in Postgres, and multiplexes HTTP + WebSocket traffic over the CLI's outbound WebSocket.
- **Postgres**: Durable store for users/API tokens, shares, sessions, comments, and audit/expiry state.
- **Web Dashboard (`app.share.example.com`)**: Authenticated host UI to list active shares, revoke/rotate passwords, view comments across shares/pages, resolve/reopen, and delete comments (strict CSP, text-only rendering).
- **Wildcard Subdomains (`<slug>.share.example.com`)**: Gives each share an isolated origin (separate cookies, storage, and relative asset paths so apps work without path rewriting). `<slug>` is a random unguessable DNS label (e.g. 12–16 base32 chars).

## Tunnel Protocol

One persistent outbound `wss://relay.share.example.com/_tunnel` connection per active share, authenticated with `Authorization: Bearer <token>` and registering the share config (`port`, `expiresAt`, password hash — raw password stays local unless host opts into relay storage).

Messages are JSON text frames for control and binary frames for proxied payloads:

- **Binary frame layout**: `[1B type][4B streamId uint32 BE][payload]`
  - `0x01 DATA_REQ` (relay → CLI): HTTP request body chunk or client WS bytes.
  - `0x02 DATA_RES` (CLI → relay): HTTP response body chunk or upstream WS bytes.
  - `0x03 END_REQ` / `0x04 END_RES`: Half-close stream direction.
  - `0x05 RST`: Abort stream (payload: short UTF-8 reason).
- **Control JSON frames**:
  - `register` (CLI → relay): `{ type, shareId?, expiresAt, passwordHash }`
  - `registered` (relay → CLI): `{ type, shareId, slug, url }`
  - `http_req` (relay → CLI): `{ type, streamId, method, path, headers }` (proxy strips `share_session` cookie and rewrites `Host` locally)
  - `http_res` (CLI → relay): `{ type, streamId, status, headers }`
  - `ws_open` / `ws_opened` / `ws_close`: `{ type, streamId, path?, headers?, status?, code? }`
  - `ping` / `pong`: Keepalive every 25s; reconnect with exponential backoff + jitter (1s–30s), reclaiming the same `shareId` while unexpired.
  - `revoke`: `{ type, shareId, reason }` (relay closes active streams/WS and terminates tunnel on expiry or dashboard revoke).

Relay caps concurrent streams per share, frame size (e.g. 1 MB), and idle stream timeouts to prevent memory exhaustion.

## Data Model (Postgres)

- **`users`**: `id uuid PK`, `email text UNIQUE`, `created_at timestamptz`
- **`api_tokens`**: `id uuid PK`, `user_id uuid FK`, `token_hash bytea UNIQUE`, `label text`, `revoked_at timestamptz NULL`, `created_at timestamptz`
- **`shares`**: `id uuid PK`, `user_id uuid FK`, `slug text UNIQUE`, `password_hash text`, `expires_at timestamptz`, `revoked_at timestamptz NULL`, `status text` (`active|expired|revoked`), `created_at timestamptz`
- **`share_sessions`**: `id uuid PK`, `share_id uuid FK ON DELETE CASCADE`, `token_hash bytea UNIQUE`, `expires_at timestamptz`, `created_at timestamptz`
- **`comments`**: `id uuid PK`, `share_id uuid FK ON DELETE CASCADE`, `page text`, `selector text`, `body text`, `resolved boolean NOT NULL DEFAULT false`, `created_at timestamptz`, `resolved_at timestamptz NULL`
- **`login_attempts`** *(or in-memory/Redis)*: `scope text`, `window_start timestamptz`, `count int`, `PK (scope, window_start)`

Indexes: `shares(user_id, expires_at)`, `shares(slug)`, `comments(share_id, page, created_at)`, `comments(share_id, resolved)`, `share_sessions(expires_at)` for periodic cleanup.

## Security Boundaries

- TLS terminates at the edge; relay never forwards `share_session` cookies or internal auth headers upstream.
- Comments are validated (`page`, `selector`, `body` length/type caps), bound to `share_id`, and rendered via `textContent` only.
- Wildcard share origins are isolated from `app.share.example.com` (never share cookies across parent domain).
- Host dashboard enforces user auth, `Origin`/`Sec-Fetch-Site` checks, strict CSP, and ownership checks (`share.user_id = current_user.id`).
- Secrets (`api_tokens`, `share_sessions`, `password_hash`) are stored hashed; never plaintext.
