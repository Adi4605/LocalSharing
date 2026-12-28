# Deployment

LocalSharing runs as a single Node 20 container serving the relay (`:8080`) and hosted dashboard (`:8081`) behind a TLS proxy for wildcard domains (`*.share.example.com`).

## 1. DNS & TLS (Wildcard)

Point these records at your host:

- `relay.share.example.com` (A/AAAA)
- `app.share.example.com` (A/AAAA)
- `*.share.example.com` (A/AAAA)

Wildcard certificates require ACME DNS-01 validation. [deploy/Caddyfile](deploy/Caddyfile) configures Caddy to terminate TLS for `*.{$BASE_DOMAIN}`, `relay.{$BASE_DOMAIN}`, and `app.{$BASE_DOMAIN}` and forward HTTP + WebSockets to the container.

## 2. Environment

Copy `.env.example` to `.env` (never commit `.env`) and fill in:

- `BASE_DOMAIN`, `RELAY_BASE_URL`, `APP_ORIGIN`
- `DATABASE_URL` (Postgres 14+)
- `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` (callback URL: `${RELAY_BASE_URL}/auth/github/callback`)
- `ADMIN_TOKEN` (strong random secret for `/admin/*`)

## 3. Build & Run

```sh
docker build -t localsharing .
docker run -d --name localsharing --env-file .env -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 localsharing
```

Migrations run automatically on startup when `DATABASE_URL` is set, or run manually:

```sh
DATABASE_URL=... node src/db/migrate.js
```

## 4. Health Check

`GET /healthz` on the relay port (`:8080`) returns `200` with `{ ok: true, activeShares, uptimeSeconds, db: "ok" }` (or `503` if Postgres is unreachable). The Dockerfile configures this as its `HEALTHCHECK`.

## 5. Backups & Restore

Schedule [scripts/backup.sh](scripts/backup.sh) via cron (e.g. daily) with `DATABASE_URL` set:

```sh
BACKUP_DIR=/var/backups/localsharing BACKUP_RETENTION_DAYS=14 ./scripts/backup.sh
```

Restore:

```sh
gunzip -c /var/backups/localsharing/localsharing-TIMESTAMP.sql.gz | psql "$DATABASE_URL"
```

Verify restores periodically against a staging database.
