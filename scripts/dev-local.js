import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createMemoryBillingStore } from '../src/billing/plans.js';
import { createAuth } from '../src/auth.js';
import { COMMENTS_API_PATH, COMMENT_SCRIPT_PATH, MAX_BODY_BYTES, createCommentsStore } from '../src/comments.js';
import { createPgAuthStore } from '../src/db/auth-pg.js';
import { createPgCommentsStore } from '../src/db/comments-pg.js';
import { createPgPool, runMigrations } from '../src/db/migrate.js';
import { createProxyServer } from '../src/proxy.js';
import { createAbuseControls } from '../src/relay/abuse.js';
import { createHostApiHandler } from '../src/relay/comments-api.js';
import { createGithubOAuthHandler } from '../src/relay/oauth.js';
import { createRelayServer } from '../src/relay/server.js';
import { startTunnel } from '../src/tunnel.js';
import { createWebDashboardServer } from '../src/web-dashboard.js';

if (process.env.NODE_ENV === 'production') {
  console.error('Refusing to run scripts/dev-local.js when NODE_ENV=production.');
  process.exit(1);
}

const BASE_DOMAIN = process.env.BASE_DOMAIN || 'lvh.me';
const RELAY_PORT = Number(process.env.RELAY_PORT || 8080);
const DASHBOARD_PORT = Number(process.env.DASHBOARD_PORT || 8081);
const SAMPLE_PORT = Number(process.env.SAMPLE_PORT || 3001);
const DATABASE_URL =
  process.env.DATABASE_URL || 'postgres://localsharing:localdev@127.0.0.1:5439/localsharing';
const DEV_PASSWORD = process.env.DEV_SHARE_PASSWORD || 'local-demo-pass';

function parseProjectArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--project' && argv[i + 1]) return argv[i + 1].trim().slice(0, 64);
    if (argv[i].startsWith('--project=')) return argv[i].slice('--project='.length).trim().slice(0, 64);
  }
  return path.basename(process.cwd()) || 'default';
}
const PROJECT_NAME = process.env.PROJECT_NAME || parseProjectArg(process.argv.slice(2));

const APP_ORIGIN = `http://app.${BASE_DOMAIN}:${DASHBOARD_PORT}`;
const RELAY_BASE_URL = `http://relay.${BASE_DOMAIN}:${RELAY_PORT}`;

const sampleHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>LocalSharing Sample App</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 720px; margin: 48px auto; padding: 0 20px; color: #111827; }
    .card { border: 1px solid #e5e7eb; border-radius: 12px; padding: 20px; margin-bottom: 16px; background: #f9fafb; }
    button { background: #2563eb; color: #fff; border: 0; border-radius: 8px; padding: 10px 16px; font: inherit; cursor: pointer; }
  </style>
</head>
<body>
  <h1 id="hero-title">LocalSharing Sample App</h1>
  <p>Running on localhost:${SAMPLE_PORT}, tunneled through the WebSocket relay, backed by Postgres.</p>
  <div class="card" id="pricing-card">
    <h2>Starter Plan</h2>
    <p>Click "Add comment" in the bottom-right corner, then click any element here.</p>
    <button id="cta-btn" type="button">Get Started</button>
  </div>
</body>
</html>`;

function readJsonBody(req, limitBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let settled = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limitBytes) {
        settled = true;
        const err = new Error('Payload Too Large');
        err.statusCode = 413;
        req.pause();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function createPgWidgetAdapter(pgStore, getShareId) {
  const scriptProvider = createCommentsStore(path.join(process.cwd(), 'comments.json'));
  return {
    handleRequest(req, res) {
      let parsedUrl;
      try {
        parsedUrl = new URL(req.url || '/', 'http://localhost');
      } catch {
        return false;
      }

      if (parsedUrl.pathname === COMMENT_SCRIPT_PATH && req.method === 'GET') {
        return scriptProvider.handleRequest(req, res);
      }

      if (parsedUrl.pathname === COMMENTS_API_PATH) {
        if (req.method === 'GET') {
          (async () => {
            try {
              const rows = await pgStore.listCommentsForShare(
                getShareId(),
                parsedUrl.searchParams.get('page')
              );
              res.writeHead(200, {
                'content-type': 'application/json; charset=utf-8',
                'cache-control': 'no-store',
              });
              res.end(JSON.stringify(rows));
            } catch {
              res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
              res.end(JSON.stringify({ error: 'Failed to load comments' }));
            }
          })();
          return true;
        }
        if (req.method === 'POST') {
          (async () => {
            let raw;
            try {
              raw = await readJsonBody(req, MAX_BODY_BYTES);
            } catch (err) {
              const status = err.statusCode || 400;
              res.writeHead(status, {
                'content-type': 'application/json; charset=utf-8',
                connection: 'close',
              });
              res.end(JSON.stringify({ error: err.message }), () => req.destroy());
              return;
            }
            let payload;
            try {
              payload = JSON.parse(raw);
            } catch {
              res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
              res.end(JSON.stringify({ error: 'Invalid JSON body' }));
              return;
            }
            const result = await pgStore.addComment({
              shareId: getShareId(),
              page: payload?.page,
              selector: payload?.selector,
              label: payload?.label,
              kind: payload?.kind,
              author: payload?.author,
              viewport: payload?.viewport,
              text: payload?.text,
            });
            res.writeHead(result.status, {
              'content-type': 'application/json; charset=utf-8',
              'cache-control': 'no-store',
            });
            res.end(JSON.stringify(result.body));
          })();
          return true;
        }
        res.writeHead(405, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'Method not allowed' }));
        return true;
      }

      return false;
    },
  };
}

function listen(server, port, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve(server.address().port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

async function main() {
  const pool = await createPgPool(DATABASE_URL);
  const { applied } = await runMigrations(pool);
  console.log(applied.length ? `MIGRATIONS_APPLIED=${applied.join(',')}` : 'MIGRATIONS_UP_TO_DATE=true');

  const pgStore = createPgCommentsStore(pool);
  const authStore = createPgAuthStore(pool);
  const billingStore = createMemoryBillingStore();
  const abuse = createAbuseControls({
    adminToken: process.env.ADMIN_TOKEN || 'local-dev-admin-token',
  });

  // Strictly dev-only user/token persisted in Postgres so restarts reuse the canonical users.id.
  const devUser = await authStore.upsertGithubUser({
    githubId: 'dev-local-1',
    login: 'local-dev',
    email: 'dev@localhost',
  });
  const devToken = await authStore.issueToken(devUser.id, 'dev-local');

  let relay;
  const oauth = createGithubOAuthHandler({
    clientId: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
    baseUrl: RELAY_BASE_URL,
    authStore,
    onTokenRevoked: (tokenId) => relay.revokeSharesByToken(tokenId),
  });

  const hostApi = createHostApiHandler({
    authStore,
    commentsStore: pgStore,
    onShareRevoked: (shareId) => relay.revokeShare(shareId, 'revoked'),
  });

  relay = createRelayServer({
    baseDomain: BASE_DOMAIN,
    scheme: 'http',
    publicPort: RELAY_PORT,
    authStore,
    billingStore,
    oauth,
    hostApi,
    abuse,
    healthCheck: async () => {
      await pool.query('SELECT 1');
      return true;
    },
    pingIntervalMs: 0,
  });

  const dashboard = createWebDashboardServer({
    appOrigin: APP_ORIGIN,
    baseDomain: BASE_DOMAIN,
    shareScheme: 'http',
    sharePort: RELAY_PORT,
    authStore,
    commentsStore: pgStore,
    getLiveShareSlugs: () => relay.getLiveShareSlugs(),
    onShareRevoked: (shareId) => relay.revokeShare(shareId, 'revoked'),
  });

  const sampleApp = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(sampleHtml);
  });

  let activeShareId = null;
  const auth = createAuth({ password: DEV_PASSWORD, expires: '2h' });
  const widgetAdapter = createPgWidgetAdapter(pgStore, () => activeShareId);
  const proxy = createProxyServer(SAMPLE_PORT, { auth, comments: widgetAdapter });

  await listen(sampleApp, SAMPLE_PORT);
  await listen(relay.server, RELAY_PORT);
  await listen(dashboard, DASHBOARD_PORT);
  const proxyPort = await listen(proxy, 0);

  const tunnel = await startTunnel(`http://127.0.0.1:${proxyPort}`, {
    provider: 'relay',
    relayUrl: `ws://127.0.0.1:${RELAY_PORT}`,
    token: devToken.token,
    project: PROJECT_NAME,
    expiresAt: auth.expiresAt,
    reconnect: false,
  });

  activeShareId = tunnel.shareId;
  await pgStore.createShare({
    id: tunnel.shareId,
    userId: devUser.id,
    slug: tunnel.slug,
    project: PROJECT_NAME,
    expiresAt: new Date(auth.expiresAt),
  });

  console.log(`SAMPLE_APP=http://127.0.0.1:${SAMPLE_PORT}`);
  console.log(`RELAY_HEALTH=http://127.0.0.1:${RELAY_PORT}/healthz`);
  console.log(`RELAY_BASE=${RELAY_BASE_URL}`);
  console.log(`PROJECT=${PROJECT_NAME}`);
  console.log(`SHARE_URL=${tunnel.url}`);
  console.log(`SHARE_PASSWORD=${DEV_PASSWORD}`);
  console.log(`DASHBOARD_URL=${APP_ORIGIN}`);
  console.log(`DEV_API_TOKEN=${devToken.token}`);
  console.log(`OAUTH_CALLBACK=${RELAY_BASE_URL}/auth/github/callback`);

  let closing = false;
  async function shutdown() {
    if (closing) return;
    closing = true;
    await tunnel.close();
    await Promise.allSettled([
      closeServer(proxy),
      closeServer(dashboard),
      closeServer(relay.server),
      closeServer(sampleApp),
    ]);
    await pool.end();
    process.exit(0);
  }

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isDirectRun =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
