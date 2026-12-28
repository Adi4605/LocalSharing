import { createPgCommentsStore } from '../db/comments-pg.js';
import { createPgPool, runMigrations } from '../db/migrate.js';
import { createWebDashboardServer } from '../web-dashboard.js';
import { createAbuseControls } from './abuse.js';
import { createMemoryAuthStore } from './auth-store.js';
import { createHostApiHandler } from './comments-api.js';
import { loadConfig } from './config.js';
import { createGithubOAuthHandler } from './oauth.js';
import { createRelayServer } from './server.js';

async function main() {
  const config = loadConfig();
  const authStore = createMemoryAuthStore();

  let pool = null;
  let commentsStore = null;
  let healthCheck;

  if (config.databaseUrl) {
    pool = await createPgPool(config.databaseUrl);
    await runMigrations(pool);
    commentsStore = createPgCommentsStore(pool);
    healthCheck = async () => {
      await pool.query('SELECT 1');
      return true;
    };
  }

  const abuse = createAbuseControls({
    adminToken: config.adminToken,
    maxRequestsPerWindow: config.maxRequestsPerWindow,
    windowMs: config.windowMs,
    maxBytesPerShare: config.maxBytesPerShare,
  });

  let relay;
  const oauth = createGithubOAuthHandler({
    clientId: config.githubClientId,
    clientSecret: config.githubClientSecret,
    baseUrl: config.relayBaseUrl,
    authStore,
    onTokenRevoked: (tokenId) => relay.revokeSharesByToken(tokenId),
  });

  const hostApi = commentsStore
    ? createHostApiHandler({
        authStore,
        commentsStore,
        onShareRevoked: (shareId) => relay.revokeShare(shareId, 'revoked'),
      })
    : undefined;

  relay = createRelayServer({
    baseDomain: config.baseDomain,
    scheme: config.scheme,
    authStore,
    oauth,
    hostApi,
    abuse,
    healthCheck,
    maxFrameBytes: config.maxFrameBytes,
    maxStreamsPerShare: config.maxStreamsPerShare,
  });

  let dashboardServer = null;
  if (config.appOrigin && commentsStore) {
    dashboardServer = createWebDashboardServer({
      appOrigin: config.appOrigin,
      baseDomain: config.baseDomain,
      shareScheme: config.scheme,
      authStore,
      commentsStore,
      getLiveShareSlugs: () => relay.getLiveShareSlugs(),
      onShareRevoked: (shareId) => relay.revokeShare(shareId, 'revoked'),
    });
  }

  await new Promise((resolve, reject) => {
    relay.server.once('error', reject);
    relay.server.listen(config.relayPort, config.host, resolve);
  });
  console.log(`Relay listening on ${config.host}:${config.relayPort} (*.${config.baseDomain})`);

  if (dashboardServer) {
    await new Promise((resolve, reject) => {
      dashboardServer.once('error', reject);
      dashboardServer.listen(config.dashboardPort, config.host, resolve);
    });
    console.log(`Dashboard listening on ${config.host}:${config.dashboardPort} (${config.appOrigin})`);
  }

  let closing = false;
  async function shutdown() {
    if (closing) return;
    closing = true;
    const tasks = [
      new Promise((resolve) => {
        relay.server.close(() => resolve());
        relay.server.closeAllConnections?.();
      }),
    ];
    if (dashboardServer) {
      tasks.push(
        new Promise((resolve) => {
          dashboardServer.close(() => resolve());
          dashboardServer.closeAllConnections?.();
        })
      );
    }
    await Promise.allSettled(tasks);
    await pool?.end();
    process.exit(0);
  }

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
