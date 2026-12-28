import assert from 'node:assert/strict';
import fs from 'node:fs';
import { afterEach, describe, it } from 'node:test';
import { loadConfig } from '../src/relay/config.js';
import { createRelayServer } from '../src/relay/server.js';

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

describe('deploy config, health check, and artifacts', () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it('loads env config with defaults and rejects invalid values', () => {
    const dev = loadConfig({ NODE_ENV: 'development' });
    assert.equal(dev.baseDomain, 'share.local');
    assert.equal(dev.relayPort, 8080);
    assert.equal(dev.dashboardPort, 8081);

    const prod = loadConfig({
      NODE_ENV: 'production',
      BASE_DOMAIN: 'Share.Example.COM',
      RELAY_PORT: '9000',
      DASHBOARD_PORT: '9001',
      APP_ORIGIN: 'https://app.share.example.com/',
      RELAY_BASE_URL: 'https://relay.share.example.com/',
    });
    assert.equal(prod.baseDomain, 'share.example.com');
    assert.equal(prod.scheme, 'https');
    assert.equal(prod.relayPort, 9000);
    assert.equal(prod.appOrigin, 'https://app.share.example.com');

    assert.throws(() => loadConfig({ NODE_ENV: 'production' }), /BASE_DOMAIN/);
    assert.throws(() => loadConfig({ RELAY_PORT: '99999' }), /RELAY_PORT/);
    assert.throws(() => loadConfig({ APP_ORIGIN: 'ftp://bad' }), /APP_ORIGIN/);
    assert.throws(() => loadConfig({ MAX_FRAME_BYTES: 'abc' }), /MAX_FRAME_BYTES/);
  });

  it('serves /healthz with ok status and returns 503 when DB check fails', async () => {
    let dbOk = true;
    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      healthCheck: async () => {
        if (!dbOk) throw new Error('db down');
        return true;
      },
      pingIntervalMs: 0,
    });
    const port = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    const okRes = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(okRes.status, 200);
    const okBody = await okRes.json();
    assert.equal(okBody.ok, true);
    assert.equal(okBody.db, 'ok');
    assert.equal(okBody.activeShares, 0);

    dbOk = false;
    const errRes = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(errRes.status, 503);
    const errBody = await errRes.json();
    assert.equal(errBody.ok, false);
    assert.equal(errBody.db, 'error');
  });

  it('ships Dockerfile, Caddyfile, backup script, .env.example, and DEPLOY.md without secrets', () => {
    const dockerfile = fs.readFileSync('Dockerfile', 'utf8');
    assert.match(dockerfile, /USER node/);
    assert.match(dockerfile, /HEALTHCHECK/);
    assert.match(dockerfile, /\/healthz/);

    const caddyfile = fs.readFileSync('deploy/Caddyfile', 'utf8');
    assert.match(caddyfile, /\*\.\{\$BASE_DOMAIN\}/);
    assert.match(caddyfile, /dns cloudflare/);

    const envExample = fs.readFileSync('.env.example', 'utf8');
    assert.match(envExample, /GITHUB_CLIENT_SECRET=\s*$/m);
    assert.match(envExample, /ADMIN_TOKEN=\s*$/m);
    assert.doesNotMatch(envExample, /ghp_|ls_[A-Za-z0-9]{16,}/);

    assert.ok(fs.existsSync('.dockerignore'));
    assert.ok(fs.existsSync('scripts/backup.sh'));
    assert.ok(fs.existsSync('DEPLOY.md'));
  });
});
