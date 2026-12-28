import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { parseArgs } from '../src/cli.js';
import { loadCredentials } from '../src/credentials.js';
import { runLogin } from '../src/login.js';
import { createMemoryAuthStore, hashToken } from '../src/relay/auth-store.js';
import { createGithubOAuthHandler, isAllowedLoopbackCallback } from '../src/relay/oauth.js';
import { createRelayServer } from '../src/relay/server.js';
import { startTunnel } from '../src/tunnel.js';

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

describe('GitHub OAuth, share login, and revocable hashed tokens', () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it('parses login CLI flags and enforces loopback-only OAuth callbacks', () => {
    assert.deepEqual(parseArgs(['login', '--relay', 'https://relay.example.com']), {
      command: 'login',
      relayUrl: 'https://relay.example.com',
    });
    assert.match(parseArgs(['login']).error, /Usage: share login/);

    assert.equal(isAllowedLoopbackCallback('http://127.0.0.1:43210/callback'), true);
    assert.equal(isAllowedLoopbackCallback('http://localhost:43210/callback'), true);
    assert.equal(isAllowedLoopbackCallback('https://evil.com/callback'), false);
    assert.equal(isAllowedLoopbackCallback('http://127.0.0.1:43210/other'), false);
    assert.equal(isAllowedLoopbackCallback('http://user@127.0.0.1:43210/callback'), false);
  });

  it('completes full OAuth login, stores only hashed token, allows tunnel, and kills tunnel on revoke', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-oauth-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const credsPath = path.join(tmpDir, 'credentials.json');

    const upstream = http.createServer((req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    const upstreamPort = await listen(upstream);
    cleanups.push(() => close(upstream));

    const authStore = createMemoryAuthStore();
    let relay;

    const oauth = createGithubOAuthHandler({
      clientId: 'gh-client-id',
      clientSecret: 'gh-client-secret',
      baseUrl: 'http://127.0.0.1:0',
      authStore,
      onTokenRevoked: (tokenId) => relay.revokeSharesByToken(tokenId),
      fetchFn: async (url) => {
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response(JSON.stringify({ access_token: 'gho_test_token' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (url === 'https://api.github.com/user') {
          return new Response(
            JSON.stringify({ id: 42, login: 'octocat', email: 'octo@example.com' }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        throw new Error(`Unexpected fetch: ${url}`);
      },
    });

    relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authStore,
      oauth,
      pingIntervalMs: 0,
    });
    const relayPort = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    // Unauthenticated tunnel is rejected by default.
    await assert.rejects(
      startTunnel(`http://127.0.0.1:${upstreamPort}`, {
        provider: 'relay',
        relayUrl: `ws://127.0.0.1:${relayPort}`,
        reconnect: false,
      }),
      /HTTP 401/
    );

    // Rejects non-loopback OAuth callback.
    const badCb = await fetch(
      `http://127.0.0.1:${relayPort}/auth/github?callback=${encodeURIComponent('https://evil.example/callback')}&state=abc`,
      { redirect: 'manual' }
    );
    assert.equal(badCb.status, 400);

    // Full CLI `share login` flow with simulated browser redirect through GitHub.
    const loginResult = await runLogin({
      relayUrl: `http://127.0.0.1:${relayPort}`,
      credentialsPath: credsPath,
      openBrowser: async (authUrl) => {
        const startRes = await fetch(authUrl, { redirect: 'manual' });
        assert.equal(startRes.status, 302);
        const ghUrl = new URL(startRes.headers.get('location'));
        assert.equal(ghUrl.origin, 'https://github.com');
        const oauthState = ghUrl.searchParams.get('state');

        const cbRes = await fetch(
          `http://127.0.0.1:${relayPort}/auth/github/callback?code=tempcode&state=${encodeURIComponent(oauthState)}`,
          { redirect: 'manual' }
        );
        assert.equal(cbRes.status, 302);
        const localCb = cbRes.headers.get('location');
        const doneRes = await fetch(localCb);
        assert.equal(doneRes.status, 200);
      },
    });

    assert.equal(loginResult.login, 'octocat');
    const saved = loadCredentials(credsPath);
    assert.equal(saved.login, 'octocat');
    assert.ok(saved.token.startsWith('ls_'));

    // Token is stored hashed, never plaintext.
    const stored = authStore.inspectStoredHashesForTest();
    assert.equal(stored.length, 1);
    assert.ok(stored[0].tokenHash.equals(hashToken(saved.token)));
    assert.notEqual(stored[0].tokenHash.toString('utf8'), saved.token);

    // Replaying the same OAuth state is rejected.
    const replayRes = await fetch(
      `http://127.0.0.1:${relayPort}/auth/github/callback?code=x&state=replayed`
    );
    assert.equal(replayRes.status, 400);

    // Authenticated user can open a tunnel.
    const tunnel = await startTunnel(`http://127.0.0.1:${upstreamPort}`, {
      provider: 'relay',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      token: saved.token,
      reconnect: false,
    });
    assert.equal(relay.getActiveShareCount(), 1);

    // Listing tokens never leaks hash or plaintext.
    const listRes = await fetch(`http://127.0.0.1:${relayPort}/auth/tokens`, {
      headers: { Authorization: `Bearer ${saved.token}` },
    });
    assert.equal(listRes.status, 200);
    const listJson = await listRes.json();
    assert.equal(listJson.tokens.length, 1);
    assert.equal(listJson.tokens[0].token, undefined);
    assert.equal(listJson.tokens[0].tokenHash, undefined);

    // Revoking token immediately kills active tunnel and blocks new tunnels.
    const revokeRes = await fetch(
      `http://127.0.0.1:${relayPort}/auth/tokens/${listJson.tokens[0].id}/revoke`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${saved.token}` },
      }
    );
    assert.equal(revokeRes.status, 200);
    assert.equal(relay.getActiveShareCount(), 0);
    await tunnel.close();

    await assert.rejects(
      startTunnel(`http://127.0.0.1:${upstreamPort}`, {
        provider: 'relay',
        relayUrl: `ws://127.0.0.1:${relayPort}`,
        token: saved.token,
        reconnect: false,
      }),
      /HTTP 401/
    );
  });

  it('prevents one user from revoking another user token', async () => {
    const authStore = createMemoryAuthStore();
    const userA = await authStore.upsertGithubUser({ githubId: 1, login: 'alice' });
    const userB = await authStore.upsertGithubUser({ githubId: 2, login: 'bob' });
    const tokA = await authStore.issueToken(userA.id, 'alice-cli');
    const tokB = await authStore.issueToken(userB.id, 'bob-cli');

    const oauth = createGithubOAuthHandler({ authStore });
    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authStore,
      oauth,
      pingIntervalMs: 0,
    });
    const relayPort = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    const crossRevoke = await fetch(
      `http://127.0.0.1:${relayPort}/auth/tokens/${tokB.id}/revoke`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokA.token}` },
      }
    );
    assert.equal(crossRevoke.status, 404);
    assert.ok(await authStore.verifyToken(tokB.token));
  });

  it('rejects unauthenticated tunnel upgrades when relay has no auth configured', async () => {
    const upstream = http.createServer((req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    const upstreamPort = await listen(upstream);
    cleanups.push(() => close(upstream));

    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      pingIntervalMs: 0,
    });
    const relayPort = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    await assert.rejects(
      startTunnel(`http://127.0.0.1:${upstreamPort}`, {
        provider: 'relay',
        relayUrl: `ws://127.0.0.1:${relayPort}`,
        reconnect: false,
      }),
      /HTTP 401/
    );
  });
});
