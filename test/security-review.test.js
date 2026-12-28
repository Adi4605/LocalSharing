import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { afterEach, describe, it } from 'node:test';
import { createAbuseControls } from '../src/relay/abuse.js';
import { createMemoryAuthStore } from '../src/relay/auth-store.js';
import { createMemoryBillingStore } from '../src/billing/plans.js';
import {
  isSafeHeaderValue,
  isSafeHttpPath,
  isValidHeaderName,
  isValidHttpMethod,
} from '../src/relay/protocol.js';
import { createRelayServer } from '../src/relay/server.js';
import { connectWebSocket } from '../src/relay/ws.js';
import { startTunnel } from '../src/tunnel.js';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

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

describe('step 16 security review regressions', () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it('validates HTTP methods, paths, header names, and values against CRLF/smuggling', () => {
    assert.equal(isValidHttpMethod('GET'), true);
    assert.equal(isValidHttpMethod('GET\r\nEvil: 1'), false);
    assert.equal(isSafeHttpPath('/ok?a=1'), true);
    assert.equal(isSafeHttpPath('http://evil.com'), false);
    assert.equal(isSafeHttpPath('/ok\r\nHost: evil'), false);
    assert.equal(isValidHeaderName('X-Custom-Header'), true);
    assert.equal(isValidHeaderName('X-Bad: Header'), false);
    assert.equal(isSafeHeaderValue('ok'), true);
    assert.equal(isSafeHeaderValue('ok\r\nSet-Cookie: evil=1'), false);
    assert.equal(isSafeHeaderValue('ok\0bad'), false);
  });

  it('blocks cross-user tunnel hijacking even with a leaked reconnectToken', async () => {
    const authStore = createMemoryAuthStore();
    const alice = await authStore.upsertGithubUser({ githubId: 11, login: 'alice' });
    const bob = await authStore.upsertGithubUser({ githubId: 22, login: 'bob' });
    const aliceTok = await authStore.issueToken(alice.id);
    const bobTok = await authStore.issueToken(bob.id);

    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authStore,
      pingIntervalMs: 0,
    });
    const port = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    const aliceWs = await connectWebSocket(`ws://127.0.0.1:${port}/_tunnel`, {
      headers: { Authorization: `Bearer ${aliceTok.token}` },
    });
    cleanups.push(() => aliceWs.close(1000));

    const aliceReg = await new Promise((resolve) => {
      aliceWs.once('text', (t) => resolve(JSON.parse(t)));
      aliceWs.sendText(JSON.stringify({ type: 'register' }));
    });
    assert.equal(aliceReg.type, 'registered');

    // Bob attempts to hijack Alice's share using Alice's exact shareId + reconnectToken.
    const bobWs = await connectWebSocket(`ws://127.0.0.1:${port}/_tunnel`, {
      headers: { Authorization: `Bearer ${bobTok.token}` },
    });
    const bobClose = await new Promise((resolve) => {
      bobWs.once('close', (code) => resolve(code));
      bobWs.sendText(
        JSON.stringify({
          type: 'register',
          shareId: aliceReg.shareId,
          reconnectToken: aliceReg.reconnectToken,
        })
      );
    });
    assert.equal(bobClose, 1008);
    assert.equal(relay.getActiveShareCount(), 1);
    assert.equal(aliceWs.isOpen, true);
  });

  it('prevents duplicate concurrent register frames from bypassing plan limits', async () => {
    const authStore = createMemoryAuthStore();
    const billingStore = createMemoryBillingStore();
    const alice = await authStore.upsertGithubUser({ githubId: 33, login: 'alice' });
    const aliceTok = await authStore.issueToken(alice.id);

    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authStore,
      billingStore,
      pingIntervalMs: 0,
    });
    const port = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    const ws = await connectWebSocket(`ws://127.0.0.1:${port}/_tunnel`, {
      headers: { Authorization: `Bearer ${aliceTok.token}` },
    });
    cleanups.push(() => ws.close(1000));

    const closed = new Promise((resolve) => {
      ws.once('close', (code) => resolve(code));
    });
    ws.sendText(JSON.stringify({ type: 'register' }));
    ws.sendText(JSON.stringify({ type: 'register' }));

    const code = await closed;
    assert.equal(code, 1002);
    assert.ok(relay.getActiveShareCount() <= 1);
  });

  it('strips CRLF header injection in ws_opened and isolates relay control routes from share subdomains', async () => {
    const upstream = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`upstream:${req.url}`);
    });
    const upstreamPort = await listen(upstream);
    cleanups.push(() => close(upstream));

    const abuse = createAbuseControls({ adminToken: 'adm' });
    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authToken: 'tok',
      abuse,
      pingIntervalMs: 0,
    });
    const port = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    // Share tunnel connected via startTunnel: /admin/reports on the share subdomain hits UPSTREAM, not relay admin.
    const tunnel = await startTunnel(`http://127.0.0.1:${upstreamPort}`, {
      provider: 'relay',
      relayUrl: `ws://127.0.0.1:${port}`,
      token: 'tok',
      reconnect: false,
    });
    cleanups.push(() => tunnel.close());

    const shareHost = new URL(tunnel.url).host;
    const subRes = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port,
          path: '/admin/reports',
          method: 'GET',
          headers: { Host: shareHost },
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(subRes.status, 200);
    assert.equal(subRes.text, 'upstream:/admin/reports');

    // Test CRLF stripping on ws_opened control frame from a malicious tunnel client.
    const rawTunnel = await connectWebSocket(`ws://127.0.0.1:${port}/_tunnel`, {
      headers: { Authorization: 'Bearer tok' },
    });
    cleanups.push(() => rawTunnel.close(1000));

    const reg = await new Promise((resolve) => {
      rawTunnel.once('text', (t) => resolve(JSON.parse(t)));
      rawTunnel.sendText(JSON.stringify({ type: 'register' }));
    });
    const rawHost = new URL(reg.url).host;

    rawTunnel.on('text', (t) => {
      const msg = JSON.parse(t);
      if (msg.type === 'ws_open') {
        const accept = crypto
          .createHash('sha1')
          .update(`${msg.headers['sec-websocket-key']}${WS_GUID}`)
          .digest('base64');
        rawTunnel.sendText(
          JSON.stringify({
            type: 'ws_opened',
            streamId: msg.streamId,
            status: 101,
            headers: {
              Upgrade: 'websocket',
              Connection: 'Upgrade',
              'Sec-WebSocket-Accept': accept,
              'X-Evil': 'ok\r\nX-Injected: pwned',
              'Bad\r\nName': 'val',
            },
          })
        );
      }
    });

    const rawWsRes = await new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      const socket = net.connect(port, '127.0.0.1', () => {
        socket.write(
          [
            'GET /ws HTTP/1.1',
            `Host: ${rawHost}`,
            'Upgrade: websocket',
            'Connection: Upgrade',
            `Sec-WebSocket-Key: ${key}`,
            'Sec-WebSocket-Version: 13',
            '',
            '',
          ].join('\r\n')
        );
      });
      let data = '';
      socket.on('data', (c) => {
        data += c.toString('utf8');
        if (data.includes('\r\n\r\n')) {
          socket.end();
          resolve(data);
        }
      });
      socket.on('error', reject);
    });
    assert.match(rawWsRes, /^HTTP\/1\.1 101/i);
    assert.doesNotMatch(rawWsRes, /X-Injected|pwned|Bad/i);
  });

  it('caps maxActiveTunnels with 503 and garbage-collects disconnected shares', async () => {
    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authToken: 'tok',
      maxActiveTunnels: 1,
      reconnectGraceMs: 60,
      pingIntervalMs: 0,
    });
    const port = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    const ws1 = await connectWebSocket(`ws://127.0.0.1:${port}/_tunnel`, {
      headers: { Authorization: 'Bearer tok' },
    });
    const reg1 = await new Promise((resolve) => {
      ws1.once('text', (t) => resolve(JSON.parse(t)));
      ws1.sendText(JSON.stringify({ type: 'register' }));
    });

    // Second tunnel exceeds maxActiveTunnels -> 503.
    await assert.rejects(
      connectWebSocket(`ws://127.0.0.1:${port}/_tunnel`, {
        headers: { Authorization: 'Bearer tok' },
      }),
      /HTTP 503/
    );

    // Close first tunnel and wait past reconnectGraceMs -> share evicted from sharesById.
    ws1.close(1000);
    await new Promise((r) => setTimeout(r, 120));

    const ws2 = await connectWebSocket(`ws://127.0.0.1:${port}/_tunnel`, {
      headers: { Authorization: 'Bearer tok' },
    });
    cleanups.push(() => ws2.close(1000));
    const reg2 = await new Promise((resolve) => {
      ws2.once('text', (t) => resolve(JSON.parse(t)));
      ws2.sendText(
        JSON.stringify({
          type: 'register',
          shareId: reg1.shareId,
          reconnectToken: reg1.reconnectToken,
        })
      );
    });
    // Old share was evicted, so a fresh slug/shareId is assigned instead of keeping stale state forever.
    assert.notEqual(reg2.shareId, reg1.shareId);
  });
});
