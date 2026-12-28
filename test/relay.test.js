import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { LOGIN_PATH } from '../src/auth.js';
import { parseArgs, startShare } from '../src/cli.js';
import {
  FRAME_DATA_RES,
  decodeBinaryFrame,
  encodeBinaryFrame,
  extractSubdomain,
  generateSlug,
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

function makeWsFrame(text, { masked = false } = {}) {
  const payload = Buffer.from(text, 'utf8');
  if (!masked) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const mask = crypto.randomBytes(4);
  const maskedPayload = Buffer.from(payload);
  for (let i = 0; i < maskedPayload.length; i += 1) {
    maskedPayload[i] ^= mask[i & 3];
  }
  return Buffer.concat([Buffer.from([0x81, 0x80 | payload.length]), mask, maskedPayload]);
}

function parseWsFrame(buffer) {
  if (buffer.length < 2) return null;
  const isMasked = (buffer[1] & 0x80) !== 0;
  const length = buffer[1] & 0x7f;
  const headerSize = 2 + (isMasked ? 4 : 0);
  if (buffer.length < headerSize + length) return null;
  const data = Buffer.from(buffer.subarray(headerSize, headerSize + length));
  if (isMasked) {
    const mask = buffer.subarray(2, 6);
    for (let i = 0; i < data.length; i += 1) data[i] ^= mask[i & 3];
  }
  return { text: data.toString('utf8'), bytesConsumed: headerSize + length };
}

function relayHttp(relayPort, host, { method = 'GET', path: reqPath = '/', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: relayPort,
        path: reqPath,
        method,
        headers: { Host: host, ...headers },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
      }
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function createSampleApp() {
  const server = http.createServer((req, res) => {
    if (req.url === '/slow') {
      return; // Intentionally hang to test disconnect handling.
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const payload = Buffer.concat(chunks);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          method: req.method,
          url: req.url,
          host: req.headers.host,
          bytes: payload.length,
          sha256: crypto.createHash('sha256').update(payload).digest('hex'),
        })
      );
    });
  });

  server.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    const accept = crypto.createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        `X-Upstream-Host: ${req.headers.host}`,
        '',
        '',
      ].join('\r\n')
    );

    let buffer = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      const frame = parseWsFrame(buffer);
      if (frame) {
        buffer = buffer.subarray(frame.bytesConsumed);
        socket.write(makeWsFrame(`relay-echo:${frame.text}`));
      }
    });
    socket.on('end', () => socket.end());
  });

  return server;
}

describe('custom WebSocket relay', () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it('handles slugs, subdomain extraction, binary framing, and CLI relay flags', () => {
    const slug = generateSlug();
    assert.match(slug, /^[a-z2-7]{16}$/);
    assert.equal(extractSubdomain(`${slug}.share.local:8080`, 'share.local'), slug);
    assert.equal(extractSubdomain('share.local', 'share.local'), null);
    assert.equal(extractSubdomain('relay.share.local', 'share.local'), null);
    assert.equal(extractSubdomain('a.b.share.local', 'share.local'), null);
    assert.equal(extractSubdomain('abc.evil.com', 'share.local'), null);

    const frame = encodeBinaryFrame(FRAME_DATA_RES, 42, Buffer.from('hello'));
    const decoded = decodeBinaryFrame(frame);
    assert.equal(decoded.type, FRAME_DATA_RES);
    assert.equal(decoded.streamId, 42);
    assert.equal(decoded.payload.toString('utf8'), 'hello');
    assert.equal(decodeBinaryFrame(Buffer.from([1, 2])), null);

    const parsed = parseArgs(['3000', '--relay', 'ws://127.0.0.1:9000', '--relay-token=tok']);
    assert.equal(parsed.relayUrl, 'ws://127.0.0.1:9000');
    assert.equal(parsed.relayToken, 'tok');
  });

  it('streams HTTP (multi-chunk) and WebSockets through relay with random subdomains and auth', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-relay-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const upstream = createSampleApp();
    const upstreamPort = await listen(upstream);
    cleanups.push(() => close(upstream));

    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authToken: 'secret-token',
    });
    const relayPort = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    // Rejects invalid tunnel bearer token.
    await assert.rejects(
      startTunnel(`http://127.0.0.1:${upstreamPort}`, {
        provider: 'relay',
        relayUrl: `ws://127.0.0.1:${relayPort}`,
        token: 'wrong',
        reconnect: false,
      }),
      /HTTP 401/
    );

    const sessionA = await startShare(upstreamPort, {
      commentsFile: path.join(tmpDir, 'a.json'),
      password: 'pw-a',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      relayToken: 'secret-token',
      tunnelOptions: { reconnect: false },
    });
    cleanups.push(() => sessionA.close());

    const sessionB = await startShare(upstreamPort, {
      commentsFile: path.join(tmpDir, 'b.json'),
      password: 'pw-b',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      relayToken: 'secret-token',
      tunnelOptions: { reconnect: false },
    });
    cleanups.push(() => sessionB.close());

    const hostA = new URL(sessionA.tunnelUrl).host;
    const hostB = new URL(sessionB.tunnelUrl).host;
    assert.notEqual(hostA, hostB);
    assert.equal(relay.getActiveShareCount(), 2);

    // Invalid/non-share host returns 404; unconnected slug returns 502.
    const invalidHost = await relayHttp(relayPort, `evil.com:${relayPort}`);
    assert.equal(invalidHost.status, 404);
    const missing = await relayHttp(relayPort, `doesnotexist.share.local:${relayPort}`);
    assert.equal(missing.status, 502);

    // Unauthenticated request returns 401.
    const unauth = await relayHttp(relayPort, hostA, { path: '/hello' });
    assert.equal(unauth.status, 401);

    // Login over relay.
    const login = await relayHttp(relayPort, hostA, {
      method: 'POST',
      path: LOGIN_PATH,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: 'pw-a' }),
    });
    assert.equal(login.status, 200);
    const cookie = login.headers['set-cookie'][0].split(';')[0];

    // Large POST (> 64KB chunk size) streams cleanly across multiple binary frames.
    const bigBody = crypto.randomBytes(150 * 1024);
    const expectedHash = crypto.createHash('sha256').update(bigBody).digest('hex');
    const postRes = await relayHttp(relayPort, hostA, {
      method: 'POST',
      path: '/upload',
      headers: {
        Cookie: cookie,
        'content-type': 'application/octet-stream',
        'content-length': bigBody.length,
      },
      body: bigBody,
    });
    assert.equal(postRes.status, 200);
    const parsed = JSON.parse(postRes.body.toString('utf8'));
    assert.equal(parsed.bytes, bigBody.length);
    assert.equal(parsed.sha256, expectedHash);
    assert.equal(parsed.host, `127.0.0.1:${upstreamPort}`);

    // WebSocket rejected without session cookie.
    const wsUnauth = await new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      const socket = net.connect(relayPort, '127.0.0.1', () => {
        socket.write(
          [
            'GET /ws HTTP/1.1',
            `Host: ${hostA}`,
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
      socket.on('end', () => resolve(data));
      socket.on('error', reject);
    });
    assert.match(wsUnauth, /^HTTP\/1\.1 401/i);

    // Authenticated WebSocket streams frames end-to-end through relay.
    const wsResult = await new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      const socket = net.connect(relayPort, '127.0.0.1', () => {
        socket.write(
          [
            'GET /ws HTTP/1.1',
            `Host: ${hostA}`,
            'Upgrade: websocket',
            'Connection: Upgrade',
            `Cookie: ${cookie}`,
            `Sec-WebSocket-Key: ${key}`,
            'Sec-WebSocket-Version: 13',
            '',
            '',
          ].join('\r\n')
        );
      });
      let buffer = Buffer.alloc(0);
      let headerText = null;
      socket.on('data', (c) => {
        buffer = Buffer.concat([buffer, c]);
        if (!headerText) {
          const endIdx = buffer.indexOf('\r\n\r\n');
          if (endIdx === -1) return;
          headerText = buffer.subarray(0, endIdx).toString('utf8');
          buffer = buffer.subarray(endIdx + 4);
          socket.write(makeWsFrame('hello-relay', { masked: true }));
        }
        const frame = parseWsFrame(buffer);
        if (frame) {
          socket.end();
          resolve({ headerText, reply: frame.text });
        }
      });
      socket.on('error', reject);
    });
    assert.match(wsResult.headerText, /^HTTP\/1\.1 101/i);
    assert.match(wsResult.headerText, new RegExp(`X-Upstream-Host: 127\\.0\\.0\\.1:${upstreamPort}`, 'i'));
    assert.equal(wsResult.reply, 'relay-echo:hello-relay');
  });

  it('handles disconnects, size limits, stream caps, and revocation cleanly', async () => {
    const upstream = createSampleApp();
    const upstreamPort = await listen(upstream);
    cleanups.push(() => close(upstream));

    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authToken: 'test-token',
      maxFrameBytes: 4096,
      maxStreamsPerShare: 1,
      pingIntervalMs: 0,
    });
    const relayPort = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    const tunnel = await startTunnel(`http://127.0.0.1:${upstreamPort}`, {
      provider: 'relay',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      token: 'test-token',
      reconnect: false,
    });
    const host = new URL(tunnel.url).host;

    // Start one hanging request to fill maxStreamsPerShare = 1.
    const slowReqPromise = relayHttp(relayPort, host, { path: '/slow' });
    await new Promise((r) => setTimeout(r, 80));

    // Second concurrent request hits 503.
    const capped = await relayHttp(relayPort, host, { path: '/ok' });
    assert.equal(capped.status, 503);

    // Disconnecting tunnel fails in-flight request with 502 instead of hanging.
    await tunnel.close();
    const slowRes = await slowReqPromise;
    assert.equal(slowRes.status, 502);

    // Share is offline after disconnect.
    const offline = await relayHttp(relayPort, host, { path: '/ok' });
    assert.equal(offline.status, 502);

    // Oversized frame closes tunnel with 1009.
    const rawWs = await connectWebSocket(`ws://127.0.0.1:${relayPort}/_tunnel`, {
      headers: { Authorization: 'Bearer test-token' },
      maxFrameBytes: 100_000,
    });
    const registered = await new Promise((resolve) => {
      rawWs.once('text', (t) => resolve(JSON.parse(t)));
      rawWs.sendText(JSON.stringify({ type: 'register' }));
    });
    assert.equal(registered.type, 'registered');

    const closeCode = await new Promise((resolve) => {
      rawWs.once('close', (code) => resolve(code));
      rawWs.sendBinary(Buffer.alloc(10_000, 0x41));
    });
    assert.equal(closeCode, 1009);

    // Revocation terminates tunnel and returns 502.
    const tunnel2 = await startTunnel(`http://127.0.0.1:${upstreamPort}`, {
      provider: 'relay',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      token: 'test-token',
      reconnect: false,
    });
    const host2 = new URL(tunnel2.url).host;
    assert.equal(relay.revokeShare(tunnel2.shareId, 'host_revoked'), true);
    const afterRevoke = await relayHttp(relayPort, host2, { path: '/ok' });
    assert.equal(afterRevoke.status, 502);
    await tunnel2.close();
  });
});
