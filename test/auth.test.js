import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { LOGIN_PATH, SESSION_COOKIE, createAuth, parseDuration, stripCookie } from '../src/auth.js';
import { parseArgs, startShare } from '../src/cli.js';
import { createProxyServer } from '../src/proxy.js';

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

function sendWsUpgrade(port, headers = {}) {
  const key = crypto.randomBytes(16).toString('base64');
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => {
      const lines = [
        'GET /ws HTTP/1.1',
        'Host: public.example.com',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
        ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
        '',
        '',
      ];
      socket.write(lines.join('\r\n'));
    });

    let data = '';
    socket.on('data', (chunk) => {
      data += chunk.toString('utf8');
      if (data.includes('\r\n\r\n')) {
        socket.end();
        resolve(data);
      }
    });
    socket.on('end', () => resolve(data));
    socket.on('error', reject);
  });
}

describe('auth and expiration', () => {
  let upstream;
  let upstreamPort;
  let proxy;
  let proxyPort;
  let clock;
  let auth;

  beforeEach(async () => {
    clock = 1_000_000;
    upstream = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          url: req.url,
          cookie: req.headers.cookie ?? null,
        })
      );
    });
    upstream.on('upgrade', (req, socket) => {
      const key = req.headers['sec-websocket-key'];
      const accept = crypto.createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');
      socket.write(
        [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Accept: ${accept}`,
          `X-Upstream-Cookie: ${req.headers.cookie ?? ''}`,
          '',
          '',
        ].join('\r\n')
      );
      socket.on('end', () => socket.end());
    });
    upstreamPort = await listen(upstream);
    auth = createAuth({
      password: 'secret-password',
      expires: '2h',
      maxAttempts: 3,
      windowMs: 60_000,
      now: () => clock,
    });
    proxy = createProxyServer(upstreamPort, { auth });
    proxyPort = await listen(proxy);
  });

  afterEach(async () => {
    await close(proxy);
    await close(upstream);
  });

  it('generates a random password and defaults expires to 2h', () => {
    const generated = createAuth({ now: () => 5000 });
    assert.ok(generated.password.length >= 16);
    assert.equal(generated.expiresAt, 5000 + 2 * 60 * 60 * 1000);
    assert.throws(() => createAuth({ password: '' }), /non-empty/);
    assert.throws(() => parseDuration('2x'), /Invalid duration/);
    assert.equal(stripCookie(`a=1; ${SESSION_COOKIE}=xyz; b=2`, SESSION_COOKIE), 'a=1; b=2');
  });

  it('parses CLI flags with defaults and validates errors', () => {
    assert.deepEqual(parseArgs(['3000']), {
      port: 3000,
      expires: '2h',
      password: undefined,
      relayUrl: undefined,
      relayToken: undefined,
    });
    assert.deepEqual(parseArgs(['3000', '--expires', '30m', '--password=pw']), {
      port: 3000,
      expires: '30m',
      password: 'pw',
      relayUrl: undefined,
      relayToken: undefined,
    });
    assert.match(parseArgs(['3000', '--unknown']).error, /Unknown option/);
    assert.match(parseArgs(['3000', '--expires']).error, /Missing value/);
  });

  it('rejects unauthenticated HTTP requests and WebSocket upgrades with 401', async () => {
    const httpRes = await fetch(`http://127.0.0.1:${proxyPort}/private`);
    assert.equal(httpRes.status, 401);
    const html = await httpRes.text();
    assert.match(html, /Enter password to continue/);

    const wsRes = await sendWsUpgrade(proxyPort);
    assert.match(wsRes, /^HTTP\/1\.1 401 Unauthorized/i);
  });

  it('allows HTTP and WebSocket after login and strips session cookie upstream', async () => {
    const badLogin = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: 'wrong' }),
    });
    assert.equal(badLogin.status, 401);

    const loginRes = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: 'secret-password' }),
    });
    assert.equal(loginRes.status, 200);
    const setCookie = loginRes.headers.get('set-cookie');
    assert.ok(setCookie);
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Lax/i);
    const sessionPair = setCookie.split(';')[0];

    const httpRes = await fetch(`http://127.0.0.1:${proxyPort}/app`, {
      headers: { Cookie: `app=1; ${sessionPair}` },
    });
    assert.equal(httpRes.status, 200);
    const body = await httpRes.json();
    assert.equal(body.url, '/app');
    assert.equal(body.cookie, 'app=1');

    const wsRes = await sendWsUpgrade(proxyPort, { Cookie: `app=1; ${sessionPair}` });
    assert.match(wsRes, /^HTTP\/1\.1 101 Switching Protocols/i);
    assert.match(wsRes, /X-Upstream-Cookie: app=1/i);
  });

  it('rate-limits repeated failed logins per client IP and resets after window', async () => {
    for (let i = 0; i < 3; i += 1) {
      const res = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
        body: JSON.stringify({ password: 'bad' }),
      });
      assert.equal(res.status, 401);
    }

    const blocked = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body: JSON.stringify({ password: 'secret-password' }),
    });
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers.get('retry-after')) >= 1);

    const otherClient = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.20' },
      body: JSON.stringify({ password: 'secret-password' }),
    });
    assert.equal(otherClient.status, 200);

    clock += 60_000;
    const afterWindow = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body: JSON.stringify({ password: 'secret-password' }),
    });
    assert.equal(afterWindow.status, 200);
  });

  it('rejects HTTP, login, and WebSocket requests with 410 once expired', async () => {
    const loginRes = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: 'secret-password' }),
    });
    const sessionPair = loginRes.headers.get('set-cookie').split(';')[0];

    clock += 2 * 60 * 60 * 1000;

    const httpRes = await fetch(`http://127.0.0.1:${proxyPort}/app`, {
      headers: { Cookie: sessionPair },
    });
    assert.equal(httpRes.status, 410);

    const reloginRes = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: 'secret-password' }),
    });
    assert.equal(reloginRes.status, 410);

    const wsRes = await sendWsUpgrade(proxyPort, { Cookie: sessionPair });
    assert.match(wsRes, /^HTTP\/1\.1 410 Gone/i);
  });

  it('startShare requires auth by default and returns generated password', async () => {
    const session = await startShare(upstreamPort, {
      startTunnel: async () => ({
        url: 'https://auth-share.trycloudflare.com',
        close: async () => {},
      }),
    });

    try {
      assert.ok(session.password.length >= 16);
      assert.ok(session.expiresAt > Date.now());
      const unauth = await fetch(`${session.proxyUrl}/`);
      assert.equal(unauth.status, 401);
    } finally {
      await session.close();
    }
  });
});
