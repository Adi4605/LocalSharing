import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { LOGIN_PATH, createAuth } from '../src/auth.js';
import { createCommentsStore } from '../src/comments.js';
import { createDashboardServer } from '../src/dashboard.js';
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

function rawHttpRequest(port, rawRequest) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.write(rawRequest));
    let data = '';
    socket.on('data', (chunk) => {
      data += chunk.toString('utf8');
    });
    socket.on('end', () => resolve(data));
    socket.on('error', reject);
  });
}

describe('security hardening', () => {
  it('blocks DNS rebinding and cross-origin CSRF on the local dashboard', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-sec-'));
    const store = createCommentsStore(path.join(tmpDir, 'comments.json'));
    const dashboard = createDashboardServer(store);
    const port = await listen(dashboard);

    try {
      const created = await store.add({ page: '/', selector: 'h1', text: 'keep me' });
      const id = created.body.id;

      // DNS rebinding Host header rejected.
      const rebind = await rawHttpRequest(
        port,
        `GET /api/comments HTTP/1.1\r\nHost: evil.com:${port}\r\nConnection: close\r\n\r\n`
      );
      assert.match(rebind, /^HTTP\/1\.1 403 Forbidden/i);

      // Cross-origin POST rejected.
      const csrfOrigin = await fetch(`http://127.0.0.1:${port}/api/comments/${id}/resolve`, {
        method: 'POST',
        headers: { Origin: 'https://evil.example' },
      });
      assert.equal(csrfOrigin.status, 403);

      // Cross-site Sec-Fetch-Site DELETE rejected.
      const csrfFetchSite = await fetch(`http://127.0.0.1:${port}/api/comments/${id}`, {
        method: 'DELETE',
        headers: { 'Sec-Fetch-Site': 'cross-site' },
      });
      assert.equal(csrfFetchSite.status, 403);

      // Dashboard HTML sets clickjacking + nosniff protections.
      const htmlRes = await fetch(`http://127.0.0.1:${port}/`);
      assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
      assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
      assert.match(htmlRes.headers.get('content-security-policy'), /frame-ancestors 'none'/);

      // Comment remained untouched and open.
      const list = store.list();
      assert.equal(list.length, 1);
      assert.equal(list[0].resolved, false);
    } finally {
      await close(dashboard);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('prevents X-Forwarded-For spoofing bypass and enforces global login cap', async () => {
    const upstream = http.createServer((req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    const upstreamPort = await listen(upstream);
    const clock = 1_000_000;
    const auth = createAuth({
      password: 'correct',
      maxAttempts: 2,
      maxGlobalAttempts: 4,
      windowMs: 60_000,
      now: () => clock,
    });
    const proxy = createProxyServer(upstreamPort, { auth });
    const port = await listen(proxy);

    try {
      // Spoofing leftmost X-Forwarded-For keeps hitting the same last-hop IP limit.
      for (const fakeIp of ['1.1.1.1', '2.2.2.2']) {
        const res = await fetch(`http://127.0.0.1:${port}${LOGIN_PATH}`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-forwarded-for': `${fakeIp}, 198.51.100.5`,
          },
          body: JSON.stringify({ password: 'wrong' }),
        });
        assert.equal(res.status, 401);
        assert.equal(res.headers.get('cache-control'), 'no-store');
        assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      }

      const spoofBlocked = await fetch(`http://127.0.0.1:${port}${LOGIN_PATH}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-for': '9.9.9.9, 198.51.100.5',
        },
        body: JSON.stringify({ password: 'correct' }),
      });
      assert.equal(spoofBlocked.status, 429);

      // Even rotating different CF-Connecting-IP values hits the global cap (4 total).
      for (const cfIp of ['192.0.2.1', '192.0.2.2']) {
        const res = await fetch(`http://127.0.0.1:${port}${LOGIN_PATH}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'cf-connecting-ip': cfIp },
          body: JSON.stringify({ password: 'wrong' }),
        });
        assert.equal(res.status, 401);
      }

      const globalBlocked = await fetch(`http://127.0.0.1:${port}${LOGIN_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '192.0.2.3' },
        body: JSON.stringify({ password: 'correct' }),
      });
      assert.equal(globalBlocked.status, 429);
    } finally {
      await close(proxy);
      await close(upstream);
    }
  });

  it('closes already-open WebSockets when the share link expires', async () => {
    const upstream = http.createServer();
    upstream.on('upgrade', (req, socket) => {
      const key = req.headers['sec-websocket-key'];
      const accept = crypto.createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');
      socket.write(
        [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Accept: ${accept}`,
          '',
          '',
        ].join('\r\n')
      );
      socket.on('end', () => socket.end());
    });
    const upstreamPort = await listen(upstream);
    const auth = createAuth({ password: 'pw', expires: '350ms' });
    const proxy = createProxyServer(upstreamPort, { auth });
    const port = await listen(proxy);

    try {
      const login = await fetch(`http://127.0.0.1:${port}${LOGIN_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'pw' }),
      });
      const cookie = login.headers.get('set-cookie').split(';')[0];

      const key = crypto.randomBytes(16).toString('base64');
      const { handshake, closedAt } = await new Promise((resolve, reject) => {
        const started = Date.now();
        let buffer = '';
        let seenHandshake = false;
        const socket = net.connect(port, '127.0.0.1', () => {
          socket.write(
            [
              'GET /ws HTTP/1.1',
              'Host: public.example.com',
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
        socket.on('data', (chunk) => {
          buffer += chunk.toString('utf8');
          if (!seenHandshake && buffer.includes('\r\n\r\n')) {
            seenHandshake = true;
          }
        });
        socket.on('close', () => {
          resolve({ handshake: buffer, closedAt: Date.now() - started });
        });
        socket.on('error', reject);
      });

      assert.match(handshake, /^HTTP\/1\.1 101 Switching Protocols/i);
      assert.ok(closedAt < 2000, `Expected WS to close on expiry, took ${closedAt}ms`);
    } finally {
      await close(proxy);
      await close(upstream);
    }
  });

  it('rejects malformed URLs without crashing the proxy or dashboard', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-url-'));
    const store = createCommentsStore(path.join(tmpDir, 'comments.json'));
    const upstream = http.createServer((req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    const upstreamPort = await listen(upstream);
    const auth = createAuth({ password: 'pw' });
    const proxy = createProxyServer(upstreamPort, { auth, comments: store });
    const proxyPort = await listen(proxy);
    const dashboard = createDashboardServer(store);
    const dashPort = await listen(dashboard);

    try {
      const badProxy = await rawHttpRequest(
        proxyPort,
        'GET http://[invalid HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
      );
      assert.match(badProxy, /^HTTP\/1\.1 400 Bad Request/i);

      const badDash = await rawHttpRequest(
        dashPort,
        `GET http://[invalid HTTP/1.1\r\nHost: 127.0.0.1:${dashPort}\r\nConnection: close\r\n\r\n`
      );
      assert.match(badDash, /^HTTP\/1\.1 400 Bad Request/i);

      // Servers stay healthy after malformed requests.
      const healthy = await fetch(`http://127.0.0.1:${dashPort}/api/comments`);
      assert.equal(healthy.status, 200);
    } finally {
      await close(dashboard);
      await close(proxy);
      await close(upstream);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('streams oversized HTML uninjected without crashing', async () => {
    const bigHtml = `<html><body>${'x'.repeat(5 * 1024 * 1024 + 64)}</body></html>`;
    const upstream = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(bigHtml);
    });
    const upstreamPort = await listen(upstream);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-big-'));
    const store = createCommentsStore(path.join(tmpDir, 'comments.json'));
    const proxy = createProxyServer(upstreamPort, { comments: store });
    const port = await listen(proxy);

    try {
      const res = await fetch(`http://127.0.0.1:${port}/big`);
      assert.equal(res.status, 200);
      const body = await res.text();
      assert.equal(body.length, bigHtml.length);
      assert.doesNotMatch(body, /__share\/comment\.js/);
    } finally {
      await close(proxy);
      await close(upstream);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
