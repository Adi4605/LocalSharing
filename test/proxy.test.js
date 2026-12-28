import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { startShare } from '../src/cli.js';
import { createProxyServer } from '../src/proxy.js';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const CLI_PATH = fileURLToPath(new URL('../src/cli.js', import.meta.url));

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
    server.closeAllConnections?.();
  });
}

function makeWsFrame(text, { masked = false } = {}) {
  const payload = Buffer.from(text, 'utf8');
  if (payload.length >= 126) throw new Error('Test helper supports payloads < 126 bytes');
  if (!masked) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const mask = crypto.randomBytes(4);
  const maskedPayload = Buffer.from(payload);
  for (let i = 0; i < maskedPayload.length; i += 1) {
    maskedPayload[i] ^= mask[i % 4];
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
    for (let i = 0; i < data.length; i += 1) {
      data[i] ^= mask[i % 4];
    }
  }
  return {
    text: data.toString('utf8'),
    bytesConsumed: headerSize + length,
  };
}

function createSampleServer() {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          method: req.method,
          url: req.url,
          host: req.headers.host,
          custom: req.headers['x-custom'] ?? null,
          body: Buffer.concat(chunks).toString('utf8'),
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
        socket.write(makeWsFrame(`echo:${req.headers.host}:${frame.text}`));
      }
    });
    socket.on('end', () => socket.end());
  });

  return server;
}

describe('share reverse proxy', () => {
  let upstream;
  let upstreamPort;
  let proxy;
  let proxyPort;

  before(async () => {
    upstream = createSampleServer();
    upstreamPort = await listen(upstream);
    proxy = createProxyServer(upstreamPort);
    proxyPort = await listen(proxy);
  });

  after(async () => {
    await close(proxy);
    await close(upstream);
  });

  it('proxies HTTP GET and rewrites Host header', async () => {
    const res = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: proxyPort,
          path: '/hello?a=1',
          method: 'GET',
          headers: { Host: 'public.example.com' },
        },
        (response) => {
          const chunks = [];
          response.on('data', (chunk) => chunks.push(chunk));
          response.on('end', () => {
            resolve({
              status: response.statusCode,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
            });
          });
        }
      );
      req.on('error', reject);
      req.end();
    });

    assert.equal(res.status, 200);
    assert.equal(res.body.method, 'GET');
    assert.equal(res.body.url, '/hello?a=1');
    assert.equal(res.body.host, `127.0.0.1:${upstreamPort}`);
  });

  it('proxies HTTP POST body and custom headers', async () => {
    const payload = JSON.stringify({ note: 'hi' });
    const res = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: proxyPort,
          path: '/comment',
          method: 'POST',
          headers: {
            Host: 'client.example.org',
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(payload),
            'x-custom': 'ok',
          },
        },
        (response) => {
          const chunks = [];
          response.on('data', (chunk) => chunks.push(chunk));
          response.on('end', () => {
            resolve({
              status: response.statusCode,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
            });
          });
        }
      );
      req.on('error', reject);
      req.write(payload);
      req.end();
    });

    assert.equal(res.status, 200);
    assert.equal(res.body.method, 'POST');
    assert.equal(res.body.host, `127.0.0.1:${upstreamPort}`);
    assert.equal(res.body.custom, 'ok');
    assert.equal(res.body.body, payload);
  });

  it('proxies WebSocket upgrade, rewrites Host, and relays frames', async () => {
    const key = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto.createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');

    const { headers, reply } = await new Promise((resolve, reject) => {
      const socket = net.connect(proxyPort, '127.0.0.1', () => {
        socket.write(
          [
            'GET /ws?room=1 HTTP/1.1',
            'Host: public.example.com',
            'Upgrade: websocket',
            'Connection: Upgrade',
            `Sec-WebSocket-Key: ${key}`,
            'Sec-WebSocket-Version: 13',
            '',
            '',
          ].join('\r\n')
        );
      });

      let buffer = Buffer.alloc(0);
      let parsedHeaders = null;

      socket.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);
        if (!parsedHeaders) {
          const endIdx = buffer.indexOf('\r\n\r\n');
          if (endIdx === -1) return;
          parsedHeaders = buffer.subarray(0, endIdx).toString('utf8');
          buffer = buffer.subarray(endIdx + 4);
          socket.write(makeWsFrame('ping', { masked: true }));
        }
        const frame = parseWsFrame(buffer);
        if (frame) {
          socket.end();
          resolve({ headers: parsedHeaders, reply: frame.text });
        }
      });

      socket.on('error', reject);
    });

    assert.match(headers, /^HTTP\/1\.1 101 Switching Protocols/i);
    assert.match(headers, new RegExp(`Sec-WebSocket-Accept: ${expectedAccept.replace(/[+/=]/g, '\\$&')}`, 'i'));
    assert.match(headers, new RegExp(`X-Upstream-Host: 127\\.0\\.0\\.1:${upstreamPort}`, 'i'));
    assert.equal(reply, `echo:127.0.0.1:${upstreamPort}:ping`);
  });

  it('returns 502 when upstream is unavailable', async () => {
    const deadServer = http.createServer();
    const deadPort = await listen(deadServer);
    await close(deadServer);

    const deadProxy = createProxyServer(deadPort);
    const deadProxyPort = await listen(deadProxy);

    try {
      const httpStatus = await new Promise((resolve, reject) => {
        const req = http.get(`http://127.0.0.1:${deadProxyPort}/`, (res) => {
          res.resume();
          resolve(res.statusCode);
        });
        req.on('error', reject);
      });
      assert.equal(httpStatus, 502);

      const wsResponse = await new Promise((resolve, reject) => {
        const key = crypto.randomBytes(16).toString('base64');
        const socket = net.connect(deadProxyPort, '127.0.0.1', () => {
          socket.write(
            [
              'GET /ws HTTP/1.1',
              'Host: public.example.com',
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
        socket.on('data', (chunk) => {
          data += chunk.toString('utf8');
        });
        socket.on('end', () => resolve(data));
        socket.on('error', reject);
      });
      assert.match(wsResponse, /^HTTP\/1\.1 502 Bad Gateway/i);
    } finally {
      await close(deadProxy);
    }
  });

  it('runs CLI validation and startShare proxy end-to-end', async () => {
    const badExit = await new Promise((resolve) => {
      const child = spawn(process.execPath, [CLI_PATH, 'abc']);
      child.on('exit', resolve);
    });
    assert.equal(badExit, 1);

    let tunnelClosed = false;
    const session = await startShare(upstreamPort, {
      startTunnel: async (localUrl) => {
        assert.match(localUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
        return {
          url: 'https://demo-test.trycloudflare.com',
          close: async () => {
            tunnelClosed = true;
          },
        };
      },
    });

    try {
      assert.equal(session.tunnelUrl, 'https://demo-test.trycloudflare.com');
      const unauth = await fetch(`${session.proxyUrl}/cli-check`);
      assert.equal(unauth.status, 401);

      const login = await fetch(`${session.proxyUrl}/__share/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: session.password }),
      });
      assert.equal(login.status, 200);
      const cookie = login.headers.get('set-cookie').split(';')[0];

      const res = await fetch(`${session.proxyUrl}/cli-check`, { headers: { Cookie: cookie } });
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.url, '/cli-check');
      assert.equal(body.host, `127.0.0.1:${upstreamPort}`);
    } finally {
      await session.close();
    }
    assert.equal(tunnelClosed, true);
  });
});
