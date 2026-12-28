import assert from 'node:assert/strict';
import http from 'node:http';
import { afterEach, describe, it } from 'node:test';
import { REPORT_PATH, createAbuseControls } from '../src/relay/abuse.js';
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

function relayHttp(relayPort, host, { method = 'GET', path = '/', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: relayPort,
        path,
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
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

describe('abuse controls', () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it('never records request bodies or credentials in audit log entries', () => {
    const abuse = createAbuseControls();
    const entry = abuse.recordAudit({
      action: 'http_request',
      shareId: 's1',
      slug: 'abc',
      ip: '198.51.100.1',
      status: 200,
      bytes: 123,
      body: 'TOP_SECRET_BODY',
      rawBody: 'SECRET',
      password: 'pw',
      cookie: 'session=secret',
      authorization: 'Bearer secret',
      headers: { cookie: 'x' },
    });

    assert.equal(entry.action, 'http_request');
    assert.equal(entry.shareId, 's1');
    assert.equal(entry.bytes, 123);
    const serialized = JSON.stringify(abuse.getAuditLog());
    assert.doesNotMatch(serialized, /TOP_SECRET_BODY|SECRET|password|cookie|authorization|Bearer/i);
  });

  it('enforces rate limits, bandwidth quotas, abuse reports, and admin suspend', async () => {
    const upstream = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('ok');
      });
    });
    const upstreamPort = await listen(upstream);
    cleanups.push(() => close(upstream));

    let clock = 1_000_000;
    const abuse = createAbuseControls({
      adminToken: 'admin-secret',
      maxRequestsPerWindow: 2,
      windowMs: 60_000,
      maxBytesPerShare: 200,
      now: () => clock,
    });

    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authToken: 'cli-token',
      abuse,
      pingIntervalMs: 0,
    });
    const relayPort = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    const tunnel = await startTunnel(`http://127.0.0.1:${upstreamPort}`, {
      provider: 'relay',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      token: 'cli-token',
      reconnect: false,
    });
    cleanups.push(() => tunnel.close());
    const host = new URL(tunnel.url).host;

    // Rate limit: 2 allowed, 3rd returns 429 with Retry-After.
    assert.equal((await relayHttp(relayPort, host, { path: '/1' })).status, 200);
    assert.equal((await relayHttp(relayPort, host, { path: '/2' })).status, 200);
    const limited = await relayHttp(relayPort, host, { path: '/3' });
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers['retry-after']) >= 1);

    // Advance window -> rate limit resets; exceed bandwidth quota (200 bytes).
    clock += 60_000;
    const overQuota = await relayHttp(relayPort, host, {
      method: 'POST',
      path: '/big',
      body: 'X'.repeat(500),
      headers: { 'content-length': 500 },
    });
    assert.equal(overQuota.status, 429);

    // Report endpoint validates input and stores report without proxying upstream.
    const badReport = await relayHttp(relayPort, host, {
      method: 'POST',
      path: REPORT_PATH,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ reason: '' }),
    });
    assert.equal(badReport.status, 400);

    const goodReport = await relayHttp(relayPort, host, {
      method: 'POST',
      path: REPORT_PATH,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ reason: 'Phishing page' }),
    });
    assert.equal(goodReport.status, 201);

    // Admin endpoints require adminToken.
    assert.equal(
      (await relayHttp(relayPort, `127.0.0.1:${relayPort}`, { path: '/admin/reports' })).status,
      401
    );

    const reportsRes = await relayHttp(relayPort, `127.0.0.1:${relayPort}`, {
      path: '/admin/reports',
      headers: { Authorization: 'Bearer admin-secret' },
    });
    assert.equal(reportsRes.status, 200);
    assert.equal(JSON.parse(reportsRes.text).reports.length, 1);
    assert.equal(JSON.parse(reportsRes.text).reports[0].reason, 'Phishing page');

    // Admin suspend kills live tunnel and returns 403 for future requests.
    const suspendRes = await relayHttp(relayPort, `127.0.0.1:${relayPort}`, {
      method: 'POST',
      path: `/admin/shares/${tunnel.shareId}/suspend`,
      headers: {
        Authorization: 'Bearer admin-secret',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ reason: 'confirmed_phishing' }),
    });
    assert.equal(suspendRes.status, 200);
    assert.equal(relay.getActiveShareCount(), 0);

    const afterSuspend = await relayHttp(relayPort, host, { path: '/after' });
    assert.equal(afterSuspend.status, 403);

    // Audit log captured key actions and NEVER captured the 500-byte POST body.
    const auditRes = await relayHttp(relayPort, `127.0.0.1:${relayPort}`, {
      path: '/admin/audit',
      headers: { Authorization: 'Bearer admin-secret' },
    });
    assert.equal(auditRes.status, 200);
    const actions = JSON.parse(auditRes.text).entries.map((e) => e.action);
    assert.ok(actions.includes('rate_limited'));
    assert.ok(actions.includes('quota_exceeded'));
    assert.ok(actions.includes('share_reported'));
    assert.ok(actions.includes('share_suspended'));
    assert.doesNotMatch(auditRes.text, /XXXXXXXX/);
  });
});
