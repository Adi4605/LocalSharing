import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { LOGIN_PATH } from '../src/auth.js';
import { startShare } from '../src/cli.js';
import { createCommentsStore } from '../src/comments.js';
import { createDashboardServer } from '../src/dashboard.js';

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

describe('local comments dashboard', () => {
  let tmpDir;
  let commentsFile;
  let store;
  let dashboard;
  let dashboardPort;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-dash-'));
    commentsFile = path.join(tmpDir, 'comments.json');
    store = createCommentsStore(commentsFile, { now: () => '2026-12-28T07:30:00.000Z' });
    dashboard = createDashboardServer(store);
    dashboardPort = await listen(dashboard);
  });

  afterEach(async () => {
    await close(dashboard);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('serves CSP-protected text-only dashboard UI', async () => {
    const htmlRes = await fetch(`http://127.0.0.1:${dashboardPort}/`);
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get('content-security-policy'), /script-src 'self'/);
    const html = await htmlRes.text();
    assert.match(html, /<script src="\/dashboard\.js" defer><\/script>/);

    const jsRes = await fetch(`http://127.0.0.1:${dashboardPort}/dashboard.js`);
    assert.equal(jsRes.status, 200);
    const js = await jsRes.text();
    assert.match(js, /\.textContent\s*=/);
    assert.doesNotMatch(js, /innerHTML|outerHTML|document\.write/);
  });

  it('lists, resolves, reopens, and deletes comments on disk', async () => {
    const created = await store.add({ page: '/home', selector: '#hero', text: '<b>Make bolder</b>' });
    const id = created.body.id;

    const listRes = await fetch(`http://127.0.0.1:${dashboardPort}/api/comments`);
    assert.equal(listRes.status, 200);
    const items = await listRes.json();
    assert.equal(items.length, 1);
    assert.equal(items[0].resolved, false);

    const resolveRes = await fetch(`http://127.0.0.1:${dashboardPort}/api/comments/${id}/resolve`, {
      method: 'POST',
    });
    assert.equal(resolveRes.status, 200);
    assert.equal((await resolveRes.json()).resolved, true);
    assert.equal(JSON.parse(fs.readFileSync(commentsFile, 'utf8'))[0].resolved, true);

    const reopenRes = await fetch(`http://127.0.0.1:${dashboardPort}/api/comments/${id}/resolve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ resolved: false }),
    });
    assert.equal(reopenRes.status, 200);
    assert.equal((await reopenRes.json()).resolved, false);

    const deleteRes = await fetch(`http://127.0.0.1:${dashboardPort}/api/comments/${id}`, {
      method: 'DELETE',
    });
    assert.equal(deleteRes.status, 200);
    assert.deepEqual(JSON.parse(fs.readFileSync(commentsFile, 'utf8')), []);

    const missingResolve = await fetch(`http://127.0.0.1:${dashboardPort}/api/comments/missing/resolve`, {
      method: 'POST',
    });
    assert.equal(missingResolve.status, 404);

    const missingDelete = await fetch(`http://127.0.0.1:${dashboardPort}/api/comments/missing`, {
      method: 'DELETE',
    });
    assert.equal(missingDelete.status, 404);
  });

  it('binds dashboard to 127.0.0.1 on a separate non-tunneled port and shuts down cleanly', async () => {
    const upstream = http.createServer((req, res) => {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('upstream 404');
    });
    const upstreamPort = await listen(upstream);

    let tunneledUrl = null;
    const session = await startShare(upstreamPort, {
      commentsFile,
      startTunnel: async (localUrl) => {
        tunneledUrl = localUrl;
        return {
          url: 'https://dash-check.trycloudflare.com',
          close: async () => {},
        };
      },
    });

    try {
      const proxyAddr = session.server.address();
      const dashAddr = session.dashboard.address();
      assert.equal(dashAddr.address, '127.0.0.1');
      assert.notEqual(dashAddr.port, proxyAddr.port);
      assert.equal(tunneledUrl, session.proxyUrl);
      assert.notEqual(tunneledUrl, session.dashboardUrl);

      const login = await fetch(`${session.proxyUrl}${LOGIN_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: session.password }),
      });
      const cookie = login.headers.get('set-cookie').split(';')[0];

      const save = await fetch(`${session.proxyUrl}/__share/comments`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', Cookie: cookie },
        body: JSON.stringify({ page: '/', selector: 'h1', text: 'check' }),
      });
      const saved = await save.json();

      // Dashboard mutation routes are NOT exposed on the tunneled proxy.
      const proxyDelete = await fetch(`${session.proxyUrl}/api/comments/${saved.id}`, {
        method: 'DELETE',
        headers: { Cookie: cookie },
      });
      assert.equal(proxyDelete.status, 404);

      const dashList = await fetch(`${session.dashboardUrl}/api/comments`);
      assert.equal((await dashList.json()).length, 1);

      await session.close();
      await assert.rejects(fetch(`${session.dashboardUrl}/api/comments`));
    } finally {
      await session.close();
      await close(upstream);
    }
  });
});
