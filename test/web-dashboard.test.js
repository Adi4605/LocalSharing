import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { afterEach, describe, it } from 'node:test';
import { createMemoryAuthStore } from '../src/relay/auth-store.js';
import { createWebDashboardServer } from '../src/web-dashboard.js';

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

function hostHttp(port, host, { method = 'GET', path = '/', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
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

function createMockCommentsStore() {
  const shares = new Map();
  const comments = new Map();
  return {
    shares,
    comments,
    async listSharesForUser(userId) {
      return [...shares.values()].filter((s) => s.userId === userId);
    },
    async listCommentsForUser(userId) {
      return [...comments.values()].filter((c) => shares.get(c.shareId)?.userId === userId);
    },
    async revokeShareForUser(userId, shareId) {
      const s = shares.get(shareId);
      if (!s || s.userId !== userId) return null;
      s.status = 'revoked';
      return { ...s };
    },
    async setResolvedForUser(userId, commentId, resolved) {
      const c = comments.get(commentId);
      if (!c || shares.get(c.shareId)?.userId !== userId) {
        return { status: 404, body: { error: 'Comment not found' } };
      }
      c.resolved = Boolean(resolved);
      return { status: 200, body: { ...c } };
    },
    async removeForUser(userId, commentId) {
      const c = comments.get(commentId);
      if (!c || shares.get(c.shareId)?.userId !== userId) {
        return { status: 404, body: { error: 'Comment not found' } };
      }
      comments.delete(commentId);
      return { status: 200, body: { ok: true, id: commentId } };
    },
  };
}

describe('hosted web dashboard (separate domain)', () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it('rejects running on the bare share domain', () => {
    const authStore = createMemoryAuthStore();
    const commentsStore = createMockCommentsStore();
    assert.throws(
      () =>
        createWebDashboardServer({
          appOrigin: 'https://share.example.com',
          baseDomain: 'share.example.com',
          authStore,
          commentsStore,
        }),
      /separate/
    );
  });

  it('enforces domain isolation, strict CSP, text-only rendering, CSRF, and owner actions', async () => {
    const authStore = createMemoryAuthStore();
    const commentsStore = createMockCommentsStore();
    const alice = await authStore.upsertGithubUser({ githubId: 1, login: 'alice' });
    const bob = await authStore.upsertGithubUser({ githubId: 2, login: 'bob' });
    const aliceTok = await authStore.issueToken(alice.id);

    commentsStore.shares.set('s1', {
      id: 's1',
      userId: alice.id,
      slug: 'aliceslug0000001',
      project: 'client-site',
      status: 'active',
      expiresAt: '2026-12-28T12:00:00.000Z',
    });
    commentsStore.shares.set('s2', {
      id: 's2',
      userId: bob.id,
      slug: 'bobslug000000002',
      project: 'bob-site',
      status: 'active',
      expiresAt: '2026-12-28T12:00:00.000Z',
    });
    commentsStore.comments.set('c1', {
      id: 'c1',
      shareId: 's1',
      page: '/',
      selector: '#hero',
      text: '<img src=x onerror=alert(1)>',
      resolved: false,
      time: '2026-12-28T09:00:00.000Z',
    });
    commentsStore.comments.set('c2', {
      id: 'c2',
      shareId: 's2',
      page: '/',
      selector: '#secret',
      text: 'Bob private note',
      resolved: false,
      time: '2026-12-28T09:00:00.000Z',
    });

    const revoked = [];
    const server = createWebDashboardServer({
      appOrigin: 'https://app.share.example.com',
      baseDomain: 'share.example.com',
      authStore,
      commentsStore,
      getLiveShareSlugs: () => new Set(['aliceslug0000001']),
      onShareRevoked: (id) => revoked.push(id),
    });
    const port = await listen(server);
    cleanups.push(() => close(server));

    const APP_HOST = 'app.share.example.com';

    // Rejects requests addressed to a shared site subdomain (or evil host).
    const wrongHost = await hostHttp(port, 'aliceslug0000001.share.example.com', { path: '/' });
    assert.equal(wrongHost.status, 403);

    // Serves strict CSP without unsafe-inline + frame-ancestors none + nosniff.
    const htmlRes = await hostHttp(port, APP_HOST, { path: '/' });
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers['content-security-policy'], /script-src 'self'/);
    assert.doesNotMatch(htmlRes.headers['content-security-policy'], /unsafe-inline/);
    assert.match(htmlRes.headers['content-security-policy'], /frame-ancestors 'none'/);
    assert.equal(htmlRes.headers['x-frame-options'], 'DENY');
    assert.equal(htmlRes.headers['x-content-type-options'], 'nosniff');

    // Client JS renders strictly via textContent (no innerHTML/outerHTML/document.write).
    const jsRes = await hostHttp(port, APP_HOST, { path: '/app.js' });
    assert.equal(jsRes.status, 200);
    assert.match(jsRes.text, /\.textContent\s*=/);
    assert.doesNotMatch(jsRes.text, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);

    // Login rejected from cross-origin (shared site subdomain).
    const crossLogin = await hostHttp(port, APP_HOST, {
      method: 'POST',
      path: '/api/session',
      headers: {
        Origin: 'https://aliceslug0000001.share.example.com',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ token: aliceTok.token }),
    });
    assert.equal(crossLogin.status, 403);

    // Valid login sets host-only HttpOnly SameSite=Strict Secure cookie + returns csrfToken.
    const login = await hostHttp(port, APP_HOST, {
      method: 'POST',
      path: '/api/session',
      headers: {
        Origin: 'https://app.share.example.com',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ token: aliceTok.token }),
    });
    assert.equal(login.status, 200);
    const setCookie = login.headers['set-cookie'][0];
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Strict/i);
    assert.match(setCookie, /Secure/i);
    assert.doesNotMatch(setCookie, /Domain=/i);
    const cookie = setCookie.split(';')[0];
    const { csrfToken } = JSON.parse(login.text);
    assert.ok(csrfToken);

    // Overview returns ONLY Alice's share (with live=true + URL) and Alice's comment.
    const overviewRes = await hostHttp(port, APP_HOST, {
      path: '/api/overview',
      headers: { Cookie: cookie },
    });
    assert.equal(overviewRes.status, 200);
    const overview = JSON.parse(overviewRes.text);
    assert.equal(overview.shares.length, 1);
    assert.equal(overview.shares[0].live, true);
    assert.equal(overview.shares[0].url, 'https://aliceslug0000001.share.example.com');
    assert.equal(overview.comments.length, 1);
    assert.equal(overview.comments[0].text, '<img src=x onerror=alert(1)>');

    // Mutation without X-CSRF-Token is rejected with 403.
    const noCsrf = await hostHttp(port, APP_HOST, {
      method: 'POST',
      path: '/api/comments/c1/resolve',
      headers: { Cookie: cookie, Origin: 'https://app.share.example.com' },
    });
    assert.equal(noCsrf.status, 403);

    // Mutation with wrong Sec-Fetch-Site is rejected with 403.
    const badFetchSite = await hostHttp(port, APP_HOST, {
      method: 'POST',
      path: '/api/comments/c1/resolve',
      headers: {
        Cookie: cookie,
        'Sec-Fetch-Site': 'cross-site',
        'X-CSRF-Token': csrfToken,
      },
    });
    assert.equal(badFetchSite.status, 403);

    // Alice cannot resolve Bob's comment or revoke Bob's share even with valid CSRF token.
    const crossResolve = await hostHttp(port, APP_HOST, {
      method: 'POST',
      path: '/api/comments/c2/resolve',
      headers: {
        Cookie: cookie,
        Origin: 'https://app.share.example.com',
        'X-CSRF-Token': csrfToken,
      },
    });
    assert.equal(crossResolve.status, 404);

    const crossRevoke = await hostHttp(port, APP_HOST, {
      method: 'POST',
      path: '/api/shares/s2/revoke',
      headers: {
        Cookie: cookie,
        Origin: 'https://app.share.example.com',
        'X-CSRF-Token': csrfToken,
      },
    });
    assert.equal(crossRevoke.status, 404);

    // Alice resolves her comment and revokes her share cleanly.
    const resolveOk = await hostHttp(port, APP_HOST, {
      method: 'POST',
      path: '/api/comments/c1/resolve',
      headers: {
        Cookie: cookie,
        Origin: 'https://app.share.example.com',
        'X-CSRF-Token': csrfToken,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ resolved: true }),
    });
    assert.equal(resolveOk.status, 200);
    assert.equal(JSON.parse(resolveOk.text).resolved, true);

    const revokeOk = await hostHttp(port, APP_HOST, {
      method: 'POST',
      path: '/api/shares/s1/revoke',
      headers: {
        Cookie: cookie,
        Origin: 'https://app.share.example.com',
        'X-CSRF-Token': csrfToken,
      },
    });
    assert.equal(revokeOk.status, 200);
    assert.deepEqual(revoked, ['s1']);

    // Logout clears session.
    const logoutRes = await hostHttp(port, APP_HOST, {
      method: 'DELETE',
      path: '/api/session',
      headers: {
        Cookie: cookie,
        Origin: 'https://app.share.example.com',
        'X-CSRF-Token': csrfToken,
      },
    });
    assert.equal(logoutRes.status, 200);
    const afterLogout = await hostHttp(port, APP_HOST, {
      path: '/api/overview',
      headers: { Cookie: cookie },
    });
    assert.equal(afterLogout.status, 401);
  });
});
