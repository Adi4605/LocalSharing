import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import { createPgAuthStore } from '../src/db/auth-pg.js';
import { createPgCommentsStore } from '../src/db/comments-pg.js';
import { createPgPool, runMigrations } from '../src/db/migrate.js';
import { createGithubOAuthHandler } from '../src/relay/oauth.js';
import http from 'node:http';

function createFakeFkDb() {
  const users = new Map();
  const tokens = new Map();
  const shares = new Map();

  return {
    async query(sql, params = []) {
      const text = sql.trim();
      if (text.startsWith('INSERT INTO users')) {
        const [id, githubId, login, email] = params;
        const existing = [...users.values()].find((u) => u.github_id === githubId);
        if (existing) {
          existing.login = login;
          existing.email = email ?? existing.email;
          return { rows: [{ ...existing }] };
        }
        const row = { id, github_id: githubId, login, email, created_at: new Date() };
        users.set(id, row);
        return { rows: [{ ...row }] };
      }
      if (text.startsWith('INSERT INTO api_tokens')) {
        const [id, userId, tokenHash, label] = params;
        if (!users.has(userId)) {
          throw new Error('insert or update on table "api_tokens" violates foreign key constraint');
        }
        const row = { id, user_id: userId, token_hash: Buffer.from(tokenHash), label, revoked_at: null, created_at: new Date() };
        tokens.set(id, row);
        return { rows: [{ ...row }] };
      }
      if (text.includes('FROM api_tokens t') && text.includes('INNER JOIN users u')) {
        const [hash] = params;
        const tok = [...tokens.values()].find((t) => !t.revoked_at && t.token_hash.equals(hash));
        if (!tok) return { rows: [] };
        const user = users.get(tok.user_id);
        return { rows: [{ token_id: tok.id, token_hash: tok.token_hash, ...user }] };
      }
      if (text.startsWith('INSERT INTO shares')) {
        const [id, userId, slug, passwordHash, expiresAt] = params;
        if (!users.has(userId)) {
          throw new Error('insert or update on table "shares" violates foreign key constraint "shares_user_id_fkey"');
        }
        const row = { id, user_id: userId, slug, password_hash: passwordHash, status: 'active', expires_at: new Date(expiresAt), revoked_at: null, created_at: new Date() };
        shares.set(id, row);
        return { rows: [{ ...row }] };
      }
      if (text.startsWith('UPDATE api_tokens') && text.includes('WHERE id = $1 AND user_id = $2')) {
        const [id, userId] = params;
        const tok = tokens.get(id);
        if (!tok || tok.user_id !== userId) return { rows: [] };
        tok.revoked_at = tok.revoked_at ?? new Date();
        return { rows: [{ id }] };
      }
      throw new Error(`Unhandled SQL: ${text}`);
    },
  };
}

describe('Postgres auth store (restart-safe canonical user_id)', () => {
  it('reuses canonical users.id across restarts and preserves shares_user_id_fkey', async () => {
    const db = createFakeFkDb();

    // First process start
    const auth1 = createPgAuthStore(db);
    const comments1 = createPgCommentsStore(db);
    const devUser1 = await auth1.upsertGithubUser({
      githubId: 'dev-local-1',
      login: 'local-dev',
      email: 'dev@localhost',
    });
    const tok1 = await auth1.issueToken(devUser1.id, 'dev-local');
    await comments1.createShare({
      id: crypto.randomUUID(),
      userId: devUser1.id,
      slug: 'firstslug0000001',
      expiresAt: new Date(Date.now() + 3600_000),
    });

    // Second process start (simulates restart with fresh store instance)
    const auth2 = createPgAuthStore(db);
    const comments2 = createPgCommentsStore(db);
    const devUser2 = await auth2.upsertGithubUser({
      githubId: 'dev-local-1',
      login: 'local-dev',
      email: 'dev@localhost',
    });
    assert.equal(devUser2.id, devUser1.id);

    // Previous hashed token stays valid across restarts.
    const verified = await auth2.verifyToken(tok1.token);
    assert.equal(verified.user.id, devUser1.id);

    // Creating a new share after restart succeeds with FK constraint intact.
    const share2 = await comments2.createShare({
      id: crypto.randomUUID(),
      userId: devUser2.id,
      slug: 'secondslug000002',
      expiresAt: new Date(Date.now() + 3600_000),
    });
    assert.equal(share2.userId, devUser1.id);

    // Revoking token invalidates verification.
    assert.equal(await auth2.revokeToken(devUser2.id, tok1.id), true);
    assert.equal(await auth2.verifyToken(tok1.token), null);
  });

  it('persists GitHub OAuth users and tokens across restarts against real Postgres', { skip: !process.env.DATABASE_URL }, async () => {
    const pool = await createPgPool(process.env.DATABASE_URL);
    const testGithubId = `gh-restart-${Date.now()}`;
    let userId;
    try {
      await runMigrations(pool);
      const auth1 = createPgAuthStore(pool);
      const comments1 = createPgCommentsStore(pool);

      const oauth1 = createGithubOAuthHandler({
        clientId: 'test-id',
        clientSecret: 'test-secret',
        baseUrl: 'http://relay.lvh.me:8080',
        authStore: auth1,
        fetchFn: async (url) => {
          if (url.includes('access_token')) {
            return new Response(JSON.stringify({ access_token: 'gho_1' }), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            });
          }
          return new Response(JSON.stringify({ id: testGithubId, login: 'gh-tester', email: 't@example.com' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        },
      });

      const server = http.createServer((req, res) => {
        if (!oauth1.handleRequest(req, res)) {
          res.writeHead(404);
          res.end();
        }
      });
      await new Promise((r) => server.listen(0, '127.0.0.1', r));
      const port = server.address().port;

      try {
        const startRes = await fetch(
          `http://127.0.0.1:${port}/auth/github?callback=${encodeURIComponent('http://127.0.0.1:44444/callback')}&state=st1`,
          { redirect: 'manual' }
        );
        const ghState = new URL(startRes.headers.get('location')).searchParams.get('state');
        const cbRes = await fetch(
          `http://127.0.0.1:${port}/auth/github/callback?code=c1&state=${encodeURIComponent(ghState)}`,
          { redirect: 'manual' }
        );
        assert.equal(cbRes.status, 302);
        const issuedToken = new URL(cbRes.headers.get('location')).searchParams.get('token');
        assert.ok(issuedToken.startsWith('ls_'));

        // Simulate restart with fresh authStore + commentsStore instances.
        const auth2 = createPgAuthStore(pool);
        const comments2 = createPgCommentsStore(pool);
        const verified = await auth2.verifyToken(issuedToken);
        assert.ok(verified);
        userId = verified.user.id;

        const sameUser = await auth2.upsertGithubUser({ githubId: testGithubId, login: 'gh-tester' });
        assert.equal(sameUser.id, userId);

        const share = await comments2.createShare({
          id: crypto.randomUUID(),
          userId: sameUser.id,
          slug: `ghshare${Date.now()}`,
          expiresAt: new Date(Date.now() + 3600_000),
        });
        assert.equal(share.userId, userId);
      } finally {
        server.closeAllConnections?.();
        await new Promise((r) => server.close(r));
      }
    } finally {
      if (userId) {
        await pool.query('DELETE FROM users WHERE id = $1', [userId]);
      }
      await pool.end();
    }
  });
});
