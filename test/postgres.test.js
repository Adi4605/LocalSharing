import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { createPgCommentsStore } from '../src/db/comments-pg.js';
import { createPgPool, loadMigrations, runMigrations } from '../src/db/migrate.js';
import { createMemoryAuthStore } from '../src/relay/auth-store.js';
import { createHostApiHandler } from '../src/relay/comments-api.js';
import { createRelayServer } from '../src/relay/server.js';

function createFakePgDb() {
  const state = {
    migrations: new Map(),
    users: new Map(),
    shares: new Map(),
    comments: new Map(),
    executedSql: [],
    failNextMigration: false,
  };
  let snapshot = null;

  function cloneState() {
    return {
      migrations: new Map(state.migrations),
      users: new Map([...state.users].map(([k, v]) => [k, { ...v }])),
      shares: new Map([...state.shares].map(([k, v]) => [k, { ...v }])),
      comments: new Map([...state.comments].map(([k, v]) => [k, { ...v }])),
    };
  }

  return {
    state,
    async query(sql, params = []) {
      const text = sql.trim();
      state.executedSql.push(text);

      if (text === 'BEGIN') {
        snapshot = cloneState();
        return { rows: [] };
      }
      if (text === 'COMMIT') {
        snapshot = null;
        return { rows: [] };
      }
      if (text === 'ROLLBACK') {
        if (snapshot) {
          state.migrations = snapshot.migrations;
          state.users = snapshot.users;
          state.shares = snapshot.shares;
          state.comments = snapshot.comments;
          snapshot = null;
        }
        return { rows: [] };
      }

      if (text.startsWith('CREATE TABLE IF NOT EXISTS schema_migrations')) {
        return { rows: [] };
      }
      if (text === 'SELECT version FROM schema_migrations') {
        return { rows: [...state.migrations.keys()].map((version) => ({ version })) };
      }
      if (text.startsWith('INSERT INTO schema_migrations')) {
        state.migrations.set(params[0], new Date());
        return { rows: [] };
      }
      if (text.includes('CREATE TABLE') || text.includes('CREATE INDEX') || text.includes('ALTER TABLE')) {
        if (state.failNextMigration) {
          state.failNextMigration = false;
          throw new Error('migration failed');
        }
        return { rows: [] };
      }

      if (text.startsWith('INSERT INTO users')) {
        const [id, githubId, login, email] = params;
        const existing = [...state.users.values()].find((u) => u.github_id === githubId);
        if (existing) {
          existing.login = login;
          existing.email = email ?? existing.email;
          return { rows: [{ ...existing }] };
        }
        const row = { id, github_id: githubId, login, email, created_at: new Date() };
        state.users.set(id, row);
        return { rows: [{ ...row }] };
      }

      if (text.startsWith('INSERT INTO shares')) {
        const [id, userId, slug, project, passwordHash, expiresAt] = params;
        const row = {
          id,
          user_id: userId,
          slug,
          project,
          password_hash: passwordHash,
          status: 'active',
          expires_at: new Date(expiresAt),
          revoked_at: null,
          created_at: new Date(),
        };
        state.shares.set(id, row);
        return { rows: [{ ...row }] };
      }

      if (text.startsWith('SELECT id, user_id, slug, project, status')) {
        const [userId] = params;
        const rows = [...state.shares.values()]
          .filter((s) => s.user_id === userId)
          .sort((a, b) => b.created_at - a.created_at);
        return { rows };
      }

      if (text.startsWith('UPDATE shares')) {
        const [shareId, userId] = params;
        const share = state.shares.get(shareId);
        if (!share || share.user_id !== userId) return { rows: [] };
        share.status = 'revoked';
        share.revoked_at = new Date();
        return { rows: [{ ...share }] };
      }

      if (text.startsWith('SELECT COUNT(*)::int AS count FROM comments')) {
        const [shareId] = params;
        const count = [...state.comments.values()].filter((c) => c.share_id === shareId).length;
        return { rows: [{ count }] };
      }

      if (text.startsWith('INSERT INTO comments')) {
        const [id, shareId, page, selector, label, kind, author, viewport, body] = params;
        const row = {
          id,
          share_id: shareId,
          page,
          selector,
          label,
          kind,
          author,
          viewport,
          body,
          resolved: false,
          created_at: new Date(),
          resolved_at: null,
        };
        state.comments.set(id, row);
        return { rows: [{ ...row }] };
      }

      if (text.includes('FROM comments') && text.includes('WHERE share_id = $1 AND page = $2')) {
        const [shareId, page] = params;
        return {
          rows: [...state.comments.values()].filter((c) => c.share_id === shareId && c.page === page),
        };
      }

      if (text.includes('FROM comments') && text.includes('WHERE share_id = $1')) {
        const [shareId] = params;
        return {
          rows: [...state.comments.values()].filter((c) => c.share_id === shareId),
        };
      }

      if (text.includes('INNER JOIN shares s ON s.id = c.share_id')) {
        if (text.includes('WHERE c.id = $1 AND s.user_id = $2')) {
          const [commentId, userId] = params;
          const comment = state.comments.get(commentId);
          const share = comment ? state.shares.get(comment.share_id) : null;
          if (!comment || !share || share.user_id !== userId) return { rows: [] };
          return { rows: [{ ...comment }] };
        }
        const [userId] = params;
        let rows = [...state.comments.values()].filter((c) => {
          const share = state.shares.get(c.share_id);
          return share && share.user_id === userId;
        });
        const shareMatch = text.match(/c\.share_id = \$(\d+)/);
        if (shareMatch) {
          const shareFilter = params[Number(shareMatch[1]) - 1];
          rows = rows.filter((c) => c.share_id === shareFilter);
        }
        const resMatch = text.match(/c\.resolved = \$(\d+)/);
        if (resMatch) {
          const resFilter = params[Number(resMatch[1]) - 1];
          rows = rows.filter((c) => c.resolved === resFilter);
        }
        return { rows };
      }

      if (text.startsWith('UPDATE comments c')) {
        const [commentId, userId, next] = params;
        const comment = state.comments.get(commentId);
        const share = comment ? state.shares.get(comment.share_id) : null;
        if (!comment || !share || share.user_id !== userId) return { rows: [] };
        comment.resolved = Boolean(next);
        comment.resolved_at = comment.resolved ? new Date() : null;
        return { rows: [{ ...comment }] };
      }

      if (text.startsWith('DELETE FROM comments c')) {
        const [commentId, userId] = params;
        const comment = state.comments.get(commentId);
        const share = comment ? state.shares.get(comment.share_id) : null;
        if (!comment || !share || share.user_id !== userId) return { rows: [] };
        state.comments.delete(commentId);
        return { rows: [{ id: commentId }] };
      }

      throw new Error(`Unhandled SQL in fake db: ${text}`);
    },
  };
}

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

describe('Postgres migrations and tenant-isolated comments', () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it('loads migrations, applies once idempotently, and rolls back on failure', async () => {
    const migrations = loadMigrations();
    assert.ok(migrations.length >= 1);
    assert.equal(migrations[0].version, '001_initial.sql');
    assert.match(migrations[0].sql, /CREATE TABLE IF NOT EXISTS comments/);
    assert.match(migrations[0].sql, /REFERENCES shares\(id\) ON DELETE CASCADE/);

    const db = createFakePgDb();
    const first = await runMigrations(db);
    assert.deepEqual(first.applied, [
      '001_initial.sql',
      '002_projects_and_labels.sql',
      '003_comment_details.sql',
    ]);

    const second = await runMigrations(db);
    assert.deepEqual(second.applied, []);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-mig-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    fs.writeFileSync(path.join(tmpDir, '002_bad.sql'), 'CREATE TABLE bad (id int);');
    db.state.failNextMigration = true;

    await assert.rejects(runMigrations(db, { migrationsDir: tmpDir }), /migration failed/);
    assert.equal(db.state.migrations.has('002_bad.sql'), false);
    assert.ok(db.state.executedSql.includes('ROLLBACK'));
  });

  it('enforces strict per-user ownership across store and relay host API', async () => {
    const db = createFakePgDb();
    await runMigrations(db);
    const store = createPgCommentsStore(db, { maxComments: 2 });
    const authStore = createMemoryAuthStore();

    const alice = await authStore.upsertGithubUser({ githubId: 101, login: 'alice' });
    const bob = await authStore.upsertGithubUser({ githubId: 202, login: 'bob' });
    await store.upsertUser({ id: alice.id, githubId: alice.githubId, login: alice.login });
    await store.upsertUser({ id: bob.id, githubId: bob.githubId, login: bob.login });

    const aliceToken = await authStore.issueToken(alice.id, 'alice-cli');
    const bobToken = await authStore.issueToken(bob.id, 'bob-cli');

    const aliceShare = await store.createShare({
      userId: alice.id,
      slug: 'aliceshare000001',
      expiresAt: new Date(Date.now() + 3600_000),
    });
    const bobShare = await store.createShare({
      userId: bob.id,
      slug: 'bobshare00000002',
      expiresAt: new Date(Date.now() + 3600_000),
    });

    // Validation & limit enforced.
    const bad = await store.addComment({
      shareId: aliceShare.id,
      page: 'https://evil.com',
      selector: '#a',
      text: 'nope',
    });
    assert.equal(bad.status, 400);

    const cAlice1 = await store.addComment({
      shareId: aliceShare.id,
      page: '/home',
      selector: '#hero',
      text: 'Alice comment <b>1</b>',
    });
    assert.equal(cAlice1.status, 201);
    const cAlice2 = await store.addComment({
      shareId: aliceShare.id,
      page: '/about',
      selector: 'h1',
      text: 'Alice comment 2',
    });
    assert.equal(cAlice2.status, 201);
    const capped = await store.addComment({
      shareId: aliceShare.id,
      page: '/about',
      selector: 'p',
      text: 'Over limit',
    });
    assert.equal(capped.status, 413);

    const cBob = await store.addComment({
      shareId: bobShare.id,
      page: '/home',
      selector: '#secret',
      text: 'Bob private comment',
    });
    assert.equal(cBob.status, 201);

    // Mount host API on relay.
    const revokedShareIds = [];
    const hostApi = createHostApiHandler({
      authStore,
      commentsStore: store,
      onShareRevoked: (id) => revokedShareIds.push(id),
    });
    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authStore,
      hostApi,
      pingIntervalMs: 0,
    });
    const relayPort = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    // Unauthenticated API calls rejected.
    const unauth = await fetch(`http://127.0.0.1:${relayPort}/api/comments`);
    assert.equal(unauth.status, 401);

    // Alice sees ONLY Alice's comments (never Bob's).
    const aliceList = await (
      await fetch(`http://127.0.0.1:${relayPort}/api/comments`, {
        headers: { Authorization: `Bearer ${aliceToken.token}` },
      })
    ).json();
    assert.equal(aliceList.comments.length, 2);
    assert.ok(aliceList.comments.every((c) => c.shareId === aliceShare.id));

    // Alice filtering by Bob's shareId gets empty array (not Bob's data).
    const aliceProbe = await (
      await fetch(`http://127.0.0.1:${relayPort}/api/comments?shareId=${bobShare.id}`, {
        headers: { Authorization: `Bearer ${aliceToken.token}` },
      })
    ).json();
    assert.deepEqual(aliceProbe.comments, []);

    // Alice CANNOT read, resolve, or delete Bob's comment or revoke Bob's share.
    assert.equal(
      (
        await fetch(`http://127.0.0.1:${relayPort}/api/comments/${cBob.body.id}`, {
          headers: { Authorization: `Bearer ${aliceToken.token}` },
        })
      ).status,
      404
    );
    assert.equal(
      (
        await fetch(`http://127.0.0.1:${relayPort}/api/comments/${cBob.body.id}/resolve`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${aliceToken.token}` },
        })
      ).status,
      404
    );
    assert.equal(
      (
        await fetch(`http://127.0.0.1:${relayPort}/api/comments/${cBob.body.id}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${aliceToken.token}` },
        })
      ).status,
      404
    );
    assert.equal(
      (
        await fetch(`http://127.0.0.1:${relayPort}/api/shares/${bobShare.id}/revoke`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${aliceToken.token}` },
        })
      ).status,
      404
    );

    // Bob's comment and share are completely intact.
    const bobComment = await store.getCommentForUser(bob.id, cBob.body.id);
    assert.equal(bobComment.resolved, false);
    assert.equal(bobComment.text, 'Bob private comment');

    // Alice CAN resolve and delete her own comment and revoke her own share.
    const aliceResolve = await fetch(
      `http://127.0.0.1:${relayPort}/api/comments/${cAlice1.body.id}/resolve`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${aliceToken.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ resolved: true }),
      }
    );
    assert.equal(aliceResolve.status, 200);
    assert.equal((await aliceResolve.json()).resolved, true);

    const aliceDelete = await fetch(
      `http://127.0.0.1:${relayPort}/api/comments/${cAlice2.body.id}`,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${aliceToken.token}` },
      }
    );
    assert.equal(aliceDelete.status, 200);

    const aliceRevoke = await fetch(
      `http://127.0.0.1:${relayPort}/api/shares/${aliceShare.id}/revoke`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${aliceToken.token}` },
      }
    );
    assert.equal(aliceRevoke.status, 200);
    assert.deepEqual(revokedShareIds, [aliceShare.id]);

    // Bob sees only his own share.
    const bobShares = await (
      await fetch(`http://127.0.0.1:${relayPort}/api/shares`, {
        headers: { Authorization: `Bearer ${bobToken.token}` },
      })
    ).json();
    assert.equal(bobShares.shares.length, 1);
    assert.equal(bobShares.shares[0].id, bobShare.id);
  });

  it('runs migrations and tenant isolation against real Postgres when DATABASE_URL is set', { skip: !process.env.DATABASE_URL }, async () => {
    const pool = await createPgPool(process.env.DATABASE_URL);
    cleanups.push(() => pool.end());
    await runMigrations(pool);
    const store = createPgCommentsStore(pool);
    const u1 = await store.upsertUser({ githubId: `t1-${Date.now()}`, login: 'u1' });
    const u2 = await store.upsertUser({ githubId: `t2-${Date.now()}`, login: 'u2' });
    const s1 = await store.createShare({
      userId: u1.id,
      slug: `pgtest${Date.now()}`,
      expiresAt: new Date(Date.now() + 3600_000),
    });
    const c1 = await store.addComment({ shareId: s1.id, page: '/', selector: 'h1', text: 'hi' });
    assert.equal(await store.getCommentForUser(u2.id, c1.body.id), null);
    assert.equal((await store.removeForUser(u2.id, c1.body.id)).status, 404);
    assert.equal((await store.removeForUser(u1.id, c1.body.id)).status, 200);
  });
});
