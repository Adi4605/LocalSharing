import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { defaultProjectName, parseArgs } from '../src/cli.js';
import { MAX_LABEL_LEN, createCommentsStore, validateComment } from '../src/comments.js';
import { createPgAuthStore } from '../src/db/auth-pg.js';
import { createPgCommentsStore } from '../src/db/comments-pg.js';
import { createPgPool, loadMigrations, runMigrations } from '../src/db/migrate.js';
import { createDashboardServer } from '../src/dashboard.js';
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

describe('step 19 UX fixes', () => {
  it('parses --project and defaults to current folder name', () => {
    assert.equal(parseArgs(['3000', '--project', 'my-site']).project, 'my-site');
    assert.equal(parseArgs(['3000', '--project=client-demo']).project, 'client-demo');
    assert.match(parseArgs(['3000', '--project', '   ']).error, /Project name/);
    assert.match(parseArgs(['3000', '--project', 'x'.repeat(80)]).error, /Project name/);
    assert.equal(defaultProjectName('/work/cool-app'), 'cool-app');
  });

  it('validates and persists optional element labels while keeping selectors internally', async () => {
    assert.equal(
      validateComment({ page: '/', selector: '#cta', label: '  Get   Started  ', text: 'Make green' })
        .value.label,
      'Get Started'
    );
    assert.equal(
      validateComment({ page: '/', selector: '#cta', text: 'Legacy payload' }).value.label,
      null
    );
    assert.match(
      validateComment({ page: '/', selector: '#cta', label: 'x'.repeat(MAX_LABEL_LEN + 1), text: 'hi' })
        .error,
      /label/
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-ux-'));
    try {
      const file = path.join(tmpDir, 'comments.json');
      const store = createCommentsStore(file);
      const saved = await store.add({
        page: '/',
        selector: '#cta-btn',
        label: 'Get Started',
        text: 'Make bigger',
      });
      assert.equal(saved.status, 201);
      assert.equal(saved.body.label, 'Get Started');
      assert.equal(saved.body.selector, '#cta-btn');

      const reloaded = createCommentsStore(file).list('/');
      assert.equal(reloaded[0].label, 'Get Started');
      assert.equal(reloaded[0].selector, '#cta-btn');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('serves local time formatting, element labels, and #__ls_highlight linking with text-only rendering', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-ux-ui-'));
    const store = createCommentsStore(path.join(tmpDir, 'comments.json'));
    const localDash = createDashboardServer(store);
    const localPort = await listen(localDash);

    const authStore = createMemoryAuthStore();
    const webDash = createWebDashboardServer({
      appOrigin: 'https://app.share.example.com',
      baseDomain: 'share.example.com',
      authStore,
      commentsStore: {
        async listSharesForUser() {
          return [];
        },
        async listCommentsForUser() {
          return [];
        },
      },
    });
    const webPort = await listen(webDash);

    try {
      // Widget JS
      let widgetJs = '';
      store.handleRequest(
        { url: '/__share/comment.js', method: 'GET' },
        {
          writeHead() {},
          end(body) {
            widgetJs = body;
          },
        }
      );
      assert.doesNotThrow(() => new Function(widgetJs));
      assert.match(widgetJs, /toLocaleString/);
      assert.match(widgetJs, /extractLabel/);
      assert.match(widgetJs, /item\.label \|\| 'Page element'/);
      assert.match(widgetJs, /__ls_highlight=/);
      assert.doesNotMatch(widgetJs, /innerHTML|outerHTML|document\.write/);

      // Local dashboard JS
      const localJs = await (await fetch(`http://127.0.0.1:${localPort}/dashboard.js`)).text();
      assert.doesNotThrow(() => new Function(localJs));
      assert.match(localJs, /toLocaleString/);
      assert.match(localJs, /item\.label \|\| 'Page element'/);
      assert.doesNotMatch(localJs, /innerHTML|outerHTML|document\.write/);

      // Hosted web dashboard JS
      const webJs = await new Promise((resolve, reject) => {
        import('node:http').then(({ default: http }) => {
          const req = http.request(
            {
              hostname: '127.0.0.1',
              port: webPort,
              path: '/app.js',
              headers: { Host: 'app.share.example.com' },
            },
            (res) => {
              const chunks = [];
              res.on('data', (c) => chunks.push(c));
              res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
            }
          );
          req.on('error', reject);
          req.end();
        });
      });
      assert.doesNotThrow(() => new Function(webJs));
      assert.match(webJs, /toLocaleString/);
      assert.match(webJs, /c\.label \|\| 'Page element'/);
      assert.match(webJs, /Open & highlight/);
      assert.match(webJs, /__ls_highlight=/);
      assert.doesNotMatch(webJs, /innerHTML|outerHTML|document\.write/);
    } finally {
      await close(localDash);
      await close(webDash);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('migrates real Postgres with 002_projects_and_labels.sql keeping existing data intact', { skip: !process.env.DATABASE_URL }, async () => {
    const migrations = loadMigrations();
    assert.ok(migrations.some((m) => m.version === '002_projects_and_labels.sql'));

    const pool = await createPgPool(process.env.DATABASE_URL);
    const githubId = `ux-pg-${Date.now()}`;
    let userId;
    try {
      await runMigrations(pool);
      const auth = createPgAuthStore(pool);
      const pg = createPgCommentsStore(pool);

      const user = await auth.upsertGithubUser({ githubId, login: 'ux-tester' });
      userId = user.id;

      // Two separate links under the same named project persist across reloads.
      const s1 = await pg.createShare({
        id: crypto.randomUUID(),
        userId,
        slug: `ux1${Date.now()}`,
        project: 'my-site',
        expiresAt: new Date(Date.now() + 3600_000),
      });
      const s2 = await pg.createShare({
        id: crypto.randomUUID(),
        userId,
        slug: `ux2${Date.now()}`,
        project: 'my-site',
        expiresAt: new Date(Date.now() + 3600_000),
      });
      assert.equal(s1.project, 'my-site');
      assert.equal(s2.project, 'my-site');

      const c = await pg.addComment({
        shareId: s1.id,
        page: '/',
        selector: '#cta-btn',
        label: 'Get Started',
        text: 'Change color',
      });
      assert.equal(c.status, 201);
      assert.equal(c.body.label, 'Get Started');
      assert.equal(c.body.selector, '#cta-btn');

      // Existing rows from prior runs still readable (no data dropped).
      const fetched = await pg.listCommentsForUser(userId);
      assert.equal(fetched.length, 1);
      assert.equal(fetched[0].label, 'Get Started');
      const shares = await pg.listSharesForUser(userId);
      assert.equal(shares.length, 2);
      assert.ok(shares.every((s) => s.project === 'my-site'));
    } finally {
      if (userId) {
        await pool.query('DELETE FROM users WHERE id = $1', [userId]);
      }
      await pool.end();
    }
  });
});
