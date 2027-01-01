import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { describe, it } from 'node:test';
import { COMMENT_TYPES, MAX_AUTHOR_LEN, createCommentsStore, validateComment } from '../src/comments.js';
import { createDashboardServer } from '../src/dashboard.js';
import { loadMigrations } from '../src/db/migrate.js';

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

describe('step 20 readable comments, pins, types, author, viewport', () => {
  it('validates kind, author, and viewport while keeping legacy comments working', async () => {
    assert.deepEqual(COMMENT_TYPES, ['bug', 'text', 'design', 'question']);

    const full = validateComment({
      page: '/pricing',
      selector: '#cta-btn',
      label: 'Button "Get Started"',
      kind: 'Bug',
      author: '  Priya   R  ',
      viewport: '1440x900',
      text: 'Button overflows on laptop',
    });
    assert.equal(full.value.kind, 'bug');
    assert.equal(full.value.author, 'Priya R');
    assert.equal(full.value.viewport, '1440x900');

    // Old payload shape remains valid.
    const legacy = validateComment({ page: '/', selector: '#h1', text: 'Old note' });
    assert.equal(legacy.value.label, null);
    assert.equal(legacy.value.kind, null);
    assert.equal(legacy.value.author, null);
    assert.equal(legacy.value.viewport, null);

    // Rejects invalid values.
    assert.match(validateComment({ page: '/', selector: '#a', text: 'x', kind: 'invalid' }).error, /kind/);
    assert.match(
      validateComment({ page: '/', selector: '#a', text: 'x', author: 'a'.repeat(MAX_AUTHOR_LEN + 1) }).error,
      /author/
    );
    assert.match(validateComment({ page: '/', selector: '#a', text: 'x', viewport: 'big' }).error, /viewport/);

    // Old comments JSON file loads and coexists with new comments.
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-s20-'));
    try {
      const file = path.join(tmpDir, 'comments.json');
      fs.writeFileSync(
        file,
        JSON.stringify([
          { id: 'old-1', page: '/', selector: 'body > p', text: 'Legacy comment', time: '2026-12-01T10:00:00.000Z', resolved: false },
        ])
      );
      const store = createCommentsStore(file);
      const added = await store.add({
        page: '/',
        selector: '#cta-btn',
        label: 'Button "Get Started"',
        kind: 'design',
        author: 'Sam',
        viewport: '1280x720',
        text: 'Round corners more',
      });
      assert.equal(added.status, 201);
      assert.equal(added.body.kind, 'design');
      assert.equal(added.body.author, 'Sam');
      assert.equal(added.body.viewport, '1280x720');

      const all = store.list('/');
      assert.equal(all.length, 2);
      assert.equal(all[0].id, 'old-1');
      assert.equal(all[1].author, 'Sam');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('includes pins, readable labels without form values, missing-element notice, and type/author/viewport', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-s20-js-'));
    try {
      const store = createCommentsStore(path.join(tmpDir, 'comments.json'));
      let widgetJs = '';
      store.handleRequest(
        { url: '/__share/comment.js', method: 'GET' },
        { writeHead() {}, end(body) { widgetJs = body; } }
      );

      assert.doesNotThrow(() => new Function(widgetJs));
      assert.match(widgetJs, /ls-pin/);
      assert.match(widgetJs, /renderPins/);
      assert.match(widgetJs, /Element is no longer on this page:/);
      assert.match(widgetJs, /Your name \(optional\)/);
      assert.match(widgetJs, /currentViewport/);
      assert.match(widgetJs, /Password field/);
      assert.match(widgetJs, /Text area/);
      assert.match(widgetJs, /Dropdown/);
      assert.doesNotMatch(widgetJs, /innerHTML|outerHTML|document\.write/);

      // Directly exercise extractLabel/safeNodeText to verify form values are NEVER captured.
      const start = widgetJs.indexOf('function snippet(');
      const end = widgetJs.indexOf('function currentViewport(');
      const labelCode = widgetJs.slice(start, end);
      const extractLabel = vm.runInNewContext(`${labelCode}\nextractLabel;`, {});

      const secretInput = {
        nodeType: 1,
        tagName: 'INPUT',
        value: 'SUPER_SECRET_PASSWORD',
        getAttribute(name) {
          if (name === 'type') return 'password';
          if (name === 'placeholder') return 'Enter password';
          return null;
        },
        childNodes: [],
      };
      const secretTextarea = {
        nodeType: 1,
        tagName: 'TEXTAREA',
        value: 'PRIVATE_TYPED_TEXT',
        childNodes: [{ nodeType: 3, nodeValue: 'PRIVATE_DEFAULT_TEXT' }],
        getAttribute(name) {
          return name === 'placeholder' ? 'Message' : null;
        },
      };
      const containerWithForm = {
        nodeType: 1,
        tagName: 'FORM',
        getAttribute: () => null,
        childNodes: [
          { nodeType: 3, nodeValue: 'Contact us ' },
          secretInput,
          secretTextarea,
        ],
      };
      const ctaButton = {
        nodeType: 1,
        tagName: 'BUTTON',
        getAttribute: () => null,
        childNodes: [{ nodeType: 3, nodeValue: 'Get Started' }],
      };
      const longPara = {
        nodeType: 1,
        tagName: 'P',
        getAttribute: () => null,
        childNodes: [{ nodeType: 3, nodeValue: 'Running on localhost:3001, tunneled through the WebSocket relay, backed by Postgres.' }],
      };

      assert.equal(extractLabel(secretInput), 'Password field "Enter password"');
      assert.equal(extractLabel(secretTextarea), 'Text area "Message"');
      assert.doesNotMatch(extractLabel(containerWithForm), /SUPER_SECRET|PRIVATE_/);
      assert.equal(extractLabel(ctaButton), 'Button "Get Started"');
      assert.match(extractLabel(longPara), /^Paragraph "Running on localhost/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('local dashboard exposes X-Share-Url and ships migration 003', async () => {
    const migrations = loadMigrations();
    assert.ok(migrations.some((m) => m.version === '003_comment_details.sql'));

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-s20-dash-'));
    const store = createCommentsStore(path.join(tmpDir, 'comments.json'));
    const dash = createDashboardServer(store, {
      getShareUrl: () => 'https://demo.trycloudflare.com',
    });
    const port = await listen(dash);
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/comments`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-share-url'), 'https://demo.trycloudflare.com');

      const js = await (await fetch(`http://127.0.0.1:${port}/dashboard.js`)).text();
      assert.match(js, /Open & highlight/);
      assert.match(js, /TYPE_LABELS/);
      assert.match(js, /item\.author/);
      assert.match(js, /item\.viewport/);
      assert.doesNotMatch(js, /innerHTML|outerHTML|document\.write/);
    } finally {
      await close(dash);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
