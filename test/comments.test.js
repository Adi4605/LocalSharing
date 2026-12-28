import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { LOGIN_PATH, createAuth } from '../src/auth.js';
import {
  COMMENTS_API_PATH,
  COMMENT_SCRIPT_PATH,
  MAX_TEXT_LEN,
  createCommentsStore,
  injectCommentScript,
  validateComment,
} from '../src/comments.js';
import { createProxyServer } from '../src/proxy.js';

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

describe('comment injection and storage', () => {
  let tmpDir;
  let commentsFile;
  let upstream;
  let upstreamPort;
  let proxy;
  let proxyPort;
  let clock;
  let auth;
  let comments;
  let sessionCookie;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'localsharing-comments-'));
    commentsFile = path.join(tmpDir, 'comments.json');
    clock = 1_000_000;

    upstream = http.createServer((req, res) => {
      if (req.url === '/page') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', etag: '"abc"' });
        res.end('<!doctype html><html><body><h1 id="title">Hello</h1></body></html>');
        return;
      }
      if (req.url === '/header-check') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(
          `<html><body>${JSON.stringify({
            ae: req.headers['accept-encoding'] ?? null,
            inm: req.headers['if-none-match'] ?? null,
            ims: req.headers['if-modified-since'] ?? null,
          })}</body></html>`
        );
        return;
      }
      if (req.url === '/gzip-page') {
        res.writeHead(200, { 'content-type': 'text/html', 'content-encoding': 'gzip' });
        res.end(Buffer.from([0x1f, 0x8b, 0x08]));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });

    upstreamPort = await listen(upstream);
    auth = createAuth({ password: 'pw', expires: '1h', now: () => clock });
    comments = createCommentsStore(commentsFile, {
      maxComments: 2,
      now: () => '2026-12-28T07:00:00.000Z',
    });
    proxy = createProxyServer(upstreamPort, { auth, comments });
    proxyPort = await listen(proxy);

    const login = await fetch(`http://127.0.0.1:${proxyPort}${LOGIN_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: 'pw' }),
    });
    sessionCookie = login.headers.get('set-cookie').split(';')[0];
  });

  afterEach(async () => {
    await close(proxy);
    await close(upstream);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('injects comment script into HTML only and skips compressed responses', async () => {
    const htmlRes = await fetch(`http://127.0.0.1:${proxyPort}/page`, {
      headers: { Cookie: sessionCookie },
    });
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get('etag'), null);
    const html = await htmlRes.text();
    assert.match(html, new RegExp(`<script src="${COMMENT_SCRIPT_PATH}" defer></script></body>`));

    const jsonRes = await fetch(`http://127.0.0.1:${proxyPort}/api`, {
      headers: { Cookie: sessionCookie },
    });
    assert.equal(await jsonRes.text(), '{"ok":true}');

    const gzipRes = await fetch(`http://127.0.0.1:${proxyPort}/gzip-page`, {
      headers: { Cookie: sessionCookie },
    });
    assert.equal(gzipRes.headers.get('content-encoding'), 'gzip');

    const appended = injectCommentScript(Buffer.from('<h1>No body tag</h1>')).toString('utf8');
    assert.ok(appended.endsWith(`<script src="${COMMENT_SCRIPT_PATH}" defer></script>`));

    // Strips accept-encoding and cache validators even when Accept is */*.
    const hdrRes = await fetch(`http://127.0.0.1:${proxyPort}/header-check`, {
      headers: {
        Cookie: sessionCookie,
        Accept: '*/*',
        'Accept-Encoding': 'gzip, br',
        'If-None-Match': '"old"',
        'If-Modified-Since': 'Mon, 01 Jan 2024 00:00:00 GMT',
      },
    });
    const hdrHtml = await hdrRes.text();
    assert.match(hdrHtml, new RegExp(`<script src="${COMMENT_SCRIPT_PATH}" defer></script></body>`));
    assert.match(hdrHtml, /"ae":null/);
    assert.match(hdrHtml, /"inm":null/);
    assert.match(hdrHtml, /"ims":null/);
  });

  it('serves text-only rendering client script behind auth', async () => {
    const unauth = await fetch(`http://127.0.0.1:${proxyPort}${COMMENT_SCRIPT_PATH}`);
    assert.equal(unauth.status, 401);

    const scriptRes = await fetch(`http://127.0.0.1:${proxyPort}${COMMENT_SCRIPT_PATH}`, {
      headers: { Cookie: sessionCookie },
    });
    assert.equal(scriptRes.status, 200);
    assert.match(scriptRes.headers.get('content-type'), /javascript/);
    const js = await scriptRes.text();
    assert.doesNotThrow(() => new Function(js));
    assert.match(js, /\.textContent\s*=/);
    assert.match(js, /position:\s*fixed/);
    assert.match(js, /DOMContentLoaded/);
    assert.doesNotMatch(js, /innerHTML|outerHTML|document\.write/);
  });

  it('saves validated comments to local JSON file and enforces auth/expiry', async () => {
    const unauthPost = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ page: '/page', selector: '#title', text: 'hi' }),
    });
    assert.equal(unauthPost.status, 401);

    const xssText = '<script>alert("xss")</script>';
    const saveRes = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({
        page: '/page',
        selector: '#title',
        text: xssText,
        time: '1999-01-01T00:00:00.000Z',
        extra: 'ignored',
      }),
    });
    assert.equal(saveRes.status, 201);
    const saved = await saveRes.json();
    assert.equal(saved.page, '/page');
    assert.equal(saved.selector, '#title');
    assert.equal(saved.text, xssText);
    assert.equal(saved.time, '2026-12-28T07:00:00.000Z');
    assert.equal(saved.extra, undefined);
    assert.ok(saved.id);

    const onDisk = JSON.parse(fs.readFileSync(commentsFile, 'utf8'));
    assert.equal(onDisk.length, 1);
    assert.equal(onDisk[0].text, xssText);

    const reloaded = createCommentsStore(commentsFile);
    assert.equal(reloaded.list('/page').length, 1);
    assert.equal(reloaded.list('/other').length, 0);

    const listRes = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}?page=/page`, {
      headers: { Cookie: sessionCookie },
    });
    assert.equal(listRes.status, 200);
    assert.equal((await listRes.json()).length, 1);

    clock += 60 * 60 * 1000;
    const expiredRes = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}`, {
      headers: { Cookie: sessionCookie },
    });
    assert.equal(expiredRes.status, 410);
  });

  it('validates input fields, body size, and max comment count', async () => {
    assert.match(validateComment(null).error, /object/);
    assert.match(validateComment({ page: 'https://evil.com', selector: '#a', text: 'x' }).error, /relative/);
    assert.match(validateComment({ page: '//evil.com', selector: '#a', text: 'x' }).error, /relative/);
    assert.match(validateComment({ page: '/ok', selector: '#a\n', text: 'x' }).error, /selector/);
    assert.match(validateComment({ page: '/ok', selector: '#a', text: '' }).error, /text/);
    assert.match(
      validateComment({ page: '/ok', selector: '#a', text: 'a'.repeat(MAX_TEXT_LEN + 1) }).error,
      /text/
    );

    const badJson = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', Cookie: sessionCookie },
      body: '{not-json',
    });
    assert.equal(badJson.status, 400);

    const tooBig = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({ page: '/page', selector: '#title', text: 'x'.repeat(9000) }),
    });
    assert.equal(tooBig.status, 413);

    const first = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({ page: '/page', selector: '#a', text: 'one' }),
    });
    assert.equal(first.status, 201);

    const second = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({ page: '/page', selector: '#b', text: 'two' }),
    });
    assert.equal(second.status, 201);

    const third = await fetch(`http://127.0.0.1:${proxyPort}${COMMENTS_API_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({ page: '/page', selector: '#c', text: 'three' }),
    });
    assert.equal(third.status, 413);
  });
});
