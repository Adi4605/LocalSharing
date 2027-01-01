import crypto from 'node:crypto';
import http from 'node:http';

const SESSION_COOKIE = 'ls_dash_session';
const MAX_BODY_BYTES = 2048;
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const SAFE_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const CSP_HEADER = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "connect-src 'self'",
  "img-src 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ');

const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
};

const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>LocalSharing Dashboard</title>
  <link rel="stylesheet" href="/dashboard.css">
</head>
<body>
  <div id="root" class="wrap"></div>
  <script src="/app.js" defer></script>
</body>
</html>`;

const DASHBOARD_CSS = `
* { box-sizing: border-box; }
body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 24px; background: #f3f4f6; color: #111827; }
.wrap { max-width: 960px; margin: 0 auto; }
header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; }
h1 { font-size: 1.35rem; margin: 0; }
h2 { font-size: 1.05rem; margin: 20px 0 10px; }
.row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; }
.card { background: #ffffff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 14px; }
.card.muted { opacity: 0.72; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; background: #e5e7eb; color: #374151; }
.badge.live { background: #dcfce7; color: #15803d; }
.badge.open { background: #dbeafe; color: #1d4ed8; }
.badge.revoked { background: #fee2e2; color: #b91c1c; }
.badge.num { background: #334155; color: #ffffff; }
.badge.kind-bug { background: #dc2626; color: #ffffff; }
.badge.kind-text { background: #d97706; color: #ffffff; }
.badge.kind-design { background: #7c3aed; color: #ffffff; }
.badge.kind-question { background: #2563eb; color: #ffffff; }
.code { font-family: ui-monospace, monospace; font-size: 12px; background: #f3f4f6; padding: 2px 6px; border-radius: 4px; word-break: break-all; }
.meta { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; font-size: 12px; color: #4b5563; margin-bottom: 8px; }
.text { margin: 0 0 10px; white-space: pre-wrap; word-break: break-word; line-height: 1.45; }
.error { color: #b91c1c; background: #fef2f2; border: 1px solid #fecaca; border-radius: 8px; padding: 8px 12px; margin: 0 0 12px; font-size: 13px; }
.empty { color: #6b7280; background: #ffffff; border: 1px dashed #d1d5db; border-radius: 10px; padding: 20px; text-align: center; }
button, a.btn { border: 1px solid #d1d5db; background: #ffffff; color: #111827; border-radius: 6px; padding: 6px 12px; font: inherit; font-size: 13px; cursor: pointer; text-decoration: none; display: inline-block; }
button.primary { background: #111827; color: #ffffff; border-color: #111827; }
button.danger { color: #b91c1c; border-color: #fecaca; }
input[type="password"], input[type="text"] { width: 100%; padding: 8px 10px; border: 1px solid #d1d5db; border-radius: 6px; font: inherit; margin-bottom: 10px; }
.login-box { max-width: 380px; margin: 12vh auto; }
.stack { display: flex; flex-direction: column; gap: 10px; }
`;

const DASHBOARD_JS = `(() => {
  const root = document.getElementById('root');
  const state = {
    user: null,
    csrfToken: null,
    shares: [],
    comments: [],
    projectFilter: 'all',
    statusFilter: 'all',
    error: '',
  };

  function clear(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function h(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = String(text);
    return el;
  }

  function formatLocalTime(value) {
    if (!value) return '';
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return String(value);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
    });
  }

  function buildCommentHighlightUrl(share, comment) {
    if (!share || !share.url || share.status === 'revoked') return null;
    if (!comment || typeof comment.page !== 'string') return null;
    if (!comment.page.startsWith('/') || comment.page.startsWith('//')) return null;
    try {
      const target = new URL(comment.page, share.url);
      if (target.origin !== new URL(share.url).origin) return null;
      target.hash = '__ls_highlight=' + encodeURIComponent(comment.id);
      return target.toString();
    } catch {
      return null;
    }
  }

  async function api(url, { method = 'GET', body } = {}) {
    const headers = {};
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (method !== 'GET' && state.csrfToken) headers['x-csrf-token'] = state.csrfToken;
    const res = await fetch(url, {
      method,
      headers,
      credentials: 'same-origin',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || ('Request failed (' + res.status + ')'));
    }
    return data;
  }

  async function loadData() {
    try {
      const data = await api('/api/overview');
      state.shares = Array.isArray(data.shares) ? data.shares : [];
      state.comments = Array.isArray(data.comments) ? data.comments : [];
      state.error = '';
    } catch (err) {
      state.error = err.message;
    }
    render();
  }

  function renderLogin() {
    const box = h('div', 'card login-box');
    box.appendChild(h('h1', '', 'LocalSharing Dashboard'));
    box.appendChild(h('p', 'text', 'Sign in with your CLI API token to manage projects, live links, and comments.'));
    if (state.error) box.appendChild(h('p', 'error', state.error));

    const form = document.createElement('form');
    const input = document.createElement('input');
    input.type = 'password';
    input.autocomplete = 'off';
    input.placeholder = 'ls_...';
    input.required = true;
    const btn = h('button', 'primary', 'Sign in');
    btn.type = 'submit';
    form.appendChild(input);
    form.appendChild(btn);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/session', { method: 'POST', body: { token: input.value.trim() } });
        state.user = res.user;
        state.csrfToken = res.csrfToken;
        state.error = '';
        await loadData();
      } catch (err) {
        state.error = err.message;
        render();
      }
    });

    box.appendChild(form);
    root.appendChild(box);
  }

  function renderApp() {
    const header = document.createElement('header');
    header.appendChild(h('h1', '', 'LocalSharing Dashboard'));
    const right = h('div', 'row');
    right.appendChild(h('span', 'badge', state.user.login));

    const refreshBtn = h('button', '', 'Refresh');
    refreshBtn.type = 'button';
    refreshBtn.addEventListener('click', () => loadData());
    right.appendChild(refreshBtn);

    const logoutBtn = h('button', '', 'Sign out');
    logoutBtn.type = 'button';
    logoutBtn.addEventListener('click', async () => {
      try {
        await api('/api/session', { method: 'DELETE' });
      } catch {}
      state.user = null;
      state.csrfToken = null;
      state.shares = [];
      state.comments = [];
      render();
    });
    right.appendChild(logoutBtn);
    header.appendChild(right);
    root.appendChild(header);

    if (state.error) root.appendChild(h('p', 'error', state.error));

    // Projects section (grouped by project name or slug).
    const projectMap = new Map();
    for (const share of state.shares) {
      const key = share.project || share.slug;
      if (!projectMap.has(key)) projectMap.set(key, { name: key, shares: [], openComments: 0 });
      projectMap.get(key).shares.push(share);
    }
    const shareToProject = new Map(state.shares.map((s) => [s.id, s.project || s.slug]));
    for (const c of state.comments) {
      if (!c.resolved) {
        const key = shareToProject.get(c.shareId);
        if (key && projectMap.has(key)) projectMap.get(key).openComments += 1;
      }
    }

    root.appendChild(h('h2', '', 'Projects (' + projectMap.size + ')'));
    if (projectMap.size === 0) {
      root.appendChild(h('div', 'empty', 'No projects yet.'));
    } else {
      const grid = h('div', 'grid');
      for (const proj of projectMap.values()) {
        const liveCount = proj.shares.filter((s) => s.live).length;
        const card = h('article', 'card');
        card.appendChild(h('div', 'code', proj.name));
        const meta = h('div', 'meta');
        meta.appendChild(h('span', liveCount > 0 ? 'badge live' : 'badge', liveCount + ' live'));
        meta.appendChild(h('span', 'badge open', proj.openComments + ' open comments'));
        card.appendChild(meta);
        const filterBtn = h('button', state.projectFilter === proj.name ? 'primary' : '', 'Filter comments');
        filterBtn.type = 'button';
        filterBtn.addEventListener('click', () => {
          state.projectFilter = state.projectFilter === proj.name ? 'all' : proj.name;
          render();
        });
        card.appendChild(filterBtn);
        grid.appendChild(card);
      }
      root.appendChild(grid);
    }

    // Live links section.
    root.appendChild(h('h2', '', 'Links (' + state.shares.length + ')'));
    if (state.shares.length === 0) {
      root.appendChild(h('div', 'empty', 'No share links yet.'));
    } else {
      const stack = h('div', 'stack');
      for (const share of state.shares) {
        const card = h('article', share.status === 'revoked' ? 'card muted' : 'card');
        const meta = h('div', 'meta');
        const statusLabel = share.status === 'revoked' ? 'Revoked' : (share.live ? 'Live' : 'Offline');
        const badgeCls = share.status === 'revoked' ? 'badge revoked' : (share.live ? 'badge live' : 'badge');
        meta.appendChild(h('span', badgeCls, statusLabel));
        meta.appendChild(h('span', 'code', share.project || share.slug));
        meta.appendChild(h('span', 'code', share.slug));
        const expEl = h('span', '', 'Expires: ' + formatLocalTime(share.expiresAt));
        expEl.title = share.expiresAt || '';
        meta.appendChild(expEl);
        card.appendChild(meta);

        const actions = h('div', 'row');
        if (share.url && share.status !== 'revoked') {
          const link = h('a', 'btn', 'Open link');
          link.href = share.url;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          actions.appendChild(link);
        }
        if (share.status !== 'revoked') {
          const revokeBtn = h('button', 'danger', 'Revoke');
          revokeBtn.type = 'button';
          revokeBtn.addEventListener('click', async () => {
            try {
              await api('/api/shares/' + encodeURIComponent(share.id) + '/revoke', { method: 'POST' });
              await loadData();
            } catch (err) {
              state.error = err.message;
              render();
            }
          });
          actions.appendChild(revokeBtn);
        }
        card.appendChild(actions);
        stack.appendChild(card);
      }
      root.appendChild(stack);
    }

    // Comments section.
    const visibleComments = state.comments.filter((c) => {
      if (state.projectFilter !== 'all' && shareToProject.get(c.shareId) !== state.projectFilter) {
        return false;
      }
      if (state.statusFilter === 'open') return !c.resolved;
      if (state.statusFilter === 'resolved') return Boolean(c.resolved);
      return true;
    });

    const commentsHeader = h('div', 'row');
    commentsHeader.appendChild(h('h2', '', 'Comments (' + visibleComments.length + ')'));
    for (const [key, label] of [['all', 'All'], ['open', 'Open'], ['resolved', 'Resolved']]) {
      const btn = h('button', state.statusFilter === key ? 'primary' : '', label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        state.statusFilter = key;
        render();
      });
      commentsHeader.appendChild(btn);
    }
    root.appendChild(commentsHeader);

    if (visibleComments.length === 0) {
      root.appendChild(h('div', 'empty', 'No comments matching filter.'));
    } else {
      const TYPE_LABELS = { bug: 'Bug', text: 'Text', design: 'Design', question: 'Question' };
      const pageCounts = new Map();
      const numById = new Map();
      for (const item of state.comments) {
        const key = item.shareId + '::' + item.page;
        const next = (pageCounts.get(key) || 0) + 1;
        pageCounts.set(key, next);
        numById.set(item.id, next);
      }

      const stack = h('div', 'stack');
      const shareById = new Map(state.shares.map((s) => [s.id, s]));
      for (const c of visibleComments) {
        const card = h('article', c.resolved ? 'card muted' : 'card');
        const meta = h('div', 'meta');
        meta.appendChild(h('span', 'badge num', '#' + (numById.get(c.id) || 1)));
        meta.appendChild(h('span', c.resolved ? 'badge live' : 'badge open', c.resolved ? 'Resolved' : 'Open'));
        if (c.kind && TYPE_LABELS[c.kind]) {
          meta.appendChild(h('span', 'badge kind-' + c.kind, TYPE_LABELS[c.kind]));
        }
        if (c.author) {
          meta.appendChild(h('span', '', c.author));
        }
        meta.appendChild(h('span', 'code', shareToProject.get(c.shareId) || c.shareId));
        meta.appendChild(h('span', 'code', c.page));
        const elemEl = h('span', 'code', c.label || 'Page element');
        meta.appendChild(elemEl);
        if (c.viewport) {
          meta.appendChild(h('span', '', c.viewport));
        }
        const timeEl = h('span', '', formatLocalTime(c.time));
        timeEl.title = c.time || '';
        meta.appendChild(timeEl);
        card.appendChild(meta);
        card.appendChild(h('p', 'text', c.text));

        const actions = h('div', 'row');
        const jumpUrl = buildCommentHighlightUrl(shareById.get(c.shareId), c);
        if (jumpUrl) {
          const openBtn = h('a', 'btn', 'Open & highlight');
          openBtn.href = jumpUrl;
          openBtn.target = '_blank';
          openBtn.rel = 'noopener noreferrer';
          actions.appendChild(openBtn);
        }
        const resolveBtn = h('button', '', c.resolved ? 'Reopen' : 'Resolve');
        resolveBtn.type = 'button';
        resolveBtn.addEventListener('click', async () => {
          try {
            await api('/api/comments/' + encodeURIComponent(c.id) + '/resolve', {
              method: 'POST',
              body: { resolved: !c.resolved },
            });
            await loadData();
          } catch (err) {
            state.error = err.message;
            render();
          }
        });
        actions.appendChild(resolveBtn);

        const delBtn = h('button', 'danger', 'Delete');
        delBtn.type = 'button';
        delBtn.addEventListener('click', async () => {
          try {
            await api('/api/comments/' + encodeURIComponent(c.id), { method: 'DELETE' });
            await loadData();
          } catch (err) {
            state.error = err.message;
            render();
          }
        });
        actions.appendChild(delBtn);

        card.appendChild(actions);
        stack.appendChild(card);
      }
      root.appendChild(stack);
    }
  }

  function render() {
    clear(root);
    if (!state.user) renderLogin();
    else renderApp();
  }

  (async () => {
    try {
      const me = await api('/api/me');
      state.user = me.user;
      state.csrfToken = me.csrfToken;
      await loadData();
    } catch {
      render();
    }
  })();
})();
`;

function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return null;
}

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
  });
  res.end(JSON.stringify(body));
}

function readJson(req, limitBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let settled = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limitBytes) {
        settled = true;
        const err = new Error('Payload Too Large');
        err.statusCode = 413;
        req.pause();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error('Invalid JSON');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function safeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function decodeId(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export function createWebDashboardServer({
  appOrigin,
  baseDomain,
  shareScheme = 'https',
  sharePort,
  authStore,
  commentsStore,
  onShareRevoked,
  getLiveShareSlugs = () => new Set(),
  now = () => Date.now(),
} = {}) {
  if (!appOrigin || !baseDomain || !authStore || !commentsStore) {
    throw new Error('appOrigin, baseDomain, authStore, and commentsStore are required');
  }

  const parsedOrigin = new URL(appOrigin);
  const expectedOrigin = parsedOrigin.origin.toLowerCase();
  const expectedHost = parsedOrigin.host.toLowerCase();
  const expectedHostname = parsedOrigin.hostname.toLowerCase();
  const cleanBaseDomain = String(baseDomain).trim().toLowerCase().replace(/:\d+$/, '');
  const cookieSecure = parsedOrigin.protocol === 'https:';

  if (expectedHostname === cleanBaseDomain) {
    throw new Error('Dashboard origin must be separate from bare share domain');
  }

  const sessions = new Map();

  function formatShareUrl(slug) {
    if (typeof slug !== 'string' || !SAFE_SLUG_RE.test(slug)) return null;
    const defaultPort =
      (shareScheme === 'https' && sharePort === 443) ||
      (shareScheme === 'http' && sharePort === 80);
    const portSuffix = sharePort && !defaultPort ? `:${sharePort}` : '';
    return `${shareScheme}://${slug}.${cleanBaseDomain}${portSuffix}`;
  }

  function getSession(req) {
    const sid = getCookie(req.headers.cookie, SESSION_COOKIE);
    if (!sid) return null;
    const session = sessions.get(sid);
    if (!session) return null;
    if (now() >= session.expiresAt) {
      sessions.delete(sid);
      return null;
    }
    return { sid, ...session };
  }

  function checkCsrfOrigin(req) {
    const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
      return false;
    }
    const origin = req.headers.origin;
    if (origin && String(origin).toLowerCase() !== expectedOrigin) {
      return false;
    }
    return true;
  }

  function requireCsrfToken(req, session) {
    const provided = req.headers['x-csrf-token'];
    return safeEqualString(session.csrfToken, String(provided || ''));
  }

  function setSessionCookie(res, sid, maxAgeSeconds) {
    const parts = [
      `${SESSION_COOKIE}=${sid}`,
      'HttpOnly',
      'SameSite=Strict',
      'Path=/',
      `Max-Age=${maxAgeSeconds}`,
    ];
    if (cookieSecure) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  function clearSessionCookie(res) {
    const parts = [`${SESSION_COOKIE}=`, 'HttpOnly', 'SameSite=Strict', 'Path=/', 'Max-Age=0'];
    if (cookieSecure) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  return http.createServer(async (req, res) => {
    const reqHost = String(req.headers.host || '').toLowerCase();
    if (reqHost !== expectedHost) {
      sendJson(res, 403, { error: 'Forbidden host' });
      return;
    }

    let pathname;
    try {
      pathname = new URL(req.url || '/', expectedOrigin).pathname;
    } catch {
      sendJson(res, 400, { error: 'Invalid URL' });
      return;
    }

    if (req.method === 'GET' && pathname === '/') {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': 'text/html; charset=utf-8',
        'content-security-policy': CSP_HEADER,
      });
      res.end(DASHBOARD_HTML);
      return;
    }

    if (req.method === 'GET' && pathname === '/dashboard.css') {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': 'text/css; charset=utf-8',
      });
      res.end(DASHBOARD_CSS);
      return;
    }

    if (req.method === 'GET' && pathname === '/app.js') {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': 'application/javascript; charset=utf-8',
      });
      res.end(DASHBOARD_JS);
      return;
    }

    if (req.method === 'POST' || req.method === 'DELETE') {
      if (!checkCsrfOrigin(req)) {
        sendJson(res, 403, { error: 'CSRF origin check failed' });
        return;
      }
    }

    if (req.method === 'POST' && pathname === '/api/session') {
      let body;
      try {
        body = await readJson(req);
      } catch (err) {
        const status = err.statusCode || 400;
        res.writeHead(status, {
          ...SECURITY_HEADERS,
          'content-type': 'application/json; charset=utf-8',
          connection: 'close',
        });
        res.end(JSON.stringify({ error: err.message }), () => req.destroy());
        return;
      }

      const verified = await authStore.verifyToken(String(body?.token || ''));
      if (!verified) {
        sendJson(res, 401, { error: 'Invalid token' });
        return;
      }

      const sid = crypto.randomBytes(32).toString('hex');
      const csrfToken = crypto.randomBytes(24).toString('hex');
      sessions.set(sid, {
        user: { id: verified.user.id, login: verified.user.login },
        tokenId: verified.tokenId,
        csrfToken,
        expiresAt: now() + SESSION_TTL_MS,
      });

      setSessionCookie(res, sid, Math.floor(SESSION_TTL_MS / 1000));
      sendJson(res, 200, { ok: true, user: { id: verified.user.id, login: verified.user.login }, csrfToken });
      return;
    }

    const session = getSession(req);
    if (!session) {
      sendJson(res, 401, { error: 'Authentication required' });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/me') {
      sendJson(res, 200, { user: session.user, csrfToken: session.csrfToken });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/overview') {
      const [shares, comments] = await Promise.all([
        commentsStore.listSharesForUser(session.user.id),
        commentsStore.listCommentsForUser(session.user.id),
      ]);
      const liveSlugs = getLiveShareSlugs();
      const enrichedShares = shares.map((s) => ({
        ...s,
        live: s.status === 'active' && liveSlugs.has(s.slug),
        url: formatShareUrl(s.slug),
      }));
      sendJson(res, 200, { shares: enrichedShares, comments });
      return;
    }

    if (req.method === 'POST' || req.method === 'DELETE') {
      if (!requireCsrfToken(req, session)) {
        sendJson(res, 403, { error: 'Invalid CSRF token' });
        return;
      }
    }

    if (req.method === 'DELETE' && pathname === '/api/session') {
      sessions.delete(session.sid);
      clearSessionCookie(res);
      sendJson(res, 200, { ok: true });
      return;
    }

    const revokeMatch = pathname.match(/^\/api\/shares\/([^/]+)\/revoke$/);
    if (req.method === 'POST' && revokeMatch) {
      const shareId = decodeId(revokeMatch[1]);
      if (!shareId) {
        sendJson(res, 400, { error: 'Invalid share id' });
        return;
      }
      const revoked = await commentsStore.revokeShareForUser(session.user.id, shareId);
      if (!revoked) {
        sendJson(res, 404, { error: 'Share not found' });
        return;
      }
      if (onShareRevoked) onShareRevoked(shareId);
      sendJson(res, 200, revoked);
      return;
    }

    const resolveMatch = pathname.match(/^\/api\/comments\/([^/]+)\/resolve$/);
    if (req.method === 'POST' && resolveMatch) {
      const id = decodeId(resolveMatch[1]);
      if (!id) {
        sendJson(res, 400, { error: 'Invalid comment id' });
        return;
      }
      let body;
      try {
        body = await readJson(req);
      } catch (err) {
        const status = err.statusCode || 400;
        res.writeHead(status, {
          ...SECURITY_HEADERS,
          'content-type': 'application/json; charset=utf-8',
          connection: 'close',
        });
        res.end(JSON.stringify({ error: err.message }), () => req.destroy());
        return;
      }
      const nextResolved = typeof body?.resolved === 'boolean' ? body.resolved : true;
      const result = await commentsStore.setResolvedForUser(session.user.id, id, nextResolved);
      sendJson(res, result.status, result.body);
      return;
    }

    const deleteMatch = pathname.match(/^\/api\/comments\/([^/]+)$/);
    if (req.method === 'DELETE' && deleteMatch) {
      const id = decodeId(deleteMatch[1]);
      if (!id) {
        sendJson(res, 400, { error: 'Invalid comment id' });
        return;
      }
      const result = await commentsStore.removeForUser(session.user.id, id);
      sendJson(res, result.status, result.body);
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });
}
