import http from 'node:http';

const MAX_BODY_BYTES = 1024;
const CSP_HEADER =
  "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'";

const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>LocalSharing Comments Dashboard</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 24px; background: #f3f4f6; color: #111827; }
    .wrap { max-width: 760px; margin: 0 auto; }
    header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
    h1 { font-size: 1.25rem; margin: 0; }
    .filters { display: flex; gap: 8px; flex-wrap: wrap; }
    button { border: 1px solid #d1d5db; background: #ffffff; color: #111827; border-radius: 6px; padding: 6px 12px; font: inherit; font-size: 13px; cursor: pointer; }
    button.active { background: #111827; color: #ffffff; border-color: #111827; }
    button.danger { color: #b91c1c; border-color: #fecaca; }
    .card { background: #ffffff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 14px; margin-bottom: 10px; }
    .card.resolved { opacity: 0.72; }
    .meta { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; font-size: 12px; color: #4b5563; }
    .badge { padding: 2px 8px; border-radius: 999px; font-weight: 600; background: #dbeafe; color: #1d4ed8; }
    .badge.done { background: #dcfce7; color: #15803d; }
    .badge.num { background: #334155; color: #ffffff; }
    .badge.kind-bug { background: #dc2626; color: #ffffff; }
    .badge.kind-text { background: #d97706; color: #ffffff; }
    .badge.kind-design { background: #7c3aed; color: #ffffff; }
    .badge.kind-question { background: #2563eb; color: #ffffff; }
    .code { font-family: ui-monospace, monospace; background: #f3f4f6; padding: 2px 6px; border-radius: 4px; word-break: break-all; }
    .text { margin: 0 0 10px; white-space: pre-wrap; word-break: break-word; line-height: 1.4; }
    .actions { display: flex; gap: 8px; flex-wrap: wrap; }
    a.btn { border: 1px solid #d1d5db; background: #ffffff; color: #111827; border-radius: 6px; padding: 6px 12px; font: inherit; font-size: 13px; cursor: pointer; text-decoration: none; }
    .empty { color: #6b7280; background: #ffffff; border: 1px dashed #d1d5db; border-radius: 10px; padding: 24px; text-align: center; }
    .error { color: #b91c1c; margin: 0 0 12px; font-size: 13px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1 id="heading">Comments</h1>
      <div class="filters" id="filters"></div>
    </header>
    <p id="error" class="error" hidden></p>
    <main id="list"></main>
  </div>
  <script src="/dashboard.js" defer></script>
</body>
</html>`;

const DASHBOARD_JS = `(() => {
  const heading = document.getElementById('heading');
  const filtersEl = document.getElementById('filters');
  const errorEl = document.getElementById('error');
  const listEl = document.getElementById('list');

  let comments = [];
  let filter = 'all';
  let shareBaseUrl = '';

  const TYPE_LABELS = { bug: 'Bug', text: 'Text', design: 'Design', question: 'Question' };

  function buildJumpUrl(item) {
    if (!shareBaseUrl || typeof item.page !== 'string') return null;
    if (!item.page.startsWith('/') || item.page.startsWith('//')) return null;
    try {
      const target = new URL(item.page, shareBaseUrl);
      if (target.origin !== new URL(shareBaseUrl).origin) return null;
      target.hash = '__ls_highlight=' + encodeURIComponent(item.id);
      return target.toString();
    } catch {
      return null;
    }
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

  function showError(msg) {
    if (!msg) {
      errorEl.hidden = true;
      errorEl.textContent = '';
      return;
    }
    errorEl.hidden = false;
    errorEl.textContent = msg;
  }

  function renderFilters() {
    while (filtersEl.firstChild) filtersEl.removeChild(filtersEl.firstChild);
    const openCount = comments.filter((c) => !c.resolved).length;
    const resolvedCount = comments.length - openCount;
    heading.textContent = 'Comments (' + openCount + ' open, ' + resolvedCount + ' resolved)';

    const defs = [
      ['all', 'All (' + comments.length + ')'],
      ['open', 'Open (' + openCount + ')'],
      ['resolved', 'Resolved (' + resolvedCount + ')'],
    ];
    for (const [key, label] of defs) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = label;
      if (filter === key) btn.className = 'active';
      btn.addEventListener('click', () => {
        filter = key;
        render();
      });
      filtersEl.appendChild(btn);
    }

    const refreshBtn = document.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.textContent = 'Refresh';
    refreshBtn.addEventListener('click', () => load());
    filtersEl.appendChild(refreshBtn);
  }

  function renderList() {
    while (listEl.firstChild) listEl.removeChild(listEl.firstChild);
    const visible = comments.filter((c) => {
      if (filter === 'open') return !c.resolved;
      if (filter === 'resolved') return Boolean(c.resolved);
      return true;
    });

    if (visible.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty';
      empty.textContent = 'No comments to show.';
      listEl.appendChild(empty);
      return;
    }

    const pageCounts = new Map();
    const numById = new Map();
    for (const c of comments) {
      const next = (pageCounts.get(c.page) || 0) + 1;
      pageCounts.set(c.page, next);
      numById.set(c.id, next);
    }

    for (const item of visible) {
      const card = document.createElement('article');
      card.className = item.resolved ? 'card resolved' : 'card';

      const meta = document.createElement('div');
      meta.className = 'meta';

      const numBadge = document.createElement('span');
      numBadge.className = 'badge num';
      numBadge.textContent = '#' + (numById.get(item.id) || 1);
      meta.appendChild(numBadge);

      const badge = document.createElement('span');
      badge.className = item.resolved ? 'badge done' : 'badge';
      badge.textContent = item.resolved ? 'Resolved' : 'Open';
      meta.appendChild(badge);

      if (item.kind && TYPE_LABELS[item.kind]) {
        const typeBadge = document.createElement('span');
        typeBadge.className = 'badge kind-' + item.kind;
        typeBadge.textContent = TYPE_LABELS[item.kind];
        meta.appendChild(typeBadge);
      }

      if (item.author) {
        const authorEl = document.createElement('span');
        authorEl.textContent = item.author;
        meta.appendChild(authorEl);
      }

      const page = document.createElement('span');
      page.className = 'code';
      page.textContent = item.page;

      const labelEl = document.createElement('span');
      labelEl.className = 'code';
      labelEl.textContent = item.label || 'Page element';

      if (item.viewport) {
        const vp = document.createElement('span');
        vp.textContent = item.viewport;
        meta.appendChild(vp);
      }

      const time = document.createElement('span');
      time.textContent = formatLocalTime(item.time);
      time.title = item.time || '';

      meta.appendChild(page);
      meta.appendChild(labelEl);
      meta.appendChild(time);

      const text = document.createElement('p');
      text.className = 'text';
      text.textContent = item.text;

      const actions = document.createElement('div');
      actions.className = 'actions';

      const jumpUrl = buildJumpUrl(item);
      if (jumpUrl) {
        const openLink = document.createElement('a');
        openLink.className = 'btn';
        openLink.href = jumpUrl;
        openLink.target = '_blank';
        openLink.rel = 'noopener noreferrer';
        openLink.textContent = 'Open & highlight';
        actions.appendChild(openLink);
      }

      const toggleBtn = document.createElement('button');
      toggleBtn.type = 'button';
      toggleBtn.textContent = item.resolved ? 'Reopen' : 'Resolve';
      toggleBtn.addEventListener('click', async () => {
        try {
          const res = await fetch('/api/comments/' + encodeURIComponent(item.id) + '/resolve', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ resolved: !item.resolved }),
          });
          if (!res.ok) {
            showError('Failed to update comment.');
            return;
          }
          const updated = await res.json();
          const idx = comments.findIndex((c) => c.id === updated.id);
          if (idx !== -1) comments[idx] = updated;
          showError('');
          render();
        } catch {
          showError('Network error while updating comment.');
        }
      });

      const deleteBtn = document.createElement('button');
      deleteBtn.type = 'button';
      deleteBtn.className = 'danger';
      deleteBtn.textContent = 'Delete';
      deleteBtn.addEventListener('click', async () => {
        try {
          const res = await fetch('/api/comments/' + encodeURIComponent(item.id), {
            method: 'DELETE',
          });
          if (!res.ok) {
            showError('Failed to delete comment.');
            return;
          }
          comments = comments.filter((c) => c.id !== item.id);
          showError('');
          render();
        } catch {
          showError('Network error while deleting comment.');
        }
      });

      actions.appendChild(toggleBtn);
      actions.appendChild(deleteBtn);

      card.appendChild(meta);
      card.appendChild(text);
      card.appendChild(actions);
      listEl.appendChild(card);
    }
  }

  function render() {
    renderFilters();
    renderList();
  }

  async function load() {
    try {
      const res = await fetch('/api/comments');
      if (!res.ok) {
        showError('Failed to load comments.');
        return;
      }
      const headerUrl = res.headers.get('x-share-url');
      if (headerUrl) shareBaseUrl = headerUrl;
      const data = await res.json();
      comments = Array.isArray(data) ? data : [];
      showError('');
      render();
    } catch {
      showError('Network error while loading comments.');
    }
  }

  load();
})();
`;

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

function isAllowedHost(req, port) {
  const host = String(req.headers.host || '').toLowerCase();
  return (
    host === `127.0.0.1:${port}` ||
    host === `localhost:${port}` ||
    host === `[::1]:${port}`
  );
}

function isAllowedOrigin(req, port) {
  const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
    return false;
  }
  const origin = req.headers.origin;
  if (!origin) return true;
  const lower = String(origin).toLowerCase();
  return (
    lower === `http://127.0.0.1:${port}` ||
    lower === `http://localhost:${port}` ||
    lower === `http://[::1]:${port}`
  );
}

function readOptionalJson(req, limitBytes) {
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

function decodeId(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export function createDashboardServer(commentsStore, { getShareUrl } = {}) {
  const server = http.createServer(async (req, res) => {
    const port = server.address()?.port;
    if (port && !isAllowedHost(req, port)) {
      sendJson(res, 403, { error: 'Forbidden host' });
      return;
    }

    if ((req.method === 'POST' || req.method === 'DELETE') && port && !isAllowedOrigin(req, port)) {
      sendJson(res, 403, { error: 'Forbidden origin' });
      return;
    }

    let pathname;
    try {
      pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname;
    } catch {
      sendJson(res, 400, { error: 'Invalid URL' });
      return;
    }

    if (req.method === 'GET' && pathname === '/') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'content-security-policy': CSP_HEADER,
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'cache-control': 'no-store',
      });
      res.end(DASHBOARD_HTML);
      return;
    }

    if (req.method === 'GET' && pathname === '/dashboard.js') {
      res.writeHead(200, {
        'content-type': 'application/javascript; charset=utf-8',
        'x-content-type-options': 'nosniff',
        'cache-control': 'no-store',
      });
      res.end(DASHBOARD_JS);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/comments') {
      const shareUrl = typeof getShareUrl === 'function' ? getShareUrl() : '';
      if (shareUrl) {
        res.setHeader('X-Share-Url', shareUrl);
      }
      sendJson(res, 200, commentsStore.list());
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
        body = await readOptionalJson(req, MAX_BODY_BYTES);
      } catch (err) {
        const status = err.statusCode || 400;
        res.writeHead(status, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          connection: 'close',
        });
        res.end(JSON.stringify({ error: err.message }), () => req.destroy());
        return;
      }
      const nextResolved = typeof body?.resolved === 'boolean' ? body.resolved : true;
      const result = await commentsStore.setResolved(id, nextResolved);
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
      const result = await commentsStore.remove(id);
      sendJson(res, result.status, result.body);
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });
  return server;
}
