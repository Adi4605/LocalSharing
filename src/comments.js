import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const COMMENTS_API_PATH = '/__share/comments';
export const COMMENT_SCRIPT_PATH = '/__share/comment.js';
export const DEFAULT_COMMENTS_FILE = 'comments.json';

export const MAX_BODY_BYTES = 8192;
export const MAX_PAGE_LEN = 2048;
export const MAX_SELECTOR_LEN = 512;
export const MAX_LABEL_LEN = 120;
export const MAX_TEXT_LEN = 2000;
export const MAX_COMMENTS = 1000;

const SCRIPT_TAG = `<script src="${COMMENT_SCRIPT_PATH}" defer></script>`;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const CLIENT_SCRIPT = `(() => {
  if (window.__localSharingCommentsLoaded) return;
  window.__localSharingCommentsLoaded = true;

  const API_URL = '${COMMENTS_API_PATH}';
  const host = document.createElement('div');
  host.setAttribute('data-localsharing-ui', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    ':host { all: initial; position: fixed; inset: 0; pointer-events: none; z-index: 2147483647; font-family: system-ui, -apple-system, sans-serif; font-size: 13px; color: #111827; }',
    '.ls-bar { position: fixed; right: 16px; bottom: 16px; z-index: 2147483646; display: flex; gap: 8px; pointer-events: auto; }',
    '.ls-btn { border: 1px solid #d1d5db; background: #ffffff; color: #111827; border-radius: 999px; padding: 8px 14px; font: inherit; font-weight: 600; cursor: pointer; box-shadow: 0 2px 8px rgba(0,0,0,0.12); }',
    '.ls-btn.active { background: #111827; color: #ffffff; border-color: #111827; }',
    '.ls-highlight { position: fixed; pointer-events: none; z-index: 2147483644; border: 2px solid #2563eb; background: rgba(37,99,235,0.08); border-radius: 2px; display: none; }',
    '.ls-panel { position: fixed; right: 16px; bottom: 60px; width: 320px; max-height: 60vh; overflow: auto; z-index: 2147483646; background: #ffffff; border: 1px solid #d1d5db; border-radius: 10px; box-shadow: 0 8px 24px rgba(0,0,0,0.16); padding: 12px; display: none; pointer-events: auto; }',
    '.ls-panel.open { display: block; }',
    '.ls-title { margin: 0 0 8px; font-size: 14px; font-weight: 700; }',
    '.ls-form { display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px; }',
    '.ls-selector { font-family: ui-monospace, monospace; font-size: 11px; color: #374151; background: #f3f4f6; padding: 4px 6px; border-radius: 4px; word-break: break-all; }',
    '.ls-textarea { width: 100%; box-sizing: border-box; min-height: 70px; padding: 8px; border: 1px solid #d1d5db; border-radius: 6px; font: inherit; resize: vertical; }',
    '.ls-actions { display: flex; gap: 8px; justify-content: flex-end; }',
    '.ls-error { color: #b91c1c; font-size: 12px; margin: 0; }',
    '.ls-list { display: flex; flex-direction: column; gap: 8px; }',
    '.ls-item { border: 1px solid #e5e7eb; border-radius: 6px; padding: 8px; background: #f9fafb; cursor: pointer; }',
    '.ls-item.ls-active { border-color: #2563eb; background: #eff6ff; }',
    '.ls-item-text { margin: 4px 0; white-space: pre-wrap; word-break: break-word; }',
    '.ls-item-time { font-size: 11px; color: #6b7280; }',
    '.ls-empty { color: #6b7280; font-size: 12px; margin: 0; }',
  ].join('\\n');
  shadow.appendChild(style);

  const highlight = document.createElement('div');
  highlight.className = 'ls-highlight';
  shadow.appendChild(highlight);

  const bar = document.createElement('div');
  bar.className = 'ls-bar';

  const modeBtn = document.createElement('button');
  modeBtn.type = 'button';
  modeBtn.className = 'ls-btn';
  modeBtn.textContent = 'Add comment';

  const listBtn = document.createElement('button');
  listBtn.type = 'button';
  listBtn.className = 'ls-btn';
  listBtn.textContent = 'Comments (0)';

  const reportBtn = document.createElement('button');
  reportBtn.type = 'button';
  reportBtn.className = 'ls-btn';
  reportBtn.textContent = 'Report';

  bar.appendChild(modeBtn);
  bar.appendChild(listBtn);
  bar.appendChild(reportBtn);
  shadow.appendChild(bar);

  const panel = document.createElement('div');
  panel.className = 'ls-panel';
  shadow.appendChild(panel);

  let commenting = false;
  let panelOpen = false;
  let selectedSelector = null;
  let selectedLabel = null;
  let highlightedCommentId = null;
  let comments = [];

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

  function extractLabel(el) {
    if (!el || el.nodeType !== 1) return '';
    const raw =
      (typeof el.innerText === 'string' && el.innerText) ||
      (typeof el.textContent === 'string' && el.textContent) ||
      el.getAttribute('aria-label') ||
      el.getAttribute('alt') ||
      el.getAttribute('placeholder') ||
      el.getAttribute('title') ||
      el.tagName.toLowerCase();
    return String(raw).replace(/\\s+/g, ' ').trim().slice(0, ${MAX_LABEL_LEN});
  }

  function currentPage() {
    return location.pathname + location.search;
  }

  function isOwnElement(el) {
    return el === host || (el && typeof el.composedPath === 'function' && el.composedPath().includes(host));
  }

  function cssEscape(value) {
    if (window.CSS && typeof window.CSS.escape === 'function') return window.CSS.escape(value);
    return String(value).replace(/[^a-zA-Z0-9_-]/g, '\\\\$&');
  }

  function buildSelector(el) {
    if (!el || el.nodeType !== 1) return 'body';
    if (el.id) {
      const byId = '#' + cssEscape(el.id);
      if (document.querySelectorAll(byId).length === 1) return byId;
    }
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1 && parts.length < 6) {
      if (node.id) {
        const byId = '#' + cssEscape(node.id);
        if (document.querySelectorAll(byId).length === 1) {
          parts.unshift(byId);
          break;
        }
      }
      const tag = node.tagName.toLowerCase();
      let part = tag;
      const parent = node.parentElement;
      if (parent) {
        const sameTag = Array.from(parent.children).filter((c) => c.tagName === node.tagName);
        if (sameTag.length > 1) {
          part += ':nth-of-type(' + (sameTag.indexOf(node) + 1) + ')';
        }
      }
      parts.unshift(part);
      const candidate = parts.join(' > ');
      try {
        if (document.querySelectorAll(candidate).length === 1) return candidate;
      } catch {}
      node = parent;
    }
    return parts.join(' > ').slice(0, ${MAX_SELECTOR_LEN});
  }

  function showHighlight(el) {
    if (!el || el.nodeType !== 1) {
      highlight.style.display = 'none';
      return;
    }
    const rect = el.getBoundingClientRect();
    highlight.style.display = 'block';
    highlight.style.left = rect.left + 'px';
    highlight.style.top = rect.top + 'px';
    highlight.style.width = rect.width + 'px';
    highlight.style.height = rect.height + 'px';
  }

  function updateCount() {
    listBtn.textContent = 'Comments (' + comments.length + ')';
  }

  function renderPanel(errorText) {
    while (panel.firstChild) panel.removeChild(panel.firstChild);
    panel.classList.toggle('open', panelOpen);
    if (!panelOpen) return;

    const title = document.createElement('h2');
    title.className = 'ls-title';
    title.textContent = selectedSelector ? 'New comment' : 'Page comments';
    panel.appendChild(title);

    if (selectedSelector) {
      const form = document.createElement('form');
      form.className = 'ls-form';

      const sel = document.createElement('div');
      sel.className = 'ls-selector';
      sel.textContent = selectedLabel || selectedSelector;
      sel.title = selectedSelector;
      form.appendChild(sel);

      const textarea = document.createElement('textarea');
      textarea.className = 'ls-textarea';
      textarea.maxLength = ${MAX_TEXT_LEN};
      textarea.required = true;
      textarea.placeholder = 'Leave feedback for this element...';
      form.appendChild(textarea);

      if (errorText) {
        const errEl = document.createElement('p');
        errEl.className = 'ls-error';
        errEl.textContent = errorText;
        form.appendChild(errEl);
      }

      const actions = document.createElement('div');
      actions.className = 'ls-actions';

      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'ls-btn';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.addEventListener('click', () => {
        selectedSelector = null;
        selectedLabel = null;
        highlight.style.display = 'none';
        renderPanel();
      });

      const saveBtn = document.createElement('button');
      saveBtn.type = 'submit';
      saveBtn.className = 'ls-btn active';
      saveBtn.textContent = 'Save';

      actions.appendChild(cancelBtn);
      actions.appendChild(saveBtn);
      form.appendChild(actions);

      form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const text = textarea.value.trim();
        if (!text) return;
        saveBtn.disabled = true;
        try {
          const res = await fetch(API_URL, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              page: currentPage(),
              selector: selectedSelector,
              label: selectedLabel || undefined,
              text,
            }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            renderPanel(data.error || 'Failed to save comment');
            return;
          }
          comments.push(data);
          updateCount();
          selectedSelector = null;
          selectedLabel = null;
          highlight.style.display = 'none';
          renderPanel();
        } catch {
          renderPanel('Network error');
        } finally {
          saveBtn.disabled = false;
        }
      });

      panel.appendChild(form);
      textarea.focus();
    }

    const list = document.createElement('div');
    list.className = 'ls-list';

    if (comments.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'ls-empty';
      empty.textContent = 'No comments yet on this page.';
      list.appendChild(empty);
    } else {
      for (const item of comments) {
        const card = document.createElement('div');
        card.className = item.id === highlightedCommentId ? 'ls-item ls-active' : 'ls-item';

        const sel = document.createElement('div');
        sel.className = 'ls-selector';
        sel.textContent = item.label || item.selector;
        sel.title = item.selector;

        const text = document.createElement('div');
        text.className = 'ls-item-text';
        text.textContent = item.text;

        const time = document.createElement('div');
        time.className = 'ls-item-time';
        time.textContent = formatLocalTime(item.time);
        time.title = item.time || '';

        card.appendChild(sel);
        card.appendChild(text);
        card.appendChild(time);
        card.addEventListener('click', () => {
          highlightedCommentId = item.id;
          try {
            const target = document.querySelector(item.selector);
            if (target) {
              target.scrollIntoView({ behavior: 'smooth', block: 'center' });
              showHighlight(target);
            }
          } catch {}
          renderPanel();
        });
        list.appendChild(card);
      }
    }

    panel.appendChild(list);
  }

  function applyHashHighlight(retriesLeft = 2) {
    const match = location.hash.match(/^#__ls_highlight=([^&]+)$/);
    if (!match) return;
    let id;
    try {
      id = decodeURIComponent(match[1]);
    } catch {
      return;
    }
    const item = comments.find((c) => c.id === id);
    if (!item) return;
    highlightedCommentId = item.id;
    panelOpen = true;
    renderPanel();
    try {
      const target = document.querySelector(item.selector);
      if (target) {
        target.scrollIntoView({ behavior: 'smooth', block: 'center' });
        showHighlight(target);
        return;
      }
    } catch {}
    if (retriesLeft > 0) {
      setTimeout(() => applyHashHighlight(retriesLeft - 1), 300);
    }
  }

  async function loadComments() {
    try {
      const res = await fetch(API_URL + '?page=' + encodeURIComponent(currentPage()));
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data)) {
        comments = data;
        updateCount();
        applyHashHighlight();
        if (panelOpen) renderPanel();
      }
    } catch {}
  }

  function setCommentMode(next) {
    commenting = next;
    modeBtn.classList.toggle('active', commenting);
    modeBtn.textContent = commenting ? 'Click an element...' : 'Add comment';
    if (!commenting) highlight.style.display = 'none';
  }

  modeBtn.addEventListener('click', () => {
    setCommentMode(!commenting);
  });

  listBtn.addEventListener('click', () => {
    panelOpen = !panelOpen;
    if (!panelOpen) {
      selectedSelector = null;
      selectedLabel = null;
    }
    renderPanel();
  });

  reportBtn.addEventListener('click', async () => {
    const reason = window.prompt('Describe the abuse or issue to report:');
    if (!reason || !reason.trim()) return;
    try {
      const res = await fetch('/__share/report', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ reason: reason.trim().slice(0, 500) }),
      });
      reportBtn.textContent = res.ok ? 'Reported' : 'Report failed';
      setTimeout(() => { reportBtn.textContent = 'Report'; }, 3000);
    } catch {
      reportBtn.textContent = 'Report failed';
    }
  });

  document.addEventListener('mousemove', (ev) => {
    if (!commenting || isOwnElement(ev)) return;
    showHighlight(ev.target);
  }, true);

  document.addEventListener('click', (ev) => {
    if (!commenting || isOwnElement(ev)) return;
    ev.preventDefault();
    ev.stopPropagation();
    selectedSelector = buildSelector(ev.target);
    selectedLabel = extractLabel(ev.target);
    showHighlight(ev.target);
    setCommentMode(false);
    panelOpen = true;
    renderPanel();
  }, true);

  function mountWidget() {
    const target = document.body || document.documentElement;
    if (target && !host.isConnected) {
      target.appendChild(host);
    }
    loadComments();
  }

  if (document.body || document.readyState !== 'loading') {
    mountWidget();
  } else {
    document.addEventListener('DOMContentLoaded', mountWidget, { once: true });
  }
})();
`;

export function shouldInjectHtml(proxyRes) {
  const status = proxyRes.statusCode ?? 200;
  if (status === 204 || status === 304) return false;
  if (proxyRes.headers['content-encoding']) return false;
  const contentType = String(proxyRes.headers['content-type'] || '');
  return contentType.toLowerCase().includes('text/html');
}

export function injectCommentScript(htmlBuffer) {
  const html = htmlBuffer.toString('utf8');
  const match = html.match(/<\/body\s*>/gi);
  if (match) {
    const lower = html.toLowerCase();
    const lastIdx = lower.lastIndexOf(match[match.length - 1].toLowerCase());
    return Buffer.from(`${html.slice(0, lastIdx)}${SCRIPT_TAG}${html.slice(lastIdx)}`, 'utf8');
  }
  return Buffer.from(`${html}${SCRIPT_TAG}`, 'utf8');
}

export function validateComment(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { error: 'Comment payload must be a JSON object' };
  }

  const { page, selector, text, label } = input;
  if (typeof page !== 'string' || typeof selector !== 'string' || typeof text !== 'string') {
    return { error: 'Fields "page", "selector", and "text" must be strings' };
  }

  const cleanPage = page.trim();
  const cleanSelector = selector.trim();
  const cleanText = text.trim();
  let cleanLabel = null;
  if (label !== undefined && label !== null) {
    if (typeof label !== 'string') {
      return { error: 'Field "label" must be a string' };
    }
    const normalized = label.replace(/\s+/g, ' ').trim();
    if (normalized.length > MAX_LABEL_LEN) {
      return { error: `Field "label" must be at most ${MAX_LABEL_LEN} characters` };
    }
    cleanLabel = normalized || null;
  }

  if (!cleanPage || cleanPage.length > MAX_PAGE_LEN) {
    return { error: `Field "page" must be 1-${MAX_PAGE_LEN} characters` };
  }
  if (!cleanPage.startsWith('/') || cleanPage.startsWith('//') || CONTROL_CHAR_RE.test(page)) {
    return { error: 'Field "page" must be a valid relative path' };
  }

  if (!cleanSelector || cleanSelector.length > MAX_SELECTOR_LEN || CONTROL_CHAR_RE.test(selector)) {
    return { error: `Field "selector" must be 1-${MAX_SELECTOR_LEN} characters` };
  }

  if (!cleanText || cleanText.length > MAX_TEXT_LEN) {
    return { error: `Field "text" must be 1-${MAX_TEXT_LEN} characters` };
  }

  return {
    value: {
      page: cleanPage,
      selector: cleanSelector,
      label: cleanLabel,
      text: cleanText,
    },
  };
}

function readJsonBody(req, limitBytes) {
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
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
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

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

function loadExistingComments(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const raw = fs.readFileSync(filePath, 'utf8');
  if (!raw.trim()) return [];
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed)) {
    throw new Error(`Comments file ${filePath} must contain a JSON array`);
  }
  return parsed;
}

export function createCommentsStore(
  filePath = DEFAULT_COMMENTS_FILE,
  { maxComments = MAX_COMMENTS, maxBodyBytes = MAX_BODY_BYTES, now = () => new Date().toISOString() } = {}
) {
  const resolvedPath = path.resolve(filePath);
  const comments = loadExistingComments(resolvedPath);
  let writeChain = Promise.resolve();

  function persist() {
    const snapshot = `${JSON.stringify(comments, null, 2)}\n`;
    const tmpPath = `${resolvedPath}.tmp`;
    const next = writeChain.catch(() => {}).then(async () => {
      await fs.promises.mkdir(path.dirname(resolvedPath), { recursive: true });
      await fs.promises.writeFile(tmpPath, snapshot, 'utf8');
      await fs.promises.rename(tmpPath, resolvedPath);
    });
    writeChain = next;
    return next;
  }

  function list(pageFilter) {
    if (typeof pageFilter === 'string' && pageFilter.length > 0) {
      return comments.filter((c) => c.page === pageFilter);
    }
    return [...comments];
  }

  async function add(input) {
    const validated = validateComment(input);
    if (validated.error) {
      return { status: 400, body: { error: validated.error } };
    }
    if (comments.length >= maxComments) {
      return { status: 413, body: { error: 'Comment limit reached' } };
    }

    const record = {
      id: crypto.randomUUID(),
      page: validated.value.page,
      selector: validated.value.selector,
      label: validated.value.label,
      text: validated.value.text,
      time: now(),
      resolved: false,
    };
    comments.push(record);
    await persist();
    return { status: 201, body: record };
  }

  async function setResolved(id, resolved = true) {
    if (typeof id !== 'string' || !id) {
      return { status: 400, body: { error: 'Invalid comment id' } };
    }
    const target = comments.find((c) => c.id === id);
    if (!target) {
      return { status: 404, body: { error: 'Comment not found' } };
    }
    target.resolved = Boolean(resolved);
    await persist();
    return { status: 200, body: target };
  }

  async function remove(id) {
    if (typeof id !== 'string' || !id) {
      return { status: 400, body: { error: 'Invalid comment id' } };
    }
    const idx = comments.findIndex((c) => c.id === id);
    if (idx === -1) {
      return { status: 404, body: { error: 'Comment not found' } };
    }
    comments.splice(idx, 1);
    await persist();
    return { status: 200, body: { ok: true, id } };
  }

  function handleRequest(req, res) {
    let parsedUrl;
    try {
      parsedUrl = new URL(req.url || '/', 'http://localhost');
    } catch {
      sendJson(res, 400, { error: 'Invalid URL' });
      return true;
    }

    if (parsedUrl.pathname === COMMENT_SCRIPT_PATH && req.method === 'GET') {
      res.writeHead(200, {
        'content-type': 'application/javascript; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
      });
      res.end(CLIENT_SCRIPT);
      return true;
    }

    if (parsedUrl.pathname === COMMENTS_API_PATH) {
      if (req.method === 'GET') {
        const pageFilter = parsedUrl.searchParams.get('page');
        sendJson(res, 200, list(pageFilter));
        return true;
      }

      if (req.method === 'POST') {
        (async () => {
          let rawBody;
          try {
            rawBody = await readJsonBody(req, maxBodyBytes);
          } catch (err) {
            const status = err.statusCode || 400;
            res.writeHead(status, {
              'content-type': 'application/json; charset=utf-8',
              'cache-control': 'no-store',
              connection: 'close',
            });
            res.end(
              JSON.stringify({
                error: status === 413 ? 'Request body too large' : 'Invalid request',
              }),
              () => req.destroy()
            );
            return;
          }

          let payload;
          try {
            payload = JSON.parse(rawBody);
          } catch {
            sendJson(res, 400, { error: 'Invalid JSON body' });
            return;
          }

          try {
            const result = await add(payload);
            sendJson(res, result.status, result.body);
          } catch {
            sendJson(res, 500, { error: 'Failed to save comment' });
          }
        })();
        return true;
      }

      sendJson(res, 405, { error: 'Method not allowed' });
      return true;
    }

    return false;
  }

  return {
    filePath: resolvedPath,
    list,
    add,
    setResolved,
    remove,
    handleRequest,
  };
}
