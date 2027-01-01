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
export const MAX_AUTHOR_LEN = 80;
export const MAX_VIEWPORT_LEN = 32;
export const MAX_TEXT_LEN = 2000;
export const MAX_COMMENTS = 1000;
export const COMMENT_TYPES = Object.freeze(['bug', 'text', 'design', 'question']);

const VIEWPORT_RE = /^\d{1,5}x\d{1,5}$/;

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
    '.ls-label { font-size: 12px; font-weight: 600; color: #1f2937; background: #f3f4f6; padding: 5px 8px; border-radius: 6px; word-break: break-word; }',
    '.ls-row { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }',
    '.ls-input, .ls-select { width: 100%; box-sizing: border-box; padding: 6px 8px; border: 1px solid #d1d5db; border-radius: 6px; font: inherit; background: #ffffff; color: #111827; }',
    '.ls-textarea { width: 100%; box-sizing: border-box; min-height: 70px; padding: 8px; border: 1px solid #d1d5db; border-radius: 6px; font: inherit; resize: vertical; }',
    '.ls-actions { display: flex; gap: 8px; justify-content: flex-end; }',
    '.ls-error { color: #b91c1c; font-size: 12px; margin: 0; }',
    '.ls-notice { color: #92400e; background: #fef3c7; border: 1px solid #fcd34d; border-radius: 6px; padding: 6px 8px; font-size: 12px; margin: 0 0 8px; }',
    '.ls-list { display: flex; flex-direction: column; gap: 8px; }',
    '.ls-item { border: 1px solid #e5e7eb; border-radius: 6px; padding: 8px; background: #f9fafb; cursor: pointer; }',
    '.ls-item.ls-active { border-color: #2563eb; background: #eff6ff; }',
    '.ls-item-text { margin: 6px 0; white-space: pre-wrap; word-break: break-word; }',
    '.ls-item-meta { font-size: 11px; color: #6b7280; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }',
    '.ls-num { display: inline-flex; align-items: center; justify-content: center; min-width: 20px; height: 20px; padding: 0 5px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #ffffff; background: #334155; }',
    '.ls-badge { display: inline-block; padding: 1px 6px; border-radius: 999px; font-size: 11px; font-weight: 600; background: #e5e7eb; color: #374151; }',
    '.ls-kind-bug { background: #dc2626; color: #ffffff; }',
    '.ls-kind-text { background: #d97706; color: #ffffff; }',
    '.ls-kind-design { background: #7c3aed; color: #ffffff; }',
    '.ls-kind-question { background: #2563eb; color: #ffffff; }',
    '.ls-pin-layer { position: fixed; inset: 0; pointer-events: none; z-index: 2147483645; }',
    '.ls-pin { position: fixed; pointer-events: auto; transform: translate(-50%, -50%); min-width: 24px; height: 24px; padding: 0 6px; border: 2px solid #ffffff; border-radius: 999px; font: inherit; font-size: 11px; font-weight: 700; color: #ffffff; background: #334155; box-shadow: 0 2px 6px rgba(0,0,0,0.25); cursor: pointer; display: flex; align-items: center; justify-content: center; }',
    '.ls-empty { color: #6b7280; font-size: 12px; margin: 0; }',
  ].join('\\n');
  shadow.appendChild(style);

  const highlight = document.createElement('div');
  highlight.className = 'ls-highlight';
  shadow.appendChild(highlight);

  const pinLayer = document.createElement('div');
  pinLayer.className = 'ls-pin-layer';
  shadow.appendChild(pinLayer);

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
  let noticeText = '';
  let comments = [];

  const TYPE_LABELS = {
    bug: 'Bug',
    text: 'Text',
    design: 'Design',
    question: 'Question',
  };

  function kindClass(kind) {
    if (kind === 'bug' || kind === 'text' || kind === 'design' || kind === 'question') {
      return 'ls-kind-' + kind;
    }
    return '';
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

  function snippet(raw, maxLen = 50) {
    const clean = String(raw || '').replace(/\\s+/g, ' ').trim();
    if (!clean) return '';
    return clean.length > maxLen ? clean.slice(0, maxLen - 1) + '…' : clean;
  }

  function safeNodeText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.nodeValue || '';
    if (node.nodeType !== 1) return '';
    const t = node.tagName;
    if (t === 'INPUT' || t === 'TEXTAREA' || t === 'SELECT' || t === 'OPTION' || t === 'SCRIPT' || t === 'STYLE') {
      return '';
    }
    let out = '';
    for (const child of node.childNodes) {
      out += safeNodeText(child);
      if (out.length > 160) break;
    }
    return out;
  }

  function extractLabel(el) {
    if (!el || el.nodeType !== 1) return 'Page element';
    const tag = el.tagName.toLowerCase();
    const inputType = tag === 'input' ? String(el.getAttribute('type') || 'text').toLowerCase() : '';

    let role = '';
    if (tag === 'button' || (tag === 'input' && (inputType === 'button' || inputType === 'submit' || inputType === 'reset'))) {
      role = 'Button';
    } else if (tag === 'a') role = 'Link';
    else if (/^h[1-6]$/.test(tag)) role = 'Heading';
    else if (tag === 'p') role = 'Paragraph';
    else if (tag === 'img') role = 'Image';
    else if (tag === 'textarea') role = 'Text area';
    else if (tag === 'select') role = 'Dropdown';
    else if (tag === 'input') role = inputType === 'password' ? 'Password field' : 'Input field';
    else if (tag === 'li') role = 'List item';
    else if (tag === 'label') role = 'Label';
    else if (tag === 'nav') role = 'Navigation';
    else if (tag === 'header') role = 'Header';
    else if (tag === 'footer') role = 'Footer';
    else if (tag === 'section' || tag === 'article' || tag === 'main') role = 'Section';
    else role = tag === 'div' || tag === 'span' ? 'Element' : tag.charAt(0).toUpperCase() + tag.slice(1);

    // NEVER capture typed values from form fields (no .value, no textarea/select text).
    let text = '';
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      text =
        el.getAttribute('aria-label') ||
        (inputType === 'button' || inputType === 'submit' || inputType === 'reset' ? '' : el.getAttribute('placeholder')) ||
        el.getAttribute('title') ||
        '';
    } else if (tag === 'img') {
      text = el.getAttribute('alt') || el.getAttribute('aria-label') || el.getAttribute('title') || '';
    } else {
      text = el.getAttribute('aria-label') || safeNodeText(el) || el.getAttribute('title') || '';
    }

    const short = snippet(text, 50);
    return (short ? role + ' "' + short + '"' : role).slice(0, ${MAX_LABEL_LEN});
  }

  function currentViewport() {
    return String(window.innerWidth || 0) + 'x' + String(window.innerHeight || 0);
  }

  function getSavedAuthor() {
    try { return localStorage.getItem('__ls_author') || ''; } catch { return ''; }
  }

  function saveAuthor(name) {
    try {
      if (name) localStorage.setItem('__ls_author', name);
      else localStorage.removeItem('__ls_author');
    } catch {}
  }

  function renderPins() {
    while (pinLayer.firstChild) pinLayer.removeChild(pinLayer.firstChild);
    for (let i = 0; i < comments.length; i += 1) {
      const item = comments[i];
      let target = null;
      try { target = document.querySelector(item.selector); } catch {}
      if (!target) continue;
      const rect = target.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) continue;
      const pin = document.createElement('button');
      pin.type = 'button';
      pin.className = ('ls-pin ' + kindClass(item.kind)).trim();
      pin.textContent = String(i + 1);
      pin.title = (item.label || 'Comment') + ': ' + item.text;
      pin.style.left = Math.max(12, Math.min(window.innerWidth - 12, rect.left + rect.width - 4)) + 'px';
      pin.style.top = Math.max(12, Math.min(window.innerHeight - 12, rect.top + 4)) + 'px';
      pin.addEventListener('click', (ev) => {
        ev.stopPropagation();
        focusComment(item, true);
      });
      pinLayer.appendChild(pin);
    }
  }

  function focusComment(item, openPanel) {
    highlightedCommentId = item.id;
    noticeText = '';
    if (openPanel) panelOpen = true;
    let target = null;
    try { target = document.querySelector(item.selector); } catch {}
    if (target) {
      target.scrollIntoView({ behavior: 'smooth', block: 'center' });
      showHighlight(target);
      renderPanel();
      return true;
    }
    highlight.style.display = 'none';
    noticeText = 'Element is no longer on this page: ' + (item.label || 'Page element');
    renderPanel();
    return false;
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

    if (noticeText) {
      const notice = document.createElement('p');
      notice.className = 'ls-notice';
      notice.textContent = noticeText;
      panel.appendChild(notice);
    }

    if (selectedSelector) {
      const form = document.createElement('form');
      form.className = 'ls-form';

      const sel = document.createElement('div');
      sel.className = 'ls-label';
      sel.textContent = selectedLabel || 'Page element';
      form.appendChild(sel);

      const typeSelect = document.createElement('select');
      typeSelect.className = 'ls-select';
      for (const [val, label] of [['bug', 'Bug'], ['text', 'Text'], ['design', 'Design'], ['question', 'Question']]) {
        const opt = document.createElement('option');
        opt.value = val;
        opt.textContent = label;
        if (val === 'text') opt.selected = true;
        typeSelect.appendChild(opt);
      }
      form.appendChild(typeSelect);

      const authorInput = document.createElement('input');
      authorInput.type = 'text';
      authorInput.className = 'ls-input';
      authorInput.maxLength = ${MAX_AUTHOR_LEN};
      authorInput.placeholder = 'Your name (optional)';
      authorInput.value = getSavedAuthor();
      form.appendChild(authorInput);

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
        const author = authorInput.value.trim();
        saveAuthor(author);
        saveBtn.disabled = true;
        try {
          const res = await fetch(API_URL, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              page: currentPage(),
              selector: selectedSelector,
              label: selectedLabel || undefined,
              kind: typeSelect.value || undefined,
              author: author || undefined,
              viewport: currentViewport(),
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
          renderPins();
          selectedSelector = null;
          selectedLabel = null;
          noticeText = '';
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
      for (let i = 0; i < comments.length; i += 1) {
        const item = comments[i];
        const card = document.createElement('div');
        card.className = item.id === highlightedCommentId ? 'ls-item ls-active' : 'ls-item';

        const top = document.createElement('div');
        top.className = 'ls-row';

        const num = document.createElement('span');
        num.className = ('ls-num ' + kindClass(item.kind)).trim();
        num.textContent = String(i + 1);
        top.appendChild(num);

        if (item.kind && TYPE_LABELS[item.kind]) {
          const typeBadge = document.createElement('span');
          typeBadge.className = ('ls-badge ' + kindClass(item.kind)).trim();
          typeBadge.textContent = TYPE_LABELS[item.kind];
          top.appendChild(typeBadge);
        }

        const sel = document.createElement('span');
        sel.className = 'ls-label';
        sel.textContent = item.label || 'Page element';
        top.appendChild(sel);

        const text = document.createElement('div');
        text.className = 'ls-item-text';
        text.textContent = item.text;

        const meta = document.createElement('div');
        meta.className = 'ls-item-meta';
        if (item.author) {
          const authorEl = document.createElement('span');
          authorEl.textContent = item.author;
          meta.appendChild(authorEl);
        }
        const pageEl = document.createElement('span');
        pageEl.textContent = item.page;
        meta.appendChild(pageEl);
        if (item.viewport) {
          const vpEl = document.createElement('span');
          vpEl.textContent = item.viewport;
          meta.appendChild(vpEl);
        }
        const time = document.createElement('span');
        time.textContent = formatLocalTime(item.time);
        time.title = item.time || '';
        meta.appendChild(time);

        card.appendChild(top);
        card.appendChild(text);
        card.appendChild(meta);
        card.addEventListener('click', () => {
          focusComment(item, true);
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
    const found = focusComment(item, true);
    if (!found && retriesLeft > 0) {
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
        renderPins();
        applyHashHighlight();
        if (panelOpen) renderPanel();
      }
    } catch {}
  }

  window.addEventListener('scroll', renderPins, true);
  window.addEventListener('resize', renderPins);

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

  const { page, selector, text, label, kind, author, viewport } = input;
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

  let cleanKind = null;
  if (kind !== undefined && kind !== null && kind !== '') {
    if (typeof kind !== 'string' || !COMMENT_TYPES.includes(kind.trim().toLowerCase())) {
      return { error: `Field "kind" must be one of: ${COMMENT_TYPES.join(', ')}` };
    }
    cleanKind = kind.trim().toLowerCase();
  }

  let cleanAuthor = null;
  if (author !== undefined && author !== null) {
    if (typeof author !== 'string' || CONTROL_CHAR_RE.test(author)) {
      return { error: 'Field "author" must be a valid string' };
    }
    const normalizedAuthor = author.replace(/\s+/g, ' ').trim();
    if (normalizedAuthor.length > MAX_AUTHOR_LEN) {
      return { error: `Field "author" must be at most ${MAX_AUTHOR_LEN} characters` };
    }
    cleanAuthor = normalizedAuthor || null;
  }

  let cleanViewport = null;
  if (viewport !== undefined && viewport !== null && viewport !== '') {
    if (typeof viewport !== 'string' || !VIEWPORT_RE.test(viewport.trim()) || viewport.length > MAX_VIEWPORT_LEN) {
      return { error: 'Field "viewport" must match WIDTHxHEIGHT' };
    }
    cleanViewport = viewport.trim();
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
      kind: cleanKind,
      author: cleanAuthor,
      viewport: cleanViewport,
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
      kind: validated.value.kind,
      author: validated.value.author,
      viewport: validated.value.viewport,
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
