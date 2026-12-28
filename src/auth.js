import crypto from 'node:crypto';

export const SESSION_COOKIE = 'share_session';
export const LOGIN_PATH = '/__share/login';

const MAX_LOGIN_BODY_BYTES = 4096;
const DURATION_UNITS_MS = {
  ms: 1,
  s: 1000,
  m: 60 * 1000,
  h: 60 * 60 * 1000,
  d: 24 * 60 * 60 * 1000,
};

export function parseDuration(input) {
  if (typeof input === 'number' && Number.isFinite(input) && input > 0) {
    return input;
  }
  if (typeof input !== 'string') {
    throw new Error(`Invalid duration: ${input}`);
  }
  const match = input.trim().match(/^(\d+)(ms|s|m|h|d)$/i);
  if (!match) {
    throw new Error(`Invalid duration "${input}". Use formats like 30s, 15m, 2h, or 1d.`);
  }
  const amount = Number(match[1]);
  const unit = match[2].toLowerCase();
  if (!Number.isFinite(amount) || amount <= 0) {
    throw new Error(`Duration must be greater than zero: "${input}"`);
  }
  return amount * DURATION_UNITS_MS[unit];
}

export function stripCookie(cookieHeader, name) {
  if (!cookieHeader) return undefined;
  const kept = cookieHeader
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part && !part.startsWith(`${name}=`));
  return kept.length > 0 ? kept.join('; ') : undefined;
}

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

function getClientIp(req) {
  const cfIp = req.headers['cf-connecting-ip'];
  if (typeof cfIp === 'string' && cfIp.trim()) return cfIp.trim();
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    const parts = forwarded.split(',').map((p) => p.trim()).filter(Boolean);
    if (parts.length > 0) return parts[parts.length - 1];
  }
  return req.socket?.remoteAddress || 'unknown';
}

function safePathname(rawUrl) {
  try {
    return new URL(rawUrl || '/', 'http://localhost').pathname;
  } catch {
    return null;
  }
}

function wantsJson(req) {
  const contentType = String(req.headers['content-type'] || '');
  const accept = String(req.headers.accept || '');
  return contentType.includes('application/json') || accept.includes('application/json');
}

function isHttpsRequest(req) {
  return Boolean(req.socket?.encrypted) || req.headers['x-forwarded-proto'] === 'https';
}

function loginPageHtml(errorMessage = '') {
  const errorBlock = errorMessage
    ? `<p role="alert" style="color:#b91c1c;margin:0 0 12px">${errorMessage}</p>`
    : '';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Password Required</title>
</head>
<body style="font-family:system-ui,sans-serif;max-width:360px;margin:15vh auto;padding:0 16px">
  <h1 style="font-size:1.25rem;margin:0 0 16px">Enter password to continue</h1>
  ${errorBlock}
  <form method="post" action="${LOGIN_PATH}">
    <input name="password" type="password" autocomplete="current-password" required autofocus
      style="width:100%;box-sizing:border-box;padding:8px 10px;margin-bottom:12px">
    <button type="submit" style="width:100%;padding:8px 12px;cursor:pointer">Unlock</button>
  </form>
</body>
</html>`;
}

function readBody(req, limitBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let settled = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limitBytes) {
        settled = true;
        const err = new Error('Request body too large');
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

function parseLoginPassword(rawBody, contentType) {
  if (contentType.includes('application/json')) {
    const data = JSON.parse(rawBody || '{}');
    return typeof data?.password === 'string' ? data.password : '';
  }
  const params = new URLSearchParams(rawBody);
  return params.get('password') ?? '';
}

function sendLoginResponse(req, res, statusCode, message) {
  const commonHeaders = {
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  };
  if (wantsJson(req)) {
    res.writeHead(statusCode, { ...commonHeaders, 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: message || 'Authentication required' }));
    return;
  }
  res.writeHead(statusCode, { ...commonHeaders, 'content-type': 'text/html; charset=utf-8' });
  res.end(loginPageHtml(message));
}

function sendExpired(req, res) {
  const commonHeaders = {
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  };
  if (wantsJson(req)) {
    res.writeHead(410, { ...commonHeaders, 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Share link has expired' }));
    return;
  }
  res.writeHead(410, { ...commonHeaders, 'content-type': 'text/plain; charset=utf-8' });
  res.end('Share link has expired');
}

export function createAuth({
  password,
  expires = '2h',
  maxAttempts = 5,
  maxGlobalAttempts = Math.max(maxAttempts * 5, 25),
  windowMs = 60_000,
  now = () => Date.now(),
} = {}) {
  if (password !== undefined && (typeof password !== 'string' || password.length === 0)) {
    throw new Error('Password must be a non-empty string');
  }

  const resolvedPassword = password ?? crypto.randomBytes(12).toString('base64url');
  const expectedDigest = crypto.createHash('sha256').update(resolvedPassword, 'utf8').digest();
  const durationMs = parseDuration(expires);
  const expiresAt = now() + durationMs;
  const sessions = new Set();
  const failedAttempts = new Map();
  let globalFailures = { count: 0, resetAt: 0 };

  function isExpired() {
    return now() >= expiresAt;
  }

  function verifyPassword(candidate) {
    if (typeof candidate !== 'string') return false;
    const candidateDigest = crypto.createHash('sha256').update(candidate, 'utf8').digest();
    return crypto.timingSafeEqual(expectedDigest, candidateDigest);
  }

  function isAuthenticated(req) {
    if (isExpired()) return false;
    const token = getCookie(req.headers.cookie, SESSION_COOKIE);
    return Boolean(token && sessions.has(token));
  }

  function getRateLimitStatus(ip) {
    const current = now();
    if (globalFailures.count >= maxGlobalAttempts) {
      if (current < globalFailures.resetAt) {
        return {
          limited: true,
          retryAfter: Math.max(1, Math.ceil((globalFailures.resetAt - current) / 1000)),
        };
      }
      globalFailures = { count: 0, resetAt: 0 };
    }

    const entry = failedAttempts.get(ip);
    if (!entry) return { limited: false, retryAfter: 0 };
    if (current >= entry.resetAt) {
      failedAttempts.delete(ip);
      return { limited: false, retryAfter: 0 };
    }
    if (entry.count >= maxAttempts) {
      return {
        limited: true,
        retryAfter: Math.max(1, Math.ceil((entry.resetAt - current) / 1000)),
      };
    }
    return { limited: false, retryAfter: 0 };
  }

  function recordFailure(ip) {
    const current = now();
    if (current >= globalFailures.resetAt) {
      globalFailures = { count: 1, resetAt: current + windowMs };
    } else {
      globalFailures.count += 1;
    }

    if (failedAttempts.size >= 1000) {
      for (const [key, value] of failedAttempts) {
        if (current >= value.resetAt) failedAttempts.delete(key);
      }
      if (failedAttempts.size >= 1000 && !failedAttempts.has(ip)) {
        const oldestKey = failedAttempts.keys().next().value;
        failedAttempts.delete(oldestKey);
      }
    }
    const existing = failedAttempts.get(ip);
    if (!existing || current >= existing.resetAt) {
      failedAttempts.set(ip, { count: 1, resetAt: current + windowMs });
      return;
    }
    existing.count += 1;
  }

  function checkRequest(req, res) {
    if (isExpired()) {
      sendExpired(req, res);
      return 'handled';
    }

    const pathname = safePathname(req.url);
    if (pathname === null) {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
      res.end('Bad Request');
      return 'handled';
    }
    if (req.method === 'POST' && pathname === LOGIN_PATH) {
      return 'login';
    }

    if (isAuthenticated(req)) {
      return 'allow';
    }

    sendLoginResponse(req, res, 401, '');
    return 'handled';
  }

  async function handleLogin(req, res) {
    if (isExpired()) {
      sendExpired(req, res);
      return;
    }

    const ip = getClientIp(req);
    const limit = getRateLimitStatus(ip);
    if (limit.limited) {
      res.setHeader('Retry-After', String(limit.retryAfter));
      sendLoginResponse(req, res, 429, 'Too many attempts. Try again later.');
      return;
    }

    let rawBody;
    try {
      rawBody = await readBody(req, MAX_LOGIN_BODY_BYTES);
    } catch (err) {
      const status = err.statusCode || 400;
      res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' });
      res.end(status === 413 ? 'Payload Too Large' : 'Bad Request', () => req.destroy());
      return;
    }

    let candidate;
    try {
      candidate = parseLoginPassword(rawBody, String(req.headers['content-type'] || ''));
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    if (!verifyPassword(candidate)) {
      recordFailure(ip);
      sendLoginResponse(req, res, 401, 'Invalid password.');
      return;
    }

    failedAttempts.delete(ip);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.add(token);

    const maxAge = Math.max(1, Math.ceil((expiresAt - now()) / 1000));
    const cookieParts = [
      `${SESSION_COOKIE}=${token}`,
      'HttpOnly',
      'SameSite=Lax',
      'Path=/',
      `Max-Age=${maxAge}`,
    ];
    if (isHttpsRequest(req)) {
      cookieParts.push('Secure');
    }
    res.setHeader('Set-Cookie', cookieParts.join('; '));
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    if (wantsJson(req)) {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(303, { Location: '/' });
    res.end();
  }

  function checkUpgrade(req, socket) {
    if (isExpired()) {
      socket.end('HTTP/1.1 410 Gone\r\nConnection: close\r\n\r\n', () => socket.destroy());
      return false;
    }
    if (!isAuthenticated(req)) {
      socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n', () => socket.destroy());
      return false;
    }
    return true;
  }

  return {
    password: resolvedPassword,
    expiresAt,
    isExpired,
    isAuthenticated,
    checkRequest,
    handleLogin,
    checkUpgrade,
  };
}
