import crypto from 'node:crypto';

export const REPORT_PATH = '/__share/report';
const MAX_REPORT_BODY_BYTES = 2048;
const MAX_REASON_LEN = 500;
const MAX_TRACKED_KEYS = 10_000;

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

function parseBearer(authHeader) {
  if (typeof authHeader !== 'string') return '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(body));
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

export function createAbuseControls({
  adminToken,
  maxRequestsPerWindow = 120,
  windowMs = 60_000,
  maxReportsPerWindow = 10,
  maxBytesPerShare = 100 * 1024 * 1024,
  maxAuditEntries = 1000,
  maxReports = 1000,
  onAudit,
  now = () => Date.now(),
} = {}) {
  const adminDigest = adminToken
    ? crypto.createHash('sha256').update(String(adminToken), 'utf8').digest()
    : null;

  const rateBuckets = new Map();
  const reportBuckets = new Map();
  const bandwidthByShare = new Map();
  const suspendedIds = new Set();
  const suspendedSlugs = new Set();
  const reports = [];
  const auditLog = [];

  function checkBucket(map, key, maxCount) {
    const current = now();
    if (map.size >= MAX_TRACKED_KEYS && !map.has(key)) {
      for (const [k, v] of map) {
        if (current >= v.resetAt) map.delete(k);
      }
      if (map.size >= MAX_TRACKED_KEYS) {
        map.delete(map.keys().next().value);
      }
    }

    const entry = map.get(key);
    if (!entry || current >= entry.resetAt) {
      map.set(key, { count: 1, resetAt: current + windowMs });
      return { allowed: true, retryAfter: 0 };
    }
    if (entry.count >= maxCount) {
      return {
        allowed: false,
        retryAfter: Math.max(1, Math.ceil((entry.resetAt - current) / 1000)),
      };
    }
    entry.count += 1;
    return { allowed: true, retryAfter: 0 };
  }

  function recordAudit(input = {}) {
    // Allowlist strictly non-sensitive metadata — NEVER store request/response bodies or credentials.
    const entry = {
      id: crypto.randomUUID(),
      time: new Date(now()).toISOString(),
      action: typeof input.action === 'string' ? input.action.slice(0, 64) : 'unknown',
    };
    if (typeof input.shareId === 'string') entry.shareId = input.shareId;
    if (typeof input.slug === 'string') entry.slug = input.slug;
    if (typeof input.userId === 'string') entry.userId = input.userId;
    if (typeof input.ip === 'string') entry.ip = input.ip.slice(0, 64);
    if (Number.isInteger(input.status)) entry.status = input.status;
    if (Number.isFinite(input.bytes)) entry.bytes = input.bytes;
    if (typeof input.reason === 'string') entry.reason = input.reason.slice(0, 128);

    auditLog.push(entry);
    if (auditLog.length > maxAuditEntries) {
      auditLog.splice(0, auditLog.length - maxAuditEntries);
    }
    if (onAudit) onAudit({ ...entry });
    return entry;
  }

  function checkRateLimit(slug, req) {
    const ip = getClientIp(req);
    return checkBucket(rateBuckets, `${slug}:${ip}`, maxRequestsPerWindow);
  }

  function consumeBandwidth(shareId, byteCount) {
    if (!shareId || !Number.isFinite(byteCount) || byteCount <= 0) {
      return { allowed: true, used: bandwidthByShare.get(shareId) ?? 0, limit: maxBytesPerShare };
    }
    const next = (bandwidthByShare.get(shareId) ?? 0) + byteCount;
    if (next > maxBytesPerShare) {
      return { allowed: false, used: next, limit: maxBytesPerShare };
    }
    bandwidthByShare.set(shareId, next);
    return { allowed: true, used: next, limit: maxBytesPerShare };
  }

  function isSuspended(shareId, slug) {
    return (
      (typeof shareId === 'string' && suspendedIds.has(shareId)) ||
      (typeof slug === 'string' && suspendedSlugs.has(slug))
    );
  }

  function suspendShare(shareId, slug, reason = 'admin_suspended') {
    if (shareId) suspendedIds.add(shareId);
    if (slug) suspendedSlugs.add(slug);
    recordAudit({ action: 'share_suspended', shareId, slug, reason });
  }

  function unsuspendShare(shareId, slug) {
    if (shareId) suspendedIds.delete(shareId);
    if (slug) suspendedSlugs.delete(slug);
    recordAudit({ action: 'share_unsuspended', shareId, slug });
  }

  function handleReport(req, res, { shareId, slug }) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed' });
      return;
    }

    const ip = getClientIp(req);
    const limit = checkBucket(reportBuckets, `${slug}:${ip}`, maxReportsPerWindow);
    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfter));
      recordAudit({ action: 'report_rate_limited', shareId, slug, ip });
      sendJson(res, 429, { error: 'Too many reports' });
      return;
    }

    (async () => {
      let body;
      try {
        body = await readJsonBody(req, MAX_REPORT_BODY_BYTES);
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

      const reason = typeof body?.reason === 'string' ? body.reason.trim() : '';
      if (!reason || reason.length > MAX_REASON_LEN) {
        sendJson(res, 400, { error: `Field "reason" must be 1-${MAX_REASON_LEN} characters` });
        return;
      }

      const report = {
        id: crypto.randomUUID(),
        shareId: shareId || null,
        slug: slug || null,
        reason,
        ip,
        createdAt: new Date(now()).toISOString(),
      };
      reports.push(report);
      if (reports.length > maxReports) {
        reports.splice(0, reports.length - maxReports);
      }
      recordAudit({ action: 'share_reported', shareId, slug, ip, reason: 'user_report' });
      sendJson(res, 201, { ok: true, id: report.id });
    })();
  }

  function isAdminAuthorized(req) {
    if (!adminDigest) return false;
    const candidate = parseBearer(req.headers.authorization);
    if (!candidate) return false;
    const candidateDigest = crypto.createHash('sha256').update(candidate, 'utf8').digest();
    return crypto.timingSafeEqual(adminDigest, candidateDigest);
  }

  function handleAdminRequest(req, res, { onSuspend, getShareById } = {}) {
    let parsed;
    try {
      parsed = new URL(req.url || '/', 'http://localhost');
    } catch {
      return false;
    }

    const { pathname, searchParams } = parsed;
    if (!pathname.startsWith('/admin/')) return false;

    if (!adminDigest) {
      sendJson(res, 403, { error: 'Admin API disabled' });
      return true;
    }
    if (!isAdminAuthorized(req)) {
      sendJson(res, 401, { error: 'Unauthorized' });
      return true;
    }

    if (req.method === 'GET' && pathname === '/admin/reports') {
      sendJson(res, 200, { reports: reports.map((r) => ({ ...r })) });
      return true;
    }

    if (req.method === 'GET' && pathname === '/admin/audit') {
      const shareIdFilter = searchParams.get('shareId') || undefined;
      const actionFilter = searchParams.get('action') || undefined;
      const limitParam = Number(searchParams.get('limit') || 200);
      const limit = Number.isFinite(limitParam) && limitParam > 0 ? Math.min(limitParam, maxAuditEntries) : 200;
      const items = auditLog
        .filter((e) => (!shareIdFilter || e.shareId === shareIdFilter) && (!actionFilter || e.action === actionFilter))
        .slice(-limit)
        .map((e) => ({ ...e }));
      sendJson(res, 200, { entries: items });
      return true;
    }

    const suspendMatch = pathname.match(/^\/admin\/shares\/([^/]+)\/suspend$/);
    if (req.method === 'POST' && suspendMatch) {
      const shareId = decodeId(suspendMatch[1]);
      if (!shareId) {
        sendJson(res, 400, { error: 'Invalid share id' });
        return true;
      }
      (async () => {
        let body = {};
        try {
          body = await readJsonBody(req, MAX_REPORT_BODY_BYTES);
        } catch {
          sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        const reason = typeof body?.reason === 'string' && body.reason.trim()
          ? body.reason.trim().slice(0, 128)
          : 'admin_suspended';
        const share = getShareById?.(shareId);
        suspendShare(shareId, share?.slug, reason);
        if (onSuspend) onSuspend(shareId, reason);
        sendJson(res, 200, { ok: true, shareId, suspended: true });
      })();
      return true;
    }

    const unsuspendMatch = pathname.match(/^\/admin\/shares\/([^/]+)\/unsuspend$/);
    if (req.method === 'POST' && unsuspendMatch) {
      const shareId = decodeId(unsuspendMatch[1]);
      if (!shareId) {
        sendJson(res, 400, { error: 'Invalid share id' });
        return true;
      }
      const share = getShareById?.(shareId);
      unsuspendShare(shareId, share?.slug);
      sendJson(res, 200, { ok: true, shareId, suspended: false });
      return true;
    }

    sendJson(res, 404, { error: 'Not found' });
    return true;
  }

  return {
    getClientIp,
    checkRateLimit,
    consumeBandwidth,
    isSuspended,
    suspendShare,
    unsuspendShare,
    handleReport,
    handleAdminRequest,
    recordAudit,
    getAuditLog: () => auditLog.map((e) => ({ ...e })),
    getReports: () => reports.map((r) => ({ ...r })),
  };
}
