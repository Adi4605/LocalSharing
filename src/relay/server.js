import crypto from 'node:crypto';
import http from 'node:http';
import {
  CHUNK_SIZE,
  DEFAULT_TUNNEL_PATH,
  FRAME_DATA_REQ,
  FRAME_DATA_RES,
  FRAME_END_REQ,
  FRAME_END_RES,
  FRAME_RST,
  MAX_FRAME_PAYLOAD,
  MAX_STREAMS_PER_SHARE,
  PING_INTERVAL_MS,
  decodeBinaryFrame,
  encodeBinaryFrame,
  extractSubdomain,
  filterHopByHopHeaders,
  generateSlug,
  isSafeHeaderValue,
  isValidHeaderName,
  splitBuffer,
} from './protocol.js';
import { checkShareLimit } from '../billing/plans.js';
import { REPORT_PATH } from './abuse.js';
import { acceptWebSocket } from './ws.js';

function tokensMatch(expectedDigest, candidate) {
  if (typeof candidate !== 'string' || !candidate) return false;
  const candidateDigest = crypto.createHash('sha256').update(candidate, 'utf8').digest();
  return crypto.timingSafeEqual(expectedDigest, candidateDigest);
}

function parseBearer(authHeader) {
  if (typeof authHeader !== 'string') return '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

function safePathname(rawUrl) {
  try {
    return new URL(rawUrl || '/', 'http://localhost').pathname;
  } catch {
    return null;
  }
}

function formatShareUrl(scheme, slug, baseDomain, port) {
  const defaultPort = (scheme === 'https' && port === 443) || (scheme === 'http' && port === 80);
  const portSuffix = port && !defaultPort ? `:${port}` : '';
  return `${scheme}://${slug}.${baseDomain}${portSuffix}`;
}

function buildRawHttpResponse(status, headers = {}) {
  const reason = http.STATUS_CODES[status] || '';
  const lines = [`HTTP/1.1 ${status}${reason ? ` ${reason}` : ''}`];
  for (const [name, value] of Object.entries(headers || {})) {
    if (value === undefined || !isValidHeaderName(name)) continue;
    if (Array.isArray(value)) {
      for (const item of value) {
        const str = String(item);
        if (isSafeHeaderValue(str)) lines.push(`${name}: ${str}`);
      }
    } else {
      const str = String(value);
      if (isSafeHeaderValue(str)) lines.push(`${name}: ${str}`);
    }
  }
  return `${lines.join('\r\n')}\r\n\r\n`;
}

function sanitizeResponseHeaders(headers = {}) {
  const filtered = filterHopByHopHeaders(headers);
  const out = {};
  for (const [name, value] of Object.entries(filtered)) {
    if (!isValidHeaderName(name)) continue;
    if (Array.isArray(value)) {
      const safeItems = value.map(String).filter(isSafeHeaderValue);
      if (safeItems.length > 0) out[name] = safeItems;
    } else {
      const str = String(value);
      if (isSafeHeaderValue(str)) out[name] = str;
    }
  }
  return out;
}

export function createRelayServer({
  baseDomain = 'share.local',
  scheme = 'http',
  tunnelPath = DEFAULT_TUNNEL_PATH,
  authToken,
  authStore,
  oauth,
  hostApi,
  abuse,
  billingStore,
  billing,
  healthCheck,
  requireAuth = true,
  maxFrameBytes = MAX_FRAME_PAYLOAD,
  maxStreamsPerShare = MAX_STREAMS_PER_SHARE,
  maxActiveTunnels = 1000,
  reconnectGraceMs = 5 * 60_000,
  idleStreamTimeoutMs = 60_000,
  pingIntervalMs = PING_INTERVAL_MS,
  pongTimeoutMs = 15_000,
  publicPort,
} = {}) {
  const expectedTokenDigest = authToken
    ? crypto.createHash('sha256').update(String(authToken), 'utf8').digest()
    : null;

  const sharesBySlug = new Map();
  const sharesById = new Map();
  const activeWsConnections = new Set();

  function abortStream(share, streamId, reason = 'stream_reset', sendReset = false) {
    const stream = share.streams.get(streamId);
    if (!stream) return;
    share.streams.delete(streamId);
    if (stream.idleTimer) clearTimeout(stream.idleTimer);
    stream.closed = true;

    if (sendReset && share.ws.isOpen) {
      share.ws.sendBinary(encodeBinaryFrame(FRAME_RST, streamId, Buffer.from(reason, 'utf8')));
    }

    if (stream.kind === 'http') {
      const { res } = stream;
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Bad Gateway');
      } else if (!res.writableEnded) {
        res.destroy();
      }
    } else if (stream.kind === 'ws') {
      const { socket } = stream;
      if (!stream.opened && !socket.destroyed && socket.writable) {
        socket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n', () => {
          socket.destroy();
        });
      } else {
        socket.destroy();
      }
    }
  }

  function touchStream(share, stream) {
    if (stream.idleTimer) clearTimeout(stream.idleTimer);
    if (idleStreamTimeoutMs <= 0) return;
    stream.idleTimer = setTimeout(() => {
      abortStream(share, stream.id, 'idle_timeout', true);
    }, idleStreamTimeoutMs);
    stream.idleTimer.unref?.();
  }

  function teardownShare(share, { allowReconnect = true } = {}) {
    if (share.pingTimer) {
      clearInterval(share.pingTimer);
      share.pingTimer = null;
    }
    if (sharesBySlug.get(share.slug) === share) {
      sharesBySlug.delete(share.slug);
    }
    for (const streamId of [...share.streams.keys()]) {
      abortStream(share, streamId, 'tunnel_disconnected', false);
    }
    if (!allowReconnect || share.revoked) {
      if (share.gcTimer) {
        clearTimeout(share.gcTimer);
        share.gcTimer = null;
      }
      if (sharesById.get(share.shareId) === share) {
        sharesById.delete(share.shareId);
      }
    } else if (reconnectGraceMs > 0 && !share.gcTimer) {
      share.gcTimer = setTimeout(() => {
        share.gcTimer = null;
        if (sharesById.get(share.shareId) === share && !share.ws.isOpen) {
          sharesById.delete(share.shareId);
        }
      }, reconnectGraceMs);
      share.gcTimer.unref?.();
    }
  }

  function revokeShare(shareId, reason = 'revoked') {
    const share = sharesById.get(shareId);
    if (!share) return false;
    share.revoked = true;
    sharesById.delete(shareId);
    if (share.ws.isOpen) {
      share.ws.sendText(JSON.stringify({ type: 'revoke', shareId, reason }));
      share.ws.close(1000, reason);
    }
    teardownShare(share, { allowReconnect: false });
    return true;
  }

  function revokeSharesByToken(tokenId, reason = 'token_revoked') {
    let count = 0;
    for (const share of [...sharesById.values()]) {
      if (share.tokenId === tokenId) {
        if (revokeShare(share.shareId, reason)) count += 1;
      }
    }
    return count;
  }

  function allocateSlug() {
    for (let i = 0; i < 16; i += 1) {
      const candidate = generateSlug(10);
      if (!sharesBySlug.has(candidate)) return candidate;
    }
    throw new Error('Failed to allocate unique subdomain');
  }

  function handleTunnelControl(share, msg) {
    if (msg.type === 'pong') {
      share.lastPongAt = Date.now();
      return;
    }
    if (msg.type === 'ping') {
      share.ws.sendText(JSON.stringify({ type: 'pong' }));
      return;
    }
    if (msg.type === 'http_res') {
      const stream = share.streams.get(msg.streamId);
      if (!stream || stream.kind !== 'http' || stream.headersSent) return;
      const status = Number(msg.status);
      if (!Number.isInteger(status) || status < 100 || status > 599) {
        abortStream(share, msg.streamId, 'invalid_status', true);
        return;
      }
      stream.headersSent = true;
      touchStream(share, stream);
      stream.res.writeHead(status, sanitizeResponseHeaders(msg.headers));
      return;
    }
    if (msg.type === 'ws_opened') {
      const stream = share.streams.get(msg.streamId);
      if (!stream || stream.kind !== 'ws' || stream.opened) return;
      const status = Number(msg.status);
      if (!Number.isInteger(status) || status < 100 || status > 599) {
        abortStream(share, msg.streamId, 'invalid_ws_status', true);
        return;
      }
      stream.opened = true;
      touchStream(share, stream);
      stream.socket.write(buildRawHttpResponse(status, msg.headers));
      if (status === 101 && stream.pendingHead && stream.pendingHead.length > 0) {
        for (const chunk of splitBuffer(stream.pendingHead, CHUNK_SIZE)) {
          share.ws.sendBinary(encodeBinaryFrame(FRAME_DATA_REQ, stream.id, chunk));
        }
        stream.pendingHead = null;
      }
      return;
    }
    if (msg.type === 'ws_close') {
      const stream = share.streams.get(msg.streamId);
      if (!stream) return;
      share.streams.delete(msg.streamId);
      if (stream.idleTimer) clearTimeout(stream.idleTimer);
      stream.closed = true;
      if (stream.kind === 'ws') {
        stream.socket.end();
      }
    }
  }

  function handleTunnelBinary(share, raw) {
    const frame = decodeBinaryFrame(raw);
    if (!frame) {
      share.ws.close(1002, 'Invalid binary frame');
      return;
    }
    if (frame.payload.length > maxFrameBytes) {
      abortStream(share, frame.streamId, 'frame_too_large', true);
      return;
    }
    const stream = share.streams.get(frame.streamId);
    if (!stream) return;
    share.lastPongAt = Date.now();
    touchStream(share, stream);

    if (frame.type === FRAME_DATA_RES) {
      if (abuse) {
        const quota = abuse.consumeBandwidth(share.shareId, frame.payload.length);
        if (!quota.allowed) {
          abuse.recordAudit({
            action: 'quota_exceeded',
            shareId: share.shareId,
            slug: share.slug,
            bytes: quota.used,
          });
          abortStream(share, frame.streamId, 'bandwidth_quota_exceeded', true);
          return;
        }
      }
      stream.bytes = (stream.bytes || 0) + frame.payload.length;
      if (stream.kind === 'http') {
        if (!stream.res.writableEnded) {
          stream.res.write(frame.payload);
        }
      } else if (stream.kind === 'ws') {
        if (!stream.socket.destroyed && stream.socket.writable) {
          stream.socket.write(frame.payload);
        }
      }
      return;
    }

    if (frame.type === FRAME_END_RES) {
      share.streams.delete(frame.streamId);
      if (stream.idleTimer) clearTimeout(stream.idleTimer);
      stream.closed = true;
      if (stream.kind === 'http') {
        if (!stream.res.headersSent) {
          stream.res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
          stream.res.end('Bad Gateway');
        } else if (!stream.res.writableEnded) {
          stream.res.end();
        }
        if (abuse) {
          abuse.recordAudit({
            action: 'http_request',
            shareId: share.shareId,
            slug: share.slug,
            ip: stream.ip,
            status: stream.res.statusCode,
            bytes: stream.bytes || 0,
          });
        }
      } else if (stream.kind === 'ws') {
        if (!stream.socket.destroyed) stream.socket.end();
      }
      return;
    }

    if (frame.type === FRAME_RST) {
      abortStream(share, frame.streamId, 'upstream_reset', false);
    }
  }

  async function handleTunnelUpgrade(req, socket, head) {
    const bearer = parseBearer(req.headers.authorization);
    let userId = null;
    let tokenId = null;

    if (authStore) {
      const verified = await authStore.verifyToken(bearer);
      if (socket.destroyed) return;
      if (!verified) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n', () => {
          socket.destroy();
        });
        return;
      }
      userId = verified.user.id;
      tokenId = verified.tokenId;
    } else if (expectedTokenDigest) {
      if (!tokensMatch(expectedTokenDigest, bearer)) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n', () => {
          socket.destroy();
        });
        return;
      }
    } else if (requireAuth) {
      socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n', () => {
        socket.destroy();
      });
      return;
    }

    if (activeWsConnections.size >= maxActiveTunnels) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n', () => {
        socket.destroy();
      });
      return;
    }

    const ws = acceptWebSocket(req, socket, head, { maxFrameBytes: maxFrameBytes + 64 });
    if (!ws) return;
    activeWsConnections.add(ws);

    let share = null;
    let registering = false;
    const regTimer = setTimeout(() => {
      if (!share && ws.isOpen) ws.close(1008, 'Registration timeout');
    }, 10_000);
    regTimer.unref?.();

    ws.on('text', async (text) => {
      let msg;
      try {
        msg = JSON.parse(text);
      } catch {
        ws.close(1002, 'Invalid JSON');
        return;
      }
      if (!msg || typeof msg !== 'object') {
        ws.close(1002, 'Invalid message');
        return;
      }

      if (!share) {
        if (registering) {
          ws.close(1002, 'Registration already in progress');
          return;
        }
        if (msg.type !== 'register') {
          ws.close(1002, 'Expected register');
          return;
        }
        registering = true;
        clearTimeout(regTimer);

        let shareId;
        let slug;
        let reconnectToken;

        const existing = typeof msg.shareId === 'string' ? sharesById.get(msg.shareId) : null;
        if (abuse && abuse.isSuspended(msg.shareId, existing?.slug)) {
          ws.close(1008, 'Share suspended');
          return;
        }
        if (existing && !existing.revoked) {
          // Enforce owner identity match in addition to reconnectToken to prevent cross-user hijack.
          if (existing.userId !== userId || !tokensMatch(existing.reconnectDigest, msg.reconnectToken)) {
            ws.close(1008, 'Invalid reconnect credentials');
            return;
          }
          if (existing.gcTimer) {
            clearTimeout(existing.gcTimer);
            existing.gcTimer = null;
          }
          if (existing.ws.isOpen) {
            existing.ws.close(1000, 'replaced');
          }
          teardownShare(existing, { allowReconnect: false });
          shareId = existing.shareId;
          slug = existing.slug;
          reconnectToken = msg.reconnectToken;
        } else {
          if (billingStore && userId) {
            const planRecord = await billingStore.getUserPlan(userId);
            let activeShareCount = 0;
            for (const s of sharesBySlug.values()) {
              if (s.userId === userId) activeShareCount += 1;
            }
            const limitCheck = checkShareLimit({
              plan: planRecord.plan,
              activeShareCount,
              requestedExpiresAt: msg.expiresAt,
            });
            if (!limitCheck.allowed) {
              ws.sendText(
                JSON.stringify({
                  type: 'error',
                  code: limitCheck.code,
                  error: limitCheck.error,
                })
              );
              ws.close(1008, limitCheck.error);
              return;
            }
          }
          shareId = crypto.randomUUID();
          slug = allocateSlug();
          reconnectToken = crypto.randomBytes(24).toString('hex');
        }

        if (!ws.isOpen) return;

        const effectivePort = publicPort ?? server.address()?.port;
        const url = formatShareUrl(scheme, slug, baseDomain, effectivePort);
        const cleanProject =
          typeof msg.project === 'string' && msg.project.trim()
            ? msg.project.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 64)
            : slug;

        share = {
          shareId,
          slug,
          project: cleanProject || slug,
          url,
          userId,
          tokenId,
          ws,
          reconnectDigest: crypto.createHash('sha256').update(reconnectToken, 'utf8').digest(),
          streams: new Map(),
          nextStreamId: 1,
          revoked: false,
          lastPongAt: Date.now(),
          pingTimer: null,
          gcTimer: null,
        };

        sharesBySlug.set(slug, share);
        sharesById.set(shareId, share);

        if (pingIntervalMs > 0) {
          share.pingTimer = setInterval(() => {
            if (!ws.isOpen) return;
            if (Date.now() - share.lastPongAt > pingIntervalMs + pongTimeoutMs) {
              ws.close(1001, 'Ping timeout');
              return;
            }
            ws.sendText(JSON.stringify({ type: 'ping' }));
          }, pingIntervalMs);
          share.pingTimer.unref?.();
        }

        ws.sendText(
          JSON.stringify({
            type: 'registered',
            shareId,
            slug,
            url,
            reconnectToken,
          })
        );
        return;
      }

      handleTunnelControl(share, msg);
    });

    ws.on('binary', (buf) => {
      if (!share) {
        ws.close(1002, 'Register first');
        return;
      }
      handleTunnelBinary(share, buf);
    });

    ws.on('error', () => {
      // Handled by close.
    });

    ws.on('close', () => {
      clearTimeout(regTimer);
      activeWsConnections.delete(ws);
      if (share) {
        teardownShare(share);
      }
    });
  }

  const server = http.createServer((req, res) => {
    const pathname = safePathname(req.url);
    if (pathname === null) {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    if (req.method === 'GET' && pathname === '/healthz') {
      (async () => {
        let healthy = true;
        let dbStatus;
        if (healthCheck) {
          try {
            const result = await healthCheck();
            healthy = Boolean(result);
            dbStatus = healthy ? 'ok' : 'error';
          } catch {
            healthy = false;
            dbStatus = 'error';
          }
        }
        const payload = {
          ok: healthy,
          activeShares: sharesBySlug.size,
          uptimeSeconds: Math.floor(process.uptime()),
          ...(dbStatus ? { db: dbStatus } : {}),
        };
        res.writeHead(healthy ? 200 : 503, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        res.end(JSON.stringify(payload));
      })();
      return;
    }

    const slug = extractSubdomain(req.headers.host, baseDomain);
    if (!slug) {
      if (oauth && oauth.handleRequest(req, res)) {
        return;
      }
      if (billing && billing.handleRequest(req, res)) {
        return;
      }
      if (hostApi && hostApi.handleRequest(req, res)) {
        return;
      }
      if (
        abuse &&
        abuse.handleAdminRequest(req, res, {
          onSuspend: (shareId, reason) => revokeShare(shareId, reason),
          getShareById: (shareId) => sharesById.get(shareId),
        })
      ) {
        return;
      }
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    const share = sharesBySlug.get(slug);
    if (abuse && abuse.isSuspended(share?.shareId, slug)) {
      res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Share suspended');
      return;
    }
    if (abuse && pathname === REPORT_PATH) {
      abuse.handleReport(req, res, { shareId: share?.shareId ?? null, slug });
      return;
    }
    if (!share || !share.ws.isOpen) {
      res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Share offline');
      return;
    }

    if (abuse) {
      const rate = abuse.checkRateLimit(slug, req);
      if (!rate.allowed) {
        res.setHeader('Retry-After', String(rate.retryAfter));
        abuse.recordAudit({
          action: 'rate_limited',
          shareId: share.shareId,
          slug,
          ip: abuse.getClientIp(req),
          status: 429,
        });
        res.writeHead(429, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Too Many Requests');
        return;
      }
    }

    if (share.streams.size >= maxStreamsPerShare) {
      res.writeHead(503, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Too many concurrent requests');
      return;
    }

    const streamId = share.nextStreamId++;
    const stream = {
      id: streamId,
      kind: 'http',
      res,
      ip: abuse ? abuse.getClientIp(req) : undefined,
      bytes: 0,
      headersSent: false,
      closed: false,
      idleTimer: null,
    };
    share.streams.set(streamId, stream);
    touchStream(share, stream);

    const headers = filterHopByHopHeaders(req.headers);
    share.ws.sendText(
      JSON.stringify({
        type: 'http_req',
        streamId,
        method: req.method,
        path: req.url,
        headers,
      })
    );

    req.on('data', (chunk) => {
      if (stream.closed || !share.ws.isOpen) return;
      if (abuse) {
        const quota = abuse.consumeBandwidth(share.shareId, chunk.length);
        if (!quota.allowed) {
          abuse.recordAudit({
            action: 'quota_exceeded',
            shareId: share.shareId,
            slug,
            ip: stream.ip,
            bytes: quota.used,
          });
          if (!res.headersSent) {
            res.writeHead(429, { 'content-type': 'text/plain; charset=utf-8' });
            res.end('Bandwidth quota exceeded');
          }
          abortStream(share, streamId, 'bandwidth_quota_exceeded', true);
          return;
        }
      }
      stream.bytes += chunk.length;
      touchStream(share, stream);
      for (const piece of splitBuffer(chunk, CHUNK_SIZE)) {
        share.ws.sendBinary(encodeBinaryFrame(FRAME_DATA_REQ, streamId, piece));
      }
    });

    req.on('end', () => {
      if (stream.closed || !share.ws.isOpen) return;
      share.ws.sendBinary(encodeBinaryFrame(FRAME_END_REQ, streamId));
    });

    req.on('error', () => {
      abortStream(share, streamId, 'client_error', true);
    });

    res.on('close', () => {
      if (!res.writableEnded && !stream.closed) {
        abortStream(share, streamId, 'client_closed', true);
      }
    });
  });

  server.on('upgrade', (req, socket, head) => {
    const pathname = safePathname(req.url);
    if (pathname === null) {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n', () => {
        socket.destroy();
      });
      return;
    }

    if (pathname === tunnelPath) {
      handleTunnelUpgrade(req, socket, head);
      return;
    }

    const slug = extractSubdomain(req.headers.host, baseDomain);
    if (!slug) {
      socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n', () => {
        socket.destroy();
      });
      return;
    }

    const share = sharesBySlug.get(slug);
    if (abuse && abuse.isSuspended(share?.shareId, slug)) {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n', () => {
        socket.destroy();
      });
      return;
    }
    if (!share || !share.ws.isOpen) {
      socket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n', () => {
        socket.destroy();
      });
      return;
    }
    if (abuse) {
      const rate = abuse.checkRateLimit(slug, req);
      if (!rate.allowed) {
        abuse.recordAudit({
          action: 'rate_limited',
          shareId: share.shareId,
          slug,
          ip: abuse.getClientIp(req),
          status: 429,
        });
        socket.end(
          `HTTP/1.1 429 Too Many Requests\r\nRetry-After: ${rate.retryAfter}\r\nConnection: close\r\n\r\n`,
          () => socket.destroy()
        );
        return;
      }
    }

    if (share.streams.size >= maxStreamsPerShare) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n', () => {
        socket.destroy();
      });
      return;
    }

    const streamId = share.nextStreamId++;
    const stream = {
      id: streamId,
      kind: 'ws',
      socket,
      opened: false,
      pendingHead: head && head.length > 0 ? head : null,
      closed: false,
      idleTimer: null,
    };
    share.streams.set(streamId, stream);
    touchStream(share, stream);

    socket.setTimeout(0);
    socket.setNoDelay(true);

    share.ws.sendText(
      JSON.stringify({
        type: 'ws_open',
        streamId,
        path: req.url,
        headers: req.headers,
      })
    );

    socket.on('data', (chunk) => {
      if (stream.closed || !share.ws.isOpen) return;
      if (abuse) {
        const quota = abuse.consumeBandwidth(share.shareId, chunk.length);
        if (!quota.allowed) {
          abuse.recordAudit({
            action: 'quota_exceeded',
            shareId: share.shareId,
            slug,
            bytes: quota.used,
          });
          abortStream(share, streamId, 'bandwidth_quota_exceeded', true);
          return;
        }
      }
      touchStream(share, stream);
      for (const piece of splitBuffer(chunk, CHUNK_SIZE)) {
        share.ws.sendBinary(encodeBinaryFrame(FRAME_DATA_REQ, streamId, piece));
      }
    });

    socket.on('end', () => {
      if (stream.closed || !share.ws.isOpen) return;
      share.ws.sendBinary(encodeBinaryFrame(FRAME_END_REQ, streamId));
    });

    socket.on('error', () => {
      abortStream(share, streamId, 'client_ws_error', true);
    });

    socket.on('close', () => {
      if (!stream.closed) {
        abortStream(share, streamId, 'client_ws_closed', true);
      }
    });
  });

  server.once('close', () => {
    for (const ws of [...activeWsConnections]) {
      ws.close(1001, 'Server shutting down');
    }
    for (const share of [...sharesById.values()]) {
      teardownShare(share, { allowReconnect: false });
    }
  });

  return {
    server,
    revokeShare,
    revokeSharesByToken,
    getActiveShareCount: () => sharesBySlug.size,
    getLiveShareSlugs: () => new Set(sharesBySlug.keys()),
  };
}
