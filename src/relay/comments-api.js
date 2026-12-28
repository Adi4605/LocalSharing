import { parseBearerToken } from './oauth.js';

const MAX_BODY_BYTES = 1024;

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(body));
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

export function createHostApiHandler({ authStore, commentsStore, onShareRevoked } = {}) {
  if (!authStore || !commentsStore) {
    throw new Error('authStore and commentsStore are required');
  }

  async function requireUser(req, res) {
    const token = parseBearerToken(req.headers.authorization);
    const verified = await authStore.verifyToken(token);
    if (!verified) {
      sendJson(res, 401, { error: 'Unauthorized' });
      return null;
    }
    return verified.user;
  }

  function handleRequest(req, res) {
    let parsedUrl;
    try {
      parsedUrl = new URL(req.url || '/', 'http://localhost');
    } catch {
      return false;
    }

    const { pathname, searchParams } = parsedUrl;

    if (req.method === 'GET' && pathname === '/api/shares') {
      (async () => {
        const user = await requireUser(req, res);
        if (!user) return;
        const shares = await commentsStore.listSharesForUser(user.id);
        sendJson(res, 200, { shares });
      })();
      return true;
    }

    const shareRevokeMatch = pathname.match(/^\/api\/shares\/([^/]+)\/revoke$/);
    if (req.method === 'POST' && shareRevokeMatch) {
      (async () => {
        const user = await requireUser(req, res);
        if (!user) return;
        const shareId = decodeId(shareRevokeMatch[1]);
        if (!shareId) {
          sendJson(res, 400, { error: 'Invalid share id' });
          return;
        }
        const revoked = await commentsStore.revokeShareForUser(user.id, shareId);
        if (!revoked) {
          sendJson(res, 404, { error: 'Share not found' });
          return;
        }
        if (onShareRevoked) onShareRevoked(shareId);
        sendJson(res, 200, revoked);
      })();
      return true;
    }

    if (req.method === 'GET' && pathname === '/api/comments') {
      (async () => {
        const user = await requireUser(req, res);
        if (!user) return;
        const shareId = searchParams.get('shareId') || undefined;
        const resolvedParam = searchParams.get('resolved');
        let resolved;
        if (resolvedParam === 'true') resolved = true;
        else if (resolvedParam === 'false') resolved = false;
        const comments = await commentsStore.listCommentsForUser(user.id, { shareId, resolved });
        sendJson(res, 200, { comments });
      })();
      return true;
    }

    const resolveMatch = pathname.match(/^\/api\/comments\/([^/]+)\/resolve$/);
    if (req.method === 'POST' && resolveMatch) {
      (async () => {
        const user = await requireUser(req, res);
        if (!user) return;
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
        const result = await commentsStore.setResolvedForUser(user.id, id, nextResolved);
        sendJson(res, result.status, result.body);
      })();
      return true;
    }

    const commentMatch = pathname.match(/^\/api\/comments\/([^/]+)$/);
    if (req.method === 'GET' && commentMatch) {
      (async () => {
        const user = await requireUser(req, res);
        if (!user) return;
        const id = decodeId(commentMatch[1]);
        if (!id) {
          sendJson(res, 400, { error: 'Invalid comment id' });
          return;
        }
        const comment = await commentsStore.getCommentForUser(user.id, id);
        if (!comment) {
          sendJson(res, 404, { error: 'Comment not found' });
          return;
        }
        sendJson(res, 200, comment);
      })();
      return true;
    }

    if (req.method === 'DELETE' && commentMatch) {
      (async () => {
        const user = await requireUser(req, res);
        if (!user) return;
        const id = decodeId(commentMatch[1]);
        if (!id) {
          sendJson(res, 400, { error: 'Invalid comment id' });
          return;
        }
        const result = await commentsStore.removeForUser(user.id, id);
        sendJson(res, result.status, result.body);
      })();
      return true;
    }

    return false;
  }

  return { handleRequest };
}
