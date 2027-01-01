import crypto from 'node:crypto';
import { MAX_COMMENTS, validateComment } from '../comments.js';

function mapCommentRow(row) {
  return {
    id: row.id,
    shareId: row.share_id,
    page: row.page,
    selector: row.selector,
    label: row.label ?? null,
    kind: row.kind ?? null,
    author: row.author ?? null,
    viewport: row.viewport ?? null,
    text: row.body,
    resolved: Boolean(row.resolved),
    time: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
    resolvedAt:
      row.resolved_at == null
        ? null
        : row.resolved_at instanceof Date
          ? row.resolved_at.toISOString()
          : String(row.resolved_at),
  };
}

function mapShareRow(row) {
  return {
    id: row.id,
    userId: row.user_id,
    slug: row.slug,
    project: row.project || row.slug,
    status: row.status,
    expiresAt:
      row.expires_at instanceof Date ? row.expires_at.toISOString() : String(row.expires_at),
    revokedAt:
      row.revoked_at == null
        ? null
        : row.revoked_at instanceof Date
          ? row.revoked_at.toISOString()
          : String(row.revoked_at),
    createdAt:
      row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
  };
}

export function createPgCommentsStore(db, { maxComments = MAX_COMMENTS } = {}) {
  if (!db || typeof db.query !== 'function') {
    throw new Error('A pg-compatible db client with query() is required');
  }

  async function upsertUser({ id = crypto.randomUUID(), githubId, login, email = null }) {
    const res = await db.query(
      `INSERT INTO users (id, github_id, login, email)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (github_id) DO UPDATE
         SET login = EXCLUDED.login,
             email = COALESCE(EXCLUDED.email, users.email)
       RETURNING id, github_id, login, email, created_at`,
      [id, String(githubId), login, email]
    );
    return res.rows[0];
  }

  async function createShare({
    id = crypto.randomUUID(),
    userId,
    slug,
    project,
    passwordHash = null,
    expiresAt,
  }) {
    const cleanProject =
      typeof project === 'string' && project.trim() ? project.trim().slice(0, 64) : slug;
    const res = await db.query(
      `INSERT INTO shares (id, user_id, slug, project, password_hash, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, user_id, slug, project, status, expires_at, revoked_at, created_at`,
      [
        id,
        userId,
        slug,
        cleanProject,
        passwordHash,
        expiresAt instanceof Date ? expiresAt.toISOString() : expiresAt,
      ]
    );
    return mapShareRow(res.rows[0]);
  }

  async function listSharesForUser(userId) {
    if (!userId) return [];
    const res = await db.query(
      `SELECT id, user_id, slug, project, status, expires_at, revoked_at, created_at
       FROM shares
       WHERE user_id = $1
       ORDER BY created_at DESC`,
      [userId]
    );
    return res.rows.map(mapShareRow);
  }

  async function revokeShareForUser(userId, shareId) {
    if (!userId || !shareId) return null;
    const res = await db.query(
      `UPDATE shares
       SET status = 'revoked', revoked_at = now()
       WHERE id = $1 AND user_id = $2
       RETURNING id, user_id, slug, project, status, expires_at, revoked_at, created_at`,
      [shareId, userId]
    );
    return res.rows.length > 0 ? mapShareRow(res.rows[0]) : null;
  }

  async function addComment({ shareId, page, selector, label, kind, author, viewport, text }) {
    if (!shareId || typeof shareId !== 'string') {
      return { status: 400, body: { error: 'Valid shareId is required' } };
    }
    const validated = validateComment({ page, selector, label, kind, author, viewport, text });
    if (validated.error) {
      return { status: 400, body: { error: validated.error } };
    }

    const countRes = await db.query(
      'SELECT COUNT(*)::int AS count FROM comments WHERE share_id = $1',
      [shareId]
    );
    const count = Number(countRes.rows[0]?.count ?? 0);
    if (count >= maxComments) {
      return { status: 413, body: { error: 'Comment limit reached' } };
    }

    const id = crypto.randomUUID();
    const res = await db.query(
      `INSERT INTO comments (id, share_id, page, selector, label, kind, author, viewport, body)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING id, share_id, page, selector, label, kind, author, viewport, body, resolved, created_at, resolved_at`,
      [
        id,
        shareId,
        validated.value.page,
        validated.value.selector,
        validated.value.label,
        validated.value.kind,
        validated.value.author,
        validated.value.viewport,
        validated.value.text,
      ]
    );
    return { status: 201, body: mapCommentRow(res.rows[0]) };
  }

  async function listCommentsForShare(shareId, pageFilter) {
    if (!shareId) return [];
    if (typeof pageFilter === 'string' && pageFilter.length > 0) {
      const res = await db.query(
        `SELECT id, share_id, page, selector, label, kind, author, viewport, body, resolved, created_at, resolved_at
         FROM comments
         WHERE share_id = $1 AND page = $2
         ORDER BY created_at ASC`,
        [shareId, pageFilter]
      );
      return res.rows.map(mapCommentRow);
    }
    const res = await db.query(
      `SELECT id, share_id, page, selector, label, kind, author, viewport, body, resolved, created_at, resolved_at
       FROM comments
       WHERE share_id = $1
       ORDER BY created_at ASC`,
      [shareId]
    );
    return res.rows.map(mapCommentRow);
  }

  async function listCommentsForUser(userId, { shareId, resolved } = {}) {
    if (!userId) return [];
    const params = [userId];
    const clauses = ['s.user_id = $1'];

    if (typeof shareId === 'string' && shareId.length > 0) {
      params.push(shareId);
      clauses.push(`c.share_id = $${params.length}`);
    }
    if (typeof resolved === 'boolean') {
      params.push(resolved);
      clauses.push(`c.resolved = $${params.length}`);
    }

    const res = await db.query(
      `SELECT c.id, c.share_id, c.page, c.selector, c.label, c.kind, c.author, c.viewport, c.body, c.resolved, c.created_at, c.resolved_at
       FROM comments c
       INNER JOIN shares s ON s.id = c.share_id
       WHERE ${clauses.join(' AND ')}
       ORDER BY c.created_at ASC`,
      params
    );
    return res.rows.map(mapCommentRow);
  }

  async function getCommentForUser(userId, commentId) {
    if (!userId || !commentId) return null;
    const res = await db.query(
      `SELECT c.id, c.share_id, c.page, c.selector, c.label, c.kind, c.author, c.viewport, c.body, c.resolved, c.created_at, c.resolved_at
       FROM comments c
       INNER JOIN shares s ON s.id = c.share_id
       WHERE c.id = $1 AND s.user_id = $2`,
      [commentId, userId]
    );
    return res.rows.length > 0 ? mapCommentRow(res.rows[0]) : null;
  }

  async function setResolvedForUser(userId, commentId, resolved = true) {
    if (!userId || !commentId) {
      return { status: 404, body: { error: 'Comment not found' } };
    }
    const next = Boolean(resolved);
    const res = await db.query(
      `UPDATE comments c
       SET resolved = $3,
           resolved_at = CASE WHEN $3 THEN now() ELSE NULL END
       FROM shares s
       WHERE c.id = $1
         AND c.share_id = s.id
         AND s.user_id = $2
       RETURNING c.id, c.share_id, c.page, c.selector, c.label, c.kind, c.author, c.viewport, c.body, c.resolved, c.created_at, c.resolved_at`,
      [commentId, userId, next]
    );
    if (res.rows.length === 0) {
      return { status: 404, body: { error: 'Comment not found' } };
    }
    return { status: 200, body: mapCommentRow(res.rows[0]) };
  }

  async function removeForUser(userId, commentId) {
    if (!userId || !commentId) {
      return { status: 404, body: { error: 'Comment not found' } };
    }
    const res = await db.query(
      `DELETE FROM comments c
       USING shares s
       WHERE c.id = $1
         AND c.share_id = s.id
         AND s.user_id = $2
       RETURNING c.id`,
      [commentId, userId]
    );
    if (res.rows.length === 0) {
      return { status: 404, body: { error: 'Comment not found' } };
    }
    return { status: 200, body: { ok: true, id: commentId } };
  }

  return {
    upsertUser,
    createShare,
    listSharesForUser,
    revokeShareForUser,
    addComment,
    listCommentsForShare,
    listCommentsForUser,
    getCommentForUser,
    setResolvedForUser,
    removeForUser,
  };
}
