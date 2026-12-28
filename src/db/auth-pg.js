import crypto from 'node:crypto';
import { hashToken } from '../relay/auth-store.js';

function mapUserRow(row) {
  return {
    id: row.id,
    githubId: row.github_id,
    login: row.login,
    email: row.email ?? null,
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
  };
}

export function createPgAuthStore(db) {
  if (!db || typeof db.query !== 'function') {
    throw new Error('A pg-compatible db client with query() is required');
  }

  async function upsertGithubUser({ githubId, login, email = null }) {
    if (!githubId || typeof login !== 'string' || !login) {
      throw new Error('Invalid GitHub user payload');
    }
    const res = await db.query(
      `INSERT INTO users (id, github_id, login, email)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (github_id) DO UPDATE
         SET login = EXCLUDED.login,
             email = COALESCE(EXCLUDED.email, users.email)
       RETURNING id, github_id, login, email, created_at`,
      [crypto.randomUUID(), String(githubId), login, email]
    );
    return mapUserRow(res.rows[0]);
  }

  async function issueToken(userId, label = 'cli') {
    const token = `ls_${crypto.randomBytes(32).toString('base64url')}`;
    const res = await db.query(
      `INSERT INTO api_tokens (id, user_id, token_hash, label)
       VALUES ($1, $2, $3, $4)
       RETURNING id, label, created_at`,
      [crypto.randomUUID(), userId, hashToken(token), String(label || 'cli').slice(0, 64)]
    );
    const row = res.rows[0];
    return {
      id: row.id,
      token,
      label: row.label,
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
    };
  }

  async function verifyToken(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken) return null;
    const candidateHash = hashToken(rawToken);
    const res = await db.query(
      `SELECT t.id AS token_id, t.token_hash, u.id, u.github_id, u.login, u.email, u.created_at
       FROM api_tokens t
       INNER JOIN users u ON u.id = t.user_id
       WHERE t.token_hash = $1 AND t.revoked_at IS NULL`,
      [candidateHash]
    );
    if (res.rows.length === 0) return null;
    const row = res.rows[0];
    const storedHash = Buffer.from(row.token_hash);
    if (storedHash.length !== candidateHash.length || !crypto.timingSafeEqual(storedHash, candidateHash)) {
      return null;
    }
    return {
      tokenId: row.token_id,
      user: mapUserRow(row),
    };
  }

  async function listTokens(userId) {
    const res = await db.query(
      `SELECT id, label, revoked_at, created_at
       FROM api_tokens
       WHERE user_id = $1
       ORDER BY created_at ASC`,
      [userId]
    );
    return res.rows.map((row) => ({
      id: row.id,
      label: row.label,
      revokedAt:
        row.revoked_at == null
          ? null
          : row.revoked_at instanceof Date
            ? row.revoked_at.toISOString()
            : String(row.revoked_at),
      createdAt:
        row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
    }));
  }

  async function revokeToken(userId, tokenId) {
    const res = await db.query(
      `UPDATE api_tokens
       SET revoked_at = COALESCE(revoked_at, now())
       WHERE id = $1 AND user_id = $2
       RETURNING id`,
      [tokenId, userId]
    );
    return res.rows.length > 0;
  }

  async function revokeTokenByRaw(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken) return null;
    const res = await db.query(
      `UPDATE api_tokens
       SET revoked_at = now()
       WHERE token_hash = $1 AND revoked_at IS NULL
       RETURNING id, user_id`,
      [hashToken(rawToken)]
    );
    if (res.rows.length === 0) return null;
    return { tokenId: res.rows[0].id, userId: res.rows[0].user_id };
  }

  return {
    upsertGithubUser,
    issueToken,
    verifyToken,
    listTokens,
    revokeToken,
    revokeTokenByRaw,
  };
}
