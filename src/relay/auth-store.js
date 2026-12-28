import crypto from 'node:crypto';

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token), 'utf8').digest();
}

export function createMemoryAuthStore({ now = () => Date.now() } = {}) {
  const usersById = new Map();
  const usersByGithubId = new Map();
  const tokensById = new Map();

  async function upsertGithubUser({ githubId, login, email = null }) {
    if (!githubId || typeof login !== 'string' || !login) {
      throw new Error('Invalid GitHub user payload');
    }
    const key = String(githubId);
    const existingId = usersByGithubId.get(key);
    if (existingId) {
      const existing = usersById.get(existingId);
      existing.login = login;
      if (email !== null) existing.email = email;
      return { ...existing };
    }
    const user = {
      id: crypto.randomUUID(),
      githubId: key,
      login,
      email,
      createdAt: new Date(now()).toISOString(),
    };
    usersById.set(user.id, user);
    usersByGithubId.set(key, user.id);
    return { ...user };
  }

  async function issueToken(userId, label = 'cli') {
    if (!usersById.has(userId)) {
      throw new Error('User not found');
    }
    const token = `ls_${crypto.randomBytes(32).toString('base64url')}`;
    const record = {
      id: crypto.randomUUID(),
      userId,
      tokenHash: hashToken(token),
      label: String(label || 'cli').slice(0, 64),
      revokedAt: null,
      createdAt: new Date(now()).toISOString(),
    };
    tokensById.set(record.id, record);
    return {
      id: record.id,
      token,
      label: record.label,
      createdAt: record.createdAt,
    };
  }

  async function verifyToken(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken) return null;
    const candidateHash = hashToken(rawToken);
    let matched = null;
    for (const record of tokensById.values()) {
      if (record.revokedAt) continue;
      if (crypto.timingSafeEqual(record.tokenHash, candidateHash)) {
        matched = record;
      }
    }
    if (!matched) return null;
    const user = usersById.get(matched.userId);
    if (!user) return null;
    return {
      tokenId: matched.id,
      user: { ...user },
    };
  }

  async function listTokens(userId) {
    const out = [];
    for (const record of tokensById.values()) {
      if (record.userId !== userId) continue;
      out.push({
        id: record.id,
        label: record.label,
        revokedAt: record.revokedAt,
        createdAt: record.createdAt,
      });
    }
    return out;
  }

  async function revokeToken(userId, tokenId) {
    const record = tokensById.get(tokenId);
    if (!record || record.userId !== userId) return false;
    if (!record.revokedAt) {
      record.revokedAt = new Date(now()).toISOString();
    }
    return true;
  }

  async function revokeTokenByRaw(rawToken) {
    const verified = await verifyToken(rawToken);
    if (!verified) return null;
    const record = tokensById.get(verified.tokenId);
    if (record && !record.revokedAt) {
      record.revokedAt = new Date(now()).toISOString();
    }
    return { tokenId: verified.tokenId, userId: verified.user.id };
  }

  function inspectStoredHashesForTest() {
    return [...tokensById.values()].map((r) => ({
      id: r.id,
      userId: r.userId,
      tokenHash: Buffer.from(r.tokenHash),
      revokedAt: r.revokedAt,
    }));
  }

  return {
    upsertGithubUser,
    issueToken,
    verifyToken,
    listTokens,
    revokeToken,
    revokeTokenByRaw,
    inspectStoredHashesForTest,
  };
}
