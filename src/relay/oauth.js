import crypto from 'node:crypto';

const STATE_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_STATES = 1000;

export function parseBearerToken(authHeader) {
  if (typeof authHeader !== 'string') return '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

export function isAllowedLoopbackCallback(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:') return false;
  if (parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') return false;
  if (!parsed.port || parsed.pathname !== '/callback') return false;
  if (parsed.username || parsed.password || parsed.hash || parsed.search) return false;
  return true;
}

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

function decodeId(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export function createGithubOAuthHandler({
  clientId,
  clientSecret,
  baseUrl,
  authStore,
  onTokenRevoked,
  fetchFn = fetch,
  githubAuthUrl = 'https://github.com/login/oauth/authorize',
  githubTokenUrl = 'https://github.com/login/oauth/access_token',
  githubApiUrl = 'https://api.github.com/user',
  now = () => Date.now(),
} = {}) {
  if (!authStore) {
    throw new Error('authStore is required for GitHub OAuth');
  }

  const pendingStates = new Map();
  const oauthConfigured = Boolean(clientId && clientSecret && baseUrl);
  const redirectUri = baseUrl ? `${baseUrl.replace(/\/+$/, '')}/auth/github/callback` : '';

  function pruneStates(current) {
    for (const [key, entry] of pendingStates) {
      if (current >= entry.expiresAt) pendingStates.delete(key);
    }
    if (pendingStates.size >= MAX_PENDING_STATES) {
      const oldest = pendingStates.keys().next().value;
      pendingStates.delete(oldest);
    }
  }

  async function requireAuth(req, res) {
    const rawToken = parseBearerToken(req.headers.authorization);
    const verified = await authStore.verifyToken(rawToken);
    if (!verified) {
      sendJson(res, 401, { error: 'Unauthorized' });
      return null;
    }
    return { ...verified, rawToken };
  }

  async function handleStart(parsedUrl, res) {
    if (!oauthConfigured) {
      sendJson(res, 503, { error: 'GitHub OAuth is not configured' });
      return;
    }
    const callbackUrl = parsedUrl.searchParams.get('callback') || '';
    const clientState = parsedUrl.searchParams.get('state') || '';

    if (!isAllowedLoopbackCallback(callbackUrl)) {
      sendJson(res, 400, { error: 'Callback must be a loopback http://127.0.0.1:<port>/callback URL' });
      return;
    }
    if (!clientState || clientState.length > 256) {
      sendJson(res, 400, { error: 'Invalid state parameter' });
      return;
    }

    const current = now();
    pruneStates(current);
    const oauthState = crypto.randomBytes(24).toString('hex');
    pendingStates.set(oauthState, {
      callbackUrl,
      clientState,
      expiresAt: current + STATE_TTL_MS,
    });

    const authorize = new URL(githubAuthUrl);
    authorize.searchParams.set('client_id', clientId);
    authorize.searchParams.set('redirect_uri', redirectUri);
    authorize.searchParams.set('scope', 'read:user user:email');
    authorize.searchParams.set('state', oauthState);

    res.writeHead(302, {
      Location: authorize.toString(),
      'cache-control': 'no-store',
    });
    res.end();
  }

  async function handleCallback(parsedUrl, res) {
    if (!oauthConfigured) {
      sendJson(res, 503, { error: 'GitHub OAuth is not configured' });
      return;
    }
    const oauthState = parsedUrl.searchParams.get('state') || '';
    const code = parsedUrl.searchParams.get('code') || '';
    const ghError = parsedUrl.searchParams.get('error');

    const pending = pendingStates.get(oauthState);
    pendingStates.delete(oauthState);
    if (!pending || now() >= pending.expiresAt) {
      sendJson(res, 400, { error: 'Invalid or expired OAuth state' });
      return;
    }
    if (ghError || !code) {
      sendJson(res, 400, { error: 'GitHub authorization failed' });
      return;
    }

    try {
      const tokenRes = await fetchFn(githubTokenUrl, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          client_id: clientId,
          client_secret: clientSecret,
          code,
          redirect_uri: redirectUri,
        }),
      });
      if (!tokenRes.ok) {
        sendJson(res, 502, { error: 'Failed to exchange GitHub OAuth code' });
        return;
      }
      const tokenData = await tokenRes.json();
      const accessToken = tokenData?.access_token;
      if (typeof accessToken !== 'string' || !accessToken) {
        sendJson(res, 401, { error: 'GitHub did not return an access token' });
        return;
      }

      const userRes = await fetchFn(githubApiUrl, {
        headers: {
          authorization: `Bearer ${accessToken}`,
          accept: 'application/json',
          'user-agent': 'localsharing',
        },
      });
      if (!userRes.ok) {
        sendJson(res, 502, { error: 'Failed to fetch GitHub user' });
        return;
      }
      const ghUser = await userRes.json();
      if (!ghUser?.id || typeof ghUser?.login !== 'string') {
        sendJson(res, 502, { error: 'Invalid GitHub user response' });
        return;
      }

      const user = await authStore.upsertGithubUser({
        githubId: ghUser.id,
        login: ghUser.login,
        email: typeof ghUser.email === 'string' ? ghUser.email : null,
      });
      const issued = await authStore.issueToken(user.id, 'cli');

      const redirect = new URL(pending.callbackUrl);
      redirect.searchParams.set('token', issued.token);
      redirect.searchParams.set('state', pending.clientState);
      redirect.searchParams.set('login', user.login);

      res.writeHead(302, {
        Location: redirect.toString(),
        'cache-control': 'no-store',
      });
      res.end();
    } catch {
      sendJson(res, 502, { error: 'GitHub OAuth error' });
    }
  }

  function handleRequest(req, res) {
    let parsedUrl;
    try {
      parsedUrl = new URL(req.url || '/', 'http://localhost');
    } catch {
      return false;
    }

    const { pathname } = parsedUrl;

    if (req.method === 'GET' && pathname === '/auth/github') {
      handleStart(parsedUrl, res);
      return true;
    }

    if (req.method === 'GET' && pathname === '/auth/github/callback') {
      handleCallback(parsedUrl, res);
      return true;
    }

    if (req.method === 'GET' && pathname === '/auth/tokens') {
      (async () => {
        const auth = await requireAuth(req, res);
        if (!auth) return;
        const tokens = await authStore.listTokens(auth.user.id);
        sendJson(res, 200, { tokens });
      })();
      return true;
    }

    const revokeMatch = pathname.match(/^\/auth\/tokens\/([^/]+)\/revoke$/);
    if (req.method === 'POST' && revokeMatch) {
      (async () => {
        const auth = await requireAuth(req, res);
        if (!auth) return;
        const tokenId = decodeId(revokeMatch[1]);
        if (!tokenId) {
          sendJson(res, 400, { error: 'Invalid token id' });
          return;
        }
        const ok = await authStore.revokeToken(auth.user.id, tokenId);
        if (!ok) {
          sendJson(res, 404, { error: 'Token not found' });
          return;
        }
        if (onTokenRevoked) onTokenRevoked(tokenId);
        sendJson(res, 200, { ok: true, id: tokenId });
      })();
      return true;
    }

    if (req.method === 'DELETE' && pathname === '/auth/token') {
      (async () => {
        const auth = await requireAuth(req, res);
        if (!auth) return;
        const revoked = await authStore.revokeTokenByRaw(auth.rawToken);
        if (!revoked) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }
        if (onTokenRevoked) onTokenRevoked(revoked.tokenId);
        sendJson(res, 200, { ok: true, id: revoked.tokenId });
      })();
      return true;
    }

    return false;
  }

  return { handleRequest };
}
