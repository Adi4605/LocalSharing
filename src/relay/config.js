function parsePositiveInt(raw, fallback, name) {
  if (raw === undefined || raw === '') return fallback;
  if (!/^\d+$/.test(String(raw))) {
    throw new Error(`${name} must be a positive integer`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`${name} must be a positive integer`);
  }
  return value;
}

function parsePort(raw, fallback, name) {
  const value = parsePositiveInt(raw, fallback, name);
  if (value > 65535) {
    throw new Error(`${name} must be between 1 and 65535`);
  }
  return value;
}

function parseOptionalUrl(raw, name) {
  if (!raw) return undefined;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`${name} must be a valid URL`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${name} must use http or https protocol`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

export function loadConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';
  const isProd = nodeEnv === 'production';

  const baseDomain = (env.BASE_DOMAIN || (isProd ? '' : 'share.local')).trim().toLowerCase();
  if (!baseDomain) {
    throw new Error('BASE_DOMAIN is required when NODE_ENV=production');
  }

  const scheme = (env.SCHEME || (isProd ? 'https' : 'http')).trim().toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    throw new Error('SCHEME must be http or https');
  }

  const relayPort = parsePort(env.RELAY_PORT, 8080, 'RELAY_PORT');
  const dashboardPort = parsePort(env.DASHBOARD_PORT, 8081, 'DASHBOARD_PORT');
  const host = (env.HOST || '0.0.0.0').trim();
  const appOrigin = parseOptionalUrl(env.APP_ORIGIN, 'APP_ORIGIN');
  const relayBaseUrl = parseOptionalUrl(env.RELAY_BASE_URL, 'RELAY_BASE_URL');

  return {
    nodeEnv,
    isProd,
    host,
    relayPort,
    dashboardPort,
    baseDomain,
    scheme,
    appOrigin,
    relayBaseUrl,
    databaseUrl: env.DATABASE_URL || undefined,
    adminToken: env.ADMIN_TOKEN || undefined,
    stripeSecretKey: env.STRIPE_SECRET_KEY || undefined,
    stripeWebhookSecret: env.STRIPE_WEBHOOK_SECRET || undefined,
    stripePriceId: env.STRIPE_PRICE_ID || undefined,
    githubClientId: env.GITHUB_CLIENT_ID || undefined,
    githubClientSecret: env.GITHUB_CLIENT_SECRET || undefined,
    maxRequestsPerWindow: parsePositiveInt(env.MAX_REQUESTS_PER_WINDOW, 120, 'MAX_REQUESTS_PER_WINDOW'),
    windowMs: parsePositiveInt(env.WINDOW_MS, 60_000, 'WINDOW_MS'),
    maxBytesPerShare: parsePositiveInt(
      env.MAX_BYTES_PER_SHARE,
      100 * 1024 * 1024,
      'MAX_BYTES_PER_SHARE'
    ),
    maxFrameBytes: parsePositiveInt(env.MAX_FRAME_BYTES, 1024 * 1024, 'MAX_FRAME_BYTES'),
    maxStreamsPerShare: parsePositiveInt(env.MAX_STREAMS_PER_SHARE, 64, 'MAX_STREAMS_PER_SHARE'),
  };
}
