import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import { DEFAULT_CREDENTIALS_PATH, saveCredentials } from './credentials.js';

function normalizeHttpBase(relayUrl) {
  const parsed = new URL(relayUrl);
  if (parsed.protocol === 'ws:') parsed.protocol = 'http:';
  else if (parsed.protocol === 'wss:') parsed.protocol = 'https:';
  else if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported relay URL protocol: ${parsed.protocol}`);
  }
  parsed.pathname = '';
  parsed.search = '';
  parsed.hash = '';
  return parsed.toString().replace(/\/+$/, '');
}

function defaultOpenBrowser(url) {
  let cmd;
  let args;
  if (process.platform === 'win32') {
    cmd = 'rundll32';
    args = ['url.dll,FileProtocolHandler', url];
  } else if (process.platform === 'darwin') {
    cmd = 'open';
    args = [url];
  } else {
    cmd = 'xdg-open';
    args = [url];
  }
  const child = spawn(cmd, args, { stdio: 'ignore', detached: true });
  child.on('error', () => {});
  child.unref();
}

function statesMatch(expected, received) {
  if (typeof received !== 'string' || !received) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(received, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export async function runLogin({
  relayUrl,
  credentialsPath = DEFAULT_CREDENTIALS_PATH,
  openBrowser = defaultOpenBrowser,
  onAuthUrl,
  timeoutMs = 120_000,
} = {}) {
  if (!relayUrl) {
    throw new Error('Missing --relay <url>');
  }

  const base = normalizeHttpBase(relayUrl);
  const state = crypto.randomBytes(24).toString('hex');

  let resolveLogin;
  let rejectLogin;
  const resultPromise = new Promise((resolve, reject) => {
    resolveLogin = resolve;
    rejectLogin = reject;
  });

  const server = http.createServer((req, res) => {
    let parsed;
    try {
      parsed = new URL(req.url || '/', 'http://127.0.0.1');
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    if (req.method !== 'GET' || parsed.pathname !== '/callback') {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    const receivedState = parsed.searchParams.get('state') || '';
    const token = parsed.searchParams.get('token') || '';
    const login = parsed.searchParams.get('login') || 'github-user';

    if (!statesMatch(state, receivedState)) {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Invalid state');
      rejectLogin(new Error('OAuth state mismatch'));
      return;
    }

    if (!token) {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Missing token');
      rejectLogin(new Error('Relay did not return a token'));
      return;
    }

    const savedPath = saveCredentials(credentialsPath, {
      relayUrl: base,
      token,
      login,
    });

    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    });
    res.end('<!doctype html><title>LocalSharing</title><p>Login successful. You can close this tab.</p>');
    resolveLogin({ login, relayUrl: base, credentialsPath: savedPath });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  const port = server.address().port;
  const callbackUrl = `http://127.0.0.1:${port}/callback`;
  const authUrl = `${base}/auth/github?callback=${encodeURIComponent(callbackUrl)}&state=${encodeURIComponent(state)}`;

  const timer = setTimeout(() => {
    rejectLogin(new Error(`Login timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  timer.unref?.();

  try {
    if (onAuthUrl) onAuthUrl(authUrl);
    if (openBrowser) openBrowser(authUrl);
    return await resultPromise;
  } finally {
    clearTimeout(timer);
    server.close();
    server.closeAllConnections?.();
  }
}
