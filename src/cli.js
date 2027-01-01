#!/usr/bin/env node
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createAuth } from './auth.js';
import { DEFAULT_COMMENTS_FILE, createCommentsStore } from './comments.js';
import { loadCredentials } from './credentials.js';
import { createDashboardServer } from './dashboard.js';
import { runLogin } from './login.js';
import { createProxyServer } from './proxy.js';
import { startTunnel as defaultStartTunnel } from './tunnel.js';

export function parsePort(arg) {
  if (!arg || !/^\d+$/.test(arg)) return null;
  const port = Number(arg);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

export function defaultProjectName(cwd = process.cwd()) {
  const base = path.basename(cwd || '').replace(/[\u0000-\u001f\u007f]/g, '').trim();
  return (base || 'default').slice(0, 64);
}

export function parseArgs(argv) {
  if (argv[0] === 'login') {
    let relayUrl;
    for (let i = 1; i < argv.length; i += 1) {
      const arg = argv[i];
      if (arg === '--relay') {
        if (i + 1 >= argv.length) return { error: 'Missing value for --relay' };
        relayUrl = argv[++i];
      } else if (arg.startsWith('--relay=')) {
        relayUrl = arg.slice('--relay='.length);
      } else {
        return { error: `Unknown option: ${arg}` };
      }
    }
    if (!relayUrl) return { error: 'Usage: share login --relay <url>' };
    return { command: 'login', relayUrl };
  }

  let port = null;
  let expires = '2h';
  let password;
  let project;
  let relayUrl;
  let relayToken;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--expires') {
      if (i + 1 >= argv.length) return { error: 'Missing value for --expires' };
      expires = argv[++i];
    } else if (arg.startsWith('--expires=')) {
      expires = arg.slice('--expires='.length);
    } else if (arg === '--password') {
      if (i + 1 >= argv.length) return { error: 'Missing value for --password' };
      password = argv[++i];
    } else if (arg.startsWith('--password=')) {
      password = arg.slice('--password='.length);
    } else if (arg === '--project') {
      if (i + 1 >= argv.length) return { error: 'Missing value for --project' };
      project = argv[++i];
    } else if (arg.startsWith('--project=')) {
      project = arg.slice('--project='.length);
    } else if (arg === '--relay') {
      if (i + 1 >= argv.length) return { error: 'Missing value for --relay' };
      relayUrl = argv[++i];
    } else if (arg.startsWith('--relay=')) {
      relayUrl = arg.slice('--relay='.length);
    } else if (arg === '--relay-token') {
      if (i + 1 >= argv.length) return { error: 'Missing value for --relay-token' };
      relayToken = argv[++i];
    } else if (arg.startsWith('--relay-token=')) {
      relayToken = arg.slice('--relay-token='.length);
    } else if (arg.startsWith('-')) {
      return { error: `Unknown option: ${arg}` };
    } else if (port === null) {
      port = parsePort(arg);
      if (port === null) return { error: `Invalid port: ${arg}` };
    } else {
      return { error: `Unexpected argument: ${arg}` };
    }
  }

  if (project !== undefined) {
    const trimmed = project.replace(/[\u0000-\u001f\u007f]/g, '').trim();
    if (!trimmed || trimmed.length > 64) {
      return { error: 'Project name must be 1-64 characters' };
    }
    project = trimmed;
  }

  if (port === null) {
    return {
      error:
        'Usage: share <port> [--project <name>] [--expires <duration>] [--password <password>] [--relay <url>] [--relay-token <token>]',
    };
  }

  return project !== undefined
    ? { port, expires, password, project, relayUrl, relayToken }
    : { port, expires, password, relayUrl, relayToken };
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

function listenLocal(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve(server.address().port);
    });
  });
}

export async function startShare(
  targetPort,
  {
    startTunnel = defaultStartTunnel,
    tunnelOptions = {},
    password,
    project = defaultProjectName(),
    expires = '2h',
    authOptions = {},
    commentsFile = DEFAULT_COMMENTS_FILE,
    commentsOptions = {},
    relayUrl,
    relayToken,
    onTunnelExit,
  } = {}
) {
  const auth = createAuth({ password, expires, ...authOptions });
  const comments = createCommentsStore(commentsFile, commentsOptions);
  const server = createProxyServer(targetPort, { auth, comments });
  let shareBaseUrl = null;
  const dashboard = createDashboardServer(comments, { getShareUrl: () => shareBaseUrl });

  const proxyPort = await listenLocal(server);
  let dashboardPort;
  try {
    dashboardPort = await listenLocal(dashboard);
  } catch (err) {
    await closeServer(server);
    throw err;
  }

  const proxyUrl = `http://127.0.0.1:${proxyPort}`;
  const dashboardUrl = `http://127.0.0.1:${dashboardPort}`;
  shareBaseUrl = proxyUrl;
  let tunnel;

  let resolvedToken = relayToken;
  if (relayUrl && !resolvedToken) {
    const saved = loadCredentials();
    if (saved) resolvedToken = saved.token;
  }

  const resolvedTunnelOptions = relayUrl
    ? {
        provider: 'relay',
        relayUrl,
        token: resolvedToken,
        project,
        expiresAt: auth.expiresAt,
        ...tunnelOptions,
      }
    : tunnelOptions;

  try {
    tunnel = await startTunnel(proxyUrl, {
      ...resolvedTunnelOptions,
      onExit: (code, signal) => {
        if (onTunnelExit) onTunnelExit(code, signal);
      },
    });
    if (tunnel?.url) shareBaseUrl = tunnel.url;
  } catch (err) {
    await Promise.allSettled([closeServer(server), closeServer(dashboard)]);
    throw err;
  }

  let closePromise = null;
  function close() {
    if (closePromise) return closePromise;
    closePromise = Promise.allSettled([
      tunnel.close(),
      closeServer(server),
      closeServer(dashboard),
    ]).then(() => {});
    return closePromise;
  }

  return {
    proxyUrl,
    dashboardUrl,
    tunnelUrl: tunnel.url,
    project,
    password: auth.password,
    expiresAt: auth.expiresAt,
    server,
    dashboard,
    close,
  };
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.error) {
    console.error(parsed.error);
    process.exit(1);
  }

  if (parsed.command === 'login') {
    try {
      const result = await runLogin({
        relayUrl: parsed.relayUrl,
        onAuthUrl: (url) => console.log(`Open to log in: ${url}`),
      });
      console.log(`Logged in as ${result.login}`);
      return;
    } catch (err) {
      console.error(err.message);
      process.exit(1);
    }
  }

  let session;
  let shuttingDown = false;

  async function shutdown(exitCode) {
    if (shuttingDown) return;
    shuttingDown = true;
    if (session) {
      await session.close();
    }
    process.exit(exitCode);
  }

  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => {
      shutdown(0);
    });
  }

  try {
    session = await startShare(parsed.port, {
      expires: parsed.expires,
      password: parsed.password,
      project: parsed.project,
      relayUrl: parsed.relayUrl,
      relayToken: parsed.relayToken,
      onTunnelExit: (code, signal) => {
        if (shuttingDown) return;
        console.error(`Tunnel exited unexpectedly (code ${code}, signal ${signal})`);
        shutdown(1);
      },
    });
    console.log(session.tunnelUrl);
    console.log(`Project: ${session.project}`);
    console.log(`Password: ${session.password}`);
    console.log(`Expires: ${new Date(session.expiresAt).toLocaleString()}`);
    console.log(`Dashboard: ${session.dashboardUrl}`);
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}

const isDirectRun =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  main();
}
