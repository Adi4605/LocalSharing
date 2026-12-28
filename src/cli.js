#!/usr/bin/env node
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createAuth } from './auth.js';
import { DEFAULT_COMMENTS_FILE, createCommentsStore } from './comments.js';
import { createProxyServer } from './proxy.js';
import { startTunnel as defaultStartTunnel } from './tunnel.js';

export function parsePort(arg) {
  if (!arg || !/^\d+$/.test(arg)) return null;
  const port = Number(arg);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

export function parseArgs(argv) {
  let port = null;
  let expires = '2h';
  let password;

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
    } else if (arg.startsWith('-')) {
      return { error: `Unknown option: ${arg}` };
    } else if (port === null) {
      port = parsePort(arg);
      if (port === null) return { error: `Invalid port: ${arg}` };
    } else {
      return { error: `Unexpected argument: ${arg}` };
    }
  }

  if (port === null) {
    return { error: 'Usage: share <port> [--expires <duration>] [--password <password>]' };
  }

  return { port, expires, password };
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

export async function startShare(
  targetPort,
  {
    startTunnel = defaultStartTunnel,
    tunnelOptions = {},
    password,
    expires = '2h',
    authOptions = {},
    commentsFile = DEFAULT_COMMENTS_FILE,
    commentsOptions = {},
    onTunnelExit,
  } = {}
) {
  const auth = createAuth({ password, expires, ...authOptions });
  const comments = createCommentsStore(commentsFile, commentsOptions);
  const server = createProxyServer(targetPort, { auth, comments });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const proxyUrl = `http://127.0.0.1:${addr.port}`;
  let tunnel;

  try {
    tunnel = await startTunnel(proxyUrl, {
      ...tunnelOptions,
      onExit: (code, signal) => {
        if (onTunnelExit) onTunnelExit(code, signal);
      },
    });
  } catch (err) {
    await closeServer(server);
    throw err;
  }

  let closePromise = null;
  function close() {
    if (closePromise) return closePromise;
    closePromise = Promise.allSettled([tunnel.close(), closeServer(server)]).then(() => {});
    return closePromise;
  }

  return {
    proxyUrl,
    tunnelUrl: tunnel.url,
    password: auth.password,
    expiresAt: auth.expiresAt,
    server,
    close,
  };
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.error) {
    console.error(parsed.error);
    process.exit(1);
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
      onTunnelExit: (code, signal) => {
        if (shuttingDown) return;
        console.error(`Tunnel exited unexpectedly (code ${code}, signal ${signal})`);
        shutdown(1);
      },
    });
    console.log(session.tunnelUrl);
    console.log(`Password: ${session.password}`);
    console.log(`Expires: ${new Date(session.expiresAt).toISOString()}`);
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
