#!/usr/bin/env node
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createProxyServer } from './proxy.js';
import { startTunnel as defaultStartTunnel } from './tunnel.js';

export function parsePort(arg) {
  if (!arg || !/^\d+$/.test(arg)) return null;
  const port = Number(arg);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

export async function startShare(
  targetPort,
  { startTunnel = defaultStartTunnel, tunnelOptions = {}, onTunnelExit } = {}
) {
  const server = createProxyServer(targetPort);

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
    server,
    close,
  };
}

async function main() {
  const targetPort = parsePort(process.argv[2]);
  if (targetPort === null) {
    console.error('Usage: share <port>');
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
    session = await startShare(targetPort, {
      onTunnelExit: (code, signal) => {
        if (shuttingDown) return;
        console.error(`Tunnel exited unexpectedly (code ${code}, signal ${signal})`);
        shutdown(1);
      },
    });
    console.log(session.tunnelUrl);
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
