#!/usr/bin/env node
import { createProxyServer } from './proxy.js';

function parsePort(arg) {
  if (!arg || !/^\d+$/.test(arg)) return null;
  const port = Number(arg);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

const targetPort = parsePort(process.argv[2]);
if (targetPort === null) {
  console.error('Usage: share <port>');
  process.exit(1);
}

const server = createProxyServer(targetPort);

server.listen(0, '127.0.0.1', () => {
  const addr = server.address();
  console.log(`http://127.0.0.1:${addr.port} -> http://127.0.0.1:${targetPort}`);
});

server.on('error', (err) => {
  console.error(err.message);
  process.exit(1);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}
