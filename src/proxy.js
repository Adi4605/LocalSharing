import http from 'node:http';
import net from 'node:net';

export function createProxyServer(targetPort, { targetHost = '127.0.0.1' } = {}) {
  const targetAuthority = `${targetHost}:${targetPort}`;

  const server = http.createServer((req, res) => {
    const headers = { ...req.headers, host: targetAuthority };

    const proxyReq = http.request(
      {
        hostname: targetHost,
        port: targetPort,
        path: req.url,
        method: req.method,
        headers,
      },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode ?? 502, proxyRes.statusMessage, proxyRes.headers);
        proxyRes.pipe(res);
      }
    );

    proxyReq.on('error', () => {
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Bad Gateway');
      } else {
        res.destroy();
      }
    });

    req.on('error', () => proxyReq.destroy());
    res.on('close', () => {
      if (!res.writableEnded) {
        proxyReq.destroy();
      }
    });

    req.pipe(proxyReq);
  });

  server.on('upgrade', (req, socket, head) => {
    const upstream = net.connect(targetPort, targetHost);

    socket.setTimeout(0);
    socket.setNoDelay(true);
    upstream.setTimeout(0);
    upstream.setNoDelay(true);

    const headerLines = [`${req.method} ${req.url} HTTP/${req.httpVersion}`];
    let hasHost = false;
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const name = req.rawHeaders[i];
      const value = req.rawHeaders[i + 1];
      if (name.toLowerCase() === 'host') {
        headerLines.push(`${name}: ${targetAuthority}`);
        hasHost = true;
      } else {
        headerLines.push(`${name}: ${value}`);
      }
    }
    if (!hasHost) {
      headerLines.push(`Host: ${targetAuthority}`);
    }

    upstream.write(`${headerLines.join('\r\n')}\r\n\r\n`);
    if (head && head.length > 0) {
      upstream.write(head);
    }

    upstream.pipe(socket);
    socket.pipe(upstream);

    upstream.on('error', () => {
      if (!socket.destroyed && socket.writable) {
        socket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n', () => {
          socket.destroy();
        });
      } else {
        socket.destroy();
      }
      upstream.destroy();
    });

    socket.on('error', () => {
      upstream.destroy();
      socket.destroy();
    });
  });

  return server;
}
