import http from 'node:http';
import net from 'node:net';
import { SESSION_COOKIE, stripCookie } from './auth.js';
import { injectCommentScript, shouldInjectHtml } from './comments.js';

export function createProxyServer(targetPort, { targetHost = '127.0.0.1', auth, comments } = {}) {
  const targetAuthority = `${targetHost}:${targetPort}`;

  const server = http.createServer((req, res) => {
    if (auth) {
      const action = auth.checkRequest(req, res);
      if (action === 'login') {
        auth.handleLogin(req, res);
        return;
      }
      if (action !== 'allow') {
        return;
      }
    }

    if (comments && comments.handleRequest(req, res)) {
      return;
    }

    const headers = { ...req.headers, host: targetAuthority };
    if (comments && req.method === 'GET' && String(headers.accept || '').includes('text/html')) {
      delete headers['accept-encoding'];
    }
    if (auth && headers.cookie) {
      const filteredCookie = stripCookie(headers.cookie, SESSION_COOKIE);
      if (filteredCookie) {
        headers.cookie = filteredCookie;
      } else {
        delete headers.cookie;
      }
    }

    const proxyReq = http.request(
      {
        hostname: targetHost,
        port: targetPort,
        path: req.url,
        method: req.method,
        headers,
      },
      (proxyRes) => {
        if (comments && req.method !== 'HEAD' && shouldInjectHtml(proxyRes)) {
          const chunks = [];
          proxyRes.on('data', (chunk) => chunks.push(chunk));
          proxyRes.on('end', () => {
            const injected = injectCommentScript(Buffer.concat(chunks));
            const resHeaders = { ...proxyRes.headers };
            delete resHeaders['content-length'];
            delete resHeaders['transfer-encoding'];
            delete resHeaders.etag;
            resHeaders['content-length'] = Buffer.byteLength(injected);
            res.writeHead(proxyRes.statusCode ?? 502, proxyRes.statusMessage, resHeaders);
            res.end(injected);
          });
          return;
        }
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
    if (auth && !auth.checkUpgrade(req, socket)) {
      return;
    }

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
      const lower = name.toLowerCase();
      if (lower === 'host') {
        headerLines.push(`${name}: ${targetAuthority}`);
        hasHost = true;
      } else if (auth && lower === 'cookie') {
        const filteredCookie = stripCookie(value, SESSION_COOKIE);
        if (filteredCookie) {
          headerLines.push(`${name}: ${filteredCookie}`);
        }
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
