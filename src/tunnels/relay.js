import http from 'node:http';
import net from 'node:net';
import {
  CHUNK_SIZE,
  DEFAULT_TUNNEL_PATH,
  FRAME_DATA_REQ,
  FRAME_DATA_RES,
  FRAME_END_REQ,
  FRAME_END_RES,
  FRAME_RST,
  MAX_FRAME_PAYLOAD,
  decodeBinaryFrame,
  encodeBinaryFrame,
  filterHopByHopHeaders,
  isSafeHeaderValue,
  isSafeHttpPath,
  isValidHeaderName,
  isValidHttpMethod,
  splitBuffer,
} from '../relay/protocol.js';
import { connectWebSocket } from '../relay/ws.js';

const MAX_UPSTREAM_WS_HEADER_BYTES = 16 * 1024;

function normalizeRelayUrl(relayUrl) {
  const parsed = new URL(relayUrl);
  if (parsed.protocol === 'http:') parsed.protocol = 'ws:';
  else if (parsed.protocol === 'https:') parsed.protocol = 'wss:';
  else if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
    throw new Error(`Unsupported relay URL protocol: ${parsed.protocol}`);
  }
  if (!parsed.pathname || parsed.pathname === '/') {
    parsed.pathname = DEFAULT_TUNNEL_PATH;
  }
  return parsed.toString();
}

function parseRawHttpResponse(buffer) {
  const endIdx = buffer.indexOf('\r\n\r\n');
  if (endIdx === -1) return null;
  const headerText = buffer.subarray(0, endIdx).toString('utf8');
  const lines = headerText.split('\r\n');
  const statusMatch = lines[0].match(/^HTTP\/\d\.\d\s+(\d{3})/i);
  const status = statusMatch ? Number(statusMatch[1]) : 502;
  const headers = {};
  for (let i = 1; i < lines.length; i += 1) {
    const idx = lines[i].indexOf(':');
    if (idx === -1) continue;
    const key = lines[i].slice(0, idx).trim().toLowerCase();
    const val = lines[i].slice(idx + 1).trim();
    if (key in headers) {
      headers[key] = Array.isArray(headers[key]) ? [...headers[key], val] : [headers[key], val];
    } else {
      headers[key] = val;
    }
  }
  return {
    status,
    headers,
    rest: buffer.subarray(endIdx + 4),
  };
}

export function startRelayTunnel(
  localUrl,
  {
    relayUrl,
    token,
    project,
    expiresAt,
    reconnect = true,
    reconnectBaseMs = 500,
    reconnectMaxMs = 30_000,
    maxFrameBytes = MAX_FRAME_PAYLOAD,
    timeoutMs = 15_000,
    onExit,
  } = {}
) {
  if (!relayUrl) {
    return Promise.reject(new Error('relayUrl is required for relay tunnel provider'));
  }

  const target = new URL(localUrl);
  const targetHost = target.hostname;
  const targetPort = Number(target.port || (target.protocol === 'https:' ? 443 : 80));
  const targetAuthority = `${targetHost}:${targetPort}`;
  const wsUrl = normalizeRelayUrl(relayUrl);
  const authHeaders = token ? { Authorization: `Bearer ${token}` } : {};

  let closing = false;
  let revoked = false;
  let ws = null;
  let shareId = null;
  let slug = null;
  let publicUrl = null;
  let reconnectToken = null;
  let reconnectTimer = null;
  let attempt = 0;
  let closePromise = null;
  const streams = new Map();

  function cleanupStreams() {
    for (const stream of streams.values()) {
      stream.closed = true;
      if (stream.kind === 'http') {
        stream.req.destroy();
      } else if (stream.kind === 'ws') {
        stream.socket.destroy();
      }
    }
    streams.clear();
  }

  function handleHttpReq(activeWs, msg) {
    const { streamId, method, path, headers = {} } = msg;
    if (
      !Number.isInteger(streamId) ||
      streamId <= 0 ||
      streams.has(streamId) ||
      !isValidHttpMethod(method) ||
      !isSafeHttpPath(path)
    ) {
      if (Number.isInteger(streamId) && streamId > 0 && activeWs.isOpen) {
        activeWs.sendBinary(encodeBinaryFrame(FRAME_RST, streamId, Buffer.from('invalid_request')));
      }
      return;
    }
    const reqHeaders = { ...filterHopByHopHeaders(headers), host: targetAuthority };

    const proxyReq = http.request(
      {
        hostname: targetHost,
        port: targetPort,
        path,
        method,
        headers: reqHeaders,
      },
      (proxyRes) => {
        if (!streams.has(streamId) || !activeWs.isOpen) {
          proxyRes.resume();
          return;
        }
        activeWs.sendText(
          JSON.stringify({
            type: 'http_res',
            streamId,
            status: proxyRes.statusCode ?? 502,
            headers: filterHopByHopHeaders(proxyRes.headers),
          })
        );
        proxyRes.on('data', (chunk) => {
          if (!streams.has(streamId) || !activeWs.isOpen) return;
          for (const piece of splitBuffer(chunk, CHUNK_SIZE)) {
            activeWs.sendBinary(encodeBinaryFrame(FRAME_DATA_RES, streamId, piece));
          }
        });
        proxyRes.on('end', () => {
          if (!streams.has(streamId)) return;
          streams.delete(streamId);
          if (activeWs.isOpen) {
            activeWs.sendBinary(encodeBinaryFrame(FRAME_END_RES, streamId));
          }
        });
        proxyRes.on('error', () => {
          if (!streams.has(streamId)) return;
          streams.delete(streamId);
          if (activeWs.isOpen) {
            activeWs.sendBinary(encodeBinaryFrame(FRAME_RST, streamId, Buffer.from('upstream_error')));
          }
        });
      }
    );

    streams.set(streamId, { kind: 'http', req: proxyReq, closed: false });

    proxyReq.on('error', () => {
      if (!streams.has(streamId)) return;
      streams.delete(streamId);
      if (activeWs.isOpen) {
        activeWs.sendBinary(encodeBinaryFrame(FRAME_RST, streamId, Buffer.from('upstream_error')));
      }
    });
  }

  function handleWsOpen(activeWs, msg) {
    const { streamId, path, headers = {} } = msg;
    if (!Number.isInteger(streamId) || streamId <= 0 || streams.has(streamId) || !isSafeHttpPath(path)) {
      if (Number.isInteger(streamId) && streamId > 0 && activeWs.isOpen) {
        activeWs.sendBinary(encodeBinaryFrame(FRAME_RST, streamId, Buffer.from('invalid_ws_open')));
      }
      return;
    }
    const upstream = net.connect(targetPort, targetHost);
    upstream.setTimeout(0);
    upstream.setNoDelay(true);

    const stream = { kind: 'ws', socket: upstream, headersSent: false, closed: false };
    streams.set(streamId, stream);

    const lines = [`GET ${path} HTTP/1.1`];
    let hasHost = false;
    for (const [rawKey, val] of Object.entries(headers || {})) {
      if (val === undefined || !isValidHeaderName(rawKey)) continue;
      if (rawKey.toLowerCase() === 'host') {
        lines.push(`Host: ${targetAuthority}`);
        hasHost = true;
      } else if (Array.isArray(val)) {
        for (const item of val) {
          const str = String(item);
          if (isSafeHeaderValue(str)) lines.push(`${rawKey}: ${str}`);
        }
      } else {
        const str = String(val);
        if (isSafeHeaderValue(str)) lines.push(`${rawKey}: ${str}`);
      }
    }
    if (!hasHost) lines.push(`Host: ${targetAuthority}`);
    upstream.write(`${lines.join('\r\n')}\r\n\r\n`);

    let headerBuf = Buffer.alloc(0);

    upstream.on('data', (chunk) => {
      if (stream.closed || !activeWs.isOpen) return;
      if (!stream.headersSent) {
        if (headerBuf.length + chunk.length > MAX_UPSTREAM_WS_HEADER_BYTES) {
          stream.closed = true;
          streams.delete(streamId);
          upstream.destroy();
          activeWs.sendBinary(encodeBinaryFrame(FRAME_RST, streamId, Buffer.from('header_too_large')));
          return;
        }
        headerBuf = Buffer.concat([headerBuf, chunk]);
        const parsed = parseRawHttpResponse(headerBuf);
        if (!parsed) return;
        stream.headersSent = true;
        headerBuf = Buffer.alloc(0);
        activeWs.sendText(
          JSON.stringify({
            type: 'ws_opened',
            streamId,
            status: parsed.status,
            headers: parsed.headers,
          })
        );
        if (parsed.rest.length > 0) {
          for (const piece of splitBuffer(parsed.rest, CHUNK_SIZE)) {
            activeWs.sendBinary(encodeBinaryFrame(FRAME_DATA_RES, streamId, piece));
          }
        }
        return;
      }
      for (const piece of splitBuffer(chunk, CHUNK_SIZE)) {
        activeWs.sendBinary(encodeBinaryFrame(FRAME_DATA_RES, streamId, piece));
      }
    });

    upstream.on('end', () => {
      if (!streams.has(streamId)) return;
      streams.delete(streamId);
      stream.closed = true;
      if (activeWs.isOpen) {
        activeWs.sendBinary(encodeBinaryFrame(FRAME_END_RES, streamId));
      }
    });

    upstream.on('error', () => {
      if (!streams.has(streamId)) return;
      streams.delete(streamId);
      stream.closed = true;
      if (activeWs.isOpen) {
        activeWs.sendBinary(encodeBinaryFrame(FRAME_RST, streamId, Buffer.from('upstream_ws_error')));
      }
    });
  }

  function handleBinary(raw) {
    const frame = decodeBinaryFrame(raw);
    if (!frame) return;
    const stream = streams.get(frame.streamId);
    if (!stream || stream.closed) return;

    if (frame.type === FRAME_DATA_REQ) {
      if (stream.kind === 'http') {
        stream.req.write(frame.payload);
      } else if (stream.kind === 'ws') {
        stream.socket.write(frame.payload);
      }
      return;
    }

    if (frame.type === FRAME_END_REQ) {
      if (stream.kind === 'http') {
        stream.req.end();
      } else if (stream.kind === 'ws') {
        stream.socket.end();
      }
      return;
    }

    if (frame.type === FRAME_RST) {
      stream.closed = true;
      streams.delete(frame.streamId);
      if (stream.kind === 'http') {
        stream.req.destroy();
      } else if (stream.kind === 'ws') {
        stream.socket.destroy();
      }
    }
  }

  function scheduleReconnect() {
    if (closing || revoked || !reconnect) return;
    const exp = Math.min(reconnectMaxMs, reconnectBaseMs * 2 ** attempt);
    attempt += 1;
    const jitter = Math.floor(Math.random() * Math.max(50, exp * 0.25));
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectOnce().catch(() => {
        scheduleReconnect();
      });
    }, exp + jitter);
    reconnectTimer.unref?.();
  }

  function connectOnce() {
    return new Promise((resolve, reject) => {
      let registered = false;

      connectWebSocket(wsUrl, { headers: authHeaders, maxFrameBytes: maxFrameBytes + 64, timeoutMs })
        .then((activeWs) => {
          if (closing) {
            activeWs.close(1000, 'closing');
            reject(new Error('Tunnel closed'));
            return;
          }
          ws = activeWs;

          const registerMsg = { type: 'register', expiresAt };
          if (typeof project === 'string' && project.trim()) {
            registerMsg.project = project.trim().slice(0, 64);
          }
          if (shareId && reconnectToken) {
            registerMsg.shareId = shareId;
            registerMsg.reconnectToken = reconnectToken;
          }
          activeWs.sendText(JSON.stringify(registerMsg));

          activeWs.on('text', (text) => {
            let msg;
            try {
              msg = JSON.parse(text);
            } catch {
              return;
            }
            if (!registered) {
              if (msg.type === 'registered') {
                registered = true;
                attempt = 0;
                shareId = msg.shareId;
                slug = msg.slug;
                publicUrl = msg.url;
                reconnectToken = msg.reconnectToken;
                resolve({ url: publicUrl, shareId, slug, close });
              }
              return;
            }

            if (msg.type === 'ping') {
              activeWs.sendText(JSON.stringify({ type: 'pong' }));
            } else if (msg.type === 'http_req') {
              handleHttpReq(activeWs, msg);
            } else if (msg.type === 'ws_open') {
              handleWsOpen(activeWs, msg);
            } else if (msg.type === 'revoke') {
              revoked = true;
              cleanupStreams();
              activeWs.close(1000, msg.reason || 'revoked');
              if (onExit) onExit(0, msg.reason || 'revoked');
            }
          });

          activeWs.on('binary', handleBinary);

          activeWs.on('error', () => {
            // Handled on close.
          });

          activeWs.on('close', (code, reason) => {
            if (ws === activeWs) ws = null;
            cleanupStreams();
            if (!registered) {
              reject(new Error(`Relay connection closed before registration (code ${code}${reason ? `: ${reason}` : ''})`));
              return;
            }
            if (closing || revoked) return;
            if (reconnect) {
              scheduleReconnect();
            } else if (onExit) {
              onExit(code, reason);
            }
          });
        })
        .catch(reject);
    });
  }

  function close() {
    if (closePromise) return closePromise;
    closing = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    cleanupStreams();
    if (!ws || !ws.isOpen) {
      closePromise = Promise.resolve();
      return closePromise;
    }
    const activeWs = ws;
    closePromise = new Promise((done) => {
      activeWs.once('close', () => done());
      activeWs.close(1000, 'shutdown');
    });
    return closePromise;
  }

  return connectOnce();
}
