import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import https from 'node:https';
import { MAX_FRAME_PAYLOAD } from './protocol.js';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const OPCODE_CONT = 0x0;
const OPCODE_TEXT = 0x1;
const OPCODE_BINARY = 0x2;
const OPCODE_CLOSE = 0x8;
const OPCODE_PING = 0x9;
const OPCODE_PONG = 0xa;

function computeAccept(key) {
  return crypto.createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');
}

function encodeWsFrame(opcode, payload, mask) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const len = data.length;
  let headerLen = 2;
  if (len >= 126 && len <= 0xffff) headerLen = 4;
  else if (len > 0xffff) headerLen = 10;

  const maskLen = mask ? 4 : 0;
  const frame = Buffer.allocUnsafe(headerLen + maskLen + len);
  frame[0] = 0x80 | (opcode & 0x0f);

  const maskBit = mask ? 0x80 : 0x00;
  if (len < 126) {
    frame[1] = maskBit | len;
  } else if (len <= 0xffff) {
    frame[1] = maskBit | 126;
    frame.writeUInt16BE(len, 2);
  } else {
    frame[1] = maskBit | 127;
    frame.writeBigUInt64BE(BigInt(len), 2);
  }

  let offset = headerLen;
  if (mask) {
    const maskKey = crypto.randomBytes(4);
    maskKey.copy(frame, offset);
    offset += 4;
    for (let i = 0; i < len; i += 1) {
      frame[offset + i] = data[i] ^ maskKey[i & 3];
    }
  } else if (len > 0) {
    data.copy(frame, offset);
  }
  return frame;
}

class WsConnection extends EventEmitter {
  constructor(socket, { isServer, maxFrameBytes = MAX_FRAME_PAYLOAD + 64, head } = {}) {
    super();
    this.socket = socket;
    this.isServer = isServer;
    this.maxFrameBytes = maxFrameBytes;
    this.closed = false;
    this.closeSent = false;
    this.buffer = Buffer.alloc(0);
    this.fragOpcode = null;
    this.fragChunks = [];
    this.fragBytes = 0;

    socket.setTimeout(0);
    socket.setNoDelay(true);

    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('error', (err) => {
      if (!this.closed) {
        this.emit('error', err);
      }
      this._finishClose(1006, '');
    });
    socket.on('close', () => this._finishClose(1006, ''));

    if (head && head.length > 0) {
      this._onData(head);
    }
  }

  get isOpen() {
    return !this.closed && !this.socket.destroyed && this.socket.writable;
  }

  sendText(text) {
    if (!this.isOpen) return false;
    const payload = Buffer.from(String(text), 'utf8');
    if (payload.length > this.maxFrameBytes) {
      this.close(1009, 'Message too big');
      return false;
    }
    this.socket.write(encodeWsFrame(OPCODE_TEXT, payload, !this.isServer));
    return true;
  }

  sendBinary(buffer) {
    if (!this.isOpen) return false;
    const payload = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
    if (payload.length > this.maxFrameBytes) {
      this.close(1009, 'Message too big');
      return false;
    }
    this.socket.write(encodeWsFrame(OPCODE_BINARY, payload, !this.isServer));
    return true;
  }

  sendPing(payload = Buffer.alloc(0)) {
    if (!this.isOpen) return false;
    this.socket.write(encodeWsFrame(OPCODE_PING, payload, !this.isServer));
    return true;
  }

  sendPong(payload = Buffer.alloc(0)) {
    if (!this.isOpen) return false;
    this.socket.write(encodeWsFrame(OPCODE_PONG, payload, !this.isServer));
    return true;
  }

  close(code = 1000, reason = '') {
    if (this.closed) return;
    if (!this.closeSent && this.socket.writable && !this.socket.destroyed) {
      this.closeSent = true;
      const reasonBuf = Buffer.from(String(reason), 'utf8').subarray(0, 123);
      const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
      payload.writeUInt16BE(code, 0);
      reasonBuf.copy(payload, 2);
      this.socket.end(encodeWsFrame(OPCODE_CLOSE, payload, !this.isServer), () => {
        this.socket.destroy();
      });
    } else {
      this.socket.destroy();
    }
    this._finishClose(code, reason);
  }

  _finishClose(code, reason) {
    if (this.closed) return;
    this.closed = true;
    this.fragChunks = [];
    this.buffer = Buffer.alloc(0);
    this.emit('close', code, reason);
  }

  _fail(code, reason) {
    this.emit('error', new Error(reason));
    this.close(code, reason);
  }

  _onData(chunk) {
    if (this.closed) return;
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    while (!this.closed && this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let length = b1 & 0x7f;

      if (rsv !== 0) {
        this._fail(1002, 'Unsupported RSV bits');
        return;
      }
      if (this.isServer && !masked) {
        this._fail(1002, 'Client frames must be masked');
        return;
      }
      if (!this.isServer && masked) {
        this._fail(1002, 'Server frames must not be masked');
        return;
      }

      const isControl = opcode >= 0x8;
      if (isControl && (!fin || length > 125)) {
        this._fail(1002, 'Invalid control frame');
        return;
      }

      let offset = 2;
      if (length === 126) {
        if (this.buffer.length < 4) return;
        length = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (this.buffer.length < 10) return;
        const bigLen = this.buffer.readBigUInt64BE(2);
        if (bigLen > BigInt(this.maxFrameBytes)) {
          this._fail(1009, 'Frame exceeds max size');
          return;
        }
        length = Number(bigLen);
        offset = 10;
      }

      if (length > this.maxFrameBytes) {
        this._fail(1009, 'Frame exceeds max size');
        return;
      }

      const maskLen = masked ? 4 : 0;
      const frameTotal = offset + maskLen + length;
      if (this.buffer.length < frameTotal) return;

      const payload = Buffer.from(this.buffer.subarray(offset + maskLen, frameTotal));
      if (masked) {
        const maskKey = this.buffer.subarray(offset, offset + 4);
        for (let i = 0; i < payload.length; i += 1) {
          payload[i] ^= maskKey[i & 3];
        }
      }
      this.buffer = this.buffer.subarray(frameTotal);

      this._handleFrame(fin, opcode, payload);
    }
  }

  _handleFrame(fin, opcode, payload) {
    if (opcode === OPCODE_PING) {
      this.sendPong(payload);
      this.emit('ping', payload);
      return;
    }
    if (opcode === OPCODE_PONG) {
      this.emit('pong', payload);
      return;
    }
    if (opcode === OPCODE_CLOSE) {
      const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1000;
      const reason = payload.length > 2 ? payload.subarray(2).toString('utf8') : '';
      if (!this.closeSent && this.socket.writable && !this.socket.destroyed) {
        this.closeSent = true;
        this.socket.end(encodeWsFrame(OPCODE_CLOSE, payload.subarray(0, 2), !this.isServer), () => {
          this.socket.destroy();
        });
      } else {
        this.socket.destroy();
      }
      this._finishClose(code, reason);
      return;
    }

    if (opcode === OPCODE_CONT) {
      if (this.fragOpcode === null) {
        this._fail(1002, 'Unexpected continuation frame');
        return;
      }
      this.fragBytes += payload.length;
      if (this.fragBytes > this.maxFrameBytes) {
        this._fail(1009, 'Message exceeds max size');
        return;
      }
      this.fragChunks.push(payload);
      if (fin) {
        const full = Buffer.concat(this.fragChunks);
        const type = this.fragOpcode;
        this.fragOpcode = null;
        this.fragChunks = [];
        this.fragBytes = 0;
        this._emitMessage(type, full);
      }
      return;
    }

    if (opcode !== OPCODE_TEXT && opcode !== OPCODE_BINARY) {
      this._fail(1002, `Unsupported opcode: ${opcode}`);
      return;
    }

    if (this.fragOpcode !== null) {
      this._fail(1002, 'Unfinished fragmented message');
      return;
    }

    if (!fin) {
      this.fragOpcode = opcode;
      this.fragChunks = [payload];
      this.fragBytes = payload.length;
      return;
    }

    this._emitMessage(opcode, payload);
  }

  _emitMessage(opcode, payload) {
    if (opcode === OPCODE_TEXT) {
      this.emit('text', payload.toString('utf8'));
    } else {
      this.emit('binary', payload);
    }
  }
}

export function acceptWebSocket(req, socket, head, { maxFrameBytes = MAX_FRAME_PAYLOAD + 64 } = {}) {
  const key = req.headers['sec-websocket-key'];
  if (!key || String(req.headers.upgrade || '').toLowerCase() !== 'websocket') {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n', () => socket.destroy());
    return null;
  }
  const accept = computeAccept(key);
  socket.write(
    [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      '',
      '',
    ].join('\r\n')
  );
  return new WsConnection(socket, { isServer: true, maxFrameBytes, head });
}

export function connectWebSocket(
  url,
  { headers = {}, maxFrameBytes = MAX_FRAME_PAYLOAD + 64, timeoutMs = 15_000 } = {}
) {
  const parsed = new URL(url);
  const isTls = parsed.protocol === 'wss:';
  if (!isTls && parsed.protocol !== 'ws:') {
    throw new Error(`Unsupported WebSocket protocol: ${parsed.protocol}`);
  }
  const transport = isTls ? https : http;
  const key = crypto.randomBytes(16).toString('base64');
  const expectedAccept = computeAccept(key);

  return new Promise((resolve, reject) => {
    let settled = false;
    const req = transport.request({
      hostname: parsed.hostname,
      port: parsed.port || (isTls ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method: 'GET',
      headers: {
        ...headers,
        Upgrade: 'websocket',
        Connection: 'Upgrade',
        'Sec-WebSocket-Key': key,
        'Sec-WebSocket-Version': '13',
      },
    });

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.destroy();
      reject(new Error(`Timed out connecting to relay after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref?.();

    req.once('upgrade', (res, socket, head) => {
      clearTimeout(timer);
      if (settled) {
        socket.destroy();
        return;
      }
      if (res.headers['sec-websocket-accept'] !== expectedAccept) {
        settled = true;
        socket.destroy();
        reject(new Error('Invalid Sec-WebSocket-Accept from relay'));
        return;
      }
      settled = true;
      resolve(new WsConnection(socket, { isServer: false, maxFrameBytes, head }));
    });

    req.once('response', (res) => {
      clearTimeout(timer);
      res.resume();
      if (!settled) {
        settled = true;
        reject(new Error(`Relay rejected tunnel upgrade with HTTP ${res.statusCode}`));
      }
    });

    req.once('error', (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    req.end();
  });
}
