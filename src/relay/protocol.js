import crypto from 'node:crypto';

export const FRAME_DATA_REQ = 0x01;
export const FRAME_DATA_RES = 0x02;
export const FRAME_END_REQ = 0x03;
export const FRAME_END_RES = 0x04;
export const FRAME_RST = 0x05;

const VALID_FRAME_TYPES = new Set([
  FRAME_DATA_REQ,
  FRAME_DATA_RES,
  FRAME_END_REQ,
  FRAME_END_RES,
  FRAME_RST,
]);

export const MAX_FRAME_PAYLOAD = 1024 * 1024;
export const CHUNK_SIZE = 64 * 1024;
export const MAX_STREAMS_PER_SHARE = 64;
export const PING_INTERVAL_MS = 25_000;
export const DEFAULT_TUNNEL_PATH = '/_tunnel';

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RESERVED_SLUGS = new Set(['relay', 'app', 'www', 'api', 'admin']);
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$/;
const HEADER_VALUE_CRLF_RE = /[\r\n\0]/;
const HTTP_METHOD_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export function isValidHeaderName(name) {
  return typeof name === 'string' && HEADER_NAME_RE.test(name);
}

export function isSafeHeaderValue(value) {
  return typeof value === 'string' && !HEADER_VALUE_CRLF_RE.test(value);
}

export function isSafeHttpPath(reqPath) {
  return typeof reqPath === 'string' && reqPath.startsWith('/') && !HEADER_VALUE_CRLF_RE.test(reqPath);
}

export function isValidHttpMethod(method) {
  return typeof method === 'string' && HTTP_METHOD_RE.test(method);
}

export function generateSlug(byteLength = 10) {
  const bytes = crypto.randomBytes(byteLength);
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function extractSubdomain(hostHeader, baseDomain) {
  if (typeof hostHeader !== 'string' || typeof baseDomain !== 'string') return null;
  const host = hostHeader.trim().toLowerCase().replace(/:\d+$/, '');
  const base = baseDomain.trim().toLowerCase().replace(/:\d+$/, '');
  if (!host || !base) return null;
  const suffix = `.${base}`;
  if (!host.endsWith(suffix)) return null;
  const slug = host.slice(0, -suffix.length);
  if (!DNS_LABEL_RE.test(slug) || RESERVED_SLUGS.has(slug)) return null;
  return slug;
}

export function encodeBinaryFrame(type, streamId, payload = Buffer.alloc(0)) {
  if (!VALID_FRAME_TYPES.has(type)) {
    throw new Error(`Invalid frame type: ${type}`);
  }
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  if (body.length > MAX_FRAME_PAYLOAD) {
    throw new Error(`Frame payload exceeds limit (${body.length} > ${MAX_FRAME_PAYLOAD})`);
  }
  const frame = Buffer.allocUnsafe(5 + body.length);
  frame[0] = type;
  frame.writeUInt32BE(streamId >>> 0, 1);
  if (body.length > 0) {
    body.copy(frame, 5);
  }
  return frame;
}

export function decodeBinaryFrame(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 5) return null;
  const type = buffer[0];
  if (!VALID_FRAME_TYPES.has(type)) return null;
  const streamId = buffer.readUInt32BE(1);
  const payload = buffer.subarray(5);
  return { type, streamId, payload };
}

export function splitBuffer(buffer, chunkSize = CHUNK_SIZE) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  if (buf.length <= chunkSize) return [buf];
  const chunks = [];
  for (let offset = 0; offset < buf.length; offset += chunkSize) {
    chunks.push(buf.subarray(offset, offset + chunkSize));
  }
  return chunks;
}

export function filterHopByHopHeaders(headers = {}) {
  const out = {};
  const connectionTokens = new Set(
    String(headers.connection || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
  for (const [rawKey, value] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (
      value === undefined ||
      key === 'connection' ||
      key === 'keep-alive' ||
      key === 'proxy-authenticate' ||
      key === 'proxy-authorization' ||
      key === 'te' ||
      key === 'trailers' ||
      key === 'transfer-encoding' ||
      key === 'upgrade' ||
      connectionTokens.has(key)
    ) {
      continue;
    }
    out[key] = value;
  }
  return out;
}
