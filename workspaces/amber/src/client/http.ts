/**
 * Strict HTTP/1.1 request writer and response / `amber-frames` 101 Upgrade reader.
 *
 * Matches `sdk/python/src/amber_sdk/_http.py` and `crates/amber-api/src/http.rs`.
 */

import zlib from 'node:zlib';

import { AmberProtocolError, AmberTimeoutError } from './errors';
import type { BufferedTlsSocket } from './tls';

export const MAX_HEAD_BYTES = 16 * 1024;
export const MAX_REPLY_BYTES = 8 * 1024 * 1024;
export const FRAMES_PROTOCOL = 'amber-frames';

const CRLF_CRLF = Buffer.from('\r\n\r\n', 'ascii');
const CRLF = Buffer.from('\r\n', 'ascii');
const RE_HEADER_NAME = /^[A-Za-z0-9-]+$/;
const RE_DIGITS = /^[0-9]+$/;

export interface HttpReply {
  readonly status: number;
  readonly headers: Record<string, string[]>;
  readonly body: Buffer;
  readonly keepAlive: boolean;
}

export interface UpgradeAnswer {
  readonly switched: boolean;
  readonly earlyBytes: Buffer;
  readonly reply: HttpReply | null;
}

/** Raised when a pooled transport fails strictly before any request bytes are written. */
export class PreSendError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PreSendError';
  }
}

/** Raised on transport-level EOF or socket break after request bytes left the socket. */
export class TransportIoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TransportIoError';
  }
}

function isPlainAscii(text: string): boolean {
  if (text.length === 0) return false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

function isValidAuth(text: string): boolean {
  if (text.length === 0) return false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
}

export interface BuildHttpRequestOptions {
  host: string;
  method: string;
  target: string;
  body?: Buffer;
  authorization?: string | null;
  idempotencyKey?: string | null;
  keepAlive?: boolean;
  upgradeFrames?: boolean;
}

/** Builds a strict HTTP/1.1 request, rejecting CR/LF or control characters in any header. */
export function buildHttpRequest(opts: BuildHttpRequestOptions): Buffer {
  const body = opts.body ?? Buffer.alloc(0);
  const keepAlive = opts.keepAlive ?? true;
  const upgradeFrames = opts.upgradeFrames ?? false;

  if (!isPlainAscii(opts.host) || !isPlainAscii(opts.method) || !isPlainAscii(opts.target)) {
    throw new AmberProtocolError('HTTP request line or Host contains invalid characters');
  }
  if (!opts.target.startsWith('/')) {
    throw new AmberProtocolError("HTTP request target must start with '/'");
  }
  if (opts.idempotencyKey != null && !isPlainAscii(opts.idempotencyKey)) {
    throw new AmberProtocolError('Idempotency-Key contains invalid characters');
  }
  if (opts.authorization != null && !isValidAuth(opts.authorization)) {
    throw new AmberProtocolError('Authorization header contains invalid characters');
  }

  const lines: string[] = [
    `${opts.method} ${opts.target} HTTP/1.1`,
    `Host: ${opts.host}`,
    'Accept: application/json',
    'Accept-Encoding: identity',
    `Content-Length: ${body.length}`,
  ];
  if (body.length > 0 || opts.method === 'POST' || opts.method === 'PUT' || opts.method === 'PATCH') {
    lines.push('Content-Type: application/json');
  }
  if (upgradeFrames) {
    lines.push('Connection: Upgrade');
    lines.push(`Upgrade: ${FRAMES_PROTOCOL}`);
  } else if (keepAlive) {
    lines.push('Connection: keep-alive');
  } else {
    lines.push('Connection: close');
  }
  if (opts.idempotencyKey != null && !upgradeFrames) {
    lines.push(`Idempotency-Key: ${opts.idempotencyKey}`);
  }
  if (opts.authorization != null) {
    lines.push(`Authorization: ${opts.authorization}`);
  }

  const head = Buffer.from(lines.join('\r\n') + '\r\n\r\n', 'ascii');
  return body.length > 0 ? Buffer.concat([head, body]) : head;
}

function parseHead(rawHead: Buffer): { version: string; status: number; headers: Record<string, string[]> } {
  const text = rawHead.toString('latin1');
  const lines = text.split('\r\n');
  if (lines.length === 0) {
    throw new AmberProtocolError('empty HTTP status line');
  }
  const statusLine = lines[0]!;
  const sp1 = statusLine.indexOf(' ');
  if (sp1 < 0) {
    throw new AmberProtocolError('malformed HTTP status line');
  }
  const version = statusLine.slice(0, sp1);
  if (version !== 'HTTP/1.1' && version !== 'HTTP/1.0') {
    throw new AmberProtocolError('malformed HTTP status line');
  }
  const afterVer = statusLine.slice(sp1 + 1);
  const sp2 = afterVer.indexOf(' ');
  const codeStr = sp2 < 0 ? afterVer : afterVer.slice(0, sp2);
  if (codeStr.length !== 3 || !RE_DIGITS.test(codeStr)) {
    throw new AmberProtocolError('malformed HTTP status code');
  }
  const status = Number.parseInt(codeStr, 10);
  const headers: Record<string, string[]> = {};
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!;
    const colon = line.indexOf(':');
    if (colon < 0) {
      throw new AmberProtocolError('malformed HTTP header line');
    }
    const name = line.slice(0, colon);
    if (!name || !RE_HEADER_NAME.test(name)) {
      throw new AmberProtocolError('invalid HTTP header name');
    }
    const value = line.slice(colon + 1).trim();
    const lower = name.toLowerCase();
    const arr = headers[lower];
    if (arr) {
      arr.push(value);
    } else {
      headers[lower] = [value];
    }
  }
  return { version, status, headers };
}

function connectionCloses(version: string, headers: Record<string, string[]>): boolean {
  const tokens = new Set<string>();
  for (const val of headers['connection'] ?? []) {
    for (const tok of val.split(',')) {
      const cleaned = tok.trim().toLowerCase();
      if (cleaned) tokens.add(cleaned);
    }
  }
  if (tokens.has('close')) return true;
  if (version === 'HTTP/1.0' && !tokens.has('keep-alive')) return true;
  return false;
}

function headerSingleContentLength(headers: Record<string, string[]>): number | null {
  const vals = headers['content-length'];
  if (!vals || vals.length === 0) return null;
  if (vals.length > 1) {
    throw new AmberProtocolError('duplicate Content-Length headers');
  }
  const raw = vals[0]!.trim();
  if (!raw || !RE_DIGITS.test(raw)) {
    throw new AmberProtocolError('invalid Content-Length header');
  }
  const length = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(length) || length > MAX_REPLY_BYTES) {
    throw new AmberProtocolError('HTTP response body exceeds maximum size');
  }
  return length;
}

function isChunked(headers: Record<string, string[]>): boolean {
  const vals = headers['transfer-encoding'];
  if (!vals || vals.length === 0) return false;
  const tokens: string[] = [];
  for (const v of vals) {
    for (const t of v.split(',')) {
      const cleaned = t.trim().toLowerCase();
      if (cleaned) tokens.push(cleaned);
    }
  }
  if (tokens.length > 0 && tokens[tokens.length - 1] === 'chunked') {
    return true;
  }
  throw new AmberProtocolError('unsupported Transfer-Encoding');
}

function maybeDecompress(headers: Record<string, string[]>, body: Buffer): Buffer {
  const encodings = (headers['content-encoding'] ?? []).map(v => v.trim().toLowerCase()).filter(v => v.length > 0);
  if (encodings.length === 0 || (encodings.length === 1 && encodings[0] === 'identity')) {
    return body;
  }
  if (encodings.length === 1 && encodings[0] === 'gzip') {
    try {
      const out = zlib.gunzipSync(body, { maxOutputLength: MAX_REPLY_BYTES });
      if (out.length > MAX_REPLY_BYTES) {
        throw new AmberProtocolError('decompressed HTTP response exceeds maximum size');
      }
      return out;
    } catch (err) {
      if (err instanceof AmberProtocolError) throw err;
      throw new AmberProtocolError('invalid gzip response body');
    }
  }
  throw new AmberProtocolError('unsupported Content-Encoding');
}

async function readHead(
  conn: BufferedTlsSocket,
  deadlineMs: number,
): Promise<{
  version: string;
  status: number;
  headers: Record<string, string[]>;
  rest: Buffer;
}> {
  let buf: Buffer = Buffer.alloc(0);
  for (;;) {
    const idx = buf.indexOf(CRLF_CRLF);
    if (idx >= 0) {
      if (idx + 4 > MAX_HEAD_BYTES) {
        throw new AmberProtocolError('HTTP response headers too long');
      }
      const rawHead = buf.subarray(0, idx);
      const rest = Buffer.from(buf.subarray(idx + 4));
      const parsed = parseHead(rawHead);
      return { ...parsed, rest };
    }
    if (buf.length > MAX_HEAD_BYTES) {
      throw new AmberProtocolError('HTTP response headers too long');
    }
    let chunk: Buffer | null;
    try {
      chunk = await conn.readChunk(deadlineMs);
    } catch (err) {
      if (err instanceof AmberTimeoutError) throw err;
      throw new TransportIoError('connection error while reading HTTP response');
    }
    if (chunk === null) {
      if (buf.length === 0) {
        throw new TransportIoError('connection closed before HTTP response');
      }
      throw new AmberProtocolError('connection closed mid-header');
    }
    buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
  }
}

async function readChunked(
  conn: BufferedTlsSocket,
  initial: Buffer,
  deadlineMs: number,
): Promise<{ body: Buffer; cleanBoundary: boolean }> {
  const out: Buffer[] = [];
  let outLen = 0;
  let buf = initial;

  const ensureMore = async (): Promise<void> => {
    let more: Buffer | null;
    try {
      more = await conn.readChunk(deadlineMs);
    } catch (err) {
      if (err instanceof AmberTimeoutError) throw err;
      throw new AmberProtocolError('connection broke in chunked response');
    }
    if (more === null) {
      throw new AmberProtocolError('unexpected EOF in chunked response');
    }
    buf = buf.length === 0 ? more : Buffer.concat([buf, more]);
  };

  for (;;) {
    let crlf = buf.indexOf(CRLF);
    while (crlf < 0) {
      if (buf.length > 1024) {
        throw new AmberProtocolError('chunked size line too long');
      }
      await ensureMore();
      crlf = buf.indexOf(CRLF);
    }
    const rawLine = buf.subarray(0, crlf).toString('ascii');
    buf = buf.subarray(crlf + 2);
    const semi = rawLine.indexOf(';');
    const sizeText = (semi < 0 ? rawLine : rawLine.slice(0, semi)).trim();
    if (!sizeText || !/^[0-9a-fA-F]+$/.test(sizeText)) {
      throw new AmberProtocolError('invalid chunked size');
    }
    const chunkSize = Number.parseInt(sizeText, 16);
    if (!Number.isSafeInteger(chunkSize) || outLen + chunkSize > MAX_REPLY_BYTES) {
      throw new AmberProtocolError('chunked response exceeds maximum size');
    }
    if (chunkSize === 0) {
      // Consume trailer lines until blank CRLF.
      for (;;) {
        if (buf.length >= 2 && buf[0] === 0x0d && buf[1] === 0x0a) {
          buf = buf.subarray(2);
          break;
        }
        const endTrailers = buf.indexOf(CRLF_CRLF);
        if (endTrailers >= 0) {
          buf = buf.subarray(endTrailers + 4);
          break;
        }
        if (buf.length > MAX_HEAD_BYTES) {
          throw new AmberProtocolError('chunked trailers too long');
        }
        await ensureMore();
      }
      return { body: Buffer.concat(out, outLen), cleanBoundary: buf.length === 0 };
    }

    const need = chunkSize + 2;
    while (buf.length < need) {
      await ensureMore();
    }
    if (buf[chunkSize] !== 0x0d || buf[chunkSize + 1] !== 0x0a) {
      throw new AmberProtocolError('missing CRLF after chunk data');
    }
    out.push(Buffer.from(buf.subarray(0, chunkSize)));
    outLen += chunkSize;
    buf = buf.subarray(need);
  }
}

async function readBody(
  conn: BufferedTlsSocket,
  version: string,
  status: number,
  headers: Record<string, string[]>,
  rest: Buffer,
  deadlineMs: number,
): Promise<HttpReply> {
  const closes = connectionCloses(version, headers);
  if (status === 204 || status === 304 || (status >= 100 && status < 200)) {
    return {
      status,
      headers,
      body: Buffer.alloc(0),
      keepAlive: !closes && rest.length === 0,
    };
  }

  const chunked = isChunked(headers);
  const contentLength = headerSingleContentLength(headers);
  if (chunked && contentLength !== null) {
    throw new AmberProtocolError('response carries both Transfer-Encoding and Content-Length');
  }

  if (chunked) {
    const { body: rawBody, cleanBoundary } = await readChunked(conn, rest, deadlineMs);
    const body = maybeDecompress(headers, rawBody);
    return {
      status,
      headers,
      body,
      keepAlive: !closes && cleanBoundary,
    };
  }

  if (contentLength !== null) {
    if (rest.length > contentLength) {
      throw new AmberProtocolError('response exceeded declared Content-Length');
    }
    const parts: Buffer[] = rest.length > 0 ? [rest] : [];
    let total = rest.length;
    while (total < contentLength) {
      let more: Buffer | null;
      try {
        more = await conn.readChunk(deadlineMs);
      } catch (err) {
        if (err instanceof AmberTimeoutError) throw err;
        throw new AmberProtocolError('connection broke before Content-Length complete');
      }
      if (more === null) {
        throw new AmberProtocolError('unexpected EOF before Content-Length complete');
      }
      const need = contentLength - total;
      if (more.length > need) {
        parts.push(Buffer.from(more.subarray(0, need)));
        total += need;
        // Unexpected trailing bytes past Content-Length: refuse keep-alive.
        throw new AmberProtocolError('response exceeded declared Content-Length');
      }
      parts.push(more);
      total += more.length;
    }
    const body = maybeDecompress(headers, Buffer.concat(parts, total));
    return { status, headers, body, keepAlive: !closes };
  }

  // Close-delimited fallback.
  const parts: Buffer[] = rest.length > 0 ? [rest] : [];
  let total = rest.length;
  for (;;) {
    let more: Buffer | null;
    try {
      more = await conn.readChunk(deadlineMs);
    } catch (err) {
      if (err instanceof AmberTimeoutError) throw err;
      throw new AmberProtocolError('connection broke in close-delimited response');
    }
    if (more === null) break;
    if (total + more.length > MAX_REPLY_BYTES) {
      throw new AmberProtocolError('close-delimited HTTP response exceeds maximum size');
    }
    parts.push(more);
    total += more.length;
  }
  const body = maybeDecompress(headers, Buffer.concat(parts, total));
  return { status, headers, body, keepAlive: false };
}

/** Performs one HTTP/1.1 request/response exchange on an already-verified TLS socket. */
export async function httpExchange(
  conn: BufferedTlsSocket,
  requestBytes: Buffer,
  timeoutMs: number,
): Promise<HttpReply> {
  const deadlineMs = Date.now() + timeoutMs;
  if (conn.isClosed) {
    throw new PreSendError('socket closed before sending HTTP request');
  }
  try {
    await conn.writeAll(requestBytes, deadlineMs);
  } catch (err) {
    if (err instanceof AmberTimeoutError) throw err;
    throw new TransportIoError('socket write failed while sending HTTP request');
  }
  const { version, status, headers, rest } = await readHead(conn, deadlineMs);
  return readBody(conn, version, status, headers, rest, deadlineMs);
}

/** Sends an HTTP/1.1 `Upgrade: amber-frames` request and checks for `101 Switching Protocols`. */
export async function httpUpgrade(
  conn: BufferedTlsSocket,
  requestBytes: Buffer,
  timeoutMs: number,
): Promise<UpgradeAnswer> {
  const deadlineMs = Date.now() + timeoutMs;
  if (conn.isClosed) {
    throw new PreSendError('socket closed before sending HTTP upgrade');
  }
  try {
    await conn.writeAll(requestBytes, deadlineMs);
  } catch (err) {
    if (err instanceof AmberTimeoutError) throw err;
    throw new TransportIoError('socket write failed while sending HTTP upgrade');
  }
  const { version, status, headers, rest } = await readHead(conn, deadlineMs);
  if (status === 101) {
    const connTokens = (headers['connection'] ?? []).flatMap(v => v.split(',')).map(t => t.trim().toLowerCase());
    const upgTokens = (headers['upgrade'] ?? []).flatMap(v => v.split(',')).map(t => t.trim().toLowerCase());
    if (!connTokens.includes('upgrade') || !upgTokens.includes(FRAMES_PROTOCOL)) {
      throw new AmberProtocolError('101 response did not confirm amber-frames protocol upgrade');
    }
    return { switched: true, earlyBytes: rest, reply: null };
  }
  const reply = await readBody(conn, version, status, headers, rest, deadlineMs);
  return { switched: false, earlyBytes: Buffer.alloc(0), reply };
}
