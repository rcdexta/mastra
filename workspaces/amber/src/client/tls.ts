/**
 * TLS 1.3 transport with fail-closed SPKI pin, validity date, and optional sole-SAN verification.
 *
 * Matches `sdk/python/src/amber_sdk/_tls.py` and `crates/amber/src/door.rs`:
 * - Host doors require TLS 1.3, ALPN `http/1.1`, SNI = `placement.sname`, constant-time
 *   SHA-256 SPKI pin check (`pin` or `nextPin`), and certificate validity date verification
 *   BEFORE any HTTP bytes or bearer passes leave the socket.
 * - Pinned site connections additionally enforce an exact sole DNS SAN match.
 * - Unpinned site connections use strict WebPKI verification (`rejectUnauthorized: true`).
 */

import crypto from 'node:crypto';
import tls from 'node:tls';

import { AmberApiError, AmberTimeoutError, AmberTlsPinError } from './errors';

const HIGH_WATER_BYTES = 256 * 1024;

export interface VerifyPinnedCertOptions {
  pin: Buffer;
  nextPin?: Buffer | null;
  expectedSan?: string | null;
  what?: string;
  nowUtcMs?: number;
}

/** Computes SHA-256 of the leaf certificate's DER SubjectPublicKeyInfo. */
export function spkiSha256FromDer(certDer: Buffer): Buffer {
  const cert = new crypto.X509Certificate(certDer);
  const spkiDer = cert.publicKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest();
}

function soleDnsSan(cert: crypto.X509Certificate): string | null {
  const san = cert.subjectAltName;
  if (!san) {
    return null;
  }
  const entries = san.split(', ').filter(s => s.length > 0);
  if (entries.length !== 1) {
    return null;
  }
  const only = entries[0]!;
  if (!only.startsWith('DNS:')) {
    return null;
  }
  const dns = only.slice(4);
  return dns.length > 0 ? dns : null;
}

/**
 * Verifies a peer leaf certificate DER against SPKI pin(s), validity dates, and optional sole DNS SAN.
 * Always throws `AmberTlsPinError` on any mismatch without leaking pins, hostnames, or IPs.
 */
export function verifyPinnedCert(certDer: Buffer | null | undefined, opts: VerifyPinnedCertOptions): void {
  const what = opts.what ?? 'the sandbox';
  if (!certDer || certDer.length === 0) {
    throw new AmberTlsPinError(`${what} did not show a certificate, so nothing was sent`);
  }
  let cert: crypto.X509Certificate;
  try {
    cert = new crypto.X509Certificate(certDer);
  } catch {
    throw new AmberTlsPinError(`${what} showed an unreadable certificate, so nothing was sent`);
  }

  let gotPin: Buffer;
  try {
    const spkiDer = cert.publicKey.export({ type: 'spki', format: 'der' });
    gotPin = crypto.createHash('sha256').update(spkiDer).digest();
  } catch {
    throw new AmberTlsPinError(`${what} showed an unreadable certificate, so nothing was sent`);
  }

  let matched = opts.pin.length === 32 && crypto.timingSafeEqual(gotPin, opts.pin);
  if (opts.nextPin && opts.nextPin.length === 32) {
    matched = crypto.timingSafeEqual(gotPin, opts.nextPin) || matched;
  }
  if (!matched) {
    throw new AmberTlsPinError(`${what} did not show the expected certificate, so nothing was sent`);
  }

  if (opts.expectedSan) {
    const sole = soleDnsSan(cert);
    if (sole === null || sole.toLowerCase() !== opts.expectedSan.toLowerCase()) {
      throw new AmberTlsPinError(
        `${what} showed a certificate that is not for its one name alone, so nothing was sent`,
      );
    }
  }

  const nowMs = opts.nowUtcMs ?? Date.now();
  const notBefore = Date.parse(cert.validFrom);
  const notAfter = Date.parse(cert.validTo);
  if (Number.isNaN(notBefore) || Number.isNaN(notAfter) || nowMs < notBefore || nowMs > notAfter) {
    throw new AmberTlsPinError(`${what} showed a certificate outside its dates, so nothing was sent`);
  }
}

function safeOsReason(err: unknown): string {
  const code = (err as NodeJS.ErrnoException | undefined)?.code ?? '';
  if (code === 'ETIMEDOUT') return 'connection timed out';
  if (code === 'ECONNREFUSED') return 'connection refused';
  if (code === 'ECONNRESET') return 'connection reset';
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') return 'network unreachable';
  if (
    code.startsWith('ERR_TLS_') ||
    code.startsWith('CERT_') ||
    code.startsWith('DEPTH_ZERO_') ||
    code.startsWith('UNABLE_TO_VERIFY_') ||
    code === 'SELF_SIGNED_CERT_IN_CHAIN'
  ) {
    return 'TLS handshake failed';
  }
  return 'network error';
}

function isCertVerifyError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code ?? '';
  return (
    code.startsWith('CERT_') ||
    code.startsWith('DEPTH_ZERO_') ||
    code.startsWith('UNABLE_TO_VERIFY_') ||
    code === 'SELF_SIGNED_CERT_IN_CHAIN' ||
    code === 'ERR_TLS_CERT_ALTNAME_INVALID' ||
    code === 'HOSTNAME_MISMATCH'
  );
}

/**
 * Lossless async reader/writer wrapper over a verified `tls.TLSSocket`.
 *
 * Always attaches `error`/`close`/`data`/`end` listeners so idle pooled sockets
 * never emit unhandled errors and unread bytes are never lost between HTTP exchanges
 * and `amber-frames` upgrades.
 */
export class BufferedTlsSocket {
  public readonly socket: tls.TLSSocket;
  #chunks: Buffer[] = [];
  #bufferedBytes = 0;
  #ended = false;
  #closed = false;
  #error: Error | null = null;
  #waiter: {
    resolve: (chunk: Buffer | null) => void;
    reject: (err: Error) => void;
    timer: NodeJS.Timeout | null;
  } | null = null;

  constructor(socket: tls.TLSSocket) {
    this.socket = socket;

    socket.on('data', (chunk: Buffer) => {
      if (chunk.length === 0) {
        return;
      }
      if (this.#waiter) {
        const w = this.#waiter;
        this.#waiter = null;
        if (w.timer) clearTimeout(w.timer);
        w.resolve(chunk);
        return;
      }
      this.#chunks.push(chunk);
      this.#bufferedBytes += chunk.length;
      if (this.#bufferedBytes >= HIGH_WATER_BYTES) {
        socket.pause();
      }
    });

    socket.on('end', () => {
      this.#ended = true;
      if (this.#waiter) {
        const w = this.#waiter;
        this.#waiter = null;
        if (w.timer) clearTimeout(w.timer);
        w.resolve(null);
      }
    });

    socket.on('error', (err: Error) => {
      this.#error = err;
      this.#closed = true;
      if (this.#waiter) {
        const w = this.#waiter;
        this.#waiter = null;
        if (w.timer) clearTimeout(w.timer);
        w.reject(err);
      }
    });

    socket.on('close', () => {
      this.#closed = true;
      this.#ended = true;
      if (this.#waiter) {
        const w = this.#waiter;
        this.#waiter = null;
        if (w.timer) clearTimeout(w.timer);
        if (this.#error) {
          w.reject(this.#error);
        } else {
          w.resolve(null);
        }
      }
    });
  }

  get isReusable(): boolean {
    return (
      !this.#closed &&
      !this.#ended &&
      this.#error === null &&
      !this.socket.destroyed &&
      this.socket.writable &&
      this.#bufferedBytes === 0
    );
  }

  get isClosed(): boolean {
    return this.#closed || this.socket.destroyed || !this.socket.writable;
  }

  /** Keeps the Node.js event loop alive while this socket is checked out for active I/O. */
  ref(): void {
    this.socket.ref();
  }

  /** Allows the Node.js process to exit naturally while this socket sits idle in a keep-alive pool. */
  unref(): void {
    this.socket.unref();
  }

  /** Pushes unused bytes (e.g. read past HTTP response boundary) back to the head of the queue. */
  unshift(buf: Buffer): void {
    if (buf.length === 0) return;
    this.#chunks.unshift(buf);
    this.#bufferedBytes += buf.length;
  }

  /** Reads the next available chunk (`null` on clean EOF), enforcing an optional deadline. */
  readChunk(deadlineMs: number | null): Promise<Buffer | null> {
    if (this.#chunks.length > 0) {
      const next = this.#chunks.shift()!;
      this.#bufferedBytes -= next.length;
      if (this.#bufferedBytes < HIGH_WATER_BYTES / 2 && !this.#closed) {
        this.socket.resume();
      }
      return Promise.resolve(next);
    }
    if (this.#error) {
      return Promise.reject(this.#error);
    }
    if (this.#ended || this.#closed) {
      return Promise.resolve(null);
    }

    return new Promise<Buffer | null>((resolve, reject) => {
      let timer: NodeJS.Timeout | null = null;
      if (deadlineMs !== null) {
        const left = deadlineMs - Date.now();
        if (left <= 0) {
          reject(new AmberTimeoutError('connection timed out'));
          return;
        }
        timer = setTimeout(() => {
          if (this.#waiter) {
            this.#waiter = null;
            reject(new AmberTimeoutError('connection timed out'));
          }
        }, left);
        timer.unref?.();
      }
      this.#waiter = { resolve, reject, timer };
      this.socket.resume();
    });
  }

  /** Writes bytes with backpressure and optional deadline. */
  writeAll(data: Buffer, deadlineMs: number | null): Promise<void> {
    if (this.isClosed || this.#error) {
      return Promise.reject(this.#error ?? new Error('socket closed'));
    }
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let timer: NodeJS.Timeout | null = null;

      const finish = (err?: Error): void => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        this.socket.off('error', onErr);
        this.socket.off('close', onClose);
        if (err) reject(err);
        else resolve();
      };

      const onErr = (err: Error): void => finish(err);
      const onClose = (): void => finish(new Error('socket closed during write'));

      if (deadlineMs !== null) {
        const left = deadlineMs - Date.now();
        if (left <= 0) {
          reject(new AmberTimeoutError('write timed out'));
          return;
        }
        timer = setTimeout(() => {
          finish(new AmberTimeoutError('write timed out'));
        }, left);
        timer.unref?.();
      }

      this.socket.once('error', onErr);
      this.socket.once('close', onClose);

      try {
        this.socket.write(data, err => {
          if (err) {
            finish(err);
          } else {
            finish();
          }
        });
      } catch (err) {
        finish(err instanceof Error ? err : new Error('write failed'));
      }
    });
  }

  close(): void {
    this.#closed = true;
    this.#ended = true;
    try {
      this.socket.destroy();
    } catch {
      // ignore
    }
  }
}

export interface OpenTlsOptions {
  connectHost: string;
  connectPort: number;
  sniName: string;
  timeoutMs: number;
  pin?: Buffer | null;
  nextPin?: Buffer | null;
  checkSan?: boolean;
  what?: string;
}

/**
 * Opens a TCP+TLS socket and verifies SPKI pin + validity dates (when pinned)
 * BEFORE resolving — zero HTTP bytes or credentials are sent on mismatch.
 */
export function openTls(opts: OpenTlsOptions): Promise<BufferedTlsSocket> {
  const what = opts.what ?? 'the sandbox';
  const pinned = opts.pin !== null && opts.pin !== undefined;

  return new Promise<BufferedTlsSocket>((resolve, reject) => {
    let settled = false;

    const tlsOpts: tls.ConnectionOptions = {
      host: opts.connectHost,
      port: opts.connectPort,
      servername: opts.sniName,
      ALPNProtocols: ['http/1.1'],
      minVersion: pinned ? 'TLSv1.3' : 'TLSv1.2',
      ...(pinned ? { maxVersion: 'TLSv1.3' as const } : {}),
      // For pinned doors, we disable CA chain checking ONLY because we enforce
      // mandatory synchronous X509Certificate SPKI SHA-256 + validity verification
      // in `secureConnect` before returning the socket or writing any bytes.
      rejectUnauthorized: !pinned,
    };

    const sock = tls.connect(tlsOpts);
    sock.setNoDelay(true);

    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.destroy();
      } catch {
        // ignore
      }
      reject(err);
    };

    const timer = setTimeout(() => {
      fail(
        new AmberApiError({
          status: 503,
          code: 'service_unreachable',
          message: `${what} cannot be reached now: connection timed out`,
          fix: 'try again in a moment',
          retryable: true,
        }),
      );
    }, opts.timeoutMs);
    timer.unref?.();

    sock.once('error', (err: Error) => {
      if (isCertVerifyError(err)) {
        fail(new AmberTlsPinError(`${what} failed TLS certificate verification, so nothing was sent`));
        return;
      }
      fail(
        new AmberApiError({
          status: 503,
          code: 'service_unreachable',
          message: `${what} cannot be reached now: ${safeOsReason(err)}`,
          fix: 'try again in a moment',
          retryable: true,
        }),
      );
    });

    sock.once('close', () => {
      if (!settled) {
        fail(
          new AmberApiError({
            status: 503,
            code: 'service_unreachable',
            message: `${what} cannot be reached now: connection closed during handshake`,
            fix: 'try again in a moment',
            retryable: true,
          }),
        );
      }
    });

    sock.once('secureConnect', () => {
      if (settled) {
        sock.destroy();
        return;
      }
      if (pinned) {
        const proto = sock.getProtocol();
        if (proto !== 'TLSv1.3') {
          fail(new AmberTlsPinError(`${what} did not negotiate TLS 1.3, so nothing was sent`));
          return;
        }
        const peer = sock.getPeerCertificate(true);
        const certDer = peer && Buffer.isBuffer(peer.raw) && peer.raw.length > 0 ? peer.raw : null;
        try {
          verifyPinnedCert(certDer, {
            pin: opts.pin!,
            nextPin: opts.nextPin ?? null,
            expectedSan: opts.checkSan ? opts.sniName : null,
            what,
          });
        } catch (err) {
          fail(err instanceof Error ? err : new AmberTlsPinError(`${what} failed certificate verification`));
          return;
        }
      }
      settled = true;
      clearTimeout(timer);
      sock.removeAllListeners('error');
      sock.removeAllListeners('close');
      resolve(new BufferedTlsSocket(sock));
    });
  });
}
