/**
 * Binary `amber-frames` codec and full-duplex async stream pump.
 *
 * Matches `crates/amber-api/src/frames.rs` and `sdk/python/src/amber_sdk/_frames.py`:
 * - Wire format: 1-byte kind + 4-byte big-endian uint32 length + payload (<= 65,536 bytes).
 * - Empty Stdout/Stderr frames are service keepalives and are transparently skipped.
 * - Every stream MUST receive a valid `End` frame (kind 6, JSON object); EOF or socket error
 *   before `End` ALWAYS throws `AmberStreamDroppedError`.
 */

import { AmberProtocolError, AmberStreamDroppedError, AmberTimeoutError } from './errors';
import type { BufferedTlsSocket } from './tls';

export const MAX_FRAME = 64 * 1024;

export const KIND_START = 1;
export const KIND_INPUT = 2;
export const KIND_INPUT_END = 3;
export const KIND_STDOUT = 4;
export const KIND_STDERR = 5;
export const KIND_END = 6;

export const INPUT_END_BYTES = Buffer.from([KIND_INPUT_END, 0, 0, 0, 0]);

const UTF8_STRICT = new TextDecoder('utf-8', { fatal: true });

export interface Frame {
  readonly kind: number;
  readonly payload: Buffer;
  readonly jsonObj: Record<string, unknown> | null;
}

export function encodeFrame(kind: number, payload: Buffer = Buffer.alloc(0)): Buffer {
  if (kind === KIND_INPUT_END && payload.length > 0) {
    throw new AmberProtocolError('InputEnd frame must carry empty payload');
  }
  if (payload.length > MAX_FRAME) {
    throw new AmberProtocolError('frame payload exceeds 64 KiB');
  }
  const out = Buffer.allocUnsafe(5 + payload.length);
  out[0] = kind;
  out.writeUInt32BE(payload.length, 1);
  if (payload.length > 0) {
    payload.copy(out, 5);
  }
  return out;
}

export function encodeJsonFrame(kind: number, obj: Record<string, unknown>): Buffer {
  return encodeFrame(kind, Buffer.from(JSON.stringify(obj), 'utf8'));
}

function decodeFrame(kind: number, payload: Buffer): Frame {
  if (kind === KIND_START || kind === KIND_END) {
    let text: string;
    let parsed: unknown;
    try {
      text = UTF8_STRICT.decode(payload);
      parsed = JSON.parse(text);
    } catch {
      throw new AmberProtocolError('Start/End frame does not hold valid UTF-8 JSON');
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new AmberProtocolError('Start/End frame must hold a JSON object');
    }
    return { kind, payload, jsonObj: parsed as Record<string, unknown> };
  }
  if (kind === KIND_INPUT) {
    return { kind, payload, jsonObj: null };
  }
  if (kind === KIND_INPUT_END) {
    if (payload.length > 0) {
      throw new AmberProtocolError('InputEnd frame carries unexpected bytes');
    }
    return { kind, payload: Buffer.alloc(0), jsonObj: null };
  }
  if (kind === KIND_STDOUT || kind === KIND_STDERR) {
    return { kind, payload, jsonObj: null };
  }
  throw new AmberProtocolError(`unknown frame kind: ${kind}`);
}

/** Incremental binary decoder for `amber-frames`. */
export class FrameDecoder {
  #buf: Buffer;
  #offset = 0;

  constructor(initial: Buffer = Buffer.alloc(0)) {
    this.#buf = initial.length > 0 ? Buffer.from(initial) : Buffer.alloc(0);
  }

  feed(data: Buffer): void {
    if (data.length === 0) return;
    if (this.#offset >= this.#buf.length) {
      this.#buf = Buffer.from(data);
      this.#offset = 0;
    } else if (this.#offset === 0) {
      this.#buf = Buffer.concat([this.#buf, data]);
    } else {
      this.#buf = Buffer.concat([this.#buf.subarray(this.#offset), data]);
      this.#offset = 0;
    }
  }

  nextFrame(): Frame | null {
    const avail = this.#buf.length - this.#offset;
    if (avail < 5) {
      return null;
    }
    const kind = this.#buf[this.#offset]!;
    const length = this.#buf.readUInt32BE(this.#offset + 1);
    if (length > MAX_FRAME) {
      throw new AmberProtocolError('frame exceeds maximum size of 64 KiB');
    }
    const need = 5 + length;
    if (avail < need) {
      return null;
    }
    const start = this.#offset + 5;
    const payload = Buffer.from(this.#buf.subarray(start, start + length));
    this.#offset += need;
    if (this.#offset === this.#buf.length) {
      this.#buf = Buffer.alloc(0);
      this.#offset = 0;
    } else if (this.#offset > 65536) {
      this.#buf = Buffer.from(this.#buf.subarray(this.#offset));
      this.#offset = 0;
    }
    return decodeFrame(kind, payload);
  }
}

export interface RunStreamOptions {
  earlyBytes?: Buffer;
  inputChunks?: AsyncIterable<Buffer | Uint8Array> | Iterable<Buffer | Uint8Array> | null;
  onStdout?: (chunk: Buffer) => void;
  onStderr?: (chunk: Buffer) => void;
  timeoutMs?: number | null;
  sendInputEnd?: boolean;
  signal?: AbortSignal;
}

/**
 * Runs a full-duplex `amber-frames` stream on one upgraded TLS socket until `End`.
 *
 * Guarantees `AmberStreamDroppedError` if the connection closes or errors before `End`.
 */
export async function runStream(
  conn: BufferedTlsSocket,
  opts: RunStreamOptions = {},
): Promise<Record<string, unknown>> {
  const deadlineMs = opts.timeoutMs !== undefined && opts.timeoutMs !== null ? Date.now() + opts.timeoutMs : null;
  const sendInputEnd = opts.sendInputEnd ?? true;
  const decoder = new FrameDecoder(opts.earlyBytes ?? Buffer.alloc(0));

  let writerErr: Error | null = null;
  let readerDone = false;

  const onAbort = (): void => {
    readerDone = true;
    conn.close();
  };
  if (opts.signal) {
    if (opts.signal.aborted) {
      onAbort();
    } else {
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }
  }

  const pumpWriter = async (): Promise<void> => {
    if (!opts.inputChunks) {
      if (sendInputEnd) {
        try {
          await conn.writeAll(INPUT_END_BYTES, deadlineMs);
        } catch {
          // Peer may have already delivered End frame and closed early.
        }
      }
      return;
    }

    for await (const rawPiece of opts.inputChunks) {
      if (readerDone) return;
      if (rawPiece.length === 0) continue;
      const piece = Buffer.isBuffer(rawPiece) ? rawPiece : Buffer.from(rawPiece);
      for (let off = 0; off < piece.length; off += MAX_FRAME) {
        if (readerDone) return;
        const part = piece.subarray(off, Math.min(piece.length, off + MAX_FRAME));
        const encoded = encodeFrame(KIND_INPUT, part);
        try {
          await conn.writeAll(encoded, deadlineMs);
        } catch {
          // Peer may have finished early while delivering End frame.
          return;
        }
      }
    }
    if (!readerDone && sendInputEnd) {
      try {
        await conn.writeAll(INPUT_END_BYTES, deadlineMs);
      } catch {
        // Peer may have finished early while delivering End frame.
      }
    }
  };

  const pumpReader = async (): Promise<Record<string, unknown>> => {
    for (;;) {
      for (;;) {
        const frame = decoder.nextFrame();
        if (frame === null) break;
        if (frame.kind === KIND_STDOUT) {
          if (frame.payload.length > 0 && opts.onStdout) {
            opts.onStdout(frame.payload);
          }
          continue;
        }
        if (frame.kind === KIND_STDERR) {
          if (frame.payload.length > 0 && opts.onStderr) {
            opts.onStderr(frame.payload);
          }
          continue;
        }
        if (frame.kind === KIND_END) {
          readerDone = true;
          return frame.jsonObj!;
        }
        throw new AmberProtocolError('the sandbox sent an unexpected frame kind on stream');
      }

      let chunk: Buffer | null;
      try {
        chunk = await conn.readChunk(deadlineMs);
      } catch (err) {
        if (err instanceof AmberTimeoutError) {
          throw new AmberTimeoutError('stream timed out');
        }
        throw new AmberStreamDroppedError('the stream connection broke before the End frame');
      }
      if (chunk === null) {
        throw new AmberStreamDroppedError('the connection closed before the End frame');
      }
      decoder.feed(chunk);
    }
  };

  const writerPromise = pumpWriter().catch((err: unknown) => {
    writerErr = err instanceof Error ? err : new Error(String(err));
  });

  try {
    const endObj = await pumpReader();
    await writerPromise;
    if (writerErr) {
      throw writerErr;
    }
    return endObj;
  } catch (err) {
    readerDone = true;
    await writerPromise;
    if (writerErr) {
      throw writerErr;
    }
    throw err;
  } finally {
    opts.signal?.removeEventListener('abort', onAbort);
  }
}
