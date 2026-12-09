/**
 * Strict RFC 8949 Section 4.2 deterministic CBOR encoder and decoder.
 *
 * Faithful port of `crates/amber-pass/src/cbor.rs` and `sdk/python/src/amber_sdk/_cbor.py`:
 * rejects non-minimal integers, indefinite-length encodings, floats, unknown simple values,
 * duplicate map keys, non-canonical map key order, excessive nesting or container counts,
 * oversized payloads, invalid UTF-8, and trailing bytes.
 */

import { AmberPlacementError } from './errors';

export const MAX_TOKEN_BYTES = 8192;
export const MAX_DEPTH = 16;
export const MAX_ITEMS = 128;

const U64_MAX = (1n << 64n) - 1n;
const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;

const UTF8_STRICT = new TextDecoder('utf-8', { fatal: true });

export type CborValue =
  | { readonly kind: 'uint'; readonly value: bigint }
  | { readonly kind: 'negint'; readonly value: bigint }
  | { readonly kind: 'bytes'; readonly value: Buffer }
  | { readonly kind: 'text'; readonly value: string }
  | { readonly kind: 'array'; readonly items: readonly CborValue[] }
  | { readonly kind: 'map'; readonly entries: readonly (readonly [CborValue, CborValue])[] }
  | { readonly kind: 'tag'; readonly tag: bigint; readonly inner: CborValue }
  | { readonly kind: 'bool'; readonly value: boolean }
  | { readonly kind: 'null' };

export const cborUInt = (value: number | bigint): CborValue => ({
  kind: 'uint',
  value: BigInt(value),
});
export const cborNegInt = (value: number | bigint): CborValue => ({
  kind: 'negint',
  value: BigInt(value),
});
export const cborBytes = (value: Buffer | Uint8Array): CborValue => ({
  kind: 'bytes',
  value: Buffer.isBuffer(value) ? value : Buffer.from(value),
});
export const cborText = (value: string): CborValue => ({ kind: 'text', value });
export const cborArray = (items: readonly CborValue[]): CborValue => ({
  kind: 'array',
  items,
});
export const cborMap = (entries: readonly (readonly [CborValue, CborValue])[]): CborValue => ({ kind: 'map', entries });
export const cborTag = (tag: number | bigint, inner: CborValue): CborValue => ({
  kind: 'tag',
  tag: BigInt(tag),
  inner,
});
export const cborBool = (value: boolean): CborValue => ({ kind: 'bool', value });
export const cborNull = (): CborValue => ({ kind: 'null' });

function encodeHead(major: number, arg: bigint, out: Buffer[]): void {
  if (arg < 0n || arg > U64_MAX) {
    throw new AmberPlacementError('CBOR integer argument out of u64 range');
  }
  const hi = major << 5;
  if (arg < 24n) {
    out.push(Buffer.from([hi | Number(arg)]));
  } else if (arg <= 0xffn) {
    out.push(Buffer.from([hi | 24, Number(arg)]));
  } else if (arg <= 0xffffn) {
    const b = Buffer.allocUnsafe(3);
    b[0] = hi | 25;
    b.writeUInt16BE(Number(arg), 1);
    out.push(b);
  } else if (arg <= 0xffffffffn) {
    const b = Buffer.allocUnsafe(5);
    b[0] = hi | 26;
    b.writeUInt32BE(Number(arg), 1);
    out.push(b);
  } else {
    const b = Buffer.allocUnsafe(9);
    b[0] = hi | 27;
    b.writeBigUInt64BE(arg, 1);
    out.push(b);
  }
}

function encodeInto(value: CborValue, out: Buffer[], depth: number): void {
  if (depth > MAX_DEPTH) {
    throw new AmberPlacementError('CBOR nesting too deep');
  }
  switch (value.kind) {
    case 'uint':
      if (value.value < 0n || value.value > U64_MAX) {
        throw new AmberPlacementError('CBOR uint out of range');
      }
      encodeHead(0, value.value, out);
      return;
    case 'negint':
      if (value.value >= 0n || value.value < I64_MIN) {
        throw new AmberPlacementError('CBOR negint out of i64 range');
      }
      encodeHead(1, -1n - value.value, out);
      return;
    case 'bytes':
      encodeHead(2, BigInt(value.value.length), out);
      out.push(value.value);
      return;
    case 'text': {
      const raw = Buffer.from(value.value, 'utf8');
      encodeHead(3, BigInt(raw.length), out);
      out.push(raw);
      return;
    }
    case 'array':
      if (value.items.length > MAX_ITEMS) {
        throw new AmberPlacementError('CBOR array too large');
      }
      encodeHead(4, BigInt(value.items.length), out);
      for (const item of value.items) {
        encodeInto(item, out, depth + 1);
      }
      return;
    case 'map': {
      if (value.entries.length > MAX_ITEMS) {
        throw new AmberPlacementError('CBOR map too large');
      }
      const pairs: Array<[Buffer, CborValue]> = value.entries.map(([k, v]) => {
        const kbParts: Buffer[] = [];
        encodeInto(k, kbParts, depth + 1);
        return [Buffer.concat(kbParts), v];
      });
      pairs.sort((a, b) => Buffer.compare(a[0], b[0]));
      for (let i = 1; i < pairs.length; i++) {
        if (Buffer.compare(pairs[i - 1]![0], pairs[i]![0]) === 0) {
          throw new AmberPlacementError('duplicate CBOR map key');
        }
      }
      encodeHead(5, BigInt(pairs.length), out);
      for (const [kb, v] of pairs) {
        out.push(kb);
        encodeInto(v, out, depth + 1);
      }
      return;
    }
    case 'tag':
      encodeHead(6, value.tag, out);
      encodeInto(value.inner, out, depth + 1);
      return;
    case 'bool':
      out.push(Buffer.from([value.value ? 0xf5 : 0xf4]));
      return;
    case 'null':
      out.push(Buffer.from([0xf6]));
      break;
  }
}

/** Encodes a CBOR data item in canonical RFC 8949 Section 4.2 form. */
export function cborEncode(value: CborValue): Buffer {
  const parts: Buffer[] = [];
  encodeInto(value, parts, 0);
  return Buffer.concat(parts);
}

class Cursor {
  readonly buf: Buffer;
  pos = 0;

  constructor(buf: Buffer) {
    this.buf = buf;
  }

  remaining(): number {
    return this.buf.length - this.pos;
  }

  readByte(): number {
    if (this.pos >= this.buf.length) {
      throw new AmberPlacementError('unexpected end of CBOR');
    }
    const b = this.buf[this.pos]!;
    this.pos += 1;
    return b;
  }

  readExact(length: number): Buffer {
    if (length > this.remaining()) {
      throw new AmberPlacementError('unexpected end of CBOR');
    }
    const start = this.pos;
    this.pos += length;
    return this.buf.subarray(start, this.pos);
  }

  readArg(ai: number): bigint {
    if (ai <= 23) {
      return BigInt(ai);
    }
    if (ai === 24) {
      const v = this.readByte();
      if (v < 24) {
        throw new AmberPlacementError('non-canonical CBOR uint8');
      }
      return BigInt(v);
    }
    if (ai === 25) {
      const v = this.readExact(2).readUInt16BE(0);
      if (v < 256) {
        throw new AmberPlacementError('non-canonical CBOR uint16');
      }
      return BigInt(v);
    }
    if (ai === 26) {
      const v = this.readExact(4).readUInt32BE(0);
      if (v < 65536) {
        throw new AmberPlacementError('non-canonical CBOR uint32');
      }
      return BigInt(v);
    }
    if (ai === 27) {
      const v = this.readExact(8).readBigUInt64BE(0);
      if (v < 4294967296n) {
        throw new AmberPlacementError('non-canonical CBOR uint64');
      }
      return v;
    }
    throw new AmberPlacementError('indefinite or reserved CBOR additional info');
  }

  readLen(ai: number, limit: number): number {
    const raw = this.readArg(ai);
    if (raw > BigInt(limit)) {
      throw new AmberPlacementError('CBOR length exceeds limit');
    }
    return Number(raw);
  }

  readItem(depth: number): CborValue {
    if (depth > MAX_DEPTH) {
      throw new AmberPlacementError('CBOR nesting too deep');
    }
    const head = this.readByte();
    const major = head >> 5;
    const ai = head & 0x1f;
    if (major === 0) {
      return { kind: 'uint', value: this.readArg(ai) };
    }
    if (major === 1) {
      const n = this.readArg(ai);
      if (n > I64_MAX) {
        throw new AmberPlacementError('CBOR negative integer out of i64 range');
      }
      return { kind: 'negint', value: -1n - n };
    }
    if (major === 2) {
      const len = this.readLen(ai, this.remaining());
      return { kind: 'bytes', value: Buffer.from(this.readExact(len)) };
    }
    if (major === 3) {
      const len = this.readLen(ai, this.remaining());
      const raw = this.readExact(len);
      let text: string;
      try {
        text = UTF8_STRICT.decode(raw);
      } catch {
        throw new AmberPlacementError('invalid UTF-8 in CBOR text');
      }
      return { kind: 'text', value: text };
    }
    if (major === 4) {
      const count = this.readLen(ai, Math.min(MAX_ITEMS, this.remaining()));
      const items: CborValue[] = [];
      for (let i = 0; i < count; i++) {
        items.push(this.readItem(depth + 1));
      }
      return { kind: 'array', items };
    }
    if (major === 5) {
      const count = this.readLen(ai, Math.min(MAX_ITEMS, Math.floor(this.remaining() / 2)));
      const entries: Array<[CborValue, CborValue]> = [];
      let prevKeyBytes: Buffer | null = null;
      for (let i = 0; i < count; i++) {
        const keyStart = this.pos;
        const key = this.readItem(depth + 1);
        const keyBytes = this.buf.subarray(keyStart, this.pos);
        if (prevKeyBytes !== null) {
          const cmp = Buffer.compare(prevKeyBytes, keyBytes);
          if (cmp === 0) {
            throw new AmberPlacementError('duplicate CBOR map key');
          }
          if (cmp > 0) {
            throw new AmberPlacementError('non-canonical CBOR map key order');
          }
        }
        prevKeyBytes = keyBytes;
        const val = this.readItem(depth + 1);
        entries.push([key, val]);
      }
      return { kind: 'map', entries };
    }
    if (major === 6) {
      const tag = this.readArg(ai);
      const inner = this.readItem(depth + 1);
      return { kind: 'tag', tag, inner };
    }
    if (major === 7) {
      if (ai === 20) return { kind: 'bool', value: false };
      if (ai === 21) return { kind: 'bool', value: true };
      if (ai === 22) return { kind: 'null' };
      throw new AmberPlacementError('unsupported CBOR simple value or float');
    }
    throw new AmberPlacementError('unknown CBOR major type');
  }
}

/** Decodes a single canonical CBOR item, refusing trailing bytes and oversized inputs. */
export function cborDecode(data: Buffer): CborValue {
  if (data.length === 0) {
    throw new AmberPlacementError('empty CBOR input');
  }
  if (data.length > MAX_TOKEN_BYTES) {
    throw new AmberPlacementError('token exceeds maximum size');
  }
  const cursor = new Cursor(data);
  const item = cursor.readItem(0);
  if (cursor.pos !== cursor.buf.length) {
    throw new AmberPlacementError('trailing bytes after CBOR item');
  }
  return item;
}
