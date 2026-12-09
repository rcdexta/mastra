/**
 * COSE_Sign1 Ed25519 placement verification and strict unpadded base64url decoding.
 *
 * Faithful zero-dependency port of `crates/amber-pass/src/{b64,cose,claims}.rs`
 * and `sdk/python/src/amber_sdk/_pass.py` using `node:crypto`.
 */

import crypto from 'node:crypto';
import net from 'node:net';

import {
  cborArray,
  cborBytes,
  cborDecode,
  cborEncode,
  cborMap,
  cborNegInt,
  cborTag,
  cborText,
  cborUInt,
  MAX_TOKEN_BYTES,
} from './cbor';
import type { CborValue } from './cbor';
import { parseHex32, PROD_PASS_PUBKEYS } from './config';
import { AmberConfigError, AmberPlacementError } from './errors';

export const COSE_SIGN1_TAG = 18n;
export const COSE_HDR_ALG = 1n;
export const COSE_HDR_KID = 4n;
export const COSE_ALG_EDDSA = -8n;

export const AAD_ADMISSION = Buffer.from('amber-pass-v1:admission', 'ascii');
export const AAD_PLACEMENT = Buffer.from('amber-pass-v1:placement', 'ascii');

export const PASS_VERSION = 1;
export const ISSUER = 'https://sandbox.agent.cloud';
export const ALG_NAME = 'Ed25519';
export const MAX_CLOCK_SKEW_SECS = 30;
export const MAX_PLACEMENT_LIFE_SECS = 12 * 3600;

// ASN.1 DER prefixes for raw 32-byte Ed25519 SPKI public keys and PKCS#8 private seeds.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHABET.length; i++) {
  B64_DECODE[B64_ALPHABET.charCodeAt(i)] = i;
}

const RE_KID = /^pk_[0-9a-f]{16}$/;
const RE_OPAQUE_ID = /^[A-Za-z0-9._-]{1,64}$/;
const RE_SANDBOX_ID = /^box_[a-z2-7]{16}$/;
const RE_PORT = /^(?:0|[1-9][0-9]*)$/;

const UTF8_STRICT = new TextDecoder('utf-8', { fatal: true });

/** Canonical RFC 4648 URL-safe base64 without padding. */
export function b64urlEncode(data: Buffer | Uint8Array): string {
  const n = data.length;
  let out = '';
  for (let i = 0; i < n; i += 3) {
    const b0 = data[i]!;
    const b1 = i + 1 < n ? data[i + 1]! : 0;
    const b2 = i + 2 < n ? data[i + 2]! : 0;
    out += B64_ALPHABET[b0 >> 2]!;
    out += B64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]!;
    if (i + 1 < n) {
      out += B64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]!;
    }
    if (i + 2 < n) {
      out += B64_ALPHABET[b2 & 0x3f]!;
    }
  }
  return out;
}

/** Strict RFC 4648 URL-safe base64 without padding, rejecting non-zero trailing bits. */
export function b64urlDecode(text: string, maxDecoded = MAX_TOKEN_BYTES): Buffer {
  if (typeof text !== 'string') {
    throw new AmberPlacementError('token must be a string');
  }
  const n = text.length;
  const rem = n % 4;
  if (n === 0 || rem === 1) {
    throw new AmberPlacementError('invalid base64url length');
  }
  const decodedLen = Math.floor(n / 4) * 3 + (rem === 0 ? 0 : rem === 2 ? 1 : 2);
  if (decodedLen > maxDecoded) {
    throw new AmberPlacementError('token exceeds maximum size');
  }
  const out = Buffer.allocUnsafe(decodedLen);
  let outPos = 0;

  const lookup = (idx: number): number => {
    const code = text.charCodeAt(idx);
    if (code >= 128) {
      throw new AmberPlacementError('invalid base64url character');
    }
    const v = B64_DECODE[code]!;
    if (v < 0) {
      throw new AmberPlacementError('invalid base64url character');
    }
    return v;
  };

  for (let i = 0; i < n; i += 4) {
    const chunkLen = Math.min(4, n - i);
    const v0 = lookup(i);
    const v1 = lookup(i + 1);
    if (chunkLen === 4) {
      const v2 = lookup(i + 2);
      const v3 = lookup(i + 3);
      out[outPos++] = (v0 << 2) | (v1 >> 4);
      out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
      out[outPos++] = ((v2 & 0x03) << 6) | v3;
    } else if (chunkLen === 3) {
      const v2 = lookup(i + 2);
      if ((v2 & 0x03) !== 0) {
        throw new AmberPlacementError('non-canonical base64url trailing bits');
      }
      out[outPos++] = (v0 << 2) | (v1 >> 4);
      out[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    } else {
      if ((v1 & 0x0f) !== 0) {
        throw new AmberPlacementError('non-canonical base64url trailing bits');
      }
      out[outPos++] = (v0 << 2) | (v1 >> 4);
    }
  }
  return out;
}

export function keyIdOf(publicKey: Buffer): string {
  if (publicKey.length !== 32) {
    throw new AmberConfigError('Ed25519 public key must be 32 bytes');
  }
  const digest = crypto.createHash('sha256').update(publicKey).digest();
  return 'pk_' + digest.subarray(0, 8).toString('hex');
}

export function validKeyId(kid: string): boolean {
  return RE_KID.test(kid);
}

export function validSniName(name: string): boolean {
  if (name.length < 3 || name.length > 128 || !name.includes('.')) {
    return false;
  }
  for (const label of name.split('.')) {
    if (label.length === 0 || label.length > 63 || label.startsWith('-') || label.endsWith('-')) {
      return false;
    }
    if (!/^[a-z0-9-]+$/.test(label)) {
      return false;
    }
  }
  return true;
}

function parseSocketAddr(addrStr: string): [string, number] {
  let hostRaw: string;
  let portRaw: string;
  if (addrStr.startsWith('[')) {
    const end = addrStr.indexOf(']');
    if (end < 0 || end + 2 > addrStr.length || addrStr[end + 1] !== ':') {
      throw new AmberPlacementError('invalid socket addr');
    }
    hostRaw = addrStr.slice(1, end);
    portRaw = addrStr.slice(end + 2);
    if (net.isIPv6(hostRaw) === false) {
      throw new AmberPlacementError('invalid socket addr');
    }
  } else {
    const firstColon = addrStr.indexOf(':');
    const lastColon = addrStr.lastIndexOf(':');
    if (firstColon < 0 || firstColon !== lastColon) {
      throw new AmberPlacementError('invalid socket addr');
    }
    hostRaw = addrStr.slice(0, firstColon);
    portRaw = addrStr.slice(firstColon + 1);
    if (net.isIPv4(hostRaw) === false) {
      throw new AmberPlacementError('invalid socket addr');
    }
  }
  if (!RE_PORT.test(portRaw)) {
    throw new AmberPlacementError('invalid socket addr');
  }
  const port = Number.parseInt(portRaw, 10);
  if (port < 1 || port > 65535) {
    throw new AmberPlacementError('addr port must be non-zero');
  }
  return [hostRaw, port];
}

/** Pinned Ed25519 pass-signing public keys keyed by canonical `pk_<16hex>` ID. */
export class TrustedKeys {
  readonly #keys = new Map<string, Buffer>();

  insert(publicKey: Buffer): string {
    const kid = keyIdOf(publicKey);
    this.#keys.set(kid, Buffer.from(publicKey));
    return kid;
  }

  insertChecked(expectedKid: string, publicKey: Buffer): void {
    const actual = keyIdOf(publicKey);
    if (actual !== expectedKid) {
      throw new AmberConfigError('trusted key ID does not match public key');
    }
    this.#keys.set(actual, Buffer.from(publicKey));
  }

  get(kid: string): Buffer | undefined {
    return this.#keys.get(kid);
  }

  static parseList(raw: string): TrustedKeys {
    const keys = new TrustedKeys();
    for (const part of raw.split(',')) {
      const entry = part.trim();
      if (!entry) {
        continue;
      }
      const colon = entry.indexOf(':');
      if (colon >= 0) {
        const expectedKid = entry.slice(0, colon).trim();
        const hexKey = entry.slice(colon + 1).trim();
        const pubkey = parseHex32(hexKey, 'AMBER_PASS_PUBKEYS entry');
        keys.insertChecked(expectedKid, pubkey);
      } else {
        const pubkey = parseHex32(entry, 'AMBER_PASS_PUBKEYS entry');
        keys.insert(pubkey);
      }
    }
    if (keys.#keys.size === 0) {
      throw new AmberConfigError('trusted key set must not be empty');
    }
    return keys;
  }

  static prod(): TrustedKeys {
    return TrustedKeys.parseList(PROD_PASS_PUBKEYS);
  }
}

export interface VerifiedEnvelope {
  readonly kid: string;
  readonly payload: Buffer;
}

function sigStructure(protectedHdr: Buffer, externalAad: Buffer, payload: Buffer): Buffer {
  return cborEncode(
    cborArray([cborText('Signature1'), cborBytes(protectedHdr), cborBytes(externalAad), cborBytes(payload)]),
  );
}

/** Derives the raw 32-byte Ed25519 public key from a 32-byte seed. */
export function ed25519PublicFromSeed(seed: Buffer): Buffer {
  if (seed.length !== 32) {
    throw new AmberConfigError('Ed25519 seed must be 32 bytes');
  }
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = crypto.createPublicKey(privKey).export({ format: 'der', type: 'spki' });
  return Buffer.from(spki.subarray(spki.length - 32));
}

/** Signs a payload as canonical COSE_Sign1 (used by tests to mirror Rust `cose::sign1_with_seed`). */
export function sign1WithSeed(seed: Buffer, externalAad: Buffer, payload: Buffer): Buffer {
  if (seed.length !== 32) {
    throw new AmberConfigError('Ed25519 seed must be 32 bytes');
  }
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubBytes = ed25519PublicFromSeed(seed);
  const kid = keyIdOf(pubBytes);
  const protectedHdr = cborEncode(
    cborMap([
      [cborUInt(COSE_HDR_ALG), cborNegInt(COSE_ALG_EDDSA)],
      [cborUInt(COSE_HDR_KID), cborBytes(Buffer.from(kid, 'ascii'))],
    ]),
  );
  const toSign = sigStructure(protectedHdr, externalAad, payload);
  const sig = crypto.sign(null, toSign, privKey);
  const encoded = cborEncode(
    cborTag(COSE_SIGN1_TAG, cborArray([cborBytes(protectedHdr), cborMap([]), cborBytes(payload), cborBytes(sig)])),
  );
  if (encoded.length > MAX_TOKEN_BYTES) {
    throw new AmberPlacementError('token exceeds maximum size');
  }
  return encoded;
}

/** Verifies a canonical RFC 9052 COSE_Sign1 Ed25519 token. */
export function verifySign1(raw: Buffer, expectedAad: Buffer, keys: TrustedKeys): VerifiedEnvelope {
  if (raw.length > MAX_TOKEN_BYTES) {
    throw new AmberPlacementError('token exceeds maximum size');
  }
  const item = cborDecode(raw);
  if (item.kind !== 'tag' || item.tag !== COSE_SIGN1_TAG) {
    throw new AmberPlacementError('COSE_Sign1 must carry CBOR tag 18');
  }
  if (item.inner.kind !== 'array' || item.inner.items.length !== 4) {
    throw new AmberPlacementError('COSE_Sign1 body must be a 4-element array');
  }
  const [p0, p1, p2, p3] = item.inner.items as [CborValue, CborValue, CborValue, CborValue];
  if (p0.kind !== 'bytes') {
    throw new AmberPlacementError('COSE protected header must be bytes');
  }
  if (p1.kind !== 'map' || p1.entries.length !== 0) {
    throw new AmberPlacementError('COSE unprotected header must be an empty map');
  }
  if (p2.kind !== 'bytes' || p2.value.length === 0) {
    throw new AmberPlacementError('COSE payload must be non-empty bytes');
  }
  if (p3.kind !== 'bytes' || p3.value.length !== 64) {
    throw new AmberPlacementError('Ed25519 signature must be 64 bytes');
  }

  const protectedCbor = cborDecode(p0.value);
  if (protectedCbor.kind !== 'map' || protectedCbor.entries.length !== 2) {
    throw new AmberPlacementError('COSE protected header must have exactly alg and kid');
  }

  let alg: bigint | null = null;
  let kid: string | null = null;
  for (const [k, v] of protectedCbor.entries) {
    if (k.kind === 'uint' && k.value === COSE_HDR_ALG) {
      if (v.kind === 'negint' || v.kind === 'uint') {
        alg = v.value;
      } else {
        throw new AmberPlacementError('COSE alg must be an integer');
      }
    } else if (k.kind === 'uint' && k.value === COSE_HDR_KID) {
      if (v.kind !== 'bytes') {
        throw new AmberPlacementError('COSE kid must be bytes');
      }
      let kidText: string;
      try {
        kidText = UTF8_STRICT.decode(v.value);
      } catch {
        throw new AmberPlacementError('COSE kid must be UTF-8');
      }
      if (!validKeyId(kidText)) {
        throw new AmberPlacementError('unknown signing key ID');
      }
      kid = kidText;
    } else {
      throw new AmberPlacementError('unknown COSE protected header key');
    }
  }

  if (alg !== COSE_ALG_EDDSA) {
    throw new AmberPlacementError('unsupported signature algorithm');
  }
  if (kid === null) {
    throw new AmberPlacementError('unknown signing key ID');
  }
  const pubkeyBytes = keys.get(kid);
  if (!pubkeyBytes) {
    throw new AmberPlacementError('unknown signing key ID');
  }

  const toVerify = sigStructure(p0.value, expectedAad, p2.value);
  const pubKeyObj = crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, pubkeyBytes]),
    format: 'der',
    type: 'spki',
  });
  const ok = crypto.verify(null, toVerify, pubKeyObj, p3.value);
  if (!ok) {
    throw new AmberPlacementError('invalid token signature');
  }

  return { kid, payload: p2.value };
}

export interface PlacementAnswerInit {
  kid: string;
  iat: number;
  exp: number;
  sid: string;
  sname: string;
  gen: number;
  mid: string;
  host: string;
  port: number;
  pin: Buffer;
  nextPin?: Buffer | null;
}

/** Verified signed placement answer returned by the Fleet Manager. */
export class PlacementAnswer {
  public readonly kid: string;
  public readonly iat: number;
  public readonly exp: number;
  public readonly sid: string;
  public readonly sname: string;
  public readonly gen: number;
  public readonly mid: string;
  public readonly host: string;
  public readonly port: number;
  public readonly pin: Buffer;
  public readonly nextPin: Buffer | null;

  constructor(init: PlacementAnswerInit) {
    this.kid = init.kid;
    this.iat = init.iat;
    this.exp = init.exp;
    this.sid = init.sid;
    this.sname = init.sname;
    this.gen = init.gen;
    this.mid = init.mid;
    this.host = init.host;
    this.port = init.port;
    this.pin = Buffer.from(init.pin);
    this.nextPin = init.nextPin ? Buffer.from(init.nextPin) : null;
  }

  /** Canonical pool key `(opaque_name, host, port, tls_pin, next_pin)`. */
  get poolKey(): string {
    return `${this.sname}|${this.host}|${this.port}|${this.pin.toString('hex')}|${
      this.nextPin ? this.nextPin.toString('hex') : ''
    }`;
  }

  get endpointKey(): string {
    return `${this.host}|${this.port}`;
  }

  get endpointPinKey(): string {
    return `${this.mid}|${this.host}|${this.port}|${this.pin.toString('hex')}|${
      this.nextPin ? this.nextPin.toString('hex') : ''
    }`;
  }

  acceptsPin(candidateSpkiSha256: Buffer): boolean {
    if (candidateSpkiSha256.length !== 32) {
      return false;
    }
    let matched = crypto.timingSafeEqual(this.pin, candidateSpkiSha256);
    if (this.nextPin !== null) {
      matched = crypto.timingSafeEqual(this.nextPin, candidateSpkiSha256) || matched;
    }
    return matched;
  }

  toCborPayload(): Buffer {
    const addrStr = this.host.includes(':') ? `[${this.host}]:${this.port}` : `${this.host}:${this.port}`;
    const entries: Array<[CborValue, CborValue]> = [
      [cborText('v'), cborUInt(PASS_VERSION)],
      [cborText('typ'), cborText('placement')],
      [cborText('alg'), cborText(ALG_NAME)],
      [cborText('iss'), cborText(ISSUER)],
      [cborText('kid'), cborText(this.kid)],
      [cborText('iat'), cborUInt(this.iat)],
      [cborText('exp'), cborUInt(this.exp)],
      [cborText('sid'), cborText(this.sid)],
      [cborText('sname'), cborText(this.sname)],
      [cborText('gen'), cborUInt(this.gen)],
      [cborText('mid'), cborText(this.mid)],
      [cborText('addr'), cborText(addrStr)],
      [cborText('pin'), cborBytes(this.pin)],
    ];
    if (this.nextPin !== null) {
      entries.push([cborText('next_pin'), cborBytes(this.nextPin)]);
    }
    return cborEncode(cborMap(entries));
  }

  signWithSeed(seed: Buffer): Buffer {
    return sign1WithSeed(seed, AAD_PLACEMENT, this.toCborPayload());
  }

  static verifyB64(tokenB64: string, expectedSid: string, nowUnix: number, keys: TrustedKeys): PlacementAnswer {
    const raw = b64urlDecode(tokenB64, MAX_TOKEN_BYTES);
    return PlacementAnswer.verify(raw, expectedSid, nowUnix, keys);
  }

  static verify(raw: Buffer, expectedSid: string, nowUnix: number, keys: TrustedKeys): PlacementAnswer {
    const env = verifySign1(raw, AAD_PLACEMENT, keys);
    const payload = cborDecode(env.payload);
    if (payload.kind !== 'map') {
      throw new AmberPlacementError('placement payload must be a CBOR map');
    }

    const toSafeNumber = (n: bigint, field: string): number => {
      if (n > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new AmberPlacementError(`${field} out of safe integer range`);
      }
      return Number(n);
    };

    let v: number | null = null;
    let typ: string | null = null;
    let alg: string | null = null;
    let iss: string | null = null;
    let kid: string | null = null;
    let iat: number | null = null;
    let exp: number | null = null;
    let sid: string | null = null;
    let sname: string | null = null;
    let gen: number | null = null;
    let mid: string | null = null;
    let addr: string | null = null;
    let pin: Buffer | null = null;
    let nextPin: Buffer | null = null;

    for (const [k, val] of payload.entries) {
      if (k.kind !== 'text') {
        throw new AmberPlacementError('placement payload keys must be text');
      }
      switch (k.value) {
        case 'v':
          if (val.kind !== 'uint') throw new AmberPlacementError('v must be uint');
          v = toSafeNumber(val.value, 'v');
          break;
        case 'typ':
          if (val.kind !== 'text') throw new AmberPlacementError('typ must be text');
          typ = val.value;
          break;
        case 'alg':
          if (val.kind !== 'text') throw new AmberPlacementError('alg must be text');
          alg = val.value;
          break;
        case 'iss':
          if (val.kind !== 'text') throw new AmberPlacementError('iss must be text');
          iss = val.value;
          break;
        case 'kid':
          if (val.kind !== 'text') throw new AmberPlacementError('kid must be text');
          kid = val.value;
          break;
        case 'iat':
          if (val.kind !== 'uint') throw new AmberPlacementError('iat must be uint');
          iat = toSafeNumber(val.value, 'iat');
          break;
        case 'exp':
          if (val.kind !== 'uint') throw new AmberPlacementError('exp must be uint');
          exp = toSafeNumber(val.value, 'exp');
          break;
        case 'sid':
          if (val.kind !== 'text') throw new AmberPlacementError('sid must be text');
          sid = val.value;
          break;
        case 'sname':
          if (val.kind !== 'text') throw new AmberPlacementError('sname must be text');
          sname = val.value;
          break;
        case 'gen':
          if (val.kind !== 'uint') throw new AmberPlacementError('gen must be uint');
          gen = toSafeNumber(val.value, 'gen');
          break;
        case 'mid':
          if (val.kind !== 'text') throw new AmberPlacementError('mid must be text');
          mid = val.value;
          break;
        case 'addr':
          if (val.kind !== 'text') throw new AmberPlacementError('addr must be text');
          addr = val.value;
          break;
        case 'pin':
          if (val.kind !== 'bytes' || val.value.length !== 32) {
            throw new AmberPlacementError('pin must be 32 bytes');
          }
          pin = val.value;
          break;
        case 'next_pin':
          if (val.kind !== 'bytes' || val.value.length !== 32) {
            throw new AmberPlacementError('next_pin must be 32 bytes');
          }
          nextPin = val.value;
          break;
        default:
          throw new AmberPlacementError('unknown placement claim');
      }
    }

    if (v !== PASS_VERSION) {
      throw new AmberPlacementError('unsupported token version');
    }
    if (typ !== 'placement') {
      throw new AmberPlacementError('wrong token object type');
    }
    if (alg !== ALG_NAME) {
      throw new AmberPlacementError('unsupported signature algorithm');
    }
    if (iss !== ISSUER) {
      throw new AmberPlacementError('wrong issuer');
    }
    if (kid !== env.kid) {
      throw new AmberPlacementError('payload kid does not match COSE header kid');
    }
    if (iat === null || exp === null) {
      throw new AmberPlacementError('missing iat or exp');
    }
    if (exp <= iat || exp - iat > MAX_PLACEMENT_LIFE_SECS) {
      throw new AmberPlacementError('placement lifetime exceeds 12 hours');
    }
    if (iat > nowUnix + MAX_CLOCK_SKEW_SECS) {
      throw new AmberPlacementError('placement token not yet valid');
    }
    if (nowUnix > exp + MAX_CLOCK_SKEW_SECS) {
      throw new AmberPlacementError('placement token expired');
    }
    if (sid === null || !RE_SANDBOX_ID.test(sid)) {
      throw new AmberPlacementError('invalid sid');
    }
    if (sid !== expectedSid) {
      throw new AmberPlacementError('placement answer did not match the requested sandbox');
    }
    if (sname === null || !validSniName(sname)) {
      throw new AmberPlacementError('invalid sname');
    }
    if (gen === null || gen < 1) {
      throw new AmberPlacementError('invalid gen');
    }
    if (mid === null || !RE_OPAQUE_ID.test(mid)) {
      throw new AmberPlacementError('invalid mid');
    }
    if (addr === null) {
      throw new AmberPlacementError('missing addr');
    }
    const [host, port] = parseSocketAddr(addr);
    if (pin === null) {
      throw new AmberPlacementError('missing pin');
    }

    return new PlacementAnswer({
      kid: env.kid,
      iat,
      exp,
      sid,
      sname,
      gen,
      mid,
      host,
      port,
      pin,
      nextPin,
    });
  }
}
