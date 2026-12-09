/**
 * Configuration, credential loading, and strict input validators.
 *
 * Matches `sdk/python/src/amber_sdk/_config.py`, `crates/amber/src/main.rs`,
 * `crates/amber/src/door.rs`, and `crates/amber/src/fleet.rs`.
 */

import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';

import { AmberConfigError } from './errors';
import type { NetworkMode, PersonSpec } from './models';

export const DEFAULT_SITE_URL = 'https://sandbox.agent.cloud';
export const MIN_TTL_SECONDS = 1;
export const MAX_TTL_SECONDS = 604_800;
export const DEFAULT_TTL_SECONDS = 3_600;
export const PROD_PASS_PUBKEYS = 'pk_67639911b9e6459e:1da347fbacfd834390bcee83b7e080d54e08d136b39dc40ab38002f8f2fb178c';

export const KEY_FILE_MAX_BYTES = 4096;
export const DOOR_FILE_MAX_BYTES = 64 * 1024;

const RE_BOX_ID = /^box_[a-z2-7]{16}$/;
const RE_RUN_ID = /^run_[a-z2-7]{16}$/;
const RE_BOX_NAME = /^[A-Za-z0-9._-]{1,64}$/;
const RE_LABEL_KEY = /^[A-Za-z0-9._-]{1,64}$/;
const RE_LABEL_VAL = /^[A-Za-z0-9._-]{0,64}$/;
const RE_IDEMPOTENCY = /^[A-Za-z0-9._-]{1,128}$/;
const RE_TEMPLATE = /^[A-Za-z0-9_-]{1,64}$/;
const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_ALLOW_HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
const RE_DIGITS = /^[0-9]+$/;

const MAX_ALLOW_HOSTS = 64;
const MAX_DOMAIN_LEN = 253;

const DOOR_ALLOWED_KEYS = new Set([
  'AMBER_SITE_URL',
  'AMBER_SITE_ADDRESS',
  'AMBER_SITE_PIN',
  'AMBER_KEY_FILE',
  'AMBER_PASS_PUBKEYS',
]);

const SIZE_TO_TEMPLATE: Record<string, string> = {
  mu: 'box-mu',
  s: 'box-s',
  m: 'box-m',
  l: 'box-l',
};

const PERSON_KEPT = new Set(['agent', 'owner', 'root']);
const HOME_KEPT = new Set(['bin', 'boot', 'dev', 'etc', 'lib', 'lib64', 'proc', 'run', 'sbin', 'sys', 'usr', 'var']);

/** Wrapper for credentials that never reveals its value in inspect/toString/toJSON. */
export class Secret {
  readonly #value: string;

  constructor(value: string) {
    this.#value = value;
  }

  reveal(): string {
    return this.#value;
  }

  toString(): string {
    return '***';
  }

  toJSON(): string {
    return '***';
  }

  [util.inspect.custom](): string {
    return 'Secret(***)';
  }
}

export interface SiteConfig {
  readonly siteHost: string;
  readonly siteConnectHost: string;
  readonly siteConnectPort: number;
  readonly sitePin: Buffer | null;
  readonly passPubkeys: string;
  readonly defaultKeyPath: string | null;
}

export interface ClientConfig {
  readonly apiKey: Secret;
  readonly siteHost: string;
  readonly siteConnectHost: string;
  readonly siteConnectPort: number;
  readonly sitePin: Buffer | null;
  readonly passPubkeys: string;
}

export function isAsciiGraphicWord(text: string): boolean {
  if (text.length === 0) {
    return false;
  }
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

export function parseHex32(raw: string, what: string): Buffer {
  if (!RE_HEX64.test(raw)) {
    throw new AmberConfigError(`${what} must be 64 lowercase hexadecimal digits`);
  }
  return Buffer.from(raw, 'hex');
}

export function normalizeSize(raw: string): 'mu' | 's' | 'm' | 'l' {
  const cleaned = raw.trim().toLowerCase();
  if (cleaned === 'μ' || cleaned === 'mu' || cleaned === 'xs') {
    return 'mu';
  }
  if (cleaned === 's' || cleaned === 'm' || cleaned === 'l') {
    return cleaned;
  }
  throw new AmberConfigError(`size must be mu, s, m, or l, not ${JSON.stringify(raw)}`);
}

export function templateForSize(sizeCode: string): string {
  const norm = normalizeSize(sizeCode);
  return SIZE_TO_TEMPLATE[norm]!;
}

export function validateBoxId(boxId: string): string {
  if (typeof boxId !== 'string' || !RE_BOX_ID.test(boxId)) {
    throw new AmberConfigError(`invalid sandbox ID: ${JSON.stringify(boxId)}`);
  }
  return boxId;
}

export function validateRunId(runId: string): string {
  if (typeof runId !== 'string' || !RE_RUN_ID.test(runId)) {
    throw new AmberConfigError(`invalid run ID: ${JSON.stringify(runId)}`);
  }
  return runId;
}

export function validateBoxName(name: string): string {
  if (typeof name !== 'string' || !RE_BOX_NAME.test(name)) {
    throw new AmberConfigError('sandbox name must be 1..64 characters of [A-Za-z0-9._-]');
  }
  return name;
}

export function validateTemplateName(template: string): string {
  if (typeof template !== 'string' || !RE_TEMPLATE.test(template)) {
    throw new AmberConfigError('template name must be 1..64 characters of [A-Za-z0-9_-]');
  }
  return template;
}

export function validateLabels(labels: Record<string, string>): Record<string, string> {
  const entries = Object.entries(labels);
  if (entries.length > 16) {
    throw new AmberConfigError('a sandbox may carry at most 16 labels');
  }
  const out: Record<string, string> = {};
  for (const [k, v] of entries) {
    if (typeof k !== 'string' || !RE_LABEL_KEY.test(k)) {
      throw new AmberConfigError(`invalid label key: ${JSON.stringify(k)}`);
    }
    if (typeof v !== 'string' || !RE_LABEL_VAL.test(v)) {
      throw new AmberConfigError(`invalid label value for ${JSON.stringify(k)}`);
    }
    out[k] = v;
  }
  return out;
}

export function validateIdempotencyKey(key: string): string {
  if (typeof key !== 'string' || !RE_IDEMPOTENCY.test(key)) {
    throw new AmberConfigError('idempotencyKey must be 1..128 characters of [A-Za-z0-9._-]');
  }
  return key;
}

export function validateRemotePath(remotePath: string): string {
  if (typeof remotePath !== 'string' || !remotePath.startsWith('/') || remotePath.includes('\0')) {
    throw new AmberConfigError("remote path must be an absolute path starting with '/'");
  }
  return remotePath;
}

export function validateTtlSeconds(ttl: number | null | undefined, allowNull = true): number | null {
  if (ttl === null || ttl === undefined) {
    if (allowNull) {
      return null;
    }
    throw new AmberConfigError(`ttlSeconds must be an integer between ${MIN_TTL_SECONDS} and ${MAX_TTL_SECONDS}`);
  }
  if (typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < MIN_TTL_SECONDS || ttl > MAX_TTL_SECONDS) {
    throw new AmberConfigError(
      `ttlSeconds must be an integer between ${MIN_TTL_SECONDS} and ${MAX_TTL_SECONDS}${allowNull ? ' or null' : ''}`,
    );
  }
  return ttl;
}

export function validateHeartbeatIntervalMs(ttlSeconds: number, intervalMs?: number): number {
  const validTtl = validateTtlSeconds(ttlSeconds, false)!;
  const ttlMs = validTtl * 1000;
  const step = intervalMs === undefined ? ttlMs / 2 : intervalMs;
  if (typeof step !== 'number' || !Number.isFinite(step) || step <= 0 || step >= ttlMs) {
    throw new AmberConfigError(
      `heartbeat intervalMs must be a finite number strictly between 0 and ttlSeconds * 1000 (${ttlMs})`,
    );
  }
  return step;
}

export function validateBoxUser(user: string): 'agent' | 'owner' {
  if (user !== 'agent' && user !== 'owner') {
    throw new AmberConfigError('user must be "agent" or "owner"');
  }
  return user;
}

export function validatePerson(person: PersonSpec): PersonSpec {
  if (person === null || typeof person !== 'object' || Array.isArray(person)) {
    throw new AmberConfigError('person must be an object with exactly "name" and "home"');
  }
  const keys = Object.keys(person);
  if (keys.length !== 2 || !('name' in person) || !('home' in person)) {
    throw new AmberConfigError('person must be an object with exactly "name" and "home"');
  }
  const { name, home } = person;
  if (typeof name !== 'string' || typeof home !== 'string') {
    throw new AmberConfigError('person name and home must be strings');
  }
  if (PERSON_KEPT.has(name) || name.length === 0 || name.length > 32 || !/^[a-z_][a-z0-9_-]{0,31}$/.test(name)) {
    throw new AmberConfigError(
      'person name must be a lower-case letter or _, then at most 31 letters, digits, _ and -, and not agent, owner or root',
    );
  }
  const parts = home.startsWith('/') ? home.slice(1).split('/') : [];
  if (
    Buffer.byteLength(home, 'utf8') > 255 ||
    parts.length === 0 ||
    parts.some(p => p === '' || p === '.' || p === '..' || p.includes('\0')) ||
    HOME_KEPT.has(parts[0]!)
  ) {
    throw new AmberConfigError("person home must be a plain absolute path, outside the system's own directories");
  }
  return { name, home };
}

export function validateAllowHosts(
  allowHosts: readonly string[] | undefined,
  network: NetworkMode | undefined,
): string[] {
  if (allowHosts === undefined) {
    return [];
  }
  if (!Array.isArray(allowHosts)) {
    throw new AmberConfigError('allowHosts must be an array of domain strings');
  }
  if (allowHosts.length === 0) {
    return [];
  }
  if (network !== 'trusted') {
    throw new AmberConfigError('allowHosts requires network: "trusted"');
  }
  if (allowHosts.length > MAX_ALLOW_HOSTS) {
    throw new AmberConfigError(`allowHosts may have at most ${MAX_ALLOW_HOSTS} entries`);
  }
  const dedup = new Set<string>();
  for (const entry of allowHosts) {
    if (typeof entry !== 'string' || entry.length === 0 || entry.length > MAX_DOMAIN_LEN) {
      throw new AmberConfigError(
        `invalid allowHosts entry ${JSON.stringify(entry)}: must be a lowercase ASCII domain or *.domain`,
      );
    }
    const body = entry.startsWith('*.') ? entry.slice(2) : entry;
    const labels = body.split('.');
    const last = labels[labels.length - 1] ?? '';
    if (
      labels.length < 2 ||
      labels.some(lbl => lbl.length < 1 || lbl.length > 63 || !RE_ALLOW_HOST_LABEL.test(lbl)) ||
      RE_DIGITS.test(last)
    ) {
      throw new AmberConfigError(
        `invalid allowHosts entry ${JSON.stringify(entry)}: must be a lowercase ASCII domain or *.domain (at least two labels after *., no IP addresses)`,
      );
    }
    dedup.add(entry);
  }
  return Array.from(dedup).sort();
}

export function isValidDnsName(name: string): boolean {
  if (name.length === 0 || name.length > 253) {
    return false;
  }
  if (net.isIP(name) !== 0) {
    return false;
  }
  const labels = name.split('.');
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) {
      return false;
    }
    if (label.startsWith('-') || label.endsWith('-')) {
      return false;
    }
    if (!/^[a-z0-9-]+$/.test(label)) {
      return false;
    }
  }
  return true;
}

export function parseSiteUrl(url: string): string {
  if (typeof url !== 'string' || !url.startsWith('https://')) {
    throw new AmberConfigError('siteUrl must be https:// and a hostname alone');
  }
  let rest = url.slice('https://'.length);
  if (rest.endsWith('/')) {
    rest = rest.slice(0, -1);
  }
  if (rest.length === 0 || /[/:?#@ \t\r\n]/.test(rest)) {
    throw new AmberConfigError('siteUrl must be https:// and a hostname alone');
  }
  const host = rest.toLowerCase();
  if (!isValidDnsName(host)) {
    throw new AmberConfigError('siteUrl must name a valid DNS host');
  }
  return host;
}

export function parseHostPort(address: string, what: string): [string, number] {
  const addr = address.trim();
  if (!addr) {
    throw new AmberConfigError(`${what} must not be empty`);
  }
  let host: string;
  let portStr: string;
  if (addr.startsWith('[')) {
    const end = addr.indexOf(']');
    if (end < 0 || end + 2 > addr.length || addr[end + 1] !== ':') {
      throw new AmberConfigError(`${what} has invalid IPv6 host:port form`);
    }
    host = addr.slice(1, end);
    portStr = addr.slice(end + 2);
  } else {
    const firstColon = addr.indexOf(':');
    const lastColon = addr.lastIndexOf(':');
    if (firstColon < 0 || firstColon !== lastColon) {
      throw new AmberConfigError(`${what} must be HOST:PORT`);
    }
    host = addr.slice(0, firstColon);
    portStr = addr.slice(firstColon + 1);
  }
  if (!host || !RE_DIGITS.test(portStr)) {
    throw new AmberConfigError(`${what} must be HOST:PORT`);
  }
  const port = Number.parseInt(portStr, 10);
  if (port < 1 || port > 65535) {
    throw new AmberConfigError(`${what} port must be between 1 and 65535`);
  }
  return [host, port];
}

function expandHome(rawPath: string, homeDir: string | null): string {
  if (rawPath === '~' && homeDir) {
    return homeDir;
  }
  if (rawPath.startsWith('~/') && homeDir) {
    return path.join(homeDir, rawPath.slice(2));
  }
  return rawPath;
}

function pathEntryExists(filePath: string): boolean {
  try {
    fs.lstatSync(filePath);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code !== 'ENOENT';
  }
}

function readRegularFileStrict(filePath: string, maxBytes: number, requirePrivate: boolean, what: string): Buffer {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'error';
    throw new AmberConfigError(`${what} cannot be opened (must be a plain file, not a symlink): ${code}`);
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new AmberConfigError(`${what} must be a regular file`);
    }
    if (st.size > maxBytes) {
      throw new AmberConfigError(`${what} exceeds maximum size (${maxBytes} bytes)`);
    }
    if (requirePrivate && typeof process.geteuid === 'function') {
      if (st.uid !== process.geteuid()) {
        throw new AmberConfigError(`${what} must be owned by the current user`);
      }
      if ((st.mode & 0o077) !== 0) {
        throw new AmberConfigError(
          `${what} permissions are too open (must be mode 0600 or stricter; run \`chmod 600\`)`,
        );
      }
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const scratch = Buffer.allocUnsafe(4096);
    for (;;) {
      const n = fs.readSync(fd, scratch, 0, scratch.length, null);
      if (n === 0) {
        break;
      }
      total += n;
      if (total > maxBytes) {
        throw new AmberConfigError(`${what} exceeds maximum size (${maxBytes} bytes)`);
      }
      chunks.push(Buffer.from(scratch.subarray(0, n)));
    }
    return Buffer.concat(chunks, total);
  } finally {
    fs.closeSync(fd);
  }
}

export interface DoorTrustStat {
  isFile?: () => boolean;
  isDirectory?: () => boolean;
  uid: number;
  mode: number;
}

/**
 * Verifies ownership and write-bit hygiene for `~/.amber/door` and its parent
 * directory (`~/.amber`). Because the door file can override control-plane URL,
 * address, SPKI pin, and pass verification keys, it must fail closed whenever
 * either the file or its parent directory is writable by other users or not
 * owned by the current user.
 */
export function verifyDoorTrust(fileStat: DoorTrustStat, parentStat: DoorTrustStat, currentUid: number | null): void {
  if (!parentStat.isDirectory?.()) {
    throw new AmberConfigError('Amber door config parent directory must be a plain directory (not a symlink)');
  }
  if (!fileStat.isFile?.()) {
    throw new AmberConfigError('Amber door config file must be a regular file');
  }
  if (currentUid === null) {
    throw new AmberConfigError('Amber door config file requires POSIX ownership and O_NOFOLLOW support');
  }
  if (parentStat.uid !== currentUid) {
    throw new AmberConfigError('Amber door config parent directory must be owned by the current user');
  }
  if ((parentStat.mode & 0o022) !== 0) {
    throw new AmberConfigError(
      'Amber door config parent directory permissions are too open (must not be group/world writable; run `chmod 700 ~/.amber`)',
    );
  }
  if (fileStat.uid !== currentUid) {
    throw new AmberConfigError('Amber door config file must be owned by the current user');
  }
  if ((fileStat.mode & 0o022) !== 0) {
    throw new AmberConfigError(
      'Amber door config file permissions are too open (must not be group/world writable; run `chmod 600 ~/.amber/door`)',
    );
  }
}

export interface DoorReadPlatform {
  getuid?: (() => number) | null;
  noFollowFlag?: number;
  nonBlockFlag?: number;
}

export function readDoorFileStrict(doorPath: string, platform: DoorReadPlatform = {}): Buffer | null {
  const getuidFn =
    platform.getuid !== undefined ? platform.getuid : typeof process.getuid === 'function' ? process.getuid : null;
  const noFollow = platform.noFollowFlag !== undefined ? platform.noFollowFlag : (fs.constants.O_NOFOLLOW ?? 0);
  const nonBlock = platform.nonBlockFlag !== undefined ? platform.nonBlockFlag : (fs.constants.O_NONBLOCK ?? 0);

  if (getuidFn === null || !noFollow) {
    try {
      fs.lstatSync(doorPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw new AmberConfigError('Amber door config file requires POSIX ownership and O_NOFOLLOW support');
    }
    throw new AmberConfigError('Amber door config file requires POSIX ownership and O_NOFOLLOW support');
  }

  const flags = fs.constants.O_RDONLY | noFollow | nonBlock;
  let fd: number;
  try {
    fd = fs.openSync(doorPath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'error';
    if (code === 'ENOENT') {
      return null;
    }
    throw new AmberConfigError(
      `Amber door config file cannot be opened (must be a plain file, not a symlink): ${code}`,
    );
  }
  try {
    const st = fs.fstatSync(fd);
    if (st.size > DOOR_FILE_MAX_BYTES) {
      throw new AmberConfigError(`Amber door config file exceeds maximum size (${DOOR_FILE_MAX_BYTES} bytes)`);
    }
    let parentSt: fs.Stats;
    try {
      parentSt = fs.lstatSync(path.dirname(doorPath));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code ?? 'error';
      throw new AmberConfigError(`Amber door config parent directory cannot be inspected: ${code}`);
    }
    verifyDoorTrust(st, parentSt, getuidFn());

    const chunks: Buffer[] = [];
    let total = 0;
    const scratch = Buffer.allocUnsafe(4096);
    for (;;) {
      const n = fs.readSync(fd, scratch, 0, scratch.length, null);
      if (n === 0) {
        break;
      }
      total += n;
      if (total > DOOR_FILE_MAX_BYTES) {
        throw new AmberConfigError(`Amber door config file exceeds maximum size (${DOOR_FILE_MAX_BYTES} bytes)`);
      }
      chunks.push(Buffer.from(scratch.subarray(0, n)));
    }
    return Buffer.concat(chunks, total);
  } finally {
    fs.closeSync(fd);
  }
}

function readDoorSettings(
  env: Readonly<Record<string, string | undefined>>,
  homeDir: string | null,
): Record<string, string> {
  const doorRaw = env['AMBER_V01_DOOR'];
  let doorPath: string | null = null;
  if (doorRaw) {
    doorPath = expandHome(doorRaw, homeDir);
  } else if (homeDir) {
    doorPath = path.join(homeDir, '.amber', 'door');
  }
  if (!doorPath) {
    return {};
  }
  const raw = readDoorFileStrict(doorPath);
  if (raw === null) {
    return {};
  }
  const settings: Record<string, string> = {};
  for (const line of raw.toString('utf8').split(/\r?\n/)) {
    const stripped = line.trim();
    if (!stripped || stripped.startsWith('#')) {
      continue;
    }
    const eq = stripped.indexOf('=');
    if (eq < 0) {
      continue;
    }
    const name = stripped.slice(0, eq).trim();
    const value = stripped.slice(eq + 1).trim();
    if (DOOR_ALLOWED_KEYS.has(name) && value) {
      settings[name] = value;
    }
  }
  return settings;
}

function validateKeyWord(raw: string, source: string): Secret {
  const cleaned = raw.replace(/[ \t\r\n]+$/, '');
  if (!isAsciiGraphicWord(cleaned)) {
    throw new AmberConfigError(
      `${source} does not hold a valid API key (expected a single word of printable ASCII characters)`,
    );
  }
  return new Secret(cleaned);
}

export function missingCredentialsMessage(): string {
  return (
    'this computer is not signed in: no API key is configured and ~/.amber/key does not exist. ' +
    'Create an API key in /console and set AMBER_API_KEY, pass apiKey, or run `amber login`'
  );
}

export interface ResolveConfigOptions {
  apiKey?: string;
  siteUrl?: string;
  siteAddress?: string;
  sitePin?: string;
  passPubkeys?: string;
  env?: Readonly<Record<string, string | undefined>>;
  homeDir?: string | null;
}

export function resolveSiteConfig(opts: ResolveConfigOptions = {}): SiteConfig {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir !== undefined ? opts.homeDir : env['HOME'] || os.homedir() || null;

  const doorSettings = readDoorSettings(env, homeDir);

  const rawSiteUrl = opts.siteUrl || env['AMBER_SITE_URL'] || doorSettings['AMBER_SITE_URL'] || DEFAULT_SITE_URL;
  const siteHost = parseSiteUrl(rawSiteUrl);

  const rawSiteAddr = opts.siteAddress || env['AMBER_SITE_ADDRESS'] || doorSettings['AMBER_SITE_ADDRESS'];
  const [siteConnectHost, siteConnectPort] = rawSiteAddr
    ? parseHostPort(rawSiteAddr, 'AMBER_SITE_ADDRESS')
    : [siteHost, 443];

  const rawSitePin = opts.sitePin || env['AMBER_SITE_PIN'] || doorSettings['AMBER_SITE_PIN'];
  const sitePin = rawSitePin ? parseHex32(rawSitePin, 'AMBER_SITE_PIN') : null;

  const passPubkeys =
    opts.passPubkeys || env['AMBER_PASS_PUBKEYS'] || doorSettings['AMBER_PASS_PUBKEYS'] || PROD_PASS_PUBKEYS;

  let defaultKeyPath: string | null = null;
  if (doorSettings['AMBER_KEY_FILE']) {
    defaultKeyPath = expandHome(doorSettings['AMBER_KEY_FILE'], homeDir);
  } else if (homeDir) {
    defaultKeyPath = path.join(homeDir, '.amber', 'key');
  }

  return {
    siteHost,
    siteConnectHost,
    siteConnectPort,
    sitePin,
    passPubkeys,
    defaultKeyPath,
  };
}

/**
 * Resolves SDK credentials, site URL, and pass verification keys per client instance.
 *
 * Precedence:
 *   - API key: `apiKey` option -> `AMBER_API_KEY` -> `AMBER_KEY` ->
 *     `AMBER_KEY_FILE` (env or `~/.amber/door`) -> `~/.amber/key`
 *   - Site URL: `siteUrl` option -> `AMBER_SITE_URL` -> `~/.amber/door` -> `https://sandbox.agent.cloud`
 */
export function resolveConfig(opts: ResolveConfigOptions = {}): ClientConfig {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir !== undefined ? opts.homeDir : env['HOME'] || os.homedir() || null;

  const doorSettings = readDoorSettings(env, homeDir);
  const siteCfg = resolveSiteConfig({ ...opts, env, homeDir });

  let apiKey: Secret | null = null;
  if (opts.apiKey !== undefined) {
    apiKey = validateKeyWord(opts.apiKey, 'apiKey');
  } else if (env['AMBER_API_KEY'] !== undefined) {
    apiKey = validateKeyWord(env['AMBER_API_KEY'], 'AMBER_API_KEY');
  } else if (env['AMBER_KEY'] !== undefined) {
    apiKey = validateKeyWord(env['AMBER_KEY'], 'AMBER_KEY');
  } else if (env['AMBER_KEY_FILE'] !== undefined) {
    const keyFileRaw = env['AMBER_KEY_FILE'];
    if (!keyFileRaw) {
      throw new AmberConfigError('AMBER_KEY_FILE is set but empty');
    }
    const keyBytes = readRegularFileStrict(expandHome(keyFileRaw, homeDir), KEY_FILE_MAX_BYTES, true, 'AMBER_KEY_FILE');
    apiKey = validateKeyWord(keyBytes.toString('ascii'), 'AMBER_KEY_FILE');
  } else {
    let keyPath: string | null = null;
    let sourceName = '~/.amber/key';
    if (doorSettings['AMBER_KEY_FILE']) {
      keyPath = expandHome(doorSettings['AMBER_KEY_FILE'], homeDir);
      sourceName = 'key file';
    } else if (homeDir) {
      keyPath = path.join(homeDir, '.amber', 'key');
      sourceName = '~/.amber/key';
    }
    if (keyPath && pathEntryExists(keyPath)) {
      const keyBytes = readRegularFileStrict(keyPath, KEY_FILE_MAX_BYTES, true, sourceName);
      apiKey = validateKeyWord(keyBytes.toString('ascii'), sourceName);
    }
  }

  if (apiKey === null) {
    throw new AmberConfigError(missingCredentialsMessage());
  }

  return {
    apiKey,
    siteHost: siteCfg.siteHost,
    siteConnectHost: siteCfg.siteConnectHost,
    siteConnectPort: siteCfg.siteConnectPort,
    sitePin: siteCfg.sitePin,
    passPubkeys: siteCfg.passPubkeys,
  };
}
