/**
 * Shared protocol helpers for `@amber-sandbox/sdk`.
 *
 * Matches `sdk/python/src/amber_sdk/_helpers.py`.
 */

import {
  normalizeSize,
  templateForSize,
  validateAllowHosts,
  validateBoxName,
  validateBoxUser,
  validateLabels,
  validatePerson,
  validateRemotePath,
  validateTemplateName,
  validateTtlSeconds,
} from './config';
import { AmberApiError, AmberConfigError, AmberCopyMismatchError, AmberError, AmberProtocolError } from './errors';
import type { HttpReply } from './http';
import { ExecResult } from './models';
import type { CopyResult, CreateSandboxOptions, ExecOptions, ForkOptions, LeaseInfo, SandboxInfo } from './models';
import type { PlacementAnswer } from './pass';

export const SESSION_PASS_TTL_MS = 300_000;
export const SESSION_PASS_MARGIN_MS = 15_000;
export const FORK_BATCH_MOST = 32;
export const HOST_FORK_BATCH_READY_TIMEOUT_MOST_MS = 60_000;

export function sessionPassStaleAfterWake(fetchedAtMs: number, nowAfterWakeMs: number): boolean {
  return nowAfterWakeMs - fetchedAtMs >= SESSION_PASS_TTL_MS - SESSION_PASS_MARGIN_MS;
}

export function parseJsonReply(reply: HttpReply, source: string): Record<string, unknown> {
  if (reply.status >= 300) {
    throw AmberApiError.fromHttp(reply.status, reply.body);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(reply.body.toString('utf8'));
  } catch {
    throw new AmberProtocolError(`${source} returned an invalid JSON reply`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AmberProtocolError(`${source} returned a non-object JSON reply`);
  }
  return parsed as Record<string, unknown>;
}

export function parseHostData(reply: HttpReply): Record<string, unknown> {
  const parsed = parseJsonReply(reply, 'the sandbox');
  const data = parsed['data'];
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    throw new AmberProtocolError("the sandbox's reply has no data object");
  }
  return data as Record<string, unknown>;
}

export function isMovedReply(reply: HttpReply): boolean {
  if (reply.status !== 409) return false;
  try {
    const parsed = JSON.parse(reply.body.toString('utf8')) as Record<string, unknown>;
    const err = parsed['error'];
    return (
      err !== null &&
      typeof err === 'object' &&
      !Array.isArray(err) &&
      (err as Record<string, unknown>)['code'] === 'moved'
    );
  } catch {
    return false;
  }
}

export function normalizeCmd(cmd: string | readonly string[]): string[] {
  if (typeof cmd === 'string') {
    if (cmd.length === 0) {
      throw new AmberConfigError('command string must not be empty');
    }
    return ['sh', '-c', cmd];
  }
  if (!Array.isArray(cmd) || cmd.length === 0 || !cmd.every(p => typeof p === 'string')) {
    throw new AmberConfigError('cmd must be a non-empty string or array of strings');
  }
  return [...cmd];
}

export function buildExecBody(
  cmd: string | readonly string[],
  opts: Pick<ExecOptions, 'cwd' | 'env' | 'user' | 'timeoutMs'> & {
    detach?: boolean;
  } = {},
): Buffer {
  const body: Record<string, unknown> = { argv: normalizeCmd(cmd) };
  if (opts.cwd !== undefined) {
    body['cwd'] = validateRemotePath(opts.cwd);
  }
  if (opts.env !== undefined) {
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(opts.env)) {
      if (typeof v !== 'string') {
        throw new AmberConfigError('env keys and values must be strings');
      }
      cleanEnv[k] = v;
    }
    body['env'] = cleanEnv;
  }
  if (opts.user !== undefined) {
    body['user'] = validateBoxUser(opts.user);
  }
  if (opts.timeoutMs !== undefined) {
    if (typeof opts.timeoutMs !== 'number' || !Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0) {
      throw new AmberConfigError('timeoutMs must be a positive finite number');
    }
    body['timeout_ms'] = Math.max(1, Math.floor(opts.timeoutMs));
  }
  if (opts.detach) {
    body['detach'] = true;
  }
  return Buffer.from(JSON.stringify(body), 'utf8');
}

export function parseExecEnd(
  end: Record<string, unknown>,
  stdout: Buffer = Buffer.alloc(0),
  stderr: Buffer = Buffer.alloc(0),
): ExecResult {
  const err = AmberApiError.fromEndFrame(end);
  if (err !== null) {
    throw err;
  }
  const timedOut = end['timed_out'] === true;
  const rawExit = end['exit_code'];
  const exitCode = typeof rawExit === 'number' && Number.isInteger(rawExit) ? rawExit : null;
  const rawSig = end['signal'];
  const signal = typeof rawSig === 'number' && Number.isInteger(rawSig) ? rawSig : null;
  if (!timedOut && exitCode === null && signal === null) {
    throw new AmberProtocolError("the sandbox's End frame gave neither an exit code nor a signal");
  }
  const rawDur = end['duration_ms'];
  const durationMs = typeof rawDur === 'number' && Number.isFinite(rawDur) ? rawDur : null;
  const rawBill = end['bill'];
  const bill =
    rawBill !== null && typeof rawBill === 'object' && !Array.isArray(rawBill)
      ? (rawBill as Record<string, unknown>)
      : null;
  const runId = typeof end['run'] === 'string' ? end['run'] : null;
  const stopped = typeof end['stopped'] === 'boolean' ? end['stopped'] : null;
  const rawDropped = end['dropped_bytes'];
  const droppedBytes = typeof rawDropped === 'number' && Number.isInteger(rawDropped) ? rawDropped : null;

  return new ExecResult({
    exitCode,
    stdout,
    stderr,
    signal,
    timedOut,
    durationMs,
    bill,
    runId,
    stopped,
    droppedBytes,
  });
}

export function parseCopyEnd(
  end: Record<string, unknown>,
  remotePath: string,
  expectedSize: number,
  expectedSha256: string,
): CopyResult {
  const err = AmberApiError.fromEndFrame(end);
  if (err !== null) {
    throw err;
  }
  const theirSize = end['size'];
  const theirSha = end['sha256'];
  if (
    typeof theirSize !== 'number' ||
    !Number.isInteger(theirSize) ||
    typeof theirSha !== 'string' ||
    theirSize !== expectedSize ||
    theirSha !== expectedSha256
  ) {
    throw new AmberCopyMismatchError(
      `copy integrity mismatch for ${remotePath}: sandbox reported size=${JSON.stringify(
        theirSize,
      )}, client counted size=${expectedSize}`,
    );
  }
  const rawBill = end['bill'];
  const bill =
    rawBill !== null && typeof rawBill === 'object' && !Array.isArray(rawBill)
      ? (rawBill as Record<string, unknown>)
      : null;
  return { path: remotePath, size: expectedSize, sha256: expectedSha256, bill };
}

export function siteListTarget(labels?: Record<string, string>): string {
  if (!labels || Object.keys(labels).length === 0) {
    return '/api/v1/sandboxes';
  }
  const validated = validateLabels(labels);
  const params = Object.entries(validated)
    .map(([k, v]) => `label=${k}=${v}`)
    .join('&');
  return `/api/v1/sandboxes?${params}`;
}

export function filterListedBoxes(
  boxes: unknown[],
  opts: { labels?: Record<string, string>; name?: string } = {},
): Record<string, unknown>[] {
  const wantedLabels = opts.labels && Object.keys(opts.labels).length > 0 ? validateLabels(opts.labels) : null;
  if (opts.name !== undefined) {
    validateBoxName(opts.name);
  }
  const out: Record<string, unknown>[] = [];
  for (const item of boxes) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      continue;
    }
    const obj = item as Record<string, unknown>;
    if (wantedLabels) {
      const held = obj['labels'];
      if (held === null || typeof held !== 'object' || Array.isArray(held)) {
        continue;
      }
      const heldRec = held as Record<string, unknown>;
      if (Object.entries(wantedLabels).some(([k, v]) => heldRec[k] !== v)) {
        continue;
      }
    }
    if (opts.name !== undefined && obj['name'] !== opts.name) {
      continue;
    }
    out.push(obj);
  }
  return out;
}

export function buildCreateBodies(opts: CreateSandboxOptions & { effectiveTtl: number | null }): {
  sizeCode: string;
  siteBody: Buffer;
  hostBody: Buffer;
} {
  const sizeCode = normalizeSize(opts.size ?? 'mu');
  const validTtl = validateTtlSeconds(opts.effectiveTtl);

  const sitePayload: Record<string, unknown> = { size: sizeCode };
  if (validTtl !== null) {
    sitePayload['ttl_seconds'] = validTtl;
  }

  const hostPayload: Record<string, unknown> = {
    template: opts.template !== undefined ? validateTemplateName(opts.template) : templateForSize(sizeCode),
  };

  if (opts.name !== undefined) {
    const validName = validateBoxName(opts.name);
    sitePayload['name'] = validName;
    hostPayload['name'] = validName;
  }
  if (opts.labels !== undefined) {
    const validLabels = validateLabels(opts.labels);
    sitePayload['labels'] = validLabels;
    hostPayload['labels'] = validLabels;
  }
  if (opts.network !== undefined) {
    if (opts.network !== 'none' && opts.network !== 'trusted' && opts.network !== 'public') {
      throw new AmberConfigError('network must be "none", "trusted", or "public" when specified');
    }
    hostPayload['network'] = opts.network;
  }
  const validAllowHosts = validateAllowHosts(opts.allowHosts, opts.network);
  if (validAllowHosts.length > 0) {
    hostPayload['allow_hosts'] = validAllowHosts;
  }
  if (opts.readyTimeoutMs !== undefined) {
    if (
      typeof opts.readyTimeoutMs !== 'number' ||
      !Number.isInteger(opts.readyTimeoutMs) ||
      opts.readyTimeoutMs < 1 ||
      opts.readyTimeoutMs > 300_000
    ) {
      throw new AmberConfigError('readyTimeoutMs must be an integer in 1..300000');
    }
    hostPayload['ready_timeout_ms'] = opts.readyTimeoutMs;
  }
  if (opts.person !== undefined) {
    hostPayload['person'] = validatePerson(opts.person);
  }

  return {
    sizeCode,
    siteBody: Buffer.from(JSON.stringify(sitePayload), 'utf8'),
    hostBody: Buffer.from(JSON.stringify(hostPayload), 'utf8'),
  };
}

export function buildForkBodies(opts: ForkOptions & { hasTtl?: boolean }): {
  siteBody: Buffer;
  hostPayload: Record<string, unknown>;
} {
  const sitePayload: Record<string, unknown> = {};
  const hostPayload: Record<string, unknown> = {};

  if (opts.hasTtl) {
    sitePayload['ttl_seconds'] = validateTtlSeconds(opts.ttlSeconds);
  }
  if (opts.size !== undefined) {
    sitePayload['size'] = normalizeSize(opts.size);
  }
  if (opts.name !== undefined) {
    const validName = validateBoxName(opts.name);
    sitePayload['name'] = validName;
    hostPayload['name'] = validName;
  }
  if (opts.labels !== undefined) {
    const validLabels = validateLabels(opts.labels);
    sitePayload['labels'] = validLabels;
    hostPayload['labels'] = validLabels;
  }
  if (opts.readyTimeoutMs !== undefined) {
    if (
      typeof opts.readyTimeoutMs !== 'number' ||
      !Number.isInteger(opts.readyTimeoutMs) ||
      opts.readyTimeoutMs < 1 ||
      opts.readyTimeoutMs > 300_000
    ) {
      throw new AmberConfigError('readyTimeoutMs must be an integer in 1..300000');
    }
    hostPayload['ready_timeout_ms'] = opts.readyTimeoutMs;
  }

  return {
    siteBody: Buffer.from(JSON.stringify(sitePayload), 'utf8'),
    hostPayload,
  };
}

export interface ForkReservation {
  readonly childId: string;
  readonly placement: PlacementAnswer;
  readonly forkPass: string | null;
  readonly sessionPass: string | null;
  readonly placed: Record<string, unknown>;
}

export function forkBatchTakes(n: number, namePrefix?: string): boolean {
  if (n > FORK_BATCH_MOST) return false;
  if (namePrefix === undefined) return true;
  try {
    return namePrefix === namePrefix.trim() && validateBoxName(namePrefix) === namePrefix;
  } catch {
    return false;
  }
}

export function buildForkBatchBody(
  n: number,
  opts: {
    size?: string;
    namePrefix?: string;
    labels?: Record<string, string>;
    hasTtl?: boolean;
    ttlSeconds?: number | null;
  },
): Buffer {
  const payload: Record<string, unknown> = { count: n };
  if (opts.hasTtl) {
    payload['ttl_seconds'] = validateTtlSeconds(opts.ttlSeconds);
  }
  if (opts.size !== undefined) {
    payload['size'] = normalizeSize(opts.size);
  }
  if (opts.namePrefix !== undefined) {
    validateBoxName(`${opts.namePrefix}-${n - 1}`);
    payload['name'] = validateBoxName(opts.namePrefix);
  }
  if (opts.labels !== undefined) {
    payload['labels'] = validateLabels(opts.labels);
  }
  return Buffer.from(JSON.stringify(payload), 'utf8');
}

function hostForkOptions(
  hostPayload: Record<string, unknown>,
  siteReply: Record<string, unknown>,
): Record<string, unknown> {
  const body: Record<string, unknown> = { ...hostPayload };
  const sb = siteReply['sandbox'];
  if (sb !== null && typeof sb === 'object' && !Array.isArray(sb)) {
    const sbLabels = (sb as Record<string, unknown>)['labels'];
    if (sbLabels !== null && typeof sbLabels === 'object' && !Array.isArray(sbLabels)) {
      body['labels'] = sbLabels;
    }
  }
  return body;
}

export function finalizeHostForkBody(hostPayload: Record<string, unknown>, siteReply: Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify(hostForkOptions(hostPayload, siteReply)), 'utf8');
}

export function hostForkBatchBody(forks: readonly ForkReservation[], options: Record<string, unknown>): Buffer {
  const children = forks.map(child => ({
    fork_pass: child.forkPass,
    options: hostForkOptions(options, child.placed),
  }));
  return Buffer.from(JSON.stringify({ forks: children }), 'utf8');
}

export function parseHostForkBatch(
  reply: HttpReply,
  forks: readonly ForkReservation[],
): Array<Record<string, unknown> | AmberApiError> {
  const rows = parseHostData(reply)['forks'];
  if (!Array.isArray(rows) || rows.length !== forks.length) {
    throw new AmberProtocolError('the host did not return one result for each fork');
  }
  const result: Array<Record<string, unknown> | AmberApiError> = [];
  for (let i = 0; i < forks.length; i++) {
    const child = forks[i]!;
    const row = rows[i];
    if (row === null || typeof row !== 'object' || Array.isArray(row)) {
      throw new AmberProtocolError('the host returned an unexpected fork ID');
    }
    const rowObj = row as Record<string, unknown>;
    if (rowObj['id'] !== child.childId) {
      throw new AmberProtocolError('the host returned an unexpected fork ID');
    }
    const status = rowObj['status'];
    const data = rowObj['data'];
    const error = rowObj['error'];
    if (
      (status === 200 || status === 201) &&
      data !== null &&
      typeof data === 'object' &&
      !Array.isArray(data) &&
      (data as Record<string, unknown>)['id'] === child.childId
    ) {
      result.push(data as Record<string, unknown>);
    } else if (
      typeof status === 'number' &&
      Number.isInteger(status) &&
      status >= 400 &&
      status <= 599 &&
      error !== null &&
      typeof error === 'object' &&
      !Array.isArray(error)
    ) {
      result.push(AmberApiError.fromHttp(status, Buffer.from(JSON.stringify({ error }), 'utf8')));
    } else {
      throw new AmberProtocolError('the host returned an invalid fork result');
    }
  }
  return result;
}

export function unconfirmedForkCleanup(childIds: readonly string[]): AmberError {
  const err = new AmberError('the fork batch cleanup could not be confirmed');
  err.unresolvedChildIds = [...childIds];
  return err;
}

export function buildLeaseBody(ttlSeconds: number | null): Buffer {
  const validTtl = validateTtlSeconds(ttlSeconds);
  return Buffer.from(JSON.stringify({ ttl_seconds: validTtl }), 'utf8');
}

export function parseLeaseReply(data: Record<string, unknown>, expectedBoxId: string): LeaseInfo {
  const rawId = data['id'];
  if (typeof rawId === 'string' && rawId !== expectedBoxId) {
    throw new AmberProtocolError("Amber's site returned an unexpected sandbox ID for lease update");
  }
  let rawExp: unknown = data['expires_at'];
  if (rawExp === undefined || rawExp === null) {
    rawExp = data['delete_at'] ?? null;
  }
  if (rawExp !== null && typeof rawExp !== 'string') {
    throw new AmberProtocolError("Amber's site returned an invalid expires_at value");
  }
  const rawTtl = data['ttl_seconds'] ?? null;
  if (rawTtl !== null && (typeof rawTtl !== 'number' || !Number.isInteger(rawTtl))) {
    throw new AmberProtocolError("Amber's site returned an invalid ttl_seconds value");
  }
  return {
    id: expectedBoxId,
    expiresAt: rawExp as string | null,
    ttlSeconds: rawTtl as number | null,
    raw: { ...data },
  };
}

export function withUpdatedExpiresAt(info: SandboxInfo, expiresAt: string | null): SandboxInfo {
  const raw = { ...info.raw };
  if (expiresAt === null) {
    delete raw['expires_at'];
  } else {
    raw['expires_at'] = expiresAt;
  }
  return { ...info, expiresAt, raw };
}
