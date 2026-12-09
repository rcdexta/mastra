/**
 * Connection-pooled TLS 1.3 and bound-session transport for `@amber-sandbox/sdk`.
 *
 * Matches `sdk/python/src/amber_sdk/_pool.py`:
 * 1. Site HTTPS keep-alive pool to `sandbox.agent.cloud`.
 * 2. Host Door SPKI-pinned TLS 1.3 keep-alive pool keyed by `(sname, host, port, pin, nextPin)`
 *    with per-endpoint unproven dial concurrency limit (`MAX_UNPROVEN_PER_DOOR = 6`).
 * 3. Per-sandbox placement cache + `POST /v1/sessions` bound session pool + transparent cold wake
 *    (`POST /v1/boxes/{id}/wake` with verbatim `wake_body` and `?exclude_machine=` fallback).
 */

import type { ClientConfig } from './config';
import { AmberApiError, AmberProtocolError } from './errors';
import {
  isMovedReply,
  parseJsonReply,
  SESSION_PASS_MARGIN_MS,
  SESSION_PASS_TTL_MS,
  sessionPassStaleAfterWake,
} from './helpers';
import { buildHttpRequest, httpExchange, PreSendError, TransportIoError } from './http';
import type { HttpReply } from './http';
import type { TrustedKeys } from './pass';
import { PlacementAnswer } from './pass';
import { openTls } from './tls';
import type { BufferedTlsSocket } from './tls';

const SITE_IDLE_TTL_MS = 45_000;
const DOOR_IDLE_TTL_MS = 60_000;
const BOUND_SESSION_IDLE_TTL_MS = 60_000;
const MAX_UNPROVEN_PER_DOOR = 6;

class AsyncSemaphore {
  #permits: number;
  readonly #waiters: Array<() => void> = [];

  constructor(permits: number) {
    this.#permits = permits;
  }

  async acquire(): Promise<void> {
    if (this.#permits > 0) {
      this.#permits -= 1;
      return;
    }
    await new Promise<void>(resolve => {
      this.#waiters.push(resolve);
    });
  }

  release(): void {
    const next = this.#waiters.shift();
    if (next) {
      next();
    } else {
      this.#permits += 1;
    }
  }
}

interface PooledConn {
  conn: BufferedTlsSocket;
  lastUsedMs: number;
}

export interface BoundSession {
  readonly conn: BufferedTlsSocket;
  readonly placement: PlacementAnswer;
  readonly boundAtMs: number;
  readonly expiresAt: number | null;
  readonly forkBatchLimit: number;
}

function isBoundSessionFresh(session: BoundSession, nowMs: number, nowUnix: number): boolean {
  if (nowMs - session.boundAtMs >= BOUND_SESSION_IDLE_TTL_MS) {
    return false;
  }
  const marginSecs = Math.floor(SESSION_PASS_MARGIN_MS / 1000);
  if (session.expiresAt !== null && nowUnix >= session.expiresAt - marginSecs) {
    return false;
  }
  if (nowUnix >= session.placement.exp - marginSecs) {
    return false;
  }
  return true;
}

interface CachedSandbox {
  placement: PlacementAnswer;
  sessionPass: string | null;
  sessionPassFetchedAtMs: number;
  readySessions: BoundSession[];
  generationEpoch: number;
  siteExpiresAt: string | null;
  hasSiteExpiresAt: boolean;
  leaseRev: number;
}

interface WakeSpec {
  readonly wakePass: string;
  readonly wakeBody: Buffer;
}

function isDoorReplyProven(reply: HttpReply): boolean {
  return reply.keepAlive && reply.status !== 401 && reply.status !== 403 && reply.status !== 429;
}

function parseSessionMetadata(reply: HttpReply): {
  expiresAt: number | null;
  forkBatchLimit: number;
} {
  try {
    const parsed = parseJsonReply(reply, 'the sandbox');
    const rawData = parsed['data'];
    const data =
      rawData !== null && typeof rawData === 'object' && !Array.isArray(rawData)
        ? (rawData as Record<string, unknown>)
        : parsed;
    const rawExp = data['expires_at'];
    const rawLim = data['fork_batch_limit'];
    const expiresAt = typeof rawExp === 'number' && Number.isInteger(rawExp) ? rawExp : null;
    const forkBatchLimit =
      typeof rawLim === 'number' && Number.isInteger(rawLim) && rawLim >= 1 && rawLim <= 32 ? rawLim : 0;
    return { expiresAt, forkBatchLimit };
  } catch {
    return { expiresAt: null, forkBatchLimit: 0 };
  }
}

export interface TransportOptions {
  timeoutMs: number;
  connectTimeoutMs: number;
  maxPoolSize: number;
  maxPrewarmedTotal: number;
}

export class AmberTransport {
  public readonly config: ClientConfig;
  public readonly keys: TrustedKeys;
  public readonly timeoutMs: number;
  public readonly connectTimeoutMs: number;
  public readonly maxPoolSize: number;
  public readonly maxPrewarmedTotal: number;

  #closed = false;
  readonly #sitePool: PooledConn[] = [];
  readonly #doorPools = new Map<string, PooledConn[]>();
  readonly #doorEndpointLru = new Map<string, string[]>();
  readonly #doorUnproven = new Map<string, AsyncSemaphore>();
  readonly #sandboxes = new Map<string, CachedSandbox>();
  readonly #leaseRevs = new Map<string, number>();
  readonly #pendingSiteExpires = new Map<string, [number, string | null]>();
  readonly #leaseChains = new Map<string, Promise<unknown>>();
  readonly #prewarmLru: string[] = [];

  constructor(config: ClientConfig, keys: TrustedKeys, opts: TransportOptions) {
    this.config = config;
    this.keys = keys;
    this.timeoutMs = opts.timeoutMs;
    this.connectTimeoutMs = opts.connectTimeoutMs;
    this.maxPoolSize = Math.max(1, opts.maxPoolSize);
    this.maxPrewarmedTotal = Math.max(0, opts.maxPrewarmedTotal);
  }

  close(): void {
    this.#closed = true;
    while (this.#sitePool.length > 0) {
      this.#sitePool.pop()!.conn.close();
    }
    for (const pool of this.#doorPools.values()) {
      while (pool.length > 0) {
        pool.pop()!.conn.close();
      }
    }
    this.#doorPools.clear();
    this.#doorEndpointLru.clear();
    for (const entry of this.#sandboxes.values()) {
      while (entry.readySessions.length > 0) {
        entry.readySessions.pop()!.conn.close();
      }
    }
    this.#sandboxes.clear();
    this.#prewarmLru.length = 0;
  }

  // --- Site HTTPS keep-alive pool --------------------------------------------

  async #acquireSite(): Promise<{ conn: BufferedTlsSocket; reused: boolean }> {
    const now = Date.now();
    while (this.#sitePool.length > 0) {
      const item = this.#sitePool.pop()!;
      if (now - item.lastUsedMs < SITE_IDLE_TTL_MS && item.conn.isReusable) {
        item.conn.ref();
        return { conn: item.conn, reused: true };
      }
      item.conn.close();
    }
    const conn = await openTls({
      connectHost: this.config.siteConnectHost,
      connectPort: this.config.siteConnectPort,
      sniName: this.config.siteHost,
      timeoutMs: this.connectTimeoutMs,
      pin: this.config.sitePin,
      checkSan: this.config.sitePin !== null,
      what: "Amber's site",
    });
    return { conn, reused: false };
  }

  #releaseSite(conn: BufferedTlsSocket, keepAlive: boolean): void {
    if (!keepAlive || this.#closed || !conn.isReusable) {
      conn.close();
      return;
    }
    conn.unref();
    this.#sitePool.push({ conn, lastUsedMs: Date.now() });
    while (this.#sitePool.length > this.maxPoolSize) {
      this.#sitePool.shift()!.conn.close();
    }
  }

  async siteRequest(
    method: string,
    target: string,
    body: Buffer = Buffer.alloc(0),
    opts: { idempotencyKey?: string; timeoutMs?: number } = {},
  ): Promise<HttpReply> {
    const req = buildHttpRequest({
      host: this.config.siteHost,
      method,
      target,
      body,
      authorization: `Bearer ${this.config.apiKey.reveal()}`,
      idempotencyKey: opts.idempotencyKey ?? null,
      keepAlive: true,
    });
    const effTimeout = opts.timeoutMs ?? this.timeoutMs;
    const retryStale =
      method === 'GET' ||
      method === 'HEAD' ||
      method === 'DELETE' ||
      method === 'PUT' ||
      opts.idempotencyKey !== undefined;

    for (let attempt = 0; attempt < 2; attempt++) {
      const { conn, reused } = await this.#acquireSite();
      let reply: HttpReply;
      try {
        reply = await httpExchange(conn, req, effTimeout);
      } catch (err) {
        conn.close();
        if (err instanceof PreSendError) {
          if (reused && attempt === 0) continue;
          throw new AmberApiError({
            status: 503,
            code: 'service_unreachable',
            message: "Amber's site could not be reached",
            fix: 'try again',
            retryable: true,
          });
        }
        if (err instanceof TransportIoError) {
          if (reused && retryStale && attempt === 0) continue;
          throw new AmberApiError({
            status: 503,
            code: 'service_unreachable',
            message: "Amber's site could not be reached",
            fix: 'try again',
            retryable: true,
          });
        }
        throw err;
      }
      this.#releaseSite(conn, reply.keepAlive);
      return reply;
    }

    throw new AmberApiError({
      status: 503,
      code: 'service_unreachable',
      message: "Amber's site could not be reached",
      fix: 'try again',
      retryable: true,
    });
  }

  async siteJson(
    method: string,
    target: string,
    body: Buffer = Buffer.alloc(0),
    opts: { idempotencyKey?: string; timeoutMs?: number } = {},
  ): Promise<Record<string, unknown>> {
    const reply = await this.siteRequest(method, target, body, opts);
    return parseJsonReply(reply, "Amber's site");
  }

  // --- Host Door SPKI-pinned TLS 1.3 pool ------------------------------------

  #doorUnprovenSem(endpointKey: string): AsyncSemaphore {
    let sem = this.#doorUnproven.get(endpointKey);
    if (!sem) {
      sem = new AsyncSemaphore(MAX_UNPROVEN_PER_DOOR);
      this.#doorUnproven.set(endpointKey, sem);
    }
    return sem;
  }

  #tryPopDoor(placement: PlacementAnswer): BufferedTlsSocket | null {
    const key = placement.poolKey;
    const pool = this.#doorPools.get(key);
    if (!pool) return null;
    const now = Date.now();
    let found: BufferedTlsSocket | null = null;
    while (pool.length > 0) {
      const item = pool.pop()!;
      if (now - item.lastUsedMs < DOOR_IDLE_TTL_MS && item.conn.isReusable) {
        item.conn.ref();
        found = item.conn;
        break;
      }
      item.conn.close();
    }
    if (pool.length === 0) {
      this.#doorPools.delete(key);
    }
    return found;
  }

  async #acquireDoor(placement: PlacementAnswer): Promise<{
    conn: BufferedTlsSocket;
    reused: boolean;
    sem: AsyncSemaphore | null;
  }> {
    const existing = this.#tryPopDoor(placement);
    if (existing) {
      return { conn: existing, reused: true, sem: null };
    }
    const sem = this.#doorUnprovenSem(placement.endpointKey);
    await sem.acquire();
    const afterWait = this.#tryPopDoor(placement);
    if (afterWait) {
      sem.release();
      return { conn: afterWait, reused: true, sem: null };
    }
    try {
      const conn = await openTls({
        connectHost: placement.host,
        connectPort: placement.port,
        sniName: placement.sname,
        timeoutMs: this.connectTimeoutMs,
        pin: placement.pin,
        nextPin: placement.nextPin,
        checkSan: false,
        what: 'the sandbox',
      });
      return { conn, reused: false, sem };
    } catch (err) {
      sem.release();
      throw err;
    }
  }

  #releaseDoor(placement: PlacementAnswer, conn: BufferedTlsSocket, keepAlive: boolean): void {
    if (!keepAlive || this.#closed || !conn.isReusable) {
      conn.close();
      return;
    }
    const key = placement.poolKey;
    const ep = placement.endpointKey;
    let pool = this.#doorPools.get(key);
    if (!pool) {
      pool = [];
      this.#doorPools.set(key, pool);
    }
    conn.unref();
    pool.push({ conn, lastUsedMs: Date.now() });

    let epLru = this.#doorEndpointLru.get(ep);
    if (!epLru) {
      epLru = [];
      this.#doorEndpointLru.set(ep, epLru);
    }
    epLru.push(key);

    while (pool.length > this.maxPoolSize) {
      pool.shift()!.conn.close();
    }

    let totalEp = 0;
    for (const [k, p] of this.#doorPools.entries()) {
      const parts = k.split('|');
      if (`${parts[1]}|${parts[2]}` === ep) {
        totalEp += p.length;
      }
    }
    while (totalEp > this.maxPoolSize && epLru.length > 0) {
      const victimKey = epLru.shift()!;
      const victimPool = this.#doorPools.get(victimKey);
      if (victimPool && victimPool.length > 0) {
        victimPool.shift()!.conn.close();
        totalEp -= 1;
        if (victimPool.length === 0) {
          this.#doorPools.delete(victimKey);
        }
      }
    }
  }

  async hostPassRequest(
    placement: PlacementAnswer,
    passToken: string,
    method: string,
    target: string,
    body: Buffer = Buffer.alloc(0),
    opts: { idempotencyKey?: string; timeoutMs?: number } = {},
  ): Promise<HttpReply> {
    const req = buildHttpRequest({
      host: placement.sname,
      method,
      target,
      body,
      authorization: `AmberPass ${passToken}`,
      idempotencyKey: opts.idempotencyKey ?? null,
      keepAlive: true,
    });
    const effTimeout = opts.timeoutMs ?? this.timeoutMs;
    const retryAmbiguous = method === 'DELETE' || opts.idempotencyKey !== undefined;

    for (let attempt = 0; attempt < 2; attempt++) {
      const { conn, reused, sem } = await this.#acquireDoor(placement);
      try {
        let reply: HttpReply;
        try {
          reply = await httpExchange(conn, req, effTimeout);
        } catch (err) {
          conn.close();
          if (err instanceof PreSendError) {
            if (reused && attempt === 0) continue;
            throw new AmberApiError({
              status: 503,
              code: 'service_unreachable',
              message: 'the sandbox could not be reached',
              fix: 'try again',
              retryable: true,
            });
          }
          if (err instanceof TransportIoError) {
            if (reused && retryAmbiguous && attempt === 0) continue;
            throw new AmberApiError({
              status: 503,
              code: 'service_unreachable',
              message: 'the sandbox could not be reached',
              fix: 'try again',
              retryable: retryAmbiguous,
            });
          }
          throw err;
        }
        this.#releaseDoor(placement, conn, isDoorReplyProven(reply));
        return reply;
      } finally {
        if (sem) sem.release();
      }
    }

    throw new AmberApiError({
      status: 503,
      code: 'service_unreachable',
      message: 'the sandbox could not be reached',
      fix: 'try again',
      retryable: true,
    });
  }

  // --- Per-sandbox placement cache & session-bound socket pool ---------------

  leaseRevision(sandboxId: string): number {
    return this.#leaseRevs.get(sandboxId) ?? 0;
  }

  /** Serializes concurrent lease updates for the same sandbox ID. */
  async withLeaseWriteLock<T>(sandboxId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.#leaseChains.get(sandboxId) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(fn);
    this.#leaseChains.set(sandboxId, next);
    try {
      return await next;
    } finally {
      if (this.#leaseChains.get(sandboxId) === next) {
        this.#leaseChains.delete(sandboxId);
      }
    }
  }

  cachePlacement(
    sandboxId: string,
    placement: PlacementAnswer,
    opts: {
      sessionPass?: string | null;
      fetchedAtMs?: number;
      hasExpiresAt?: boolean;
      expiresAt?: string | null;
      expectedLeaseRev?: number;
    } = {},
  ): void {
    if (this.#closed) return;
    const now = opts.fetchedAtMs ?? Date.now();
    const currentRev = this.#leaseRevs.get(sandboxId) ?? 0;
    const acceptExpires =
      Boolean(opts.hasExpiresAt) && (opts.expectedLeaseRev === undefined || opts.expectedLeaseRev === currentRev);

    const existing = this.#sandboxes.get(sandboxId);
    if (existing && (existing.placement.gen !== placement.gen || existing.placement.poolKey !== placement.poolKey)) {
      while (existing.readySessions.length > 0) {
        existing.readySessions.pop()!.conn.close();
      }
      existing.generationEpoch += 1;
      existing.placement = placement;
      existing.sessionPass = opts.sessionPass ?? null;
      existing.sessionPassFetchedAtMs = opts.sessionPass ? now : 0;
      if (acceptExpires) {
        existing.siteExpiresAt = opts.expiresAt ?? null;
        existing.hasSiteExpiresAt = true;
        existing.leaseRev = currentRev;
      }
    } else if (existing) {
      existing.placement = placement;
      if (opts.sessionPass !== undefined && opts.sessionPass !== null) {
        existing.sessionPass = opts.sessionPass;
        existing.sessionPassFetchedAtMs = now;
      }
      if (acceptExpires) {
        existing.siteExpiresAt = opts.expiresAt ?? null;
        existing.hasSiteExpiresAt = true;
        existing.leaseRev = currentRev;
      }
    } else {
      const pending = this.#pendingSiteExpires.get(sandboxId);
      if (pending) this.#pendingSiteExpires.delete(sandboxId);
      let siteExp: string | null = null;
      let hasExp = false;
      let rev = currentRev;
      if (acceptExpires) {
        siteExp = opts.expiresAt ?? null;
        hasExp = true;
      } else if (pending) {
        rev = pending[0];
        siteExp = pending[1];
        hasExp = true;
      }
      this.#sandboxes.set(sandboxId, {
        placement,
        sessionPass: opts.sessionPass ?? null,
        sessionPassFetchedAtMs: opts.sessionPass ? now : 0,
        readySessions: [],
        generationEpoch: 0,
        siteExpiresAt: siteExp,
        hasSiteExpiresAt: hasExp,
        leaseRev: rev,
      });
    }
  }

  updateSiteExpiresAt(sandboxId: string, expiresAt: string | null): void {
    if (this.#closed) return;
    const rev = (this.#leaseRevs.get(sandboxId) ?? 0) + 1;
    this.#leaseRevs.set(sandboxId, rev);
    const entry = this.#sandboxes.get(sandboxId);
    if (entry) {
      entry.siteExpiresAt = expiresAt;
      entry.hasSiteExpiresAt = true;
      entry.leaseRev = rev;
      this.#pendingSiteExpires.delete(sandboxId);
    } else {
      this.#pendingSiteExpires.set(sandboxId, [rev, expiresAt]);
    }
  }

  cachedSiteExpiresAt(sandboxId: string): { known: boolean; expiresAt: string | null } {
    const entry = this.#sandboxes.get(sandboxId);
    if (entry && entry.hasSiteExpiresAt) {
      return { known: true, expiresAt: entry.siteExpiresAt };
    }
    const pending = this.#pendingSiteExpires.get(sandboxId);
    if (pending) {
      return { known: true, expiresAt: pending[1] };
    }
    return { known: false, expiresAt: null };
  }

  evictSandbox(sandboxId: string, forgetLease = false): void {
    const entry = this.#sandboxes.get(sandboxId);
    if (entry) {
      this.#sandboxes.delete(sandboxId);
      entry.generationEpoch += 1;
      while (entry.readySessions.length > 0) {
        entry.readySessions.pop()!.conn.close();
      }
    }
    if (forgetLease) {
      this.#leaseRevs.delete(sandboxId);
      this.#pendingSiteExpires.delete(sandboxId);
      this.#leaseChains.delete(sandboxId);
    }
  }

  #totalReadySessions(): number {
    let total = 0;
    for (const e of this.#sandboxes.values()) {
      total += e.readySessions.length;
    }
    return total;
  }

  releaseBoundSession(sandboxId: string, session: BoundSession, keepAlive: boolean): void {
    const nowMs = Date.now();
    const nowUnix = Math.floor(nowMs / 1000);
    if (!keepAlive || this.#closed || !session.conn.isReusable || !isBoundSessionFresh(session, nowMs, nowUnix)) {
      session.conn.close();
      return;
    }
    let entry = this.#sandboxes.get(sandboxId);
    if (!entry) {
      entry = {
        placement: session.placement,
        sessionPass: null,
        sessionPassFetchedAtMs: 0,
        readySessions: [],
        generationEpoch: 0,
        siteExpiresAt: null,
        hasSiteExpiresAt: false,
        leaseRev: this.leaseRevision(sandboxId),
      };
      this.#sandboxes.set(sandboxId, entry);
    }
    if (entry.placement.gen !== session.placement.gen) {
      session.conn.close();
      return;
    }
    session.conn.unref();
    entry.readySessions.push(session);
    this.#prewarmLru.push(sandboxId);
    const cap = Math.max(1, this.maxPrewarmedTotal);
    while (this.#totalReadySessions() > cap && this.#prewarmLru.length > 0) {
      const victimId = this.#prewarmLru.shift()!;
      const victim = this.#sandboxes.get(victimId);
      if (victim && victim.readySessions.length > 0) {
        victim.readySessions.shift()!.conn.close();
      }
    }
  }

  async fetchPlacementAndSession(
    sandboxId: string,
    opts: { excludeMachines?: string[]; timeoutMs?: number } = {},
  ): Promise<{
    placement: PlacementAnswer;
    sessionPass: string;
    wakeSpec: WakeSpec | null;
    fetchedAtMs: number;
  }> {
    let target = `/api/v1/sandboxes/${sandboxId}`;
    if (opts.excludeMachines && opts.excludeMachines.length > 0) {
      target = `${target}?exclude_machine=${opts.excludeMachines.join(',')}`;
    }

    let startRev = this.leaseRevision(sandboxId);
    let fetchedAtMs = Date.now();
    let val: Record<string, unknown> = {};

    for (let siteTry = 0; siteTry < 2; siteTry++) {
      startRev = this.leaseRevision(sandboxId);
      fetchedAtMs = Date.now();
      const reply = await this.siteRequest('GET', target, Buffer.alloc(0), {
        timeoutMs: opts.timeoutMs,
      });
      if ((reply.status === 500 || reply.status === 502 || reply.status === 504) && siteTry === 0) {
        await new Promise(r => setTimeout(r, 50));
        continue;
      }
      val = parseJsonReply(reply, "Amber's site");
      break;
    }

    const pTok = val['placement_token'];
    const sPass = val['session_pass'];
    if (typeof pTok !== 'string' || pTok.length === 0) {
      throw new AmberProtocolError("Amber's site returned no placement token");
    }
    if (typeof sPass !== 'string' || sPass.length === 0) {
      throw new AmberProtocolError("Amber's site returned no session pass");
    }

    let wakeSpec: WakeSpec | null = null;
    const wakePass = val['wake_pass'];
    if (typeof wakePass === 'string' && wakePass.length > 0) {
      const wakeBody = val['wake_body'];
      if (typeof wakeBody !== 'string' || wakeBody.length === 0) {
        throw new AmberProtocolError("Amber's site returned a wake pass without its signed wake_body");
      }
      wakeSpec = { wakePass, wakeBody: Buffer.from(wakeBody, 'utf8') };
    }

    const placement = PlacementAnswer.verifyB64(pTok, sandboxId, Math.floor(Date.now() / 1000), this.keys);

    const sbObj = val['sandbox'];
    const hasSb = sbObj !== null && typeof sbObj === 'object' && !Array.isArray(sbObj);
    const rawExp = hasSb ? (sbObj as Record<string, unknown>)['expires_at'] : undefined;

    this.cachePlacement(sandboxId, placement, {
      sessionPass: null,
      fetchedAtMs,
      hasExpiresAt: hasSb,
      expiresAt: typeof rawExp === 'string' ? rawExp : null,
      expectedLeaseRev: startRev,
    });

    return { placement, sessionPass: sPass, wakeSpec, fetchedAtMs };
  }

  async #exchangeSession(
    placement: PlacementAnswer,
    sessionPass: string,
    timeoutMs: number,
  ): Promise<{ bound: BoundSession | null; reply: HttpReply }> {
    const req = buildHttpRequest({
      host: placement.sname,
      method: 'POST',
      target: '/v1/sessions',
      body: Buffer.alloc(0),
      authorization: `AmberPass ${sessionPass}`,
      keepAlive: true,
    });

    for (let attempt = 0; attempt < 2; attempt++) {
      const { conn, reused, sem } = await this.#acquireDoor(placement);
      try {
        let reply: HttpReply;
        try {
          reply = await httpExchange(conn, req, timeoutMs);
        } catch (err) {
          conn.close();
          if (err instanceof PreSendError || err instanceof TransportIoError) {
            if (reused && attempt === 0) continue;
            throw new AmberApiError({
              status: 503,
              code: 'service_unreachable',
              message: 'the sandbox could not be reached',
              fix: 'try again',
              retryable: true,
            });
          }
          throw err;
        }
        if (reply.status === 201) {
          const { expiresAt, forkBatchLimit } = parseSessionMetadata(reply);
          return {
            bound: {
              conn,
              placement,
              boundAtMs: Date.now(),
              expiresAt,
              forkBatchLimit,
            },
            reply,
          };
        }
        this.#releaseDoor(placement, conn, isDoorReplyProven(reply));
        return { bound: null, reply };
      } finally {
        if (sem) sem.release();
      }
    }

    throw new AmberApiError({
      status: 503,
      code: 'service_unreachable',
      message: 'the sandbox could not be reached',
      fix: 'try again',
      retryable: true,
    });
  }

  #popUnusedSessionPass(
    sandboxId: string,
    nowMs: number,
    nowUnix: number,
  ): { placement: PlacementAnswer; sessionPass: string } | null {
    const entry = this.#sandboxes.get(sandboxId);
    if (!entry || entry.sessionPass === null) return null;
    const marginSecs = Math.floor(SESSION_PASS_MARGIN_MS / 1000);
    if (
      nowMs - entry.sessionPassFetchedAtMs >= SESSION_PASS_TTL_MS - SESSION_PASS_MARGIN_MS ||
      nowUnix >= entry.placement.exp - marginSecs
    ) {
      entry.sessionPass = null;
      return null;
    }
    const tok = entry.sessionPass;
    entry.sessionPass = null;
    return { placement: entry.placement, sessionPass: tok };
  }

  async #openNewBoundSession(sandboxId: string, timeoutMs: number): Promise<BoundSession> {
    const excluded: string[] = [];

    for (let attempt = 0; attempt < 4; attempt++) {
      let usedCache = false;
      let placement: PlacementAnswer;
      let sessionPass: string;
      let wakeSpec: WakeSpec | null = null;
      let fetchedAtMs = Date.now();

      const cached =
        attempt === 0 ? this.#popUnusedSessionPass(sandboxId, Date.now(), Math.floor(Date.now() / 1000)) : null;

      if (cached) {
        placement = cached.placement;
        sessionPass = cached.sessionPass;
        usedCache = true;
      } else {
        const fetched = await this.fetchPlacementAndSession(sandboxId, {
          excludeMachines: excluded,
          timeoutMs,
        });
        placement = fetched.placement;
        sessionPass = fetched.sessionPass;
        wakeSpec = fetched.wakeSpec;
        fetchedAtMs = fetched.fetchedAtMs;
      }

      if (wakeSpec !== null) {
        const wakeReply = await this.hostPassRequest(
          placement,
          wakeSpec.wakePass,
          'POST',
          `/v1/boxes/${sandboxId}/wake`,
          wakeSpec.wakeBody,
          { timeoutMs: Math.max(timeoutMs, 600_000) },
        );
        if (wakeReply.status === 503 && attempt < 3) {
          this.evictSandbox(sandboxId);
          excluded.push(placement.mid);
          continue;
        }
        if (wakeReply.status >= 300) {
          throw AmberApiError.fromHttp(wakeReply.status, wakeReply.body);
        }
        if (sessionPassStaleAfterWake(fetchedAtMs, Date.now())) {
          this.evictSandbox(sandboxId);
          const refreshed = await this.fetchPlacementAndSession(sandboxId, {
            timeoutMs,
          });
          placement = refreshed.placement;
          sessionPass = refreshed.sessionPass;
        }
      }

      let bound: BoundSession | null;
      let reply: HttpReply;
      try {
        const exchanged = await this.#exchangeSession(placement, sessionPass, timeoutMs);
        bound = exchanged.bound;
        reply = exchanged.reply;
      } catch (err) {
        if (err instanceof AmberApiError && attempt === 0 && usedCache) {
          this.evictSandbox(sandboxId);
          continue;
        }
        throw err;
      }

      if (bound !== null) {
        return bound;
      }

      const shouldRetry =
        (attempt === 0 && (isMovedReply(reply) || (usedCache && reply.status === 401))) ||
        (wakeSpec !== null && reply.status === 401 && attempt < 3);
      if (shouldRetry) {
        this.evictSandbox(sandboxId);
        continue;
      }
      throw AmberApiError.fromHttp(reply.status, reply.body);
    }

    throw new AmberApiError({
      status: 503,
      code: 'service_unreachable',
      message: 'the sandbox moved while connecting',
      fix: 'try again',
      retryable: true,
    });
  }

  /**
   * Acquires a `POST /v1/sessions`-bound TLS 1.3 socket for `sandboxId`.
   * Returns `{ session, fromCache }` where `fromCache=true` allows one safe refresh on stale 401/409 moved.
   */
  async acquireBoundSession(
    sandboxId: string,
    timeoutMs: number = this.timeoutMs,
  ): Promise<{ session: BoundSession; fromCache: boolean }> {
    const nowMs = Date.now();
    const nowUnix = Math.floor(nowMs / 1000);
    const entry = this.#sandboxes.get(sandboxId);
    if (entry) {
      while (entry.readySessions.length > 0) {
        const cand = entry.readySessions.shift()!;
        if (isBoundSessionFresh(cand, nowMs, nowUnix) && cand.conn.isReusable) {
          cand.conn.ref();
          return { session: cand, fromCache: true };
        }
        cand.conn.close();
      }
    }
    const session = await this.#openNewBoundSession(sandboxId, timeoutMs);
    return { session, fromCache: false };
  }
}
