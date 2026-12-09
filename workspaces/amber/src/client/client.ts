/**
 * `AmberClient` and `Sandbox` classes for `@amber-sandbox/sdk`.
 *
 * Mirrors `sdk/python/src/amber_sdk/_client.py` and `_async_client.py` with
 * zero runtime dependencies and per-instance credential resolution.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import {
  DEFAULT_TTL_SECONDS,
  resolveConfig,
  validateBoxId,
  validateBoxUser,
  validateHeartbeatIntervalMs,
  validateIdempotencyKey,
  validateRemotePath,
  validateRunId,
  validateTtlSeconds,
} from './config';
import type { ClientConfig } from './config';
import {
  AmberApiError,
  AmberCommandError,
  AmberConfigError,
  AmberError,
  AmberPlacementError,
  AmberProtocolError,
  AmberTimeoutError,
  AmberTlsPinError,
} from './errors';
import { MAX_FRAME, runStream } from './frames';
import {
  buildCreateBodies,
  buildExecBody,
  buildForkBatchBody,
  buildForkBodies,
  buildLeaseBody,
  filterListedBoxes,
  finalizeHostForkBody,
  forkBatchTakes,
  HOST_FORK_BATCH_READY_TIMEOUT_MOST_MS,
  hostForkBatchBody,
  isMovedReply,
  parseCopyEnd,
  parseExecEnd,
  parseHostData,
  parseHostForkBatch,
  parseLeaseReply,
  siteListTarget,
  unconfirmedForkCleanup,
  withUpdatedExpiresAt,
} from './helpers';
import type { ForkReservation } from './helpers';
import { buildHttpRequest, httpExchange, httpUpgrade, PreSendError, TransportIoError } from './http';
import type { HttpReply, UpgradeAnswer } from './http';
import { sandboxInfoFromDict } from './models';
import type {
  AmberClientOptions,
  AttachOptions,
  CopyResult,
  CreateSandboxOptions,
  DetachedRun,
  DownloadOptions,
  ExecDetachedOptions,
  ExecOptions,
  ExecResult,
  ForkManyOptions,
  ForkOptions,
  LeaseHeartbeatHandle,
  LeaseHeartbeatOptions,
  LeaseInfo,
  ListSandboxesOptions,
  SandboxInfo,
  UploadOptions,
  WaitOptions,
} from './models';
import { PlacementAnswer, TrustedKeys } from './pass';
import { AmberTransport } from './pool';

/** Handle to a single Amber sandbox with persistent TLS 1.3 session pooling. */
export class Sandbox {
  readonly #client: AmberClient;
  #info: SandboxInfo;

  constructor(client: AmberClient, info: SandboxInfo) {
    this.#client = client;
    this.#info = info;
  }

  get id(): string {
    return this.#info.id;
  }

  get info(): SandboxInfo {
    return this.#info;
  }

  get client(): AmberClient {
    return this.#client;
  }

  /** Closes any local pooled sockets for this sandbox without deleting it. */
  close(): void {
    this.#client._evictSandbox(this.id);
  }

  /** Fetches fresh metadata and billing counters from the sandbox's host. */
  async refresh(): Promise<SandboxInfo> {
    const prevExpires = this.#info.expiresAt;
    const data = await this.#client._sessionGetBox(this.id);
    const { known } = this.#client._cachedSiteExpiresAt(this.id);
    if (!known && prevExpires !== null && !('expires_at' in data) && !('delete_at' in data)) {
      data['expires_at'] = prevExpires;
    }
    this.#info = sandboxInfoFromDict(data);
    return this.#info;
  }

  /** Extends or clears (`null`) this sandbox's lease without waking a sleeping/cold sandbox. */
  async extendLease(ttlSeconds: number | null): Promise<LeaseInfo> {
    return this.#client._withLeaseWriteLock(this.id, async () => {
      const lease = await this.#client._extendLeaseLocked(this.id, ttlSeconds);
      this.#info = withUpdatedExpiresAt(this.#info, lease.expiresAt);
      return lease;
    });
  }

  /**
   * Starts a background heartbeat that renews this sandbox's lease every `intervalMs`
   * (default `(ttlSeconds * 1000) / 2`), firing an immediate renewal on start and stopping
   * cleanly when `stop()` is called or the sandbox is gone (HTTP 404/409).
   */
  startLeaseHeartbeat(ttlSeconds: number, opts: LeaseHeartbeatOptions = {}): LeaseHeartbeatHandle {
    const stepMs = validateHeartbeatIntervalMs(ttlSeconds, opts.intervalMs);
    let stopped = false;
    let inFlight = false;

    const beat = (): void => {
      if (stopped || inFlight) return;
      inFlight = true;
      this.extendLease(ttlSeconds)
        .catch((err: unknown) => {
          const error = err instanceof Error ? err : new Error(String(err));
          if (opts.onError) {
            try {
              opts.onError(error);
            } catch {
              // ignore callback error
            }
          }
          if (err instanceof AmberApiError && (err.status === 404 || err.status === 409)) {
            stop();
          }
        })
        .finally(() => {
          inFlight = false;
        });
    };

    const timer = setInterval(beat, stepMs);
    timer.unref?.();
    beat();

    const stop = (): void => {
      if (stopped) return;
      stopped = true;
      clearInterval(timer);
    };

    return { stop };
  }

  async #runUpgrade(
    target: string,
    body: Buffer,
    opts: {
      inputChunks?: AsyncIterable<Buffer | Uint8Array> | Iterable<Buffer | Uint8Array> | null;
      onStdout?: (chunk: Buffer) => void;
      onStderr?: (chunk: Buffer) => void;
      timeoutMs?: number | null;
      sendInputEnd?: boolean;
      signal?: AbortSignal;
    } = {},
  ): Promise<Record<string, unknown>> {
    const transport = this.#client._transport;
    const upgradeTimeoutMs = transport.timeoutMs;

    for (let attempt = 0; attempt < 2; attempt++) {
      const { session, fromCache } = await transport.acquireBoundSession(this.id, upgradeTimeoutMs);
      let answer: UpgradeAnswer;
      try {
        const req = buildHttpRequest({
          host: session.placement.sname,
          method: 'POST',
          target,
          body,
          upgradeFrames: true,
        });
        answer = await httpUpgrade(session.conn, req, upgradeTimeoutMs);
      } catch (err) {
        session.conn.close();
        if (err instanceof PreSendError) {
          if (fromCache && attempt === 0) {
            transport.evictSandbox(this.id);
            continue;
          }
          throw new AmberApiError({
            status: 503,
            code: 'service_unreachable',
            message: 'the sandbox could not be reached',
            fix: 'try again',
            retryable: true,
          });
        }
        if (err instanceof TransportIoError) {
          if (fromCache) {
            transport.evictSandbox(this.id);
          }
          throw new AmberApiError({
            status: 503,
            code: 'service_unreachable',
            message: 'the connection closed after sending the request; outcome is unknown',
            fix: 'check sandbox state before retrying',
            retryable: false,
          });
        }
        throw err;
      }

      if (!answer.switched) {
        const reply = answer.reply!;
        if (attempt === 0 && (isMovedReply(reply) || (fromCache && reply.status === 401))) {
          session.conn.close();
          transport.evictSandbox(this.id);
          continue;
        }
        transport.releaseBoundSession(this.id, session, reply.keepAlive && reply.status !== 401);
        throw AmberApiError.fromHttp(reply.status, reply.body);
      }

      try {
        return await runStream(session.conn, {
          earlyBytes: answer.earlyBytes,
          inputChunks: opts.inputChunks ?? null,
          onStdout: opts.onStdout,
          onStderr: opts.onStderr,
          timeoutMs: opts.timeoutMs ?? null,
          sendInputEnd: opts.sendInputEnd ?? true,
          signal: opts.signal,
        });
      } finally {
        session.conn.close();
      }
    }

    throw new AmberApiError({
      status: 503,
      code: 'service_unreachable',
      message: 'the sandbox moved while starting the stream',
      fix: 'try again',
      retryable: true,
    });
  }

  /** Runs a command inside the sandbox and waits for its verified `End` frame. */
  async exec(cmd: string | readonly string[], opts: ExecOptions = {}): Promise<ExecResult> {
    const body = buildExecBody(cmd, {
      cwd: opts.cwd,
      env: opts.env,
      user: opts.user,
      timeoutMs: opts.timeoutMs,
      detach: false,
    });
    let stdinBuf: Buffer | null = null;
    if (opts.stdin !== undefined) {
      stdinBuf =
        typeof opts.stdin === 'string'
          ? Buffer.from(opts.stdin, 'utf8')
          : Buffer.isBuffer(opts.stdin)
            ? opts.stdin
            : Buffer.from(opts.stdin);
    }

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    const clientTimeoutMs = opts.timeoutMs !== undefined ? opts.timeoutMs + 10_000 : null;

    const end = await this.#runUpgrade(`/v1/boxes/${this.id}/exec`, body, {
      inputChunks: stdinBuf && stdinBuf.length > 0 ? [stdinBuf] : null,
      onStdout: chunk => {
        stdoutChunks.push(chunk);
        opts.onStdout?.(chunk);
      },
      onStderr: chunk => {
        stderrChunks.push(chunk);
        opts.onStderr?.(chunk);
      },
      timeoutMs: clientTimeoutMs,
      sendInputEnd: true,
      signal: opts.signal,
    });

    const result = parseExecEnd(end, Buffer.concat(stdoutChunks), Buffer.concat(stderrChunks));
    if (opts.check && !result.ok) {
      throw new AmberCommandError(result);
    }
    return result;
  }

  /** Starts a detached command that continues running after this stream ends. */
  async execDetached(cmd: string | readonly string[], opts: ExecDetachedOptions = {}): Promise<DetachedRun> {
    const body = buildExecBody(cmd, {
      cwd: opts.cwd,
      env: opts.env,
      user: opts.user,
      timeoutMs: opts.timeoutMs,
      detach: true,
    });
    const end = await this.#runUpgrade(`/v1/boxes/${this.id}/exec`, body, {
      timeoutMs: this.#client._transport.timeoutMs,
      sendInputEnd: true,
    });
    const err = AmberApiError.fromEndFrame(end);
    if (err !== null) throw err;
    const runId = end['run'];
    if (typeof runId !== 'string' || runId.length === 0) {
      throw new AmberProtocolError('detached exec End frame did not contain a run ID');
    }
    return { runId, sandboxId: this.id, raw: { ...end } };
  }

  /** Waits for a detached run to finish (without output). Client timeout does not stop the run. */
  async wait(runId: string, opts: WaitOptions = {}): Promise<ExecResult> {
    const validRun = validateRunId(runId);
    if (
      opts.timeoutMs !== undefined &&
      (typeof opts.timeoutMs !== 'number' || !Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0)
    ) {
      throw new AmberConfigError('timeoutMs must be a positive finite number');
    }
    const body = Buffer.from(JSON.stringify({ run: validRun }), 'utf8');
    const end = await this.#runUpgrade(`/v1/boxes/${this.id}/wait`, body, {
      timeoutMs: opts.timeoutMs ?? null,
      sendInputEnd: true,
    });
    return parseExecEnd(end);
  }

  /** Attaches to a detached run, collecting its kept and live output until it ends. */
  async attach(runId: string, opts: AttachOptions = {}): Promise<ExecResult> {
    const validRun = validateRunId(runId);
    if (
      opts.timeoutMs !== undefined &&
      (typeof opts.timeoutMs !== 'number' || !Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0)
    ) {
      throw new AmberConfigError('timeoutMs must be a positive finite number');
    }
    const body = Buffer.from(JSON.stringify({ run: validRun }), 'utf8');
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    const end = await this.#runUpgrade(`/v1/boxes/${this.id}/attach`, body, {
      onStdout: chunk => {
        stdoutChunks.push(chunk);
        opts.onStdout?.(chunk);
      },
      onStderr: chunk => {
        stderrChunks.push(chunk);
        opts.onStderr?.(chunk);
      },
      timeoutMs: opts.timeoutMs ?? null,
      sendInputEnd: true,
    });
    return parseExecEnd(end, Buffer.concat(stdoutChunks), Buffer.concat(stderrChunks));
  }

  /** Stops a detached run and returns how it ended. */
  async stop(runId: string): Promise<ExecResult> {
    const validRun = validateRunId(runId);
    const body = Buffer.from(JSON.stringify({ run: validRun }), 'utf8');
    const end = await this.#runUpgrade(`/v1/boxes/${this.id}/stop`, body, {
      timeoutMs: this.#client._transport.timeoutMs,
      sendInputEnd: true,
    });
    return parseExecEnd(end);
  }

  /** Uploads bytes to `remotePath` via `/copy-in`, verifying byte count and SHA-256. */
  async uploadBytes(
    remotePath: string,
    data: Buffer | Uint8Array | string,
    opts: UploadOptions = {},
  ): Promise<CopyResult> {
    const validPath = validateRemotePath(remotePath);
    const payload: Record<string, unknown> = { path: validPath };
    if (opts.mode !== undefined) {
      if (typeof opts.mode !== 'number' || !Number.isInteger(opts.mode) || opts.mode < 0 || opts.mode > 0o777) {
        throw new AmberConfigError('mode must be an integer between 0 and 0o777');
      }
      payload['mode'] = opts.mode;
    }
    if (opts.user !== undefined) {
      payload['user'] = validateBoxUser(opts.user);
    }

    const raw = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.isBuffer(data) ? data : Buffer.from(data);
    const digest = crypto.createHash('sha256').update(raw).digest('hex');

    const end = await this.#runUpgrade(`/v1/boxes/${this.id}/copy-in`, Buffer.from(JSON.stringify(payload), 'utf8'), {
      inputChunks: raw.length > 0 ? [raw] : null,
      sendInputEnd: true,
    });
    return parseCopyEnd(end, validPath, raw.length, digest);
  }

  /** Streams a local file into `remotePath` via `/copy-in`, verifying byte count and SHA-256. */
  async uploadFile(localPath: string, remotePath: string, opts: UploadOptions = {}): Promise<CopyResult> {
    const validPath = validateRemotePath(remotePath);
    let st: fs.Stats;
    try {
      st = fs.statSync(localPath);
    } catch {
      throw new AmberConfigError(`localPath is not an existing file: ${localPath}`);
    }
    if (!st.isFile()) {
      throw new AmberConfigError(`localPath is not an existing file: ${localPath}`);
    }
    const payload: Record<string, unknown> = { path: validPath };
    if (opts.mode !== undefined) {
      if (typeof opts.mode !== 'number' || !Number.isInteger(opts.mode) || opts.mode < 0 || opts.mode > 0o777) {
        throw new AmberConfigError('mode must be an integer between 0 and 0o777');
      }
      payload['mode'] = opts.mode;
    }
    if (opts.user !== undefined) {
      payload['user'] = validateBoxUser(opts.user);
    }

    const hasher = crypto.createHash('sha256');
    let total = 0;

    async function* fileChunks(): AsyncGenerator<Buffer> {
      const stream = fs.createReadStream(localPath, { highWaterMark: MAX_FRAME });
      for await (const piece of stream) {
        const buf = Buffer.isBuffer(piece) ? piece : Buffer.from(piece);
        hasher.update(buf);
        total += buf.length;
        yield buf;
      }
    }

    const end = await this.#runUpgrade(`/v1/boxes/${this.id}/copy-in`, Buffer.from(JSON.stringify(payload), 'utf8'), {
      inputChunks: fileChunks(),
      sendInputEnd: true,
    });
    return parseCopyEnd(end, validPath, total, hasher.digest('hex'));
  }

  /** Downloads `remotePath` via `/copy-out`, verifying byte count and SHA-256. */
  async downloadBytes(remotePath: string, opts: DownloadOptions = {}): Promise<Buffer> {
    const validPath = validateRemotePath(remotePath);
    const payload: Record<string, unknown> = { path: validPath };
    if (opts.user !== undefined) {
      payload['user'] = validateBoxUser(opts.user);
    }

    const chunks: Buffer[] = [];
    const hasher = crypto.createHash('sha256');
    let total = 0;

    const end = await this.#runUpgrade(`/v1/boxes/${this.id}/copy-out`, Buffer.from(JSON.stringify(payload), 'utf8'), {
      onStdout: chunk => {
        chunks.push(chunk);
        hasher.update(chunk);
        total += chunk.length;
      },
      sendInputEnd: true,
    });
    parseCopyEnd(end, validPath, total, hasher.digest('hex'));
    return Buffer.concat(chunks, total);
  }

  /** Downloads `remotePath` to a local file atomically after verifying SHA-256. */
  async downloadFile(remotePath: string, localPath: string, opts: DownloadOptions = {}): Promise<CopyResult> {
    const validPath = validateRemotePath(remotePath);
    let dst = localPath;
    if (fs.existsSync(dst) && fs.statSync(dst).isDirectory()) {
      dst = path.join(dst, path.posix.basename(validPath));
    }
    const tmp = path.join(
      path.dirname(dst),
      `.${path.basename(dst)}.amber-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.part`,
    );
    const payload: Record<string, unknown> = { path: validPath };
    if (opts.user !== undefined) {
      payload['user'] = validateBoxUser(opts.user);
    }

    const hasher = crypto.createHash('sha256');
    let total = 0;
    const fd = fs.openSync(tmp, 'w', 0o600);
    try {
      const end = await this.#runUpgrade(
        `/v1/boxes/${this.id}/copy-out`,
        Buffer.from(JSON.stringify(payload), 'utf8'),
        {
          onStdout: chunk => {
            fs.writeSync(fd, chunk);
            hasher.update(chunk);
            total += chunk.length;
          },
          sendInputEnd: true,
        },
      );
      fs.closeSync(fd);
      const res = parseCopyEnd(end, validPath, total, hasher.digest('hex'));
      fs.renameSync(tmp, dst);
      return res;
    } catch (err) {
      try {
        fs.closeSync(fd);
      } catch {
        // already closed
      }
      try {
        fs.rmSync(tmp, { force: true });
      } catch {
        // ignore
      }
      throw err;
    }
  }

  /** CoW-forks this sandbox's disk into a new running sandbox. */
  async fork(opts: ForkOptions = {}): Promise<Sandbox> {
    return this.#client._forkBox(this.id, opts);
  }

  /**
   * Fans out `n` concurrent CoW forks. Uses batch `/fork` reservation (up to 32)
   * and host `/fork-batch` when supported, cleaning up partial forks if any branch fails.
   */
  async forkMany(n: number, opts: ForkManyOptions = {}): Promise<Sandbox[]> {
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 0) {
      throw new AmberConfigError('n must be a non-negative integer');
    }
    if (n === 0) return [];
    const maxConcurrency = opts.maxConcurrency ?? 16;
    const workers = Math.max(1, Math.min(n, maxConcurrency));
    const hasTtl = 'ttlSeconds' in opts;

    let reserved: ForkReservation[] | null = null;
    const begun = new Array<boolean>(n).fill(false);
    const fetchedAtMs = Date.now();

    if (forkBatchTakes(n, opts.namePrefix)) {
      buildForkBodies({
        size: opts.size,
        labels: opts.labels,
        readyTimeoutMs: opts.readyTimeoutMs,
        ttlSeconds: opts.ttlSeconds,
        hasTtl,
      });
      reserved = await this.#client._reserveForks(this.id, n, {
        namePrefix: opts.namePrefix,
        labels: opts.labels,
        size: opts.size,
        ttlSeconds: opts.ttlSeconds,
        hasTtl,
      });

      if (reserved !== null && n > 1 && n <= workers && this.info.raw['fork_batch'] === true) {
        const { hostPayload } = buildForkBodies({
          labels: opts.labels,
          readyTimeoutMs: opts.readyTimeoutMs,
        });
        const batch = await this.#client._forkBatchOnHost(this.id, reserved, hostPayload, fetchedAtMs);
        if (batch !== null) {
          return batch;
        }
      }
    }

    const releaseUnbegun = async (): Promise<void> => {
      if (!reserved) return;
      for (let i = 0; i < reserved.length; i++) {
        if (!begun[i]) {
          await this.#client._cleanupFailedPlacement(reserved[i]!.childId);
        }
      }
    };

    const results: Array<Sandbox | null> = new Array(n).fill(null);
    let firstErr: unknown = null;
    let nextIdx = 0;

    const runWorker = async (): Promise<void> => {
      for (;;) {
        const idx = nextIdx++;
        if (idx >= n) return;
        const branchName = opts.namePrefix !== undefined ? `${opts.namePrefix}-${idx}` : undefined;
        try {
          if (reserved === null) {
            const forkOpts: ForkOptions = {
              name: branchName,
              labels: opts.labels,
              size: opts.size,
              readyTimeoutMs: opts.readyTimeoutMs,
              ...(hasTtl ? { ttlSeconds: opts.ttlSeconds } : {}),
            };
            results[idx] = await this.fork(forkOpts);
          } else {
            const { hostPayload } = buildForkBodies({
              name: branchName,
              labels: opts.labels,
              readyTimeoutMs: opts.readyTimeoutMs,
            });
            begun[idx] = true;
            results[idx] = await this.#client._forkOnHost(this.id, reserved[idx]!, hostPayload, fetchedAtMs);
          }
        } catch (err) {
          if (firstErr === null) {
            firstErr = err;
          }
        }
      }
    };

    await Promise.all(Array.from({ length: workers }, () => runWorker()));

    if (firstErr !== null) {
      for (const sb of results) {
        if (sb !== null) {
          try {
            await sb.delete();
          } catch {
            // best-effort cleanup
          }
        }
      }
      await releaseUnbegun();
      throw firstErr;
    }

    return results.filter((sb): sb is Sandbox => sb !== null);
  }

  /** Deletes this sandbox from the fleet manager and its host. */
  async delete(): Promise<{ id: string; state: 'deleted' }> {
    return this.#client.delete(this.id);
  }
}

/** Persistent connection-pooled zero-dependency client for Amber Level 0 sandboxes. */
export class AmberClient {
  readonly #config: ClientConfig;
  readonly #keys: TrustedKeys;
  readonly #defaultTtlSeconds: number | null;
  /** @internal */
  public readonly _transport: AmberTransport;

  constructor(opts: AmberClientOptions = {}) {
    this.#defaultTtlSeconds =
      'defaultTtlSeconds' in opts ? validateTtlSeconds(opts.defaultTtlSeconds) : DEFAULT_TTL_SECONDS;

    // Resolve credentials per client instance (never cached globally).
    this.#config = resolveConfig({
      apiKey: opts.apiKey,
      siteUrl: opts.siteUrl,
      siteAddress: opts.siteAddress,
      sitePin: opts.sitePin,
      passPubkeys: opts.passPubkeys,
      env: opts.env,
      homeDir: opts.homeDir,
    });
    this.#keys = TrustedKeys.parseList(this.#config.passPubkeys);
    this._transport = new AmberTransport(this.#config, this.#keys, {
      timeoutMs: opts.timeoutMs ?? 30_000,
      connectTimeoutMs: opts.connectTimeoutMs ?? 10_000,
      maxPoolSize: opts.maxPoolSize ?? 16,
      maxPrewarmedTotal: opts.maxPrewarmedTotal ?? 16,
    });
  }

  get siteHost(): string {
    return this.#config.siteHost;
  }

  /** Closes all pooled site, door, and bound-session sockets. */
  close(): void {
    this._transport.close();
  }

  /** @internal */
  _evictSandbox(boxId: string): void {
    this._transport.evictSandbox(boxId);
  }

  /** @internal */
  _cachedSiteExpiresAt(boxId: string): { known: boolean; expiresAt: string | null } {
    return this._transport.cachedSiteExpiresAt(boxId);
  }

  /** @internal */
  _withLeaseWriteLock<T>(boxId: string, fn: () => Promise<T>): Promise<T> {
    return this._transport.withLeaseWriteLock(boxId, fn);
  }

  /** Returns the authenticated account and key metadata from the site. */
  async whoami(): Promise<Record<string, unknown>> {
    return this._transport.siteJson('GET', '/api/v1/whoami');
  }

  /** Lists the account's sandboxes, strictly enforcing label and name filters. */
  async list(opts: ListSandboxesOptions = {}): Promise<SandboxInfo[]> {
    const target = siteListTarget(opts.labels);
    const val = await this._transport.siteJson('GET', target);
    const rawBoxes = val['sandboxes'];
    if (!Array.isArray(rawBoxes)) {
      return [];
    }
    const filtered = filterListedBoxes(rawBoxes, {
      labels: opts.labels,
      name: opts.name,
    });
    return filtered.map(item => sandboxInfoFromDict(item));
  }

  /**
   * Creates a sandbox on the fleet and waits until it is ready.
   *
   * Omitting `network` (`undefined`) leaves `network` unset on the request, blocking
   * public internet egress while leaving Amber's internal model gateway reachable on
   * current `v110` hosts. Pass `network: "public"` for open public internet egress;
   * `network: "trusted"` (with optional `allowHosts`) and explicit `network: "none"`
   * are supported on hosts with the corresponding egress policy rolled out. Applies
   * `defaultTtlSeconds` (3600s) unless overridden (`null` = persistent).
   */
  async create(opts: CreateSandboxOptions = {}): Promise<Sandbox> {
    if (opts.idempotencyKey !== undefined) {
      validateIdempotencyKey(opts.idempotencyKey);
    }
    const effectiveTtl = 'ttlSeconds' in opts ? (opts.ttlSeconds ?? null) : this.#defaultTtlSeconds;

    const { sizeCode, siteBody, hostBody } = buildCreateBodies({
      ...opts,
      effectiveTtl,
    });

    const fetchedAtMs = Date.now();
    const placed = await this._transport.siteJson('POST', '/api/v1/sandboxes', siteBody);
    const sbObj = placed['sandbox'];
    const hasSb = sbObj !== null && typeof sbObj === 'object' && !Array.isArray(sbObj);
    const sid = hasSb ? (sbObj as Record<string, unknown>)['id'] : undefined;
    const pTok = placed['placement_token'];
    const createPass = placed['create_pass'];
    const sessionPass = typeof placed['session_pass'] === 'string' ? placed['session_pass'] : null;

    if (typeof sid !== 'string' || sid.length === 0) {
      throw new AmberProtocolError("Amber's site returned no sandbox ID");
    }
    validateBoxId(sid);
    if (typeof pTok !== 'string' || pTok.length === 0) {
      throw new AmberProtocolError("Amber's site returned no placement token");
    }
    if (typeof createPass !== 'string' || createPass.length === 0) {
      throw new AmberProtocolError("Amber's site returned no create pass");
    }

    const placement = PlacementAnswer.verifyB64(pTok, sid, Math.floor(Date.now() / 1000), this.#keys);

    const rawSiteExp = hasSb ? (sbObj as Record<string, unknown>)['expires_at'] : undefined;
    const siteExpires = typeof rawSiteExp === 'string' ? rawSiteExp : null;

    this._transport.cachePlacement(sid, placement, {
      sessionPass,
      fetchedAtMs,
      hasExpiresAt: hasSb,
      expiresAt: siteExpires,
    });

    let data: Record<string, unknown>;
    try {
      const reply = await this._transport.hostPassRequest(placement, createPass, 'POST', '/v1/boxes', hostBody, {
        idempotencyKey: opts.idempotencyKey,
      });
      data = parseHostData(reply);
    } catch (err) {
      // Always attempt cleanup of the site-allocated `sid` (and host box if it booted
      // right before a 502/504/connection drop) so failed creates never leave orphaned billing.
      await this.#deleteOnSiteAndHost(sid).catch(() => this._cleanupFailedPlacement(sid));
      throw err;
    }

    if (typeof data['id'] === 'string' && data['id'] !== sid) {
      throw new AmberProtocolError('the sandbox returned an unexpected sandbox ID');
    }
    if (!('id' in data)) data['id'] = sid;
    if (!('size' in data)) data['size'] = sizeCode;
    if (siteExpires !== null && !('expires_at' in data)) {
      data['expires_at'] = siteExpires;
    }
    return new Sandbox(this, sandboxInfoFromDict(data));
  }

  /**
   * Creates a sandbox, runs `fn(sandbox)`, and guarantees `sandbox.delete()` on exit.
   *
   * Reconciles any sandbox allocated on the site if `create()` fails ambiguously
   * (e.g. a lost reply or 504), and propagates `delete()` errors when `fn` succeeded.
   */
  async withSandbox<T>(opts: CreateSandboxOptions, fn: (sandbox: Sandbox) => Promise<T>): Promise<T> {
    const createToken = `w_${crypto.randomBytes(6).toString('hex')}`;
    const createOpts: CreateSandboxOptions = {
      ...opts,
      labels: {
        ...(opts.labels ?? {}),
        amber_with_id: createToken,
      },
    };
    let sb: Sandbox;
    try {
      sb = await this.create(createOpts);
    } catch (err) {
      try {
        const orphans = await this.list({ labels: { amber_with_id: createToken } });
        for (const orphan of orphans) {
          if (orphan.id) {
            await this.delete(orphan.id).catch(() => {});
          }
        }
      } catch {
        // Best-effort sweep only; never mask the original create error.
      }
      throw err;
    }

    let callbackErr: unknown;
    let callbackThrew = false;
    let result!: T;
    try {
      result = await fn(sb);
    } catch (err) {
      callbackErr = err;
      callbackThrew = true;
    }

    try {
      await sb.delete();
    } catch (deleteErr) {
      sb.close();
      if (!callbackThrew) {
        throw deleteErr;
      }
    }

    if (callbackThrew) {
      throw callbackErr;
    }
    return result;
  }

  /** Fetches live sandbox metadata from its host and returns a `Sandbox` handle. */
  async get(boxId: string): Promise<Sandbox> {
    const data = await this._sessionGetBox(boxId);
    return new Sandbox(this, sandboxInfoFromDict(data));
  }

  /** Returns a `Sandbox` handle for an existing `boxId` with zero network round-trips. */
  attachSandbox(boxId: string): Sandbox {
    validateBoxId(boxId);
    return new Sandbox(this, sandboxInfoFromDict({ id: boxId, state: 'unknown' }));
  }

  /** Alias for `attachSandbox(boxId)` matching Python SDK's `sandbox_handle()`. */
  sandboxHandle(boxId: string): Sandbox {
    return this.attachSandbox(boxId);
  }

  /** Extends or clears (`null`) a sandbox's lease on the fleet manager without waking it. */
  async extendLease(boxId: string, ttlSeconds: number | null): Promise<LeaseInfo> {
    validateBoxId(boxId);
    return this._transport.withLeaseWriteLock(boxId, () => this._extendLeaseLocked(boxId, ttlSeconds));
  }

  /** Deletes a sandbox on the site and its host, evicting cached placements/sessions. */
  async delete(boxId: string): Promise<{ id: string; state: 'deleted' }> {
    await this.#deleteOnSiteAndHost(boxId);
    return { id: boxId, state: 'deleted' };
  }

  // --- Internal host/site lifecycle helpers ----------------------------------

  /** @internal */
  async _extendLeaseLocked(boxId: string, ttlSeconds: number | null): Promise<LeaseInfo> {
    validateBoxId(boxId);
    const body = buildLeaseBody(ttlSeconds);
    const reply = await this._transport.siteJson('POST', `/api/v1/sandboxes/${boxId}/lease`, body);
    const lease = parseLeaseReply(reply, boxId);
    this._transport.updateSiteExpiresAt(boxId, lease.expiresAt);
    return lease;
  }

  /** @internal */
  async _cleanupFailedPlacement(boxId: string): Promise<boolean> {
    this._transport.evictSandbox(boxId);
    try {
      const reply = await this._transport.siteRequest('DELETE', `/api/v1/sandboxes/${boxId}`);
      return reply.status >= 200 && reply.status < 300;
    } catch {
      return false;
    }
  }

  async #deleteOnSiteAndHost(boxId: string): Promise<boolean> {
    validateBoxId(boxId);
    const deleted = await this._transport.siteJson('DELETE', `/api/v1/sandboxes/${boxId}`);
    this._transport.evictSandbox(boxId, true);

    const pTok = deleted['placement_token'];
    const delPass = deleted['delete_pass'];
    if (typeof pTok === 'string' && pTok.length > 0 && typeof delPass === 'string' && delPass.length > 0) {
      let placement: PlacementAnswer | null = null;
      try {
        placement = PlacementAnswer.verifyB64(pTok, boxId, Math.floor(Date.now() / 1000), this.#keys);
      } catch (err) {
        if (!(err instanceof AmberPlacementError)) throw err;
      }
      if (placement !== null) {
        try {
          const reply = await this._transport.hostPassRequest(placement, delPass, 'DELETE', `/v1/boxes/${boxId}`);
          const data = parseHostData(reply);
          return data['id'] === boxId && data['deleted'] === true;
        } catch {
          return false;
        }
      }
    }
    return false;
  }

  /** @internal */
  async _sessionGetBox(boxId: string): Promise<Record<string, unknown>> {
    validateBoxId(boxId);
    for (let attempt = 0; attempt < 2; attempt++) {
      const { session, fromCache } = await this._transport.acquireBoundSession(boxId);
      let reply: HttpReply;
      try {
        const req = buildHttpRequest({
          host: session.placement.sname,
          method: 'GET',
          target: `/v1/boxes/${boxId}`,
          keepAlive: true,
        });
        reply = await httpExchange(session.conn, req, this._transport.timeoutMs);
      } catch (err) {
        session.conn.close();
        if (err instanceof PreSendError || err instanceof TransportIoError) {
          if (fromCache && attempt === 0) {
            this._transport.evictSandbox(boxId);
            continue;
          }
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

      if (attempt === 0 && (isMovedReply(reply) || (fromCache && reply.status === 401))) {
        session.conn.close();
        this._transport.evictSandbox(boxId);
        continue;
      }
      this._transport.releaseBoundSession(boxId, session, reply.keepAlive && reply.status !== 401);
      const data = parseHostData(reply);
      if (session.forkBatchLimit > 0) {
        data['fork_batch'] = true;
      }
      if (!('expires_at' in data) && !('delete_at' in data)) {
        const { known, expiresAt } = this._transport.cachedSiteExpiresAt(boxId);
        if (known && expiresAt !== null) {
          data['expires_at'] = expiresAt;
        }
      }
      return data;
    }

    throw new AmberApiError({
      status: 503,
      code: 'service_unreachable',
      message: 'the sandbox moved while fetching metadata',
      fix: 'try again',
      retryable: true,
    });
  }

  /** @internal */
  async _forkBox(parentId: string, opts: ForkOptions = {}): Promise<Sandbox> {
    validateBoxId(parentId);
    if (opts.idempotencyKey !== undefined) {
      validateIdempotencyKey(opts.idempotencyKey);
    }
    const explicitTtl = 'ttlSeconds' in opts;
    const hasTtl = explicitTtl || this.#defaultTtlSeconds !== null;
    const effectiveTtl = explicitTtl ? (opts.ttlSeconds ?? null) : this.#defaultTtlSeconds;

    const { siteBody, hostPayload } = buildForkBodies({
      ...opts,
      ttlSeconds: effectiveTtl,
      hasTtl,
    });

    const fetchedAtMs = Date.now();
    const placed = await this._transport.siteJson('POST', `/api/v1/sandboxes/${parentId}/fork`, siteBody);

    const sbObj = placed['sandbox'];
    const childId =
      sbObj !== null && typeof sbObj === 'object' && !Array.isArray(sbObj)
        ? (sbObj as Record<string, unknown>)['id']
        : undefined;
    const pTok = placed['placement_token'];
    const forkPass = placed['fork_pass'];
    const sessionPass = typeof placed['session_pass'] === 'string' ? placed['session_pass'] : null;

    if (typeof childId !== 'string' || childId.length === 0) {
      throw new AmberProtocolError("Amber's site returned no forked sandbox ID");
    }
    validateBoxId(childId);
    if (typeof pTok !== 'string' || pTok.length === 0) {
      throw new AmberProtocolError("Amber's site returned no placement token");
    }
    if (typeof forkPass !== 'string' || forkPass.length === 0) {
      throw new AmberProtocolError("Amber's site returned no fork pass");
    }

    const placement = PlacementAnswer.verifyB64(pTok, childId, Math.floor(Date.now() / 1000), this.#keys);
    const reserved: ForkReservation = {
      childId,
      placement,
      forkPass,
      sessionPass,
      placed,
    };
    return this._forkOnHost(parentId, reserved, hostPayload, fetchedAtMs, opts.idempotencyKey);
  }

  #checkedReservation(parentId: string, placed: unknown, seen: Set<string>): ForkReservation | null {
    if (placed === null || typeof placed !== 'object' || Array.isArray(placed)) {
      return null;
    }
    const obj = placed as Record<string, unknown>;
    const sbObj = obj['sandbox'];
    const childId =
      sbObj !== null && typeof sbObj === 'object' && !Array.isArray(sbObj)
        ? (sbObj as Record<string, unknown>)['id']
        : undefined;
    const pTok = obj['placement_token'];
    if (typeof childId !== 'string' || typeof pTok !== 'string' || pTok.length === 0) {
      return null;
    }
    let placement: PlacementAnswer;
    try {
      validateBoxId(childId);
      if (childId === parentId || seen.has(childId)) return null;
      placement = PlacementAnswer.verifyB64(pTok, childId, Math.floor(Date.now() / 1000), this.#keys);
    } catch {
      return null;
    }
    const forkPass = obj['fork_pass'];
    const sessionPass = obj['session_pass'];
    return {
      childId,
      placement,
      forkPass: typeof forkPass === 'string' && forkPass.length > 0 ? forkPass : null,
      sessionPass: typeof sessionPass === 'string' ? sessionPass : null,
      placed: obj,
    };
  }

  /** @internal */
  async _reserveForks(
    parentId: string,
    n: number,
    opts: {
      namePrefix?: string;
      labels?: Record<string, string>;
      size?: string;
      ttlSeconds?: number | null;
      hasTtl: boolean;
    },
  ): Promise<ForkReservation[] | null> {
    validateBoxId(parentId);
    const useTtl = opts.hasTtl || this.#defaultTtlSeconds !== null;
    const effectiveTtl = opts.hasTtl ? (opts.ttlSeconds ?? null) : this.#defaultTtlSeconds;

    const body = buildForkBatchBody(n, {
      size: opts.size,
      namePrefix: opts.namePrefix,
      labels: opts.labels,
      hasTtl: useTtl,
      ttlSeconds: effectiveTtl,
    });

    let placed: Record<string, unknown>;
    try {
      placed = await this._transport.siteJson('POST', `/api/v1/sandboxes/${parentId}/fork`, body);
    } catch (err) {
      if (err instanceof AmberApiError && err.status === 400 && err.code === 'bad_request') {
        return null;
      }
      throw err;
    }

    const forksRaw = placed['forks'];
    const passedOver =
      forksRaw === undefined &&
      placed['sandbox'] !== null &&
      typeof placed['sandbox'] === 'object' &&
      !Array.isArray(placed['sandbox']);
    const entries: unknown[] = passedOver ? [placed] : Array.isArray(forksRaw) ? forksRaw : [];

    const seen = new Set<string>();
    const checked: Array<ForkReservation | null> = [];
    for (const each of entries) {
      const one = this.#checkedReservation(parentId, each, seen);
      if (one !== null) seen.add(one.childId);
      checked.push(one);
    }

    const whole = !passedOver && checked.length === n && checked.every(c => c !== null && c.forkPass !== null);

    if (!whole) {
      for (const each of checked) {
        if (each !== null) {
          await this._cleanupFailedPlacement(each.childId);
        }
      }
      if (passedOver) return null;
      throw new AmberProtocolError("Amber's site returned no list of the forks that it placed");
    }

    return checked.filter((c): c is ForkReservation => c !== null);
  }

  #cacheFork(reserved: ForkReservation, fetchedAtMs: number): string | null {
    const sbObj = reserved.placed['sandbox'];
    const hasSb = sbObj !== null && typeof sbObj === 'object' && !Array.isArray(sbObj);
    const rawExp = hasSb ? (sbObj as Record<string, unknown>)['expires_at'] : undefined;
    const siteExpires = typeof rawExp === 'string' ? rawExp : null;

    this._transport.cachePlacement(reserved.childId, reserved.placement, {
      sessionPass: reserved.sessionPass,
      fetchedAtMs,
      hasExpiresAt: hasSb,
      expiresAt: siteExpires,
    });
    return siteExpires;
  }

  /** @internal */
  async _forkOnHost(
    parentId: string,
    reserved: ForkReservation,
    hostPayload: Record<string, unknown>,
    fetchedAtMs: number,
    idempotencyKey?: string,
  ): Promise<Sandbox> {
    const { childId, placement, forkPass } = reserved;
    if (!forkPass) {
      await this._cleanupFailedPlacement(childId);
      throw new AmberProtocolError("Amber's site returned no fork pass");
    }
    const siteExpires = this.#cacheFork(reserved, fetchedAtMs);
    const hostBody = finalizeHostForkBody(hostPayload, reserved.placed);

    let data: Record<string, unknown>;
    try {
      const reply = await this._transport.hostPassRequest(
        placement,
        forkPass,
        'POST',
        `/v1/boxes/${parentId}/fork`,
        hostBody,
        { idempotencyKey },
      );
      data = parseHostData(reply);
    } catch (err) {
      if (
        err instanceof AmberTlsPinError ||
        (err instanceof AmberApiError && err.status !== 502 && err.status !== 504 && err.code !== 'service_unreachable')
      ) {
        await this._cleanupFailedPlacement(childId);
      } else {
        this._transport.evictSandbox(childId);
      }
      throw err;
    }

    if (siteExpires !== null && !('expires_at' in data)) {
      data['expires_at'] = siteExpires;
    }
    return new Sandbox(this, sandboxInfoFromDict(data));
  }

  async #releaseUnstartedForks(forks: readonly ForkReservation[]): Promise<string[]> {
    const unresolved: string[] = [];
    for (const child of forks) {
      const ok = await this._cleanupFailedPlacement(child.childId);
      if (!ok) unresolved.push(child.childId);
    }
    return unresolved;
  }

  async #reconcileFork(childId: string): Promise<boolean> {
    try {
      const child = await this.get(childId);
      if (
        child.id === childId &&
        (child.info.state === 'running' || child.info.state === 'suspended' || child.info.state === 'deleting')
      ) {
        return await this.#deleteOnSiteAndHost(childId);
      }
    } catch {
      this._transport.evictSandbox(childId);
    }
    return false;
  }

  /** @internal */
  async _forkBatchOnHost(
    parentId: string,
    forks: readonly ForkReservation[],
    options: Record<string, unknown>,
    fetchedAtMs: number,
  ): Promise<Sandbox[] | null> {
    const first = forks[0];
    if (!first || !first.forkPass) return null;
    const epPin = first.placement.endpointPinKey;
    if (forks.some(child => !child.forkPass || child.placement.endpointPinKey !== epPin)) {
      return null;
    }
    const readyMs = options['ready_timeout_ms'];
    if (typeof readyMs === 'number' && readyMs > HOST_FORK_BATCH_READY_TIMEOUT_MOST_MS) {
      return null;
    }
    const body = hostForkBatchBody(forks, options);
    if (body.length > 64 * 1024) return null;

    let session;
    try {
      const acquired = await this._transport.acquireBoundSession(parentId);
      session = acquired.session;
    } catch (err) {
      if (err instanceof AmberApiError || err instanceof AmberProtocolError || err instanceof AmberTimeoutError) {
        return null;
      }
      const unresolved = await this.#releaseUnstartedForks(forks);
      if (unresolved.length > 0 && err instanceof AmberError) {
        err.unresolvedChildIds = unresolved;
      }
      throw err;
    }

    if (forks.length > session.forkBatchLimit || session.placement.endpointPinKey !== epPin) {
      this._transport.releaseBoundSession(parentId, session, true);
      return null;
    }

    const request = buildHttpRequest({
      host: session.placement.sname,
      method: 'POST',
      target: `/v1/boxes/${parentId}/fork-batch`,
      authorization: `AmberPass ${first.forkPass}`,
      body,
      keepAlive: true,
    });
    for (const child of forks) {
      this.#cacheFork(child, fetchedAtMs);
    }

    let reply: HttpReply | null = null;
    let outcomes: Array<Record<string, unknown> | AmberApiError>;
    try {
      try {
        reply = await httpExchange(session.conn, request, this._transport.timeoutMs);
      } finally {
        this._transport.releaseBoundSession(parentId, session, reply !== null && reply.keepAlive);
      }
      outcomes = parseHostForkBatch(reply, forks);
    } catch (err) {
      if (err instanceof PreSendError) {
        const failure = new AmberApiError({
          status: 503,
          code: 'service_unreachable',
          message: 'the fork batch was not sent',
          fix: 'start a new fork batch',
          retryable: false,
        });
        failure.unresolvedChildIds = await this.#releaseUnstartedForks(forks);
        throw failure;
      }
      if (
        err instanceof AmberApiError &&
        (err.code === 'usage' ||
          err.code === 'moved' ||
          err.code === 'limit_reached' ||
          (err.status === 503 && err.code === 'internal') ||
          (err.status === 503 &&
            err.code === 'busy' &&
            err.data !== null &&
            (err.data['started'] === false || err.data['limit'] === 'rate')))
      ) {
        err.unresolvedChildIds = await this.#releaseUnstartedForks(forks);
        throw err;
      }

      const unresolved: string[] = [];
      for (const child of forks) {
        if (!(await this.#reconcileFork(child.childId))) {
          unresolved.push(child.childId);
        }
      }
      if (err instanceof TransportIoError) {
        const lost = new AmberApiError({
          status: 503,
          code: 'service_unreachable',
          message: 'the fork batch reply was lost',
          fix: 'check the placed children',
          retryable: false,
        });
        lost.unresolvedChildIds = unresolved;
        throw lost;
      }
      if (err instanceof AmberError) {
        err.unresolvedChildIds = unresolved;
      } else if (unresolved.length > 0) {
        throw unconfirmedForkCleanup(unresolved);
      }
      throw err;
    }

    const firstApiErr = outcomes.find((r): r is AmberApiError => r instanceof AmberApiError);
    if (firstApiErr) {
      const unresolvedIds: string[] = [];
      for (let i = 0; i < forks.length; i++) {
        const child = forks[i]!;
        const res = outcomes[i]!;
        const deleted = res instanceof AmberApiError && res.data ? res.data['deleted'] : null;
        let cleaned: boolean;
        if (!(res instanceof AmberApiError) || deleted === false) {
          cleaned = await this.#deleteOnSiteAndHost(child.childId).catch(() => false);
        } else if (
          deleted === true ||
          (res.status === 400 && res.code === 'usage') ||
          (res.status === 409 && (res.code === 'moved' || res.code === 'not_ready')) ||
          (res.status === 503 && res.code === 'host_full')
        ) {
          cleaned = await this._cleanupFailedPlacement(child.childId);
        } else {
          cleaned = await this.#reconcileFork(child.childId);
        }
        if (!cleaned) unresolvedIds.push(child.childId);
      }
      firstApiErr.unresolvedChildIds = unresolvedIds;
      throw firstApiErr;
    }

    const made: Sandbox[] = [];
    for (let i = 0; i < forks.length; i++) {
      const child = forks[i]!;
      const res = outcomes[i] as Record<string, unknown>;
      const sb = child.placed['sandbox'];
      if (
        sb !== null &&
        typeof sb === 'object' &&
        !Array.isArray(sb) &&
        typeof (sb as Record<string, unknown>)['expires_at'] === 'string' &&
        !('expires_at' in res)
      ) {
        res['expires_at'] = (sb as Record<string, unknown>)['expires_at'];
      }
      made.push(new Sandbox(this, sandboxInfoFromDict(res)));
    }
    return made;
  }
}
