/**
 * Typed result models and option interfaces for `@amber-sandbox/sdk`.
 */

export type NetworkMode = 'none' | 'trusted' | 'public';
export type SandboxSize = 'mu' | 'μ' | 'xs' | 's' | 'm' | 'l';
export type SandboxUser = 'agent' | 'owner';

export interface PersonSpec {
  name: string;
  home: string;
}

export interface ExecResultInit {
  exitCode: number | null;
  stdout?: Buffer;
  stderr?: Buffer;
  signal?: number | null;
  timedOut?: boolean;
  durationMs?: number | null;
  bill?: Record<string, unknown> | null;
  runId?: string | null;
  stopped?: boolean | null;
  droppedBytes?: number | null;
}

/** Result of an executed or waited command inside a sandbox. */
export class ExecResult {
  public readonly exitCode: number | null;
  public readonly stdout: Buffer;
  public readonly stderr: Buffer;
  public readonly signal: number | null;
  public readonly timedOut: boolean;
  public readonly durationMs: number | null;
  public readonly bill: Record<string, unknown> | null;
  public readonly runId: string | null;
  public readonly stopped: boolean | null;
  public readonly droppedBytes: number | null;

  constructor(init: ExecResultInit) {
    this.exitCode = init.exitCode;
    this.stdout = init.stdout ?? Buffer.alloc(0);
    this.stderr = init.stderr ?? Buffer.alloc(0);
    this.signal = init.signal ?? null;
    this.timedOut = init.timedOut ?? false;
    this.durationMs = init.durationMs ?? null;
    this.bill = init.bill ?? null;
    this.runId = init.runId ?? null;
    this.stopped = init.stopped ?? null;
    this.droppedBytes = init.droppedBytes ?? null;
  }

  /** POSIX-style return code matching `amber box exec` (124 timeout, 128+sig signal). */
  get returncode(): number {
    if (this.timedOut) {
      return 124;
    }
    if (this.exitCode !== null) {
      return this.exitCode;
    }
    if (this.signal !== null) {
      return 128 + this.signal;
    }
    return 125;
  }

  get ok(): boolean {
    return !this.timedOut && this.signal === null && this.exitCode === 0;
  }

  get stdoutText(): string {
    return this.stdout.toString('utf8');
  }

  get stderrText(): string {
    return this.stderr.toString('utf8');
  }
}

/** Handle for a detached command started inside a sandbox. */
export interface DetachedRun {
  readonly runId: string;
  readonly sandboxId: string;
  readonly raw: Record<string, unknown>;
}

/** Verified outcome of a file upload or download. */
export interface CopyResult {
  readonly path: string;
  readonly size: number;
  readonly sha256: string;
  readonly bill: Record<string, unknown> | null;
}

/** Updated lease metadata returned by `extendLease()`. */
export interface LeaseInfo {
  readonly id: string;
  readonly expiresAt: string | null;
  readonly ttlSeconds: number | null;
  readonly raw: Record<string, unknown>;
}

/** Stop handle returned by `sandbox.startLeaseHeartbeat()`. */
export interface LeaseHeartbeatHandle {
  stop(): void;
}

/** Metadata describing a sandbox from the fleet manager or host. */
export interface SandboxInfo {
  readonly id: string;
  readonly state: string;
  readonly size: string | null;
  readonly name: string | null;
  readonly template: string | null;
  readonly vcpus: number | null;
  readonly memoryMib: number | null;
  readonly labels: Record<string, string>;
  readonly createdAt: string | null;
  readonly expiresAt: string | null;
  readonly readyMs: number | null;
  readonly forkOf: string | null;
  readonly bill: Record<string, unknown> | null;
  readonly network: string | null;
  readonly allowHosts: readonly string[];
  readonly raw: Record<string, unknown>;
}

export function sandboxInfoFromDict(data: Record<string, unknown>): SandboxInfo {
  const labels: Record<string, string> = {};
  const labelsRaw = data['labels'];
  if (labelsRaw !== null && typeof labelsRaw === 'object' && !Array.isArray(labelsRaw)) {
    for (const [k, v] of Object.entries(labelsRaw as Record<string, unknown>)) {
      if (typeof v === 'string') {
        labels[k] = v;
      }
    }
  }
  const rawReady = data['ready_ms'];
  const readyMs = typeof rawReady === 'number' && Number.isFinite(rawReady) ? rawReady : null;
  const rawVcpus = data['vcpus'];
  const vcpus = typeof rawVcpus === 'number' && Number.isInteger(rawVcpus) ? rawVcpus : null;
  const rawMem = data['memory_mib'];
  const memoryMib = typeof rawMem === 'number' && Number.isInteger(rawMem) ? rawMem : null;
  const rawBill = data['bill'];
  const bill =
    rawBill !== null && typeof rawBill === 'object' && !Array.isArray(rawBill)
      ? (rawBill as Record<string, unknown>)
      : null;
  let expiresAt: string | null = null;
  if (typeof data['expires_at'] === 'string') {
    expiresAt = data['expires_at'];
  } else if (typeof data['delete_at'] === 'string') {
    expiresAt = data['delete_at'];
  }
  const rawAllow = data['allow_hosts'];
  const allowHosts: string[] = Array.isArray(rawAllow)
    ? rawAllow.filter((x): x is string => typeof x === 'string')
    : [];

  return {
    id: typeof data['id'] === 'string' ? data['id'] : String(data['id'] ?? ''),
    state: typeof data['state'] === 'string' ? data['state'] : 'unknown',
    size: typeof data['size'] === 'string' ? data['size'] : null,
    name: typeof data['name'] === 'string' ? data['name'] : null,
    template: typeof data['template'] === 'string' ? data['template'] : null,
    vcpus,
    memoryMib,
    labels,
    createdAt: typeof data['created_at'] === 'string' ? data['created_at'] : null,
    expiresAt,
    readyMs,
    forkOf: typeof data['fork_of'] === 'string' ? data['fork_of'] : null,
    bill,
    network: typeof data['network'] === 'string' ? data['network'] : null,
    allowHosts,
    raw: { ...data },
  };
}

export interface AmberClientOptions {
  apiKey?: string;
  siteUrl?: string;
  siteAddress?: string;
  sitePin?: string;
  passPubkeys?: string;
  /** Request timeout in milliseconds (default: 30_000). */
  timeoutMs?: number;
  /** TLS connect timeout in milliseconds (default: 10_000). */
  connectTimeoutMs?: number;
  /** Maximum idle pooled sockets per endpoint (default: 16). */
  maxPoolSize?: number;
  /** Maximum globally cached bound sessions (default: 16). */
  maxPrewarmedTotal?: number;
  /** Default lease TTL in seconds for `create()` and `fork()` (default: 3600; pass `null` for persistent). */
  defaultTtlSeconds?: number | null;
  /** Optional environment map override (primarily for tests). */
  env?: Readonly<Record<string, string | undefined>>;
  /** Optional home directory override (primarily for tests). */
  homeDir?: string | null;
}

export interface CreateSandboxOptions {
  size?: SandboxSize | string;
  name?: string;
  labels?: Record<string, string>;
  network?: NetworkMode;
  allowHosts?: readonly string[];
  template?: string;
  person?: PersonSpec;
  readyTimeoutMs?: number;
  /** Override client default TTL (`null` creates a persistent sandbox). */
  ttlSeconds?: number | null;
  idempotencyKey?: string;
}

export interface ListSandboxesOptions {
  labels?: Record<string, string>;
  name?: string;
}

export interface ExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  user?: SandboxUser;
  stdin?: Buffer | Uint8Array | string;
  /** Command timeout in milliseconds (in-box timeout_ms). */
  timeoutMs?: number;
  /** If true, throws `AmberCommandError` when `!result.ok`. */
  check?: boolean;
  onStdout?: (chunk: Buffer) => void;
  onStderr?: (chunk: Buffer) => void;
  signal?: AbortSignal;
}

export interface ExecDetachedOptions {
  cwd?: string;
  env?: Record<string, string>;
  user?: SandboxUser;
  timeoutMs?: number;
}

export interface WaitOptions {
  timeoutMs?: number;
}

export interface AttachOptions {
  timeoutMs?: number;
  onStdout?: (chunk: Buffer) => void;
  onStderr?: (chunk: Buffer) => void;
  signal?: AbortSignal;
}

export interface UploadOptions {
  mode?: number;
  user?: SandboxUser;
}

export interface DownloadOptions {
  user?: SandboxUser;
}

export interface ForkOptions {
  name?: string;
  labels?: Record<string, string>;
  size?: SandboxSize | string;
  readyTimeoutMs?: number;
  ttlSeconds?: number | null;
  idempotencyKey?: string;
}

export interface ForkManyOptions {
  maxConcurrency?: number;
  namePrefix?: string;
  labels?: Record<string, string>;
  size?: SandboxSize | string;
  readyTimeoutMs?: number;
  ttlSeconds?: number | null;
}

export interface LeaseHeartbeatOptions {
  /** Renewal interval in milliseconds (default: `(ttlSeconds * 1000) / 2`). */
  intervalMs?: number;
  onError?: (err: Error) => void;
}
