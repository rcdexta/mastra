/**
 * Amber Sandbox Provider
 *
 * A Firecracker microVM sandbox implementation for Mastra workspaces backed by
 * Amber's zero-dependency TLS 1.3 + COSE_Sign1 protocol client.
 *
 * @see https://sandbox.agent.cloud
 */

import crypto from 'node:crypto';

import type {
  InstructionsOption,
  MastraSandboxOptions,
  ProviderStatus,
  SandboxInfo,
  SandboxStartResult,
} from '@mastra/core/workspace';
import { MastraSandbox, SandboxNotReadyError } from '@mastra/core/workspace';

import { AmberApiError, AmberClient, DEFAULT_TTL_SECONDS } from '../client';
import type {
  ForkOptions,
  LeaseHeartbeatHandle,
  NetworkMode,
  Sandbox as AmberSdkSandbox,
  SandboxSize,
} from '../client';
import { AmberProcessManager, LOG_PREFIX } from './process-manager';

const RE_BOX_ID = /^box_[a-z2-7]{16}$/;

export interface AmberSandboxOptions extends Omit<MastraSandboxOptions, 'processes'> {
  /**
   * Optional sandbox identifier.
   *
   * - If omitted, a fresh sandbox is created on `start()` and deleted on `destroy()`.
   * - If set to an existing Amber box ID (`box_<16 base32 chars>`), `start()` attaches
   *   to that sandbox without taking ownership (`destroy()` will not delete it unless
   *   `deleteOnDestroy: true` is set).
   * - Otherwise, used as the sandbox's `name` on creation.
   */
  id?: string;
  /**
   * Amber API key. Falls back to `AMBER_API_KEY`, `AMBER_KEY`, `AMBER_KEY_FILE`,
   * `~/.amber/door`, or `~/.amber/key`.
   */
  apiKey?: string;
  /** Sandbox size preset (`'mu'`, `'s'`, `'m'`, or `'l'`). Defaults to `'mu'`. */
  size?: SandboxSize;
  /** Optional custom Amber template name. */
  template?: string;
  /**
   * Outbound network mode (`'none'`, `'trusted'`, or `'public'`).
   * Omit to use Amber's Level 0 default.
   */
  network?: NetworkMode;
  /**
   * Additional lowercase ASCII domains or `*.domain` wildcards when `network: 'trusted'`.
   */
  allowHosts?: readonly string[];
  /**
   * Lease TTL in seconds (default `3600`; pass `null` for persistent).
   * When set to a finite number, `AmberSandbox` automatically runs a background
   * lease heartbeat while active and stops it on `stop()` / `destroy()`.
   */
  ttlSeconds?: number | null;
  /** Optional key/value labels attached to newly created sandboxes. */
  labels?: Record<string, string>;
  /** Default command timeout in milliseconds. Per-command `timeout` wins. */
  timeout?: number;
  /** Override or extend the default agent instructions for this sandbox. */
  instructions?: InstructionsOption;
  /** Delete an attached (`box_...`) sandbox on `destroy()`. Defaults to `false` for attached boxes, `true` for created boxes. */
  deleteOnDestroy?: boolean;
  /** Testing/staging override for the Amber control plane URL. Leave unset in production. */
  siteUrl?: string;
  /** Testing/staging override for the control plane `HOST:PORT`. Leave unset in production. */
  siteAddress?: string;
  /** Testing/staging override for the control plane SPKI SHA-256 hex pin. Leave unset in production. */
  sitePin?: string;
  /** Testing/staging override for Ed25519 placement public keys. Leave unset in production. */
  passPubkeys?: string;
  /** Optional pre-configured `AmberClient` instance (for sharing pools or tests). */
  client?: AmberClient;
}

export class AmberSandbox extends MastraSandbox {
  readonly id: string;
  readonly name = 'AmberSandbox';
  readonly provider = 'amber';
  status: ProviderStatus = 'pending';

  declare readonly processes: AmberProcessManager;

  private _client: AmberClient | null = null;
  private readonly _injectedClient: boolean;
  private _sandbox: AmberSdkSandbox | null = null;
  private _knownSandboxId: string | null = null;
  private _heartbeat: LeaseHeartbeatHandle | null = null;
  private _createdAt: Date | null = null;
  private _owned = false;

  private readonly _requestedId?: string;
  private readonly _apiKey?: string;
  private readonly _size: SandboxSize;
  private readonly _template?: string;
  private readonly _network?: NetworkMode;
  private readonly _allowHosts?: readonly string[];
  private readonly _ttlSeconds: number | null;
  private readonly _labels?: Record<string, string>;
  private readonly _timeout?: number;
  private readonly _instructionsOverride?: InstructionsOption;
  private readonly _deleteOnDestroy?: boolean;
  private readonly _siteUrl?: string;
  private readonly _siteAddress?: string;
  private readonly _sitePin?: string;
  private readonly _passPubkeys?: string;

  constructor(options: AmberSandboxOptions = {}) {
    super({ ...options, name: 'AmberSandbox', processes: new AmberProcessManager() });

    this._requestedId = options.id;
    this.id = options.id ?? `amber-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    this._apiKey = options.apiKey;
    this._size = options.size ?? 'mu';
    this._template = options.template;
    this._network = options.network;
    this._allowHosts = options.allowHosts;
    this._ttlSeconds = options.ttlSeconds === undefined ? DEFAULT_TTL_SECONDS : options.ttlSeconds;
    this._labels = options.labels ? { ...options.labels } : undefined;
    this._timeout = options.timeout;
    this.defaultCommandTimeout = options.timeout;
    this._instructionsOverride = options.instructions;
    this._deleteOnDestroy = options.deleteOnDestroy;
    this._siteUrl = options.siteUrl;
    this._siteAddress = options.siteAddress;
    this._sitePin = options.sitePin;
    this._passPubkeys = options.passPubkeys;

    if (options.client) {
      this._client = options.client;
      this._injectedClient = true;
    } else {
      this._injectedClient = false;
    }
  }

  /** The underlying Amber SDK `Sandbox` handle. Throws if the sandbox has not been started. */
  get amberSandbox(): AmberSdkSandbox {
    if (!this._sandbox) {
      throw new SandboxNotReadyError(this.id);
    }
    return this._sandbox;
  }

  /** Default command timeout in milliseconds, if configured. */
  get defaultTimeout(): number | undefined {
    return this._timeout;
  }

  private getClient(): AmberClient {
    if (!this._client) {
      this._client = new AmberClient({
        apiKey: this._apiKey,
        siteUrl: this._siteUrl,
        siteAddress: this._siteAddress,
        sitePin: this._sitePin,
        passPubkeys: this._passPubkeys,
        defaultTtlSeconds: this._ttlSeconds,
      });
    }
    return this._client;
  }

  // ---------------------------------------------------------------------------
  // Lifecycle
  // ---------------------------------------------------------------------------

  async start(): Promise<SandboxStartResult> {
    if (this._sandbox) {
      return { outcome: 'connected' };
    }

    const client = this.getClient();

    // Reconnect to a previously started sandbox (e.g. after stop()) without creating a duplicate.
    if (this._knownSandboxId) {
      const sb = await client.get(this._knownSandboxId);
      this._sandbox = sb;
      this._createdAt = sb.info.createdAt ? new Date(sb.info.createdAt) : (this._createdAt ?? new Date());
      this._startHeartbeatIfNeeded(sb);
      this.logger.debug(`${LOG_PREFIX} Reconnected to sandbox`, { id: sb.id });
      return { outcome: 'connected' };
    }

    // Attach to an existing Amber box ID when explicitly supplied.
    if (this._requestedId && RE_BOX_ID.test(this._requestedId)) {
      const sb = await client.get(this._requestedId);
      this._sandbox = sb;
      this._knownSandboxId = sb.id;
      this._owned = false;
      this._createdAt = sb.info.createdAt ? new Date(sb.info.createdAt) : new Date();
      this._startHeartbeatIfNeeded(sb);
      this.logger.debug(`${LOG_PREFIX} Attached to existing sandbox`, { id: sb.id });
      return { outcome: 'connected' };
    }

    // Tag creation with a unique label so even if the site call times out/504s mid-flight,
    // we can deterministically sweep any orphaned box before propagating the error.
    const createToken = `m_${crypto.randomBytes(6).toString('hex')}`;
    const createLabels: Record<string, string> = {
      ...(this._labels ?? {}),
      mastra_create_id: createToken,
    };

    let sb: AmberSdkSandbox;
    try {
      sb = await client.create({
        size: this._size,
        ...(this._requestedId && { name: this._requestedId }),
        labels: createLabels,
        ...(this._network !== undefined && { network: this._network }),
        ...(this._allowHosts !== undefined && { allowHosts: this._allowHosts }),
        ...(this._template !== undefined && { template: this._template }),
        ttlSeconds: this._ttlSeconds,
      });
    } catch (error) {
      // Best-effort sweep for any box created on the site before a 504/connection drop.
      await this._sweepOrphanByCreateToken(client, createToken);
      throw error;
    }

    this._sandbox = sb;
    this._knownSandboxId = sb.id;
    this._owned = true;
    this._createdAt = sb.info.createdAt ? new Date(sb.info.createdAt) : new Date();
    this._startHeartbeatIfNeeded(sb);
    this.logger.debug(`${LOG_PREFIX} Sandbox created`, { id: sb.id, size: this._size });
    return { outcome: 'created' };
  }

  /**
   * Release local resources: stop the lease heartbeat, kill tracked background processes,
   * and close pooled TLS connections. Does NOT delete the remote sandbox, and remembers
   * its ID so a subsequent `start()` reconnects and `destroy()` deletes owned sandboxes.
   */
  async stop(): Promise<void> {
    this._stopHeartbeat();
    await this._killTrackedProcesses();
    this._sandbox?.close();
    this._sandbox = null;
    if (!this._injectedClient && this._client) {
      this._client.close();
      this._client = null;
    }
  }

  /**
   * Stop local processes/heartbeat, delete the remote sandbox when owned (or when
   * `deleteOnDestroy: true`), and close the underlying client connections.
   * A sandbox that no longer exists (404/410) is treated as already destroyed.
   * On transient delete failure, local handles are closed while keeping the sandbox ID
   * so a subsequent `destroy()` call can retry deletion without leaking the box.
   */
  async destroy(): Promise<void> {
    this._stopHeartbeat();
    await this._killTrackedProcesses();
    const sb = this._sandbox;
    const knownId = sb?.id ?? this._knownSandboxId;
    const shouldDelete = this._deleteOnDestroy ?? this._owned;

    try {
      if (knownId && shouldDelete) {
        try {
          if (sb) {
            await sb.delete();
          } else {
            await this.getClient().delete(knownId);
          }
        } catch (error) {
          if (!(error instanceof AmberApiError && (error.status === 404 || error.status === 410))) {
            sb?.close();
            this._sandbox = null;
            throw error;
          }
        }
        this._sandbox = null;
        this._knownSandboxId = null;
        this._owned = false;
      } else {
        sb?.close();
        this._sandbox = null;
        this._knownSandboxId = null;
        this._owned = false;
      }
    } finally {
      if (!this._injectedClient && this._client) {
        this._client.close();
        this._client = null;
      }
    }
  }

  /**
   * Copy-on-write fork this sandbox's ext4 disk into a new Amber SDK `Sandbox` handle.
   * Callers should run `sync` before forking so buffered disk writes are visible in the child.
   */
  async fork(options: ForkOptions = {}): Promise<AmberSdkSandbox> {
    await this.ensureRunning();
    return this.amberSandbox.fork(options);
  }

  private _startHeartbeatIfNeeded(sb: AmberSdkSandbox): void {
    this._stopHeartbeat();
    if (this._ttlSeconds !== null && this._ttlSeconds >= 2) {
      this._heartbeat = sb.startLeaseHeartbeat(this._ttlSeconds, {
        onError: error => {
          this.logger.warn(`${LOG_PREFIX} Lease heartbeat failed`, { id: sb.id, error: error.message });
        },
      });
    }
  }

  private _stopHeartbeat(): void {
    if (this._heartbeat) {
      this._heartbeat.stop();
      this._heartbeat = null;
    }
  }

  private async _sweepOrphanByCreateToken(client: AmberClient, createToken: string): Promise<void> {
    try {
      const orphans = await client.list({ labels: { mastra_create_id: createToken } });
      for (const orphan of orphans) {
        if (orphan.id) {
          await client.delete(orphan.id).catch(() => {});
        }
      }
    } catch {
      // Best-effort sweep only; never mask the original create error.
    }
  }

  private async _killTrackedProcesses(): Promise<void> {
    await this.processes.killAll().catch(error => {
      this.logger.warn(`${LOG_PREFIX} Failed to kill background processes`, { error });
    });
  }

  // ---------------------------------------------------------------------------
  // Info & Instructions
  // ---------------------------------------------------------------------------

  async getInfo(): Promise<SandboxInfo> {
    const sb = this._sandbox;
    return {
      id: this.id,
      name: this.name,
      provider: this.provider,
      status: this.status,
      createdAt: this._createdAt ?? new Date(),
      metadata: {
        size: this._size,
        ...(sb && {
          sandboxId: sb.id,
          sandboxState: sb.info.state,
          ...(sb.info.template && { template: sb.info.template }),
          ...(sb.info.network && { network: sb.info.network }),
          ...(sb.info.expiresAt && { expiresAt: sb.info.expiresAt }),
        }),
      },
    };
  }

  getInstructions(): string {
    const defaultInstructions = this._buildDefaultInstructions();
    if (typeof this._instructionsOverride === 'string') {
      return this._instructionsOverride;
    }
    if (typeof this._instructionsOverride === 'function') {
      return this._instructionsOverride({ defaultInstructions });
    }
    return defaultInstructions;
  }

  private _buildDefaultInstructions(): string {
    const parts = [
      'Amber Firecracker microVM sandbox: an isolated Linux microVM with persistent ext4 disk and fast pause/wake.',
      this.workingDirectory
        ? `Commands run in ${this.workingDirectory} by default.`
        : 'Commands run in the default sandbox directory.',
    ];
    if (this._timeout !== undefined) {
      parts.push(`Default command timeout: ${Math.ceil(this._timeout / 1000)}s.`);
    }
    return parts.join(' ');
  }
}
