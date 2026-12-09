/**
 * Amber Process Manager
 *
 * Runs each spawned command over an upgraded `amber-frames` stream inside the
 * Amber Firecracker microVM, streaming stdout/stderr into `ProcessHandle` buffers
 * as chunks arrive. Killing a process aborts the stream (which causes Amber's
 * in-box agent to terminate the command cgroup).
 */

import { StringDecoder } from 'node:string_decoder';

import type { CommandResult, ProcessInfo, SpawnProcessOptions } from '@mastra/core/workspace';
import { ProcessHandle, SandboxProcessManager, UnsupportedStdinCloseError } from '@mastra/core/workspace';

import type { ExecResult } from '../client';
import type { AmberSandbox } from './index';

export const LOG_PREFIX = '[AmberSandbox]';

const KILLED_EXIT_CODE = 137;
const TIMEOUT_EXIT_CODE = 124;

class AmberProcessHandle extends ProcessHandle {
  readonly pid: string;

  private readonly _startTime = Date.now();
  private readonly _abortController = new AbortController();
  private readonly _done: Promise<void>;
  private _exitCode: number | undefined;
  private _killed = false;
  private _timedOut = false;
  private _timeoutId: ReturnType<typeof setTimeout> | undefined;
  private _error: Error | undefined;

  constructor(
    pid: string,
    execPromise: (args: {
      onStdout: (chunk: Buffer) => void;
      onStderr: (chunk: Buffer) => void;
      signal: AbortSignal;
    }) => Promise<ExecResult>,
    options: SpawnProcessOptions,
    timeout: number | undefined,
  ) {
    super(options);
    this.pid = pid;

    if (timeout !== undefined && timeout > 0) {
      this._timeoutId = setTimeout(() => {
        this._timedOut = true;
        void this.kill();
      }, timeout);
      this._timeoutId.unref?.();
    }

    const stdoutDecoder = new StringDecoder('utf8');
    const stderrDecoder = new StringDecoder('utf8');
    const flushDecoders = () => {
      const tailOut = stdoutDecoder.end();
      if (tailOut) this.emitStdout(tailOut);
      const tailErr = stderrDecoder.end();
      if (tailErr) this.emitStderr(tailErr);
    };

    this._done = execPromise({
      onStdout: chunk => {
        const text = stdoutDecoder.write(chunk);
        if (text) this.emitStdout(text);
      },
      onStderr: chunk => {
        const text = stderrDecoder.write(chunk);
        if (text) this.emitStderr(text);
      },
      signal: this._abortController.signal,
    })
      .then(res => {
        clearTimeout(this._timeoutId);
        flushDecoders();
        if (this._timedOut || res.timedOut) {
          this._timedOut = true;
          this._exitCode = TIMEOUT_EXIT_CODE;
        } else if (this._killed) {
          this._exitCode = KILLED_EXIT_CODE;
        } else {
          this._exitCode = res.returncode;
        }
        this.notifyExited();
      })
      .catch((error: unknown) => {
        clearTimeout(this._timeoutId);
        flushDecoders();
        if (this._timedOut) {
          this._exitCode = TIMEOUT_EXIT_CODE;
        } else if (this._killed) {
          this._exitCode = KILLED_EXIT_CODE;
        } else {
          this._error = error instanceof Error ? error : new Error(String(error));
          this._exitCode = 1;
        }
        this.notifyExited();
      });
  }

  get exitCode(): number | undefined {
    return this._exitCode;
  }

  async wait(): Promise<CommandResult> {
    await this._done;
    const exitCode = this._exitCode ?? 1;
    let stderr = this.stderr;
    if (exitCode !== 0 && !stderr && this._error && !this._killed && !this._timedOut) {
      stderr = this._error.message;
    }
    return {
      success: exitCode === 0,
      exitCode,
      stdout: this.stdout,
      stderr,
      executionTimeMs: Date.now() - this._startTime,
      ...(this._killed && { killed: true }),
      ...(this._timedOut && { timedOut: true }),
    };
  }

  async kill(): Promise<boolean> {
    if (this._exitCode !== undefined || this._killed) {
      return false;
    }
    this._killed = true;
    clearTimeout(this._timeoutId);
    // Closing the upgraded amber-frames stream causes Amber's in-box agent to kill the command cgroup.
    this._abortController.abort();
    return true;
  }

  async sendStdin(_data: string): Promise<void> {
    throw new Error(`${LOG_PREFIX} Interactive sendStdin() is not supported on non-interactive exec streams`);
  }

  override async closeStdin(): Promise<void> {
    throw new UnsupportedStdinCloseError(`${LOG_PREFIX} closeStdin() is not supported on non-interactive exec streams`);
  }
}

export class AmberProcessManager extends SandboxProcessManager<AmberSandbox> {
  private _spawnCounter = 0;

  async spawn(command: string, options: SpawnProcessOptions = {}): Promise<ProcessHandle> {
    await this.sandbox.ensureRunning();
    const sb = this.sandbox.amberSandbox;

    const env = Object.fromEntries(
      Object.entries(options.env ?? {}).filter((entry): entry is [string, string] => entry[1] !== undefined),
    );
    const cwd = options.cwd ?? this.sandbox.workingDirectory;
    const timeout = options.timeout;

    const pid = `amber-proc-${Date.now().toString(36)}-${(++this._spawnCounter).toString(36)}`;
    const handle = new AmberProcessHandle(
      pid,
      ({ onStdout, onStderr, signal }) =>
        sb.exec(['sh', '-c', command], {
          ...(cwd && { cwd }),
          ...(Object.keys(env).length > 0 && { env }),
          ...(timeout !== undefined && timeout > 0 && { timeoutMs: timeout }),
          onStdout,
          onStderr,
          signal,
        }),
      options,
      timeout,
    );
    this._tracked.set(pid, handle);
    return handle;
  }

  async list(): Promise<ProcessInfo[]> {
    return [...this._tracked.values()].map(handle => ({
      pid: handle.pid,
      command: handle.command,
      running: handle.exitCode === undefined,
      ...(handle.exitCode !== undefined && { exitCode: handle.exitCode }),
    }));
  }

  /** Kill every running process spawned by this instance. Does not start the sandbox. */
  async killAll(): Promise<void> {
    const running = [...this._tracked.values()].filter(handle => handle.exitCode === undefined);
    await Promise.all(
      running.map(async handle => {
        const killed = await handle.kill();
        if (killed) {
          await handle.wait().catch(() => {});
        }
        this.release(handle.pid);
      }),
    );
  }
}
