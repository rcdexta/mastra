/**
 * Exception hierarchy for `@amber-sandbox/sdk`.
 *
 * Error messages intentionally redact raw Door IP addresses, internal hostnames,
 * SPKI pins, API keys, and pass tokens (Principle #2, PLC-8, FM-3).
 */

import type { ExecResult } from './models';

const RE_IPV4_PORT = /\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g;
const RE_IPV6_BRACKET = /\[[0-9a-fA-F:]+\](?::\d{1,5})?/g;
const RE_HEX64 = /\b[0-9a-fA-F]{64}\b/g;
const RE_AUTH_TOKEN = /\b(?:Bearer|AmberPass)\s+[A-Za-z0-9._~+/=-]+/gi;
const RE_AMBER_KEY = /\b(?:amber_[A-Za-z0-9_-]{20,}|amk_[A-Za-z0-9_-]+)\b/g;
const RE_INTERNAL_HOST = /\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.ac0\.app\b/gi;

/** Redacts infrastructure internals (raw IPs, SPKI pins, bearer/pass tokens, API keys) from error text. */
export function sanitizeErrorText(text: string): string {
  return text
    .replace(RE_AUTH_TOKEN, '[redacted]')
    .replace(RE_AMBER_KEY, '[redacted]')
    .replace(RE_HEX64, '[redacted]')
    .replace(RE_INTERNAL_HOST, '[redacted]')
    .replace(RE_IPV6_BRACKET, '[redacted]')
    .replace(RE_IPV4_PORT, '[redacted]');
}

/** Base exception for all Amber SDK errors. */
export class AmberError extends Error {
  /**
   * After a failed or interrupted host fork batch, lists reserved child IDs
   * whose cleanup could not be confirmed, in batch order.
   */
  public unresolvedChildIds: readonly string[] = [];

  constructor(message: string, options?: ErrorOptions) {
    super(sanitizeErrorText(message), options);
    this.name = new.target.name;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** Invalid or missing SDK configuration or credentials. */
export class AmberConfigError extends AmberError {}

/** Signed placement answer failed cryptographic or claim verification. */
export class AmberPlacementError extends AmberError {}

/**
 * Server certificate failed SPKI pin, validity date, or SAN verification.
 * Always raised before any HTTP request bytes or credentials are transmitted.
 */
export class AmberTlsPinError extends AmberError {}

/** Streaming protocol or transport error. */
export class AmberStreamError extends AmberError {}

/** Connection closed or broke before a valid End frame was received. */
export class AmberStreamDroppedError extends AmberStreamError {}

/** A command was asked to stop and the sandbox did not confirm in time that it ended. */
export class AmberStopUnconfirmedError extends AmberStreamError {}

/** Malformed HTTP response, binary frame, or End payload. */
export class AmberProtocolError extends AmberStreamError {}

/** Byte count or SHA-256 digest of a file transfer did not match the sandbox. */
export class AmberCopyMismatchError extends AmberStreamError {}

/** Operation exceeded its client-side deadline. */
export class AmberTimeoutError extends AmberError {}

export interface AmberApiErrorInit {
  status: number;
  code: string;
  message: string;
  fix?: string;
  retryable?: boolean;
  data?: Record<string, unknown> | null;
  exitCode?: number | null;
}

/** Structured error returned by the Amber site or a sandbox host. */
export class AmberApiError extends AmberError {
  public readonly status: number;
  public readonly code: string;
  public readonly apiMessage: string;
  public readonly fix: string;
  public readonly retryable: boolean;
  public readonly data: Record<string, unknown> | null;
  public readonly exitCode: number | null;

  constructor(init: AmberApiErrorInit) {
    const cleanMsg = sanitizeErrorText(init.message);
    const cleanFix = init.fix ? sanitizeErrorText(init.fix) : '';
    const summary = cleanFix
      ? `[${init.status} ${init.code}] ${cleanMsg} (fix: ${cleanFix})`
      : `[${init.status} ${init.code}] ${cleanMsg}`;
    super(summary);
    this.status = init.status;
    this.code = init.code;
    this.apiMessage = cleanMsg;
    this.fix = cleanFix;
    this.retryable = init.retryable ?? false;
    this.data = init.data ?? null;
    this.exitCode = init.exitCode ?? null;
  }

  static fromHttp(status: number, body: Buffer, defaultFix = 'try again'): AmberApiError {
    let code = 'internal';
    let message = `request failed with HTTP ${status}`;
    let fix = '';
    let retryable = status === 429 || status === 502 || status === 503 || status === 504;
    let data: Record<string, unknown> | null = null;

    if (body.length > 0) {
      let parsed: unknown = null;
      try {
        parsed = JSON.parse(body.toString('utf8'));
      } catch {
        parsed = null;
      }
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        const errObj = obj['error'];
        if (errObj !== null && typeof errObj === 'object' && !Array.isArray(errObj)) {
          const e = errObj as Record<string, unknown>;
          if (typeof e['code'] === 'string' && e['code'].length > 0) {
            code = e['code'];
          }
          if (typeof e['message'] === 'string' && e['message'].length > 0) {
            message = e['message'];
          }
          if (typeof e['fix'] === 'string') {
            fix = e['fix'];
          }
          if (typeof e['retryable'] === 'boolean') {
            retryable = e['retryable'];
          }
          if (e['data'] !== null && typeof e['data'] === 'object' && !Array.isArray(e['data'])) {
            data = e['data'] as Record<string, unknown>;
          }
        } else if (typeof obj['message'] === 'string' && obj['message'].length > 0) {
          message = obj['message'];
        }
      }
    }

    if (!fix) {
      if (status === 401) {
        fix = 'run `amber login --check`, or sign in again with `amber login`';
      } else if (status === 404) {
        fix = 'check the sandbox ID or run `amber ls` to list your sandboxes';
      } else if (status === 429 || status === 503) {
        fix = 'try again in a moment';
      } else {
        fix = defaultFix;
      }
    }

    return classifyApiError({ status, code, message, fix, retryable, data });
  }

  static fromEndFrame(end: Record<string, unknown>): AmberApiError | null {
    const errVal = end['error'];
    if (errVal === null || typeof errVal !== 'object' || Array.isArray(errVal)) {
      return null;
    }
    const err = errVal as Record<string, unknown>;
    const code = typeof err['code'] === 'string' && err['code'].length > 0 ? err['code'] : 'internal';
    const message =
      typeof err['message'] === 'string' && err['message'].length > 0
        ? err['message']
        : 'the sandbox reported a failure';
    const rawExit = end['exit_code'];
    const exitCode = typeof rawExit === 'number' && Number.isInteger(rawExit) ? rawExit : null;

    const statusMap: Record<string, [number, string]> = {
      usage: [400, 'check the request arguments'],
      not_started: [422, 'check that the executable exists and is runnable inside the sandbox'],
      copy_failed: [422, 'check the path and permissions inside the sandbox'],
      port_closed: [502, 'start a server on that port inside the sandbox, then retry'],
      box_lost: [502, 'check whether the sandbox still exists'],
      service_restarting: [503, 'retry in a moment'],
      not_found: [404, 'check the run ID; a sandbox remembers its 16 most recent runs'],
      busy: [409, 'wait for an active run to finish or stop one before starting another'],
      access_ended: [401, 're-authenticate or verify sandbox access'],
    };
    const [status, fix] = statusMap[code] ?? [502, 'retry or inspect sandbox state'];
    const retryable = code === 'service_restarting' || code === 'busy';
    return classifyApiError({
      status,
      code,
      message,
      fix,
      retryable,
      data: null,
      exitCode,
    });
  }
}

/** Authentication or authorization refusal (HTTP 401/403). */
export class AmberAuthError extends AmberApiError {}

/** Requested sandbox or run was not found or was deleted (HTTP 404/410). */
export class AmberNotFoundError extends AmberApiError {}

/** Resource conflict, moved placement, or idempotency mismatch (HTTP 409). */
export class AmberConflictError extends AmberApiError {}

/** Rate or concurrency limit reached (HTTP 429). */
export class AmberRateLimitError extends AmberApiError {
  get retryAfterMs(): number | null {
    if (this.data) {
      const val = this.data['retry_after_ms'];
      if (typeof val === 'number' && Number.isInteger(val)) {
        return val;
      }
    }
    return null;
  }
}

/** Raised by `exec(..., { check: true })` when a command exits non-zero, by signal, or times out. */
export class AmberCommandError extends AmberError {
  public readonly result: ExecResult;

  constructor(result: ExecResult) {
    let detail = `command failed with exit code ${result.returncode}`;
    if (result.timedOut) {
      detail = 'command timed out';
    } else if (result.signal !== null) {
      detail = `command terminated by signal ${result.signal}`;
    }
    if (result.stderr.length > 0) {
      const snippet = result.stderrText.trim().slice(0, 200);
      if (snippet.length > 0) {
        detail = `${detail}: ${snippet}`;
      }
    }
    super(detail);
    this.result = result;
  }
}

export function classifyApiError(init: AmberApiErrorInit): AmberApiError {
  if (init.status === 401 || init.status === 403) {
    return new AmberAuthError(init);
  }
  if (init.status === 404 || init.status === 410) {
    return new AmberNotFoundError(init);
  }
  if (init.status === 409) {
    return new AmberConflictError(init);
  }
  if (init.status === 429) {
    return new AmberRateLimitError(init);
  }
  return new AmberApiError(init);
}
