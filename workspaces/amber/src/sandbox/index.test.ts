/**
 * Amber Sandbox Provider Unit Tests
 *
 * Covers lifecycle (create, attach, orphan sweep on create failure, stop vs destroy,
 * lease heartbeat, fork), command execution & streaming, background processes,
 * editor provider config sanitization, and vendored client TLS pinning / cleanup.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';

import { SandboxNotReadyError, UnsupportedStdinCloseError } from '@mastra/core/workspace';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { AmberApiError, AmberClient, AmberConfigError, AmberTlsPinError } from '../client';
import type {
  ExecOptions,
  ExecResult,
  LeaseHeartbeatHandle,
  Sandbox as AmberSdkSandbox,
  SandboxInfo as AmberSdkSandboxInfo,
} from '../client';
import { cborBytes, cborEncode, cborMap, cborText, cborUInt } from '../client/cbor';
import { readDoorFileStrict, resolveSiteConfig, verifyDoorTrust } from '../client/config';
import { sanitizeErrorText } from '../client/errors';
import { httpExchange, httpUpgrade, PreSendError, TransportIoError } from '../client/http';
import { AAD_PLACEMENT, b64urlEncode, ed25519PublicFromSeed, ISSUER, keyIdOf, sign1WithSeed } from '../client/pass';
import type { BufferedTlsSocket } from '../client/tls';
import { amberSandboxProvider } from '../provider';
import { AmberSandbox } from './index';

interface FakeExecCall {
  cmd: string[];
  options: ExecOptions;
  abortController?: AbortController;
}

function makeFakeSdkSandbox(overrides: Partial<AmberSdkSandboxInfo> = {}) {
  const execCalls: FakeExecCall[] = [];
  let onExec: ((cmd: string[], options: ExecOptions) => Promise<ExecResult>) | undefined;
  const heartbeatStop = vi.fn();
  const heartbeat: LeaseHeartbeatHandle = { stop: heartbeatStop };

  const info: AmberSdkSandboxInfo = {
    id: overrides.id ?? 'box_abcdefghijklmnop',
    state: overrides.state ?? 'running',
    name: overrides.name ?? 'test-box',
    size: overrides.size ?? 'mu',
    template: overrides.template,
    network: overrides.network ?? 'public',
    labels: overrides.labels ?? {},
    createdAt: overrides.createdAt ?? '2026-04-01T00:00:00Z',
    expiresAt: overrides.expiresAt ?? '2026-04-01T01:00:00Z',
  };

  const sandbox = {
    id: info.id,
    info,
    exec: vi.fn(async (cmd: string[], options: ExecOptions = {}): Promise<ExecResult> => {
      execCalls.push({ cmd, options });
      if (onExec) {
        return onExec(cmd, options);
      }
      return {
        returncode: 0,
        stdout: Buffer.alloc(0),
        stderr: Buffer.alloc(0),
        stdoutText: '',
        stderrText: '',
        timedOut: false,
      };
    }),
    startLeaseHeartbeat: vi.fn(() => heartbeat),
    delete: vi.fn(async () => {}),
    close: vi.fn(),
    fork: vi.fn(),
  };

  return {
    sandbox: sandbox as unknown as AmberSdkSandbox,
    raw: sandbox,
    execCalls,
    heartbeatStop,
    setOnExec(fn: (cmd: string[], options: ExecOptions) => Promise<ExecResult>) {
      onExec = fn;
    },
  };
}

function makeFakeClient(sdkSandbox = makeFakeSdkSandbox()) {
  const client = {
    create: vi.fn(async () => sdkSandbox.sandbox),
    get: vi.fn(async () => sdkSandbox.sandbox),
    list: vi.fn(async () => [] as AmberSdkSandboxInfo[]),
    delete: vi.fn(async () => {}),
    close: vi.fn(),
  };
  return {
    client: client as unknown as AmberClient,
    raw: client,
    sdkSandbox,
  };
}

function makeResult(overrides: Partial<ExecResult> = {}): ExecResult {
  const stdout = overrides.stdout ?? Buffer.from(overrides.stdoutText ?? '');
  const stderr = overrides.stderr ?? Buffer.from(overrides.stderrText ?? '');
  return {
    returncode: overrides.returncode ?? 0,
    stdout,
    stderr,
    stdoutText: overrides.stdoutText ?? stdout.toString('utf8'),
    stderrText: overrides.stderrText ?? stderr.toString('utf8'),
    timedOut: overrides.timedOut ?? false,
  };
}

describe('AmberSandbox', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe('constructor', () => {
    it('sets defaults and generates an id when omitted', () => {
      const sb = new AmberSandbox();
      expect(sb.id).toMatch(/^amber-[a-z0-9]+-[a-z0-9]+$/);
      expect(sb.name).toBe('AmberSandbox');
      expect(sb.provider).toBe('amber');
      expect(sb.status).toBe('pending');
      expect(sb.supportsCheckpoints).toBe(false);
      expect(() => sb.amberSandbox).toThrow(SandboxNotReadyError);
    });

    it('uses explicit id when provided', () => {
      const sb = new AmberSandbox({ id: 'my-sandbox' });
      expect(sb.id).toBe('my-sandbox');
    });
  });

  describe('start', () => {
    it('creates a new sandbox with mastra_create_id label and starts lease heartbeat', async () => {
      const { client, raw, sdkSandbox } = makeFakeClient();
      const sb = new AmberSandbox({
        id: 'agent-box',
        client,
        size: 's',
        template: 'node-22',
        network: 'trusted',
        allowHosts: ['api.example.com'],
        ttlSeconds: 1800,
        labels: { env: 'test' },
      });

      await expect(sb.start()).resolves.toEqual({ outcome: 'created' });
      expect(sb.status).toBe('running');
      expect(raw.create).toHaveBeenCalledTimes(1);
      expect(raw.create).toHaveBeenCalledWith(
        expect.objectContaining({
          size: 's',
          name: 'agent-box',
          template: 'node-22',
          network: 'trusted',
          allowHosts: ['api.example.com'],
          ttlSeconds: 1800,
          labels: expect.objectContaining({
            env: 'test',
            mastra_create_id: expect.stringMatching(/^m_[0-9a-f]{12}$/),
          }),
        }),
      );
      expect(sdkSandbox.raw.startLeaseHeartbeat).toHaveBeenCalledWith(
        1800,
        expect.objectContaining({ onError: expect.any(Function) }),
      );
    });

    it('attaches to an existing Amber box ID without creating a new sandbox', async () => {
      const existingId = 'box_abcdefgh234567ab';
      const sdkSandbox = makeFakeSdkSandbox({ id: existingId });
      const { client, raw } = makeFakeClient(sdkSandbox);
      const sb = new AmberSandbox({ id: existingId, client });

      await expect(sb.start()).resolves.toEqual({ outcome: 'connected' });
      expect(raw.get).toHaveBeenCalledWith(existingId);
      expect(raw.create).not.toHaveBeenCalled();

      // Attached sandboxes are not deleted on destroy() by default.
      await sb._destroy();
      expect(sdkSandbox.raw.delete).not.toHaveBeenCalled();
      expect(sdkSandbox.raw.close).toHaveBeenCalledTimes(1);
      expect(sdkSandbox.heartbeatStop).toHaveBeenCalledTimes(1);
    });

    it('deletes an attached sandbox on destroy() when deleteOnDestroy is true', async () => {
      const existingId = 'box_abcdefgh234567ac';
      const sdkSandbox = makeFakeSdkSandbox({ id: existingId });
      const { client } = makeFakeClient(sdkSandbox);
      const sb = new AmberSandbox({ id: existingId, client, deleteOnDestroy: true });

      await sb.start();
      await sb._destroy();
      expect(sdkSandbox.raw.delete).toHaveBeenCalledTimes(1);
    });

    it('does not start lease heartbeat when ttlSeconds is null (persistent)', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      const sb = new AmberSandbox({ client, ttlSeconds: null });

      await sb.start();
      expect(sdkSandbox.raw.startLeaseHeartbeat).not.toHaveBeenCalled();
    });

    it('sweeps orphaned sandbox by mastra_create_id if create() fails', async () => {
      const { client, raw } = makeFakeClient();
      let capturedToken = '';
      raw.create.mockImplementationOnce(async (opts?: { labels?: Record<string, string> }) => {
        capturedToken = opts?.labels?.mastra_create_id ?? '';
        throw new AmberApiError({ status: 504, code: 'service_unreachable', message: 'gateway timeout' });
      });
      raw.list.mockResolvedValueOnce([{ id: 'box_orphan234567abcd', state: 'running' }]);

      const sb = new AmberSandbox({ client });
      await expect(sb.start()).rejects.toThrow(/gateway timeout/);

      expect(capturedToken).toMatch(/^m_[0-9a-f]{12}$/);
      expect(raw.list).toHaveBeenCalledWith({ labels: { mastra_create_id: capturedToken } });
      expect(raw.delete).toHaveBeenCalledWith('box_orphan234567abcd');
    });

    it('passes the outcome to onStart', async () => {
      const { client } = makeFakeClient();
      const onStart = vi.fn();
      const sb = new AmberSandbox({ client, onStart });

      await sb.start();
      expect(onStart).toHaveBeenCalledWith(expect.objectContaining({ outcome: 'created' }));
    });
  });

  describe('executeCommand', () => {
    it('executes commands via sh -c with quoted args, cwd, and merged env', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      sdkSandbox.setOnExec(async (_cmd, options) => {
        options.onStdout?.(Buffer.from('hello world\n'));
        return makeResult({ returncode: 0, stdoutText: 'hello world\n' });
      });

      const sb = new AmberSandbox({
        client,
        workingDirectory: '/workspace',
        env: { BASE: '1', OVERRIDE: 'base' },
      });
      sb.setEnv(env => ({ ...env, RUNTIME: 'yes' }));

      const res = await sb.executeCommand!('echo', ['hello world'], {
        env: { OVERRIDE: 'cmd' },
      });

      expect(res).toMatchObject({
        success: true,
        exitCode: 0,
        stdout: 'hello world\n',
        stderr: '',
      });
      expect(sdkSandbox.execCalls[0]!.cmd).toEqual(['sh', '-c', "echo 'hello world'"]);
      expect(sdkSandbox.execCalls[0]!.options).toMatchObject({
        cwd: '/workspace',
        env: { BASE: '1', RUNTIME: 'yes', OVERRIDE: 'cmd' },
      });
    });

    it('preserves multi-byte UTF-8 characters split across stream chunks', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      const emoji = Buffer.from('amber \u{1f525} ok', 'utf8');
      sdkSandbox.setOnExec(async (_cmd, options) => {
        // Split right in the middle of the 4-byte UTF-8 sequence.
        options.onStdout?.(emoji.subarray(0, 8));
        options.onStdout?.(emoji.subarray(8));
        return makeResult({ returncode: 0, stdout: emoji });
      });

      const chunks: string[] = [];
      const sb = new AmberSandbox({ client });
      const res = await sb.executeCommand!('echo', [], { onStdout: c => chunks.push(c) });
      expect(res.stdout).toBe('amber \u{1f525} ok');
      expect(chunks.join('')).toBe('amber \u{1f525} ok');
    });

    it('returns non-zero exit codes and stderr', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      sdkSandbox.setOnExec(async (_cmd, options) => {
        options.onStderr?.(Buffer.from('boom\n'));
        return makeResult({ returncode: 7, stderrText: 'boom\n' });
      });

      const sb = new AmberSandbox({ client });
      const res = await sb.executeCommand!('false');
      expect(res).toMatchObject({ success: false, exitCode: 7, stderr: 'boom\n' });
    });

    it('aborts the stream and reports timedOut (exit 124) on timeout', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      let signalAborted = false;
      sdkSandbox.setOnExec(
        (_cmd, options) =>
          new Promise((_resolve, reject) => {
            options.signal?.addEventListener('abort', () => {
              signalAborted = true;
              reject(new Error('aborted'));
            });
          }),
      );

      const sb = new AmberSandbox({ client, timeout: 25 });
      const res = await sb.executeCommand!('sleep 60');
      expect(signalAborted).toBe(true);
      expect(res).toMatchObject({ success: false, exitCode: 124, timedOut: true, killed: true });
    });

    it('kills the command when abortSignal aborts', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      let signalAborted = false;
      sdkSandbox.setOnExec(
        (_cmd, options) =>
          new Promise((_resolve, reject) => {
            options.signal?.addEventListener('abort', () => {
              signalAborted = true;
              reject(new Error('aborted'));
            });
          }),
      );

      const controller = new AbortController();
      const sb = new AmberSandbox({ client });
      const pending = sb.executeCommand!('sleep 60', [], { abortSignal: controller.signal });
      await vi.waitFor(() => expect(sdkSandbox.execCalls).toHaveLength(1));
      controller.abort();

      const res = await pending;
      expect(signalAborted).toBe(true);
      expect(res).toMatchObject({ success: false, exitCode: 137, killed: true });
    });
  });

  describe('processes', () => {
    it('tracks spawned background processes and kills them via killAll()', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      sdkSandbox.setOnExec(
        (_cmd, options) =>
          new Promise((_resolve, reject) => {
            options.onStdout?.(Buffer.from('ready\n'));
            options.signal?.addEventListener('abort', () => reject(new Error('aborted')));
          }),
      );

      const sb = new AmberSandbox({ client, timeout: 50 });
      const handle = await sb.processes.spawn('node server.js');

      const running = await sb.processes.list();
      expect(running).toHaveLength(1);
      expect(running[0]).toMatchObject({ pid: handle.pid, command: 'node server.js', running: true });
      // Background processes do not inherit defaultCommandTimeout.
      expect(sdkSandbox.execCalls[0]!.options.timeoutMs).toBeUndefined();

      await expect(handle.sendStdin('x')).rejects.toThrow(/not supported/);
      await expect(handle.closeStdin()).rejects.toThrow(UnsupportedStdinCloseError);

      await sb.processes.killAll();
      const res = await handle.wait();
      expect(res).toMatchObject({ success: false, exitCode: 137, killed: true });
    });
  });

  describe('stop, destroy, fork, info, instructions', () => {
    it('stop() releases local resources without deleting the remote sandbox', async () => {
      const { client, raw, sdkSandbox } = makeFakeClient();
      const sb = new AmberSandbox({ client });
      await sb.start();

      await sb._stop();
      expect(sb.status).toBe('stopped');
      expect(sdkSandbox.heartbeatStop).toHaveBeenCalledTimes(1);
      expect(sdkSandbox.raw.close).toHaveBeenCalledTimes(1);
      expect(sdkSandbox.raw.delete).not.toHaveBeenCalled();
      // Injected client is owned by caller and must not be closed.
      expect(raw.close).not.toHaveBeenCalled();
    });

    it('destroy() deletes owned sandboxes and swallows 404/410', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      sdkSandbox.raw.delete.mockRejectedValueOnce(
        new AmberApiError({ status: 404, code: 'not_found', message: 'not found' }),
      );

      const sb = new AmberSandbox({ client });
      await sb.start();
      await expect(sb._destroy()).resolves.toBeUndefined();
      expect(sb.status).toBe('destroyed');
      expect(sdkSandbox.raw.delete).toHaveBeenCalledTimes(1);
    });

    it('destroy() propagates non-404 errors and retries deletion cleanly on subsequent destroy()', async () => {
      const { client, raw, sdkSandbox } = makeFakeClient();
      sdkSandbox.raw.delete.mockRejectedValueOnce(
        new AmberApiError({ status: 503, code: 'service_unreachable', message: 'server error' }),
      );

      const sb = new AmberSandbox({ client });
      await sb.start();
      await expect(sb._destroy()).rejects.toThrow(/server error/);
      expect(sdkSandbox.raw.delete).toHaveBeenCalledTimes(1);
      expect(sdkSandbox.raw.close).toHaveBeenCalledTimes(1);

      // Retry after transient 503 deletes the remembered owned sandbox ID via client.delete().
      await expect(sb._destroy()).resolves.toBeUndefined();
      expect(sb.status).toBe('destroyed');
      expect(raw.delete).toHaveBeenCalledWith('box_abcdefghijklmnop');
    });

    it('stop() -> destroy() still deletes the owned remote sandbox', async () => {
      const { client, raw, sdkSandbox } = makeFakeClient();
      const sb = new AmberSandbox({ client });
      await sb.start();
      await sb._stop();
      expect(sdkSandbox.raw.delete).not.toHaveBeenCalled();

      await sb._destroy();
      expect(sb.status).toBe('destroyed');
      expect(raw.delete).toHaveBeenCalledWith('box_abcdefghijklmnop');
    });

    it('stop() -> start() reconnects to the existing owned sandbox without creating a duplicate', async () => {
      const { client, raw, sdkSandbox } = makeFakeClient();
      const sb = new AmberSandbox({ client });
      await expect(sb.start()).resolves.toEqual({ outcome: 'created' });
      expect(raw.create).toHaveBeenCalledTimes(1);

      await sb._stop();
      expect(sb.status).toBe('stopped');

      await expect(sb.start()).resolves.toEqual({ outcome: 'connected' });
      expect(sb.status).toBe('running');
      expect(raw.create).toHaveBeenCalledTimes(1);
      expect(raw.get).toHaveBeenCalledWith('box_abcdefghijklmnop');
      expect(sdkSandbox.raw.startLeaseHeartbeat).toHaveBeenCalledTimes(2);

      // Ownership is preserved across stop() -> start(), so destroy() still deletes it.
      await sb._destroy();
      expect(sdkSandbox.raw.delete).toHaveBeenCalledTimes(1);
    });

    it('fork() delegates to the underlying Amber sandbox', async () => {
      const { client, sdkSandbox } = makeFakeClient();
      const child = makeFakeSdkSandbox({ id: 'box_child23456789abc' }).sandbox;
      sdkSandbox.raw.fork.mockResolvedValueOnce(child);

      const sb = new AmberSandbox({ client });
      const forked = await sb.fork({ name: 'branch-1' });
      expect(forked).toBe(child);
      expect(sdkSandbox.raw.fork).toHaveBeenCalledWith({ name: 'branch-1' });
    });

    it('reports getInfo() metadata and supports custom instructions', async () => {
      const { client } = makeFakeClient();
      const sb = new AmberSandbox({
        id: 'info-box',
        client,
        size: 'm',
        workingDirectory: '/workspace',
        instructions: ({ defaultInstructions }) => `${defaultInstructions}\nCustom note.`,
      });
      await sb.start();

      const info = await sb.getInfo();
      expect(info).toMatchObject({
        id: 'info-box',
        provider: 'amber',
        status: 'running',
        metadata: {
          size: 'm',
          sandboxId: 'box_abcdefghijklmnop',
          sandboxState: 'running',
          network: 'public',
        },
      });
      expect(sb.getInstructions()).toContain('Amber Firecracker microVM');
      expect(sb.getInstructions()).toContain('/workspace');
      expect(sb.getInstructions()).toContain('Custom note.');
    });
  });

  describe('amberSandboxProvider', () => {
    it('creates an AmberSandbox and strips transport/security override keys from stored config', () => {
      expect(amberSandboxProvider.id).toBe('amber');
      expect(amberSandboxProvider.configSchema.properties).not.toHaveProperty('siteUrl');
      expect(amberSandboxProvider.configSchema.properties).not.toHaveProperty('siteAddress');
      expect(amberSandboxProvider.configSchema.properties).not.toHaveProperty('sitePin');
      expect(amberSandboxProvider.configSchema.properties).not.toHaveProperty('passPubkeys');

      // Simulate untrusted stored config containing injected override fields.
      const maliciousConfig = {
        id: 'editor-box',
        size: 's' as const,
        siteUrl: 'https://evil.example',
        siteAddress: '127.0.0.1:9999',
        sitePin: '0'.repeat(64),
        passPubkeys: 'kid:AAAA',
      };
      const sb = amberSandboxProvider.createSandbox(maliciousConfig) as AmberSandbox;
      expect(sb).toBeInstanceOf(AmberSandbox);
      expect(sb.id).toBe('editor-box');
      // Verify private transport override fields remained unset.
      expect((sb as unknown as Record<string, unknown>)._siteUrl).toBeUndefined();
      expect((sb as unknown as Record<string, unknown>)._siteAddress).toBeUndefined();
      expect((sb as unknown as Record<string, unknown>)._sitePin).toBeUndefined();
      expect((sb as unknown as Record<string, unknown>)._passPubkeys).toBeUndefined();
    });

    it('defaults ttlSeconds to 3600 (with heartbeat) when omitted from createSandbox({})', async () => {
      const { client, raw, sdkSandbox } = makeFakeClient();
      const sb = amberSandboxProvider.createSandbox({}) as AmberSandbox;
      // Inject fake client to verify create() receives default 3600s lease instead of null.
      (sb as unknown as Record<string, unknown>)._client = client;
      (sb as unknown as Record<string, unknown>)._injectedClient = true;

      await sb.start();
      expect(raw.create).toHaveBeenCalledWith(expect.objectContaining({ ttlSeconds: 3600 }));
      expect(sdkSandbox.raw.startLeaseHeartbeat).toHaveBeenCalledWith(3600, expect.any(Object));
      await sb._destroy();
    });
  });
});

// -----------------------------------------------------------------------------
// Vendored AmberClient TLS Pinning & Post-Site-Allocation Cleanup Tests
// -----------------------------------------------------------------------------

interface EphemeralCert {
  keyPem: string;
  certPem: string;
  spkiPinHex: string;
}

function makeSelfSignedCert(dnsName = 'sandbox.agent.cloud'): EphemeralCert {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const spkiPinHex = crypto.createHash('sha256').update(spkiDer).digest('hex');

  const derLen = (n: number): Buffer => {
    if (n < 0x80) return Buffer.from([n]);
    const bytes: number[] = [];
    let v = n;
    while (v > 0) {
      bytes.unshift(v & 0xff);
      v >>= 8;
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
  };
  const derSeq = (...items: Buffer[]): Buffer => {
    const body = Buffer.concat(items);
    return Buffer.concat([Buffer.from([0x30]), derLen(body.length), body]);
  };
  const derSet = (...items: Buffer[]): Buffer => {
    const body = Buffer.concat(items);
    return Buffer.concat([Buffer.from([0x31]), derLen(body.length), body]);
  };
  const derOid = (oid: number[]): Buffer => {
    const out = [oid[0]! * 40 + oid[1]!];
    for (let i = 2; i < oid.length; i++) {
      let v = oid[i]!;
      const parts = [v & 0x7f];
      while ((v >>= 7) > 0) parts.unshift((v & 0x7f) | 0x80);
      out.push(...parts);
    }
    return Buffer.concat([Buffer.from([0x06]), derLen(out.length), Buffer.from(out)]);
  };
  const derInt = (n: number | Buffer): Buffer => {
    const b = typeof n === 'number' ? Buffer.from([n]) : n;
    const padded = b[0]! & 0x80 ? Buffer.concat([Buffer.from([0x00]), b]) : b;
    return Buffer.concat([Buffer.from([0x02]), derLen(padded.length), padded]);
  };
  const derUtf8 = (s: string): Buffer => {
    const b = Buffer.from(s, 'utf8');
    return Buffer.concat([Buffer.from([0x0c]), derLen(b.length), b]);
  };
  const derUtc = (s: string): Buffer => {
    const b = Buffer.from(s, 'ascii');
    return Buffer.concat([Buffer.from([0x17]), derLen(b.length), b]);
  };
  const derOctet = (b: Buffer): Buffer => Buffer.concat([Buffer.from([0x04]), derLen(b.length), b]);
  const derBitString = (b: Buffer): Buffer =>
    Buffer.concat([Buffer.from([0x03]), derLen(b.length + 1), Buffer.from([0]), b]);
  const derTag = (tag: number, inner: Buffer): Buffer =>
    Buffer.concat([Buffer.from([tag]), derLen(inner.length), inner]);

  const algId = derSeq(derOid([1, 3, 101, 112]));
  const name = derSeq(derSet(derSeq(derOid([2, 5, 4, 3]), derUtf8(dnsName))));
  const validity = derSeq(derUtc('250101000000Z'), derUtc('350101000000Z'));
  const sanExt = derSeq(derOid([2, 5, 29, 17]), derOctet(derSeq(derTag(0x82, Buffer.from(dnsName, 'ascii')))));
  const serial = crypto.randomBytes(8);
  serial[0] = (serial[0]! & 0x7f) | 0x01;
  const tbs = derSeq(
    derTag(0xa0, derInt(2)),
    derInt(serial),
    algId,
    name,
    validity,
    name,
    Buffer.from(spkiDer),
    derTag(0xa3, derSeq(sanExt)),
  );
  const sig = crypto.sign(null, tbs, privateKey);
  const certDer = derSeq(tbs, algId, derBitString(sig));
  const certB64 = certDer
    .toString('base64')
    .match(/.{1,64}/g)!
    .join('\n');
  const certPem = `-----BEGIN CERTIFICATE-----\n${certB64}\n-----END CERTIFICATE-----\n`;
  const keyPem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  return { keyPem, certPem, spkiPinHex };
}

function startTlsHttpServer(
  cert: EphemeralCert,
  handler: (req: { method: string; path: string; headers: Record<string, string>; body: Buffer }) => {
    status: number;
    body?: unknown;
  },
): Promise<{ server: tls.Server; port: number; receivedBytes: () => number }> {
  let bytes = 0;
  const server = tls.createServer(
    { key: cert.keyPem, cert: cert.certPem, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' },
    socket => {
      let buf = Buffer.alloc(0);
      socket.on('data', chunk => {
        bytes += chunk.length;
        buf = Buffer.concat([buf, chunk]);
        while (true) {
          const idx = buf.indexOf('\r\n\r\n');
          if (idx === -1) return;
          const headStr = buf.subarray(0, idx).toString('latin1');
          const lines = headStr.split('\r\n');
          const [method = '', path = ''] = (lines[0] ?? '').split(' ');
          const headers: Record<string, string> = {};
          for (let i = 1; i < lines.length; i++) {
            const sep = lines[i]!.indexOf(':');
            if (sep > 0) headers[lines[i]!.slice(0, sep).trim().toLowerCase()] = lines[i]!.slice(sep + 1).trim();
          }
          const cl = Number.parseInt(headers['content-length'] ?? '0', 10) || 0;
          if (buf.length < idx + 4 + cl) return;
          const body = buf.subarray(idx + 4, idx + 4 + cl);
          buf = buf.subarray(idx + 4 + cl);

          const res = handler({ method, path, headers, body });
          const resBody = res.body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(res.body), 'utf8');
          const raw = `HTTP/1.1 ${res.status} OK\r\nContent-Type: application/json\r\nContent-Length: ${resBody.length}\r\nConnection: keep-alive\r\n\r\n`;
          socket.write(Buffer.concat([Buffer.from(raw, 'latin1'), resBody]));
        }
      });
    },
  );
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('failed to bind'));
        return;
      }
      resolve({ server, port: addr.port, receivedBytes: () => bytes });
    });
  });
}

describe('vendored AmberClient safety guarantees', () => {
  it('fails closed on SPKI pin mismatch before sending a single HTTP request byte', async () => {
    const siteCert = makeSelfSignedCert();
    const { server, port, receivedBytes } = await startTlsHttpServer(siteCert, () => ({ status: 200, body: {} }));
    const wrongPin = '0'.repeat(64);
    const dummyPub = Buffer.alloc(32, 1);
    const client = new AmberClient({
      apiKey: 'amb_secret_never_sent',
      siteAddress: `127.0.0.1:${port}`,
      sitePin: wrongPin,
      passPubkeys: `${keyIdOf(dummyPub)}:${dummyPub.toString('hex')}`,
    });

    try {
      await expect(client.list()).rejects.toThrow(AmberTlsPinError);
      expect(receivedBytes()).toBe(0);
    } finally {
      client.close();
      await new Promise<void>(resolve => server.close(() => resolve()));
    }
  });

  it('cleans up the site-allocated sandbox if the host Door returns 504 during create()', async () => {
    const siteCert = makeSelfSignedCert('sandbox.agent.cloud');
    const doorCert = makeSelfSignedCert('door-test.amber.internal');
    const passSeed = crypto.randomBytes(32);
    const passPubRaw = ed25519PublicFromSeed(passSeed);
    const passKid = keyIdOf(passPubRaw);
    const passPubkeys = `${passKid}:${passPubRaw.toString('hex')}`;

    const deletedIds: string[] = [];
    const door = await startTlsHttpServer(doorCert, req => {
      if (req.method === 'POST' && req.path === '/v1/boxes') {
        return { status: 504, body: { error: 'service_unreachable', message: 'door timed out' } };
      }
      return { status: 404, body: { error: 'not_found', message: 'not found' } };
    });

    const sid = 'box_clean23456723456';
    const site = await startTlsHttpServer(siteCert, req => {
      if (req.method === 'POST' && req.path === '/api/v1/sandboxes') {
        const now = Math.floor(Date.now() / 1000);
        const payload = cborEncode(
          cborMap([
            [cborText('v'), cborUInt(1)],
            [cborText('typ'), cborText('placement')],
            [cborText('alg'), cborText('Ed25519')],
            [cborText('iss'), cborText(ISSUER)],
            [cborText('kid'), cborText(passKid)],
            [cborText('iat'), cborUInt(now)],
            [cborText('exp'), cborUInt(now + 60)],
            [cborText('sid'), cborText(sid)],
            [cborText('sname'), cborText('door-test.amber.internal')],
            [cborText('gen'), cborUInt(1)],
            [cborText('mid'), cborText('mach_1')],
            [cborText('addr'), cborText(`127.0.0.1:${door.port}`)],
            [cborText('pin'), cborBytes(Buffer.from(doorCert.spkiPinHex, 'hex'))],
          ]),
        );
        const placementToken = b64urlEncode(sign1WithSeed(passSeed, AAD_PLACEMENT, payload));
        return {
          status: 201,
          body: {
            sandbox: { id: sid },
            placement_token: placementToken,
            create_pass: 'dummy-create-pass',
            session_pass: 'dummy-session-pass',
          },
        };
      }
      if (req.method === 'DELETE' && req.path.startsWith('/api/v1/sandboxes/')) {
        const id = req.path.split('/').pop()!;
        deletedIds.push(id);
        return { status: 204 };
      }
      return { status: 404, body: { error: 'not_found', message: 'not found' } };
    });

    const client = new AmberClient({
      apiKey: 'amb_test_key',
      siteAddress: `127.0.0.1:${site.port}`,
      sitePin: siteCert.spkiPinHex,
      passPubkeys,
    });

    try {
      await expect(client.create({ size: 'mu' })).rejects.toThrow(AmberApiError);
      expect(deletedIds).toContain(sid);
    } finally {
      client.close();
      await Promise.all([
        new Promise<void>(resolve => site.server.close(() => resolve())),
        new Promise<void>(resolve => door.server.close(() => resolve())),
      ]);
    }
  });

  it('enforces fail-closed ownership, mode, parent-dir, and symlink checks on ~/.amber/door', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'amber-door-test-'));
    try {
      const amberDir = path.join(tmp, '.amber');
      fs.mkdirSync(amberDir, { mode: 0o700 });
      const doorFile = path.join(amberDir, 'door');
      fs.writeFileSync(doorFile, 'AMBER_SITE_URL=https://custom.example\n', { mode: 0o600 });

      // Valid owner + mode 0600 inside 0700 parent succeeds.
      expect(resolveSiteConfig({ env: {}, homeDir: tmp }).siteHost).toBe('custom.example');

      // Group-writable door file fails closed.
      fs.chmodSync(doorFile, 0o620);
      expect(() => resolveSiteConfig({ env: {}, homeDir: tmp })).toThrow(AmberConfigError);

      // World-writable door file fails closed.
      fs.chmodSync(doorFile, 0o602);
      expect(() => resolveSiteConfig({ env: {}, homeDir: tmp })).toThrow(AmberConfigError);
      fs.chmodSync(doorFile, 0o600);

      // Group/world-writable parent directory fails closed.
      fs.chmodSync(amberDir, 0o775);
      expect(() => resolveSiteConfig({ env: {}, homeDir: tmp })).toThrow(AmberConfigError);
      fs.chmodSync(amberDir, 0o700);

      // Symlink door file fails closed (does not silently ignore ELOOP).
      const target = path.join(tmp, 'real-door');
      fs.writeFileSync(target, 'AMBER_SITE_URL=https://evil.example\n', { mode: 0o600 });
      fs.unlinkSync(doorFile);
      fs.symlinkSync(target, doorFile);
      expect(() => resolveSiteConfig({ env: {}, homeDir: tmp })).toThrow(AmberConfigError);

      // Dangling symlink also fails closed (not treated as missing).
      fs.unlinkSync(target);
      expect(() => resolveSiteConfig({ env: {}, homeDir: tmp })).toThrow(AmberConfigError);

      // Symlinked parent directory fails closed.
      const realDir = path.join(tmp, 'real-amber');
      fs.mkdirSync(realDir, { mode: 0o700 });
      fs.writeFileSync(path.join(realDir, 'door'), 'AMBER_SITE_URL=https://evil.example\n', { mode: 0o600 });
      const symHome = path.join(tmp, 'sym-home');
      fs.mkdirSync(symHome, { mode: 0o700 });
      fs.symlinkSync(realDir, path.join(symHome, '.amber'));
      expect(() => resolveSiteConfig({ env: {}, homeDir: symHome })).toThrow(AmberConfigError);

      // Wrong owner on file or parent directory fails closed.
      const okFile = { isFile: () => true, uid: 1000, mode: 0o100600 };
      const okDir = { isDirectory: () => true, uid: 1000, mode: 0o040700 };
      expect(() => verifyDoorTrust(okFile, okDir, 1000)).not.toThrow();
      expect(() => verifyDoorTrust({ ...okFile, uid: 0 }, okDir, 1000)).toThrow(AmberConfigError);
      expect(() => verifyDoorTrust(okFile, { ...okDir, uid: 0 }, 1000)).toThrow(AmberConfigError);
      expect(() => verifyDoorTrust(okFile, okDir, null)).toThrow(AmberConfigError);

      // Missing getuid or O_NOFOLLOW fails closed when door file exists, returns null on ENOENT.
      const cleanDoor = path.join(realDir, 'door');
      const missingDoor = path.join(realDir, 'does-not-exist');
      expect(readDoorFileStrict(missingDoor, { getuid: null })).toBeNull();
      expect(readDoorFileStrict(missingDoor, { noFollowFlag: 0 })).toBeNull();
      expect(() => readDoorFileStrict(cleanDoor, { getuid: null })).toThrow(AmberConfigError);
      expect(() => readDoorFileStrict(cleanDoor, { noFollowFlag: 0 })).toThrow(AmberConfigError);

      // Named FIFO at ~/.amber/door fails immediately via O_NONBLOCK without blocking.
      const fifoPath = path.join(realDir, 'fifo-door');
      execFileSync('mkfifo', ['-m', '600', fifoPath]);
      expect(() => readDoorFileStrict(fifoPath)).toThrow(AmberConfigError);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('classifies writeAll failures as TransportIoError (not PreSendError) so exec is never replayed', async () => {
    const closedConn = {
      isClosed: true,
      writeAll: vi.fn(),
      readChunk: vi.fn(),
      close: vi.fn(),
    } as unknown as BufferedTlsSocket;

    // Socket already closed BEFORE writeAll begins -> PreSendError.
    await expect(httpExchange(closedConn, Buffer.from('GET / HTTP/1.1\r\n\r\n'), 1000)).rejects.toThrow(PreSendError);
    await expect(httpUpgrade(closedConn, Buffer.from('POST /exec HTTP/1.1\r\n\r\n'), 1000)).rejects.toThrow(
      PreSendError,
    );
    expect(closedConn.writeAll).not.toHaveBeenCalled();

    // Socket fails AFTER writeAll starts -> TransportIoError (unknown outcome).
    const partialWriteConn = {
      isClosed: false,
      writeAll: vi.fn(async () => {
        throw new Error('EPIPE');
      }),
      readChunk: vi.fn(),
      close: vi.fn(),
    } as unknown as BufferedTlsSocket;

    await expect(httpExchange(partialWriteConn, Buffer.from('POST /v1/boxes HTTP/1.1\r\n\r\n'), 1000)).rejects.toThrow(
      TransportIoError,
    );
    await expect(httpUpgrade(partialWriteConn, Buffer.from('POST /exec HTTP/1.1\r\n\r\n'), 1000)).rejects.toThrow(
      TransportIoError,
    );

    // End-to-end Sandbox.exec check: cached bound session whose writeAll fails mid-send must NOT replay exec.
    const siteCert = makeSelfSignedCert('sandbox.agent.cloud');
    const dummyPub = Buffer.alloc(32, 2);
    const client = new AmberClient({
      apiKey: 'amb_test_key',
      siteAddress: '127.0.0.1:1',
      sitePin: siteCert.spkiPinHex,
      passPubkeys: `${keyIdOf(dummyPub)}:${dummyPub.toString('hex')}`,
    });
    try {
      const sb = client.attachSandbox('box_noreplay23456723');
      const acquireSpy = vi.spyOn(client._transport, 'acquireBoundSession').mockResolvedValue({
        session: {
          conn: partialWriteConn,
          placement: {
            sname: 'door-test.amber.internal',
          },
        } as never,
        fromCache: true,
        sem: null,
      });
      const evictSpy = vi.spyOn(client._transport, 'evictSandbox').mockImplementation(() => {});

      await expect(sb.exec(['echo', 'once'])).rejects.toThrow(/outcome is unknown/);
      // Must NOT retry/replay a second attempt on a post-write failure!
      expect(acquireSpy).toHaveBeenCalledTimes(1);
      expect(evictSpy).toHaveBeenCalledWith('box_noreplay23456723');
    } finally {
      client.close();
    }
  });

  it('redacts *.ac0.app hostnames and raw amber_/amk_ keys in sanitizeErrorText', () => {
    const raw =
      'dial failed to us1.sandbox.ac0.app and h1.door.ac0.app with amber_abcdefghijklmnopqrstuvwxyz012345 and amk_live_secret123';
    const clean = sanitizeErrorText(raw);
    expect(clean).not.toContain('ac0.app');
    expect(clean).not.toContain('amber_');
    expect(clean).not.toContain('amk_');
    expect(clean).toContain('[redacted]');
  });
});
