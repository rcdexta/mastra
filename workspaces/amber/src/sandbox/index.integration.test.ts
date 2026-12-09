/**
 * Amber Sandbox Integration Tests
 *
 * Opt-in live tests against Amber's control plane. Skipped unless
 * AMBER_INTEGRATION_TEST=1 is set and credentials are available via
 * AMBER_API_KEY / AMBER_KEY / AMBER_KEY_FILE / ~/.amber/key.
 */

import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

import { Workspace } from '@mastra/core/workspace';
import { describe, expect, it } from 'vitest';

import { AmberClient } from '../client';
import { AmberFilesystem } from '../filesystem';
import { AmberSandbox } from './index';

const hasAmberCredentials =
  process.env.AMBER_INTEGRATION_TEST === '1' &&
  Boolean(
    process.env.AMBER_API_KEY ||
    process.env.AMBER_KEY ||
    process.env.AMBER_KEY_FILE ||
    existsSync(join(homedir(), '.amber', 'door')) ||
    existsSync(join(homedir(), '.amber', 'key')),
  );

describe.skipIf(hasAmberCredentials)('AmberSandbox Integration (skipped without AMBER_INTEGRATION_TEST=1)', () => {
  it('requires AMBER_INTEGRATION_TEST=1 and Amber credentials', () => {});
});

describe.skipIf(!hasAmberCredentials)('AmberSandbox Live Integration', () => {
  it('creates a Mastra Workspace with AmberSandbox + AmberFilesystem and cleans up cleanly', async () => {
    const runTag = `mastra_int_${Date.now().toString(36)}`;
    const sandbox = new AmberSandbox({
      size: 'mu',
      ttlSeconds: 300,
      workingDirectory: '/home/agent/workspace',
      labels: { test_run: runTag },
    });
    const filesystem = new AmberFilesystem({ sandbox, basePath: '/home/agent/workspace' });
    const workspace = new Workspace({ filesystem, sandbox });

    try {
      await workspace.init();
      expect(sandbox.status).toBe('running');

      await filesystem.writeFile('hello.txt', 'hello from mastra amber');
      expect(await filesystem.readFile('hello.txt', { encoding: 'utf-8' })).toBe('hello from mastra amber');

      const entries = await filesystem.readdir('/');
      expect(entries.some(e => e.name === 'hello.txt' && e.type === 'file')).toBe(true);

      const stat = await filesystem.stat('hello.txt');
      expect(stat.size).toBe('hello from mastra amber'.length);

      const cmd = await sandbox.executeCommand!('cat', ['/home/agent/workspace/hello.txt']);
      expect(cmd.success).toBe(true);
      expect(cmd.stdout).toBe('hello from mastra amber');
    } finally {
      await workspace.destroy();
    }

    // Confirm 0 leftover sandboxes for this test run.
    const verifier = new AmberClient();
    try {
      const remaining = await verifier.list({ labels: { test_run: runTag } });
      expect(remaining).toHaveLength(0);
    } finally {
      verifier.close();
    }
  }, 60_000);
});
