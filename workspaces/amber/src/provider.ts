/**
 * Amber sandbox provider descriptor for MastraEditor.
 *
 * @example
 * ```typescript
 * import { amberSandboxProvider } from '@mastra/amber';
 *
 * const editor = new MastraEditor({
 *   sandboxes: { [amberSandboxProvider.id]: amberSandboxProvider },
 * });
 * ```
 */

import type { SandboxProvider } from '@mastra/core/editor';

import type { NetworkMode, SandboxSize } from './client';
import { AmberSandbox } from './sandbox';

/**
 * Serializable subset of AmberSandboxOptions for editor storage.
 *
 * Testing/staging transport overrides (`siteUrl`, `siteAddress`, `sitePin`,
 * `passPubkeys`) are deliberately excluded so stored editor config can never
 * redirect an `AMBER_API_KEY` or weaken TLS/COSE verification roots.
 */
interface AmberProviderConfig {
  id?: string;
  apiKey?: string;
  size?: SandboxSize;
  template?: string;
  network?: NetworkMode;
  allowHosts?: string[];
  ttlSeconds?: number | null;
  env?: Record<string, string>;
  timeout?: number;
  workingDirectory?: string;
}

export const amberSandboxProvider: SandboxProvider<AmberProviderConfig> = {
  id: 'amber',
  name: 'Amber',
  description: 'Fast Firecracker microVM sandbox powered by Amber',
  configSchema: {
    type: 'object',
    properties: {
      id: {
        type: 'string',
        description: 'Optional sandbox name or existing box_<id> to attach to.',
      },
      apiKey: {
        type: 'string',
        description: 'Amber API key (falls back to AMBER_API_KEY or ~/.amber/key)',
      },
      size: {
        type: 'string',
        enum: ['mu', 's', 'm', 'l'],
        description: 'Sandbox size preset (default: mu)',
      },
      template: {
        type: 'string',
        description: 'Optional custom Amber template name',
      },
      network: {
        type: 'string',
        enum: ['none', 'trusted', 'public'],
        description: 'Outbound network mode',
      },
      allowHosts: {
        type: 'array',
        items: { type: 'string' },
        description: 'Additional allowed domains when network is trusted',
      },
      ttlSeconds: {
        type: 'number',
        description: 'Lease TTL in seconds (default: 3600)',
      },
      env: {
        type: 'object',
        description: 'Environment variables',
        additionalProperties: { type: 'string' },
      },
      timeout: { type: 'number', description: 'Default command timeout in ms' },
      workingDirectory: { type: 'string', description: 'Default working directory for commands' },
    },
  },
  // Pick known fields so extra stored keys (such as siteUrl/sitePin) never reach the sandbox.
  createSandbox: ({ id, apiKey, size, template, network, allowHosts, ttlSeconds, env, timeout, workingDirectory }) =>
    new AmberSandbox({
      id,
      apiKey,
      size,
      template,
      network,
      allowHosts,
      ttlSeconds,
      env,
      timeout,
      workingDirectory,
    }),
};
