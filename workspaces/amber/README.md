# @mastra/amber

Amber Firecracker microVM sandbox and filesystem provider for [Mastra](https://mastra.ai) workspaces.

Implements Mastra's `WorkspaceSandbox` (`AmberSandbox`, `AmberProcessManager`) and `WorkspaceFilesystem` (`AmberFilesystem`) interfaces on top of [Amber](https://sandbox.agent.cloud) Firecracker microVMs with zero external runtime dependencies beyond Node.js built-ins.

## Installation

```bash
npm install @mastra/amber
```

## Authentication

`AmberSandbox` resolves credentials per instance:

1. `apiKey` option on `new AmberSandbox({ apiKey })`
2. `AMBER_API_KEY` (or `AMBER_KEY`) environment variable
3. `AMBER_KEY_FILE` (must be a regular file, not a symlink, owned by current user, mode `0600`)
4. `~/.amber/door` or `~/.amber/key` (created by `amber login`)

## Usage

```typescript
import { Workspace } from '@mastra/core/workspace';
import { AmberFilesystem, AmberSandbox } from '@mastra/amber';

const sandbox = new AmberSandbox({
  size: 'mu',
  workingDirectory: '/home/agent/workspace',
  ttlSeconds: 3600,
});
const filesystem = new AmberFilesystem({ sandbox, basePath: '/home/agent/workspace' });

const workspace = new Workspace({ sandbox, filesystem });
await workspace.init();

await workspace.filesystem.writeFile('/hello.txt', 'Hello from Amber!\n');
const content = await workspace.filesystem.readFile('/hello.txt', { encoding: 'utf8' });
console.log(content);

const result = await workspace.sandbox.executeCommand('cat', ['/home/agent/workspace/hello.txt']);
console.log(result.stdout);

await sandbox.destroy();
```

## Network Modes

Amber supports `network: 'public'` (open IPv4 TCP egress except port 25), `network: 'trusted'` (curated non-MITM domain allowlist with optional `allowHosts`), and `network: 'none'` (disables outbound public internet on supported hosts). Omit `network` to use your Amber fleet's default policy.

## Security Model

- Verifies signed `COSE_Sign1` Ed25519 placement tokens from `sandbox.agent.cloud` before opening any host Door socket.
- Enforces TLS 1.3 with constant-time SPKI SHA-256 certificate pinning and validity date checks before transmitting any HTTP bytes or bearer passes.
- Confines `AmberFilesystem` paths under `basePath` using POSIX normalization and in-sandbox `readlink -f` canonicalization, passing paths strictly as positional arguments.
- Automatically maintains a lease heartbeat while active and deletes owned sandboxes on `destroy()` (and sweeps partial creates on 504/timeout).

## Documentation

- [Amber documentation](https://sandbox.agent.cloud/guide.md)
- [Mastra Workspace documentation](https://mastra.ai/docs/mastra-platform/workspaces)
