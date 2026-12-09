/**
 * AmberFilesystem Unit Tests
 *
 * Exercises path resolution, traversal prevention, readOnly guards, argument
 * passing (no shell interpolation), exit-code to Mastra error translation,
 * stat/readdir parsing, and full end-to-end shell script execution when GNU
 * coreutils/findutils are present.
 */

import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import {
  DirectoryNotEmptyError,
  DirectoryNotFoundError,
  FileExistsError,
  FileNotFoundError,
  FilesystemError,
  IsDirectoryError,
  NotDirectoryError,
  PermissionError,
  StaleFileError,
  WorkspaceReadOnlyError,
} from '@mastra/core/workspace';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ExecOptions, ExecResult } from '../client';
import type { AmberSandbox } from '../sandbox';
import { AmberFilesystem } from './index';

const hasGnuTools = (() => {
  try {
    return (
      execFileSync('find', ['--version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).includes('GNU') &&
      execFileSync('stat', ['--version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).includes('GNU')
    );
  } catch {
    return false;
  }
})();

function createLocalExecSandbox(extraEnv?: Record<string, string>) {
  const exec = vi.fn(async (argv: string[], options: ExecOptions = {}): Promise<ExecResult> => {
    const child = spawn(argv[0]!, argv.slice(1), {
      env: extraEnv ? { ...process.env, ...extraEnv } : process.env,
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on('data', chunk => stdout.push(chunk));
    child.stderr.on('data', chunk => stderr.push(chunk));
    if (options.stdin !== undefined) {
      child.stdin.write(options.stdin);
    }
    child.stdin.end();
    const returncode = await new Promise<number>(resolve => child.on('close', code => resolve(code ?? 1)));
    const outBuf = Buffer.concat(stdout);
    const errBuf = Buffer.concat(stderr);
    return {
      returncode,
      stdout: outBuf,
      stderr: errBuf,
      stdoutText: outBuf.toString('utf8'),
      stderrText: errBuf.toString('utf8'),
      timedOut: false,
    };
  });

  const sandbox = {
    ensureRunning: vi.fn(async () => {}),
    amberSandbox: { exec },
  };
  return { sandbox: sandbox as unknown as AmberSandbox, exec, raw: sandbox };
}

function createStubExecSandbox(handler: (argv: string[], options?: ExecOptions) => Partial<ExecResult>) {
  const exec = vi.fn(async (argv: string[], options: ExecOptions = {}): Promise<ExecResult> => {
    const partial = handler(argv, options);
    const stdout = partial.stdout ?? Buffer.from(partial.stdoutText ?? '');
    const stderr = partial.stderr ?? Buffer.from(partial.stderrText ?? '');
    return {
      returncode: partial.returncode ?? 0,
      stdout,
      stderr,
      stdoutText: partial.stdoutText ?? stdout.toString('utf8'),
      stderrText: partial.stderrText ?? stderr.toString('utf8'),
      timedOut: false,
    };
  });
  const sandbox = {
    ensureRunning: vi.fn(async () => {}),
    amberSandbox: { exec },
  };
  return { sandbox: sandbox as unknown as AmberSandbox, exec, raw: sandbox };
}

describe('AmberFilesystem (construction & contract)', () => {
  it('defaults basePath to /home/agent/workspace and rejects relative basePath', () => {
    const { sandbox } = createStubExecSandbox(() => ({}));
    expect(new AmberFilesystem({ sandbox }).basePath).toBe('/home/agent/workspace');
    expect(() => new AmberFilesystem({ sandbox, basePath: 'relative/path' })).toThrow(/must be absolute/);
  });

  it('resolves paths under basePath and rejects traversal escapes', () => {
    const { sandbox } = createStubExecSandbox(() => ({}));
    const fs = new AmberFilesystem({ sandbox, basePath: '/workspace/' });
    expect(fs.resolvePath('/notes.md')).toBe('/workspace/notes.md');
    expect(fs.resolvePath('a/../b.txt')).toBe('/workspace/b.txt');
    expect(fs.resolvePath('/')).toBe('/workspace');
    expect(() => fs.resolvePath('../etc/passwd')).toThrow(PermissionError);
    expect(() => fs.resolvePath('/a/../../etc/shadow')).toThrow(PermissionError);
  });

  it('passes untrusted paths strictly as argv, never interpolated into the shell script', async () => {
    const { sandbox, exec } = createStubExecSandbox(() => ({ returncode: 1 }));
    const fs = new AmberFilesystem({ sandbox, basePath: '/workspace' });
    await fs.exists('$(touch /tmp/pwned); x');
    const argv = exec.mock.calls[0]![0];
    expect(argv.slice(0, 2)).toEqual(['sh', '-c']);
    expect(argv[2]).not.toContain('pwned');
    expect(argv.at(-1)).toBe('/workspace/$(touch /tmp/pwned); x');
  });

  it('reports info and instructions', () => {
    const { sandbox } = createStubExecSandbox(() => ({}));
    const fs = new AmberFilesystem({ id: 'amber-fs-1', sandbox, basePath: '/workspace', readOnly: true });
    expect(fs.getInfo()).toMatchObject({
      id: 'amber-fs-1',
      provider: 'amber',
      readOnly: true,
      metadata: { basePath: '/workspace' },
    });
    expect(fs.getInstructions()).toContain('Read-only');
    expect(fs.getInstructions()).toContain('/workspace');
  });

  it('rejects all mutating operations when readOnly', async () => {
    const { sandbox, exec } = createStubExecSandbox(() => ({}));
    const fs = new AmberFilesystem({ sandbox, basePath: '/workspace', readOnly: true });
    await expect(fs.writeFile('a.txt', 'x')).rejects.toThrow(WorkspaceReadOnlyError);
    await expect(fs.appendFile('a.txt', 'x')).rejects.toThrow(WorkspaceReadOnlyError);
    await expect(fs.deleteFile('a.txt')).rejects.toThrow(WorkspaceReadOnlyError);
    await expect(fs.copyFile('a.txt', 'b.txt')).rejects.toThrow(WorkspaceReadOnlyError);
    await expect(fs.moveFile('a.txt', 'b.txt')).rejects.toThrow(WorkspaceReadOnlyError);
    await expect(fs.mkdir('d')).rejects.toThrow(WorkspaceReadOnlyError);
    await expect(fs.rmdir('d')).rejects.toThrow(WorkspaceReadOnlyError);
    expect(exec).not.toHaveBeenCalled();
  });

  it('refuses to remove basePath', async () => {
    const { sandbox, exec } = createStubExecSandbox(() => ({}));
    const fs = new AmberFilesystem({ sandbox, basePath: '/workspace' });
    await expect(fs.rmdir('/')).rejects.toThrow(PermissionError);
    expect(exec).not.toHaveBeenCalled();
  });

  it('starts the sandbox lazily on first filesystem call', async () => {
    const { sandbox, raw } = createStubExecSandbox(() => ({ returncode: 0 }));
    const fs = new AmberFilesystem({ sandbox, basePath: '/workspace' });
    expect(raw.ensureRunning).not.toHaveBeenCalled();
    expect(await fs.exists('hello.txt')).toBe(true);
    expect(raw.ensureRunning).toHaveBeenCalledTimes(1);
  });

  it('translates shell exit codes into typed Mastra filesystem errors', async () => {
    const cases: Array<[number, new (...args: never[]) => Error, 'file' | 'dir']> = [
      [2, FileNotFoundError, 'file'],
      [2, DirectoryNotFoundError, 'dir'],
      [3, FileExistsError, 'file'],
      [4, IsDirectoryError, 'file'],
      [5, NotDirectoryError, 'dir'],
      [6, DirectoryNotEmptyError, 'dir'],
      [7, DirectoryNotFoundError, 'file'],
      [8, PermissionError, 'file'],
    ];

    for (const [code, ErrClass, mode] of cases) {
      const { sandbox } = createStubExecSandbox(() => ({ returncode: code }));
      const fs = new AmberFilesystem({ sandbox, basePath: '/workspace' });
      const op = mode === 'dir' ? fs.readdir('x') : fs.readFile('x');
      await expect(op).rejects.toThrow(ErrClass);
    }

    const { sandbox: permSb } = createStubExecSandbox(() => ({
      returncode: 1,
      stderrText: 'rm: Permission denied',
    }));
    await expect(new AmberFilesystem({ sandbox: permSb }).deleteFile('locked')).rejects.toThrow(PermissionError);

    const { sandbox: ioSb } = createStubExecSandbox(() => ({
      returncode: 1,
      stderrText: 'disk error',
    }));
    await expect(new AmberFilesystem({ sandbox: ioSb }).readFile('x')).rejects.toThrow(FilesystemError);
  });

  it('parses stat() output including MIME types for files and none for directories', async () => {
    const { sandbox } = createStubExecSandbox(argv => {
      const target = argv.at(-1)!;
      if (target.endsWith('.png')) {
        return { stdoutText: 'regular file|12|1700000000|1700000100\n' };
      }
      return { stdoutText: 'directory|4096|0|1700000200\n' };
    });
    const fs = new AmberFilesystem({ sandbox, basePath: '/workspace' });

    const img = await fs.stat('shot.png');
    expect(img).toMatchObject({
      name: 'shot.png',
      path: '/workspace/shot.png',
      type: 'file',
      size: 12,
      mimeType: 'image/png',
    });
    expect(img.createdAt?.getTime()).toBe(1700000000 * 1000);
    expect(img.modifiedAt.getTime()).toBe(1700000100 * 1000);

    const dir = await fs.stat('sub');
    expect(dir).toMatchObject({ name: 'sub', type: 'directory', size: 0 });
    expect(dir.mimeType).toBeUndefined();
    expect(dir.createdAt?.getTime()).toBe(1700000200 * 1000);
  });

  it('parses readdir() NUL-delimited output with symlinks and extension filtering', async () => {
    const payload = [
      'f',
      'f',
      '10',
      'a.ts',
      '',
      'f',
      'f',
      '5',
      'b.md',
      '',
      'f',
      'l',
      '0',
      'link.ts',
      'a.ts',
      'd',
      'd',
      '0',
      'sub',
      '',
    ].join('\0');
    const { sandbox } = createStubExecSandbox(() => ({ stdoutText: `${payload}\0` }));
    const fs = new AmberFilesystem({ sandbox, basePath: '/workspace' });

    const all = await fs.readdir('/');
    expect(all).toEqual([
      { name: 'a.ts', type: 'file', size: 10 },
      { name: 'b.md', type: 'file', size: 5 },
      { name: 'link.ts', type: 'file', isSymlink: true, symlinkTarget: 'a.ts' },
      { name: 'sub', type: 'directory' },
    ]);

    const tsOnly = await fs.readdir('/', { extension: '.ts' });
    expect(tsOnly.map(e => e.name)).toEqual(['a.ts', 'link.ts', 'sub']);
  });

  it('rejects stale writes when expectedMtime does not match', async () => {
    const { sandbox } = createStubExecSandbox(argv => {
      if (argv[3] === 'stat') {
        return { stdoutText: 'regular file|4|1700000000|1700000500\n' };
      }
      return { returncode: 0 };
    });
    const fs = new AmberFilesystem({ sandbox, basePath: '/workspace' });

    await expect(fs.writeFile('a.txt', 'new', { expectedMtime: new Date(0) })).rejects.toThrow(StaleFileError);
    await expect(fs.writeFile('a.txt', 'new', { expectedMtime: new Date(1700000500 * 1000) })).resolves.toBeUndefined();
  });
});

describe('AmberFilesystem (POSIX transfer overlap & overwrite safety)', () => {
  let root: string;
  let fs: AmberFilesystem;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'amber-fs-xfer-'));
    fs = new AmberFilesystem({ sandbox: createLocalExecSandbox().sandbox, basePath: root });
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('rejects overlapping copy/move destinations without deleting source data', async () => {
    await fs.writeFile('a/b/file.txt', 'precious');

    // Same path
    await expect(fs.copyFile('a/b/file.txt', 'a/b/file.txt')).rejects.toThrow(FileExistsError);
    await expect(fs.moveFile('a', './a', { overwrite: true })).rejects.toThrow(FileExistsError);

    // Destination inside source (e.g. cp -R /a /a/b/sub, mv /a /a/sub)
    await expect(fs.copyFile('a', 'a/sub', { recursive: true, overwrite: true })).rejects.toThrow(FileExistsError);
    await expect(fs.moveFile('a', 'a/sub', { overwrite: true })).rejects.toThrow(FileExistsError);

    // Source inside destination (e.g. mv /a/b /a, cp /a/b /a — previously would rm -rf /a first!)
    await expect(fs.moveFile('a/b', 'a', { overwrite: true })).rejects.toThrow(FileExistsError);
    await expect(fs.copyFile('a/b', 'a', { recursive: true, overwrite: true })).rejects.toThrow(FileExistsError);

    // Confirm source data survived every rejected operation intact.
    expect(await fs.readFile('a/b/file.txt', { encoding: 'utf-8' })).toBe('precious');

    // Non-overlapping overwrite still replaces destination cleanly.
    await fs.writeFile('dst/old.txt', 'old');
    await fs.copyFile('a/b', 'dst', { recursive: true, overwrite: true });
    expect(await fs.readFile('dst/file.txt', { encoding: 'utf-8' })).toBe('precious');
    expect(await fs.exists('dst/old.txt')).toBe(false);

    await fs.writeFile('dst2/old.txt', 'old2');
    await fs.moveFile('a/b', 'dst2', { overwrite: true });
    expect(await fs.readFile('dst2/file.txt', { encoding: 'utf-8' })).toBe('precious');
    expect(await fs.exists('a/b')).toBe(false);
  });

  it('preserves backup at $t/old and reports recovery path when staged copy overwrite and rollback both fail', async () => {
    const fakeBin = mkdtempSync(join(tmpdir(), 'amber-fs-fakebin-'));
    try {
      const realMv = execFileSync('which', ['mv'], { encoding: 'utf8' }).trim();
      const counterFile = join(fakeBin, 'mv-count');
      writeFileSync(counterFile, '0');
      const fakeMv = join(fakeBin, 'mv');
      writeFileSync(
        fakeMv,
        `#!/bin/sh
n=$(cat "${counterFile}")
n=$((n + 1))
printf '%s' "$n" > "${counterFile}"
if [ "$n" -eq 1 ]; then
  exec "${realMv}" "$@"
fi
printf 'mv: cannot move: Permission denied\n' >&2
exit 1
`,
      );
      chmodSync(fakeMv, 0o755);

      const failFs = new AmberFilesystem({
        sandbox: createLocalExecSandbox({ PATH: `${fakeBin}:${process.env.PATH ?? ''}` }).sandbox,
        basePath: root,
      });

      await failFs.writeFile('src.txt', 'new-content');
      await failFs.writeFile('dst.txt', 'original-backup');

      let errMsg = '';
      try {
        await failFs.copyFile('src.txt', 'dst.txt', { overwrite: true });
      } catch (err) {
        expect(err).toBeInstanceOf(FilesystemError);
        errMsg = (err as Error).message;
      }
      expect(errMsg).toMatch(/Failed to restore .*backup preserved at (.+\/old)/);
      const match = /backup preserved at (.+\/old)/.exec(errMsg);
      expect(match).not.toBeNull();
      const backupPath = match![1]!;
      expect(existsSync(backupPath)).toBe(true);
      expect(readFileSync(backupPath, 'utf8')).toBe('original-backup');
      expect(existsSync(join(dirname(backupPath), 'new'))).toBe(false);
    } finally {
      rmSync(fakeBin, { recursive: true, force: true });
    }
  });
});

describe.skipIf(!hasGnuTools)('AmberFilesystem (GNU shell end-to-end)', () => {
  let root: string;
  let fs: AmberFilesystem;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'amber-fs-'));
    fs = new AmberFilesystem({ sandbox: createLocalExecSandbox().sandbox, basePath: root });
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('reads, writes, appends, copies, moves, lists, stats, and deletes files', async () => {
    await fs.writeFile('/notes/hello.txt', 'hello');
    expect(await fs.readFile('/notes/hello.txt', { encoding: 'utf-8' })).toBe('hello');

    await fs.appendFile('/notes/hello.txt', ' world');
    expect(await fs.readFile('/notes/hello.txt', { encoding: 'utf-8' })).toBe('hello world');

    await expect(fs.writeFile('/notes/hello.txt', 'x', { overwrite: false })).rejects.toThrow(FileExistsError);

    const bin = Buffer.from([0x00, 0x01, 0xfe, 0xff]);
    await fs.writeFile('bin.dat', bin);
    expect(Buffer.compare((await fs.readFile('bin.dat')) as Buffer, bin)).toBe(0);

    await fs.copyFile('/notes/hello.txt', '/copy/hello.txt');
    await fs.moveFile('/copy/hello.txt', '/moved.txt');
    expect(await fs.exists('/copy/hello.txt')).toBe(false);
    expect(await fs.readFile('/moved.txt', { encoding: 'utf-8' })).toBe('hello world');

    const entries = await fs.readdir('/', { recursive: true });
    expect(entries.map(e => e.name).sort()).toContain('notes/hello.txt');

    const info = await fs.stat('/moved.txt');
    expect(info).toMatchObject({ name: 'moved.txt', type: 'file', size: 11 });

    await fs.deleteFile('/moved.txt');
    expect(await fs.exists('/moved.txt')).toBe(false);
    await expect(fs.deleteFile('/moved.txt')).rejects.toThrow(FileNotFoundError);
    await fs.deleteFile('/moved.txt', { force: true });
  });
});
