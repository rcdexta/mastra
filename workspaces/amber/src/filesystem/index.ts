/**
 * Amber Filesystem Provider
 *
 * A `WorkspaceFilesystem` backed by a running `AmberSandbox`. All file and
 * directory operations confine paths under `basePath` (both client-side via
 * POSIX normalization and in-sandbox via `readlink -f` symlink canonicalization)
 * and pass paths strictly as positional arguments (never shell-interpolated).
 */

import { posix } from 'node:path';

import type {
  CopyOptions,
  FileContent,
  FileEntry,
  FileStat,
  FilesystemIcon,
  FilesystemInfo,
  ListOptions,
  MastraFilesystemOptions,
  ProviderStatus,
  ReadOptions,
  RemoveOptions,
  WriteOptions,
} from '@mastra/core/workspace';
import {
  DirectoryNotEmptyError,
  DirectoryNotFoundError,
  FileExistsError,
  FileNotFoundError,
  FilesystemError,
  getMimeType,
  IsDirectoryError,
  MastraFilesystem,
  NotDirectoryError,
  PermissionError,
  StaleFileError,
  WorkspaceReadOnlyError,
} from '@mastra/core/workspace';

import type { AmberSandbox } from '../sandbox';

export interface AmberFilesystemOptions extends MastraFilesystemOptions {
  /** Unique identifier for this filesystem instance. */
  id?: string;
  /** Amber sandbox the filesystem operates through. Does not own the sandbox lifecycle. */
  sandbox: AmberSandbox;
  /**
   * Absolute directory inside the sandbox that workspace paths resolve against
   * (e.g. `/home/agent/workspace`). Paths and symlinks cannot escape it.
   *
   * @default '/home/agent/workspace'
   */
  basePath?: string;
  /** Reject all write operations. */
  readOnly?: boolean;
  /** Human-friendly display name for the UI. */
  displayName?: string;
  /** Description shown in tooltips. */
  description?: string;
}

const EXIT = {
  NOT_FOUND: 2,
  EXISTS: 3,
  IS_DIR: 4,
  NOT_DIR: 5,
  NOT_EMPTY: 6,
  NO_PARENT: 7,
  OUTSIDE: 8,
  ROLLBACK_FAILED: 9,
} as const;

/**
 * Resolves `basePath` and leading path arguments through symlinks (`readlink -f`)
 * and rejects any path landing outside `basePath`.
 */
const CONFINE = `mkdir -p -- "$1" || exit ${EXIT.OUTSIDE}; b=$(readlink -f -- "$1") || exit ${EXIT.OUTSIDE}; n=$2; shift 2; canon() { p=$1; rest=; while [ ! -e "$p" ] && [ ! -L "$p" ]; do rest=/$(basename -- "$p")$rest; p=$(dirname -- "$p"); done; r=$(readlink -f -- "$p") || return 1; printf '%s%s' "$r" "$rest"; }; i=0; for a; do [ "$i" -lt "$n" ] || break; r=$(canon "$a") || exit ${EXIT.OUTSIDE}; case "$r" in "$b"|"$b"/*) ;; *) exit ${EXIT.OUTSIDE};; esac; i=$((i+1)); done;`;

const PARENT_CHECK = `d=$(dirname -- "$1"); if [ ! -d "$d" ]; then if [ "$2" = 1 ]; then mkdir -p -- "$d" || exit 1; else exit ${EXIT.NO_PARENT}; fi; fi; [ -d "$1" ] && exit ${EXIT.IS_DIR};`;

const SCRIPTS = {
  read: `[ -e "$1" ] || exit ${EXIT.NOT_FOUND}; [ -d "$1" ] && exit ${EXIT.IS_DIR}; cat -- "$1"`,
  write: `${PARENT_CHECK} [ "$3" = 0 ] && [ -e "$1" ] && exit ${EXIT.EXISTS}; cat > "$1"`,
  append: `${PARENT_CHECK} cat >> "$1"`,
  deleteFile: `if [ ! -e "$1" ] && [ ! -L "$1" ]; then [ "$2" = 1 ] && exit 0; exit ${EXIT.NOT_FOUND}; fi; [ -d "$1" ] && exit ${EXIT.IS_DIR}; rm -f -- "$1"`,
  transfer: `[ -e "$1" ] || exit ${EXIT.NOT_FOUND}; if [ -d "$1" ] && [ "$5" = cp ] && [ "$3" != 1 ]; then exit ${EXIT.IS_DIR}; fi; r1=$(canon "$1") || exit ${EXIT.OUTSIDE}; r2=$(canon "$2") || exit ${EXIT.OUTSIDE}; if [ "$r1" = "$r2" ]; then exit ${EXIT.EXISTS}; fi; case "$r2" in "$r1"/*) exit ${EXIT.EXISTS};; esac; case "$r1" in "$r2"/*) exit ${EXIT.EXISTS};; esac; if [ -e "$2" ] || [ -L "$2" ]; then [ "$1" -ef "$2" ] && exit ${EXIT.EXISTS}; [ "$4" = 0 ] && exit ${EXIT.EXISTS}; fi; d=$(dirname -- "$2"); mkdir -p -- "$d" || exit 1; if [ -e "$2" ] || [ -L "$2" ]; then t=$(mktemp -d "$d/.amber-xfer.XXXXXX") || exit 1; if [ "$5" = mv ]; then mv -- "$2" "$t/old" || { rmdir -- "$t" 2>/dev/null; exit 1; }; if mv -- "$1" "$2"; then rm -rf -- "$t"; else if mv -- "$t/old" "$2" 2>/dev/null; then rmdir -- "$t" 2>/dev/null; exit 1; else printf 'Failed to restore %s; backup preserved at %s/old\\n' "$2" "$t" >&2; exit ${EXIT.ROLLBACK_FAILED}; fi; fi; else if cp -R -- "$1" "$t/new"; then mv -- "$2" "$t/old" || { rm -rf -- "$t"; exit 1; }; if mv -- "$t/new" "$2"; then rm -rf -- "$t"; else rm -rf -- "$t/new"; if mv -- "$t/old" "$2" 2>/dev/null; then rmdir -- "$t" 2>/dev/null; exit 1; else printf 'Failed to restore %s; backup preserved at %s/old\\n' "$2" "$t" >&2; exit ${EXIT.ROLLBACK_FAILED}; fi; fi; else rm -rf -- "$t"; exit 1; fi; fi; else if [ "$5" = mv ]; then mv -- "$1" "$2"; else cp -R -- "$1" "$2"; fi; fi`,
  mkdir: `if [ "$2" = 1 ]; then [ -e "$1" ] && [ ! -d "$1" ] && exit ${EXIT.EXISTS}; mkdir -p -- "$1"; else [ -e "$1" ] && exit ${EXIT.EXISTS}; [ -d "$(dirname -- "$1")" ] || exit ${EXIT.NO_PARENT}; mkdir -- "$1"; fi`,
  rmdir: `if [ ! -e "$1" ]; then [ "$3" = 1 ] && exit 0; exit ${EXIT.NOT_FOUND}; fi; [ -d "$1" ] || exit ${EXIT.NOT_DIR}; if [ "$2" = 1 ]; then rm -rf -- "$1"; else [ -z "$(ls -A -- "$1")" ] || exit ${EXIT.NOT_EMPTY}; rmdir -- "$1"; fi`,
  readdir: `[ -e "$1" ] || exit ${EXIT.NOT_FOUND}; [ -d "$1" ] || exit ${EXIT.NOT_DIR}; find "$1" -mindepth 1 -maxdepth "$2" -exec sh -c 'b=$1; shift; for p; do if [ -d "$p" ]; then t=d; else t=f; fi; o=$t; l=; if [ -L "$p" ]; then o=l; l=$(readlink -- "$p"); fi; s=0; if [ "$o" = f ]; then s=$(($(wc -c < "$p"))); fi; printf "%s\\0%s\\0%s\\0%s\\0%s\\0" "$t" "$o" "$s" "\${p#"$b"/}" "$l"; done' sh "$1" {} +`,
  exists: `[ -e "$1" ]`,
  stat: `[ -e "$1" ] || exit ${EXIT.NOT_FOUND}; stat -L -c '%F|%s|%W|%Y' -- "$1"`,
} as const;

const DEFAULT_MAX_DEPTH = 100;

interface ScriptResult {
  exitCode: number;
  stdout: Buffer;
  stderr: string;
}

function toBuffer(content: FileContent): Buffer {
  if (typeof content === 'string') return Buffer.from(content, 'utf8');
  return Buffer.isBuffer(content) ? content : Buffer.from(content);
}

function flag(value: boolean): string {
  return value ? '1' : '0';
}

function matchesExtension(name: string, extension: string | string[]): boolean {
  const ext = posix.extname(name);
  const extensions = Array.isArray(extension) ? extension : [extension];
  return extensions.some(e => e === ext || e === ext.slice(1));
}

export class AmberFilesystem extends MastraFilesystem {
  readonly id: string;
  readonly name = 'AmberFilesystem';
  readonly provider = 'amber';
  readonly readOnly?: boolean;
  readonly displayName?: string;
  readonly description?: string;
  readonly icon: FilesystemIcon = 'folder';
  readonly basePath: string;

  status: ProviderStatus = 'pending';

  private readonly sandbox: AmberSandbox;

  constructor(options: AmberFilesystemOptions) {
    super({ ...options, name: 'AmberFilesystem' });
    const rawBase = options.basePath ?? '/home/agent/workspace';
    if (!posix.isAbsolute(rawBase)) {
      throw new Error(`[AmberFilesystem] basePath must be absolute, got "${rawBase}"`);
    }
    this.id = options.id ?? `amber-fs-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    this.sandbox = options.sandbox;
    this.basePath = posix.normalize(rawBase).replace(/(.)\/$/, '$1');
    this.readOnly = options.readOnly;
    this.displayName = options.displayName;
    this.description = options.description;
  }

  override async init(): Promise<void> {
    await this.sandbox.ensureRunning();
  }

  getInfo(): FilesystemInfo<{ basePath: string }> {
    return {
      id: this.id,
      name: this.name,
      provider: this.provider,
      status: this.status,
      readOnly: this.readOnly,
      icon: this.icon,
      metadata: { basePath: this.basePath },
    };
  }

  getInstructions(): string {
    const access = this.readOnly ? 'Read-only' : 'Persistent';
    return `${access} files stored at ${this.basePath} inside the Amber Firecracker microVM sandbox.`;
  }

  /** Resolves a workspace path to an absolute sandbox path under `basePath`. */
  resolvePath(filePath: string): string {
    const relative = posix.normalize(`./${filePath.replace(/^\/+/, '')}`).replace(/\/$/, '') || '.';
    if (relative === '..' || relative.startsWith('../')) {
      throw new PermissionError(filePath, 'access outside filesystem base path');
    }
    return relative === '.' ? this.basePath : posix.join(this.basePath, relative);
  }

  // ---------------------------------------------------------------------------
  // File operations
  // ---------------------------------------------------------------------------

  async readFile(filePath: string, options?: ReadOptions): Promise<string | Buffer> {
    const { stdout } = await this.run('read', [this.resolvePath(filePath)], filePath);
    return options?.encoding ? stdout.toString(options.encoding) : stdout;
  }

  async writeFile(filePath: string, content: FileContent, options?: WriteOptions): Promise<void> {
    this.assertWritable('writeFile');
    if (options?.expectedMtime) {
      const current = await this.stat(filePath).catch(error => {
        if (error instanceof FileNotFoundError) return undefined;
        throw error;
      });
      if (current && current.modifiedAt.getTime() !== options.expectedMtime.getTime()) {
        throw new StaleFileError(filePath, options.expectedMtime, current.modifiedAt);
      }
    }
    const args = [this.resolvePath(filePath), flag(options?.recursive !== false), flag(options?.overwrite !== false)];
    await this.run('write', args, filePath, toBuffer(content));
  }

  async appendFile(filePath: string, content: FileContent): Promise<void> {
    this.assertWritable('appendFile');
    await this.run('append', [this.resolvePath(filePath), '1'], filePath, toBuffer(content));
  }

  async deleteFile(filePath: string, options?: RemoveOptions): Promise<void> {
    this.assertWritable('deleteFile');
    await this.run('deleteFile', [this.resolvePath(filePath), flag(!!options?.force)], filePath);
  }

  async copyFile(src: string, dest: string, options?: CopyOptions): Promise<void> {
    this.assertWritable('copyFile');
    await this.transfer('cp', src, dest, options);
  }

  async moveFile(src: string, dest: string, options?: CopyOptions): Promise<void> {
    this.assertWritable('moveFile');
    await this.transfer('mv', src, dest, options);
  }

  // ---------------------------------------------------------------------------
  // Directory operations
  // ---------------------------------------------------------------------------

  async mkdir(dirPath: string, options?: { recursive?: boolean }): Promise<void> {
    this.assertWritable('mkdir');
    await this.run('mkdir', [this.resolvePath(dirPath), flag(options?.recursive !== false)], dirPath, undefined, true);
  }

  async rmdir(dirPath: string, options?: RemoveOptions): Promise<void> {
    this.assertWritable('rmdir');
    const resolved = this.resolvePath(dirPath);
    if (resolved === this.basePath) {
      throw new PermissionError(dirPath, 'remove filesystem base path');
    }
    await this.run('rmdir', [resolved, flag(!!options?.recursive), flag(!!options?.force)], dirPath, undefined, true);
  }

  async readdir(dirPath: string, options?: ListOptions): Promise<FileEntry[]> {
    const depth = options?.recursive ? (options.maxDepth ?? DEFAULT_MAX_DEPTH) + 1 : 1;
    const { stdout } = await this.run('readdir', [this.resolvePath(dirPath), String(depth)], dirPath, undefined, true);

    const fields = stdout.toString('utf8').split('\0');
    const entries: FileEntry[] = [];
    for (let i = 0; i + 4 < fields.length; i += 5) {
      const [targetType, ownType, size, name, linkTarget] = fields.slice(i, i + 5) as [
        string,
        string,
        string,
        string,
        string,
      ];
      const type = targetType === 'd' ? 'directory' : 'file';
      const isSymlink = ownType === 'l';
      if (options?.extension && type === 'file' && !matchesExtension(name, options.extension)) continue;

      const entry: FileEntry = { name, type };
      if (isSymlink) {
        entry.isSymlink = true;
        entry.symlinkTarget = linkTarget;
      } else if (type === 'file') {
        entry.size = Number(size);
      }
      entries.push(entry);
    }
    return entries;
  }

  // ---------------------------------------------------------------------------
  // Path operations
  // ---------------------------------------------------------------------------

  async exists(filePath: string): Promise<boolean> {
    const { exitCode } = await this.execScript('exists', [this.resolvePath(filePath)]);
    return exitCode === 0;
  }

  async stat(filePath: string): Promise<FileStat> {
    const resolved = this.resolvePath(filePath);
    const { stdout } = await this.run('stat', [resolved], filePath);
    const [kind = '', size = '0', birth = '0', mtime = '0'] = stdout.toString('utf8').trim().split('|');
    const type = kind === 'directory' ? 'directory' : 'file';
    const modifiedAt = new Date(Number(mtime) * 1000);
    const birthSeconds = Number(birth);
    return {
      name: posix.basename(resolved),
      path: resolved,
      type,
      size: type === 'directory' ? 0 : Number(size),
      createdAt: birthSeconds > 0 ? new Date(birthSeconds * 1000) : modifiedAt,
      modifiedAt,
      ...(type === 'file' && { mimeType: getMimeType(resolved) }),
    };
  }

  // ---------------------------------------------------------------------------
  // Internals
  // ---------------------------------------------------------------------------

  private assertWritable(operation: string): void {
    if (this.readOnly) throw new WorkspaceReadOnlyError(operation);
  }

  private async transfer(op: 'cp' | 'mv', src: string, dest: string, options?: CopyOptions): Promise<void> {
    const args = [
      this.resolvePath(src),
      this.resolvePath(dest),
      flag(!!options?.recursive),
      flag(options?.overwrite !== false),
      op,
    ];
    await this.run('transfer', args, src);
  }

  private async run(
    script: keyof typeof SCRIPTS,
    args: string[],
    filePath: string,
    stdin?: Buffer,
    directoryOp = false,
  ): Promise<ScriptResult> {
    const result = await this.execScript(script, args, stdin);
    switch (result.exitCode) {
      case 0:
        return result;
      case EXIT.NOT_FOUND:
        throw directoryOp ? new DirectoryNotFoundError(filePath) : new FileNotFoundError(filePath);
      case EXIT.NO_PARENT:
        throw new DirectoryNotFoundError(posix.dirname(filePath));
      case EXIT.EXISTS:
        throw new FileExistsError(filePath);
      case EXIT.IS_DIR:
        throw new IsDirectoryError(filePath);
      case EXIT.NOT_DIR:
        throw new NotDirectoryError(filePath);
      case EXIT.NOT_EMPTY:
        throw new DirectoryNotEmptyError(filePath);
      case EXIT.OUTSIDE:
        throw new PermissionError(filePath, 'access outside filesystem base path');
      case EXIT.ROLLBACK_FAILED: {
        const message = result.stderr.trim();
        throw new FilesystemError(
          `[AmberFilesystem] ${script} failed for ${filePath} (exit ${result.exitCode})${message ? `: ${message}` : ''}`,
          'EIO',
          filePath,
        );
      }
      default: {
        const message = result.stderr.trim();
        if (/permission denied|read-only file system/i.test(message)) {
          throw new PermissionError(filePath, script);
        }
        throw new FilesystemError(
          `[AmberFilesystem] ${script} failed for ${filePath} (exit ${result.exitCode})${message ? `: ${message}` : ''}`,
          'EIO',
          filePath,
        );
      }
    }
  }

  private async execScript(script: keyof typeof SCRIPTS, args: string[], stdin?: Buffer): Promise<ScriptResult> {
    await this.ensureReady();
    const pathCount = script === 'transfer' ? '2' : '1';
    const argv = ['sh', '-c', `${CONFINE} ${SCRIPTS[script]}`, script, this.basePath, pathCount, ...args];
    const res = await this.sandbox.amberSandbox.exec(argv, {
      ...(stdin !== undefined && { stdin }),
    });
    return {
      exitCode: res.returncode,
      stdout: res.stdout,
      stderr: res.stderrText,
    };
  }
}
