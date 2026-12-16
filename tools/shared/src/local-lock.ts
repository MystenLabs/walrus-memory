import { closeSync, existsSync, mkdirSync, openSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';

export interface LocalRunLockOptions {
  lockFileName?: string;
  toolLabel?: string;
}

/** Exclusive local lock file inside stateDir to guard against overlapping local processes. */
export class LocalRunLock {
  private fd: number | null = null;
  readonly lockPath: string;
  private readonly toolLabel: string;

  constructor(stateDir: string, options: LocalRunLockOptions = {}) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    this.lockPath = path.join(stateDir, options.lockFileName ?? 'run.lock');
    this.toolLabel = options.toolLabel ?? 'tool';
  }

  acquire(): void {
    try {
      this.fd = openSync(this.lockPath, 'wx', 0o600);
      writeFileSync(
        this.fd,
        JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }) + '\n',
      );
    } catch (error: unknown) {
      if ((error as { code?: unknown })?.code === 'EEXIST') {
        throw new Error(
          `Another local ${this.toolLabel} process holds ${this.lockPath}; stop it or remove a stale lock file only after confirming no process is running`,
        );
      }
      throw error;
    }
  }

  release(): void {
    if (this.fd !== null) {
      try {
        closeSync(this.fd);
      } catch {
        // Ignore close errors during cleanup.
      }
      this.fd = null;
      try {
        if (existsSync(this.lockPath)) unlinkSync(this.lockPath);
      } catch {
        // Ignore unlink errors during cleanup.
      }
    }
  }
}
