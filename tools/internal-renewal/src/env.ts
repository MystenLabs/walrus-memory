import { existsSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  applyEnvFiles,
  findExistingLocalToolDir,
  findWorkspaceAnchors as findSharedWorkspaceAnchors,
  parseEnvFileContent,
  resolveToolEnvDefaults,
  resolveToolLocalDir,
  resolveToolLogPath,
  sanitizeLogId,
} from '@memwal/tools-shared/env';
import { parseOwnerAddresses } from '@memwal/tools-shared/network';

export { applyEnvFiles, parseEnvFileContent, parseOwnerAddresses, sanitizeLogId };

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export interface WorkspaceAnchors {
  repoRoot: string | null;
  localRenewalDir: string | null;
  legacyLocalE2eDir: string | null;
  dotEnvPaths: string[];
}

/**
 * Discover `.env`, `.local/renewal`, and legacy `.local/e2e-renewal` from the active checkout
 * up to `repoRoot` (including enclosing main repo root when inside `.worktrees/...`), stopping
 * strictly at `repoRoot` so ancestor directories above the repository are never inspected.
 */
export function findWorkspaceAnchors(
  startDirs: string[] = [process.cwd(), PACKAGE_ROOT],
): WorkspaceAnchors {
  const shared = findSharedWorkspaceAnchors(startDirs);
  return {
    repoRoot: shared.repoRoot,
    localRenewalDir: findExistingLocalToolDir('renewal', shared),
    legacyLocalE2eDir: findExistingLocalToolDir('e2e-renewal', shared),
    dotEnvPaths: shared.dotEnvPaths,
  };
}

export type RenewalLogMode = 'plan' | 'run' | 'verify' | 'e2e' | 'e2e-cleanup' | 'rehearsal-seed';

export function resolveLocalRenewalDir(
  startDirs: string[] = [process.cwd(), PACKAGE_ROOT],
): string {
  return resolveToolLocalDir('renewal', startDirs);
}

export function resolveDefaultStateDir(
  startDirs: string[] = [process.cwd(), PACKAGE_ROOT],
): string {
  return path.join(resolveLocalRenewalDir(startDirs), 'state');
}

export function resolveDefaultSeedStateDir(
  startDirs: string[] = [process.cwd(), PACKAGE_ROOT],
): string {
  return path.join(resolveLocalRenewalDir(startDirs), 'state', 'rehearsal-seed');
}

/**
 * Resolve standardized log path `<dir>/<mode>-<id>.log`.
 * Uses `<localRenewalDir>/<mode>-<id>.log` when running with the default state directory
 * (or when no `stateDir` applies, such as `e2e` / `e2e-cleanup`), and keeps logs inside
 * `<stateDir>/<mode>-<id>.log` when an explicit custom `--state-dir` / `MEMWAL_RENEWAL_STATE_DIR`
 * is configured so isolated runs and tests do not pollute `.local/renewal/`.
 */
export function resolveRenewalLogPath(options: {
  mode: RenewalLogMode;
  id: string;
  stateDir?: string;
  defaultStateDir?: string;
  localRenewalDir?: string;
}): string {
  return resolveToolLogPath({
    toolName: 'renewal',
    mode: options.mode,
    id: options.id,
    stateDir: options.stateDir,
    defaultStateDir: options.defaultStateDir,
    localToolDir: options.localRenewalDir ?? resolveLocalRenewalDir(),
  });
}

export interface ResolvedE2eDefaults {
  repoRoot: string | null;
  localRenewalDir: string;
  loadedEnvFiles: string[];
  envSources: Record<string, string>;
  defaultOwners: string[];
  defaultOwnersError?: string;
  defaultWritersFile?: string;
  defaultStateBaseDir: string;
}

export function resolveE2eDefaults(options: {
  env?: NodeJS.ProcessEnv;
  startDirs?: string[];
  explicitEnvFiles?: string[];
} = {}): ResolvedE2eDefaults {
  const env = options.env ?? process.env;
  const anchors = findWorkspaceAnchors(options.startDirs);
  const resolvedLocalRenewalDir =
    anchors.localRenewalDir ??
    path.join(anchors.repoRoot ?? path.resolve(options.startDirs?.[0] ?? process.cwd()), '.local', 'renewal');

  const explicitResolved = (options.explicitEnvFiles ?? []).map((explicit) => path.resolve(explicit));
  const envCandidates: string[] = [
    ...explicitResolved,
    path.join(resolvedLocalRenewalDir, 'e2e-account.env'),
    ...(anchors.legacyLocalE2eDir
      ? [path.join(anchors.legacyLocalE2eDir, 'e2e-account.env')]
      : []),
    ...anchors.dotEnvPaths,
  ];

  const { loadedFiles: loadedEnvFiles, keySources: envSources } = applyEnvFiles({
    env,
    filePaths: envCandidates,
    requiredFilePaths: explicitResolved,
  });
  const rawOwners = env.E2E_OWNER_ADDRESSES?.trim();
  let defaultOwners: string[] = [];
  let defaultOwnersError: string | undefined;
  if (rawOwners) {
    try {
      defaultOwners = parseOwnerAddresses([rawOwners], 'E2E_OWNER_ADDRESSES', 2);
    } catch (err) {
      defaultOwnersError = err instanceof Error ? err.message : String(err);
    }
  }

  let defaultWritersFile: string | undefined;
  const writerCandidates = [
    path.join(resolvedLocalRenewalDir, 'writers.testnet.json'),
    ...(anchors.legacyLocalE2eDir
      ? [path.join(anchors.legacyLocalE2eDir, 'writers.testnet.json')]
      : []),
    ...(anchors.repoRoot ? [path.join(anchors.repoRoot, 'writers.testnet.json')] : []),
    ...(!options.startDirs ? [path.join(PACKAGE_ROOT, 'writers.testnet.json')] : []),
  ];
  for (const candidate of writerCandidates) {
    if (existsSync(candidate)) {
      defaultWritersFile = candidate;
      break;
    }
  }

  const defaultStateBaseDir = path.join(resolvedLocalRenewalDir, 'state', 'e2e');

  return {
    repoRoot: anchors.repoRoot,
    localRenewalDir: resolvedLocalRenewalDir,
    loadedEnvFiles,
    envSources,
    defaultOwners,
    ...(defaultOwnersError ? { defaultOwnersError } : {}),
    defaultWritersFile,
    defaultStateBaseDir,
  };
}

export function resolveCliEnvDefaults(options: {
  env?: NodeJS.ProcessEnv;
  startDirs?: string[];
  explicitEnvFiles?: string[];
  noEnvFiles?: boolean;
  network?: 'mainnet' | 'testnet';
} = {}): {
  loadedEnvFiles: string[];
  defaultTestnetWritersFile?: string;
} {
  const { loadedEnvFiles, anchors } = resolveToolEnvDefaults({
    env: options.env,
    startDirs: options.startDirs ?? [process.cwd(), PACKAGE_ROOT],
    explicitEnvFiles: options.explicitEnvFiles,
    noEnvFiles: options.noEnvFiles,
    network: options.network,
  });

  let defaultTestnetWritersFile: string | undefined;
  if (anchors) {
    const localRenewalDir = findExistingLocalToolDir('renewal', anchors);
    const legacyLocalE2eDir = findExistingLocalToolDir('e2e-renewal', anchors);
    const writerCandidates = [
      ...(localRenewalDir ? [path.join(localRenewalDir, 'writers.testnet.json')] : []),
      ...(legacyLocalE2eDir ? [path.join(legacyLocalE2eDir, 'writers.testnet.json')] : []),
    ];
    for (const candidate of writerCandidates) {
      if (existsSync(candidate)) {
        defaultTestnetWritersFile = candidate;
        break;
      }
    }
  }

  return { loadedEnvFiles, defaultTestnetWritersFile };
}

export interface RenewalProgressSnapshot {
  shortId: string;
  status: string;
  total: number;
  target: number;
  seeded: number;
  migrated: number;
  skipped: number;
  failedAfterPayment: number;
}

export function readRenewalProgress(sqlitePath: string): RenewalProgressSnapshot | null {
  if (!existsSync(sqlitePath)) return null;
  let db: DatabaseSync | undefined;
  try {
    db = new DatabaseSync(sqlitePath, { readOnly: true });
    db.exec('PRAGMA busy_timeout = 200;');
    const run = db
      .prepare('SELECT run_id, status, target_count FROM runs ORDER BY created_at DESC LIMIT 1')
      .get() as { run_id: string; status: string; target_count: number } | undefined;
    if (!run) return null;
    const rows = db
      .prepare('SELECT stage, COUNT(*) AS n FROM memories WHERE run_id = ? GROUP BY stage')
      .all(run.run_id) as Array<{ stage: string; n: number }>;
    const counts = { seeded: 0, migrated: 0, skipped: 0, failed_after_payment: 0 };
    let total = 0;
    for (const row of rows) {
      const n = Number(row.n ?? 0);
      total += n;
      if (row.stage in counts) {
        counts[row.stage as keyof typeof counts] = n;
      }
    }
    const shortId = String(run.run_id).split('-').at(-1) ?? String(run.run_id);
    return {
      shortId,
      status: String(run.status),
      total,
      target: Number(run.target_count ?? 0),
      seeded: counts.seeded,
      migrated: counts.migrated,
      skipped: counts.skipped,
      failedAfterPayment: counts.failed_after_payment,
    };
  } catch {
    return null;
  } finally {
    try {
      db?.close();
    } catch {
      // Ignore SQLite close errors while a child writer closes concurrently.
    }
  }
}
