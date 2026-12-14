import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { normalizeSuiAddress } from '@mysten/sui/utils';

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SUI_HEX_RE = /^(?:0x)?[0-9a-fA-F]{1,64}$/;
const CLI_EXCLUDED_AUTO_ENV_KEYS = new Set([
  'MEMWAL_PRIVATE_KEY',
  'MEMWAL_OWNER_BEARER_TOKEN',
  'MEMWAL_DELEGATE_KEY',
]);

export function parseEnvFileContent(content: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('export ')) {
      line = line.slice('export '.length).trim();
    }
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let val = line.slice(eq + 1).trim();
    if (
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2) ||
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

/**
 * Parse repeatable or comma-separated Sui owner addresses into canonical deduplicated form.
 */
export function parseOwnerAddresses(
  rawValues: string[],
  label = 'owners',
  max = 2,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const rawEntry of rawValues) {
    for (const part of rawEntry.split(',')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      if (!SUI_HEX_RE.test(trimmed)) {
        throw new Error(`Invalid Sui owner address in ${label}: ${JSON.stringify(trimmed)}`);
      }
      const norm = normalizeSuiAddress(trimmed);
      if (!seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    }
  }
  if (out.length > max) {
    throw new Error(`At most ${max} owner addresses are allowed in ${label}, got ${out.length}`);
  }
  return out;
}

/**
 * Populate missing or empty keys in `env` from existing env files in priority order.
 * Already-set non-empty variables in `env` always take precedence.
 */
export function applyEnvFiles(options: {
  env?: NodeJS.ProcessEnv;
  filePaths: string[];
  requiredFilePaths?: string[];
  excludeKeys?: ReadonlySet<string>;
}): { loadedFiles: string[]; keySources: Record<string, string> } {
  const env = options.env ?? process.env;
  const requiredSet = new Set((options.requiredFilePaths ?? []).map((p) => path.resolve(p)));
  const loadedFiles: string[] = [];
  const keySources: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (v !== undefined && v.trim() !== '') {
      keySources[k] = 'shell env';
    }
  }
  for (const filePath of options.filePaths) {
    if (!filePath) continue;
    if (!existsSync(filePath)) {
      if (requiredSet.has(path.resolve(filePath))) {
        throw new Error(`Explicit --env-file does not exist: ${filePath}`);
      }
      continue;
    }
    const parsed = parseEnvFileContent(readFileSync(filePath, 'utf8'));
    for (const [key, value] of Object.entries(parsed)) {
      if (options.excludeKeys?.has(key)) continue;
      const existing = env[key];
      if (existing === undefined || existing.trim() === '') {
        env[key] = value;
        keySources[key] = filePath;
      }
    }
    loadedFiles.push(filePath);
  }
  return { loadedFiles, keySources };
}

function isRepoRootMarker(dir: string): boolean {
  return existsSync(path.join(dir, '.git')) || existsSync(path.join(dir, 'pnpm-workspace.yaml'));
}

function readLinkedWorktreeGitDir(dir: string): string | null {
  const dotGit = path.join(dir, '.git');
  if (!existsSync(dotGit)) return null;
  try {
    if (!statSync(dotGit).isFile()) return null;
    const raw = readFileSync(dotGit, 'utf8');
    const match = raw.match(/^\s*gitdir:\s*(.+?)\s*$/m);
    if (!match?.[1]) return null;
    return path.resolve(dir, match[1]);
  } catch {
    return null;
  }
}

function isPathInsideDir(targetPath: string, parentDir: string): boolean {
  const rel = path.relative(path.resolve(parentDir), path.resolve(targetPath));
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function safeRealpath(target: string): string {
  try {
    return realpathSync(target);
  } catch {
    return path.resolve(target);
  }
}

function isLinkedWorktreeOwnedBy(worktreeDir: string, candidateRepoDir: string): boolean {
  const linkedGitDir = readLinkedWorktreeGitDir(worktreeDir);
  if (!linkedGitDir) return false;
  const candidateWorktreesDir = path.join(candidateRepoDir, '.git', 'worktrees');
  if (isPathInsideDir(linkedGitDir, candidateWorktreesDir)) return true;
  if (existsSync(linkedGitDir) && existsSync(candidateWorktreesDir)) {
    return isPathInsideDir(safeRealpath(linkedGitDir), safeRealpath(candidateWorktreesDir));
  }
  return false;
}

function collectBoundedAncestors(startDir: string): { dirs: string[]; repoRoot: string | null } {
  const chain: string[] = [];
  let cur = path.resolve(startDir);
  while (true) {
    chain.push(cur);
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }

  const markerIndices: number[] = [];
  for (let i = 0; i < chain.length; i++) {
    if (isRepoRootMarker(chain[i])) markerIndices.push(i);
  }

  if (markerIndices.length > 0) {
    let rootIdx = markerIndices[0];
    // When running inside `.worktrees/<branch>` or a linked worktree whose `.git` file points
    // into an enclosing repo's `.git/worktrees/`, climb once to that owning repo root and stop
    // strictly there (never escape into an unrelated outer `.git` ancestor).
    for (let k = 1; k < markerIndices.length; k++) {
      const candidateIdx = markerIndices[k];
      const ownsWorktreesDir =
        candidateIdx > rootIdx && path.basename(chain[candidateIdx - 1]) === '.worktrees';
      if (ownsWorktreesDir || isLinkedWorktreeOwnedBy(chain[rootIdx], chain[candidateIdx])) {
        rootIdx = candidateIdx;
        break;
      }
    }
    return { dirs: chain.slice(0, rootIdx + 1), repoRoot: chain[rootIdx] };
  }

  // Fallback for synthetic temp worktree layouts without `.git`/`pnpm-workspace.yaml`:
  // stop at the directory holding `.worktrees`, or stay at `startDir` itself.
  const wtIdx = chain.findIndex((d) => path.basename(d) === '.worktrees');
  if (wtIdx >= 0 && wtIdx + 1 < chain.length) {
    const syntheticRoot = chain[wtIdx + 1];
    return { dirs: chain.slice(0, wtIdx + 2), repoRoot: syntheticRoot };
  }

  return { dirs: [chain[0]], repoRoot: null };
}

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
  const seen = new Set<string>();
  const dirs: string[] = [];
  let repoRoot: string | null = null;

  for (const start of startDirs) {
    const bounded = collectBoundedAncestors(start);
    if (!repoRoot && bounded.repoRoot) {
      repoRoot = bounded.repoRoot;
    }
    for (const d of bounded.dirs) {
      if (!seen.has(d)) {
        seen.add(d);
        dirs.push(d);
      }
    }
  }

  let localRenewalDir: string | null = null;
  let legacyLocalE2eDir: string | null = null;
  const dotEnvPaths: string[] = [];

  for (const dir of dirs) {
    if (!localRenewalDir) {
      const candidate = path.join(dir, '.local', 'renewal');
      if (existsSync(candidate)) localRenewalDir = candidate;
    }
    if (!legacyLocalE2eDir) {
      const legacyCandidate = path.join(dir, '.local', 'e2e-renewal');
      if (existsSync(legacyCandidate)) legacyLocalE2eDir = legacyCandidate;
    }
    const envCandidate = path.join(dir, '.env');
    if (existsSync(envCandidate)) {
      dotEnvPaths.push(envCandidate);
    }
  }

  return { repoRoot, localRenewalDir, legacyLocalE2eDir, dotEnvPaths };
}

export type RenewalLogMode = 'plan' | 'run' | 'verify' | 'e2e' | 'e2e-cleanup' | 'rehearsal-seed';

export function resolveLocalRenewalDir(
  startDirs: string[] = [process.cwd(), PACKAGE_ROOT],
): string {
  const anchors = findWorkspaceAnchors(startDirs);
  return (
    anchors.localRenewalDir ??
    path.join(anchors.repoRoot ?? path.resolve(startDirs[0] ?? process.cwd()), '.local', 'renewal')
  );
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

export function sanitizeLogId(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9._-]/g, '_');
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
  const fileName = `${options.mode}-${sanitizeLogId(options.id)}.log`;
  const baseRenewalDir = path.resolve(options.localRenewalDir ?? resolveLocalRenewalDir());
  if (!options.stateDir) {
    return path.join(baseRenewalDir, fileName);
  }
  const resolvedState = path.resolve(options.stateDir);
  const resolvedDefault = path.resolve(
    options.defaultStateDir ?? path.join(baseRenewalDir, 'state'),
  );
  if (resolvedState === resolvedDefault) {
    return path.join(baseRenewalDir, fileName);
  }
  return path.join(resolvedState, fileName);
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
  const env = options.env ?? process.env;
  const explicitResolved = (options.explicitEnvFiles ?? []).map((explicit) => path.resolve(explicit));
  const loadedEnvFiles: string[] = [];

  // Explicit --env-file paths always fail closed if missing and apply on any network.
  if (explicitResolved.length > 0) {
    const explicitRes = applyEnvFiles({
      env,
      filePaths: explicitResolved,
      requiredFilePaths: explicitResolved,
    });
    loadedEnvFiles.push(...explicitRes.loadedFiles);
  }

  // Implicit workspace .env auto-loading is strictly limited to testnet (never mainnet)
  // and disabled when `--no-env-files` is passed (e.g. child processes spawned by e2e).
  let defaultTestnetWritersFile: string | undefined;
  if (options.network === 'testnet' && !options.noEnvFiles) {
    const anchors = findWorkspaceAnchors(options.startDirs);
    if (anchors.dotEnvPaths.length > 0) {
      const autoRes = applyEnvFiles({
        env,
        filePaths: anchors.dotEnvPaths,
        excludeKeys: CLI_EXCLUDED_AUTO_ENV_KEYS,
      });
      loadedEnvFiles.push(...autoRes.loadedFiles);
    }
    const writerCandidates = [
      ...(anchors.localRenewalDir ? [path.join(anchors.localRenewalDir, 'writers.testnet.json')] : []),
      ...(anchors.legacyLocalE2eDir ? [path.join(anchors.legacyLocalE2eDir, 'writers.testnet.json')] : []),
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
