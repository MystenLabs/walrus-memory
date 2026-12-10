import { existsSync, readFileSync, statSync } from 'node:fs';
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

function isGitWorktreeMarker(dir: string): boolean {
  const dotGit = path.join(dir, '.git');
  if (!existsSync(dotGit)) return false;
  try {
    return statSync(dotGit).isFile();
  } catch {
    return false;
  }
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
    // When running inside `.worktrees/<branch>`, climb once to the enclosing main repo root
    // that owns `.worktrees/`, then stop strictly at that repoRoot (never walk up to `/`).
    for (let k = 1; k < markerIndices.length; k++) {
      const candidateIdx = markerIndices[k];
      const underWorktrees = chain
        .slice(rootIdx + 1, candidateIdx)
        .some((d) => path.basename(d) === '.worktrees');
      if (underWorktrees || isGitWorktreeMarker(chain[rootIdx])) {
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
  localE2eDir: string | null;
  dotEnvPaths: string[];
}

/**
 * Discover `.env` and `.local/e2e-renewal` from the active checkout up to `repoRoot`
 * (including enclosing main repo root when inside `.worktrees/...`), stopping strictly
 * at `repoRoot` so ancestor directories above the repository are never inspected.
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

  let localE2eDir: string | null = null;
  const dotEnvPaths: string[] = [];

  for (const dir of dirs) {
    if (!localE2eDir) {
      const candidate = path.join(dir, '.local', 'e2e-renewal');
      if (existsSync(candidate)) localE2eDir = candidate;
    }
    const envCandidate = path.join(dir, '.env');
    if (existsSync(envCandidate)) {
      dotEnvPaths.push(envCandidate);
    }
  }

  return { repoRoot, localE2eDir, dotEnvPaths };
}

export interface ResolvedE2eDefaults {
  repoRoot: string | null;
  localE2eDir: string;
  loadedEnvFiles: string[];
  envSources: Record<string, string>;
  defaultOwners: string[];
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
  const resolvedLocalE2eDir =
    anchors.localE2eDir ??
    path.join(anchors.repoRoot ?? path.resolve(options.startDirs?.[0] ?? process.cwd()), '.local', 'e2e-renewal');

  const explicitResolved = (options.explicitEnvFiles ?? []).map((explicit) => path.resolve(explicit));
  const envCandidates: string[] = [
    ...explicitResolved,
    path.join(resolvedLocalE2eDir, 'e2e-account.env'),
    ...anchors.dotEnvPaths,
  ];

  const { loadedFiles: loadedEnvFiles, keySources: envSources } = applyEnvFiles({
    env,
    filePaths: envCandidates,
    requiredFilePaths: explicitResolved,
  });
  const rawOwners = env.E2E_OWNER_ADDRESSES?.trim();
  const defaultOwners = rawOwners ? parseOwnerAddresses([rawOwners], 'E2E_OWNER_ADDRESSES', 2) : [];

  let defaultWritersFile: string | undefined;
  const writerCandidates = [
    path.join(resolvedLocalE2eDir, 'writers.testnet.json'),
    ...(anchors.repoRoot ? [path.join(anchors.repoRoot, 'writers.testnet.json')] : []),
    path.join(PACKAGE_ROOT, 'writers.testnet.json'),
  ];
  for (const candidate of writerCandidates) {
    if (existsSync(candidate)) {
      defaultWritersFile = candidate;
      break;
    }
  }

  const defaultStateBaseDir = path.join(resolvedLocalE2eDir, 'state');

  return {
    repoRoot: anchors.repoRoot,
    localE2eDir: resolvedLocalE2eDir,
    loadedEnvFiles,
    envSources,
    defaultOwners,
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
  // and disabled when `--no-env-files` is passed (e.g. child processes spawned by e2e-live.ts).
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
    if (anchors.localE2eDir) {
      const candidate = path.join(anchors.localE2eDir, 'writers.testnet.json');
      if (existsSync(candidate)) {
        defaultTestnetWritersFile = candidate;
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
