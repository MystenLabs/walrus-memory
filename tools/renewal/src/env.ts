import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { normalizeSuiAddress } from '@mysten/sui/utils';

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SUI_HEX_RE = /^(?:0x)?[0-9a-fA-F]{1,64}$/;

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
}): { loadedFiles: string[]; keySources: Record<string, string> } {
  const env = options.env ?? process.env;
  const loadedFiles: string[] = [];
  const keySources: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (v !== undefined && v.trim() !== '') {
      keySources[k] = 'shell env';
    }
  }
  for (const filePath of options.filePaths) {
    if (!filePath || !existsSync(filePath)) continue;
    const parsed = parseEnvFileContent(readFileSync(filePath, 'utf8'));
    for (const [key, value] of Object.entries(parsed)) {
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

function collectAncestorDirs(startDirs: string[]): string[] {
  const seen = new Set<string>();
  const dirs: string[] = [];
  for (const start of startDirs) {
    let cur = path.resolve(start);
    while (true) {
      if (!seen.has(cur)) {
        seen.add(cur);
        dirs.push(cur);
      }
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  return dirs;
}

export interface WorkspaceAnchors {
  repoRoot: string | null;
  localE2eDir: string | null;
  dotEnvPaths: string[];
}

/**
 * Discover `.env` and `.local/e2e-renewal` from the active checkout and (when running
 * inside `.worktrees/...`) its parent repository root.
 */
export function findWorkspaceAnchors(
  startDirs: string[] = [process.cwd(), PACKAGE_ROOT],
): WorkspaceAnchors {
  const ancestors = collectAncestorDirs(startDirs);
  let repoRoot: string | null = null;
  let localE2eDir: string | null = null;
  const dotEnvPaths: string[] = [];

  for (const dir of ancestors) {
    if (!localE2eDir) {
      const candidate = path.join(dir, '.local', 'e2e-renewal');
      if (existsSync(candidate)) localE2eDir = candidate;
    }
    const envCandidate = path.join(dir, '.env');
    if (existsSync(envCandidate)) {
      dotEnvPaths.push(envCandidate);
    }
    if (existsSync(path.join(dir, '.git')) || existsSync(path.join(dir, 'pnpm-workspace.yaml'))) {
      // Keep walking so `.worktrees/<branch>` yields the main repo root if it owns `.env` / `.local`.
      repoRoot = dir;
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

  const envCandidates: string[] = [];
  for (const explicit of options.explicitEnvFiles ?? []) {
    envCandidates.push(path.resolve(explicit));
  }
  envCandidates.push(path.join(resolvedLocalE2eDir, 'e2e-account.env'));
  envCandidates.push(...anchors.dotEnvPaths);

  const { loadedFiles: loadedEnvFiles, keySources: envSources } = applyEnvFiles({
    env,
    filePaths: envCandidates,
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
  network?: 'mainnet' | 'testnet';
} = {}): {
  loadedEnvFiles: string[];
  defaultTestnetWritersFile?: string;
} {
  const env = options.env ?? process.env;
  const anchors = findWorkspaceAnchors(options.startDirs);

  const envCandidates: string[] = [];
  for (const explicit of options.explicitEnvFiles ?? []) {
    envCandidates.push(path.resolve(explicit));
  }
  envCandidates.push(...anchors.dotEnvPaths);

  const { loadedFiles: loadedEnvFiles } = applyEnvFiles({ env, filePaths: envCandidates });

  let defaultTestnetWritersFile: string | undefined;
  if (options.network === 'testnet' && anchors.localE2eDir) {
    const candidate = path.join(anchors.localE2eDir, 'writers.testnet.json');
    if (existsSync(candidate)) {
      defaultTestnetWritersFile = candidate;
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
