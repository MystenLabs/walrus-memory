import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import {
  findExistingLocalToolDir,
  findWorkspaceAnchors,
  resolveToolLocalDir,
  type WorkspaceAnchors,
} from './workspace-anchors.js';

export {
  findExistingLocalToolDir,
  findWorkspaceAnchors,
  resolveToolLocalDir,
  type WorkspaceAnchors,
};

export const DEFAULT_EXCLUDED_AUTO_ENV_KEYS: ReadonlySet<string> = new Set([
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

export interface ApplyEnvFilesOptions {
  env?: NodeJS.ProcessEnv;
  filePaths: string[];
  requiredFilePaths?: string[];
  excludeKeys?: ReadonlySet<string>;
}

export interface ApplyEnvFilesResult {
  loadedFiles: string[];
  keySources: Record<string, string>;
}

/**
 * Populate missing or empty keys in `env` from existing env files in priority order.
 * Already-set non-empty variables in `env` always take precedence.
 */
export function applyEnvFiles(options: ApplyEnvFilesOptions): ApplyEnvFilesResult {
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

export function sanitizeLogId(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9._-]/g, '_');
}

export interface ResolveToolLogPathOptions {
  toolName: string;
  mode: string;
  id: string;
  stateDir?: string;
  defaultStateDir?: string;
  localToolDir?: string;
  startDirs?: string[];
}

/**
 * Resolve standardized log path `<dir>/<mode>-<id>.log`.
 * Uses `.local/<toolName>/<mode>-<id>.log` when running with the default state dir (or no stateDir),
 * and keeps logs inside `<stateDir>/<mode>-<id>.log` when an explicit custom `--state-dir` is set.
 */
export function resolveToolLogPath(options: ResolveToolLogPathOptions): string {
  const fileName = `${options.mode}-${sanitizeLogId(options.id)}.log`;
  const baseToolDir = path.resolve(
    options.localToolDir ?? resolveToolLocalDir(options.toolName, options.startDirs),
  );
  if (!options.stateDir) {
    return path.join(baseToolDir, fileName);
  }
  const resolvedState = path.resolve(options.stateDir);
  const resolvedDefault = path.resolve(
    options.defaultStateDir ?? path.join(baseToolDir, 'state'),
  );
  if (resolvedState === resolvedDefault) {
    return path.join(baseToolDir, fileName);
  }
  return path.join(resolvedState, fileName);
}

export interface ResolveToolEnvDefaultsOptions {
  network?: 'mainnet' | 'testnet';
  explicitEnvFiles?: string[];
  noEnvFiles?: boolean;
  excludeKeys?: ReadonlySet<string>;
  startDirs?: string[];
  env?: NodeJS.ProcessEnv;
}

export interface ResolveToolEnvDefaultsResult {
  loadedEnvFiles: string[];
  keySources: Record<string, string>;
  anchors: WorkspaceAnchors | null;
}

/**
 * Load explicit `--env-file` paths (fail-closed on any network) and optionally auto-load workspace `.env`
 * files strictly on testnet unless `noEnvFiles` is set. Shell env vars always take precedence.
 */
export function resolveToolEnvDefaults(
  options: ResolveToolEnvDefaultsOptions = {},
): ResolveToolEnvDefaultsResult {
  const env = options.env ?? process.env;
  const keySources: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (v !== undefined && v.trim() !== '') {
      keySources[k] = 'shell env';
    }
  }
  const loadedEnvFiles: string[] = [];
  const explicitResolved = (options.explicitEnvFiles ?? []).map((p) => path.resolve(p));

  if (explicitResolved.length > 0) {
    const explicitRes = applyEnvFiles({
      env,
      filePaths: explicitResolved,
      requiredFilePaths: explicitResolved,
    });
    loadedEnvFiles.push(...explicitRes.loadedFiles);
    for (const [k, source] of Object.entries(explicitRes.keySources)) {
      if (!(k in keySources)) keySources[k] = source;
    }
  }

  let anchors: WorkspaceAnchors | null = null;
  if (options.network === 'testnet' && !options.noEnvFiles) {
    anchors = findWorkspaceAnchors(options.startDirs);
    if (anchors.dotEnvPaths.length > 0) {
      const autoRes = applyEnvFiles({
        env,
        filePaths: anchors.dotEnvPaths,
        excludeKeys: options.excludeKeys ?? DEFAULT_EXCLUDED_AUTO_ENV_KEYS,
      });
      loadedEnvFiles.push(...autoRes.loadedFiles);
      for (const [k, source] of Object.entries(autoRes.keySources)) {
        if (!(k in keySources)) keySources[k] = source;
      }
    }
  }

  return { loadedEnvFiles, keySources, anchors };
}
