import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';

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
    // Climb once from `.worktrees/<branch>` or a linked worktree to the owning repo root and stop there.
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

  const wtIdx = chain.findIndex((d) => path.basename(d) === '.worktrees');
  if (wtIdx >= 0 && wtIdx + 1 < chain.length) {
    const syntheticRoot = chain[wtIdx + 1];
    return { dirs: chain.slice(0, wtIdx + 2), repoRoot: syntheticRoot };
  }

  return { dirs: [chain[0]], repoRoot: null };
}

export interface WorkspaceAnchors {
  repoRoot: string | null;
  dirs: string[];
  dotEnvPaths: string[];
}

/**
 * Discover `.env` files and bounded ancestor dirs up to `repoRoot` (including enclosing main repo root
 * when inside `.worktrees/...`), stopping strictly at `repoRoot`.
 */
export function findWorkspaceAnchors(startDirs: string[] = [process.cwd()]): WorkspaceAnchors {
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

  const dotEnvPaths: string[] = [];
  for (const dir of dirs) {
    const envCandidate = path.join(dir, '.env');
    if (existsSync(envCandidate)) {
      dotEnvPaths.push(envCandidate);
    }
  }

  return { repoRoot, dirs, dotEnvPaths };
}

export function findExistingLocalToolDir(
  toolName: string,
  anchorsOrStartDirs?: WorkspaceAnchors | string[],
): string | null {
  const anchors =
    anchorsOrStartDirs && !Array.isArray(anchorsOrStartDirs)
      ? anchorsOrStartDirs
      : findWorkspaceAnchors(anchorsOrStartDirs);
  for (const dir of anchors.dirs) {
    const candidate = path.join(dir, '.local', toolName);
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

export function resolveToolLocalDir(
  toolName: string,
  startDirs: string[] = [process.cwd()],
): string {
  const anchors = findWorkspaceAnchors(startDirs);
  return (
    findExistingLocalToolDir(toolName, anchors) ??
    path.join(anchors.repoRoot ?? path.resolve(startDirs[0] ?? process.cwd()), '.local', toolName)
  );
}
