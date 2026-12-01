#!/usr/bin/env node
/**
 * WALM-151 / WALM-136 — fail if a Vite dashboard build silently externalised a
 * Node builtin. Vite can stub `crypto`/`Buffer` without failing the build; the
 * browser then crashes the first time the path runs. The SDK already guards its
 * own `dist/` (`packages/sdk/test/no-node-builtins.test.mjs`); this check covers
 * the in-repo Vite consumer (`apps/app`) after `pnpm --filter @memwal/app build`.
 *
 * Usage:
 *   node scripts/check-dashboard-no-node-externals.mjs [--log path/to/vite-build.log]
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

const root = process.cwd();
const dist = resolve(root, "apps/app/dist");
const failures = [];

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}

if (!existsSync(dist) || !statSync(dist).isDirectory()) {
  console.error(
    `apps/app/dist missing — run \`pnpm --filter @memwal/app build\` first (looked in ${dist})`,
  );
  process.exit(1);
}

const files = walk(dist);
for (const file of files) {
  if (file.includes("browser-external")) {
    failures.push(`browser-external artifact: ${relative(root, file)}`);
  }
  if (!/\.(js|mjs|cjs|html|map)$/.test(file)) continue;
  const src = readFileSync(file, "utf8");
  if (src.includes("__vite-browser-external")) {
    failures.push(`${relative(root, file)} contains __vite-browser-external`);
  }
}

const logIdx = process.argv.indexOf("--log");
if (logIdx !== -1) {
  const logPath = process.argv[logIdx + 1];
  if (!logPath) {
    console.error("--log requires a path");
    process.exit(1);
  }
  if (!existsSync(logPath)) {
    console.error(`build log not found: ${logPath}`);
    process.exit(1);
  }
  const log = readFileSync(logPath, "utf8");
  if (/externalized for browser compatibility/i.test(log)) {
    failures.push(
      `${logPath} contains Vite "externalized for browser compatibility" warnings`,
    );
  }
}

if (failures.length) {
  console.error(
    "Dashboard Vite build externalised a Node builtin (WALM-151 / GH #322):\n" +
      failures.map((f) => `  - ${f}`).join("\n"),
  );
  process.exit(1);
}

console.log(
  `ok: no Vite Node-builtin externals in apps/app/dist (${files.length} files)`,
);
