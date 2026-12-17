import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  DEFAULT_EXCLUDED_AUTO_ENV_KEYS,
  applyEnvFiles,
  findExistingLocalToolDir,
  findWorkspaceAnchors,
  parseEnvFileContent,
  resolveToolEnvDefaults,
  resolveToolLocalDir,
  resolveToolLogPath,
  sanitizeLogId,
} from '../src/env.js';
import {
  DEFAULT_NON_SECRET_JSON_KEYS,
  createSecretTracker,
  extractDatabaseSecretTokens,
  extractUrlSecretTokens,
  hasUrlCredentials,
  jsonStable,
  jsonStableScrubbed,
  maskDatabaseUrl,
  scrubCredentials,
} from '../src/scrub.js';

describe('scrub primitives', () => {
  it('extracts high-entropy DB passwords (raw + decoded) and skips common/short tokens', () => {
    const tokens = extractDatabaseSecretTokens(
      'postgresql://alice:Sup3r%21SecretPass@db.example.com:5432/memwal?password=Query%40Pass99',
    );
    assert.ok(tokens.includes('Sup3r%21SecretPass'));
    assert.ok(tokens.includes('Sup3r!SecretPass'));
    assert.ok(tokens.includes('Query%40Pass99'));
    assert.ok(tokens.includes('Query@Pass99'));

    assert.deepEqual(extractDatabaseSecretTokens('postgresql://postgres:postgres@localhost/memwal'), []);
    assert.deepEqual(extractDatabaseSecretTokens('postgresql://u:1234567890@localhost/db'), []);
    assert.deepEqual(extractDatabaseSecretTokens('postgresql://u:short@localhost/db'), []);
    assert.deepEqual(extractDatabaseSecretTokens('postgresql://u:aaaaaaaaaa@localhost/db'), []);
    assert.equal(maskDatabaseUrl('postgresql://u:secret@db.neon.tech:5432/app'), 'db.neon.tech');
    assert.equal(maskDatabaseUrl('not a url'), '[invalid url]');
  });

  it('scrubs secret patterns and literal tokens without corrupting non-secret JSON keys', () => {
    const secret = 'Sup3rSecretToken99';
    const raw =
      `key=suiprivkey1qpzry9x8gf2tvdw0s3jn54khce6mua7l auth=Bearer abcdefgh12345 ` +
      `db=postgresql://user:pass1234@host:5432/db?password=topsecret99 raw=${secret}`;
    const scrubbed = scrubCredentials(raw, [secret, 'tiny']);
    assert.doesNotMatch(scrubbed, /suiprivkey1/);
    assert.doesNotMatch(scrubbed, /abcdefgh12345/);
    assert.doesNotMatch(scrubbed, /pass1234/);
    assert.doesNotMatch(scrubbed, /topsecret99/);
    assert.doesNotMatch(scrubbed, /Sup3rSecretToken99/);
    assert.ok(scrubbed.includes('postgresql://[REDACTED]@host:5432/db?password=[REDACTED]'));

    const tracker = createSecretTracker({
      DATABASE_URL: `postgresql://u:${secret}@db.example.com/memwal`,
      TOOLS_REPLAY_DATABASE_URL: 'postgresql://replay:ReplayRolePass99!@db.example.com/memwal',
      SUI_GRAPHQL_URL: 'https://gql.example.com/graphql?api_key=GqlApiSecret99!',
      MEMWAL_PRIVATE_KEY: 'suiprivkey1qqqqqqqqqqqq',
      CUSTOM_API_SECRET: 'CustomTokenVal88',
    }, ['CUSTOM_API_SECRET']);
    assert.equal(tracker.scrub(`leak ${secret} ReplayRolePass99! CustomTokenVal88`), 'leak [REDACTED] [REDACTED] [REDACTED]');
    assert.equal(hasUrlCredentials('https://gql.example.com/graphql?api_key=GqlApiSecret99!'), true);
    assert.equal(hasUrlCredentials('https://user:pass@gql.example.com/graphql'), true);
    assert.equal(hasUrlCredentials('https://graphql.mainnet.sui.io/graphql'), false);
    assert.ok(extractUrlSecretTokens('https://gql.example.com/graphql?api_key=GqlApiSecret99!').includes('GqlApiSecret99!'));
    const scrubbedGql = tracker.scrub('failed https://gql.example.com/graphql?api_key=GqlApiSecret99! raw=GqlApiSecret99!');
    assert.doesNotMatch(scrubbedGql, /GqlApiSecret99!/);
    assert.ok(scrubbedGql.includes('api_key=[REDACTED]'));

    assert.equal(jsonStable({ n: 42n, s: 'ok' }), '{"n":"42","s":"ok"}');

    const payload = {
      runId: 'run-Sup3rSecretToken99',
      error: `failed with ${secret}`,
      count: 7n,
    };
    const jsonLine = jsonStableScrubbed(payload, tracker.scrub);
    const parsed = JSON.parse(jsonLine) as Record<string, string>;
    assert.ok(DEFAULT_NON_SECRET_JSON_KEYS.has('runId'));
    assert.equal(parsed.runId, 'run-Sup3rSecretToken99');
    assert.equal(parsed.error, 'failed with [REDACTED]');
    assert.equal(parsed.count, '7');
  });
});

describe('env loading, worktree discovery, and log path resolution', () => {
  it('parses .env syntax and applies files with shell env precedence and fail-closed explicit paths', () => {
    const parsed = parseEnvFileContent(`
      # comment
      export FOO="bar baz"
      SINGLE='hello'
      PLAIN=123
      INVALID-KEY=nope
      NO_EQUALS
    `);
    assert.deepEqual(parsed, { FOO: 'bar baz', SINGLE: 'hello', PLAIN: '123' });

    const tmp = mkdtempSync(path.join(os.tmpdir(), 'tools-shared-env-'));
    try {
      const f1 = path.join(tmp, 'first.env');
      const f2 = path.join(tmp, 'second.env');
      writeFileSync(f1, 'A=from1\nB=from1\nMEMWAL_PRIVATE_KEY=secret1\n');
      writeFileSync(f2, 'B=from2\nC=from2\n');

      const env: NodeJS.ProcessEnv = { A: 'fromShell', C: '   ' };
      const res = applyEnvFiles({
        env,
        filePaths: [f1, f2, path.join(tmp, 'optional-missing.env')],
        excludeKeys: DEFAULT_EXCLUDED_AUTO_ENV_KEYS,
      });
      assert.deepEqual(res.loadedFiles, [f1, f2]);
      assert.equal(env.A, 'fromShell');
      assert.equal(env.B, 'from1');
      assert.equal(env.C, 'from2');
      assert.equal(env.MEMWAL_PRIVATE_KEY, undefined);
      assert.equal(res.keySources.A, 'shell env');
      assert.equal(res.keySources.B, f1);
      assert.equal(res.keySources.C, f2);

      const missing = path.join(tmp, 'must-exist.env');
      assert.throws(
        () => applyEnvFiles({ env: {}, filePaths: [missing], requiredFilePaths: [missing] }),
        /Explicit --env-file does not exist/,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('bounds workspace discovery at owning repo root (climbing once from .worktrees) and guards mainnet', () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), 'tools-shared-wt-'));
    try {
      // Outer decoy repo above the real repo must NEVER be inspected.
      mkdirSync(path.join(tmp, '.git'));
      writeFileSync(path.join(tmp, '.env'), 'OUTER_LEAK=should_not_load\n');

      const repoRoot = path.join(tmp, 'repo');
      const wtRoot = path.join(repoRoot, '.worktrees', 'feat-branch');
      const nestedPkg = path.join(wtRoot, 'tools', 'replay');
      mkdirSync(path.join(repoRoot, '.git', 'worktrees', 'feat-branch'), { recursive: true });
      mkdirSync(path.join(repoRoot, '.local', 'replay'), { recursive: true });
      mkdirSync(nestedPkg, { recursive: true });
      writeFileSync(
        path.join(wtRoot, '.git'),
        `gitdir: ${path.join(repoRoot, '.git', 'worktrees', 'feat-branch')}\n`,
      );
      writeFileSync(path.join(repoRoot, '.env'), 'DATABASE_URL=postgresql://localhost/test\nMEMWAL_PRIVATE_KEY=auto_blocked\n');
      writeFileSync(path.join(wtRoot, '.env'), 'WT_VAR=from_wt\n');

      const anchors = findWorkspaceAnchors([nestedPkg]);
      assert.equal(anchors.repoRoot, repoRoot);
      assert.equal(anchors.dotEnvPaths.includes(path.join(tmp, '.env')), false);
      assert.equal(anchors.dotEnvPaths.includes(path.join(repoRoot, '.env')), true);
      assert.equal(anchors.dotEnvPaths.includes(path.join(wtRoot, '.env')), true);
      assert.equal(findExistingLocalToolDir('replay', anchors), path.join(repoRoot, '.local', 'replay'));
      assert.equal(resolveToolLocalDir('replay', [nestedPkg]), path.join(repoRoot, '.local', 'replay'));

      // Mainnet MUST NEVER auto-load workspace .env files.
      const mainnetEnv: NodeJS.ProcessEnv = {};
      const mainnetRes = resolveToolEnvDefaults({
        network: 'mainnet',
        startDirs: [nestedPkg],
        env: mainnetEnv,
      });
      assert.deepEqual(mainnetRes.loadedEnvFiles, []);
      assert.equal(mainnetEnv.DATABASE_URL, undefined);
      assert.equal(mainnetEnv.OUTER_LEAK, undefined);

      // Testnet auto-loads bounded .env files while excluding client secrets and outer dirs.
      const testnetEnv: NodeJS.ProcessEnv = {};
      const testnetRes = resolveToolEnvDefaults({
        network: 'testnet',
        startDirs: [nestedPkg],
        env: testnetEnv,
      });
      assert.equal(testnetRes.loadedEnvFiles.length, 2);
      assert.equal(testnetEnv.WT_VAR, 'from_wt');
      assert.equal(testnetEnv.DATABASE_URL, 'postgresql://localhost/test');
      assert.equal(testnetEnv.MEMWAL_PRIVATE_KEY, undefined);
      assert.equal(testnetEnv.OUTER_LEAK, undefined);

      // --no-env-files disables implicit loading even on testnet.
      const disabledEnv: NodeJS.ProcessEnv = {};
      resolveToolEnvDefaults({
        network: 'testnet',
        noEnvFiles: true,
        startDirs: [nestedPkg],
        env: disabledEnv,
      });
      assert.equal(disabledEnv.DATABASE_URL, undefined);

      // Log path uses .local/<tool> by default and custom stateDir when overridden.
      assert.equal(sanitizeLogId('tag/1:2?3'), 'tag_1_2_3');
      const localDir = path.join(repoRoot, '.local', 'replay');
      assert.equal(
        resolveToolLogPath({ toolName: 'replay', mode: 'run', id: 'walm-1141', localToolDir: localDir }),
        path.join(localDir, 'run-walm-1141.log'),
      );
      assert.equal(
        resolveToolLogPath({
          toolName: 'replay',
          mode: 'run',
          id: 'walm-1141',
          localToolDir: localDir,
          stateDir: path.join(localDir, 'state'),
        }),
        path.join(localDir, 'run-walm-1141.log'),
      );
      assert.equal(
        resolveToolLogPath({
          toolName: 'replay',
          mode: 'run',
          id: 'walm-1141',
          localToolDir: localDir,
          stateDir: path.join(tmp, 'custom-state'),
        }),
        path.join(tmp, 'custom-state', 'run-walm-1141.log'),
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
