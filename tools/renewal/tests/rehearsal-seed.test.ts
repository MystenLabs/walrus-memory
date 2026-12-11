import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  assertNotMainnetDatabase,
  assignSkewedOwnerIndex,
  buildRehearsalCohortPlan,
  cohortVectorIdRegex,
  executeRehearsalSeed,
  generateDeterministicCiphertext,
  parseSeedArgs,
  truncateRehearsalCohort,
  type SqlQueryable,
} from '../src/rehearsal-seed.js';

describe('testnet rehearsal seeder: cohort shape, skewed owners, arg validation, and fail-closed DB guards', () => {
  it('generates multi-bucket synthetic size distribution and deterministic distinct ciphertext', () => {
    const plan = buildRehearsalCohortPlan({
      count: 10_000,
      ownerCount: 100,
      seedTag: 'test-10k',
    });
    assert.equal(plan.count, 10_000);
    assert.equal(plan.ownerCount, 100);
    assert.equal(plan.whaleOwnerBlobs, 2_000);
    assert.ok(plan.avgBytes >= 1_400 && plan.avgBytes <= 2_300, `unexpected avgBytes ${plan.avgBytes}`);
    assert.ok(plan.p50Bytes >= 500 && plan.p50Bytes <= 900, `unexpected p50Bytes ${plan.p50Bytes}`);
    assert.ok(plan.p99Bytes >= 10_000 && plan.p99Bytes <= 40_000, `unexpected p99Bytes ${plan.p99Bytes}`);
    assert.ok(plan.minBytes >= 256);
    assert.ok(plan.maxBytes <= 786_432);

    const a = generateDeterministicCiphertext('test-10k', 0, 512);
    const b = generateDeterministicCiphertext('test-10k', 1, 512);
    assert.equal(a.length, 512);
    assert.notDeepEqual(a, b, 'distinct items must produce distinct opaque ciphertext bytes');
  });

  it('assignSkewedOwnerIndex produces valid integer indices across all ownerCount edge cases including 6', () => {
    for (const ownerCount of [1, 2, 5, 6, 7, 100]) {
      const seen = new Set<number>();
      for (let seq = 0; seq < 100; seq++) {
        const idx = assignSkewedOwnerIndex(seq, 100, ownerCount);
        assert.ok(
          Number.isInteger(idx) && idx >= 0 && idx < ownerCount,
          `ownerCount=${ownerCount} seq=${seq} produced invalid index ${idx}`,
        );
        seen.add(idx);
      }
      assert.ok(seen.has(0), 'whale owner 0 must receive items');
      if (ownerCount <= 7) {
        assert.equal(seen.size, ownerCount, `all ${ownerCount} owners should be covered for 100 items`);
      }
    }
  });

  it('parseSeedArgs rejects explicit blank --seed-tag and cohortVectorIdRegex isolates hyphenated tags', async () => {
    assert.equal(parseSeedArgs([]).seedTag, 'rehearsal');
    assert.equal(parseSeedArgs(['--seed-tag', 'test-v2']).seedTag, 'test-v2');
    assert.throws(() => parseSeedArgs(['--seed-tag', '']), /--seed-tag must match/);
    assert.throws(() => parseSeedArgs(['--seed-tag', '   ']), /--seed-tag must match/);
    assert.throws(() => parseSeedArgs(['--seed-tag', 'bad_tag']), /--seed-tag must match/);
    assert.throws(() => parseSeedArgs(['--state-dir', '']), /--state-dir must be a non-empty/);
    assert.throws(() => parseSeedArgs(['--state-dir', '   ']), /--state-dir must be a non-empty/);
    assert.throws(() => parseSeedArgs(['-i']), /Unknown option/);
    assert.throws(() => parseSeedArgs(['--interactive']), /Unknown option/);
    assert.throws(() => parseSeedArgs(['--ci']), /Unknown option/);
    await assert.rejects(
      () => executeRehearsalSeed(parseSeedArgs(['--dry-run', '--env-file', '/nonexistent-rehearsal-seed.env'])),
      /Explicit --env-file does not exist/,
    );

    // Strict numeric-suffix regex prevents --seed-tag test from truncating rehearsal-test-10k-000000!
    const re = new RegExp(cohortVectorIdRegex('test'));
    assert.equal(re.test('rehearsal-test-000000'), true);
    assert.equal(re.test('rehearsal-test-123456'), true);
    assert.equal(re.test('rehearsal-test-10k-000000'), false);
    assert.equal(re.test('rehearsal-test-v2-000000'), false);
    assert.equal(re.test('rehearsal-other-000000'), false);

    const deletes: Array<{ query: string; values: any[] }> = [];
    const mockSql: SqlQueryable = async (strings, ...values) => {
      const query = strings.join(' ').trim();
      if (query.includes("to_regclass('memory_tombstones')")) return [{ exists: true }];
      deletes.push({ query, values });
      return [];
    };
    const pattern = await truncateRehearsalCohort(mockSql, 'test');
    assert.equal(pattern, '^rehearsal-test-[0-9]+$');
    assert.equal(deletes.length, 2);
    assert.match(deletes[0].query, /DELETE FROM memory_tombstones WHERE memory_id ~/);
    assert.deepEqual(deletes[0].values, ['^rehearsal-test-[0-9]+$']);
    assert.match(deletes[1].query, /DELETE FROM vector_entries WHERE id ~/);
    assert.deepEqual(deletes[1].values, ['^rehearsal-test-[0-9]+$']);
  });

  it('assertNotMainnetDatabase fails closed on empty/NULL/mainnet/non-testnet watermarks or any non-rehearsal rows', async () => {
    const makeMockSql = (opts: {
      hasWatermarks: boolean;
      watermarks?: Array<string | null>;
      hasNonRehearsalVectors?: boolean;
      hasTombstones?: boolean;
      hasNonRehearsalTombstones?: boolean;
    }): SqlQueryable => {
      return async (strings) => {
        const query = strings.join(' ');
        if (query.includes("to_regclass('watermarks')")) return [{ exists: opts.hasWatermarks }];
        if (query.includes('FROM watermarks')) {
          return (opts.watermarks ?? []).map((hex_chain_id) => ({ hex_chain_id }));
        }
        if (query.includes('FROM vector_entries')) {
          return [{ has_rows: Boolean(opts.hasNonRehearsalVectors) }];
        }
        if (query.includes("to_regclass('memory_tombstones')")) {
          return [{ exists: opts.hasTombstones ?? true }];
        }
        if (query.includes('FROM memory_tombstones')) {
          return [{ has_rows: Boolean(opts.hasNonRehearsalTombstones) }];
        }
        return [];
      };
    };

    // Empty watermarks table or NULL chain_id must fail closed!
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: true, watermarks: [] })),
      /empty watermarks/,
    );
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: true, watermarks: [null] })),
      /NULL watermarks\.chain_id/,
    );
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: true, watermarks: ['35834a8a01'] })),
      /MAINNET/,
    );
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: true, watermarks: ['deadbeef01'] })),
      /non-testnet/,
    );
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: false, hasNonRehearsalVectors: true })),
      /non-rehearsal vector_entries/,
    );
    await assert.rejects(
      () =>
        assertNotMainnetDatabase(
          makeMockSql({
            hasWatermarks: false,
            hasNonRehearsalVectors: false,
            hasNonRehearsalTombstones: true,
          }),
        ),
      /non-rehearsal memory_tombstones/,
    );

    // Clean empty/rehearsal-only testnet DB passes (with verified testnet watermark or without watermarks table).
    await assertNotMainnetDatabase(
      makeMockSql({ hasWatermarks: true, watermarks: ['4c78adac00'], hasNonRehearsalVectors: false }),
    );
    await assertNotMainnetDatabase(
      makeMockSql({ hasWatermarks: false, hasNonRehearsalVectors: false, hasTombstones: false }),
    );
  });
});
