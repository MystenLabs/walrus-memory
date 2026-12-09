import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  assertNotMainnetDatabase,
  assignSkewedOwnerIndex,
  buildRehearsalCohortPlan,
  generateDeterministicCiphertext,
  type SqlQueryable,
} from '../scripts/rehearsal-seed.js';

describe('testnet rehearsal seeder: cohort shape, skewed owners, and fail-closed DB guards', () => {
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

  it('assertNotMainnetDatabase fails closed on mainnet/non-testnet watermarks or any non-rehearsal rows', async () => {
    const makeMockSql = (opts: {
      hasWatermarks: boolean;
      watermarks?: string[];
      nonRehearsalVectors?: number;
      hasTombstones?: boolean;
      nonRehearsalTombstones?: number;
    }): SqlQueryable => {
      return async (strings) => {
        const query = strings.join(' ');
        if (query.includes("to_regclass('watermarks')")) return [{ exists: opts.hasWatermarks }];
        if (query.includes('FROM watermarks')) {
          return (opts.watermarks ?? []).map((hex_chain_id) => ({ hex_chain_id }));
        }
        if (query.includes('FROM vector_entries')) return [{ cnt: opts.nonRehearsalVectors ?? 0 }];
        if (query.includes("to_regclass('memory_tombstones')")) {
          return [{ exists: opts.hasTombstones ?? true }];
        }
        if (query.includes('FROM memory_tombstones')) {
          return [{ cnt: opts.nonRehearsalTombstones ?? 0 }];
        }
        return [];
      };
    };

    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: true, watermarks: ['35834a8a01'] })),
      /MAINNET/,
    );
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: true, watermarks: ['deadbeef01'] })),
      /non-testnet/,
    );
    await assert.rejects(
      () => assertNotMainnetDatabase(makeMockSql({ hasWatermarks: false, nonRehearsalVectors: 42 })),
      /non-rehearsal vector_entries/,
    );
    await assert.rejects(
      () =>
        assertNotMainnetDatabase(
          makeMockSql({ hasWatermarks: false, nonRehearsalVectors: 0, nonRehearsalTombstones: 3 }),
        ),
      /non-rehearsal memory_tombstones/,
    );

    // Clean empty/rehearsal-only testnet DB passes (with or without watermarks table).
    await assertNotMainnetDatabase(
      makeMockSql({ hasWatermarks: true, watermarks: ['4c78adac00'], nonRehearsalVectors: 0 }),
    );
    await assertNotMainnetDatabase(
      makeMockSql({ hasWatermarks: false, nonRehearsalVectors: 0, hasTombstones: false }),
    );
  });
});
