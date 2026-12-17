import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { NETWORK_DEFAULTS } from '../src/network.js';
import {
  LocalRunLock,
  PostgresAdvisoryLock,
  assertDatabaseChainWatermark,
  type SqlQueryable,
} from '../src/pg-lock.js';
import {
  Semaphore,
  SystemicRunError,
  TransientExhaustedError,
  cleanError,
  computeRetryDelayMs,
  isConfirmedNotFoundError,
  isDefaultRetryableError,
  isRateLimitError,
  isRetryableHttpStatus,
  runAbortableRpc,
  sleepWithSignal,
  withBackoffRetry,
  withRpcTimeout,
} from '../src/retry.js';

describe('retry, error classification, semaphore, and RPC timeouts', () => {
  it('classifies retryable, rate-limit, not-found, and terminal errors accurately', () => {
    assert.equal(isRetryableHttpStatus(429), true);
    assert.equal(isRetryableHttpStatus(503), true);
    assert.equal(isRetryableHttpStatus(400), false);

    assert.equal(isConfirmedNotFoundError(Object.assign(new Error('missing'), { code: 'NOT_FOUND' })), true);
    assert.equal(isConfirmedNotFoundError(Object.assign(new Error('missing'), { status: 404 })), true);
    assert.equal(isConfirmedNotFoundError(new Error('HTTP 503 not found')), false);
    assert.equal(isConfirmedNotFoundError(Object.assign(new Error('NOT_FOUND'), { kind: 'per_memory_skip' })), false);

    assert.equal(isDefaultRetryableError(Object.assign(new Error('down'), { code: 'UNAVAILABLE' })), true);
    assert.equal(isDefaultRetryableError(new Error('MoveAbort(0x2, 1)')), false);
    assert.equal(isDefaultRetryableError(Object.assign(new Error('503'), { kind: 'per_memory_skip' })), false);
    assert.equal(isDefaultRetryableError(new SystemicRunError('UNAVAILABLE')), false);
    assert.equal(isDefaultRetryableError(new TransientExhaustedError('503')), false);
    assert.equal(
      isDefaultRetryableError(new Error('wrapper', { cause: new Error('ECONNRESET') })),
      true,
    );

    assert.equal(isRateLimitError(Object.assign(new Error('limited'), { status: 429 })), true);
    assert.equal(isRateLimitError(Object.assign(new Error('limited'), { code: 'RESOURCE_EXHAUSTED' })), true);
    assert.equal(isRateLimitError(Object.assign(new Error('server'), { status: 503 })), false);

    const errWithMeta = Object.assign(new Error('boom'), {
      code: 14,
      status: 503,
      serviceName: 'LedgerService',
      methodName: 'GetObject',
    });
    assert.equal(cleanError(errWithMeta), 'boom [code=14 status=503 LedgerService/GetObject]');
  });

  it('retries transient failures, honors Retry-After, and aborts immediately on signal', async () => {
    assert.equal(computeRetryDelayMs(1, 500, 10_000, '3'), 3_000);
    const delay = computeRetryDelayMs(2, 100, 1_000);
    assert.ok(delay >= 200 && delay <= 240);

    let tries = 0;
    const result = await withBackoffRetry(
      'op',
      async () => {
        tries += 1;
        if (tries < 3) throw Object.assign(new Error('unavailable'), { code: 'UNAVAILABLE' });
        return 'ok';
      },
      { maxAttempts: 4, baseDelayMs: 1, sleep: async () => {} },
    );
    assert.equal(result, 'ok');
    assert.equal(tries, 3);

    const ac = new AbortController();
    setTimeout(() => ac.abort(new Error('ctrl-c')), 10);
    await assert.rejects(() => sleepWithSignal(5_000, ac.signal), /ctrl-c/);

    const rpcAc = new AbortController();
    setTimeout(() => rpcAc.abort(new Error('rpc-cancel')), 10);
    await assert.rejects(
      () => runAbortableRpc('test.rpc', 5_000, rpcAc.signal, () => new Promise(() => {})),
      /rpc-cancel/,
    );
    await assert.rejects(
      () => withRpcTimeout('test.timeout', new Promise(() => {}), 15),
      (err: unknown) => err instanceof Error && err.name === 'TimeoutError',
    );
  });

  it('enforces Semaphore concurrency and supports waiter cancellation', async () => {
    const sem = new Semaphore(1);
    let releaseFirst!: () => void;
    const first = sem.run(
      () => new Promise<string>((resolve) => { releaseFirst = () => resolve('first'); }),
    );
    const second = sem.run(async () => 'second');
    sem.cancelWaiters(new Error('shutting down'));
    await assert.rejects(() => second, /shutting down/);
    releaseFirst();
    assert.equal(await first, 'first');
  });
});

describe('Postgres advisory lock, watermark guard, and LocalRunLock', () => {
  it('handles socket loss without touching dead reserved handle, contention, and heartbeat timeout', async () => {
    assert.throws(
      () => new PostgresAdvisoryLock('postgresql://localhost/db', 'not-a-bigint'),
      /Invalid Postgres advisory lockKey/,
    );

    let onClose: (() => void) | undefined;
    let closed = false;
    let deadTouches = 0;
    let sawHeartbeat = false;
    const fakeFactory1: any = (_url: string, opts: any) => {
      onClose = opts.onclose;
      const reserved: any = (strings: TemplateStringsArray) => {
        const text = strings.join(' ');
        if (closed) {
          deadTouches += 1;
          throw new TypeError("Cannot read properties of null (reading 'write')");
        }
        if (text.includes('pg_try_advisory_lock')) return Promise.resolve([{ acquired: true }]);
        if (text.includes('pg_locks')) {
          sawHeartbeat = text.includes('objsubid = 1');
          return Promise.resolve([{ held: true }]);
        }
        return Promise.resolve([]);
      };
      reserved.release = () => { if (closed) deadTouches += 1; };
      return { reserve: async () => reserved, end: async () => {} };
    };

    const losses: string[] = [];
    const lock1 = new PostgresAdvisoryLock('postgresql://localhost/db', '123456', (r) => losses.push(r), {
      toolLabel: 'replay',
      heartbeatMs: 15,
      heartbeatTimeoutMs: 50,
      sqlFactory: fakeFactory1,
    });
    await lock1.acquire();
    await new Promise((r) => setTimeout(r, 35));
    assert.equal(sawHeartbeat, true);
    closed = true;
    onClose?.();
    assert.equal(lock1.isLost, true);
    assert.equal(losses.length, 1);
    await lock1.release();
    assert.equal(deadTouches, 0);

    // Contention skips pg_advisory_unlock and formats toolLabel.
    let unlocked = false;
    const fakeFactory2: any = () => {
      const reserved: any = (strings: TemplateStringsArray) => {
        const text = strings.join(' ');
        if (text.includes('pg_try_advisory_lock')) return Promise.resolve([{ acquired: false }]);
        if (text.includes('pg_advisory_unlock')) unlocked = true;
        return Promise.resolve([]);
      };
      reserved.release = () => {};
      return { reserve: async () => reserved, end: async () => {} };
    };
    const lock2 = new PostgresAdvisoryLock('postgresql://localhost/db', '123456', undefined, {
      toolLabel: 'replay',
      sqlFactory: fakeFactory2,
    });
    await assert.rejects(() => lock2.acquire(), /Another replay run holds/);
    assert.equal(unlocked, false);

    // Blackholed heartbeat triggers timeout loss promptly.
    const timeoutLosses: string[] = [];
    const fakeFactory3: any = () => {
      const reserved: any = (strings: TemplateStringsArray) =>
        strings.join(' ').includes('pg_try_advisory_lock')
          ? Promise.resolve([{ acquired: true }])
          : new Promise(() => {});
      reserved.release = () => {};
      return { reserve: async () => reserved, end: async () => {} };
    };
    const lock3 = new PostgresAdvisoryLock('postgresql://localhost/db', '123456', (r) => timeoutLosses.push(r), {
      heartbeatMs: 10,
      heartbeatTimeoutMs: 25,
      unlockTimeoutMs: 25,
      sqlFactory: fakeFactory3,
    });
    await lock3.acquire();
    await new Promise((r) => setTimeout(r, 70));
    assert.equal(lock3.isLost, true);
    assert.match(timeoutLosses[0] ?? '', /timed out/);
    await lock3.release();
  });

  it('verifies watermarks.chain_id and LocalRunLock exclusivity', async () => {
    const makeSql = (hasTable: boolean, rows: Array<Record<string, unknown>>): SqlQueryable =>
      async (strings) =>
        strings.join(' ').includes('to_regclass') ? [{ exists: hasTable }] : rows;

    assert.equal(
      await assertDatabaseChainWatermark(
        makeSql(true, [{ hex_chain_id: `${NETWORK_DEFAULTS.testnet.shortChainId}abcd` }]),
        'testnet',
      ),
      NETWORK_DEFAULTS.testnet.shortChainId,
    );
    assert.equal(
      await assertDatabaseChainWatermark(
        makeSql(true, [{ hex_chain_id: null }, { hex_chain_id: `${NETWORK_DEFAULTS.mainnet.shortChainId}abcd` }]),
        'mainnet',
      ),
      NETWORK_DEFAULTS.mainnet.shortChainId,
    );
    await assert.rejects(
      () => assertDatabaseChainWatermark(makeSql(true, [{ hex_chain_id: null }]), 'mainnet'),
      /NULL watermarks\.chain_id/,
    );
    await assert.rejects(
      () =>
        assertDatabaseChainWatermark(
          makeSql(true, [{ hex_chain_id: null }, { hex_chain_id: `${NETWORK_DEFAULTS.mainnet.shortChainId}abcd` }]),
          'testnet',
          { actionLabel: 'run replay' },
        ),
      /MAINNET database/,
    );
    await assert.rejects(
      () =>
        assertDatabaseChainWatermark(
          makeSql(true, [
            { hex_chain_id: `${NETWORK_DEFAULTS.mainnet.shortChainId}abcd` },
            { hex_chain_id: `${NETWORK_DEFAULTS.testnet.shortChainId}abcd` },
          ]),
          'mainnet',
        ),
      /TESTNET database/,
    );
    await assert.rejects(
      () => assertDatabaseChainWatermark(makeSql(false, []), 'mainnet', { requireTable: true }),
      /without a watermarks table/,
    );
    assert.equal(
      await assertDatabaseChainWatermark(makeSql(false, []), 'testnet', { requireTable: false }),
      null,
    );

    const tmp = mkdtempSync(path.join(os.tmpdir(), 'tools-shared-lock-'));
    try {
      const lockA = new LocalRunLock(tmp, { toolLabel: 'replay', lockFileName: 'replay.lock' });
      const lockB = new LocalRunLock(tmp, { toolLabel: 'replay', lockFileName: 'replay.lock' });
      lockA.acquire();
      assert.equal(statSync(lockA.lockPath).mode & 0o777, 0o600);
      assert.throws(() => lockB.acquire(), /Another local replay process holds/);
      lockA.release();
      assert.equal(existsSync(lockA.lockPath), false);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
