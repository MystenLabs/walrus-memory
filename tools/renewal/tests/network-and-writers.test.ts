import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { normalizeSuiAddress } from '@mysten/sui/utils';
import { assertSidecarProvenance, reduceSidecarLeases } from '../src/chain.js';
import {
  NETWORK_DEFAULTS,
  SUI_COIN_TYPE,
  assertChainIdentity,
  assertDatabaseHostAllowed,
  isForbiddenFetchUrl,
  resolveNetworkConfig,
} from '../src/network.js';
import { AddressBalanceLedger, validateWriters, writersFingerprint } from '../src/writers.js';

function makeWriter(alias: string) {
  const kp = Ed25519Keypair.generate();
  const flagged = Buffer.concat([Buffer.from([0]), kp.getPublicKey().toRawBytes()]).toString('base64');
  return {
    fundingAlias: alias,
    fundingPublicKey: flagged,
    fundingAddress: normalizeSuiAddress(kp.toSuiAddress()),
  };
}

describe('network config and safety guards', () => {
  it('resolves distinct mainnet and testnet defaults with matching chain IDs', () => {
    const mainnet = resolveNetworkConfig('mainnet');
    const testnet = resolveNetworkConfig('testnet');
    assert.notEqual(mainnet.chainId, testnet.chainId);
    assert.notEqual(mainnet.walCoinType, testnet.walCoinType);
    assert.notEqual(mainnet.walrusPackageId, testnet.walrusPackageId);
    assert.notEqual(mainnet.walrusAggregatorUrl, testnet.walrusAggregatorUrl);
    assert.equal(assertChainIdentity(mainnet.chainId, mainnet).shortChainId, '35834a8a');
    assert.equal(assertChainIdentity(testnet.chainId, testnet).shortChainId, '4c78adac');
    assert.throws(() => assertChainIdentity(testnet.chainId, mainnet), /Chain identifier mismatch/);
    assert.throws(() => assertChainIdentity(mainnet.chainId, testnet), /Chain identifier mismatch/);
  });

  it('rejects cross-network endpoint URLs and WAL coin types', () => {
    assert.throws(
      () => resolveNetworkConfig('mainnet', { suiGrpcUrl: 'https://fullnode.testnet.sui.io:443' }),
      /conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('mainnet', { walCoinType: NETWORK_DEFAULTS.testnet.walCoinType }),
      /conflicts with --network mainnet/,
    );
    assert.throws(
      () => resolveNetworkConfig('testnet', { relayUrl: 'https://upload-relay.mainnet.walrus.space' }),
      /conflicts with --network testnet/,
    );
  });

  it('allows explicitly configured Railway sidecar origin while blocking forbidden services', () => {
    const sidecarOrigin = 'https://memwal-sidecar-prod.up.railway.app';
    assert.equal(
      isForbiddenFetchUrl(`${sidecarOrigin}/walrus/query-blobs`, 'mainnet', sidecarOrigin),
      false,
    );
    assert.equal(
      isForbiddenFetchUrl('https://api.enoki.mystenlabs.com/v1/foo', 'mainnet', sidecarOrigin),
      true,
    );
    assert.equal(
      isForbiddenFetchUrl('https://api.openai.com/v1/embeddings', 'testnet', sidecarOrigin),
      true,
    );
    assert.equal(
      isForbiddenFetchUrl('https://aggregator.walrus-testnet.walrus.space/v1/blobs/x', 'mainnet', sidecarOrigin),
      true,
    );
    assert.equal(
      isForbiddenFetchUrl('https://aggregator.walrus-mainnet.walrus.space/v1/blobs/x', 'testnet', sidecarOrigin),
      true,
    );
  });

  it('refuses any non-localhost DB host without --allow-production and rejects pooler hosts for advisory locks', () => {
    assert.throws(
      () => assertDatabaseHostAllowed('postgresql://u:p@ep-quiet-flower-1234.aws.neon.tech/db', false, true),
      /--allow-production/,
    );
    assert.equal(
      assertDatabaseHostAllowed('postgresql://u:p@localhost:5432/db', false, true).isLocal,
      true,
    );
    assert.equal(
      assertDatabaseHostAllowed('postgresql://u:p@ep-quiet-flower-1234.aws.neon.tech/db', true, true).isPooled,
      false,
    );
    assert.throws(
      () =>
        assertDatabaseHostAllowed(
          'postgresql://u:p@ep-quiet-flower-pooler.us-east-2.aws.neon.tech/db',
          true,
          true,
        ),
      /pooler/,
    );
    assert.equal(
      assertDatabaseHostAllowed(
        'postgresql://u:p@ep-quiet-flower-pooler.us-east-2.aws.neon.tech/db',
        true,
        false,
      ).isPooled,
      true,
    );
  });
});

describe('multi-writer validation, provenance, and balance reservations', () => {
  it('rejects duplicate writer aliases, duplicate addresses, and single-writer live runs', () => {
    const w1 = makeWriter('writer-1');
    const w2 = makeWriter('writer-2');
    assert.throws(() => validateWriters([w1]), /at least 2 distinct writer/);
    assert.throws(() => validateWriters([w1, w1]), /Duplicate writer fundingAlias/);
    assert.throws(
      () => validateWriters([w1, { ...w1, fundingAlias: 'writer-1-dup' }]),
      /Duplicate writer fundingAddress/,
    );
    assert.throws(
      () => validateWriters([w1, { ...w2, fundingAddress: w1.fundingAddress }]),
      /does not match derived address/,
    );
    const valid = validateWriters([w1, w2]);
    assert.equal(valid.length, 2);
    assert.equal(writersFingerprint([w1, w2]), writersFingerprint([w2, w1]));
  });

  it('keys balance reservations by (sender, coinType) so writers do not block each other', async () => {
    const w1 = makeWriter('w1');
    const w2 = makeWriter('w2');
    const balances = new Map<string, bigint>([
      [`${w1.fundingAddress}|${SUI_COIN_TYPE}`, 100n],
      [`${w2.fundingAddress}|${SUI_COIN_TYPE}`, 100n],
    ]);
    const ledger = new AddressBalanceLedger(new Set([w1.fundingAddress, w2.fundingAddress]), {
      async getAddressBalance(owner, coinType) {
        return balances.get(`${normalizeSuiAddress(owner)}|${coinType}`) ?? 0n;
      },
    });

    const release1 = await ledger.reserveForTransaction({
      sender: w1.fundingAddress,
      gasData: { owner: w1.fundingAddress, payment: [], budget: 80n },
      inputs: [],
    });
    // Writer 2 still has full 100n available even though writer 1 reserved 80n.
    const release2 = await ledger.reserveForTransaction({
      sender: w2.fundingAddress,
      gasData: { owner: w2.fundingAddress, payment: [], budget: 80n },
      inputs: [],
    });
    // Writer 1 cannot reserve another 30n (80 + 30 > 100).
    await assert.rejects(
      () =>
        ledger.reserveForTransaction({
          sender: w1.fundingAddress,
          gasData: { owner: w1.fundingAddress, payment: [], budget: 30n },
          inputs: [],
        }),
      /Insufficient settled/,
    );
    release1();
    release2();
    assert.equal(ledger.outstanding(w1.fundingAddress, SUI_COIN_TYPE), 0n);
    assert.equal(ledger.outstanding(w2.fundingAddress, SUI_COIN_TYPE), 0n);
  });

  it('enforces sidecar SERVER_SUI_ADDRESS_SET provenance and max(storageEndEpoch) lease reduction', () => {
    const mainnet = resolveNetworkConfig('mainnet');
    const w1 = makeWriter('w1');
    const w2 = makeWriter('w2');

    assert.throws(
      () =>
        assertSidecarProvenance(
          {
            suiNetwork: 'mainnet',
            chainIdentifier: mainnet.chainId,
            walrusPackageId: mainnet.walrusPackageId,
            serverKeyAddresses: [w1.fundingAddress],
          },
          mainnet,
          [w1.fundingAddress, w2.fundingAddress],
        ),
      /SERVER_SUI_ADDRESS_SET/,
    );

    assert.doesNotThrow(() =>
      assertSidecarProvenance(
        {
          suiNetwork: 'mainnet',
          chainIdentifier: mainnet.chainId,
          walrusPackageId: mainnet.walrusPackageId,
          serverKeyAddresses: [w1.fundingAddress, w2.fundingAddress],
        },
        mainnet,
        [w1.fundingAddress, w2.fundingAddress],
      ),
    );

    const reduced = reduceSidecarLeases([
      { blobId: 'blob-dup', objectId: '0xnew', storageEndEpoch: 65 },
      { blobId: 'blob-dup', objectId: '0xold', storageEndEpoch: 51 },
    ]);
    assert.equal(reduced.get('blob-dup')?.objectId, '0xnew');
    assert.equal(reduced.get('blob-dup')?.storageEndEpoch, 65);
  });
});
