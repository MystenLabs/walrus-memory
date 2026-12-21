import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { gunzipSync, gzipSync } from "node:zlib";

import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { Transaction } from "@mysten/sui/transactions";
import { bcs } from "@mysten/sui/bcs";
import { normalizeSuiAddress, toHex } from "@mysten/sui/utils";
import { SealClient, SessionKey } from "@mysten/seal";
import { WalrusClient } from "@mysten/walrus";

const BENCH_DIR = resolve(import.meta.dirname ?? ".");
const STACK_DIR = resolve(
  BENCH_DIR,
  ".devstack/stacks/walrus-tidepool-devstack-bench",
);
const FIXTURES_META_PATH =
  process.env.FIXTURES_META_PATH ?? "/tmp/walm-tp-fixtures/fixtures_meta.json";
const RUST_FIXTURE_BIN = resolve(
  BENCH_DIR,
  "../../target/release/examples/tidepool_storage_fixtures",
);
const OUT_PATH = resolve(
  BENCH_DIR,
  "../../benchmarks/results/walrus-tidepool-devstack-bench.json",
);
const EPOCHS = 1;
const MIST_PER_SUI = 1_000_000_000;
const FROST_PER_WAL = 1_000_000_000;

interface FixtureMeta {
  turns: number;
  total_facts: number;
  total_edges: number;
  total_nodes: number;
  vector_count: number;
  store_dir: string;
  files: {
    key_file: string;
    key_bytes: number;
    config_json: string;
    config_bytes: number;
    journal_jsonl: string;
    journal_bytes: number;
    graph_json: string;
    graph_bytes: number;
    vectors_f32_bin: string;
    vectors_f32_bytes: number;
    vectors_f16_bin: string;
    vectors_f16_bytes: number;
  };
  rust_timings_ms: {
    open_cached_graph_json_ms: number;
    fold_journal_from_genesis_ms: number;
    in_ram_recall_hybrid_p50_ms: number;
    in_ram_recall_hybrid_p95_ms: number;
  };
  sample_flat_facts: string[];
}

function sha256Hex(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.max(
    0,
    Math.min(sorted.length - 1, Math.ceil(sorted.length * p) - 1),
  );
  return sorted[idx];
}

function packBundle(parts: { name: string; data: Uint8Array }[]): Uint8Array {
  const header = Buffer.from(
    JSON.stringify(parts.map((p) => ({ name: p.name, bytes: p.data.length }))) +
      "\n",
    "utf8",
  );
  const lenPrefix = Buffer.alloc(4);
  lenPrefix.writeUInt32LE(header.length, 0);
  return Buffer.concat([
    lenPrefix,
    header,
    ...parts.map((p) => Buffer.from(p.data)),
  ]);
}

function unpackBundle(packed: Uint8Array, destDir: string): string[] {
  const buf = Buffer.from(packed);
  const headerLen = buf.readUInt32LE(0);
  const headerStr = buf.subarray(4, 4 + headerLen).toString("utf8").trim();
  const entries = JSON.parse(headerStr) as Array<{ name: string; bytes: number }>;
  let offset = 4 + headerLen;
  const written: string[] = [];
  for (const entry of entries) {
    const slice = buf.subarray(offset, offset + entry.bytes);
    if (slice.length !== entry.bytes) {
      throw new Error(
        `Truncated bundle entry ${entry.name}: got ${slice.length}, expected ${entry.bytes}`,
      );
    }
    const outPath = join(destDir, entry.name);
    writeFileSync(outPath, slice);
    written.push(entry.name);
    offset += entry.bytes;
  }
  if (offset !== buf.length) {
    throw new Error(
      `Bundle trailing bytes mismatch: consumed ${offset} of ${buf.length}`,
    );
  }
  return written;
}

function generateRealisticPayload(
  targetBytes: number,
  seedLabel: string,
): Uint8Array {
  const chunks: Buffer[] = [];
  let total = 0;
  let i = 0;
  while (total < targetBytes) {
    const h = createHash("sha256").update(`${seedLabel}:${i}`).digest("hex");
    const line =
      JSON.stringify({
        seq: i,
        kind: "transcript_span",
        ts: `2026-01-${String((i % 28) + 1).padStart(2, "0")}T10:${String(i % 60).padStart(2, "0")}:00Z`,
        speaker: i % 2 === 0 ? "user" : "assistant",
        digest: h.slice(0, 24),
        body: `Session ${i} provenance excerpt (${h.slice(24, 56)}): Discussed deployment latency, storage cost, Seal key policy rotation, and Tidepool graph edge updates for entity_${i % 41}.`,
      }) + "\n";
    const buf = Buffer.from(line, "utf8");
    chunks.push(buf);
    total += buf.length;
    i++;
  }
  return Buffer.concat(chunks).subarray(0, targetBytes);
}

async function main() {
  const tStartAll = performance.now();

  const deployment = JSON.parse(
    readFileSync(resolve(STACK_DIR, "deployment.json"), "utf8"),
  );
  const net = deployment.networks.localnet;
  const rpcUrl: string = net.rpc;
  const memwalPkgId: string = net.packages.memwal.id;
  const registryId: string = net.packages.memwal.objects.registryId;
  const adminCapId: string = net.packages.memwal.objects.adminCapId;
  const sealCfg = net.values["seal:seal"];
  const walrusCfg = net.values.walrus;

  const publisherKey = Ed25519Keypair.fromSecretKey(
    readFileSync(resolve(STACK_DIR, "account/publisher.key"), "utf8").trim(),
  );
  const benchUserKey = Ed25519Keypair.fromSecretKey(
    readFileSync(resolve(STACK_DIR, "account/bench_user.key"), "utf8").trim(),
  );
  const benchUserAddr = benchUserKey.toSuiAddress();

  const fixturesFile = JSON.parse(readFileSync(FIXTURES_META_PATH, "utf8"));
  const fixtures: Record<string, FixtureMeta> = fixturesFile.fixtures;

  const suiClient = new SuiGrpcClient({
    baseUrl: rpcUrl,
    network: "localnet",
  });

  const makeSealClient = () =>
    new SealClient({
      suiClient,
      serverConfigs: sealCfg.serverConfigs.map(
        (s: { objectId: string; weight: number }) => ({
          objectId: s.objectId,
          weight: s.weight,
        }),
      ),
      verifyKeyServers: false,
    });

  const sealClient = makeSealClient();

  // Rewrite internal Docker committee hostnames (`dryrun-node-{i}`) to devstack Traefik URLs on host.
  const nodeUrlByIndex = new Map<number, string>(
    (walrusCfg.nodes as Array<{ nodeIndex: number; rpcUrl: string }>).map(
      (n) => [n.nodeIndex, n.rpcUrl],
    ),
  );
  const rewrittenFetch: typeof fetch = (input, init) => {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const m = rawUrl.match(/^https?:\/\/dryrun-node-(\d+)(?::\d+)?(.*)$/);
    if (m) {
      const idx = Number(m[1]);
      const base = nodeUrlByIndex.get(idx);
      if (base) {
        return fetch(`${base}${m[2]}`, init);
      }
    }
    return fetch(input, init);
  };

  const walrusClient = new WalrusClient({
    suiClient,
    packageConfig: {
      systemObjectId: walrusCfg.packageConfig.systemObjectId,
      stakingPoolId: walrusCfg.packageConfig.stakingPoolId,
      exchangeIds: walrusCfg.packageConfig.exchangeIds,
    },
    storageNodeUrlScheme: "http",
    storageNodeClientOptions: {
      fetch: rewrittenFetch,
    },
    uploadRelay: {
      host: walrusCfg.uploadRelayUrl,
      sendTip: { max: 1_000_000 },
    },
  });

  console.log("[init] Connected to local devstack (SuiGrpcClient):");
  console.log(`  Sui gRPC:    ${rpcUrl}`);
  console.log(`  Memwal pkg:  ${memwalPkgId}`);
  console.log(`  Seal KS:     ${sealCfg.keyServerUrl} (${sealCfg.objectId})`);
  console.log(`  Aggregator:  ${walrusCfg.aggregatorUrl}`);
  console.log(`  UploadRelay: ${walrusCfg.uploadRelayUrl}`);
  console.log(`  Bench user:  ${benchUserAddr}`);

  const sysState = await walrusClient.systemState();
  const walrusSystemInfo = {
    epoch: sysState.committee.epoch,
    n_shards: sysState.committee.n_shards,
    n_nodes: sysState.committee.members.length,
    storage_price_per_unit_size_frost: sysState.storage_price_per_unit_size,
    write_price_per_unit_size_frost: sysState.write_price_per_unit_size,
    total_capacity_size: sysState.total_capacity_size,
    epochs_reserved: EPOCHS,
  };
  console.log("[init] Walrus committee:", JSON.stringify(walrusSystemInfo));

  async function getBalances() {
    const [suiBal, walBal] = await Promise.all([
      suiClient.getBalance({ owner: benchUserAddr, coinType: "0x2::sui::SUI" }),
      suiClient.getBalance({
        owner: benchUserAddr,
        coinType: walrusCfg.walCoinType,
      }),
    ]);
    return {
      suiMist: BigInt(suiBal.balance.balance),
      walFrost: BigInt(walBal.balance.balance),
    };
  }

  async function execTx(signer: Ed25519Keypair, transaction: Transaction) {
    const res = await suiClient.signAndExecuteTransaction({
      signer,
      transaction,
      include: { effects: true, objectTypes: true },
    });
    if (res.$kind === "FailedTransaction") {
      throw new Error(
        `Transaction failed (${res.FailedTransaction.digest}): ${res.FailedTransaction.status.error}`,
      );
    }
    await suiClient.waitForTransaction({ digest: res.Transaction.digest });
    return res.Transaction;
  }

  // Bootstrap MemWal onchain contract via gRPC
  const regObj = await suiClient.getObject({
    objectId: registryId,
    include: { json: true },
  });
  const regFields = (regObj.object.json ?? {}) as Record<string, unknown>;
  if (!regFields?.migration_finalized) {
    console.log("[init] Finalizing MemWal migration window on localnet...");
    const zero32 = Array.from(new Uint8Array(32));
    if (!regFields?.pinned_allowlist_root) {
      const pinTx = new Transaction();
      pinTx.moveCall({
        target: `${memwalPkgId}::account::pin_allowlist_root`,
        arguments: [
          pinTx.object(adminCapId),
          pinTx.object(registryId),
          pinTx.pure.vector("u8", zero32),
          pinTx.pure.u64(0),
          pinTx.pure.u64(0),
        ],
      });
      await execTx(publisherKey, pinTx);
    }

    const finTx = new Transaction();
    finTx.moveCall({
      target: `${memwalPkgId}::account::finalize_migration`,
      arguments: [
        finTx.object(adminCapId),
        finTx.object(registryId),
        finTx.object("0x6"),
        finTx.pure.vector("u8", zero32),
        finTx.pure.u64(BigInt(Date.now() + 300_000)),
      ],
    });
    await execTx(publisherKey, finTx);
    console.log("[init] MemWal migration finalized.");
  }

  // Look up existing MemWalAccount in AccountRegistry.accounts Table via gRPC
  let accountId: string | undefined;
  const accountsField = regFields?.accounts as
    | string
    | { id?: string }
    | undefined;
  const accountsTableId =
    typeof accountsField === "string" ? accountsField : accountsField?.id;
  if (accountsTableId) {
    try {
      const df = await suiClient.getDynamicField({
        parentId: accountsTableId,
        name: {
          type: "address",
          bcs: bcs.Address.serialize(benchUserAddr).toBytes(),
        },
      });
      accountId = bcs.Address.parse(df.dynamicField.value.bcs);
    } catch {
      // Not registered yet; create below
    }
  }
  if (!accountId) {
    console.log("[init] Creating MemWalAccount for bench_user...");
    const createTx = new Transaction();
    createTx.moveCall({
      target: `${memwalPkgId}::account::create_account`,
      arguments: [createTx.object(registryId), createTx.object("0x6")],
    });
    const txRes = await execTx(benchUserKey, createTx);
    for (const ch of txRes.effects?.changedObjects ?? []) {
      if (
        ch.idOperation === "Created" &&
        txRes.objectTypes?.[ch.objectId]?.endsWith("::account::MemWalAccount")
      ) {
        accountId = ch.objectId;
      }
    }
  }
  if (!accountId) {
    throw new Error("Failed to resolve MemWalAccount objectId");
  }

  // Read live access_counter_version fresh from onchain MemWalAccount via gRPC
  const acctObj = await suiClient.getObject({
    objectId: accountId,
    include: { json: true },
  });
  const acctFields = (acctObj.object.json ?? {}) as Record<string, unknown>;
  if (
    acctFields.access_counter_version === undefined ||
    acctFields.access_counter_version === null
  ) {
    throw new Error(
      `MemWalAccount ${accountId} missing access_counter_version field`,
    );
  }
  const accessCounter = BigInt(
    acctFields.access_counter_version as string | number,
  );
  console.log(
    `[init] MemWalAccount ready: ${accountId} (access_counter_version=${accessCounter})`,
  );

  // Build Seal identity (`owner || BCS u64 counter`) + SessionKey + seal_approve PTB
  const sealIdHex = `${normalizeSuiAddress(benchUserAddr).slice(2)}${toHex(
    bcs.u64().serialize(accessCounter).toBytes(),
  )}`;

  const makeSessionKey = () =>
    SessionKey.create({
      address: benchUserAddr,
      packageId: memwalPkgId,
      ttlMin: 30,
      signer: benchUserKey,
      suiClient,
    });

  const sessionKey = await makeSessionKey();

  async function buildApproveTxBytes(): Promise<Uint8Array> {
    const idBytes = Array.from(
      Uint8Array.from(
        sealIdHex.match(/.{1,2}/g)!.map((b) => parseInt(b, 16)),
      ),
    );
    const tx = new Transaction();
    tx.moveCall({
      target: `${memwalPkgId}::account::seal_approve`,
      arguments: [
        tx.pure.vector("u8", idBytes),
        tx.object(registryId),
        tx.object(accountId!),
      ],
    });
    return tx.build({ client: suiClient, onlyTransactionKind: true });
  }

  const approveTxBytes = await buildApproveTxBytes();

  // Quick roundtrip self-test of Seal + Walrus before benchmarking
  {
    const probe = Buffer.from("walm-1148-devstack-grpc-probe");
    const { encryptedObject } = await sealClient.encrypt({
      threshold: 1,
      packageId: memwalPkgId,
      id: sealIdHex,
      data: probe,
    });
    const up = await walrusClient.writeBlob({
      blob: encryptedObject,
      deletable: true,
      epochs: EPOCHS,
      signer: benchUserKey,
    });
    const dl = await walrusClient.readBlob({ blobId: up.blobId });
    const pt = await sealClient.decrypt({
      data: dl,
      sessionKey,
      txBytes: approveTxBytes,
    });
    if (sha256Hex(pt) !== sha256Hex(probe)) {
      throw new Error("Self-test roundtrip SHA-256 mismatch!");
    }
    console.log(
      `[init] Seal + Walrus gRPC roundtrip self-test PASSED (blob=${up.blobId})`,
    );
  }

  async function encryptAndUpload(payload: Uint8Array) {
    const tEnc0 = performance.now();
    const { encryptedObject } = await sealClient.encrypt({
      threshold: 1,
      packageId: memwalPkgId,
      id: sealIdHex,
      data: payload,
    });
    const sealEncryptMs = performance.now() - tEnc0;

    const est = await walrusClient.storageCost(encryptedObject.length, EPOCHS);
    const balBefore = await getBalances();

    const tUp0 = performance.now();
    const { blobId, blobObject } = await walrusClient.writeBlob({
      blob: encryptedObject,
      deletable: true,
      epochs: EPOCHS,
      signer: benchUserKey,
    });
    const walrusUploadMs = performance.now() - tUp0;

    const balAfter = await getBalances();
    const walFrostDelta = balBefore.walFrost - balAfter.walFrost;
    const suiMistDelta = balBefore.suiMist - balAfter.suiMist;

    return {
      blobId,
      blobObjectId: blobObject.id,
      plaintextBytes: payload.length,
      ciphertextBytes: encryptedObject.length,
      encodedStorageSize: Number(blobObject.storage.storage_size),
      sealEncryptMs,
      walrusUploadMs,
      totalWriteMs: sealEncryptMs + walrusUploadMs,
      walFrostDelta,
      suiMistDelta,
      sdkStorageCostFrost: est.storageCost,
      sdkWriteCostFrost: est.writeCost,
      sdkTotalCostFrost: est.totalCost,
      plaintextSha256: sha256Hex(payload),
    };
  }

  async function downloadViaAggregator(
    blobId: string,
  ): Promise<{ bytes: Uint8Array; ms: number }> {
    const t0 = performance.now();
    const resp = await fetch(`${walrusCfg.aggregatorUrl}/v1/blobs/${blobId}`);
    if (!resp.ok) {
      throw new Error(`Aggregator GET ${blobId} failed: ${resp.status}`);
    }
    const ab = await resp.arrayBuffer();
    return { bytes: new Uint8Array(ab), ms: performance.now() - t0 };
  }

  async function downloadViaDirectNodes(
    blobId: string,
  ): Promise<{ bytes: Uint8Array; ms: number }> {
    const t0 = performance.now();
    const bytes = await walrusClient.readBlob({ blobId });
    return { bytes, ms: performance.now() - t0 };
  }

  // =========================================================================
  // TEST 1A: Existing Walrus Memory per-fact blob baseline (30 real facts)
  // =========================================================================
  console.log("\n=== TEST 1A: Existing Walrus Memory per-fact baseline (30 real facts) ===");
  const sampleFacts = fixtures["50"].sample_flat_facts.slice(0, 30);
  if (sampleFacts.length < 30) {
    throw new Error(`Expected >= 30 sample facts, got ${sampleFacts.length}`);
  }
  const corpus500FactsPerTurn =
    fixtures["500"].total_facts / fixtures["500"].turns; // exact 1415/500 = 2.83

  const perFactRuns: Array<{
    idx: number;
    blobId: string;
    plaintextBytes: number;
    ciphertextBytes: number;
    encodedStorageSize: number;
    sealEncryptMs: number;
    walrusUploadMs: number;
    totalWriteMs: number;
    walFrost: number;
    suiMist: number;
    sha256: string;
  }> = [];

  const balBefore30 = await getBalances();
  let sumPureWrite30Ms = 0;
  for (let i = 0; i < 30; i++) {
    const factRecord = Buffer.from(
      JSON.stringify({
        text: sampleFacts[i],
        namespace: "bench-default",
        owner: benchUserAddr,
        created_at: "2026-01-01T00:00:00Z",
        seq: i,
      }),
      "utf8",
    );
    const r = await encryptAndUpload(factRecord);
    sumPureWrite30Ms += r.totalWriteMs;
    perFactRuns.push({
      idx: i,
      blobId: r.blobId,
      plaintextBytes: r.plaintextBytes,
      ciphertextBytes: r.ciphertextBytes,
      encodedStorageSize: r.encodedStorageSize,
      sealEncryptMs: round2(r.sealEncryptMs),
      walrusUploadMs: round2(r.walrusUploadMs),
      totalWriteMs: round2(r.totalWriteMs),
      walFrost: Number(r.walFrostDelta),
      suiMist: Number(r.suiMistDelta),
      sha256: r.plaintextSha256,
    });
    if ((i + 1) % 10 === 0) {
      console.log(
        `  [baseline] ${i + 1}/30 uploaded | last=${round2(r.totalWriteMs)}ms | WAL=${Number(r.walFrostDelta)} FROST | SUI=${Number(r.suiMistDelta)} MIST`,
      );
    }
  }
  const balAfter30 = await getBalances();
  const baseline30WalFrost = Number(balBefore30.walFrost - balAfter30.walFrost);
  const baseline30SuiMist = Number(balBefore30.suiMist - balAfter30.suiMist);

  const walFrostPerFactExact = baseline30WalFrost / 30;
  const suiMistPerFactExact = baseline30SuiMist / 30;
  const writeMsPerFactExact = sumPureWrite30Ms / 30;

  const baselineSummary = {
    facts_uploaded: 30,
    corpus_500_facts_per_turn: round4(corpus500FactsPerTurn),
    avg_plaintext_bytes: round2(
      perFactRuns.reduce((s, r) => s + r.plaintextBytes, 0) / 30,
    ),
    avg_ciphertext_bytes: round2(
      perFactRuns.reduce((s, r) => s + r.ciphertextBytes, 0) / 30,
    ),
    avg_encoded_storage_bytes: round2(
      perFactRuns.reduce((s, r) => s + r.encodedStorageSize, 0) / 30,
    ),
    seal_encrypt_p50_ms: round2(
      percentile(perFactRuns.map((r) => r.sealEncryptMs), 0.5),
    ),
    walrus_upload_p50_ms: round2(
      percentile(perFactRuns.map((r) => r.walrusUploadMs), 0.5),
    ),
    walrus_upload_p95_ms: round2(
      percentile(perFactRuns.map((r) => r.walrusUploadMs), 0.95),
    ),
    total_per_fact_p50_ms: round2(
      percentile(perFactRuns.map((r) => r.totalWriteMs), 0.5),
    ),
    total_per_fact_p95_ms: round2(
      percentile(perFactRuns.map((r) => r.totalWriteMs), 0.95),
    ),
    total_30_facts_pure_write_ms: round2(sumPureWrite30Ms),
    wal_frost_30_facts: baseline30WalFrost,
    sui_mist_30_facts: baseline30SuiMist,
    wal_frost_per_fact: round4(walFrostPerFactExact),
    sui_mist_per_fact: round2(suiMistPerFactExact),
    wal_per_fact: walFrostPerFactExact / FROST_PER_WAL,
    sui_per_fact: round4(suiMistPerFactExact / MIST_PER_SUI),
    // Projected per 1,000 turns at exact 500-turn corpus density (2.83 facts/turn)
    blobs_per_1k_turns_at_corpus_density: round2(corpus500FactsPerTurn * 1000),
    wal_frost_per_1k_turns_at_corpus_density: round2(
      walFrostPerFactExact * corpus500FactsPerTurn * 1000,
    ),
    wal_per_1k_turns_at_corpus_density:
      (walFrostPerFactExact * corpus500FactsPerTurn * 1000) / FROST_PER_WAL,
    sui_per_1k_turns_at_corpus_density: round4(
      (suiMistPerFactExact * corpus500FactsPerTurn * 1000) / MIST_PER_SUI,
    ),
    write_time_per_1k_turns_sec_at_corpus_density: round2(
      (writeMsPerFactExact * corpus500FactsPerTurn * 1000) / 1000,
    ),
  };
  console.log("[baseline summary]", JSON.stringify(baselineSummary, null, 2));

  // =========================================================================
  // TEST 1B: Tidepool Batched Checkpoints (10, 50, 100, 200, 500 turns × 4 encodings)
  // Every bundle includes Tidepool's 64-byte `key` (AddressKey) + `config.json` + `journal.jsonl`
  // so cold restoration into an empty directory passes Tidepool's address checks.
  // =========================================================================
  console.log(
    "\n=== TEST 1B: Tidepool Batched Checkpoints (10, 50, 100, 200, 500 turns × 4 encodings; includes key + config.json) ===",
  );
  const checkpointResults: Array<Record<string, unknown>> = [];
  const uploadedForHydration: Record<
    string,
    {
      turns: number;
      encoding: string;
      blobId: string;
      compressedBytes: number;
      rawBytes: number;
      ciphertextBytes: number;
      sha256: string;
      gzipped: boolean;
    }
  > = {};

  for (const turnCount of [10, 50, 100, 200, 500]) {
    const fx = fixtures[String(turnCount)];
    const keyBytes = readFileSync(fx.files.key_file);
    const configBytes = readFileSync(fx.files.config_json);
    const journalBytes = readFileSync(fx.files.journal_jsonl);
    const f16Bytes = readFileSync(fx.files.vectors_f16_bin);
    const graphJsonBytes = readFileSync(fx.files.graph_json);

    // Exact matched-density baseline for this fixture's actual fact count (no 30-vs-26 inflation!)
    const matchedFactsPerTurn = fx.total_facts / fx.turns;
    const matchedBaselineWalFrostPer1kExact =
      walFrostPerFactExact * matchedFactsPerTurn * 1000;
    const matchedBaselineSuiMistPer1kExact =
      suiMistPerFactExact * matchedFactsPerTurn * 1000;
    const matchedBaselineBlobsPer1kExact = matchedFactsPerTurn * 1000;

    const encodings: Array<{
      name: string;
      gzip: boolean;
      buildRaw: () => Uint8Array;
    }> = [
      {
        name: "journal_raw",
        gzip: false,
        buildRaw: () =>
          packBundle([
            { name: "key", data: keyBytes },
            { name: "config.json", data: configBytes },
            { name: "journal.jsonl", data: journalBytes },
          ]),
      },
      {
        name: "journal_gzip",
        gzip: true,
        buildRaw: () =>
          packBundle([
            { name: "key", data: keyBytes },
            { name: "config.json", data: configBytes },
            { name: "journal.jsonl", data: journalBytes },
          ]),
      },
      {
        name: "journal_plus_f16_gzip",
        gzip: true,
        buildRaw: () =>
          packBundle([
            { name: "key", data: keyBytes },
            { name: "config.json", data: configBytes },
            { name: "journal.jsonl", data: journalBytes },
            { name: "vectors_f16.bin", data: f16Bytes },
          ]),
      },
      {
        name: "journal_plus_graph_json_gzip",
        gzip: true,
        buildRaw: () =>
          packBundle([
            { name: "key", data: keyBytes },
            { name: "config.json", data: configBytes },
            { name: "journal.jsonl", data: journalBytes },
            { name: "graph.json", data: graphJsonBytes },
          ]),
      },
    ];

    for (const enc of encodings) {
      const raw = enc.buildRaw();
      const tComp0 = performance.now();
      const payload = enc.gzip ? gzipSync(raw, { level: 6 }) : raw;
      const compressMs = enc.gzip ? performance.now() - tComp0 : 0;

      const r = await encryptAndUpload(payload);
      const blobsPer1kExact = 1000 / turnCount;
      const walFrostPer1kExact = (Number(r.walFrostDelta) / turnCount) * 1000;
      const suiMistPer1kExact = (Number(r.suiMistDelta) / turnCount) * 1000;

      // Compute savings from unrounded exact values against exact matched-density baseline
      const walReductionPct = round2(
        (1 - walFrostPer1kExact / matchedBaselineWalFrostPer1kExact) * 100,
      );
      const suiReductionPct = round2(
        (1 - suiMistPer1kExact / matchedBaselineSuiMistPer1kExact) * 100,
      );
      const blobReductionX = round2(
        matchedBaselineBlobsPer1kExact / blobsPer1kExact,
      );

      const row = {
        turns: turnCount,
        facts: fx.total_facts,
        facts_per_turn: round4(matchedFactsPerTurn),
        edges: fx.total_edges,
        nodes: fx.total_nodes,
        encoding: enc.name,
        includes_address_key: true,
        blob_id: r.blobId,
        raw_bytes: raw.length,
        payload_bytes: payload.length,
        compression_ratio: round2(raw.length / payload.length),
        ciphertext_bytes: r.ciphertextBytes,
        encoded_storage_bytes: r.encodedStorageSize,
        compress_ms: round2(compressMs),
        seal_encrypt_ms: round2(r.sealEncryptMs),
        walrus_upload_ms: round2(r.walrusUploadMs),
        total_write_ms: round2(compressMs + r.totalWriteMs),
        wal_frost: Number(r.walFrostDelta),
        sui_mist: Number(r.suiMistDelta),
        sdk_total_cost_frost: Number(r.sdkTotalCostFrost),
        blobs_per_1k_turns: round2(blobsPer1kExact),
        wal_frost_per_1k_turns: round2(walFrostPer1kExact),
        wal_per_1k_turns: walFrostPer1kExact / FROST_PER_WAL,
        sui_per_1k_turns: round4(suiMistPer1kExact / MIST_PER_SUI),
        matched_baseline_wal_frost_per_1k_turns: round2(
          matchedBaselineWalFrostPer1kExact,
        ),
        matched_baseline_sui_per_1k_turns: round4(
          matchedBaselineSuiMistPer1kExact / MIST_PER_SUI,
        ),
        blob_reduction_vs_matched_baseline_x: blobReductionX,
        wal_savings_vs_matched_baseline_pct: walReductionPct,
        sui_savings_vs_matched_baseline_pct: suiReductionPct,
      };
      checkpointResults.push(row);

      if (
        (turnCount === 50 || turnCount === 200 || turnCount === 500) &&
        enc.gzip
      ) {
        uploadedForHydration[`${turnCount}:${enc.name}`] = {
          turns: turnCount,
          encoding: enc.name,
          blobId: r.blobId,
          compressedBytes: payload.length,
          rawBytes: raw.length,
          ciphertextBytes: r.ciphertextBytes,
          sha256: r.plaintextSha256,
          gzipped: true,
        };
      }

      console.log(
        `  [ckpt t=${String(turnCount).padStart(3)} ${enc.name.padEnd(28)}] raw=${(raw.length / 1024).toFixed(0).padStart(5)}KB -> pay=${(payload.length / 1024).toFixed(0).padStart(5)}KB | comp=${round2(compressMs)}ms enc=${round2(r.sealEncryptMs)}ms up=${round2(r.walrusUploadMs)}ms | WAL=${Number(r.walFrostDelta)}F (${walReductionPct >= 0 ? "-" : "+"}${Math.abs(walReductionPct)}%) | SUI/1Kt=${(suiMistPer1kExact / MIST_PER_SUI).toFixed(4)} (-${suiReductionPct}%)`,
      );
    }
  }

  // =========================================================================
  // TEST 2: REAL End-to-End Cold-Start Hydration into Fresh Temp Directories
  // (Walrus Download -> Cold Seal Decrypt -> Gunzip -> Unpack -> Rust Store::open_with + Live Recall)
  // =========================================================================
  console.log(
    "\n=== TEST 2: REAL Cold-Start Hydration (Download -> Cold Seal Decrypt -> Gunzip -> Unpack -> Fresh Rust Store::open_with) ===",
  );
  const hydrationResults: Array<Record<string, unknown>> = [];

  for (const key of Object.keys(uploadedForHydration)) {
    const item = uploadedForHydration[key];
    const fx = fixtures[String(item.turns)];

    // Measure BOTH direct storage-node readBlob AND HTTP aggregator GET
    const directDl = await downloadViaDirectNodes(item.blobId);
    const aggDl = await downloadViaAggregator(item.blobId);

    // True cold Seal decrypt: fresh SealClient + fresh SessionKey (empty key cache + fresh session signature)
    const tColdSess0 = performance.now();
    const coldSession = await makeSessionKey();
    const coldSessionCreateMs = performance.now() - tColdSess0;
    const coldSeal = makeSealClient();
    const tColdDec0 = performance.now();
    const ptColdDirect = await coldSeal.decrypt({
      data: directDl.bytes,
      sessionKey: coldSession,
      txBytes: approveTxBytes,
    });
    const coldSealKeyFetchAndDecryptMs = performance.now() - tColdDec0;

    // Verify aggregator bytes decrypt to the EXACT same SHA-256 plaintext too!
    const tWarmDec0 = performance.now();
    const ptWarmAgg = await sealClient.decrypt({
      data: aggDl.bytes,
      sessionKey,
      txBytes: approveTxBytes,
    });
    const warmSealDecryptMs = performance.now() - tWarmDec0;

    if (sha256Hex(ptColdDirect) !== item.sha256) {
      throw new Error(`Hydration direct SHA-256 mismatch on ${key}`);
    }
    if (sha256Hex(ptWarmAgg) !== item.sha256) {
      throw new Error(`Hydration aggregator SHA-256 mismatch on ${key}`);
    }

    const tGunzip0 = performance.now();
    const uncompressed = gunzipSync(ptColdDirect);
    const gunzipMs = performance.now() - tGunzip0;
    if (uncompressed.length !== item.rawBytes) {
      throw new Error(
        `Gunzip byte mismatch on ${key}: ${uncompressed.length} !== ${item.rawBytes}`,
      );
    }

    // REAL cold restore: unpack into a brand-new empty directory and run Rust Store::open_with + live recall!
    const restoreDir = mkdtempSync(
      join(tmpdir(), `walm-tp-restore-${item.turns}-${item.encoding}-`),
    );
    let restoreOut: {
      open_ms: number;
      first_recall_ms: number;
      node_count: number;
      live_recall_hits: number;
    };
    let unpackMs = 0;
    const rustMode =
      item.encoding === "journal_plus_graph_json_gzip" ? "cached" : "fold";
    try {
      const tUnpack0 = performance.now();
      const unpackedFiles = unpackBundle(uncompressed, restoreDir);
      unpackMs = performance.now() - tUnpack0;

      const stdout = execFileSync(
        RUST_FIXTURE_BIN,
        ["--restore", restoreDir, rustMode],
        { encoding: "utf8" },
      ).trim();
      restoreOut = JSON.parse(stdout);
      if (restoreOut.node_count !== fx.total_nodes) {
        throw new Error(
          `Restored node_count mismatch on ${key}: got ${restoreOut.node_count}, expected ${fx.total_nodes} (files=${unpackedFiles.join(",")})`,
        );
      }
      if (restoreOut.live_recall_hits <= 0) {
        throw new Error(`Restored store returned 0 live recall hits on ${key}`);
      }
    } finally {
      rmSync(restoreDir, { recursive: true, force: true });
    }

    const totalColdDirectMs =
      directDl.ms +
      coldSessionCreateMs +
      coldSealKeyFetchAndDecryptMs +
      gunzipMs +
      unpackMs +
      restoreOut.open_ms;
    const totalColdAggMs =
      aggDl.ms +
      coldSessionCreateMs +
      coldSealKeyFetchAndDecryptMs +
      gunzipMs +
      unpackMs +
      restoreOut.open_ms;

    const hRow = {
      turns: item.turns,
      encoding: item.encoding,
      blob_id: item.blobId,
      ciphertext_bytes: item.ciphertextBytes,
      compressed_bytes: item.compressedBytes,
      raw_bytes: item.rawBytes,
      walrus_direct_read_ms: round2(directDl.ms),
      walrus_aggregator_read_ms: round2(aggDl.ms),
      seal_session_create_ms: round2(coldSessionCreateMs),
      seal_decrypt_cold_keyfetch_ms: round2(coldSealKeyFetchAndDecryptMs),
      seal_decrypt_warm_ms: round2(warmSealDecryptMs),
      gunzip_ms: round2(gunzipMs),
      unpack_ms: round2(unpackMs),
      rust_fresh_restore_open_ms: round2(restoreOut.open_ms),
      rust_first_recall_ms: round4(restoreOut.first_recall_ms),
      rust_restored_node_count: restoreOut.node_count,
      rust_live_recall_hits: restoreOut.live_recall_hits,
      rust_restore_mode: rustMode,
      f16_native_load: item.encoding === "journal_plus_f16_gzip" ? false : null,
      f16_note:
        item.encoding === "journal_plus_f16_gzip"
          ? "TP-3 transfer-size proxy: Tidepool does not yet load binary f16 natively; Rust restored from journal.jsonl + key + config.json using Deterministic1536Encoder to model pre-cached vector load."
          : null,
      total_cold_hydration_direct_ms: round2(totalColdDirectMs),
      total_cold_hydration_aggregator_ms: round2(totalColdAggMs),
      direct_and_aggregator_sha256_verified: true,
    };
    hydrationResults.push(hRow);
    console.log(
      `  [hydrate t=${String(item.turns).padStart(3)} ${item.encoding.padEnd(28)}] dir=${round2(directDl.ms)}ms agg=${round2(aggDl.ms)}ms | seal_cold=${round2(coldSessionCreateMs + coldSealKeyFetchAndDecryptMs)}ms gunzip=${round2(gunzipMs)}ms unpack=${round2(unpackMs)}ms rust_fresh=${round2(restoreOut.open_ms)}ms (nodes=${restoreOut.node_count} hits=${restoreOut.live_recall_hits}) => TOT(dir)=${round2(totalColdDirectMs)}ms TOT(agg)=${round2(totalColdAggMs)}ms`,
    );
  }

  // =========================================================================
  // TEST 3: Warm vs Cold /api/recall Crossover (limit = 10 fact blobs)
  // Scope: isolates storage/crypto transport layer (Walrus fetch + Seal decrypt vs Tidepool in-RAM recall;
  // excludes PG index lookup, HTTP API overhead, and query embedding RTT).
  // =========================================================================
  console.log(
    "\n=== TEST 3: Warm vs Cold /api/recall Crossover (limit = 10 fact blobs, 5 iterations, storage/crypto layer) ===",
  );
  const recallBlobIds = perFactRuns.slice(0, 10).map((r) => ({
    blobId: r.blobId,
    sha256: r.sha256,
  }));

  const fetchBatchDirectWarmMs: number[] = [];
  const fetchBatchDirectColdMs: number[] = [];
  const fetchBatchAggWarmMs: number[] = [];

  for (let iter = 0; iter < 5; iter++) {
    // Alternate order across iterations to reduce systematic ordering bias
    const runDirectWarm = async () => {
      const t0 = performance.now();
      const ciphertexts = await Promise.all(
        recallBlobIds.map((b) => walrusClient.readBlob({ blobId: b.blobId })),
      );
      const plaintexts = await Promise.all(
        ciphertexts.map((ct) =>
          sealClient.decrypt({
            data: ct,
            sessionKey,
            txBytes: approveTxBytes,
          }),
        ),
      );
      const elapsed = performance.now() - t0;
      for (let j = 0; j < 10; j++) {
        if (sha256Hex(plaintexts[j]) !== recallBlobIds[j].sha256) {
          throw new Error(`Test 3 direct warm decrypt mismatch at idx=${j}`);
        }
      }
      fetchBatchDirectWarmMs.push(elapsed);
    };

    const runDirectCold = async () => {
      const tC0 = performance.now();
      const freshSession = await makeSessionKey();
      const freshSeal = makeSealClient();
      const cCts = await Promise.all(
        recallBlobIds.map((b) => walrusClient.readBlob({ blobId: b.blobId })),
      );
      await freshSeal.fetchKeys({
        ids: [sealIdHex],
        txBytes: approveTxBytes,
        sessionKey: freshSession,
        threshold: 1,
      });
      const cPts = await Promise.all(
        cCts.map((ct) =>
          freshSeal.decrypt({
            data: ct,
            sessionKey: freshSession,
            txBytes: approveTxBytes,
          }),
        ),
      );
      const elapsed = performance.now() - tC0;
      for (let j = 0; j < 10; j++) {
        if (sha256Hex(cPts[j]) !== recallBlobIds[j].sha256) {
          throw new Error(`Test 3 direct cold decrypt mismatch at idx=${j}`);
        }
      }
      fetchBatchDirectColdMs.push(elapsed);
    };

    const runAggWarm = async () => {
      const tA0 = performance.now();
      const aggCts = await Promise.all(
        recallBlobIds.map((b) => downloadViaAggregator(b.blobId)),
      );
      const aggPts = await Promise.all(
        aggCts.map((c) =>
          sealClient.decrypt({
            data: c.bytes,
            sessionKey,
            txBytes: approveTxBytes,
          }),
        ),
      );
      const elapsed = performance.now() - tA0;
      for (let j = 0; j < 10; j++) {
        if (sha256Hex(aggPts[j]) !== recallBlobIds[j].sha256) {
          throw new Error(`Test 3 agg warm decrypt mismatch at idx=${j}`);
        }
      }
      fetchBatchAggWarmMs.push(elapsed);
    };

    if (iter % 2 === 0) {
      await runDirectWarm();
      await runAggWarm();
      await runDirectCold();
    } else {
      await runAggWarm();
      await runDirectCold();
      await runDirectWarm();
    }
  }

  const memwalDirectWarmP50 = round2(percentile(fetchBatchDirectWarmMs, 0.5));
  const memwalDirectColdP50 = round2(percentile(fetchBatchDirectColdMs, 0.5));
  const memwalAggWarmP50 = round2(percentile(fetchBatchAggWarmMs, 0.5));

  const crossoverTable = [50, 200, 500].map((t) => {
    const fx = fixtures[String(t)];
    const tpRamP50 = fx.rust_timings_ms.in_ram_recall_hybrid_p50_ms;
    const hydJ = hydrationResults.find(
      (h) => h.turns === t && h.encoding === "journal_gzip",
    )!;
    const hydF16 = hydrationResults.find(
      (h) => h.turns === t && h.encoding === "journal_plus_f16_gzip",
    )!;
    const savingsDirectMs = memwalDirectWarmP50 - tpRamP50;
    const savingsAggMs = memwalAggWarmP50 - tpRamP50;

    return {
      turns: t,
      tidepool_warm_ram_recall_p50_ms: tpRamP50,
      memwal_fetch_batch_10_direct_warm_p50_ms: memwalDirectWarmP50,
      memwal_fetch_batch_10_direct_cold_p50_ms: memwalDirectColdP50,
      memwal_fetch_batch_10_agg_warm_p50_ms: memwalAggWarmP50,
      speedup_warm_vs_memwal_direct_x: round2(memwalDirectWarmP50 / tpRamP50),
      speedup_warm_vs_memwal_agg_x: round2(memwalAggWarmP50 / tpRamP50),
      cold_hydrate_journal_gzip_direct_ms: hydJ.total_cold_hydration_direct_ms,
      cold_hydrate_journal_gzip_agg_ms: hydJ.total_cold_hydration_aggregator_ms,
      cold_hydrate_f16_gzip_direct_ms: hydF16.total_cold_hydration_direct_ms,
      cold_hydrate_f16_gzip_agg_ms: hydF16.total_cold_hydration_aggregator_ms,
      breakeven_queries_journal_direct:
        savingsDirectMs > 0
          ? Math.ceil(
              (hydJ.total_cold_hydration_direct_ms as number) / savingsDirectMs,
            )
          : null,
      breakeven_queries_journal_agg:
        savingsAggMs > 0
          ? Math.ceil(
              (hydJ.total_cold_hydration_aggregator_ms as number) /
                savingsAggMs,
            )
          : null,
      breakeven_queries_f16_direct:
        savingsDirectMs > 0
          ? Math.ceil(
              (hydF16.total_cold_hydration_direct_ms as number) /
                savingsDirectMs,
            )
          : null,
      breakeven_queries_f16_agg:
        savingsAggMs > 0
          ? Math.ceil(
              (hydF16.total_cold_hydration_aggregator_ms as number) /
                savingsAggMs,
            )
          : null,
    };
  });

  const test3Summary = {
    scope:
      "storage_crypto_layer_only (Walrus fetch + Seal decrypt vs Tidepool in-RAM hybrid recall; excludes PG index, API routing, and query embedding RTT; breakeven assumes amortized cold hydration vs steady-state warm MemWal fetch_batch).",
    iterations: 5,
    recall_limit: 10,
    memwal_fetch_batch_direct_warm_ms: fetchBatchDirectWarmMs.map(round2),
    memwal_fetch_batch_direct_cold_ms: fetchBatchDirectColdMs.map(round2),
    memwal_fetch_batch_agg_warm_ms: fetchBatchAggWarmMs.map(round2),
    memwal_fetch_batch_direct_warm_p50_ms: memwalDirectWarmP50,
    memwal_fetch_batch_direct_cold_p50_ms: memwalDirectColdP50,
    memwal_fetch_batch_agg_warm_p50_ms: memwalAggWarmP50,
    crossover_by_turns: crossoverTable,
  };
  console.log("[test 3 crossover]", JSON.stringify(test3Summary, null, 2));

  // =========================================================================
  // TEST 4: Heavy Provenance Blob (TP-7) & tidepool-brain Bundle Transfer
  // =========================================================================
  console.log(
    "\n=== TEST 4: Heavy Provenance Blob & Bundle Transfer (10KB, 100KB, 500KB, 1MB, 4MB) ===",
  );
  const heavySizes = [
    { label: "10KB", bytes: 10 * 1024 },
    { label: "100KB", bytes: 100 * 1024 },
    { label: "500KB", bytes: 500 * 1024 },
    { label: "1MB", bytes: 1024 * 1024 },
    { label: "4MB", bytes: 4 * 1024 * 1024 },
  ];

  const heavyResults: Array<Record<string, unknown>> = [];
  for (const sz of heavySizes) {
    const raw = generateRealisticPayload(sz.bytes, `heavy-${sz.label}`);
    const tComp0 = performance.now();
    const gz = gzipSync(raw, { level: 6 });
    const compressMs = performance.now() - tComp0;

    const upRaw = await encryptAndUpload(raw);
    const dlRawDirect = await downloadViaDirectNodes(upRaw.blobId);
    const dlRawAgg = await downloadViaAggregator(upRaw.blobId);
    const tDec0 = performance.now();
    const decRawDirect = await sealClient.decrypt({
      data: dlRawDirect.bytes,
      sessionKey,
      txBytes: approveTxBytes,
    });
    const sealDecDirectMs = performance.now() - tDec0;
    const tDecAgg0 = performance.now();
    const decRawAgg = await sealClient.decrypt({
      data: dlRawAgg.bytes,
      sessionKey,
      txBytes: approveTxBytes,
    });
    const sealDecAggMs = performance.now() - tDecAgg0;
    if (
      sha256Hex(decRawDirect) !== upRaw.plaintextSha256 ||
      sha256Hex(decRawAgg) !== upRaw.plaintextSha256
    ) {
      throw new Error(`Test 4 SHA-256 mismatch on ${sz.label}`);
    }

    const upGz = await encryptAndUpload(gz);

    const row = {
      label: sz.label,
      raw_bytes: raw.length,
      gzip_bytes: gz.length,
      gzip_ratio: round2(raw.length / gz.length),
      raw_ciphertext_bytes: upRaw.ciphertextBytes,
      raw_encoded_storage_bytes: upRaw.encodedStorageSize,
      raw_seal_encrypt_ms: round2(upRaw.sealEncryptMs),
      raw_walrus_upload_ms: round2(upRaw.walrusUploadMs),
      raw_total_write_ms: round2(upRaw.totalWriteMs),
      raw_walrus_direct_read_ms: round2(dlRawDirect.ms),
      raw_walrus_agg_read_ms: round2(dlRawAgg.ms),
      raw_seal_decrypt_warm_ms: round2(sealDecDirectMs),
      raw_seal_decrypt_agg_warm_ms: round2(sealDecAggMs),
      raw_total_read_direct_ms: round2(dlRawDirect.ms + sealDecDirectMs),
      raw_total_read_agg_ms: round2(dlRawAgg.ms + sealDecAggMs),
      raw_wal_frost: Number(upRaw.walFrostDelta),
      raw_wal: Number(upRaw.walFrostDelta) / FROST_PER_WAL,
      raw_sui_mist: Number(upRaw.suiMistDelta),
      raw_sui: round4(Number(upRaw.suiMistDelta) / MIST_PER_SUI),
      gzip_compress_ms: round2(compressMs),
      gzip_total_write_ms: round2(compressMs + upGz.totalWriteMs),
      gzip_wal_frost: Number(upGz.walFrostDelta),
      gzip_wal: Number(upGz.walFrostDelta) / FROST_PER_WAL,
      gzip_sui_mist: Number(upGz.suiMistDelta),
      gzip_sui: round4(Number(upGz.suiMistDelta) / MIST_PER_SUI),
      raw_blob_id: upRaw.blobId,
      gzip_blob_id: upGz.blobId,
      direct_and_aggregator_sha256_verified: true,
    };
    heavyResults.push(row);
    console.log(
      `  [heavy ${sz.label.padEnd(5)}] raw: enc=${round2(upRaw.sealEncryptMs)}ms up=${round2(upRaw.walrusUploadMs)}ms rd_dir=${round2(dlRawDirect.ms)}ms rd_agg=${round2(dlRawAgg.ms)}ms dec=${round2(sealDecDirectMs)}ms WAL=${row.raw_wal_frost}F SUI=${row.raw_sui} | gzip(${(gz.length / 1024).toFixed(0)}KB): up=${round2(upGz.totalWriteMs)}ms WAL=${row.gzip_wal_frost}F`,
    );
  }

  const finalReport = {
    meta: {
      timestamp_utc: new Date().toISOString(),
      duration_sec: round2((performance.now() - tStartAll) / 1000),
      stack:
        "@mysten-incubation/devstack@0.9.0 (local Sui gRPC + 4-node Walrus testnet-v1.49.1 + local Seal keygen + local memwal contract)",
      sui_transport: "SuiGrpcClient (@mysten/sui/grpc)",
      memwal_package_id: memwalPkgId,
      memwal_registry_id: registryId,
      memwal_account_id: accountId,
      access_counter_version: Number(accessCounter),
      seal_key_server_id: sealCfg.objectId,
      walrus_system: walrusSystemInfo,
      fixtures_dims: fixturesFile.dims,
      errors: 0,
    },
    test1_write_path: {
      baseline_memwal_per_fact: baselineSummary,
      baseline_per_fact_samples: perFactRuns,
      tidepool_batched_checkpoints: checkpointResults,
    },
    test2_cold_hydration: hydrationResults,
    test3_recall_crossover: test3Summary,
    test4_heavy_provenance_blobs: heavyResults,
  };

  mkdirSync(dirname(OUT_PATH), { recursive: true });
  writeFileSync(OUT_PATH, JSON.stringify(finalReport, null, 2));
  console.log(
    `\n[done] Wrote full benchmark report to ${OUT_PATH} in ${finalReport.meta.duration_sec}s (0 errors)`,
  );
}

main().catch((err) => {
  console.error("[FATAL]", err);
  process.exit(1);
});
