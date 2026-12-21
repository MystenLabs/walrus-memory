import { spawn, type Child } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Server } from "node:http";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";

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
const SERVER_BIN = resolve(
  BENCH_DIR,
  "../../target/release/memwal-server",
);
const OUT_PATH = resolve(
  BENCH_DIR,
  "../../benchmarks/results/walrus-tidepool-server-e2e.json",
);
const SIDECAR_PORT = 19111;
const SERVER_PORT = 18111;
const EPOCHS = 1;
const MIST_PER_SUI = 1_000_000_000;

function sha256Hex(buf: Uint8Array | string): string {
  return createHash("sha256").update(buf).digest("hex");
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function generateHeavyDoc(targetBytes: number): string {
  const parts: string[] = [
    "WALM-1148 Heavy Provenance Transcript: Rust Tidepool Knowledge Graph on Walrus and Sui gRPC.\n",
  ];
  let total = Buffer.byteLength(parts[0], "utf8");
  let i = 0;
  while (total < targetBytes) {
    const h = sha256Hex(`heavy-e2e-line-${i}`).slice(0, 20);
    const line = `Turn ${i} [${h}]: Discussed batched Walrus checkpoints, Seal key policy rotation, and Tidepool Brain bundle sharing for project_omega_${i % 17}.\n`;
    parts.push(line);
    total += Buffer.byteLength(line, "utf8");
    i++;
  }
  return parts.join("").slice(0, targetBytes);
}

async function waitForHealth(url: string, label: string, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`${label} did not become healthy at ${url} within ${timeoutMs}ms`);
}

async function main() {
  const tAll = performance.now();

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
  const benchUserBech32 = readFileSync(
    resolve(STACK_DIR, "account/bench_user.key"),
    "utf8",
  ).trim();
  const benchUserKey = Ed25519Keypair.fromSecretKey(benchUserBech32);
  const benchUserAddr = benchUserKey.toSuiAddress();

  // Generate a fresh Ed25519 delegate key for bench_user (authorized onchain on MemWalAccount!)
  const delegateKey = new Ed25519Keypair();
  const delegatePubBytes = delegateKey.getPublicKey().toRawBytes();
  const delegatePubHex = toHex(delegatePubBytes);
  const delegateAddr = delegateKey.toSuiAddress();

  const suiClient = new SuiGrpcClient({ baseUrl: rpcUrl, network: "localnet" });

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
      const base = nodeUrlByIndex.get(Number(m[1]));
      if (base) return fetch(`${base}${m[2]}`, init);
    }
    return fetch(input, init);
  };

  const sealClient = new SealClient({
    suiClient,
    serverConfigs: sealCfg.serverConfigs.map(
      (s: { objectId: string; weight: number }) => ({
        objectId: s.objectId,
        weight: s.weight,
      }),
    ),
    verifyKeyServers: false,
  });

  const walrusClient = new WalrusClient({
    suiClient,
    packageConfig: {
      systemObjectId: walrusCfg.packageConfig.systemObjectId,
      stakingPoolId: walrusCfg.packageConfig.stakingPoolId,
      exchangeIds: walrusCfg.packageConfig.exchangeIds,
    },
    storageNodeUrlScheme: "http",
    storageNodeClientOptions: { fetch: rewrittenFetch },
    uploadRelay: { host: walrusCfg.uploadRelayUrl, sendTip: { max: 1_000_000 } },
  });

  async function execTx(signer: Ed25519Keypair, transaction: Transaction) {
    const res = await suiClient.signAndExecuteTransaction({
      signer,
      transaction,
      include: { effects: true, objectTypes: true },
    });
    if (res.$kind === "FailedTransaction") {
      throw new Error(
        `tx failed (${res.FailedTransaction.digest}): ${res.FailedTransaction.status.error}`,
      );
    }
    await suiClient.waitForTransaction({ digest: res.Transaction.digest });
    return res.Transaction;
  }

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

  // 1. Finalize migration + create MemWalAccount + register delegateKey onchain via SuiGrpcClient
  const regObj = await suiClient.getObject({
    objectId: registryId,
    include: { json: true },
  });
  const regFields = (regObj.object.json ?? {}) as Record<string, unknown>;
  if (!regFields?.migration_finalized) {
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
  }

  let accountId: string | undefined;
  const accountsField = regFields?.accounts as string | { id?: string } | undefined;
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
      // create below
    }
  }
  if (!accountId) {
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
  if (!accountId) throw new Error("Failed to resolve MemWalAccount");

  // Authorize our Ed25519 delegate key onchain so `memwal-server`'s auth middleware accepts it!
  const addDelTx = new Transaction();
  addDelTx.moveCall({
    target: `${memwalPkgId}::account::add_delegate_key`,
    arguments: [
      addDelTx.object(accountId),
      addDelTx.object(registryId),
      addDelTx.pure.vector("u8", Array.from(delegatePubBytes)),
      addDelTx.pure.string("walm-1148-e2e"),
      addDelTx.object("0x6"),
    ],
  });
  await execTx(benchUserKey, addDelTx);

  // Read live access_counter_version from chain via gRPC
  const acctObj = await suiClient.getObject({
    objectId: accountId,
    include: { json: true },
  });
  const acctJson = (acctObj.object.json ?? {}) as Record<string, unknown>;
  const accessCounter = BigInt(acctJson.access_counter_version as string | number);
  const sealIdHex = `${normalizeSuiAddress(benchUserAddr).slice(2)}${toHex(
    bcs.u64().serialize(accessCounter).toBytes(),
  )}`;

  // Build SessionKey signed by the authorized delegateKey (matches MemWal SDK v0.4+)
  const delegateSessionKey = await SessionKey.create({
    address: delegateAddr,
    packageId: memwalPkgId,
    ttlMin: 30,
    signer: delegateKey,
    suiClient,
  });
  await delegateSessionKey.getCertificate();
  const exp = delegateSessionKey.export();
  const exportedSessionB64 = Buffer.from(
    JSON.stringify({
      address: exp.address,
      packageId: exp.packageId,
      creationTimeMs: exp.creationTimeMs,
      ttlMin: exp.ttlMin,
      personalMessageSignature: exp.personalMessageSignature,
      sessionKey: exp.sessionKey,
    }),
    "utf8",
  ).toString("base64");

  console.log(
    `[e2e] Onchain ready: pkg=${memwalPkgId} acct=${accountId} delegate=${delegateAddr} counter=${accessCounter}`,
  );

  // 2. Start local devstack Seal + Walrus HTTP sidecar speaking memwal-server's exact contract
  const sidecarServer: Server = createServer(async (req, res) => {
    try {
      if (req.method === "GET" && req.url === "/health") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ status: "ok" }));
        return;
      }
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");

      if (req.method === "POST" && req.url === "/seal/encrypt") {
        const plain = Buffer.from(body.data, "base64");
        const { encryptedObject } = await sealClient.encrypt({
          threshold: 1,
          packageId: body.packageId,
          id: sealIdHex,
          data: plain,
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            encryptedData: Buffer.from(encryptedObject).toString("base64"),
          }),
        );
        return;
      }

      if (req.method === "POST" && req.url === "/seal/decrypt") {
        const cipher = Buffer.from(body.data, "base64");
        const sessHeader = req.headers["x-seal-session"] as string | undefined;
        let sk = delegateSessionKey;
        if (sessHeader) {
          const parsed = JSON.parse(
            Buffer.from(sessHeader, "base64").toString("utf8"),
          );
          sk = SessionKey.import(parsed, suiClient);
        }
        const idBytes = Array.from(
          Uint8Array.from(
            sealIdHex.match(/.{1,2}/g)!.map((b) => parseInt(b, 16)),
          ),
        );
        const tx = new Transaction();
        tx.moveCall({
          target: `${body.policyPackageId}::account::seal_approve`,
          arguments: [
            tx.pure.vector("u8", idBytes),
            tx.object(body.registryId),
            tx.object(body.accountId),
          ],
        });
        const txBytes = await tx.build({
          client: suiClient,
          onlyTransactionKind: true,
        });
        const pt = await sealClient.decrypt({
          data: cipher,
          sessionKey: sk,
          txBytes,
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            decryptedData: Buffer.from(pt).toString("base64"),
          }),
        );
        return;
      }

      if (req.method === "POST" && req.url === "/walrus/upload") {
        const data = Buffer.from(body.data, "base64");
        const up = await walrusClient.writeBlob({
          blob: data,
          deletable: true,
          epochs: Number(body.epochs ?? EPOCHS),
          signer: benchUserKey,
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            blobId: up.blobId,
            objectId: up.blobObject.id,
            endEpoch: Number(up.blobObject.storage.end_epoch),
            transferStatus: "ok",
          }),
        );
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: `unknown route ${req.method} ${req.url}` }));
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error("[sidecar err]", req.url, msg);
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: msg }));
    }
  });

  await new Promise<void>((r) => sidecarServer.listen(SIDECAR_PORT, "127.0.0.1", r));
  console.log(`[e2e] Local devstack Seal+Walrus sidecar listening on :${SIDECAR_PORT}`);

  // Helper: sign & send authenticated request to live `memwal-server`
  async function signedRequest<T>(
    method: "GET" | "POST",
    path: string,
    bodyObj?: unknown,
  ): Promise<{ status: number; data: T; ms: number }> {
    const bodyStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : "";
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = randomUUID();
    const bodyHash = sha256Hex(Buffer.from(bodyStr, "utf8"));
    const canonical = `${ts}.${method}.${path}.${bodyHash}.${nonce}.${accountId}`;
    const sig = await delegateKey.sign(Buffer.from(canonical, "utf8"));
    const sigHex = toHex(sig);

    const headers: Record<string, string> = {
      "x-public-key": delegatePubHex,
      "x-signature": sigHex,
      "x-timestamp": ts,
      "x-nonce": nonce,
      "x-account-id": accountId!,
      "x-seal-session": exportedSessionB64,
    };
    if (bodyObj !== undefined) {
      headers["content-type"] = "application/json";
    }
    const t0 = performance.now();
    const resp = await fetch(`http://127.0.0.1:${SERVER_PORT}${path}`, {
      method,
      headers,
      body: bodyObj !== undefined ? bodyStr : undefined,
    });
    const ms = performance.now() - t0;
    const text = await resp.text();
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} on ${method} ${path}: ${text}`);
    }
    return { status: resp.status, data: JSON.parse(text) as T, ms };
  }

  async function signedRequestRaw(
    method: "GET" | "POST",
    path: string,
    bodyObj?: unknown,
  ): Promise<{ status: number; text: string; ms: number }> {
    const bodyStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : "";
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = randomUUID();
    const bodyHash = sha256Hex(Buffer.from(bodyStr, "utf8"));
    const canonical = `${ts}.${method}.${path}.${bodyHash}.${nonce}.${accountId}`;
    const sig = await delegateKey.sign(Buffer.from(canonical, "utf8"));
    const sigHex = toHex(sig);
    const headers: Record<string, string> = {
      "x-public-key": delegatePubHex,
      "x-signature": sigHex,
      "x-timestamp": ts,
      "x-nonce": nonce,
      "x-account-id": accountId!,
      "x-seal-session": exportedSessionB64,
    };
    if (bodyObj !== undefined) {
      headers["content-type"] = "application/json";
    }
    const t0 = performance.now();
    const resp = await fetch(`http://127.0.0.1:${SERVER_PORT}${path}`, {
      method,
      headers,
      body: bodyObj !== undefined ? bodyStr : undefined,
    });
    return { status: resp.status, text: await resp.text(), ms: performance.now() - t0 };
  }

  let serverProc: Child | null = null;
  async function startMemwalServer(tidepoolDataDir: string) {
    if (serverProc) {
      serverProc.kill("SIGTERM");
      await new Promise((r) => setTimeout(r, 400));
      serverProc = null;
    }
    mkdirSync(tidepoolDataDir, { recursive: true });
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      PORT: String(SERVER_PORT),
      SUI_NETWORK: "devnet",
      SUI_RPC_URL: rpcUrl,
      SUI_GRPC_URL: rpcUrl,
      MEMWAL_PACKAGE_ID: memwalPkgId,
      MEMWAL_SEAL_POLICY_PACKAGE_ID: memwalPkgId,
      MEMWAL_REGISTRY_ID: registryId,
      WALRUS_STAKING_POOL_ID: walrusCfg.packageConfig.stakingPoolId,
      WALRUS_AGGREGATOR_URL: walrusCfg.aggregatorUrl,
      WALRUS_PUBLISHER_URL: walrusCfg.publisherUrl,
      WALRUS_STORAGE_EPOCHS: String(EPOCHS),
      SIDECAR_URL: `http://127.0.0.1:${SIDECAR_PORT}`,
      SIDECAR_SEAL_URL: `http://127.0.0.1:${SIDECAR_PORT}`,
      SERVER_SUI_PRIVATE_KEY: benchUserBech32,
      DATABASE_URL:
        process.env.DATABASE_URL ??
        "postgresql://memwal:memwal_secret@127.0.0.1:5432/memwal",
      REDIS_URL: process.env.REDIS_URL ?? "redis://127.0.0.1:6379",
      OPENAI_API_KEY: "dummy-not-used-in-trigrams",
      TIDEPOOL_ENABLED: "true",
      TIDEPOOL_DATA_DIR: tidepoolDataDir,
      TIDEPOOL_ENCODER: "trigrams",
      TIDEPOOL_RANKING: "hybrid",
      TIDEPOOL_WALRUS_CHECKPOINT_ENABLED: "true",
      TIDEPOOL_CHECKPOINT_INCLUDE_F16: "true",
      TIDEPOOL_PROVENANCE_OFFLOAD_BYTES: "2048",
      RUST_LOG: "info,memwal_server=info",
    };
    const proc = spawn(SERVER_BIN, [], { env, stdio: ["ignore", "pipe", "pipe"] });
    const logs: string[] = [];
    proc.stdout?.on("data", (d) => logs.push(d.toString()));
    proc.stderr?.on("data", (d) => logs.push(d.toString()));
    serverProc = proc;
    try {
      await waitForHealth(`http://127.0.0.1:${SERVER_PORT}/health`, "memwal-server", 30_000);
    } catch (e) {
      console.error("[memwal-server logs]\n" + logs.join("").slice(-3000));
      throw e;
    }
    console.log(`[e2e] memwal-server healthy on :${SERVER_PORT} (TIDEPOOL_DATA_DIR=${tidepoolDataDir})`);
  }

  const warmDir = `/tmp/walm-e2e-tp-warm-${Date.now()}`;
  const coldDir = `/tmp/walm-e2e-tp-cold-${Date.now()}`;

  try {
    await startMemwalServer(warmDir);

    const runTag = randomUUID().slice(0, 8);
    const nsMain = `e2e-main-${runTag}`;
    const nsBrainDest = `e2e-brain-dest-${runTag}`;
    const nsCompact = `e2e-compact-${runTag}`;

    // =========================================================================
    // USE CASE 1: Encrypted Walrus Checkpoints & Stateless Cold Auto-Hydration
    // =========================================================================
    console.log("\n=== USE CASE 1: Encrypted Journal Checkpoint + Stateless Pod Cold Auto-Hydration ===");
    const seedFacts = [
      "Alice builds embedded Tidepool knowledge graphs in Rust on Walrus and Sui gRPC.",
      "Project Nautilus uses Seal threshold encryption for private agent checkpoints.",
      "Team preference: deploy stateless relayer pods that auto-hydrate from Walrus on cold start.",
    ];
    for (const f of seedFacts) {
      await signedRequest("POST", "/api/tidepool/provenance", {
        namespace: nsMain,
        text: f,
        force_offload: false,
      });
    }

    const warmRecall = await signedRequest<{ results: Array<{ text: string }> }>(
      "POST",
      "/api/recall",
      { query: "Alice Rust Walrus Tidepool", namespace: nsMain, limit: 5 },
    );
    if (!warmRecall.data.results.some((r) => r.text.includes("Alice builds embedded Tidepool"))) {
      throw new Error("Warm recall did not return seeded fact");
    }

    const balBeforeCkpt = await getBalances();
    const ckptRes = await signedRequest<{
      checkpoint_blob_id: string;
      head_pos: number;
      raw_bytes: number;
      gzip_bytes: number;
      ciphertext_bytes: number;
      payload_sha256: string;
      includes_f16: boolean;
      vector_count: number;
      compress_ms: number;
      seal_encrypt_ms: number;
      walrus_upload_ms: number;
    }>("POST", "/api/tidepool/checkpoint", {
      namespace: nsMain,
      include_f16: true,
    });
    const balAfterCkpt = await getBalances();
    const ckptWalFrost = Number(balBeforeCkpt.walFrost - balAfterCkpt.walFrost);
    const ckptSuiMist = Number(balBeforeCkpt.suiMist - balAfterCkpt.suiMist);
    console.log(
      `  [UC1 checkpoint] blob=${ckptRes.data.checkpoint_blob_id} raw=${ckptRes.data.raw_bytes}B gz=${ckptRes.data.gzip_bytes}B ct=${ckptRes.data.ciphertext_bytes}B f16_vecs=${ckptRes.data.vector_count} http=${round2(ckptRes.ms)}ms WAL=${ckptWalFrost}F SUI=${(ckptSuiMist / MIST_PER_SUI).toFixed(4)}`,
    );

    // Boot a BRAND-NEW stateless memwal-server against an EMPTY TIDEPOOL_DATA_DIR!
    await startMemwalServer(coldDir);

    // Guard check: checkpointing a cold pod that has an existing remote checkpoint MUST return 409 Conflict!
    const coldCkptConflict = await signedRequestRaw("POST", "/api/tidepool/checkpoint", {
      namespace: nsMain,
      include_f16: true,
    });
    if (coldCkptConflict.status !== 409) {
      throw new Error(
        `Expected 409 Conflict for cold checkpoint over existing remote pointer, got ${coldCkptConflict.status}: ${coldCkptConflict.text}`,
      );
    }

    const autoHydrateRecall = await signedRequest<{
      results: Array<{ text: string }>;
    }>("POST", "/api/recall", {
      query: "Alice Rust Walrus Tidepool",
      namespace: nsMain,
      limit: 5,
    });
    if (
      !autoHydrateRecall.data.results.some((r) =>
        r.text.includes("Alice builds embedded Tidepool"),
      )
    ) {
      throw new Error("Cold auto-hydration on /api/recall failed to restore facts!");
    }
    const warmAfterColdRecall = await signedRequest<{
      results: Array<{ text: string }>;
    }>("POST", "/api/recall", {
      query: "Nautilus Seal encryption",
      namespace: nsMain,
      limit: 5,
    });
    const explicitHydrate = await signedRequest<{
      checkpoint_blob_id: string;
      restored_nodes: number;
      walrus_download_ms: number;
      seal_decrypt_ms: number;
      gunzip_unpack_ms: number;
      rust_open_ms: number;
    }>("POST", "/api/tidepool/hydrate", { namespace: nsMain });
    console.log(
      `  [UC1 cold auto-hydrate] first_recall(cold_pod)=${round2(autoHydrateRecall.ms)}ms second_recall(warm)=${round2(warmAfterColdRecall.ms)}ms | explicit_hydrate=${round2(explicitHydrate.ms)}ms (nodes=${explicitHydrate.data.restored_nodes} dl=${explicitHydrate.data.walrus_download_ms}ms seal=${explicitHydrate.data.seal_decrypt_ms}ms open=${explicitHydrate.data.rust_open_ms}ms)`,
    );

    // =========================================================================
    // USE CASE 2: Heavy Provenance Blob Offloading (100 KB) + Lazy Fetch
    // =========================================================================
    console.log("\n=== USE CASE 2: Heavy Provenance Blob Offloading (100 KB) + Lazy Fetch ===");
    const heavy100k = generateHeavyDoc(100 * 1024);
    const heavySha = sha256Hex(heavy100k);
    const balBeforeProv = await getBalances();
    const provIngest = await signedRequest<{
      ingest: { source_node_id: string | null };
      offloaded: {
        walrus_blob_id: string;
        content_sha256: string;
        raw_bytes: number;
        gzip_bytes: number;
        ciphertext_bytes: number;
        stub_text: string;
        seal_encrypt_ms: number;
        walrus_upload_ms: number;
      } | null;
    }>("POST", "/api/tidepool/provenance", {
      namespace: nsMain,
      text: heavy100k,
      force_offload: false,
    });
    const balAfterProv = await getBalances();
    if (!provIngest.data.offloaded || !provIngest.data.ingest.source_node_id) {
      throw new Error("Expected heavy 100KB payload to be offloaded to Walrus");
    }
    const provWalFrost = Number(balBeforeProv.walFrost - balAfterProv.walFrost);
    const provSuiMist = Number(balBeforeProv.suiMist - balAfterProv.suiMist);

    // Confirm local journal.jsonl did NOT inline the 100KB raw body!
    const nsMainStoreDir = join(coldDir, sha256Hex(benchUserAddr), sha256Hex(nsMain));
    const journalAfterProv = readFileSync(join(nsMainStoreDir, "journal.jsonl"), "utf8");
    if (journalAfterProv.length > 60_000) {
      throw new Error(`Expected hot journal to stay small after 100KB offload, got ${journalAfterProv.length}B`);
    }

    const provFetch = await signedRequest<{
      walrus_blob_id: string;
      content_sha256: string;
      raw_bytes: number;
      content: string;
      walrus_download_ms: number;
      seal_decrypt_ms: number;
    }>("POST", "/api/tidepool/provenance/fetch", {
      namespace: nsMain,
      node_id: provIngest.data.ingest.source_node_id,
    });
    if (sha256Hex(provFetch.data.content) !== heavySha) {
      throw new Error("Fetched provenance SHA-256 mismatch!");
    }
    console.log(
      `  [UC2 provenance] blob=${provIngest.data.offloaded.walrus_blob_id} 100KB->gz=${provIngest.data.offloaded.gzip_bytes}B (hot_journal=${journalAfterProv.length}B) ingest=${round2(provIngest.ms)}ms fetch=${round2(provFetch.ms)}ms (dl=${provFetch.data.walrus_download_ms}ms seal=${provFetch.data.seal_decrypt_ms}ms) WAL=${provWalFrost}F SHA256=VERIFIED`,
    );

    // =========================================================================
    // USE CASE 3: Shared / Published Brains (`tidepool-brain`) over Seal + Walrus
    // =========================================================================
    console.log("\n=== USE CASE 3: Shared / Published Brains (tidepool-brain) over Seal + Walrus ===");
    const balBeforeBrain = await getBalances();
    const brainPub = await signedRequest<{
      brain_id: string;
      walrus_blob_id: string;
      fingerprint: string;
      node_count: number;
      edge_count: number;
      root_count: number;
      raw_bytes: number;
      gzip_bytes: number;
      ciphertext_bytes: number;
    }>("POST", "/api/tidepool/brains/publish", {
      namespace: nsMain,
      topic: "Alice Rust Walrus",
      title: "WALM-1148 Devstack Shared Brain",
      max_class: "private",
      include_evidence: true,
    });
    const balAfterBrain = await getBalances();
    const brainWalFrost = Number(balBeforeBrain.walFrost - balAfterBrain.walFrost);
    const brainSuiMist = Number(balBeforeBrain.suiMist - balAfterBrain.suiMist);
    if (brainPub.data.node_count === 0) {
      throw new Error("Published Brain had 0 nodes");
    }

    const brainList = await signedRequest<{
      brains: Array<{ brain_id: string; walrus_blob_id: string }>;
    }>("GET", "/api/tidepool/brains");
    if (!brainList.data.brains.some((b) => b.brain_id === brainPub.data.brain_id)) {
      throw new Error("Published brain missing from GET /api/tidepool/brains");
    }

    const brainImp1 = await signedRequest<{
      walrus_blob_id: string;
      new_nodes: number;
      new_edges: number;
      new_assertions: number;
      duplicate_assertions: number;
      walrus_download_ms: number;
      seal_decrypt_ms: number;
    }>("POST", "/api/tidepool/brains/import", {
      namespace: nsBrainDest,
      brain_id: brainPub.data.brain_id,
      max_class: "private",
    });
    if (brainImp1.data.new_nodes === 0) {
      throw new Error("First brain import added 0 nodes");
    }

    const destRecall = await signedRequest<{ results: Array<{ text: string }> }>(
      "POST",
      "/api/recall",
      { query: "Alice Rust Walrus", namespace: nsBrainDest, limit: 5 },
    );
    if (destRecall.data.results.length === 0) {
      throw new Error("Imported brain produced 0 recall results in destination namespace");
    }

    const brainImp2 = await signedRequest<{
      new_nodes: number;
      duplicate_assertions: number;
    }>("POST", "/api/tidepool/brains/import", {
      namespace: nsBrainDest,
      brain_id: brainPub.data.brain_id,
      max_class: "private",
    });
    if (brainImp2.data.new_nodes !== 0 || brainImp2.data.duplicate_assertions === 0) {
      throw new Error(
        `Brain re-import was not idempotent: ${JSON.stringify(brainImp2.data)}`,
      );
    }
    console.log(
      `  [UC3 brain] brain_id=${brainPub.data.brain_id} blob=${brainPub.data.walrus_blob_id} nodes=${brainPub.data.node_count} gz=${brainPub.data.gzip_bytes}B pub=${round2(brainPub.ms)}ms imp1=${round2(brainImp1.ms)}ms (new=${brainImp1.data.new_nodes}) imp2(idemp: new=${brainImp2.data.new_nodes} dup=${brainImp2.data.duplicate_assertions}) dest_hits=${destRecall.data.results.length} WAL=${brainWalFrost}F`,
    );

    // =========================================================================
    // USE CASE 4: Hard Deletion / Logical Journal Compaction + Compacted Checkpoint
    // =========================================================================
    console.log("\n=== USE CASE 4: Hard Deletion / Live-Only Journal Compaction ===");
    await signedRequest("POST", "/api/tidepool/provenance", {
      namespace: nsCompact,
      text: "KEEP_LIVE_ENTRY: Sui gRPC replaces deprecated JSON-RPC cleanly.",
      force_offload: false,
    });
    const secretMarker = "TOP_SECRET_DELETE_ME_8821";
    const secretRes = await signedRequest<{
      ingest: { source_node_id: string | null };
      offloaded: { walrus_blob_id: string } | null;
    }>("POST", "/api/tidepool/provenance", {
      namespace: nsCompact,
      text: `${secretMarker} sensitive credential payload to erase permanently.`,
      force_offload: true,
    });
    const secretBlobId = secretRes.data.offloaded!.walrus_blob_id;
    const secretNodeId = secretRes.data.ingest.source_node_id!;

    // Verify pre-compaction journal contains secretMarker (as Tidepool UTF-8 byte array).
    const compactStoreDir = join(coldDir, sha256Hex(benchUserAddr), sha256Hex(nsCompact));
    const secretBytesInner = JSON.stringify(
      Array.from(Buffer.from(secretMarker, "utf8")),
    ).slice(1, -1);
    const preCompactJournal = readFileSync(join(compactStoreDir, "journal.jsonl"), "utf8");
    if (!preCompactJournal.includes(secretBytesInner)) {
      throw new Error("Expected pre-compaction journal to contain secret bytes");
    }

    const balBeforeCompact = await getBalances();
    const compactRes = await signedRequest<{
      old_total_nodes: number;
      surviving_live_nodes: number;
      pruned_nodes: number;
      surviving_edges: number;
      old_journal_bytes: number;
      new_journal_bytes: number;
      new_checkpoint_blob_id: string | null;
    }>("POST", "/api/tidepool/compact", {
      namespace: nsCompact,
      prune_blob_ids: [secretBlobId],
      upload_checkpoint: true,
    });
    const balAfterCompact = await getBalances();
    const compactWalFrost = Number(balBeforeCompact.walFrost - balAfterCompact.walFrost);
    const compactSuiMist = Number(balBeforeCompact.suiMist - balAfterCompact.suiMist);

    const postCompactJournal = readFileSync(join(compactStoreDir, "journal.jsonl"), "utf8");
    if (
      postCompactJournal.includes(secretMarker) ||
      postCompactJournal.includes(secretBytesInner)
    ) {
      throw new Error("Compacted journal STILL contains erased secret!");
    }
    if (!compactRes.data.new_checkpoint_blob_id) {
      throw new Error("Compaction did not upload new Walrus checkpoint");
    }

    // Verify Postgres tidepool_provenance_blobs was purged for the pruned secret node (must return 404!).
    const prunedFetchRes = await signedRequestRaw("POST", "/api/tidepool/provenance/fetch", {
      namespace: nsCompact,
      node_id: secretNodeId,
    });
    if (prunedFetchRes.status !== 404) {
      throw new Error(
        `Expected 404 for pruned provenance node_id after compaction, got ${prunedFetchRes.status}: ${prunedFetchRes.text}`,
      );
    }

    // Re-hydrate from the new compacted checkpoint into a wiped store and confirm secret stays gone!
    const compactHydrate = await signedRequest<{
      restored_nodes: number;
    }>("POST", "/api/tidepool/hydrate", {
      namespace: nsCompact,
      blob_id: compactRes.data.new_checkpoint_blob_id,
    });
    const hydratedJournal = readFileSync(join(compactStoreDir, "journal.jsonl"), "utf8");
    if (
      hydratedJournal.includes(secretMarker) ||
      hydratedJournal.includes(secretBytesInner)
    ) {
      throw new Error("Hydrated compacted checkpoint STILL contains erased secret!");
    }
    const postCompactRecall = await signedRequest<{
      results: Array<{ text: string }>;
    }>("POST", "/api/recall", {
      query: "Sui gRPC JSON-RPC",
      namespace: nsCompact,
      limit: 5,
    });
    if (!postCompactRecall.data.results.some((r) => r.text.includes("KEEP_LIVE_ENTRY"))) {
      throw new Error("Compacted store lost KEEP_LIVE_ENTRY!");
    }
    console.log(
      `  [UC4 compact] pruned=${compactRes.data.pruned_nodes} journal=${compactRes.data.old_journal_bytes}B->${compactRes.data.new_journal_bytes}B new_ckpt=${compactRes.data.new_checkpoint_blob_id} http=${round2(compactRes.ms)}ms WAL=${compactWalFrost}F SECRET_ERASED=VERIFIED`,
    );

    const report = {
      meta: {
        timestamp_utc: new Date().toISOString(),
        duration_sec: round2((performance.now() - tAll) / 1000),
        sui_transport: "SuiGrpcClient (@mysten/sui/grpc) + Rust sui-rpc gRPC",
        memwal_package_id: memwalPkgId,
        memwal_registry_id: registryId,
        memwal_account_id: accountId,
        delegate_address: delegateAddr,
        errors: 0,
      },
      use_case_1_checkpoint_and_hydration: {
        checkpoint_blob_id: ckptRes.data.checkpoint_blob_id,
        raw_bytes: ckptRes.data.raw_bytes,
        gzip_bytes: ckptRes.data.gzip_bytes,
        ciphertext_bytes: ckptRes.data.ciphertext_bytes,
        includes_f16: ckptRes.data.includes_f16,
        vector_count: ckptRes.data.vector_count,
        checkpoint_http_ms: round2(ckptRes.ms),
        wal_frost: ckptWalFrost,
        sui_mist: ckptSuiMist,
        cold_pod_auto_hydrate_first_recall_ms: round2(autoHydrateRecall.ms),
        warm_second_recall_ms: round2(warmAfterColdRecall.ms),
        explicit_hydrate_http_ms: round2(explicitHydrate.ms),
        explicit_hydrate_breakdown_ms: {
          walrus_download_ms: explicitHydrate.data.walrus_download_ms,
          seal_decrypt_ms: explicitHydrate.data.seal_decrypt_ms,
          gunzip_unpack_ms: explicitHydrate.data.gunzip_unpack_ms,
          rust_open_ms: explicitHydrate.data.rust_open_ms,
        },
        restored_nodes: explicitHydrate.data.restored_nodes,
        cold_checkpoint_conflict_409_verified: true,
      },
      use_case_2_heavy_provenance_offload: {
        walrus_blob_id: provIngest.data.offloaded.walrus_blob_id,
        node_id: provIngest.data.ingest.source_node_id,
        raw_bytes: provIngest.data.offloaded.raw_bytes,
        gzip_bytes: provIngest.data.offloaded.gzip_bytes,
        ciphertext_bytes: provIngest.data.offloaded.ciphertext_bytes,
        hot_journal_bytes_after_100kb_offload: journalAfterProv.length,
        ingest_http_ms: round2(provIngest.ms),
        fetch_http_ms: round2(provFetch.ms),
        fetch_walrus_ms: provFetch.data.walrus_download_ms,
        fetch_seal_ms: provFetch.data.seal_decrypt_ms,
        wal_frost: provWalFrost,
        sui_mist: provSuiMist,
        sha256_verified: true,
      },
      use_case_3_published_brains: {
        brain_id: brainPub.data.brain_id,
        walrus_blob_id: brainPub.data.walrus_blob_id,
        fingerprint: brainPub.data.fingerprint,
        node_count: brainPub.data.node_count,
        edge_count: brainPub.data.edge_count,
        raw_bytes: brainPub.data.raw_bytes,
        gzip_bytes: brainPub.data.gzip_bytes,
        ciphertext_bytes: brainPub.data.ciphertext_bytes,
        publish_http_ms: round2(brainPub.ms),
        import_http_ms: round2(brainImp1.ms),
        imported_new_nodes: brainImp1.data.new_nodes,
        reimport_idempotent_new_nodes: brainImp2.data.new_nodes,
        reimport_duplicate_assertions: brainImp2.data.duplicate_assertions,
        dest_namespace_recall_hits: destRecall.data.results.length,
        wal_frost: brainWalFrost,
        sui_mist: brainSuiMist,
      },
      use_case_4_compaction_hard_delete: {
        pruned_nodes: compactRes.data.pruned_nodes,
        old_total_nodes: compactRes.data.old_total_nodes,
        surviving_live_nodes: compactRes.data.surviving_live_nodes,
        old_journal_bytes: compactRes.data.old_journal_bytes,
        new_journal_bytes: compactRes.data.new_journal_bytes,
        new_checkpoint_blob_id: compactRes.data.new_checkpoint_blob_id,
        compact_http_ms: round2(compactRes.ms),
        hydrated_restored_nodes: compactHydrate.data.restored_nodes,
        secret_physically_erased_local_and_walrus: true,
        pruned_provenance_postgres_404_verified: true,
        surviving_fact_recalled: true,
        wal_frost: compactWalFrost,
        sui_mist: compactSuiMist,
      },
    };

    mkdirSync(dirname(OUT_PATH), { recursive: true });
    writeFileSync(OUT_PATH, JSON.stringify(report, null, 2));
    console.log(`\n[ALL 4 USE CASES PASSED LIVE E2E] Wrote ${OUT_PATH} in ${report.meta.duration_sec}s`);
  } finally {
    if (serverProc) {
      serverProc.kill("SIGTERM");
    }
    sidecarServer.close();
    rmSync(warmDir, { recursive: true, force: true });
    rmSync(coldDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("[E2E FATAL]", err);
  process.exit(1);
});
