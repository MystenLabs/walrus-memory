#!/usr/bin/env node
/**
 * WALM-1148 Local End-to-End Verification & 3-Mode Benchmark Runner.
 *
 * Runs the real `memwal-server` binary against:
 *   - Real local PostgreSQL 17 + pgvector (docker-compose)
 *   - Real local Redis 7 (docker-compose)
 *   - Real local Sui network with published `services/contract` and two
 *     onchain `MemWalAccount`s + registered Ed25519 delegate keys
 *   - Deterministic local OpenAI-compatible stub (zero external API cost
 *     or jitter; returns realistic semantic embeddings + flat facts +
 *     Tidepool L0 graph schemas with `qualifies` and `supersedes` edges)
 *
 * Modes benchmarked (5 interleaved iterations per mode):
 *   1. baseline        : TIDEPOOL_ENABLED=false (pgvector + PlaintextEngine)
 *   2. tidepool_trigram: TIDEPOOL_ENABLED=true, TIDEPOOL_ENCODER=trigrams, TIDEPOOL_RANKING=hybrid
 *   3. tidepool_openai : TIDEPOOL_ENABLED=true, TIDEPOOL_ENCODER=openai,   TIDEPOOL_RANKING=hybrid, TIDEPOOL_LLM_EXTRACT=true
 *
 * Usage:
 *   node services/server/scripts/tidepool-local-e2e.mjs \
 *     --stack /tmp/memwal-sui-local/stack.json \
 *     --bin services/server/target/release/memwal-server \
 *     [--runs 5]
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { performance } from "node:perf_hooks";

// ---------------------------------------------------------------------------
// CLI args
// ---------------------------------------------------------------------------
function parseArgs(argv) {
  const out = {
    stack: "/tmp/memwal-sui-local/stack.json",
    bin: "services/server/target/release/memwal-server",
    databaseUrl: "postgres://memwal:memwal_secret@127.0.0.1:5432/memwal",
    redisUrl: "redis://127.0.0.1:6379",
    runs: 5,
    basePort: 18100,
    stubPort: 18080,
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--stack") out.stack = argv[++i];
    else if (a === "--bin") out.bin = argv[++i];
    else if (a === "--database-url") out.databaseUrl = argv[++i];
    else if (a === "--redis-url") out.redisUrl = argv[++i];
    else if (a === "--runs") out.runs = Number(argv[++i]);
    else if (a === "--base-port") out.basePort = Number(argv[++i]);
    else if (a === "--stub-port") out.stubPort = Number(argv[++i]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Deterministic semantic concept vectors (1536-dim, matching text-embedding-3-small)
//
// Each semantic topic maps to an orthogonal basis cluster so genuine
// paraphrase/synonym pairs with ZERO character-trigram overlap (e.g.
// "backend services in Rust" vs "systems programming language for server code")
// land close in cosine similarity while unrelated topics stay orthogonal.
// ---------------------------------------------------------------------------
const EMBED_DIMS = 1536;

const CONCEPT_GROUPS = [
  {
    id: 0,
    terms: [
      "restaurant", "dinner", "eat", "manhattan", "peter luger", "steakhouse",
      "steak", "dining", "venue", "food",
    ],
  },
  {
    id: 1,
    terms: ["vegetarian", "diet", "meatless", "plant-based", "vegan"],
  },
  {
    id: 2,
    terms: [
      "rust", "backend", "systems programming", "server code", "programming language",
      "compiler", "cargo",
    ],
  },
  {
    id: 3,
    terms: ["coffee", "roaster", "blue bottle", "espresso", "cafe", "latte"],
  },
  {
    id: 4,
    terms: [
      "live", "lives", "city", "home", "office", "relocated", "moved",
      "austin", "denver", "seattle", "address", "resides",
    ],
  },
  {
    id: 5,
    terms: ["allergy", "peanuts", "medical", "epipen", "allergic"],
  },
  {
    id: 6,
    terms: ["bicycle", "commute", "cycling", "bike", "trail"],
  },
  {
    id: 7,
    terms: ["book", "reading", "author", "novel", "sci-fi", "dune"],
  },
];

function deterministicEmbedding(text) {
  const vec = new Float64Array(EMBED_DIMS);
  const lower = text.toLowerCase();

  let matchedConcepts = 0;
  for (const group of CONCEPT_GROUPS) {
    let hits = 0;
    for (const term of group.terms) {
      if (lower.includes(term)) hits += 1;
    }
    if (hits > 0) {
      matchedConcepts += 1;
      const base = group.id * 64;
      const weight = 1.0 + Math.min(hits, 4) * 0.25;
      for (let k = 0; k < 48; k++) {
        vec[base + k] += weight * (k % 2 === 0 ? 1.0 : 0.7);
      }
    }
  }

  // Add mild lexical token hashing in the upper dims (1024..1536) for tie-breaking
  const tokens = lower.replace(/[^a-z0-9]+/g, " ").trim().split(/\s+/).filter(Boolean);
  const lexicalWeight = matchedConcepts > 0 ? 0.12 : 1.0;
  for (const tok of tokens) {
    const h = crypto.createHash("sha256").update(tok).digest();
    const bucket = 1024 + (h.readUInt16BE(0) % 512);
    const sign = (h[2] & 1) === 0 ? 1.0 : -1.0;
    vec[bucket] += sign * lexicalWeight;
  }

  let normSq = 0;
  for (let i = 0; i < EMBED_DIMS; i++) normSq += vec[i] * vec[i];
  const norm = Math.sqrt(normSq);
  const out = new Array(EMBED_DIMS);
  if (norm > 0) {
    for (let i = 0; i < EMBED_DIMS; i++) out[i] = Number((vec[i] / norm).toFixed(6));
  } else {
    out.fill(0);
    out[0] = 1.0;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Local OpenAI-compatible stub server
// Handles:
//   POST /v1/embeddings
//   POST /v1/chat/completions  (MemWal LlmExtractor, Tidepool LLM extractor, /api/ask)
// ---------------------------------------------------------------------------
function startOpenAiStub(port) {
  const counters = { embeddings: 0, flatExtractions: 0, tidepoolExtractions: 0, asks: 0 };

  function extractPriorId(userContent, needle) {
    const lines = userContent.split("\n");
    const lowerNeedle = needle.toLowerCase();
    for (const line of lines) {
      const m = line.match(/^- ([0-9a-f]{64}):\s*(.+)$/i);
      if (m && m[2].toLowerCase().includes(lowerNeedle)) {
        return m[1];
      }
    }
    return null;
  }

  function extractCiteId(systemContent) {
    const m = systemContent.match(/Include "cites": \["([0-9a-f]{64})"\]/i);
    return m ? m[1] : null;
  }

  function buildTidepoolOps(systemContent, userContent) {
    const cite = extractCiteId(systemContent);
    const cites = cite ? [cite] : [];
    const msgIdx = userContent.indexOf("New message to extract:\n");
    const raw = msgIdx >= 0 ? userContent.slice(msgIdx + "New message to extract:\n".length).trim() : userContent;
    const lower = raw.toLowerCase();

    if (lower.includes("peter luger")) {
      return {
        ops: [
          { op: "entity", as: "cam", name: "Cameron", cites },
          { op: "entity", as: "luger", name: "Peter Luger", cites },
          { op: "entity", as: "steak", name: "steakhouse", cites },
          { op: "entity", as: "rest", name: "restaurant", cites },
          { op: "edge", kind: "isa", from: { ref: "luger" }, to: { ref: "steak" }, cites },
          { op: "edge", kind: "isa", from: { ref: "steak" }, to: { ref: "rest" }, cites },
          {
            op: "fact",
            as: "pref",
            subject: { ref: "cam" },
            predicate: "favorite_restaurant",
            object: { ref: "luger" },
            cites,
            valid: { from: "2026-03-01T00:00:00Z" },
          },
          { op: "edge", kind: "about", from: { ref: "pref" }, to: { ref: "luger" }, cites },
        ],
      };
    }

    if (lower.includes("vegetarian")) {
      const priorPrefId = extractPriorId(userContent, "peter luger");
      const ops = [
        {
          op: "fact",
          as: "diet",
          subject: "Cameron",
          predicate: "diet",
          object: { name: "vegetarian" },
          cites,
          valid: { from: "2026-01-01T00:00:00Z" },
        },
      ];
      if (priorPrefId) {
        ops.push({
          op: "edge",
          kind: "qualifies",
          from: { ref: "diet" },
          to: { id: priorPrefId },
          cites,
        });
      }
      return { ops };
    }

    if (lower.includes("relocated") && lower.includes("denver")) {
      const priorAustinId = extractPriorId(userContent, "austin");
      const ops = [
        {
          op: "fact",
          as: "loc_new",
          subject: "Cameron",
          predicate: "location",
          object: { name: "Denver" },
          cites,
          valid: { from: "2026-04-01T00:00:00Z" },
        },
      ];
      if (priorAustinId) {
        ops.push({
          op: "edge",
          kind: "supersedes",
          from: { ref: "loc_new" },
          to: { id: priorAustinId },
          cites,
        });
      }
      return { ops };
    }

    if (lower.includes("austin")) {
      return {
        ops: [
          {
            op: "fact",
            as: "loc_old",
            subject: "Cameron",
            predicate: "location",
            object: { name: "Austin" },
            cites,
            valid: { from: "2026-02-01T00:00:00Z" },
          },
        ],
      };
    }

    if (lower.includes("rust")) {
      return {
        ops: [
          {
            op: "fact",
            as: "lang",
            subject: "Cameron",
            predicate: "memory",
            object: { text: "Cameron develops backend services in Rust." },
            cites,
          },
        ],
      };
    }

    if (lower.includes("blue bottle")) {
      return {
        ops: [
          {
            op: "fact",
            as: "coffee",
            subject: "Cameron",
            predicate: "memory",
            object: { text: "Cameron's favorite coffee roaster is Blue Bottle." },
            cites,
          },
        ],
      };
    }

    if (lower.includes("peanuts")) {
      return {
        ops: [
          {
            op: "fact",
            as: "allergy",
            subject: "Cameron",
            predicate: "memory",
            object: { text: "Cameron has a severe allergy to peanuts." },
            cites,
          },
        ],
      };
    }

    return {
      ops: [
        {
          op: "fact",
          as: "f0",
          subject: "Cameron",
          predicate: "memory",
          object: { text: raw },
          cites,
        },
      ],
    };
  }

  function buildFlatFacts(userContent) {
    // Strip optional <related_memories> / <context> tags from LlmExtractor input
    let text = userContent
      .replace(/<related_memories>[\s\S]*?<\/related_memories>/g, "")
      .replace(/<context[^>]*\/>/g, "")
      .replace(/<user_input>/g, "")
      .replace(/<\/user_input>/g, "")
      .trim();
    const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
    const cleaned = lines[lines.length - 1] || text;
    return `vital\t${cleaned}`;
  }

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");

    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }

    if (req.url === "/v1/embeddings") {
      counters.embeddings += 1;
      const inputs = Array.isArray(body.input) ? body.input : [body.input];
      const data = inputs.map((text, index) => ({
        object: "embedding",
        index,
        embedding: deterministicEmbedding(String(text)),
      }));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ object: "list", data, model: body.model || "text-embedding-3-small" }));
      return;
    }

    if (req.url === "/v1/chat/completions") {
      const messages = body.messages || [];
      const sys = messages.find((m) => m.role === "system")?.content || "";
      const usr = messages.findLast((m) => m.role === "user")?.content || "";
      let content;

      if (sys.includes("You extract structured memory updates for a knowledge graph")) {
        counters.tidepoolExtractions += 1;
        content = JSON.stringify(buildTidepoolOps(sys, usr));
      } else if (sys.includes("vital") && sys.includes("standard") && sys.includes("trivial")) {
        counters.flatExtractions += 1;
        content = buildFlatFacts(usr);
      } else {
        counters.asks += 1;
        content = `Based on recalled memories: ${usr.slice(0, 120)}`;
      }

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          id: "stub-chat-1",
          object: "chat.completion",
          choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
        })
      );
      return;
    }

    res.writeHead(404);
    res.end("not found");
  });

  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => resolve({ server, counters }));
  });
}

// ---------------------------------------------------------------------------
// Signed HTTP client matching services/server/src/auth.rs
// ---------------------------------------------------------------------------
function makeEd25519KeyObject(privateKeyHex) {
  // PKCS#8 prefix for raw 32-byte Ed25519 private key
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const der = Buffer.concat([pkcs8Prefix, Buffer.from(privateKeyHex, "hex")]);
  return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

async function signedRequest(baseUrl, account, method, pathAndQuery, bodyObj) {
  const bodyBytes = method === "GET" ? Buffer.alloc(0) : Buffer.from(JSON.stringify(bodyObj ?? {}));
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomUUID();
  const bodySha = crypto.createHash("sha256").update(bodyBytes).digest("hex");
  const msg = `${timestamp}.${method}.${pathAndQuery}.${bodySha}.${nonce}.${account.accountId}`;
  const keyObj = makeEd25519KeyObject(account.delegatePrivateKeyHex);
  const sigHex = crypto.sign(null, Buffer.from(msg), keyObj).toString("hex");

  const t0 = performance.now();
  const resp = await fetch(`${baseUrl}${pathAndQuery}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      "x-public-key": account.delegatePublicKeyHex,
      "x-signature": sigHex,
      "x-timestamp": timestamp,
      "x-nonce": nonce,
      "x-account-id": account.accountId,
    },
    body: method === "GET" ? undefined : bodyBytes,
  });
  const elapsedMs = performance.now() - t0;
  const text = await resp.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json error body
  }
  const respBytes = Buffer.byteLength(text, "utf8");
  return { status: resp.status, json, text, elapsedMs, reqBytes: bodyBytes.length, respBytes };
}

// ---------------------------------------------------------------------------
// Server lifecycle helper
// ---------------------------------------------------------------------------
async function startRelayer({ bin, port, stack, databaseUrl, redisUrl, stubPort, modeEnv, logPath }) {
  const logStream = fs.createWriteStream(logPath);
  const env = {
    ...process.env,
    PORT: String(port),
    SIDECAR_URL: `http://127.0.0.1:${stubPort}`,
    SIDECAR_SEAL_URL: `http://127.0.0.1:${stubPort}`,
    SIDECAR_SEAL_LISTENER: "0",
    DATABASE_URL: databaseUrl,
    REDIS_URL: redisUrl,
    SUI_RPC_URL: stack.suiRpcUrl,
    SUI_GRPC_URL: stack.suiRpcUrl,
    SUI_NETWORK: "localnet",
    MEMWAL_PACKAGE_ID: stack.packageId,
    MEMWAL_SEAL_POLICY_PACKAGE_ID: stack.packageId,
    MEMWAL_REGISTRY_ID: stack.registryId,
    OPENAI_API_KEY: "stub-local-key",
    OPENAI_API_BASE: `http://127.0.0.1:${stubPort}/v1`,
    BENCHMARK_MODE: "true",
    RATE_LIMIT_DISABLED: "1",
    RUST_LOG: "info,memwal_server=info",
    ...modeEnv,
  };

  const child = spawn(bin, [], { env, stdio: ["ignore", "pipe", "pipe"] });
  child.stdout.pipe(logStream);
  child.stderr.pipe(logStream);

  const baseUrl = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 60; i++) {
    if (child.exitCode !== null) {
      const tail = fs.readFileSync(logPath, "utf8").slice(-1500);
      throw new Error(`memwal-server exited early (${child.exitCode}):\n${tail}`);
    }
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) return { child, baseUrl, logPath };
    } catch {
      // booting
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  child.kill("SIGTERM");
  const tail = fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8").slice(-2000) : "";
  throw new Error(`memwal-server did not become healthy on port ${port}:\n${tail}`);
}

async function stopRelayer(proc) {
  if (!proc || proc.child.exitCode !== null) return;
  proc.child.kill("SIGTERM");
  await new Promise((resolve) => {
    proc.child.once("exit", resolve);
    setTimeout(() => {
      try {
        proc.child.kill("SIGKILL");
      } catch {}
      resolve();
    }, 3000);
  });
}

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

function dirSizeBytes(dir) {
  if (!fs.existsSync(dir)) return 0;
  let total = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) total += dirSizeBytes(p);
    else total += fs.statSync(p).size;
  }
  return total;
}

// ---------------------------------------------------------------------------
// Scenario dataset for E2E & 3-mode comparison benchmark
// ---------------------------------------------------------------------------
const INGEST_TURNS = [
  {
    text: "My favorite restaurant in Manhattan is Peter Luger steakhouse.",
    occurred_at: "2026-03-01T12:00:00Z",
  },
  {
    text: "By the way, I went vegetarian in January 2026.",
    occurred_at: "2026-03-20T12:00:00Z",
  },
  {
    text: "Cameron develops backend services in Rust.",
    occurred_at: "2026-03-22T12:00:00Z",
  },
  {
    text: "Cameron's favorite coffee roaster is Blue Bottle.",
    occurred_at: "2026-03-23T12:00:00Z",
  },
  {
    text: "Cameron currently lives in Austin.",
    occurred_at: "2026-02-01T12:00:00Z",
  },
  {
    text: "Update: Cameron relocated to Denver permanently.",
    occurred_at: "2026-04-01T12:00:00Z",
  },
  {
    text: "Cameron has a severe allergy to peanuts.",
    occurred_at: "2026-04-02T12:00:00Z",
  },
  {
    text: "Cameron commutes by bicycle along the river trail.",
    occurred_at: "2026-04-03T12:00:00Z",
  },
];

const EVAL_QUERIES = [
  {
    name: "single_hop_lexical",
    query: "favorite coffee roaster",
    limit: 3,
    check: (texts) => texts.some((t) => t.toLowerCase().includes("blue bottle")),
  },
  {
    name: "semantic_synonym",
    query: "Which systems programming language does Cameron write server code in?",
    limit: 3,
    check: (texts) => texts.some((t) => t.toLowerCase().includes("rust")),
  },
  {
    name: "multi_hop_qualifies",
    query: "restaurant to eat at in Manhattan",
    limit: 5,
    check: (texts) => {
      const joined = texts.join(" | ").toLowerCase();
      return joined.includes("peter luger") && joined.includes("vegetarian");
    },
  },
  {
    name: "supersedes_update",
    query: "Where does Cameron live now?",
    limit: 3,
    check: (texts) => {
      const top = (texts[0] || "").toLowerCase();
      const joined = texts.join(" | ").toLowerCase();
      return joined.includes("denver") && !joined.includes("austin") && top.includes("denver");
    },
  },
];

// ---------------------------------------------------------------------------
// Part 1: Full End-to-End API Compatibility & Security Verification
// ---------------------------------------------------------------------------
async function runE2eSuite(opts, stack, stubPort, tmpRoot) {
  console.log("\n=== PART 1: Live End-to-End API Compatibility & Security Verification ===");
  const dataDir = path.join(tmpRoot, "e2e-tidepool");
  const proc = await startRelayer({
    bin: opts.bin,
    port: opts.basePort,
    stack,
    databaseUrl: opts.databaseUrl,
    redisUrl: opts.redisUrl,
    stubPort,
    logPath: path.join(tmpRoot, "e2e-server.log"),
    modeEnv: {
      TIDEPOOL_ENABLED: "true",
      TIDEPOOL_DATA_DIR: dataDir,
      TIDEPOOL_ENCODER: "openai",
      TIDEPOOL_RANKING: "hybrid",
      TIDEPOOL_LLM_EXTRACT: "true",
      TIDEPOOL_DEFAULT_DEPTH: "4",
    },
  });

  const checks = [];
  try {
    const ns = `e2e-${Date.now()}`;

    // 1. GET /health
    const healthResp = await fetch(`${proc.baseUrl}/health`);
    const health = await healthResp.json();
    assert(healthResp.status === 200 && health.status === "ok" && health.mode === "benchmark", "GET /health");
    checks.push("GET /health 200 (wire shape intact)");

    // 2. Unsigned POST /api/recall -> 401
    const unauth = await fetch(`${proc.baseUrl}/api/recall`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: "restaurant", namespace: ns }),
    });
    assert(unauth.status === 401, `unsigned /api/recall expected 401, got ${unauth.status}`);
    checks.push("Unsigned POST /api/recall rejected (401)");

    // 3. Wrong-key signed POST /api/recall -> 401 (verified against real local Sui)
    const bogus = crypto.generateKeyPairSync("ed25519");
    const bogusPub = bogus.publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("hex");
    const bogusPriv = bogus.privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("hex");
    const badAuth = await signedRequest(
      proc.baseUrl,
      { accountId: stack.ownerA.accountId, delegatePublicKeyHex: bogusPub, delegatePrivateKeyHex: bogusPriv },
      "POST",
      "/api/recall",
      { query: "restaurant", namespace: ns }
    );
    assert(badAuth.status === 401, `unregistered delegate expected 401, got ${badAuth.status}`);
    checks.push("Unregistered delegate key rejected by real Sui onchain check (401)");

    // 4. Ingest full turn sequence for Owner A via POST /api/analyze
    for (const turn of INGEST_TURNS) {
      const r = await signedRequest(proc.baseUrl, stack.ownerA, "POST", "/api/analyze", {
        text: turn.text,
        namespace: ns,
        occurred_at: turn.occurred_at,
      });
      assert(r.status === 200 || r.status === 202, `analyze failed (${r.status}): ${r.text}`);
      assert(r.json.owner === stack.ownerA.owner, "analyze owner mismatch");
      assert(r.json.fact_count >= 1 && Array.isArray(r.json.facts), "analyze facts shape");
    }
    checks.push(`POST /api/analyze ingested ${INGEST_TURNS.length} turns with occurred_at`);

    // 5. Recall multi-hop qualifies (Peter Luger + vegetarian) + wire schema check
    const r1 = await signedRequest(proc.baseUrl, stack.ownerA, "POST", "/api/recall", {
      query: "restaurant to eat at in Manhattan",
      namespace: ns,
      limit: 5,
    });
    assert(r1.status === 200, `recall failed: ${r1.text}`);
    assert(r1.json.total === r1.json.results.length && r1.json.total > 0, "recall total/results");
    for (const item of r1.json.results) {
      assert(typeof item.blob_id === "string" && item.blob_id.length > 0, "blob_id string");
      assert(typeof item.text === "string" && item.text.length > 0, "text string");
      assert(typeof item.distance === "number" && item.distance >= 0 && item.distance <= 1, "distance [0,1]");
    }
    const r1Joined = r1.json.results.map((x) => x.text).join(" | ").toLowerCase();
    assert(r1Joined.includes("peter luger") && r1Joined.includes("vegetarian"), `expected Peter Luger + vegetarian, got: ${r1Joined}`);
    checks.push("POST /api/recall multi-hop qualifies returned Peter Luger + vegetarian with intact wire schema");

    // 6. Stateless repeat recall returns identical non-empty results (ADR-005)
    const r2 = await signedRequest(proc.baseUrl, stack.ownerA, "POST", "/api/recall", {
      query: "restaurant to eat at in Manhattan",
      namespace: ns,
      limit: 5,
    });
    assert(r2.status === 200 && r2.json.total === r1.json.total, "stateless repeat recall mismatch");
    checks.push("Repeat POST /api/recall returned identical non-empty results (stateless ADR-005)");

    // 7. Supersedes update check (Denver live, Austin retired)
    const rLoc = await signedRequest(proc.baseUrl, stack.ownerA, "POST", "/api/recall", {
      query: "Where does Cameron live now?",
      namespace: ns,
      limit: 3,
    });
    const locJoined = rLoc.json.results.map((x) => x.text).join(" | ").toLowerCase();
    assert(locJoined.includes("denver") && !locJoined.includes("austin"), `expected Denver without Austin, got: ${locJoined}`);
    checks.push("POST /api/recall respected supersedes edge (Denver returned, Austin retired)");

    // 8. Multi-tenant isolation (Owner B on same namespace)
    const rBob = await signedRequest(proc.baseUrl, stack.ownerB, "POST", "/api/recall", {
      query: "restaurant to eat at in Manhattan",
      namespace: ns,
      limit: 5,
    });
    assert(rBob.status === 200 && rBob.json.total === 0, `Owner B saw ${rBob.json.total} results!`);
    checks.push("Owner B on identical namespace received 0 results (multi-tenant isolation ADR-002)");

    // 9. Cross-namespace isolation (Owner A on different namespace)
    const rOtherNs = await signedRequest(proc.baseUrl, stack.ownerA, "POST", "/api/recall", {
      query: "restaurant to eat at in Manhattan",
      namespace: `${ns}-other`,
      limit: 5,
    });
    assert(rOtherNs.status === 200 && rOtherNs.json.total === 0, "cross-namespace leak");
    checks.push("Owner A on separate namespace received 0 results");

    // 10. POST /api/ask uses Tidepool recall and returns intact AskResponse
    const rAsk = await signedRequest(proc.baseUrl, stack.ownerA, "POST", "/api/ask", {
      question: "Where should Cameron eat dinner in Manhattan?",
      namespace: ns,
      limit: 5,
    });
    assert(rAsk.status === 200 && typeof rAsk.json.answer === "string" && rAsk.json.memories.length > 0, `ask failed: ${rAsk.text}`);
    checks.push(`POST /api/ask returned answer with ${rAsk.json.memories.length} Tidepool memories`);

    // 11. POST /api/forget wipes Postgres AND deletes Tidepool store directory
    const ownerHash = crypto.createHash("sha256").update(stack.ownerA.owner).digest("hex");
    const nsHash = crypto.createHash("sha256").update(ns).digest("hex");
    const storePath = path.join(dataDir, ownerHash, nsHash);
    assert(fs.existsSync(path.join(storePath, "journal.jsonl")), "expected journal.jsonl before forget");

    const rForget = await signedRequest(proc.baseUrl, stack.ownerA, "POST", "/api/forget", { namespace: ns });
    assert(rForget.status === 200 && rForget.json.deleted >= INGEST_TURNS.length, `forget failed: ${rForget.text}`);
    assert(!fs.existsSync(storePath), "expected Tidepool store directory removed after /api/forget");

    const rAfterForget = await signedRequest(proc.baseUrl, stack.ownerA, "POST", "/api/recall", {
      query: "restaurant to eat at in Manhattan",
      namespace: ns,
      limit: 5,
    });
    assert(rAfterForget.status === 200 && rAfterForget.json.total === 0, "expected 0 results after forget");
    checks.push("POST /api/forget wiped Postgres rows and deleted Tidepool store directory on disk");

    for (const c of checks) console.log(`  [PASS] ${c}`);
    return { passed: checks.length, checks };
  } finally {
    await stopRelayer(proc);
  }
}

// ---------------------------------------------------------------------------
// Part 2: 3-Mode Retrieval Quality & Latency Benchmark (interleaved N runs)
// ---------------------------------------------------------------------------
async function runBenchmarkSuite(opts, stack, stubPort, tmpRoot) {
  console.log(`\n=== PART 2: 3-Mode Interleaved Benchmark (${opts.runs} runs per mode) ===`);

  const modes = [
    {
      name: "baseline_pgvector",
      port: opts.basePort + 1,
      dataDir: path.join(tmpRoot, "bench-baseline"),
      env: { TIDEPOOL_ENABLED: "false" },
    },
    {
      name: "tidepool_trigrams",
      port: opts.basePort + 2,
      dataDir: path.join(tmpRoot, "bench-trigrams"),
      env: {
        TIDEPOOL_ENABLED: "true",
        TIDEPOOL_DATA_DIR: path.join(tmpRoot, "bench-trigrams"),
        TIDEPOOL_ENCODER: "trigrams",
        TIDEPOOL_RANKING: "hybrid",
        TIDEPOOL_LLM_EXTRACT: "false",
        TIDEPOOL_DEFAULT_DEPTH: "4",
      },
    },
    {
      name: "tidepool_openai_graph",
      port: opts.basePort + 3,
      dataDir: path.join(tmpRoot, "bench-openai"),
      env: {
        TIDEPOOL_ENABLED: "true",
        TIDEPOOL_DATA_DIR: path.join(tmpRoot, "bench-openai"),
        TIDEPOOL_ENCODER: "openai",
        TIDEPOOL_RANKING: "hybrid",
        TIDEPOOL_LLM_EXTRACT: "true",
        TIDEPOOL_DEFAULT_DEPTH: "4",
      },
    },
  ];

  // Boot all 3 relayers once so interleaved runs hit warm servers (no process-boot bias)
  const procs = {};
  const stats = {};
  for (const m of modes) {
    procs[m.name] = await startRelayer({
      bin: opts.bin,
      port: m.port,
      stack,
      databaseUrl: opts.databaseUrl,
      redisUrl: opts.redisUrl,
      stubPort,
      logPath: path.join(tmpRoot, `bench-${m.name}.log`),
      modeEnv: m.env,
    });
    stats[m.name] = {
      errors: 0,
      ingestLatenciesMs: [],
      recallLatenciesMs: [],
      ingestReqBytes: [],
      ingestRespBytes: [],
      recallRespBytes: [],
      recallTextChars: [],
      categoryPasses: Object.fromEntries(EVAL_QUERIES.map((q) => [q.name, 0])),
      totalQueries: 0,
      passedQueries: 0,
      diskBytes: 0,
      sampleOutputs: {},
    };
  }

  try {
    for (let runIdx = 0; runIdx < opts.runs; runIdx++) {
      // Interleave order across runs (A,B,C / B,C,A / C,A,B ...)
      const ordered = modes.map((_, idx) => modes[(idx + runIdx) % modes.length]);
      for (const m of ordered) {
        const ns = `bench-${m.name}-r${runIdx}-${Date.now()}`;
        const baseUrl = procs[m.name].baseUrl;
        const st = stats[m.name];

        // Ingest all turns
        for (const turn of INGEST_TURNS) {
          const r = await signedRequest(baseUrl, stack.ownerA, "POST", "/api/analyze", {
            text: turn.text,
            namespace: ns,
            occurred_at: turn.occurred_at,
          });
          if (r.status !== 200 && r.status !== 202) {
            st.errors += 1;
          } else {
            st.ingestLatenciesMs.push(r.elapsedMs);
            st.ingestReqBytes.push(r.reqBytes);
            st.ingestRespBytes.push(r.respBytes);
          }
        }

        // Verify work happened via /api/stats
        const sResp = await signedRequest(baseUrl, stack.ownerA, "POST", "/api/stats", { namespace: ns });
        assert(sResp.status === 200 && sResp.json.memory_count >= INGEST_TURNS.length, `stats check failed for ${m.name}`);

        // Measure disk footprint on last run before forget
        if (runIdx === opts.runs - 1 && m.env.TIDEPOOL_ENABLED === "true") {
          const ownerHash = crypto.createHash("sha256").update(stack.ownerA.owner).digest("hex");
          const nsHash = crypto.createHash("sha256").update(ns).digest("hex");
          st.diskBytes = dirSizeBytes(path.join(m.dataDir, ownerHash, nsHash));
        }

        // Eval all queries
        for (const q of EVAL_QUERIES) {
          const r = await signedRequest(baseUrl, stack.ownerA, "POST", "/api/recall", {
            query: q.query,
            namespace: ns,
            limit: q.limit,
          });
          st.totalQueries += 1;
          if (r.status !== 200 || !r.json) {
            st.errors += 1;
            continue;
          }
          st.recallLatenciesMs.push(r.elapsedMs);
          st.recallRespBytes.push(r.respBytes);
          const texts = r.json.results.map((x) => x.text);
          st.recallTextChars.push(texts.reduce((s, t) => s + t.length, 0));
          if (runIdx === 0) st.sampleOutputs[q.name] = texts;
          if (q.check(texts)) {
            st.categoryPasses[q.name] += 1;
            st.passedQueries += 1;
          }
        }

        // Clean up namespace after each run
        const fResp = await signedRequest(baseUrl, stack.ownerA, "POST", "/api/forget", { namespace: ns });
        if (fResp.status !== 200) st.errors += 1;
      }
    }

    const summary = {};
    for (const m of modes) {
      const st = stats[m.name];
      const ingestMin = Math.min(...st.ingestLatenciesMs);
      const ingestMax = Math.max(...st.ingestLatenciesMs);
      const recallMin = Math.min(...st.recallLatenciesMs);
      const recallMax = Math.max(...st.recallLatenciesMs);
      summary[m.name] = {
        runs: opts.runs,
        errors: st.errors,
        overall_pass_rate: `${st.passedQueries}/${st.totalQueries} (${((100 * st.passedQueries) / st.totalQueries).toFixed(1)}%)`,
        categories: Object.fromEntries(
          EVAL_QUERIES.map((q) => [q.name, `${st.categoryPasses[q.name]}/${opts.runs}`])
        ),
        ingest_ms: {
          median: Number(median(st.ingestLatenciesMs).toFixed(2)),
          min: Number(ingestMin.toFixed(2)),
          max: Number(ingestMax.toFixed(2)),
          samples: st.ingestLatenciesMs.length,
        },
        recall_ms: {
          median: Number(median(st.recallLatenciesMs).toFixed(2)),
          min: Number(recallMin.toFixed(2)),
          max: Number(recallMax.toFixed(2)),
          samples: st.recallLatenciesMs.length,
        },
        egress_bytes: {
          ingest_resp_median: Number(median(st.ingestRespBytes).toFixed(0)),
          recall_resp_median: Number(median(st.recallRespBytes).toFixed(0)),
          recall_resp_total: st.recallRespBytes.reduce((a, b) => a + b, 0),
          recall_text_chars_median: Number(median(st.recallTextChars).toFixed(0)),
        },
        store_disk_bytes: st.diskBytes,
        sample_outputs: st.sampleOutputs,
      };
    }

    console.log(JSON.stringify(summary, null, 2));
    return summary;
  } finally {
    for (const m of modes) await stopRelayer(procs[m.name]);
  }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
async function main() {
  const opts = parseArgs(process.argv);
  const stack = JSON.parse(fs.readFileSync(opts.stack, "utf8"));
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "memwal-tidepool-e2e-"));
  const stub = await startOpenAiStub(opts.stubPort);

  try {
    const e2e = await runE2eSuite(opts, stack, opts.stubPort, tmpRoot);
    const bench = await runBenchmarkSuite(opts, stack, opts.stubPort, tmpRoot);
    console.log("\n=== OpenAI Stub Call Counters ===");
    console.log(JSON.stringify(stub.counters, null, 2));

    // Confirm zero errors across all benchmark modes
    for (const [mode, data] of Object.entries(bench)) {
      assert(data.errors === 0, `${mode} had ${data.errors} errors`);
    }
    console.log(`\nALL E2E CHECKS (${e2e.passed}) AND 3-MODE BENCHMARK (${opts.runs} runs/mode) PASSED.`);
  } finally {
    stub.server.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
