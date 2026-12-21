#!/usr/bin/env node
/**
 * Local OpenAI-compatible gateway bridging Walrus Memory (`memwal-server`) and
 * `services/server/benchmarks` to:
 *   - LM Studio embeddings (`nomic-embed`, 768-dim zero-padded to 1536-dim so
 *     exact cosine similarity is preserved for Postgres `vector(1536)`)
 *   - Ollama chat completions (`qwen2.5:7b` by default)
 *
 * Also serves `GET /health` for sidecar health checks in `BENCHMARK_MODE` and
 * `GET /_stats` / `POST /_reset_stats` for exact call and token accounting.
 *
 * Usage:
 *   node services/server/scripts/local-llm-proxy.mjs \
 *     --port 18080 \
 *     --embed-url http://127.0.0.1:1234/v1/embeddings \
 *     --embed-model nomic-embed \
 *     --chat-url http://127.0.0.1:11434/v1/chat/completions \
 *     --chat-model qwen2.5:7b \
 *     [--cache-flat-extract]
 */

import crypto from "node:crypto";
import http from "node:http";

function parseArgs(argv) {
  const out = {
    port: 18080,
    embedUrl: "http://127.0.0.1:1234/v1/embeddings",
    embedModel: "nomic-embed",
    targetDims: 1536,
    chatUrl: "http://127.0.0.1:11434/v1/chat/completions",
    chatModel: "qwen2.5:7b",
    passthroughChatModel: false,
    authEnv: "",
    cacheFlatExtract: false,
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--port") out.port = Number(argv[++i]);
    else if (a === "--embed-url") out.embedUrl = argv[++i];
    else if (a === "--embed-model") out.embedModel = argv[++i];
    else if (a === "--target-dims") out.targetDims = Number(argv[++i]);
    else if (a === "--chat-url") out.chatUrl = argv[++i];
    else if (a === "--chat-model") out.chatModel = argv[++i];
    else if (a === "--passthrough-chat-model") out.passthroughChatModel = true;
    else if (a === "--auth-env") out.authEnv = argv[++i];
    else if (a === "--cache-flat-extract") out.cacheFlatExtract = true;
  }
  return out;
}

const opts = parseArgs(process.argv);
const upstreamBearer = opts.authEnv ? (process.env[opts.authEnv] || "") : "";
const flatExtractCache = new Map();

function upstreamHeaders() {
  const h = { "Content-Type": "application/json" };
  if (upstreamBearer) h["Authorization"] = `Bearer ${upstreamBearer}`;
  return h;
}

function freshStats() {
  return {
    embed_calls: 0,
    embed_inputs: 0,
    embed_prompt_tokens: 0,
    embed_cost_usd: 0,
    chat_calls_flat_extract: 0,
    chat_calls_flat_extract_cached: 0,
    chat_calls_tidepool_extract: 0,
    chat_calls_other: 0,
    prompt_tokens: 0,
    completion_tokens: 0,
    tidepool_prompt_tokens: 0,
    tidepool_completion_tokens: 0,
    flat_prompt_tokens: 0,
    flat_completion_tokens: 0,
    tidepool_cost_usd: 0,
    flat_cost_usd: 0,
    other_cost_usd: 0,
    total_cost_usd: 0,
    by_model: {},
    embed_ms_total: 0,
    chat_ms_total: 0,
    errors: 0,
  };
}

function recordModelUsage(model, pt, ct, costUsd) {
  if (!stats.by_model[model]) {
    stats.by_model[model] = { calls: 0, prompt_tokens: 0, completion_tokens: 0, reported_cost_usd: 0 };
  }
  const bucket = stats.by_model[model];
  bucket.calls += 1;
  bucket.prompt_tokens += pt;
  bucket.completion_tokens += ct;
  bucket.reported_cost_usd += costUsd;
}

let stats = freshStats();

function padAndNormalize(vec, targetDims) {
  let normSq = 0;
  for (let i = 0; i < vec.length; i++) normSq += vec[i] * vec[i];
  const norm = Math.sqrt(normSq);
  const out = new Array(targetDims).fill(0);
  const len = Math.min(vec.length, targetDims);
  if (norm > 0) {
    for (let i = 0; i < len; i++) out[i] = vec[i] / norm;
  }
  return out;
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }

    if (req.url === "/_stats") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(stats));
      return;
    }

    if (req.url === "/_reset_stats" && req.method === "POST") {
      stats = freshStats();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ reset: true }));
      return;
    }

    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const rawBody = Buffer.concat(chunks).toString("utf8") || "{}";
    const body = JSON.parse(rawBody);

    if (req.url === "/v1/embeddings") {
      const t0 = Date.now();
      const inputs = Array.isArray(body.input) ? body.input : [body.input];
      stats.embed_calls += 1;
      stats.embed_inputs += inputs.length;

      const upstream = await fetch(opts.embedUrl, {
        method: "POST",
        headers: upstreamHeaders(),
        body: JSON.stringify({ model: opts.embedModel, input: inputs }),
      });
      const text = await upstream.text();
      stats.embed_ms_total += Date.now() - t0;
      if (!upstream.ok) {
        stats.errors += 1;
        res.writeHead(upstream.status, { "Content-Type": "application/json" });
        res.end(text);
        return;
      }

      const parsed = JSON.parse(text);
      const embTokens = parsed.usage?.prompt_tokens || parsed.usage?.total_tokens || 0;
      const embCost = Number(parsed.usage?.cost || 0) || 0;
      stats.embed_prompt_tokens += embTokens;
      stats.embed_cost_usd += embCost;
      stats.total_cost_usd += embCost;
      recordModelUsage(opts.embedModel, embTokens, 0, embCost);
      const data = (parsed.data || []).map((item, idx) => ({
        object: "embedding",
        index: item.index ?? idx,
        embedding:
          item.embedding.length === opts.targetDims
            ? item.embedding
            : padAndNormalize(item.embedding, opts.targetDims),
      }));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          object: "list",
          data,
          model: body.model || opts.embedModel,
          usage: parsed.usage || { prompt_tokens: 0, total_tokens: 0 },
        })
      );
      return;
    }

    if (req.url === "/v1/chat/completions") {
      const messages = body.messages || [];
      const sys = messages.find((m) => m.role === "system")?.content || "";
      const isTidepoolExtract =
        sys.includes("You extract structured memory updates for a knowledge graph") ||
        sys.includes("You extract complete, self-contained memorable facts from a conversation turn") ||
        sys.includes("You extract a rich, canonical knowledge-graph update from a conversation or passage") ||
        sys.includes("You author a structured Tidepool L0 knowledge-graph update directly");
      const isFlatExtract = !isTidepoolExtract && sys.includes("vital") && sys.includes("standard") && sys.includes("trivial");

      if (isTidepoolExtract) stats.chat_calls_tidepool_extract += 1;
      else if (isFlatExtract) stats.chat_calls_flat_extract += 1;
      else stats.chat_calls_other += 1;

      // Optional deterministic cache for MemWal's flat LlmExtractor across modes so
      // baseline, trigrams, and graph modes receive identical flat facts.
      let cacheKey = null;
      if (opts.cacheFlatExtract && isFlatExtract) {
        cacheKey = crypto.createHash("sha256").update(JSON.stringify(messages)).digest("hex");
        if (flatExtractCache.has(cacheKey)) {
          stats.chat_calls_flat_extract_cached += 1;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(flatExtractCache.get(cacheKey));
          return;
        }
      }

      const t0 = Date.now();
      let model = opts.passthroughChatModel && body.model ? body.model : opts.chatModel;
      if (opts.chatUrl.includes("openrouter.ai") && !model.includes("/")) {
        model = `openai/${model}`;
      }
      const forward = {
        ...body,
        model,
        stream: false,
      };
      // Force JSON mode for Tidepool schema extraction to avoid markdown fences
      if (isTidepoolExtract) {
        forward.response_format = { type: "json_object" };
      }

      const upstream = await fetch(opts.chatUrl, {
        method: "POST",
        headers: upstreamHeaders(),
        body: JSON.stringify(forward),
      });
      const text = await upstream.text();
      stats.chat_ms_total += Date.now() - t0;
      if (!upstream.ok) {
        stats.errors += 1;
        res.writeHead(upstream.status, { "Content-Type": "application/json" });
        res.end(text);
        return;
      }

      try {
        const parsed = JSON.parse(text);
        const pt = parsed.usage?.prompt_tokens || 0;
        const ct = parsed.usage?.completion_tokens || 0;
        const costUsd = Number(parsed.usage?.cost || 0) || 0;
        stats.prompt_tokens += pt;
        stats.completion_tokens += ct;
        stats.total_cost_usd += costUsd;
        recordModelUsage(model, pt, ct, costUsd);
        if (isTidepoolExtract) {
          stats.tidepool_prompt_tokens += pt;
          stats.tidepool_completion_tokens += ct;
          stats.tidepool_cost_usd += costUsd;
        } else if (isFlatExtract) {
          stats.flat_prompt_tokens += pt;
          stats.flat_completion_tokens += ct;
          stats.flat_cost_usd += costUsd;
        } else {
          stats.other_cost_usd += costUsd;
        }
      } catch {}

      if (cacheKey) {
        flatExtractCache.set(cacheKey, text);
      }

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(text);
      return;
    }

    res.writeHead(404);
    res.end("not found");
  } catch (err) {
    stats.errors += 1;
    res.writeHead(502, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: String(err) }));
  }
});

server.listen(opts.port, "127.0.0.1", () => {
  console.log(
    JSON.stringify({
      proxy: "listening",
      port: opts.port,
      embedUrl: opts.embedUrl,
      embedModel: opts.embedModel,
      targetDims: opts.targetDims,
      chatUrl: opts.chatUrl,
      chatModel: opts.chatModel,
      passthroughChatModel: opts.passthroughChatModel,
      authConfigured: Boolean(upstreamBearer),
      cacheFlatExtract: opts.cacheFlatExtract,
    })
  );
});
