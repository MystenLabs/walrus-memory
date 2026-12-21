#!/usr/bin/env python3
"""
WALM-1148 Fresh-Slate Multi-Benchmark, Multi-Model Tidepool Evaluation Runner (v2).

Runs a clean, fresh-slate matrix across 4 competitor benchmarks:
  1. LoCoMo       (58 turns, 20 QA — mem0, Supermemory, Zep, Cognee)
  2. LongMemEval  (144 turns, 12 QA across all 6 categories — Zep, Supermemory, mem0)
  3. ConvoMem     (12 cases / ~120 turns, 12 QA across all 6 categories — Supermemory MemoryBench)
  4. HotpotQA     (12 multi-hop cases / 120 paragraphs, 12 QA — Cognee, GraphRAG)

Tests 14 combinations (S01..S14):
  - Fresh baselines: PG pgvector cosine, Tidepool trigrams default, Tidepool openai flat tuned
  - Schema authorship & pipeline ablations on gpt-4o-mini (unified vs rich_graph vs raw_l0, hybrid vs dense)
  - Cross-model sweep on rich_graph across 6 model families ($0.09/M to $1.00/M input)

Key guarantees:
  - Strict zero-fallback (`TIDEPOOL_ALLOW_FALLBACK=false`) + bounded diagnostic retry (`TIDEPOOL_EXTRACT_RETRIES=2`)
    on every graph combo (S04..S14), with Pi-partial dangerous-op filtering (blocks declare_kind,
    declare_floor, blob, same_as, and unverified supersedes targets).
  - Full ranking + extraction + response pipeline configs logged per combo and globally.
  - Exact USD `$` cost accounting from OpenRouter's live `usage.cost` + live `/api/v1/models` rates.
  - Full-run `admit`/`link` error counts, retry counts, failed-turn drops, and edge-kind histograms.

Requires `OPENROUTER_API_KEY` in the process environment (never written to disk).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

import httpx

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

from core.client import MemWalClient
from core.judge import LLMJudge
from core.metrics import compute_mrr, compute_ndcg, compute_recall_at_k
from core.types import Evidence, Query
from run_tidepool_local_eval import (
    compute_token_f1,
    dir_size_bytes,
    load_slice,
    start_relayer,
    stop_relayer,
)

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


@dataclass
class SimpleConv:
    conversation_id: str
    triples: list[tuple[str, str, str | None]]  # (label, text, occurred_at)


class PrebuiltAdapter:
    def build_ingest_text(self, conv: SimpleConv):
        return conv.triples


def load_convomem_slice() -> tuple[PrebuiltAdapter, list[SimpleConv], list[Query]]:
    path = ROOT / "datasets" / "convomem" / "convomem_slice.json"
    raw = json.loads(path.read_text())
    convs: list[SimpleConv] = []
    queries: list[Query] = []
    for idx, case in enumerate(raw):
        cat = case["_category"]
        cid = f"cm-{idx:02d}-{cat[:12]}"
        ev_item = case["evidenceItems"][0]
        ev_texts = [e.get("text", "").strip() for e in ev_item.get("message_evidences", []) if e.get("text")]

        triples: list[tuple[str, str, str | None]] = []
        matching_sids: list[str] = []
        chunk_idx = 0
        # Chunk within each conversation (8 messages = 4 user/assistant exchanges per turn)
        # so multi-session temporal ordering is preserved without mixing sessions.
        for conv_obj in case["conversations"]:
            msgs = conv_obj.get("messages", [])
            for start in range(0, len(msgs), 8):
                chunk = msgs[start : start + 8]
                lines = []
                for m in chunk:
                    spk = m.get("speaker", "user")
                    txt = m.get("text", "").strip()
                    if txt:
                        lines.append(f"{spk}: {txt}")
                body = "\n".join(lines).strip()
                if not body:
                    continue
                sid = f"c-{chunk_idx:03d}"
                chunk_idx += 1
                triples.append((f"{cid}/{sid}", body, None))
                if any(ev_t and ev_t[:60] in body for ev_t in ev_texts):
                    matching_sids.append(sid)

        convs.append(SimpleConv(conversation_id=cid, triples=triples))
        queries.append(
            Query(
                query_id=f"{cid}-q0",
                conversation_id=cid,
                question=ev_item["question"],
                category=cat,
                ground_truth_answer=ev_item["answer"],
                evidence=[Evidence(kind="session", value=s) for s in matching_sids],
            )
        )
    return PrebuiltAdapter(), convs, queries


def load_hotpotqa_slice() -> tuple[PrebuiltAdapter, list[SimpleConv], list[Query]]:
    path = ROOT / "datasets" / "hotpotqa" / "hotpotqa_slice.json"
    raw = json.loads(path.read_text())
    convs: list[SimpleConv] = []
    queries: list[Query] = []
    for idx, case in enumerate(raw):
        cid = f"hp-{idx:02d}-{case['id'][:8]}"
        supp_titles = set(case.get("supporting_titles", []))
        triples: list[tuple[str, str, str | None]] = []
        matching_sids: list[str] = []
        for p_idx, para in enumerate(case["paragraphs"]):
            title = para["title"].strip()
            text = para["text"].strip()
            sid = f"p-{p_idx:02d}"
            triples.append((f"{cid}/{sid}", f"{title}: {text}", None))
            if title in supp_titles:
                matching_sids.append(sid)
        convs.append(SimpleConv(conversation_id=cid, triples=triples))
        queries.append(
            Query(
                query_id=case["id"],
                conversation_id=cid,
                question=case["question"],
                category=case["type"],  # bridge | comparison
                ground_truth_answer=case["answer"],
                evidence=[Evidence(kind="session", value=s) for s in matching_sids],
            )
        )
    return PrebuiltAdapter(), convs, queries


def make_graph_combo(
    cid: str,
    desc: str,
    extract_mode: str,
    model: str,
    ranking: str = "hybrid",
    seeds: int = 10,
    depth: int = 2,
    budget: int = 2048,
) -> dict:
    return {
        "id": cid,
        "desc": desc,
        "backend": "tidepool",
        "ops_policy": "pi_partial_block_dangerous (blocks declare_kind, declare_floor, blob, same_as, unverified supersedes)",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "openai",
            "TIDEPOOL_RANKING": ranking,
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "true",
            "TIDEPOOL_EXTRACT_MODE": extract_mode,
            "TIDEPOOL_EXTRACT_MODEL": model,
            "TIDEPOOL_ALLOW_FALLBACK": "false",
            "TIDEPOOL_EXTRACT_RETRIES": "2",
            "TIDEPOOL_DEFAULT_SEEDS": str(seeds),
            "TIDEPOOL_DEFAULT_DEPTH": str(depth),
            "TIDEPOOL_DEFAULT_BUDGET": str(budget),
        },
    }


COMBOS: list[dict] = [
    {
        "id": "S01_baseline_pgvector",
        "desc": "Fresh Walrus Memory baseline: pgvector cosine + flat extract.v7 (gpt-4o-mini)",
        "backend": "pgvector",
        "ops_policy": "n/a (pgvector flat)",
        "env": {
            "TIDEPOOL_ENABLED": "false",
        },
    },
    {
        "id": "S02_trigrams_default",
        "desc": "Tidepool trigrams + flat extract.v7 (seeds=3, depth=4, budget=512, hybrid)",
        "backend": "tidepool",
        "ops_policy": "flat_facts_only",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "trigrams",
            "TIDEPOOL_RANKING": "hybrid",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "false",
            "TIDEPOOL_DEFAULT_SEEDS": "3",
            "TIDEPOOL_DEFAULT_DEPTH": "4",
            "TIDEPOOL_DEFAULT_BUDGET": "512",
        },
    },
    {
        "id": "S03_openai_flat_tuned",
        "desc": "Tidepool openai + flat extract.v7 (seeds=10, depth=2, budget=2048, hybrid)",
        "backend": "tidepool",
        "ops_policy": "flat_facts_only",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "openai",
            "TIDEPOOL_RANKING": "hybrid",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "false",
            "TIDEPOOL_DEFAULT_SEEDS": "10",
            "TIDEPOOL_DEFAULT_DEPTH": "2",
            "TIDEPOOL_DEFAULT_BUDGET": "2048",
        },
    },
    make_graph_combo(
        "S04_unified_gpt4omini_hybrid",
        "Unified 1-pass (gpt-4o-mini, 0 fallback, 2 retries, 10/2/2048/hybrid)",
        "unified",
        "openai/gpt-4o-mini",
    ),
    make_graph_combo(
        "S05_rich_graph_gpt4omini_hybrid",
        "Rich graph 1-pass (gpt-4o-mini, 12 safe edges + guarded supersedes, 0 fallback, 2 retries, hybrid)",
        "rich_graph",
        "openai/gpt-4o-mini",
    ),
    make_graph_combo(
        "S06_raw_l0_gpt4omini_hybrid",
        "Raw L0 direct schema (gpt-4o-mini, Pi-partial dangerous-op guard, 0 fallback, 2 retries, hybrid)",
        "raw_l0",
        "openai/gpt-4o-mini",
    ),
    make_graph_combo(
        "S07_rich_graph_gpt4omini_dense",
        "Ranking ablation: Rich graph (gpt-4o-mini, 0 fallback, 2 retries, dense-only)",
        "rich_graph",
        "openai/gpt-4o-mini",
        ranking="dense",
    ),
    make_graph_combo(
        "S08_rich_graph_qwen3_235b",
        "Rich graph: Qwen3 235B A22B ($0.09/$0.55, 0 fallback, 2 retries, hybrid)",
        "rich_graph",
        "qwen/qwen3-235b-a22b-2507",
    ),
    make_graph_combo(
        "S09_rich_graph_gpt41_nano",
        "Rich graph: OpenAI GPT-4.1 Nano ($0.10/$0.40, 0 fallback, 2 retries, hybrid)",
        "rich_graph",
        "openai/gpt-4.1-nano",
    ),
    make_graph_combo(
        "S10_rich_graph_gemini25_lite",
        "Rich graph: Google Gemini 2.5 Flash Lite ($0.10/$0.40, 0 fallback, 2 retries, hybrid)",
        "rich_graph",
        "google/gemini-2.5-flash-lite",
    ),
    make_graph_combo(
        "S11_rich_graph_deepseek_v32",
        "Rich graph: DeepSeek V3.2 ($0.26/$0.38, 0 fallback, 2 retries, hybrid)",
        "rich_graph",
        "deepseek/deepseek-v3.2",
    ),
    make_graph_combo(
        "S12_rich_graph_gpt41_mini",
        "Rich graph: OpenAI GPT-4.1 Mini ($0.40/$1.60, 0 fallback, 2 retries, hybrid)",
        "rich_graph",
        "openai/gpt-4.1-mini",
    ),
    make_graph_combo(
        "S13_rich_graph_gemini3_flash",
        "Rich graph: Google Gemini 3 Flash Preview ($0.50/$3.00, 0 fallback, 2 retries, hybrid)",
        "rich_graph",
        "google/gemini-3-flash-preview",
    ),
    make_graph_combo(
        "S14_rich_graph_claude_haiku45",
        "Rich graph: Anthropic Claude Haiku 4.5 ($1.00/$5.00, 0 fallback, 2 retries, hybrid)",
        "rich_graph",
        "anthropic/claude-haiku-4.5",
    ),
]


def fetch_openrouter_pricing() -> dict[str, dict[str, float]]:
    """Fetch live USD per-1M-token pricing from OpenRouter's public /api/v1/models endpoint."""
    out: dict[str, dict[str, float]] = {
        "openai/text-embedding-3-small": {"prompt_per_1m": 0.02, "completion_per_1m": 0.0},
    }
    try:
        with urllib.request.urlopen("https://openrouter.ai/api/v1/models", timeout=20) as resp:
            data = json.loads(resp.read().decode()).get("data", [])
        for m in data:
            mid = m.get("id", "")
            p = m.get("pricing") or {}
            pin = float(p.get("prompt") or 0.0) * 1e6
            pout = float(p.get("completion") or 0.0) * 1e6
            out[mid] = {"prompt_per_1m": round(pin, 4), "completion_per_1m": round(pout, 4)}
    except Exception as e:
        print(f"[warn] failed to fetch live OpenRouter pricing: {e}", flush=True)
    return out


def compute_cost_summary(proxy_stats: dict, pricing: dict[str, dict[str, float]]) -> dict:
    """Compute both OpenRouter-reported USD cost and rate-table-computed USD cost."""
    reported_total = float(proxy_stats.get("total_cost_usd", 0.0) or 0.0)
    reported_tp = float(proxy_stats.get("tidepool_cost_usd", 0.0) or 0.0)
    reported_flat = float(proxy_stats.get("flat_cost_usd", 0.0) or 0.0)
    reported_embed = float(proxy_stats.get("embed_cost_usd", 0.0) or 0.0)
    reported_other = float(proxy_stats.get("other_cost_usd", 0.0) or 0.0)

    computed_total = 0.0
    by_model_out = {}
    for mid, b in (proxy_stats.get("by_model") or {}).items():
        pt = int(b.get("prompt_tokens", 0) or 0)
        ct = int(b.get("completion_tokens", 0) or 0)
        rep = float(b.get("reported_cost_usd", 0.0) or 0.0)
        rate = pricing.get(mid, {"prompt_per_1m": 0.0, "completion_per_1m": 0.0})
        comp = (pt * rate["prompt_per_1m"] + ct * rate["completion_per_1m"]) / 1e6
        computed_total += comp
        by_model_out[mid] = {
            "calls": int(b.get("calls", 0) or 0),
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "reported_cost_usd": round(rep, 6),
            "computed_cost_usd": round(comp, 6),
            "rate_usd_per_1m": rate,
        }
    effective_total = reported_total if reported_total > 0 else computed_total
    return {
        "effective_usd": round(effective_total, 6),
        "reported_total_usd": round(reported_total, 6),
        "computed_total_usd": round(computed_total, 6),
        "tidepool_llm_usd": round(reported_tp, 6),
        "flat_llm_usd": round(reported_flat, 6),
        "embed_usd": round(reported_embed, 6),
        "other_llm_usd": round(reported_other, 6),
        "by_model": by_model_out,
    }


def parse_rich_log_metrics(log_path: Path) -> dict:
    """Parse complete per-run Tidepool diagnostics, retries, drops, and edge histograms."""
    text = ANSI_RE.sub("", log_path.read_text(errors="replace")) if log_path.exists() else ""
    ingests = 0
    used_fallback = 0
    cache_misses_total = 0
    non_empty_diag = 0
    admit_or_link_errors = 0
    retries_total = 0
    turns_with_retry = 0
    failed_no_fallback = 0
    edges_total = 0
    edge_kinds_hist: Counter[str] = Counter()
    sample_diags: list[str] = []
    sample_failures: list[str] = []

    for line in text.splitlines():
        if "tidepool ingest_analyzed (benchmark mode) complete" in line:
            ingests += 1
            if "used_fallback=true" in line:
                used_fallback += 1
            m_miss = re.search(r"encoder_cache_misses=(\d+)", line)
            if m_miss:
                cache_misses_total += int(m_miss.group(1))
            m_ret = re.search(r"retries_used=(\d+)", line)
            if m_ret:
                r = int(m_ret.group(1))
                retries_total += r
                if r > 0:
                    turns_with_retry += 1
            m_ec = re.search(r"edge_count=(\d+)", line)
            if m_ec:
                edges_total += int(m_ec.group(1))
            m_ek = re.search(r"edge_kinds=\[([^\]]*)\]", line)
            if m_ek and m_ek.group(1).strip():
                for raw_k in m_ek.group(1).split(","):
                    k = raw_k.strip().strip('"').strip("'")
                    if k:
                        edge_kinds_hist[k] += 1
            m_diag = re.search(r"diagnostics=\[(.*)\]\s*$", line)
            if m_diag and m_diag.group(1).strip():
                diag_body = m_diag.group(1).strip()
                non_empty_diag += 1
                if "error [admit]" in diag_body or "error [link]" in diag_body:
                    admit_or_link_errors += 1
                if len(sample_diags) < 5:
                    sample_diags.append(diag_body[:300])
        elif "no fallback (TIDEPOOL_ALLOW_FALLBACK=false)" in line or "falling back to Walrus LlmExtractor" in line:
            if "no fallback" in line:
                failed_no_fallback += 1
            if len(sample_failures) < 5:
                m_err = re.search(r"error=(.+?)\s+owner=", line)
                sample_failures.append((m_err.group(1) if m_err else line[-240:])[:260])

    return {
        "tidepool_ingests": ingests,
        "used_fallback_count": used_fallback,
        "used_fallback_rate_pct": round((used_fallback / ingests * 100.0) if ingests else 0.0, 2),
        "failed_no_fallback_turns": failed_no_fallback,
        "retries_total": retries_total,
        "turns_with_retry": turns_with_retry,
        "edges_emitted_total": edges_total,
        "edge_kinds_histogram": dict(edge_kinds_hist),
        "encoder_cache_misses_total": cache_misses_total,
        "non_empty_diagnostics_count": non_empty_diag,
        "admit_or_link_error_count": admit_or_link_errors,
        "sample_diagnostics": sample_diags,
        "sample_failures": sample_failures,
    }


def start_proxy(port: int, log_path: Path):
    proxy_script = str(ROOT.parent / "scripts" / "local-llm-proxy.mjs")
    log_f = open(log_path, "w")
    proc = subprocess.Popen(
        [
            "node",
            proxy_script,
            "--port",
            str(port),
            "--embed-url",
            "https://openrouter.ai/api/v1/embeddings",
            "--embed-model",
            "openai/text-embedding-3-small",
            "--target-dims",
            "1536",
            "--chat-url",
            "https://openrouter.ai/api/v1/chat/completions",
            "--chat-model",
            "openai/gpt-4o-mini",
            "--passthrough-chat-model",
            "--auth-env",
            "OPENROUTER_API_KEY",
        ],
        env=os.environ.copy(),
        stdout=log_f,
        stderr=subprocess.STDOUT,
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(40):
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError(f"proxy exited ({proc.returncode}): {log_path.read_text()[-500:]}")
        try:
            r = httpx.get(f"{url}/health", timeout=2.0)
            if r.status_code == 200:
                return proc, log_f, url
        except Exception:
            pass
        time.sleep(0.15)
    proc.terminate()
    log_f.close()
    raise RuntimeError(f"proxy failed to start on {port}")


def build_pipeline_config(combo: dict, args) -> dict:
    env = combo["env"]
    is_tp = env.get("TIDEPOOL_ENABLED") == "true"
    return {
        "ranking_pipeline": {
            "backend": combo["backend"],
            "encoder": env.get("TIDEPOOL_ENCODER", "pgvector_cosine") if is_tp else "pgvector_cosine",
            "ranking": env.get("TIDEPOOL_RANKING", "cosine") if is_tp else "cosine_composite",
            "seeds": int(env["TIDEPOOL_DEFAULT_SEEDS"]) if is_tp and "TIDEPOOL_DEFAULT_SEEDS" in env else None,
            "depth": int(env["TIDEPOOL_DEFAULT_DEPTH"]) if is_tp and "TIDEPOOL_DEFAULT_DEPTH" in env else None,
            "budget": int(env["TIDEPOOL_DEFAULT_BUDGET"]) if is_tp and "TIDEPOOL_DEFAULT_BUDGET" in env else None,
            "recall_limit": args.recall_limit,
            "tp10_liveness_guard": is_tp,
            "tp11_cosine_tiebreak": is_tp,
            "tp13_date_prefix": is_tp,
        },
        "extraction_pipeline": {
            "extract_mode": env.get("TIDEPOOL_EXTRACT_MODE", "flat_extract_v7") if env.get("TIDEPOOL_UNIFIED_EXTRACT") == "true" else "flat_extract_v7",
            "extract_model": env.get("TIDEPOOL_EXTRACT_MODEL", "openai/gpt-4o-mini"),
            "allow_fallback": env.get("TIDEPOOL_ALLOW_FALLBACK", "true") == "true",
            "extract_retries": int(env.get("TIDEPOOL_EXTRACT_RETRIES", "0")),
            "ops_policy": combo["ops_policy"],
        },
        "response_pipeline": {
            "embed_model": "openai/text-embedding-3-small",
            "answer_model": args.answer_model,
            "answer_temperature": 0.0,
            "answer_max_tokens": 256,
            "judge_model": args.judge_model,
            "judge_temperature": 0.0,
        },
    }


def run_combo_benchmark(
    combo: dict,
    combo_idx: int,
    benchmark_name: str,
    adapter,
    convs,
    queries,
    args,
    stack: dict,
    pricing: dict[str, dict[str, float]],
    tmp_root: Path,
) -> dict:
    cid = combo["id"]
    proxy_port = args.base_port + combo_idx * 2
    server_port = proxy_port + 1
    data_dir = tmp_root / f"{benchmark_name}-{cid}-data"
    proxy_log = tmp_root / f"{benchmark_name}-{cid}-proxy.log"
    server_log = tmp_root / f"{benchmark_name}-{cid}-server.log"

    proxy_proc, proxy_log_f, proxy_url = start_proxy(proxy_port, proxy_log)
    mode_env = {**combo["env"], "TIDEPOOL_DATA_DIR": str(data_dir)}
    server_proc = None
    server_log_f = None

    try:
        server_proc, server_log_f, base_url = start_relayer(
            args.bin,
            server_port,
            stack,
            args.database_url,
            args.redis_url,
            proxy_url,
            mode_env,
            server_log,
        )
        owner_a = stack["ownerA"]
        run_tag = f"s2-{combo_idx:02d}-{benchmark_name[:3]}-{int(time.time()) % 100000}"
        ns_by_conv = {c.conversation_id: f"lb-{run_tag}-{c.conversation_id}" for c in convs}

        ingest_ms: list[float] = []
        session_to_memories: dict[str, list[str]] = defaultdict(list)
        ingest_errors = 0
        total_chunks = 0
        total_facts_stored = 0

        def ingest_one_conv(conv):
            ns = ns_by_conv[conv.conversation_id]
            triples = adapter.build_ingest_text(conv)
            prefix = f"{conv.conversation_id}/"
            c_client = MemWalClient(
                server_url=base_url,
                delegate_key_hex=owner_a["delegatePrivateKeyHex"],
                account_id=owner_a["accountId"],
                timeout=180.0,
            )
            local_ms = []
            local_s2m = defaultdict(list)
            local_errs = 0
            local_facts = 0
            try:
                for label, text, occurred_at in triples:
                    sid = label[len(prefix) :] if label.startswith(prefix) else label
                    t0 = time.perf_counter()
                    try:
                        res = c_client.analyze(text, ns, occurred_at=occurred_at)
                        local_ms.append((time.perf_counter() - t0) * 1000.0)
                        ids = [f.get("id", "") for f in res.facts if f.get("id")]
                        if ids:
                            local_s2m[f"{conv.conversation_id}::{sid}"].extend(ids)
                        local_facts += res.total
                    except Exception as e:
                        local_errs += 1
                        print(f"  [{benchmark_name}/{cid}] ingest err ({conv.conversation_id}): {e}", flush=True)
            finally:
                c_client.close()
            return len(triples), local_ms, local_s2m, local_errs, local_facts

        t_in0 = time.time()
        max_cw = min(args.conv_workers, max(1, len(convs)))
        with ThreadPoolExecutor(max_workers=max_cw) as ex:
            for n_chunks, l_ms, l_s2m, l_errs, l_facts in ex.map(ingest_one_conv, convs):
                total_chunks += n_chunks
                ingest_ms.extend(l_ms)
                for k, v in l_s2m.items():
                    session_to_memories[k].extend(v)
                ingest_errors += l_errs
                total_facts_stored += l_facts
        ingest_wall_s = round(time.time() - t_in0, 2)
        proxy_after_ingest = httpx.get(f"{proxy_url}/_stats", timeout=5.0).json()
        disk_bytes = dir_size_bytes(data_dir) if combo["backend"] == "tidepool" else 0

        def eval_one_query(q):
            ns = ns_by_conv[q.conversation_id]
            c_client = MemWalClient(
                server_url=base_url,
                delegate_key_hex=owner_a["delegatePrivateKeyHex"],
                account_id=owner_a["accountId"],
                timeout=180.0,
            )
            judge = LLMJudge(
                judge_model=args.judge_model,
                answer_model=args.answer_model,
                api_key="proxy-token",
                api_base=f"{proxy_url}/v1",
            )
            try:
                body = {"query": q.question, "namespace": ns, "limit": args.recall_limit}
                body_bytes = json.dumps(body, separators=(",", ":")).encode()
                headers = c_client._sign_request("POST", "/api/recall", body_bytes)
                t0 = time.perf_counter()
                resp = c_client._http.post(f"{base_url}/api/recall", content=body_bytes, headers=headers)
                r_ms = (time.perf_counter() - t0) * 1000.0
                resp.raise_for_status()
                resp_bytes = len(resp.content)
                payload = resp.json()
                results = payload.get("results", [])
                retrieved_ids = [r.get("blob_id", "") for r in results]
                retrieved_texts = [r.get("text", "") for r in results]
                text_chars = sum(len(t) for t in retrieved_texts)

                relevant_ids = set()
                for ev in q.evidence:
                    if ev.kind == "turn":
                        d_part = ev.value.split(":")[0]
                        if d_part.startswith("D") and d_part[1:].isdigit():
                            sid = f"s-{int(d_part[1:]):03d}"
                            relevant_ids.update(session_to_memories.get(f"{q.conversation_id}::{sid}", []))
                    else:
                        relevant_ids.update(session_to_memories.get(f"{q.conversation_id}::{ev.value}", []))

                dedup_ids = list(dict.fromkeys(retrieved_ids))
                r_at_k = compute_recall_at_k(dedup_ids, relevant_ids, k=args.recall_limit) if relevant_ids else 0.0
                mrr = compute_mrr(dedup_ids, relevant_ids) if relevant_ids else 0.0
                ndcg = compute_ndcg(dedup_ids, relevant_ids, k=args.recall_limit) if relevant_ids else 0.0

                gen_ans = judge.generate_answer(q.question, retrieved_texts)
                f1 = compute_token_f1(gen_ans, q.ground_truth_answer)
                j_score = None
                try:
                    j_score = judge.judge(q.question, q.ground_truth_answer, gen_ans).j_score
                except Exception as je:
                    print(f"  [{benchmark_name}/{cid}] judge err ({q.query_id}): {je}", flush=True)
                return {
                    "ok": True,
                    "r_ms": r_ms,
                    "resp_bytes": resp_bytes,
                    "text_chars": text_chars,
                    "has_rel": bool(relevant_ids),
                    "r_at_k": r_at_k,
                    "mrr": mrr,
                    "ndcg": ndcg,
                    "f1": f1,
                    "j_score": j_score,
                    "detail": {
                        "query_id": q.query_id,
                        "category": q.category,
                        "question": q.question,
                        "expected": q.ground_truth_answer,
                        "generated": gen_ans,
                        "j_score": j_score,
                        "f1": round(f1, 4),
                        "recall_at_10": round(r_at_k, 4),
                        "retrieved_count": len(results),
                        "egress_bytes": resp_bytes,
                        "top_texts": retrieved_texts[:3],
                    },
                }
            except Exception as e:
                print(f"  [{benchmark_name}/{cid}] eval err ({q.query_id}): {e}", flush=True)
                return {"ok": False}
            finally:
                c_client.close()

        t_ev0 = time.time()
        recall_ms: list[float] = []
        recall_resp_bytes: list[int] = []
        recall_text_chars: list[int] = []
        recall_k_scores: list[float] = []
        mrr_scores: list[float] = []
        ndcg_scores: list[float] = []
        f1_scores: list[float] = []
        j_scores: list[float] = []
        cat_j: dict[str, list[float]] = defaultdict(list)
        cat_f1: dict[str, list[float]] = defaultdict(list)
        query_details: list[dict] = []
        eval_errors = 0

        max_qw = min(args.query_workers, max(1, len(queries)))
        with ThreadPoolExecutor(max_workers=max_qw) as ex:
            for item in ex.map(eval_one_query, queries):
                if not item["ok"]:
                    eval_errors += 1
                    continue
                recall_ms.append(item["r_ms"])
                recall_resp_bytes.append(item["resp_bytes"])
                recall_text_chars.append(item["text_chars"])
                if item["has_rel"]:
                    recall_k_scores.append(item["r_at_k"])
                    mrr_scores.append(item["mrr"])
                    ndcg_scores.append(item["ndcg"])
                f1_scores.append(item["f1"])
                if item["j_score"] is not None:
                    j_scores.append(item["j_score"])
                    cat_j[item["detail"]["category"]].append(item["j_score"])
                cat_f1[item["detail"]["category"]].append(item["f1"])
                query_details.append(item["detail"])

        eval_wall_s = round(time.time() - t_ev0, 2)
        proxy_after_eval = httpx.get(f"{proxy_url}/_stats", timeout=5.0).json()
        tp_log = parse_rich_log_metrics(server_log) if combo["backend"] == "tidepool" else {}

        ingest_cost = compute_cost_summary(proxy_after_ingest, pricing)
        total_cost = compute_cost_summary(proxy_after_eval, pricing)
        eval_only_usd = round(max(0.0, total_cost["effective_usd"] - ingest_cost["effective_usd"]), 6)
        per_1k_turns_usd = round(
            (ingest_cost["effective_usd"] / total_chunks * 1000.0) if total_chunks else 0.0,
            4,
        )

        def _med(xs):
            return round(statistics.median(xs), 2) if xs else 0.0

        def _p95(xs):
            if not xs:
                return 0.0
            s = sorted(xs)
            return round(s[min(len(s) - 1, int(len(s) * 0.95))], 2)

        result = {
            "benchmark": benchmark_name,
            "combo_id": cid,
            "description": combo["desc"],
            "pipeline_config": build_pipeline_config(combo, args),
            "env": combo["env"],
            "turns_ingested": total_chunks,
            "facts_stored_pg": total_facts_stored,
            "queries_evaluated": len(queries),
            "ingest_errors": ingest_errors,
            "eval_errors": eval_errors,
            "ingest_wall_s": ingest_wall_s,
            "eval_wall_s": eval_wall_s,
            "metrics": {
                "j_score": round(statistics.mean(j_scores), 2) if j_scores else None,
                "j_score_count": len(j_scores),
                "f1": round(statistics.mean(f1_scores), 4) if f1_scores else 0.0,
                "recall_at_10": round(statistics.mean(recall_k_scores), 4) if recall_k_scores else 0.0,
                "mrr": round(statistics.mean(mrr_scores), 4) if mrr_scores else 0.0,
                "ndcg_at_10": round(statistics.mean(ndcg_scores), 4) if ndcg_scores else 0.0,
            },
            "categories": {
                cat: {
                    "n": len(cat_f1[cat]),
                    "j_score": round(statistics.mean(cat_j[cat]), 2) if cat_j[cat] else None,
                    "f1": round(statistics.mean(cat_f1[cat]), 4),
                }
                for cat in sorted(cat_f1.keys())
            },
            "latency_ms": {
                "ingest_median": _med(ingest_ms),
                "ingest_p95": _p95(ingest_ms),
                "recall_median": _med(recall_ms),
                "recall_p95": _p95(recall_ms),
            },
            "egress_and_storage": {
                "recall_resp_bytes_median": _med(recall_resp_bytes),
                "recall_resp_bytes_total": sum(recall_resp_bytes),
                "recall_text_chars_median": _med(recall_text_chars),
                "recall_approx_tokens_total": sum(recall_text_chars) // 4,
                "tidepool_disk_bytes": disk_bytes,
            },
            "cost_usd": {
                "ingest_usd": ingest_cost["effective_usd"],
                "ingest_per_1k_turns_usd": per_1k_turns_usd,
                "eval_usd": eval_only_usd,
                "total_usd": total_cost["effective_usd"],
                "ingest_breakdown": ingest_cost,
                "total_breakdown": total_cost,
            },
            "upstream_ingest": proxy_after_ingest,
            "upstream_total": proxy_after_eval,
            "tidepool_diagnostics": tp_log,
            "queries": query_details,
        }
        print(
            f"[DONE] {benchmark_name:11s} | {cid:32s} | J={result['metrics']['j_score']} "
            f"F1={result['metrics']['f1']:.3f} R@10={result['metrics']['recall_at_10']:.3f} "
            f"p50={result['latency_ms']['recall_median']:.1f}ms "
            f"in$=${result['cost_usd']['ingest_usd']:.4f} (${per_1k_turns_usd:.2f}/1Kt) "
            f"ret={tp_log.get('retries_total', 0)} drop={tp_log.get('failed_no_fallback_turns', 0)} "
            f"edges={tp_log.get('edges_emitted_total', 0)} disk={disk_bytes/1e6:.2f}MB "
            f"err={ingest_errors}/{eval_errors}",
            flush=True,
        )
        return result
    finally:
        if server_proc is not None:
            stop_relayer(server_proc, server_log_f)
        proxy_proc.terminate()
        try:
            proxy_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proxy_proc.kill()
        proxy_log_f.close()


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run fresh-slate 4-benchmark multi-model Tidepool matrix on OpenRouter.")
    p.add_argument("--benchmarks", default="locomo,longmemeval,convomem,hotpotqa")
    p.add_argument("--combos", default=",".join(c["id"] for c in COMBOS))
    p.add_argument("--parallel-combos", type=int, default=4)
    p.add_argument("--conv-workers", type=int, default=4)
    p.add_argument("--query-workers", type=int, default=4)
    p.add_argument("--stack", default="/tmp/memwal-sui-local/stack.json")
    p.add_argument("--bin", default=str(ROOT.parent / "target/release/memwal-server"))
    p.add_argument("--database-url", default="postgres://memwal:memwal_secret@127.0.0.1:5432/memwal")
    p.add_argument("--redis-url", default="redis://127.0.0.1:6379")
    p.add_argument("--locomo-sessions", type=int, default=3)
    p.add_argument("--lme-per-cat", type=int, default=2)
    p.add_argument("--recall-limit", type=int, default=10)
    p.add_argument("--answer-model", default="openai/gpt-4o-mini")
    p.add_argument("--judge-model", default="openai/gpt-4o")
    p.add_argument("--base-port", type=int, default=18400)
    p.add_argument("--out", default=str(ROOT / "results" / "tidepool-slate-v2-openrouter.json"))
    p.add_argument("--resume", action="store_true", help="Resume from existing --out checkpoint, skipping completed combos")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    if not os.environ.get("OPENROUTER_API_KEY"):
        raise SystemExit("OPENROUTER_API_KEY must be set in environment")

    stack = json.loads(Path(args.stack).read_text())
    wanted_ids = [s.strip() for s in args.combos.split(",") if s.strip()]
    selected_combos = [c for c in COMBOS if c["id"] in wanted_ids]
    benchmarks = [b.strip() for b in args.benchmarks.split(",") if b.strip()]

    pricing = fetch_openrouter_pricing()
    used_models = sorted(
        {
            "openai/text-embedding-3-small",
            args.answer_model,
            args.judge_model,
            *(c["env"].get("TIDEPOOL_EXTRACT_MODEL", "openai/gpt-4o-mini") for c in selected_combos),
        }
    )

    t0_all = time.time()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if args.resume and out_path.exists():
        report = json.loads(out_path.read_text())
        for b in benchmarks:
            report.setdefault("runs", {}).setdefault(b, {})
        report["meta"]["resumed_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        report["meta"]["parallel_combos"] = args.parallel_combos
    else:
        report = {
            "meta": {
                "slate": "v2_fresh_slate_4bench",
                "started_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "benchmarks": benchmarks,
                "combos": [c["id"] for c in selected_combos],
                "parallel_combos": args.parallel_combos,
                "conv_workers": args.conv_workers,
                "query_workers": args.query_workers,
                "locomo_sessions": args.locomo_sessions,
                "lme_per_cat": args.lme_per_cat,
                "recall_limit": args.recall_limit,
                "embed_model": "openai/text-embedding-3-small (1536-dim)",
                "answer_model": args.answer_model,
                "judge_model": args.judge_model,
                "openrouter_pricing_usd_per_1m": {m: pricing.get(m) for m in used_models},
            },
            "runs": {b: {} for b in benchmarks},
        }

    def save_checkpoint():
        report["meta"]["elapsed_wall_s"] = round(time.time() - t0_all, 2)
        tmp = out_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(report, indent=2))
        tmp.replace(out_path)

    def run_with_startup_retry(combo, idx, bname, adapter, convs, queries):
        time.sleep((idx % max(1, args.parallel_combos)) * 0.8)
        for attempt in range(2):
            try:
                return run_combo_benchmark(
                    combo, idx, bname, adapter, convs, queries, args, stack, pricing, tmp_root
                )
            except RuntimeError as e:
                if attempt == 0 and ("failed to start" in str(e) or "exited" in str(e)):
                    print(f"  [retry startup] {bname}/{combo['id']}: {e}", flush=True)
                    time.sleep(2.0)
                    continue
                raise

    tmp_root = Path(tempfile.mkdtemp(prefix="walm-slate-v2-"))
    try:
        for bname in benchmarks:
            if bname in ("locomo", "longmemeval"):
                adapter, convs, queries = load_slice(bname, args.locomo_sessions, args.lme_per_cat)
            elif bname == "convomem":
                adapter, convs, queries = load_convomem_slice()
            elif bname == "hotpotqa":
                adapter, convs, queries = load_hotpotqa_slice()
            else:
                raise ValueError(f"unknown benchmark {bname}")

            pending = [
                (idx, c)
                for idx, c in enumerate(selected_combos)
                if not (
                    args.resume
                    and c["id"] in report["runs"].get(bname, {})
                    and report["runs"][bname][c["id"]].get("ingest_errors", 1) == 0
                    and report["runs"][bname][c["id"]].get("eval_errors", 1) == 0
                )
            ]
            total_turns = sum(len(adapter.build_ingest_text(c)) for c in convs)
            print(
                f"\n=== BENCHMARK: {bname.upper()} ({len(convs)} convs, {total_turns} turns, {len(queries)} QA) "
                f"running {len(pending)}/{len(selected_combos)} combos (parallel={args.parallel_combos}) ===",
                flush=True,
            )
            if not pending:
                continue

            with ThreadPoolExecutor(max_workers=args.parallel_combos) as ex:
                fut_to_cid = {
                    ex.submit(
                        run_with_startup_retry,
                        combo,
                        idx,
                        bname,
                        adapter,
                        convs,
                        queries,
                    ): combo["id"]
                    for idx, combo in pending
                }
                for fut in as_completed(fut_to_cid):
                    cid = fut_to_cid[fut]
                    try:
                        report["runs"][bname][cid] = fut.result()
                        save_checkpoint()
                    except Exception as e:
                        print(f"[ERROR] {bname}/{cid} failed: {e}", flush=True)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    report["meta"]["finished_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    save_checkpoint()
    print(f"\nALL SLATE V2 RUNS COMPLETE in {report['meta']['elapsed_wall_s']}s -> {out_path}", flush=True)


if __name__ == "__main__":
    main()
