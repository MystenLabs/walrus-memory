#!/usr/bin/env python3
"""
WALM-1148 Parallel Multi-Dimensional Tidepool Matrix Runner.

Runs ONLY the affected/new Tidepool combinations in parallel across:
  - Encoder: trigrams vs openai (text-embedding-3-small, 1536-dim)
  - Extraction: flat (extract.v7, 0 extra LLM) vs unified 1-pass model-agnostic extractor
  - Extractor model: openai/gpt-4o-mini vs anthropic/claude-haiku-4.5 vs meta-llama/llama-3.3-70b-instruct
  - 4-stage pipeline config: default (seeds=3, depth=4, budget=512) vs tuned (seeds=10, depth=1|2, budget=2048)
  - Ranking: hybrid (BM25 + vector RRF) vs dense (vector only)

Each combo spawns its own isolated `local-llm-proxy.mjs` (for exact per-combo call/token
accounting) and its own release `memwal-server` on dedicated ports + `TIDEPOOL_DATA_DIR`.
Within LongMemEval, independent conversations (separate namespaces / Tidepool stores)
ingest concurrently while turns inside each conversation stay strictly chronological.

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
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import httpx

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

from core.client import MemWalClient
from core.judge import LLMJudge
from core.metrics import compute_mrr, compute_ndcg, compute_recall_at_k
from run_tidepool_local_eval import (
    compute_token_f1,
    dir_size_bytes,
    load_slice,
    parse_tidepool_log_metrics,
    start_relayer,
    stop_relayer,
)

COMBOS: list[dict] = [
    {
        "id": "C1_trigrams_tuned",
        "desc": "trigrams + flat extract.v7 + tuned pipeline (seeds=10, depth=1, budget=2048, hybrid)",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "trigrams",
            "TIDEPOOL_RANKING": "hybrid",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "false",
            "TIDEPOOL_DEFAULT_SEEDS": "10",
            "TIDEPOOL_DEFAULT_DEPTH": "1",
            "TIDEPOOL_DEFAULT_BUDGET": "2048",
        },
    },
    {
        "id": "C2_openai_flat_default",
        "desc": "Cell 4 (2x2 control): openai dense + flat extract.v7 + default pipeline (seeds=3, depth=4, budget=512, hybrid)",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "openai",
            "TIDEPOOL_RANKING": "hybrid",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "false",
            "TIDEPOOL_DEFAULT_SEEDS": "3",
            "TIDEPOOL_DEFAULT_DEPTH": "4",
            "TIDEPOOL_DEFAULT_BUDGET": "512",
        },
    },
    {
        "id": "C3_openai_flat_tuned",
        "desc": "Cell 4 tuned: openai dense + flat extract.v7 + tuned pipeline (seeds=10, depth=1, budget=2048, hybrid)",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "openai",
            "TIDEPOOL_RANKING": "hybrid",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "false",
            "TIDEPOOL_DEFAULT_SEEDS": "10",
            "TIDEPOOL_DEFAULT_DEPTH": "1",
            "TIDEPOOL_DEFAULT_BUDGET": "2048",
        },
    },
    {
        "id": "C4_unified_gpt4omini_tuned",
        "desc": "Unified 1-pass (gpt-4o-mini) + openai dense + tuned pipeline (seeds=10, depth=2, budget=2048, hybrid)",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "openai",
            "TIDEPOOL_RANKING": "hybrid",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "true",
            "TIDEPOOL_EXTRACT_MODEL": "openai/gpt-4o-mini",
            "TIDEPOOL_DEFAULT_SEEDS": "10",
            "TIDEPOOL_DEFAULT_DEPTH": "2",
            "TIDEPOOL_DEFAULT_BUDGET": "2048",
        },
    },
    {
        "id": "C5_unified_claude_haiku45",
        "desc": "Unified 1-pass (claude-haiku-4.5) + openai dense + tuned pipeline (seeds=10, depth=2, budget=2048, hybrid)",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "openai",
            "TIDEPOOL_RANKING": "hybrid",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "true",
            "TIDEPOOL_EXTRACT_MODEL": "anthropic/claude-haiku-4.5",
            "TIDEPOOL_DEFAULT_SEEDS": "10",
            "TIDEPOOL_DEFAULT_DEPTH": "2",
            "TIDEPOOL_DEFAULT_BUDGET": "2048",
        },
    },
    {
        "id": "C6_unified_llama33_70b",
        "desc": "Unified 1-pass (llama-3.3-70b-instruct) + openai dense + tuned pipeline (seeds=10, depth=2, budget=2048, hybrid)",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "openai",
            "TIDEPOOL_RANKING": "hybrid",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "true",
            "TIDEPOOL_EXTRACT_MODEL": "meta-llama/llama-3.3-70b-instruct",
            "TIDEPOOL_DEFAULT_SEEDS": "10",
            "TIDEPOOL_DEFAULT_DEPTH": "2",
            "TIDEPOOL_DEFAULT_BUDGET": "2048",
        },
    },
    {
        "id": "C7_unified_gpt4omini_dense",
        "desc": "Ranking ablation: Unified 1-pass (gpt-4o-mini) + dense-only ranking (seeds=10, depth=2, budget=2048, dense)",
        "env": {
            "TIDEPOOL_ENABLED": "true",
            "TIDEPOOL_ENCODER": "openai",
            "TIDEPOOL_RANKING": "dense",
            "TIDEPOOL_LLM_EXTRACT": "false",
            "TIDEPOOL_UNIFIED_EXTRACT": "true",
            "TIDEPOOL_EXTRACT_MODEL": "openai/gpt-4o-mini",
            "TIDEPOOL_DEFAULT_SEEDS": "10",
            "TIDEPOOL_DEFAULT_DEPTH": "2",
            "TIDEPOOL_DEFAULT_BUDGET": "2048",
        },
    },
]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run parallel multi-dimensional Tidepool matrix on OpenRouter.")
    p.add_argument("--benchmarks", default="locomo,longmemeval")
    p.add_argument("--combos", default=",".join(c["id"] for c in COMBOS))
    p.add_argument("--parallel-combos", type=int, default=3)
    p.add_argument("--conv-workers", type=int, default=4, help="Concurrent conversations per combo for LongMemEval")
    p.add_argument("--query-workers", type=int, default=4, help="Concurrent eval queries per combo")
    p.add_argument("--stack", default="/tmp/memwal-sui-local/stack.json")
    p.add_argument("--bin", default=str(ROOT.parent / "target/release/memwal-server"))
    p.add_argument("--database-url", default="postgres://memwal:memwal_secret@127.0.0.1:5432/memwal")
    p.add_argument("--redis-url", default="redis://127.0.0.1:6379")
    p.add_argument("--locomo-sessions", type=int, default=3)
    p.add_argument("--lme-per-cat", type=int, default=2)
    p.add_argument("--recall-limit", type=int, default=10)
    p.add_argument("--answer-model", default="openai/gpt-4o-mini")
    p.add_argument("--judge-model", default="openai/gpt-4o")
    p.add_argument("--base-port", type=int, default=18300)
    p.add_argument("--out", default=str(ROOT / "results" / "tidepool-matrix-openrouter.json"))
    return p.parse_args()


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


def run_combo_benchmark(
    combo: dict,
    combo_idx: int,
    benchmark_name: str,
    adapter,
    convs,
    queries,
    args,
    stack: dict,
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
        run_tag = f"mx{combo_idx}-{benchmark_name[:3]}-{int(time.time()) % 100000}"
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
                    sid = label[len(prefix):] if label.startswith(prefix) else label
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
        max_cw = min(args.conv_workers, len(convs))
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
        disk_bytes = dir_size_bytes(data_dir)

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

                # Deduplicate retrieved_ids for NDCG so multi-node links to same blob_id never exceed 1.0
                dedup_ids = list(dict.fromkeys(retrieved_ids))
                r10 = compute_recall_at_k(retrieved_ids, relevant_ids, args.recall_limit) if relevant_ids else 0.0
                mrr = compute_mrr(dedup_ids, relevant_ids) if relevant_ids else 0.0
                ndcg = compute_ndcg(dedup_ids, relevant_ids, args.recall_limit) if relevant_ids else 0.0

                answer = judge.generate_answer(q.question, retrieved_texts)
                f1 = compute_token_f1(answer, q.ground_truth_answer)
                j_score = None
                try:
                    j_score = judge.judge(q.question, q.ground_truth_answer, answer).j_score
                except Exception as je:
                    print(f"  [{benchmark_name}/{cid}] judge err {q.query_id}: {je}", flush=True)

                return {
                    "ok": True,
                    "r_ms": r_ms,
                    "resp_bytes": resp_bytes,
                    "text_chars": text_chars,
                    "r10": r10,
                    "mrr": mrr,
                    "ndcg": ndcg,
                    "f1": f1,
                    "j_score": j_score,
                    "record": {
                        "query_id": q.query_id,
                        "category": q.category,
                        "question": q.question,
                        "ground_truth": q.ground_truth_answer,
                        "generated_answer": answer,
                        "recall_hits": len(retrieved_texts),
                        "recall_resp_bytes": resp_bytes,
                        "recall_at_10": round(r10, 4),
                        "f1": round(f1, 4),
                        "j_score": round(j_score, 2) if j_score is not None else None,
                        "top_3_texts": retrieved_texts[:3],
                    },
                }
            except Exception as e:
                print(f"  [{benchmark_name}/{cid}] eval err {q.query_id}: {e}", flush=True)
                return {"ok": False}
            finally:
                c_client.close()

        t_ev0 = time.time()
        recall_ms, recall_resp_bytes, recall_text_chars = [], [], []
        all_r10, all_mrr, all_ndcg, all_f1, all_j = [], [], [], [], []
        by_cat_j, by_cat_f1, by_cat_r10 = defaultdict(list), defaultdict(list), defaultdict(list)
        per_query = []
        eval_errors = 0

        with ThreadPoolExecutor(max_workers=min(args.query_workers, len(queries))) as ex:
            for item in ex.map(eval_one_query, queries):
                if not item["ok"]:
                    eval_errors += 1
                    continue
                recall_ms.append(item["r_ms"])
                recall_resp_bytes.append(item["resp_bytes"])
                recall_text_chars.append(item["text_chars"])
                all_r10.append(item["r10"])
                all_mrr.append(item["mrr"])
                all_ndcg.append(item["ndcg"])
                all_f1.append(item["f1"])
                cat = item["record"]["category"]
                by_cat_f1[cat].append(item["f1"])
                by_cat_r10[cat].append(item["r10"])
                if item["j_score"] is not None:
                    all_j.append(item["j_score"])
                    by_cat_j[cat].append(item["j_score"])
                per_query.append(item["record"])

        eval_wall_s = round(time.time() - t_ev0, 2)
        proxy_after_eval = httpx.get(f"{proxy_url}/_stats", timeout=5.0).json()

        # Cleanup namespaces
        clean_client = MemWalClient(
            server_url=base_url,
            delegate_key_hex=owner_a["delegatePrivateKeyHex"],
            account_id=owner_a["accountId"],
            timeout=60.0,
        )
        try:
            for ns in ns_by_conv.values():
                try:
                    clean_client.forget_namespace(ns)
                except Exception:
                    pass
        finally:
            clean_client.close()
    finally:
        stop_relayer(server_proc, server_log_f)
        stop_relayer(proxy_proc, proxy_log_f)

    tp_log = parse_tidepool_log_metrics(server_log)

    def med(xs):
        return round(statistics.median(xs), 2) if xs else 0.0

    def p95(xs):
        if not xs:
            return 0.0
        s = sorted(xs)
        return round(s[min(len(s) - 1, int(len(s) * 0.95))], 2)

    cat_summary = {}
    for cat in sorted(set(list(by_cat_j.keys()) + list(by_cat_f1.keys()))):
        cat_summary[cat] = {
            "count": len(by_cat_f1[cat]),
            "j_score_mean": round(statistics.mean(by_cat_j[cat]), 2) if by_cat_j[cat] else None,
            "f1_mean": round(statistics.mean(by_cat_f1[cat]), 4) if by_cat_f1[cat] else 0.0,
            "recall_at_10_mean": round(statistics.mean(by_cat_r10[cat]), 4) if by_cat_r10[cat] else 0.0,
        }

    result = {
        "benchmark": benchmark_name,
        "combo_id": cid,
        "description": combo["desc"],
        "config": combo["env"],
        "turns_ingested": total_chunks,
        "facts_stored_pg": total_facts_stored,
        "queries_evaluated": len(per_query),
        "ingest_errors": ingest_errors,
        "eval_errors": eval_errors,
        "ingest_wall_s": ingest_wall_s,
        "eval_wall_s": eval_wall_s,
        "metrics": {
            "j_score_mean": round(statistics.mean(all_j), 2) if all_j else None,
            "j_score_judged": len(all_j),
            "f1_mean": round(statistics.mean(all_f1), 4) if all_f1 else 0.0,
            "recall_at_10_mean": round(statistics.mean(all_r10), 4) if all_r10 else 0.0,
            "mrr_mean": round(statistics.mean(all_mrr), 4) if all_mrr else 0.0,
            "ndcg_at_10_mean": round(statistics.mean(all_ndcg), 4) if all_ndcg else 0.0,
        },
        "categories": cat_summary,
        "latency_ms": {
            "ingest_p50": med(ingest_ms),
            "ingest_p95": p95(ingest_ms),
            "recall_p50": med(recall_ms),
            "recall_p95": p95(recall_ms),
        },
        "egress_and_storage": {
            "recall_resp_bytes_median": med(recall_resp_bytes),
            "recall_resp_bytes_total": sum(recall_resp_bytes),
            "recall_text_chars_median": med(recall_text_chars),
            "recall_approx_tokens_total": sum((c + 3) // 4 for c in recall_text_chars),
            "tidepool_disk_bytes": disk_bytes,
        },
        "upstream_ingest": proxy_after_ingest,
        "upstream_total": proxy_after_eval,
        "tidepool_diagnostics": tp_log,
        "queries": per_query,
    }
    print(
        f"DONE [{benchmark_name}/{cid}] "
        f"J={result['metrics']['j_score_mean']} F1={result['metrics']['f1_mean']} "
        f"R@10={result['metrics']['recall_at_10_mean']} "
        f"fb={tp_log.get('used_fallback_rate_pct', 0)}% "
        f"recall_p50={result['latency_ms']['recall_p50']}ms "
        f"egress_med={result['egress_and_storage']['recall_resp_bytes_median']}B "
        f"disk={disk_bytes}B wall={ingest_wall_s}+{eval_wall_s}s errs={ingest_errors+eval_errors}",
        flush=True,
    )
    return result


def main():
    args = parse_args()
    if not os.environ.get("OPENROUTER_API_KEY"):
        raise SystemExit("OPENROUTER_API_KEY env var is required")

    stack = json.loads(Path(args.stack).read_text())
    selected_ids = {x.strip() for x in args.combos.split(",") if x.strip()}
    combos = [c for c in COMBOS if c["id"] in selected_ids]
    benchmarks = [b.strip() for b in args.benchmarks.split(",") if b.strip()]
    tmp_root = Path(tempfile.mkdtemp(prefix="memwal-matrix-"))

    all_results = {
        "meta": {
            "embed_model": "OpenRouter openai/text-embedding-3-small (1536-dim)",
            "answer_model": args.answer_model,
            "judge_model": args.judge_model,
            "locomo_sessions": args.locomo_sessions,
            "lme_per_cat": args.lme_per_cat,
            "recall_limit": args.recall_limit,
            "combos": [c["id"] for c in combos],
        },
        "runs": {},
    }

    try:
        for bname in benchmarks:
            adapter, convs, queries = load_slice(bname, args.locomo_sessions, args.lme_per_cat)
            print(
                f"\n=== MATRIX {bname.upper()}: {len(combos)} combos (parallel={args.parallel_combos}), "
                f"{len(convs)} convs, {sum(len(s.turns) for c in convs for s in c.sessions)} turns, {len(queries)} queries ===",
                flush=True,
            )
            all_results["runs"][bname] = {}
            with ThreadPoolExecutor(max_workers=args.parallel_combos) as ex:
                fut_map = {
                    ex.submit(
                        run_combo_benchmark,
                        combo,
                        idx,
                        bname,
                        adapter,
                        convs,
                        queries,
                        args,
                        stack,
                        tmp_root,
                    ): combo["id"]
                    for idx, combo in enumerate(combos)
                }
                for fut in as_completed(fut_map):
                    cid = fut_map[fut]
                    all_results["runs"][bname][cid] = fut.result()

            # Incremental checkpoint after each benchmark completes
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(all_results, indent=2))
            print(f"Checkpointed {bname} matrix results to {out_path}", flush=True)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
