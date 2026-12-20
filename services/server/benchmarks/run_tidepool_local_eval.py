#!/usr/bin/env python3
"""
WALM-1148 Real-Dataset Local Benchmark Runner (LoCoMo + LongMemEval).

Runs the real `memwal-server` release binary across 3 modes:
  1. baseline_pgvector      (TIDEPOOL_ENABLED=false)
  2. tidepool_trigrams      (TIDEPOOL_ENABLED=true, encoder=trigrams, llm_extract=false)
  3. tidepool_openai_graph  (TIDEPOOL_ENABLED=true, encoder=openai,   llm_extract=true)

Backed by:
  - Real LM Studio neural embeddings (`nomic-embed` / text-embedding-nomic-embed-text-v1.5,
    768-dim zero-padded to 1536-dim via `local-llm-proxy.mjs`, preserving exact cosine similarity)
  - Real Ollama LLM (`qwen2.5:7b`) for extraction, answer generation, and LLM-as-Judge
  - Real local Postgres 17 + pgvector, Redis 7, and local Sui 1.80.1 onchain auth
  - Official `services/server/benchmarks` dataset loaders, `MemWalClient`, `LLMJudge`,
    and IR metrics (`Recall@K`, `MRR`, `NDCG@K`, `F1`, `J-score`)

Also records per-mode HTTP egress bytes, recalled prompt tokens, upstream LLM/embed
call counts, on-disk `TIDEPOOL_DATA_DIR` bytes, and Tidepool `used_fallback` rate.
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
from collections import Counter, defaultdict
from pathlib import Path

import httpx

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

from benchmarks import BENCHMARKS
from core.client import MemWalClient
from core.judge import LLMJudge
from core.metrics import compute_f1, compute_mrr, compute_ndcg, compute_recall_at_k

DATASETS_DIR = ROOT / "datasets"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run real LoCoMo and LongMemEval slices across 3 MemWal modes.")
    p.add_argument("--benchmarks", default="locomo,longmemeval", help="Comma-separated: locomo,longmemeval")
    p.add_argument("--modes", default="baseline_pgvector,tidepool_trigrams,tidepool_openai_graph", help="Comma-separated modes to run")
    p.add_argument("--stack", default="/tmp/memwal-sui-local/stack.json")
    p.add_argument("--bin", default=str(ROOT.parent / "target/release/memwal-server"))
    p.add_argument("--proxy-url", default="http://127.0.0.1:18080")
    p.add_argument("--database-url", default="postgres://memwal:memwal_secret@127.0.0.1:5432/memwal")
    p.add_argument("--redis-url", default="redis://127.0.0.1:6379")
    p.add_argument("--locomo-sessions", type=int, default=3, help="Number of conv-26 sessions for LoCoMo slice")
    p.add_argument("--lme-per-cat", type=int, default=2, help="Instances per category (6 cats) for LongMemEval slice")
    p.add_argument("--recall-limit", type=int, default=10)
    p.add_argument("--base-port", type=int, default=18200)
    p.add_argument("--judge-model", default="qwen2.5:7b")
    p.add_argument("--answer-model", default="qwen2.5:7b")
    p.add_argument("--embed-label", default="LM Studio text-embedding-nomic-embed-text-v1.5 (768->1536 zero-padded)")
    p.add_argument("--out", default=str(ROOT / "results" / "tidepool-local-eval.json"))
    return p.parse_args()


def compute_token_f1(prediction: str, ground_truth: str) -> float:
    """Standard SQuAD/LoCoMo token-level F1 between generated answer and ground truth."""
    def norm(s: str) -> list[str]:
        s = re.sub(r"[^\w\s]", " ", s.lower())
        return [t for t in s.split() if t not in {"a", "an", "the"}]

    pred_tokens = norm(prediction)
    gold_tokens = norm(ground_truth)
    if not pred_tokens and not gold_tokens:
        return 1.0
    if not pred_tokens or not gold_tokens:
        return 0.0
    common = sum((Counter(pred_tokens) & Counter(gold_tokens)).values())
    if common == 0:
        return 0.0
    return compute_f1(common / len(pred_tokens), common / len(gold_tokens))


def dir_size_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())


def load_slice(benchmark_name: str, locomo_sessions: int, lme_per_cat: int):
    adapter = BENCHMARKS[benchmark_name]()
    convs, queries = adapter.load(DATASETS_DIR)

    if benchmark_name == "locomo":
        conv = convs[0]  # conv-26
        sliced_sessions = conv.sessions[:locomo_sessions]
        allowed_d = {f"D{i}" for i in range(1, locomo_sessions + 1)}
        # Clone conversation with sliced sessions
        from copy import deepcopy
        c_slice = deepcopy(conv)
        c_slice.sessions = sliced_sessions
        q_slice = [
            q for q in queries
            if q.conversation_id == conv.conversation_id
            and q.category != "adversarial"
            and q.evidence
            and all(e.value.split(":")[0] in allowed_d for e in q.evidence)
        ]
        return adapter, [c_slice], q_slice

    if benchmark_name == "longmemeval":
        cmap = {c.conversation_id: c for c in convs}
        by_cat = defaultdict(list)
        for q in queries:
            c = cmap[q.conversation_id]
            nt = sum(len(s.turns) for s in c.sessions)
            by_cat[q.category].append((nt, q, c))
        picked_convs = []
        picked_queries = []
        for cat in sorted(by_cat.keys()):
            items = sorted(by_cat[cat], key=lambda x: (x[0], x[1].query_id))
            for _, q, c in items[:lme_per_cat]:
                picked_convs.append(c)
                picked_queries.append(q)
        return adapter, picked_convs, picked_queries

    raise ValueError(f"Unsupported benchmark: {benchmark_name}")


def start_relayer(bin_path: str, port: int, stack: dict, db_url: str, redis_url: str, proxy_url: str, mode_env: dict, log_path: Path):
    env = os.environ.copy()
    env.update({
        "PORT": str(port),
        "SIDECAR_URL": proxy_url,
        "SIDECAR_SEAL_URL": proxy_url,
        "SIDECAR_SEAL_LISTENER": "0",
        "DATABASE_URL": db_url,
        "REDIS_URL": redis_url,
        "SUI_RPC_URL": stack["suiRpcUrl"],
        "SUI_GRPC_URL": stack["suiRpcUrl"],
        "SUI_NETWORK": "localnet",
        "MEMWAL_PACKAGE_ID": stack["packageId"],
        "MEMWAL_SEAL_POLICY_PACKAGE_ID": stack["packageId"],
        "MEMWAL_REGISTRY_ID": stack["registryId"],
        "OPENAI_API_KEY": "local-ollama-lmstudio",
        "OPENAI_API_BASE": f"{proxy_url}/v1",
        "BENCHMARK_MODE": "true",
        "RATE_LIMIT_DISABLED": "1",
        "RUST_LOG": "info,memwal_server=info",
    })
    env.update(mode_env)
    log_f = open(log_path, "w")
    proc = subprocess.Popen([bin_path], env=env, stdout=log_f, stderr=subprocess.STDOUT)
    base_url = f"http://127.0.0.1:{port}"
    for _ in range(180):
        if proc.poll() is not None:
            log_f.close()
            tail = log_path.read_text()[-2000:]
            raise RuntimeError(f"memwal-server exited ({proc.returncode}):\n{tail}")
        try:
            r = httpx.get(f"{base_url}/health", timeout=2.0)
            if r.status_code == 200:
                return proc, log_f, base_url
        except Exception:
            pass
        time.sleep(0.25)
    proc.terminate()
    log_f.close()
    raise RuntimeError(f"memwal-server failed to start on {port}")


def stop_relayer(proc, log_f):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    if log_f and not log_f.closed:
        log_f.close()


def parse_tidepool_log_metrics(log_path: Path) -> dict:
    raw = log_path.read_text(errors="ignore")
    text = re.sub(r"\x1b\[[0-9;]*m", "", raw)
    ingests = []
    seen_ns: set[str] = set()
    post_bootstrap_misses = 0
    for line in text.splitlines():
        if "tidepool ingest_analyzed" not in line:
            continue
        m_fb = re.search(r"used_fallback=(true|false)", line)
        m_cm = re.search(r"encoder_cache_misses=(\d+)", line)
        m_dg = re.search(r"diagnostics=(\[.*\])", line)
        m_ns = re.search(r"namespace=(\S+)", line)
        if m_fb:
            cm = int(m_cm.group(1)) if m_cm else 0
            ns_key = m_ns.group(1) if m_ns else ""
            if ns_key in seen_ns:
                post_bootstrap_misses += cm
            else:
                seen_ns.add(ns_key)
            ingests.append((
                m_fb.group(1),
                cm,
                m_dg.group(1) if m_dg else "[]",
            ))
    fallback_reasons = [
        line.strip()[-240:]
        for line in text.splitlines()
        if "tidepool llm extraction failed" in line.lower()
        or "tidepool unified extraction failed" in line.lower()
    ]
    total = len(ingests)
    fallbacks = sum(1 for fb, _, _ in ingests if fb == "true")
    misses = [m for _, m, _ in ingests]
    non_empty_diags = [d for _, _, d in ingests if d != "[]"]
    return {
        "tidepool_ingests": total,
        "used_fallback_count": fallbacks,
        "used_fallback_rate_pct": round(100.0 * fallbacks / total, 1) if total else 0.0,
        "non_empty_diagnostics_count": len(non_empty_diags),
        "sample_diagnostics": non_empty_diags[:5],
        "sample_fallback_reasons": fallback_reasons[:5],
        "total_encoder_cache_misses": sum(misses),
        "post_first_turn_cache_misses": post_bootstrap_misses,
    }


def eval_mode(benchmark_name: str, mode_name: str, mode_env: dict, port: int, args, stack: dict, adapter, convs, queries, tmp_root: Path):
    data_dir = tmp_root / f"{benchmark_name}-{mode_name}-data"
    log_path = tmp_root / f"{benchmark_name}-{mode_name}.log"
    if mode_env.get("TIDEPOOL_ENABLED") == "true":
        mode_env = {**mode_env, "TIDEPOOL_DATA_DIR": str(data_dir)}

    httpx.post(f"{args.proxy_url}/_reset_stats", timeout=5.0)
    proc, log_f, base_url = start_relayer(
        args.bin, port, stack, args.database_url, args.redis_url, args.proxy_url, mode_env, log_path
    )

    owner_a = stack["ownerA"]
    client = MemWalClient(
        server_url=base_url,
        delegate_key_hex=owner_a["delegatePrivateKeyHex"],
        account_id=owner_a["accountId"],
        timeout=180.0,
    )
    judge = LLMJudge(
        judge_model=args.judge_model,
        answer_model=args.answer_model,
        api_key="local-proxy-token",
        api_base=f"{args.proxy_url}/v1",
    )

    mode_tag = {"baseline_pgvector": "pg", "tidepool_trigrams": "tri", "tidepool_openai_graph": "grp"}.get(mode_name, mode_name[:6])
    run_tag = f"{benchmark_name[:4]}-{mode_tag}-{int(time.time()) % 100000}"
    ns_by_conv: dict[str, str] = {}
    session_to_memories: dict[str, list[str]] = defaultdict(list)
    ingest_ms: list[float] = []
    recall_ms: list[float] = []
    recall_resp_bytes: list[int] = []
    recall_text_chars: list[int] = []
    ingest_errors = 0
    eval_errors = 0
    total_chunks = 0
    total_facts_stored = 0

    try:
        t_ingest_start = time.time()
        for conv in convs:
            # Keep full conversation_id intact (never truncate suffix like _abs)
            ns = f"lb-{run_tag}-{conv.conversation_id}"
            ns_by_conv[conv.conversation_id] = ns
            triples = adapter.build_ingest_text(conv)
            prefix = f"{conv.conversation_id}/"
            for label, text, occurred_at in triples:
                total_chunks += 1
                sid = label[len(prefix):] if label.startswith(prefix) else label
                t0 = time.perf_counter()
                try:
                    res = client.analyze(text, ns, occurred_at=occurred_at)
                    ingest_ms.append((time.perf_counter() - t0) * 1000.0)
                    ids = [f.get("id", "") for f in res.facts if f.get("id")]
                    if ids:
                        session_to_memories[f"{conv.conversation_id}::{sid}"].extend(ids)
                    total_facts_stored += res.total
                except Exception as e:
                    ingest_errors += 1
                    print(f"  [{benchmark_name}/{mode_name}] ingest error: {e}", flush=True)
        ingest_wall_s = round(time.time() - t_ingest_start, 2)
        proxy_after_ingest = httpx.get(f"{args.proxy_url}/_stats", timeout=5.0).json()
        disk_bytes = dir_size_bytes(data_dir) if mode_env.get("TIDEPOOL_ENABLED") == "true" else 0

        # Evaluate queries
        t_eval_start = time.time()
        per_query = []
        by_cat_j = defaultdict(list)
        by_cat_f1 = defaultdict(list)
        by_cat_r10 = defaultdict(list)
        all_r10, all_mrr, all_ndcg, all_f1, all_j = [], [], [], [], []

        for q in queries:
            ns = ns_by_conv[q.conversation_id]
            t0 = time.perf_counter()
            try:
                # Call raw signed POST /api/recall so we capture exact HTTP response egress bytes
                body = {"query": q.question, "namespace": ns, "limit": args.recall_limit}
                body_bytes = json.dumps(body, separators=(",", ":")).encode()
                headers = client._sign_request("POST", "/api/recall", body_bytes)
                resp = client._http.post(f"{base_url}/api/recall", content=body_bytes, headers=headers)
                recall_ms.append((time.perf_counter() - t0) * 1000.0)
                resp.raise_for_status()
                recall_resp_bytes.append(len(resp.content))
                payload = resp.json()
                results = payload.get("results", [])
                retrieved_ids = [r.get("blob_id", "") for r in results]
                retrieved_texts = [r.get("text", "") for r in results]
                recall_text_chars.append(sum(len(t) for t in retrieved_texts))

                # Resolve relevant memory IDs for IR metrics
                relevant_ids = set()
                for ev in q.evidence:
                    if ev.kind == "turn":
                        # LoCoMo D1:3 -> s-001
                        d_part = ev.value.split(":")[0]
                        if d_part.startswith("D") and d_part[1:].isdigit():
                            sid = f"s-{int(d_part[1:]):03d}"
                            relevant_ids.update(session_to_memories.get(f"{q.conversation_id}::{sid}", []))
                    else:
                        relevant_ids.update(session_to_memories.get(f"{q.conversation_id}::{ev.value}", []))

                r10 = compute_recall_at_k(retrieved_ids, relevant_ids, args.recall_limit) if relevant_ids else 0.0
                mrr = compute_mrr(retrieved_ids, relevant_ids) if relevant_ids else 0.0
                ndcg = compute_ndcg(retrieved_ids, relevant_ids, args.recall_limit) if relevant_ids else 0.0

                answer = judge.generate_answer(q.question, retrieved_texts)
                f1 = compute_token_f1(answer, q.ground_truth_answer)
                j_score = None
                try:
                    judgment = judge.judge(q.question, q.ground_truth_answer, answer)
                    j_score = judgment.j_score
                except Exception as je:
                    print(f"  [{benchmark_name}/{mode_name}] judge parse error on {q.query_id}: {je}", flush=True)

                all_r10.append(r10)
                all_mrr.append(mrr)
                all_ndcg.append(ndcg)
                all_f1.append(f1)
                by_cat_f1[q.category].append(f1)
                by_cat_r10[q.category].append(r10)
                if j_score is not None:
                    all_j.append(j_score)
                    by_cat_j[q.category].append(j_score)

                per_query.append({
                    "query_id": q.query_id,
                    "category": q.category,
                    "question": q.question,
                    "ground_truth": q.ground_truth_answer,
                    "generated_answer": answer,
                    "recall_hits": len(retrieved_texts),
                    "recall_resp_bytes": len(resp.content),
                    "recall_at_10": round(r10, 4),
                    "f1": round(f1, 4),
                    "j_score": round(j_score, 2) if j_score is not None else None,
                    "top_3_texts": retrieved_texts[:3],
                })
            except Exception as e:
                eval_errors += 1
                print(f"  [{benchmark_name}/{mode_name}] eval error on {q.query_id}: {e}", flush=True)

        eval_wall_s = round(time.time() - t_eval_start, 2)
        proxy_after_eval = httpx.get(f"{args.proxy_url}/_stats", timeout=5.0).json()

        # Cleanup namespaces
        for ns in ns_by_conv.values():
            try:
                client.forget_namespace(ns)
            except Exception as e:
                print(f"  [{benchmark_name}/{mode_name}] cleanup error on {ns}: {e}", flush=True)
    finally:
        client.close()
        stop_relayer(proc, log_f)

    tp_log = parse_tidepool_log_metrics(log_path) if mode_env.get("TIDEPOOL_ENABLED") == "true" else {}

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
        "mode": mode_name,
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
        f"DONE [{benchmark_name}/{mode_name}] "
        f"J={result['metrics']['j_score_mean']} F1={result['metrics']['f1_mean']} "
        f"R@10={result['metrics']['recall_at_10_mean']} "
        f"recall_p50={result['latency_ms']['recall_p50']}ms "
        f"egress_med={result['egress_and_storage']['recall_resp_bytes_median']}B "
        f"disk={disk_bytes}B errors={ingest_errors+eval_errors}",
        flush=True,
    )
    return result


def main():
    args = parse_args()
    stack = json.loads(Path(args.stack).read_text())
    tmp_root = Path(tempfile.mkdtemp(prefix="memwal-real-bench-"))

    modes = [
        ("baseline_pgvector", {"TIDEPOOL_ENABLED": "false"}),
        (
            "tidepool_trigrams",
            {
                "TIDEPOOL_ENABLED": "true",
                "TIDEPOOL_ENCODER": "trigrams",
                "TIDEPOOL_RANKING": "hybrid",
                "TIDEPOOL_LLM_EXTRACT": "false",
                "TIDEPOOL_DEFAULT_DEPTH": "4",
            },
        ),
        (
            "tidepool_openai_graph",
            {
                "TIDEPOOL_ENABLED": "true",
                "TIDEPOOL_ENCODER": "openai",
                "TIDEPOOL_RANKING": "hybrid",
                "TIDEPOOL_LLM_EXTRACT": "true",
                "TIDEPOOL_DEFAULT_DEPTH": "4",
            },
        ),
    ]

    selected_modes = {m.strip() for m in args.modes.split(",") if m.strip()}
    modes = [(name, env) for name, env in modes if name in selected_modes]

    all_results = {
        "meta": {
            "embed_model": args.embed_label,
            "answer_model": args.answer_model,
            "judge_model": args.judge_model,
            "locomo_sessions": args.locomo_sessions,
            "lme_per_cat": args.lme_per_cat,
            "recall_limit": args.recall_limit,
        },
        "runs": {},
    }

    try:
        port = args.base_port
        for bname in [b.strip() for b in args.benchmarks.split(",") if b.strip()]:
            adapter, convs, queries = load_slice(bname, args.locomo_sessions, args.lme_per_cat)
            print(
                f"\n=== Starting {bname.upper()} slice: {len(convs)} convs, "
                f"{sum(len(s.turns) for c in convs for s in c.sessions)} turns, {len(queries)} queries ===",
                flush=True,
            )
            all_results["runs"][bname] = {}
            for mode_name, mode_env in modes:
                res = eval_mode(
                    bname, mode_name, mode_env, port, args, stack, adapter, convs, queries, tmp_root
                )
                all_results["runs"][bname][mode_name] = res
                port += 1

        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(all_results, indent=2))
        print(f"\nSaved full real-dataset benchmark results to {out_path}", flush=True)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
