//! Generate real Tidepool store fixtures (10, 50, 100, 200, 500 turns) with
//! 1536-dim vectors, measure real Rust cold-start `Store::open` fold times and
//! warm in-RAM recall latency, and export compact binary f16/f32 vector caches
//! alongside `journal.jsonl` and `graph.json` for the live Walrus + Seal
//! devstack benchmark (`bench-walrus-tidepool.ts`).
//!
//! Run with:
//!   cargo run --release --manifest-path services/server/Cargo.toml \
//!     --features tidepool --example tidepool_storage_fixtures -- /tmp/walm-tp-fixtures

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::{Duration, TimeZone, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tidepool_compiler::context::WriteContext;
use tidepool_memory::assertion::{Channel, Principal};
use tidepool_memory::encoder::{Embedding, Encoder};
use tidepool_memory::graph::Config as GraphConfig;
use tidepool_memory::lattice::{Class, Tier};
use tidepool_memory::node::BlobKind;
use tidepool_memory::persist::Options as PersistOptions;
use tidepool_memory::reader::Reader;
use tidepool_memory::store::Store;
use tidepool_query::hybrid::Ranking;
use tidepool_query::recall::Query;

use memwal_server::tidepool::extractor::{
    compile_rich_graph_to_schema, RichEdge, RichGraphExtraction, UnifiedFact,
};

const DIMS: usize = 1536;

/// Deterministic normalized 1536-dim `f32` encoder (mimics `text-embedding-3-small`
/// dimensionality and storage footprint without burning OpenRouter credits).
struct Deterministic1536Encoder;

impl Deterministic1536Encoder {
    fn encode_vec(text: &str) -> Vec<f32> {
        let mut out = vec![0.0f32; DIMS];
        let seed = Sha256::digest(text.as_bytes());
        // Fill 1536 dims via deterministic PRNG seeded by SHA256(text) so every vector
        // has realistic non-zero float entropy (unlike zero-padded vectors, which gzip unrealistically well).
        let mut state: u64 = u64::from_le_bytes(seed[0..8].try_into().unwrap())
            ^ u64::from_le_bytes(seed[8..16].try_into().unwrap());
        let mut norm_sq = 0.0f64;
        for slot in &mut out {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let u = ((state >> 33) as f32) / ((1u32 << 31) as f32) * 2.0 - 1.0;
            *slot = u;
            norm_sq += (u as f64) * (u as f64);
        }
        let inv = (norm_sq.sqrt() as f32).recip();
        for slot in &mut out {
            *slot *= inv;
        }
        out
    }
}

impl Encoder for Deterministic1536Encoder {
    fn id(&self) -> String {
        "deterministic:1536:v1".to_owned()
    }

    fn dims(&self) -> usize {
        DIMS
    }

    fn encode(&self, text: &str) -> Embedding {
        Embedding::new(Self::encode_vec(text))
    }
}

/// Convert `f32` to IEEE-754 binary16 (`u16`) with round-to-nearest-even and subnormals.
fn f32_to_f16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp_raw = ((bits >> 23) & 0xff) as i32;
    let frac = bits & 0x007f_ffff;
    if exp_raw == 255 {
        // Inf or NaN
        return sign | 0x7c00 | if frac != 0 { 0x0200 | ((frac >> 13) as u16) } else { 0 };
    }
    let exp = exp_raw - 127 + 15;
    if exp >= 31 {
        return sign | 0x7c00;
    }
    if exp <= 0 {
        if exp < -10 {
            return sign;
        }
        // Subnormal: implicit leading 1 bit shifted right with round-to-nearest-even
        let mant = frac | 0x0080_0000;
        let shift = (14 - exp) as u32;
        let mut h_frac = (mant >> shift) as u16;
        let rem_mask = (1u32 << shift) - 1;
        let rem = mant & rem_mask;
        let half = 1u32 << (shift - 1);
        if rem > half || (rem == half && (h_frac & 1) != 0) {
            h_frac = h_frac.wrapping_add(1);
        }
        return sign | h_frac;
    }
    // Normal: round-to-nearest-even on top 10 fraction bits
    let mut h_exp = exp as u16;
    let mut h_frac = (frac >> 13) as u16;
    let rem = frac & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && (h_frac & 1) != 0) {
        h_frac += 1;
        if h_frac == 0x0400 {
            h_frac = 0;
            h_exp += 1;
            if h_exp >= 31 {
                return sign | 0x7c00;
            }
        }
    }
    sign | (h_exp << 10) | h_frac
}

fn dir_file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn load_real_turns(max_turns: usize) -> Vec<String> {
    let mut turns = Vec::new();
    // Pull real conversation turns from our already-downloaded LoCoMo + ConvoMem + HotpotQA slices.
    let hp_path = Path::new("services/server/benchmarks/datasets/hotpotqa/hotpotqa_slice.json");
    if let Ok(raw) = fs::read_to_string(hp_path) {
        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw) {
            for case in arr {
                if let Some(paras) = case.get("paragraphs").and_then(Value::as_array) {
                    for p in paras {
                        let title = p.get("title").and_then(Value::as_str).unwrap_or("");
                        let text = p.get("text").and_then(Value::as_str).unwrap_or("");
                        if !text.is_empty() {
                            turns.push(format!("{title}: {text}"));
                        }
                    }
                }
            }
        }
    }
    let cm_path = Path::new("services/server/benchmarks/datasets/convomem/convomem_slice.json");
    if let Ok(raw) = fs::read_to_string(cm_path) {
        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw) {
            for case in arr {
                if let Some(convs) = case.get("conversations").and_then(Value::as_array) {
                    for conv in convs {
                        if let Some(msgs) = conv.get("messages").and_then(Value::as_array) {
                            for chunk in msgs.chunks(4) {
                                let joined: Vec<String> = chunk
                                    .iter()
                                    .filter_map(|m| {
                                        let spk = m.get("speaker")?.as_str()?;
                                        let txt = m.get("text")?.as_str()?;
                                        Some(format!("{spk}: {txt}"))
                                    })
                                    .collect();
                                if !joined.is_empty() {
                                    turns.push(joined.join("\n"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if turns.is_empty() {
        turns.push(
            "User discussed project architecture, deployment latency, and Seal encryption policies for Walrus Memory.".to_owned(),
        );
    }
    // Cycle deterministically if fewer than max_turns
    let base_len = turns.len();
    while turns.len() < max_turns {
        let idx = turns.len();
        let src = turns[idx % base_len].clone();
        turns.push(format!("[session-{idx}] {src}"));
    }
    turns.truncate(max_turns);
    turns
}

fn build_fixture(out_root: &Path, turn_count: usize, turns: &[String]) -> Value {
    let store_dir = out_root.join(format!("store_{turn_count}"));
    let _ = fs::remove_dir_all(&store_dir);
    fs::create_dir_all(&store_dir).expect("create store dir");

    let enc = Deterministic1536Encoder;
    let mut store = Store::open(&store_dir, GraphConfig::default(), &enc).expect("open store");

    // Bootstrap vocabulary + "memory" predicate floor (mirrors TidepoolStorePool::get_or_open).
    let base_ts = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let boot_jts = memwal_server::tidepool::chrono_to_jiff(base_ts).unwrap();
    tidepool_compiler::vocab::bootstrap(&mut store, boot_jts, &enc).expect("bootstrap vocab");

    let mem_floor: tidepool_schema::Schema = serde_json::from_value(json!({
        "ops": [{"op": "declare_floor", "name": "memory", "class": "private"}]
    }))
    .unwrap();
    let floor_ctx = WriteContext::new(Principal::new("host", Tier::Trusted), "bootstrap", boot_jts)
        .on_channel(Channel::Rule);
    tidepool_compiler::commit(&mut store, floor_ctx, mem_floor, &enc).expect("declare memory floor");

    let mut flat_facts_sample: Vec<String> = Vec::new();
    let mut total_facts = 0usize;
    let mut total_edges = 0usize;
    let mut recent_fact_ids: Vec<String> = Vec::new();

    for (i, raw_turn) in turns.iter().take(turn_count).enumerate() {
        let dt = base_ts + Duration::hours(i as i64);
        let jts = memwal_server::tidepool::chrono_to_jiff(dt).unwrap();

        let rec_ctx = WriteContext::new(Principal::new("0xbench_owner", Tier::Trusted), "memwal", jts)
            .on_channel(Channel::Operator)
            .at_clearance(Class::Private);
        let rec_out =
            tidepool_compiler::record(&mut store, rec_ctx, BlobKind::TranscriptSpan, raw_turn, &enc)
                .expect("record turn");
        let source_id = rec_out
            .delta
            .new_nodes
            .first()
            .or_else(|| rec_out.delta.reasserted.first())
            .copied();
        let source_hex = source_id.map(|id| id.to_string());

        // Create 3 realistic structured facts + 2 typed edges per turn (matching Slate V2 rich_graph density).
        let sentences: Vec<&str> = raw_turn
            .split(['.', '\n'])
            .map(str::trim)
            .filter(|s| s.len() >= 18)
            .take(3)
            .collect();
        let mut facts = Vec::new();
        for (fi, sent) in sentences.iter().enumerate() {
            let short: String = sent.chars().take(180).collect();
            if flat_facts_sample.len() < 40 {
                flat_facts_sample.push(short.clone());
            }
            facts.push(UnifiedFact {
                subject: format!("Entity_{}", (i + fi) % 25),
                predicate: match fi {
                    0 => "detail".into(),
                    1 => "preference".into(),
                    _ => "context".into(),
                },
                text: short,
                date: Some(dt.format("%Y-%m-%d").to_string()),
                until: None,
                importance: Some("standard".into()),
                updates_prior_index: None,
                relation: None,
            });
        }
        if facts.is_empty() {
            let short: String = raw_turn.chars().take(180).collect();
            facts.push(UnifiedFact {
                subject: "user".into(),
                predicate: "memory".into(),
                text: short,
                date: Some(dt.format("%Y-%m-%d").to_string()),
                until: None,
                importance: Some("standard".into()),
                updates_prior_index: None,
                relation: None,
            });
        }

        let mut edges = Vec::new();
        if facts.len() >= 2 {
            edges.push(RichEdge {
                kind: "about".into(),
                from: "f0".into(),
                to: "f1".into(),
                confidence: Some(0.9),
            });
        }
        if !recent_fact_ids.is_empty() && i % 5 == 0 {
            edges.push(RichEdge {
                kind: if i % 15 == 0 { "supersedes" } else { "refines" }.into(),
                from: "f0".into(),
                to: "prior:0".into(),
                confidence: Some(0.85),
            });
        }

        let rich = RichGraphExtraction {
            entities: vec![format!("Entity_{}", i % 25)],
            facts,
            edges,
        };
        let (schema, emitted) = compile_rich_graph_to_schema(
            &rich,
            "user",
            &recent_fact_ids,
            source_hex.as_deref(),
            Some(dt),
        );
        total_facts += rich.facts.len();
        total_edges += emitted.len();

        let mut shown = Vec::new();
        if let Some(sid) = source_id {
            shown.push(sid);
        }
        for hex in &recent_fact_ids {
            if let Ok(nid) = hex.parse() {
                shown.push(nid);
            }
        }
        let commit_ctx = WriteContext::new(Principal::new("ed25519_delegate", Tier::Agent), "memwal", jts)
            .at_clearance(Class::Private)
            .shown(Class::Private, shown);
        let out = tidepool_compiler::commit(&mut store, commit_ctx, schema, &enc).expect("commit turn");
        if let Some(f0) = out.delta.labelled.get("f0") {
            recent_fact_ids.insert(0, f0.to_string());
            recent_fact_ids.truncate(5);
        }
    }

    store.flush().expect("flush store");
    drop(store);

    // Export compact binary f32 and f16 vector caches alongside journal.jsonl + graph.json.
    let graph_path = store_dir.join("graph.json");
    let journal_path = store_dir.join("journal.jsonl");
    let graph_json_val: Value =
        serde_json::from_str(&fs::read_to_string(&graph_path).expect("read graph.json"))
            .expect("parse graph.json");
    let total_nodes = graph_json_val
        .pointer("/graph/nodes")
        .and_then(Value::as_object)
        .map(|m| m.len())
        .unwrap_or(0);
    let vec_map = graph_json_val
        .pointer("/graph/embeddings")
        .and_then(Value::as_object);
    let vector_count = vec_map.map(|m| m.len()).unwrap_or(0);

    let mut f32_bytes: Vec<u8> = Vec::with_capacity(vector_count * (32 + DIMS * 4));
    let mut f16_bytes: Vec<u8> = Vec::with_capacity(vector_count * (32 + DIMS * 2));
    if let Some(map) = vec_map {
        for (node_hex, v) in map {
            // 32-byte raw BLAKE3 node id header + packed vector values
            let id_bytes = hex::decode(node_hex).unwrap_or_else(|_| vec![0u8; 32]);
            let mut key32 = [0u8; 32];
            let copy_len = id_bytes.len().min(32);
            key32[..copy_len].copy_from_slice(&id_bytes[..copy_len]);
            f32_bytes.extend_from_slice(&key32);
            f16_bytes.extend_from_slice(&key32);
            if let Some(arr) = v.as_array() {
                for x in arr {
                    let f = x.as_f64().unwrap_or(0.0) as f32;
                    f32_bytes.extend_from_slice(&f.to_le_bytes());
                    f16_bytes.extend_from_slice(&f32_to_f16_bits(f).to_le_bytes());
                }
            }
        }
    }
    let bin_f32_path = store_dir.join("vectors_f32.bin");
    let bin_f16_path = store_dir.join("vectors_f16.bin");
    fs::write(&bin_f32_path, &f32_bytes).expect("write f32 bin");
    fs::write(&bin_f16_path, &f16_bytes).expect("write f16 bin");

    // Measure REAL Rust cold-start hydration timings:
    // (a) Store::open_with loading cached graph.json
    let t_open_cached = Instant::now();
    let cached_store = Store::open_with(
        &store_dir,
        GraphConfig::default(),
        &enc,
        &PersistOptions {
            flush_every: 64,
            rebuild: false,
        },
    )
    .expect("open cached");
    let open_cached_ms = t_open_cached.elapsed().as_secs_f64() * 1000.0;

    // Measure REAL warm in-RAM Tidepool recall latency (20 queries, seeds=10, depth=2, budget=2048, hybrid)
    let reader = Reader::new("0xbench_owner", Class::Private);
    let mut recall_latencies_ms = Vec::with_capacity(20);
    for qi in 0..20 {
        let qtext = format!("Entity_{} detail preference context", qi % 25);
        let t_r = Instant::now();
        let mut q = Query::text(&qtext, 2048);
        q.seeds = 10;
        q.depth = 2;
        let _view = tidepool_query::recall::with_ranking(
            cached_store.graph(),
            &reader,
            &enc,
            &q,
            Ranking::Hybrid,
        );
        recall_latencies_ms.push(t_r.elapsed().as_secs_f64() * 1000.0);
    }
    recall_latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let in_ram_recall_p50_ms = recall_latencies_ms[(recall_latencies_ms.len() - 1) / 2];
    let in_ram_recall_p95_ms = recall_latencies_ms[((recall_latencies_ms.len() - 1) * 95) / 100];
    drop(cached_store);

    // (b) Store::open_with folding journal.jsonl from genesis (rebuild: true)
    // Note: Deterministic1536Encoder mimics instant pre-cached binary vectors (excluding HTTP embed RTT).
    let t_fold = Instant::now();
    let folded_store = Store::open_with(
        &store_dir,
        GraphConfig::default(),
        &enc,
        &PersistOptions {
            flush_every: 64,
            rebuild: true,
        },
    )
    .expect("open rebuild");
    let fold_journal_ms = t_fold.elapsed().as_secs_f64() * 1000.0;
    drop(folded_store);

    let journal_bytes = dir_file_size(&journal_path);
    let graph_bytes = dir_file_size(&graph_path);
    let key_path = store_dir.join("key");
    let config_path = store_dir.join("config.json");
    let key_bytes = dir_file_size(&key_path);
    let config_bytes = dir_file_size(&config_path);

    let meta = json!({
        "turns": turn_count,
        "total_facts": total_facts,
        "total_edges": total_edges,
        "total_nodes": total_nodes,
        "vector_count": vector_count,
        "store_dir": store_dir.to_string_lossy(),
        "files": {
            "key_file": key_path.to_string_lossy(),
            "key_bytes": key_bytes,
            "config_json": config_path.to_string_lossy(),
            "config_bytes": config_bytes,
            "journal_jsonl": journal_path.to_string_lossy(),
            "journal_bytes": journal_bytes,
            "graph_json": graph_path.to_string_lossy(),
            "graph_bytes": graph_bytes,
            "vectors_f32_bin": bin_f32_path.to_string_lossy(),
            "vectors_f32_bytes": f32_bytes.len(),
            "vectors_f16_bin": bin_f16_path.to_string_lossy(),
            "vectors_f16_bytes": f16_bytes.len(),
        },
        "rust_timings_ms": {
            "open_cached_graph_json_ms": (open_cached_ms * 100.0).round() / 100.0,
            "fold_journal_from_genesis_ms": (fold_journal_ms * 100.0).round() / 100.0,
            "in_ram_recall_hybrid_p50_ms": (in_ram_recall_p50_ms * 1000.0).round() / 1000.0,
            "in_ram_recall_hybrid_p95_ms": (in_ram_recall_p95_ms * 1000.0).round() / 1000.0,
        },
        "sample_flat_facts": flat_facts_sample,
    });
    eprintln!(
        "[fixture] turns={turn_count:3} facts={total_facts:4} edges={total_edges:3} nodes={total_nodes:4} vecs={vector_count:4} | journal={:.1}KB graph.json={:.1}KB bin_f16={:.1}KB bin_f32={:.1}KB | open_json={:.1}ms fold_journal={:.1}ms ram_recall_p50={:.3}ms",
        journal_bytes as f64 / 1024.0,
        graph_bytes as f64 / 1024.0,
        f16_bytes.len() as f64 / 1024.0,
        f32_bytes.len() as f64 / 1024.0,
        open_cached_ms,
        fold_journal_ms,
        in_ram_recall_p50_ms,
    );
    meta
}

fn restore_and_verify(dir: &Path, mode: &str) {
    let rebuild = match mode {
        "fold" => true,
        "cached" => false,
        other => panic!("unknown restore mode: {other} (expected 'fold' or 'cached')"),
    };
    let enc = Deterministic1536Encoder;
    let t0 = Instant::now();
    let store = Store::open_with(
        dir,
        GraphConfig::default(),
        &enc,
        &PersistOptions {
            flush_every: 64,
            rebuild,
        },
    )
    .expect("cold restore Store::open_with failed");
    let open_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let reader = Reader::new("0xbench_owner", Class::Private);
    let t_q = Instant::now();
    let mut q = Query::text("Entity_0 detail preference context", 2048);
    q.seeds = 10;
    q.depth = 2;
    let view = tidepool_query::recall::with_ranking(
        store.graph(),
        &reader,
        &enc,
        &q,
        Ranking::Hybrid,
    )
    .expect("cold restore recall failed");
    let first_recall_ms = t_q.elapsed().as_secs_f64() * 1000.0;
    let node_count = store.graph().node_ids().count();
    let live_hits = view.nodes.len();
    drop(store);

    println!(
        "{}",
        json!({
            "dir": dir.to_string_lossy(),
            "mode": mode,
            "open_ms": (open_ms * 100.0).round() / 100.0,
            "first_recall_ms": (first_recall_ms * 1000.0).round() / 1000.0,
            "node_count": node_count,
            "live_recall_hits": live_hits,
        })
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--restore") {
        let dir = PathBuf::from(args.get(2).expect("missing <dir> after --restore"));
        let mode = args.get(3).map(String::as_str).unwrap_or("fold");
        restore_and_verify(&dir, mode);
        return;
    }

    let out_dir = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/walm-tp-fixtures"));
    fs::create_dir_all(&out_dir).expect("create out dir");

    let turns = load_real_turns(500);
    let mut results: HashMap<String, Value> = HashMap::new();
    for &n in &[10usize, 50, 100, 200, 500] {
        let meta = build_fixture(&out_dir, n, &turns);
        results.insert(n.to_string(), meta);
    }

    let summary_path = out_dir.join("fixtures_meta.json");
    fs::write(
        &summary_path,
        serde_json::to_string_pretty(&json!({
            "dims": DIMS,
            "fixtures": results,
        }))
        .unwrap(),
    )
    .expect("write fixtures_meta.json");
    println!("Wrote {}", summary_path.display());
}
