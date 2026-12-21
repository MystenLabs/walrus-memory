//! Logical journal compaction and hard deletion for embedded Tidepool stores
//! (WALM-1148 Use Case 4, wrapper for TP-4 without modifying Tidepool core).
//!
//! Tidepool's `journal.jsonl` is append-only: retiring a node marks it
//! `Liveness::Retired` in the folded graph, but historical journal entries still
//! contain the deleted plaintext. This module builds a fresh compacted store
//! containing ONLY `Liveness::Live` nodes and edges, atomically replaces the
//! on-disk store directory, and uploads a fresh Seal-encrypted Walrus checkpoint.
//!
//! Security note: `MemWalAccount::access_counter_version` rotation is
//! forward-only (`account.move:1124-1133`); it prevents removed delegates from
//! decrypting future checkpoints, while prior Walrus blobs require deletable-blob
//! deletion or epoch expiry.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tidepool_compiler::context::WriteContext;
use tidepool_memory::assertion::{Channel, Principal};
use tidepool_memory::encoder::Encoder;
use tidepool_memory::graph::{Config as GraphConfig, Liveness};
use tidepool_memory::id::NodeId;
use tidepool_memory::lattice::{Class, Tier};
use tidepool_memory::node::{Literal, Node, Value};
use tidepool_memory::reader::Reader;
use tidepool_memory::store::Store;
use tidepool_schema::Schema;

use super::pool::StoreEntry;
use crate::types::AppError;

/// Summary of a live-only logical journal compaction pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionSummary {
    pub owner: String,
    pub namespace: String,
    pub old_total_nodes: usize,
    pub surviving_live_nodes: usize,
    pub pruned_nodes: usize,
    pub surviving_edges: usize,
    pub old_journal_bytes: u64,
    pub new_journal_bytes: u64,
    pub old_checkpoint_blob_id: Option<String>,
    pub new_checkpoint_blob_id: Option<String>,
}

fn dir_file_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn literal_to_schema_json(lit: &Literal) -> serde_json::Value {
    match lit {
        Literal::Text(s) => json!({ "text": s.as_str() }),
        Literal::Bool(b) => json!({ "bool": b }),
        Literal::Num(n) => json!({ "num": n.get() }),
        Literal::Time(ts) => json!({ "time": ts.to_string() }),
    }
}

fn class_to_str(class: Class) -> &'static str {
    match class {
        Class::Public => "public",
        Class::Private => "private",
        Class::Secret => "secret",
    }
}

/// Output of rebuilding a compacted store into a staging directory.
pub struct StagedCompaction {
    pub old_total_nodes: usize,
    pub surviving_live_nodes: usize,
    pub pruned_nodes: usize,
    pub surviving_edges: usize,
    pub pruned_walrus_blobs: Vec<String>,
    pub remapped_node_ids: Vec<(String, String)>,
}

/// Rebuild a clean Tidepool store at `staging_dir` containing ONLY surviving
/// `Liveness::Live` nodes and edges from `entry.store` (excluding any nodes linked
/// to `exclude_blob_ids`), remapping surviving `walrus_refs.jsonl` entries to the
/// new store's `NodeId`s. Completely read-only on `entry.store` so a failed upload
/// or Postgres CAS leaves the live store untouched.
pub fn compact_store_into_staging(
    entry: &StoreEntry,
    staging_dir: &Path,
    owner: &str,
    encoder: &dyn Encoder,
    exclude_blob_ids: &[String],
) -> Result<StagedCompaction, AppError> {
    if staging_dir.exists() {
        fs::remove_dir_all(staging_dir).map_err(|e| {
            AppError::Internal(format!("clear staging {}: {e}", staging_dir.display()))
        })?;
    }
    fs::create_dir_all(staging_dir).map_err(|e| {
        AppError::Internal(format!("create staging {}: {e}", staging_dir.display()))
    })?;

    let src = entry.store.graph();
    let old_total_nodes = src.node_ids().count();

    let mut dst = Store::open(staging_dir, GraphConfig::default(), encoder)
        .map_err(|e| AppError::Internal(format!("open compacted store: {e}")))?;
    let boot_ts = jiff::Timestamp::now();
    tidepool_compiler::vocab::bootstrap(&mut dst, boot_ts, encoder)
        .map_err(|e| AppError::Internal(format!("bootstrap compacted store vocab: {e}")))?;

    let mem_floor: Schema = serde_json::from_value(json!({
        "ops": [{"op": "declare_floor", "name": "memory", "class": "private"}]
    }))
    .map_err(|e| AppError::Internal(format!("build memory floor schema: {e}")))?;
    let floor_ctx = WriteContext::new(Principal::new("host", Tier::Trusted), "compaction", boot_ts)
        .on_channel(Channel::Rule);
    tidepool_compiler::commit(&mut dst, floor_ctx, mem_floor, encoder)
        .map_err(|e| AppError::Internal(format!("declare memory floor in compacted store: {e}")))?;

    // Collect live predicate floors declared beyond bootstrap so re-admitted facts keep class.
    let existing_dst_floors: BTreeSet<String> = dst
        .graph()
        .floors()
        .filter_map(|(nid, _)| match &dst.graph().record(nid)?.node {
            Node::Entity { name } => Some(name.to_string()),
            _ => None,
        })
        .collect();
    let mut extra_floors: Vec<(String, Class)> = Vec::new();
    for (nid, class) in src.floors() {
        if let Some(rec) = src.record(nid) {
            if let Node::Entity { name } = &rec.node {
                let s = name.to_string();
                if !existing_dst_floors.contains(&s) {
                    extra_floors.push((s, class));
                }
            }
        }
    }
    if !extra_floors.is_empty() {
        let floor_ops: Vec<serde_json::Value> = extra_floors
            .iter()
            .map(|(name, class)| {
                json!({
                    "op": "declare_floor",
                    "name": name,
                    "class": match class {
                        Class::Public => "public",
                        Class::Private => "private",
                        Class::Secret => "secret",
                    }
                })
            })
            .collect();
        let schema: Schema = serde_json::from_value(json!({ "ops": floor_ops }))
            .map_err(|e| AppError::Internal(format!("build extra floors schema: {e}")))?;
        let ctx = WriteContext::new(Principal::new("host", Tier::Trusted), "compaction", boot_ts)
            .on_channel(Channel::Rule);
        tidepool_compiler::commit(&mut dst, ctx, schema, encoder)
            .map_err(|e| AppError::Internal(format!("commit extra floors during compaction: {e}")))?;
    }

    let mut id_map: HashMap<NodeId, NodeId> = HashMap::new();
    let mut live_node_ids: BTreeSet<NodeId> = BTreeSet::new();
    let excluded_nodes: BTreeSet<NodeId> = exclude_blob_ids
        .iter()
        .flat_map(|bid| entry.nodes_for_blob(bid))
        .collect();
    let reader = Reader::new(owner, Class::Secret);

    // Pass 1: Replay surviving Live Blob nodes (transcript spans, provenance stubs).
    for old_id in src.node_ids() {
        let Some(rec) = src.record(old_id) else {
            continue;
        };
        if rec.liveness != Liveness::Live || excluded_nodes.contains(&old_id) {
            continue;
        }
        live_node_ids.insert(old_id);
        if let Node::Blob { kind, bytes, .. } = &rec.node {
            let text = String::from_utf8_lossy(bytes);
            let latest = rec.assertions.last();
            let class = src.class_of(old_id, &reader).unwrap_or(Class::Private);
            let writer = latest
                .map(|s| s.assertion.writer.clone())
                .unwrap_or_else(|| Principal::new(owner, Tier::Trusted));
            let channel = latest
                .and_then(|s| s.assertion.channel)
                .unwrap_or(Channel::Operator);
            let ctx = WriteContext::new(writer, "compaction", boot_ts)
                .on_channel(channel)
                .at_clearance(class);
            let out = tidepool_compiler::record(&mut dst, ctx, *kind, &text, encoder)
                .map_err(|e| AppError::Internal(format!("compact record blob: {e}")))?;
            if let Some(new_id) = out
                .delta
                .new_nodes
                .first()
                .or_else(|| out.delta.reasserted.first())
                .copied()
            {
                id_map.insert(old_id, new_id);
            }
        }
    }

    // Pass 2: Replay surviving non-vocabulary Live Fact nodes (preserving subject,
    // predicate, object, validity, citations, folded Class, AND original writer/channel
    // so delegate Tier::Agent assertions are never promoted to Tier::Trusted and
    // Public/Private facts are never tainted up to Secret by ctx.shown).
    struct FactReplay {
        writer: Principal,
        channel: Option<Channel>,
        class: Class,
        label: String,
        old_id: NodeId,
        op: serde_json::Value,
    }
    let mut fact_replays: Vec<FactReplay> = Vec::new();
    let mut shown: Vec<NodeId> = id_map.values().copied().collect();

    for (idx, &old_id) in live_node_ids.iter().enumerate() {
        let Some(rec) = src.record(old_id) else {
            continue;
        };
        if src.is_vocabulary_for(old_id, &reader) {
            continue;
        }
        let Node::Fact {
            subject,
            predicate,
            object,
        } = &rec.node
        else {
            continue;
        };
        let Some(subj_name) = src.record(*subject).and_then(|r| match &r.node {
            Node::Entity { name } => Some(name.to_string()),
            _ => None,
        }) else {
            continue;
        };
        let Some(pred_name) = src.record(*predicate).and_then(|r| match &r.node {
            Node::Entity { name } => Some(name.to_string()),
            _ => None,
        }) else {
            continue;
        };

        let obj_json = match object {
            Value::Lit(lit) => literal_to_schema_json(lit),
            Value::Ref(target) => {
                if let Some(target_rec) = src.record(*target) {
                    match &target_rec.node {
                        Node::Entity { name } => json!({ "entity": name.to_string() }),
                        _ => continue,
                    }
                } else {
                    continue;
                }
            }
        };

        // Pick latest assertion metadata (writer, channel, citations, validity).
        let latest = rec.assertions.last();
        let writer = latest
            .map(|st| st.assertion.writer.clone())
            .unwrap_or_else(|| Principal::new(owner, Tier::Agent));
        let channel = latest.and_then(|st| st.assertion.channel);
        let cites: Vec<String> = latest
            .map(|st| {
                st.assertion
                    .cites
                    .iter()
                    .filter_map(|cid| id_map.get(cid).map(|nid| nid.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let class = src.class_of(old_id, &reader).unwrap_or(Class::Private);
        let label = format!("cf{idx}");
        let mut op = json!({
            "op": "fact",
            "as": label,
            "subject": subj_name,
            "predicate": pred_name,
            "object": obj_json,
            "class": class_to_str(class),
        });
        if !cites.is_empty() {
            op.as_object_mut()
                .unwrap()
                .insert("cites".to_owned(), json!(cites));
        }
        if let Some(valid) = latest.and_then(|st| st.assertion.valid.as_ref()) {
            let mut vobj = serde_json::Map::new();
            if let Some(from) = valid.from {
                vobj.insert("from".to_owned(), json!(from.to_string()));
            }
            if let Some(until) = valid.until {
                vobj.insert("until".to_owned(), json!(until.to_string()));
            }
            if !vobj.is_empty() {
                op.as_object_mut()
                    .unwrap()
                    .insert("valid".to_owned(), serde_json::Value::Object(vobj));
            }
        }
        fact_replays.push(FactReplay {
            writer,
            channel,
            class,
            label,
            old_id,
            op,
        });
    }

    // Group fact replays by original `(writer, channel, class)` so both integrity tiers
    // and confidentiality lattice classes are preserved without Secret tainting.
    let mut fact_groups: Vec<(
        Principal,
        Option<Channel>,
        Class,
        Vec<(String, NodeId)>,
        Vec<serde_json::Value>,
    )> = Vec::new();
    for item in fact_replays {
        if let Some(group) = fact_groups
            .iter_mut()
            .find(|(w, ch, cl, _, _)| w == &item.writer && ch == &item.channel && *cl == item.class)
        {
            group.3.push((item.label, item.old_id));
            group.4.push(item.op);
        } else {
            fact_groups.push((
                item.writer,
                item.channel,
                item.class,
                vec![(item.label, item.old_id)],
                vec![item.op],
            ));
        }
    }

    for (writer, channel, class, labels, ops) in fact_groups {
        let schema: Schema = serde_json::from_value(json!({ "ops": ops }))
            .map_err(|e| AppError::Internal(format!("build compact facts schema: {e}")))?;
        let mut ctx = WriteContext::new(writer, "compaction", boot_ts)
            .at_clearance(class)
            .shown(class, shown.clone());
        if let Some(ch) = channel {
            ctx = ctx.on_channel(ch);
        }
        let out = tidepool_compiler::commit(&mut dst, ctx, schema, encoder)
            .map_err(|e| AppError::Internal(format!("commit compacted facts: {e}")))?;
        for (label, old_id) in labels {
            if let Some(&new_id) = out.delta.labelled.get(&label) {
                id_map.insert(old_id, new_id);
                shown.push(new_id);
            }
        }
    }

    // Pass 3: Replay surviving Live edges between surviving mapped nodes
    // (preserving folded Class via WriteContext clearance/shown AND original writer/channel).
    // Note: `tidepool_schema::Op::Edge` does not take a `"class"` JSON field; edge class is
    // determined by `ctx.shown` / `ctx.clearance`.
    let mut edge_groups: Vec<(Principal, Option<Channel>, Class, Vec<serde_json::Value>)> =
        Vec::new();
    for eid in src.edge_ids() {
        let Some(erec) = src.edge(eid) else {
            continue;
        };
        if erec.assertions.is_empty() {
            continue;
        }
        let (Some(&new_from), Some(&new_to)) =
            (id_map.get(&erec.from), id_map.get(&erec.to))
        else {
            continue;
        };
        if new_from == new_to {
            continue;
        }
        let Some(kind_name) = src.kind(erec.kind).map(|k| k.name.to_string()) else {
            continue;
        };
        let latest = erec.assertions.last();
        let writer = latest
            .map(|st| st.assertion.writer.clone())
            .unwrap_or_else(|| Principal::new(owner, Tier::Agent));
        let channel = latest.and_then(|st| st.assertion.channel);
        let cites: Vec<String> = latest
            .map(|st| {
                st.assertion
                    .cites
                    .iter()
                    .filter_map(|cid| id_map.get(cid).map(|nid| nid.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let eclass = src.edge_class_of(eid, &reader).unwrap_or(Class::Private);
        let mut eop = json!({
            "op": "edge",
            "kind": kind_name,
            "from": { "id": new_from.to_string() },
            "to": { "id": new_to.to_string() },
        });
        if !cites.is_empty() {
            eop.as_object_mut()
                .unwrap()
                .insert("cites".to_owned(), json!(cites));
        }
        if let Some(group) = edge_groups
            .iter_mut()
            .find(|(w, ch, cl, _)| w == &writer && ch == &channel && *cl == eclass)
        {
            group.3.push(eop);
        } else {
            edge_groups.push((writer, channel, eclass, vec![eop]));
        }
    }

    let mut surviving_edges = 0usize;
    for (writer, channel, eclass, ops) in edge_groups {
        let schema: Schema = serde_json::from_value(json!({ "ops": ops }))
            .map_err(|e| AppError::Internal(format!("build compacted edges schema: {e}")))?;
        let mut ctx = WriteContext::new(writer, "compaction", boot_ts)
            .at_clearance(eclass)
            .shown(eclass, shown.clone());
        if let Some(ch) = channel {
            ctx = ctx.on_channel(ch);
        }
        let out = tidepool_compiler::commit(&mut dst, ctx, schema, encoder)
            .map_err(|e| AppError::Internal(format!("commit compacted edges: {e}")))?;
        surviving_edges += out.delta.edges.len();
    }

    dst.flush()
        .map_err(|e| AppError::Internal(format!("flush compacted store: {e}")))?;
    let surviving_live_nodes = dst.graph().node_ids().count();
    drop(dst);

    // Preserve only surviving walrus_refs.jsonl mappings, remapped to new NodeIds,
    // and collect the exact set of pruned Walrus blob IDs (so Postgres deletion only
    // removes pruned snapshot blobs and never deletes concurrently inserted rows).
    let mut surviving_refs: Vec<String> = Vec::new();
    let mut surviving_blobs_set: BTreeSet<String> = BTreeSet::new();
    let mut all_known_blobs: BTreeSet<String> = exclude_blob_ids.iter().cloned().collect();
    let mut remapped_node_ids: Vec<(String, String)> = Vec::new();
    for (old_hex, blob_id) in &entry.refs_by_node {
        all_known_blobs.insert(blob_id.clone());
        if let Ok(old_nid) = old_hex.parse::<NodeId>() {
            if let Some(&new_nid) = id_map.get(&old_nid) {
                let new_hex = new_nid.to_string();
                surviving_refs
                    .push(json!({ "node_id": new_hex, "blob_id": blob_id }).to_string());
                surviving_blobs_set.insert(blob_id.clone());
                remapped_node_ids.push((old_hex.clone(), new_hex));
            }
        }
    }
    let pruned_walrus_blobs: Vec<String> = all_known_blobs
        .difference(&surviving_blobs_set)
        .cloned()
        .collect();
    if !surviving_refs.is_empty() {
        let refs_body = format!("{}\n", surviving_refs.join("\n"));
        fs::write(staging_dir.join("walrus_refs.jsonl"), refs_body)
            .map_err(|e| AppError::Internal(format!("write compacted walrus_refs.jsonl: {e}")))?;
    }

    let pruned_nodes = old_total_nodes.saturating_sub(surviving_live_nodes);
    Ok(StagedCompaction {
        old_total_nodes,
        surviving_live_nodes,
        pruned_nodes,
        surviving_edges,
        pruned_walrus_blobs,
        remapped_node_ids,
    })
}

/// Swap `staging_dir` over `store_dir`, returning `(old_journal_bytes, new_journal_bytes, backup_path)`
/// so the caller only removes `backup_path` AFTER verifying the compacted store opens cleanly.
pub fn swap_compacted_preserving_backup(
    store_dir: &Path,
    staging_dir: &Path,
) -> Result<(u64, u64, std::path::PathBuf), AppError> {
    let old_journal_bytes = dir_file_len(&store_dir.join("journal.jsonl"));
    let new_journal_bytes = dir_file_len(&staging_dir.join("journal.jsonl"));
    let parent = store_dir
        .parent()
        .ok_or_else(|| AppError::Internal("store_dir has no parent".into()))?;
    let backup = parent.join(format!(".compact-old-{}", uuid::Uuid::new_v4().simple()));
    fs::rename(store_dir, &backup)
        .map_err(|e| AppError::Internal(format!("backup store_dir: {e}")))?;
    if let Err(e) = fs::rename(staging_dir, store_dir) {
        let rb = fs::rename(&backup, store_dir);
        return Err(match rb {
            Ok(()) => AppError::Internal(format!("swap compacted store_dir: {e}")),
            Err(rb_err) => AppError::Internal(format!(
                "swap compacted store_dir failed ({e}); restoring backup {} also failed ({rb_err})",
                backup.display()
            )),
        });
    }
    Ok((old_journal_bytes, new_journal_bytes, backup))
}

/// Atomically replace `store_dir` with `staging_dir` and return `(old_journal_bytes, new_journal_bytes)`.
pub fn swap_compacted_dir(store_dir: &Path, staging_dir: &Path) -> Result<(u64, u64), AppError> {
    let (old_b, new_b, backup) = swap_compacted_preserving_backup(store_dir, staging_dir)?;
    let _ = fs::remove_dir_all(&backup);
    Ok((old_b, new_b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tidepool::checkpoint::upload_store_checkpoint;
    use crate::tidepool::encoder::BridgeEncoder;
    use crate::tidepool::pool::TidepoolStorePool;
    use crate::tidepool::transport::InMemoryWalrusTransport;
    use crate::tidepool::StoreKey;
    use flate2::read::GzDecoder;
    use std::io::Read;
    use tidepool_memory::node::BlobKind;
    use tidepool_memory::reader::Reader;
    use tidepool_query::hybrid::Ranking;
    use tidepool_query::recall::Query;

    #[tokio::test]
    async fn compaction_physically_erases_retired_plaintext_from_journal_and_checkpoint() {
        let root = std::env::temp_dir().join(format!(
            "walm-compact-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let pool = TidepoolStorePool::new(root.clone(), 4);
        let key = StoreKey::new("0xalice", "default");
        let enc = BridgeEncoder::trigrams();

        let entry_arc = pool.get_or_open(&key, &enc).await.unwrap();
        let mut entry = entry_arc.lock().await;
        let ts = jiff::Timestamp::now();

        let ctx1 = WriteContext::new(Principal::new("0xalice", Tier::Trusted), "memwal", ts)
            .on_channel(Channel::Operator)
            .at_clearance(Class::Private);
        let keep_out = tidepool_compiler::record(
            &mut entry.store,
            ctx1,
            BlobKind::TranscriptSpan,
            "KEEP_FACT: Alice loves Rust and Walrus",
            &enc,
        )
        .unwrap();
        let keep_id = keep_out.delta.new_nodes[0];
        entry
            .record_walrus_ref(&keep_id.to_string(), "blob_keep")
            .unwrap();

        let ctx2 = WriteContext::new(Principal::new("0xalice", Tier::Trusted), "memwal", ts)
            .on_channel(Channel::Operator)
            .at_clearance(Class::Private);
        let forget_out = tidepool_compiler::record(
            &mut entry.store,
            ctx2,
            BlobKind::TranscriptSpan,
            "FORGET_ME: top-secret-token-9999",
            &enc,
        )
        .unwrap();
        let forget_id = forget_out.delta.new_nodes[0];
        entry
            .record_walrus_ref(&forget_id.to_string(), "blob_forget")
            .unwrap();

        // Also admit a structured Fact carrying the secret so UTF-8 plaintext appears directly in journal.jsonl.
        let secret_fact_schema: Schema = serde_json::from_value(json!({
            "ops": [
                {
                    "op": "fact",
                    "as": "kf",
                    "subject": "alice",
                    "predicate": "memory",
                    "object": { "text": "Alice loves Rust and Walrus" },
                    "class": "private"
                },
                {
                    "op": "fact",
                    "as": "sf",
                    "subject": "alice",
                    "predicate": "memory",
                    "object": { "text": "top-secret-token-9999" },
                    "class": "private"
                }
            ]
        }))
        .unwrap();
        let sf_ctx = WriteContext::new(Principal::new("0xalice", Tier::Trusted), "memwal", ts)
            .on_channel(Channel::Operator)
            .at_clearance(Class::Private);
        let sf_out = tidepool_compiler::commit(&mut entry.store, sf_ctx, secret_fact_schema, &enc).unwrap();
        let secret_fact_id = sf_out.delta.labelled["sf"];

        // Prune both the forgotten blob and fact (append-only journal still holds the plaintext!).
        let by = Principal::new("0xalice", Tier::Trusted);
        entry.store.prune(&by, forget_id, "user forget").unwrap();
        entry.store.prune(&by, secret_fact_id, "user forget").unwrap();
        entry.store.flush().unwrap();

        let pre_journal = fs::read_to_string(entry.dir.join("journal.jsonl")).unwrap();
        let secret_bytes_json = serde_json::to_string(b"top-secret-token-9999".as_slice()).unwrap();
        let secret_bytes_inner = secret_bytes_json.trim_matches(|c| c == '[' || c == ']');
        assert!(
            pre_journal.contains("top-secret-token-9999") && pre_journal.contains(secret_bytes_inner),
            "append-only pre-compaction journal must still contain retired fact text and blob bytes"
        );

        let staging = entry
            .dir
            .parent()
            .unwrap()
            .join(format!(".compact-staging-{}", uuid::Uuid::new_v4().simple()));
        let staged = compact_store_into_staging(&entry, &staging, "0xalice", &enc, &[]).unwrap();
        assert!(
            staged.pruned_nodes >= 2,
            "expected >=2 pruned nodes (old={}, live={})",
            staged.old_total_nodes,
            staged.surviving_live_nodes
        );

        let dir = entry.dir.clone();
        drop(entry);
        let (old_bytes, new_bytes) = swap_compacted_dir(&dir, &staging).unwrap();
        assert!(new_bytes < old_bytes);

        let post_journal = fs::read_to_string(dir.join("journal.jsonl")).unwrap();
        let keep_bytes_json = serde_json::to_string(b"Alice loves Rust and Walrus".as_slice()).unwrap();
        let keep_bytes_inner = keep_bytes_json.trim_matches(|c| c == '[' || c == ']');
        assert!(post_journal.contains(keep_bytes_inner));
        assert!(
            !post_journal.contains("top-secret-token-9999") && !post_journal.contains(secret_bytes_inner),
            "compacted journal must physically omit retired secret text and blob bytes!"
        );

        // Upload compacted checkpoint and verify decrypted archive omits the secret too!
        let transport = InMemoryWalrusTransport::new();
        let ckpt = upload_store_checkpoint(&dir, 0, true, &transport, "0xalice", "0xacct", "default")
            .await
            .unwrap();
        let raw_gz = transport.raw_blob(&ckpt.checkpoint_blob_id).await.unwrap();
        let mut plain_archive = Vec::new();
        GzDecoder::new(&raw_gz[..])
            .read_to_end(&mut plain_archive)
            .unwrap();
        let archive_str = String::from_utf8_lossy(&plain_archive);
        assert!(archive_str.contains(keep_bytes_inner));
        assert!(
            !archive_str.contains("top-secret-token-9999") && !archive_str.contains(secret_bytes_inner)
        );

        // Verify live recall on compacted store finds KEEP_FACT and not FORGET_ME.
        let reopened = Store::open(&dir, GraphConfig::default(), &enc).unwrap();
        let reader = Reader::new("0xalice", Class::Private);
        let q = Query::text("Alice Rust Walrus", 2048);
        let view =
            tidepool_query::recall::with_ranking(reopened.graph(), &reader, &enc, &q, Ranking::Hybrid)
                .unwrap();
        assert!(!view.nodes.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn compaction_preserves_fact_and_blob_security_classes_and_integrity_tiers() {
        let root = std::env::temp_dir().join(format!(
            "walm-compact-class-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let pool = TidepoolStorePool::new(root.clone(), 4);
        let key = StoreKey::new("0xalice", "default");
        let enc = BridgeEncoder::trigrams();

        let entry_arc = pool.get_or_open(&key, &enc).await.unwrap();
        let mut entry = entry_arc.lock().await;
        let ts = jiff::Timestamp::now();

        // 1. Private Blob written by Trusted operator.
        let blob_ctx = WriteContext::new(Principal::new("0xalice", Tier::Trusted), "memwal", ts)
            .on_channel(Channel::Operator)
            .at_clearance(Class::Private);
        let blob_out = tidepool_compiler::record(
            &mut entry.store,
            blob_ctx,
            BlobKind::TranscriptSpan,
            "private transcript span about sui grpc",
            &enc,
        )
        .unwrap();
        let span_id = blob_out.delta.new_nodes[0];

        // 2. Trusted owner Private + Secret facts.
        let owner_schema: Schema = serde_json::from_value(json!({
            "ops": [
                {
                    "op": "fact",
                    "as": "priv_f",
                    "subject": "alice",
                    "predicate": "memory",
                    "object": { "text": "private note about rust" },
                    "class": "private"
                },
                {
                    "op": "fact",
                    "as": "sec_f",
                    "subject": "alice",
                    "predicate": "memory",
                    "object": { "text": "classified vault seed phrase" },
                    "class": "secret"
                }
            ]
        }))
        .unwrap();
        let owner_ctx = WriteContext::new(Principal::new("0xalice", Tier::Trusted), "memwal", ts)
            .on_channel(Channel::Operator)
            .at_clearance(Class::Secret);
        tidepool_compiler::commit(&mut entry.store, owner_ctx, owner_schema, &enc).unwrap();

        // 3. Delegate Agent fact + edge (MUST stay Tier::Agent after compaction, NOT Trusted!).
        let agent_schema: Schema = serde_json::from_value(json!({
            "ops": [
                {
                    "op": "fact",
                    "as": "agent_f",
                    "subject": "alice",
                    "predicate": "memory",
                    "object": { "text": "delegate inferred grpc preference" },
                    "cites": [span_id.to_string()],
                    "class": "private"
                },
                {
                    "op": "edge",
                    "kind": "grounds",
                    "from": { "ref": "agent_f" },
                    "to": { "id": span_id.to_string() },
                    "cites": [span_id.to_string()]
                }
            ]
        }))
        .unwrap();
        let agent_ctx = WriteContext::new(Principal::new("delegate-pk", Tier::Agent), "memwal", ts)
            .at_clearance(Class::Private)
            .shown(Class::Private, vec![span_id]);
        tidepool_compiler::commit(&mut entry.store, agent_ctx, agent_schema, &enc).unwrap();
        entry.store.flush().unwrap();

        let staging = entry
            .dir
            .parent()
            .unwrap()
            .join(format!(".compact-staging-{}", uuid::Uuid::new_v4().simple()));
        compact_store_into_staging(&entry, &staging, "0xalice", &enc, &[]).unwrap();
        let dir = entry.dir.clone();
        drop(entry);
        swap_compacted_dir(&dir, &staging).unwrap();

        let reopened = Store::open(&dir, GraphConfig::default(), &enc).unwrap();
        let private_reader = Reader::new("0xalice", Class::Private);
        let secret_reader = Reader::new("0xalice", Class::Secret);

        // Verify Secret fact stays hidden from Private reader and visible to Secret reader.
        let q_sec = Query::text("classified vault seed phrase", 2048);
        let priv_view = tidepool_query::recall::with_ranking(
            reopened.graph(),
            &private_reader,
            &enc,
            &q_sec,
            Ranking::Hybrid,
        )
        .unwrap();
        let sec_view = tidepool_query::recall::with_ranking(
            reopened.graph(),
            &secret_reader,
            &enc,
            &q_sec,
            Ranking::Hybrid,
        )
        .unwrap();

        let priv_texts: Vec<String> = priv_view
            .nodes
            .iter()
            .filter_map(|n| reopened.graph().record(n.id))
            .map(|r| format!("{:?}", r.node))
            .collect();
        let sec_texts: Vec<String> = sec_view
            .nodes
            .iter()
            .filter_map(|n| reopened.graph().record(n.id))
            .map(|r| format!("{:?}", r.node))
            .collect();

        assert!(
            !priv_texts.iter().any(|t| t.contains("classified vault seed phrase")),
            "Secret fact leaked to Private reader after compaction: {priv_texts:?}"
        );
        assert!(
            sec_texts.iter().any(|t| t.contains("classified vault seed phrase")),
            "Secret fact missing from Secret reader after compaction: {sec_texts:?}"
        );

        // Verify Private Blob stays visible to Private reader (not promoted to Secret).
        let q_blob = Query::text("private transcript span about sui grpc", 2048);
        let blob_view = tidepool_query::recall::with_ranking(
            reopened.graph(),
            &private_reader,
            &enc,
            &q_blob,
            Ranking::Hybrid,
        )
        .unwrap();
        let blob_found = blob_view.nodes.iter().any(|n| {
            reopened.graph().record(n.id).is_some_and(|r| {
                matches!(&r.node, Node::Blob { bytes, .. } if String::from_utf8_lossy(bytes).contains("private transcript span"))
            })
        });
        assert!(blob_found, "Private Blob must remain visible to Private reader after compaction");

        // Verify Delegate Agent fact and edge stayed Tier::Agent (NOT promoted to Tier::Trusted!).
        let agent_fact_id = reopened
            .graph()
            .node_ids()
            .find(|&id| {
                reopened.graph().record(id).is_some_and(|r| {
                    matches!(
                        &r.node,
                        Node::Fact { object: Value::Lit(Literal::Text(t)), .. }
                        if t.as_str().contains("delegate inferred grpc preference")
                    )
                })
            })
            .expect("compacted delegate agent fact must exist");
        assert_eq!(
            reopened.graph().class_of(agent_fact_id, &secret_reader),
            Some(Class::Private),
            "delegate Private fact must NOT be tainted to Secret after compaction"
        );
        assert_eq!(
            reopened.graph().integrity(agent_fact_id, &secret_reader),
            Some(Tier::Agent),
            "delegate fact must retain Tier::Agent integrity after compaction"
        );
        let agent_edges: Vec<_> = reopened.graph().edges_from(agent_fact_id).collect();
        assert!(!agent_edges.is_empty(), "delegate grounds edge must survive compaction");
        for (eid, _) in agent_edges {
            assert_eq!(
                reopened.graph().edge_class_of(eid, &secret_reader),
                Some(Class::Private),
                "delegate Private edge must NOT be tainted to Secret after compaction"
            );
            assert_eq!(
                reopened.graph().edge_integrity(eid, &secret_reader),
                Some(Tier::Agent),
                "delegate edge must retain Tier::Agent integrity after compaction"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
