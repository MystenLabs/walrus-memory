//! Schema construction and LLM graph extraction for Tidepool.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use tidepool_memory::graph::Graph;
use tidepool_memory::id::NodeId;
use tidepool_memory::node::{Name, Node, Num};
use tidepool_schema::{NodeRef, Object, Op, Schema};

use crate::services::llm_chat::{ChatCompletionResponse, ChatMessage};
use crate::types::{AppError, Config};

const DEFAULT_TIDEPOOL_EXTRACT_MODEL: &str = "openai/gpt-4o-mini";

#[derive(serde::Serialize)]
struct TidepoolChatRequest {
    model: String,
    messages: Vec<ChatMessage>,
    temperature: f32,
    max_tokens: u32,
    response_format: Value,
}

fn is_hex_address(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() >= 16
        && trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Deterministically convert flat fact strings into a valid Tidepool L0 `Schema`.
///
/// Each non-empty fact becomes a `{"op": "fact", "as": "f<idx>", ...}` operation
/// with `predicate = "memory"` and `object = {"text": fact}`, so callers can map
/// `Delta::labelled["f<idx>"]` back to the fact's `walrus_blob_id`.
/// Use [`collect_candidate_texts`] on the returned `Schema` to pre-embed all
/// rendered texts before calling `tidepool_compiler::commit`.
pub fn schema_from_flat_facts(
    owner_label: &str,
    facts: &[String],
    source_node_hex: Option<&str>,
    occurred_at: Option<DateTime<Utc>>,
) -> Result<Schema, AppError> {
    let subject = if is_hex_address(owner_label) {
        "user".to_owned()
    } else {
        Name::new(owner_label)
            .map(|n| n.as_str().to_owned())
            .unwrap_or_else(|_| "user".to_owned())
    };

    let cites: Vec<Value> = source_node_hex
        .filter(|s| !s.trim().is_empty())
        .map(|hex| vec![Value::String(hex.to_owned())])
        .unwrap_or_default();

    let valid_obj = occurred_at.map(|dt| json!({ "from": dt.to_rfc3339() }));

    let mut ops = Vec::with_capacity(facts.len());
    for (idx, fact) in facts.iter().enumerate() {
        let trimmed = fact.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut op = Map::new();
        op.insert("op".into(), Value::String("fact".into()));
        op.insert("as".into(), Value::String(format!("f{idx}")));
        op.insert("subject".into(), Value::String(subject.clone()));
        op.insert("predicate".into(), Value::String("memory".into()));
        op.insert("object".into(), json!({ "text": trimmed }));
        if !cites.is_empty() {
            op.insert("cites".into(), Value::Array(cites.clone()));
        }
        if let Some(valid) = &valid_obj {
            op.insert("valid".into(), valid.clone());
        }
        ops.push(Value::Object(op));
    }

    Ok(Schema { ops })
}

/// Ask an OpenAI-compatible chat model to extract a Tidepool L0 `Schema`
/// (entities, facts, temporal `valid` intervals, and `qualifies`/`supersedes`
/// edges referencing `prior_facts`).
pub async fn extract_graph_schema_llm(
    http_client: &reqwest::Client,
    config: &Config,
    raw_text: &str,
    extracted_facts: &[String],
    prior_facts: &[(String, String)],
    source_node_hex: Option<&str>,
    occurred_at: Option<DateTime<Utc>>,
) -> Result<Schema, AppError> {
    let api_key = config.openai_api_key.as_deref().ok_or_else(|| {
        AppError::Internal("OPENAI_API_KEY not configured for Tidepool LLM extraction".into())
    })?;

    let model = std::env::var("TIDEPOOL_EXTRACT_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_TIDEPOOL_EXTRACT_MODEL.to_string());

    let mut system = format!(
        "You extract structured memory updates for a knowledge graph.\n\
         {format_help}\n\
         Rules:\n\
         - Output ONLY a single valid JSON object {{\"ops\": [...]}} with NO other top-level keys, markdown fences, or prose.\n\
         - On every \"fact\" op, \"subject\" MUST be a plain entity name string (e.g. \"Caroline\", \"Melanie\", \"user\") or local \"as\" label, NEVER {{\"id\": \"...\"}} or a hex node id. Only use {{\"id\": \"<prior_node_id>\"}} on \"edge\" ops (\"from\" / \"to\").\n\
         - Preserve every concrete fact, entity name, and resolved absolute date from the extracted facts below inside concise fact text objects so no detail or date is lost.\n\
         - Use declared predicates when fitting (name, favorite_restaurant, diet, employer, location, email, memory) or concise snake_case predicates.\n\
         - When a new fact constrains or updates a prior fact, emit an edge of kind \"qualifies\" or \"supersedes\" targeting {{\"id\": \"<prior_node_id>\"}}.\n\
         - Include \"valid\": {{\"from\": \"<YYYY-MM-DD or RFC3339>\"}} on each fact op whenever the text or observation timestamp indicates when the fact happened or became true.",
        format_help = tidepool_schema::FORMAT_HELP,
    );
    if let Some(hex) = source_node_hex.filter(|s| !s.trim().is_empty()) {
        system.push_str(&format!(
            "\n- Include \"cites\": [\"{hex}\"] on every emitted entity, fact, and edge op (inside each op, never at the top level)."
        ));
    }
    if let Some(dt) = occurred_at {
        system.push_str(&format!("\n- Current observation timestamp: {}.", dt.to_rfc3339()));
    }

    let mut user_content = String::new();
    if !prior_facts.is_empty() {
        user_content.push_str("Prior known facts (use these ids ONLY in edge from/to, NEVER as a fact subject):\n");
        for (id, text) in prior_facts {
            user_content.push_str(&format!("- {id}: {text}\n"));
        }
        user_content.push('\n');
    }
    if !extracted_facts.is_empty() {
        user_content.push_str("Extracted facts (preserve all details, speaker names, and resolved dates):\n");
        for f in extracted_facts {
            user_content.push_str(&format!("- {f}\n"));
        }
        user_content.push('\n');
    }
    user_content.push_str("New message to extract:\n");
    user_content.push_str(raw_text);

    let req = TidepoolChatRequest {
        model,
        messages: vec![
            ChatMessage {
                role: "system".into(),
                content: system,
            },
            ChatMessage {
                role: "user".into(),
                content: user_content,
            },
        ],
        temperature: 0.1,
        max_tokens: 2048,
        response_format: json!({ "type": "json_object" }),
    };

    let url = format!("{}/chat/completions", config.openai_api_base.trim_end_matches('/'));
    let resp = http_client
        .post(&url)
        .bearer_auth(api_key)
        .json(&req)
        .send()
        .await
        .map_err(|e| AppError::UpstreamUnavailable(format!("tidepool llm extract request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::UpstreamUnavailable(format!(
            "tidepool llm extract HTTP {status}: {body}"
        )));
    }

    let parsed: ChatCompletionResponse = resp.json().await.map_err(|e| {
        AppError::Internal(format!("tidepool llm extract response parse failed: {e}"))
    })?;

    let raw_content = parsed
        .choices
        .into_iter()
        .next()
        .and_then(|c| c.message.content)
        .unwrap_or_default();
    let cleaned = strip_code_fences(&raw_content);
    let fallback_subject = infer_speaker_subject(raw_text);
    let sanitized = sanitize_schema_json(cleaned, &fallback_subject);
    tidepool_schema::parse_str(&sanitized)
        .map_err(|e| AppError::Internal(format!("tidepool schema parse failed: {e}")))
}

fn infer_speaker_subject(raw_text: &str) -> String {
    if let Some((prefix, _)) = raw_text.split_once(": ") {
        let p = prefix.trim();
        if !p.is_empty()
            && p.len() <= 30
            && !p.contains('\n')
            && !p.contains('.')
            && Name::new(p).is_ok()
        {
            return p.to_owned();
        }
    }
    "user".to_owned()
}

fn looks_like_hex_node_id(s: &str) -> bool {
    s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Normalize minor LLM JSON quirks before passing to `tidepool_schema::parse_str`:
/// - Drop stray top-level keys (e.g., `valid` or `cites` placed beside `ops`) that
///   would otherwise fail `Schema`'s `deny_unknown_fields`.
/// - Strip invalid `class` enum strings inside ops (anything other than
///   `public` / `private` / `secret`) so the compiler defaults clearance cleanly.
/// - Replace accidental `{"id": "<prior_node_id>"}` or raw hex node IDs used as
///   a `"fact"` op's `"subject"` with `fallback_subject` so rendered facts keep a
///   readable entity name instead of an 8-char hex prefix (e.g. `3aad9d53`).
/// - Deduplicate repeated `"as"` labels across ops (which otherwise trigger
///   `error [admit]: duplicate label` and silently drop later facts in a turn)
///   and drop self-referential edges (`from == to`).
fn sanitize_schema_json(raw: &str, fallback_subject: &str) -> String {
    let Ok(Value::Object(mut root)) = serde_json::from_str::<Value>(raw) else {
        return raw.to_owned();
    };
    let Some(Value::Array(ops)) = root.remove("ops") else {
        return raw.to_owned();
    };
    let mut seen_labels: HashSet<String> = HashSet::new();
    let mut cleaned_ops = Vec::with_capacity(ops.len());
    for (idx, mut op) in ops.into_iter().enumerate() {
        if let Value::Object(ref mut map) = op {
            let invalid_class = map.get("class").is_some_and(|v| {
                !matches!(v.as_str(), Some("public" | "private" | "secret"))
            });
            if invalid_class {
                map.remove("class");
            }
            if let Some(label) = map.get("as").and_then(Value::as_str).map(str::to_owned) {
                if !seen_labels.insert(label.clone()) {
                    let unique = format!("{label}_{idx}");
                    seen_labels.insert(unique.clone());
                    map.insert("as".into(), Value::String(unique));
                }
            }
            if map.get("op").and_then(Value::as_str) == Some("fact") {
                let bad_subject = match map.get("subject") {
                    Some(Value::Object(obj)) => obj.contains_key("id"),
                    Some(Value::String(s)) => looks_like_hex_node_id(s),
                    _ => false,
                };
                if bad_subject {
                    map.insert("subject".into(), Value::String(fallback_subject.to_owned()));
                }
            }
            if map.get("op").and_then(Value::as_str) == Some("edge") {
                if map.get("from").is_some() && map.get("from") == map.get("to") {
                    continue;
                }
            }
        }
        cleaned_ops.push(op);
    }
    serde_json::to_string(&json!({ "ops": cleaned_ops })).unwrap_or_else(|_| raw.to_owned())
}

fn strip_code_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let without_lang = rest
            .find('\n')
            .map(|idx| &rest[idx + 1..])
            .unwrap_or(rest);
        without_lang
            .trim_end()
            .strip_suffix("```")
            .map(str::trim)
            .unwrap_or_else(|| without_lang.trim())
    } else {
        trimmed
    }
}

/// Predict the exact `tidepool_memory::render::full` strings that
/// `tidepool_compiler::commit` will pass to `Encoder::encode`, so `BridgeEncoder`
/// can pre-embed them asynchronously with zero cache misses.
pub fn collect_candidate_texts(schema: &Schema, existing_graph: &Graph) -> Vec<String> {
    let parsed_ops: Vec<Op> = schema
        .ops
        .iter()
        .filter_map(|v| serde_json::from_value::<Op>(v.clone()).ok())
        .collect();

    // First pass: map local `"as"` labels on entities to their normalized names.
    let mut labels: HashMap<String, String> = HashMap::new();
    for op in &parsed_ops {
        if let Op::Entity {
            label: Some(label),
            name,
            ..
        } = op
        {
            if let Ok(norm) = Name::new(name) {
                labels.insert(label.clone(), norm.to_string());
            }
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |s: String| {
        if !s.is_empty() && seen.insert(s.clone()) {
            out.push(s);
        }
    };

    for op in &parsed_ops {
        match op {
            Op::Entity { name, .. } => {
                if let Ok(norm) = Name::new(name) {
                    push_unique(norm.to_string());
                }
            }
            Op::Blob { kind, text, .. } => {
                push_unique(format!("{kind}: {text}"));
            }
            Op::Fact {
                subject,
                predicate,
                object,
                ..
            } => {
                let Some(pred_name) = Name::new(predicate).ok().map(|n| n.to_string()) else {
                    continue;
                };
                push_unique(pred_name.clone());

                if let Some(subj_entity) = bare_or_named_entity(subject) {
                    push_unique(subj_entity);
                }
                let Some(subj_rendered) = resolve_ref_name(subject, &labels, existing_graph) else {
                    continue;
                };

                let obj_rendered = match object {
                    Object::Text { text } => format!("{text:?}"),
                    Object::Num { num } => match Num::new(*num) {
                        Ok(n) => n.get().to_string(),
                        Err(_) => continue,
                    },
                    Object::Bool { value } => value.to_string(),
                    Object::Time { time } => match parse_tidepool_instant(time) {
                        Some(ts) => ts.to_string(),
                        None => continue,
                    },
                    Object::Ref(node_ref) => {
                        if let Some(obj_entity) = bare_or_named_entity(node_ref) {
                            push_unique(obj_entity);
                        }
                        match resolve_ref_name(node_ref, &labels, existing_graph) {
                            Some(name) => name,
                            None => continue,
                        }
                    }
                };

                push_unique(format!("{subj_rendered} {pred_name} {obj_rendered}"));
            }
            Op::Edge { from, to, .. } => {
                if let Some(name) = bare_or_named_entity(from) {
                    push_unique(name);
                }
                if let Some(name) = bare_or_named_entity(to) {
                    push_unique(name);
                }
            }
            Op::DeclareKind { name, .. } | Op::DeclareFloor { name, .. } => {
                if let Ok(norm) = Name::new(name) {
                    push_unique(norm.to_string());
                }
            }
        }
    }

    out
}

fn bare_or_named_entity(r: &NodeRef) -> Option<String> {
    match r {
        NodeRef::Bare(name) | NodeRef::Named { name } => {
            Name::new(name).ok().map(|n| n.to_string())
        }
        NodeRef::Local { .. } | NodeRef::Id { .. } => None,
    }
}

fn resolve_ref_name(
    r: &NodeRef,
    labels: &HashMap<String, String>,
    graph: &Graph,
) -> Option<String> {
    match r {
        NodeRef::Bare(name) | NodeRef::Named { name } => {
            Name::new(name).ok().map(|n| n.to_string())
        }
        NodeRef::Local { label } => labels.get(label).cloned(),
        NodeRef::Id { id } => {
            let node_id: NodeId = id.parse().ok()?;
            match graph.record(node_id).map(|rec| &rec.node) {
                Some(Node::Entity { name }) => Some(name.to_string()),
                _ => Some(node_id.short()),
            }
        }
    }
}

fn parse_tidepool_instant(raw: &str) -> Option<jiff::Timestamp> {
    if let Ok(ts) = raw.parse::<jiff::Timestamp>() {
        return Some(ts);
    }
    let date: jiff::civil::Date = raw.parse().ok()?;
    date.to_zoned(jiff::tz::TimeZone::UTC)
        .ok()
        .map(|z| z.timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tidepool_memory::graph::Config as GraphConfig;
    use tidepool_memory::id::AddressKey;

    #[test]
    fn strip_code_fences_handles_json_and_plain() {
        assert_eq!(strip_code_fences("{\"ops\":[]}"), "{\"ops\":[]}");
        assert_eq!(
            strip_code_fences("```json\n{\"ops\":[]}\n```"),
            "{\"ops\":[]}"
        );
        assert_eq!(strip_code_fences("```\n{\"ops\":[]}\n```"), "{\"ops\":[]}");
    }

    #[test]
    fn flat_facts_and_candidate_texts_match_tidepool_render() {
        let dt = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let schema = schema_from_flat_facts(
            "Alice",
            &["Likes dark chocolate".to_string()],
            None,
            Some(dt),
        )
        .unwrap();
        assert_eq!(schema.ops.len(), 1);
        let graph = Graph::new(AddressKey::for_tests(), GraphConfig::default());
        let candidates = collect_candidate_texts(&schema, &graph);
        assert!(candidates.contains(&"Alice".to_string()));
        assert!(candidates.contains(&"memory".to_string()));
        assert!(candidates.contains(&"Alice memory \"Likes dark chocolate\"".to_string()));
    }

    #[test]
    fn flat_facts_maps_sui_hex_address_to_short_user_subject() {
        let sui_owner = "0x5ad4f60b123fa1c7f791b30c5bc08e915f59f612015c54e011139d7a0943c672";
        let schema = schema_from_flat_facts(
            sui_owner,
            &["Likes pour-over coffee".to_string()],
            None,
            None,
        )
        .unwrap();
        let graph = Graph::new(AddressKey::for_tests(), GraphConfig::default());
        let candidates = collect_candidate_texts(&schema, &graph);
        assert!(candidates.contains(&"user memory \"Likes pour-over coffee\"".to_string()));
        assert!(!candidates.iter().any(|c| c.contains("0x5ad4")));
    }

    #[test]
    fn sanitize_schema_json_drops_unknown_top_level_keys_and_bad_class() {
        let dirty = r#"{
            "ops": [
                {"op": "fact", "as": "Caroline", "subject": {"id": "3aad9d5371493b5829705f1ee9ff47b4eb29b1cf1a"}, "predicate": "diet", "object": {"text": "vegan"}, "class": "action"},
                {"op": "fact", "as": "Caroline", "subject": "Caroline", "predicate": "hobby", "object": {"text": "hiking"}},
                {"op": "edge", "kind": "qualifies", "from": {"ref": "Caroline"}, "to": {"ref": "Caroline"}}
            ],
            "valid": {"from": "2026-01-01"},
            "cites": ["deadbeef"]
        }"#;
        let sanitized = sanitize_schema_json(dirty, "Caroline");
        let parsed = tidepool_schema::parse_str(&sanitized).expect("sanitized schema must parse");
        assert_eq!(parsed.ops.len(), 2);
        assert!(parsed.ops[0].get("class").is_none());
        assert_eq!(parsed.ops[0].get("subject").and_then(Value::as_str), Some("Caroline"));
        assert_eq!(parsed.ops[0].get("as").and_then(Value::as_str), Some("Caroline"));
        assert_eq!(parsed.ops[1].get("as").and_then(Value::as_str), Some("Caroline_1"));
        assert_eq!(infer_speaker_subject("Caroline: Hey Mel!"), "Caroline");
        assert_eq!(infer_speaker_subject("Hello without speaker"), "user");
    }
}
