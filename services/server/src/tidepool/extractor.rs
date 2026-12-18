//! Schema construction and LLM graph extraction for Tidepool.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use tidepool_memory::graph::Graph;
use tidepool_memory::id::NodeId;
use tidepool_memory::node::{Name, Node, Num};
use tidepool_schema::{NodeRef, Object, Op, Schema};

use crate::services::llm_chat::{ChatCompletionRequest, ChatCompletionResponse, ChatMessage};
use crate::types::{AppError, Config};

const TIDEPOOL_EXTRACT_MODEL: &str = "openai/gpt-4o-mini";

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
    let subject = Name::new(owner_label)
        .map(|n| n.as_str().to_owned())
        .unwrap_or_else(|_| "user".to_owned());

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
    prior_facts: &[(String, String)],
    source_node_hex: Option<&str>,
    occurred_at: Option<DateTime<Utc>>,
) -> Result<Schema, AppError> {
    let api_key = config.openai_api_key.as_deref().ok_or_else(|| {
        AppError::Internal("OPENAI_API_KEY not configured for Tidepool LLM extraction".into())
    })?;

    let mut system = format!(
        "You extract structured memory updates for a knowledge graph.\n\
         {format_help}\n\
         Rules:\n\
         - Output ONLY a single valid JSON object {{\"ops\": [...]}} with no markdown fences or prose.\n\
         - Use declared predicates when fitting (name, favorite_restaurant, diet, employer, location, email, memory) or concise snake_case predicates.\n\
         - When a new fact constrains or updates a prior fact, emit an edge of kind \"qualifies\" or \"supersedes\" targeting {{\"id\": \"<prior_node_id>\"}}.\n\
         - Include \"valid\": {{\"from\": \"<RFC3339 or YYYY-MM-DD>\"}} when the text states when a fact became true.",
        format_help = tidepool_schema::FORMAT_HELP,
    );
    if let Some(hex) = source_node_hex.filter(|s| !s.trim().is_empty()) {
        system.push_str(&format!(
            "\n- Include \"cites\": [\"{hex}\"] on every emitted entity, fact, and edge."
        ));
    }
    if let Some(dt) = occurred_at {
        system.push_str(&format!("\n- Current observation timestamp: {}.", dt.to_rfc3339()));
    }

    let mut user_content = String::new();
    if !prior_facts.is_empty() {
        user_content.push_str("Prior known facts (id: text):\n");
        for (id, text) in prior_facts {
            user_content.push_str(&format!("- {id}: {text}\n"));
        }
        user_content.push('\n');
    }
    user_content.push_str("New message to extract:\n");
    user_content.push_str(raw_text);

    let req = ChatCompletionRequest {
        model: TIDEPOOL_EXTRACT_MODEL.to_string(),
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
        max_tokens: 1500,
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
    tidepool_schema::parse_str(cleaned)
        .map_err(|e| AppError::Internal(format!("tidepool schema parse failed: {e}")))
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
}
