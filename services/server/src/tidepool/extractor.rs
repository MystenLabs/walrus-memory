//! Schema construction and LLM graph extraction for Tidepool.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use tidepool_memory::graph::Graph;
use tidepool_memory::id::NodeId;
use tidepool_memory::node::{Name, Node, Num};
use tidepool_schema::{NodeRef, Object, Op, Schema};

use crate::services::extractor::{
    ExtractedFact, IMPORTANCE_STANDARD, IMPORTANCE_TRIVIAL, IMPORTANCE_VITAL, MAX_ANALYZE_FACTS,
};
use crate::services::llm_chat::{ChatCompletionResponse, ChatMessage};
use crate::types::{AppError, Config};

const DEFAULT_TIDEPOOL_EXTRACT_MODEL: &str = "openai/gpt-4o-mini";

/// All 12 non-destructive relational/causal edge kinds in Tidepool's built-in vocabulary.
/// Excludes `same_as` (identity merge) and treats `supersedes` (`destroys = true`)
/// under a strict verified-prior-fact guard.
pub const SAFE_NON_DESTRUCTIVE_EDGES: &[&str] = &[
    "about",
    "action",
    "because",
    "chose",
    "contradicts",
    "grounds",
    "isa",
    "outcome",
    "qualifies",
    "question",
    "refines",
    "rejected",
];

/// Deserialize an optional integer tolerating LLM quirks (`null`, `"null"`, `""`, `"3"`, `3`).
fn deserialize_opt_usize<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => Ok(n.as_u64().map(|v| v as usize)),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") || trimmed.eq_ignore_ascii_case("none") {
                Ok(None)
            } else {
                Ok(trimmed.parse::<usize>().ok())
            }
        }
        _ => Ok(None),
    }
}

/// Deserialize an optional float tolerating LLM quirks (`null`, `"null"`, `"0.9"`, `0.9`).
fn deserialize_opt_f32<'de, D>(deserializer: D) -> Result<Option<f32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => Ok(n.as_f64().map(|v| v as f32)),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                Ok(None)
            } else {
                Ok(trimmed.parse::<f32>().ok())
            }
        }
        _ => Ok(None),
    }
}

use serde::Deserialize as _;

/// Minimal, model-agnostic domain schema returned by the unified single-pass
/// LLM extractor. Deterministic Rust compiles this into both Tidepool L0
/// `Schema` ops (zero compiler quirks across models) and Walrus Memory
/// `ExtractedFact` rows (eliminating the redundant dual LLM call).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct UnifiedExtraction {
    #[serde(default)]
    pub facts: Vec<UnifiedFact>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct UnifiedFact {
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub predicate: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub date: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub importance: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_usize")]
    pub updates_prior_index: Option<usize>,
    #[serde(default)]
    pub relation: Option<String>,
}

/// Rich graph extraction contract letting capable LLMs derive entities,
/// temporally bounded facts, and typed relational/causal edges across all 12
/// non-destructive Tidepool kinds plus guarded `supersedes` on verified prior
/// facts, while blocking host-only `declare_kind`/`declare_floor`, `blob`,
/// and `same_as`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct RichGraphExtraction {
    #[serde(default)]
    pub entities: Vec<String>,
    #[serde(default)]
    pub facts: Vec<UnifiedFact>,
    #[serde(default)]
    pub edges: Vec<RichEdge>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct RichEdge {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default, deserialize_with = "deserialize_opt_f32")]
    pub confidence: Option<f32>,
}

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

/// Extract the first balanced `{ ... }` JSON object from an LLM response,
/// tolerating markdown fences and leading or trailing prose.
pub fn extract_balanced_json_object(raw: &str) -> Option<&str> {
    let cleaned = strip_code_fences(raw);
    let start = cleaned.find('{')?;
    let bytes = cleaned.as_bytes();
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escaped = false;
    for (offset, &b) in bytes[start..].iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&cleaned[start..=start + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn resolve_extract_model(model_override: &str) -> String {
    if !model_override.trim().is_empty() {
        model_override.trim().to_owned()
    } else {
        std::env::var("TIDEPOOL_EXTRACT_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TIDEPOOL_EXTRACT_MODEL.to_string())
    }
}

/// Execute a JSON extraction chat request with bounded diagnostic retries.
/// On parse or policy rejection, appends the exact rejection diagnostic as a
/// follow-up turn (matching Tidepool's Pi extension pattern) up to `max_retries`.
async fn call_chat_with_diagnostic_retry<T, F>(
    http_client: &reqwest::Client,
    config: &Config,
    model: &str,
    system: &str,
    user_content: &str,
    max_retries: usize,
    mut validator: F,
) -> Result<(T, usize), AppError>
where
    F: FnMut(&str) -> Result<T, String>,
{
    let api_key = config.openai_api_key.as_deref().ok_or_else(|| {
        AppError::Internal("OPENAI_API_KEY not configured for Tidepool extraction".into())
    })?;
    let url = format!("{}/chat/completions", config.openai_api_base.trim_end_matches('/'));

    let mut history: Vec<(String, String)> = vec![
        ("system".into(), system.to_owned()),
        ("user".into(), user_content.to_owned()),
    ];

    let mut last_err = String::from("extraction failed");
    for attempt in 0..=max_retries {
        let req = TidepoolChatRequest {
            model: model.to_owned(),
            messages: history
                .iter()
                .map(|(role, content)| ChatMessage {
                    role: role.clone(),
                    content: content.clone(),
                })
                .collect(),
            temperature: 0.1,
            max_tokens: 2048,
            response_format: json!({ "type": "json_object" }),
        };

        let resp = http_client
            .post(&url)
            .bearer_auth(api_key)
            .json(&req)
            .send()
            .await
            .map_err(|e| AppError::UpstreamUnavailable(format!("tidepool extract request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::UpstreamUnavailable(format!(
                "tidepool extract HTTP {status}: {body}"
            )));
        }

        let parsed: ChatCompletionResponse = resp.json().await.map_err(|e| {
            AppError::Internal(format!("tidepool extract response parse failed: {e}"))
        })?;

        let raw_content = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .unwrap_or_default();

        match validator(&raw_content) {
            Ok(value) => return Ok((value, attempt)),
            Err(rejection) => {
                last_err = rejection.clone();
                if attempt < max_retries {
                    let prev_preview: String = raw_content.chars().take(1500).collect();
                    history.push((
                        "assistant".into(),
                        if prev_preview.is_empty() {
                            "(empty response)".to_owned()
                        } else {
                            prev_preview
                        },
                    ));
                    history.push((
                        "user".into(),
                        format!(
                            "Your previous response was rejected: {rejection}\n\
                             Return ONLY a single corrected valid JSON object matching the requested schema, with no prose before or after the JSON."
                        ),
                    ));
                }
            }
        }
    }

    Err(AppError::Internal(format!(
        "tidepool extraction failed after {} attempt(s): {last_err}",
        max_retries + 1
    )))
}

/// Single-pass model-agnostic extractor for unified Tidepool + Walrus Memory
/// ingestion, hardened with balanced JSON extraction and diagnostic retry.
pub async fn extract_unified_llm(
    http_client: &reqwest::Client,
    config: &Config,
    model_override: &str,
    raw_text: &str,
    prior_facts: &[(String, String)],
    occurred_at: Option<DateTime<Utc>>,
    max_retries: usize,
) -> Result<(UnifiedExtraction, usize), AppError> {
    let model = resolve_extract_model(model_override);

    let mut system = String::from(
        "You extract complete, self-contained memorable facts from a conversation turn.\n\
         Output ONLY a valid JSON object matching this exact shape:\n\
         {\"facts\": [{\"subject\": \"<entity or speaker name>\", \"predicate\": \"<short snake_case verb/topic>\", \"text\": \"<complete self-contained sentence>\", \"date\": \"<YYYY-MM-DD or null>\", \"until\": \"<YYYY-MM-DD or null>\", \"importance\": \"vital|standard|trivial\", \"updates_prior_index\": <integer index or null>, \"relation\": \"supersedes|qualifies|null\"}]}\n\
         Rules:\n\
         - Output {\"facts\": []} ONLY when the turn is a pure one-line greeting/acknowledgment with zero personal details, events, plans, feelings, preferences, relationships, or activities. Preserve casual personal mentions (hobbies, trips, family, friends, pets, events, plans, tastes) so conversational memory is not lost.\n\
         - Every \"text\" MUST be a complete, self-contained sentence that keeps the speaker's real name, exact numbers, concrete items/lists, entity names, and resolved absolute dates (e.g. \"User caught 7 largemouth bass with Alex at Lake Michigan on 10 July 2023 (2023-07-10)\"). NEVER drop nouns, numbers, or book/item titles.\n\
         - If a turn lists specific recommendations, steps, counts, or numbered items (e.g., job lists or game details), preserve the key concrete items and counts inside the fact text.\n\
         - Resolve relative dates (\"yesterday\", \"last Saturday\", \"next month\") into explicit absolute dates inside \"text\" and set \"date\" to \"YYYY-MM-DD\" using the observation timestamp when provided.\n\
         - Skip facts that are exact duplicates of the numbered prior facts below.\n\
         - Set \"updates_prior_index\" (integer 0..N-1) and \"relation\": \"supersedes\" ONLY when the new fact directly replaces a mutable current state (current city, job, diet, total count). NEVER supersede a distinct past event (e.g. an earlier trip or earlier meeting).\n\
         - Set \"updates_prior_index\" and \"relation\": \"qualifies\" when a new fact constrains or adds a caveat to a prior fact (e.g. a dietary restriction qualifying a favorite restaurant).\n\
         - Keep \"subject\" to a short name (e.g. \"Caroline\", \"Melanie\", \"user\") and \"predicate\" to a short snake_case label (e.g. \"memory\", \"location\", \"diet\", \"hobby\", \"attended\", \"preference\").",
    );
    if let Some(dt) = occurred_at {
        system.push_str(&format!(
            "\n- Observation timestamp for resolving relative dates: {} (UTC, {}).",
            dt.to_rfc3339(),
            dt.format("%A, %d %B %Y")
        ));
    }

    let mut user_content = String::new();
    if !prior_facts.is_empty() {
        user_content.push_str("Prior known facts (reference by integer index ONLY when superseding or qualifying):\n");
        for (idx, (_, text)) in prior_facts.iter().enumerate() {
            user_content.push_str(&format!("[{idx}] {text}\n"));
        }
        user_content.push('\n');
    }
    user_content.push_str("Conversation turn:\n");
    user_content.push_str(raw_text);

    call_chat_with_diagnostic_retry(
        http_client,
        config,
        &model,
        &system,
        &user_content,
        max_retries,
        |raw| {
            let json_str = extract_balanced_json_object(raw)
                .ok_or_else(|| "no valid JSON object {...} found in output".to_owned())?;
            let mut extraction: UnifiedExtraction = serde_json::from_str(json_str)
                .map_err(|e| format!("JSON schema parse error: {e}"))?;
            extraction.facts.retain(|f| !f.text.trim().is_empty());
            extraction.facts.truncate(MAX_ANALYZE_FACTS);
            Ok(extraction)
        },
    )
    .await
}

/// Full 1-pass LLM-derived graph extractor allowing entities, temporally bounded
/// facts, and typed relational/causal edges across all 12 non-destructive Tidepool
/// edge kinds plus guarded `supersedes` targeting verified prior facts only.
/// Blocks host-only `declare_kind`/`declare_floor`, `blob`, and `same_as`.
pub async fn extract_rich_graph_llm(
    http_client: &reqwest::Client,
    config: &Config,
    model_override: &str,
    raw_text: &str,
    prior_facts: &[(String, String)],
    occurred_at: Option<DateTime<Utc>>,
    max_retries: usize,
) -> Result<(RichGraphExtraction, usize), AppError> {
    let model = resolve_extract_model(model_override);

    let mut system = String::from(
        "You extract a rich, canonical knowledge-graph update from a conversation or passage.\n\
         Output ONLY a valid JSON object matching this exact shape:\n\
         {\n\
           \"entities\": [\"<canonical person, place, org, project, book, or concept name>\", ...],\n\
           \"facts\": [{\"subject\": \"<entity or speaker name>\", \"predicate\": \"<short snake_case label>\", \"text\": \"<complete self-contained sentence>\", \"date\": \"<YYYY-MM-DD or null>\", \"until\": \"<YYYY-MM-DD or null>\", \"importance\": \"vital|standard|trivial\", \"updates_prior_index\": <integer index or null>, \"relation\": \"supersedes|qualifies|contradicts|refines|grounds|because|null\"}],\n\
           \"edges\": [{\"kind\": \"<edge_kind>\", \"from\": \"<f0|f1|...|entity_name>\", \"to\": \"<f0|f1|...|prior:0|entity_name>\", \"confidence\": 0.0..1.0}]\n\
         }\n\
         Allowed edge kinds:\n\
         - Non-destructive relational/causal edges: about, isa, qualifies, contradicts, refines, grounds (decision rests on requirement), because (action/attempt rests on reason), chose, rejected, question, action, outcome.\n\
         - Guarded update edge: supersedes (ONLY allowed when \"to\" is \"prior:<index>\" for a verified prior fact whose current mutable state is directly replaced — NEVER supersede a distinct past event, entity, or unverified id).\n\
         - FORBIDDEN operations: do NOT emit declare_kind, declare_floor, blob, or same_as.\n\
         Rules:\n\
         - Output {\"entities\": [], \"facts\": [], \"edges\": []} ONLY for pure greetings/filler with zero personal details, events, plans, preferences, or factual content. Preserve casual personal details (hobbies, friends, family, plans, places, feelings) and multi-hop bridge entities (people, locations, works, organizations).\n\
         - Every fact \"text\" MUST be a complete, self-contained sentence preserving real speaker/entity names, exact numbers, concrete list items, and resolved absolute dates.\n\
         - Reference facts emitted in THIS turn as \"f0\", \"f1\", ... (matching their 0-based index in \"facts\"). Reference prior known facts as \"prior:0\", \"prior:1\", ... (matching their index below). Connect multi-hop facts and shared entities with typed \"edges\" (e.g. \"about\", \"isa\", \"grounds\", \"because\", \"qualifies\", \"refines\", \"contradicts\", \"outcome\", \"chose\", \"rejected\").\n\
         - Resolve relative dates into explicit absolute dates inside \"text\" and set \"date\" to \"YYYY-MM-DD\" using the observation timestamp when provided.\n\
         - Skip facts that are exact duplicates of prior facts.",
    );
    if let Some(dt) = occurred_at {
        system.push_str(&format!(
            "\n- Observation timestamp for resolving relative dates: {} (UTC, {}).",
            dt.to_rfc3339(),
            dt.format("%A, %d %B %Y")
        ));
    }

    let mut user_content = String::new();
    if !prior_facts.is_empty() {
        user_content.push_str("Prior known facts (reference as prior:0, prior:1, ... in edges or by integer index in updates_prior_index):\n");
        for (idx, (_, text)) in prior_facts.iter().enumerate() {
            user_content.push_str(&format!("[{idx}] {text}\n"));
        }
        user_content.push('\n');
    }
    user_content.push_str("Input text:\n");
    user_content.push_str(raw_text);

    let prior_count = prior_facts.len();
    call_chat_with_diagnostic_retry(
        http_client,
        config,
        &model,
        &system,
        &user_content,
        max_retries,
        |raw| {
            let json_str = extract_balanced_json_object(raw)
                .ok_or_else(|| "no valid JSON object {...} found in output".to_owned())?;
            let mut extraction: RichGraphExtraction = serde_json::from_str(json_str)
                .map_err(|e| format!("JSON schema parse error: {e}"))?;
            extraction.facts.retain(|f| !f.text.trim().is_empty());
            extraction.facts.truncate(MAX_ANALYZE_FACTS);

            // Enforce dangerous-op policy strictly so diagnostic retry corrects bad edges.
            for edge in &extraction.edges {
                let kind = edge.kind.trim().to_ascii_lowercase();
                if kind == "same_as" || kind == "declare_kind" || kind == "declare_floor" || kind == "blob" {
                    return Err(format!("forbidden edge/op kind {kind:?} (destructive or host-only ops are blocked)"));
                }
                if kind == "supersedes" {
                    let target = edge.to.trim();
                    let valid_prior = target
                        .strip_prefix("prior:")
                        .and_then(|s| s.parse::<usize>().ok())
                        .is_some_and(|idx| idx < prior_count);
                    if !valid_prior {
                        return Err(format!(
                            "forbidden supersedes target {target:?}; supersedes may only target a verified prior fact prior:<0..{}>",
                            prior_count.saturating_sub(1)
                        ));
                    }
                }
            }
            Ok(extraction)
        },
    )
    .await
}

/// Compile a `RichGraphExtraction` deterministically into valid Tidepool L0 ops
/// (explicit `entity` nodes, `fact` nodes with `as: "f<idx>"`, temporal `valid`,
/// and all safe relational/causal edges + guarded `supersedes`).
/// Returns `(Schema, emitted_edge_kinds)`.
pub fn compile_rich_graph_to_schema(
    extraction: &RichGraphExtraction,
    fallback_subject: &str,
    prior_ids: &[String],
    source_node_hex: Option<&str>,
    occurred_at: Option<DateTime<Utc>>,
) -> (Schema, Vec<String>) {
    let cites: Vec<Value> = source_node_hex
        .filter(|s| !s.trim().is_empty())
        .map(|hex| vec![Value::String(hex.to_owned())])
        .unwrap_or_default();

    let default_valid = occurred_at.map(|dt| json!({ "from": dt.to_rfc3339() }));
    let mut ops = Vec::with_capacity(extraction.entities.len() + extraction.facts.len() * 2 + extraction.edges.len());
    let mut emitted_edge_kinds = Vec::new();
    let mut seen_entities: HashSet<String> = HashSet::new();

    // 1. Emit canonical entities declared by the LLM.
    for raw_ent in &extraction.entities {
        let trimmed = raw_ent.trim();
        if trimmed.is_empty() || is_hex_address(trimmed) || looks_like_hex_node_id(trimmed) {
            continue;
        }
        if let Ok(name) = Name::new(trimmed) {
            let norm = name.as_str().to_owned();
            if seen_entities.insert(norm.clone()) {
                let mut op = Map::new();
                op.insert("op".into(), Value::String("entity".into()));
                op.insert("name".into(), Value::String(norm));
                if !cites.is_empty() {
                    op.insert("cites".into(), Value::Array(cites.clone()));
                }
                ops.push(Value::Object(op));
            }
        }
    }

    // 2. Emit facts with stable `as: "f<idx>"` labels (1:1 with Walrus blob_id pairs).
    let mut valid_fact_labels: HashSet<String> = HashSet::new();
    for (idx, fact) in extraction.facts.iter().enumerate() {
        let trimmed = fact.text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let label = format!("f{idx}");
        valid_fact_labels.insert(label.clone());
        let subject = sanitize_entity_name(&fact.subject, fallback_subject);
        let predicate = sanitize_predicate_name(&fact.predicate);

        let valid_from = fact
            .date
            .as_deref()
            .and_then(|d| {
                let d = d.trim();
                (d.parse::<jiff::Timestamp>().is_ok() || d.parse::<jiff::civil::Date>().is_ok())
                    .then(|| d.to_owned())
            });
        let valid_until = fact
            .until
            .as_deref()
            .and_then(|d| {
                let d = d.trim();
                (d.parse::<jiff::Timestamp>().is_ok() || d.parse::<jiff::civil::Date>().is_ok())
                    .then(|| d.to_owned())
            });
        let valid_obj = if valid_from.is_some() || valid_until.is_some() {
            let mut vmap = Map::new();
            if let Some(f) = valid_from {
                vmap.insert("from".into(), Value::String(f));
            }
            if let Some(u) = valid_until {
                vmap.insert("until".into(), Value::String(u));
            }
            Some(Value::Object(vmap))
        } else {
            default_valid.clone()
        };

        let mut op = Map::new();
        op.insert("op".into(), Value::String("fact".into()));
        op.insert("as".into(), Value::String(label.clone()));
        op.insert("subject".into(), Value::String(subject));
        op.insert("predicate".into(), Value::String(predicate));
        op.insert("object".into(), json!({ "text": trimmed }));
        if !cites.is_empty() {
            op.insert("cites".into(), Value::Array(cites.clone()));
        }
        if let Some(valid) = valid_obj {
            op.insert("valid".into(), valid);
        }
        ops.push(Value::Object(op));

        // Optional inline relation on the fact itself.
        if let (Some(prior_idx), Some(rel_raw)) = (fact.updates_prior_index, fact.relation.as_deref()) {
            let rel = rel_raw.trim().to_ascii_lowercase();
            let allowed = rel == "supersedes" || SAFE_NON_DESTRUCTIVE_EDGES.contains(&rel.as_str());
            if allowed {
                if let Some(prior_hex) = prior_ids.get(prior_idx).filter(|s| s.len() == 64) {
                    let mut edge = Map::new();
                    edge.insert("op".into(), Value::String("edge".into()));
                    edge.insert("kind".into(), Value::String(rel.clone()));
                    edge.insert("from".into(), json!({ "ref": label }));
                    edge.insert("to".into(), json!({ "id": prior_hex }));
                    if !cites.is_empty() {
                        edge.insert("cites".into(), Value::Array(cites.clone()));
                    }
                    ops.push(Value::Object(edge));
                    emitted_edge_kinds.push(rel);
                }
            }
        }
    }

    // Helper to resolve an edge endpoint ("f0", "prior:0", or entity name) to a Tidepool NodeRef JSON value.
    let resolve_endpoint = |raw: &str| -> Option<(Value, bool)> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if valid_fact_labels.contains(trimmed) {
            return Some((json!({ "ref": trimmed }), false));
        }
        if let Some(idx_str) = trimmed.strip_prefix("prior:") {
            let idx = idx_str.parse::<usize>().ok()?;
            let hex = prior_ids.get(idx).filter(|s| s.len() == 64)?;
            return Some((json!({ "id": hex }), true));
        }
        if !is_hex_address(trimmed) && !looks_like_hex_node_id(trimmed) {
            if let Ok(name) = Name::new(trimmed) {
                return Some((Value::String(name.as_str().to_owned()), false));
            }
        }
        None
    };

    // 3. Emit explicit relational/causal edges from `extraction.edges`.
    let mut seen_edges: HashSet<(String, String, String)> = HashSet::new();
    for edge in &extraction.edges {
        let kind = edge.kind.trim().to_ascii_lowercase();
        let is_supersedes = kind == "supersedes";
        if !is_supersedes && !SAFE_NON_DESTRUCTIVE_EDGES.contains(&kind.as_str()) {
            continue;
        }
        let Some((from_val, _)) = resolve_endpoint(&edge.from) else {
            continue;
        };
        let Some((to_val, to_is_verified_prior)) = resolve_endpoint(&edge.to) else {
            continue;
        };
        if is_supersedes && !to_is_verified_prior {
            continue;
        }
        if from_val == to_val {
            continue;
        }
        let dedup_key = (kind.clone(), from_val.to_string(), to_val.to_string());
        if !seen_edges.insert(dedup_key) {
            continue;
        }
        let mut op = Map::new();
        op.insert("op".into(), Value::String("edge".into()));
        op.insert("kind".into(), Value::String(kind.clone()));
        op.insert("from".into(), from_val);
        op.insert("to".into(), to_val);
        if let Some(conf) = edge.confidence.filter(|c| (0.0..=1.0).contains(c)) {
            op.insert("confidence".into(), json!(conf));
        }
        if !cites.is_empty() {
            op.insert("cites".into(), Value::Array(cites.clone()));
        }
        ops.push(Value::Object(op));
        emitted_edge_kinds.push(kind);
    }

    (Schema { ops }, emitted_edge_kinds)
}

/// Validate and normalize direct LLM-authored Tidepool L0 JSON (`{"ops": [...]}`)
/// under the Pi-partial dangerous-op policy:
/// - BLOCKS `declare_kind`, `declare_floor`, `blob`, `same_as`
/// - BLOCKS any `supersedes` edge whose target is not in the verified `prior_ids` set
/// - Returns `(Schema, ExtractedFact list for PG/Walrus, emitted_edge_kinds)` or an
///   exact rejection diagnostic string for retry.
pub fn validate_and_filter_raw_l0(
    raw: &str,
    fallback_subject: &str,
    prior_ids: &[String],
    source_node_hex: Option<&str>,
    occurred_at: Option<DateTime<Utc>>,
) -> Result<(Schema, Vec<ExtractedFact>, Vec<String>), String> {
    let json_str = extract_balanced_json_object(raw)
        .ok_or_else(|| "no valid JSON object {...} found in output".to_owned())?;
    let mut root: Map<String, Value> = serde_json::from_str(json_str)
        .map_err(|e| format!("JSON parse error: {e}"))?;
    let ops_val = root
        .remove("ops")
        .ok_or_else(|| "missing required top-level \"ops\" array".to_owned())?;
    let ops = ops_val
        .as_array()
        .ok_or_else(|| "\"ops\" must be a JSON array".to_owned())?;

    let verified_priors: HashSet<&str> = prior_ids.iter().map(String::as_str).collect();
    let cites: Vec<Value> = source_node_hex
        .filter(|s| !s.trim().is_empty())
        .map(|hex| vec![Value::String(hex.to_owned())])
        .unwrap_or_default();
    let default_valid = occurred_at.map(|dt| json!({ "from": dt.to_rfc3339() }));

    let mut label_remap: HashMap<String, String> = HashMap::new();
    let mut seen_labels: HashSet<String> = HashSet::new();
    let mut cleaned_ops: Vec<Value> = Vec::with_capacity(ops.len());
    let mut extracted_facts: Vec<ExtractedFact> = Vec::new();
    let mut edge_kinds: Vec<String> = Vec::new();

    // First pass: validate op types, block dangerous ops, assign stable f<idx> labels to facts.
    for (idx, raw_op) in ops.iter().enumerate() {
        let map = raw_op
            .as_object()
            .ok_or_else(|| format!("ops[{idx}] must be a JSON object"))?;
        let op_kind = map
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("ops[{idx}] missing string \"op\" field"))?;

        match op_kind {
            "declare_kind" | "declare_floor" | "blob" => {
                return Err(format!(
                    "ops[{idx}] emitted forbidden op {op_kind:?}; only entity, fact, and safe edge ops are allowed"
                ));
            }
            "entity" => {
                let mut m = map.clone();
                if m.get("class").is_some_and(|v| !matches!(v.as_str(), Some("public" | "private" | "secret"))) {
                    m.remove("class");
                }
                if let Some(lbl) = m.get("as").and_then(Value::as_str).map(str::to_owned) {
                    if !seen_labels.insert(lbl.clone()) {
                        let uniq = format!("{lbl}_{idx}");
                        seen_labels.insert(uniq.clone());
                        label_remap.insert(lbl, uniq.clone());
                        m.insert("as".into(), Value::String(uniq));
                    }
                }
                if !cites.is_empty() {
                    m.insert("cites".into(), Value::Array(cites.clone()));
                }
                cleaned_ops.push(Value::Object(m));
            }
            "fact" => {
                if extracted_facts.len() >= MAX_ANALYZE_FACTS {
                    continue;
                }
                let mut m = map.clone();
                if m.get("class").is_some_and(|v| !matches!(v.as_str(), Some("public" | "private" | "secret"))) {
                    m.remove("class");
                }
                let fact_idx = extracted_facts.len();
                let stable_label = format!("f{fact_idx}");
                if let Some(orig_lbl) = m.get("as").and_then(Value::as_str).map(str::to_owned) {
                    label_remap.insert(orig_lbl, stable_label.clone());
                }
                seen_labels.insert(stable_label.clone());
                m.insert("as".into(), Value::String(stable_label));

                // Guard against hex node IDs as fact subjects.
                let bad_subject = match m.get("subject") {
                    Some(Value::Object(obj)) => obj.contains_key("id"),
                    Some(Value::String(s)) => looks_like_hex_node_id(s) || is_hex_address(s),
                    _ => false,
                };
                if bad_subject {
                    m.insert("subject".into(), Value::String(fallback_subject.to_owned()));
                }
                if !cites.is_empty() {
                    m.insert("cites".into(), Value::Array(cites.clone()));
                }
                if !m.contains_key("valid") {
                    if let Some(v) = &default_valid {
                        m.insert("valid".into(), v.clone());
                    }
                }

                // Build human-readable ExtractedFact for PG/Walrus dual storage.
                let subj_str = match m.get("subject") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Object(o)) => o
                        .get("name")
                        .or_else(|| o.get("ref"))
                        .and_then(Value::as_str)
                        .unwrap_or(fallback_subject)
                        .to_owned(),
                    _ => fallback_subject.to_owned(),
                };
                let pred_str = m
                    .get("predicate")
                    .and_then(Value::as_str)
                    .unwrap_or("memory");
                let obj_str = match m.get("object") {
                    Some(Value::Object(o)) => {
                        if let Some(t) = o.get("text").and_then(Value::as_str) {
                            t.to_owned()
                        } else if let Some(n) = o.get("name").and_then(Value::as_str) {
                            n.to_owned()
                        } else if let Some(v) = o.get("num") {
                            v.to_string()
                        } else if let Some(v) = o.get("bool") {
                            v.to_string()
                        } else if let Some(t) = o.get("time").and_then(Value::as_str) {
                            t.to_owned()
                        } else if let Some(r) = o.get("ref").and_then(Value::as_str) {
                            r.to_owned()
                        } else {
                            String::new()
                        }
                    }
                    Some(Value::String(s)) => s.clone(),
                    _ => String::new(),
                };
                let fact_text = if obj_str.len() > 24 && obj_str.contains(' ') {
                    obj_str
                } else {
                    format!("{subj_str} {pred_str} {obj_str}").trim().to_owned()
                };
                if !fact_text.is_empty() {
                    extracted_facts.push(ExtractedFact {
                        text: fact_text,
                        importance: IMPORTANCE_STANDARD,
                    });
                    cleaned_ops.push(Value::Object(m));
                }
            }
            "edge" => {
                let mut m = map.clone();
                let kind = m
                    .get("kind")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .ok_or_else(|| format!("ops[{idx}] edge missing string \"kind\""))?;
                if kind == "same_as" {
                    return Err(format!("ops[{idx}] emitted forbidden edge kind \"same_as\""));
                }
                if kind != "supersedes" && !SAFE_NON_DESTRUCTIVE_EDGES.contains(&kind.as_str()) {
                    return Err(format!("ops[{idx}] emitted unknown or forbidden edge kind {kind:?}"));
                }
                // Remap any {"ref": orig} labels to updated labels.
                for field in ["from", "to"] {
                    if let Some(Value::Object(obj)) = m.get_mut(field) {
                        if let Some(orig) = obj.get("ref").and_then(Value::as_str).map(str::to_owned) {
                            if let Some(mapped) = label_remap.get(&orig) {
                                obj.insert("ref".into(), Value::String(mapped.clone()));
                            }
                        }
                    }
                }
                if kind == "supersedes" {
                    let target_hex = m
                        .get("to")
                        .and_then(Value::as_object)
                        .and_then(|o| o.get("id"))
                        .and_then(Value::as_str);
                    if !target_hex.is_some_and(|h| verified_priors.contains(h)) {
                        return Err(format!(
                            "ops[{idx}] supersedes target must be {{\"id\": \"<verified_prior_fact_id>\"}} from the provided prior facts"
                        ));
                    }
                }
                if m.get("from").is_some() && m.get("from") == m.get("to") {
                    continue;
                }
                if !cites.is_empty() {
                    m.insert("cites".into(), Value::Array(cites.clone()));
                }
                m.insert("kind".into(), Value::String(kind.clone()));
                edge_kinds.push(kind);
                cleaned_ops.push(Value::Object(m));
            }
            other => {
                return Err(format!("ops[{idx}] unknown op {other:?}"));
            }
        }
    }

    let serialized = serde_json::to_string(&json!({ "ops": cleaned_ops }))
        .map_err(|e| format!("failed to serialize filtered L0 schema: {e}"))?;
    let schema = tidepool_schema::parse_str(&serialized)
        .map_err(|e| format!("tidepool_schema::parse_str rejected schema: {e}"))?;
    // Verify every op deserializes as a valid Tidepool L0 `Op` so compiler pass 1 accepts it.
    for (idx, op_val) in schema.ops.iter().enumerate() {
        serde_json::from_value::<Op>(op_val.clone())
            .map_err(|e| format!("ops[{idx}] failed Tidepool Op typecheck: {e}"))?;
    }
    Ok((schema, extracted_facts, edge_kinds))
}

/// Direct LLM-authored Tidepool L0 extraction with Pi-partial dangerous-op
/// filtering and bounded diagnostic retries.
pub async fn extract_raw_l0_llm(
    http_client: &reqwest::Client,
    config: &Config,
    model_override: &str,
    raw_text: &str,
    prior_facts: &[(String, String)],
    source_node_hex: Option<&str>,
    occurred_at: Option<DateTime<Utc>>,
    max_retries: usize,
) -> Result<((Schema, Vec<ExtractedFact>, Vec<String>), usize), AppError> {
    let model = resolve_extract_model(model_override);
    let fallback_subject = infer_speaker_subject(raw_text);
    let prior_ids: Vec<String> = prior_facts.iter().map(|(id, _)| id.clone()).collect();

    let mut system = format!(
        "You author a structured Tidepool L0 knowledge-graph update directly.\n\
         {format_help}\n\
         Safety & quality rules:\n\
         - Output ONLY a single valid JSON object {{\"ops\": [...]}} with NO other top-level keys, markdown fences, or prose.\n\
         - FORBIDDEN ops: NEVER emit \"declare_kind\", \"declare_floor\", \"blob\", or \"same_as\" edges. Any response containing them will be rejected.\n\
         - Allowed ops: \"entity\", \"fact\", and \"edge\" (kinds: about, isa, qualifies, contradicts, refines, grounds, because, chose, rejected, question, action, outcome, plus \"supersedes\" ONLY when targeting {{\"id\": \"<exact_64_char_prior_id>\"}} from the prior facts list below).\n\
         - On every \"fact\" op, \"subject\" MUST be a plain entity name string (e.g. \"Caroline\", \"user\") or local entity label, NEVER {{\"id\": \"...\"}} or a hex id. Put a complete, self-contained sentence preserving exact names, numbers, items, and resolved dates in \"object\": {{\"text\": \"...\"}}.\n\
         - Give every \"as\" label a unique short identifier (e.g. \"f0\", \"f1\").\n\
         - Include \"valid\": {{\"from\": \"<YYYY-MM-DD>\"}} on facts whenever a date or observation timestamp is available.\n\
         - Return {{\"ops\": []}} ONLY for pure greetings with zero factual or personal content.",
        format_help = tidepool_schema::FORMAT_HELP,
    );
    if let Some(dt) = occurred_at {
        system.push_str(&format!(
            "\n- Observation timestamp for resolving relative dates: {} (UTC, {}).",
            dt.to_rfc3339(),
            dt.format("%A, %d %B %Y")
        ));
    }

    let mut user_content = String::new();
    if !prior_facts.is_empty() {
        user_content.push_str("Prior known facts (use these exact 64-char ids ONLY in edge from/to, NEVER as a fact subject):\n");
        for (id, text) in prior_facts {
            user_content.push_str(&format!("- {id}: {text}\n"));
        }
        user_content.push('\n');
    }
    user_content.push_str("Input text:\n");
    user_content.push_str(raw_text);

    call_chat_with_diagnostic_retry(
        http_client,
        config,
        &model,
        &system,
        &user_content,
        max_retries,
        |raw| {
            validate_and_filter_raw_l0(
                raw,
                &fallback_subject,
                &prior_ids,
                source_node_hex,
                occurred_at,
            )
        },
    )
    .await
}

/// Convert unified facts into Walrus Memory's `ExtractedFact` rows so `MemoryEngine`
/// persists the exact same complete sentences with zero extra LLM calls.
pub fn unified_to_extracted_facts(facts: &[UnifiedFact]) -> Vec<ExtractedFact> {
    facts
        .iter()
        .filter_map(|f| {
            let trimmed = f.text.trim();
            if trimmed.is_empty() {
                return None;
            }
            let importance = match f
                .importance
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("vital") => IMPORTANCE_VITAL,
                Some("trivial") => IMPORTANCE_TRIVIAL,
                _ => IMPORTANCE_STANDARD,
            };
            Some(ExtractedFact {
                text: trimmed.to_owned(),
                importance,
            })
        })
        .collect()
}

fn sanitize_entity_name(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && !is_hex_address(trimmed) && !looks_like_hex_node_id(trimmed) {
        if let Ok(name) = Name::new(trimmed) {
            return name.as_str().to_owned();
        }
    }
    Name::new(fallback)
        .map(|n| n.as_str().to_owned())
        .unwrap_or_else(|_| "user".to_owned())
}

fn sanitize_predicate_name(raw: &str) -> String {
    let normalized: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let collapsed = normalized.trim_matches('_');
    if !collapsed.is_empty() && collapsed.len() <= 40 {
        if let Ok(name) = Name::new(collapsed) {
            return name.as_str().to_owned();
        }
    }
    "memory".to_owned()
}

/// Deterministically compile model-agnostic `UnifiedFact` records into valid
/// Tidepool L0 `Schema` ops. Guaranteed free of unknown top-level keys,
/// duplicate `"as"` labels, invalid `class` enums, self-edges, or truncated IDs.
pub fn compile_unified_to_schema(
    facts: &[UnifiedFact],
    fallback_subject: &str,
    prior_ids: &[String],
    source_node_hex: Option<&str>,
    occurred_at: Option<DateTime<Utc>>,
) -> Schema {
    let cites: Vec<Value> = source_node_hex
        .filter(|s| !s.trim().is_empty())
        .map(|hex| vec![Value::String(hex.to_owned())])
        .unwrap_or_default();

    let default_valid = occurred_at.map(|dt| json!({ "from": dt.to_rfc3339() }));
    let mut ops = Vec::with_capacity(facts.len() * 2);

    for (idx, fact) in facts.iter().enumerate() {
        let trimmed = fact.text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let label = format!("f{idx}");
        let subject = sanitize_entity_name(&fact.subject, fallback_subject);
        let predicate = sanitize_predicate_name(&fact.predicate);

        let valid_obj = fact
            .date
            .as_deref()
            .and_then(|d| {
                let d = d.trim();
                let valid = d.parse::<jiff::Timestamp>().is_ok()
                    || d.parse::<jiff::civil::Date>().is_ok();
                valid.then(|| json!({ "from": d }))
            })
            .or_else(|| default_valid.clone());

        let mut op = Map::new();
        op.insert("op".into(), Value::String("fact".into()));
        op.insert("as".into(), Value::String(label.clone()));
        op.insert("subject".into(), Value::String(subject));
        op.insert("predicate".into(), Value::String(predicate));
        op.insert("object".into(), json!({ "text": trimmed }));
        if !cites.is_empty() {
            op.insert("cites".into(), Value::Array(cites.clone()));
        }
        if let Some(valid) = valid_obj {
            op.insert("valid".into(), valid);
        }
        ops.push(Value::Object(op));

        if let (Some(prior_idx), Some(rel_raw)) = (fact.updates_prior_index, fact.relation.as_deref()) {
            let rel = rel_raw.trim().to_ascii_lowercase();
            if matches!(rel.as_str(), "supersedes" | "qualifies") {
                if let Some(prior_hex) = prior_ids.get(prior_idx).filter(|s| s.len() == 64) {
                    let mut edge = Map::new();
                    edge.insert("op".into(), Value::String("edge".into()));
                    edge.insert("kind".into(), Value::String(rel));
                    edge.insert("from".into(), json!({ "ref": label }));
                    edge.insert("to".into(), json!({ "id": prior_hex }));
                    if !cites.is_empty() {
                        edge.insert("cites".into(), Value::Array(cites.clone()));
                    }
                    ops.push(Value::Object(edge));
                }
            }
        }
    }

    Schema { ops }
}

pub(crate) fn infer_speaker_subject(raw_text: &str) -> String {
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

    #[test]
    fn compile_unified_to_schema_emits_valid_l0_facts_and_edges_across_messy_inputs() {
        let prior_hex = "a".repeat(64);
        let source_hex = "b".repeat(64);
        let facts = vec![
            UnifiedFact {
                subject: "3aad9d5371493b5829705f1ee9ff47b4eb29b1cf1a".into(),
                predicate: "Favorite Restaurant!!".into(),
                text: "Caroline loves Peter Luger steakhouse in Manhattan".into(),
                date: Some("2026-03-01".into()),
                until: None,
                importance: Some("vital".into()),
                updates_prior_index: None,
                relation: None,
            },
            UnifiedFact {
                subject: "Caroline".into(),
                predicate: "diet".into(),
                text: "Caroline became vegetarian in January 2026".into(),
                date: Some("not-a-date".into()),
                until: None,
                importance: Some("standard".into()),
                updates_prior_index: Some(0),
                relation: Some("qualifies".into()),
            },
            UnifiedFact {
                subject: "".into(),
                predicate: "".into(),
                text: "Out of bounds prior index is safely ignored".into(),
                date: None,
                until: None,
                importance: Some("trivial".into()),
                updates_prior_index: Some(99),
                relation: Some("supersedes".into()),
            },
        ];

        let schema = compile_unified_to_schema(
            &facts,
            "Caroline",
            &[prior_hex.clone()],
            Some(&source_hex),
            None,
        );
        // 3 facts + 1 valid qualifies edge (out-of-bounds index 99 safely skipped)
        assert_eq!(schema.ops.len(), 4);
        let serialized = serde_json::to_string(&json!({ "ops": schema.ops })).unwrap();
        let reparsed = tidepool_schema::parse_str(&serialized).expect("compiled L0 must parse");
        assert_eq!(reparsed.ops.len(), 4);
        assert_eq!(reparsed.ops[0]["subject"], "Caroline");
        assert_eq!(reparsed.ops[0]["predicate"], "favorite_restaurant");
        assert_eq!(reparsed.ops[0]["as"], "f0");
        assert_eq!(reparsed.ops[2]["op"], "edge");
        assert_eq!(reparsed.ops[2]["kind"], "qualifies");
        assert_eq!(reparsed.ops[2]["from"]["ref"], "f1");
        assert_eq!(reparsed.ops[2]["to"]["id"], prior_hex);

        let extracted = unified_to_extracted_facts(&facts);
        assert_eq!(extracted.len(), 3);
        assert!((extracted[0].importance - IMPORTANCE_VITAL).abs() < 1e-6);
        assert!((extracted[1].importance - IMPORTANCE_STANDARD).abs() < 1e-6);
        assert!((extracted[2].importance - IMPORTANCE_TRIVIAL).abs() < 1e-6);
    }

    #[test]
    fn balanced_json_and_string_null_tolerance_handle_claude_and_llama_outputs() {
        let claude_like = "Sure, here is the JSON:\n{\"facts\": [{\"subject\": \"User\", \"predicate\": \"city\", \"text\": \"User moved to Tokyo {downtown}\", \"updates_prior_index\": \"null\"}]}\nHope that helps!";
        let extracted = extract_balanced_json_object(claude_like).expect("must find balanced json");
        let parsed: UnifiedExtraction = serde_json::from_str(extracted).expect("must parse string null");
        assert_eq!(parsed.facts.len(), 1);
        assert_eq!(parsed.facts[0].updates_prior_index, None);
        assert!(parsed.facts[0].text.contains("{downtown}"));
    }

    #[test]
    fn rich_graph_compiler_emits_safe_edges_and_guards_supersedes() {
        let prior_hex = "c".repeat(64);
        let source_hex = "d".repeat(64);
        let rich = RichGraphExtraction {
            entities: vec!["Project Aster".into(), "Rust".into()],
            facts: vec![
                UnifiedFact {
                    subject: "Project Aster".into(),
                    predicate: "requirement".into(),
                    text: "Project Aster requires sub-10ms latency".into(),
                    date: Some("2026-01-10".into()),
                    until: None,
                    importance: Some("vital".into()),
                    updates_prior_index: None,
                    relation: None,
                },
                UnifiedFact {
                    subject: "Project Aster".into(),
                    predicate: "language".into(),
                    text: "Project Aster chose Rust for the core engine".into(),
                    date: Some("2026-01-12".into()),
                    until: None,
                    importance: Some("vital".into()),
                    updates_prior_index: None,
                    relation: None,
                },
            ],
            edges: vec![
                RichEdge {
                    kind: "grounds".into(),
                    from: "f1".into(),
                    to: "f0".into(),
                    confidence: Some(0.95),
                },
                RichEdge {
                    kind: "supersedes".into(),
                    from: "f1".into(),
                    to: "prior:0".into(),
                    confidence: Some(0.9),
                },
                // Forbidden same_as and supersedes targeting non-prior entity must be dropped.
                RichEdge {
                    kind: "same_as".into(),
                    from: "Project Aster".into(),
                    to: "Rust".into(),
                    confidence: None,
                },
                RichEdge {
                    kind: "supersedes".into(),
                    from: "f1".into(),
                    to: "Rust".into(),
                    confidence: None,
                },
            ],
        };
        let (schema, kinds) = compile_rich_graph_to_schema(
            &rich,
            "user",
            &[prior_hex.clone()],
            Some(&source_hex),
            None,
        );
        assert_eq!(kinds, vec!["grounds".to_string(), "supersedes".to_string()]);
        let serialized = serde_json::to_string(&json!({ "ops": schema.ops })).unwrap();
        let reparsed = tidepool_schema::parse_str(&serialized).expect("rich graph must parse");
        assert_eq!(reparsed.ops.len(), 6); // 2 entities + 2 facts + 2 valid edges
    }

    #[test]
    fn raw_l0_validator_blocks_dangerous_ops_and_accepts_safe_graph() {
        let prior_hex = "e".repeat(64);
        let source_hex = "f".repeat(64);
        let forbidden = r#"{"ops": [{"op": "declare_kind", "name": "nuke", "rests_on": false, "destroys": true}]}"#;
        assert!(validate_and_filter_raw_l0(forbidden, "user", &[prior_hex.clone()], Some(&source_hex), None).is_err());

        let forbidden_blob = r#"{"ops": [{"op": "blob", "kind": "artifact", "text": "raw dump"}]}"#;
        assert!(validate_and_filter_raw_l0(forbidden_blob, "user", &[prior_hex.clone()], Some(&source_hex), None).is_err());

        let forbidden_unverified_supersedes = r#"{"ops": [{"op": "fact", "as": "a", "subject": "Alice", "predicate": "city", "object": {"text": "Alice moved to Paris"}}, {"op": "edge", "kind": "supersedes", "from": {"ref": "a"}, "to": {"id": "0000000000000000000000000000000000000000000000000000000000000000"}}]}"#;
        assert!(validate_and_filter_raw_l0(forbidden_unverified_supersedes, "user", &[prior_hex.clone()], Some(&source_hex), None).is_err());

        let valid = format!(
            r#"{{"ops": [
                {{"op": "entity", "name": "Alice"}},
                {{"op": "fact", "as": "new_city", "subject": "Alice", "predicate": "city", "object": {{"text": "Alice moved to Paris in March 2026"}}}},
                {{"op": "edge", "kind": "supersedes", "from": {{"ref": "new_city"}}, "to": {{"id": "{prior_hex}"}}}}
            ]}}"#
        );
        let (schema, facts, edge_kinds) =
            validate_and_filter_raw_l0(&valid, "user", &[prior_hex.clone()], Some(&source_hex), None)
                .expect("safe raw L0 must pass");
        assert_eq!(schema.ops.len(), 3);
        assert_eq!(facts.len(), 1);
        assert_eq!(edge_kinds, vec!["supersedes".to_string()]);
        // Model label "new_city" was remapped to "f0" on both fact and edge.
        assert_eq!(schema.ops[1]["as"], "f0");
        assert_eq!(schema.ops[2]["from"]["ref"], "f0");
    }
}
