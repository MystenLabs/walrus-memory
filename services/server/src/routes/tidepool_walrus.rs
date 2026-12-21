//! Authenticated HTTP endpoints for the four Walrus × Tidepool use cases
//! (WALM-1148):
//! - `POST /api/tidepool/checkpoint`       (Use Case 1: Seal + Walrus journal checkpoint)
//! - `POST /api/tidepool/hydrate`          (Use Case 1: cold-start restore into fresh store)
//! - `POST /api/tidepool/provenance`       (Use Case 2: heavy raw Blob Walrus offload)
//! - `POST /api/tidepool/provenance/fetch` (Use Case 2: lazy download + Seal decrypt + verify)
//! - `POST /api/tidepool/brains/publish`   (Use Case 3: publish `tidepool-brain` pack to Walrus)
//! - `POST /api/tidepool/brains/import`    (Use Case 3: review + accept `tidepool-brain` pack)
//! - `GET  /api/tidepool/brains`           (Use Case 3: list published Brain packs)
//! - `POST /api/tidepool/compact`          (Use Case 4: live-only compaction + checkpoint upload)

use std::sync::Arc;

use axum::extract::{Extension, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use tidepool_memory::lattice::Class;

use crate::tidepool::{
    CheckpointSummary, CompactionSummary, FetchedProvenance, HydrationSummary, ImportedBrain,
    OffloadedProvenance, PublishedBrain, PublishedBrainRecord, StoreKey, TidepoolIngestSummary,
    TidepoolService,
};
use crate::types::{reject_if_writes_paused, AppError, AppState, AuthInfo};

fn default_namespace() -> String {
    "default".to_owned()
}

fn require_tidepool(state: &AppState) -> Result<&Arc<TidepoolService>, AppError> {
    state.tidepool.as_ref().ok_or_else(|| {
        AppError::BadRequest(
            "Tidepool engine is disabled on this server (set TIDEPOOL_ENABLED=true)".into(),
        )
    })
}

fn parse_class(raw: Option<&str>) -> Result<Class, AppError> {
    match raw.map(str::trim).unwrap_or("private").to_ascii_lowercase().as_str() {
        "public" => Ok(Class::Public),
        "private" => Ok(Class::Private),
        "secret" => Ok(Class::Secret),
        other => Err(AppError::BadRequest(format!(
            "invalid class {other:?}; expected \"public\", \"private\", or \"secret\""
        ))),
    }
}

#[derive(Debug, Deserialize)]
pub struct CheckpointRequest {
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub include_f16: Option<bool>,
}

pub async fn tidepool_checkpoint(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Json(req): Json<CheckpointRequest>,
) -> Result<Json<CheckpointSummary>, AppError> {
    reject_if_writes_paused(state.config.writes_paused)?;
    let tp = require_tidepool(&state)?;
    let key = StoreKey::new(&auth.owner, &req.namespace);
    let summary = tp
        .checkpoint_namespace(&key, &auth.account_id, req.include_f16)
        .await?;
    Ok(Json(summary))
}

#[derive(Debug, Deserialize)]
pub struct HydrateRequest {
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub blob_id: Option<String>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

pub async fn tidepool_hydrate(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Json(req): Json<HydrateRequest>,
) -> Result<Json<HydrationSummary>, AppError> {
    let tp = require_tidepool(&state)?;
    let key = StoreKey::new(&auth.owner, &req.namespace);
    let summary = tp
        .hydrate_namespace(
            &key,
            req.blob_id.as_deref(),
            req.expected_sha256.as_deref(),
            &auth,
        )
        .await?;
    Ok(Json(summary))
}

#[derive(Debug, Deserialize)]
pub struct ProvenanceIngestRequest {
    #[serde(default = "default_namespace")]
    pub namespace: String,
    pub text: String,
    #[serde(default)]
    pub force_offload: bool,
}

#[derive(Debug, Serialize)]
pub struct ProvenanceIngestResponse {
    pub ingest: TidepoolIngestSummary,
    pub offloaded: Option<OffloadedProvenance>,
}

pub async fn tidepool_provenance_ingest(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Json(req): Json<ProvenanceIngestRequest>,
) -> Result<Json<ProvenanceIngestResponse>, AppError> {
    reject_if_writes_paused(state.config.writes_paused)?;
    if req.text.trim().is_empty() {
        return Err(AppError::BadRequest("text must not be empty".into()));
    }
    let tp = require_tidepool(&state)?;
    let key = StoreKey::new(&auth.owner, &req.namespace);
    let _ = tp.ensure_hydrated_if_missing(&key, &auth).await?;
    let (ingest, offloaded) = tp
        .record_with_provenance_offload(&key, &auth.account_id, &req.text, req.force_offload, None)
        .await?;
    Ok(Json(ProvenanceIngestResponse { ingest, offloaded }))
}

#[derive(Debug, Deserialize)]
pub struct ProvenanceFetchRequest {
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub blob_id: Option<String>,
}

pub async fn tidepool_provenance_fetch(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Json(req): Json<ProvenanceFetchRequest>,
) -> Result<Json<FetchedProvenance>, AppError> {
    let tp = require_tidepool(&state)?;
    let key = StoreKey::new(&auth.owner, &req.namespace);
    let fetched = tp
        .fetch_provenance(&key, req.node_id.as_deref(), req.blob_id.as_deref(), &auth)
        .await?;
    Ok(Json(fetched))
}

#[derive(Debug, Deserialize)]
pub struct BrainPublishRequest {
    #[serde(default = "default_namespace")]
    pub namespace: String,
    pub topic: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub max_class: Option<String>,
    #[serde(default)]
    pub include_evidence: bool,
}

pub async fn tidepool_brain_publish(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Json(req): Json<BrainPublishRequest>,
) -> Result<Json<PublishedBrain>, AppError> {
    reject_if_writes_paused(state.config.writes_paused)?;
    if req.topic.trim().is_empty() {
        return Err(AppError::BadRequest("topic must not be empty".into()));
    }
    let tp = require_tidepool(&state)?;
    let key = StoreKey::new(&auth.owner, &req.namespace);
    let max_class = parse_class(req.max_class.as_deref())?;
    let title = req
        .title
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&req.topic);
    let published = tp
        .publish_brain(
            &key,
            &auth.account_id,
            &req.topic,
            title,
            max_class,
            req.include_evidence,
        )
        .await?;
    Ok(Json(published))
}

#[derive(Debug, Deserialize)]
pub struct BrainImportRequest {
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub brain_id: Option<String>,
    #[serde(default)]
    pub walrus_blob_id: Option<String>,
    #[serde(default)]
    pub max_class: Option<String>,
}

pub async fn tidepool_brain_import(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Json(req): Json<BrainImportRequest>,
) -> Result<Json<ImportedBrain>, AppError> {
    reject_if_writes_paused(state.config.writes_paused)?;
    let tp = require_tidepool(&state)?;
    let target_key = StoreKey::new(&auth.owner, &req.namespace);
    let _ = tp.ensure_hydrated_if_missing(&target_key, &auth).await?;
    let max_class = parse_class(req.max_class.as_deref())?;
    let imported = tp
        .import_brain(
            &target_key,
            req.brain_id.as_deref(),
            req.walrus_blob_id.as_deref(),
            max_class,
            &auth,
        )
        .await?;
    Ok(Json(imported))
}

#[derive(Debug, Serialize)]
pub struct BrainListResponse {
    pub brains: Vec<PublishedBrainRecord>,
}

pub async fn tidepool_brain_list(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<BrainListResponse>, AppError> {
    let tp = require_tidepool(&state)?;
    let brains = tp.list_published_brains(&auth.owner).await?;
    Ok(Json(BrainListResponse { brains }))
}

#[derive(Debug, Deserialize)]
pub struct CompactRequest {
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub prune_blob_ids: Vec<String>,
    #[serde(default = "default_true")]
    pub upload_checkpoint: bool,
}

fn default_true() -> bool {
    true
}

pub async fn tidepool_compact(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Json(req): Json<CompactRequest>,
) -> Result<Json<CompactionSummary>, AppError> {
    reject_if_writes_paused(state.config.writes_paused)?;
    let tp = require_tidepool(&state)?;
    let key = StoreKey::new(&auth.owner, &req.namespace);
    let summary = tp
        .compact_namespace(&key, &auth, &req.prune_blob_ids, req.upload_checkpoint)
        .await?;
    Ok(Json(summary))
}
