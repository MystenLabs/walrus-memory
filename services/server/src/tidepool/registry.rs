//! PostgreSQL registry for Tidepool Walrus checkpoints, offloaded provenance
//! blobs, and published `tidepool-brain` packs (migration `033_tidepool_walrus.sql`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::types::AppError;

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct CheckpointRecord {
    pub owner: String,
    pub namespace: String,
    pub checkpoint_blob_id: String,
    pub head_pos: i64,
    pub generation: i64,
    pub raw_bytes: i64,
    pub gzip_bytes: i64,
    pub ciphertext_bytes: i64,
    pub payload_sha256: String,
    pub includes_f16: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ProvenanceBlobRecord {
    pub owner: String,
    pub namespace: String,
    pub node_id: String,
    pub walrus_blob_id: String,
    pub content_sha256: String,
    pub raw_bytes: i64,
    pub gzip_bytes: i64,
    pub ciphertext_bytes: i64,
    pub preview_text: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct PublishedBrainRecord {
    pub brain_id: String,
    pub owner: String,
    pub namespace: String,
    pub topic: String,
    pub title: String,
    pub walrus_blob_id: String,
    pub fingerprint: String,
    pub node_count: i32,
    pub edge_count: i32,
    pub raw_bytes: i64,
    pub gzip_bytes: i64,
    pub ciphertext_bytes: i64,
    pub payload_sha256: String,
    pub created_at: DateTime<Utc>,
}

/// Persistence facade over the three Tidepool × Walrus tables.
#[derive(Clone)]
pub struct TidepoolWalrusRegistry {
    pool: PgPool,
}

impl TidepoolWalrusRegistry {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Return the current durable `reset_epoch` for `(owner, namespace)` (creating a row
    /// at `1` if none exists yet so row-level locking fences first inserts against `/api/forget`).
    pub async fn get_namespace_epoch(
        &self,
        owner: &str,
        namespace: &str,
    ) -> Result<i64, AppError> {
        sqlx::query(
            r#"
            INSERT INTO tidepool_namespace_epochs (owner, namespace, reset_epoch)
            VALUES ($1, $2, 1)
            ON CONFLICT (owner, namespace) DO NOTHING
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(format!("ensure tidepool_namespace_epochs: {e}")))?;

        let epoch: i64 = sqlx::query_scalar(
            "SELECT reset_epoch FROM tidepool_namespace_epochs WHERE owner = $1 AND namespace = $2",
        )
        .bind(owner)
        .bind(namespace)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Internal(format!("select tidepool_namespace_epochs: {e}")))?;
        Ok(epoch)
    }

    async fn lock_and_verify_epoch(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        owner: &str,
        namespace: &str,
        expected_reset_epoch: i64,
    ) -> Result<(), AppError> {
        sqlx::query(
            r#"
            INSERT INTO tidepool_namespace_epochs (owner, namespace, reset_epoch)
            VALUES ($1, $2, 1)
            ON CONFLICT (owner, namespace) DO NOTHING
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .execute(&mut **tx)
        .await
        .map_err(|e| AppError::Internal(format!("ensure namespace epoch in tx: {e}")))?;

        let current_epoch: i64 = sqlx::query_scalar(
            r#"
            SELECT reset_epoch
            FROM tidepool_namespace_epochs
            WHERE owner = $1 AND namespace = $2
            FOR SHARE
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| AppError::Internal(format!("lock namespace epoch in tx: {e}")))?;

        if current_epoch != expected_reset_epoch {
            return Err(AppError::Conflict(format!(
                "stale publication rejected for namespace {:?}: expected reset_epoch={expected_reset_epoch}, current={current_epoch}",
                namespace
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_checkpoint(
        &self,
        owner: &str,
        namespace: &str,
        checkpoint_blob_id: &str,
        head_pos: u64,
        raw_bytes: usize,
        gzip_bytes: usize,
        ciphertext_bytes: usize,
        payload_sha256: &str,
        includes_f16: bool,
        expected_reset_epoch: i64,
        expected_generation: i64,
        expected_base_blob_id: Option<&str>,
        new_generation: i64,
    ) -> Result<Option<String>, AppError> {
        let prev = self
            .get_checkpoint(owner, namespace)
            .await?
            .map(|r| r.checkpoint_blob_id);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Internal(format!("begin checkpoint upsert tx: {e}")))?;

        // Fence ALL checkpoint publications (including first INSERT after `/api/forget`!)
        // against the durable `tidepool_namespace_epochs.reset_epoch` row under `FOR SHARE`.
        Self::lock_and_verify_epoch(&mut tx, owner, namespace, expected_reset_epoch).await?;

        let res = sqlx::query(
            r#"
            INSERT INTO tidepool_checkpoints (
                owner, namespace, checkpoint_blob_id, head_pos, generation,
                raw_bytes, gzip_bytes, ciphertext_bytes, payload_sha256,
                includes_f16, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
            ON CONFLICT (owner, namespace) DO UPDATE SET
                checkpoint_blob_id = EXCLUDED.checkpoint_blob_id,
                head_pos           = EXCLUDED.head_pos,
                generation         = EXCLUDED.generation,
                raw_bytes          = EXCLUDED.raw_bytes,
                gzip_bytes         = EXCLUDED.gzip_bytes,
                ciphertext_bytes   = EXCLUDED.ciphertext_bytes,
                payload_sha256     = EXCLUDED.payload_sha256,
                includes_f16       = EXCLUDED.includes_f16,
                updated_at         = NOW()
            WHERE tidepool_checkpoints.generation = $11
              AND $12::text IS NOT NULL
              AND tidepool_checkpoints.checkpoint_blob_id = $12
              AND (
                    EXCLUDED.generation > tidepool_checkpoints.generation
                    OR EXCLUDED.head_pos >= tidepool_checkpoints.head_pos
                  )
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .bind(checkpoint_blob_id)
        .bind(head_pos as i64)
        .bind(new_generation)
        .bind(raw_bytes as i64)
        .bind(gzip_bytes as i64)
        .bind(ciphertext_bytes as i64)
        .bind(payload_sha256)
        .bind(includes_f16)
        .bind(expected_generation)
        .bind(expected_base_blob_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Internal(format!("upsert tidepool_checkpoints: {e}")))?;

        if res.rows_affected() == 0 {
            return Err(AppError::Conflict(format!(
                "stale checkpoint rejected for namespace {:?} (expected generation={}, base_blob={:?}, new_generation={}, head_pos={})",
                namespace, expected_generation, expected_base_blob_id, new_generation, head_pos
            )));
        }

        tx.commit()
            .await
            .map_err(|e| AppError::Internal(format!("commit checkpoint upsert tx: {e}")))?;

        Ok(prev)
    }

    /// Atomically publish a compacted checkpoint pointer (fenced by `expected_reset_epoch`,
    /// `expected_generation`, and `expected_base_blob_id`) AND prune/remap only the exact
    /// `pruned_blob_ids` and `remapped_nodes` inside ONE PostgreSQL transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_compaction_and_sync_provenance(
        &self,
        owner: &str,
        namespace: &str,
        checkpoint_blob_id: &str,
        head_pos: u64,
        raw_bytes: usize,
        gzip_bytes: usize,
        ciphertext_bytes: usize,
        payload_sha256: &str,
        includes_f16: bool,
        expected_reset_epoch: i64,
        expected_generation: i64,
        expected_base_blob_id: Option<&str>,
        new_generation: i64,
        pruned_blob_ids: &[String],
        remapped_nodes: &[(String, String)],
    ) -> Result<(), AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Internal(format!("begin compaction tx: {e}")))?;

        Self::lock_and_verify_epoch(&mut tx, owner, namespace, expected_reset_epoch).await?;

        let res = sqlx::query(
            r#"
            INSERT INTO tidepool_checkpoints (
                owner, namespace, checkpoint_blob_id, head_pos, generation,
                raw_bytes, gzip_bytes, ciphertext_bytes, payload_sha256,
                includes_f16, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
            ON CONFLICT (owner, namespace) DO UPDATE SET
                checkpoint_blob_id = EXCLUDED.checkpoint_blob_id,
                head_pos           = EXCLUDED.head_pos,
                generation         = EXCLUDED.generation,
                raw_bytes          = EXCLUDED.raw_bytes,
                gzip_bytes         = EXCLUDED.gzip_bytes,
                ciphertext_bytes   = EXCLUDED.ciphertext_bytes,
                payload_sha256     = EXCLUDED.payload_sha256,
                includes_f16       = EXCLUDED.includes_f16,
                updated_at         = NOW()
            WHERE tidepool_checkpoints.generation = $11
              AND $12::text IS NOT NULL
              AND tidepool_checkpoints.checkpoint_blob_id = $12
              AND EXCLUDED.generation > tidepool_checkpoints.generation
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .bind(checkpoint_blob_id)
        .bind(head_pos as i64)
        .bind(new_generation)
        .bind(raw_bytes as i64)
        .bind(gzip_bytes as i64)
        .bind(ciphertext_bytes as i64)
        .bind(payload_sha256)
        .bind(includes_f16)
        .bind(expected_generation)
        .bind(expected_base_blob_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Internal(format!("upsert compacted tidepool_checkpoints: {e}")))?;

        if res.rows_affected() == 0 {
            return Err(AppError::Conflict(format!(
                "stale compaction rejected for namespace {:?} (expected generation={}, base_blob={:?})",
                namespace, expected_generation, expected_base_blob_id
            )));
        }

        if !pruned_blob_ids.is_empty() {
            sqlx::query(
                r#"
                DELETE FROM tidepool_provenance_blobs
                WHERE owner = $1 AND namespace = $2
                  AND walrus_blob_id = ANY($3)
                "#,
            )
            .bind(owner)
            .bind(namespace)
            .bind(pruned_blob_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Internal(format!("prune tidepool_provenance_blobs: {e}")))?;
        }

        for (old_nid, new_nid) in remapped_nodes {
            if old_nid != new_nid {
                sqlx::query(
                    r#"
                    UPDATE tidepool_provenance_blobs
                    SET node_id = $4
                    WHERE owner = $1 AND namespace = $2 AND node_id = $3
                    "#,
                )
                .bind(owner)
                .bind(namespace)
                .bind(old_nid)
                .bind(new_nid)
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Internal(format!("remap tidepool_provenance_blobs: {e}")))?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| AppError::Internal(format!("commit compaction tx: {e}")))?;
        Ok(())
    }

    /// Atomically increment the durable `reset_epoch` AND delete all checkpoint and
    /// provenance metadata rows for `(owner, namespace)` inside ONE transaction.
    /// The incremented `reset_epoch` stays durably in Postgres so any in-flight
    /// checkpoint or provenance publication from before `/api/forget` is rejected with 409.
    pub async fn delete_namespace_state(
        &self,
        owner: &str,
        namespace: &str,
    ) -> Result<i64, AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Internal(format!("begin delete namespace state tx: {e}")))?;
        let new_epoch: i64 = sqlx::query_scalar(
            r#"
            INSERT INTO tidepool_namespace_epochs (owner, namespace, reset_epoch, updated_at)
            VALUES ($1, $2, 2, NOW())
            ON CONFLICT (owner, namespace) DO UPDATE SET
                reset_epoch = tidepool_namespace_epochs.reset_epoch + 1,
                updated_at  = NOW()
            RETURNING reset_epoch
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Internal(format!("bump tidepool_namespace_epochs: {e}")))?;
        sqlx::query("DELETE FROM tidepool_checkpoints WHERE owner = $1 AND namespace = $2")
            .bind(owner)
            .bind(namespace)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Internal(format!("delete tidepool_checkpoints: {e}")))?;
        sqlx::query("DELETE FROM tidepool_provenance_blobs WHERE owner = $1 AND namespace = $2")
            .bind(owner)
            .bind(namespace)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Internal(format!("delete tidepool_provenance_blobs: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| AppError::Internal(format!("commit delete namespace state tx: {e}")))?;
        Ok(new_epoch)
    }

    pub async fn get_checkpoint(
        &self,
        owner: &str,
        namespace: &str,
    ) -> Result<Option<CheckpointRecord>, AppError> {
        sqlx::query_as::<_, CheckpointRecord>(
            r#"
            SELECT owner, namespace, checkpoint_blob_id, head_pos, generation,
                   raw_bytes, gzip_bytes, ciphertext_bytes, payload_sha256,
                   includes_f16, updated_at
            FROM tidepool_checkpoints
            WHERE owner = $1 AND namespace = $2
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(format!("select tidepool_checkpoints: {e}")))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_provenance_blob(
        &self,
        owner: &str,
        namespace: &str,
        node_id: &str,
        walrus_blob_id: &str,
        content_sha256: &str,
        raw_bytes: usize,
        gzip_bytes: usize,
        ciphertext_bytes: usize,
        preview_text: &str,
        expected_reset_epoch: i64,
    ) -> Result<(), AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Internal(format!("begin provenance upsert tx: {e}")))?;
        Self::lock_and_verify_epoch(&mut tx, owner, namespace, expected_reset_epoch).await?;
        sqlx::query(
            r#"
            INSERT INTO tidepool_provenance_blobs (
                owner, namespace, node_id, walrus_blob_id,
                content_sha256, raw_bytes, gzip_bytes, ciphertext_bytes, preview_text
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (owner, namespace, node_id) DO UPDATE SET
                walrus_blob_id   = EXCLUDED.walrus_blob_id,
                content_sha256   = EXCLUDED.content_sha256,
                raw_bytes        = EXCLUDED.raw_bytes,
                gzip_bytes       = EXCLUDED.gzip_bytes,
                ciphertext_bytes = EXCLUDED.ciphertext_bytes,
                preview_text     = EXCLUDED.preview_text
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .bind(node_id)
        .bind(walrus_blob_id)
        .bind(content_sha256)
        .bind(raw_bytes as i64)
        .bind(gzip_bytes as i64)
        .bind(ciphertext_bytes as i64)
        .bind(preview_text)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Internal(format!("upsert tidepool_provenance_blobs: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| AppError::Internal(format!("commit provenance upsert tx: {e}")))?;
        Ok(())
    }

    pub async fn get_provenance_by_node(
        &self,
        owner: &str,
        namespace: &str,
        node_id: &str,
    ) -> Result<Option<ProvenanceBlobRecord>, AppError> {
        sqlx::query_as::<_, ProvenanceBlobRecord>(
            r#"
            SELECT owner, namespace, node_id, walrus_blob_id,
                   content_sha256, raw_bytes, gzip_bytes, ciphertext_bytes,
                   preview_text, created_at
            FROM tidepool_provenance_blobs
            WHERE owner = $1 AND namespace = $2 AND node_id = $3
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(format!("select tidepool_provenance_blobs: {e}")))
    }

    /// Delete provenance metadata & plaintext preview rows for a forgotten Walrus blob.
    pub async fn delete_provenance_by_blob(
        &self,
        owner: &str,
        namespace: &str,
        walrus_blob_id: &str,
    ) -> Result<u64, AppError> {
        let res = sqlx::query(
            r#"
            DELETE FROM tidepool_provenance_blobs
            WHERE owner = $1 AND namespace = $2 AND walrus_blob_id = $3
            "#,
        )
        .bind(owner)
        .bind(namespace)
        .bind(walrus_blob_id)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(format!("delete tidepool_provenance_blobs: {e}")))?;
        Ok(res.rows_affected())
    }

    /// After local-only compaction (no remote checkpoint), delete ONLY the exact
    /// `pruned_blob_ids` and remap surviving `node_id`s without touching concurrent inserts.
    pub async fn sync_provenance_after_compaction(
        &self,
        owner: &str,
        namespace: &str,
        pruned_blob_ids: &[String],
        remapped_nodes: &[(String, String)],
    ) -> Result<u64, AppError> {
        let deleted = if pruned_blob_ids.is_empty() {
            0
        } else {
            sqlx::query(
                r#"
                DELETE FROM tidepool_provenance_blobs
                WHERE owner = $1 AND namespace = $2
                  AND walrus_blob_id = ANY($3)
                "#,
            )
            .bind(owner)
            .bind(namespace)
            .bind(pruned_blob_ids)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Internal(format!("prune tidepool_provenance_blobs: {e}")))?
            .rows_affected()
        };

        for (old_nid, new_nid) in remapped_nodes {
            if old_nid != new_nid {
                sqlx::query(
                    r#"
                    UPDATE tidepool_provenance_blobs
                    SET node_id = $4
                    WHERE owner = $1 AND namespace = $2 AND node_id = $3
                    "#,
                )
                .bind(owner)
                .bind(namespace)
                .bind(old_nid)
                .bind(new_nid)
                .execute(&self.pool)
                .await
                .map_err(|e| AppError::Internal(format!("remap tidepool_provenance_blobs: {e}")))?;
            }
        }
        Ok(deleted)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_brain(
        &self,
        brain_id: &str,
        owner: &str,
        namespace: &str,
        topic: &str,
        title: &str,
        walrus_blob_id: &str,
        fingerprint: &str,
        node_count: usize,
        edge_count: usize,
        raw_bytes: usize,
        gzip_bytes: usize,
        ciphertext_bytes: usize,
        payload_sha256: &str,
    ) -> Result<(), AppError> {
        sqlx::query(
            r#"
            INSERT INTO tidepool_brains (
                brain_id, owner, namespace, topic, title, walrus_blob_id,
                fingerprint, node_count, edge_count, raw_bytes, gzip_bytes,
                ciphertext_bytes, payload_sha256
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(brain_id)
        .bind(owner)
        .bind(namespace)
        .bind(topic)
        .bind(title)
        .bind(walrus_blob_id)
        .bind(fingerprint)
        .bind(node_count as i32)
        .bind(edge_count as i32)
        .bind(raw_bytes as i64)
        .bind(gzip_bytes as i64)
        .bind(ciphertext_bytes as i64)
        .bind(payload_sha256)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Internal(format!("insert tidepool_brains: {e}")))?;
        Ok(())
    }

    pub async fn get_brain(
        &self,
        owner: &str,
        brain_id: &str,
    ) -> Result<Option<PublishedBrainRecord>, AppError> {
        sqlx::query_as::<_, PublishedBrainRecord>(
            r#"
            SELECT brain_id, owner, namespace, topic, title, walrus_blob_id,
                   fingerprint, node_count, edge_count, raw_bytes, gzip_bytes,
                   ciphertext_bytes, payload_sha256, created_at
            FROM tidepool_brains
            WHERE owner = $1 AND brain_id = $2
            "#,
        )
        .bind(owner)
        .bind(brain_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Internal(format!("select tidepool_brains: {e}")))
    }

    pub async fn list_brains(&self, owner: &str) -> Result<Vec<PublishedBrainRecord>, AppError> {
        sqlx::query_as::<_, PublishedBrainRecord>(
            r#"
            SELECT brain_id, owner, namespace, topic, title, walrus_blob_id,
                   fingerprint, node_count, edge_count, raw_bytes, gzip_bytes,
                   ciphertext_bytes, payload_sha256, created_at
            FROM tidepool_brains
            WHERE owner = $1
            ORDER BY created_at DESC
            LIMIT 50
            "#,
        )
        .bind(owner)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Internal(format!("list tidepool_brains: {e}")))
    }
}
