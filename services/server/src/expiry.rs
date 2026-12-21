use super::*;

pub(super) async fn record_expiry_reason(db: &VectorDb, ids: &[String], reason: &str) {
    if ids.is_empty() {
        return;
    }
    if let Err(e) = sqlx::query(
        "UPDATE vector_entries SET expiry_reason = $1
        WHERE id = ANY($2) AND end_epoch IS NULL AND expiry_reason IS DISTINCT FROM $1",
    )
    .bind(reason)
    .bind(ids)
    .execute(db.pool())
    .await
    {
        tracing::error!("Expiry refresh sweep: failed to record reason: {}", e);
    }
}

pub(super) async fn apply_expiry(
    db: &VectorDb,
    schedule: &sui::WalrusEpochSchedule,
    id_blob_pairs: Vec<(String, String)>,
    mut leases: storage::walrus::BlobStorageLeases,
) {
    // Reduce duplicate owned Blob objects for the same blob_id by
    // keeping the maximum storage_end_epoch so an expiring/expired
    // pre-renewal object never regresses a renewed memory's lease.
    let mut missing = Vec::new();
    let mut unverified = Vec::new();
    let gone = std::mem::take(&mut leases.nonexistent_blob_ids);
    let by_blob_id = reduce_storage_leases(leases);

    let now = chrono::Utc::now();
    for (id, blob_id) in id_blob_pairs {
        let Some(lease) = by_blob_id.get(&blob_id) else {
            if gone.contains(&blob_id) {
                missing.push(id);
            } else {
                unverified.push(id);
            }
            continue;
        };
        let expires_at = crate::sui::expires_at_from_epoch(
            crate::sui::WalrusEpoch(lease.storage_end_epoch as u64),
            crate::sui::WalrusEpoch(lease.current_epoch as u64),
            schedule,
            now,
        );
        if let Err(e) = db
            .set_memory_expiry(&id, lease.storage_end_epoch, expires_at)
            .await
        {
            tracing::error!(id = %id, "Expiry refresh sweep: failed to write back: {}", e);
        }
    }
    record_expiry_reason(db, &missing, "nonexistent").await;
    record_expiry_reason(db, &unverified, "no_verified_lease").await;
}
