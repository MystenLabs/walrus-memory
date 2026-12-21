//! GET /v1/owners/{owner}/namespaces|memories|agents — owner-scoped,
//! cursor-paginated read API.

use axum::extract::{Path, State};
use axum::{Extension, Json};
use base64::Engine as _;
use serde::Serialize;
use sqlx::PgPool;
use std::sync::Arc;

use crate::security_delete_auth::same_owner;
use crate::storage::db::TOMBSTONE_RETENTION;
use crate::types::*;

#[derive(Debug, Serialize)]
pub struct NamespaceSummary {
    pub id: String,
    pub name: String,
    pub memory_count: i64,
    pub storage_used: i64,
    /// `MAX(updated_at)` across the namespace's rows — the same value the
    /// keyset cursor is built from. Exposed (not just baked into the opaque
    /// cursor) so Console can tell *what* changed, not merely that its
    /// watermark moved.
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize)]
pub struct NamespacesResponse {
    pub namespaces: Vec<NamespaceSummary>,
    pub next_cursor: Option<String>,
    /// Explicit end-of-data signal. A page shorter than the requested
    /// `limit` does NOT reliably mean "no more data" — the server silently
    /// clamps `limit` to `MAX_NAMESPACES_LIMIT`, so a caller that asked for
    /// more than the cap and got exactly the cap back would wrongly
    /// conclude it was done. Use this field, not page length, to decide
    /// whether to keep paginating.
    pub has_more: bool,
    pub snapshot_version: u32,
}

#[derive(Debug, Serialize)]
pub struct MemoryItem {
    pub memory_id: String,
    pub namespace_id: String,
    pub blob_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// The row's `updated_at` — the same value this page's keyset cursor is
    /// built from. It was already being fetched purely to encode the cursor;
    /// surfacing it lets Console diff by row instead of trusting an opaque
    /// token.
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub size: i64,
    pub agent_id: Option<String>,
    pub package_id: Option<String>,
    pub status: String,
    pub end_epoch: Option<i32>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub importance: Option<f32>,
}

/// Additive tombstone for Console incremental sync (WALM-363). Ignored by
/// clients that do not read `deleted`. Never mixed into `memories[]`.
#[derive(Debug, Serialize)]
pub struct DeletedMemory {
    pub memory_id: String,
    pub namespace_id: String,
    pub deleted_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize)]
pub struct MemoriesResponse {
    pub memories: Vec<MemoryItem>,
    pub next_cursor: Option<String>,
    /// Explicit end-of-data signal — see `NamespacesResponse::has_more`'s
    /// doc comment; same reasoning applies (`limit` is silently clamped to
    /// `MAX_MEMORIES_LIMIT`).
    pub has_more: bool,
    pub snapshot_version: u32,
    pub deleted: Vec<DeletedMemory>,
    pub must_resync: bool,
}

/// Additive fields only (`deleted`, `must_resync`). Keep at 2 so the shipped
/// Console client (COMG-568) ignores the new keys and never treats tombstones
/// as live memories.
pub const SNAPSHOT_VERSION: u32 = 2;

const DEFAULT_NAMESPACES_LIMIT: i64 = 100;
const MAX_NAMESPACES_LIMIT: i64 = 500;
/// Upper bound on serialized `pg_snapshot` length (`xmin:xmax:xips`). Generous
/// enough for thousands of concurrent in-flight transactions while rejecting
/// arbitrarily large crafted cursor payloads before handing them to Postgres.
const MAX_PG_SNAPSHOT_LEN: usize = 65_536;
/// PostgreSQL `FirstNormalTransactionId` (`3`). Normal snapshots never have an
/// `xmin` below this value.
const FIRST_NORMAL_XID: u64 = 3;

/// Strictly validates a PostgreSQL `pg_snapshot` text representation
/// (`xmin:xmax:xip1,xip2,...`) and returns `(xmin, xmax)`.
///
/// Mirrors PostgreSQL's `pg_snapshot_in` rules so malformed cursor payloads
/// fail with `400 Bad Request` during cursor decoding instead of surfacing as
/// `500 Internal Server Error` (`22P02`) inside a query.
fn parse_pg_snapshot_bounds(raw: &str) -> Result<(u64, u64), AppError> {
    let invalid = || AppError::BadRequest("invalid cursor".to_string());
    if raw.is_empty() || raw.len() > MAX_PG_SNAPSHOT_LEN {
        return Err(invalid());
    }
    let parse_u64 = |part: &str| -> Option<u64> {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse::<u64>().ok()
    };

    let mut parts = raw.split(':');
    let xmin_s = parts.next().ok_or_else(invalid)?;
    let xmax_s = parts.next().ok_or_else(invalid)?;
    let xips_s = parts.next().ok_or_else(invalid)?;
    if parts.next().is_some() {
        return Err(invalid());
    }

    let xmin = parse_u64(xmin_s).ok_or_else(invalid)?;
    let xmax = parse_u64(xmax_s).ok_or_else(invalid)?;
    // PostgreSQL's `pg_snapshot_in` (`parse_snapshot`) requires both `xmin` and
    // `xmax` to have a valid non-zero low-32-bit TransactionId (rejecting any
    // non-zero multiple of 2^32 with SQLSTATE 22P02). Real FullTransactionIds
    // also never carry a zero low-32-bit XID in `xip`.
    if xmin < FIRST_NORMAL_XID || xmax < xmin || (xmin as u32) == 0 || (xmax as u32) == 0 {
        return Err(invalid());
    }

    if !xips_s.is_empty() {
        let mut prev: Option<u64> = None;
        for part in xips_s.split(',') {
            let xip = parse_u64(part).ok_or_else(invalid)?;
            if xip < xmin || xip >= xmax || (xip as u32) == 0 {
                return Err(invalid());
            }
            if let Some(p) = prev {
                if xip <= p {
                    return Err(invalid());
                }
            }
            prev = Some(xip);
        }
    }

    Ok((xmin, xmax))
}

/// Opens a `REPEATABLE READ READ ONLY` transaction and reads `(NOW(),
/// pg_current_snapshot())` as the first statement so every query in the
/// transaction observes one consistent MVCC snapshot and Postgres clock.
async fn begin_repeatable_read_snapshot(
    pool: &PgPool,
) -> Result<
    (
        sqlx::Transaction<'_, sqlx::Postgres>,
        chrono::DateTime<chrono::Utc>,
        String,
        u64,
    ),
    AppError,
> {
    let mut tx = pool.begin().await.map_err(|e| {
        AppError::Internal(format!("Failed to begin read snapshot transaction: {}", e))
    })?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to set read snapshot isolation: {}", e)))?;
    let (db_now, current_pg_snapshot): (chrono::DateTime<chrono::Utc>, String) =
        sqlx::query_as("SELECT NOW(), pg_current_snapshot()::text")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to capture read snapshot: {}", e)))?;
    let (_, current_xmax) = parse_pg_snapshot_bounds(&current_pg_snapshot).map_err(|_| {
        AppError::Internal("Unexpected pg_current_snapshot format from database".to_string())
    })?;
    Ok((tx, db_now, current_pg_snapshot, current_xmax))
}

/// Keyset watermark over the namespace rollup, mirroring `MemoriesCursor`'s
/// `(updated_at, id)` shape with the rollup's `(MAX(updated_at), namespace)`.
///
/// An earlier cursor was the bare namespace name, ordered by `namespace`
/// alone. That is unsafe two ways: (1) as a *traversal* cursor, a namespace
/// inserted concurrently while a client is mid-walk can sort lexicographically
/// *before* the cursor and be silently, permanently skipped for that walk;
/// (2) as a *sync* cursor, a namespace that sorts before the cursor can never
/// reappear, so a later write that changes its `memory_count`/`storage_used`
/// stays invisible to a polling client forever. Ordering by the rollup's own
/// recency instead means a namespace can only move *forward* in walk order as
/// its rows are touched — never behind an already-consumed cursor position —
/// and any namespace touched after the client's watermark sorts after it and
/// is returned on the next poll, however early its name sorts. `namespace`
/// remains the tie-break (unique per `GROUP BY` row) so equal
/// `MAX(updated_at)` values still paginate without gaps or repeats.
///
/// That fix alone reintroduces the opposite failure: `MAX(updated_at)` for a
/// namespace can *increase* after it's already been delivered to the client
/// (any new/updated row belonging to it advances the aggregate), letting it
/// jump back in front of the cursor and be delivered a second time later in
/// the same walk — with different data. This is the exact failure mode
/// `memories` already solved with `MemoriesCursor::snapshot_at` (see that doc
/// comment below), mirrored here with the same shape/encoding: captured once
/// on the first page and threaded forward unchanged, it binds the whole walk
/// to one point in time so a namespace mutated mid-walk is excluded (via
/// `HAVING MAX(updated_at) <= $snapshot_at`) until a fresh walk starts.
///
/// Combining both fixes has one honest, inherent trade-off, identical to
/// `memories`': a namespace **created** after the walk's `snapshot_at` was
/// captured is *also* excluded by that same `<= $snapshot_at` bound — you
/// cannot simultaneously guarantee "no re-delivery of an already-consumed
/// row" and "immediate same-walk visibility of a row created after the walk
/// began" from one time-based watermark. Such a namespace simply was not
/// part of the snapshot; it surfaces on the client's next fresh walk
/// (`cursor = None`), not the current one — not a regression of the
/// permanent-loss bug this cursor exists to fix, just a "next walk, not this
/// one" deferral.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct NamespacesCursor {
    updated_at: chrono::DateTime<chrono::Utc>,
    namespace: String,
    #[serde(default)]
    snapshot_at: Option<chrono::DateTime<chrono::Utc>>,
    /// PostgreSQL `pg_snapshot` captured on page 1 of the walk that minted
    /// this cursor. On the next incremental poll, any namespace touched by a
    /// transaction not visible in this snapshot is resurfaced even if its
    /// timestamp sorts behind the watermark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pg_snapshot: Option<String>,
    /// Pre-poll watermark anchored across continuation pages of a multi-page
    /// incremental poll while emitted late-committing namespaces still sort
    /// behind that floor, ensuring the terminal cursor never regresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    walk_floor_updated_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    walk_floor_namespace: Option<String>,
    /// Prior walk's `pg_snapshot`, threaded across continuation pages of a
    /// multi-page incremental poll so multiple late-committing namespaces
    /// paginate without skips or loops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    late_commit_snapshot: Option<String>,
}

/// `snapshot_at: None` resets the walk boundary — pass `None` when encoding
/// the *terminal* cursor of a walk (alongside `has_more: false`) so the
/// client's next incremental poll (which starts a brand-new walk from that
/// checkpoint) gets a fresh snapshot captured at that later time, instead of
/// permanently reusing the original walk's snapshot forever. See the
/// `has_more`-gated call site in `query_owner_namespaces` and the doc
/// comment on `NamespacesCursor::snapshot_at` below for why an unconditional
/// `Some(snapshot_at)` here would silently freeze incremental sync after the
/// first full walk (a row updated after that walk's snapshot would then
/// never pass `updated_at <= snapshot_at` on any later poll).
#[cfg(test)]
fn encode_namespaces_cursor(
    updated_at: chrono::DateTime<chrono::Utc>,
    namespace: &str,
    snapshot_at: Option<chrono::DateTime<chrono::Utc>>,
) -> String {
    encode_namespaces_cursor_ex(updated_at, namespace, snapshot_at, None, None, None)
}

fn encode_namespaces_cursor_ex(
    updated_at: chrono::DateTime<chrono::Utc>,
    namespace: &str,
    snapshot_at: Option<chrono::DateTime<chrono::Utc>>,
    pg_snapshot: Option<String>,
    walk_floor: Option<(chrono::DateTime<chrono::Utc>, String)>,
    late_commit_snapshot: Option<String>,
) -> String {
    let (walk_floor_updated_at, walk_floor_namespace) = match walk_floor {
        Some((ts, ns)) => (Some(ts), Some(ns)),
        None => (None, None),
    };
    let json = serde_json::to_vec(&NamespacesCursor {
        updated_at,
        namespace: namespace.to_string(),
        snapshot_at,
        pg_snapshot,
        walk_floor_updated_at,
        walk_floor_namespace,
        late_commit_snapshot,
    })
    .expect("cursor serializes");
    // Same URL_SAFE_NO_PAD rationale as `encode_cursor` below — this value is
    // echoed back verbatim as `next_cursor` and used in a URL query string.
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
}

fn decode_namespaces_cursor(raw: &str) -> Result<NamespacesCursor, AppError> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| AppError::BadRequest("invalid cursor".to_string()))?;
    let cursor: NamespacesCursor = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::BadRequest("invalid cursor".to_string()))?;
    if let Some(ref snap) = cursor.pg_snapshot {
        parse_pg_snapshot_bounds(snap)?;
    }
    if let Some(ref snap) = cursor.late_commit_snapshot {
        parse_pg_snapshot_bounds(snap)?;
    }
    if cursor.walk_floor_updated_at.is_some() != cursor.walk_floor_namespace.is_some() {
        return Err(AppError::BadRequest("invalid cursor".to_string()));
    }
    if cursor.snapshot_at.is_none()
        && (cursor.walk_floor_updated_at.is_some() || cursor.late_commit_snapshot.is_some())
    {
        return Err(AppError::BadRequest("invalid cursor".to_string()));
    }
    if cursor.late_commit_snapshot.is_some() && cursor.walk_floor_updated_at.is_none() {
        return Err(AppError::BadRequest("invalid cursor".to_string()));
    }
    Ok(cursor)
}

/// `updated_after`/`cursor` here is the opaque `next_cursor` a previous call
/// returned (never a raw timestamp or namespace name), mirroring how
/// `memories`' `updated_after` behaves. It is a genuine incremental-sync
/// watermark: rows are ordered and filtered by the rollup's
/// `(MAX(updated_at), namespace)`, so a namespace whose contents changed
/// after the client's last poll comes back even though it was already
/// synced once — see `NamespacesCursor`.
///
/// Paired with the previous walk's PostgreSQL `pg_snapshot`, any namespace
/// touched by a transaction that started before the previous snapshot and
/// committed afterward is also surfaced on the next poll even when its
/// `NOW()` timestamp sorts behind the watermark.
///
/// The recency half of the keyset predicate has to stay in `HAVING` (or an
/// outer `WHERE` over the grouped rollup): it filters on `MAX(updated_at)`, an
/// aggregate, which by definition cannot be evaluated before the `GROUP BY`.
pub(crate) async fn query_owner_namespaces(
    pool: &PgPool,
    owner: &str,
    cursor: Option<String>,
    limit: i64,
) -> Result<NamespacesResponse, AppError> {
    let limit = limit.clamp(1, MAX_NAMESPACES_LIMIT);
    let cursor_after = cursor
        .as_deref()
        .map(decode_namespaces_cursor)
        .transpose()?;

    let (mut tx, db_now, current_pg_snapshot, current_xmax) =
        begin_repeatable_read_snapshot(pool).await?;

    enum WalkMode {
        Fresh {
            snapshot_at: chrono::DateTime<chrono::Utc>,
            walk_pg_snapshot: String,
        },
        IncrementalStart {
            walk_floor: (chrono::DateTime<chrono::Utc>, String),
            snapshot_at: chrono::DateTime<chrono::Utc>,
            walk_pg_snapshot: String,
            late_commit_snapshot: Option<String>,
        },
        Continuation {
            after: (chrono::DateTime<chrono::Utc>, String),
            walk_floor: Option<(chrono::DateTime<chrono::Utc>, String)>,
            snapshot_at: chrono::DateTime<chrono::Utc>,
            walk_pg_snapshot: String,
            late_commit_snapshot: Option<String>,
        },
    }

    let mode = match cursor_after {
        None => WalkMode::Fresh {
            snapshot_at: db_now,
            walk_pg_snapshot: current_pg_snapshot,
        },
        Some(c) if c.snapshot_at.is_none() => WalkMode::IncrementalStart {
            snapshot_at: db_now.max(c.updated_at),
            walk_floor: (c.updated_at, c.namespace),
            walk_pg_snapshot: current_pg_snapshot,
            late_commit_snapshot: c.pg_snapshot,
        },
        Some(c) => {
            let snapshot_at = c.snapshot_at.expect("checked above");
            let walk_floor = match (c.walk_floor_updated_at, c.walk_floor_namespace) {
                (Some(ts), Some(ns)) => Some((ts, ns)),
                _ => None,
            };
            WalkMode::Continuation {
                after: (c.updated_at, c.namespace),
                walk_floor,
                snapshot_at,
                walk_pg_snapshot: c.pg_snapshot.unwrap_or(current_pg_snapshot),
                late_commit_snapshot: c.late_commit_snapshot,
            }
        }
    };

    // Peek one row past `limit` to get an explicit has_more signal — a page
    // shorter than `limit` is NOT a reliable "no more data" signal on its
    // own, because `limit` is silently clamped to MAX_NAMESPACES_LIMIT: a
    // caller that asked for more than the cap and got exactly the cap back
    // would otherwise wrongly conclude it was done.
    // Live rollup FULL OUTER JOIN stored watermarks so a namespace whose last
    // row was deleted still resurfaces. Watermark-only rows have
    // memory_count 0.
    const NS_SQL_TAIL: &str = "
        SELECT COALESCE(l.namespace, w.namespace) AS namespace,
               COALESCE(l.memory_count, 0) AS memory_count,
               COALESCE(l.storage_used, 0) AS storage_used,
               GREATEST(l.last_updated_at, w.last_mutated_at) AS last_updated_at
        FROM (
            SELECT namespace,
                   COUNT(*)::BIGINT AS memory_count,
                   COALESCE(SUM(blob_size_bytes), 0)::BIGINT AS storage_used,
                   MAX(updated_at) AS last_updated_at
            FROM vector_entries
            WHERE owner = $1
            GROUP BY namespace
        ) l
        FULL OUTER JOIN (
            SELECT namespace, MAX(deleted_at) AS last_mutated_at
            FROM memory_tombstones
            WHERE owner = $1
            GROUP BY namespace
        ) w ON l.namespace = w.namespace
    ";

    // `snap` CTE parses `$3::pg_snapshot` and computes `pg_snapshot_xmin` once
    // per query (even after prepared statements switch to a generic plan),
    // preventing repeated per-row snapshot parsing on large owner rollups.
    const NS_LATE_COMMIT_CTE: &str = "
        WITH snap AS MATERIALIZED (
            SELECT s, pg_snapshot_xmin(s) AS xmin
            FROM (SELECT $3::pg_snapshot AS s) t
        )
    ";

    const NS_LATE_COMMIT_SQL_TAIL: &str = "
        SELECT COALESCE(l.namespace, w.namespace) AS namespace,
               COALESCE(l.memory_count, 0) AS memory_count,
               COALESCE(l.storage_used, 0) AS storage_used,
               GREATEST(l.last_updated_at, w.last_mutated_at) AS last_updated_at,
               (COALESCE(l.has_late_commit, FALSE) OR COALESCE(w.has_late_commit, FALSE)) AS has_late_commit
        FROM (
            SELECT v.namespace,
                   COUNT(*)::BIGINT AS memory_count,
                   COALESCE(SUM(v.blob_size_bytes), 0)::BIGINT AS storage_used,
                   MAX(v.updated_at) AS last_updated_at,
                   BOOL_OR(
                       $2
                       OR (
                           snap.s IS NOT NULL
                           AND v.updated_xid >= snap.xmin
                           AND NOT pg_visible_in_snapshot(v.updated_xid, snap.s)
                       )
                   ) AS has_late_commit
            FROM vector_entries v
            CROSS JOIN snap
            WHERE v.owner = $1
            GROUP BY v.namespace
        ) l
        FULL OUTER JOIN (
            SELECT t.namespace,
                   MAX(t.deleted_at) AS last_mutated_at,
                   BOOL_OR(
                       $2
                       OR (
                           snap.s IS NOT NULL
                           AND t.deleted_xid >= snap.xmin
                           AND NOT pg_visible_in_snapshot(t.deleted_xid, snap.s)
                       )
                   ) AS has_late_commit
            FROM memory_tombstones t
            CROSS JOIN snap
            WHERE t.owner = $1
            GROUP BY t.namespace
        ) w ON l.namespace = w.namespace
    ";

    fn late_commit_params(
        snap: Option<&str>,
        current_xmax: u64,
    ) -> Result<(bool, Option<&str>), AppError> {
        let Some(s) = snap else {
            return Ok((false, None));
        };
        let (_, prev_xmax) = parse_pg_snapshot_bounds(s)?;
        // Guard against a cluster restore / XID epoch reset where the stored
        // snapshot's xmax exceeds the current database's xmax: Postgres xmax
        // (`latestCompletedXid + 1`) is monotonically non-decreasing within a
        // cluster, so `prev_xmax > current_xmax` cannot false-trigger in normal
        // operation and closes the `[prev_xmin, prev_xmax)` blind window.
        if prev_xmax > current_xmax {
            Ok((true, None))
        } else {
            Ok((false, Some(s)))
        }
    }

    // Fifth tuple element is `past_walk_floor` (evaluated in Postgres's own
    // collation when a `walk_floor` is active; always `true` otherwise).
    let (mut rows, snapshot_at, walk_pg_snapshot, walk_floor, late_commit_snapshot, fallback_pos): (
        Vec<(String, i64, i64, chrono::DateTime<chrono::Utc>, bool)>,
        chrono::DateTime<chrono::Utc>,
        String,
        Option<(chrono::DateTime<chrono::Utc>, String)>,
        Option<String>,
        Option<(chrono::DateTime<chrono::Utc>, String)>,
    ) = match mode {
        WalkMode::Fresh {
            snapshot_at,
            walk_pg_snapshot,
        } => {
            let sql = format!(
                "SELECT namespace, memory_count, storage_used, last_updated_at, TRUE
                 FROM ({NS_SQL_TAIL}) s
                 WHERE last_updated_at <= $2
                 ORDER BY last_updated_at, namespace
                 LIMIT $3",
            );
            let rows = sqlx::query_as(&sql)
                .bind(owner)
                .bind(snapshot_at)
                .bind(limit + 1)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| AppError::Internal(format!("Failed to query namespaces: {}", e)))?;
            (rows, snapshot_at, walk_pg_snapshot, None, None, None)
        }
        WalkMode::IncrementalStart {
            walk_floor,
            snapshot_at,
            walk_pg_snapshot,
            late_commit_snapshot,
        } => {
            let (force_late, sql_late_snap) =
                late_commit_params(late_commit_snapshot.as_deref(), current_xmax)?;
            let sql = format!(
                "{NS_LATE_COMMIT_CTE}
                 SELECT namespace, memory_count, storage_used, last_updated_at,
                        ((last_updated_at, namespace) > ($5, $6)) AS past_walk_floor
                 FROM ({NS_LATE_COMMIT_SQL_TAIL}) s
                 WHERE last_updated_at <= $4
                   AND ((last_updated_at, namespace) > ($5, $6) OR has_late_commit)
                 ORDER BY last_updated_at, namespace
                 LIMIT $7",
            );
            let rows = sqlx::query_as(&sql)
                .bind(owner)
                .bind(force_late)
                .bind(sql_late_snap)
                .bind(snapshot_at)
                .bind(walk_floor.0)
                .bind(&walk_floor.1)
                .bind(limit + 1)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| AppError::Internal(format!("Failed to query namespaces: {}", e)))?;
            (
                rows,
                snapshot_at,
                walk_pg_snapshot,
                Some(walk_floor.clone()),
                late_commit_snapshot,
                Some(walk_floor),
            )
        }
        WalkMode::Continuation {
            after,
            walk_floor: Some(walk_floor),
            snapshot_at,
            walk_pg_snapshot,
            late_commit_snapshot,
        } => {
            // Latch an XID reset detected on page 1 across every continuation
            // page even if concurrent cluster writes advance `current_xmax`
            // past `prev_xmax` mid-walk, while still catching a reset occurring
            // between pages.
            let (_, walk_xmax) = parse_pg_snapshot_bounds(&walk_pg_snapshot)?;
            let (force_late, sql_late_snap) = late_commit_params(
                late_commit_snapshot.as_deref(),
                walk_xmax.min(current_xmax),
            )?;
            let sql = format!(
                "{NS_LATE_COMMIT_CTE}
                 SELECT namespace, memory_count, storage_used, last_updated_at,
                        ((last_updated_at, namespace) > ($7, $8)) AS past_walk_floor
                 FROM ({NS_LATE_COMMIT_SQL_TAIL}) s
                 WHERE (last_updated_at, namespace) > ($4, $5)
                   AND last_updated_at <= $6
                   AND ((last_updated_at, namespace) > ($7, $8) OR has_late_commit)
                 ORDER BY last_updated_at, namespace
                 LIMIT $9",
            );
            let rows = sqlx::query_as(&sql)
                .bind(owner)
                .bind(force_late)
                .bind(sql_late_snap)
                .bind(after.0)
                .bind(&after.1)
                .bind(snapshot_at)
                .bind(walk_floor.0)
                .bind(&walk_floor.1)
                .bind(limit + 1)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| AppError::Internal(format!("Failed to query namespaces: {}", e)))?;
            (
                rows,
                snapshot_at,
                walk_pg_snapshot,
                Some(walk_floor.clone()),
                late_commit_snapshot,
                Some(walk_floor),
            )
        }
        WalkMode::Continuation {
            after,
            walk_floor: None,
            snapshot_at,
            walk_pg_snapshot,
            late_commit_snapshot: _,
        } => {
            let sql = format!(
                "SELECT namespace, memory_count, storage_used, last_updated_at, TRUE
                 FROM ({NS_SQL_TAIL}) s
                 WHERE (last_updated_at, namespace) > ($2, $3) AND last_updated_at <= $4
                 ORDER BY last_updated_at, namespace
                 LIMIT $5",
            );
            let rows = sqlx::query_as(&sql)
                .bind(owner)
                .bind(after.0)
                .bind(&after.1)
                .bind(snapshot_at)
                .bind(limit + 1)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| AppError::Internal(format!("Failed to query namespaces: {}", e)))?;
            (
                rows,
                snapshot_at,
                walk_pg_snapshot,
                None,
                None,
                Some(after),
            )
        }
    };

    tx.commit().await.map_err(|e| {
        AppError::Internal(format!("Failed to commit namespace read snapshot: {}", e))
    })?;

    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);

    // Always hand back a watermark built from the LAST ROW EMITTED (never
    // the peeked extra row above), whether or not more pages follow.
    // While `has_more` is true, preserve `snapshot_at` and page 1's
    // `walk_pg_snapshot`, and thread `walk_floor` + `late_commit_snapshot`
    // until the walk crosses past `walk_floor`.
    // On the terminal page (populated OR empty continuation), reset
    // `snapshot_at`, `walk_floor`, and `late_commit_snapshot`, pin the
    // watermark to at least `walk_floor` so late commits never move it
    // backwards, and stamp page 1's `walk_pg_snapshot` so any transaction
    // still in flight when this walk started is caught on the next poll.
    let next_cursor = match rows.last() {
        Some((name, _, _, last_updated_at, past_walk_floor)) if has_more => {
            let (next_floor, next_late_snap) = if *past_walk_floor {
                (None, None)
            } else {
                (walk_floor, late_commit_snapshot)
            };
            Some(encode_namespaces_cursor_ex(
                *last_updated_at,
                name,
                Some(snapshot_at),
                Some(walk_pg_snapshot),
                next_floor,
                next_late_snap,
            ))
        }
        Some((name, _, _, last_updated_at, past_walk_floor)) => {
            let (terminal_ts, terminal_ns) = match walk_floor {
                Some((wf_ts, wf_ns)) if !*past_walk_floor => (wf_ts, wf_ns),
                _ => (*last_updated_at, name.clone()),
            };
            Some(encode_namespaces_cursor_ex(
                terminal_ts,
                &terminal_ns,
                None,
                Some(walk_pg_snapshot),
                None,
                None,
            ))
        }
        None => fallback_pos.map(|(cursor_updated_at, cursor_namespace)| {
            encode_namespaces_cursor_ex(
                cursor_updated_at,
                &cursor_namespace,
                None,
                Some(walk_pg_snapshot),
                None,
                None,
            )
        }),
    };

    let namespaces = rows
        .into_iter()
        .map(
            |(name, memory_count, storage_used, updated_at, _)| NamespaceSummary {
                id: name.clone(),
                name,
                memory_count,
                storage_used,
                updated_at,
            },
        )
        .collect();

    Ok(NamespacesResponse {
        namespaces,
        next_cursor,
        has_more,
        snapshot_version: SNAPSHOT_VERSION,
    })
}

/// GET /v1/owners/{owner}/namespaces?updated_after=<cursor>&limit=100
pub async fn list_owner_namespaces(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Path(path_owner): Path<String>,
    params: MemoriesQuery,
) -> Result<Json<NamespacesResponse>, AppError> {
    if !same_owner(Some(&path_owner), &auth.owner) {
        return Err(AppError::Forbidden("owner mismatch".to_string()));
    }
    let limit = params.limit.unwrap_or(DEFAULT_NAMESPACES_LIMIT);
    if limit < 1 {
        return Err(AppError::BadRequest("limit must be positive".to_string()));
    }
    let result =
        query_owner_namespaces(state.db.pool(), &auth.owner, params.updated_after, limit).await?;
    Ok(Json(result))
}

/// `snapshot_at` binds an entire keyset walk to a single point in time,
/// captured the moment the first page (cursor = `None`) is requested and
/// then threaded forward unchanged through every subsequent page's
/// `next_cursor`. Without it, a row whose `updated_at` is bumped *during*
/// the walk (e.g. an Apalis job retry re-upserting the same `vector_id`,
/// which advances `updated_at` via `ON CONFLICT DO UPDATE ... updated_at =
/// NOW()` in db.rs) can jump past the client's current `(updated_at, id)`
/// cursor position and be handed back a second time later in the same walk.
/// Filtering every page to `updated_at <= snapshot_at` excludes such rows
/// until the client starts a fresh walk (cursor = `None`), trading
/// "sees its own mid-walk updates immediately" for "never sees a duplicate
/// within one walk" — rows updated after the walk began simply won't appear
/// until the next fresh walk picks them up.
///
/// `Option` (not a required field) so a cursor decoded without this field
/// degrades gracefully instead of failing to parse; `query_owner_memories`
/// treats a missing value the same as no cursor at all, i.e. as though a
/// fresh walk boundary were captured right now.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct MemoriesCursor {
    updated_at: chrono::DateTime<chrono::Utc>,
    id: String,
    #[serde(default)]
    snapshot_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Second keyset for the additive `deleted[]` stream. Absent on v1
    /// cursors: replay up to 30 days of tombstones once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deleted_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deleted_id: Option<String>,
    /// When this cursor was minted. v1 cursors lack it and must_resync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    minted_at: Option<chrono::DateTime<chrono::Utc>>,
    /// PostgreSQL `pg_snapshot` captured by the query that minted this cursor.
    /// On the next page or incremental poll, any live row or tombstone behind
    /// the watermark whose `xid8` was not visible in this snapshot signals
    /// `must_resync: true` so out-of-order commits can never be skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pg_snapshot: Option<String>,
}

/// `snapshot_at: None` resets the walk boundary — see
/// `encode_namespaces_cursor`'s doc comment (the `memories` and
/// `namespaces` cursors share this exact contract): pass `None` only for
/// the terminal cursor of a walk, so the client's next incremental poll
/// gets a fresh snapshot rather than being permanently frozen at the first
/// walk's boundary.
#[cfg(test)]
fn encode_cursor(
    updated_at: chrono::DateTime<chrono::Utc>,
    id: &str,
    snapshot_at: Option<chrono::DateTime<chrono::Utc>>,
) -> String {
    encode_cursor_ex(
        updated_at,
        id,
        snapshot_at,
        None,
        None,
        chrono::Utc::now(),
        None,
    )
}

fn encode_cursor_ex(
    updated_at: chrono::DateTime<chrono::Utc>,
    id: &str,
    snapshot_at: Option<chrono::DateTime<chrono::Utc>>,
    deleted_at: Option<chrono::DateTime<chrono::Utc>>,
    deleted_id: Option<String>,
    minted_at: chrono::DateTime<chrono::Utc>,
    pg_snapshot: Option<String>,
) -> String {
    let json = serde_json::to_vec(&MemoriesCursor {
        updated_at,
        id: id.to_string(),
        snapshot_at,
        deleted_at,
        deleted_id,
        minted_at: Some(minted_at),
        pg_snapshot,
    })
    .expect("cursor serializes");
    // URL_SAFE_NO_PAD (not STANDARD): next_cursor is used verbatim in a URL
    // query string per the contract doc. STANDARD emits `+`, `/`, `=`, which
    // corrupt or require percent-encoding most clients won't apply.
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
}

fn decode_cursor(raw: &str) -> Result<MemoriesCursor, AppError> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| AppError::BadRequest("invalid cursor".to_string()))?;
    let cursor: MemoriesCursor = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::BadRequest("invalid cursor".to_string()))?;
    if let Some(ref snap) = cursor.pg_snapshot {
        parse_pg_snapshot_bounds(snap)?;
    }
    Ok(cursor)
}

fn resync_memories_response() -> MemoriesResponse {
    MemoriesResponse {
        memories: Vec::new(),
        next_cursor: None,
        has_more: false,
        snapshot_version: SNAPSHOT_VERSION,
        deleted: Vec::new(),
        must_resync: true,
    }
}

/// Checks inside the active `REPEATABLE READ` transaction whether any live row
/// or tombstone for `owner` committed after `prev_pg_snapshot` with a keyset
/// position at or behind the cursor's watermark.
async fn has_late_commit_behind_memories_cursor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner: &str,
    prev_pg_snapshot: &str,
    live_watermark: (chrono::DateTime<chrono::Utc>, &str),
    deleted_watermark: Option<(chrono::DateTime<chrono::Utc>, &str)>,
) -> Result<bool, AppError> {
    // Parse `$2::pg_snapshot` and `pg_snapshot_xmin` once in a `MATERIALIZED`
    // CTE and reference them via scalar InitPlans so generic prepared plans
    // keep the `Index Only Scan` on `idx_vector_entries_owner_updated_xid`
    // while never re-parsing the snapshot string per row.
    let live_gap: bool = sqlx::query_scalar(
        "WITH snap AS MATERIALIZED (
             SELECT s, pg_snapshot_xmin(s) AS xmin
             FROM (SELECT $2::pg_snapshot AS s) t
         )
         SELECT EXISTS (
             SELECT 1
             FROM vector_entries v
             WHERE v.owner = $1
               AND v.updated_xid >= (SELECT xmin FROM snap)
               AND NOT pg_visible_in_snapshot(v.updated_xid, (SELECT s FROM snap))
               AND (v.updated_at, v.id) <= ($3, $4)
         )",
    )
    .bind(owner)
    .bind(prev_pg_snapshot)
    .bind(live_watermark.0)
    .bind(live_watermark.1)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| AppError::Internal(format!("Failed to check late memory commits: {}", e)))?;

    if live_gap {
        return Ok(true);
    }

    if let Some((deleted_at, deleted_id)) = deleted_watermark {
        let tombstone_gap: bool = sqlx::query_scalar(
            "WITH snap AS MATERIALIZED (
                 SELECT s, pg_snapshot_xmin(s) AS xmin
                 FROM (SELECT $2::pg_snapshot AS s) t
             )
             SELECT EXISTS (
                 SELECT 1
                 FROM memory_tombstones t
                 WHERE t.owner = $1
                   AND t.deleted_xid >= (SELECT xmin FROM snap)
                   AND NOT pg_visible_in_snapshot(t.deleted_xid, (SELECT s FROM snap))
                   AND (t.deleted_at, t.memory_id) <= ($3, $4)
             )",
        )
        .bind(owner)
        .bind(prev_pg_snapshot)
        .bind(deleted_at)
        .bind(deleted_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| {
            AppError::Internal(format!("Failed to check late tombstone commits: {}", e))
        })?;
        if tombstone_gap {
            return Ok(true);
        }
    }

    Ok(false)
}

const DEFAULT_MEMORIES_LIMIT: i64 = 100;
const MAX_MEMORIES_LIMIT: i64 = 500;

pub(crate) async fn query_owner_memories(
    pool: &PgPool,
    owner: &str,
    cursor: Option<String>,
    limit: i64,
) -> Result<MemoriesResponse, AppError> {
    let limit = limit.clamp(1, MAX_MEMORIES_LIMIT);

    let decoded = match cursor.as_deref() {
        Some(raw) => Some(decode_cursor(raw)?),
        None => None,
    };

    let (mut tx, db_now, current_pg_snapshot, current_xmax) =
        begin_repeatable_read_snapshot(pool).await?;
    let retention_cut = db_now - TOMBSTONE_RETENTION;

    // minted_at is the last-sync clock. v1 cursors lack it and must_resync
    // once. Do not use live updated_at: a quiet account's last live row can
    // be months old while the client polled 5 minutes ago.
    if let Some(c) = decoded.as_ref() {
        let stale_mint = match c.minted_at {
            Some(t) => t < retention_cut,
            None => true,
        };
        // Deliberately NOT keyed off c.deleted_at. minted_at is re-stamped on
        // every cursor we hand out, but deleted_at freezes at the last
        // tombstone the client saw, so a healthy 5-minute poller would trip a
        // full resync 30 days after its last observed deletion. The tombstone
        // query already floors on deleted_at >= retention_cut, so a cursor
        // below the floor is subsumed: nothing is skipped or duplicated.
        if stale_mint {
            tx.commit()
                .await
                .map_err(|e| AppError::Internal(format!("Failed to close read snapshot: {}", e)))?;
            return Ok(resync_memories_response());
        }
    }

    let (after, snapshot_at, deleted_after, prev_pg_snapshot) = match decoded {
        Some(c) => {
            let deleted_after = match (c.deleted_at, c.deleted_id) {
                (Some(t), Some(id)) => Some((t, id)),
                _ => None,
            };
            let snapshot_at = match c.snapshot_at {
                Some(s) => s,
                None => {
                    let mut s = db_now.max(c.updated_at);
                    if let Some((dt, _)) = deleted_after {
                        s = s.max(dt);
                    }
                    s
                }
            };
            (
                Some((c.updated_at, c.id)),
                snapshot_at,
                deleted_after,
                c.pg_snapshot,
            )
        }
        None => (None, db_now, None, None),
    };

    // By induction across pages and polls: every page stamps its own
    // `pg_snapshot` into `next_cursor`, and the next page checks inside its
    // `REPEATABLE READ` snapshot whether any commit invisible to the previous
    // snapshot landed at or behind the cursor's watermark. Rows already emitted
    // on the previous page were visible in the previous snapshot, so normal
    // multi-page pagination never false-triggers `must_resync`.
    if let (Some((ref cur_updated_at, ref cur_id)), Some(ref prev_snap)) =
        (&after, &prev_pg_snapshot)
    {
        let (_, prev_xmax) = parse_pg_snapshot_bounds(prev_snap)?;
        if prev_xmax > current_xmax
            || has_late_commit_behind_memories_cursor(
                &mut tx,
                owner,
                prev_snap,
                (*cur_updated_at, cur_id.as_str()),
                deleted_after.as_ref().map(|(dt, did)| (*dt, did.as_str())),
            )
            .await?
        {
            tx.commit()
                .await
                .map_err(|e| AppError::Internal(format!("Failed to close read snapshot: {}", e)))?;
            return Ok(resync_memories_response());
        }
    }

    let mut rows: Vec<(
        String,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        i64,
        Option<String>,
        Option<String>,
        Option<i32>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<f32>,
    )> = if let Some((cursor_updated_at, cursor_id)) = after.clone() {
        sqlx::query_as(
            "SELECT id, namespace, blob_id, created_at, updated_at, blob_size_bytes,
                    agent_id, package_id, end_epoch, expires_at, importance
             FROM vector_entries
             WHERE owner = $1 AND (updated_at, id) > ($2, $3) AND updated_at <= $4
             ORDER BY updated_at, id
             LIMIT $5",
        )
        .bind(owner)
        .bind(cursor_updated_at)
        .bind(cursor_id)
        .bind(snapshot_at)
        .bind(limit + 1)
        .fetch_all(&mut *tx)
        .await
    } else {
        sqlx::query_as(
            "SELECT id, namespace, blob_id, created_at, updated_at, blob_size_bytes,
                    agent_id, package_id, end_epoch, expires_at, importance
             FROM vector_entries
             WHERE owner = $1 AND updated_at <= $2
             ORDER BY updated_at, id
             LIMIT $3",
        )
        .bind(owner)
        .bind(snapshot_at)
        .bind(limit + 1)
        .fetch_all(&mut *tx)
        .await
    }
    .map_err(|e| AppError::Internal(format!("Failed to query memories: {}", e)))?;

    let live_has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);

    let tombstone_start = deleted_after
        .as_ref()
        .map(|(t, _)| *t)
        .unwrap_or(retention_cut);

    let mut deleted_rows: Vec<(String, String, chrono::DateTime<chrono::Utc>)> =
        if let Some((d_at, d_id)) = deleted_after.clone() {
            sqlx::query_as(
                "SELECT memory_id, namespace, deleted_at
                 FROM memory_tombstones
                 WHERE owner = $1
                   AND deleted_at >= $2
                   AND (deleted_at, memory_id) > ($3, $4)
                   AND deleted_at <= $5
                 ORDER BY deleted_at, memory_id
                 LIMIT $6",
            )
            .bind(owner)
            .bind(retention_cut)
            .bind(d_at)
            .bind(d_id)
            .bind(snapshot_at)
            .bind(limit + 1)
            .fetch_all(&mut *tx)
            .await
        } else {
            sqlx::query_as(
                "SELECT memory_id, namespace, deleted_at
                 FROM memory_tombstones
                 WHERE owner = $1
                   AND deleted_at >= $2
                   AND deleted_at <= $3
                 ORDER BY deleted_at, memory_id
                 LIMIT $4",
            )
            .bind(owner)
            .bind(tombstone_start)
            .bind(snapshot_at)
            .bind(limit + 1)
            .fetch_all(&mut *tx)
            .await
        }
        .map_err(|e| AppError::Internal(format!("Failed to query tombstones: {}", e)))?;

    tx.commit()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to commit memory read snapshot: {}", e)))?;

    let deleted_has_more = deleted_rows.len() as i64 > limit;
    deleted_rows.truncate(limit as usize);
    let has_more = live_has_more || deleted_has_more;

    let next_deleted = deleted_rows
        .last()
        .map(|(id, _, t)| (*t, id.clone()))
        .or(deleted_after.clone());

    // Never pin a missing live watermark to snapshot_at: a tombstone-only
    // first page would skip in-flight inserts with updated_at < snapshot_at.
    let live_mark = rows.last().map(|r| (r.4, r.0.clone())).or(after.clone());
    let next_cursor = match live_mark {
        Some((ts, id)) => Some(encode_cursor_ex(
            ts,
            &id,
            has_more.then_some(snapshot_at),
            next_deleted.as_ref().map(|(t, _)| *t),
            next_deleted.as_ref().map(|(_, id)| id.clone()),
            db_now,
            Some(current_pg_snapshot),
        )),
        None if deleted_has_more => Some(encode_cursor_ex(
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            "",
            Some(snapshot_at),
            next_deleted.as_ref().map(|(t, _)| *t),
            next_deleted.as_ref().map(|(_, id)| id.clone()),
            db_now,
            Some(current_pg_snapshot),
        )),
        None => None,
    };

    let memories = rows
        .into_iter()
        .map(
            |(
                id,
                namespace,
                blob_id,
                created_at,
                updated_at,
                size,
                agent_id,
                package_id,
                end_epoch,
                expires_at,
                importance,
            )| MemoryItem {
                memory_id: id,
                namespace_id: namespace,
                blob_id,
                created_at,
                updated_at,
                size,
                agent_id,
                package_id,
                status: match expires_at {
                    Some(exp) if exp < db_now => "expired".to_string(),
                    _ => "active".to_string(),
                },
                end_epoch,
                expires_at,
                importance,
            },
        )
        .collect();

    let deleted = deleted_rows
        .into_iter()
        .map(|(memory_id, namespace_id, deleted_at)| DeletedMemory {
            memory_id,
            namespace_id,
            deleted_at,
        })
        .collect();

    Ok(MemoriesResponse {
        memories,
        next_cursor,
        has_more,
        snapshot_version: SNAPSHOT_VERSION,
        deleted,
        must_resync: false,
    })
}

#[derive(Debug, serde::Deserialize)]
pub struct MemoriesQuery {
    pub updated_after: Option<String>,
    pub limit: Option<i64>,
}

// A plain `axum::extract::Query<MemoriesQuery>` param would reject an
// unparseable `limit` (e.g. `limit=abc`) with Axum's own default
// QueryRejection — a plain-text 400, not this API's `{"error": ...}`
// JSON envelope, and invisible to `record_app_error` metrics. The
// codebase already has a precedent for exactly this problem
// (`SdQuery<T>` in `services/server/src/security_delete_error.rs`,
// mapping `QueryRejection` to that module's own error type) — this
// mirrors the same idea, mapped to `AppError` instead.
impl<S> axum::extract::FromRequestParts<S> for MemoriesQuery
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        axum::extract::Query::<MemoriesQuery>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(q)| q)
            .map_err(|_| AppError::BadRequest("invalid query parameters".to_string()))
    }
}

/// GET /v1/owners/{owner}/memories?updated_after=<cursor>&limit=100
pub async fn list_owner_memories(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Path(path_owner): Path<String>,
    params: MemoriesQuery,
) -> Result<Json<MemoriesResponse>, AppError> {
    if !same_owner(Some(&path_owner), &auth.owner) {
        return Err(AppError::Forbidden("owner mismatch".to_string()));
    }
    let limit = params.limit.unwrap_or(DEFAULT_MEMORIES_LIMIT);
    if limit < 1 {
        return Err(AppError::BadRequest("limit must be positive".to_string()));
    }
    let result =
        query_owner_memories(state.db.pool(), &auth.owner, params.updated_after, limit).await?;
    Ok(Json(result))
}

#[derive(Debug, Serialize)]
pub struct DelegateKeyResponse {
    pub label: String,
    pub sui_address: String,
}

#[derive(Debug, Serialize)]
pub struct AgentsResponse {
    pub agents: Vec<DelegateKeyResponse>,
    pub snapshot_version: u32,
}

/// GET /v1/owners/{owner}/agents
pub async fn list_owner_agents(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthInfo>,
    Path(path_owner): Path<String>,
) -> Result<Json<AgentsResponse>, AppError> {
    if !same_owner(Some(&path_owner), &auth.owner) {
        return Err(AppError::Forbidden("owner mismatch".to_string()));
    }
    // Short-TTL cached read, following the same caching pattern as
    // `walrus_epoch()` rather than being left uncached — repeated /agents
    // calls for the same account within the TTL window don't re-hit the
    // chain.
    let keys = match crate::storage::sui::list_delegate_keys_cached(
        &state.delegate_keys_cache,
        &state.http_client,
        &state.config.sui_rpc_url,
        state.sui_grpc_client.as_ref(),
        &auth.account_id,
        &state.config.package_id,
    )
    .await
    {
        Ok(keys) => keys,
        Err(
            crate::storage::sui::OnchainVerifyError::AccountDeactivated(_)
            | crate::storage::sui::OnchainVerifyError::NotFound(_)
            | crate::storage::sui::OnchainVerifyError::WrongObjectType(_),
        ) => {
            return Err(AppError::Unauthorized(
                "MemWalAccount is not active".to_string(),
            ));
        }
        Err(e) if e.is_unavailable() => {
            return Err(AppError::UpstreamUnavailable(format!(
                "Failed to list delegate keys: {}",
                e
            )));
        }
        Err(e) => {
            return Err(AppError::Internal(format!(
                "Failed to list delegate keys: {}",
                e
            )));
        }
    };

    let agents = keys
        .into_iter()
        .map(|k| DelegateKeyResponse {
            label: k.label,
            sui_address: k.sui_address,
        })
        .collect();

    Ok(Json(AgentsResponse {
        agents,
        snapshot_version: SNAPSHOT_VERSION,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::db::{VectorDb, DB_SETUP_LOCK};
    use sqlx::postgres::PgPoolOptions;

    fn test_database_url() -> String {
        std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://memwal:memwal_secret@localhost:5432/memwal".into())
    }

    async fn test_pool() -> PgPool {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&test_database_url())
            .await
            .unwrap();
        let _guard = DB_SETUP_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;
        for migration in [
            include_str!("../../migrations/001_init.sql"),
            include_str!("../../migrations/002_add_namespace.sql"),
            include_str!("../../migrations/003_rate_limiter.sql"),
            include_str!("../../migrations/008_benchmark_plaintext.sql"),
            include_str!("../../migrations/009_importance_signal.sql"),
            include_str!("../../migrations/014_memory_read_api_columns.sql"),
            include_str!("../../migrations/015_memory_read_api_updated_at_not_null.sql"),
            include_str!("../../migrations/016_memory_read_api_index.sql"),
            include_str!("../../migrations/017_memory_expiry_columns.sql"),
            include_str!("../../migrations/018_memory_expiry_synced_at_index.sql"),
            include_str!("../../migrations/019_memory_read_api_updated_at_set_not_null.sql"),
            include_str!("../../migrations/020_read_api_followups.sql"),
            include_str!("../../migrations/030_memory_sync_xid.sql"),
            include_str!("../../migrations/031_vector_entries_updated_xid_index.sql"),
            include_str!("../../migrations/032_memory_tombstones_deleted_xid_index.sql"),
            include_str!("../../migrations/033_memory_expiry_reason.sql"),
        ] {
            sqlx::raw_sql(migration).execute(&pool).await.unwrap();
        }
        pool
    }

    /// `next_cursor` is used verbatim in a URL query string per the contract
    /// doc (`?updated_after=<cursor>`) — it must never contain `+`, `/`, or
    /// `=`, which `base64::engine::general_purpose::STANDARD` emits and most
    /// clients won't percent-encode automatically. Search over ids/timestamps
    /// until we find a byte sequence that STANDARD would have encoded with at
    /// least one of those characters, then assert our actual `encode_cursor`
    /// (URL_SAFE_NO_PAD) output round-trips through `decode_cursor` and is
    /// clean of all three.
    #[test]
    fn encode_cursor_is_url_safe_and_round_trips() {
        use base64::Engine as _;

        let mut found_standard_unsafe_case = false;
        for i in 0..500 {
            let id = format!("memory-id-{i}-{}", uuid::Uuid::new_v4());
            let updated_at =
                chrono::DateTime::from_timestamp(1_700_000_000 + i, (i as u32) * 137).unwrap();
            let snapshot_at =
                chrono::DateTime::from_timestamp(1_700_000_100 + i, (i as u32) * 251).unwrap();

            // Sanity check: prove this fixture would have been unsafe under
            // the old STANDARD engine, so the test is actually exercising the
            // bug, not just trivially passing on inputs that never collide.
            let json = serde_json::to_vec(&MemoriesCursor {
                updated_at,
                id: id.clone(),
                snapshot_at: Some(snapshot_at),
                deleted_at: None,
                deleted_id: None,
                minted_at: None,
                pg_snapshot: None,
            })
            .expect("cursor serializes");
            let standard_encoded = base64::engine::general_purpose::STANDARD.encode(&json);
            if standard_encoded.contains('+')
                || standard_encoded.contains('/')
                || standard_encoded.contains('=')
            {
                found_standard_unsafe_case = true;
            }

            let encoded = encode_cursor(updated_at, &id, Some(snapshot_at));
            assert!(
                !encoded.contains('+') && !encoded.contains('/') && !encoded.contains('='),
                "encoded cursor must be URL-safe with no padding, got: {}",
                encoded
            );

            let decoded = decode_cursor(&encoded).expect("round-trips");
            assert_eq!(decoded.id, id);
            assert_eq!(decoded.updated_at, updated_at);
            assert_eq!(decoded.snapshot_at, Some(snapshot_at));
        }

        assert!(
            found_standard_unsafe_case,
            "fixture sweep never produced a STANDARD-unsafe cursor — test would not \
             have caught the regression this fix addresses"
        );
    }

    /// A client that polls inside the retention window must never be told to
    /// resync, no matter how old the last deletion it saw is. minted_at is
    /// re-stamped on every cursor; deleted_at freezes when nothing new is
    /// deleted, so keying the check off deleted_at forced a full replay on
    /// healthy pollers 30 days after their last observed deletion.
    #[tokio::test]
    async fn fresh_cursor_with_an_ancient_tombstone_mark_does_not_force_resync() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        seed_entry(&pool, &owner, "live", "notes", 100, ts(0)).await;

        let now = chrono::Utc::now();
        let json = serde_json::to_vec(&MemoriesCursor {
            updated_at: ts(0),
            id: "memory-live".to_string(),
            snapshot_at: None,
            // older than TOMBSTONE_RETENTION, but the client is up to date
            deleted_at: Some(now - chrono::Duration::days(45)),
            deleted_id: Some("long-gone".to_string()),
            minted_at: Some(now),
            pg_snapshot: None,
        })
        .expect("cursor serializes");
        let cursor = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&json);

        let res = query_owner_memories(&pool, &owner, Some(cursor), 100)
            .await
            .unwrap();
        assert!(
            !res.must_resync,
            "a cursor minted just now must not trigger must_resync because the last \
             tombstone it saw fell out of retention"
        );

        cleanup(&pool, &owner).await;
    }

    /// The other half: a client that really has been away past retention must
    /// still be told to resync, because its tombstones have been swept.
    #[tokio::test]
    async fn stale_minted_at_still_forces_resync() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        seed_entry(&pool, &owner, "live", "notes", 100, ts(0)).await;

        let json = serde_json::to_vec(&MemoriesCursor {
            updated_at: ts(0),
            id: "memory-live".to_string(),
            snapshot_at: None,
            deleted_at: None,
            deleted_id: None,
            minted_at: Some(chrono::Utc::now() - chrono::Duration::days(45)),
            pg_snapshot: None,
        })
        .expect("cursor serializes");
        let cursor = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&json);

        let res = query_owner_memories(&pool, &owner, Some(cursor), 100)
            .await
            .unwrap();
        assert!(
            res.must_resync,
            "a cursor older than retention must force a resync"
        );
        assert!(res.memories.is_empty());
        assert!(res.next_cursor.is_none());

        cleanup(&pool, &owner).await;
    }

    fn ts(offset_secs: i64) -> chrono::DateTime<chrono::Utc> {
        // Whole seconds only: Postgres `timestamptz` keeps microseconds, so a
        // sub-microsecond chrono value would not survive the round trip and
        // exact-equality assertions below would be flaky.
        chrono::DateTime::from_timestamp(1_700_000_000 + offset_secs, 0).unwrap()
    }

    async fn seed_entry(
        pool: &PgPool,
        owner: &str,
        id: &str,
        namespace: &str,
        size: i64,
        updated_at: chrono::DateTime<chrono::Utc>,
    ) {
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(format!("{}-{}", owner, id))
        .bind(owner)
        .bind(namespace)
        .bind(format!("blob-{}", id))
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .bind(size)
        .bind(updated_at)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn cleanup(pool: &PgPool, owner: &str) {
        let _ = sqlx::query("DELETE FROM memory_tombstones WHERE owner = $1")
            .bind(owner)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM vector_entries WHERE owner = $1")
            .bind(owner)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn query_owner_namespaces_rolls_up_counts_bytes_and_max_updated_at() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        // `work`'s two rows deliberately straddle `personal`'s single row in
        // time, so `updated_at` on the summary can only be right if it is the
        // group's MAX (not its first, last-inserted, or min row).
        seed_entry(&pool, &owner, "m1", "work", 100, ts(0)).await;
        seed_entry(&pool, &owner, "m3", "personal", 50, ts(60)).await;
        seed_entry(&pool, &owner, "m2", "work", 200, ts(120)).await;

        let result = query_owner_namespaces(&pool, &owner, None, 100)
            .await
            .unwrap();

        // Emission order is the keyset order — (MAX(updated_at), namespace) —
        // so `personal` (t+60) precedes `work` (t+120) despite sorting after
        // it alphabetically.
        assert_eq!(
            result
                .namespaces
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            vec!["personal", "work"],
        );

        let mut sorted = result.namespaces;
        sorted.sort_by(|a, b| a.name.cmp(&b.name));

        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted[0].name, "personal");
        assert_eq!(sorted[0].memory_count, 1);
        assert_eq!(sorted[0].storage_used, 50);
        assert_eq!(sorted[0].updated_at, ts(60));
        assert_eq!(sorted[1].name, "work");
        assert_eq!(sorted[1].memory_count, 2);
        assert_eq!(sorted[1].storage_used, 300);
        assert_eq!(
            sorted[1].updated_at,
            ts(120),
            "namespace updated_at must be MAX(updated_at) over the group"
        );

        // A result that fits in one page is exactly the case that most needs a
        // checkpoint: the client is caught up and its next poll has nothing
        // else to anchor on.
        let cursor = result
            .next_cursor
            .expect("a non-empty page must always hand back a watermark");
        let decoded = decode_namespaces_cursor(&cursor).unwrap();
        assert_eq!(decoded.namespace, "work");
        assert_eq!(decoded.updated_at, ts(120));

        cleanup(&pool, &owner).await;
    }

    #[tokio::test]
    async fn deleting_the_watermark_row_still_resurfaces_the_namespace() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        seed_entry(&pool, &owner, "keep", "notes", 100, ts(0)).await;
        seed_entry(&pool, &owner, "gone", "notes", 200, ts(120)).await;

        let before = query_owner_namespaces(&pool, &owner, None, 100)
            .await
            .unwrap();
        assert_eq!(before.namespaces[0].memory_count, 2);
        let cursor = before.next_cursor.clone().unwrap();

        let deleted = VectorDb::from_pool(pool.clone())
            .delete_by_blob_id(&format!("blob-gone"), &owner, "notes")
            .await
            .unwrap();
        assert_eq!(deleted, 1);

        let after = query_owner_namespaces(&pool, &owner, Some(cursor.clone()), 100)
            .await
            .unwrap();
        assert_eq!(
            after.namespaces.len(),
            1,
            "deleted watermark must still resurface"
        );
        assert_eq!(after.namespaces[0].memory_count, 1);
        assert!(after.namespaces[0].updated_at > ts(120));

        let memories = query_owner_memories(&pool, &owner, None, 100)
            .await
            .unwrap();
        assert!(
            memories
                .memories
                .iter()
                .all(|m| !m.memory_id.ends_with("-gone")),
            "deleted row must not appear in memories[]",
        );
        assert!(
            memories
                .deleted
                .iter()
                .any(|d| d.memory_id.ends_with("-gone")),
            "deleted[] missing tombstone: {:?}",
            memories.deleted,
        );
        assert!(!memories.must_resync);

        VectorDb::from_pool(pool.clone())
            .delete_by_blob_id(&format!("blob-keep"), &owner, "notes")
            .await
            .unwrap();
        let empty = query_owner_namespaces(&pool, &owner, Some(cursor), 100)
            .await
            .unwrap();
        assert_eq!(empty.namespaces.len(), 1);
        assert_eq!(empty.namespaces[0].memory_count, 0);

        cleanup(&pool, &owner).await;
    }

    /// The bug this whole cursor redesign exists for: under the old
    /// namespace-name cursor (`ORDER BY namespace` / `HAVING namespace >
    /// $cursor`), a namespace that sorts *before* the cursor could never be
    /// returned again — so a later write that changed its rollup was
    /// invisible to a polling client forever. Here `alpha` sorts before the
    /// cursor's `zulu` but is updated after the cursor's watermark, and must
    /// come back. A regression test that only checked ordering/no-duplicates
    /// would pass against the old buggy code.
    #[tokio::test]
    async fn query_owner_namespaces_cursor_resurfaces_earlier_name_updated_after_watermark() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        seed_entry(&pool, &owner, "a1", "alpha", 10, ts(0)).await;
        seed_entry(&pool, &owner, "z1", "zulu", 20, ts(60)).await;

        // First sync: client sees both, checkpoints at (t+60, "zulu").
        let first = query_owner_namespaces(&pool, &owner, None, 100)
            .await
            .unwrap();
        assert_eq!(
            first
                .namespaces
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha", "zulu"],
        );
        let watermark = first.next_cursor.expect("first page must checkpoint");
        assert_eq!(
            decode_namespaces_cursor(&watermark).unwrap().namespace,
            "zulu"
        );

        // Now `alpha` — already synced, and alphabetically *before* the
        // cursor's namespace — grows a second memory after that checkpoint.
        seed_entry(&pool, &owner, "a2", "alpha", 90, ts(120)).await;

        let second = query_owner_namespaces(&pool, &owner, Some(watermark), 100)
            .await
            .unwrap();

        assert_eq!(
            second
                .namespaces
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha"],
            "a namespace changed after the watermark must reappear even though \
             its name sorts before the cursor's; unchanged namespaces must not"
        );
        assert_eq!(second.namespaces[0].memory_count, 2);
        assert_eq!(second.namespaces[0].storage_used, 100);
        assert_eq!(second.namespaces[0].updated_at, ts(120));

        let next = second
            .next_cursor
            .expect("the follow-up page must checkpoint too");
        let decoded = decode_namespaces_cursor(&next).unwrap();
        assert_eq!(decoded.namespace, "alpha");
        assert_eq!(decoded.updated_at, ts(120));

        // And polling from that fresh watermark with nothing else changed
        // yields an empty page. That page still returns a cursor (the same
        // watermark position, snapshot_at reset) rather than None, so the
        // next poll doesn't inherit a stale pinned snapshot — see
        // query_owner_namespaces_empty_continuation_page_resets_snapshot.
        let third = query_owner_namespaces(&pool, &owner, Some(next), 100)
            .await
            .unwrap();
        assert!(third.namespaces.is_empty());
        let reset_cursor = third
            .next_cursor
            .expect("an empty page reached via a real cursor must still return one");
        assert_eq!(
            decode_namespaces_cursor(&reset_cursor).unwrap().snapshot_at,
            None
        );

        cleanup(&pool, &owner).await;
    }

    #[test]
    fn encode_namespaces_cursor_is_url_safe_and_round_trips() {
        for i in 0..200 {
            let namespace = format!("ns/{i}+{}", uuid::Uuid::new_v4());
            let updated_at =
                chrono::DateTime::from_timestamp(1_700_000_000 + i, (i as u32) * 137).unwrap();
            let snapshot_at = chrono::DateTime::from_timestamp(1_700_000_100 + i, 0).unwrap();

            let encoded = encode_namespaces_cursor(updated_at, &namespace, Some(snapshot_at));
            assert!(
                !encoded.contains('+') && !encoded.contains('/') && !encoded.contains('='),
                "encoded cursor must be URL-safe with no padding, got: {}",
                encoded
            );

            let decoded = decode_namespaces_cursor(&encoded).expect("round-trips");
            assert_eq!(decoded.namespace, namespace);
            assert_eq!(decoded.snapshot_at, Some(snapshot_at));
            assert_eq!(decoded.updated_at, updated_at);
        }

        // A v1 cursor (bare base64 of the namespace name) is not a v2 cursor —
        // hence the SNAPSHOT_VERSION bump. It must be rejected as a 400, never
        // silently mis-decoded.
        let v1_cursor = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"work");
        assert!(matches!(
            decode_namespaces_cursor(&v1_cursor),
            Err(AppError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn query_owner_namespaces_empty_for_unknown_owner() {
        let pool = test_pool().await;
        let result = query_owner_namespaces(&pool, "0xnobody-here", None, 100)
            .await
            .unwrap();
        assert!(result.namespaces.is_empty());
        assert!(result.next_cursor.is_none());
    }

    /// Mirrors `query_owner_memories_paginates_by_updated_at_and_id`'s style:
    /// seed multiple namespaces for one owner, walk them with a small limit
    /// using the `(MAX(updated_at), namespace)` keyset cursor, and assert
    /// the union of all pages equals the full set exactly once (no gaps, no
    /// duplicates). Update times are deliberately scrambled relative to name
    /// order so the expected sequence is the recency order, not the
    /// alphabetical one.
    #[tokio::test]
    async fn query_owner_namespaces_paginates_by_updated_at_and_namespace_cursor() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        for (ns, offset) in [
            ("alpha", 40),
            ("bravo", 10),
            ("charlie", 50),
            ("delta", 20),
            ("echo", 30),
        ] {
            seed_entry(&pool, &owner, ns, ns, 10, ts(offset)).await;
        }

        let mut all_names: Vec<String> = Vec::new();
        let mut cursor = None;
        // Bounded: with an always-present watermark the traversal now ends on
        // an empty page, so an unbounded `while cursor.is_some()` would spin
        // forever if the keyset predicate ever stopped advancing.
        for _ in 0..10 {
            let page = query_owner_namespaces(&pool, &owner, cursor.clone(), 2)
                .await
                .unwrap();
            assert!(page.namespaces.len() <= 2);
            if page.namespaces.is_empty() {
                // An empty page reached from a real incoming cursor still
                // returns that cursor's own position with snapshot_at
                // reset (not None) — see
                // query_owner_namespaces_empty_continuation_page_resets_snapshot.
                // This walk always seeds data, so the terminating empty
                // page here is reached with `cursor.is_some()`.
                let reset_cursor = page
                    .next_cursor
                    .expect("an empty page reached via a real cursor must still return one");
                assert_eq!(
                    decode_namespaces_cursor(&reset_cursor).unwrap().snapshot_at,
                    None,
                    "the empty page's cursor must have snapshot_at reset"
                );
                break;
            }
            all_names.extend(page.namespaces.iter().map(|n| n.name.clone()));
            cursor = Some(
                page.next_cursor
                    .expect("every non-empty page must hand back a watermark"),
            );
        }

        assert_eq!(
            all_names,
            vec!["bravo", "delta", "echo", "alpha", "charlie"],
            "pages must follow (MAX(updated_at), namespace) order with no gaps \
             or duplicates"
        );

        cleanup(&pool, &owner).await;
    }

    /// Bug 2 for `/namespaces`, isolated: a page that exactly fills `limit`
    /// (so the old `has_more` peek would have said "no more") still has to
    /// return the watermark, and re-polling from it yields the empty page.
    #[tokio::test]
    async fn query_owner_namespaces_exactly_fitting_page_still_returns_watermark() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        seed_entry(&pool, &owner, "n1", "one", 10, ts(0)).await;
        seed_entry(&pool, &owner, "n2", "two", 10, ts(60)).await;

        let page = query_owner_namespaces(&pool, &owner, None, 2)
            .await
            .unwrap();
        assert_eq!(page.namespaces.len(), 2);
        let cursor = page
            .next_cursor
            .expect("an exactly-full final page must still checkpoint the client");
        assert_eq!(decode_namespaces_cursor(&cursor).unwrap().namespace, "two");

        let empty = query_owner_namespaces(&pool, &owner, Some(cursor), 2)
            .await
            .unwrap();
        assert!(empty.namespaces.is_empty());
        // Still returns a cursor (same watermark, snapshot_at reset), not
        // None — see
        // query_owner_namespaces_empty_continuation_page_resets_snapshot.
        let reset_cursor = empty
            .next_cursor
            .expect("an empty page reached via a real cursor must still return one");
        assert_eq!(
            decode_namespaces_cursor(&reset_cursor).unwrap().snapshot_at,
            None
        );

        cleanup(&pool, &owner).await;
    }

    /// Reproduces a real bug found in review: `limit` is silently clamped
    /// to `MAX_NAMESPACES_LIMIT` (500), so a caller asking for more than
    /// that gets exactly 500 rows back — a page SHORTER than the `limit`
    /// it requested, which a client using "short page = done" as its only
    /// signal would wrongly treat as end-of-data even though a 501st
    /// namespace exists. `has_more` must say `true` here.
    #[tokio::test]
    async fn query_owner_namespaces_has_more_true_when_limit_is_clamped() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        for i in 0..(MAX_NAMESPACES_LIMIT + 1) {
            seed_entry(
                &pool,
                &owner,
                &format!("n{i}"),
                &format!("ns-{i:04}"),
                10,
                ts(i),
            )
            .await;
        }

        let page = query_owner_namespaces(&pool, &owner, None, 10_000)
            .await
            .unwrap();
        assert_eq!(
            page.namespaces.len(),
            MAX_NAMESPACES_LIMIT as usize,
            "limit=10000 must be clamped to MAX_NAMESPACES_LIMIT"
        );
        assert!(
            page.has_more,
            "a clamped-short page must still report has_more=true — page length alone is not a reliable end-of-data signal"
        );
        assert!(page.next_cursor.is_some());

        cleanup(&pool, &owner).await;
    }

    /// Regression test for the namespace-keyset drop bug, and for the
    /// `snapshot_at` trade-off documented on `NamespaceCursor` above: a
    /// namespace created *after* the walk began but sorting lexicographically
    /// *before* everything already consumed must not be **permanently** lost
    /// the way the old `HAVING namespace > $cursor` scheme could lose it
    /// (that scheme could skip it for every future walk too, since a name
    /// that never satisfies `namespace > <already-consumed name>` stays
    /// skipped no matter how many more pages or fresh walks follow). Under
    /// the current `(MAX(updated_at), namespace)` + `snapshot_at` cursor, a
    /// namespace created with a *real* (not artificially backdated) timestamp
    /// after `snapshot_at` was captured is excluded from *this* walk — that's
    /// the documented, intentional trade-off, identical to how `memories`
    /// already behaves — but must reliably surface on the *next fresh walk*
    /// (`cursor = None`). This test uses the database's own `NOW()` for the
    /// mid-walk insert rather than a hand-set backdated timestamp specifically
    /// so it can't pass for the wrong reason.
    #[tokio::test]
    async fn query_owner_namespaces_surfaces_namespace_created_mid_walk_on_next_walk() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        // Seed "bravo" and "charlie" with explicit, ordered `updated_at`
        // values so the first page is deterministic.
        let base = chrono::Utc::now() - chrono::Duration::seconds(60);
        for (ns, offset) in [("bravo", 0), ("charlie", 1)] {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(format!("{}-{}", owner, ns))
            .bind(&owner)
            .bind(ns)
            .bind(format!("blob-{}", ns))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .bind(10_i64)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
                .bind(base + chrono::Duration::seconds(offset))
                .bind(format!("{}-{}", owner, ns))
                .execute(&pool)
                .await
                .unwrap();
        }

        // First page: smallest MAX(updated_at) wins, so "bravo" alone. This
        // also captures `snapshot_at` (~now) into the returned cursor.
        let page1 = query_owner_namespaces(&pool, &owner, None, 1)
            .await
            .unwrap();
        assert_eq!(page1.namespaces.len(), 1);
        assert_eq!(page1.namespaces[0].name, "bravo");
        let cursor1 = page1.next_cursor.clone().expect("more pages remain");

        // Now a namespace named "alpha" is created for real — sorts before
        // both "bravo" and "charlie" alphabetically, and, critically, is
        // inserted with the column's DEFAULT NOW() (no manual timestamp), so
        // its `updated_at` genuinely lands after `snapshot_at` was captured
        // above, exactly like a real concurrent write would.
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'alpha', $3, $4, $5)",
        )
        .bind(format!("{}-alpha", owner))
        .bind(&owner)
        .bind("blob-alpha")
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .bind(10_i64)
        .execute(&pool)
        .await
        .unwrap();

        // Drain the rest of THIS walk from cursor1: "alpha" must NOT appear
        // here — it postdates the walk's snapshot_at, so it's out of scope
        // for this walk by design, not dropped by a bug.
        let page2 = query_owner_namespaces(&pool, &owner, Some(cursor1), 10)
            .await
            .unwrap();
        let page2_names: Vec<String> = page2.namespaces.iter().map(|n| n.name.clone()).collect();
        assert_eq!(
            page2_names,
            vec!["charlie"],
            "a namespace created after snapshot_at must be excluded from THIS walk \
             (same trade-off memories already documents), got {:?}",
            page2_names
        );
        // `has_more` (not `next_cursor`'s nullity) is the authoritative
        // end-of-data signal: `next_cursor` is always populated for a
        // non-empty page, including the last one, so callers have a
        // checkpoint to resume from — see `query_owner_namespaces`'s cursor
        // doc comment.
        assert!(!page2.has_more, "walk must terminate");

        // The terminal cursor (has_more: false) must have its snapshot_at
        // reset to None — this is the actual mechanism the fix relies on:
        // a real incremental-sync client polls again with THIS cursor, not
        // with None, so if snapshot_at survived here the next poll would be
        // permanently frozen at this walk's boundary.
        let terminal_cursor = page2
            .next_cursor
            .clone()
            .expect("terminal page still checkpoints");
        assert_eq!(
            decode_namespaces_cursor(&terminal_cursor)
                .unwrap()
                .snapshot_at,
            None,
            "terminal cursor must reset snapshot_at so the next poll captures a fresh one"
        );

        // The realistic incremental-sync client behavior: poll again using
        // the terminal cursor from the previous walk (never `None` — a real
        // client never "starts over"). This must now see "alpha", proving
        // the fix, not just that a from-scratch resync would eventually see
        // it (which the old, broken code also satisfied trivially).
        let next_poll = query_owner_namespaces(&pool, &owner, Some(terminal_cursor), 10)
            .await
            .unwrap();
        let next_poll_names: Vec<String> = next_poll
            .namespaces
            .iter()
            .map(|n| n.name.clone())
            .collect();
        assert_eq!(
            next_poll_names,
            vec!["alpha"],
            "an incremental poll using the previous walk's terminal cursor must surface a \
             namespace created after that walk's snapshot, got {:?}",
            next_poll_names
        );

        // A fresh walk (cursor = None) is a new snapshot and must also pick
        // up "alpha" — the from-scratch-resync case.
        let fresh = query_owner_namespaces(&pool, &owner, None, 10)
            .await
            .unwrap();
        let mut fresh_names: Vec<String> =
            fresh.namespaces.iter().map(|n| n.name.clone()).collect();
        fresh_names.sort();
        assert_eq!(
            fresh_names,
            vec!["alpha", "bravo", "charlie"],
            "a fresh walk must see the namespace created during the previous walk, got {:?}",
            fresh_names
        );

        let _ = sqlx::query("DELETE FROM vector_entries WHERE owner = $1")
            .bind(&owner)
            .execute(&pool)
            .await;
    }

    /// The terminal-cursor reset above only fires when the terminal page
    /// still has rows. If a
    /// *continuation* page (the previous page had `has_more: true`) comes
    /// back with zero rows — because every row that would have appeared
    /// raced past `snapshot_at` between pages — `rows.last()` is `None`,
    /// so `next_cursor` collapsed to plain `None` too. Per this API's own
    /// contract an empty page's `None` cursor means "keep the cursor you
    /// already have" — but the client's already-held cursor is the
    /// *previous* page's continuation cursor, which still carries this
    /// walk's now-stale `snapshot_at`, freezing sync exactly like the
    /// terminal-page bug did, just one page later.
    ///
    /// Seeds "alpha" (delivered on page 1) and "bravo" (peeked, giving page
    /// 1 `has_more: true`), then bumps bravo's `updated_at` past page 1's
    /// snapshot before requesting page 2 — so page 2 legitimately has zero
    /// rows to return.
    #[tokio::test]
    async fn query_owner_namespaces_empty_continuation_page_resets_snapshot() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        let base = chrono::Utc::now() - chrono::Duration::seconds(60);
        for (ns, offset) in [("alpha", 0), ("bravo", 1)] {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(format!("{}-{}", owner, ns))
            .bind(&owner)
            .bind(ns)
            .bind(format!("blob-{}", ns))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .bind(10_i64)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
                .bind(base + chrono::Duration::seconds(offset))
                .bind(format!("{}-{}", owner, ns))
                .execute(&pool)
                .await
                .unwrap();
        }

        // Page 1: delivers "alpha", peeks "bravo" -> has_more: true. Its
        // cursor keeps snapshot_at pinned (continuation, not terminal).
        let page1 = query_owner_namespaces(&pool, &owner, None, 1)
            .await
            .unwrap();
        assert_eq!(page1.namespaces.len(), 1);
        assert_eq!(page1.namespaces[0].name, "alpha");
        assert!(page1.has_more, "bravo must still be pending");
        let cursor1 = page1.next_cursor.clone().expect("continuation checkpoint");
        assert!(
            decode_namespaces_cursor(&cursor1)
                .unwrap()
                .snapshot_at
                .is_some(),
            "a continuation cursor (has_more: true) must keep snapshot_at pinned"
        );

        // Race "bravo" past page 1's snapshot before page 2 is requested —
        // the exact scenario this test guards against.
        let snapshot_at = decode_namespaces_cursor(&cursor1)
            .unwrap()
            .snapshot_at
            .unwrap();
        sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
            .bind(snapshot_at + chrono::Duration::microseconds(1))
            .bind(format!("{}-bravo", owner))
            .execute(&pool)
            .await
            .unwrap();

        // Page 2 legitimately has zero rows: "bravo" is excluded by the
        // still-pinned snapshot, and there is nothing else left.
        let page2 = query_owner_namespaces(&pool, &owner, Some(cursor1), 10)
            .await
            .unwrap();
        assert!(
            page2.namespaces.is_empty(),
            "bravo must be excluded from this walk"
        );
        assert!(!page2.has_more, "nothing else remains in this walk");

        // The actual fix: even though page 2 is empty, it must still return
        // a real cursor (not None) with snapshot_at reset — not the bare
        // `None` the old code produced, which would have left the client
        // holding page 1's still-pinned continuation cursor forever.
        let page2_cursor = page2
            .next_cursor
            .clone()
            .expect("an empty continuation page must still return a reset cursor, not None");
        assert_eq!(
            decode_namespaces_cursor(&page2_cursor).unwrap().snapshot_at,
            None,
            "the empty page's cursor must reset snapshot_at so the next poll is fresh"
        );

        // Polling again with that reset cursor must now see "bravo".
        let page3 = query_owner_namespaces(&pool, &owner, Some(page2_cursor), 10)
            .await
            .unwrap();
        let page3_names: Vec<String> = page3.namespaces.iter().map(|n| n.name.clone()).collect();
        assert_eq!(
            page3_names,
            vec!["bravo"],
            "a poll using the reset cursor from an empty continuation page must surface the \
             row that raced past the previous snapshot, got {:?}",
            page3_names
        );

        let _ = sqlx::query("DELETE FROM vector_entries WHERE owner = $1")
            .bind(&owner)
            .execute(&pool)
            .await;
    }

    /// Regression test for the namespace snapshot-boundary fix: because
    /// `MAX(updated_at)` for a namespace can advance after that namespace
    /// has already been delivered to the client (any new/updated row
    /// belonging to it bumps the aggregate), an unbounded `(MAX(updated_at),
    /// namespace)` cursor lets an already-delivered namespace jump back in
    /// front of the cursor and be delivered a second time later in the same
    /// walk — with different data. Mirrors
    /// `query_owner_memories_excludes_rows_updated_mid_walk`: seed two
    /// namespaces, drain page 1 (delivers "bravo"), mutate the
    /// already-delivered "bravo" namespace mid-walk, request page 2, and
    /// assert "bravo" is NOT re-delivered within this walk.
    #[tokio::test]
    async fn query_owner_namespaces_excludes_namespace_updated_mid_walk() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        // Seed "bravo" and "charlie" with explicit, ordered `updated_at`
        // values so the first page is deterministic.
        let base = chrono::Utc::now() - chrono::Duration::seconds(60);
        for (ns, offset) in [("bravo", 0), ("charlie", 1)] {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(format!("{}-{}", owner, ns))
            .bind(&owner)
            .bind(ns)
            .bind(format!("blob-{}", ns))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .bind(10_i64)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
                .bind(base + chrono::Duration::seconds(offset))
                .bind(format!("{}-{}", owner, ns))
                .execute(&pool)
                .await
                .unwrap();
        }

        // Page 1 starts the walk, captures `snapshot_at` (~now, well after
        // `base`) into its `next_cursor`, and delivers "bravo" (smallest
        // MAX(updated_at)).
        let page1 = query_owner_namespaces(&pool, &owner, None, 1)
            .await
            .unwrap();
        assert_eq!(page1.namespaces.len(), 1);
        assert_eq!(page1.namespaces[0].name, "bravo");
        assert_eq!(page1.namespaces[0].memory_count, 1);
        let cursor1 = page1.next_cursor.clone().expect("more pages remain");
        let snapshot_at = decode_namespaces_cursor(&cursor1)
            .unwrap()
            .snapshot_at
            .unwrap();

        // Mutate the already-delivered "bravo" namespace mid-walk: insert a
        // new row into it, with `updated_at` explicitly placed just past the
        // walk's snapshot boundary (mirrors the Apalis-retry scenario in
        // `query_owner_memories_excludes_rows_updated_mid_walk` — an
        // already-consumed row/namespace mutated after the walk began).
        // This bumps `MAX(updated_at)` for "bravo" past `snapshot_at` and
        // changes its `memory_count`.
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'bravo', $3, $4, $5)",
        )
        .bind(format!("{}-bravo-2", owner))
        .bind(&owner)
        .bind("blob-bravo-2")
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .bind(10_i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
            .bind(snapshot_at + chrono::Duration::microseconds(1))
            .bind(format!("{}-bravo-2", owner))
            .execute(&pool)
            .await
            .unwrap();

        // Page 2 must not re-deliver "bravo" — it was already consumed on
        // page 1, and its mutation happened after the walk's snapshot
        // boundary, so it must stay excluded until a fresh walk starts.
        let page2 = query_owner_namespaces(&pool, &owner, Some(cursor1), 10)
            .await
            .unwrap();
        let page2_names: Vec<String> = page2.namespaces.iter().map(|n| n.name.clone()).collect();
        assert_eq!(
            page2_names,
            vec!["charlie"],
            "namespace mutated mid-walk after already being delivered must not reappear, got {:?}",
            page2_names
        );
        assert!(!page2.has_more, "walk must terminate");

        // A fresh walk (cursor = None) captures a new, later snapshot
        // boundary and picks up "bravo"'s mutated state (memory_count now
        // 2, from the original row plus the mid-walk insert).
        let fresh = query_owner_namespaces(&pool, &owner, None, 10)
            .await
            .unwrap();
        let bravo = fresh
            .namespaces
            .iter()
            .find(|n| n.name == "bravo")
            .expect("bravo must reappear once a fresh walk starts");
        assert_eq!(bravo.memory_count, 2);

        let _ = sqlx::query("DELETE FROM vector_entries WHERE owner = $1")
            .bind(&owner)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn query_owner_memories_paginates_by_updated_at_and_id() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        for i in 0..5 {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes, agent_id, package_id)
                 VALUES ($1, $2, 'default', $3, $4, $5, $6, $7)",
            )
            .bind(format!("{}-m{}", owner, i))
            .bind(&owner)
            .bind(format!("blob-{}", i))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .bind(10_i64)
            .bind(format!("agent-{}", i))
            .bind("0xpkg")
            .execute(&pool)
            .await
            .unwrap();
        }

        let page1 = query_owner_memories(&pool, &owner, None, 2).await.unwrap();
        assert_eq!(page1.memories.len(), 2);
        assert!(page1.next_cursor.is_some());

        let page2 = query_owner_memories(&pool, &owner, page1.next_cursor.clone(), 2)
            .await
            .unwrap();
        assert_eq!(page2.memories.len(), 2);

        let page3 = query_owner_memories(&pool, &owner, page2.next_cursor.clone(), 2)
            .await
            .unwrap();
        assert_eq!(page3.memories.len(), 1);
        // Short final page: still a checkpoint, not `None` — that is the
        // client's anchor for its next incremental poll.
        let terminal = page3
            .next_cursor
            .clone()
            .expect("the last page of a traversal must still hand back a watermark");
        let decoded = decode_cursor(&terminal).unwrap();
        assert_eq!(decoded.id, page3.memories[0].memory_id);
        assert_eq!(decoded.updated_at, page3.memories[0].updated_at);

        // Polling again from that watermark with nothing new written comes
        // back empty. It still returns a cursor (the same watermark,
        // snapshot_at reset), not None — see
        // query_owner_memories_empty_continuation_page_resets_snapshot.
        let page4 = query_owner_memories(&pool, &owner, Some(terminal), 2)
            .await
            .unwrap();
        assert!(page4.memories.is_empty());
        let reset_cursor = page4
            .next_cursor
            .expect("an empty page reached via a real cursor must still return one");
        assert_eq!(decode_cursor(&reset_cursor).unwrap().snapshot_at, None);

        let mut all_ids: Vec<String> = page1
            .memories
            .iter()
            .chain(page2.memories.iter())
            .chain(page3.memories.iter())
            .map(|m| m.memory_id.clone())
            .collect();
        all_ids.sort();
        all_ids.dedup();
        assert_eq!(
            all_ids.len(),
            5,
            "pagination must not skip or duplicate rows"
        );

        assert_eq!(page1.memories[0].agent_id.as_deref(), Some("agent-0"));
        assert_eq!(page1.memories[0].status, "active");

        cleanup(&pool, &owner).await;
    }

    /// Bug 2 for `/memories`, isolated: an exactly-`limit`-sized result set
    /// (the old peek-based `has_more` would have reported "no more") still
    /// returns a watermark, and that watermark is built from the last EMITTED
    /// row. Also pins the newly exposed `updated_at` field to the row's real
    /// value.
    #[tokio::test]
    async fn query_owner_memories_exactly_fitting_page_still_returns_watermark() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        seed_entry(&pool, &owner, "e1", "default", 10, ts(0)).await;
        seed_entry(&pool, &owner, "e2", "default", 10, ts(60)).await;

        let page = query_owner_memories(&pool, &owner, None, 2).await.unwrap();
        assert_eq!(page.memories.len(), 2);
        assert_eq!(page.memories[0].updated_at, ts(0));
        assert_eq!(page.memories[1].updated_at, ts(60));

        let cursor = page
            .next_cursor
            .expect("an exactly-full final page must still checkpoint the client");
        let decoded = decode_cursor(&cursor).unwrap();
        assert_eq!(
            decoded.id, page.memories[1].memory_id,
            "watermark must come from the last emitted row"
        );
        assert_eq!(decoded.updated_at, ts(60));

        let empty = query_owner_memories(&pool, &owner, Some(cursor), 2)
            .await
            .unwrap();
        assert!(empty.memories.is_empty());
        // Still returns a cursor (same watermark, snapshot_at reset), not
        // None — see
        // query_owner_memories_empty_continuation_page_resets_snapshot.
        let reset_cursor = empty
            .next_cursor
            .expect("an empty page reached via a real cursor must still return one");
        assert_eq!(decode_cursor(&reset_cursor).unwrap().snapshot_at, None);

        cleanup(&pool, &owner).await;
    }

    #[tokio::test]
    async fn query_owner_memories_handles_updated_at_tie_via_id_tiebreak() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        for i in 0..3 {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, 'default', $3, $4, $5)",
            )
            .bind(format!("{}-t{}", owner, i))
            .bind(&owner)
            .bind(format!("blob-t{}", i))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .bind(10_i64)
            .execute(&pool)
            .await
            .unwrap();
        }

        // Force all 3 rows to the exact same updated_at — a real tie,
        // not just three inserts close in time. Uses Postgres NOW() so host vs
        // container clock skew cannot push the rows ahead of the read snapshot.
        sqlx::query("UPDATE vector_entries SET updated_at = NOW() WHERE owner = $1")
            .bind(&owner)
            .execute(&pool)
            .await
            .unwrap();

        let mut seen = Vec::new();
        let mut cursor = None;
        for _ in 0..5 {
            let page = query_owner_memories(&pool, &owner, cursor.clone(), 1)
                .await
                .unwrap();
            if page.memories.is_empty() {
                break;
            }
            seen.push(page.memories[0].memory_id.clone());
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }

        seen.sort();
        seen.dedup();
        assert_eq!(
            seen.len(),
            3,
            "all 3 tied rows must appear exactly once across pages, got {:?}",
            seen
        );

        let _ = sqlx::query("DELETE FROM vector_entries WHERE owner = $1")
            .bind(&owner)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn query_owner_memories_derives_status_from_expires_at() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        // Row 1: expired (expires_at in the past)
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes, end_epoch, expires_at)
             VALUES ($1, $2, 'default', 'blob-expired', $3, 10, 100, NOW() - INTERVAL '1 day')",
        )
        .bind(format!("{}-expired", owner))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&pool)
        .await
        .unwrap();

        // Row 2: active (expires_at in the future)
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes, end_epoch, expires_at)
             VALUES ($1, $2, 'default', 'blob-active', $3, 10, 900, NOW() + INTERVAL '30 days')",
        )
        .bind(format!("{}-active", owner))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&pool)
        .await
        .unwrap();

        // Row 3: not yet synced (NULL expires_at)
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'default', 'blob-unsynced', $3, 10)",
        )
        .bind(format!("{}-unsynced", owner))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&pool)
        .await
        .unwrap();

        let result = query_owner_memories(&pool, &owner, None, 10).await.unwrap();
        let by_blob: std::collections::HashMap<_, _> = result
            .memories
            .iter()
            .map(|m| (m.blob_id.clone(), m))
            .collect();

        assert_eq!(by_blob["blob-expired"].status, "expired");
        assert_eq!(by_blob["blob-active"].status, "active");
        assert_eq!(by_blob["blob-unsynced"].status, "active"); // optimistic default pending sync
        assert_eq!(by_blob["blob-active"].end_epoch, Some(900));
        assert!(by_blob["blob-active"].expires_at.is_some());
        assert_eq!(by_blob["blob-unsynced"].end_epoch, None);
        assert_eq!(by_blob["blob-unsynced"].expires_at, None);

        let _ = sqlx::query("DELETE FROM vector_entries WHERE owner = $1")
            .bind(&owner)
            .execute(&pool)
            .await;
    }

    /// Regression test for the snapshot-boundary fix: a row whose
    /// `updated_at` is bumped *after* a walk's first page (mirroring an
    /// Apalis job retry re-upserting the same `vector_id`, which advances
    /// `updated_at` via `ON CONFLICT DO UPDATE ... updated_at = NOW()`) must
    /// not reappear later in that same walk — it must simply be excluded
    /// until a fresh walk (cursor = `None`) starts and captures a new
    /// snapshot boundary that includes it.
    #[tokio::test]
    async fn query_owner_memories_excludes_rows_updated_mid_walk() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        let base = chrono::Utc::now() - chrono::Duration::seconds(60);
        for i in 0..3 {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, 'default', $3, $4, $5)",
            )
            .bind(format!("{}-s{}", owner, i))
            .bind(&owner)
            .bind(format!("blob-s{}", i))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .bind(10_i64)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
                .bind(base + chrono::Duration::seconds(i))
                .bind(format!("{}-s{}", owner, i))
                .execute(&pool)
                .await
                .unwrap();
        }

        // Page 1 starts the walk and captures `snapshot_at` (~now, well
        // after `base`) into its `next_cursor`.
        let page1 = query_owner_memories(&pool, &owner, None, 1).await.unwrap();
        assert_eq!(page1.memories.len(), 1);
        assert_eq!(page1.memories[0].memory_id, format!("{}-s0", owner));
        let cursor1 = page1.next_cursor.clone().expect("more pages remain");
        let snapshot_at = decode_cursor(&cursor1).unwrap().snapshot_at.unwrap();

        // Simulate an Apalis job retry re-upserting row `s1` mid-walk: bump
        // its `updated_at` to just after the walk's snapshot boundary.
        let bumped_at = snapshot_at + chrono::Duration::microseconds(1);
        sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
            .bind(bumped_at)
            .bind(format!("{}-s1", owner))
            .execute(&pool)
            .await
            .unwrap();

        // The rest of this walk must exclude `s1` outright (not return it a
        // second time, not skip past it and hang) and still terminate.
        let page2 = query_owner_memories(&pool, &owner, Some(cursor1), 10)
            .await
            .unwrap();
        let page2_ids: Vec<String> = page2.memories.iter().map(|m| m.memory_id.clone()).collect();
        assert_eq!(
            page2_ids,
            vec![format!("{}-s2", owner)],
            "row mutated mid-walk must be excluded from the in-flight walk, got {:?}",
            page2_ids
        );
        assert!(
            !page2.has_more,
            "walk must terminate even though `s1` was excluded"
        );

        // The terminal cursor must reset snapshot_at — see the identical
        // assertion in query_owner_namespaces_surfaces_namespace_created_mid_walk_on_next_walk
        // for why this matters: a real client polls again with this exact
        // cursor, never with None.
        let terminal_cursor = page2
            .next_cursor
            .clone()
            .expect("terminal page still checkpoints");
        assert_eq!(
            decode_cursor(&terminal_cursor).unwrap().snapshot_at,
            None,
            "terminal cursor must reset snapshot_at so the next poll captures a fresh one"
        );

        // The realistic incremental-sync client behavior: poll again using
        // the terminal cursor, not None. Must now see the mutated row.
        let next_poll = query_owner_memories(&pool, &owner, Some(terminal_cursor), 10)
            .await
            .unwrap();
        let next_poll_ids: Vec<String> = next_poll
            .memories
            .iter()
            .map(|m| m.memory_id.clone())
            .collect();
        assert_eq!(
            next_poll_ids,
            vec![format!("{}-s1", owner)],
            "an incremental poll using the previous walk's terminal cursor must surface a row \
             mutated after that walk's snapshot, got {:?}",
            next_poll_ids
        );

        // A fresh walk (cursor = None) captures a new, later snapshot
        // boundary and also picks the mutated row back up.
        let fresh = query_owner_memories(&pool, &owner, None, 10).await.unwrap();
        let fresh_ids: Vec<String> = fresh.memories.iter().map(|m| m.memory_id.clone()).collect();
        assert!(
            fresh_ids.contains(&format!("{}-s1", owner)),
            "a fresh walk must see the row once its update has settled, got {:?}",
            fresh_ids
        );

        let _ = sqlx::query("DELETE FROM vector_entries WHERE owner = $1")
            .bind(&owner)
            .execute(&pool)
            .await;
    }

    /// The memories path has the identical empty-continuation-page failure
    /// mode as
    /// `query_owner_namespaces_empty_continuation_page_resets_snapshot` —
    /// see that test's doc comment for the full scenario. Seeds `s0`
    /// (delivered on page 1) and `s1` (peeked, giving page 1
    /// `has_more: true`), bumps `s1`'s `updated_at` past page 1's snapshot
    /// before requesting page 2, so page 2 legitimately has zero rows.
    #[tokio::test]
    async fn query_owner_memories_empty_continuation_page_resets_snapshot() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        let base = chrono::Utc::now() - chrono::Duration::seconds(60);
        for i in 0..2 {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, 'default', $3, $4, $5)",
            )
            .bind(format!("{}-s{}", owner, i))
            .bind(&owner)
            .bind(format!("blob-s{}", i))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .bind(10_i64)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
                .bind(base + chrono::Duration::seconds(i))
                .bind(format!("{}-s{}", owner, i))
                .execute(&pool)
                .await
                .unwrap();
        }

        // Page 1: delivers s0, peeks s1 -> has_more: true.
        let page1 = query_owner_memories(&pool, &owner, None, 1).await.unwrap();
        assert_eq!(page1.memories.len(), 1);
        assert_eq!(page1.memories[0].memory_id, format!("{}-s0", owner));
        assert!(page1.has_more, "s1 must still be pending");
        let cursor1 = page1.next_cursor.clone().expect("continuation checkpoint");
        let snapshot_at = decode_cursor(&cursor1).unwrap().snapshot_at.unwrap();

        // Race s1 past page 1's snapshot before page 2 is requested.
        sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
            .bind(snapshot_at + chrono::Duration::microseconds(1))
            .bind(format!("{}-s1", owner))
            .execute(&pool)
            .await
            .unwrap();

        // Page 2 legitimately has zero rows.
        let page2 = query_owner_memories(&pool, &owner, Some(cursor1), 10)
            .await
            .unwrap();
        assert!(
            page2.memories.is_empty(),
            "s1 must be excluded from this walk"
        );
        assert!(!page2.has_more, "nothing else remains in this walk");

        // The fix: the empty page must still return a reset cursor, not None.
        let page2_cursor = page2
            .next_cursor
            .clone()
            .expect("an empty continuation page must still return a reset cursor, not None");
        assert_eq!(
            decode_cursor(&page2_cursor).unwrap().snapshot_at,
            None,
            "the empty page's cursor must reset snapshot_at so the next poll is fresh"
        );

        // Polling again with that reset cursor must now see s1.
        let page3 = query_owner_memories(&pool, &owner, Some(page2_cursor), 10)
            .await
            .unwrap();
        let page3_ids: Vec<String> = page3.memories.iter().map(|m| m.memory_id.clone()).collect();
        assert_eq!(
            page3_ids,
            vec![format!("{}-s1", owner)],
            "a poll using the reset cursor from an empty continuation page must surface the \
             row that raced past the previous snapshot, got {:?}",
            page3_ids
        );

        let _ = sqlx::query("DELETE FROM vector_entries WHERE owner = $1")
            .bind(&owner)
            .execute(&pool)
            .await;
    }

    /// `decode_cursor` must tolerate a cursor JSON that omits `snapshot_at`
    /// entirely (`#[serde(default)]`) rather than failing to parse — the
    /// call sites treat a missing value the same as "no cursor at all".
    #[test]
    fn decode_cursor_defaults_missing_snapshot_at_to_none() {
        use base64::Engine as _;

        #[derive(serde::Serialize)]
        struct LegacyCursor {
            updated_at: chrono::DateTime<chrono::Utc>,
            id: String,
        }
        let legacy = LegacyCursor {
            updated_at: chrono::Utc::now(),
            id: "legacy-id".to_string(),
        };
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&legacy).unwrap());

        let decoded = decode_cursor(&encoded).expect("decodes without snapshot_at");
        assert_eq!(decoded.id, "legacy-id");
        assert_eq!(decoded.snapshot_at, None);
    }

    /// Multi-connection pool pinned to an isolated scratch schema so
    /// overlapping-transaction tests (which hold an uncommitted transaction
    /// open on `vector_entries` / `memory_tombstones`) can never deadlock
    /// against parallel test helpers running idempotent `ALTER TABLE`
    /// migrations on `public`.
    struct IsolatedTestSchema {
        pool: PgPool,
        admin: PgPool,
        schema: String,
    }

    impl IsolatedTestSchema {
        async fn new() -> Self {
            use sqlx::postgres::PgConnectOptions;
            use std::str::FromStr;

            // Ensure extensions (pgvector) and public schema setup are complete.
            let admin = test_pool().await;
            let schema = format!("mr_{}", uuid::Uuid::new_v4().simple());
            let url = test_database_url();

            let _guard = DB_SETUP_LOCK
                .get_or_init(|| tokio::sync::Mutex::new(()))
                .lock()
                .await;
            sqlx::query(&format!("CREATE SCHEMA {schema}"))
                .execute(&admin)
                .await
                .unwrap();

            let search_path = format!("{schema},public");
            let options = PgConnectOptions::from_str(&url)
                .unwrap()
                .options([("search_path", search_path.as_str())]);
            let pool = PgPoolOptions::new()
                .max_connections(5)
                .connect_with(options)
                .await
                .unwrap();

            for migration in [
                include_str!("../../migrations/001_init.sql"),
                include_str!("../../migrations/002_add_namespace.sql"),
                include_str!("../../migrations/003_rate_limiter.sql"),
                include_str!("../../migrations/008_benchmark_plaintext.sql"),
                include_str!("../../migrations/009_importance_signal.sql"),
                include_str!("../../migrations/014_memory_read_api_columns.sql"),
                include_str!("../../migrations/015_memory_read_api_updated_at_not_null.sql"),
                include_str!("../../migrations/016_memory_read_api_index.sql"),
                include_str!("../../migrations/017_memory_expiry_columns.sql"),
                include_str!("../../migrations/018_memory_expiry_synced_at_index.sql"),
                include_str!("../../migrations/019_memory_read_api_updated_at_set_not_null.sql"),
                include_str!("../../migrations/020_read_api_followups.sql"),
                include_str!("../../migrations/030_memory_sync_xid.sql"),
                include_str!("../../migrations/031_vector_entries_updated_xid_index.sql"),
                include_str!("../../migrations/032_memory_tombstones_deleted_xid_index.sql"),
                include_str!("../../migrations/033_memory_expiry_reason.sql"),
            ] {
                sqlx::raw_sql(migration).execute(&pool).await.unwrap();
            }

            Self {
                pool,
                admin,
                schema,
            }
        }

        async fn teardown(self) {
            self.pool.close().await;
            let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema))
                .execute(&self.admin)
                .await;
        }
    }

    #[test]
    fn parse_pg_snapshot_bounds_accepts_valid_and_rejects_malformed() {
        assert_eq!(parse_pg_snapshot_bounds("3:3:").unwrap(), (3, 3));
        assert_eq!(parse_pg_snapshot_bounds("100:105:").unwrap(), (100, 105));
        assert_eq!(
            parse_pg_snapshot_bounds("100:105:100,102,104").unwrap(),
            (100, 105)
        );
        assert_eq!(
            parse_pg_snapshot_bounds(
                "18446744073709551614:18446744073709551615:18446744073709551614"
            )
            .unwrap(),
            (18446744073709551614, 18446744073709551615)
        );

        let oversized = format!("10:20:{}", "1,".repeat(40_000));
        for bad in [
            "",
            "10:20",
            "10:20::",
            "2:5:",
            "0:0:",
            "20:10:",
            "10:20:9",
            "10:20:20",
            "10:20:12,12",
            "10:20:15,12",
            "10:20:10,",
            "10:20:,10",
            "10:20:10,,11",
            "+10:20:",
            "-10:20:",
            "10:20:abc",
            "10:20: 11",
            "3:4294967296:",
            "3:8589934592:",
            "4294967296:4294967297:",
            "3:4294967299:4294967296",
            oversized.as_str(),
        ] {
            assert!(
                matches!(parse_pg_snapshot_bounds(bad), Err(AppError::BadRequest(_))),
                "expected BadRequest for malformed snapshot {:?}",
                &bad[..bad.len().min(32)]
            );
        }

        // Malformed pg_snapshot inside cursors must fail decoding with 400.
        let bad_mem = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&MemoriesCursor {
                updated_at: ts(0),
                id: "m1".to_string(),
                snapshot_at: None,
                deleted_at: None,
                deleted_id: None,
                minted_at: Some(chrono::Utc::now()),
                pg_snapshot: Some("not-a-snapshot".to_string()),
            })
            .unwrap(),
        );
        assert!(matches!(
            decode_cursor(&bad_mem),
            Err(AppError::BadRequest(_))
        ));

        let bad_ns_snap = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&NamespacesCursor {
                updated_at: ts(0),
                namespace: "ns".to_string(),
                snapshot_at: None,
                pg_snapshot: Some("20:10:".to_string()),
                walk_floor_updated_at: None,
                walk_floor_namespace: None,
                late_commit_snapshot: None,
            })
            .unwrap(),
        );
        assert!(matches!(
            decode_namespaces_cursor(&bad_ns_snap),
            Err(AppError::BadRequest(_))
        ));

        // Continuation-only fields without snapshot_at, half walk_floor, or
        // late_commit_snapshot without walk_floor must all reject as 400.
        for bad_ns in [
            NamespacesCursor {
                updated_at: ts(0),
                namespace: "ns".to_string(),
                snapshot_at: None,
                pg_snapshot: Some("10:20:".to_string()),
                walk_floor_updated_at: Some(ts(0)),
                walk_floor_namespace: Some("ns".to_string()),
                late_commit_snapshot: None,
            },
            NamespacesCursor {
                updated_at: ts(0),
                namespace: "ns".to_string(),
                snapshot_at: Some(ts(10)),
                pg_snapshot: Some("10:20:".to_string()),
                walk_floor_updated_at: Some(ts(0)),
                walk_floor_namespace: None,
                late_commit_snapshot: None,
            },
            NamespacesCursor {
                updated_at: ts(0),
                namespace: "ns".to_string(),
                snapshot_at: Some(ts(10)),
                pg_snapshot: Some("10:20:".to_string()),
                walk_floor_updated_at: None,
                walk_floor_namespace: None,
                late_commit_snapshot: Some("10:20:".to_string()),
            },
        ] {
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&bad_ns).unwrap());
            assert!(matches!(
                decode_namespaces_cursor(&encoded),
                Err(AppError::BadRequest(_))
            ));
        }
    }

    /// End-to-end reproduction of overlapping out-of-order commits on
    /// `/memories`: tx A begins first (capturing an earlier `NOW()`), tx B
    /// begins and commits second, a poll advances the cursor to tx B, and tx A
    /// commits afterwards. The next poll must signal `must_resync: true`
    /// instead of permanently skipping tx A's row.
    #[tokio::test]
    async fn query_owner_memories_detects_overlapping_out_of_order_insert_commit() {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        let id_base = format!("{owner}-m0");
        let id_slow = format!("{owner}-m1-slow");
        let id_fast = format!("{owner}-m2-fast");

        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'default', 'blob-m0', $3, 10)",
        )
        .bind(&id_base)
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(pool)
        .await
        .unwrap();

        // Slow tx starts first and captures the earlier transaction timestamp.
        let mut tx_slow = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'default', 'blob-m1-slow', $3, 10)",
        )
        .bind(&id_slow)
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&mut *tx_slow)
        .await
        .unwrap();

        sqlx::query("SELECT pg_sleep(0.02)")
            .execute(pool)
            .await
            .unwrap();

        // Fast tx starts later and commits first with a strictly newer NOW().
        let mut tx_fast = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'default', 'blob-m2-fast', $3, 10)",
        )
        .bind(&id_fast)
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&mut *tx_fast)
        .await
        .unwrap();
        tx_fast.commit().await.unwrap();

        // Poll 1 sees m0 and m2-fast, advancing the watermark to m2-fast while
        // tx_slow is still uncommitted.
        let poll1 = query_owner_memories(pool, &owner, None, 100).await.unwrap();
        assert!(!poll1.must_resync);
        let poll1_ids: Vec<&str> = poll1
            .memories
            .iter()
            .map(|m| m.memory_id.as_str())
            .collect();
        assert_eq!(poll1_ids, vec![id_base.as_str(), id_fast.as_str()]);
        let cursor1 = poll1.next_cursor.expect("poll 1 must mint a cursor");
        assert!(decode_cursor(&cursor1).unwrap().pg_snapshot.is_some());

        // Now tx_slow commits behind cursor1's (updated_at, id) watermark.
        tx_slow.commit().await.unwrap();

        // Poll 2 must detect the late commit and trigger must_resync instead of
        // returning an empty page that permanently skips m1-slow.
        let poll2 = query_owner_memories(pool, &owner, Some(cursor1), 100)
            .await
            .unwrap();
        assert!(
            poll2.must_resync,
            "overlapping out-of-order insert commit behind watermark must trigger must_resync"
        );
        assert!(poll2.memories.is_empty());
        assert!(poll2.deleted.is_empty());
        assert!(poll2.next_cursor.is_none());
        assert!(!poll2.has_more);

        // Fresh resync recovers all three rows in exact (updated_at, id) order.
        let resync = query_owner_memories(pool, &owner, None, 100).await.unwrap();
        assert!(!resync.must_resync);
        let resync_ids: Vec<&str> = resync
            .memories
            .iter()
            .map(|m| m.memory_id.as_str())
            .collect();
        assert_eq!(
            resync_ids,
            vec![id_base.as_str(), id_slow.as_str(), id_fast.as_str()]
        );

        let poll3 = query_owner_memories(pool, &owner, resync.next_cursor, 100)
            .await
            .unwrap();
        assert!(!poll3.must_resync);
        assert!(poll3.memories.is_empty());

        isolated.teardown().await;
    }

    /// Same overlapping-commit hazard on the `deleted[]` tombstone stream.
    #[tokio::test]
    async fn query_owner_memories_detects_overlapping_out_of_order_tombstone_commit() {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        let id_slow = format!("{owner}-d1-slow");
        let id_fast = format!("{owner}-d2-fast");

        for (id, blob) in [(&id_slow, "blob-d1"), (&id_fast, "blob-d2")] {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, 'default', $3, $4, 10)",
            )
            .bind(id)
            .bind(&owner)
            .bind(blob)
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .execute(pool)
            .await
            .unwrap();
        }

        let initial = query_owner_memories(pool, &owner, None, 100).await.unwrap();
        let cursor0 = initial.next_cursor.expect("initial cursor");

        // Slow delete starts first and captures the earlier deleted_at.
        let mut tx_slow = pool.begin().await.unwrap();
        sqlx::query(
            "WITH removed AS (
                 DELETE FROM vector_entries WHERE id = $1 RETURNING id, owner, namespace, blob_id
             )
             INSERT INTO memory_tombstones (memory_id, owner, namespace, blob_id)
             SELECT id, owner, namespace, blob_id FROM removed
             ON CONFLICT (memory_id) DO UPDATE SET
                 deleted_at = NOW(),
                 deleted_xid = pg_current_xact_id()",
        )
        .bind(&id_slow)
        .execute(&mut *tx_slow)
        .await
        .unwrap();

        sqlx::query("SELECT pg_sleep(0.02)")
            .execute(pool)
            .await
            .unwrap();

        // Fast delete starts second and commits first.
        let mut tx_fast = pool.begin().await.unwrap();
        sqlx::query(
            "WITH removed AS (
                 DELETE FROM vector_entries WHERE id = $1 RETURNING id, owner, namespace, blob_id
             )
             INSERT INTO memory_tombstones (memory_id, owner, namespace, blob_id)
             SELECT id, owner, namespace, blob_id FROM removed
             ON CONFLICT (memory_id) DO UPDATE SET
                 deleted_at = NOW(),
                 deleted_xid = pg_current_xact_id()",
        )
        .bind(&id_fast)
        .execute(&mut *tx_fast)
        .await
        .unwrap();
        tx_fast.commit().await.unwrap();

        // Poll 1 receives the fast tombstone and advances deleted_after to it.
        let poll1 = query_owner_memories(pool, &owner, Some(cursor0), 100)
            .await
            .unwrap();
        assert!(!poll1.must_resync);
        let deleted1: Vec<&str> = poll1.deleted.iter().map(|d| d.memory_id.as_str()).collect();
        assert_eq!(deleted1, vec![id_fast.as_str()]);
        let cursor1 = poll1.next_cursor.expect("poll 1 cursor");

        // Now the slow delete commits behind cursor1's tombstone watermark.
        tx_slow.commit().await.unwrap();

        let poll2 = query_owner_memories(pool, &owner, Some(cursor1), 100)
            .await
            .unwrap();
        assert!(
            poll2.must_resync,
            "overlapping out-of-order tombstone commit behind deleted_after must trigger must_resync"
        );

        let resync = query_owner_memories(pool, &owner, None, 100).await.unwrap();
        let resync_deleted: Vec<&str> = resync
            .deleted
            .iter()
            .map(|d| d.memory_id.as_str())
            .collect();
        assert_eq!(resync_deleted, vec![id_slow.as_str(), id_fast.as_str()]);

        isolated.teardown().await;
    }

    /// Multi-page incremental pagination (`limit = 1`) starting from a
    /// terminal cursor with `pg_snapshot` set must advance cleanly across all
    /// pages without false-triggering `must_resync` on page 2.
    #[tokio::test]
    async fn query_owner_memories_multi_page_incremental_walk_does_not_false_resync() {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'default', 'blob-0', $3, 10)",
        )
        .bind(format!("{owner}-m0"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(pool)
        .await
        .unwrap();

        let initial = query_owner_memories(pool, &owner, None, 10).await.unwrap();
        assert!(!initial.must_resync);
        let terminal_cursor = initial.next_cursor.expect("initial terminal cursor");

        for i in 1..=3 {
            sqlx::query("SELECT pg_sleep(0.005)")
                .execute(pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, 'default', $3, $4, 10)",
            )
            .bind(format!("{owner}-m{i}"))
            .bind(&owner)
            .bind(format!("blob-{i}"))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .execute(pool)
            .await
            .unwrap();
        }

        let mut seen = Vec::new();
        let mut cursor = Some(terminal_cursor);
        for _ in 0..5 {
            let page = query_owner_memories(pool, &owner, cursor, 1).await.unwrap();
            assert!(
                !page.must_resync,
                "normal multi-page incremental walk must never false-trigger must_resync"
            );
            seen.extend(page.memories.into_iter().map(|m| m.memory_id));
            cursor = page.next_cursor;
            if !page.has_more {
                break;
            }
        }
        assert_eq!(
            seen,
            vec![
                format!("{owner}-m1"),
                format!("{owner}-m2"),
                format!("{owner}-m3"),
            ]
        );

        let follow_up = query_owner_memories(pool, &owner, cursor, 10)
            .await
            .unwrap();
        assert!(!follow_up.must_resync);
        assert!(follow_up.memories.is_empty());

        isolated.teardown().await;
    }

    /// A late commit landing behind page 1's watermark between page 1 and page
    /// 2 of a multi-page walk must be caught on page 2 via `must_resync: true`.
    #[tokio::test]
    async fn query_owner_memories_detects_late_commit_between_continuation_pages() {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        let id_late = format!("{owner}-m0-late");
        let id_1 = format!("{owner}-m1");
        let id_2 = format!("{owner}-m2");

        let mut tx_slow = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'default', 'blob-late', $3, 10)",
        )
        .bind(&id_late)
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&mut *tx_slow)
        .await
        .unwrap();

        sqlx::query("SELECT pg_sleep(0.02)")
            .execute(pool)
            .await
            .unwrap();

        for (id, blob) in [(&id_1, "blob-1"), (&id_2, "blob-2")] {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, 'default', $3, $4, 10)",
            )
            .bind(id)
            .bind(&owner)
            .bind(blob)
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .execute(pool)
            .await
            .unwrap();
            sqlx::query("SELECT pg_sleep(0.005)")
                .execute(pool)
                .await
                .unwrap();
        }

        // Page 1 delivers m1 while tx_slow is still open.
        let page1 = query_owner_memories(pool, &owner, None, 1).await.unwrap();
        assert!(!page1.must_resync);
        assert!(page1.has_more);
        assert_eq!(page1.memories.len(), 1);
        assert_eq!(page1.memories[0].memory_id, id_1);
        let cursor1 = page1.next_cursor.expect("page 1 continuation cursor");

        // tx_slow commits behind m1 before page 2 is fetched.
        tx_slow.commit().await.unwrap();

        let page2 = query_owner_memories(pool, &owner, Some(cursor1), 1)
            .await
            .unwrap();
        assert!(
            page2.must_resync,
            "late commit behind page 1's watermark must trigger must_resync on page 2"
        );

        isolated.teardown().await;
    }

    /// Housekeeping (`mark_expiry_scheduled` and unchanged `set_memory_expiry`)
    /// must not bump `updated_xid` (no spurious `must_resync`), and must not
    /// overwrite `updated_xid` to mask an overlapping `set_memory_expiry`
    /// commit.
    #[tokio::test]
    async fn query_owner_memories_expiry_housekeeping_is_silent_and_preserves_late_expiry_xid() {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let db = VectorDb::from_pool(pool.clone());
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        let id_1 = format!("{owner}-m1");
        let id_2 = format!("{owner}-m2");

        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'default', 'blob-1', $3, 10)",
        )
        .bind(&id_1)
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(pool)
        .await
        .unwrap();

        // Resolve expiry once and sync past it.
        let exp = chrono::Utc::now() + chrono::Duration::days(30);
        db.set_memory_expiry(&id_1, 500, exp).await.unwrap();
        let synced = query_owner_memories(pool, &owner, None, 10).await.unwrap();
        let cursor0 = synced.next_cursor.expect("synced cursor");

        // Housekeeping stamp + unchanged end_epoch re-verification must not
        // trigger must_resync or resurface the row.
        db.mark_expiry_scheduled(&[id_1.clone()]).await.unwrap();
        db.set_memory_expiry(&id_1, 500, exp + chrono::Duration::seconds(5))
            .await
            .unwrap();
        let quiet = query_owner_memories(pool, &owner, Some(cursor0), 10)
            .await
            .unwrap();
        assert!(!quiet.must_resync);
        assert!(quiet.memories.is_empty());

        // Now start a slow transaction that genuinely changes end_epoch (and
        // stamps updated_xid), advance the cursor via a faster insert, commit
        // the slow expiry update, and then run housekeeping on the same row.
        let mut tx_slow = pool.begin().await.unwrap();
        sqlx::query(
            "UPDATE vector_entries
             SET end_epoch = 900,
                 expires_at = NOW() + INTERVAL '60 days',
                 updated_at = NOW(),
                 updated_xid = pg_current_xact_id()
             WHERE id = $1",
        )
        .bind(&id_1)
        .execute(&mut *tx_slow)
        .await
        .unwrap();

        sqlx::query("SELECT pg_sleep(0.02)")
            .execute(pool)
            .await
            .unwrap();

        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'default', 'blob-2', $3, 10)",
        )
        .bind(&id_2)
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(pool)
        .await
        .unwrap();

        let poll1 = query_owner_memories(pool, &owner, quiet.next_cursor, 10)
            .await
            .unwrap();
        assert!(!poll1.must_resync);
        assert_eq!(poll1.memories.len(), 1);
        assert_eq!(poll1.memories[0].memory_id, id_2);
        let cursor1 = poll1.next_cursor.expect("poll 1 cursor");

        tx_slow.commit().await.unwrap();
        // Housekeeping touches the same row without touching updated_xid.
        db.mark_expiry_scheduled(&[id_1.clone()]).await.unwrap();

        let poll2 = query_owner_memories(pool, &owner, Some(cursor1), 10)
            .await
            .unwrap();
        assert!(
            poll2.must_resync,
            "late end_epoch change must still trigger must_resync even after expiry housekeeping"
        );

        isolated.teardown().await;
    }

    /// A cursor whose `pg_snapshot` xmax exceeds the current database's xmax
    /// (for example after a logical dump/restore that resets the cluster XID
    /// counter, including the `prev_xmin <= current_xmax < prev_xmax` window)
    /// must trigger `must_resync: true` on `/memories`, while an invalid
    /// zero-low-32-bit snapshot must fail with `400 BadRequest` rather than
    /// reaching Postgres and returning `500`.
    #[tokio::test]
    async fn query_owner_memories_cluster_xid_reset_triggers_must_resync() {
        let pool = test_pool().await;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        seed_entry(&pool, &owner, "m1", "default", 10, ts(0)).await;

        for reset_snap in ["999999999999:999999999999:", "3:999999999999:"] {
            let cursor = encode_cursor_ex(
                ts(0),
                &format!("{owner}-m1"),
                None,
                None,
                None,
                chrono::Utc::now(),
                Some(reset_snap.to_string()),
            );

            let res = query_owner_memories(&pool, &owner, Some(cursor), 10)
                .await
                .unwrap();
            assert!(
                res.must_resync,
                "prev_xmax > current_xmax ({reset_snap}) must fail safe with must_resync: true"
            );
        }

        // End-to-end 400 rejection for a crafted snapshot whose low 32 bits of
        // xmax are zero (which Postgres pg_snapshot_in rejects with 22P02).
        let bad_mem_cursor = encode_cursor_ex(
            ts(0),
            &format!("{owner}-m1"),
            None,
            None,
            None,
            chrono::Utc::now(),
            Some("3:4294967296:".to_string()),
        );
        assert!(matches!(
            query_owner_memories(&pool, &owner, Some(bad_mem_cursor), 10).await,
            Err(AppError::BadRequest(_))
        ));
        let bad_ns_cursor = encode_namespaces_cursor_ex(
            ts(0),
            "default",
            None,
            Some("3:4294967296:".to_string()),
            None,
            None,
        );
        assert!(matches!(
            query_owner_namespaces(&pool, &owner, Some(bad_ns_cursor), 10).await,
            Err(AppError::BadRequest(_))
        ));

        cleanup(&pool, &owner).await;
    }

    /// Overlapping out-of-order commits on `/namespaces` must resurface on the
    /// next incremental poll — even across multiple pages (`limit = 1`) —
    /// without moving the terminal cursor watermark backwards or looping.
    #[tokio::test]
    async fn query_owner_namespaces_resurfaces_multi_page_late_commits_without_watermark_regression(
    ) {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        // Start two slow transactions that will commit behind "beta".
        let mut tx_alpha = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'alpha', 'blob-a', $3, 11)",
        )
        .bind(format!("{owner}-a1"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&mut *tx_alpha)
        .await
        .unwrap();

        sqlx::query("SELECT pg_sleep(0.01)")
            .execute(pool)
            .await
            .unwrap();

        let mut tx_gamma = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'gamma', 'blob-g', $3, 22)",
        )
        .bind(format!("{owner}-g1"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&mut *tx_gamma)
        .await
        .unwrap();

        sqlx::query("SELECT pg_sleep(0.01)")
            .execute(pool)
            .await
            .unwrap();

        // Fast transaction commits "beta" first with a strictly newer NOW().
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'beta', 'blob-b', $3, 33)",
        )
        .bind(format!("{owner}-b1"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(pool)
        .await
        .unwrap();

        let poll1 = query_owner_namespaces(pool, &owner, None, 100)
            .await
            .unwrap();
        assert_eq!(poll1.namespaces.len(), 1);
        assert_eq!(poll1.namespaces[0].name, "beta");
        let beta_ts = poll1.namespaces[0].updated_at;
        let cursor1 = poll1.next_cursor.expect("poll 1 cursor");

        // Both slow transactions commit behind (beta_ts, "beta").
        tx_alpha.commit().await.unwrap();
        tx_gamma.commit().await.unwrap();

        // Paginate with limit=1 so both late-committing namespaces span two pages.
        let page1 = query_owner_namespaces(pool, &owner, Some(cursor1), 1)
            .await
            .unwrap();
        assert_eq!(page1.namespaces.len(), 1);
        assert_eq!(page1.namespaces[0].name, "alpha");
        assert!(page1.has_more);
        let cont_cursor = page1.next_cursor.expect("page 1 continuation cursor");

        let page2 = query_owner_namespaces(pool, &owner, Some(cont_cursor), 1)
            .await
            .unwrap();
        assert_eq!(page2.namespaces.len(), 1);
        assert_eq!(page2.namespaces[0].name, "gamma");
        assert!(!page2.has_more);

        // Terminal watermark must stay at (beta_ts, "beta") and never regress
        // to gamma's earlier timestamp.
        let term_cursor = page2.next_cursor.expect("terminal cursor");
        let decoded = decode_namespaces_cursor(&term_cursor).unwrap();
        assert_eq!(decoded.namespace, "beta");
        assert_eq!(decoded.updated_at, beta_ts);
        assert_eq!(decoded.snapshot_at, None);
        assert_eq!(decoded.walk_floor_updated_at, None);
        assert_eq!(decoded.late_commit_snapshot, None);

        // Follow-up poll returns empty (converged, no loop).
        let poll3 = query_owner_namespaces(pool, &owner, Some(term_cursor), 100)
            .await
            .unwrap();
        assert!(poll3.namespaces.is_empty());
        assert!(!poll3.has_more);

        // Cluster XID reset guard on /namespaces must resurface all namespaces
        // across multiple pages (limit = 1) and converge afterward, including
        // when prev_xmin <= current_xmax < prev_xmax.
        for reset_snap in ["999999999999:999999999999:", "3:999999999999:"] {
            let xid_reset_cursor = encode_namespaces_cursor_ex(
                beta_ts,
                "beta",
                None,
                Some(reset_snap.to_string()),
                None,
                None,
            );
            let mut resurfaced = Vec::new();
            let mut cursor = Some(xid_reset_cursor);
            for _ in 0..5 {
                let page = query_owner_namespaces(pool, &owner, cursor, 1)
                    .await
                    .unwrap();
                resurfaced.extend(page.namespaces.into_iter().map(|n| n.name));
                cursor = page.next_cursor;
                if !page.has_more {
                    break;
                }
            }
            assert_eq!(resurfaced, vec!["alpha", "gamma", "beta"]);
            let post_reset = query_owner_namespaces(pool, &owner, cursor, 100)
                .await
                .unwrap();
            assert!(post_reset.namespaces.is_empty());
        }

        isolated.teardown().await;
    }

    /// Overlapping out-of-order tombstone commit on `/namespaces` must
    /// resurface the affected namespace with its reduced `memory_count`.
    #[tokio::test]
    async fn query_owner_namespaces_resurfaces_overlapping_tombstone_commit() {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());
        let id_a1 = format!("{owner}-a1");
        let id_a2 = format!("{owner}-a2");

        for (id, ns) in [
            (id_a1.as_str(), "alpha"),
            (id_a2.as_str(), "alpha"),
            (&format!("{owner}-b1"), "beta"),
        ] {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
                 VALUES ($1, $2, $3, $4, $5, 10)",
            )
            .bind(id)
            .bind(&owner)
            .bind(ns)
            .bind(format!("blob-{id}"))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .execute(pool)
            .await
            .unwrap();
        }

        let initial = query_owner_namespaces(pool, &owner, None, 100)
            .await
            .unwrap();
        let cursor0 = initial.next_cursor.expect("initial cursor");

        // Slow delete starts first on "alpha".
        let mut tx_slow = pool.begin().await.unwrap();
        sqlx::query(
            "WITH removed AS (
                 DELETE FROM vector_entries WHERE id = $1 RETURNING id, owner, namespace, blob_id
             )
             INSERT INTO memory_tombstones (memory_id, owner, namespace, blob_id)
             SELECT id, owner, namespace, blob_id FROM removed
             ON CONFLICT (memory_id) DO UPDATE SET
                 deleted_at = NOW(),
                 deleted_xid = pg_current_xact_id()",
        )
        .bind(&id_a2)
        .execute(&mut *tx_slow)
        .await
        .unwrap();

        sqlx::query("SELECT pg_sleep(0.02)")
            .execute(pool)
            .await
            .unwrap();

        // Faster insert on "beta" commits first and advances the watermark.
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'beta', 'blob-b2', $3, 10)",
        )
        .bind(format!("{owner}-b2"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(pool)
        .await
        .unwrap();

        let poll1 = query_owner_namespaces(pool, &owner, Some(cursor0), 100)
            .await
            .unwrap();
        assert_eq!(poll1.namespaces.len(), 1);
        assert_eq!(poll1.namespaces[0].name, "beta");
        assert_eq!(poll1.namespaces[0].memory_count, 2);
        let cursor1 = poll1.next_cursor.expect("poll 1 cursor");

        // Now the slow delete on "alpha" commits behind cursor1's watermark.
        tx_slow.commit().await.unwrap();

        let poll2 = query_owner_namespaces(pool, &owner, Some(cursor1), 100)
            .await
            .unwrap();
        assert_eq!(poll2.namespaces.len(), 1);
        assert_eq!(poll2.namespaces[0].name, "alpha");
        assert_eq!(poll2.namespaces[0].memory_count, 1);

        let poll3 = query_owner_namespaces(pool, &owner, poll2.next_cursor, 100)
            .await
            .unwrap();
        assert!(poll3.namespaces.is_empty());

        isolated.teardown().await;
    }

    /// Exercises three multi-page `/namespaces` transitions:
    /// 1. Crossing `walk_floor` mid-walk (late commit on page 1, new namespace
    ///    past `walk_floor` on page 2 -> terminal cursor advances to the new
    ///    namespace).
    /// 2. Empty continuation page while `walk_floor` is still active (the
    ///    peeked row past `walk_floor` races past `snapshot_at` -> terminal
    ///    cursor resets to `walk_floor`, never regressing to page 1's late
    ///    commit).
    /// 3. A slow commit landing behind page 1's watermark between page 1 and
    ///    page 2 -> resurfaced on the next poll because the terminal cursor
    ///    retains page 1's `pg_snapshot`.
    #[tokio::test]
    async fn query_owner_namespaces_walk_floor_crossing_empty_continuation_and_mid_walk_late_commit(
    ) {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        // Start a slow insert for "alpha" before "beta" commits.
        let mut tx_alpha = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'alpha', 'blob-a1', $3, 10)",
        )
        .bind(format!("{owner}-a1"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&mut *tx_alpha)
        .await
        .unwrap();

        sqlx::query("SELECT pg_sleep(0.02)")
            .execute(pool)
            .await
            .unwrap();

        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'beta', 'blob-b1', $3, 10)",
        )
        .bind(format!("{owner}-b1"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(pool)
        .await
        .unwrap();

        let poll0 = query_owner_namespaces(pool, &owner, None, 100)
            .await
            .unwrap();
        assert_eq!(poll0.namespaces.len(), 1);
        assert_eq!(poll0.namespaces[0].name, "beta");
        let beta_ts = poll0.namespaces[0].updated_at;
        let cursor0 = poll0.next_cursor.expect("poll 0 cursor");

        // Commit late "alpha" AND a newer "delta" past walk_floor (beta_ts, "beta").
        tx_alpha.commit().await.unwrap();
        sqlx::query("SELECT pg_sleep(0.02)")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'delta', 'blob-d1', $3, 10)",
        )
        .bind(format!("{owner}-d1"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(pool)
        .await
        .unwrap();

        // Case 1: Page 1 emits late "alpha" (walk_floor still active), Page 2
        // crosses past walk_floor to "delta" -> terminal cursor advances to "delta".
        let p1 = query_owner_namespaces(pool, &owner, Some(cursor0.clone()), 1)
            .await
            .unwrap();
        assert_eq!(p1.namespaces[0].name, "alpha");
        assert!(p1.has_more);
        let p1_cursor = p1.next_cursor.expect("p1 continuation cursor");
        assert_eq!(
            decode_namespaces_cursor(&p1_cursor)
                .unwrap()
                .walk_floor_namespace
                .as_deref(),
            Some("beta")
        );

        let p2 = query_owner_namespaces(pool, &owner, Some(p1_cursor), 1)
            .await
            .unwrap();
        assert_eq!(p2.namespaces.len(), 1);
        assert_eq!(p2.namespaces[0].name, "delta");
        assert!(!p2.has_more);
        let p2_decoded = decode_namespaces_cursor(p2.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(p2_decoded.namespace, "delta");
        assert!(p2_decoded.updated_at > beta_ts);

        // Case 2: Re-run Page 1 from cursor0, then bump "delta" past Page 1's
        // snapshot_at so Page 2 is an empty continuation while walk_floor is
        // still active -> terminal cursor must stay pinned at walk_floor "beta".
        let e1 = query_owner_namespaces(pool, &owner, Some(cursor0), 1)
            .await
            .unwrap();
        assert_eq!(e1.namespaces[0].name, "alpha");
        assert!(e1.has_more);
        let e1_cursor = e1.next_cursor.expect("e1 cursor");
        let e1_snap_at = decode_namespaces_cursor(&e1_cursor)
            .unwrap()
            .snapshot_at
            .unwrap();
        sqlx::query("UPDATE vector_entries SET updated_at = $1 WHERE id = $2")
            .bind(e1_snap_at + chrono::Duration::microseconds(1))
            .bind(format!("{owner}-d1"))
            .execute(pool)
            .await
            .unwrap();
        let e2 = query_owner_namespaces(pool, &owner, Some(e1_cursor), 1)
            .await
            .unwrap();
        assert!(e2.namespaces.is_empty());
        assert!(!e2.has_more);
        let e2_decoded = decode_namespaces_cursor(e2.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(e2_decoded.namespace, "beta");
        assert_eq!(e2_decoded.updated_at, beta_ts);
        assert_eq!(e2_decoded.snapshot_at, None);

        // Case 3: Start a slow insert into "alpha" before Page 1 of a fresh
        // walk (`limit = 1`), let Page 1 emit "alpha", commit the slow insert
        // before Page 2 so "alpha"'s count grows behind Page 1's cursor, finish
        // the walk, and confirm the next poll resurfaces "alpha" with count=2.
        let mut tx_mid = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ($1, $2, 'alpha', 'blob-a2', $3, 10)",
        )
        .bind(format!("{owner}-a2"))
        .bind(&owner)
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&mut *tx_mid)
        .await
        .unwrap();

        let w1 = query_owner_namespaces(pool, &owner, None, 1).await.unwrap();
        assert_eq!(w1.namespaces[0].name, "alpha");
        assert_eq!(w1.namespaces[0].memory_count, 1);
        assert!(w1.has_more);

        // Commit slow write into already-emitted "alpha" mid-walk.
        tx_mid.commit().await.unwrap();

        let mut cur = w1.next_cursor;
        for _ in 0..5 {
            let page = query_owner_namespaces(pool, &owner, cur, 10).await.unwrap();
            cur = page.next_cursor;
            if !page.has_more {
                break;
            }
        }
        let next_poll = query_owner_namespaces(pool, &owner, cur, 10).await.unwrap();
        let alpha = next_poll
            .namespaces
            .iter()
            .find(|n| n.name == "alpha")
            .expect(
                "mid-walk late commit into already-emitted namespace must resurface on next poll",
            );
        assert_eq!(alpha.memory_count, 2);

        isolated.teardown().await;
    }

    /// Verifies migration `030_memory_sync_xid.sql` on pre-populated tables:
    /// existing rows receive `'3'::xid8` metadata-only, subsequent inserts
    /// stamp `pg_current_xact_id()`, and running `030` a second time is a
    /// clean idempotent no-op.
    #[tokio::test]
    async fn migration_030_backfills_existing_rows_metadata_only_and_is_idempotent() {
        use sqlx::postgres::PgConnectOptions;
        use std::str::FromStr;

        let admin = test_pool().await;
        let schema = format!("mr_{}", uuid::Uuid::new_v4().simple());
        let url = test_database_url();

        let pool = {
            let _guard = DB_SETUP_LOCK
                .get_or_init(|| tokio::sync::Mutex::new(()))
                .lock()
                .await;
            sqlx::query(&format!("CREATE SCHEMA {schema}"))
                .execute(&admin)
                .await
                .unwrap();

            let search_path = format!("{schema},public");
            let options = PgConnectOptions::from_str(&url)
                .unwrap()
                .options([("search_path", search_path.as_str())]);
            let pool = PgPoolOptions::new()
                .max_connections(2)
                .connect_with(options)
                .await
                .unwrap();

            for migration in [
                include_str!("../../migrations/001_init.sql"),
                include_str!("../../migrations/002_add_namespace.sql"),
                include_str!("../../migrations/003_rate_limiter.sql"),
                include_str!("../../migrations/008_benchmark_plaintext.sql"),
                include_str!("../../migrations/009_importance_signal.sql"),
                include_str!("../../migrations/014_memory_read_api_columns.sql"),
                include_str!("../../migrations/015_memory_read_api_updated_at_not_null.sql"),
                include_str!("../../migrations/016_memory_read_api_index.sql"),
                include_str!("../../migrations/017_memory_expiry_columns.sql"),
                include_str!("../../migrations/018_memory_expiry_synced_at_index.sql"),
                include_str!("../../migrations/019_memory_read_api_updated_at_set_not_null.sql"),
                include_str!("../../migrations/020_read_api_followups.sql"),
            ] {
                sqlx::raw_sql(migration).execute(&pool).await.unwrap();
            }
            pool
        };

        // Pre-populate both tables before 030 runs.
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ('pre-vec', '0xowner', 'default', 'blob-pre', $1, 10)",
        )
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memory_tombstones (memory_id, owner, namespace, blob_id)
             VALUES ('pre-tomb', '0xowner', 'default', 'blob-tomb')",
        )
        .execute(&pool)
        .await
        .unwrap();

        // First boot runs 030, 031, 032.
        for migration in [
            include_str!("../../migrations/030_memory_sync_xid.sql"),
            include_str!("../../migrations/031_vector_entries_updated_xid_index.sql"),
            include_str!("../../migrations/032_memory_tombstones_deleted_xid_index.sql"),
            include_str!("../../migrations/033_memory_expiry_reason.sql"),
        ] {
            sqlx::raw_sql(migration).execute(&pool).await.unwrap();
        }

        let pre_vec_xid: String =
            sqlx::query_scalar("SELECT updated_xid::text FROM vector_entries WHERE id = 'pre-vec'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let pre_tomb_xid: String = sqlx::query_scalar(
            "SELECT deleted_xid::text FROM memory_tombstones WHERE memory_id = 'pre-tomb'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(pre_vec_xid, "3");
        assert_eq!(pre_tomb_xid, "3");

        // Post-migration inserts receive real transaction IDs > 3.
        sqlx::query(
            "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes)
             VALUES ('post-vec', '0xowner', 'default', 'blob-post', $1, 10)",
        )
        .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memory_tombstones (memory_id, owner, namespace, blob_id)
             VALUES ('post-tomb', '0xowner', 'default', 'blob-post-tomb')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let post_vec_xid: String = sqlx::query_scalar(
            "SELECT updated_xid::text FROM vector_entries WHERE id = 'post-vec'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let post_tomb_xid: String = sqlx::query_scalar(
            "SELECT deleted_xid::text FROM memory_tombstones WHERE memory_id = 'post-tomb'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(post_vec_xid.parse::<u64>().unwrap() > 3);
        assert!(post_tomb_xid.parse::<u64>().unwrap() > 3);

        // Second boot re-runs 030, 031, 032 cleanly as a no-op.
        for migration in [
            include_str!("../../migrations/030_memory_sync_xid.sql"),
            include_str!("../../migrations/031_vector_entries_updated_xid_index.sql"),
            include_str!("../../migrations/032_memory_tombstones_deleted_xid_index.sql"),
            include_str!("../../migrations/033_memory_expiry_reason.sql"),
        ] {
            sqlx::raw_sql(migration).execute(&pool).await.unwrap();
        }

        pool.close().await;
        let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE"))
            .execute(&admin)
            .await;
    }

    /// Regression test for mid-walk XID-reset latching on `/namespaces`:
    /// after a cluster XID reset triggers `force_late = true` on Page 1
    /// (`prev_xmax > walk_xmax`), unrelated cluster writes advancing
    /// `current_xmax >= prev_xmax` before Page 2 must NOT flip `force_late`
    /// back to `false` and skip the remaining restored namespaces.
    #[tokio::test]
    async fn query_owner_namespaces_xid_reset_stays_latched_when_xids_cross_prev_xmax_mid_walk() {
        let isolated = IsolatedTestSchema::new().await;
        let pool = &isolated.pool;
        let owner = format!("0xtest-{}", uuid::Uuid::new_v4());

        for (ns, offset) in [("alpha", 0), ("gamma", 10), ("beta", 20)] {
            sqlx::query(
                "INSERT INTO vector_entries (id, owner, namespace, blob_id, embedding, blob_size_bytes, updated_at, updated_xid)
                 VALUES ($1, $2, $3, $4, $5, 10, $6, '3'::xid8)",
            )
            .bind(format!("{owner}-{ns}"))
            .bind(&owner)
            .bind(ns)
            .bind(format!("blob-{ns}"))
            .bind(pgvector::Vector::from(vec![0.0_f32; 1536]))
            .bind(ts(offset))
            .execute(pool)
            .await
            .unwrap();
        }

        // Capture current cluster xmax and synthesize a pre-restore cursor
        // whose prev_xmax sits above Page 1's snapshot (so Page 1 observes
        // `walk_xmax < prev_xid`), with `prev_xmin = prev_xmax` so all
        // restored rows with `'3'::xid8` would be omitted if `force_late` ever
        // flipped off mid-walk. Retry read-only Page 1 with a larger gap if
        // concurrent test traffic advances cluster xmax past `prev_xid` before
        // Page 1 captures its snapshot.
        let mut headroom: u64 = 50;
        let (prev_xid, cont1) = loop {
            let snap_now: String = sqlx::query_scalar("SELECT pg_current_snapshot()::text")
                .fetch_one(pool)
                .await
                .unwrap();
            let (_, base_xmax) = parse_pg_snapshot_bounds(&snap_now).unwrap();
            let mut candidate_prev = base_xmax + headroom;
            if (candidate_prev as u32) == 0 {
                candidate_prev += 3;
            }
            let reset_cursor = encode_namespaces_cursor_ex(
                ts(20),
                "beta",
                None,
                Some(format!("{candidate_prev}:{candidate_prev}:")),
                None,
                None,
            );
            let page1 = query_owner_namespaces(pool, &owner, Some(reset_cursor), 1)
                .await
                .unwrap();
            let cont1 = page1.next_cursor.expect("page 1 continuation cursor");
            let (_, page1_walk_xmax) = parse_pg_snapshot_bounds(
                decode_namespaces_cursor(&cont1)
                    .unwrap()
                    .pg_snapshot
                    .as_deref()
                    .unwrap(),
            )
            .unwrap();
            if page1_walk_xmax < candidate_prev {
                assert_eq!(page1.namespaces.len(), 1);
                assert_eq!(page1.namespaces[0].name, "alpha");
                assert!(page1.has_more);
                break (candidate_prev, cont1);
            }
            headroom *= 4;
            assert!(
                headroom <= 65_536,
                "could not capture Page 1 walk_xmax below prev_xid under parallel test load"
            );
        };

        // Advance cluster XIDs strictly past prev_xid using lightweight
        // transactions before Page 2 runs.
        let max_bumps = (headroom * 2 + 100) as usize;
        for _ in 0..max_bumps {
            let cur_snap: String = sqlx::query_scalar("SELECT pg_current_snapshot()::text")
                .fetch_one(pool)
                .await
                .unwrap();
            if parse_pg_snapshot_bounds(&cur_snap).unwrap().1 > prev_xid {
                break;
            }
            let _: String = sqlx::query_scalar("SELECT pg_current_xact_id()::text")
                .fetch_one(pool)
                .await
                .unwrap();
        }
        let after_bump_snap: String = sqlx::query_scalar("SELECT pg_current_snapshot()::text")
            .fetch_one(pool)
            .await
            .unwrap();
        let (_, bumped_xmax) = parse_pg_snapshot_bounds(&after_bump_snap).unwrap();
        assert!(
            bumped_xmax > prev_xid,
            "test precondition: cluster xmax ({bumped_xmax}) must exceed prev_xid ({prev_xid}) before Page 2"
        );

        // Page 2 and Page 3 must still surface gamma and beta without skipping.
        let mut remaining = Vec::new();
        let mut cursor = Some(cont1);
        for _ in 0..5 {
            let page = query_owner_namespaces(pool, &owner, cursor, 1)
                .await
                .unwrap();
            remaining.extend(page.namespaces.into_iter().map(|n| n.name));
            cursor = page.next_cursor;
            if !page.has_more {
                break;
            }
        }
        assert_eq!(remaining, vec!["gamma", "beta"]);

        // Follow-up poll converges cleanly to empty.
        let follow_up = query_owner_namespaces(pool, &owner, cursor, 10)
            .await
            .unwrap();
        assert!(follow_up.namespaces.is_empty());

        isolated.teardown().await;
    }
}
