use super::expiry::*;
use super::*;

#[tokio::test]
async fn expiry_verified_absence() {
    let Some(pool) = fixture().await else { return };
    sqlx::query(
        "INSERT INTO vector_entries(id,blob_id) VALUES ('a','gone'), ('b','unknown'), ('c','live')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let db = VectorDb::from_pool(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().route("/walrus/query-blobs", axum::routing::post(|| async {
        axum::Json(serde_json::json!({"total":1,"currentEpoch":42,"nonexistentBlobIds":["gone"],"blobs":[{"blobId":"live","objectId":"obj","storageEndEpoch":51}]}))
    }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let schedule = sui::WalrusEpochSchedule {
        epoch_duration_ms: 1000,
        first_epoch_start_ms: 0,
    };
    let ids = vec!["gone".to_owned(), "unknown".to_owned(), "live".to_owned()];
    for _ in 0..2 {
        let leases = storage::walrus::query_blob_storage_leases(
            &reqwest::Client::new(),
            &url,
            None,
            "owner",
            &ids,
        )
        .await
        .unwrap();
        apply_expiry(
            &db,
            &schedule,
            ["a", "b", "c"]
                .into_iter()
                .map(String::from)
                .zip(ids.clone())
                .collect(),
            leases,
        )
        .await;
        let rows: Vec<(Option<String>, Option<i32>, bool)> = sqlx::query_as(
            "SELECT expiry_reason,end_epoch,expires_at IS NOT NULL FROM vector_entries ORDER BY id",
        )
        .fetch_all(db.pool())
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![
                (Some("nonexistent".into()), None, false),
                (Some("no_verified_lease".into()), None, false),
                (None, Some(51), true)
            ]
        );
    }
    record_expiry_reason(&db, &["a".into(), "b".into(), "c".into()], "lookup_failed").await;
    let reasons: Vec<Option<String>> =
        sqlx::query_scalar("SELECT expiry_reason FROM vector_entries ORDER BY id")
            .fetch_all(db.pool())
            .await
            .unwrap();
    assert_eq!(
        reasons,
        vec![
            Some("nonexistent".into()),
            Some("no_verified_lease".into()),
            None
        ]
    );
    db.set_memory_expiry("b", 52, chrono::Utc::now())
        .await
        .unwrap();
    let recovered: (Option<String>, i32) =
        sqlx::query_as("SELECT expiry_reason,end_epoch FROM vector_entries WHERE id='b'")
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert_eq!(recovered, (None, 52));
    server.abort();
}

async fn fixture() -> Option<sqlx::PgPool> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return None;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET search_path = pg_temp")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    sqlx::query("CREATE TEMP TABLE vector_entries (id text PRIMARY KEY, blob_id text, expiry_reason text, end_epoch integer, expires_at timestamptz, updated_at timestamptz, updated_xid xid8)").execute(&pool).await.unwrap();

    Some(pool)
}

#[tokio::test]
async fn expiry_large_owner_isolates_failed_chunk() {
    let Some(pool) = fixture().await else { return };
    sqlx::query("INSERT INTO vector_entries(id,blob_id) SELECT i::text,i::text FROM generate_series(0,99) i").execute(&pool).await.unwrap();
    let db = VectorDb::from_pool(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app=axum::Router::new().route("/walrus/query-blobs", axum::routing::post(|axum::Json(body):axum::Json<serde_json::Value>| async move {
 let ids=body["blobIds"].as_array().unwrap();
 if ids.len()>8 || ids[0]=="0" { return Err(axum::http::StatusCode::GATEWAY_TIMEOUT); }
 Ok(axum::Json(serde_json::json!({"blobs":[],"total":0,"currentEpoch":42,"nonexistentBlobIds":ids})))
 }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let pairs: Vec<_> = (0..100).map(|i| (i.to_string(), i.to_string())).collect();
    let schedule = sui::WalrusEpochSchedule {
        epoch_duration_ms: 1000,
        first_epoch_start_ms: 0,
    };
    refresh_owner(
        &db,
        &schedule,
        &reqwest::Client::new(),
        &url,
        None,
        "owner",
        &pairs,
    )
    .await;
    server.abort();
    let counts:(i64,i64)=sqlx::query_as("SELECT count(*) FILTER (WHERE expiry_reason='lookup_failed'),count(*) FILTER (WHERE expiry_reason='nonexistent') FROM vector_entries").fetch_one(db.pool()).await.unwrap();
    assert_eq!(counts, (8, 92));
}
