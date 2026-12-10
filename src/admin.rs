//! The admin API: queue status, refresh and backfill, on its own loopback-only listener
//! (`SPRINGBOARD_ADMIN_BIND`). DuckDB allows one writing process, so `rusty-springboard queue ...`
//! changes the queue through this API of the running server rather than opening the database.
//!
//! | Request | Does | pypi-tea |
//! |---|---|---|
//! | `GET /queue` | Queue depth by priority, running and retrying jobs | `pypi-tea-refresh --status` |
//! | `POST /queue/refresh?existing=true&limit=N` | Queue a version check of every known product | `pypi-tea-refresh [--existing] [--limit N]` |
//! | `POST /queue/backfill` | Queue the Maven PURLs in the body, one per line | `pypi-tea-refresh --import-redis` |
//! | `GET /sboms/invalid?limit=N` | Stored SBOMs that fail their schema, with the first error | `/stats/invalid-sboms` |
//!
//! It has no authentication: [`Settings::admin_bind`](crate::config::Settings::admin_bind) must be a
//! loopback address, and the TEA listener never serves these routes.

use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::jobs::{self, InvalidLine, QueueStatus};
use crate::resolver::{RefreshCounts, Resolver};
use crate::store::{InvalidSbom, now};

/// Largest backfill list accepted, in bytes: about a million PURLs.
pub const MAX_BACKFILL_BYTES: usize = 64 * 1024 * 1024;

/// Options of `POST /queue/refresh`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct RefreshParams {
    /// Also resolve every stored archive again.
    #[serde(default)]
    pub existing: bool,
    /// Check at most this many products (archive kinds).
    pub limit: Option<usize>,
}

/// Answer of `POST /queue/backfill`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackfillResult {
    /// Jobs queued (or raised to backfill priority).
    pub queued: u64,
    /// Valid PURLs skipped because the archive is stored or known to be missing.
    pub skipped: u64,
    /// Lines that aren't Maven PURLs.
    pub invalid_count: usize,
    /// The first of them.
    pub invalid: Vec<InvalidLine>,
}

/// The admin router.
pub fn router(resolver: Resolver) -> Router {
    Router::new()
        .route("/queue", get(status))
        .route("/queue/refresh", post(refresh))
        .route("/queue/backfill", post(backfill))
        .route("/sboms/invalid", get(invalid_sboms))
        .layer(DefaultBodyLimit::max(MAX_BACKFILL_BYTES))
        .with_state(resolver)
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "admin request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
}

async fn status(State(resolver): State<Resolver>) -> Result<Json<QueueStatus>, Response> {
    resolver
        .store()
        .call(|s| s.queue_status(now()))
        .await
        .map(Json)
        .map_err(internal)
}

async fn refresh(
    State(resolver): State<Resolver>,
    Query(params): Query<RefreshParams>,
) -> Result<Json<RefreshCounts>, Response> {
    let counts = resolver
        .enqueue_refresh(params.existing, params.limit)
        .await
        .map_err(internal)?;
    tracing::info!(
        products = counts.products,
        archives = counts.archives,
        "refresh queued from the admin API"
    );
    Ok(Json(counts))
}

async fn backfill(State(resolver): State<Resolver>, body: String) -> Result<Json<BackfillResult>, Response> {
    let (jobs, mut invalid) = jobs::parse_backfill(&body);
    let valid = jobs.len() as u64;
    let queued = resolver.backfill(jobs).await.map_err(internal)?;
    let invalid_count = invalid.len();
    invalid.truncate(jobs::MAX_REPORTED_INVALID);
    tracing::info!(queued, invalid = invalid_count, "backfill queued from the admin API");
    Ok(Json(BackfillResult {
        queued,
        skipped: valid - queued,
        invalid_count,
        invalid,
    }))
}

/// Options of `GET /sboms/invalid`.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct InvalidParams {
    /// Most SBOMs listed (default 1000).
    pub limit: Option<usize>,
}

async fn invalid_sboms(
    State(resolver): State<Resolver>,
    Query(params): Query<InvalidParams>,
) -> Result<Json<Vec<InvalidSbom>>, Response> {
    let limit = params.limit.unwrap_or(1000).min(100_000);
    resolver
        .store()
        .call(move |s| s.invalid_sboms(limit))
        .await
        .map(Json)
        .map_err(internal)
}

/// Serve the admin API on `listener` until the process stops.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    axum::serve(listener, router).await
}
