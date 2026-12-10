//! Statistics: `/stats`, `/stats/timeseries`, `/stats/usage`, `/stats/invalid-sboms`, and the usage
//! counters behind them (pypi-tea: `routes/stats.py`, `usage.py`).
//!
//! - **Catalog totals** are running counters kept in the same transaction as each stored release
//!   ([`Store::counters`]), so they cost O(1) however large the catalog. Daily counters back the
//!   30-day timeseries.
//! - **Usage** (lookups by PURL, hits per TEA endpoint, recent queries) is counted in memory and
//!   flushed in one transaction every `SPRINGBOARD_USAGE_FLUSH_SECONDS`, so counting a request never
//!   waits for DuckDB's writer.
//! - Every JSON response is cached for `SPRINGBOARD_STATS_CACHE_SECONDS`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use crate::app::{ApiError, AppState};
use crate::store::{DAY, Store, StoreError, now};

/// Days the timeseries covers.
pub const TIMESERIES_DAYS: i64 = 30;
/// Recent queries kept.
pub const RECENT_MAX: usize = 100;

#[derive(Default)]
struct UsageState {
    counts: HashMap<(String, String), i64>,
    daily: HashMap<i64, i64>,
    recent: Vec<Value>,
}

/// Usage counted in memory, flushed to the store periodically.
#[derive(Default)]
pub struct Usage(Mutex<UsageState>);

impl Usage {
    fn lock(&self) -> std::sync::MutexGuard<'_, UsageState> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A hit on a TEA endpoint (its route pattern).
    pub fn endpoint(&self, route: &str) {
        *self.lock().counts.entry(("endpoint".into(), route.into())).or_default() += 1;
    }

    /// A lookup of `purl` (versioned, qualifiers kept) that found (`Some(has_sbom)`) a release or not.
    pub fn query(&self, purl: &str, found: Option<bool>) {
        let base = crate::purl::unversioned(purl);
        let version = crate::purl::version_of(purl).unwrap_or_default();
        let package = format!("{base}@{version}");
        let qualifiers: Vec<(String, String)> = purl
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or_default())
            .unwrap_or_default()
            .split('&')
            .filter_map(|p| p.split_once('='))
            .filter(|(k, _)| matches!(*k, "classifier" | "type"))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let at = now();
        let mut u = self.lock();
        *u.counts.entry(("package".into(), package.clone())).or_default() += 1;
        for (k, v) in &qualifiers {
            *u.counts.entry((k.clone(), v.clone())).or_default() += 1;
        }
        if !qualifiers.is_empty() {
            *u.counts.entry(("qualified_queries".into(), String::new())).or_default() += 1;
        }
        *u.daily.entry(at.div_euclid(DAY) * DAY).or_default() += 1;
        u.recent.push(json!({
            "package": base,
            "version": version,
            "qualifiers": qualifiers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&"),
            "found": found.is_some(),
            "has_sbom": found.unwrap_or(false),
            "ts": at,
        }));
        let excess = u.recent.len().saturating_sub(RECENT_MAX);
        u.recent.drain(..excess);
    }

    /// Write what is buffered, in one transaction. On failure it is kept for the next flush.
    pub async fn flush(&self, store: &Store) -> Result<(), StoreError> {
        let taken = std::mem::take(&mut *self.lock());
        if taken.counts.is_empty() && taken.daily.is_empty() && taken.recent.is_empty() {
            return Ok(());
        }
        let counts: Vec<((String, String), i64)> = taken.counts.iter().map(|(k, n)| (k.clone(), *n)).collect();
        let daily: Vec<(i64, i64)> = taken.daily.iter().map(|(d, n)| (*d, *n)).collect();
        let recent: Vec<String> = taken.recent.iter().map(Value::to_string).collect();
        let result = store
            .call(move |s| s.add_usage(&counts, &daily, &recent, RECENT_MAX))
            .await;
        if result.is_err() {
            // Put it back, older first, so the next flush retries it rather than losing it.
            let mut u = self.lock();
            for (k, n) in taken.counts {
                *u.counts.entry(k).or_default() += n;
            }
            for (d, n) in taken.daily {
                *u.daily.entry(d).or_default() += n;
            }
            let mut recent = taken.recent;
            recent.append(&mut u.recent);
            let excess = recent.len().saturating_sub(RECENT_MAX);
            recent.drain(..excess);
            u.recent = recent;
        }
        result
    }

    /// Flush every `interval`, forever.
    pub async fn flush_forever(self: Arc<Self>, store: Store, interval: Duration) {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(50)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(e) = self.flush(&store).await {
                tracing::warn!(error = %e, "flushing usage counters failed; will retry");
            }
        }
    }
}

/// Responses cached for a while, by name.
pub struct Cache {
    ttl: Duration,
    entries: Mutex<HashMap<&'static str, (Instant, Value)>>,
}

impl Cache {
    /// A cache keeping entries for `ttl`.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    async fn get_or<F, Fut>(&self, key: &'static str, compute: F) -> Result<Value, StoreError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Value, StoreError>>,
    {
        {
            let entries = self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((at, v)) = entries.get(key)
                && at.elapsed() < self.ttl
            {
                return Ok(v.clone());
            }
        }
        let value = compute().await?;
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, (Instant::now(), value.clone()));
        Ok(value)
    }
}

/// Counts every request to a TEA endpoint, by route pattern.
pub async fn count_endpoint(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if let Some(route) = request.extensions().get::<MatchedPath>() {
        let route = route.as_str();
        // One name per endpoint, whether reached at the root or under /v1.0.0.
        let route = route
            .strip_prefix(&format!("/v{}", crate::TEA_VERSION))
            .unwrap_or(route);
        state.usage.endpoint(route);
    }
    next.run(request).await
}

fn percentage(part: i64, total: i64) -> Option<f64> {
    #[allow(clippy::cast_precision_loss)]
    (total > 0).then(|| (part as f64 / total as f64 * 10_000.0).round() / 100.0)
}

/// `/stats`.
#[must_use]
pub fn stats(counters: &[(String, String, i64)]) -> Value {
    let mut by_kind: BTreeMap<&str, BTreeMap<&str, i64>> = BTreeMap::new();
    for (kind, key, n) in counters {
        by_kind.entry(kind).or_default().insert(key, *n);
    }
    let get = |kind: &str, key: &str| by_kind.get(kind).and_then(|m| m.get(key)).copied().unwrap_or(0);
    let total = get("releases", "total");
    let with_sbom = get("releases", "with_sbom");
    let comp_with = get("components", "with_sbom");
    let comp_without = get("components", "without_sbom");
    let kind = |k: &str| json!(by_kind.get(k).cloned().unwrap_or_default());
    json!({
        "releases": {
            "total_explored": total,
            "with_sbom": with_sbom,
            "without_sbom": total - with_sbom,
            "sbom_percentage": percentage(with_sbom, total),
        },
        "components": {
            "total_checked": comp_with + comp_without,
            "with_sbom": comp_with,
            "without_sbom": comp_without,
            "sbom_percentage": percentage(comp_with, comp_with + comp_without),
        },
        "sbom_formats": kind("sbom_format"),
        "sbom_validation": kind("sbom_validation"),
        "sbom_encodings": kind("sbom_encoding"),
        "signatures": kind("signature"),
    })
}

/// `/stats/timeseries`: one entry per day with releases explored, oldest first.
#[must_use]
pub fn timeseries(daily: &[(i64, String, String, i64)]) -> Value {
    let mut days: BTreeMap<i64, Value> = BTreeMap::new();
    for (day, kind, key, n) in daily {
        let entry = days.entry(*day).or_insert_with(|| {
            json!({
                "timestamp": day,
                "releases": {"new_explored": 0, "new_with_sbom": 0},
                "sbom_formats": {},
            })
        });
        if kind == "format" {
            entry["sbom_formats"][key] = json!(n);
        } else {
            entry["releases"][format!("new_{kind}")] = json!(n);
        }
    }
    Value::Array(
        days.into_values()
            .filter(|d| d["releases"]["new_explored"].as_i64().unwrap_or(0) > 0)
            .collect(),
    )
}

fn since() -> i64 {
    (now().div_euclid(DAY) - TIMESERIES_DAYS) * DAY
}

/// `/stats/usage`.
async fn usage_value(store: &Store) -> Result<Value, StoreError> {
    let since = since();
    store
        .call(move |s| {
            let top = |kind: &str, n| -> crate::store::Result<serde_json::Map<String, Value>> {
                Ok(s.usage_top(kind, n)?.into_iter().map(|(k, c)| (k, json!(c))).collect())
            };
            Ok(json!({
                "total_queries": s.usage_total("package")?,
                "qualifier_queries": s.usage_total("qualified_queries")?,
                "top_packages": s.usage_top("package", 20)?.into_iter()
                    .map(|(p, q)| json!({"package": p, "queries": q})).collect::<Vec<_>>(),
                "qualifiers": {"classifier": top("classifier", 10)?, "type": top("type", 10)?},
                "endpoints": top("endpoint", 20)?,
                "recent": s.usage_recent(RECENT_MAX)?.iter()
                    .filter_map(|e| serde_json::from_str::<Value>(e).ok()).collect::<Vec<_>>(),
                "daily_queries": s.usage_daily(since)?.into_iter()
                    .map(|(d, q)| json!({"timestamp": d, "queries": q})).collect::<Vec<_>>(),
            }))
        })
        .await
}

fn respond(result: Result<Value, StoreError>) -> Response {
    match result {
        Ok(v) => {
            let mut resp = axum::Json(v).into_response();
            resp.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("public, max-age=60"),
            );
            resp
        }
        Err(e) => ApiError::from(e).into_response(),
    }
}

async fn get_stats(State(state): State<AppState>) -> Response {
    let store = state.resolver.store().clone();
    respond(
        state
            .stats_cache
            .get_or(
                "stats",
                || async move { Ok(stats(&store.call(Store::counters).await?)) },
            )
            .await,
    )
}

async fn get_timeseries(State(state): State<AppState>) -> Response {
    let store = state.resolver.store().clone();
    respond(
        state
            .stats_cache
            .get_or("timeseries", || async move {
                let since = since();
                Ok(timeseries(&store.call(move |s| s.daily_counters(since)).await?))
            })
            .await,
    )
}

async fn get_usage(State(state): State<AppState>) -> Response {
    let store = state.resolver.store().clone();
    respond(
        state
            .stats_cache
            .get_or("usage", || async move { usage_value(&store).await })
            .await,
    )
}

async fn get_invalid(State(state): State<AppState>) -> Response {
    let store = state.resolver.store().clone();
    respond(
        state
            .stats_cache
            .get_or("invalid", || async move {
                let rows = store.call(|s| s.invalid_sboms(10_000)).await?;
                Ok(serde_json::to_value(rows).unwrap_or(Value::Null))
            })
            .await,
    )
}

/// The stats routes, to merge into the main router.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/stats", get(get_stats))
        .route("/stats/timeseries", get(get_timeseries))
        .route("/stats/usage", get(get_usage))
        .route("/stats/invalid-sboms", get(get_invalid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_shape() {
        let v = stats(&[
            ("releases".into(), "total".into(), 4),
            ("releases".into(), "with_sbom".into(), 1),
            ("components".into(), "with_sbom".into(), 1),
            ("components".into(), "without_sbom".into(), 3),
            ("sbom_format".into(), "CycloneDX/1.6".into(), 1),
        ]);
        assert_eq!(v["releases"]["without_sbom"], 3);
        assert_eq!(v["releases"]["sbom_percentage"], 25.0);
        assert_eq!(v["components"]["total_checked"], 4);
        assert_eq!(v["sbom_formats"]["CycloneDX/1.6"], 1);
        assert_eq!(v["signatures"], json!({}));
        assert!(stats(&[])["releases"]["sbom_percentage"].is_null());
    }

    #[test]
    fn timeseries_shape() {
        let v = timeseries(&[
            (86_400, "explored".into(), String::new(), 2),
            (86_400, "with_sbom".into(), String::new(), 1),
            (86_400, "format".into(), "SPDX/2.3".into(), 1),
            (172_800, "format".into(), "SPDX/2.3".into(), 1),
        ]);
        assert_eq!(
            v,
            json!([{"timestamp": 86_400, "releases": {"new_explored": 2, "new_with_sbom": 1},
                    "sbom_formats": {"SPDX/2.3": 1}}])
        );
    }

    #[test]
    fn usage_buffers_queries() {
        let u = Usage::default();
        u.query("pkg:maven/g/a@1.0?classifier=exec", Some(true));
        u.query("pkg:maven/g/a@1.0", None);
        u.endpoint("/discovery");
        let s = u.lock();
        assert_eq!(s.counts[&("package".into(), "pkg:maven/g/a@1.0".into())], 2);
        assert_eq!(s.counts[&("classifier".into(), "exec".into())], 1);
        assert_eq!(s.counts[&("qualified_queries".into(), String::new())], 1);
        assert_eq!(s.counts[&("endpoint".into(), "/discovery".into())], 1);
        assert_eq!(s.recent.len(), 2);
        assert_eq!(s.recent[1]["found"], false);
    }
}
