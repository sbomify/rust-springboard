//! On-demand resolution, bounded so traffic can't turn into unbounded upstream work.
//!
//! - A lookup of a stored release never goes upstream.
//! - A lookup of an unknown archive starts one resolution per archive (concurrent lookups of the same
//!   archive share it), waits at most `resolve_wait`, then answers [`LookupError::Pending`]; the
//!   resolution carries on and stores its result for the next lookup.
//! - At most `worker_concurrency` resolutions talk to upstream at once; the rest queue.
//! - Past `max_pending_lookups` resolutions in flight, new lookups get [`LookupError::Overloaded`].
//! - An archive the repository doesn't have is remembered for `missing_retry`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use tokio::sync::Semaphore;

use crate::config::{ActuatorTarget, Settings};
use crate::ingest::{self, IngestError, Resolved};
use crate::maven::MavenRepository;
use crate::models::{ReleaseRecord, Source};
use crate::purl::MavenCoordinates;
use crate::store::{Store, StoreError, now};

/// Why a lookup has no answer yet.
#[derive(Debug, thiserror::Error)]
pub enum LookupError {
    /// Being resolved; ask again shortly.
    #[error("the release is being resolved; retry shortly")]
    Pending,
    /// Too many lookups in flight.
    #[error("too many lookups in flight; retry shortly")]
    Overloaded,
    /// The last attempt to resolve it failed upstream.
    #[error("upstream: {0}")]
    Upstream(String),
    /// The database failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Debug, Clone)]
enum Outcome {
    Stored,
    Missing,
    Failed(String),
}

type Flight = Shared<BoxFuture<'static, Outcome>>;

struct Inner {
    store: Store,
    maven: Option<MavenRepository>,
    client: reqwest::Client,
    permits: Semaphore,
    inflight: Mutex<HashMap<String, Flight>>,
    resolve_wait: Duration,
    max_pending: usize,
    missing_retry: Duration,
}

/// Resolves releases on demand and polls actuator targets. Cheap to clone.
#[derive(Clone)]
pub struct Resolver(Arc<Inner>);

impl Resolver {
    /// A resolver over `store`, reading Maven archives with `maven` (if set) and actuators with `client`.
    #[must_use]
    pub fn new(store: Store, maven: Option<MavenRepository>, client: reqwest::Client, settings: &Settings) -> Self {
        Self(Arc::new(Inner {
            store,
            maven,
            client,
            permits: Semaphore::new(settings.worker_concurrency),
            inflight: Mutex::new(HashMap::new()),
            resolve_wait: settings.resolve_wait,
            max_pending: settings.max_pending_lookups,
            missing_retry: settings.missing_retry,
        }))
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.0.store
    }

    /// The release a versioned Maven PURL names, resolving it from the repository if it isn't stored.
    /// `Ok(None)` when there is no such release.
    ///
    /// A release an actuator already reported is answered from the store for its main archive, without
    /// asking the repository; an archive with a classifier or of type `war` is always its own component.
    pub async fn release(&self, coords: &MavenCoordinates) -> Result<Option<ReleaseRecord>, LookupError> {
        let Some(version) = coords.version.clone() else {
            return Ok(None);
        };
        let key = coords.component_key();
        let product_purl = coords.product_purl();
        let store = self.0.store.clone();
        let since = now() - i64::try_from(self.0.missing_retry.as_secs()).unwrap_or(i64::MAX);
        let main = coords.is_main_archive();
        let (k, p, v) = (key.clone(), product_purl.clone(), version.clone());
        let (stored, missing) = store
            .call(move |s| {
                if let Some(release) = s.release_of_component(&k)? {
                    return Ok((Some(release), false));
                }
                if main
                    && let Some(release) = s.release(&p, &v)?
                    && release.components.iter().any(|c| c.source == Source::Actuator)
                {
                    return Ok((Some(release), false));
                }
                Ok((None, s.missing_since(&k, since)?))
            })
            .await?;
        if stored.is_some() {
            return Ok(stored);
        }
        if missing || self.0.maven.is_none() {
            return Ok(None);
        }

        let flight = self.join(key.clone(), coords.clone())?;
        let Ok(outcome) = tokio::time::timeout(self.0.resolve_wait, flight).await else {
            return Err(LookupError::Pending);
        };
        match outcome {
            Outcome::Stored => Ok(store.call(move |s| s.release_of_component(&key)).await?),
            Outcome::Missing => Ok(None),
            Outcome::Failed(reason) => Err(LookupError::Upstream(reason)),
        }
    }

    /// The resolution of `key` in flight, started if there is none.
    fn join(&self, key: String, coords: MavenCoordinates) -> Result<Flight, LookupError> {
        let mut inflight = self
            .0
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(flight) = inflight.get(&key) {
            return Ok(flight.clone());
        }
        if inflight.len() >= self.0.max_pending {
            return Err(LookupError::Overloaded);
        }
        let this = self.clone();
        let task_key = key.clone();
        // Spawned, so it finishes and stores its result even if every waiter gives up.
        let handle = tokio::spawn(async move {
            let outcome = this.resolve_maven(&coords).await;
            this.0
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&task_key);
            outcome
        });
        let flight = handle
            .map(|joined| joined.unwrap_or_else(|e| Outcome::Failed(format!("resolution task failed: {e}"))))
            .boxed()
            .shared();
        inflight.insert(key, flight.clone());
        Ok(flight)
    }

    async fn resolve_maven(&self, coords: &MavenCoordinates) -> Outcome {
        let Some(repo) = &self.0.maven else {
            return Outcome::Missing;
        };
        let Ok(_permit) = self.0.permits.acquire().await else {
            return Outcome::Failed("shutting down".to_owned());
        };
        let started = std::time::Instant::now();
        match ingest::maven(repo, coords, self.0.store.blobs()).await {
            Ok(Some(resolved)) => {
                let sboms = resolved.component.sboms.len();
                match self.save(resolved).await {
                    Ok(()) => {
                        tracing::info!(archive = %coords, sboms, elapsed_ms = started.elapsed().as_millis(), "archive indexed");
                        Outcome::Stored
                    }
                    Err(e) => Outcome::Failed(e.to_string()),
                }
            }
            Ok(None) => {
                let key = coords.component_key();
                match self.0.store.call(move |s| s.mark_missing(&key, now())).await {
                    Ok(()) => Outcome::Missing,
                    Err(e) => Outcome::Failed(e.to_string()),
                }
            }
            Err(e) => {
                tracing::warn!(archive = %coords, error = %e, "resolution failed");
                Outcome::Failed(e.to_string())
            }
        }
    }

    async fn save(&self, resolved: Resolved) -> Result<(), StoreError> {
        self.0
            .store
            .call(move |s| {
                let Resolved {
                    product_purl,
                    product_name,
                    component,
                    contents,
                } = resolved;
                s.save_component(&product_purl, &product_name, &component, contents)
            })
            .await
    }

    /// Poll one actuator target and store what it serves.
    pub async fn poll_target(&self, target: &ActuatorTarget) -> Result<(), IngestError> {
        let Ok(_permit) = self.0.permits.acquire().await else {
            return Err(IngestError::Unusable("shutting down".to_owned()));
        };
        let resolved = ingest::actuator(&self.0.client, target, self.0.store.blobs()).await?;
        let (version, sboms) = (resolved.component.version.clone(), resolved.component.sboms.len());
        self.save(resolved)
            .await
            .map_err(|e| IngestError::Unusable(format!("storing target {}: {e}", target.name)))?;
        tracing::info!(target = %target.name, %version, sboms, "actuator target indexed");
        Ok(())
    }

    /// Poll every target now, then every `interval`, forever.
    pub async fn poll_targets_forever(self, targets: Vec<ActuatorTarget>, interval: Duration) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let this = &self;
            let polls = targets.iter().map(|t| async move {
                if let Err(e) = this.poll_target(t).await {
                    tracing::warn!(target = %t.name, error = %e, "actuator poll failed");
                }
            });
            futures_util::future::join_all(polls).await;
        }
    }
}
