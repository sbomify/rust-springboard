//! On-demand resolution, the work queue's runner, and the scheduled refresh. Everything runs in the
//! server process: DuckDB allows one writing process.
//!
//! - A lookup of a stored release never goes upstream.
//! - A lookup of an unknown archive queues it at interactive priority (concurrent lookups of the same
//!   archive share one job), waits at most `resolve_wait`, then answers [`LookupError::Pending`]; the
//!   job carries on and stores its result for the next lookup.
//! - Past `max_pending_lookups` interactive jobs queued, new lookups get [`LookupError::Overloaded`].
//! - At most `worker_concurrency` jobs and actuator polls talk to upstream at once.
//! - An archive the repository doesn't have is remembered for `missing_retry`.
//! - Every `refresh_interval`, each known product's `maven-metadata.xml` is read and the versions not
//!   stored yet are queued at [`PRIORITY_REFRESH`](crate::jobs::PRIORITY_REFRESH).
//!
//! The queue is in DuckDB (see [`crate::jobs`]), so a restart resumes the work in flight.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, watch};

use crate::config::{ActuatorTarget, Settings};
use crate::ingest::{self, IngestError, Resolved};
use crate::jobs::{self, Job, JobKind, NewJob, Subject};
use crate::maven::{FetchError, MavenRepository};
use crate::models::{ReleaseRecord, Source};
use crate::osv;
use crate::purl::MavenCoordinates;
use crate::signatures::{self, Issuer, Keyserver, SignatureRecord, SignatureStatus, Streamed};
use crate::store::{Enqueued, Store, StoreError, now};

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

/// How a job ended, as its waiters see it.
#[derive(Debug, Clone)]
enum Outcome {
    Stored,
    Missing,
    Failed(String),
}

/// How often the runner looks for due jobs when nothing woke it (jobs waiting out a retry delay).
const IDLE_POLL: Duration = Duration::from_secs(1);
/// How often the scheduler checks whether a refresh is due.
const REFRESH_CHECK: Duration = Duration::from_secs(600);
/// `meta` key of the last scheduled refresh (Unix seconds).
const LAST_REFRESH: &str = "last_refresh";

/// What a refresh queued.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshCounts {
    /// Version checks queued: one per product and archive kind (classifier, type).
    pub products: u64,
    /// Stored archives queued to be resolved again.
    pub archives: u64,
}

struct Inner {
    store: Store,
    maven: Option<MavenRepository>,
    client: reqwest::Client,
    permits: Arc<Semaphore>,
    /// Lookups waiting for a job, by job key.
    waiters: Mutex<HashMap<String, watch::Sender<Option<Outcome>>>>,
    /// Wakes the runner when a job is queued.
    wake: Notify,
    resolve_wait: Duration,
    max_pending: usize,
    missing_retry: Duration,
    /// Signature verification; `None` when it is turned off.
    signatures: Option<SignatureContext>,
    /// Vulnerability scanning; `None` when it is turned off.
    osv: Option<OsvContext>,
    /// Actuator targets polled through the queue, by name ([`Resolver::poll_targets_forever`]).
    targets: std::sync::RwLock<HashMap<String, ActuatorTarget>>,
    /// Product analytics, once started ([`Resolver::start_analytics`]).
    analytics: std::sync::OnceLock<crate::analytics::Analytics>,
}

/// What vulnerability scans need.
struct OsvContext {
    scanner: osv::ScannerConfig,
    rescan: Duration,
    /// Held while a scan runs: one at a time.
    running: tokio::sync::Mutex<()>,
}

/// What one vulnerability scan did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    /// SBOMs scanned.
    pub scanned: u64,
    /// Of those, with known vulnerabilities.
    pub vulnerable: u64,
    /// Of those, osv-scanner couldn't read (or stalled on).
    pub unreadable: u64,
    /// Scans dropped because their SBOM is no longer stored.
    pub pruned: u64,
}

/// Why a vulnerability scan didn't run, or stopped.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// Scanning is turned off (`SPRINGBOARD_OSV_SCANNER_PATH` is empty).
    #[error("vulnerability scanning is off")]
    Disabled,
    /// A scan is running already.
    #[error("a scan is running already")]
    Busy,
    /// osv-scanner, or OSV, is unavailable; nothing was recorded for the batch at hand.
    #[error(transparent)]
    Unavailable(#[from] osv::Unavailable),
    /// The database or blob store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What signature jobs need.
struct SignatureContext {
    keyserver: Keyserver,
    /// For whole-jar downloads: a read timeout rather than a deadline on the whole transfer.
    client: reqwest::Client,
    max_archive_bytes: u64,
    key_recheck: Duration,
    /// The repository's credential: jars, POMs and their `.asc` live there.
    auth: Option<crate::maven::RepoAuth>,
    /// Signing keys trusted per groupId.
    trusted: signatures::TrustedKeys,
}

/// Resolves releases on demand, runs the work queue, and polls actuator targets. Cheap to clone.
#[derive(Clone)]
pub struct Resolver(Arc<Inner>);

impl Resolver {
    /// A resolver over `store`, reading Maven archives with `maven` (if set) and actuators with `client`.
    /// Nothing runs until [`Resolver::spawn_worker`].
    #[must_use]
    pub fn new(store: Store, maven: Option<MavenRepository>, client: reqwest::Client, settings: &Settings) -> Self {
        let repo_auth = maven.as_ref().and_then(|m| m.auth().cloned());
        Self(Arc::new(Inner {
            store,
            maven,
            client,
            permits: Arc::new(Semaphore::new(settings.worker_concurrency)),
            waiters: Mutex::new(HashMap::new()),
            wake: Notify::new(),
            resolve_wait: settings.resolve_wait,
            max_pending: settings.max_pending_lookups,
            missing_retry: settings.missing_retry,
            analytics: std::sync::OnceLock::new(),
            targets: std::sync::RwLock::new(HashMap::new()),
            osv: settings.osv_scanner_path.clone().map(|path| OsvContext {
                scanner: osv::ScannerConfig {
                    path,
                    batch_size: settings.osv_batch_size.max(1),
                    timeout: settings.osv_timeout,
                    sbom_timeout: settings.osv_sbom_timeout,
                },
                rescan: settings.osv_rescan_interval,
                running: tokio::sync::Mutex::new(()),
            }),
            signatures: settings.signature_verification.then(|| {
                let client = reqwest::Client::builder()
                    .user_agent(crate::USER_AGENT)
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(settings.upstream_timeout)
                    .read_timeout(settings.upstream_timeout)
                    .build()
                    .unwrap_or_default();
                SignatureContext {
                    keyserver: Keyserver::new(settings.keyserver_url.clone(), client.clone()),
                    client,
                    max_archive_bytes: settings.max_archive_bytes,
                    key_recheck: settings.key_recheck_interval,
                    auth: repo_auth,
                    trusted: settings.trusted_keys.clone(),
                }
            }),
        }))
    }

    /// Start product analytics (a no-op when `SPRINGBOARD_POSTHOG_API_KEY` is empty).
    pub async fn start_analytics(&self, settings: &Settings) -> Result<(), StoreError> {
        let client = reqwest::Client::builder()
            .user_agent(crate::USER_AGENT)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        if let Some(a) =
            crate::analytics::Analytics::start(&self.0.store, &settings.posthog_api_key, &settings.posthog_host, client)
                .await?
        {
            let _ = self.0.analytics.set(a);
        }
        Ok(())
    }

    /// Product analytics, if on.
    #[must_use]
    pub fn analytics(&self) -> Option<&crate::analytics::Analytics> {
        self.0.analytics.get()
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.0.store
    }

    fn missing_since(&self) -> i64 {
        now() - i64::try_from(self.0.missing_retry.as_secs()).unwrap_or(i64::MAX)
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
        let since = self.missing_since();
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

        // Subscribe before queueing, so the job can't finish unseen in between.
        let mut rx = self.subscribe(&key);
        let job = NewJob::archive(coords.clone());
        let max_pending = self.0.max_pending;
        let enqueued = store.call(move |s| s.enqueue_lookup(&job, max_pending, since)).await;
        let enqueued = match enqueued {
            Ok(Enqueued::Queued) => {
                self.0.wake.notify_one();
                None
            }
            Ok(other) => Some(Ok(other)),
            Err(e) => Some(Err(e)),
        };
        if let Some(early) = enqueued {
            self.unsubscribe(&key, rx);
            return match early? {
                Enqueued::Overloaded => Err(LookupError::Overloaded),
                Enqueued::Missing => Ok(None),
                // Stored meanwhile.
                Enqueued::Stored | Enqueued::Queued => Ok(store.call(move |s| s.release_of_component(&key)).await?),
            };
        }

        // Timed out, or the job's waiters were dropped without an answer: `None`. The borrow of the
        // channel ends here, before the next await.
        let outcome = tokio::time::timeout(self.0.resolve_wait, rx.wait_for(Option::is_some))
            .await
            .ok()
            .and_then(|r| r.ok().and_then(|o| o.clone()));
        match outcome {
            None => Err(LookupError::Pending),
            Some(Outcome::Stored) => Ok(store.call(move |s| s.release_of_component(&key)).await?),
            Some(Outcome::Missing) => Ok(None),
            Some(Outcome::Failed(reason)) => Err(LookupError::Upstream(reason)),
        }
    }

    fn subscribe(&self, key: &str) -> watch::Receiver<Option<Outcome>> {
        let mut waiters = self.0.waiters.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        waiters
            .entry(key.to_owned())
            .or_insert_with(|| watch::channel(None).0)
            .subscribe()
    }

    /// Drop `rx`, and the waiters of `key` if nobody else waits.
    fn unsubscribe(&self, key: &str, rx: watch::Receiver<Option<Outcome>>) {
        drop(rx);
        let mut waiters = self.0.waiters.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if waiters.get(key).is_some_and(|tx| tx.receiver_count() == 0) {
            waiters.remove(key);
        }
    }

    /// Tell the lookups waiting for `key` how its job ended.
    fn notify(&self, key: &str, outcome: Outcome) {
        let tx = self
            .0
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(key);
        if let Some(tx) = tx {
            // No receivers left is fine: every waiter gave up.
            let _ = tx.send(Some(outcome));
        }
    }

    // --- the queue runner ---

    /// Release the leases a previous process left, then run queued jobs, at most `worker_concurrency`
    /// at a time (shared with actuator polls), until the runtime shuts down.
    pub async fn spawn_worker(&self) -> Result<tokio::task::JoinHandle<()>, StoreError> {
        let resumed = self.0.store.call(Store::release_leases).await?;
        if resumed > 0 {
            tracing::info!(
                jobs = resumed,
                "resuming jobs that were running when the server stopped"
            );
        }
        Ok(tokio::spawn(crate::errors::component(
            "queue",
            self.clone().run_queue(),
        )))
    }

    async fn run_queue(self) {
        loop {
            let Ok(permit) = self.0.permits.clone().acquire_owned().await else {
                return;
            };
            match self.0.store.call(|s| s.claim(now(), jobs::LEASE)).await {
                Ok(Some(job)) => {
                    let this = self.clone();
                    tokio::spawn(crate::errors::component("queue", async move {
                        this.run_job(job).await;
                        drop(permit);
                    }));
                }
                Ok(None) => {
                    drop(permit);
                    tokio::select! {
                        () = self.0.wake.notified() => {}
                        () = tokio::time::sleep(IDLE_POLL) => {}
                    }
                }
                Err(e) => {
                    drop(permit);
                    tracing::warn!(error = %e, "claiming a job failed");
                    tokio::time::sleep(IDLE_POLL).await;
                }
            }
        }
    }

    async fn run_job(&self, job: Job) {
        let result = match tokio::time::timeout(jobs::JOB_TIMEOUT, self.execute(&job)).await {
            Ok(result) => result,
            Err(_) => Err(format!("timed out after {} s", jobs::JOB_TIMEOUT.as_secs())),
        };
        let key = job.key.clone();
        match result {
            Ok(outcome) => {
                if let Err(e) = self.0.store.call(move |s| s.complete_job(&key)).await {
                    // It runs again once the server restarts, which is safe.
                    tracing::warn!(job = %job.key, error = %e, "recording a finished job failed");
                }
                self.notify(&job.key, outcome);
            }
            Err(reason) => {
                let (j, r) = (job.clone(), reason.clone());
                let kept = self.0.store.call(move |s| s.retry_job(&j, &r, now())).await;
                match kept {
                    Ok(true) => {
                        tracing::warn!(job = %job.key, attempt = job.attempts, error = %reason, "job failed; will retry");
                    }
                    Ok(false) => {
                        tracing::error!(job = %job.key, attempt = job.attempts, error = %reason, "job failed; giving up");
                    }
                    Err(e) => tracing::warn!(job = %job.key, error = %e, "recording a failed job failed"),
                }
                self.notify(&job.key, Outcome::Failed(reason));
            }
        }
    }

    /// Run one job. `Err` is worth retrying.
    async fn execute(&self, job: &Job) -> Result<Outcome, String> {
        let coords = match (&job.subject, job.kind) {
            (Subject::Target(name), JobKind::Actuator) => return self.poll_queued_target(name).await,
            (Subject::Maven(coords), _) => coords,
            (Subject::Target(_), kind) => return Err(format!("a {} job needs Maven coordinates", kind.as_str())),
        };
        match job.kind {
            JobKind::Actuator => unreachable!("handled above"),
            JobKind::Archive => {
                let started = std::time::Instant::now();
                let outcome = self.resolve_maven(coords).await;
                // Only releases someone asked for: backfill and refresh are bulk work, not use.
                if job.priority == jobs::PRIORITY_INTERACTIVE
                    && let (Some(a), Ok(o)) = (self.analytics(), &outcome)
                {
                    self.release_indexed(a, job, o, started.elapsed()).await;
                }
                outcome
            }
            JobKind::Versions => self.queue_new_versions(coords, job.priority).await,
            JobKind::Signature => self.check_signature(coords).await,
        }
    }

    async fn resolve_maven(&self, coords: &MavenCoordinates) -> Result<Outcome, String> {
        let Some(repo) = &self.0.maven else {
            return Ok(Outcome::Missing);
        };
        let started = std::time::Instant::now();
        match ingest::maven(repo, coords, self.0.store.blobs()).await {
            Ok(Some(mut resolved)) => {
                let sboms = resolved.component.sboms.len();
                let readable = resolved.component.url.is_some() && resolved.component.error.is_none();
                if self.0.signatures.is_none() {
                    resolved.component.signature = Some(SignatureRecord {
                        jar: SignatureStatus::Disabled,
                        pom: None,
                        files: std::collections::BTreeMap::new(),
                        trust: None,
                        checked_at: now(),
                    });
                }
                self.save(resolved).await.map_err(|e| e.to_string())?;
                tracing::info!(archive = %coords, sboms, elapsed_ms = started.elapsed().as_millis(), "archive indexed");
                if readable && self.0.signatures.is_some() {
                    // After the SBOMs are stored, and behind every other kind of work.
                    let job = NewJob::signature(coords.clone());
                    self.0
                        .store
                        .call(move |s| s.enqueue(&[job], jobs::PRIORITY_SIGNATURE, None))
                        .await
                        .map_err(|e| e.to_string())?;
                    self.0.wake.notify_one();
                }
                Ok(Outcome::Stored)
            }
            Ok(None) => {
                let key = coords.component_key();
                self.0
                    .store
                    .call(move |s| s.mark_missing(&key, now()))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Outcome::Missing)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn release_indexed(&self, a: &crate::analytics::Analytics, job: &Job, outcome: &Outcome, took: Duration) {
        let Some(coords) = job.subject.coords() else {
            return;
        };
        let key = job.key.clone();
        let component = self.0.store.call(move |s| s.component(&key)).await.ok().flatten();
        let sboms = component.as_ref().map_or(0, |c| c.sboms.len());
        let mut formats: Vec<String> = component
            .iter()
            .flat_map(|c| {
                c.sboms
                    .iter()
                    .map(|s| s.format.split('/').next().unwrap_or_default().to_owned())
            })
            .collect();
        formats.sort();
        formats.dedup();
        a.capture(
            "release_indexed",
            serde_json::json!({
                "package": coords.product_purl(),
                "version": coords.version,
                "archive": coords.archive_purl(),
                "in_repository": matches!(outcome, Outcome::Stored),
                "has_sbom": sboms > 0,
                "sbom_count": sboms,
                "sbom_formats": formats,
                "attempts": job.attempts,
                "duration_ms": u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
            }),
        );
    }

    // --- signatures ---

    /// Verify the OpenPGP signature of the stored archive `coords` names, and of its `.pom`, and record
    /// the result on the component. `Err` (a network failure) is retried.
    async fn check_signature(&self, coords: &MavenCoordinates) -> Result<Outcome, String> {
        let Some(ctx) = &self.0.signatures else {
            return Ok(Outcome::Stored);
        };
        let key = coords.component_key();
        let k = key.clone();
        let component = self
            .0
            .store
            .call(move |s| s.component(&k))
            .await
            .map_err(|e| e.to_string())?;
        let Some(url) = component.and_then(|c| c.url) else {
            return Ok(Outcome::Missing);
        };
        let (jar, signer) = self
            .signature_of(ctx, &url, Some(ctx.max_archive_bytes))
            .await
            .map_err(|e| e.to_string())?;
        let pom = match signatures::pom_url(coords, &url) {
            Some(pom_url) => Some(
                self.signature_of(ctx, &pom_url, None)
                    .await
                    .map_err(|e| e.to_string())?
                    .0
                    .name()
                    .to_owned(),
            ),
            None => None,
        };
        // The Gradle module metadata, sources and javadoc published beside a main archive: recorded
        // only when they have a `.asc` (without one, a missing file and an unsigned one look alike).
        let mut files = std::collections::BTreeMap::new();
        if coords.classifier.is_none() {
            for (name, suffix) in signatures::OTHER_FILES {
                let Some(file_url) = signatures::sibling_url(coords, &url, suffix) else {
                    continue;
                };
                let max = (suffix != ".module").then_some(ctx.max_archive_bytes);
                let (status, _) = self
                    .signature_of(ctx, &file_url, max)
                    .await
                    .map_err(|e| e.to_string())?;
                if status != SignatureStatus::NotAvailable {
                    files.insert(name.to_owned(), status.name().to_owned());
                }
            }
        }
        let trust = match &jar {
            SignatureStatus::Verified { fingerprint, .. } => ctx.trusted.trust(&coords.group, fingerprint),
            _ => None,
        };
        tracing::info!(archive = %coords, status = jar.name(), pom = pom.as_deref().unwrap_or("-"), "signature checked");
        let record = SignatureRecord {
            jar,
            pom,
            files,
            trust,
            checked_at: now(),
        };
        self.0
            .store
            .call(move |s| {
                let signer = signer.as_ref().map(|(l, f)| (l.as_str(), f.as_str()));
                s.set_signature(&key, &record, signer)
            })
            .await
            .map_err(|e| e.to_string())?;
        Ok(Outcome::Stored)
    }

    /// Check the `.asc` of the file at `url`. With `max`, the file is streamed through the verifier (at
    /// most `max` bytes); without, it is small (a `.pom`) and read whole, up to
    /// [`signatures::MAX_POM_BYTES`]. A verified file also returns its signer (`(lookup, fingerprint)`).
    async fn signature_of(
        &self,
        ctx: &SignatureContext,
        url: &str,
        max: Option<u64>,
    ) -> Result<(SignatureStatus, Option<(String, String)>), FetchError> {
        let failed =
            |reason: String, fingerprint: Option<String>| (SignatureStatus::Failed { reason, fingerprint }, None);
        let Some(asc) = signatures::fetch_signature(&ctx.client, ctx.auth.as_ref(), url).await? else {
            return Ok((SignatureStatus::NotAvailable, None));
        };
        let signature = match signatures::parse_signature(&asc) {
            Ok(s) => s,
            Err(reason) => return Ok(failed(reason, None)),
        };
        let Some(issuer) = signatures::issuer(&signature) else {
            return Ok(failed("the signature names no issuer".to_owned(), None));
        };
        let Some(armored) = self.key_for(ctx, &issuer).await? else {
            return Ok((
                SignatureStatus::UnknownKey {
                    issuer: issuer.hex().to_owned(),
                },
                None,
            ));
        };
        let key = match signatures::parse_key(armored.as_bytes()) {
            Ok(k) => k,
            Err(reason) => return Ok(failed(reason, None)),
        };
        let checked = match signatures::check_key(&key, &signature, &issuer) {
            Ok(c) => c,
            Err(reason) => return Ok(failed(reason, Some(signatures::primary_fingerprint(&key)))),
        };
        let signed_at = signature.created().map(|t| i64::from(t.as_secs()));
        let verdict = match max {
            Some(max) => {
                match signatures::verify_download(
                    &ctx.client,
                    ctx.auth.as_ref(),
                    url,
                    max,
                    signature,
                    checked.signer.clone(),
                )
                .await?
                {
                    Streamed::Done(v) => v,
                    Streamed::TooLarge => {
                        let reason = format!("the file is over {max} bytes (SPRINGBOARD_MAX_ARCHIVE_BYTES)");
                        return Ok((SignatureStatus::Unchecked { reason }, None));
                    }
                    Streamed::Missing => {
                        let reason = "the repository no longer has the file".to_owned();
                        return Ok((SignatureStatus::Unchecked { reason }, None));
                    }
                }
            }
            None => {
                match signatures::fetch_small(&ctx.client, ctx.auth.as_ref(), url, signatures::MAX_POM_BYTES).await? {
                    Some(bytes) => signatures::verify(&signature, &checked.signer, bytes.as_slice()),
                    None => return Ok((SignatureStatus::NotAvailable, None)),
                }
            }
        };
        Ok(match verdict {
            Ok(()) => (
                SignatureStatus::Verified {
                    fingerprint: checked.fingerprint.clone(),
                    user_ids: checked.user_ids,
                    signed_at,
                },
                Some((issuer.hex().to_owned(), checked.fingerprint)),
            ),
            Err(reason) => failed(reason, Some(checked.fingerprint)),
        })
    }

    /// The armored key `issuer` names, from the cache while it is fresh, else from the keyserver.
    async fn key_for(&self, ctx: &SignatureContext, issuer: &Issuer) -> Result<Option<String>, FetchError> {
        let lookup = issuer.hex().to_owned();
        let l = lookup.clone();
        let cached = self
            .0
            .store
            .call(move |s| s.cached_key(&l))
            .await
            .map_err(|e| FetchError(e.to_string()))?;
        if let Some((armored, at)) = cached {
            let ttl = if armored.is_some() {
                ctx.key_recheck
            } else {
                self.0.missing_retry
            };
            if now() - at < i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX) {
                return Ok(armored);
            }
        }
        let fetched = ctx.keyserver.fetch(issuer).await?;
        let armored = fetched.map(|b| String::from_utf8_lossy(&b).into_owned());
        let a = armored.clone();
        self.0
            .store
            .call(move |s| s.put_key(&lookup, a.as_deref(), now()))
            .await
            .map_err(|e| FetchError(e.to_string()))?;
        Ok(armored)
    }

    /// Fetch again every signing key not fetched for `interval`, and fail the signature of every
    /// archive whose key has since been revoked. Returns how many archives that changed.
    pub async fn recheck_keys(&self, interval: Duration) -> Result<usize, StoreError> {
        let Some(ctx) = &self.0.signatures else {
            return Ok(0);
        };
        let before = now() - i64::try_from(interval.as_secs()).unwrap_or(i64::MAX);
        let stale = self.0.store.call(move |s| s.stale_signing_keys(before)).await?;
        let mut changed = 0;
        for lookup in stale {
            let issuer = if lookup.len() == 16 {
                Issuer::KeyId(lookup.clone())
            } else {
                Issuer::Fingerprint(lookup.clone())
            };
            let fetched = match ctx.keyserver.fetch(&issuer).await {
                Ok(Some(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
                // Gone from the keyserver, or it failed: keep what is known; try again next time.
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(key = %lookup, error = %e, "re-fetching a signing key failed");
                    continue;
                }
            };
            let revoked = signatures::parse_key(fetched.as_bytes()).is_ok_and(|k| signatures::is_revoked(&k));
            let l = lookup.clone();
            let signed = self
                .0
                .store
                .call(move |s| {
                    s.put_key(&l, Some(&fetched), now())?;
                    if revoked {
                        s.components_signed_by(&l)
                    } else {
                        Ok(Vec::new())
                    }
                })
                .await?;
            for (component, fingerprint) in signed {
                let record = SignatureRecord {
                    jar: SignatureStatus::Failed {
                        reason: "the key has been revoked".to_owned(),
                        fingerprint: Some(fingerprint),
                    },
                    pom: None,
                    files: std::collections::BTreeMap::new(),
                    trust: None,
                    checked_at: now(),
                };
                self.0
                    .store
                    .call(move |s| s.set_signature(&component, &record, None))
                    .await?;
                changed += 1;
            }
            if revoked {
                tracing::warn!(key = %lookup, archives = changed, "a signing key was revoked");
            }
        }
        Ok(changed)
    }

    /// Re-check signing keys whenever they are older than `SPRINGBOARD_KEY_RECHECK_SECONDS`, forever.
    pub async fn recheck_keys_forever(self) {
        let Some(interval) = self.0.signatures.as_ref().map(|c| c.key_recheck) else {
            return;
        };
        let mut ticker = tokio::time::interval(REFRESH_CHECK.min(interval.max(Duration::from_secs(1))));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(e) = self.recheck_keys(interval).await {
                tracing::warn!(error = %e, "re-checking signing keys failed");
            }
        }
    }

    // --- vulnerability scans ---

    /// Scan the stored SBOMs that are due (never scanned, or not for `SPRINGBOARD_OSV_RESCAN_SECONDS`),
    /// at most `limit`; with `all`, every one. Batches already scanned are kept if osv-scanner becomes
    /// unavailable part-way.
    pub async fn scan_vulnerabilities(&self, limit: Option<usize>, all: bool) -> Result<ScanSummary, ScanError> {
        let ctx = self.0.osv.as_ref().ok_or(ScanError::Disabled)?;
        let _running = ctx.running.try_lock().map_err(|_| ScanError::Busy)?;
        let version = osv::scanner_version(&ctx.scanner.path).await?;
        let scanner = format!("osv-scanner {version}");
        let cutoff = if all {
            now() + 1
        } else {
            now() - i64::try_from(ctx.rescan.as_secs()).unwrap_or(i64::MAX)
        };
        let due = self.0.store.call(move |s| s.sboms_due_for_scan(cutoff, limit)).await?;
        if !due.is_empty() {
            tracing::info!(sboms = due.len(), %scanner, "scanning SBOMs for vulnerabilities");
        }
        let mut summary = ScanSummary::default();
        for batch in due.chunks(ctx.scanner.batch_size) {
            let dir = self.0.store.blobs().scratch_dir().map_err(StoreError::from)?;
            let blobs = self.0.store.blobs().clone();
            let batch = batch.to_vec();
            // Absolute: osv-scanner runs in the directory, and SPRINGBOARD_SBOM_DIR may be relative.
            let dir_path = std::fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_owned());
            let scan_dir = dir_path.clone();
            // Stream each SBOM to a scratch file osv-scanner can read; never into memory.
            let (files, mut results) = tokio::task::spawn_blocking(move || {
                let mut files = Vec::new();
                let mut results = Vec::new();
                for (i, (sha, media_type)) in batch.into_iter().enumerate() {
                    let Some(suffix) = osv::suffix(&media_type) else {
                        let error = Some(format!("osv-scanner does not read {media_type}"));
                        results.push((
                            sha,
                            osv::ScanResult {
                                findings: Vec::new(),
                                error,
                            },
                        ));
                        continue;
                    };
                    let path = dir_path.join(format!("{i}{suffix}"));
                    match osv::export_blob(&blobs, &sha, &path) {
                        Ok(true) => files.push((sha, path)),
                        // Replaced since the due list was read.
                        Ok(false) => {}
                        Err(e) => results.push((
                            sha,
                            osv::ScanResult {
                                findings: Vec::new(),
                                error: Some(e),
                            },
                        )),
                    }
                }
                (files, results)
            })
            .await
            .map_err(|e| StoreError::Task(e.to_string()))?;
            results.extend(osv::scan(&ctx.scanner, &files, &scan_dir).await?);
            summary.scanned += results.len() as u64;
            summary.vulnerable += results.iter().filter(|(_, r)| !r.findings.is_empty()).count() as u64;
            summary.unreadable += results.iter().filter(|(_, r)| r.error.is_some()).count() as u64;
            let s = scanner.clone();
            let batch_digests: Vec<String> = results.iter().map(|(sha, _)| sha.clone()).collect();
            self.0
                .store
                .call(move |st| st.save_osv_scans(&s, now(), &results))
                .await?;
            self.update_reports(batch_digests).await?;
        }
        summary.pruned = self.0.store.call(Store::prune_osv_scans).await? as u64;
        if summary.scanned > 0 {
            tracing::info!(
                scanned = summary.scanned,
                vulnerable = summary.vulnerable,
                unreadable = summary.unreadable,
                "vulnerability scan done"
            );
        }
        Ok(summary)
    }

    /// Remake the vulnerability report of every component with an SBOM among `sha256s`, from the
    /// scans of all its SBOMs, and store it as the component's `VULNERABILITIES` artifact. An
    /// unchanged report changes nothing; a changed one is a new collection version (`VEX_UPDATED`).
    async fn update_reports(&self, sha256s: Vec<String>) -> Result<(), StoreError> {
        let keys = self.0.store.call(move |s| s.components_with_sboms(&sha256s)).await?;
        for key in keys {
            let k = key.clone();
            let found = self
                .0
                .store
                .call(move |s| {
                    let Some(release) = s.release_of_component(&k)? else {
                        return Ok(None);
                    };
                    let Some(component) = release.components.iter().find(|c| c.key == k).cloned() else {
                        return Ok(None);
                    };
                    let digests: Vec<String> = component.boms().map(|b| b.sha256.clone()).collect();
                    let scans = s.osv_scans(&digests)?;
                    Ok(Some((release.product_purl, release.product_name, component, scans)))
                })
                .await?;
            let Some((product_purl, product_name, component, scans)) = found else {
                continue;
            };
            if scans.is_empty() {
                continue;
            }
            let findings: Vec<osv::Finding> = scans.values().flat_map(|s| s.findings.clone()).collect();
            let content = osv::report(&component.name, &component.version, &component.purl, &findings);
            let blobs = self.0.store.blobs().clone();
            let staged = tokio::task::spawn_blocking(move || blobs.stage(&content))
                .await
                .map_err(|e| StoreError::Task(e.to_string()))??;
            let record = crate::models::SbomRecord {
                uuid: crate::uuids::artifact(&component.key, osv::REPORT_PATH),
                path: osv::REPORT_PATH.to_owned(),
                format: "CycloneDX/1.6".to_owned(),
                media_type: crate::sbom_format::CYCLONEDX_JSON.to_owned(),
                sha256: staged.sha256.clone(),
                size: staged.size,
                valid: None,
                validation_error: None,
                version: 1,
                created: None,
                kind: crate::models::ArtifactKind::Vulnerabilities,
            };
            if component
                .sboms
                .iter()
                .any(|s| s.uuid == record.uuid && s.sha256 == record.sha256)
            {
                continue;
            }
            let mut updated = component.clone();
            updated.sboms.retain(|s| s.kind.is_bom());
            let uuid = record.uuid;
            updated.sboms.push(record);
            self.0
                .store
                .call(move |s| s.save_component(&product_purl, &product_name, &updated, vec![(uuid, staged)]))
                .await?;
        }
        Ok(())
    }

    /// Whether vulnerability scanning is on.
    #[must_use]
    pub fn osv_enabled(&self) -> bool {
        self.0.osv.is_some()
    }

    /// Whether a vulnerability scan is running.
    #[must_use]
    pub fn osv_running(&self) -> bool {
        self.0.osv.as_ref().is_some_and(|c| c.running.try_lock().is_err())
    }

    /// Scan what is due every `interval`, forever.
    pub async fn scan_forever(self, interval: Duration) {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match self.scan_vulnerabilities(None, false).await {
                Ok(_) | Err(ScanError::Busy | ScanError::Disabled) => {}
                Err(e) => tracing::warn!(error = %e, "vulnerability scan stopped"),
            }
        }
    }

    /// Queue, at `priority`, every version of `coords` the repository lists that isn't stored or known
    /// to be missing.
    async fn queue_new_versions(&self, coords: &MavenCoordinates, priority: i64) -> Result<Outcome, String> {
        let Some(repo) = &self.0.maven else {
            return Ok(Outcome::Missing);
        };
        let Some(versions) = repo.versions(coords).await.map_err(|e| e.to_string())? else {
            return Ok(Outcome::Missing);
        };
        let new: Vec<NewJob> = versions
            .iter()
            .filter_map(|v| coords.with_version(v).ok())
            .map(NewJob::archive)
            .collect();
        let since = self.missing_since();
        let queued = self
            .0
            .store
            .call(move |s| s.enqueue(&new, priority, Some(since)))
            .await
            .map_err(|e| e.to_string())?;
        if queued > 0 {
            tracing::info!(archive = %coords, listed = versions.len(), queued, "queued new versions");
            self.0.wake.notify_one();
        }
        Ok(Outcome::Stored)
    }

    // --- refresh and backfill ---

    /// Queue a version check of every known Maven product (each archive kind it has: classifier and
    /// type), at most `limit`; with `existing`, also queue every stored archive of those products to
    /// be resolved again. All at [`PRIORITY_REFRESH`](jobs::PRIORITY_REFRESH).
    pub async fn enqueue_refresh(&self, existing: bool, limit: Option<usize>) -> Result<RefreshCounts, StoreError> {
        let counts = self
            .0
            .store
            .call(move |s| {
                let kinds: Vec<MavenCoordinates> = s
                    .maven_archive_kinds(limit)?
                    .iter()
                    .filter_map(|k| MavenCoordinates::from_component_key(k))
                    .collect();
                let checks: Vec<NewJob> = kinds.iter().map(NewJob::versions).collect();
                let products = s.enqueue(&checks, jobs::PRIORITY_REFRESH, None)?;
                let mut archives = 0;
                // Snapshots move: a new build replaces the last under the same version.
                let snapshots: Vec<NewJob> = if existing {
                    Vec::new()
                } else {
                    s.maven_component_keys()?
                        .iter()
                        .filter_map(|k| MavenCoordinates::from_component_key(k))
                        .filter(|c| {
                            c.version
                                .as_deref()
                                .is_some_and(|v| v.ends_with(crate::maven::SNAPSHOT))
                        })
                        .map(NewJob::archive)
                        .collect()
                };
                archives += s.enqueue(&snapshots, jobs::PRIORITY_REFRESH, None)?;
                if existing {
                    let wanted: HashSet<String> = kinds.iter().map(MavenCoordinates::component_key).collect();
                    let stored: Vec<NewJob> = s
                        .maven_component_keys()?
                        .iter()
                        .filter_map(|k| MavenCoordinates::from_component_key(k))
                        .filter(|c| wanted.contains(&c.unversioned().component_key()))
                        .map(NewJob::archive)
                        .collect();
                    archives += s.enqueue(&stored, jobs::PRIORITY_REFRESH, None)?;
                }
                Ok(RefreshCounts { products, archives })
            })
            .await?;
        self.0.wake.notify_one();
        Ok(counts)
    }

    /// Queue `jobs` at [`PRIORITY_BACKFILL`](jobs::PRIORITY_BACKFILL), skipping archives that are
    /// stored or known to be missing. Returns how many were queued.
    pub async fn backfill(&self, jobs: Vec<NewJob>) -> Result<u64, StoreError> {
        let since = self.missing_since();
        let queued = self
            .0
            .store
            .call(move |s| s.enqueue(&jobs, jobs::PRIORITY_BACKFILL, Some(since)))
            .await?;
        self.0.wake.notify_one();
        Ok(queued)
    }

    /// Run the scheduled refresh every `interval`, forever. The first start only starts the clock; the
    /// time of the last refresh is kept in the database, so restarts don't reset it.
    pub async fn refresh_forever(self, interval: Duration) {
        let mut ticker = tokio::time::interval(REFRESH_CHECK.min(interval));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(e) = self.refresh_if_due(interval).await {
                tracing::warn!(error = %e, "scheduling the refresh failed");
            }
        }
    }

    /// Queue the scheduled refresh if `interval` has passed since the last one. Returns what it queued,
    /// or `None` if it wasn't due.
    pub async fn refresh_if_due(&self, interval: Duration) -> Result<Option<RefreshCounts>, StoreError> {
        let interval = i64::try_from(interval.as_secs()).unwrap_or(i64::MAX);
        let due = self
            .0
            .store
            .call(move |s| {
                let at = now();
                let last = s.meta(LAST_REFRESH)?.and_then(|v| v.parse::<i64>().ok());
                let due = last.is_some_and(|last| at.saturating_sub(last) >= interval);
                if last.is_none() || due {
                    s.set_meta(LAST_REFRESH, &at.to_string())?;
                }
                Ok(due)
            })
            .await?;
        if !due {
            return Ok(None);
        }
        let counts = self.enqueue_refresh(false, None).await?;
        tracing::info!(products = counts.products, "scheduled refresh queued");
        Ok(Some(counts))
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
        self.poll(target).await
    }

    /// The queued poll of the target `name`. A target no longer configured is dropped; a fetch
    /// failure is retried by the queue; a target whose SBOMs can't make a release is logged and
    /// dropped until the next scheduled poll.
    async fn poll_queued_target(&self, name: &str) -> Result<Outcome, String> {
        let target = self
            .0
            .targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .cloned();
        let Some(target) = target else {
            return Ok(Outcome::Missing);
        };
        match self.poll(&target).await {
            Ok(()) => Ok(Outcome::Stored),
            Err(IngestError::Fetch(e)) => Err(e.to_string()),
            Err(e @ IngestError::Unusable(_)) => {
                tracing::warn!(target = %name, error = %e, "actuator target can't be indexed");
                Ok(Outcome::Missing)
            }
        }
    }

    async fn poll(&self, target: &ActuatorTarget) -> Result<(), IngestError> {
        let resolved = ingest::actuator(&self.0.client, target, self.0.store.blobs()).await?;
        let (version, sboms) = (resolved.component.version.clone(), resolved.component.sboms.len());
        self.save(resolved)
            .await
            .map_err(|e| IngestError::Unusable(format!("storing target {}: {e}", target.name)))?;
        tracing::info!(target = %target.name, %version, sboms, "actuator target indexed");
        Ok(())
    }

    /// Queue a poll of every target now, then every `interval`, forever. Polls run as jobs
    /// ([`PRIORITY_ACTUATOR`](jobs::PRIORITY_ACTUATOR)): they share the queue's concurrency, survive a
    /// restart, and a failed poll is retried with the queue's backoff.
    pub async fn poll_targets_forever(self, targets: Vec<ActuatorTarget>, interval: Duration) {
        let polls: Vec<NewJob> = targets.iter().map(|t| NewJob::actuator(&t.name)).collect();
        *self
            .0
            .targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            targets.into_iter().map(|t| (t.name.clone(), t)).collect();
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let jobs = polls.clone();
            match self
                .0
                .store
                .call(move |s| s.enqueue(&jobs, jobs::PRIORITY_ACTUATOR, None))
                .await
            {
                Ok(_) => self.0.wake.notify_one(),
                Err(e) => tracing::warn!(error = %e, "queueing actuator polls failed"),
            }
        }
    }
}
