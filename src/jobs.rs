//! The persistent work queue: the `jobs` table's types and rules. The SQL is in [`crate::store`],
//! and the [`Resolver`](crate::resolver::Resolver) runs the jobs.
//!
//! - **Priorities.** Interactive lookups ([`PRIORITY_INTERACTIVE`]) go ahead of backfill
//!   ([`PRIORITY_BACKFILL`]), which goes ahead of the scheduled refresh ([`PRIORITY_REFRESH`]);
//!   first in, first out within a priority.
//! - **One job per key.** Queueing a key that is already queued only raises its priority; raising it
//!   also drops any retry delay, so a lookup isn't stuck behind a refresh job's backoff.
//! - **Leases.** A claimed job is leased for [`LEASE`]; a job runs for at most [`JOB_TIMEOUT`], so it
//!   is never claimed twice. Only one process writes to DuckDB, so every lease left at startup
//!   belongs to a process that is gone: they are released, and that work resumes straight away.
//! - **Retries.** A failed job is retried after [`backoff`], up to [`MAX_ATTEMPTS`] attempts.
//!
//! pypi-tea: `jobs.py`.

use std::time::Duration;

use serde::Serialize;

use crate::purl::MavenCoordinates;

/// A lookup someone is waiting for.
pub const PRIORITY_INTERACTIVE: i64 = 0;
/// Polls of actuator targets: cheap, and their schedule should hold ahead of bulk work.
pub const PRIORITY_ACTUATOR: i64 = 3;
/// Bulk work an operator asked for.
pub const PRIORITY_BACKFILL: i64 = 5;
/// The scheduled refresh.
pub const PRIORITY_REFRESH: i64 = 9;
/// Signature checks: they download whole jars, so they come after every other kind of work.
pub const PRIORITY_SIGNATURE: i64 = 10;

/// How long a claim lasts.
pub const LEASE: Duration = Duration::from_secs(600);
/// How long a job may run. Shorter than the lease, so a lease never lapses under a running job.
pub const JOB_TIMEOUT: Duration = Duration::from_secs(540);
/// Attempts before a failing job is dropped.
pub const MAX_ATTEMPTS: i64 = 5;

/// What a job does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    /// Resolve one archive (a versioned PURL) and store it.
    Archive,
    /// Read the artifact's `maven-metadata.xml` and queue, at the job's own priority, every version of
    /// the archive that isn't stored or known to be missing.
    Versions,
    /// Verify the stored archive's OpenPGP signature (see [`crate::signatures`]).
    Signature,
    /// Poll an actuator target (`SPRINGBOARD_ACTUATOR_TARGETS`) and store what it serves.
    Actuator,
}

impl JobKind {
    /// Its name in the `jobs` table.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Versions => "versions",
            Self::Signature => "signature",
            Self::Actuator => "actuator",
        }
    }

    /// The kind stored as `s`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "archive" => Some(Self::Archive),
            "versions" => Some(Self::Versions),
            "signature" => Some(Self::Signature),
            "actuator" => Some(Self::Actuator),
            _ => None,
        }
    }
}

/// A job to queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewJob {
    /// Dedupe key: the component key of an archive, or `versions:` and the unversioned component key.
    pub key: String,
    /// What to do.
    pub kind: JobKind,
    /// What it is about.
    pub subject: Subject,
}

/// What a job is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// An archive's coordinates; unversioned for [`JobKind::Versions`].
    Maven(MavenCoordinates),
    /// An actuator target, by name.
    Target(String),
}

impl Subject {
    /// The Maven coordinates, for a Maven job.
    #[must_use]
    pub fn coords(&self) -> Option<&MavenCoordinates> {
        match self {
            Self::Maven(c) => Some(c),
            Self::Target(_) => None,
        }
    }

    /// As stored in the `purl` column: the archive PURL, or `actuator:<name>`.
    #[must_use]
    pub fn stored(&self) -> String {
        match self {
            Self::Maven(c) => c.archive_purl(),
            Self::Target(name) => format!("actuator:{name}"),
        }
    }
}

impl NewJob {
    /// Resolve the archive `coords` names, or, without a version, queue every version of it.
    #[must_use]
    pub fn for_coords(coords: MavenCoordinates) -> Self {
        if coords.version.is_some() {
            Self::archive(coords)
        } else {
            Self::versions(&coords)
        }
    }

    /// Resolve one versioned archive.
    #[must_use]
    pub fn archive(coords: MavenCoordinates) -> Self {
        Self {
            key: coords.component_key(),
            kind: JobKind::Archive,
            subject: Subject::Maven(coords),
        }
    }

    /// Queue every version of the archive `coords` names (its version, if any, is ignored).
    #[must_use]
    pub fn versions(coords: &MavenCoordinates) -> Self {
        let coords = coords.unversioned();
        Self {
            key: versions_key(&coords),
            kind: JobKind::Versions,
            subject: Subject::Maven(coords),
        }
    }
}

impl NewJob {
    /// Verify the signature of the stored archive `coords` names.
    #[must_use]
    pub fn signature(coords: MavenCoordinates) -> Self {
        Self {
            key: format!("signature:{}", coords.component_key()),
            kind: JobKind::Signature,
            subject: Subject::Maven(coords),
        }
    }

    /// Poll the actuator target `name`.
    #[must_use]
    pub fn actuator(name: &str) -> Self {
        Self {
            key: format!("actuator:{name}"),
            kind: JobKind::Actuator,
            subject: Subject::Target(name.to_owned()),
        }
    }
}

/// The key of the versions job of `coords` (unversioned).
fn versions_key(coords: &MavenCoordinates) -> String {
    format!("versions:{}", coords.component_key())
}

/// A claimed job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Dedupe key.
    pub key: String,
    /// What to do.
    pub kind: JobKind,
    /// What it is about.
    pub subject: Subject,
    /// Priority; lower runs first.
    pub priority: i64,
    /// Attempts so far, this one included.
    pub attempts: i64,
}

impl Job {
    /// A job as stored: `kind` and the PURL. `None` if the row can't be a job (it is dropped).
    #[must_use]
    pub fn from_row(key: String, kind: &str, purl: &str, priority: i64, attempts: i64) -> Option<Self> {
        let kind = JobKind::parse(kind)?;
        let subject = match kind {
            JobKind::Actuator => Subject::Target(purl.strip_prefix("actuator:")?.to_owned()),
            _ => Subject::Maven(MavenCoordinates::parse(purl).ok()?),
        };
        Some(Self {
            key,
            kind,
            subject,
            priority,
            attempts,
        })
    }
}

/// How long to wait before attempt `attempts + 1`: 30 s, doubling, at most an hour.
#[must_use]
pub fn backoff(attempts: i64) -> Duration {
    let exponent = u32::try_from(attempts.saturating_sub(1).clamp(0, 16)).unwrap_or(16);
    Duration::from_secs((30u64 << exponent).min(3600))
}

/// Queue depth, for `rusty-springboard queue status` and `GET /queue`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct QueueStatus {
    /// Jobs queued, by priority, lowest (most urgent) first.
    pub priorities: Vec<PriorityDepth>,
    /// Jobs queued in all.
    pub total: u64,
    /// Jobs running now (leased).
    pub running: u64,
    /// Jobs waiting out a retry delay after a failure.
    pub retrying: u64,
}

/// Jobs at one priority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct PriorityDepth {
    /// Priority.
    pub priority: i64,
    /// Jobs queued at it.
    pub jobs: u64,
}

/// A line of a backfill list that isn't a Maven PURL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct InvalidLine {
    /// 1-based line number.
    pub line: usize,
    /// Why it was refused.
    pub error: String,
}

/// Most invalid lines reported back from one backfill.
pub const MAX_REPORTED_INVALID: usize = 100;

/// Parse a backfill list: one Maven PURL per line, blank lines and `#` comments ignored. A versioned
/// PURL queues that archive; an unversioned one queues every version the repository lists.
#[must_use]
pub fn parse_backfill(text: &str) -> (Vec<NewJob>, Vec<InvalidLine>) {
    let mut jobs = Vec::new();
    let mut invalid = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match MavenCoordinates::parse(line) {
            Ok(coords) => jobs.push(NewJob::for_coords(coords)),
            Err(e) => invalid.push(InvalidLine {
                line: i + 1,
                error: e.to_string(),
            }),
        }
    }
    (jobs, invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_an_hour() {
        assert_eq!(backoff(1), Duration::from_secs(30));
        assert_eq!(backoff(2), Duration::from_secs(60));
        assert_eq!(backoff(4), Duration::from_secs(240));
        assert_eq!(backoff(10), Duration::from_secs(3600));
        assert_eq!(backoff(0), Duration::from_secs(30));
        assert_eq!(backoff(i64::MAX), Duration::from_secs(3600));
    }

    #[test]
    fn backfill_lists() {
        let (jobs, invalid) = parse_backfill(
            "# releases\n\
             pkg:maven/com.example/demo@1.0\n\
             \n\
             pkg:maven/com.example/demo?classifier=exec\n\
             pkg:npm/left-pad@1\n\
             not a purl\n",
        );
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].kind, JobKind::Archive);
        assert_eq!(jobs[0].key, "maven:com.example:demo:1.0::jar");
        assert_eq!(jobs[1].kind, JobKind::Versions);
        assert_eq!(jobs[1].key, "versions:maven:com.example:demo::exec:jar");
        assert_eq!(invalid.iter().map(|l| l.line).collect::<Vec<_>>(), [5, 6]);
    }

    #[test]
    fn rows_round_trip() {
        let job = NewJob::versions(&MavenCoordinates::parse("pkg:maven/g/a@1?type=war").unwrap());
        let row = Job::from_row(job.key.clone(), job.kind.as_str(), &job.subject.stored(), 9, 1).unwrap();
        assert_eq!(row.subject, job.subject);
        assert_eq!(row.kind, JobKind::Versions);
        let poll = NewJob::actuator("orders");
        let row = Job::from_row(poll.key.clone(), poll.kind.as_str(), &poll.subject.stored(), 9, 1).unwrap();
        assert_eq!(row.subject, Subject::Target("orders".into()));
        assert!(Job::from_row("k".into(), "actuator", "pkg:maven/g/a", 0, 0).is_none());
        assert!(Job::from_row("k".into(), "bogus", "pkg:maven/g/a", 0, 0).is_none());
    }
}
