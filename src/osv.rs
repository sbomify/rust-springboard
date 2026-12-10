//! Vulnerability scanning of stored SBOMs with [osv-scanner](https://github.com/google/osv-scanner)
//! v2, and the reduction of its report to per-component findings (pypi-tea: `scan.py`,
//! `services/osv.py`).
//!
//! - **Scanned by content.** Results are stored by the SBOM's SHA-256, so a document shipped in many
//!   jars is scanned once. The SBOMs never change but the OSV database does, so each is scanned
//!   again after `SPRINGBOARD_OSV_RESCAN_SECONDS`.
//! - **Batches.** A batch of SBOMs is one osv-scanner run. One unreadable SBOM fails the whole run
//!   and one SBOM osv-scanner chokes on stalls it, so a batch that fails on a document or times out
//!   is retried one SBOM at a time, to pin the failure on the document that caused it. Several SBOMs
//!   in a row timing out on their own means OSV is down, not the documents.
//! - **Unavailable scanner.** A missing binary, no network or the OSV API down stops the run
//!   without recording anything for that batch; the next run picks up where it stopped.
//! - **Never in memory.** An SBOM is streamed from the blob store (verified) to a scratch file for
//!   osv-scanner, and the report is read with one streaming serde pass, one package at a time.
//! - It runs inside the server process (DuckDB has one writer): a scheduled task, or on demand
//!   through the admin API.

use std::collections::HashMap;
use std::fmt;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::blobs::BlobStore;
use crate::sbom_format::{CYCLONEDX_JSON, CYCLONEDX_XML, SPDX_JSON, SPDX_RDF, SPDX_TAG_VALUE};

/// osv-scanner exit codes that mean it ran: nothing found, vulnerabilities found, no packages.
const NO_FINDINGS: i32 = 0;
const FINDINGS: i32 = 1;
const NO_PACKAGES: i32 = 128;
/// This many SBOMs timing out in a row, each on its own, means OSV is down.
const TIMEOUTS_BEFORE_OUTAGE: usize = 3;
/// Longest summary kept per finding.
const MAX_SUMMARY_CHARS: usize = 300;
/// Longest stderr kept from osv-scanner.
const MAX_STDERR_BYTES: usize = 8 * 1024;

/// How osv-scanner is run.
#[derive(Debug, Clone)]
pub struct ScannerConfig {
    /// The binary.
    pub path: PathBuf,
    /// SBOMs per run.
    pub batch_size: usize,
    /// Longest one run over a batch may take.
    pub timeout: Duration,
    /// Longest one run over a single SBOM may take, when a batch is retried one at a time.
    pub sbom_timeout: Duration,
}

/// osv-scanner couldn't be used: nothing about the SBOMs is recorded.
#[derive(Debug, Clone, thiserror::Error)]
#[error("osv-scanner unavailable: {0}")]
pub struct Unavailable(pub String);

/// One vulnerability affecting one package an SBOM lists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// The CVE when there is one (that's what people search for), otherwise OSV's first id.
    pub id: String,
    /// Its other ids (GHSA, OSV, ...).
    pub aliases: Vec<String>,
    /// OSV's summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// `critical`, `high`, `medium`, `low`, `none` or `unknown`, from the CVSS base score.
    pub severity: String,
    /// The highest CVSS base score of the group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// The affected package.
    pub package: String,
    /// Its version, as the SBOM lists it.
    pub version: String,
    /// OSV ecosystem (`Maven`, `PyPI`, ...).
    pub ecosystem: String,
    /// The package's PURL, if osv-scanner reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Versions that fix it.
    pub fixed: Vec<String>,
}

/// The scan of one SBOM.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScanResult {
    /// What it found, most severe first.
    pub findings: Vec<Finding>,
    /// Set when osv-scanner couldn't read this SBOM; `findings` is then empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A scan as stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredScan {
    /// When.
    pub scanned_at: crate::models::Seconds,
    /// `osv-scanner <version>`.
    pub scanner: String,
    /// Set when osv-scanner couldn't read the SBOM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// What it found, most severe first.
    pub findings: Vec<Finding>,
}

/// The file name suffix osv-scanner recognises an SBOM by; `None` for a media type it can't read.
#[must_use]
pub fn suffix(media_type: &str) -> Option<&'static str> {
    Some(match media_type {
        CYCLONEDX_JSON => ".cdx.json",
        CYCLONEDX_XML => ".cdx.xml",
        SPDX_JSON => ".spdx.json",
        SPDX_TAG_VALUE => ".spdx",
        SPDX_RDF => ".spdx.rdf",
        _ => return None,
    })
}

/// The qualitative rating CVSS defines for a base score.
#[must_use]
pub fn severity_label(score: Option<f64>) -> &'static str {
    match score {
        None => "unknown",
        Some(s) if s >= 9.0 => "critical",
        Some(s) if s >= 7.0 => "high",
        Some(s) if s >= 4.0 => "medium",
        Some(s) if s > 0.0 => "low",
        Some(_) => "none",
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "none" => 4,
        "unknown" => 5,
        _ => 9,
    }
}

/// Most severe first, then highest score, then by package and id.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| b.score.unwrap_or(0.0).total_cmp(&a.score.unwrap_or(0.0)))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.id.cmp(&b.id))
    });
}

// --- the report (the subset this reads) ---

#[derive(Debug, Default, Deserialize)]
struct Package {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    purl: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Range {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    events: Vec<HashMap<String, String>>,
}

#[derive(Debug, Default, Deserialize)]
struct Affected {
    #[serde(default)]
    package: Package,
    #[serde(default)]
    ranges: Vec<Range>,
}

#[derive(Debug, Default, Deserialize)]
struct Vulnerability {
    #[serde(default)]
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Debug, Default, Deserialize)]
struct Group {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    max_severity: Option<String>,
}

/// One package entry of a report.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Entry {
    #[serde(default)]
    package: Package,
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
    #[serde(default)]
    groups: Option<Vec<Group>>,
}

/// A release number of dot-separated integers (`1.2.10`); `None` for anything else, which isn't
/// compared.
fn numeric_version(v: &str) -> Option<Vec<u64>> {
    let v = v.strip_prefix('v').unwrap_or(v);
    v.split('.').map(|p| p.parse().ok()).collect()
}

/// The fix that closes the affected interval `installed` falls in.
fn fix_for(events: &[HashMap<String, String>], installed: &[u64]) -> Option<String> {
    let mut introduced: Option<Vec<u64>> = None;
    for event in events {
        if let Some(i) = event.get("introduced") {
            introduced = if i == "0" { Some(vec![0]) } else { numeric_version(i) };
        } else if let (Some(f), Some(start)) = (event.get("fixed"), &introduced)
            && let Some(fixed) = numeric_version(f)
            && start.as_slice() <= installed
            && installed < fixed.as_slice()
        {
            return Some(f.clone());
        }
    }
    None
}

/// Versions that fix `vuln` for this package. Where versions compare (plain release numbers), only
/// the fix for the range the installed version is in; otherwise every fix OSV lists.
fn fixed_versions(vuln: &Vulnerability, package: &Package) -> Vec<String> {
    let ranges: Vec<&Vec<HashMap<String, String>>> = vuln
        .affected
        .iter()
        .filter(|a| a.package.name == package.name && a.package.ecosystem == package.ecosystem)
        .flat_map(|a| a.ranges.iter())
        .filter(|r| r.kind != "GIT")
        .map(|r| &r.events)
        .collect();
    if let Some(installed) = numeric_version(&package.version) {
        for events in &ranges {
            if let Some(fix) = fix_for(events, &installed) {
                return vec![fix];
            }
        }
    }
    let mut fixes: Vec<String> = Vec::new();
    for f in ranges.iter().flat_map(|e| e.iter()).filter_map(|e| e.get("fixed")) {
        if !fixes.contains(f) {
            fixes.push(f.clone());
        }
    }
    fixes
}

fn display_id(ids: &[String], aliases: &[String]) -> String {
    let mut cves: Vec<&String> = ids.iter().chain(aliases).filter(|a| a.starts_with("CVE-")).collect();
    cves.sort();
    cves.first().map_or_else(|| ids[0].clone(), |c| (*c).clone())
}

/// One finding per vulnerability group (OSV merges the aliases of one issue into a group).
pub(crate) fn findings_from_entry(entry: &Entry) -> Vec<Finding> {
    let vulns: HashMap<&str, &Vulnerability> = entry
        .vulnerabilities
        .iter()
        .filter(|v| !v.id.is_empty())
        .map(|v| (v.id.as_str(), v))
        .collect();
    let groups: Vec<Group> = entry.groups.as_ref().map_or_else(
        || {
            entry
                .vulnerabilities
                .iter()
                .filter(|v| !v.id.is_empty())
                .map(|v| Group {
                    ids: vec![v.id.clone()],
                    aliases: v.aliases.clone(),
                    max_severity: None,
                })
                .collect()
        },
        |g| {
            g.iter()
                .map(|g| Group {
                    ids: g.ids.clone(),
                    aliases: g.aliases.clone(),
                    max_severity: g.max_severity.clone(),
                })
                .collect()
        },
    );
    let mut findings = Vec::new();
    for group in groups {
        let ids: Vec<String> = group.ids.into_iter().filter(|i| !i.is_empty()).collect();
        if ids.is_empty() {
            continue;
        }
        let mut aliases: Vec<String> = ids.iter().chain(&group.aliases).cloned().collect();
        aliases.sort();
        aliases.dedup();
        let members: Vec<&&Vulnerability> = ids.iter().filter_map(|i| vulns.get(i.as_str())).collect();
        let summary = members
            .iter()
            .find_map(|v| v.summary.as_deref().filter(|s| !s.is_empty()))
            .map(|s| s.chars().take(MAX_SUMMARY_CHARS).collect());
        let mut fixed: Vec<String> = Vec::new();
        for v in &members {
            for f in fixed_versions(v, &entry.package) {
                if !fixed.contains(&f) {
                    fixed.push(f);
                }
            }
        }
        let score = group.max_severity.as_deref().and_then(|s| s.trim().parse::<f64>().ok());
        let shown = display_id(&ids, &aliases);
        findings.push(Finding {
            aliases: aliases.into_iter().filter(|a| *a != shown).collect(),
            id: shown,
            summary,
            severity: severity_label(score).to_owned(),
            score,
            package: entry.package.name.clone(),
            version: entry.package.version.clone(),
            ecosystem: entry.package.ecosystem.clone(),
            purl: entry.package.purl.clone(),
            fixed,
        });
    }
    findings
}

// --- streaming the report ---

/// Read an osv-scanner JSON report, one package entry at a time, into findings by scanned file.
fn parse_report(report: &Path) -> Result<HashMap<PathBuf, Vec<Finding>>, String> {
    let file = std::fs::File::open(report).map_err(|e| format!("{}: {e}", report.display()))?;
    let mut out = HashMap::new();
    let mut de = serde_json::Deserializer::from_reader(BufReader::new(file));
    ReportSeed { out: &mut out }
        .deserialize(&mut de)
        .map_err(|e| format!("reading the osv-scanner report: {e}"))?;
    Ok(out)
}

struct ReportSeed<'a> {
    out: &'a mut HashMap<PathBuf, Vec<Finding>>,
}

impl<'de> DeserializeSeed<'de> for ReportSeed<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ReportSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an osv-scanner report")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "results" {
                map.next_value_seed(ResultsSeed { out: self.out })?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct ResultsSeed<'a> {
    out: &'a mut HashMap<PathBuf, Vec<Finding>>,
}

impl<'de> DeserializeSeed<'de> for ResultsSeed<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ResultsSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of results")
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        loop {
            let mut source = SourceResult::default();
            if seq.next_element_seed(SourceSeed { into: &mut source })?.is_none() {
                return Ok(());
            }
            if let Some(path) = source.path {
                self.out.entry(PathBuf::from(path)).or_default().extend(source.findings);
            }
        }
    }
}

#[derive(Default)]
struct SourceResult {
    path: Option<String>,
    findings: Vec<Finding>,
}

#[derive(Deserialize)]
struct SourceInfo {
    #[serde(default)]
    path: Option<String>,
}

struct SourceSeed<'a> {
    into: &'a mut SourceResult,
}

impl<'de> DeserializeSeed<'de> for SourceSeed<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SourceSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a scanned source")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "source" => self.into.path = map.next_value::<SourceInfo>()?.path,
                "packages" => map.next_value_seed(PackagesSeed {
                    into: &mut self.into.findings,
                })?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

struct PackagesSeed<'a> {
    into: &'a mut Vec<Finding>,
}

impl<'de> DeserializeSeed<'de> for PackagesSeed<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for PackagesSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of packages")
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(entry) = seq.next_element::<Entry>()? {
            self.into.extend(findings_from_entry(&entry));
        }
        Ok(())
    }
}

// --- running osv-scanner ---

/// The version osv-scanner reports (`osv-scanner --version`).
pub async fn scanner_version(binary: &Path) -> Result<String, Unavailable> {
    let run = tokio::process::Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(30), run)
        .await
        .map_err(|_| Unavailable(format!("{} --version timed out", binary.display())))?
        .map_err(|e| Unavailable(format!("{}: {e}", binary.display())))?;
    if !out.status.success() {
        return Err(Unavailable(format!(
            "{} --version exited {}",
            binary.display(),
            out.status
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text
        .lines()
        .find_map(|l| l.strip_prefix("osv-scanner version:").map(|v| v.trim().to_owned()))
        .or_else(|| text.lines().next().map(|l| l.trim().to_owned()))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".to_owned()))
}

enum RunError {
    /// osv-scanner rejected a document: its last stderr line.
    Sbom(String),
    Timeout(String),
    Unavailable(String),
}

/// Whether a failure was osv-scanner rejecting a document, rather than the lookup failing.
fn is_sbom_error(stderr: &str) -> bool {
    stderr.contains("extracting as sbom/")
}

/// One osv-scanner run over `files` (`(sha256, path)`), in `dir`.
async fn run_once(
    config: &ScannerConfig,
    files: &[(String, PathBuf)],
    dir: &Path,
    timeout: Duration,
) -> Result<HashMap<String, ScanResult>, RunError> {
    let report = dir.join("report.json");
    let _ = tokio::fs::remove_file(&report).await;
    let mut cmd = tokio::process::Command::new(&config.path);
    cmd.args(["scan", "source", "--format", "json", "--output-file"])
        .arg(&report)
        .args(["--verbosity", "error"]);
    for (_, path) in files {
        cmd.arg("--lockfile").arg(path);
    }
    cmd.current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let out = match tokio::time::timeout(timeout, cmd.output()).await {
        Err(_) => return Err(RunError::Timeout(format!("timed out after {} s", timeout.as_secs()))),
        Ok(Err(e)) => return Err(RunError::Unavailable(format!("{}: {e}", config.path.display()))),
        Ok(Ok(out)) => out,
    };
    let stderr_bytes = &out.stderr[out.stderr.len().saturating_sub(MAX_STDERR_BYTES)..];
    let stderr = String::from_utf8_lossy(stderr_bytes).trim().to_owned();
    match out.status.code() {
        Some(code @ (NO_FINDINGS | FINDINGS | NO_PACKAGES)) => {
            let mut results: HashMap<String, ScanResult> = files
                .iter()
                .map(|(sha, _)| (sha.clone(), ScanResult::default()))
                .collect();
            if code == NO_PACKAGES {
                return Ok(results);
            }
            let by_path: HashMap<PathBuf, &String> = files
                .iter()
                .filter_map(|(sha, p)| std::fs::canonicalize(p).ok().map(|p| (p, sha)))
                .collect();
            let report_path = report.clone();
            let parsed = tokio::task::spawn_blocking(move || parse_report(&report_path))
                .await
                .map_err(|e| RunError::Unavailable(e.to_string()))?
                .map_err(RunError::Unavailable)?;
            for (path, findings) in parsed {
                let resolved = std::fs::canonicalize(dir.join(&path)).unwrap_or(path);
                if let Some(sha) = by_path.get(&resolved)
                    && let Some(r) = results.get_mut(*sha)
                {
                    r.findings.extend(findings);
                }
            }
            for r in results.values_mut() {
                sort_findings(&mut r.findings);
            }
            Ok(results)
        }
        code => {
            if is_sbom_error(&stderr) {
                let last = stderr.lines().last().unwrap_or_default().chars().take(500).collect();
                Err(RunError::Sbom(last))
            } else {
                Err(RunError::Unavailable(format!(
                    "exited {}: {}",
                    code.map_or_else(|| "on a signal".to_owned(), |c| c.to_string()),
                    stderr
                        .chars()
                        .rev()
                        .take(500)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect::<String>()
                )))
            }
        }
    }
}

/// Scan `files` (`(sha256, path)` in `dir`): as one batch, then, if that fails on a document or
/// times out, one at a time. A result per SBOM, or [`Unavailable`] if nothing could be scanned.
pub async fn scan(
    config: &ScannerConfig,
    files: &[(String, PathBuf)],
    dir: &Path,
) -> Result<HashMap<String, ScanResult>, Unavailable> {
    if files.is_empty() {
        return Ok(HashMap::new());
    }
    if files.len() > 1 {
        match run_once(config, files, dir, config.timeout).await {
            Ok(results) => return Ok(results),
            Err(RunError::Unavailable(e)) => return Err(Unavailable(e)),
            Err(RunError::Timeout(e)) => {
                tracing::warn!(sboms = files.len(), error = %e, "osv-scanner batch timed out; scanning one at a time");
            }
            Err(RunError::Sbom(_)) => {
                tracing::info!(
                    sboms = files.len(),
                    "osv-scanner batch failed on a document; scanning one at a time"
                );
            }
        }
    }
    let mut results = HashMap::new();
    let mut timeouts_in_a_row = 0;
    for file in files {
        match run_once(config, std::slice::from_ref(file), dir, config.sbom_timeout).await {
            Ok(r) => {
                results.extend(r);
                timeouts_in_a_row = 0;
            }
            Err(RunError::Sbom(e)) => {
                results.insert(
                    file.0.clone(),
                    ScanResult {
                        findings: Vec::new(),
                        error: Some(e),
                    },
                );
                timeouts_in_a_row = 0;
            }
            Err(RunError::Timeout(e)) => {
                timeouts_in_a_row += 1;
                if timeouts_in_a_row >= TIMEOUTS_BEFORE_OUTAGE {
                    return Err(Unavailable(format!(
                        "{timeouts_in_a_row} SBOMs in a row timed out on their own: {e}"
                    )));
                }
                tracing::warn!(sbom = %file.0, error = %e, "osv-scanner timed out on one SBOM");
                results.insert(
                    file.0.clone(),
                    ScanResult {
                        findings: Vec::new(),
                        error: Some(e),
                    },
                );
            }
            Err(RunError::Unavailable(e)) => return Err(Unavailable(e)),
        }
    }
    Ok(results)
}

/// The path (and name) of a component's vulnerability report artifact.
pub const REPORT_PATH: &str = "vulnerabilities.cdx.json";

/// A CycloneDX 1.6 vulnerability report (VDR) of `findings` in the component `subject` (its
/// name, version and PURL): each finding with its source, aliases, CVSS rating, summary, fix and the
/// package it affects. Deterministic (no timestamps, sorted), so the same findings make the same
/// bytes and the artifact keeps its version until they change.
#[must_use]
pub fn report(name: &str, version: &str, purl: &str, findings: &[Finding]) -> Vec<u8> {
    let mut findings = findings.to_vec();
    sort_findings(&mut findings);
    findings.dedup_by(|a, b| a.id == b.id && a.package == b.package && a.version == b.version);
    let package_ref = |f: &Finding| f.purl.clone().unwrap_or_else(|| format!("{}@{}", f.package, f.version));
    let mut components: Vec<serde_json::Value> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for f in &findings {
        let reference = package_ref(f);
        if seen.insert(reference.clone()) {
            let mut c = serde_json::json!({
                "type": "library", "bom-ref": reference, "name": f.package, "version": f.version,
            });
            if let Some(p) = &f.purl {
                c["purl"] = serde_json::json!(p);
            }
            components.push(c);
        }
    }
    let vulnerabilities: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let source = if f.id.starts_with("CVE-") {
                serde_json::json!({"name": "NVD", "url": format!("https://nvd.nist.gov/vuln/detail/{}", f.id)})
            } else {
                serde_json::json!({"name": "OSV", "url": format!("https://osv.dev/vulnerability/{}", f.id)})
            };
            let mut v = serde_json::json!({
                "bom-ref": format!("{}#{}", f.id, package_ref(f)),
                "id": f.id,
                "source": source,
                "affects": [{"ref": package_ref(f)}],
            });
            if !f.aliases.is_empty() {
                v["references"] = f
                    .aliases
                    .iter()
                    .map(|a| serde_json::json!({"id": a, "source": {"name": "OSV", "url": format!("https://osv.dev/vulnerability/{a}")}}))
                    .collect();
            }
            if let Some(score) = f.score {
                let severity = if f.severity == "unknown" { "unknown" } else { f.severity.as_str() };
                v["ratings"] = serde_json::json!([{"score": score, "severity": severity, "method": "other"}]);
            }
            if let Some(summary) = &f.summary {
                v["description"] = serde_json::json!(summary);
            }
            if !f.fixed.is_empty() {
                v["recommendation"] =
                    serde_json::json!(format!("Upgrade {} to {}", f.package, f.fixed.join(" or ")));
            }
            v
        })
        .collect();
    let doc = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "rusty-springboard"}]},
            "component": {"type": "application", "bom-ref": purl, "name": name, "version": version, "purl": purl},
            "properties": [{"name": "rusty-springboard:source", "value": "osv-scanner scan of the component's SBOMs"}],
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    });
    serde_json::to_vec_pretty(&doc).unwrap_or_default()
}

/// Copy a stored SBOM to `dest`, streamed and verified, never in memory. `Ok(false)` if it is no
/// longer stored. Blocking.
pub fn export_blob(blobs: &BlobStore, sha256: &str, dest: &Path) -> Result<bool, String> {
    let Some(mut reader) = blobs.open_verified(sha256).map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    let file = std::fs::File::create(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let mut writer = BufWriter::new(file);
    std::io::copy(&mut reader, &mut writer).map_err(|e| format!("copying SBOM {sha256}: {e}"))?;
    std::io::Write::flush(&mut writer).map_err(|e| e.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(v: serde_json::Value) -> Entry {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn severities() {
        assert_eq!(severity_label(Some(9.8)), "critical");
        assert_eq!(severity_label(Some(7.0)), "high");
        assert_eq!(severity_label(Some(5.3)), "medium");
        assert_eq!(severity_label(Some(0.1)), "low");
        assert_eq!(severity_label(Some(0.0)), "none");
        assert_eq!(severity_label(None), "unknown");
    }

    #[test]
    fn groups_become_findings() {
        let findings = findings_from_entry(&entry(json!({
            "package": {"name": "org.yaml:snakeyaml", "version": "1.33", "ecosystem": "Maven",
                        "purl": "pkg:maven/org.yaml/snakeyaml@1.33"},
            "vulnerabilities": [{
                "id": "GHSA-mjmj-j48q-9wg2", "aliases": ["CVE-2022-1471"], "summary": "SnakeYaml constructor RCE",
                "affected": [{"package": {"name": "org.yaml:snakeyaml", "ecosystem": "Maven"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]
            }],
            "groups": [{"ids": ["GHSA-mjmj-j48q-9wg2"], "aliases": ["CVE-2022-1471", "GHSA-mjmj-j48q-9wg2"],
                        "max_severity": "8.3"}]
        })));
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.id, "CVE-2022-1471");
        assert_eq!(f.aliases, ["GHSA-mjmj-j48q-9wg2"]);
        assert_eq!(f.severity, "high");
        assert_eq!(f.score, Some(8.3));
        assert_eq!(f.fixed, ["2.0"]);
        assert_eq!(f.summary.as_deref(), Some("SnakeYaml constructor RCE"));
    }

    #[test]
    fn fixes_for_the_installed_line() {
        let e = entry(json!({
            "package": {"name": "g:a", "version": "2.5.1", "ecosystem": "Maven"},
            "vulnerabilities": [{"id": "OSV-1", "affected": [{"package": {"name": "g:a", "ecosystem": "Maven"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "1.0"}, {"fixed": "1.9.4"}, {"introduced": "2.0"}, {"fixed": "2.5.3"}]}]}]}]
        }));
        let findings = findings_from_entry(&e);
        assert_eq!(findings[0].fixed, ["2.5.3"]);
        assert_eq!(findings[0].severity, "unknown");
        // A version that doesn't compare gets every fix.
        let mut e = e;
        e.package.version = "2.5.1.RELEASE".into();
        assert_eq!(findings_from_entry(&e)[0].fixed, ["1.9.4", "2.5.3"]);
    }

    #[test]
    fn reports_stream_by_source() {
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report.json");
        std::fs::write(
            &report,
            serde_json::to_vec(&json!({
                "results": [
                    {"source": {"path": "/x/0.cdx.json", "type": "sbom"}, "packages": [
                        {"package": {"name": "a", "version": "1", "ecosystem": "Maven"},
                         "vulnerabilities": [{"id": "OSV-2", "summary": "s"}],
                         "groups": [{"ids": ["OSV-2"], "max_severity": "9.1"}]},
                        {"package": {"name": "b", "version": "1", "ecosystem": "Maven"},
                         "vulnerabilities": [{"id": "OSV-3"}]}
                    ]},
                    {"packages": [], "source": {"path": "/x/1.cdx.json"}}
                ],
                "experimental_config": {"licenses": null}
            }))
            .unwrap(),
        )
        .unwrap();
        let parsed = parse_report(&report).unwrap();
        let mut a = parsed[Path::new("/x/0.cdx.json")].clone();
        sort_findings(&mut a);
        assert_eq!(
            a.iter()
                .map(|f| (f.id.as_str(), f.severity.as_str()))
                .collect::<Vec<_>>(),
            [("OSV-2", "critical"), ("OSV-3", "unknown")]
        );
        assert_eq!(parsed[Path::new("/x/1.cdx.json")], Vec::<Finding>::new());
        std::fs::write(&report, b"{\"results\": [{").unwrap();
        assert!(parse_report(&report).is_err());
    }

    #[test]
    fn suffixes() {
        assert_eq!(suffix(CYCLONEDX_JSON), Some(".cdx.json"));
        assert_eq!(suffix("application/json"), None);
        assert!(is_sbom_error("failed: extracting as sbom/cdx-json: bad"));
    }
}
