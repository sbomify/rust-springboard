//! Settings, from `SPRINGBOARD_*` environment variables, and the actuator targets file.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use url::Url;

/// A setting that could not be used.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// An environment variable has a value of the wrong shape.
    #[error("{name}: {message}")]
    Invalid {
        /// Variable name.
        name: String,
        /// What is wrong with it.
        message: String,
    },
    /// The targets file could not be read or parsed.
    #[error("actuator targets file {path}: {message}")]
    Targets {
        /// Path of the file.
        path: PathBuf,
        /// What is wrong with it.
        message: String,
    },
}

/// Server settings. Every field has an environment variable, `SPRINGBOARD_` plus its name in
/// upper case (`SPRINGBOARD_DATABASE_PATH`, ...).
#[derive(Debug, Clone)]
pub struct Settings {
    /// DuckDB database file: records and metadata only.
    pub database_path: PathBuf,
    /// Directory of SBOM content, one gzip file per distinct SBOM, named by its SHA-256.
    pub sbom_dir: PathBuf,
    /// Public root URL, used in discovery responses and `Content-Location`. No trailing slash.
    pub server_root_url: String,
    /// Listen address of `rusty-springboard serve`.
    pub bind: SocketAddr,
    /// Maven repository to read jars from; `None` (an empty variable) turns Maven lookups off.
    pub maven_repository_url: Option<Url>,
    /// Signing keys trusted per groupId (`SPRINGBOARD_TRUSTED_KEYS`, a TOML file); empty when unset.
    pub trusted_keys: crate::signatures::TrustedKeys,
    /// Credential for the Maven repository (a private Nexus or Artifactory), sent only to URLs under
    /// it.
    pub maven_credential: Option<crate::maven::Credential>,
    /// How long a lookup of an unknown release waits for it to be resolved before answering `503`.
    pub resolve_wait: Duration,
    /// Lookups queued (interactive jobs), past which new lookups are shed with `503`.
    pub max_pending_lookups: usize,
    /// Jobs and actuator polls run at once.
    pub worker_concurrency: usize,
    /// Hard deadline of one API request.
    pub request_timeout: Duration,
    /// Largest archive downloaded whole (to a scratch file on disk), from a repository that ignores `Range`.
    pub max_archive_bytes: u64,
    /// How long a release the repository does not have is remembered as missing.
    pub missing_retry: Duration,
    /// Timeout of one upstream HTTP request.
    pub upstream_timeout: Duration,
    /// Actuator targets file (TOML), if any.
    pub actuator_targets: Option<PathBuf>,
    /// How often actuator targets are polled.
    pub actuator_poll_interval: Duration,
    /// How often every known product is checked for new versions; zero turns the scheduled refresh off.
    pub refresh_interval: Duration,
    /// Listen address of the admin API (queue status, refresh, backfill); loopback only. `None` (an
    /// empty variable) turns it off.
    pub admin_bind: Option<SocketAddr>,
    /// Verify the OpenPGP signatures (`.asc`) of stored jars.
    pub signature_verification: bool,
    /// Keyserver (VKS API) signing keys are fetched from.
    pub keyserver_url: Url,
    /// How often a cached signing key is fetched again, to notice a revocation.
    pub key_recheck_interval: Duration,
    /// The osv-scanner (v2) binary; `None` (an empty variable) turns vulnerability scanning off.
    pub osv_scanner_path: Option<PathBuf>,
    /// SBOMs per osv-scanner run.
    pub osv_batch_size: usize,
    /// Longest one osv-scanner run over a batch may take.
    pub osv_timeout: Duration,
    /// Longest one osv-scanner run over a single SBOM may take (a failed batch, retried one by one).
    pub osv_sbom_timeout: Duration,
    /// How long a scan holds before the SBOM is scanned again (the OSV database changes).
    pub osv_rescan_interval: Duration,
    /// How often the server looks for SBOMs due a scan.
    pub osv_scan_interval: Duration,
    /// How long `/stats` responses are cached.
    pub stats_cache: Duration,
    /// How often usage counters are written from memory to the database.
    pub usage_flush: Duration,
    /// PostHog project key; empty turns analytics off.
    pub posthog_api_key: String,
    /// PostHog ingestion host (server events, and the browser SDK's `api_host`).
    pub posthog_host: Url,
    /// PostHog app host, which the browser SDK's links and toolbar open.
    pub posthog_ui_host: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            database_path: PathBuf::from("springboard.duckdb"),
            sbom_dir: PathBuf::from("sboms"),
            server_root_url: "http://localhost:8000".to_owned(),
            bind: SocketAddr::from(([127, 0, 0, 1], 8000)),
            maven_repository_url: Some(Url::parse("https://repo1.maven.org/maven2/").expect("valid URL")),
            maven_credential: None,
            trusted_keys: crate::signatures::TrustedKeys::default(),
            resolve_wait: Duration::from_secs(20),
            max_pending_lookups: 500,
            worker_concurrency: 16,
            request_timeout: Duration::from_secs(30),
            max_archive_bytes: 256 * 1024 * 1024,
            missing_retry: Duration::from_secs(3600),
            upstream_timeout: Duration::from_secs(30),
            actuator_targets: None,
            actuator_poll_interval: Duration::from_secs(900),
            refresh_interval: Duration::from_secs(7 * 86_400),
            admin_bind: Some(SocketAddr::from(([127, 0, 0, 1], 8001))),
            signature_verification: true,
            keyserver_url: Url::parse("https://keys.openpgp.org/").expect("valid URL"),
            key_recheck_interval: Duration::from_secs(7 * 86_400),
            osv_scanner_path: Some(PathBuf::from("osv-scanner")),
            osv_batch_size: 50,
            osv_timeout: Duration::from_secs(120),
            osv_sbom_timeout: Duration::from_secs(60),
            osv_rescan_interval: Duration::from_secs(86_400),
            osv_scan_interval: Duration::from_secs(3600),
            stats_cache: Duration::from_secs(60),
            usage_flush: Duration::from_secs(10),
            posthog_api_key: String::new(),
            posthog_host: Url::parse("https://t.sbomify.com/").expect("valid URL"),
            posthog_ui_host: "https://us.posthog.com".to_owned(),
        }
    }
}

/// Environment variable prefix.
pub const ENV_PREFIX: &str = "SPRINGBOARD_";

impl Settings {
    /// Settings from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Settings from any variable lookup (the environment, or a map in tests).
    // Every variable in one place, in the order the README lists them.
    #[allow(clippy::too_many_lines)]
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut s = Self::default();
        let get = |key: &str| lookup(&format!("{ENV_PREFIX}{key}")).map(|v| (format!("{ENV_PREFIX}{key}"), v));

        if let Some((_, v)) = get("DATABASE_PATH") {
            s.database_path = PathBuf::from(v);
        }
        if let Some((_, v)) = get("SBOM_DIR") {
            s.sbom_dir = PathBuf::from(v);
        }
        if let Some((name, v)) = get("SERVER_ROOT_URL") {
            // The root advertised in /discovery and .well-known/tea, so it must be a TEA API root.
            libtea_core::parse_api_base(v.trim_end_matches('/')).map_err(|e| invalid(&name, e))?;
            v.trim_end_matches('/').clone_into(&mut s.server_root_url);
        }
        if let Some((name, v)) = get("BIND") {
            s.bind = v.parse().map_err(|e| invalid(&name, e))?;
        }
        if let Some((name, v)) = get("MAVEN_REPOSITORY_URL") {
            s.maven_repository_url = if v.trim().is_empty() {
                None
            } else {
                // A trailing slash, so joining a relative path keeps the repository's own path.
                let v = if v.ends_with('/') { v } else { format!("{v}/") };
                Some(Url::parse(&v).map_err(|e| invalid(&name, e))?)
            };
        }
        // A secret from VAR, or from the file VAR_FILE names (systemd credentials, Docker secrets).
        let secret = |key: &str| -> Result<Option<String>, ConfigError> {
            if let Some((name, path)) = get(&format!("{key}_FILE")) {
                let v = std::fs::read_to_string(path.trim()).map_err(|e| invalid(&name, e))?;
                return Ok(Some(v.trim_end_matches(['\r', '\n']).to_owned()).filter(|v| !v.is_empty()));
            }
            Ok(get(key).map(|(_, v)| v).filter(|v| !v.is_empty()))
        };
        let username = get("MAVEN_USERNAME").map(|(_, v)| v).filter(|v| !v.is_empty());
        let password = secret("MAVEN_PASSWORD")?;
        let token = secret("MAVEN_TOKEN")?;
        s.maven_credential = match (username, password, token) {
            (None, None, None) => None,
            (None, None, Some(token)) => Some(crate::maven::Credential::Bearer(token)),
            (Some(username), password, None) => Some(crate::maven::Credential::Basic {
                username,
                password: password.unwrap_or_default(),
            }),
            (None, Some(_), None) => {
                return Err(invalid(
                    &format!("{ENV_PREFIX}MAVEN_PASSWORD"),
                    "needs SPRINGBOARD_MAVEN_USERNAME",
                ));
            }
            (_, _, Some(_)) => {
                return Err(invalid(
                    &format!("{ENV_PREFIX}MAVEN_TOKEN"),
                    "give either a token or a user name and password, not both",
                ));
            }
        };
        if s.maven_credential.is_some()
            && let Some(url) = &s.maven_repository_url
            && url.scheme() != "https"
            && !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
        {
            return Err(invalid(
                &format!("{ENV_PREFIX}MAVEN_REPOSITORY_URL"),
                "credentials are only sent over https (or to localhost)",
            ));
        }
        let secs = |key: &str, into: &mut Duration| -> Result<(), ConfigError> {
            if let Some((name, v)) = get(key) {
                let n: u64 = v.parse().map_err(|e| invalid(&name, e))?;
                *into = Duration::from_secs(n);
            }
            Ok(())
        };
        secs("RESOLVE_WAIT_SECONDS", &mut s.resolve_wait)?;
        secs("REQUEST_TIMEOUT_SECONDS", &mut s.request_timeout)?;
        secs("MISSING_RETRY_SECONDS", &mut s.missing_retry)?;
        secs("UPSTREAM_TIMEOUT_SECONDS", &mut s.upstream_timeout)?;
        secs("ACTUATOR_POLL_SECONDS", &mut s.actuator_poll_interval)?;
        secs("REFRESH_INTERVAL_SECONDS", &mut s.refresh_interval)?;
        secs("KEY_RECHECK_SECONDS", &mut s.key_recheck_interval)?;
        secs("OSV_TIMEOUT_SECONDS", &mut s.osv_timeout)?;
        secs("OSV_SBOM_TIMEOUT_SECONDS", &mut s.osv_sbom_timeout)?;
        secs("OSV_RESCAN_SECONDS", &mut s.osv_rescan_interval)?;
        secs("OSV_SCAN_INTERVAL_SECONDS", &mut s.osv_scan_interval)?;
        secs("STATS_CACHE_SECONDS", &mut s.stats_cache)?;
        secs("USAGE_FLUSH_SECONDS", &mut s.usage_flush)?;
        if let Some((_, v)) = get("POSTHOG_API_KEY") {
            v.trim().clone_into(&mut s.posthog_api_key);
        }
        if let Some((name, v)) = get("POSTHOG_HOST") {
            let v = if v.ends_with('/') { v } else { format!("{v}/") };
            s.posthog_host = Url::parse(&v).map_err(|e| invalid(&name, e))?;
        }
        if let Some((_, v)) = get("POSTHOG_UI_HOST") {
            v.trim_end_matches('/').clone_into(&mut s.posthog_ui_host);
        }
        if let Some((_, v)) = get("OSV_SCANNER_PATH") {
            s.osv_scanner_path = (!v.trim().is_empty()).then(|| PathBuf::from(v));
        }
        if let Some((name, v)) = get("SIGNATURE_VERIFICATION") {
            s.signature_verification = match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                _ => return Err(invalid(&name, "must be true or false")),
            };
        }
        if let Some((name, v)) = get("KEYSERVER_URL") {
            let v = if v.ends_with('/') { v } else { format!("{v}/") };
            let url = Url::parse(&v).map_err(|e| invalid(&name, e))?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(invalid(&name, "must be http or https"));
            }
            s.keyserver_url = url;
        }
        if let Some((name, v)) = get("ADMIN_BIND") {
            s.admin_bind = if v.trim().is_empty() {
                None
            } else {
                let addr: SocketAddr = v.parse().map_err(|e| invalid(&name, e))?;
                // The admin API has no authentication: only this host may reach it.
                if !addr.ip().is_loopback() {
                    return Err(invalid(&name, "must be a loopback address (127.0.0.1 or [::1])"));
                }
                Some(addr)
            };
        }
        let count = |key: &str, into: &mut usize| -> Result<(), ConfigError> {
            if let Some((name, v)) = get(key) {
                let n: usize = v.parse().map_err(|e| invalid(&name, e))?;
                if n == 0 {
                    return Err(invalid(&name, "must be at least 1"));
                }
                *into = n;
            }
            Ok(())
        };
        count("MAX_PENDING_LOOKUPS", &mut s.max_pending_lookups)?;
        count("WORKER_CONCURRENCY", &mut s.worker_concurrency)?;
        count("OSV_BATCH_SIZE", &mut s.osv_batch_size)?;
        if let Some((name, v)) = get("MAX_ARCHIVE_BYTES") {
            s.max_archive_bytes = v.parse().map_err(|e| invalid(&name, e))?;
        }
        if let Some((name, v)) = get("TRUSTED_KEYS").filter(|(_, v)| !v.trim().is_empty()) {
            let text = std::fs::read_to_string(v.trim()).map_err(|e| invalid(&name, format!("{v}: {e}")))?;
            s.trusted_keys =
                crate::signatures::TrustedKeys::parse(&text).map_err(|e| invalid(&name, format!("{v}: {e}")))?;
        }
        if let Some((_, v)) = get("ACTUATOR_TARGETS") {
            s.actuator_targets = (!v.trim().is_empty()).then(|| PathBuf::from(v));
        }
        Ok(s)
    }
}

fn invalid(name: &str, message: impl std::fmt::Display) -> ConfigError {
    ConfigError::Invalid {
        name: name.to_owned(),
        message: message.to_string(),
    }
}

/// One running Spring Boot application to poll.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActuatorTarget {
    /// Short unique name of the target; part of its component's identity.
    pub name: String,
    /// The actuator base URL, for example `https://orders.internal.example.com/actuator`.
    pub url: Url,
    /// The product's PURL, without a version. Defaults to the `purl` of the application SBOM's
    /// `metadata.component`.
    #[serde(default)]
    pub purl: Option<String>,
    /// Headers sent with every request to this target, for a secured actuator.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetsFile {
    #[serde(default)]
    target: Vec<ActuatorTarget>,
}

/// Read an actuator targets file:
///
/// ```toml
/// [[target]]
/// name = "orders"
/// url = "https://orders.internal.example.com/actuator"
/// purl = "pkg:maven/com.example/orders"           # optional
/// headers = { Authorization = "Bearer ..." }       # optional
/// ```
pub fn load_targets(path: &Path) -> Result<Vec<ActuatorTarget>, ConfigError> {
    let err = |message: String| ConfigError::Targets {
        path: path.to_owned(),
        message,
    };
    let text = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
    parse_targets(&text).map_err(err)
}

/// Parse the contents of an actuator targets file.
pub fn parse_targets(text: &str) -> Result<Vec<ActuatorTarget>, String> {
    let file: TargetsFile = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut seen = std::collections::BTreeSet::new();
    for t in &file.target {
        if t.name.is_empty() || !t.name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return Err(format!(
                "target name {:?} may only use letters, digits and . _ -",
                t.name
            ));
        }
        if !seen.insert(&t.name) {
            return Err(format!("target name {:?} is used twice", t.name));
        }
        if !matches!(t.url.scheme(), "http" | "https") {
            return Err(format!("target {:?}: url must be http or https", t.name));
        }
        if let Some(purl) = &t.purl
            && (!purl.starts_with("pkg:") || crate::purl::unversioned(purl) != purl)
        {
            return Err(format!("target {:?}: purl must be a PURL without a version", t.name));
        }
    }
    Ok(file.target)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn from(vars: &[(&str, &str)]) -> Result<Settings, ConfigError> {
        let map: HashMap<String, String> = vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        Settings::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn maven_credentials() {
        use crate::maven::Credential;
        assert_eq!(from(&[]).unwrap().maven_credential, None);
        assert_eq!(
            from(&[("SPRINGBOARD_MAVEN_USERNAME", "u"), ("SPRINGBOARD_MAVEN_PASSWORD", "p")])
                .unwrap()
                .maven_credential,
            Some(Credential::Basic {
                username: "u".into(),
                password: "p".into()
            })
        );
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        std::fs::write(&file, "t0ken\n").unwrap();
        assert_eq!(
            from(&[("SPRINGBOARD_MAVEN_TOKEN_FILE", file.to_str().unwrap())])
                .unwrap()
                .maven_credential,
            Some(Credential::Bearer("t0ken".into()))
        );
        assert!(from(&[("SPRINGBOARD_MAVEN_PASSWORD", "p")]).is_err());
        assert!(from(&[("SPRINGBOARD_MAVEN_USERNAME", "u"), ("SPRINGBOARD_MAVEN_TOKEN", "t")]).is_err());
        // Never over plain http, except to localhost.
        assert!(
            from(&[
                ("SPRINGBOARD_MAVEN_REPOSITORY_URL", "http://nexus.example.com/repo"),
                ("SPRINGBOARD_MAVEN_TOKEN", "t")
            ])
            .is_err()
        );
        assert!(
            from(&[
                ("SPRINGBOARD_MAVEN_REPOSITORY_URL", "http://localhost:8081/repo"),
                ("SPRINGBOARD_MAVEN_TOKEN", "t")
            ])
            .is_ok()
        );
    }

    #[test]
    fn defaults() {
        let s = from(&[]).unwrap();
        assert_eq!(s.server_root_url, "http://localhost:8000");
        assert_eq!(
            s.maven_repository_url.unwrap().as_str(),
            "https://repo1.maven.org/maven2/"
        );
        assert_eq!(s.worker_concurrency, 16);
        assert_eq!(s.refresh_interval, Duration::from_secs(604_800));
        assert_eq!(s.admin_bind.unwrap().to_string(), "127.0.0.1:8001");
    }

    #[test]
    fn overrides() {
        let s = from(&[
            ("SPRINGBOARD_SERVER_ROOT_URL", "https://tea.example.com/"),
            (
                "SPRINGBOARD_MAVEN_REPOSITORY_URL",
                "https://nexus.example.com/repository/releases",
            ),
            ("SPRINGBOARD_RESOLVE_WAIT_SECONDS", "3"),
            ("SPRINGBOARD_BIND", "0.0.0.0:9000"),
        ])
        .unwrap();
        assert_eq!(s.server_root_url, "https://tea.example.com");
        assert_eq!(
            s.maven_repository_url.unwrap().as_str(),
            "https://nexus.example.com/repository/releases/"
        );
        assert_eq!(s.resolve_wait, Duration::from_secs(3));
        assert_eq!(s.bind.port(), 9000);
        assert!(
            from(&[("SPRINGBOARD_MAVEN_REPOSITORY_URL", "")])
                .unwrap()
                .maven_repository_url
                .is_none()
        );
    }

    #[test]
    fn rejects_bad_values() {
        assert!(from(&[("SPRINGBOARD_WORKER_CONCURRENCY", "0")]).is_err());
        assert!(from(&[("SPRINGBOARD_RESOLVE_WAIT_SECONDS", "soon")]).is_err());
        assert!(from(&[("SPRINGBOARD_SERVER_ROOT_URL", "not a url")]).is_err());
        assert!(from(&[("SPRINGBOARD_ADMIN_BIND", "0.0.0.0:8001")]).is_err());
        assert!(from(&[("SPRINGBOARD_ADMIN_BIND", "")]).unwrap().admin_bind.is_none());
        assert!(
            from(&[("SPRINGBOARD_ADMIN_BIND", "[::1]:9001")])
                .unwrap()
                .admin_bind
                .is_some()
        );
        assert!(
            !from(&[("SPRINGBOARD_SIGNATURE_VERIFICATION", "off")])
                .unwrap()
                .signature_verification
        );
        assert!(from(&[("SPRINGBOARD_SIGNATURE_VERIFICATION", "maybe")]).is_err());
        assert_eq!(
            from(&[("SPRINGBOARD_KEYSERVER_URL", "https://keys.example.com")])
                .unwrap()
                .keyserver_url
                .as_str(),
            "https://keys.example.com/"
        );
    }

    #[test]
    fn targets() {
        let targets = parse_targets(
            r#"
            [[target]]
            name = "orders"
            url = "https://orders.example.com/actuator"
            purl = "pkg:maven/com.example/orders"
            headers = { Authorization = "Bearer x" }

            [[target]]
            name = "billing"
            url = "http://billing.example.com/manage"
            "#,
        )
        .unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].headers["Authorization"], "Bearer x");
        assert_eq!(targets[1].purl, None);

        for bad in [
            "[[target]]\nname = \"a\"\nurl = \"ftp://x\"",
            "[[target]]\nname = \"a b\"\nurl = \"http://x\"",
            "[[target]]\nname = \"a\"\nurl = \"http://x\"\npurl = \"pkg:maven/g/a@1\"",
            "[[target]]\nname = \"a\"\nurl = \"http://x\"\n[[target]]\nname = \"a\"\nurl = \"http://y\"",
            "[[target]]\nname = \"a\"\nurl = \"http://x\"\nbogus = 1",
        ] {
            assert!(parse_targets(bad).is_err(), "{bad}");
        }
    }
}
