//! Product analytics: what TEA clients and visitors look up, sent to [PostHog](https://posthog.com)
//! (pypi-tea: `analytics.py`, `templates/_analytics.html`).
//!
//! - **Never on the request path.** [`Analytics::capture`] only puts the event on a bounded queue; a
//!   background task batches the uploads (`POST /batch/`). A full queue drops events rather than
//!   growing, and a failed upload is logged and dropped. Analytics can never fail or slow a request.
//! - **Anonymous.** Nobody signs in, so there are no people: events are personless
//!   (`$process_person_profile: false`). A client's id is a keyed hash of its IP and User-Agent that
//!   changes every day ([`Analytics::anonymous_id`]); neither value is sent. Only the client family
//!   and version parsed from the User-Agent (`libtea`, `curl`, `browser`, ...) are.
//! - **Off** when `SPRINGBOARD_POSTHOG_API_KEY` is empty (the default).

use std::time::Duration;

use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::Sha256;
use tokio::sync::mpsc;

use crate::store::{DAY, Store, StoreError, now};

/// Events queued before new ones are dropped.
pub const QUEUE_CAPACITY: usize = 10_000;
/// Events per upload.
pub const BATCH_SIZE: usize = 100;
/// Longest an event waits in a partial batch.
const BATCH_WAIT: Duration = Duration::from_secs(2);
/// `meta` key of the id salt, so a client keeps one id across restarts within a day.
const SALT_KEY: &str = "analytics_salt";

/// User-Agent patterns, in order: `(family, prefix before the version)`.
const CLIENTS: [(&str, &str); 14] = [
    ("libtea", "libtea/"),
    ("libtea", "libtea-rs/"),
    ("tea-cli", "tea-cli/"),
    ("rusty-springboard", "rusty-springboard/"),
    ("python-httpx", "python-httpx/"),
    ("python-requests", "python-requests/"),
    ("python-urllib", "python-urllib/"),
    ("reqwest", "reqwest/"),
    ("java", "java/"),
    ("curl", "curl/"),
    ("wget", "wget/"),
    ("go", "go-http-client/"),
    ("node", "node-fetch/"),
    ("node", "undici/"),
];

/// A User-Agent's client family and version. Only these two ever leave the process, never the raw
/// header.
#[must_use]
pub fn classify_client(user_agent: &str) -> (&'static str, Option<String>) {
    let ua = user_agent.to_ascii_lowercase();
    for (family, prefix) in CLIENTS {
        if let Some(at) = ua.find(prefix)
            && (at == 0 || !ua.as_bytes()[at - 1].is_ascii_alphanumeric())
        {
            let rest = &user_agent[at + prefix.len()..];
            let version: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || ".-+_".contains(*c))
                .take(32)
                .collect();
            return (family, (!version.is_empty()).then_some(version));
        }
    }
    if ["bot", "crawler", "spider", "slurp"].iter().any(|w| ua.contains(w)) {
        return ("bot", None);
    }
    if ua.contains("mozilla/") {
        return ("browser", None);
    }
    if ua.is_empty() {
        ("none", None)
    } else {
        ("unknown", None)
    }
}

/// Who is asking, for the events of one request.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// The anonymous, daily-rotating id.
    pub distinct_id: String,
    /// Client family.
    pub client: &'static str,
    /// Client version.
    pub client_version: Option<String>,
    /// The request path (without the `/v1.0.0` prefix).
    pub path: String,
}

tokio::task_local! {
    /// The caller of the request being handled.
    pub static REQUEST: RequestContext;
}

struct Event {
    name: String,
    distinct_id: String,
    properties: Map<String, Value>,
    at: i64,
}

/// The analytics client. Cheap to clone.
#[derive(Clone)]
pub struct Analytics {
    tx: mpsc::Sender<Event>,
    salt: std::sync::Arc<[u8]>,
}

/// 32 random bytes from the OS (through the standard library's randomly keyed hasher).
fn random_salt() -> String {
    use std::fmt::Write as _;
    use std::hash::{BuildHasher, Hasher};
    let mut out = String::new();
    for i in 0..4u64 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(i);
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        );
        let _ = write!(out, "{:016x}", h.finish());
    }
    out
}

impl Analytics {
    /// Start the client: load (or create) the id salt, and spawn the uploader posting to `host`.
    /// `None` when `api_key` is empty.
    pub async fn start(
        store: &Store,
        api_key: &str,
        host: &url::Url,
        client: reqwest::Client,
    ) -> Result<Option<Self>, StoreError> {
        if api_key.trim().is_empty() {
            return Ok(None);
        }
        let salt = store
            .call(|s| {
                if let Some(v) = s.meta(SALT_KEY)? {
                    return Ok(v);
                }
                let v = random_salt();
                s.set_meta(SALT_KEY, &v)?;
                Ok(v)
            })
            .await?;
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        let url = host.join("batch/").map_or_else(|_| host.to_string(), String::from);
        tokio::spawn(upload_forever(rx, client, url, api_key.to_owned()));
        Ok(Some(Self {
            tx,
            salt: salt.into_bytes().into(),
        }))
    }

    /// A client's anonymous id on the day of `at`: a keyed hash of its IP and User-Agent.
    ///
    /// # Panics
    ///
    /// Never: HMAC accepts a key of any length.
    #[must_use]
    pub fn anonymous_id(&self, ip: &str, user_agent: &str, at: i64) -> String {
        let day = at.div_euclid(DAY);
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.salt).expect("HMAC takes any key length");
        mac.update(format!("{day}\0{ip}\0{user_agent}").as_bytes());
        let digest = hex::encode(mac.finalize().into_bytes());
        format!("anon-{}", &digest[..32])
    }

    /// The context of a request from `ip` with `user_agent` to `path`.
    #[must_use]
    pub fn context(&self, ip: &str, user_agent: &str, path: &str) -> RequestContext {
        let (client, client_version) = classify_client(user_agent);
        RequestContext {
            distinct_id: self.anonymous_id(ip, user_agent, now()),
            client,
            client_version,
            path: path.to_owned(),
        }
    }

    /// Queue one event. Never blocks and never fails: a full queue drops it. Inside a request it is
    /// attributed to the caller; otherwise to `rusty-springboard`.
    pub fn capture(&self, event: &str, properties: Value) {
        let mut props = Map::new();
        props.insert("$process_person_profile".into(), json!(false));
        props.insert("app".into(), json!("rusty-springboard"));
        props.insert("app_version".into(), json!(env!("CARGO_PKG_VERSION")));
        let distinct_id = REQUEST
            .try_with(|ctx| {
                props.insert("client".into(), json!(ctx.client));
                props.insert("client_version".into(), json!(ctx.client_version));
                props.insert("path".into(), json!(ctx.path));
                ctx.distinct_id.clone()
            })
            .unwrap_or_else(|_| "rusty-springboard".to_owned());
        if let Value::Object(extra) = properties {
            props.extend(extra);
        }
        let event = Event {
            name: event.to_owned(),
            distinct_id,
            properties: props,
            at: now(),
        };
        if self.tx.try_send(event).is_err() {
            tracing::debug!("analytics queue full; event dropped");
        }
    }
}

async fn upload_forever(mut rx: mpsc::Receiver<Event>, client: reqwest::Client, url: String, api_key: String) {
    loop {
        let Some(first) = rx.recv().await else {
            return;
        };
        let mut batch = vec![first];
        let deadline = tokio::time::sleep(BATCH_WAIT);
        tokio::pin!(deadline);
        while batch.len() < BATCH_SIZE {
            tokio::select! {
                e = rx.recv() => match e {
                    Some(e) => batch.push(e),
                    None => break,
                },
                () = &mut deadline => break,
            }
        }
        let body = json!({
            "api_key": api_key,
            "batch": batch.iter().map(|e| json!({
                "event": e.name,
                "distinct_id": e.distinct_id,
                "properties": e.properties,
                "timestamp": jiff::Timestamp::from_second(e.at).map(|t| t.to_string()).unwrap_or_default(),
            })).collect::<Vec<_>>(),
        });
        let sent = client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .await;
        match sent {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => tracing::warn!(status = %r.status(), events = batch.len(), "PostHog rejected a batch; dropped"),
            Err(e) => tracing::warn!(error = %e, events = batch.len(), "sending analytics failed; batch dropped"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients() {
        assert_eq!(classify_client("libtea/26.12.0"), ("libtea", Some("26.12.0".into())));
        assert_eq!(
            classify_client("py-libtea/1.2 python-httpx/0.27"),
            ("libtea", Some("1.2".into()))
        );
        assert_eq!(classify_client("curl/8.5.0"), ("curl", Some("8.5.0".into())));
        assert_eq!(
            classify_client("Mozilla/5.0 (compatible; Googlebot/2.1)"),
            ("bot", None)
        );
        assert_eq!(classify_client("Mozilla/5.0 (X11; Linux x86_64)"), ("browser", None));
        assert_eq!(classify_client("Java/21.0.1"), ("java", Some("21.0.1".into())));
        assert_eq!(classify_client(""), ("none", None));
        assert_eq!(classify_client("something"), ("unknown", None));
    }

    #[tokio::test]
    async fn ids_rotate_daily_and_hide_inputs() {
        let (tx, _rx) = mpsc::channel(1);
        let a = Analytics {
            tx,
            salt: b"salt".to_vec().into(),
        };
        let day1 = a.anonymous_id("203.0.113.7", "curl/8", 86_400 * 100 + 5);
        assert_eq!(day1, a.anonymous_id("203.0.113.7", "curl/8", 86_400 * 100 + 80_000));
        assert_ne!(day1, a.anonymous_id("203.0.113.7", "curl/8", 86_400 * 101));
        assert_ne!(day1, a.anonymous_id("203.0.113.8", "curl/8", 86_400 * 100));
        assert!(day1.starts_with("anon-") && day1.len() == 37);
        assert!(!day1.contains("203.0.113.7"));
    }

    #[tokio::test]
    async fn a_full_queue_drops_events() {
        let (tx, mut rx) = mpsc::channel(1);
        let a = Analytics {
            tx,
            salt: b"salt".to_vec().into(),
        };
        a.capture("one", json!({}));
        a.capture("two", json!({})); // dropped, never blocks
        assert_eq!(rx.recv().await.unwrap().name, "one");
        assert!(rx.try_recv().is_err());
    }
}
