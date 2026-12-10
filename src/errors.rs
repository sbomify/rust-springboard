//! Sentry error tracking (pypi-tea: `sentry.py`), configured with Sentry's own variables:
//!
//! | Variable | Default | |
//! |---|---|---|
//! | `SENTRY_DSN` | unset | Unset turns error tracking off |
//! | `SENTRY_ENVIRONMENT` | `production` | Environment name |
//! | `SENTRY_TRACES_SAMPLE_RATE` | `0.01` | Share of requests sent as performance traces |
//! | `SENTRY_SEND_DEFAULT_PII` | `false` | Attach request headers and client IPs. Off: the API is public and anonymous, so those are the only "user" data there is, and none of it is ours to keep |
//!
//! Every event carries a `component` tag: `api` for requests, and the background task's name
//! (`queue`, `refresh`, `osv`, `keys`, `pages`, `usage`, `actuator`) otherwise. `error!` logs become
//! Sentry events through the tracing integration.

use std::future::Future;
use std::sync::Arc;

use sentry::{Hub, SentryFutureExt};

fn flag(value: Option<&str>) -> bool {
    matches!(
        value.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// Start Sentry from the environment (`lookup` reads a variable). `None` (and nothing sent) when
/// `SENTRY_DSN` is unset or empty. Keep the guard alive for the life of the process.
pub fn init(lookup: impl Fn(&str) -> Option<String>) -> Option<sentry::ClientInitGuard> {
    let dsn = lookup("SENTRY_DSN").filter(|d| !d.trim().is_empty())?;
    let dsn = dsn.trim();
    if let Err(e) = dsn.parse::<sentry::types::Dsn>() {
        eprintln!("warning: SENTRY_DSN is not a valid DSN ({e}); error tracking is off");
        return None;
    }
    let environment = lookup("SENTRY_ENVIRONMENT")
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(|| "production".to_owned());
    let rate = lookup("SENTRY_TRACES_SAMPLE_RATE")
        .and_then(|r| r.trim().parse::<f32>().ok())
        .filter(|r| r.is_finite())
        .unwrap_or(0.01)
        .clamp(0.0, 1.0);
    let guard = sentry::init(
        sentry::ClientOptions::new()
            .dsn(dsn)
            .release(format!("rusty-springboard@{}", env!("CARGO_PKG_VERSION")))
            .environment(environment)
            .traces_sample_rate(rate)
            .send_default_pii(flag(lookup("SENTRY_SEND_DEFAULT_PII").as_deref())),
    );
    sentry::configure_scope(|scope| scope.set_tag("component", "api"));
    Some(guard)
}

/// Run `task` with its own Sentry hub, tagged `component = name`. A no-op wrapper when Sentry is off.
pub fn component<F: Future>(name: &'static str, task: F) -> impl Future<Output = F::Output> {
    let hub = Arc::new(Hub::new_from_top(Hub::current()));
    hub.configure_scope(|scope| scope.set_tag("component", name));
    task.bind_hub(hub)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_without_a_dsn() {
        assert!(init(|_| None).is_none());
        assert!(init(|k| (k == "SENTRY_DSN").then(String::new)).is_none());
        assert!(init(|k| (k == "SENTRY_DSN").then(|| "not a dsn".to_owned())).is_none());
    }

    #[test]
    fn flags() {
        assert!(flag(Some(" True ")));
        assert!(!flag(Some("0")));
        assert!(!flag(None));
    }

    #[tokio::test]
    async fn components_are_tagged() {
        let events = sentry::test::with_captured_events(|| {
            futures_util::FutureExt::now_or_never(component("queue", async {
                sentry::capture_message("boom", sentry::Level::Error);
            }));
        });
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].tags.get("component").map(String::as_str), Some("queue"));
    }
}
