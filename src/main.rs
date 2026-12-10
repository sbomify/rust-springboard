//! `rusty-springboard`: serve TEA for Spring Boot SBOMs, or resolve one PURL from the command line.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rusty_springboard::app::{self, AppState};
use rusty_springboard::config::{self, Settings};
use rusty_springboard::maven::MavenRepository;
use rusty_springboard::purl::MavenCoordinates;
use rusty_springboard::resolver::Resolver;
use rusty_springboard::store::Store;
use tracing_subscriber::EnvFilter;

/// TEA server for the SBOMs Spring Boot embeds in its jars and serves from /actuator/sbom.
///
/// Configured with SPRINGBOARD_* environment variables; see the README.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the TEA API (the default).
    Serve,
    /// Resolve one Maven PURL and print its release as TEA JSON.
    Lookup {
        /// A versioned Maven PURL, for example pkg:maven/com.example/app@1.0.0.
        purl: String,
    },
    /// Poll every actuator target once and exit.
    Poll,
    /// Inspect or add to the work queue of the running server, through its admin API
    /// (SPRINGBOARD_ADMIN_BIND).
    #[command(subcommand)]
    Queue(QueueCommand),
    /// Check that the server on SPRINGBOARD_BIND answers /healthz (for container health checks,
    /// where there is no shell or curl). Exits 0 if it does.
    Health,
}

#[derive(Subcommand)]
enum QueueCommand {
    /// Print the queue depth per priority.
    Status,
    /// Queue a check of every known product for new versions now.
    Refresh {
        /// Also resolve every stored archive again.
        #[arg(long)]
        existing: bool,
        /// Check at most this many products.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Queue the Maven PURLs in a file, one per line, at backfill priority. A versioned PURL queues
    /// that archive; an unversioned one, every version the repository lists. `-` reads stdin.
    Backfill {
        /// File of PURLs; blank lines and `#` comments are ignored.
        file: std::path::PathBuf,
    },
}

fn build(settings: &Settings) -> Result<Resolver, String> {
    let client = reqwest::Client::builder()
        .user_agent(rusty_springboard::USER_AGENT)
        // Only operator-configured upstreams receive requests and custom headers.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(settings.upstream_timeout)
        .build()
        .map_err(|e| e.to_string())?;
    let store = Store::open(&settings.database_path, &settings.sbom_dir).map_err(|e| e.to_string())?;
    let maven = settings.maven_repository_url.clone().map(|url| {
        MavenRepository::new(url, client.clone(), settings.max_archive_bytes)
            .with_credential(settings.maven_credential.clone())
    });
    Ok(Resolver::new(store, maven, client, settings))
}

async fn run(command: Command, settings: Settings) -> Result<(), String> {
    if let Command::Queue(queue) = command {
        return queue_command(queue, &settings).await;
    }
    if let Command::Health = command {
        return health(&settings).await;
    }
    let resolver = build(&settings)?;
    let targets = match &settings.actuator_targets {
        Some(path) => config::load_targets(path).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    match command {
        Command::Serve => serve(resolver, settings, targets).await,
        Command::Lookup { purl } => {
            let coords = MavenCoordinates::parse(&purl).map_err(|e| e.to_string())?;
            resolver.spawn_worker().await.map_err(|e| e.to_string())?;
            let release = resolver
                .release(&coords)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("{purl}: not found"))?;
            let body = rusty_springboard::tea::product_release_with_collection(&release);
            println!("{}", serde_json::to_string_pretty(&body).map_err(|e| e.to_string())?);
            Ok(())
        }
        Command::Poll => {
            let mut failed = 0;
            for target in &targets {
                if let Err(e) = resolver.poll_target(target).await {
                    tracing::error!(target = %target.name, error = %e, "poll failed");
                    failed += 1;
                }
            }
            if failed == 0 {
                Ok(())
            } else {
                Err(format!("{failed} target(s) failed"))
            }
        }
        Command::Queue(_) | Command::Health => unreachable!("handled above"),
    }
}

/// `rusty-springboard serve`: the API, and every background task, in this one process.
async fn serve(
    resolver: Resolver,
    settings: Settings,
    targets: Vec<rusty_springboard::config::ActuatorTarget>,
) -> Result<(), String> {
    use rusty_springboard::errors::component;
    resolver.spawn_worker().await.map_err(|e| e.to_string())?;
    resolver.start_analytics(&settings).await.map_err(|e| e.to_string())?;
    if resolver.analytics().is_some() {
        tracing::info!(host = %settings.posthog_host, "sending analytics to PostHog");
    }
    tokio::spawn(component(
        "pages",
        rusty_springboard::pages::maintain_forever(resolver.store().clone(), std::time::Duration::from_secs(15)),
    ));
    if settings.osv_scanner_path.is_some() {
        tokio::spawn(component(
            "osv",
            resolver.clone().scan_forever(settings.osv_scan_interval),
        ));
    }
    if settings.signature_verification {
        tokio::spawn(component("keys", resolver.clone().recheck_keys_forever()));
    }
    if settings.refresh_interval.is_zero() {
        tracing::info!("scheduled refresh is off");
    } else {
        tokio::spawn(component(
            "refresh",
            resolver.clone().refresh_forever(settings.refresh_interval),
        ));
    }
    if let Some(addr) = settings.admin_bind {
        let admin = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("bind admin API {addr}: {e}"))?;
        tracing::info!(%addr, "serving the admin API");
        let router = rusty_springboard::admin::router(resolver.clone());
        tokio::spawn(component("admin", async move {
            if let Err(e) = rusty_springboard::admin::serve(admin, router).await {
                tracing::error!(error = %e, "admin API stopped");
            }
        }));
    }
    if !targets.is_empty() {
        tracing::info!(targets = targets.len(), "polling actuator targets");
        tokio::spawn(component(
            "actuator",
            resolver
                .clone()
                .poll_targets_forever(targets, settings.actuator_poll_interval),
        ));
    }
    let listener = tokio::net::TcpListener::bind(settings.bind)
        .await
        .map_err(|e| format!("bind {}: {e}", settings.bind))?;
    tracing::info!(addr = %settings.bind, root = %settings.server_root_url, "serving TEA");
    let state = AppState::new(resolver, settings);
    app::serve(listener, app::router(state))
        .await
        .map_err(|e| e.to_string())
}

/// GET /healthz on the bind address (a wildcard address means this host).
async fn health(settings: &Settings) -> Result<(), String> {
    let mut addr = settings.bind;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    let url = format!("http://{addr}/healthz");
    let resp = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("{url}: HTTP {}", resp.status()))
    }
}

/// Run a queue command against the running server's admin API.
async fn queue_command(command: QueueCommand, settings: &Settings) -> Result<(), String> {
    let addr = settings
        .admin_bind
        .ok_or("the admin API is off (SPRINGBOARD_ADMIN_BIND is empty)")?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())?;
    let unreachable = |e: reqwest::Error| format!("{base}: {e} (is the server running?)");
    let request = match command {
        QueueCommand::Status => client.get(format!("{base}/queue")),
        QueueCommand::Refresh { existing, limit } => {
            let limit = limit.map(|n| format!("&limit={n}")).unwrap_or_default();
            client.post(format!("{base}/queue/refresh?existing={existing}{limit}"))
        }
        QueueCommand::Backfill { file } => {
            let body = if file.as_os_str() == "-" {
                std::io::read_to_string(std::io::stdin()).map_err(|e| format!("stdin: {e}"))?
            } else {
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?
            };
            if body.len() > rusty_springboard::admin::MAX_BACKFILL_BYTES {
                return Err(format!(
                    "the list is over {} bytes; split it",
                    rusty_springboard::admin::MAX_BACKFILL_BYTES
                ));
            }
            client.post(format!("{base}/queue/backfill")).body(body)
        }
    };
    let resp = request.send().await.map_err(unreachable)?;
    let status = resp.status();
    let bytes = resp.bytes().await.map_err(unreachable)?;
    if !status.is_success() {
        return Err(format!("{base}: HTTP {status}: {}", String::from_utf8_lossy(&bytes)));
    }
    let body: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| format!("{base}: {e}"))?;
    print_queue_answer(&body);
    Ok(())
}

fn print_queue_answer(body: &serde_json::Value) {
    if let Some(priorities) = body.get("priorities").and_then(|p| p.as_array()) {
        for p in priorities {
            println!("priority {}: {}", p["priority"], p["jobs"]);
        }
        println!(
            "total {}, running {}, waiting to retry {}",
            body["total"], body["running"], body["retrying"]
        );
    } else if body.get("products").is_some() {
        println!(
            "queued {} product checks and {} archive re-resolves",
            body["products"], body["archives"]
        );
    } else {
        println!(
            "queued {}, skipped {} (stored or missing), invalid {}",
            body["queued"], body["skipped"], body["invalid_count"]
        );
        for line in body["invalid"].as_array().into_iter().flatten() {
            println!(
                "  line {}: {}",
                line["line"],
                line["error"].as_str().unwrap_or_default()
            );
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    // Before anything can fail, so it is reported; kept for the life of the process.
    let _sentry = rusty_springboard::errors::init(|name| std::env::var(name).ok());
    {
        use tracing_subscriber::Layer as _;
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;
        tracing_subscriber::registry()
            .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
            .with(tracing_subscriber::fmt::layer())
            // `error!` becomes a Sentry event; spans become traces (when sampled).
            .with(
                sentry::integrations::tracing::ErrorLayer::new()
                    .with_filter(tracing_subscriber::filter::LevelFilter::ERROR),
            )
            .with(sentry::integrations::tracing::SpanLayer::new())
            .init();
    }
    let cli = Cli::parse();
    let settings = match Settings::from_env() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match run(cli.command.unwrap_or(Command::Serve), settings).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusty_springboard::config::ActuatorTarget;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn upstream_redirect_cannot_forward_custom_credentials() {
        let source = MockServer::start().await;
        let destination = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/actuator/sbom"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", format!("{}/stolen", destination.uri())))
            .expect(1)
            .mount(&source)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&destination)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings {
            database_path: dir.path().join("db"),
            sbom_dir: dir.path().join("sboms"),
            ..Settings::default()
        };
        let resolver = build(&settings).unwrap();
        let target = ActuatorTarget {
            name: "test".into(),
            url: format!("{}/actuator", source.uri()).parse().unwrap(),
            purl: None,
            headers: [("x-api-key".into(), "private-key".into())].into(),
        };
        assert!(resolver.poll_target(&target).await.is_err());
        destination.verify().await;
    }
}
