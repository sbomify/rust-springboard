//! `rusty-springboard`: serve TEA for Spring Boot SBOMs, or resolve one PURL from the command line.

use std::process::ExitCode;
use std::sync::Arc;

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
    let maven = settings
        .maven_repository_url
        .clone()
        .map(|url| MavenRepository::new(url, client.clone(), settings.max_archive_bytes));
    Ok(Resolver::new(store, maven, client, settings))
}

async fn run(command: Command, settings: Settings) -> Result<(), String> {
    let resolver = build(&settings)?;
    let targets = match &settings.actuator_targets {
        Some(path) => config::load_targets(path).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    match command {
        Command::Serve => {
            if !targets.is_empty() {
                tracing::info!(targets = targets.len(), "polling actuator targets");
                tokio::spawn(
                    resolver
                        .clone()
                        .poll_targets_forever(targets, settings.actuator_poll_interval),
                );
            }
            let listener = tokio::net::TcpListener::bind(settings.bind)
                .await
                .map_err(|e| format!("bind {}: {e}", settings.bind))?;
            tracing::info!(addr = %settings.bind, root = %settings.server_root_url, "serving TEA");
            let state = AppState {
                resolver,
                settings: Arc::new(settings),
            };
            app::serve(listener, app::router(state))
                .await
                .map_err(|e| e.to_string())
        }
        Command::Lookup { purl } => {
            let coords = MavenCoordinates::parse(&purl).map_err(|e| e.to_string())?;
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
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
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
