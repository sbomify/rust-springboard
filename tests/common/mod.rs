//! Fixtures: Spring Boot archives, a range-capable fake Maven repository, and a running server.

#![allow(dead_code)]

use std::future::Future;
use std::io::{Cursor, Write};
use std::time::Duration;

use futures_util::TryStreamExt;
use libtea_client::{Client, ClientError, Limits, PageFollowLimits, PageFollowStop, Service, follow_pages};
use libtea_core::enums::TeaErrorCode;
use libtea_core::{DestinationPolicy, ListParams, Page};
use rusty_springboard::app::{self, AppState};
use rusty_springboard::config::Settings;
use rusty_springboard::maven::MavenRepository;
use rusty_springboard::resolver::Resolver;
use rusty_springboard::store::Store;
use serde_json::json;
use sha2::{Digest, Sha256};
use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// A CycloneDX SBOM of a Maven application.
pub fn cyclonedx(group: &str, artifact: &str, version: &str) -> Vec<u8> {
    serde_json::to_vec_pretty(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {
            "type": "application",
            "group": group,
            "name": artifact,
            "version": version,
            "purl": format!("pkg:maven/{group}/{artifact}@{version}?type=jar"),
        }},
        "components": [{"type": "library", "name": "spring-core", "version": "6.2.0"}],
    }))
    .unwrap()
}

/// An SPDX SBOM.
pub fn spdx() -> Vec<u8> {
    br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"jvm"}"#.to_vec()
}

/// A Spring Boot uber jar as the Maven and Gradle plugins build it: manifest first, loader classes,
/// the application and its stored nested jars, and the SBOM under META-INF/sbom/.
pub fn spring_boot_jar(sbom: Option<&[u8]>) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut manifest = String::from(
        "Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.launch.JarLauncher\r\n\
Start-Class: com.example.demo.DemoApplication\r\nSpring-Boot-Version: 3.3.0\r\n",
    );
    if sbom.is_some() {
        manifest.push_str("Sbom-Format: CycloneDX\r\nSbom-Location: META-INF/sbom/application.cdx.json\r\n");
    }
    manifest.push_str("\r\n");
    w.add_directory("META-INF/", deflated).unwrap();
    w.start_file("META-INF/MANIFEST.MF", deflated).unwrap();
    w.write_all(manifest.as_bytes()).unwrap();
    if let Some(sbom) = sbom {
        w.add_directory("META-INF/sbom/", deflated).unwrap();
        w.start_file("META-INF/sbom/application.cdx.json", deflated).unwrap();
        w.write_all(sbom).unwrap();
    }
    for i in 0..200 {
        w.start_file(format!("org/springframework/boot/loader/Class{i}.class"), deflated)
            .unwrap();
        w.write_all(&[0xCA, 0xFE, 0xBA, 0xBE]).unwrap();
    }
    // A nested library jar, stored as Spring Boot requires; big enough that range reads matter.
    w.start_file("BOOT-INF/lib/spring-core-6.2.0.jar", stored).unwrap();
    w.write_all(&vec![0x5a; 512 * 1024]).unwrap();
    w.finish().unwrap().into_inner()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Serves a file, honouring `Range` unless told not to.
pub struct RangeFile {
    pub bytes: Vec<u8>,
    pub ranges: bool,
    pub delay: Duration,
}

impl Respond for RangeFile {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let len = self.bytes.len();
        let range = request
            .headers
            .get("range")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("bytes="))
            .filter(|_| self.ranges);
        let template = match range {
            None => ResponseTemplate::new(200).set_body_bytes(self.bytes.clone()),
            Some(spec) => {
                let (start, end) = match spec.split_once('-').unwrap() {
                    ("", suffix) => (len.saturating_sub(suffix.parse().unwrap()), len - 1),
                    (start, "") => (start.parse().unwrap(), len - 1),
                    (start, end) => (start.parse().unwrap(), end.parse::<usize>().unwrap().min(len - 1)),
                };
                ResponseTemplate::new(206)
                    .insert_header("content-range", format!("bytes {start}-{end}/{len}").as_str())
                    .set_body_bytes(self.bytes[start..=end].to_vec())
            }
        };
        template
            .insert_header("last-modified", "Wed, 05 Jun 2024 10:00:00 GMT")
            .set_delay(self.delay)
    }
}

/// Publish `bytes` in the fake repository at `repo_path` (relative to `/maven2/`), with a `.sha256`.
pub async fn publish(server: &MockServer, repo_path: &str, bytes: Vec<u8>, ranges: bool, delay: Duration) {
    let sha = sha256_hex(&bytes);
    Mock::given(method("GET"))
        .and(path(format!("/maven2/{repo_path}")))
        .respond_with(RangeFile { bytes, ranges, delay })
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/maven2/{repo_path}.sha256")))
        .respond_with(ResponseTemplate::new(200).set_body_string(sha))
        .mount(server)
        .await;
}

/// A running server.
pub struct TestServer {
    /// Root URL (`http://127.0.0.1:<port>`).
    pub root: String,
    /// The resolver behind it.
    pub resolver: Resolver,
    /// The SBOM directory; deleted when the server is dropped.
    pub sbom_dir: tempfile::TempDir,
}

impl TestServer {
    /// The TEA API base URL.
    pub fn base(&self) -> String {
        format!("{}/v1.0.0", self.root)
    }

    /// A libtea-client `Service` bound to this server's `/v1.0.0` API.
    pub fn service(&self) -> Service {
        client(&self.root).service(&self.root, "1.0.0").unwrap()
    }
}

/// A client suited to a local server: plaintext HTTP to its origin only, no retries, no proxies.
pub fn client(root: &str) -> Client {
    Client::builder()
        .limits(
            Limits::default()
                .with_max_retries(0)
                .with_initial_backoff(Duration::from_millis(1))
                .with_request_timeout(Duration::from_secs(10))
                .with_download_timeout(Duration::from_secs(10)),
        )
        .destination_policy(DestinationPolicy::allow_origin(&Url::parse(root).unwrap()).unwrap())
        .ignore_env_proxies(true)
        .build()
        .unwrap()
}

/// Every item of a paged list, followed with `follow_pages` until the server reports the last page.
pub async fn all_pages<T, S, F, Fut>(params: ListParams<S>, mut fetch: F) -> Vec<T>
where
    T: Send + 'static,
    S: Clone + Send + 'static,
    F: FnMut(ListParams<S>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Page<T>, ClientError>> + Send + 'static,
{
    let pages: Vec<_> = follow_pages(params, PageFollowLimits::default(), move |p| Box::pin(fetch(p)))
        .try_collect()
        .await
        .unwrap();
    assert_eq!(
        pages.last().and_then(|p| p.stop.clone()),
        Some(PageFollowStop::Exhausted)
    );
    pages.into_iter().flat_map(|p| p.page.results).collect()
}

/// The HTTP status and TEA error code of a failed API call (`ClientError::Api`).
pub fn api_error(err: &ClientError) -> Option<(u16, Option<TeaErrorCode>)> {
    match err {
        ClientError::Api { status, tea_error, .. } => {
            Some((*status, tea_error.as_deref().map(TeaErrorCode::from_wire)))
        }
        _ => None,
    }
}

/// Publish `maven-metadata.xml` for `group:artifact`, listing `versions`.
pub async fn publish_metadata(server: &MockServer, group: &str, artifact: &str, versions: &[&str]) {
    let list = versions.join("</version><version>");
    let xml = format!(
        "<metadata><groupId>{group}</groupId><artifactId>{artifact}</artifactId>\
         <versioning><versions><version>{list}</version></versions></versioning></metadata>"
    );
    Mock::given(method("GET"))
        .and(path(format!(
            "/maven2/{}/{artifact}/maven-metadata.xml",
            group.replace('.', "/")
        )))
        .respond_with(ResponseTemplate::new(200).set_body_string(xml))
        .mount(server)
        .await;
}

/// Wait up to 10 s for `check` to hold.
pub async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Start a server over an in-memory store, reading Maven archives from `maven` (a mock server's
/// `/maven2/`) if given.
pub async fn start(maven: Option<&MockServer>, configure: impl FnOnce(&mut Settings)) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let mut settings = Settings {
        server_root_url: root.clone(),
        maven_repository_url: maven.map(|m| Url::parse(&format!("{}/maven2/", m.uri())).unwrap()),
        resolve_wait: Duration::from_secs(5),
        usage_flush: Duration::from_millis(100),
        // Never the real keyserver: a test that needs one serves its own.
        keyserver_url: Url::parse("http://127.0.0.1:9/").unwrap(),
        // Tests that scan point this at a stand-in.
        osv_scanner_path: None,
        ..Settings::default()
    };
    configure(&mut settings);
    let client = reqwest::Client::new();
    let repo = settings.maven_repository_url.clone().map(|url| {
        MavenRepository::new(url, client.clone(), settings.max_archive_bytes)
            .with_credential(settings.maven_credential.clone())
    });
    let sbom_dir = tempfile::tempdir().unwrap();
    let resolver = Resolver::new(Store::in_memory(sbom_dir.path()).unwrap(), repo, client, &settings);
    resolver.spawn_worker().await.unwrap();
    tokio::spawn(rusty_springboard::pages::maintain_forever(
        resolver.store().clone(),
        Duration::from_millis(100),
    ));
    let state = AppState::new(resolver.clone(), settings);
    tokio::spawn(app::serve(listener, app::router(state)));
    TestServer {
        root,
        resolver,
        sbom_dir,
    }
}
