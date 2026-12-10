//! Server-rendered pages for search engines, people and AI agents (pypi-tea: `routes/pages.py`,
//! `routes/seo.py`, `templates/`). Store reads only: a page never goes upstream.
//!
//! | Path | What |
//! |---|---|
//! | `/` (`/index.md`) | Home: coverage and how to query |
//! | `/packages` (`/packages.md`) | Releases with SBOMs, paged, `?format=CycloneDX\|SPDX` |
//! | `/package/{groupId}/{artifactId}/{version}` (`.md`, `.json`) | One release: its SBOMs, validation, signatures, vulnerabilities |
//! | `/release/{product release UUID}` (`.md`, `.json`) | The same, for a product that isn't a Maven artifact |
//! | `/llms.txt`, `/robots.txt` | For agents and crawlers |
//! | `/sitemap.xml`, `/sitemap-pages.xml`, `/sitemap-{n}.xml` | The sitemap, in stable shards of [`SHARD_SIZE`] pages |
//! | `/static/…` | CSS, font, images, script (embedded) |
//!
//! The Markdown and JSON twins say what the page says, so they carry `X-Robots-Tag: noindex` and a
//! canonical `Link` to the HTML page. Listing pages are range reads of the materialised `listing`
//! table; [`maintain_forever`] rebuilds it, and updates the sitemap, whenever stored content changes.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use minijinja::{AutoEscape, Environment, Value as JinjaValue};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Value, json};

use crate::app::AppState;
use crate::models::{ComponentRecord, ReleaseRecord, Seconds};
use crate::osv::{Finding, StoredScan};
use crate::purl::MavenCoordinates;
use crate::signatures::SignatureStatus;
use crate::store::{Store, now};
use crate::{TEA_VERSION, osv};

/// Releases per listing page.
pub const PAGE_SIZE: u64 = 50;
/// Pages per sitemap shard.
pub const SHARD_SIZE: u64 = 10_000;

const PAGE_CACHE: &str = "public, max-age=3600, s-maxage=86400, stale-while-revalidate=86400, stale-if-error=604800";
const LIST_CACHE: &str = "public, max-age=300, s-maxage=900, stale-while-revalidate=3600, stale-if-error=86400";
const HOME_CACHE: &str = "public, max-age=300, s-maxage=300, stale-if-error=86400";
const NOT_FOUND_CACHE: &str = "public, max-age=600, s-maxage=3600";
const SITEMAP_CACHE: &str = "public, max-age=3600, s-maxage=3600, stale-if-error=86400";
const STATIC_CACHE: &str = "public, max-age=86400, s-maxage=604800, stale-if-error=604800";
const SITEMAP_NS: &str = "http://www.sitemaps.org/schemas/sitemap/0.9";
const INSIGHTS_URL: &str = "https://insights.sbomify.com";
/// The advisory schemes sbomify Insights publishes a page for under the id itself.
const INSIGHTS_PREFIXES: [&str; 9] = [
    "CVE-",
    "GHSA-",
    "PYSEC-",
    "RUSTSEC-",
    "GO-",
    "MAL-",
    "OSV-",
    "SUSE-",
    "openSUSE-",
];
const SEVERITIES: [&str; 6] = ["critical", "high", "medium", "low", "none", "unknown"];
/// Kept off-limits to crawlers: the API is for TEA clients, and an unknown PURL there costs a
/// repository round trip.
const DISALLOW: [&str; 9] = [
    "/artifact/",
    "/component",
    "/discovery",
    "/product",
    "/signature",
    "/vulnerabilities",
    "/stats",
    "/.well-known/",
    "/v1.0.0",
];

// --- templates ---

/// Third-party text as one line of inert Markdown: no markup, links or HTML.
fn md(value: &str, limit: Option<usize>) -> String {
    let text: String = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = match limit {
        Some(limit) if limit > 0 && text.chars().count() > limit => {
            let cut: String = text.chars().take(limit - 1).collect();
            format!("{}…", cut.trim_end())
        }
        _ => text,
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\`*_[]<>|#".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

// Everything but what a URL needs, and never a space, bracket or parenthesis that would end a
// Markdown link early.
const MD_URL: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'(')
    .add(b')')
    .add(b'[')
    .add(b']')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'|')
    .add(b'\\')
    .add(b'^');

fn md_url(value: &str) -> String {
    utf8_percent_encode(value, MD_URL).to_string()
}

fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

macro_rules! template {
    ($env:ident, $name:literal) => {
        $env.add_template($name, include_str!(concat!("../assets/templates/", $name)))
            .expect(concat!("template ", $name, " parses"));
    };
}

fn env() -> &'static Environment<'static> {
    static ENV: OnceLock<Environment<'static>> = OnceLock::new();
    ENV.get_or_init(|| {
        let mut env = Environment::new();
        env.set_syntax(
            minijinja::syntax::SyntaxConfig::builder()
                .trim_blocks(true)
                .lstrip_blocks(true)
                .build()
                .expect("a valid syntax config"),
        );
        env.set_auto_escape_callback(|name| {
            if std::path::Path::new(name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("html"))
            {
                AutoEscape::Html
            } else {
                AutoEscape::None
            }
        });
        env.add_filter("md", |value: JinjaValue, limit: Option<usize>| {
            md(&value.as_str().map_or_else(|| value.to_string(), str::to_owned), limit)
        });
        env.add_filter("md_url", |value: String| md_url(&value));
        env.add_filter("thousands", |n: u64| thousands(n));
        template!(env, "base.html");
        template!(env, "_page_tools.html");
        template!(env, "404.html");
        template!(env, "_analytics.html");
        template!(env, "home.html");
        template!(env, "package.html");
        template!(env, "packages.html");
        template!(env, "package.md");
        template!(env, "packages.md");
        template!(env, "index.md");
        template!(env, "llms.txt");
        env
    })
}

fn render(state: &AppState, name: &str, ctx: &Value) -> Result<String, Response> {
    let mut ctx = ctx.clone();
    if let Value::Object(map) = &mut ctx {
        map.entry("app_version").or_insert(json!(env!("CARGO_PKG_VERSION")));
        map.entry("server_root_url")
            .or_insert(json!(state.settings.server_root_url));
        map.entry("tea_version").or_insert(json!(TEA_VERSION));
        // Browser analytics: off (no snippet at all) when the key is empty.
        map.entry("posthog_api_key")
            .or_insert(json!(state.settings.posthog_api_key));
        map.entry("posthog_host")
            .or_insert(json!(state.settings.posthog_host.as_str().trim_end_matches('/')));
        map.entry("posthog_ui_host")
            .or_insert(json!(state.settings.posthog_ui_host));
    }
    env()
        .get_template(name)
        .and_then(|t| t.render(JinjaValue::from(minijinja::value::Serde(&ctx))))
        .map_err(|e| {
            tracing::error!(template = name, error = %e, "rendering a page failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        })
}

fn with_headers(mut resp: Response, headers: &[(header::HeaderName, String)]) -> Response {
    for (name, value) in headers {
        if let Ok(v) = HeaderValue::from_str(value) {
            resp.headers_mut().insert(name.clone(), v);
        }
    }
    resp
}

fn html(body: String, cache: &str) -> Response {
    with_headers(
        ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response(),
        &[(header::CACHE_CONTROL, cache.to_owned())],
    )
}

/// Headers of a Markdown or JSON copy of a page: kept out of search, credited to the HTML page.
fn twin(body: impl IntoResponse, content_type: &str, canonical: &str, cache: &str) -> Response {
    with_headers(
        body.into_response(),
        &[
            (header::CONTENT_TYPE, content_type.to_owned()),
            (header::CACHE_CONTROL, cache.to_owned()),
            (header::HeaderName::from_static("x-robots-tag"), "noindex".to_owned()),
            (header::LINK, format!("<{canonical}>; rel=\"canonical\"")),
        ],
    )
}

fn markdown(body: String, canonical: &str, cache: &str) -> Response {
    twin(body, "text/markdown; charset=utf-8", canonical, cache)
}

fn not_found(state: &AppState, page: bool) -> Response {
    let resp = if page {
        match render(
            state,
            "404.html",
            &json!({"analytics_page": {"page_type": "not_found"}}),
        ) {
            Ok(body) => (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                body,
            )
                .into_response(),
            Err(resp) => return resp,
        }
    } else {
        (StatusCode::NOT_FOUND, "Not found\n").into_response()
    };
    with_headers(resp, &[(header::CACHE_CONTROL, NOT_FOUND_CACHE.to_owned())])
}

/// Queued but not stored yet (a backfill, a refresh): tell crawlers to come back.
fn pending(state: &AppState, page: bool) -> Response {
    let resp = if page {
        match render(
            state,
            "404.html",
            &json!({"status": 503, "pending": true, "analytics_page": {"page_type": "package_pending"}}),
        ) {
            Ok(body) => (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                body,
            )
                .into_response(),
            Err(resp) => return resp,
        }
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "Being indexed, retry later\n").into_response()
    };
    with_headers(
        resp,
        &[
            (header::RETRY_AFTER, "3600".to_owned()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    )
}

// --- page context ---

/// The page path of a release, `/package/<groupId>/<artifactId>/<version>`; `None` for a product
/// that isn't a Maven artifact.
#[must_use]
pub fn package_path(product_purl: &str, version: &str) -> Option<String> {
    let Ok(coords) = MavenCoordinates::parse(&format!("{product_purl}@{version}")) else {
        // A product that isn't a Maven artifact (an actuator target with its own PURL): by its
        // product release's UUID.
        return Some(format!(
            "/release/{}",
            crate::uuids::product_release(product_purl, version)
        ));
    };
    Some(format!(
        "/package/{}/{}/{}",
        coords.group,
        coords.artifact,
        utf8_percent_encode(version, MD_URL)
    ))
}

/// The vulnerability's page on sbomify Insights; OSV for a scheme Insights doesn't publish.
fn vulnerability_url(id: &str) -> (String, bool) {
    if INSIGHTS_PREFIXES.iter().any(|p| id.starts_with(p)) {
        // Insights paths spell a colon (SUSE-SU-2015:0803-1) as a hyphen.
        let path = utf8_percent_encode(&id.replace(':', "-"), MD_URL).to_string();
        (format!("{INSIGHTS_URL}/{path}/"), true)
    } else {
        (
            format!("https://osv.dev/vulnerability/{}", utf8_percent_encode(id, MD_URL)),
            false,
        )
    }
}

fn date(seconds: Seconds) -> Option<String> {
    jiff::Timestamp::from_second(seconds)
        .ok()
        .map(|t| t.strftime("%Y-%m-%d").to_string())
}

fn signature_json(component: &ComponentRecord) -> Value {
    let Some(record) = &component.signature else {
        return Value::Null;
    };
    let mut v = json!({
        "status": record.jar.name(),
        "pom": record.pom,
        "files": record.files,
        "trust": record.trust,
    });
    match &record.jar {
        SignatureStatus::Verified {
            fingerprint, user_ids, ..
        } => {
            v["fingerprint"] = json!(fingerprint);
            v["user_ids"] = json!(user_ids);
        }
        SignatureStatus::Failed { reason, fingerprint } => {
            v["reason"] = json!(reason);
            v["fingerprint"] = json!(fingerprint);
        }
        SignatureStatus::UnknownKey { issuer } => v["issuer"] = json!(issuer),
        SignatureStatus::Unchecked { reason } => v["reason"] = json!(reason),
        SignatureStatus::NotAvailable | SignatureStatus::Disabled => {}
    }
    v
}

/// Everything a package page (and its twins) shows. One function, so the HTML, Markdown and JSON
/// always say the same thing.
#[allow(clippy::too_many_lines)]
fn page_context(release: &ReleaseRecord, scans: &HashMap<String, StoredScan>, root: &str, canonical: &str) -> Value {
    let mut formats = std::collections::BTreeSet::new();
    let mut components = Vec::new();
    let mut all_sboms = Vec::new();
    let mut merged: Vec<(Finding, Vec<String>)> = Vec::new();
    let (mut total, mut scanned) = (0usize, 0usize);
    let mut scanned_at: Vec<Seconds> = Vec::new();
    let mut scanners = std::collections::BTreeSet::new();
    for c in release.components.iter().filter(|c| c.boms().next().is_some()) {
        let mut sboms = Vec::new();
        for s in c.boms() {
            let family = s.format.split('/').next().unwrap_or_default().to_owned();
            formats.insert(family.clone());
            total += 1;
            let scan = scans.get(&s.sha256);
            if let Some(scan) = scan {
                scanned += 1;
                scanned_at.push(scan.scanned_at);
                scanners.insert(scan.scanner.clone());
                for f in &scan.findings {
                    let at = merged.iter().position(|(m, _)| {
                        m.id == f.id && m.ecosystem == f.ecosystem && m.package == f.package && m.version == f.version
                    });
                    let i = at.unwrap_or_else(|| {
                        merged.push((f.clone(), Vec::new()));
                        merged.len() - 1
                    });
                    let entry = &mut merged[i];
                    if !entry.1.contains(&c.name) {
                        entry.1.push(c.name.clone());
                    }
                }
            }
            let download = format!("/artifact/{}/latest/download", s.uuid);
            let sbom = json!({
                "artifact_uuid": s.uuid,
                "path": s.path,
                "name": s.name(),
                "format": s.format,
                "format_family": family,
                "valid": s.valid,
                "validation_error": s.validation_error,
                "media_type": s.media_type,
                "sha256": s.sha256,
                "size": s.size,
                "download_url": download,
                "download_url_abs": format!("{root}{download}"),
                // None: not scanned yet. Otherwise how many known vulnerabilities it lists.
                "vulnerability_count": scan.filter(|s| s.error.is_none()).map(|s| s.findings.len()),
                "scan_error": scan.and_then(|s| s.error.clone()),
            });
            all_sboms.push(sbom.clone());
            sboms.push(sbom);
        }
        components.push(json!({
            "name": c.name,
            "purl": c.purl,
            "source": c.source,
            "url": c.url,
            "spring_boot_version": c.spring_boot_version,
            "release_date": c.release_date.and_then(date),
            "signature": signature_json(c),
            "sboms": sboms,
        }));
    }
    let mut findings: Vec<Finding> = merged.iter().map(|(f, _)| f.clone()).collect();
    osv::sort_findings(&mut findings);
    let vulnerabilities: Vec<Value> = findings
        .iter()
        .map(|f| {
            let names = merged
                .iter()
                .find(|(m, _)| m.id == f.id && m.package == f.package && m.version == f.version)
                .map(|(_, n)| n.clone())
                .unwrap_or_default();
            let (url, insights) = vulnerability_url(&f.id);
            let mut v = serde_json::to_value(f).unwrap_or(Value::Null);
            v["url"] = json!(url);
            v["insights"] = json!(insights);
            v["components"] = json!(names);
            v
        })
        .collect();
    let severity_counts: serde_json::Map<String, Value> = SEVERITIES
        .iter()
        .filter_map(|sev| {
            let n = findings.iter().filter(|f| f.severity == *sev).count();
            (n > 0).then(|| ((*sev).to_owned(), json!(n)))
        })
        .collect();
    let main = release
        .components
        .iter()
        .find(|c| c.url.is_some())
        .or_else(|| release.components.first());
    let sbom_count = all_sboms.len();
    json!({
        "name": release.product_name,
        "version": release.version,
        "purl": format!("{}@{}", release.product_purl, release.version),
        "spring_boot_version": release.components.iter().find_map(|c| c.spring_boot_version.clone()),
        "release_date": release.release_date().and_then(date),
        "repository_url": main.and_then(|c| c.url.clone()),
        "components": components,
        "all_sboms": all_sboms,
        "formats": formats.into_iter().collect::<Vec<_>>(),
        "sbom_count": sbom_count,
        "has_verified_signature": release.components.iter().any(|c| {
            c.signature.as_ref().is_some_and(|s| matches!(s.jar, SignatureStatus::Verified { .. }))
        }),
        "vulnerabilities": vulnerabilities,
        "vulnerability_scan": {
            "scanned_sboms": scanned,
            "total_sboms": total,
            "scanned_at": scanned_at.iter().min().copied().and_then(date),
            "scanner": (!scanners.is_empty()).then(|| scanners.into_iter().collect::<Vec<_>>().join(", ")),
            "severity_counts": severity_counts,
        },
        "canonical_url": canonical,
    })
}

// --- handlers ---

enum Twin {
    Html,
    Markdown,
    Json,
}

async fn package(
    State(state): State<AppState>,
    Path((group, artifact, version)): Path<(String, String, String)>,
) -> Response {
    let store = state.resolver.store().clone();
    let product = crate::purl::product_purl(&group, &artifact);
    // A Maven version may itself end in `.md` (unlikely, but possible): a stored release with the
    // full version wins over a twin.
    let (p, v) = (product.clone(), version.clone());
    let exact = store.call(move |s| s.release(&p, &v)).await;
    let (release, version, kind) = match exact {
        Ok(Some(r)) => (Some(r), version, Twin::Html),
        Ok(None) => {
            let (base, kind) = if let Some(b) = version.strip_suffix(".md") {
                (b.to_owned(), Twin::Markdown)
            } else if let Some(b) = version.strip_suffix(".json") {
                (b.to_owned(), Twin::Json)
            } else {
                (version.clone(), Twin::Html)
            };
            let (p, b) = (product.clone(), base.clone());
            match store.call(move |s| s.release(&p, &b)).await {
                Ok(r) => (r, base, kind),
                Err(e) => return crate::app::ApiError::from(e).into_response(),
            }
        }
        Err(e) => return crate::app::ApiError::from(e).into_response(),
    };
    let is_page = matches!(kind, Twin::Html);
    let Ok(coords) = MavenCoordinates::parse(&format!("{product}@{}", utf8_percent_encode(&version, MD_URL))) else {
        return not_found(&state, is_page);
    };
    let Some(release) = release.filter(|r| r.components.iter().any(|c| c.boms().next().is_some())) else {
        let key = coords.component_key();
        if store.call(move |s| s.is_queued(&key)).await.unwrap_or(false) {
            return pending(&state, is_page);
        }
        return not_found(&state, is_page);
    };
    render_release(&state, release, kind).await
}

/// A release's page, or one of its twins.
async fn render_release(state: &AppState, release: ReleaseRecord, kind: Twin) -> Response {
    let state = state.clone();
    let store = state.resolver.store().clone();
    let is_page = matches!(kind, Twin::Html);
    let root = state.settings.server_root_url.clone();
    let Some(path) = package_path(&release.product_purl, &release.version) else {
        return not_found(&state, is_page);
    };
    let canonical = format!("{root}{path}");
    let digests: Vec<String> = release
        .components
        .iter()
        .flat_map(|c| c.boms().map(|s| s.sha256.clone()))
        .collect();
    let scans = match store.call(move |s| s.osv_scans(&digests)).await {
        Ok(s) => s,
        Err(e) => return crate::app::ApiError::from(e).into_response(),
    };
    let mut ctx = page_context(&release, &scans, &root, &canonical);
    match kind {
        Twin::Markdown => match render(&state, "package.md", &ctx) {
            Ok(body) => markdown(body, &canonical, PAGE_CACHE),
            Err(resp) => resp,
        },
        Twin::Json => {
            for c in ctx["components"].as_array_mut().into_iter().flatten() {
                for s in c["sboms"].as_array_mut().into_iter().flatten() {
                    s["download_url"] = s["download_url_abs"].take();
                    s.as_object_mut().map(|o| o.remove("download_url_abs"));
                }
            }
            if let Some(o) = ctx.as_object_mut() {
                o.remove("all_sboms");
                o.insert("url".into(), json!(canonical));
                o.insert("markdown_url".into(), json!(format!("{canonical}.md")));
            }
            twin(axum::Json(ctx), "application/json", &canonical, PAGE_CACHE)
        }
        Twin::Html => {
            ctx["markdown_url"] = json!(format!("{path}.md"));
            ctx["json_url"] = json!(format!("{path}.json"));
            ctx["nav"] = json!("packages");
            ctx["analytics_page"] = json!({
                "page_type": "package",
                "package": release.product_purl,
                "version": release.version,
                "sbom_formats": ctx["formats"],
                "signed": ctx["has_verified_signature"],
            });
            match render(&state, "package.html", &ctx) {
                Ok(body) => html(body, PAGE_CACHE),
                Err(resp) => resp,
            }
        }
    }
}

fn listing_query(format: Option<&str>, page: u64) -> String {
    let mut parts = Vec::new();
    if let Some(f) = format {
        parts.push(format!("format={f}"));
    }
    if page > 1 {
        parts.push(format!("page={page}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

/// The context of one listing page, or `None` if there is no such page.
async fn listing(state: &AppState, params: &HashMap<String, String>) -> Result<Option<Value>, Response> {
    let page = match params.get("page") {
        None => 1,
        Some(p) => match p.parse::<u64>() {
            Ok(n) if n >= 1 => n,
            _ => return Ok(None),
        },
    };
    let format = params.get("format").cloned();
    let store = state.resolver.store().clone();
    let family = format.clone().unwrap_or_default();
    let f = family.clone();
    let (families, total) = store
        .call(move |s| Ok((s.listing_families()?, s.listing_count(&f)?)))
        .await
        .map_err(|e| crate::app::ApiError::from(e).into_response())?;
    if format
        .as_ref()
        .is_some_and(|f| !families.contains(f) && !["CycloneDX", "SPDX"].contains(&f.as_str()))
    {
        return Ok(None);
    }
    let total_pages = total.div_ceil(PAGE_SIZE).max(1);
    if page > total_pages {
        return Ok(None);
    }
    let first = (page - 1) * PAGE_SIZE + 1;
    let rows = store
        .call(move |s| s.listing_range(&family, first, first + PAGE_SIZE - 1))
        .await
        .map_err(|e| crate::app::ApiError::from(e).into_response())?;
    let packages: Vec<Value> = rows
        .iter()
        .filter_map(|r| {
            Some(json!({
                "name": r.name,
                "version": r.version,
                "formats": r.formats,
                "path": package_path(&r.product_purl, &r.version)?,
            }))
        })
        .collect();
    let root = &state.settings.server_root_url;
    let fmt = format.as_deref();
    Ok(Some(json!({
        "packages": packages,
        "total": total,
        "page": page,
        "total_pages": total_pages,
        "active_format": format,
        "canonical_url": format!("{root}/packages{}", listing_query(fmt, page)),
        "markdown_url": format!("/packages.md{}", listing_query(fmt, page)),
        "prev_query": (page > 1).then(|| listing_query(fmt, page - 1)),
        "next_query": (page < total_pages).then(|| listing_query(fmt, page + 1)),
        "nav": "packages",
        "analytics_page": {"page_type": "package_list", "filter_format": format.as_deref().unwrap_or("all"), "page": page},
    })))
}

async fn packages(State(state): State<AppState>, Query(params): Query<HashMap<String, String>>) -> Response {
    match listing(&state, &params).await {
        Ok(Some(ctx)) => match render(&state, "packages.html", &ctx) {
            Ok(body) => html(body, LIST_CACHE),
            Err(resp) => resp,
        },
        Ok(None) => not_found(&state, true),
        Err(resp) => resp,
    }
}

async fn packages_md(State(state): State<AppState>, Query(params): Query<HashMap<String, String>>) -> Response {
    match listing(&state, &params).await {
        Ok(Some(ctx)) => {
            let canonical = ctx["canonical_url"].as_str().unwrap_or_default().to_owned();
            match render(&state, "packages.md", &ctx) {
                Ok(body) => markdown(body, &canonical, LIST_CACHE),
                Err(resp) => resp,
            }
        }
        Ok(None) => not_found(&state, false),
        Err(resp) => resp,
    }
}

async fn coverage(state: &AppState) -> Result<Value, Response> {
    let (all, cdx, spdx) = state
        .resolver
        .store()
        .call(|s| {
            Ok((
                s.listing_count("")?,
                s.listing_count("CycloneDX")?,
                s.listing_count("SPDX")?,
            ))
        })
        .await
        .map_err(|e| crate::app::ApiError::from(e).into_response())?;
    Ok(json!({"releases": all, "cyclonedx": cdx, "spdx": spdx}))
}

async fn home(State(state): State<AppState>) -> Response {
    let mut ctx = match coverage(&state).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    ctx["nav"] = json!("home");
    ctx["analytics_page"] = json!({"page_type": "dashboard"});
    ctx["markdown_url"] = json!("/index.md");
    match render(&state, "home.html", &ctx) {
        Ok(body) => html(body, HOME_CACHE),
        Err(resp) => resp,
    }
}

async fn home_md(State(state): State<AppState>) -> Response {
    let ctx = match coverage(&state).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let canonical = format!("{}/", state.settings.server_root_url);
    match render(&state, "index.md", &ctx) {
        Ok(body) => markdown(body, &canonical, HOME_CACHE),
        Err(resp) => resp,
    }
}

async fn llms_txt(State(state): State<AppState>) -> Response {
    match render(&state, "llms.txt", &json!({})) {
        Ok(body) => with_headers(
            ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response(),
            &[(header::CACHE_CONTROL, HOME_CACHE.to_owned())],
        ),
        Err(resp) => resp,
    }
}

async fn robots_txt(State(state): State<AppState>) -> Response {
    let root = &state.settings.server_root_url;
    let mut lines = vec![
        "User-agent: *".to_owned(),
        "Allow: /$".to_owned(),
        "Allow: /package/".to_owned(),
        "Allow: /packages".to_owned(),
        "Allow: /release/".to_owned(),
    ];
    lines.extend(DISALLOW.iter().map(|p| format!("Disallow: {p}")));
    lines.extend([String::new(), format!("Sitemap: {root}/sitemap.xml"), String::new()]);
    with_headers(
        ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], lines.join("\n")).into_response(),
        &[(header::CACHE_CONTROL, HOME_CACHE.to_owned())],
    )
}

// --- sitemap ---

fn w3c(ts: Seconds) -> String {
    jiff::Timestamp::from_second(ts)
        .map(|t| t.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string())
        .unwrap_or_default()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    value.split(',').any(|part| {
        let mut it = part.split(';');
        let coding = it.next().unwrap_or_default().trim().to_ascii_lowercase();
        if coding != "gzip" && coding != "*" {
            return false;
        }
        it.find_map(|p| {
            p.trim()
                .strip_prefix("q=")
                .map(|q| q.parse::<f32>().unwrap_or(0.0) > 0.0)
        })
        .unwrap_or(true)
    })
}

fn xml(headers: &HeaderMap, body: String) -> Response {
    use std::io::Write as _;
    let mut resp_headers = vec![
        (header::CONTENT_TYPE, "application/xml".to_owned()),
        (header::CACHE_CONTROL, SITEMAP_CACHE.to_owned()),
        (header::VARY, "Accept-Encoding".to_owned()),
    ];
    if accepts_gzip(headers) {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        if gz.write_all(body.as_bytes()).is_ok()
            && let Ok(bytes) = gz.finish()
        {
            resp_headers.push((header::CONTENT_ENCODING, "gzip".to_owned()));
            return with_headers(bytes.into_response(), &resp_headers);
        }
    }
    with_headers(body.into_response(), &resp_headers)
}

/// When the catalog started, for the `lastmod` of the home and listing pages while it is empty.
fn started() -> Seconds {
    static STARTED: OnceLock<Seconds> = OnceLock::new();
    *STARTED.get_or_init(now)
}

async fn sitemap_index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let shards = match state.resolver.store().call(Store::sitemap_shards).await {
        Ok(s) => s,
        Err(e) => return crate::app::ApiError::from(e).into_response(),
    };
    let root = &state.settings.server_root_url;
    // The home page and the listing show the catalog, so they change when any shard does.
    let newest = shards.iter().map(|(_, m)| *m).max().unwrap_or_else(started);
    let mut body = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<sitemapindex xmlns=\"{SITEMAP_NS}\">\n");
    let entry = |loc: &str, lastmod: Seconds| {
        format!(
            "<sitemap><loc>{}</loc><lastmod>{}</lastmod></sitemap>\n",
            xml_escape(loc),
            w3c(lastmod)
        )
    };
    body.push_str(&entry(&format!("{root}/sitemap-pages.xml"), newest));
    for (shard, lastmod) in shards {
        body.push_str(&entry(&format!("{root}/sitemap-{shard}.xml"), lastmod));
    }
    body.push_str("</sitemapindex>");
    xml(&headers, body)
}

async fn sitemap_file(State(state): State<AppState>, Path(file): Path<String>, headers: HeaderMap) -> Response {
    let root = state.settings.server_root_url.clone();
    let Some(name) = file.strip_suffix(".xml") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut body = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"{SITEMAP_NS}\">\n");
    let url = |loc: &str, lastmod: Seconds| {
        format!(
            "<url><loc>{}</loc><lastmod>{}</lastmod></url>\n",
            xml_escape(loc),
            w3c(lastmod)
        )
    };
    let store = state.resolver.store().clone();
    if name == "pages" {
        let shards = match store.call(Store::sitemap_shards).await {
            Ok(s) => s,
            Err(e) => return crate::app::ApiError::from(e).into_response(),
        };
        let newest = shards.iter().map(|(_, m)| *m).max().unwrap_or_else(started);
        body.push_str(&url(&format!("{root}/"), newest));
        body.push_str(&url(&format!("{root}/packages"), newest));
    } else {
        let Ok(shard) = name.parse::<i64>() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let rows = match store.call(move |s| s.sitemap_shard(shard)).await {
            Ok(r) => r,
            Err(e) => return crate::app::ApiError::from(e).into_response(),
        };
        if rows.is_empty() {
            return StatusCode::NOT_FOUND.into_response();
        }
        for (product, version, lastmod) in rows {
            if let Some(path) = package_path(&product, &version) {
                body.push_str(&url(&format!("{root}{path}"), lastmod));
            }
        }
    }
    body.push_str("</urlset>");
    xml(&headers, body)
}

// --- static assets ---

async fn static_asset(Path(path): Path<String>) -> Response {
    let (body, content_type): (&'static [u8], &str) = match path.as_str() {
        "css/site.css" => (
            include_bytes!("../assets/static/css/site.css"),
            "text/css; charset=utf-8",
        ),
        "fonts/figtree-latin.woff2" => (
            include_bytes!("../assets/static/fonts/figtree-latin.woff2"),
            "font/woff2",
        ),
        "img/logo.svg" => (include_bytes!("../assets/static/img/logo.svg"), "image/svg+xml"),
        "img/favicon-32x32.png" => (include_bytes!("../assets/static/img/favicon-32x32.png"), "image/png"),
        "img/apple-touch-icon.png" => (include_bytes!("../assets/static/img/apple-touch-icon.png"), "image/png"),
        "vendor/chart.umd.min.js" => (
            include_bytes!("../assets/static/vendor/chart.umd.min.js"),
            "text/javascript; charset=utf-8",
        ),
        "vendor/chartjs-adapter-date-fns.bundle.min.js" => (
            include_bytes!("../assets/static/vendor/chartjs-adapter-date-fns.bundle.min.js"),
            "text/javascript; charset=utf-8",
        ),
        "js/page-tools.js" => (
            include_bytes!("../assets/static/js/page-tools.js"),
            "text/javascript; charset=utf-8",
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    with_headers(
        body.into_response(),
        &[
            (header::CONTENT_TYPE, content_type.to_owned()),
            (header::CACHE_CONTROL, STATIC_CACHE.to_owned()),
        ],
    )
}

/// The page of a release whose product isn't a Maven artifact: `/release/<product release UUID>`, and
/// its `.md` and `.json` twins.
async fn release_page(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let (id, kind) = if let Some(b) = id.strip_suffix(".md") {
        (b.to_owned(), Twin::Markdown)
    } else if let Some(b) = id.strip_suffix(".json") {
        (b.to_owned(), Twin::Json)
    } else {
        (id, Twin::Html)
    };
    let is_page = matches!(kind, Twin::Html);
    let Ok(uuid) = uuid::Uuid::parse_str(&id) else {
        return not_found(&state, is_page);
    };
    let found = state
        .resolver
        .store()
        .call(move |s| {
            let Some(entity) = s
                .entity(&uuid)?
                .filter(|e| e.kind == crate::models::EntityKind::ProductRelease)
            else {
                return Ok(None);
            };
            let Some(version) = entity.version else {
                return Ok(None);
            };
            s.release(&entity.product_purl, &version)
        })
        .await;
    match found {
        Ok(Some(release)) if release.components.iter().any(|c| c.boms().next().is_some()) => {
            // A Maven release's canonical page is under /package.
            if MavenCoordinates::parse(&release.product_purl).is_ok()
                && let Some(path) = package_path(&release.product_purl, &release.version)
            {
                let suffix = match kind {
                    Twin::Html => "",
                    Twin::Markdown => ".md",
                    Twin::Json => ".json",
                };
                return with_headers(
                    (
                        StatusCode::MOVED_PERMANENTLY,
                        [(header::LOCATION, format!("{path}{suffix}"))],
                    )
                        .into_response(),
                    &[(header::CACHE_CONTROL, PAGE_CACHE.to_owned())],
                );
            }
            render_release(&state, release, kind).await
        }
        Ok(_) => not_found(&state, is_page),
        Err(e) => crate::app::ApiError::from(e).into_response(),
    }
}

/// The page routes, to merge into the main router.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(home))
        .route("/index.md", get(home_md))
        .route("/llms.txt", get(llms_txt))
        .route("/robots.txt", get(robots_txt))
        .route("/packages", get(packages))
        .route("/packages.md", get(packages_md))
        .route("/package/{group}/{artifact}/{version}", get(package))
        .route("/release/{id}", get(release_page))
        .route("/sitemap.xml", get(sitemap_index))
        .route("/sitemap-{file}", get(sitemap_file))
        .route("/static/{*path}", get(static_asset))
}

// --- upkeep ---

/// Rebuild the listing and update the sitemap now.
pub async fn refresh(store: &Store) -> Result<(), crate::store::StoreError> {
    let (listed, (added, changed, removed)) = store
        .call(|s| Ok((s.rebuild_listing()?, s.update_sitemap(now(), SHARD_SIZE)?)))
        .await?;
    tracing::debug!(listed, added, changed, removed, "pages refreshed");
    Ok(())
}

/// Keep the listing and sitemap up to date: whenever stored content changes, at most every
/// `interval`.
pub async fn maintain_forever(store: Store, interval: Duration) {
    let mut built = 0;
    let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(100)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let changes = store.changes();
        if changes == built {
            continue;
        }
        match refresh(&store).await {
            Ok(()) => built = changes,
            Err(e) => tracing::warn!(error = %e, "refreshing the listing and sitemap failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_is_inert() {
        assert_eq!(md("a *b* [c](d) <e>\n  f", None), "a \\*b\\* \\[c\\](d) \\<e\\> f");
        assert_eq!(md("abcdef", Some(4)), "abc…");
        assert_eq!(md_url("https://x/a b(c)"), "https://x/a%20b%28c%29");
    }

    #[test]
    fn numbers_and_paths() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(
            package_path("pkg:maven/org.example/demo", "1.0.0").as_deref(),
            Some("/package/org.example/demo/1.0.0")
        );
        assert_eq!(
            package_path("pkg:generic/thing", "1"),
            Some(format!(
                "/release/{}",
                crate::uuids::product_release("pkg:generic/thing", "1")
            ))
        );
        assert_eq!(
            vulnerability_url("CVE-2022-1471"),
            ("https://insights.sbomify.com/CVE-2022-1471/".to_owned(), true)
        );
        assert!(!vulnerability_url("DSA-1-1").1);
    }

    #[test]
    fn gzip_negotiation() {
        let h = |v: &str| {
            let mut m = HeaderMap::new();
            m.insert(header::ACCEPT_ENCODING, HeaderValue::from_str(v).unwrap());
            m
        };
        assert!(accepts_gzip(&h("gzip, deflate")));
        assert!(accepts_gzip(&h("br;q=1, *;q=0.5")));
        assert!(!accepts_gzip(&h("gzip;q=0")));
        assert!(!accepts_gzip(&h("br")));
        assert!(!accepts_gzip(&HeaderMap::new()));
    }

    #[test]
    fn every_template_parses() {
        for name in [
            "base.html",
            "_page_tools.html",
            "_analytics.html",
            "404.html",
            "home.html",
            "package.html",
            "packages.html",
            "package.md",
            "packages.md",
            "index.md",
            "llms.txt",
        ] {
            env().get_template(name).unwrap();
        }
    }
}
