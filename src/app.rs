//! The HTTP API: TEA 1.0.0 at `/v1.0.0` and at the root, `/.well-known/tea` and `/healthz`.
//!
//! Every handler answers from the store, except a PURL lookup of an archive that isn't stored yet,
//! which goes through the [`Resolver`].

use std::collections::HashMap;
use std::sync::Arc;

use std::io::Read as _;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use libtea_core::discovery::WellKnownEndpoint;
use libtea_core::enums::{IdentifierType, TeaErrorCode as ErrorType};
use libtea_core::{ApiVersion, Collection, Page, TeaErrorBody, Tei, WellKnownDocument};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::config::Settings;
use crate::models::{ComponentRecord, EntityKind, ReleaseRecord, SbomRecord};
use crate::purl::{self, MavenCoordinates, PurlError};
use crate::resolver::{LookupError, Resolver};
use crate::store::{Store, StoreError};
use crate::{TEA_VERSION, tea, uuids};

/// Shared state of the handlers.
#[derive(Clone)]
pub struct AppState {
    /// Resolver, and through it the store.
    pub resolver: Resolver,
    /// Settings.
    pub settings: Arc<Settings>,
    /// Usage counted in memory, flushed to the store periodically.
    pub usage: Arc<crate::stats::Usage>,
    /// Cached `/stats` responses.
    pub stats_cache: Arc<crate::stats::Cache>,
}

impl AppState {
    /// The state of a server over `resolver`. Starts flushing usage counters every
    /// `settings.usage_flush`; call it inside the Tokio runtime.
    #[must_use]
    pub fn new(resolver: Resolver, settings: Settings) -> Self {
        let usage = Arc::new(crate::stats::Usage::default());
        tokio::spawn(crate::errors::component(
            "usage",
            usage
                .clone()
                .flush_forever(resolver.store().clone(), settings.usage_flush),
        ));
        Self {
            stats_cache: Arc::new(crate::stats::Cache::new(settings.stats_cache)),
            resolver,
            settings: Arc::new(settings),
            usage,
        }
    }
}

/// The full router.
pub fn router(state: AppState) -> Router {
    let timeout = state.settings.request_timeout;
    let api = api_routes()
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::stats::count_endpoint,
        ))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), track_api_call));
    Router::new()
        .route("/.well-known/tea", get(well_known))
        .route("/healthz", get(healthz))
        .route("/signature", get(signature))
        .route("/vulnerabilities", get(vulnerabilities))
        .nest(&format!("/v{TEA_VERSION}"), api.clone())
        .merge(api)
        .merge(crate::pages::routes())
        .merge(crate::stats::routes())
        .with_state(state)
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            timeout,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        // Each request gets its own Sentry hub and, when traced, a transaction named by its route.
        .layer(sentry::integrations::tower::SentryHttpLayer::new().enable_transaction())
        .layer(sentry::integrations::tower::NewSentryLayer::<axum::extract::Request>::new_from_top())
}

fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/discovery", get(discovery))
        .route("/products", get(query_products))
        .route("/product/{uuid}", get(get_product))
        .route("/product/{uuid}/releases", get(list_product_releases))
        .route("/product/{uuid}/cle", get(cle::<0>))
        .route("/productReleases", get(query_product_releases))
        .route("/productRelease/{uuid}", get(get_product_release))
        .route(
            "/productRelease/{uuid}/collection/latest",
            get(product_collection_latest),
        )
        .route("/productRelease/{uuid}/collections", get(product_collections))
        .route(
            "/productRelease/{uuid}/collection/{version}",
            get(product_collection_version),
        )
        .route("/productRelease/{uuid}/cle", get(cle::<1>))
        .route("/components", get(query_components))
        .route("/component/{uuid}", get(get_component))
        .route("/component/{uuid}/releases", get(list_component_releases))
        .route("/component/{uuid}/cle", get(cle::<2>))
        .route("/componentReleases", get(query_component_releases))
        .route("/componentRelease/{uuid}", get(get_component_release))
        .route(
            "/componentRelease/{uuid}/collection/latest",
            get(component_collection_latest),
        )
        .route("/componentRelease/{uuid}/collections", get(component_collections))
        .route(
            "/componentRelease/{uuid}/collection/{version}",
            get(component_collection_version),
        )
        .route("/componentRelease/{uuid}/cle", get(cle::<3>))
        .route("/artifact/{uuid}/latest", get(artifact_latest))
        .route("/artifact/{uuid}/latest/download", get(download_latest))
        .route("/artifact/{uuid}/latest/signature/download", get(signature_latest))
        .route("/artifact/{uuid}/{version}", get(artifact_version))
        .route("/artifact/{uuid}/{version}/download", get(download_version))
        .route("/artifact/{uuid}/{version}/signature/download", get(signature_version))
}

// --- errors ---

/// An error answer.
#[derive(Debug)]
pub enum ApiError {
    /// `404` with a TEA error type.
    NotFound(ErrorType),
    /// `400`.
    Invalid(ErrorType, String),
    /// `406 NO_ACCEPTABLE_FORMAT`.
    NotAcceptable(String),
    /// `503` with `Retry-After`.
    Unavailable(String),
    /// `500`.
    Internal(String),
}

impl ApiError {
    fn unknown() -> Self {
        Self::NotFound(ErrorType::ObjectUnknown)
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(ErrorType::InvalidRequest, message.into())
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<LookupError> for ApiError {
    fn from(e: LookupError) -> Self {
        match e {
            LookupError::Store(e) => e.into(),
            other => Self::Unavailable(other.to_string()),
        }
    }
}

fn error_body(status: StatusCode, error: ErrorType, message: Option<String>) -> Response {
    let mut body = TeaErrorBody::new(error);
    body.message = message;
    (status, axum::Json(body)).into_response()
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::NotFound(error) => error_body(StatusCode::NOT_FOUND, error, None),
            Self::Invalid(error, message) => error_body(StatusCode::BAD_REQUEST, error, Some(message)),
            Self::NotAcceptable(message) => {
                error_body(StatusCode::NOT_ACCEPTABLE, ErrorType::NoAcceptableFormat, Some(message))
            }
            Self::Unavailable(message) => {
                let mut resp = (StatusCode::SERVICE_UNAVAILABLE, message).into_response();
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                resp
            }
            Self::Internal(message) => {
                tracing::error!(%message, "internal error");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
            }
        }
    }
}

type ApiResult<T = Response> = Result<T, ApiError>;

#[allow(clippy::unnecessary_wraps)] // so handlers can end in `json(..)`
fn json<T: Serialize>(value: &T) -> ApiResult {
    Ok(axum::Json(value).into_response())
}

// --- query parameters ---

type Params = Query<HashMap<String, String>>;

const DEFAULT_PAGE_SIZE: usize = 25;
const MAX_PAGE_SIZE: usize = 100;
const MAX_PARAM_LEN: usize = 4096;

struct ListParams {
    page_size: usize,
    page_token: Option<String>,
    sort_field: String,
    desc: bool,
    id: Option<(IdentifierType, String)>,
}

impl ListParams {
    /// Parse and validate the list parameters; `sort_fields[0]` is the default sort field.
    fn parse(params: &HashMap<String, String>, sort_fields: &[&str], searchable: bool) -> ApiResult<Self> {
        if params.values().any(|v| v.len() > MAX_PARAM_LEN) {
            return Err(ApiError::invalid("parameter too long"));
        }
        let page_size = match params.get("pageSize") {
            None => DEFAULT_PAGE_SIZE,
            Some(v) => v
                .parse()
                .ok()
                .filter(|n| (1..=MAX_PAGE_SIZE).contains(n))
                .ok_or_else(|| ApiError::invalid(format!("pageSize must be 1 to {MAX_PAGE_SIZE}")))?,
        };
        let sort_field = params.get("sortField").map_or(sort_fields[0], String::as_str);
        if !sort_fields.contains(&sort_field) {
            return Err(ApiError::invalid(format!(
                "sortField must be one of {}",
                sort_fields.join(", ")
            )));
        }
        let desc = match params.get("sortOrder").map(String::as_str) {
            None | Some("asc") => false,
            Some("desc") => true,
            Some(_) => return Err(ApiError::invalid("sortOrder must be asc or desc")),
        };
        let id = match (params.get("idType"), params.get("idValue")) {
            (Some(t), Some(v)) if searchable && !v.is_empty() => {
                let id_type = IdentifierType::from_wire(t);
                if matches!(id_type, IdentifierType::Other(_)) {
                    return Err(ApiError::invalid(
                        "idType must be CPE, TEI, PURL or COMPLIANCE_DOCUMENT",
                    ));
                }
                Some((id_type, v.clone()))
            }
            _ => None,
        };
        Ok(Self {
            page_size,
            page_token: params.get("pageToken").cloned(),
            sort_field: sort_field.to_owned(),
            desc,
            id,
        })
    }

    /// What a page token is bound to: the path and every parameter that selects or orders results.
    fn state(&self, uri: &Uri) -> Value {
        json!([
            uri.path(),
            self.id.as_ref().map(|(t, v)| format!("{t}:{v}")),
            self.sort_field,
            self.desc
        ])
    }
}

// --- pagination ---
//
// A pageToken is the cursor where the next page starts plus the query that produced it. Tokens are not
// signed: everything served is public, so a forged cursor only selects another page of it.

fn bad_token(message: &str) -> ApiError {
    ApiError::Invalid(ErrorType::InvalidPageToken, message.to_owned())
}

fn cursor(token: Option<&str>, state: &Value) -> ApiResult<Option<Value>> {
    let Some(token) = token else {
        return Ok(None);
    };
    let data: Value = URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| bad_token("pageToken is not valid"))?;
    if data.get("q") != Some(state) {
        return Err(bad_token("pageToken belongs to a different query"));
    }
    data.get("c")
        .cloned()
        .map(Some)
        .ok_or_else(|| bad_token("pageToken is not valid"))
}

fn page<T: Serialize>(results: Vec<T>, state: &Value, next: Option<Value>) -> ApiResult {
    let next_page_token = next.map(|c| URL_SAFE_NO_PAD.encode(json!({"q": state, "c": c}).to_string()));
    json(&Page::new(results, next_page_token.is_some(), next_page_token))
}

/// One page of a list held in memory; the cursor is an offset.
fn window<T: Serialize>(mut items: Vec<T>, params: &ListParams, state: &Value) -> ApiResult {
    let offset = match cursor(params.page_token.as_deref(), state)? {
        None => 0,
        Some(c) => c
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| bad_token("pageToken is not valid"))?,
    };
    let end = offset.saturating_add(params.page_size).min(items.len());
    let next = (end < items.len()).then(|| json!(end));
    let results: Vec<T> = items.drain(offset.min(end)..end).collect();
    page(results, state, next)
}

/// A `(name, uuid)` keyset cursor.
fn name_cursor(params: &ListParams, state: &Value) -> ApiResult<Option<(String, String)>> {
    cursor(params.page_token.as_deref(), state)?
        .map(|c| serde_json::from_value(c).map_err(|_| bad_token("pageToken is not valid")))
        .transpose()
}

/// A position keyset cursor.
fn pos_cursor(params: &ListParams, state: &Value) -> ApiResult<Option<i64>> {
    cursor(params.page_token.as_deref(), state)?
        .map(|c| c.as_i64().ok_or_else(|| bad_token("pageToken is not valid")))
        .transpose()
}

fn catalog_sort(params: &ListParams) -> ApiResult<()> {
    if params.sort_field == "createdDate" {
        Ok(())
    } else {
        // The catalog is kept in createdDate order only.
        Err(ApiError::invalid(format!(
            "sortField={} is supported within one product or one search, not across the catalog",
            params.sort_field
        )))
    }
}

const RELEASE_SORT_FIELDS: &[&str] = &["createdDate", "releaseDate", "version"];

// --- lookups ---

/// The release a versioned PURL names, and the components it selects: the one archive a `classifier`
/// or `type` qualifier names, otherwise all of them. `None` when there is no such release.
async fn resolve_purl(state: &AppState, value: &str) -> ApiResult<Option<(ReleaseRecord, Vec<ComponentRecord>)>> {
    let result = resolve_purl_uncounted(state, value).await;
    if let Some(a) = state.resolver.analytics() {
        lookup_event(a, value, &result);
    }
    let found = result?;
    state.usage.query(
        value,
        found
            .as_ref()
            .map(|(_, components)| components.iter().any(|c| !c.sboms.is_empty())),
    );
    Ok(found)
}

/// `sbom_lookup`, or `sbom_lookup_failed` with why.
fn lookup_event(
    a: &crate::analytics::Analytics,
    purl: &str,
    result: &ApiResult<Option<(ReleaseRecord, Vec<ComponentRecord>)>>,
) {
    let coords = MavenCoordinates::parse(purl).ok();
    let package = purl::unversioned(purl).to_owned();
    let version = purl::version_of(purl);
    let reason = match result {
        Ok(Some((_, components))) => {
            let sboms: Vec<&SbomRecord> = components.iter().flat_map(|c| c.sboms.iter()).collect();
            let mut formats: Vec<&str> = sboms
                .iter()
                .map(|s| s.format.split('/').next().unwrap_or_default())
                .collect();
            formats.sort_unstable();
            formats.dedup();
            a.capture(
                "sbom_lookup",
                json!({
                    "package": package,
                    "version": version,
                    "classifier": coords.as_ref().and_then(|c| c.classifier.clone()),
                    "type": coords.as_ref().map(|c| c.packaging.clone()),
                    "has_sbom": !sboms.is_empty(),
                    "component_count": components.len(),
                    "sbom_count": sboms.len(),
                    "sbom_formats": formats,
                    "has_invalid_sbom": sboms.iter().any(|s| s.valid == Some(false)),
                    "signed": components.iter().any(|c| c.signature.as_ref().is_some_and(|s| {
                        matches!(s.jar, crate::signatures::SignatureStatus::Verified { .. })
                    })),
                }),
            );
            return;
        }
        Ok(None) if version.is_none() => "unversioned",
        Ok(None) if !purl.starts_with("pkg:") => "invalid_purl",
        Ok(None) => "not_found",
        Err(ApiError::Unavailable(m)) if m.contains("too many") => "overloaded",
        Err(ApiError::Unavailable(m)) if m.contains("being resolved") => "pending",
        Err(ApiError::Unavailable(_)) => "upstream_error",
        Err(_) => "error",
    };
    a.capture(
        "sbom_lookup_failed",
        json!({"reason": reason, "package": package, "version": version}),
    );
}

async fn resolve_purl_uncounted(
    state: &AppState,
    value: &str,
) -> ApiResult<Option<(ReleaseRecord, Vec<ComponentRecord>)>> {
    match MavenCoordinates::parse(value) {
        Ok(coords) => {
            let Some(release) = state.resolver.release(&coords).await? else {
                return Ok(None);
            };
            let components: Vec<ComponentRecord> = if coords.is_main_archive() {
                release.components.clone()
            } else {
                let key = coords.component_key();
                release.components.iter().filter(|c| c.key == key).cloned().collect()
            };
            Ok(Some((release, components)))
        }
        // Not Maven: only what an actuator reported.
        Err(PurlError::UnsupportedType(_)) => {
            let Some(version) = purl::version_of(value) else {
                return Ok(None);
            };
            let product = purl::unversioned(value).to_owned();
            let release = state
                .resolver
                .store()
                .call(move |s| s.release(&product, &version))
                .await?;
            Ok(release.map(|r| {
                let components = r.components.clone();
                (r, components)
            }))
        }
        Err(_) => Ok(None),
    }
}

async fn search(state: &AppState, params: &ListParams) -> ApiResult<Option<(ReleaseRecord, Vec<ComponentRecord>)>> {
    match &params.id {
        Some((IdentifierType::Purl, value)) => resolve_purl(state, value).await,
        _ => Ok(None),
    }
}

fn parse_uuid(uuid: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(uuid).map_err(|_| ApiError::unknown())
}

/// The release an entity of `kind` belongs to, and its component key.
async fn entity_release(state: &AppState, uuid: &str, kind: EntityKind) -> ApiResult<(ReleaseRecord, Option<String>)> {
    let uuid = parse_uuid(uuid)?;
    let found = state
        .resolver
        .store()
        .call(move |s| {
            let Some(entity) = s.entity(&uuid)?.filter(|e| e.kind == kind) else {
                return Ok(None);
            };
            let Some(version) = entity.version else {
                return Ok(None);
            };
            Ok(s.release(&entity.product_purl, &version)?
                .map(|r| (r, entity.component_key)))
        })
        .await?;
    found.ok_or_else(ApiError::unknown)
}

async fn product_release_of(state: &AppState, uuid: &str) -> ApiResult<ReleaseRecord> {
    Ok(entity_release(state, uuid, EntityKind::ProductRelease).await?.0)
}

async fn component_of(state: &AppState, uuid: &str, kind: EntityKind) -> ApiResult<ComponentRecord> {
    let (release, key) = entity_release(state, uuid, kind).await?;
    release
        .components
        .into_iter()
        .find(|c| Some(&c.key) == key.as_ref())
        .ok_or_else(ApiError::unknown)
}

// --- discovery and health ---

async fn well_known(State(state): State<AppState>) -> ApiResult {
    let version = ApiVersion::parse(TEA_VERSION).map_err(|e| ApiError::Internal(e.to_string()))?;
    let endpoint = WellKnownEndpoint::new(state.settings.server_root_url.clone(), vec![version])
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    json(&WellKnownDocument::new(vec![endpoint]).map_err(|e| ApiError::Internal(e.to_string()))?)
}

async fn healthz(State(state): State<AppState>) -> ApiResult {
    state.resolver.store().call(crate::store::Store::healthy).await?;
    Ok("ok".into_response())
}

/// Not TEA: the OpenPGP signature checks of the archives a versioned PURL names, like pypi-tea's
/// `/attestation`. `pending` until the check has run.
async fn signature(State(state): State<AppState>, Query(params): Params) -> ApiResult {
    let purl = params.get("purl").ok_or_else(|| ApiError::invalid("give a purl"))?;
    let Some((release, components)) = resolve_purl(&state, purl).await? else {
        return Err(ApiError::unknown());
    };
    let components: Vec<Value> = components
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "purl": c.purl,
                "url": c.url,
                "signature": c.signature.as_ref().map_or_else(
                    || json!({"status": if c.url.is_some() { "pending" } else { "not_available" }}),
                    |s| serde_json::to_value(s).unwrap_or(Value::Null),
                ),
            })
        })
        .collect();
    json(&json!({
        "product": release.product_purl,
        "version": release.version,
        "components": components,
        "note": "verified means the file was signed by the key with that fingerprint; it does not mean the key belongs to the project",
    }))
}

/// Not TEA: what osv-scanner found in the SBOMs of the release a versioned PURL names, per SBOM. An
/// SBOM not scanned yet says so (`scan: null`) rather than claiming there is nothing.
async fn vulnerabilities(State(state): State<AppState>, Query(params): Params) -> ApiResult {
    let purl = params.get("purl").ok_or_else(|| ApiError::invalid("give a purl"))?;
    let Some((release, components)) = resolve_purl(&state, purl).await? else {
        return Err(ApiError::unknown());
    };
    let digests: Vec<String> = components
        .iter()
        .flat_map(|c| c.sboms.iter().map(|s| s.sha256.clone()))
        .collect();
    let scans = state.resolver.store().call(move |s| s.osv_scans(&digests)).await?;
    let sboms: Vec<Value> = components
        .iter()
        .flat_map(|c| c.sboms.iter().map(move |s| (c, s)))
        .map(|(c, s)| {
            json!({
                "component": c.name,
                "artifact": s.uuid,
                "path": s.path,
                "sha256": s.sha256,
                "scan": scans.get(&s.sha256),
            })
        })
        .collect();
    let scanned = sboms.iter().filter(|s| !s["scan"].is_null()).count();
    json(&json!({
        "product": release.product_purl,
        "version": release.version,
        "scanned": scanned,
        "sboms": sboms,
    }))
}

async fn discovery(State(state): State<AppState>, Query(params): Params) -> ApiResult {
    let purl = match (params.get("tei"), params.get("purl")) {
        (Some(tei), None) => {
            let tei = Tei::parse(tei).map_err(|_| ApiError::invalid("not a valid TEI"))?;
            // Only purl TEIs name something this server can look up.
            let Some(purl) = tei.purl() else {
                if let Some(a) = state.resolver.analytics() {
                    a.capture(
                        "sbom_lookup_failed",
                        json!({"reason": "unsupported_tei", "source": "discovery"}),
                    );
                }
                return Err(ApiError::unknown());
            };
            purl.map_err(|_| ApiError::invalid("not a valid purl TEI"))?
                .as_str()
                .to_owned()
        }
        (None, Some(purl)) => purl.clone(),
        _ => return Err(ApiError::invalid("give exactly one of tei and purl")),
    };
    if purl.len() > MAX_PARAM_LEN {
        return Err(ApiError::invalid("parameter too long"));
    }
    let (release, _) = resolve_purl(&state, &purl).await?.ok_or_else(ApiError::unknown)?;
    json(&tea::discovery_info(&release, &state.settings.server_root_url))
}

// --- products ---

async fn query_products(State(state): State<AppState>, uri: Uri, Query(params): Params) -> ApiResult {
    let params = ListParams::parse(&params, &["name"], true)?;
    let page_state = params.state(&uri);
    if let Some((id_type, value)) = &params.id {
        let mut found = Vec::new();
        if let Some((release, _)) = search(&state, &params).await? {
            found.push(tea::product(&release.product_purl, &release.product_name));
        } else if *id_type == IdentifierType::Purl && purl::version_of(value).is_none() {
            // An unversioned PURL names the product itself.
            let product = MavenCoordinates::parse(value).map_or_else(|_| value.clone(), |c| c.product_purl());
            let p = product.clone();
            if let Some(name) = state.resolver.store().call(move |s| s.product_name(&p)).await? {
                found.push(tea::product(&product, &name));
            }
        }
        return window(found, &params, &page_state);
    }
    let after = name_cursor(&params, &page_state)?;
    let (limit, desc) = (params.page_size + 1, params.desc);
    let mut rows = state
        .resolver
        .store()
        .call(move |s| s.products_page(after.as_ref(), limit, desc))
        .await?;
    let more = rows.len() > params.page_size;
    rows.truncate(params.page_size);
    let next = more.then(|| {
        let (purl, name) = rows.last().expect("a full page is not empty");
        json!([name, uuids::product(purl).to_string()])
    });
    page(
        rows.iter().map(|(purl, name)| tea::product(purl, name)).collect(),
        &page_state,
        next,
    )
}

async fn get_product(State(state): State<AppState>, Path(uuid): Path<String>) -> ApiResult {
    let uuid = parse_uuid(&uuid)?;
    let product = state
        .resolver
        .store()
        .call(move |s| {
            let Some(entity) = s.entity(&uuid)?.filter(|e| e.kind == EntityKind::Product) else {
                return Ok(None);
            };
            Ok(s.product_name(&entity.product_purl)?
                .map(|name| (entity.product_purl, name)))
        })
        .await?
        .ok_or_else(ApiError::unknown)?;
    json(&tea::product(&product.0, &product.1))
}

fn sort_releases(releases: &mut [libtea_core::ProductRelease], field: &str, desc: bool) {
    releases.sort_by(|a, b| {
        let ord = match field {
            "version" => a.version.cmp(&b.version),
            // Undated releases sort after dated ones ascending, before them descending.
            // Every timestamp here is whole UTC seconds in one format, so text order is time order.
            "releaseDate" => match (&a.release_date, &b.release_date) {
                (Some(x), Some(y)) => x.as_str().cmp(y.as_str()),
                (x, y) => y.is_some().cmp(&x.is_some()),
            },
            _ => a.created_date.as_str().cmp(b.created_date.as_str()),
        };
        let ord = ord.then_with(|| a.uuid.as_tea_uuid().as_uuid().cmp(b.uuid.as_tea_uuid().as_uuid()));
        if desc { ord.reverse() } else { ord }
    });
}

async fn list_product_releases(
    State(state): State<AppState>,
    uri: Uri,
    Path(uuid): Path<String>,
    Query(params): Params,
) -> ApiResult {
    let params = ListParams::parse(&params, RELEASE_SORT_FIELDS, false)?;
    let uuid = parse_uuid(&uuid)?;
    let releases = state
        .resolver
        .store()
        .call(move |s| {
            let Some(entity) = s.entity(&uuid)?.filter(|e| e.kind == EntityKind::Product) else {
                return Ok(None);
            };
            Ok(Some(s.releases_of(&entity.product_purl)?))
        })
        .await?
        .ok_or_else(ApiError::unknown)?;
    let mut releases: Vec<_> = releases.iter().map(tea::product_release).collect();
    sort_releases(&mut releases, &params.sort_field, params.desc);
    window(releases, &params, &params.state(&uri))
}

// --- product releases ---

async fn query_product_releases(State(state): State<AppState>, uri: Uri, Query(params): Params) -> ApiResult {
    let params = ListParams::parse(&params, RELEASE_SORT_FIELDS, true)?;
    let page_state = params.state(&uri);
    if params.id.is_some() {
        let found = search(&state, &params).await?.map(|(mut release, components)| {
            release.components = components;
            tea::product_release(&release)
        });
        return window(found.into_iter().collect(), &params, &page_state);
    }
    catalog_sort(&params)?;
    let after = pos_cursor(&params, &page_state)?;
    let (limit, desc) = (params.page_size + 1, params.desc);
    let mut rows = state
        .resolver
        .store()
        .call(move |s| s.releases_page(after, limit, desc))
        .await?;
    let more = rows.len() > params.page_size;
    rows.truncate(params.page_size);
    let next = more.then(|| json!(rows.last().expect("a full page is not empty").0));
    page(
        rows.iter().map(|(_, r)| tea::product_release(r)).collect(),
        &page_state,
        next,
    )
}

async fn get_product_release(State(state): State<AppState>, Path(uuid): Path<String>) -> ApiResult {
    json(&tea::product_release_with_collection(
        &product_release_of(&state, &uuid).await?,
    ))
}

async fn product_collection_latest(State(state): State<AppState>, Path(uuid): Path<String>) -> ApiResult {
    json(&tea::product_collection(&product_release_of(&state, &uuid).await?))
}

/// Every collection of a product release, oldest first: its history, then the current one.
async fn product_collection_versions(state: &AppState, release: &ReleaseRecord) -> ApiResult<Vec<Collection>> {
    let owner = uuids::product_release(&release.product_purl, &release.version);
    let history = state
        .resolver
        .store()
        .call(move |s| s.collection_history(&owner))
        .await?;
    let mut out = Vec::with_capacity(history.len() + 1);
    for (_, json) in history {
        let snapshot: crate::models::ReleaseSnapshot =
            serde_json::from_str(&json).map_err(|e| ApiError::Internal(e.to_string()))?;
        out.push(tea::product_collection(&ReleaseRecord {
            components: snapshot.components,
            collection: snapshot.collection,
            ..release.clone()
        }));
    }
    out.push(tea::product_collection(release));
    Ok(out)
}

/// Every collection of a component release, oldest first.
async fn component_collection_versions(state: &AppState, component: &ComponentRecord) -> ApiResult<Vec<Collection>> {
    let owner = uuids::component_release(&component.key);
    let history = state
        .resolver
        .store()
        .call(move |s| s.collection_history(&owner))
        .await?;
    let mut out = Vec::with_capacity(history.len() + 1);
    for (_, json) in history {
        let old: ComponentRecord = serde_json::from_str(&json).map_err(|e| ApiError::Internal(e.to_string()))?;
        out.push(tea::component_collection(&old));
    }
    out.push(tea::component_collection(component));
    Ok(out)
}

/// A page of collections, by version (`sortOrder` as asked; newest first by default).
fn collections_window(mut all: Vec<Collection>, params: &ListParams, uri: &Uri) -> ApiResult {
    all.sort_by_key(|c| c.version);
    if params.desc {
        all.reverse();
    }
    window(all, params, &params.state(uri))
}

/// The collection with version `version` (a positive integer) of `all`.
fn collection_by_version(all: Vec<Collection>, version: &str) -> ApiResult {
    let version: u64 = version.parse().map_err(|_| ApiError::unknown())?;
    let found = all
        .into_iter()
        .find(|c| c.version == version)
        .ok_or_else(ApiError::unknown)?;
    json(&found)
}

async fn product_collections(
    State(state): State<AppState>,
    uri: Uri,
    Path(uuid): Path<String>,
    Query(params): Params,
) -> ApiResult {
    let params = ListParams::parse(&params, &["version"], false)?;
    let release = product_release_of(&state, &uuid).await?;
    collections_window(product_collection_versions(&state, &release).await?, &params, &uri)
}

async fn product_collection_version(
    State(state): State<AppState>,
    Path((uuid, version)): Path<(String, String)>,
) -> ApiResult {
    let release = product_release_of(&state, &uuid).await?;
    collection_by_version(product_collection_versions(&state, &release).await?, &version)
}

// --- components ---

async fn query_components(State(state): State<AppState>, uri: Uri, Query(params): Params) -> ApiResult {
    let params = ListParams::parse(&params, &["name"], true)?;
    let page_state = params.state(&uri);
    if params.id.is_some() {
        let mut found: Vec<_> = search(&state, &params)
            .await?
            .map(|(_, components)| components.iter().map(tea::component).collect())
            .unwrap_or_default();
        found.sort_by(|a: &libtea_core::Component, b| {
            let ord = (&a.name, a.uuid.as_tea_uuid().as_uuid()).cmp(&(&b.name, b.uuid.as_tea_uuid().as_uuid()));
            if params.desc { ord.reverse() } else { ord }
        });
        return window(found, &params, &page_state);
    }
    let after = name_cursor(&params, &page_state)?;
    let (limit, desc) = (params.page_size + 1, params.desc);
    let mut rows = state
        .resolver
        .store()
        .call(move |s| s.components_page(after.as_ref(), limit, desc))
        .await?;
    let more = rows.len() > params.page_size;
    rows.truncate(params.page_size);
    let next = more.then(|| {
        let last = rows.last().expect("a full page is not empty");
        json!([last.name, uuids::component(&last.key).to_string()])
    });
    page(rows.iter().map(tea::component).collect(), &page_state, next)
}

async fn get_component(State(state): State<AppState>, Path(uuid): Path<String>) -> ApiResult {
    json(&tea::component(
        &component_of(&state, &uuid, EntityKind::Component).await?,
    ))
}

async fn list_component_releases(
    State(state): State<AppState>,
    uri: Uri,
    Path(uuid): Path<String>,
    Query(params): Params,
) -> ApiResult {
    // A component is one archive (or one target at one version), so it has exactly one release.
    let params = ListParams::parse(&params, RELEASE_SORT_FIELDS, false)?;
    let component = component_of(&state, &uuid, EntityKind::Component).await?;
    window(vec![tea::component_release(&component)], &params, &params.state(&uri))
}

// --- component releases ---

async fn query_component_releases(State(state): State<AppState>, uri: Uri, Query(params): Params) -> ApiResult {
    let params = ListParams::parse(&params, RELEASE_SORT_FIELDS, true)?;
    let page_state = params.state(&uri);
    if params.id.is_some() {
        let mut found: Vec<_> = search(&state, &params)
            .await?
            .map(|(_, components)| components.iter().map(tea::component_release).collect())
            .unwrap_or_default();
        // Releases of one search share every sort field but the uuid.
        found.sort_by(|a: &libtea_core::ComponentRelease, b| {
            let ord = a.uuid.as_tea_uuid().as_uuid().cmp(b.uuid.as_tea_uuid().as_uuid());
            if params.desc { ord.reverse() } else { ord }
        });
        return window(found, &params, &page_state);
    }
    catalog_sort(&params)?;
    let after = pos_cursor(&params, &page_state)?;
    let (limit, desc) = (params.page_size + 1, params.desc);
    let mut rows = state
        .resolver
        .store()
        .call(move |s| s.components_by_pos(after, limit, desc))
        .await?;
    let more = rows.len() > params.page_size;
    rows.truncate(params.page_size);
    let next = more.then(|| json!(rows.last().expect("a full page is not empty").0));
    page(
        rows.iter().map(|(_, c)| tea::component_release(c)).collect(),
        &page_state,
        next,
    )
}

async fn get_component_release(State(state): State<AppState>, Path(uuid): Path<String>) -> ApiResult {
    let component = component_of(&state, &uuid, EntityKind::ComponentRelease).await?;
    json(&tea::component_release_with_collection(&component))
}

async fn component_collection_latest(State(state): State<AppState>, Path(uuid): Path<String>) -> ApiResult {
    let component = component_of(&state, &uuid, EntityKind::ComponentRelease).await?;
    json(&tea::component_collection(&component))
}

async fn component_collections(
    State(state): State<AppState>,
    uri: Uri,
    Path(uuid): Path<String>,
    Query(params): Params,
) -> ApiResult {
    let params = ListParams::parse(&params, &["version"], false)?;
    let component = component_of(&state, &uuid, EntityKind::ComponentRelease).await?;
    collections_window(component_collection_versions(&state, &component).await?, &params, &uri)
}

async fn component_collection_version(
    State(state): State<AppState>,
    Path((uuid, version)): Path<(String, String)>,
) -> ApiResult {
    let component = component_of(&state, &uuid, EntityKind::ComponentRelease).await?;
    collection_by_version(component_collection_versions(&state, &component).await?, &version)
}

// --- CLE: neither Maven repositories nor actuators publish lifecycle data; TEA makes it optional ---

async fn cle<const KIND: u8>(State(state): State<AppState>, Path(uuid): Path<String>) -> ApiResult {
    let kind = match KIND {
        0 => EntityKind::Product,
        1 => EntityKind::ProductRelease,
        2 => EntityKind::Component,
        _ => EntityKind::ComponentRelease,
    };
    let uuid = parse_uuid(&uuid)?;
    let known = state
        .resolver
        .store()
        .call(move |s| Ok(s.entity(&uuid)?.is_some_and(|e| e.kind == kind)))
        .await?;
    Err(ApiError::NotFound(if known {
        ErrorType::NotImplemented
    } else {
        ErrorType::ObjectUnknown
    }))
}

// --- artifacts: an SBOM's versions; "latest" is the one its component has now ---

async fn artifact_of(state: &AppState, uuid: &str, version: Option<&str>) -> ApiResult<(ComponentRecord, SbomRecord)> {
    let id = parse_uuid(uuid)?;
    let version = version
        .map(|v| v.parse::<u64>().map_err(|_| ApiError::unknown()))
        .transpose()?;
    // The current version, if it is the one asked for.
    if let Ok(component) = component_of(state, uuid, EntityKind::Artifact).await
        && let Some(sbom) = component.sboms.iter().find(|s| s.uuid == id)
        && version.is_none_or(|v| v == sbom.version)
    {
        let sbom = sbom.clone();
        return Ok((component, sbom));
    }
    // An earlier one: its content changed since, or it is gone from its component.
    let Some(version) = version else {
        return Err(ApiError::unknown());
    };
    let (key, sbom) = state
        .resolver
        .store()
        .call(move |s| s.artifact_revision(&id, version))
        .await?
        .ok_or_else(ApiError::unknown)?;
    let component = state
        .resolver
        .store()
        .call(move |s| s.component(&key))
        .await?
        .ok_or_else(ApiError::unknown)?;
    Ok((component, sbom))
}

async fn artifact_latest(State(state): State<AppState>, Path(uuid): Path<String>) -> ApiResult {
    let (component, sbom) = artifact_of(&state, &uuid, None).await?;
    json(&tea::artifact(&component, &sbom))
}

async fn artifact_version(State(state): State<AppState>, Path((uuid, version)): Path<(String, String)>) -> ApiResult {
    let (component, sbom) = artifact_of(&state, &uuid, Some(&version)).await?;
    json(&tea::artifact(&component, &sbom))
}

/// A media type as TEA compares them: type, subtype and parameter names ignore case, values must match.
fn media_type_key(value: &str) -> (String, Vec<(String, String)>) {
    let mut parts = value.split(';');
    let base = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
    let mut params: Vec<(String, String)> = parts
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().trim_matches('"').to_owned()))
        .collect();
    params.sort();
    (base, params)
}

/// `If-None-Match` by RFC 9110's weak comparison.
fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().trim_start_matches("W/"))
        .any(|t| t == "*" || t == etag)
}

async fn download(
    state: &AppState,
    headers: &HeaderMap,
    uuid: &str,
    version: Option<&str>,
    params: &HashMap<String, String>,
    signature: bool,
) -> ApiResult {
    let (component, sbom) = artifact_of(state, uuid, version).await?;
    if let Some(wanted) = params.get("mediaType")
        && media_type_key(wanted) != media_type_key(&sbom.media_type)
    {
        return Err(ApiError::NotAcceptable(format!(
            "the artifact's only format is {}",
            sbom.media_type
        )));
    }
    if signature {
        return Err(ApiError::NotFound(ErrorType::SignatureNotFound));
    }
    let etag = format!("\"{}\"", sbom.sha256);
    let location = format!(
        "{}/v{TEA_VERSION}/artifact/{}/{}/download?mediaType={}",
        state.settings.server_root_url,
        sbom.uuid,
        sbom.version,
        utf8_percent_encode(&sbom.media_type, NON_ALPHANUMERIC)
    );
    let mut out = HeaderMap::new();
    let value = |s: &str| HeaderValue::from_str(s).map_err(|e| ApiError::Internal(e.to_string()));
    out.insert(header::ETAG, value(&etag)?);
    out.insert(header::CONTENT_LOCATION, value(&location)?);
    if version.is_none() {
        // The latest revision may change, so a cache revalidates it.
        out.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, no-cache"));
    }
    if etag_matches(headers, &etag) {
        return Ok((StatusCode::NOT_MODIFIED, out).into_response());
    }
    // The version's own content: an earlier version's file is kept while its history row names it.
    let store = state.resolver.store().clone();
    let (sha256, media_type) = (sbom.sha256.clone(), sbom.media_type.clone());
    out.insert(header::CONTENT_TYPE, value(&media_type)?);
    out.insert(header::CONTENT_LENGTH, HeaderValue::from(sbom.size));
    if let Some(a) = state.resolver.analytics() {
        a.capture(
            "sbom_downloaded",
            json!({
                "artifact_uuid": sbom.uuid,
                "package": purl::unversioned(&component.purl),
                "version": component.version,
                "media_type": media_type,
                "size_bytes": sbom.size,
            }),
        );
    }
    Ok((out, stream_blob(&store, sha256).await?).into_response())
}

/// Chunks of a streamed SBOM in flight between the reading thread and the response.
const DOWNLOAD_QUEUE_CHUNKS: usize = 4;
/// Bytes read from disk per chunk of a streamed SBOM.
const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// The SBOM `sha256` as a response body, streamed from disk: at most
/// [`DOWNLOAD_QUEUE_CHUNKS`] chunks are in memory at once, however large the SBOM. Content that does
/// not match its digest ends the body with an error, so the client sees a broken response, never a
/// complete tampered one.
async fn stream_blob(store: &Store, sha256: String) -> Result<Body, ApiError> {
    let blobs = store.blobs().clone();
    let digest = sha256.clone();
    let reader = tokio::task::spawn_blocking(move || blobs.open_verified(&digest))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let Some(mut reader) = reader else {
        return Err(ApiError::Internal(format!("SBOM blob {sha256} is missing")));
    };
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(DOWNLOAD_QUEUE_CHUNKS);
    tokio::task::spawn_blocking(move || {
        loop {
            let mut buf = vec![0u8; DOWNLOAD_CHUNK_BYTES];
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    buf.truncate(n);
                    if tx.blocking_send(Ok(Bytes::from(buf))).is_err() {
                        break; // the client went away
                    }
                }
                Err(e) => {
                    tracing::error!(blob = %sha256, error = %e, "streaming an SBOM failed");
                    let _ = tx.blocking_send(Err(e));
                    break;
                }
            }
        }
    });
    let chunks = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|c| (c, rx)) });
    Ok(Body::from_stream(chunks))
}

async fn download_latest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(uuid): Path<String>,
    Query(params): Params,
) -> ApiResult {
    download(&state, &headers, &uuid, None, &params, false).await
}

async fn signature_latest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(uuid): Path<String>,
    Query(params): Params,
) -> ApiResult {
    download(&state, &headers, &uuid, None, &params, true).await
}

async fn download_version(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((uuid, version)): Path<(String, String)>,
    Query(params): Params,
) -> ApiResult {
    download(&state, &headers, &uuid, Some(&version), &params, false).await
}

async fn signature_version(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((uuid, version)): Path<(String, String)>,
    Query(params): Params,
) -> ApiResult {
    download(&state, &headers, &uuid, Some(&version), &params, true).await
}

/// Serve `router` on `listener` until Ctrl-C or SIGTERM.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
}

/// The client's address: the first `X-Forwarded-For` entry (behind a proxy), else the peer. Only
/// ever hashed into an anonymous id.
fn client_ip(request: &axum::extract::Request) -> String {
    request
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().to_owned())
        .or_else(|| {
            request
                .extensions()
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|c| c.0.ip().to_string())
        })
        .unwrap_or_default()
}

/// Analytics of the TEA API: binds the caller for the events the handler captures, and sends
/// `tea_api_called` when it is done.
async fn track_api_call(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(analytics) = state.resolver.analytics().cloned() else {
        return next.run(request).await;
    };
    // The path as the client sent it: `nest` strips the `/v1.0.0` prefix from the request's URI.
    let path = request
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| request.uri().path().to_owned(), |u| u.0.path().to_owned());
    let prefix = format!("/v{TEA_VERSION}");
    let unversioned = path.strip_prefix(&prefix).unwrap_or(&path).to_owned();
    let endpoint = unversioned
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default()
        .to_owned();
    let user_agent = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let ctx = analytics.context(&client_ip(&request), &user_agent, &unversioned);
    let started = std::time::Instant::now();
    crate::analytics::REQUEST
        .scope(ctx, async move {
            let response = next.run(request).await;
            analytics.capture(
                "tea_api_called",
                json!({
                    "endpoint": endpoint,
                    "status_code": response.status().as_u16(),
                    "versioned_url": unversioned != path,
                    "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                }),
            );
            response
        })
        .await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types() {
        assert_eq!(
            media_type_key("Application/VND.cyclonedx+json; Charset=\"utf-8\""),
            media_type_key("application/vnd.cyclonedx+json;charset=utf-8")
        );
        assert_ne!(
            media_type_key("application/json"),
            media_type_key("application/vnd.cyclonedx+json")
        );
    }

    #[test]
    fn etags() {
        let mut h = HeaderMap::new();
        h.insert(header::IF_NONE_MATCH, HeaderValue::from_static("\"a\", W/\"b\""));
        assert!(etag_matches(&h, "\"b\""));
        assert!(!etag_matches(&h, "\"c\""));
        assert!(!etag_matches(&HeaderMap::new(), "\"c\""));
    }

    #[test]
    fn page_tokens() {
        let state = json!(["/products", null, "name", false]);
        let token = URL_SAFE_NO_PAD.encode(json!({"q": state, "c": 5}).to_string());
        assert_eq!(cursor(Some(&token), &state).unwrap(), Some(json!(5)));
        assert!(cursor(Some(&token), &json!(["/components"])).is_err());
        assert!(cursor(Some("!!"), &state).is_err());
        assert_eq!(cursor(None, &state).unwrap(), None);
    }
}
