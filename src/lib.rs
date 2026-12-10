//! A [Transparency Exchange API (TEA)](https://github.com/CycloneDX/transparency-exchange-api) 1.0.0
//! server for the SBOMs Spring Boot applications carry.
//!
//! Since Spring Boot 3.3, a build with the CycloneDX plugin embeds the application's SBOM in its uber
//! jar at `META-INF/sbom/application.cdx.json`, names it in the manifest (`Sbom-Location`,
//! `Sbom-Format`), and serves it at runtime from `/actuator/sbom`. This crate makes those SBOMs
//! discoverable through TEA, from two sources:
//!
//! - **Maven repositories.** Give it `pkg:maven/com.example/app@1.0.0` and it range-reads the jar's
//!   central directory, manifest and `META-INF/sbom/` members from the repository, a few KB per jar.
//! - **Actuator endpoints.** Running applications listed in a targets file are polled at
//!   `/actuator/sbom`.
//!
//! It is the Spring Boot counterpart of [pypi-tea](https://github.com/sbomify/pypi-tea), built on the
//! [`libtea_core`] models.
//!
//! | Module | Contents | pypi-tea |
//! |---|---|---|
//! | [`app`] | axum router: TEA endpoints, `/.well-known/tea`, `/healthz` | `app.py`, `routes/tea.py` |
//! | [`config`] | Settings from `SPRINGBOARD_*` variables, actuator targets file | `config.py` |
//! | [`store`] | DuckDB storage of records and metadata | `db.py`, `store.py` |
//! | [`blobs`] | SBOM content on disk, addressed by SHA-256; streamed, never held in memory | |
//! | [`jobs`] | The persistent work queue: priorities, leases, retries | `jobs.py` |
//! | [`resolver`] | Bounded on-demand resolution, the queue runner, scheduled refresh | `lookup.py`, `worker.py` |
//! | [`admin`] | Loopback-only admin API: queue status, refresh, backfill | `refresh.py` |
//! | [`ingest`] | Resolve one jar or actuator target into stored records | `ingest.py` |
//! | [`tea`] | Pure builders from stored records to [`libtea_core`] models | `tea.py` |
//! | [`maven`], [`actuator`], [`zip`], [`jar`], [`sbom_format`], [`purl`], [`uuids`] | Upstream clients and parsers | `services/` |

pub mod actuator;
pub mod admin;
pub mod analytics;
pub mod app;
pub mod blobs;
pub mod config;
pub mod errors;
pub mod ingest;
pub mod jar;
pub mod jobs;
pub mod maven;
pub mod models;
pub mod osv;
pub mod pages;
pub mod purl;
pub mod resolver;
pub mod sbom_format;
pub mod signatures;
pub mod stats;
pub mod store;
pub mod tea;
pub mod uuids;
pub mod validate;
pub mod validate_tv;
pub mod zip;

/// The TEA specification version this server implements.
pub const TEA_VERSION: &str = "1.0.0";

/// `User-Agent` sent upstream.
pub const USER_AGENT: &str = concat!("rusty-springboard/", env!("CARGO_PKG_VERSION"));
