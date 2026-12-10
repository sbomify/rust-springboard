# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

[rusty-springboard](https://github.com/sbomify/rusty-springboard) (crate, binary and repository) is a [Transparency Exchange API (TEA)](https://github.com/CycloneDX/transparency-exchange-api) 1.0.0 server for the SBOMs Spring Boot (3.3+) embeds in its jars (`META-INF/sbom/`, named by the manifest's `Sbom-Location`) and serves from `/actuator/sbom`. It is the Spring Boot counterpart of [pypi-tea](https://github.com/sbomify/pypi-tea) and builds its responses from the [libtea-rs](https://github.com/sbomify/libtea-rs) models (`libtea-core`).

## Commands

```bash
cargo run -- serve                           # API on 127.0.0.1:8000 (serve is the default)
cargo run -- lookup 'pkg:maven/g/a@1.0'      # resolve one PURL, print the release
cargo run -- poll                            # poll actuator targets once
cargo run -- queue status                    # queue depth, via the running server's admin API (also: refresh, backfill)
cargo test                                   # unit + integration tests, offline
cargo test --test maven classifier           # one test
cargo clippy --all-targets -- -D warnings    # clippy::pedantic is on in Cargo.toml
cargo fmt --all                              # max_width 120
cargo deny check                             # advisories, licenses, sources
```

MSRV is 1.89 (duckdb needs 1.88); CI tests it. Keep `rust-version` in `Cargo.toml` and the CI matrix in step.

## Architecture

The rule, as in pypi-tea: **a lookup of a stored release never goes upstream**, and upstream work is bounded. Records and metadata are in DuckDB; SBOM content is on disk in `blobs.rs`, never in the database. **An SBOM is untrusted input of any size and is never held in memory**: it is streamed from the zip member or HTTP body to a staging file (hashed, compressed and size-capped as it goes), inspected from a 64 KiB prefix plus one streaming serde pass, and streamed back out on download.

```
main.rs        CLI: serve / lookup / poll / queue (queue talks to the running server's admin API)
app.rs         axum router, every TEA endpoint, paging and sorting, errors   (py: app.py, routes/tea.py)
config.rs      Settings from SPRINGBOARD_* env vars; actuator targets TOML  (py: config.py)
store.rs       All SQL (DuckDB). One writer connection (`with`) and READERS read-only clones (`read`) for queries that write nothing; call it via Store::call (spawn_blocking)  (py: db.py, store.py)
blobs.rs       SBOM content: one gzip file per distinct SBOM under SPRINGBOARD_SBOM_DIR, named by SHA-256, verified on read
jobs.rs        Work queue types and rules: priorities 0/5/9, leases, backoff, backfill lists (py: jobs.py)
resolver.rs    Lookups via the queue, the queue runner, scheduled refresh; actuator polling (py: lookup.py, worker.py)
admin.rs       Loopback-only admin API: GET /queue, POST /queue/refresh, POST /queue/backfill (py: refresh.py)
ingest.rs      One jar or actuator target -> records + SBOM content, no storage (py: ingest.py)
tea.rs         Pure builders from records to libtea-core models                (py: tea.py)
maven.rs       Repository client: suffix-range open, RemoteSource (spools to disk without Range), checksums (py: services/pypi.py, wheel_reader.py)
zip.rs         ZIP reader over a ByteSource (ranges or a scratch file), ZIP64, CRC check; copy_entry streams a member
jar.rs         Manifest parsing, which members are SBOMs
actuator.rs    GET /sbom and /sbom/{id}
sbom_format.rs Content-based format detection                                (py: services/sbom_format.py)
osv.rs         osv-scanner v2 subprocess: batch then one-by-one, streamed report -> findings by SBOM digest (py: scan.py, services/osv.py)
signatures.rs  OpenPGP (.asc) verification of jars and POMs: VKS keyserver, key checks, streamed verify (py: services/attestation.py)
pages.rs       Public pages: minijinja templates in assets/templates, twins (.md/.json), listing, sitemap, robots, llms.txt, static (py: routes/pages.py, routes/seo.py)
stats.rs       /stats endpoints, in-memory usage buffer (flushed periodically), response cache (py: routes/stats.py, usage.py)
analytics.rs   PostHog events: bounded queue + batch uploader, daily-rotating anonymous ids (py: analytics.py)
errors.rs      Sentry from SENTRY_* variables; `component(name, task)` tags background tasks (py: sentry.py)
validate.rs    Streaming JSON Schema validation against the vendored schemas/ (py: validate_sbom)
purl.rs        Maven PURL parsing; coordinates restricted to path-safe characters
uuids.rs       Deterministic UUID v5                                         (py: services/uuids.py)
```

Request flow for a PURL: handler -> `resolve_purl` -> `Resolver::release` -> stored component (or an actuator-reported release for a main-jar PURL) -> otherwise queue it at priority 0 (`Store::enqueue_lookup`, which joins an existing job), wait for the job's outcome on a `watch` channel for `resolve_wait` -> `LookupError::Pending` / `Overloaded` become 503 + Retry-After.

## Key rules

- Handlers never do upstream I/O directly; only the resolver does, and Maven work only as a job from the `jobs` table.
- DuckDB allows one writing process: everything that writes runs in the server process. A CLI command that changes state goes through the admin API, or is documented as "server stopped" (`lookup`, `poll`). `Store::release_leases` at startup relies on this.
- Don't index `jobs` columns other than the key: DuckDB rewrites indexed rows on update, and claims update lease columns constantly.
- Schema validation streams too: `validate.rs` interprets the vendored schemas over serde visitors, never a `serde_json::Value` of a document. Update a schema by replacing the file under `schemas/` (and its commit in `schemas/README.md`); `tests/validate.rs` runs the upstream conformance documents in `tests/fixtures/sboms/`.
- Signature checks download whole jars: only ever as a `JobKind::Signature` job at `PRIORITY_SIGNATURE`, never on the lookup path, streamed (`signatures::verify_download`), capped at `max_archive_bytes`. `verified` means "signed by that key", never "by the project": keep the docs honest about it.
- Vulnerability scans run in-process (`Resolver::scan_vulnerabilities`, scheduled or via `POST /osv/scan`), one at a time; SBOMs reach osv-scanner as scratch files exported with `osv::export_blob` (streamed, verified), and its report is parsed one package entry at a time. Nothing is recorded for a batch when the scanner is unavailable.
- Pages read the store only. Listing pages are range reads of the materialised `listing` table; `pages::maintain_forever` rebuilds it, and updates `sitemap`, when `Store::changes` moves (bump it, via `Store::changed`, in any write that changes what a page shows). Sitemap shards are stable: never reassign a page's shard.
- Stats counters (`counters`, `daily_counters`) change only inside the transaction that changes the catalog: take `contribution()` of the release before the write and after it, and `apply_counts` the difference. `tests/stats.rs` checks incremental against `rebuild_counters`.
- Analytics never on the request path: `Analytics::capture` only `try_send`s to a bounded queue. Never send an IP, User-Agent or anything identifying; the id is `Analytics::anonymous_id`. Spawn background tasks wrapped in `errors::component("<name>", …)`.
- Never put SBOM content in the database, and never read a whole SBOM into memory (no `read_to_end`, `Vec<u8>` of content, `serde_json::Value` of a document). Stream through `AsyncBlobWriter` / `StagedBlob::reader` / `VerifiedReader`. `Store::save_component` moves staged blobs into place under the database lock, before the commit, and `sboms` stores only the digest.
- DuckDB: `BIGINT` (not `INTEGER`, which is 32-bit), sequences for `pos`, `$n` parameters.
- Every list is a keyset read in index order (`products_by_name`, `components_by_name`, `pos`), never `OFFSET`. Small per-entity lists are paged in memory with `window`.
- Page tokens carry the query state (path, id filter, sort) and are rejected with `INVALID_PAGE_TOKEN` for any other query.
- A UUID derives from a component key (`maven:<g>:<a>:<v>:<classifier>:<type>` or `actuator:<target>:<version>`) or a product PURL; never change the derivation, it would change every public UUID.
- `FetchError` (network, 5xx, misbehaving server) is never stored; a corrupt jar is stored with `error` set; a 404 is remembered in `missing`.
- PURL qualifiers never choose the host: `repository_url` is ignored.
- Never use `chrono` (unmaintained); timestamps are `jiff`. It is in the dependency tree only through duckdb -> arrow, ignored in `deny.toml` for that reason alone.
- `libtea-core` (and the dev-dependency `libtea-client`) come from sbomify/libtea-rs pinned by `rev` (both to the same commit) to one that has the model constructors (sbomify/libtea-rs#118), later fixes and the server conformance checks (sbomify/libtea-rs#134); `deny.toml` allows only that git source. Switch to crates.io once a release has the constructors.
- libtea-core models are `#[non_exhaustive]`: build them with `new(...)` and set optional fields afterwards, never with struct literals.

## Testing

`tests/common` builds Spring Boot-shaped jars with the `zip` crate, serves them from a wiremock repository that honours `Range` (`RangeFile`), starts the real server on an ephemeral port over an in-memory store, and drives it with `libtea-client` (a `Service` restricted to the test server by `DestinationPolicy::allow_origin`). Tests never touch the network.

## Deployment

`deploy/` has the systemd unit (one service: everything runs in-process), `setup.sh` and `env.example`. The `Dockerfile` pins both base images by digest (update them together with `crane digest`); builds go through `.github/scripts/build-image.sh` (BuildKit pinned by digest, `SOURCE_DATE_EPOCH` = commit time, `rewrite-timestamp`): reproducible, and PRs that touch the image check it by building twice. `.github/workflows/release.yml` attaches attested binary tarballs (the `binary` stage) to each release. `.github/workflows/image.yml` builds, smoke-tests (`.github/scripts/smoke-test-image.sh`), pushes and attests it on a published release whose tag equals Cargo.toml's version. First-party actions only, pinned by SHA.

## Conformance

`tests/conformance.rs` runs `libtea_client::conformance` (libtea-rs's port of py-libtea's server checks) against the embedded server: everything must pass except the CLE checks (skipped: no lifecycle data). If a check needs something libtea-rs lacks, fix libtea-rs rather than weakening the test.

## Design docs

- `docs/FUTURE.md`: what pypi-tea has that this doesn't yet, and other deferred items.
