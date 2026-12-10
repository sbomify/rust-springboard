# rusty-springboard

[![CI](https://github.com/sbomify/rusty-springboard/actions/workflows/ci.yaml/badge.svg)](https://github.com/sbomify/rusty-springboard/actions/workflows/ci.yaml)
[![License](https://img.shields.io/github/license/sbomify/rusty-springboard.svg)](https://github.com/sbomify/rusty-springboard/blob/master/LICENSE)

A [Transparency Exchange API (TEA)](https://github.com/CycloneDX/transparency-exchange-api) server for the SBOMs that Spring Boot applications carry. It is the Spring Boot counterpart of [pypi-tea](https://github.com/sbomify/pypi-tea), written in Rust on the [libtea-rs](https://github.com/sbomify/libtea-rs) models (`libtea-core`).

Since [Spring Boot 3.3](https://spring.io/blog/2024/05/24/sbom-support-in-spring-boot-3-3/), a build with the CycloneDX plugin embeds the application's SBOM in its uber jar and names it in the manifest:

```text
META-INF/sbom/application.cdx.json

Sbom-Location: META-INF/sbom/application.cdx.json
Sbom-Format: CycloneDX
```

The running application serves the same SBOM, and any additional ones, from the `sbom` actuator endpoint (`GET /actuator/sbom` lists the ids, `GET /actuator/sbom/{id}` returns one). rusty-springboard makes both discoverable through TEA. Give it a PURL like `pkg:maven/com.example/orders@2.1.0` and it returns the SBOMs.

## How it works

SBOMs come from two sources:

- **Maven repositories** (Maven Central by default, or a Nexus or Artifactory). On a lookup of an unknown release, the server:
  1. reads the end of the jar with one suffix `Range` request, which gives the file size and usually the whole ZIP central directory
  2. reads the manifest, then streams every member that `Sbom-Location` names or that sits under `META-INF/sbom/` straight to disk: fetched in 1 MiB range requests and inflated as it arrives, never held in memory. A 70 MB jar costs a few KB.
  3. detects each SBOM's format from its content (CycloneDX JSON or XML, SPDX JSON, tag-value or RDF), from the first 64 KiB plus, for JSON, one streaming pass
  4. stores the result: records in DuckDB, SBOM content as files on disk. A released jar never changes, so the server never fetches it again.
- **Actuator endpoints.** Running applications listed in a targets file are polled at `/actuator/sbom`; each SBOM is streamed to disk the same way. The release is identified from the `application` SBOM's `metadata.component` (its `purl`, or `version`). A release that an actuator reports is answered without asking the repository.

```mermaid
graph LR
    Client -->|TEI / PURL| API["rusty-springboard<br/>(axum)"]
    API <-->|reads| DB[("DuckDB<br/>records, metadata")]
    API -->|downloads| Blobs[("SBOM files<br/>by SHA-256")]
    Resolver -->|range requests| Maven["Maven repository"]
    API -->|unknown release| Queue[("jobs<br/>(DuckDB)")]
    Queue --> Resolver
    Admin["queue CLI / admin API<br/>(loopback)"] -->|refresh, backfill| Queue
    Resolver -->|"GET /actuator/sbom (timer)"| Apps["Spring Boot apps"]
    Resolver -->|results| DB
    Resolver -->|SBOM content| Blobs
```

Traffic can't turn into unbounded upstream work, and no SBOM can exhaust memory:

- **Stored releases never go upstream.** Records and metadata are in DuckDB; SBOM content is on disk (below).
- **Reads don't wait for writes.** One connection writes, one transaction per stored release. Four more connections to the same database answer reads, each seeing the last committed state, so a lookup is never queued behind a write.
- **One resolution per jar.** Every resolution is a job in a persistent queue ([Work queue](#work-queue)). Concurrent lookups of the same jar share one job, and at most `SPRINGBOARD_WORKER_CONCURRENCY` jobs reach upstream at once.
- **Lookups are bounded.** A lookup of an unknown release queues it ahead of all other work, waits at most `SPRINGBOARD_RESOLVE_WAIT_SECONDS`, then answers `503` with `Retry-After`. The job carries on and stores its result for the next lookup. Once `SPRINGBOARD_MAX_PENDING_LOOKUPS` lookups are queued, new ones are shed with `503` straight away.
- **Missing jars are remembered.** A jar the repository doesn't have is not asked for again for `SPRINGBOARD_MISSING_RETRY_SECONDS`.
- **Every request has a deadline** (`SPRINGBOARD_REQUEST_TIMEOUT_SECONDS`).
- **SBOMs are never held in memory.** An SBOM is untrusted input of any size: it is streamed in, inspected, stored and served without ever being read whole, and each one is capped at 32 MiB on disk ([SBOM storage](#sbom-storage)).

## Quick start

```bash
git clone https://github.com/sbomify/rusty-springboard.git
cd rusty-springboard
cargo run --release              # serves http://localhost:8000, writes springboard.duckdb and sboms/

# Or resolve one release from the command line:
cargo run --release -- lookup 'pkg:maven/com.example/orders@2.1.0'    # with the server stopped
```

### SBOM storage

SBOM documents are never stored in the database and never held in memory: an SBOM is untrusted input of any size. Each distinct SBOM is one gzip file under `SPRINGBOARD_SBOM_DIR`, named by the SHA-256 of its content and fanned out by the first two byte pairs (`sboms/ab/cd/abcd….gz`), so no directory grows past 65 536 entries. DuckDB keeps only which artifact points at which digest.

- **Streamed in.** A jar member is fetched 1 MiB at a time and inflated as it arrives; an actuator response is read chunk by chunk. Either way the content goes straight to a staging file, hashed, compressed and counted against a hard 32 MiB cap as it goes. A repository that ignores `Range` has its whole archive spooled to a scratch file, not memory.
- **Inspected without loading.** The format is recognised from the first 64 KiB, plus, for JSON, one streaming pass that keeps only a few short top-level fields (and `metadata.component`) and skips everything else as it parses.
- **Streamed out.** Downloads are read from disk 64 KiB at a time, with `Content-Length` set; at most four chunks are in flight per download.

- **Deduplicated.** Identical SBOMs share one file.
- **Crash-safe.** A file is written to a temporary name, flushed and renamed into place, before the database row that points at it is committed.
- **Verified.** Every read is hashed as it streams; content that does not match the file's name ends the response with an error, so a client never receives a tampered SBOM as complete.
- **Cleaned up.** When a component is stored again, files no artifact points at any more are deleted.

Back up the database and the directory together. Both must be on persistent storage.

### Schema validation

Every stored SBOM is checked against the official schema of its format: CycloneDX JSON 1.4, 1.5 and 1.6, SPDX JSON 2.2 and 2.3, and SPDX 3.0.1 (JSON-LD). The schemas are vendored under [`schemas/`](schemas/) with their licences. SPDX tag-value 2.2 and 2.3 has no schema, so it is checked against the specification's own rules (below). CycloneDX XML, SPDX RDF and SPDX 3.0.0 are stored unchecked. An invalid SBOM is still stored and served, since it may well be useful. The result is recorded with it, and shown:

- **in TEA**, in the artifact format's `description`, for example `Conforms to the CycloneDX 1.6 JSON schema` or `Does not conform to the CycloneDX 1.6 JSON schema: /components/3/type: "widget" is not one of the allowed values`
- **on the admin API**, at `GET /sboms/invalid`, which lists every invalid SBOM with its first error

General JSON Schema validators load the whole document. An SBOM is untrusted input of any size, so validation is one more streaming pass over the stored file instead, checking each value against every schema branch that applies to it as it goes. Most keywords are checked this way:
- **Combinators and structure.** `allOf` / `anyOf` / `oneOf`, `if` / `then` / `else`, `pattern`, `required`, `additionalProperties` and draft 2020-12 `$ref`s with sibling keywords.
- **Formats.** `date-time`, `uri`, `iri-reference` and `idn-email`, and the SPDX licence list.
- **`uniqueItems`.** Each item is reduced to a 16-byte canonical hash as it streams by, so equal items are found without keeping them. Object key order doesn't matter, and `1` equals `1.0`.
- **Unique `bom-ref`s.** CycloneDX requires every `bom-ref` to be unique in the document, a rule no schema keyword expresses. It is checked the same way.
- **`unevaluatedProperties: false`** (SPDX 3) is approximated: a property is allowed if any subschema the object's schema reaches declares it. This never rejects a valid document, but it can miss a property that is allowed only by a branch the object doesn't take.

**SPDX tag-value** is checked line by line:
- **Syntax.** Every line is `Tag: value` with a tag the specification defines, and every `<text>` block is closed.
- **Document creation fields.** They are present and well-formed: version, `CC0-1.0`, `SPDXRef-DOCUMENT`, namespace, creators and date.
- **Required fields.** Packages, files (including their SHA1), snippets, extracted licences and annotations each have theirs, including the 2.2-only ones.
- **Values.** `SPDXRef-` identifiers are well-formed and unique, and dates, checksums, `Relationship` and `ExternalRef` lines are valid.

No single string or number may be longer than 1 MiB, so one value can't make the parser buffer much either. The test suite runs the specifications' own test documents:
- **CycloneDX.** All 66 invalid documents are rejected (the one that slipped through before has duplicate `bom-ref`s). Every valid document passes except one, `valid-formulation-1.5.json`, which gives two different workspaces the same `bom-ref` and so breaks the specification its suite is for.
- **SPDX.** The JSON and tag-value examples for 2.2 and 2.3 pass. The 25 SPDX 3.0.1 examples of spdx/spdx-examples pass too; those were checked locally and aren't vendored, because that repository is GPL-3.0.

### Private repositories

Point `SPRINGBOARD_MAVEN_REPOSITORY_URL` at a Nexus or Artifactory repository and give it a credential: `SPRINGBOARD_MAVEN_USERNAME` and `SPRINGBOARD_MAVEN_PASSWORD`, or `SPRINGBOARD_MAVEN_TOKEN`. The `_FILE` variants read the secret from a file.

The credential goes only to URLs under the repository's base URL (same scheme, host, port and path prefix). That covers jars, range reads, checksums, `maven-metadata.xml`, POMs and `.asc` files. It never goes to a redirect target elsewhere, the keyserver, OSV or PostHog. Credentials are refused over plain `http`, except to `localhost`.

### Nested SBOMs

A Spring Boot archive nests its libraries in `BOOT-INF/lib/` (`WEB-INF/lib/` in a war), uncompressed. Each one is read in place by range, as an archive of its own, and the SBOMs it carries (`Sbom-Location`, `META-INF/sbom/`) are stored with the application's, named `<library jar>!/<member>`, for example `BOOT-INF/lib/lib-2.0.0.jar!/META-INF/sbom/bom.cdx.json`.

- **Bounds.** At most 512 nested jars are read, 8 at a time, and 32 SBOMs per archive in all.
- **Cost.** Each nested jar costs a local-header read and one tail read (its central directory). Its other members are never fetched.
- **Skipped jars.** A compressed or corrupt nested jar is skipped with a log line. It doesn't make the application unreadable.

### Sidecar SBOMs

Projects that publish their SBOM with the CycloneDX Maven plugin instead of embedding it attach it with classifier `cyclonedx`, beside the main archive: `<artifact>-<version>-cyclonedx.json` and `-cyclonedx.xml`. Both are stored with the main archive's other SBOMs, validated and served the same way. Classifier archives (`-exec.jar`) get none: the plugin attaches one SBOM per project.

### Snapshots

A `-SNAPSHOT` version (`pkg:maven/com.example/orders@2.2.0-SNAPSHOT`) resolves to its latest build. That is the timestamped file the snapshot directory's `maven-metadata.xml` names (`orders-2.2.0-20261201.083000-12.jar`), or the plain `-SNAPSHOT` file in a repository that keeps only one. A build can also be named directly (`@2.2.0-20261201.083000-12`).

A snapshot changes under the same version, so every scheduled refresh reads stored snapshots again, and a new build replaces the last one. Backfill and the check for new versions still list release versions only.

### Signature verification

Maven Central requires an OpenPGP signature beside every file it publishes (`<file>.asc`). rusty-springboard checks the signature of every stored jar, and of its `.pom`. This is the Maven counterpart of pypi-tea's PEP 740 attestations.

| Status | Meaning |
|---|---|
| `verified` | The jar's bytes were signed by the key with this `fingerprint`, which was neither revoked nor expired when it signed. The key's `user_ids` are recorded as the key states them |
| `not_available` | The repository has no `.asc` |
| `unknown_key` | The keyserver doesn't have the signing key |
| `failed` | A bad signature, a signature over different bytes, or a revoked or expired key |
| `unchecked` | The jar is over `SPRINGBOARD_MAX_ARCHIVE_BYTES` |
| `disabled` | `SPRINGBOARD_SIGNATURE_VERIFICATION=false` |

**What `verified` does and doesn't mean.** It means the jar was signed by *that* key. It does **not** mean the key belongs to the project or its developers: nothing ties a Maven groupId to an OpenPGP key, and anyone can upload a key to a keyserver with any name in it. Treat the fingerprint as something to compare against a key you already trust.

**Trusted keys.** To make that comparison part of the check, list the keys you trust per groupId in a TOML file and point `SPRINGBOARD_TRUSTED_KEYS` at it:

```toml
[[group]]
prefix = "org.springframework"          # this groupId and every groupId under it
fingerprints = ["<40 or 64 hex digits>"]
```

A verified jar whose groupId has a list then carries `trust: trusted` or `trust: untrusted`, and the page flags it. The most specific prefix decides. Groups not on the list get no `trust`.

**Other files.** For a main archive, the Gradle module metadata (`.module`) and the `-sources` and `-javadoc` jars are checked too, when they have a `.asc`. Their statuses are under `files` (`module`, `sources`, `javadoc`). The jar's `.pom` is under `pom`.

- **Off the lookup path.** A signature covers every byte of the jar, which is far more traffic than the range reads used for SBOMs. So it is checked by a job queued after the SBOMs are stored, at the lowest priority (10), behind every other kind of work. The jar is streamed through the verifier, never held in memory or written to disk, and capped at `SPRINGBOARD_MAX_ARCHIVE_BYTES`.
- **Keys.** Keys are fetched by the signature's issuer fingerprint (or key ID, for older signatures) from the keyserver's VKS API, `keys.openpgp.org` by default. They are cached in DuckDB, at most 1 MiB each. Every `SPRINGBOARD_KEY_RECHECK_SECONDS`, a key that signed a verified jar is fetched again. If it has been revoked since, those jars become `failed`.
- **Where it shows.** The TEA distribution's `signatureUrl` points at the `.asc` whenever one exists. The full result is at `GET /signature?purl=pkg:maven/<group>/<artifact>@<version>`, a non-TEA endpoint like pypi-tea's `/attestation`. It reads `pending` until the check has run.

Verification uses [rPGP](https://github.com/rpgp/rpgp) (`pgp`, MIT/Apache-2.0), pinned to 0.21.1 because 0.22 is under 14 days old. Through it, `deny.toml` ignores three RustSec advisories, with reasons. Two are timing leaks in private-key arithmetic, and the server only ever verifies with public keys. The third is an AVX-512 bug in curve25519-dalek 4.x that only affects nightly builds. pgp 0.22 moves to fixed versions, so drop the ignores when adopting it.

### Vulnerability scanning

The server scans every stored SBOM for known vulnerabilities with [osv-scanner](https://github.com/google/osv-scanner/releases) v2, which matches every package an SBOM lists against the [OSV](https://osv.dev) database. It needs the `osv-scanner` binary (`SPRINGBOARD_OSV_SCANNER_PATH`) and outbound HTTPS to `api.osv.dev`. Without the binary, scans log that it is unavailable and record nothing. An empty `SPRINGBOARD_OSV_SCANNER_PATH` turns scanning off.

- **By content.** An SBOM is scanned by its SHA-256, so a document shipped in many jars is scanned once, and a re-resolved jar keeps its results. The SBOMs never change but the OSV database does, so each one is scanned again after `SPRINGBOARD_OSV_RESCAN_SECONDS` (a day).
- **In the server.** DuckDB has one writer, so there's no separate timer process. Every `SPRINGBOARD_OSV_SCAN_INTERVAL_SECONDS`, the server scans whatever is due, in batches of `SPRINGBOARD_OSV_BATCH_SIZE`. A scan can also be started through the admin API: `curl -X POST 'http://127.0.0.1:8001/osv/scan?all=true&limit=100'` returns `202`, or `409` if a scan is already running.
- **Failures.**
  - A batch that osv-scanner rejects or times out on is retried one SBOM at a time.
  - An SBOM it can't read is recorded with the error.
  - If osv-scanner or the OSV API is unavailable, including three SBOMs in a row timing out on their own, the run stops without recording that batch, and the next run picks up where it stopped.
- **Never in memory.** Each SBOM is streamed from the blob store, verified, to a scratch file for osv-scanner. The report is read one package at a time.
- **What's kept.** Each vulnerability group becomes one finding, stored gzip-compressed in `osv_scans`, as in pypi-tea:
  - the id: the CVE when there is one, otherwise OSV's
  - its aliases and summary
  - the CVSS severity and score
  - the package and version
  - the version that fixes it: for the installed release line where versions compare, otherwise every fix OSV lists

The findings are served at `GET /vulnerabilities?purl=pkg:maven/<group>/<artifact>@<version>`, a non-TEA endpoint, per SBOM of the release. An SBOM that hasn't been scanned yet has `"scan": null`. It doesn't claim there's nothing to find.

**Over TEA.** Each scanned component also gets a `VULNERABILITIES` artifact (TEA's artifact type for this): a CycloneDX 1.6 vulnerability report of its SBOMs' findings, `vulnerabilities.cdx.json`, made by this server.
- **Contents.** Each finding has its source (NVD for a CVE, otherwise OSV), aliases, CVSS rating, summary, the package it affects, and the version that fixes it.
- **Versioning.** The report carries no timestamps, so a rescan with the same findings changes nothing. New or resolved findings make a new artifact version and a new collection version, with reason `VEX_UPDATED`.
- **Not an SBOM.** The report is never scanned, counted or listed as an SBOM. It is in TEA collections and downloads only.

### Configuration

All settings are environment variables with the `SPRINGBOARD_` prefix:

| Variable | Default | Description |
|---|---|---|
| `SPRINGBOARD_DATABASE_PATH` | `springboard.duckdb` | DuckDB database file: records and metadata |
| `SPRINGBOARD_SBOM_DIR` | `sboms` | Directory of SBOM content (see [SBOM storage](#sbom-storage)) |
| `SPRINGBOARD_SERVER_ROOT_URL` | `http://localhost:8000` | Public root URL, used in discovery responses and `Content-Location` |
| `SPRINGBOARD_BIND` | `127.0.0.1:8000` | Listen address |
| `SPRINGBOARD_MAVEN_REPOSITORY_URL` | `https://repo1.maven.org/maven2/` | Repository to read jars from; empty turns Maven lookups off |
| `SPRINGBOARD_MAVEN_USERNAME`, `SPRINGBOARD_MAVEN_PASSWORD` | unset | HTTP Basic credential for a private repository (Nexus, Artifactory, or a user token) |
| `SPRINGBOARD_MAVEN_TOKEN` | unset | Bearer token for a private repository, instead of a user name and password |
| `SPRINGBOARD_MAVEN_PASSWORD_FILE`, `SPRINGBOARD_MAVEN_TOKEN_FILE` | unset | Read the password or token from a file (systemd credentials, Docker secrets) |
| `SPRINGBOARD_RESOLVE_WAIT_SECONDS` | `20` | How long a lookup of an unknown release waits |
| `SPRINGBOARD_MAX_PENDING_LOOKUPS` | `500` | Lookups queued before new ones are shed |
| `SPRINGBOARD_WORKER_CONCURRENCY` | `16` | Jobs and actuator polls talking to upstream at once |
| `SPRINGBOARD_REQUEST_TIMEOUT_SECONDS` | `30` | Hard per-request deadline |
| `SPRINGBOARD_UPSTREAM_TIMEOUT_SECONDS` | `30` | Timeout of one upstream HTTP request |
| `SPRINGBOARD_MAX_ARCHIVE_BYTES` | `268435456` | Largest jar downloaded whole, to a scratch file on disk, from a repository that ignores `Range` |
| `SPRINGBOARD_MISSING_RETRY_SECONDS` | `3600` | How long a missing jar is remembered |
| `SPRINGBOARD_ACTUATOR_TARGETS` | unset | Actuator targets file (TOML, below) |
| `SPRINGBOARD_ACTUATOR_POLL_SECONDS` | `900` | How often actuator targets are polled |
| `SPRINGBOARD_REFRESH_INTERVAL_SECONDS` | `604800` | How often every known product is checked for new versions (weekly); `0` turns it off |
| `SPRINGBOARD_SIGNATURE_VERIFICATION` | `true` | Verify the OpenPGP signatures (`.asc`) of stored jars and POMs |
| `SPRINGBOARD_KEYSERVER_URL` | `https://keys.openpgp.org/` | Keyserver (VKS API) signing keys are fetched from |
| `SPRINGBOARD_KEY_RECHECK_SECONDS` | `604800` | How often a signing key is fetched again, to notice a revocation |
| `SPRINGBOARD_TRUSTED_KEYS` | unset | TOML file of signing keys trusted per groupId prefix |
| `SPRINGBOARD_OSV_SCANNER_PATH` | `osv-scanner` | osv-scanner v2 binary; empty turns vulnerability scanning off |
| `SPRINGBOARD_OSV_BATCH_SIZE` | `50` | SBOMs per osv-scanner run |
| `SPRINGBOARD_OSV_TIMEOUT_SECONDS` | `120` | Longest one run over a batch may take |
| `SPRINGBOARD_OSV_SBOM_TIMEOUT_SECONDS` | `60` | Longest one run over a single SBOM may take, when a failed batch is retried one at a time |
| `SPRINGBOARD_OSV_RESCAN_SECONDS` | `86400` | How long a scan holds before the SBOM is scanned again |
| `SPRINGBOARD_OSV_SCAN_INTERVAL_SECONDS` | `3600` | How often the server looks for SBOMs due a scan |
| `SPRINGBOARD_STATS_CACHE_SECONDS` | `60` | How long `/stats` responses are cached |
| `SPRINGBOARD_USAGE_FLUSH_SECONDS` | `10` | How often usage counters are written from memory to the database |
| `SPRINGBOARD_POSTHOG_API_KEY` | empty | PostHog project key; empty turns analytics off ([Analytics](#analytics)) |
| `SPRINGBOARD_POSTHOG_HOST` | `https://t.sbomify.com` | PostHog ingestion host (sbomify's PostHog reverse proxy) |
| `SPRINGBOARD_POSTHOG_UI_HOST` | `https://us.posthog.com` | PostHog app host, which the browser SDK's links and toolbar open |
| `SPRINGBOARD_ADMIN_BIND` | `127.0.0.1:8001` | Listen address of the admin API used by `rusty-springboard queue`; must be loopback; empty turns it off |

Logging follows `RUST_LOG` (default `info`).

### Actuator targets

Expose the endpoint in each application (`management.endpoints.web.exposure.include=health,sbom`), then list the applications:

```toml
[[target]]
name = "orders"                                   # unique; letters, digits, . _ -
url = "https://orders.internal.example.com/actuator"
purl = "pkg:maven/com.example/orders"             # optional: the product, without a version
headers = { Authorization = "Bearer ..." }        # optional, for a secured actuator
```

Without `purl`, the product is the PURL of the `application` SBOM's `metadata.component`, which the CycloneDX Maven and Gradle plugins write. The version always comes from the SBOM. The file can hold credentials, so keep it readable only by the service.

```bash
SPRINGBOARD_ACTUATOR_TARGETS=targets.toml cargo run --release            # serve, polling every 15 minutes
SPRINGBOARD_ACTUATOR_TARGETS=targets.toml cargo run --release -- poll    # poll once and exit
```

Actuator URLs are never published: an actuator component has no distribution.

### Work queue

All upstream work on jars and actuator targets runs from a `jobs` table in DuckDB, inside the server process. Because the queue is in the database, a crash or restart doesn't lose work: jobs that were running are picked up again as soon as the server starts.

| Priority | Work |
|---|---|
| `0` interactive | A lookup of a release that isn't stored. Someone is waiting for it |
| `3` actuator | A scheduled poll of an actuator target, every `SPRINGBOARD_ACTUATOR_POLL_SECONDS` |
| `5` backfill | Archives or products an operator queued with `rusty-springboard queue backfill` |
| `9` refresh | The scheduled check for new versions, or `rusty-springboard queue refresh` |
| `10` signature | Verifying a stored jar's OpenPGP signature ([Signature verification](#signature-verification)) |

- **Order.** Lower priorities run first, and jobs of equal priority run oldest first.
- **Dedupe.** There is one job per archive. Queueing an archive that is already queued only raises its priority, and a raise also cancels any retry delay, so a lookup never waits behind a refresh job's backoff.
- **Leases.** A claimed job is leased for 10 minutes and may run for 9, so it's never run twice. Only one process ever writes to the database, so leases left behind at startup belong to a stopped process, and their jobs resume straight away.
- **Retries.** A job that fails upstream (network, `5xx`) is retried after 30 s, then 1, 2 and 4 minutes, and dropped after 5 attempts. A jar the repository doesn't have (`404`) isn't a failure: it is remembered as missing.
- **Scheduled refresh.** Every `SPRINGBOARD_REFRESH_INTERVAL_SECONDS`, the server reads `maven-metadata.xml` for every stored product and queues the versions it doesn't have yet. It does this for each kind of archive the product has: the plain jar, a `classifier`, or a `war`. Snapshot versions are skipped. The first start only starts the clock, and the time of the last refresh is kept in the database, so restarts don't delay or repeat it.

DuckDB allows only one writing process, so `rusty-springboard queue` doesn't open the database. It calls the running server's admin API on `SPRINGBOARD_ADMIN_BIND`, which listens on loopback only and is separate from the TEA listener:

```bash
rusty-springboard queue status                     # jobs per priority, running, waiting to retry
rusty-springboard queue refresh                    # check every known product for new versions now
rusty-springboard queue refresh --existing         # ...and re-resolve every stored jar
rusty-springboard queue refresh --limit 100        # check at most 100 products
rusty-springboard queue backfill purls.txt         # queue a list of PURLs at backfill priority (- for stdin)
```

A backfill list has one Maven PURL per line, and blank lines and `#` comments are ignored. A versioned PURL (`pkg:maven/com.example/orders@2.1.0`) queues that jar. An unversioned one (`pkg:maven/com.example/orders`, optionally with `classifier` or `type`) queues every version the repository lists. Jars that are already stored, or were recently found missing, are skipped. The answer counts what was queued and skipped, and lists invalid lines.

The same operations are plain HTTP, for scripts: `GET /queue`, `POST /queue/refresh?existing=true&limit=N`, and `POST /queue/backfill` with the list as the body.

`rusty-springboard lookup` and `poll` open the database themselves, so run them only while the server is stopped.

## Pages

Every release with an SBOM has a public page, server-rendered from the database only (never upstream), with the sbomify look pypi-tea uses:

| Path | Page |
|---|---|
| `/` | The stats dashboard ([Statistics](#statistics)); `/index.md` is its Markdown summary |
| `/packages` | Releases with SBOMs, 50 per page, `?format=CycloneDX` or `?format=SPDX`, `?page=N` (`/packages.md`) |
| `/package/<groupId>/<artifactId>/<version>` | One release: each jar's SBOMs with format, schema validation and download link, its signature check, and the known vulnerabilities across its SBOMs (`.md` and `.json` twins) |
| `/release/<product release UUID>` | The same page for a release whose product isn't a Maven artifact, such as an actuator target with `purl = "pkg:generic/…"`. A Maven release's UUID redirects to its `/package/…` page |
| `/llms.txt` | How agents should read the site |
| `/robots.txt`, `/sitemap.xml` | Crawlers: pages in, API out |

The groupId keeps its dots: `/package/org.example/orders/2.1.0`. Adding `.md` or `.json` gives the page as Markdown or JSON. The twins carry `X-Robots-Tag: noindex` and a canonical `Link` to the HTML page. Should a stored version itself end in `.md` or `.json`, its page wins over the twin. A release that is queued but not stored yet answers `503` with `Retry-After`, so crawlers come back.

- **Fast.** The listing is materialised in DuckDB (`listing`): dense positions per format family, so any listing page is a range read. A background task rebuilds it whenever stored content changes.
- **Cacheable.** Pages send `Cache-Control` with `stale-while-revalidate` and `stale-if-error`, so a CDN can serve them through an outage.
- **Sitemap.** `/sitemap.xml` is an index of shards of 10,000 pages, plus `/sitemap-pages.xml` for the home and listing pages.
  - A page keeps the shard it was first put in, and new pages fill the last shard, so a catalog change rewrites one shard.
  - A page's `lastmod` moves only when what it shows changes, tracked by a digest of its components (SBOMs, validation, signatures) and its vulnerability scans.
  - Responses are gzipped when the client accepts it.

## Statistics

The home page `/` is a live dashboard. It shows coverage, SBOM formats, schema validation, encodings, jar signatures, releases explored per day, and usage. It draws with Chart.js, served from `/static/vendor/` rather than a CDN (`assets/static/vendor/README.md` gives the versions and licences). Its data is plain JSON:

| Endpoint | Contents |
|---|---|
| `GET /stats` | Releases and jars explored and with SBOMs, SBOM formats, validation (valid / invalid / unchecked), encodings, signature statuses |
| `GET /stats/timeseries` | The last 30 days: releases explored and with SBOMs, and SBOM formats, per day |
| `GET /stats/usage` | Lookups by PURL (total, top 20, by `classifier` / `type` qualifier, per day, the last 100), hits per TEA endpoint |
| `GET /stats/invalid-sboms` | Stored SBOMs that fail their schema, with the first error |

- **O(1).** Catalog totals are running counters, updated in the same transaction as each stored release or signature result. So `/stats` costs the same however large the catalog is.
- **Usage.** Usage is counted in memory and written in one transaction every `SPRINGBOARD_USAGE_FLUSH_SECONDS`, so counting never waits for the database writer. A failed write is retried at the next flush.
- **Caching.** Responses are cached for `SPRINGBOARD_STATS_CACHE_SECONDS`.

## Analytics and error tracking

### Analytics

With `SPRINGBOARD_POSTHOG_API_KEY` set, the server sends usage events to [PostHog](https://posthog.com), so we can see how the service is used. It's off by default. pypi-tea ships sbomify's key as its default; set it here in the deployment.

Nobody signs in, so events are anonymous and create no person profiles. On the server, a client's id is a keyed hash of its IP and User-Agent that changes daily. The key is a random salt kept in the database. Neither the IP nor the User-Agent is sent; only the client family and version parsed from the User-Agent (`libtea`, `curl`, `java`, `browser`, ...) are. The IP is the first `X-Forwarded-For` entry behind a proxy.

Events are queued in memory and uploaded in batches by a background task. A full queue drops events, and a failed upload is logged and dropped, so analytics can never fail or slow a request.

| Event | Sent by | Properties |
|---|---|---|
| `tea_api_called` | API | `endpoint`, `status_code`, `versioned_url`, `duration_ms`, `client`, `client_version`, `path` |
| `sbom_lookup` | API | `package`, `version`, `classifier`, `type`, `has_sbom`, `component_count`, `sbom_count`, `sbom_formats`, `has_invalid_sbom`, `signed` |
| `sbom_lookup_failed` | API | `reason`: `invalid_purl`, `unversioned`, `unsupported_tei`, `not_found`, `pending`, `overloaded`, `upstream_error`; plus `package`, `version` |
| `sbom_downloaded` | API | `artifact_uuid`, `package`, `version`, `media_type`, `size_bytes` |
| `release_indexed` | queue | Only releases indexed because someone looked them up: `package`, `version`, `archive`, `in_repository`, `has_sbom`, `sbom_count`, `sbom_formats`, `attempts`, `duration_ms` |
| `$pageview`, `$pageleave` | browser | Tagged with `page_type` (`dashboard`, `package`, `package_list`, `not_found`, `package_pending`) and the page's `package`, `version`, `sbom_formats`, `signed` or `filter_format` / `page` |
| `sbomify_cta_clicked` | browser | Clicks through to sbomify: `cta` is `start_free`, `learn_more`, `product` or `sign_in`; `placement` |
| `sbom_download_clicked`, `package_clicked`, `package_list_filtered`, `package_list_paginated`, `hero_cta_clicked`, `code_copied`, `page_tool_used`, `external_link_clicked`, `nav_clicked` | browser | From `data-ph-*` attributes on the clicked element |

Pages and SBOM downloads are mostly answered by the edge cache, so their server-side events only count cache misses. The browser events cover what visitors do on the site. To tag a new element, give it `data-ph-event="name"` and a `data-ph-<property>` attribute for each property.

### Error tracking

Error tracking uses Sentry's own variables. `error!` logs become Sentry events. Every event carries a `component` tag: `api` for requests, or the background task's name (`queue`, `refresh`, `osv`, `keys`, `pages`, `usage`, `actuator`, `admin`).

| Variable | Default | Description |
|---|---|---|
| `SENTRY_DSN` | unset | Sentry DSN; unset turns error tracking off |
| `SENTRY_ENVIRONMENT` | `production` | Sentry environment name |
| `SENTRY_TRACES_SAMPLE_RATE` | `0.01` | Share of requests sent as performance traces |
| `SENTRY_SEND_DEFAULT_PII` | `false` | Attach request headers and client IPs to events |

## TEA endpoints

rusty-springboard serves [TEA 1.0.0](https://github.com/CycloneDX/transparency-exchange-api). `/.well-known/tea` advertises it at `/v1.0.0`, and the same API also answers at the root.

| Endpoint | Description |
|---|---|
| `GET /discovery?tei=...` or `?purl=...` | Resolve a `purl` TEI or a PURL to its product release |
| `GET /products` | List or search products (`idType=PURL`, `idValue`) |
| `GET /product/{uuid}` | Get a product |
| `GET /product/{uuid}/releases` | List releases for a product |
| `GET /productReleases` | List or search product releases |
| `GET /productRelease/{uuid}` | Get a product release with its latest collection |
| `GET /productRelease/{uuid}/collection/latest`, `/collections`, `/collection/{version}` | Collections |
| `GET /components` | List or search components (jars) |
| `GET /component/{uuid}`, `/component/{uuid}/releases` | A component and its release |
| `GET /componentReleases` | List or search component releases |
| `GET /componentRelease/{uuid}` | Get a component release with its latest collection |
| `GET /componentRelease/{uuid}/collection/latest`, `/collections`, `/collection/{version}` | Collections |
| `GET /artifact/{uuid}/latest`, `/artifact/{uuid}/{version}` | Get an artifact (SBOM) |
| `GET /artifact/{uuid}/latest/download`, `/artifact/{uuid}/{version}/download` | Download the SBOM |
| `GET /healthz` | `200` when the database answers |

How rusty-springboard fills in what TEA leaves to the server. These choices match pypi-tea's:

- **PURLs.** `pkg:maven/<groupId>/<artifactId>@<version>` names the release's main jar. The `classifier` qualifier selects another jar of the release, for example `?classifier=exec` when the repackaged jar is published beside the plain one, and `type=war` selects a war. `repository_url` is ignored, because only the configured repository is ever read. Non-Maven PURLs find only what actuators reported. A `-SNAPSHOT` version resolves to its latest build ([Snapshots](#snapshots)).
- **Paging.** Lists take `pageSize` (1 to 100, default 25) and return `hasNext` and `nextPageToken`. A token only works with the path, filters and sort that produced it. Otherwise the answer is `400 INVALID_PAGE_TOKEN`.
- **Sorting.** `sortField` and `sortOrder` follow the spec, and ties are broken by `uuid`. Versions sort as strings. Across the whole catalog, `/productReleases` and `/componentReleases` sort only by `createdDate`; any other `sortField` there is `400 INVALID_REQUEST`.
- **Dates.** `createdDate` is when rusty-springboard first stored the release. `releaseDate` is the jar's `Last-Modified` in the repository.
- **Artifacts.** The server hosts the SBOM itself, so its format has no `url`, and clients download it from `/artifact/{uuid}/{version}/download`. That URL sends a strong `ETag` and answers `If-None-Match` with `304`. No SBOM has a signature, so the signature downloads answer `404 SIGNATURE_NOT_FOUND`.
- **Collection history.** A collection starts at version `1` (`INITIAL_RELEASE`). It gets a new version whenever the release's SBOMs change under the same release version: an actuator redeploy, a new snapshot build, a refresh that finds a changed archive, or a jar added to the release later. The update reason is `ARTIFACT_UPDATED`, `ARTIFACT_ADDED` or `ARTIFACT_REMOVED`.
  - An SBOM whose content changed keeps its UUID and gets the next artifact version.
  - Earlier collections stay listed under `/collections` and at `/collection/{version}`, with their artifacts at their own versions, and the earlier content stays downloadable.
  - A re-read that finds the same content changes nothing.
- **Lifecycle (CLE).** Neither source publishes lifecycle data, so the `/cle` endpoints answer `404 NOT_IMPLEMENTED`.

## Example

```bash
curl "http://localhost:8000/v1.0.0/discovery?purl=pkg:maven/com.example/orders@2.1.0"
curl "http://localhost:8000/v1.0.0/products?idType=PURL&idValue=pkg:maven/com.example/orders"
```

Or with [`libtea-client`](https://github.com/sbomify/libtea-rs):

```rust
use libtea_client::Client;
use libtea_client::core::{DestinationPolicy, url::Url};

let root = Url::parse("http://localhost:8000")?;
let client = Client::builder().destination_policy(DestinationPolicy::allow_origin(&root)?).build()?;
let service = client.service(root.as_str(), "1.0.0")?;
let found = service.discover_identifier(None, Some("pkg:maven/com.example/orders@2.1.0")).await?;
let release = service.get_product_release(found[0].product_release).await?;
```

`DestinationPolicy::allow_origin` is only needed for a local `http` server: by default the client talks to public HTTPS hosts only.

## Data model

| Spring Boot concept | TEA entity | Identified by | UUID derived from |
|---|---|---|---|
| Application (`groupId:artifactId`) | Product | `pkg:maven/<groupId>/<artifactId>` | the PURL |
| Version | ProductRelease | `pkg:maven/<groupId>/<artifactId>@<version>` | PURL and version |
| Jar (or war) in the repository | Component + ComponentRelease, with the jar as its distribution | the jar's PURL, with `classifier` / `type` | `maven:<g>:<a>:<v>:<classifier>:<type>` |
| A running application at one version | Component + ComponentRelease | `<target> (actuator)` | `actuator:<target>:<version>` |
| SBOM in the jar, or actuator SBOM id | Artifact | member path or id | the component key and path |

All UUIDs are deterministic (UUID v5 with a fixed namespace), so they're stable across requests, restarts and rebuilt databases.

## Deployment

rusty-springboard is one process. DuckDB allows one writing process, so the work queue, scheduled refresh, vulnerability scans, key re-checks and page upkeep all run inside it. There are no separate worker or timer units to run, unlike pypi-tea.

### systemd

```bash
sudo ./deploy/setup.sh            # build from this checkout, install, enable the service
sudo ./deploy/setup.sh ./rusty-springboard   # or install a binary you already have
sudoedit /etc/rusty-springboard/env           # SPRINGBOARD_SERVER_ROOT_URL=https://tea.example.com, ...
sudo systemctl restart rusty-springboard
rusty-springboard health                      # exits 0 when /healthz answers
```

`deploy/rusty-springboard.service` runs the server as a transient user (`DynamicUser`), with its state in `/var/lib/rusty-springboard` (`StateDirectory`). It listens on `127.0.0.1:8000`, with the admin API on `127.0.0.1:8001`, and is hardened: `ProtectSystem=strict`, `NoNewPrivileges`, no capabilities, a system-call filter and more. `systemd-analyze security` rates it 1.4 ("OK").

Vulnerability scans use `/usr/local/bin/osv-scanner` if it is there. `sudo rusty-springboard queue status` works on the host, through the admin API.

### Container image

```bash
docker run -d --name springboard -p 8000:8000 -v springboard:/data   -e SPRINGBOARD_SERVER_ROOT_URL=https://tea.example.com ghcr.io/sbomify/rusty-springboard:VERSION
docker exec springboard rusty-springboard queue status
```

- **What's in it.** The image is distroless (glibc, `libstdc++`, CA certificates, no shell) and runs as user `65532`. State lives in the `/data` volume.
- **Health and scanning.** A `HEALTHCHECK` runs `rusty-springboard health`. Vulnerability scanning is off in the image; mount `osv-scanner` and set `SPRINGBOARD_OSV_SCANNER_PATH` to turn it on.
- **How it's built.** `.github/workflows/image.yml` builds it from base images pinned by digest, using only first-party actions. It runs for every published final release (tag `vX.Y.Z` equal to `Cargo.toml`'s version, CalVer `YY.MM.PATCH` as in libtea-rs). It smoke-tests the image, pushes one tag (tags are never moved), and attests both its build provenance and a CycloneDX SBOM of the crate. Pull requests that change the image build and smoke-test it, without pushing.
- **Reproducible.** The image is built with BuildKit (pinned by digest), with `SOURCE_DATE_EPOCH` set to the commit time and every timestamp rewritten to it (`.github/scripts/build-image.sh`). The same commit therefore gives the same image digest. Pull requests that change the image build it twice from scratch and fail if the two digests differ, so anyone can rebuild a published tag and compare.

Check an image before running it:

```bash
gh attestation verify oci://ghcr.io/sbomify/rusty-springboard:VERSION --repo sbomify/rusty-springboard \
  --signer-workflow sbomify/rusty-springboard/.github/workflows/image.yml
```

### Release binaries

Every published release also carries `rusty-springboard-VERSION-x86_64-unknown-linux-gnu.tar.gz` and `…-aarch64-unknown-linux-gnu.tar.gz`, with `SHA256SUMS`, built by `.github/workflows/release.yml`.
- **Build.** Each binary is the Dockerfile's `binary` stage, built natively on each architecture. The build is reproducible, and the tarball is too (sorted entries, fixed owner and mtime, `gzip -n`).
- **Requirements.** A glibc Linux as new as Debian 12, and `libstdc++`.
- **Attestation.** The tarballs and `SHA256SUMS` carry a build provenance attestation.

```bash
gh attestation verify rusty-springboard-VERSION-x86_64-unknown-linux-gnu.tar.gz --repo sbomify/rusty-springboard \
  --signer-workflow sbomify/rusty-springboard/.github/workflows/release.yml
tar -xzf rusty-springboard-VERSION-x86_64-unknown-linux-gnu.tar.gz
sudo ./deploy/setup.sh rusty-springboard-VERSION-x86_64-unknown-linux-gnu/rusty-springboard
```

### Backups

Back up `springboard.duckdb` and `sboms/` **together**. The database names SBOM files by their SHA-256, so a database restored without its files (or with older ones) points at content that isn't there.

Two ways to take a consistent copy:

- **Stop the service and copy.** Stop it (`systemctl stop rusty-springboard`, or `docker stop`), copy the directory, and start it again. Work that was in flight resumes at the next start.
- **Snapshot the filesystem.** Snapshot the volume (LVM, ZFS, a cloud disk) with the server running, then copy from the snapshot.

The files are written once and never changed, so an incremental copy of `sboms/` is cheap.

### Reverse proxy

Put the server behind a proxy that terminates TLS, and set `SPRINGBOARD_SERVER_ROOT_URL` to the public URL:

- **Client address.** Pass the client's address in `X-Forwarded-For`. It is only ever hashed into the anonymous analytics id.
- **Caching.** Responses carry `Cache-Control` (pages, sitemaps, downloads with `ETag`), so a caching proxy or CDN can serve most traffic.
- **Admin API.** It stays on loopback and must never be proxied.

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_read_timeout 60s;
}
```

### Health check

`GET /healthz` answers `200 ok` when the database answers, and `rusty-springboard health` checks it from the same host or container. A load balancer can use it.

## Development

```bash
cargo test                                   # unit and integration tests; no network needed
cargo clippy --all-targets -- -D warnings    # clippy::pedantic is on in Cargo.toml
cargo fmt --all
cargo deny check
```

The integration tests run the real server against a fake Maven repository (wiremock, with `Range` support) and fake actuators, and drive it with `libtea-client`.

MSRV is Rust 1.89. DuckDB is compiled from source (C++, bundled), so a cold build takes several minutes; `Cargo.toml` turns off its debug info, which would otherwise be gigabytes.

### libtea dependency

The responses are built from [`libtea-core`](https://github.com/sbomify/libtea-rs) models, and the tests use `libtea-client`. Building models outside `libtea-core` needs the public constructors from [sbomify/libtea-rs#118](https://github.com/sbomify/libtea-rs/pull/118), which are on libtea-rs `master` but not released yet, so `Cargo.toml` pins both crates with `rev` to a libtea-rs commit that includes it, and `deny.toml` allows only the sbomify/libtea-rs git source. The pinned commit also has the server conformance checks ([sbomify/libtea-rs#134](https://github.com/sbomify/libtea-rs/pull/134)); move the pin to its merge commit once that lands. Once a `libtea-core` release has them, switch both to crates.io and drop the `allow-git` entry.

### Conformance

`tests/conformance.rs` runs the TEA conformance suite of libtea-rs (`libtea_client::conformance`, the same 28 checks as py-libtea's, which pypi-tea's test suite runs) against the real server. It uses a wiremock Maven repository, the embedded server and the `/v1.0.0` mount, starting from a PURL TEI. Every check passes except the five CLE checks, which are skipped because Maven publishes no lifecycle data, so the server answers CLE with `NOT_IMPLEMENTED`. Any other skip fails the test.

## License

Apache-2.0
