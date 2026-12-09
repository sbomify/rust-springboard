# Deferred

What pypi-tea does that rusty-springboard doesn't yet, and other things left out of the first version.

## From pypi-tea

- **HTML, Markdown and JSON pages** per release, `/packages` browsing, `llms.txt`, sitemap.
- **Statistics** (`/stats`, dashboard) and usage counters.
- **Analytics** (PostHog) and **error tracking** (Sentry).
- **Vulnerability scanning** of stored SBOMs with osv-scanner.
- **Schema validation** of SBOMs (pypi-tea validates CycloneDX and SPDX JSON). rusty-springboard detects the format only.
- **Scheduled refresh**: re-checking known products for new versions (`maven-metadata.xml`) and backfill.
- **Separate API and worker processes** over a shared jobs table. Here, resolution runs in-process, bounded by a semaphore and the pending limit; a restart loses in-flight resolutions (lookups simply start them again).
- **Deployment files** (systemd units, setup script), and a container image.
- **A TEA conformance suite** run against the server: libtea-rs's `libtea conformance` reports on the client, it does not check a server.

## Other

- **Reader connection pool.** One DuckDB connection behind a mutex is enough for index lookups; a pool of read-only connections would let reads proceed during a write.
- **Collection history for actuator targets.** A re-poll at the same version replaces the SBOMs in place, keeping version 1. Bumping the collection version (`ARTIFACT_UPDATED`) when content changes would be more faithful to TEA.
- **CycloneDX sidecar SBOMs** published next to jars (`<artifact>-<version>-cyclonedx.json`) by the CycloneDX Maven plugin, for projects that publish the SBOM rather than embed it.
- **Snapshot versions**, which repositories publish under timestamped file names listed in `maven-metadata.xml`.
- **Nested SBOMs**: SBOMs inside `BOOT-INF/lib/*.jar` dependencies.
- **Repository authentication** for private Nexus or Artifactory instances.
