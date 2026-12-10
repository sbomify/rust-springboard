# Deferred

What pypi-tea does that rusty-springboard doesn't yet, and other things left out of the first version.

## From pypi-tea

- **A TEA conformance suite** run against the server: libtea-rs's `libtea conformance` reports on the client, it does not check a server.

## Other

- **Reader connection pool.** One DuckDB connection behind a mutex is enough for index lookups; a pool of read-only connections would let reads proceed during a write.
- **Collection history for actuator targets.** A re-poll at the same version replaces the SBOMs in place, keeping version 1. Bumping the collection version (`ARTIFACT_UPDATED`) when content changes would be more faithful to TEA.
- **CycloneDX sidecar SBOMs** published next to jars (`<artifact>-<version>-cyclonedx.json`) by the CycloneDX Maven plugin, for projects that publish the SBOM rather than embed it.
- **Snapshot versions**, which repositories publish under timestamped file names listed in `maven-metadata.xml`.
- **Nested SBOMs**: SBOMs inside `BOOT-INF/lib/*.jar` dependencies.
- **Repository authentication** for private Nexus or Artifactory instances.
- **Separate API and worker processes**, as pypi-tea has. DuckDB allows one writing process, so the queue runs inside the server; scaling out would need a different database.
- **Schema validation of XML and tag-value SBOMs** (CycloneDX XML, SPDX tag-value and RDF), and of SPDX 3. Only CycloneDX JSON 1.4–1.6 and SPDX JSON 2.2–2.3 are checked. `uniqueItems`, `iri-reference` / `idn-email` formats, and rules no schema keyword expresses (unique `bom-ref`s) aren't checked either.
- **Signatures beyond the main jar and POM**: classifier jars are checked the same way (they are their own components), but `-sources` / `-javadoc` jars and `.module` files aren't. Signing keys aren't matched against any list of trusted keys per groupId.
- **Vulnerability findings in TEA responses.** They are served on the non-TEA `/vulnerabilities` endpoint (and will be on the pages); TEA 1.0.0 has no field for them. A Windows stand-in for osv-scanner in the tests (they run on Unix only).
- **Pages for non-Maven products.** Pages are addressed by Maven coordinates; an actuator target whose product PURL isn't `pkg:maven/...` is served over TEA only.
- **A reproducible image.** The container image is built with `docker build` from digest-pinned base images, not byte-for-byte reproducibly as libtea-rs's is (that needs a static musl binary, which DuckDB's C++ makes awkward). It is attested (provenance and SBOM) instead. Release binaries (tarballs) aren't published either; `deploy/setup.sh` builds from source or takes a binary.
- **Refreshing actuator targets through the queue.** Actuator polls run on their own timer, sharing only the upstream concurrency limit with jobs.
