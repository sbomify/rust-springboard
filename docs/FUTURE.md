# Deferred

What pypi-tea does that rusty-springboard doesn't yet, and other things left out of the first version.

## From pypi-tea


## Other

- **Separate API and worker processes**, as pypi-tea has. DuckDB allows one writing process, so the queue runs inside the server; scaling out would need a different database.
- **Schema validation of CycloneDX XML and SPDX RDF.** They need an XML Schema (XSD) and an RDF/SHACL validator, and Rust has no streaming one: they are stored unchecked. SPDX 3.0.0 documents too (only the 3.0.1 schema is vendored); and `unevaluatedProperties` is approximated statically (see the README).
- **A reproducible image.** The container image is built with `docker build` from digest-pinned base images, not byte-for-byte reproducibly as libtea-rs's is (that needs a static musl binary, which DuckDB's C++ makes awkward). It is attested (provenance and SBOM) instead. Release binaries (tarballs) aren't published either; `deploy/setup.sh` builds from source or takes a binary.
