# Vendored SBOM schemas

The official JSON schemas that `src/validate.rs` checks stored SBOMs against. They are embedded in the binary with `include_str!`. Don't edit them: replace them with a newer upstream copy.

| Files | Source | Licence |
|---|---|---|
| `cyclonedx/bom-1.4.schema.json`, `bom-1.5…`, `bom-1.6…`, `spdx.schema.json`, `jsf-0.82.schema.json` | [CycloneDX/specification](https://github.com/CycloneDX/specification) `schema/`, commit `268705713f7096049b94bff0ad7a069ed693c350` | Apache-2.0 (`cyclonedx/LICENSE`) |
| `spdx/spdx-2.3.schema.json` | [spdx/spdx-spec](https://github.com/spdx/spdx-spec) `schemas/spdx-schema.json` on `support/2.3`, commit `6f2cb47d13db19b12c23885573b22ef32ec1ada5` | CC-BY-3.0 (`spdx/LICENSE`) |
| `spdx/spdx-2.2.schema.json` | spdx/spdx-spec `schemas/spdx-schema.json` on `development/v2.2.2`, commit `4694d1fe63ecd269262c26bd4370d4e11e6f7f8f` | CC-BY-3.0 (`spdx/LICENSE`) |
