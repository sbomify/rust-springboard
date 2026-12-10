# SBOMs for Spring Boot applications

rusty-springboard serves the SBOMs Spring Boot (3.3+) applications embed in their jars (`META-INF/sbom/`) and serve from `/actuator/sbom`, over the [Transparency Exchange API](https://github.com/CycloneDX/transparency-exchange-api) (TEA). Each SBOM is validated against its schema, the jar's OpenPGP signature is checked, and the SBOMs are scanned for known vulnerabilities. Every page is also available as Markdown: add `.md` to its URL.

## Coverage

- Releases with an SBOM: {{ releases | thousands }}
- With a CycloneDX SBOM: {{ cyclonedx | thousands }}
- With an SPDX SBOM: {{ spdx | thousands }}

## Browse

- [All releases with SBOMs]({{ server_root_url }}/packages.md)
- [CycloneDX SBOMs]({{ server_root_url }}/packages.md?format=CycloneDX)
- [SPDX SBOMs]({{ server_root_url }}/packages.md?format=SPDX)

## Query with TEA

```
pip install 'libtea[cli]'
tea-cli search-releases --id-type PURL --id-value 'pkg:maven/<groupId>/<artifactId>@<version>' --base-url {{ server_root_url }}/v{{ tea_version }}
```

A release that hasn't been looked up before is read from its Maven repository on the first TEA query.

---
From rusty-springboard by sbomify: {{ server_root_url }}/
