# SBOM for {{ name }} {{ version }}

The Spring Boot application {{ name }} {{ version }} ships {{ sbom_count }} SBOM file{{ "s" if sbom_count != 1 }} ({{ formats | join(", ") }}), embedded in its jar under `META-INF/sbom/` or served from a running application's `/actuator/sbom`.
{%- if has_verified_signature %} Its jar's OpenPGP signature verifies.{% endif %}


- Package URL (PURL): `{{ purl }}`
{% if spring_boot_version %}
- Spring Boot: {{ spring_boot_version | md }}
{% endif %}
{% if release_date %}
- Published: {{ release_date }}
{% endif %}
{% if repository_url %}
- Maven repository: <{{ repository_url | md_url }}>
{% endif %}

## SBOMs

{% for component in components %}
### {{ component.name | md }}

{% if component.signature and component.signature.status == "verified" %}
OpenPGP signature verified: signed by key `{{ component.signature.fingerprint }}`{% if component.signature.user_ids %} ({{ component.signature.user_ids | join(", ") | md(200) }}){% endif %}. This says which key signed the jar, not that the key belongs to the project.
{%- if component.signature.trust == "trusted" %} The key is on the trusted list for this groupId.{% elif component.signature.trust == "untrusted" %} This groupId has a trusted-key list, and the key is **not** on it.{% endif %}


{% elif component.signature and component.signature.status == "failed" %}
OpenPGP signature failed verification{% if component.signature.reason %}: {{ component.signature.reason | md(300) }}{% endif %}.

{% endif %}
{% if component.signature and component.signature.files %}
Other signed files: {% for name, status in component.signature.files | items %}{{ name }} {{ status }}{% if not loop.last %}, {% endif %}{% endfor %}.

{% endif %}
{% for sbom in component.sboms %}
- [{{ sbom.path | md }}]({{ sbom.download_url_abs }}): {{ sbom.format or "unknown format" }}, `{{ sbom.media_type }}`, {% if sbom.valid is none %}not validated{% elif sbom.valid %}valid{% else %}fails schema validation ({{ sbom.validation_error | md(200) }}){% endif %}{% if sbom.vulnerability_count is not none %}, {% if sbom.vulnerability_count %}{{ sbom.vulnerability_count }} known vulnerabilit{{ "y" if sbom.vulnerability_count == 1 else "ies" }}{% else %}no known vulnerabilities{% endif %}{% endif %}

{% endfor %}

{% endfor %}
{% if vulnerability_scan.scanned_sboms %}
## Known vulnerabilities

Components listed in these SBOMs, matched against the [OSV database](https://osv.dev/){% if vulnerability_scan.scanned_at %} as of {{ vulnerability_scan.scanned_at }}{% endif %}{% if vulnerability_scan.scanned_sboms < vulnerability_scan.total_sboms %} ({{ vulnerability_scan.scanned_sboms }} of {{ vulnerability_scan.total_sboms }} SBOMs scanned so far){% endif %}.

{% if vulnerabilities %}
| Vulnerability | Severity | Component | Fixed in | Summary |
|---|---|---|---|---|
{% for v in vulnerabilities %}
| [{{ v.id | md }}]({{ v.url | md_url }}) | {{ v.severity }}{% if v.score %} ({{ v.score }}){% endif %} | {{ v.package | md }} {{ v.version | md }} ({{ v.ecosystem | md }}) | {{ v.fixed | join(", ") | md if v.fixed else "none listed" }} | {{ v.summary | md(200) }} |
{% endfor %}
{% else %}
OSV has no known vulnerabilities for the components these SBOMs list.
{% endif %}

{% endif %}
## Fetch it over TEA

This SBOM is served over the [Transparency Exchange API](https://github.com/CycloneDX/transparency-exchange-api) (TEA). With the `libtea` client:

```
pip install 'libtea[cli]'
tea-cli search-releases --id-type PURL --id-value '{{ purl }}' --base-url {{ server_root_url }}/v{{ tea_version }}
```

Machine-readable copy of this page: {{ canonical_url }}.json

---
From rusty-springboard by sbomify: {{ canonical_url }}
