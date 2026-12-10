# {% if active_format %}{{ active_format }} SBOMs{% else %}Spring Boot applications with SBOMs{% endif %}


{{ total | thousands }} Spring Boot release{{ "s" if total != 1 }} ship{{ "s" if total == 1 }} {% if active_format %}a {{ active_format }}{% else %}an{% endif %} SBOM. Page {{ page }} of {{ total_pages }}; each release links to its page, and adding `.md` to that URL gives the page as Markdown.

{% for pkg in packages %}
- [{{ pkg.name }} {{ pkg.version }}]({{ server_root_url }}{{ pkg.path }}): {{ pkg.formats | join(", ") }}
{% endfor %}

{% if prev_query or next_query %}
{% if prev_query %}
- Previous page: {{ server_root_url }}/packages.md{{ prev_query }}
{% endif %}
{% if next_query %}
- Next page: {{ server_root_url }}/packages.md{{ next_query }}
{% endif %}

{% endif %}
---
From rusty-springboard by sbomify: {{ canonical_url }}
