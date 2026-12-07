//! SBOM format detection, from the content, never the file name.

use serde_json::Value;

/// CycloneDX JSON media type.
pub const CYCLONEDX_JSON: &str = "application/vnd.cyclonedx+json";
/// CycloneDX XML media type.
pub const CYCLONEDX_XML: &str = "application/vnd.cyclonedx+xml";
/// SPDX JSON media type.
pub const SPDX_JSON: &str = "application/spdx+json";
/// SPDX tag-value media type.
pub const SPDX_TAG_VALUE: &str = "text/spdx";
/// SPDX RDF/XML media type.
pub const SPDX_RDF: &str = "application/spdx+rdf";

/// A recognised SBOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// Format and version, for example `CycloneDX/1.6` or `SPDX/2.3`.
    pub format: String,
    /// IANA media type.
    pub media_type: &'static str,
}

impl Detected {
    fn new(format: String, media_type: &'static str) -> Self {
        Self { format, media_type }
    }
}

/// Detect the format of an SBOM. `None` when the content is not a CycloneDX or SPDX document.
#[must_use]
pub fn detect(content: &[u8]) -> Option<Detected> {
    let text = std::str::from_utf8(content).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).trim_start();
    match text.as_bytes().first()? {
        b'{' => detect_json(text),
        b'<' => detect_xml(text),
        _ => detect_spdx_tag_value(text),
    }
}

fn detect_json(text: &str) -> Option<Detected> {
    let doc: Value = serde_json::from_str(text).ok()?;
    let obj = doc.as_object()?;
    let str_field = |k: &str| obj.get(k).and_then(Value::as_str);
    if str_field("bomFormat") == Some("CycloneDX") {
        let version = str_field("specVersion").unwrap_or("unknown");
        return Some(Detected::new(format!("CycloneDX/{version}"), CYCLONEDX_JSON));
    }
    if let Some(version) = str_field("spdxVersion").and_then(|v| v.strip_prefix("SPDX-")) {
        return Some(Detected::new(format!("SPDX/{version}"), SPDX_JSON));
    }
    // SPDX 3: JSON-LD with an SpdxDocument in its @graph.
    let is_spdx3 = obj
        .get("@context")
        .and_then(Value::as_str)
        .is_some_and(|c| c.contains("spdx.org"))
        || obj.get("@graph").and_then(Value::as_array).is_some_and(|g| {
            g.iter()
                .any(|n| n.get("type").and_then(Value::as_str) == Some("SpdxDocument"))
        });
    is_spdx3.then(|| Detected::new("SPDX/3.0".to_owned(), SPDX_JSON))
}

/// The root element's start tag, after the prolog, comments and doctype.
fn root_start_tag(text: &str) -> Option<&str> {
    let mut rest = text;
    loop {
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix("<?") {
            rest = &r[r.find("?>")? + 2..];
        } else if let Some(r) = rest.strip_prefix("<!--") {
            rest = &r[r.find("-->")? + 3..];
        } else if let Some(r) = rest.strip_prefix("<!") {
            rest = &r[r.find('>')? + 1..];
        } else {
            let r = rest.strip_prefix('<')?;
            return Some(&r[..r.find('>')?]);
        }
    }
}

fn detect_xml(text: &str) -> Option<Detected> {
    let tag = root_start_tag(text)?;
    if let Some(at) = tag.find("cyclonedx.org/schema/bom/") {
        let version: String = tag[at + 25..]
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let version = if version.is_empty() {
            "unknown".to_owned()
        } else {
            version
        };
        return Some(Detected::new(format!("CycloneDX/{version}"), CYCLONEDX_XML));
    }
    let mut end = text.len().min(4096);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let head = &text[..end];
    (tag.contains("rdf") && head.contains("spdx.org")).then(|| Detected::new("SPDX/unknown".to_owned(), SPDX_RDF))
}

fn detect_spdx_tag_value(text: &str) -> Option<Detected> {
    text.lines().take(20).find_map(|line| {
        let version = line.trim().strip_prefix("SPDXVersion:")?.trim();
        let version = version.strip_prefix("SPDX-").unwrap_or(version);
        Some(Detected::new(format!("SPDX/{version}"), SPDX_TAG_VALUE))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyclonedx_json() {
        let d = detect(br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}"#).unwrap();
        assert_eq!(d, Detected::new("CycloneDX/1.6".into(), CYCLONEDX_JSON));
        // A UTF-8 BOM and leading whitespace are fine.
        assert!(detect("\u{feff}\n {\"bomFormat\":\"CycloneDX\"}".as_bytes()).is_some());
    }

    #[test]
    fn spdx() {
        assert_eq!(detect(br#"{"spdxVersion":"SPDX-2.3"}"#).unwrap().format, "SPDX/2.3");
        assert_eq!(
            detect(br#"{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}"#)
                .unwrap()
                .format,
            "SPDX/3.0"
        );
        let tv = detect(b"SPDXVersion: SPDX-2.2\nDataLicense: CC0-1.0\n").unwrap();
        assert_eq!((tv.format.as_str(), tv.media_type), ("SPDX/2.2", SPDX_TAG_VALUE));
    }

    #[test]
    fn cyclonedx_xml() {
        let xml = br#"<?xml version="1.0"?>
<!-- generated -->
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"></bom>"#;
        assert_eq!(
            detect(xml).unwrap(),
            Detected::new("CycloneDX/1.5".into(), CYCLONEDX_XML)
        );
    }

    #[test]
    fn not_sboms() {
        for content in [
            &b"{}"[..],
            b"[1,2]",
            b"<html></html>",
            b"Manifest-Version: 1.0",
            b"\xff\xfe",
            b"",
        ] {
            assert_eq!(detect(content), None);
        }
    }

    #[test]
    fn xml_prefix_limit_may_split_a_multibyte_character() {
        let xml = format!("<rdf>{}éspdx.org</rdf>", " ".repeat(4090));
        assert_eq!(detect(xml.as_bytes()), None);
    }
}
