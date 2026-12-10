//! SBOM format detection, from the content, never the file name.
//!
//! An SBOM is untrusted input of any size, so detection never needs the whole document in memory.
//! XML and SPDX tag-value are recognised from the start of the content (the prefix a
//! [`StagedBlob`](crate::blobs::StagedBlob) keeps). JSON is read in one streaming pass that keeps
//! only a few short top-level fields and `metadata.component`; every other value is skipped as it
//! is parsed, without being buffered. That pass also checks the whole document is well-formed JSON.

use std::fmt;
use std::io::Read;

use serde::Deserialize;

use crate::validate::Validation;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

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

/// The subject of an SBOM: its `metadata.component` (CycloneDX JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subject {
    /// `metadata.component.name`.
    pub name: Option<String>,
    /// `metadata.component.version`.
    pub version: Option<String>,
    /// `metadata.component.purl`.
    pub purl: Option<String>,
}

/// What [`inspect`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    /// The format.
    pub detected: Detected,
    /// The document's subject, if it names one.
    pub subject: Subject,
    /// Schema validation. [`inspect`] leaves it [`Validation::NotChecked`]; validating takes a second
    /// streaming pass ([`crate::jar::inspect_staged`] does both).
    pub validation: Validation,
}

/// Longest string kept from a JSON document (a format, version, name or PURL). A longer one makes
/// the document unrecognised.
const MAX_FIELD_BYTES: usize = 4096;

/// The valid UTF-8 start of `prefix`. A multi-byte character cut by the end of the prefix is
/// dropped; invalid UTF-8 anywhere else is `None`.
fn utf8_prefix(prefix: &[u8]) -> Option<&str> {
    match std::str::from_utf8(prefix) {
        Ok(text) => Some(text),
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&prefix[..e.valid_up_to()]).ok(),
        Err(_) => None,
    }
}

/// Recognise an SBOM from the start of its content, `prefix`, and `full`, which opens a stream of
/// the whole content (read only for JSON). `None` when the content is not a CycloneDX or SPDX
/// document. Blocking: run it on the blocking pool.
pub fn inspect<R: Read>(prefix: &[u8], full: impl FnOnce() -> Option<R>) -> Option<Inspection> {
    let text = utf8_prefix(prefix)?;
    let has_bom = text.starts_with('\u{feff}');
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).trim_start();
    let plain = |detected| Inspection {
        detected,
        subject: Subject::default(),
        validation: Validation::NotChecked,
    };
    match text.as_bytes().first()? {
        b'{' => {
            let mut reader = full()?;
            if has_bom {
                // serde_json does not skip a byte order mark.
                reader.read_exact(&mut [0u8; 3]).ok()?;
            }
            let mut inspection = inspect_json(reader)?;
            // SPDX 3 names its version only in the JSON-LD context URL; 3.0.1 is the one whose schema
            // is checked.
            if inspection.detected.format == "SPDX/3.0" && text.contains("spdx.org/rdf/3.0.1/") {
                "SPDX/3.0.1".clone_into(&mut inspection.detected.format);
            }
            Some(inspection)
        }
        b'<' => detect_xml(text).map(plain),
        _ => detect_spdx_tag_value(text).map(plain),
    }
}

/// Recognise an SBOM held in memory. For tests and small, already-bounded content.
#[must_use]
pub fn detect(content: &[u8]) -> Option<Detected> {
    inspect(content, || Some(content)).map(|i| i.detected)
}

/// A string of at most [`MAX_FIELD_BYTES`].
struct Short(String);

impl<'de> Deserialize<'de> for Short {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s.len() > MAX_FIELD_BYTES {
            return Err(de::Error::custom("field too long"));
        }
        Ok(Self(s))
    }
}

/// Whether a value mentions `needle`: a string containing it, or an array with such a string.
/// Anything else is skipped.
struct Mentions<const SPDX_DOCUMENT: bool>(bool);

impl<'de, const SPDX_DOCUMENT: bool> Deserialize<'de> for Mentions<SPDX_DOCUMENT> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<const S: bool>;
        impl<'de, const S: bool> Visitor<'de> for V<S> {
            type Value = Mentions<S>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Mentions(if S { v == "SpdxDocument" } else { v.contains("spdx.org") }))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut found = false;
                while let Some(Mentions(m)) = seq.next_element::<Mentions<S>>()? {
                    found |= m;
                }
                Ok(Mentions(found))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Mentions(false))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(Mentions(false))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(Mentions(false))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(Mentions(false))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(Mentions(false))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Mentions(false))
            }
        }
        d.deserialize_any(V::<SPDX_DOCUMENT>)
    }
}

/// An SPDX 3 `@graph` node: only its `type` is read.
#[derive(Deserialize)]
struct GraphNode {
    #[serde(rename = "type", default)]
    kind: Mentions<true>,
}

/// Whether a `@graph` holds an `SpdxDocument` node. A non-array is skipped.
#[derive(Default)]
struct Graph(bool);

impl<'de> Deserialize<'de> for Graph {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Graph;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON-LD @graph")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut found = false;
                while let Some(node) = seq.next_element::<Option<GraphNode>>()? {
                    found |= node.is_some_and(|n| n.kind.0);
                }
                Ok(Graph(found))
            }
        }
        d.deserialize_seq(V)
    }
}

impl<const S: bool> Default for Mentions<S> {
    fn default() -> Self {
        Self(false)
    }
}

#[derive(Deserialize, Default)]
struct JsonComponent {
    name: Option<Short>,
    version: Option<Short>,
    purl: Option<Short>,
}

#[derive(Deserialize, Default)]
struct JsonMetadata {
    #[serde(default)]
    component: Option<JsonComponent>,
}

/// The top-level fields detection needs. Everything else is skipped while it is parsed.
#[derive(Deserialize)]
struct JsonHead {
    #[serde(rename = "bomFormat")]
    bom_format: Option<Short>,
    #[serde(rename = "specVersion")]
    spec_version: Option<Short>,
    #[serde(rename = "spdxVersion")]
    spdx_version: Option<Short>,
    #[serde(rename = "@context", default)]
    context: Mentions<false>,
    #[serde(rename = "@graph", default)]
    graph: Graph,
    #[serde(default)]
    metadata: Option<JsonMetadata>,
}

fn inspect_json(reader: impl Read) -> Option<Inspection> {
    let head: JsonHead = serde_json::from_reader(reader).ok()?;
    let component = head.metadata.and_then(|m| m.component).unwrap_or_default();
    let subject = Subject {
        name: component.name.map(|s| s.0),
        version: component.version.map(|s| s.0),
        purl: component.purl.map(|s| s.0),
    };
    let detected = if head.bom_format.as_ref().is_some_and(|f| f.0 == "CycloneDX") {
        let version = head.spec_version.map_or_else(|| "unknown".to_owned(), |v| v.0);
        Detected::new(format!("CycloneDX/{version}"), CYCLONEDX_JSON)
    } else if let Some(version) = head.spdx_version.as_ref().and_then(|v| v.0.strip_prefix("SPDX-")) {
        Detected::new(format!("SPDX/{version}"), SPDX_JSON)
    } else if head.context.0 || head.graph.0 {
        // SPDX 3: JSON-LD with an spdx.org context or an SpdxDocument in its @graph.
        Detected::new("SPDX/3.0".to_owned(), SPDX_JSON)
    } else {
        return None;
    };
    Some(Inspection {
        detected,
        subject,
        validation: Validation::NotChecked,
    })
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
            "SPDX/3.0.1"
        );
        assert_eq!(
            detect(br#"{"@context":"https://spdx.org/rdf/3.0.0/spdx-context.jsonld","@graph":[]}"#)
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
    fn subject_and_streaming_skip() {
        // A large, deeply irrelevant document: the parts that aren't needed are skipped.
        let filler = "x".repeat(200_000);
        let doc = format!(
            r#"{{"components":[{{"name":"{filler}"}}],"bomFormat":"CycloneDX","specVersion":"1.6",
               "metadata":{{"component":{{"name":"orders","version":"2.1.0","purl":"pkg:maven/com.example/orders@2.1.0","x":[1]}}}}}}"#
        );
        let i = inspect(&doc.as_bytes()[..100], || Some(doc.as_bytes())).unwrap();
        assert_eq!(i.detected.format, "CycloneDX/1.6");
        assert_eq!(i.subject.name.as_deref(), Some("orders"));
        assert_eq!(i.subject.purl.as_deref(), Some("pkg:maven/com.example/orders@2.1.0"));
    }

    #[test]
    fn rejects_malformed_and_oversized_fields() {
        // Truncated JSON is not an SBOM, even with a valid-looking start.
        assert_eq!(detect(br#"{"bomFormat":"CycloneDX","specVersion":"1.6","comp"#), None);
        let long = format!(r#"{{"bomFormat":"CycloneDX","specVersion":"{}"}}"#, "1".repeat(5000));
        assert_eq!(detect(long.as_bytes()), None);
        // Deeply nested values that are skipped are skipped iteratively: no stack overflow.
        let deep = format!(
            r#"{{"bomFormat":"CycloneDX","x":{}{}}}"#,
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert!(detect(deep.as_bytes()).is_some());
        // In a value that is read, nesting past serde_json's recursion limit is rejected.
        let deep = format!(r#"{{"@context":{}{}}}"#, "[".repeat(10_000), "]".repeat(10_000));
        assert_eq!(detect(deep.as_bytes()), None);
    }

    #[test]
    fn prefix_may_split_a_multibyte_character() {
        let tv = "SPDXVersion: SPDX-2.3\nPackageName: é";
        let cut = &tv.as_bytes()[..tv.len() - 1];
        assert_eq!(inspect(cut, || None::<&[u8]>).unwrap().detected.format, "SPDX/2.3");
    }

    #[test]
    fn xml_prefix_limit_may_split_a_multibyte_character() {
        let xml = format!("<rdf>{}éspdx.org</rdf>", " ".repeat(4090));
        assert_eq!(detect(xml.as_bytes()), None);
    }
}
