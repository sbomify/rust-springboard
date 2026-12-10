//! Validation of SPDX 2.2 and 2.3 tag-value documents, streamed line by line.
//!
//! Tag-value has no schema, so this checks what the specification requires of the format itself:
//!
//! - **Syntax.** Every line is `Tag: value`, a comment (`#`) or blank. A value that starts with
//!   `<text>` runs until `</text>`, across lines. Every tag is one the specification defines.
//! - **Document creation information.** `SPDXVersion` (the detected version), `DataLicense:
//!   CC0-1.0`, `SPDXID: SPDXRef-DOCUMENT`, `DocumentName`, `DocumentNamespace` (an absolute URI
//!   without `#`), at least one `Creator` (`Person:`, `Organization:` or `Tool:`) and `Created`.
//! - **Elements.** A package (`PackageName`) needs `SPDXID` and `PackageDownloadLocation`; a file
//!   (`FileName`) `SPDXID` and a SHA1 `FileChecksum`; a snippet (`SnippetSPDXID`) its file and byte
//!   range; an extracted licence (`LicenseID`) its `ExtractedText`; an annotation (`Annotator`) its
//!   date, type, `SPDXREF` and comment. SPDX 2.2 also requires the licence and copyright fields 2.3
//!   made optional.
//! - **Values.** Identifiers (`SPDXRef-…`, unique in the document; `LicenseRef-…`), dates
//!   (`YYYY-MM-DDThh:mm:ssZ`), checksums (a known algorithm and hex), `Relationship` and
//!   `ExternalRef` (three fields), `FilesAnalyzed` (`true` or `false`), `AnnotationType`.
//!
//! Only identifier hashes and the current element's fields are kept, never the document.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read};

use crate::validate::{MAX_TOKEN_BYTES, Validation};

/// Every tag SPDX 2.2 and 2.3 define.
const TAGS: &[&str] = &[
    "SPDXVersion",
    "DataLicense",
    "SPDXID",
    "DocumentName",
    "DocumentNamespace",
    "ExternalDocumentRef",
    "LicenseListVersion",
    "Creator",
    "Created",
    "CreatorComment",
    "DocumentComment",
    "PackageName",
    "PackageVersion",
    "PackageFileName",
    "PackageSupplier",
    "PackageOriginator",
    "PackageDownloadLocation",
    "FilesAnalyzed",
    "PackageVerificationCode",
    "PackageChecksum",
    "PackageHomePage",
    "PackageSourceInfo",
    "PackageLicenseConcluded",
    "PackageLicenseInfoFromFiles",
    "PackageLicenseDeclared",
    "PackageLicenseComments",
    "PackageCopyrightText",
    "PackageSummary",
    "PackageDescription",
    "PackageComment",
    "ExternalRef",
    "ExternalRefComment",
    "PackageAttributionText",
    "PrimaryPackagePurpose",
    "ReleaseDate",
    "BuiltDate",
    "ValidUntilDate",
    "FileName",
    "FileType",
    "FileChecksum",
    "LicenseConcluded",
    "LicenseInfoInFile",
    "LicenseComments",
    "FileCopyrightText",
    "ArtifactOfProjectName",
    "ArtifactOfProjectHomePage",
    "ArtifactOfProjectURI",
    "FileComment",
    "FileNotice",
    "FileContributor",
    "FileAttributionText",
    "FileDependency",
    "SnippetSPDXID",
    "SnippetFromFileSPDXID",
    "SnippetByteRange",
    "SnippetLineRange",
    "SnippetLicenseConcluded",
    "LicenseInfoInSnippet",
    "SnippetLicenseComments",
    "SnippetCopyrightText",
    "SnippetComment",
    "SnippetName",
    "SnippetAttributionText",
    "LicenseID",
    "ExtractedText",
    "LicenseName",
    "LicenseCrossReference",
    "LicenseComment",
    "Relationship",
    "RelationshipComment",
    "Annotator",
    "AnnotationDate",
    "AnnotationType",
    "SPDXREF",
    "AnnotationComment",
    "Reviewer",
    "ReviewDate",
    "ReviewComment",
];

const CHECKSUM_ALGORITHMS: &[&str] = &[
    "SHA1",
    "SHA224",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "BLAKE2b-256",
    "BLAKE2b-384",
    "BLAKE2b-512",
    "BLAKE3",
    "MD2",
    "MD4",
    "MD5",
    "MD6",
    "ADLER32",
];

/// What the fields being read describe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Document,
    Package,
    File,
    Snippet,
    License,
    Annotation,
    Review,
}

impl Section {
    /// The section a tag starts, if it starts one.
    fn started_by(tag: &str) -> Option<Self> {
        Some(match tag {
            "PackageName" => Self::Package,
            "FileName" => Self::File,
            "SnippetSPDXID" => Self::Snippet,
            "LicenseID" => Self::License,
            "Annotator" => Self::Annotation,
            "Reviewer" => Self::Review,
            _ => return None,
        })
    }

    fn required(self, v2_2: bool) -> &'static [&'static str] {
        match (self, v2_2) {
            (Self::Document, _) => &[
                "SPDXVersion",
                "DataLicense",
                "SPDXID",
                "DocumentName",
                "DocumentNamespace",
                "Creator",
                "Created",
            ],
            (Self::Package, false) => &["PackageName", "SPDXID", "PackageDownloadLocation"],
            (Self::Package, true) => &[
                "PackageName",
                "SPDXID",
                "PackageDownloadLocation",
                "PackageLicenseConcluded",
                "PackageLicenseDeclared",
                "PackageCopyrightText",
            ],
            (Self::File, false) => &["FileName", "SPDXID", "FileChecksum"],
            (Self::File, true) => &[
                "FileName",
                "SPDXID",
                "FileChecksum",
                "LicenseConcluded",
                "LicenseInfoInFile",
                "FileCopyrightText",
            ],
            (Self::Snippet, false) => &["SnippetSPDXID", "SnippetFromFileSPDXID", "SnippetByteRange"],
            (Self::Snippet, true) => &[
                "SnippetSPDXID",
                "SnippetFromFileSPDXID",
                "SnippetByteRange",
                "SnippetLicenseConcluded",
                "SnippetCopyrightText",
            ],
            (Self::License, _) => &["LicenseID", "ExtractedText"],
            (Self::Annotation, _) => &[
                "Annotator",
                "AnnotationDate",
                "AnnotationType",
                "SPDXREF",
                "AnnotationComment",
            ],
            (Self::Review, _) => &["Reviewer", "ReviewDate"],
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Document => "the document creation information",
            Self::Package => "a package",
            Self::File => "a file",
            Self::Snippet => "a snippet",
            Self::License => "an extracted licence",
            Self::Annotation => "an annotation",
            Self::Review => "a review",
        }
    }
}

fn is_id(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)))
}

/// `SPDXRef-…`, optionally in another document (`DocumentRef-…:SPDXRef-…`).
fn is_element_ref(s: &str) -> bool {
    match s.split_once(':') {
        Some((doc, id)) => is_id(doc, "DocumentRef-") && is_id(id, "SPDXRef-"),
        None => is_id(s, "SPDXRef-") || matches!(s, "NONE" | "NOASSERTION"),
    }
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

fn checksum_ok(s: &str) -> Option<&str> {
    let (alg, value) = s.split_once(':')?;
    let (alg, value) = (alg.trim(), value.trim());
    (CHECKSUM_ALGORITHMS.contains(&alg) && !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(alg)
}

struct State {
    v2_2: bool,
    version: String,
    section: Section,
    seen: HashSet<&'static str>,
    sha1: bool,
    files_analyzed: bool,
    ids: HashSet<[u8; 16]>,
}

impl State {
    /// Close the current section: its required fields must have been seen.
    fn close(&mut self) -> Result<(), String> {
        for &tag in self.section.required(self.v2_2) {
            if !self.seen.contains(tag) {
                return Err(format!("{} has no {tag}", self.section.name()));
            }
        }
        if self.section == Section::File && !self.sha1 {
            return Err("a file has no SHA1 FileChecksum".to_owned());
        }
        if self.v2_2
            && self.section == Section::Package
            && self.files_analyzed
            && !self.seen.contains("PackageVerificationCode")
        {
            return Err("a package with FilesAnalyzed: true has no PackageVerificationCode".to_owned());
        }
        self.seen.clear();
        self.sha1 = false;
        self.files_analyzed = true;
        Ok(())
    }

    fn field(&mut self, tag: &str, value: &str) -> Result<(), String> {
        let tag: &'static str = TAGS
            .iter()
            .find(|t| **t == tag)
            .ok_or_else(|| format!("{tag:?} is not an SPDX tag"))?;
        if let Some(section) = Section::started_by(tag) {
            self.close()?;
            self.section = section;
        }
        self.seen.insert(tag);
        let bad = |what: &str| Err(format!("{tag}: {value:?} is not {what}"));
        match tag {
            "SPDXVersion" if value != self.version => return bad(&format!("{:?}", self.version)),
            "DataLicense" if value != "CC0-1.0" => return bad("CC0-1.0"),
            "SPDXID" => {
                if self.section == Section::Document {
                    if value != "SPDXRef-DOCUMENT" {
                        return bad("SPDXRef-DOCUMENT");
                    }
                } else if !is_id(value, "SPDXRef-") {
                    return bad("an SPDXRef- identifier");
                }
                let h = crate::validate::hash_text(value);
                if !self.ids.insert(h) {
                    return Err(format!("SPDXID {value} is used twice"));
                }
            }
            "SnippetSPDXID" if !is_id(value, "SPDXRef-") => return bad("an SPDXRef- identifier"),
            "SnippetFromFileSPDXID" | "SPDXREF" if !is_element_ref(value) => return bad("an element reference"),
            "DocumentNamespace"
                if !value.contains(':') || value.contains('#') || value.contains(char::is_whitespace) =>
            {
                return bad("an absolute URI without a fragment");
            }
            "Creator"
                if !["Person:", "Organization:", "Tool:"]
                    .iter()
                    .any(|p| value.strip_prefix(p).is_some_and(|r| !r.trim().is_empty())) =>
            {
                return bad("a Person:, Organization: or Tool:");
            }
            "Created" | "AnnotationDate" | "ReviewDate" | "ReleaseDate" | "BuiltDate" | "ValidUntilDate"
                if !is_date(value) =>
            {
                return bad("a date YYYY-MM-DDThh:mm:ssZ");
            }
            "FileChecksum" | "PackageChecksum" => match checksum_ok(value) {
                Some("SHA1") => self.sha1 = true,
                Some(_) => {}
                None => return bad("an algorithm and a hex value"),
            },
            "FilesAnalyzed" => match value {
                "true" => self.files_analyzed = true,
                "false" => self.files_analyzed = false,
                _ => return bad("true or false"),
            },
            "LicenseID"
                if !(is_id(value, "LicenseRef-")
                    || value
                        .split_once(':')
                        .is_some_and(|(d, l)| is_id(d, "DocumentRef-") && is_id(l, "LicenseRef-"))) =>
            {
                return bad("a LicenseRef- identifier");
            }
            "AnnotationType" if !matches!(value, "REVIEW" | "OTHER") => return bad("REVIEW or OTHER"),
            "Relationship" => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 3
                    || !is_element_ref(parts[0])
                    || !parts[1].bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                    || !is_element_ref(parts[2])
                {
                    return bad("<element> <RELATIONSHIP_TYPE> <element>");
                }
            }
            "ExternalRef" => {
                let parts: Vec<&str> = value.split_whitespace().collect();
                if parts.len() != 3
                    || !matches!(
                        parts[0],
                        "SECURITY" | "PACKAGE-MANAGER" | "PACKAGE_MANAGER" | "PERSISTENT-ID" | "OTHER"
                    )
                {
                    return bad("<category> <type> <locator>");
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Validate an SPDX tag-value document of `version` (`2.2` or `2.3`), streamed from `reader`.
pub fn validate(version: &str, reader: impl Read) -> Validation {
    let mut state = State {
        v2_2: version == "2.2",
        version: format!("SPDX-{version}"),
        section: Section::Document,
        seen: HashSet::new(),
        sha1: false,
        files_analyzed: true,
        ids: HashSet::new(),
    };
    match check(&mut state, reader) {
        Ok(()) => Validation::Valid,
        Err(e) => Validation::Invalid(e.chars().take(500).collect()),
    }
}

fn check(state: &mut State, reader: impl Read) -> Result<(), String> {
    let mut lines = BufReader::new(reader.take(u64::MAX));
    let mut number = 0usize;
    // A `<text>` value spanning lines: its tag, while it is open.
    let mut open_text: Option<String> = None;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut lines)
            .take(MAX_TOKEN_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("reading the document: {e}"))?;
        if n == 0 {
            break;
        }
        number += 1;
        if line.len() > MAX_TOKEN_BYTES {
            return Err(format!("line {number}: longer than {MAX_TOKEN_BYTES} bytes"));
        }
        let text = std::str::from_utf8(&line).map_err(|_| format!("line {number}: not UTF-8"))?;
        let text = text.trim_end_matches(['\r', '\n']);
        let text = if number == 1 {
            text.trim_start_matches('\u{feff}')
        } else {
            text
        };
        if let Some(tag) = &open_text {
            if text.contains("</text>") {
                let tag = tag.clone();
                open_text = None;
                state.field(&tag, "<text>").map_err(|e| format!("line {number}: {e}"))?;
            }
            continue;
        }
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((tag, value)) = text.split_once(':') else {
            return Err(format!("line {number}: not a \"Tag: value\" line"));
        };
        let (tag, value) = (tag.trim(), value.trim());
        if let Some(rest) = value.strip_prefix("<text>")
            && !rest.contains("</text>")
        {
            // Checked once the text ends; a text value is never one of the formatted fields.
            if !TAGS.contains(&tag) {
                return Err(format!("line {number}: {tag:?} is not an SPDX tag"));
            }
            open_text = Some(tag.to_owned());
            continue;
        }
        state.field(tag, value).map_err(|e| format!("line {number}: {e}"))?;
    }
    if let Some(tag) = open_text {
        return Err(format!("{tag}: a <text> value is never closed"));
    }
    state.close()?;
    if state.ids.is_empty() {
        return Err("the document has no SPDXID".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: demo
DocumentNamespace: https://example.com/spdx/demo-1.0
Creator: Tool: rusty-springboard
Created: 2026-12-01T10:00:00Z
CreatorComment: <text>Made
for a test.</text>

# A package
PackageName: demo
SPDXID: SPDXRef-Package-demo
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageChecksum: SHA256: aabbcc
ExternalRef: PACKAGE-MANAGER purl pkg:maven/com.example/demo@1.0

FileName: ./a.txt
SPDXID: SPDXRef-File-a
FileChecksum: SHA1: 85ed0817af83a24ad8da68c2b5094de69833983c

LicenseID: LicenseRef-1
ExtractedText: <text>Custom</text>

Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-demo
";

    fn check(doc: &str) -> Validation {
        validate("2.3", doc.as_bytes())
    }

    fn invalid(doc: &str, needle: &str) {
        match check(doc) {
            Validation::Invalid(e) => assert!(e.contains(needle), "{e:?} lacks {needle:?}"),
            other => panic!("expected invalid ({needle}), got {other:?}"),
        }
    }

    #[test]
    fn a_valid_document() {
        assert_eq!(check(DOC), Validation::Valid);
    }

    #[test]
    fn invalid_documents() {
        invalid(&DOC.replace("DataLicense: CC0-1.0\n", ""), "has no DataLicense");
        invalid(&DOC.replace("SPDX-2.3", "SPDX-2.2"), "SPDXVersion");
        invalid(&DOC.replace("2026-12-01T10:00:00Z", "yesterday"), "Created");
        invalid(&DOC.replace("SPDXRef-File-a", "SPDXRef-Package-demo"), "used twice");
        invalid(&DOC.replace("FileChecksum: SHA1:", "FileChecksum: SHA256:"), "SHA1");
        invalid(
            &DOC.replace("PackageDownloadLocation: NOASSERTION\n", ""),
            "PackageDownloadLocation",
        );
        invalid(
            &DOC.replace("DESCRIBES SPDXRef-Package-demo", "DESCRIBES"),
            "Relationship",
        );
        invalid(&DOC.replace("</text>", ""), "never closed");
        invalid(&format!("{DOC}PackgeName: typo\n"), "not an SPDX tag");
        invalid(&format!("{DOC}just text\n"), "not a \"Tag: value\" line");
        invalid(&DOC.replace("Tool: rusty-springboard", "rusty-springboard"), "Creator");
        invalid(
            &DOC.replace("https://example.com/spdx/demo-1.0", "https://example.com/x#frag"),
            "DocumentNamespace",
        );
    }
}
