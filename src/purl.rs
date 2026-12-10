//! Maven PURLs (`pkg:maven/<groupId>/<artifactId>@<version>?classifier=..&type=..`).

use std::fmt;

use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};

/// Why a PURL was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PurlError {
    /// Not a PURL at all.
    #[error("not a PURL: {0}")]
    Malformed(String),
    /// A PURL of a type other than `maven`.
    #[error("only maven PURLs are supported, got type {0:?}")]
    UnsupportedType(String),
    /// A coordinate or qualifier this server will not use.
    #[error("{0}")]
    Invalid(String),
}

/// Packagings Spring Boot builds executable archives for.
pub const PACKAGINGS: [&str; 2] = ["jar", "war"];

/// Maven coordinates of one artifact file, from a `maven` PURL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MavenCoordinates {
    /// `groupId`.
    pub group: String,
    /// `artifactId`.
    pub artifact: String,
    /// Version, if the PURL has one.
    pub version: Option<String>,
    /// `classifier` qualifier (for example `exec` for a repackaged jar kept beside the plain one).
    pub classifier: Option<String>,
    /// `type` qualifier: `jar` (the default) or `war`.
    pub packaging: String,
}

// ECMA-427: everything but unreserved characters is percent-encoded in a PURL component.
const COMPONENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'&')
    .add(b'=')
    .add(b'+')
    .add(b':');

fn decode(s: &str) -> Result<String, PurlError> {
    percent_decode_str(s)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| PurlError::Malformed(s.to_owned()))
}

/// Whether `s` is safe as one segment of a repository path: Maven's usual characters, and never `.`
/// or `..`. Anything else is refused rather than escaped, so a PURL can't reach outside its
/// directory in the repository.
fn is_coordinate(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

impl MavenCoordinates {
    /// Parse a `maven` PURL. Qualifiers other than `classifier` and `type` are ignored; in particular
    /// `repository_url` is, because this server only ever reads its configured repository.
    pub fn parse(purl: &str) -> Result<Self, PurlError> {
        let malformed = || PurlError::Malformed(purl.to_owned());
        let rest = purl.strip_prefix("pkg:").ok_or_else(malformed)?;
        let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
        let (rest, qualifiers) = rest.split_once('?').map_or((rest, None), |(r, q)| (r, Some(q)));
        let (purl_type, path) = rest.trim_start_matches('/').split_once('/').ok_or_else(malformed)?;
        if !purl_type.eq_ignore_ascii_case("maven") {
            return Err(PurlError::UnsupportedType(purl_type.to_ascii_lowercase()));
        }
        let (path, version) = match path.rsplit_once('@') {
            Some((p, v)) => (p, Some(decode(v)?)),
            None => (path, None),
        };
        let segments: Vec<&str> = path.trim_end_matches('/').split('/').collect();
        let [group, artifact] = segments.as_slice() else {
            return Err(PurlError::Invalid(format!(
                "a maven PURL is pkg:maven/<groupId>/<artifactId>, got {purl:?}"
            )));
        };
        let (group, artifact) = (decode(group)?, decode(artifact)?);
        let mut coords = Self {
            group,
            artifact,
            version: version.filter(|v| !v.is_empty()),
            classifier: None,
            packaging: "jar".to_owned(),
        };
        for pair in qualifiers.unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').ok_or_else(malformed)?;
            let value = decode(value)?;
            match key.to_ascii_lowercase().as_str() {
                "classifier" if !value.is_empty() => coords.classifier = Some(value),
                "type" => coords.packaging = value.to_ascii_lowercase(),
                _ => {}
            }
        }
        coords.validate()?;
        Ok(coords)
    }

    fn validate(&self) -> Result<(), PurlError> {
        let group_ok = self.group.split('.').all(is_coordinate);
        let fields = [Some(&self.artifact), self.version.as_ref(), self.classifier.as_ref()];
        if !group_ok || !fields.into_iter().flatten().all(|f| is_coordinate(f)) {
            return Err(PurlError::Invalid(
                "groupId, artifactId, version and classifier may only use letters, digits and . _ - +".to_owned(),
            ));
        }
        if !PACKAGINGS.contains(&self.packaging.as_str()) {
            return Err(PurlError::Invalid(format!(
                "type={} is not a Spring Boot archive (jar or war)",
                self.packaging
            )));
        }
        Ok(())
    }

    /// The coordinates a component key (`maven:<g>:<a>:<v>:<classifier>:<type>`) was made from;
    /// `None` for any other key. The inverse of [`MavenCoordinates::component_key`].
    #[must_use]
    pub fn from_component_key(key: &str) -> Option<Self> {
        let parts: Vec<&str> = key.split(':').collect();
        let ["maven", group, artifact, version, classifier, packaging] = parts.as_slice() else {
            return None;
        };
        let non_empty = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        let coords = Self {
            group: (*group).to_owned(),
            artifact: (*artifact).to_owned(),
            version: non_empty(version),
            classifier: non_empty(classifier),
            packaging: (*packaging).to_owned(),
        };
        coords.validate().ok()?;
        Some(coords)
    }

    /// The same archive at `version`, which must be a valid coordinate.
    pub fn with_version(&self, version: &str) -> Result<Self, PurlError> {
        let coords = Self {
            version: Some(version.to_owned()),
            ..self.clone()
        };
        coords.validate()?;
        Ok(coords)
    }

    /// The same archive without a version: the key of all its versions.
    #[must_use]
    pub fn unversioned(&self) -> Self {
        Self {
            version: None,
            ..self.clone()
        }
    }

    /// The unversioned PURL that names the product: `pkg:maven/<groupId>/<artifactId>`.
    #[must_use]
    pub fn product_purl(&self) -> String {
        product_purl(&self.group, &self.artifact)
    }

    /// Product display name, `<groupId>:<artifactId>`.
    #[must_use]
    pub fn product_name(&self) -> String {
        format!("{}:{}", self.group, self.artifact)
    }

    /// The archive's file name in the repository, `<artifactId>-<version>[-<classifier>].<type>`.
    #[must_use]
    pub fn file_name(&self) -> Option<String> {
        let version = self.version.as_ref()?;
        let classifier = self.classifier.as_ref().map(|c| format!("-{c}")).unwrap_or_default();
        Some(format!("{}-{version}{classifier}.{}", self.artifact, self.packaging))
    }

    /// Whether this names the release's main archive (no classifier, a jar).
    #[must_use]
    pub fn is_main_archive(&self) -> bool {
        self.classifier.is_none() && self.packaging == "jar"
    }

    /// Key of the component this archive becomes; stable for the same file.
    #[must_use]
    pub fn component_key(&self) -> String {
        format!(
            "maven:{}:{}:{}:{}:{}",
            self.group,
            self.artifact,
            self.version.as_deref().unwrap_or_default(),
            self.classifier.as_deref().unwrap_or_default(),
            self.packaging
        )
    }

    /// The canonical PURL of the archive: version and the qualifiers that select a file, sorted, with
    /// `type=jar` left out as the default.
    #[must_use]
    pub fn archive_purl(&self) -> String {
        let mut purl = self.product_purl();
        if let Some(version) = &self.version {
            purl.push('@');
            purl.extend(utf8_percent_encode(version, COMPONENT));
        }
        let mut qualifiers = Vec::new();
        if let Some(classifier) = &self.classifier {
            qualifiers.push(format!("classifier={}", utf8_percent_encode(classifier, COMPONENT)));
        }
        if self.packaging != "jar" {
            qualifiers.push(format!("type={}", self.packaging));
        }
        if !qualifiers.is_empty() {
            purl.push('?');
            purl.push_str(&qualifiers.join("&"));
        }
        purl
    }
}

impl fmt::Display for MavenCoordinates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.archive_purl())
    }
}

/// `pkg:maven/<groupId>/<artifactId>`.
#[must_use]
pub fn product_purl(group: &str, artifact: &str) -> String {
    format!(
        "pkg:maven/{}/{}",
        utf8_percent_encode(group, COMPONENT),
        utf8_percent_encode(artifact, COMPONENT)
    )
}

/// A PURL without its version, qualifiers and subpath: the PURL of the product it names.
#[must_use]
pub fn unversioned(purl: &str) -> &str {
    let end = purl.find(['?', '#']).unwrap_or(purl.len());
    let base = &purl[..end];
    // The version separator is the last '@' after the type ("pkg:npm/%40scope/x@1" escapes the first).
    match base.rfind('@') {
        Some(at) if base[..at].contains('/') => &base[..at],
        _ => base,
    }
}

/// The version a PURL carries, percent-decoded.
#[must_use]
pub fn version_of(purl: &str) -> Option<String> {
    let end = purl.find(['?', '#']).unwrap_or(purl.len());
    let base = &purl[..end];
    let (path, version) = base.rsplit_once('@')?;
    if !path.contains('/') || version.is_empty() {
        return None;
    }
    decode(version).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_spring_boot_jar() {
        let c = MavenCoordinates::parse("pkg:maven/com.example/demo@1.2.3").unwrap();
        assert_eq!(c.group, "com.example");
        assert_eq!(c.artifact, "demo");
        assert_eq!(c.version.as_deref(), Some("1.2.3"));
        assert!(c.is_main_archive());
        assert_eq!(c.file_name().unwrap(), "demo-1.2.3.jar");
        assert_eq!(c.product_purl(), "pkg:maven/com.example/demo");
        assert_eq!(c.archive_purl(), "pkg:maven/com.example/demo@1.2.3");
    }

    #[test]
    fn qualifiers() {
        let c = MavenCoordinates::parse("pkg:maven/com.example/demo@1.0?type=war&classifier=exec&repository_url=x")
            .unwrap();
        assert_eq!(c.classifier.as_deref(), Some("exec"));
        assert_eq!(c.packaging, "war");
        assert_eq!(c.file_name().unwrap(), "demo-1.0-exec.war");
        assert_eq!(
            c.archive_purl(),
            "pkg:maven/com.example/demo@1.0?classifier=exec&type=war"
        );
        assert!(!c.is_main_archive());
        // type=jar is the default and drops out of the canonical form.
        let c = MavenCoordinates::parse("pkg:maven/com.example/demo@1.0?type=jar").unwrap();
        assert_eq!(c.archive_purl(), "pkg:maven/com.example/demo@1.0");
    }

    #[test]
    fn unversioned_and_percent_encoded() {
        let c = MavenCoordinates::parse("pkg:maven/com.example/demo").unwrap();
        assert_eq!(c.version, None);
        assert_eq!(c.file_name(), None);
        let c = MavenCoordinates::parse("pkg:maven/com.example/demo@1.0%2B2").unwrap();
        assert_eq!(c.version.as_deref(), Some("1.0+2"));
        assert_eq!(c.archive_purl(), "pkg:maven/com.example/demo@1.0%2B2");
    }

    #[test]
    fn refuses() {
        assert!(
            matches!(MavenCoordinates::parse("pkg:pypi/requests@1"), Err(PurlError::UnsupportedType(t)) if t == "pypi")
        );
        assert!(matches!(
            MavenCoordinates::parse("maven/x/y"),
            Err(PurlError::Malformed(_))
        ));
        for bad in [
            "pkg:maven/demo@1.0",
            "pkg:maven/com.example/demo@..",
            "pkg:maven/com.example/demo@1.0%2F..%2F..",
            "pkg:maven/com..example/demo@1",
            "pkg:maven/com.example/demo@1?type=pom",
            "pkg:maven/a/b/c@1",
        ] {
            assert!(
                matches!(MavenCoordinates::parse(bad), Err(PurlError::Invalid(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn component_keys_round_trip() {
        for purl in [
            "pkg:maven/com.example/demo@1.0",
            "pkg:maven/com.example/demo@1.0?classifier=exec&type=war",
            "pkg:maven/com.example/demo?classifier=exec",
        ] {
            let c = MavenCoordinates::parse(purl).unwrap();
            assert_eq!(MavenCoordinates::from_component_key(&c.component_key()), Some(c));
        }
        assert_eq!(MavenCoordinates::from_component_key("actuator:orders:1.0"), None);
        assert_eq!(MavenCoordinates::from_component_key("maven:g:a:1:x:pom"), None);
        assert_eq!(MavenCoordinates::from_component_key("maven:g:..:1::jar"), None);

        let c = MavenCoordinates::parse("pkg:maven/com.example/demo?classifier=exec").unwrap();
        assert_eq!(
            c.with_version("2.0").unwrap().archive_purl(),
            "pkg:maven/com.example/demo@2.0?classifier=exec"
        );
        assert!(c.with_version("../x").is_err());
        assert_eq!(c.with_version("2.0").unwrap().unversioned(), c);
    }

    #[test]
    fn unversioned_purls() {
        assert_eq!(unversioned("pkg:maven/g/a@1.0?type=jar"), "pkg:maven/g/a");
        assert_eq!(unversioned("pkg:npm/%40scope/x@1#sub"), "pkg:npm/%40scope/x");
        assert_eq!(unversioned("pkg:generic/x"), "pkg:generic/x");
        assert_eq!(version_of("pkg:maven/g/a@1.0%2B1?type=jar").as_deref(), Some("1.0+1"));
        assert_eq!(version_of("pkg:maven/g/a"), None);
    }
}
