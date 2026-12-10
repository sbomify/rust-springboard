//! Schema validation of SBOMs, streamed: the document is never held in memory.
//!
//! CycloneDX JSON 1.4–1.6 and SPDX JSON 2.2–2.3 are checked against their official JSON schemas,
//! vendored under `schemas/` with their licences and embedded in the binary. Ordinary JSON Schema
//! validators need the whole document as a `serde_json::Value`; an SBOM is untrusted input of any
//! size, so this module interprets the schemas over one streaming serde pass instead:
//!
//! - Each value is checked against every schema that applies to it at once. `allOf`, `anyOf`, `oneOf`
//!   and `if`/`then`/`else` branches are evaluated side by side and combined when the value ends, so
//!   nothing is buffered to try a branch again.
//! - Checked keywords: `type`, `enum`, `const`, `properties`, `required`, `additionalProperties`,
//!   `unevaluatedProperties: false` (statically approximated: see `evaluated_names`), `items` (one
//!   schema, or a tuple with `additionalItems`), `uniqueItems`, `minItems`, `maxItems`, `minimum`,
//!   `maximum`, `minLength`, `maxLength`, `pattern`, `allOf`, `anyOf`, `oneOf`, `if`/`then`/`else`
//!   and local `$ref`s (draft-07: replacing siblings; 2020-12: alongside them).
//! - Formats: `date-time`, `uri`, `iri-reference`, `idn-email`.
//! - `uniqueItems` and unique CycloneDX `bom-ref`s compare 16-byte canonical hashes of the values,
//!   computed as they stream by; the values are never kept.
//! - The CycloneDX schemas' references to the SPDX licence list (`spdx.schema.json`) and JSF
//!   signatures (`jsf-0.82.schema.json`) are resolved against those files, vendored beside them.
//! - The reader is wrapped in a guard that ends the pass at a string or number token longer than
//!   [`MAX_TOKEN_BYTES`], so no single value can make the parser buffer much either.
//! - SPDX tag-value has no schema: [`crate::validate_tv`] checks it against the specification's rules.
//!
//! The result is [`Validation::Valid`], or [`Validation::Invalid`] with the first error and where it
//! is (a JSON pointer). CycloneDX XML, SPDX RDF and SPDX 3.0.0 are [`Validation::NotChecked`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read};
use std::sync::OnceLock;

use regex::Regex;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::sbom_format::{CYCLONEDX_JSON, SPDX_JSON, SPDX_TAG_VALUE};

/// Longest string or number token read. A longer one makes the document invalid. Real SBOMs stay far
/// below it; base64 attachments are the largest strings they carry.
pub const MAX_TOKEN_BYTES: usize = 1024 * 1024;

/// Longest error message kept.
const MAX_ERROR_CHARS: usize = 500;

/// The outcome of validating one SBOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Validation {
    /// It conforms to its schema.
    Valid,
    /// It doesn't: the first error found.
    Invalid(String),
    /// No schema is checked for this format.
    NotChecked,
}

impl Validation {
    /// `Some(true)` valid, `Some(false)` invalid, `None` not checked.
    #[must_use]
    pub fn as_flag(&self) -> Option<bool> {
        match self {
            Self::Valid => Some(true),
            Self::Invalid(_) => Some(false),
            Self::NotChecked => None,
        }
    }

    /// The error, if invalid.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Invalid(e) => Some(e),
            _ => None,
        }
    }
}

/// The schemas, by format.
struct Schemas {
    cyclonedx_1_4: Validator,
    cyclonedx_1_5: Validator,
    cyclonedx_1_6: Validator,
    spdx_2_2: Validator,
    spdx_2_3: Validator,
    spdx_3_0_1: Validator,
}

fn schemas() -> &'static Schemas {
    static SCHEMAS: OnceLock<Schemas> = OnceLock::new();
    SCHEMAS.get_or_init(|| {
        let cdx_refs = [
            (
                "spdx.schema.json",
                include_str!("../schemas/cyclonedx/spdx.schema.json"),
            ),
            (
                "jsf-0.82.schema.json",
                include_str!("../schemas/cyclonedx/jsf-0.82.schema.json"),
            ),
        ];
        let load = |text: &str, refs: &[(&'static str, &str)]| {
            Validator::compile(text, refs).expect("the vendored schemas compile")
        };
        Schemas {
            cyclonedx_1_4: load(include_str!("../schemas/cyclonedx/bom-1.4.schema.json"), &cdx_refs),
            cyclonedx_1_5: load(include_str!("../schemas/cyclonedx/bom-1.5.schema.json"), &cdx_refs),
            cyclonedx_1_6: load(include_str!("../schemas/cyclonedx/bom-1.6.schema.json"), &cdx_refs),
            spdx_2_2: load(include_str!("../schemas/spdx/spdx-2.2.schema.json"), &[]),
            spdx_2_3: load(include_str!("../schemas/spdx/spdx-2.3.schema.json"), &[]),
            spdx_3_0_1: load(include_str!("../schemas/spdx3/spdx-3.0.1.schema.json"), &[]),
        }
    })
}

/// Validate an SBOM of `format` (as detected, `CycloneDX/1.6`) and `media_type`, streamed from
/// `reader`. Blocking: run it on the blocking pool.
pub fn validate(format: &str, media_type: &str, reader: impl Read) -> Validation {
    let s = schemas();
    let validator = match (media_type, format) {
        (CYCLONEDX_JSON, "CycloneDX/1.4") => &s.cyclonedx_1_4,
        (CYCLONEDX_JSON, "CycloneDX/1.5") => &s.cyclonedx_1_5,
        (CYCLONEDX_JSON, "CycloneDX/1.6") => &s.cyclonedx_1_6,
        (SPDX_JSON, "SPDX/2.2") => &s.spdx_2_2,
        (SPDX_JSON, "SPDX/2.3") => &s.spdx_2_3,
        (SPDX_JSON, "SPDX/3.0.1") => &s.spdx_3_0_1,
        (SPDX_TAG_VALUE, "SPDX/2.2") => return crate::validate_tv::validate("2.2", reader),
        (SPDX_TAG_VALUE, "SPDX/2.3") => return crate::validate_tv::validate("2.3", reader),
        _ => return Validation::NotChecked,
    };
    validator.validate(reader)
}

// --- the token guard ---

/// Passes JSON through, failing once a string or number token grows past `max` bytes.
struct TokenGuard<R> {
    inner: BufReader<R>,
    max: usize,
    state: GuardState,
    run: usize,
    /// A UTF-8 byte order mark is still possible (only at the very start).
    at_start: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GuardState {
    Outside,
    String,
    Escape,
}

impl<R: Read> TokenGuard<R> {
    fn new(inner: R, max: usize) -> Self {
        Self {
            inner: BufReader::new(inner),
            max,
            state: GuardState::Outside,
            run: 0,
            at_start: true,
        }
    }
}

impl<R: Read> Read for TokenGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at_start {
            self.at_start = false;
            // serde_json does not skip a byte order mark; drop it here.
            if self.inner.fill_buf()?.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.inner.consume(3);
            }
        }
        let n = self.inner.read(buf)?;
        for &b in &buf[..n] {
            self.run = match (self.state, b) {
                (GuardState::Outside, b'"') => {
                    self.state = GuardState::String;
                    0
                }
                (GuardState::Outside, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') => self.run + 1,
                (GuardState::Outside, _) => 0,
                (GuardState::String, b'"') => {
                    self.state = GuardState::Outside;
                    0
                }
                (GuardState::String, b'\\') => {
                    self.state = GuardState::Escape;
                    self.run + 1
                }
                (GuardState::Escape, _) => {
                    self.state = GuardState::String;
                    self.run + 1
                }
                (GuardState::String, _) => self.run + 1,
            };
            if self.run > self.max {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("a value is longer than {} bytes", self.max),
                ));
            }
        }
        Ok(n)
    }
}

// --- compiled schemas ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Type {
    Object,
    Array,
    String,
    Integer,
    Number,
    Boolean,
    Null,
}

impl Type {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "object" => Self::Object,
            "array" => Self::Array,
            "string" => Self::String,
            "integer" => Self::Integer,
            "number" => Self::Number,
            "boolean" => Self::Boolean,
            "null" => Self::Null,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Array => "array",
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Null => "null",
        }
    }
}

/// A scalar from `enum` or `const`.
#[derive(Debug, Clone, PartialEq)]
enum Scalar {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
}

impl Scalar {
    fn from_value(v: &Value) -> Option<Self> {
        Some(match v {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => Self::Number(n.as_f64()?),
            Value::String(s) => Self::String(s.clone()),
            Value::Array(_) | Value::Object(_) => return None,
        })
    }
}

impl fmt::Display for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Number(n) => write!(f, "{n}"),
            Self::String(s) => write!(f, "{s:?}"),
        }
    }
}

/// A `pattern`.
#[derive(Debug)]
enum Pattern {
    Regex(Regex),
    /// `^(?!_:).+:.+` (SPDX 3: an IRI, not a blank node). The `regex` crate has no look-ahead, and
    /// this is the only pattern in the vendored schemas that needs one; any other fails to compile.
    NotBlankNodeIri,
}

impl Pattern {
    const NOT_BLANK_NODE_IRI: &'static str = "^(?!_:).+:.+";

    fn compile(p: &str) -> Result<Self, SchemaError> {
        if p == Self::NOT_BLANK_NODE_IRI {
            return Ok(Self::NotBlankNodeIri);
        }
        Regex::new(p)
            .map(Self::Regex)
            .map_err(|e| SchemaError(format!("pattern {p:?}: {e}")))
    }

    fn is_match(&self, s: &str) -> bool {
        match self {
            Self::Regex(r) => r.is_match(s),
            // At least one character before a colon, and one after it.
            Self::NotBlankNodeIri => {
                !s.starts_with("_:")
                    && s.char_indices()
                        .any(|(i, c)| c == ':' && i > 0 && i + 1 < s.len() && !s[..i].contains('\n'))
            }
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Regex(r) => r.as_str(),
            Self::NotBlankNodeIri => Self::NOT_BLANK_NODE_IRI,
        }
    }
}

/// The `format`s that are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// RFC 3339.
    DateTime,
    /// An absolute URI: it has a scheme.
    Uri,
    /// An IRI reference (RFC 3987): no whitespace, controls or characters an IRI never has.
    IriReference,
    /// An internationalised e-mail address: `local@domain`, both non-empty, no whitespace.
    IdnEmail,
}

/// A value's canonical hash, for `uniqueItems` and duplicate `bom-ref`s: equal JSON values (object
/// keys in any order, `1` and `1.0`) hash alike. Only these 16 bytes are kept per value, never the
/// value.
type Hash = [u8; 16];

fn hash_of(parts: &[&[u8]]) -> Hash {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let full = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// The hash of a string, for keeping identifiers seen without keeping them.
pub(crate) fn hash_text(s: &str) -> Hash {
    hash_of(&[b"s", s.as_bytes()])
}

fn number_hash(n: f64) -> Hash {
    let n = if n == 0.0 { 0.0 } else { n };
    hash_of(&[b"#", &n.to_bits().to_le_bytes()])
}

/// Whole-document checks no schema keyword expresses.
#[derive(Default)]
struct DocState {
    /// Check that every `bom-ref` is unique (CycloneDX).
    unique_refs: bool,
    refs: HashSet<Hash>,
    /// The first whole-document error.
    error: Option<String>,
}

#[derive(Debug, Default)]
enum Additional {
    #[default]
    Allow,
    Deny,
    Schema(usize),
}

/// One schema object. Only the keywords this module checks are kept.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
struct Node {
    /// `true` schema, or one this module can't check (an external `$ref`): anything goes.
    any: bool,
    /// `false` schema: nothing goes.
    never: bool,
    /// A local `$ref`; the node's other keywords are then ignored (draft-07).
    reference: Option<usize>,
    kind: Option<Type>,
    enumeration: Option<Vec<Scalar>>,
    constant: Option<Scalar>,
    properties: HashMap<String, usize>,
    required: Vec<String>,
    additional: Additional,
    /// `items` as one schema, for every item.
    items: Option<usize>,
    /// `items` as a list: one schema per position.
    tuple: Vec<usize>,
    /// `additionalItems`: items past `tuple`.
    additional_items: Additional,
    min_items: Option<u64>,
    max_items: Option<u64>,
    minimum: Option<f64>,
    maximum: Option<f64>,
    min_length: Option<u64>,
    max_length: Option<u64>,
    pattern: Option<Pattern>,
    /// A `format` that is checked.
    format: Option<Format>,
    /// `uniqueItems: true`.
    unique_items: bool,
    /// `if`, `then`, `else`.
    condition: Option<(usize, Option<usize>, Option<usize>)>,
    /// `unevaluatedProperties: false`: only the properties some subschema declares are allowed (see
    /// [`Validator::evaluated`]).
    unevaluated_deny: bool,
    /// For `unevaluatedProperties: false`: the property names this node and every subschema it
    /// reaches declares; `None` when one of them allows any (`additionalProperties` with a schema).
    evaluated: Option<HashSet<String>>,
    all_of: Vec<usize>,
    any_of: Vec<usize>,
    one_of: Vec<usize>,
}

/// A compiled schema document.
struct Validator {
    nodes: Vec<Node>,
    root: usize,
    /// Check that every `bom-ref` is unique (CycloneDX).
    unique_refs: bool,
}

/// A schema couldn't be compiled. Only possible for a broken vendored schema.
#[derive(Debug, thiserror::Error)]
#[error("schema: {0}")]
pub struct SchemaError(String);

/// The main document's name in `docs`.
const MAIN: &str = "";

struct Compiler<'a> {
    /// Documents by the name `$ref`s use; the main one is [`MAIN`].
    docs: HashMap<&'a str, Value>,
    nodes: Vec<Node>,
    /// Draft 2020-12: a `$ref` applies alongside its siblings instead of replacing them.
    draft_2020: bool,
    /// Compiled `$ref` targets, by document and JSON pointer.
    by_pointer: HashMap<(String, String), usize>,
}

impl Compiler<'_> {
    fn compile(&mut self, schema: &Value, doc: &str) -> Result<usize, SchemaError> {
        let id = self.nodes.len();
        self.nodes.push(Node::default());
        let node = match schema {
            Value::Bool(true) => Node {
                any: true,
                ..Node::default()
            },
            Value::Bool(false) => Node {
                never: true,
                ..Node::default()
            },
            Value::Object(o) => self.compile_object(o, doc)?,
            other => return Err(SchemaError(format!("not a schema: {other}"))),
        };
        self.nodes[id] = node;
        Ok(id)
    }

    /// The node a `$ref` from document `from` names; `None` for a document that isn't vendored.
    fn reference(&mut self, target: &str, from: &str) -> Result<Option<usize>, SchemaError> {
        let (doc, pointer) = target.split_once('#').unwrap_or((target, ""));
        let doc = if doc.is_empty() { from } else { doc };
        let Some(&name) = self.docs.keys().find(|k| **k == doc) else {
            tracing::debug!(%target, "schema $ref to a document that isn't vendored: not checked");
            return Ok(None);
        };
        let key = (name.to_owned(), pointer.to_owned());
        if let Some(&id) = self.by_pointer.get(&key) {
            return Ok(Some(id));
        }
        let schema = self.docs[name]
            .pointer(pointer)
            .cloned()
            .ok_or_else(|| SchemaError(format!("dangling $ref {target}")))?;
        // Reserve the id first, so a recursive definition refers back to it.
        let id = self.nodes.len();
        self.by_pointer.insert(key, id);
        let compiled = self.compile(&schema, name)?;
        debug_assert_eq!(compiled, id);
        Ok(Some(id))
    }

    fn list(&mut self, v: Option<&Value>, doc: &str) -> Result<Vec<usize>, SchemaError> {
        v.and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|s| self.compile(s, doc))
            .collect()
    }

    fn compile_object(&mut self, o: &serde_json::Map<String, Value>, doc: &str) -> Result<Node, SchemaError> {
        let mut node = Node::default();
        if let Some(target) = o.get("$ref").and_then(Value::as_str) {
            let target = self.reference(target, doc)?;
            // draft-07: the other keywords are ignored. 2020-12: they apply too, the `$ref` as one more
            // `allOf` member.
            if !self.draft_2020 || o.len() == 1 {
                match target {
                    Some(id) => node.reference = Some(id),
                    None => node.any = true,
                }
                return Ok(node);
            }
            node.all_of.extend(target);
        }
        let uint = |k: &str| o.get(k).and_then(Value::as_u64);
        let float = |k: &str| o.get(k).and_then(Value::as_f64);
        node.kind = match o.get("type") {
            None => None,
            Some(Value::String(t)) => Some(Type::parse(t).ok_or_else(|| SchemaError(format!("type {t}")))?),
            Some(other) => return Err(SchemaError(format!("unsupported type {other}"))),
        };
        node.enumeration = o
            .get("enum")
            .and_then(Value::as_array)
            .and_then(|values| values.iter().map(Scalar::from_value).collect());
        node.constant = o.get("const").and_then(Scalar::from_value);
        if let Some(props) = o.get("properties").and_then(Value::as_object) {
            for (name, schema) in props {
                let id = self.compile(schema, doc)?;
                node.properties.insert(name.clone(), id);
            }
        }
        node.required = o
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        node.additional = match o.get("additionalProperties") {
            None | Some(Value::Bool(true)) => Additional::Allow,
            Some(Value::Bool(false)) => Additional::Deny,
            Some(schema) => Additional::Schema(self.compile(schema, doc)?),
        };
        match o.get("items") {
            Some(Value::Array(_)) => {
                node.tuple = self.list(o.get("items"), doc)?;
                node.additional_items = match o.get("additionalItems") {
                    None | Some(Value::Bool(true)) => Additional::Allow,
                    Some(Value::Bool(false)) => Additional::Deny,
                    Some(schema) => Additional::Schema(self.compile(schema, doc)?),
                };
            }
            Some(schema) => node.items = Some(self.compile(schema, doc)?),
            None => {}
        }
        node.min_items = uint("minItems");
        node.max_items = uint("maxItems");
        node.minimum = float("minimum");
        node.maximum = float("maximum");
        node.min_length = uint("minLength");
        node.max_length = uint("maxLength");
        node.pattern = match o.get("pattern").and_then(Value::as_str) {
            Some(p) => Some(Pattern::compile(p)?),
            None => None,
        };
        node.format = match o.get("format").and_then(Value::as_str) {
            Some("date-time") => Some(Format::DateTime),
            Some("uri") => Some(Format::Uri),
            Some("iri-reference") => Some(Format::IriReference),
            Some("idn-email") => Some(Format::IdnEmail),
            _ => None,
        };
        node.unique_items = o.get("uniqueItems") == Some(&Value::Bool(true));
        let all_of = self.list(o.get("allOf"), doc)?;
        node.all_of.extend(all_of);
        if let Some(condition) = o.get("if") {
            let condition = self.compile(condition, doc)?;
            let then = o.get("then").map(|s| self.compile(s, doc)).transpose()?;
            let otherwise = o.get("else").map(|s| self.compile(s, doc)).transpose()?;
            node.condition = Some((condition, then, otherwise));
        }
        node.unevaluated_deny = o.get("unevaluatedProperties") == Some(&Value::Bool(false));
        node.any_of = self.list(o.get("anyOf"), doc)?;
        node.one_of = self.list(o.get("oneOf"), doc)?;
        Ok(node)
    }
}

/// How the checks of one value combine: `allOf`, `anyOf` and `oneOf` over leaves, each leaf one
/// schema node's own keywords.
#[derive(Debug, Clone)]
enum Expr {
    True,
    False,
    Leaf(usize),
    All(Vec<Expr>),
    Any(Vec<Expr>),
    One(Vec<Expr>),
    /// `if` holds: `then`; otherwise `else`. Errors of the `if` itself never count.
    If(Box<Expr>, Box<Expr>, Box<Expr>),
}

/// Deepest chain of `$ref`s followed without consuming a value.
const MAX_REF_CHAIN: usize = 64;

impl Validator {
    /// Compile the schema `text`, with the documents its `$ref`s may name, by name.
    fn compile(text: &str, refs: &[(&'static str, &str)]) -> Result<Self, SchemaError> {
        let parse = |t: &str| serde_json::from_str::<Value>(t).map_err(|e| SchemaError(e.to_string()));
        let mut docs = HashMap::new();
        let main = parse(text)?;
        for (name, text) in refs {
            docs.insert(*name, parse(text)?);
        }
        docs.insert(MAIN, main.clone());
        let draft_2020 = main
            .get("$schema")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("2020-12"));
        let mut compiler = Compiler {
            draft_2020,
            docs,
            nodes: Vec::new(),
            by_pointer: HashMap::new(),
        };
        let root = compiler.compile(&main, MAIN)?;
        // CycloneDX: every `bom-ref` must be unique, a rule its schema can't express.
        let unique_refs = main
            .get("$id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.contains("cyclonedx.org"));
        let mut nodes = compiler.nodes;
        for id in 0..nodes.len() {
            if nodes[id].unevaluated_deny {
                nodes[id].evaluated = evaluated_names(&nodes, id);
            }
        }
        Ok(Self {
            nodes,
            root,
            unique_refs,
        })
    }

    /// The combination of leaves schema `id` stands for.
    fn expand(&self, mut id: usize) -> Expr {
        for _ in 0..MAX_REF_CHAIN {
            let node = &self.nodes[id];
            if let Some(target) = node.reference {
                id = target;
                continue;
            }
            if node.any {
                return Expr::True;
            }
            if node.never {
                return Expr::False;
            }
            let mut parts = vec![Expr::Leaf(id)];
            parts.extend(node.all_of.iter().map(|&s| self.expand(s)));
            if !node.any_of.is_empty() {
                parts.push(Expr::Any(node.any_of.iter().map(|&s| self.expand(s)).collect()));
            }
            if !node.one_of.is_empty() {
                parts.push(Expr::One(node.one_of.iter().map(|&s| self.expand(s)).collect()));
            }
            if let Some((condition, then, otherwise)) = node.condition {
                let branch = |s: Option<usize>| s.map_or(Expr::True, |s| self.expand(s));
                parts.push(Expr::If(
                    Box::new(self.expand(condition)),
                    Box::new(branch(then)),
                    Box::new(branch(otherwise)),
                ));
            }
            return if parts.len() == 1 {
                parts.pop().unwrap_or(Expr::True)
            } else {
                Expr::All(parts)
            };
        }
        // A `$ref` loop that never reaches a value: treat as unchecked rather than looping.
        Expr::True
    }

    fn validate(&self, reader: impl Read) -> Validation {
        let expr = self.expand(self.root);
        let mut leaves = Vec::new();
        let expr = number_leaves(&expr, &mut leaves);
        let path = Path::Root;
        let doc = std::cell::RefCell::new(DocState {
            unique_refs: self.unique_refs,
            ..DocState::default()
        });
        let mut de = serde_json::Deserializer::from_reader(BufReader::new(TokenGuard::new(reader, MAX_TOKEN_BYTES)));
        let results = match (Eval {
            v: self,
            leaves: &leaves,
            path: &path,
            doc: &doc,
            out: None,
        })
        .deserialize(&mut de)
        .and_then(|r| de.end().map(|()| r))
        {
            Ok(results) => results,
            Err(e) => return Validation::Invalid(truncate(&format!("not valid JSON: {e}"))),
        };
        match judge(&expr, &results, &path) {
            Ok(()) => match doc.into_inner().error {
                None => Validation::Valid,
                Some(e) => Validation::Invalid(truncate(&e)),
            },
            Err(e) => Validation::Invalid(truncate(&e)),
        }
    }
}

/// Whether `s` can be an IRI reference (RFC 3987): no whitespace, no controls, none of `<>"{}|\^`` ` ``,
/// and every `%` followed by two hex digits.
fn is_iri_reference(s: &str) -> bool {
    let bytes = s.as_bytes();
    s.chars()
        .all(|c| !c.is_whitespace() && !c.is_control() && !"<>\"{}|\\^`".contains(c))
        && bytes.iter().enumerate().all(|(i, b)| {
            *b != b'%'
                || (bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
        })
}

/// Whether `s` looks like an (internationalised) e-mail address: `local@domain`, both non-empty, no
/// whitespace, and a domain with no empty label.
fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
        && domain.split('.').all(|label| !label.is_empty())
}

/// The property names `id` and every subschema it reaches (`$ref`, `allOf`, `anyOf`, `oneOf`, `if`,
/// `then`, `else`) declare: what `unevaluatedProperties` treats as evaluated. A static
/// approximation: it doesn't ask which branches held, so a property declared only by a branch that
/// failed is allowed too (never the other way round). `None` when one of them takes any property.
fn evaluated_names(nodes: &[Node], id: usize) -> Option<HashSet<String>> {
    let mut names = HashSet::new();
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(n) = stack.pop() {
        if !seen.insert(n) {
            continue;
        }
        let node = &nodes[n];
        if node.any || matches!(node.additional, Additional::Schema(_)) {
            return None;
        }
        names.extend(node.properties.keys().cloned());
        stack.extend(node.reference);
        stack.extend(node.all_of.iter().chain(&node.any_of).chain(&node.one_of));
        if let Some((c, t, e)) = node.condition {
            stack.push(c);
            stack.extend(t);
            stack.extend(e);
        }
    }
    Some(names)
}

/// Whether `s` starts with a URI scheme (`scheme:`), as an absolute URI does (RFC 3986).
fn has_scheme(s: &str) -> bool {
    s.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    })
}

fn truncate(s: &str) -> String {
    if s.chars().count() <= MAX_ERROR_CHARS {
        return s.to_owned();
    }
    let mut t: String = s.chars().take(MAX_ERROR_CHARS).collect();
    t.push('…');
    t
}

/// Renumber an expression's leaves as indices into `leaves` (schema node ids), so one value is
/// checked against all of them in one pass.
fn number_leaves(expr: &Expr, leaves: &mut Vec<usize>) -> Expr {
    let map = |parts: &[Expr], leaves: &mut Vec<usize>| parts.iter().map(|p| number_leaves(p, leaves)).collect();
    match expr {
        Expr::True => Expr::True,
        Expr::False => Expr::False,
        Expr::Leaf(node) => {
            leaves.push(*node);
            Expr::Leaf(leaves.len() - 1)
        }
        Expr::All(parts) => Expr::All(map(parts, leaves)),
        Expr::Any(parts) => Expr::Any(map(parts, leaves)),
        Expr::One(parts) => Expr::One(map(parts, leaves)),
        Expr::If(c, t, e) => Expr::If(
            Box::new(number_leaves(c, leaves)),
            Box::new(number_leaves(t, leaves)),
            Box::new(number_leaves(e, leaves)),
        ),
    }
}

/// Whether `expr` is, or starts with, an `if` that holds.
fn selected(expr: &Expr, results: &[Option<String>], path: &Path<'_>) -> bool {
    match expr {
        Expr::If(condition, _, _) => judge(condition, results, path).is_ok(),
        Expr::All(parts) => parts.iter().any(|p| selected(p, results, path)),
        _ => false,
    }
}

/// Whether the leaves' results satisfy `expr`; if not, the first relevant error.
fn judge(expr: &Expr, results: &[Option<String>], path: &Path<'_>) -> Result<(), String> {
    match expr {
        Expr::True => Ok(()),
        Expr::False => Err(path.error("no value is allowed here")),
        Expr::Leaf(i) => results[*i].clone().map_or(Ok(()), Err),
        Expr::All(parts) => parts.iter().try_for_each(|p| judge(p, results, path)),
        Expr::If(condition, then, otherwise) => match judge(condition, results, path) {
            Ok(()) => judge(then, results, path),
            Err(_) => judge(otherwise, results, path),
        },
        Expr::Any(parts) => {
            let mut first = None;
            for p in parts {
                match judge(p, results, path) {
                    Ok(()) => return Ok(()),
                    // A branch whose `if` held (SPDX 3: the class the object says it is) explains the
                    // failure best.
                    Err(e) if selected(p, results, path) => first = Some(e),
                    Err(e) => {
                        first.get_or_insert(e);
                    }
                }
            }
            Err(path.error(format!(
                "matches none of the allowed forms (first: {})",
                first.unwrap_or_default()
            )))
        }
        Expr::One(parts) => {
            let mut first = None;
            let mut matched = 0;
            for p in parts {
                match judge(p, results, path) {
                    Ok(()) => matched += 1,
                    Err(e) => {
                        first.get_or_insert(e);
                    }
                }
            }
            match matched {
                1 => Ok(()),
                0 => Err(path.error(format!(
                    "matches none of the allowed forms (first: {})",
                    first.unwrap_or_default()
                ))),
                _ => Err(path.error("matches more than one of the forms where exactly one is allowed")),
            }
        }
    }
}

// --- the streaming pass ---

/// Where a value is, for error messages (a JSON pointer).
enum Path<'a> {
    Root,
    Key(&'a Path<'a>, &'a str),
    Index(&'a Path<'a>, usize),
}

impl fmt::Display for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root => Ok(()),
            Self::Key(parent, key) => write!(f, "{parent}/{}", key.replace('~', "~0").replace('/', "~1")),
            Self::Index(parent, i) => write!(f, "{parent}/{i}"),
        }
    }
}

impl Path<'_> {
    fn error(&self, message: impl fmt::Display) -> String {
        let at = self.to_string();
        if at.is_empty() {
            format!("/: {message}")
        } else {
            format!("{at}: {message}")
        }
    }
}

/// Validates one value against `leaves` (schema node ids) at once. The result has, per leaf, the
/// first error found (`None`: it holds).
struct Eval<'a> {
    v: &'a Validator,
    leaves: &'a [usize],
    path: &'a Path<'a>,
    /// Whole-document state.
    doc: &'a std::cell::RefCell<DocState>,
    /// Where to put the value's canonical hash, when someone needs it.
    out: Option<&'a std::cell::Cell<Option<Hash>>>,
}

type Results = Vec<Option<String>>;

impl Eval<'_> {
    /// Record the value's hash, if it is wanted.
    fn put(&self, hash: impl FnOnce() -> Hash) {
        if let Some(out) = self.out {
            out.set(Some(hash()));
        }
    }

    fn node(&self, leaf: usize) -> &Node {
        &self.v.nodes[self.leaves[leaf]]
    }

    /// Check the leaves that constrain a scalar.
    fn scalar(&self, kind: Type, value: &Scalar) -> Results {
        (0..self.leaves.len())
            .map(|i| {
                let node = self.node(i);
                if let Some(expected) = node.kind
                    && !(expected == kind || (expected == Type::Number && kind == Type::Integer))
                {
                    return Some(
                        self.path
                            .error(format!("expected {}, found {}", expected.name(), kind.name())),
                    );
                }
                if let Some(allowed) = &node.enumeration
                    && !allowed.contains(value)
                {
                    return Some(self.path.error(format!("{value} is not one of the allowed values")));
                }
                if let Some(constant) = &node.constant
                    && constant != value
                {
                    return Some(self.path.error(format!("{value} is not {constant}")));
                }
                match value {
                    Scalar::Number(n) => {
                        if node.minimum.is_some_and(|m| *n < m) || node.maximum.is_some_and(|m| *n > m) {
                            return Some(self.path.error(format!("{n} is out of range")));
                        }
                    }
                    Scalar::String(s) => {
                        let len = s.chars().count() as u64;
                        if node.min_length.is_some_and(|m| len < m) || node.max_length.is_some_and(|m| len > m) {
                            return Some(self.path.error("string length is out of range"));
                        }
                        match node.format {
                            Some(Format::DateTime) if s.parse::<jiff::Timestamp>().is_err() => {
                                return Some(self.path.error(format!("{value} is not an RFC 3339 date-time")));
                            }
                            Some(Format::Uri) if !has_scheme(s) => {
                                return Some(self.path.error(format!("{value} is not an absolute URI")));
                            }
                            Some(Format::IriReference) if !is_iri_reference(s) => {
                                return Some(self.path.error(format!("{value} is not an IRI reference")));
                            }
                            Some(Format::IdnEmail) if !is_email(s) => {
                                return Some(self.path.error(format!("{value} is not an e-mail address")));
                            }
                            _ => {}
                        }
                        if let Some(pattern) = &node.pattern
                            && !pattern.is_match(s)
                        {
                            return Some(self.path.error(format!("{value} does not match {}", pattern.as_str())));
                        }
                    }
                    Scalar::Null | Scalar::Bool(_) => {}
                }
                None
            })
            .collect()
    }

    /// Fail every leaf whose `type` isn't `kind` (for objects and arrays); the others stay open.
    fn container(&self, kind: Type) -> Results {
        (0..self.leaves.len())
            .map(|i| {
                let node = self.node(i);
                match node.kind {
                    Some(expected) if expected != kind => Some(self.path.error(format!(
                        "expected {}, found {}",
                        expected.name(),
                        kind.name()
                    ))),
                    // `enum` and `const` hold only scalars here, which no object or array equals.
                    _ if node.enumeration.is_some() => Some(
                        self.path
                            .error(format!("an {} is not one of the allowed values", kind.name())),
                    ),
                    _ => node
                        .constant
                        .as_ref()
                        .map(|c| self.path.error(format!("an {} is not {c}", kind.name()))),
                }
            })
            .collect()
    }
}

/// The child schemas of a container value: for each open parent leaf, the expression its child
/// must satisfy, with leaves numbered into one shared list.
struct Children {
    exprs: Vec<(usize, Expr)>,
    leaves: Vec<usize>,
    /// Parents that allow no value here (`additionalItems: false`), if there is one.
    deny_extra: Vec<usize>,
}

impl Children {
    fn new() -> Self {
        Self {
            exprs: Vec::new(),
            leaves: Vec::new(),
            deny_extra: Vec::new(),
        }
    }

    fn add(&mut self, parent: usize, v: &Validator, schema: usize) {
        let expr = number_leaves(&v.expand(schema), &mut self.leaves);
        self.exprs.push((parent, expr));
    }

    /// Validate the child value with `next`, then fail the parents whose child expression fails.
    fn apply<E>(
        self,
        results: &mut Results,
        path: &Path<'_>,
        next: impl FnOnce(Option<&[usize]>) -> Result<Option<Results>, E>,
    ) -> Result<(), E> {
        if self.exprs.is_empty() {
            next(None)?;
            return Ok(());
        }
        let Some(child) = next(Some(&self.leaves))? else {
            // No value (the end of an array).
            return Ok(());
        };
        for (parent, expr) in self.exprs {
            if results[parent].is_none()
                && let Err(e) = judge(&expr, &child, path)
            {
                results[parent] = Some(e);
            }
        }
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Eval<'_> {
    type Value = Results;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Results, D::Error> {
        if self.leaves.is_empty() && self.out.is_none() {
            IgnoredAny::deserialize(d)?;
            return Ok(Vec::new());
        }
        d.deserialize_any(self)
    }
}

use serde::Deserialize as _;

impl<'de> Visitor<'de> for Eval<'_> {
    type Value = Results;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Results, E> {
        self.put(|| hash_of(&[b"b", &[u8::from(v)]]));
        Ok(self.scalar(Type::Boolean, &Scalar::Bool(v)))
    }

    #[allow(clippy::cast_precision_loss)]
    fn visit_i64<E>(self, v: i64) -> Result<Results, E> {
        self.put(|| number_hash(v as f64));
        Ok(self.scalar(Type::Integer, &Scalar::Number(v as f64)))
    }

    #[allow(clippy::cast_precision_loss)]
    fn visit_u64<E>(self, v: u64) -> Result<Results, E> {
        self.put(|| number_hash(v as f64));
        Ok(self.scalar(Type::Integer, &Scalar::Number(v as f64)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Results, E> {
        self.put(|| number_hash(v));
        let kind = if v.fract() == 0.0 { Type::Integer } else { Type::Number };
        Ok(self.scalar(kind, &Scalar::Number(v)))
    }

    fn visit_str<E>(self, v: &str) -> Result<Results, E> {
        self.put(|| hash_of(&[b"s", v.as_bytes()]));
        Ok(self.scalar(Type::String, &Scalar::String(v.to_owned())))
    }

    fn visit_unit<E>(self) -> Result<Results, E> {
        self.put(|| hash_of(&[b"n"]));
        Ok(self.scalar(Type::Null, &Scalar::Null))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Results, A::Error> {
        use sha2::Digest as _;
        let mut results = self.container(Type::Array);
        let mut count = 0u64;
        // Items are hashed when this array's own hash is wanted, or an open leaf wants them unique.
        let unique: Vec<usize> = (0..self.leaves.len())
            .filter(|&i| results[i].is_none() && self.node(i).unique_items)
            .collect();
        let hash_items = self.out.is_some() || !unique.is_empty();
        let mut seen: HashSet<Hash> = HashSet::new();
        let mut array_hash = sha2::Sha256::new();
        array_hash.update(b"a");
        loop {
            let index = usize::try_from(count).unwrap_or(usize::MAX);
            let path = Path::Index(self.path, index);
            let mut children = Children::new();
            for (i, _) in results.iter().enumerate().filter(|(_, r)| r.is_none()) {
                let node = self.node(i);
                if let Some(items) = node.items {
                    children.add(i, self.v, items);
                } else if let Some(&schema) = node.tuple.get(index) {
                    children.add(i, self.v, schema);
                } else if !node.tuple.is_empty() {
                    match node.additional_items {
                        Additional::Schema(schema) => children.add(i, self.v, schema),
                        // Failed only if the item exists: decided below.
                        Additional::Deny => children.deny_extra.push(i),
                        Additional::Allow => {}
                    }
                }
            }
            let deny_extra = std::mem::take(&mut children.deny_extra);
            let mut present = false;
            let slot = std::cell::Cell::new(None);
            children.apply(&mut results, &path, |leaves| {
                let item = match leaves {
                    None if !hash_items => seq.next_element::<IgnoredAny>()?.map(|_| None),
                    leaves => seq
                        .next_element_seed(Eval {
                            v: self.v,
                            leaves: leaves.unwrap_or(&[]),
                            path: &path,
                            doc: self.doc,
                            out: hash_items.then_some(&slot),
                        })?
                        .map(Some),
                };
                present = item.is_some();
                Ok(item.flatten())
            })?;
            if !present {
                break;
            }
            if let Some(hash) = slot.get() {
                array_hash.update(hash);
                if !unique.is_empty() && !seen.insert(hash) {
                    for &i in &unique {
                        if results[i].is_none() {
                            results[i] = Some(path.error("duplicates an earlier item (uniqueItems)"));
                        }
                    }
                }
            }
            for i in deny_extra {
                if results[i].is_none() {
                    results[i] = Some(path.error("is an item past the allowed ones"));
                }
            }
            count += 1;
        }
        for (i, r) in results.iter_mut().enumerate() {
            let node = &self.v.nodes[self.leaves[i]];
            if r.is_none() && (node.min_items.is_some_and(|m| count < m) || node.max_items.is_some_and(|m| count > m)) {
                *r = Some(self.path.error(format!("{count} items is out of range")));
            }
        }
        if let Some(out) = self.out {
            let full = array_hash.finalize();
            let mut hash = [0u8; 16];
            hash.copy_from_slice(&full[..16]);
            out.set(Some(hash));
        }
        Ok(results)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Results, A::Error> {
        let mut results = self.container(Type::Object);
        // Only keys some open leaf requires are remembered.
        let wanted: HashSet<&str> = (0..self.leaves.len())
            .filter(|&i| results[i].is_none())
            .flat_map(|i| self.node(i).required.iter().map(String::as_str))
            .collect();
        let mut seen: HashSet<String> = HashSet::new();
        // (key hash, value hash), when this object's own hash is wanted; sorted at the end.
        let mut pairs: Vec<(Hash, Hash)> = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            let is_ref = key == "bom-ref" && self.doc.borrow().unique_refs;
            let hash_value = self.out.is_some() || is_ref;
            let slot = std::cell::Cell::new(None);
            let path = Path::Key(self.path, &key);
            let mut children = Children::new();
            for (i, result) in results.iter_mut().enumerate().filter(|(_, r)| r.is_none()) {
                let node = &self.v.nodes[self.leaves[i]];
                match (node.properties.get(&key), &node.additional) {
                    (Some(&schema), _) | (None, &Additional::Schema(schema)) => children.add(i, self.v, schema),
                    (None, Additional::Deny) => *result = Some(path.error("is not an allowed property")),
                    (None, Additional::Allow) => {}
                }
                if node.unevaluated_deny
                    && result.is_none()
                    && node.evaluated.as_ref().is_some_and(|names| !names.contains(&key))
                {
                    *result = Some(path.error("is not an allowed property (unevaluatedProperties)"));
                }
            }
            children.apply(&mut results, &path, |leaves| match leaves {
                None if !hash_value => map.next_value::<IgnoredAny>().map(|_| None),
                leaves => map
                    .next_value_seed(Eval {
                        v: self.v,
                        leaves: leaves.unwrap_or(&[]),
                        path: &path,
                        doc: self.doc,
                        out: hash_value.then_some(&slot),
                    })
                    .map(Some),
            })?;
            if let Some(hash) = slot.get() {
                if self.out.is_some() {
                    pairs.push((hash_of(&[b"k", key.as_bytes()]), hash));
                }
                if is_ref {
                    let mut doc = self.doc.borrow_mut();
                    if !doc.refs.insert(hash) && doc.error.is_none() {
                        doc.error =
                            Some(path.error("is a bom-ref used earlier in the document; bom-refs must be unique"));
                    }
                }
            }
            if wanted.contains(key.as_str()) {
                seen.insert(key);
            }
        }
        for (i, r) in results.iter_mut().enumerate() {
            if r.is_none()
                && let Some(missing) = self.v.nodes[self.leaves[i]]
                    .required
                    .iter()
                    .find(|k| !seen.contains(k.as_str()))
            {
                *r = Some(self.path.error(format!("required property {missing:?} is missing")));
            }
        }
        if let Some(out) = self.out {
            pairs.sort_unstable();
            let flat: Vec<u8> = pairs
                .iter()
                .flat_map(|(k, v)| k.iter().chain(v.iter()).copied())
                .collect();
            out.set(Some(hash_of(&[b"o", &flat])));
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check(format: &str, media_type: &str, doc: &Value) -> Validation {
        let bytes = serde_json::to_vec(doc).unwrap();
        validate(format, media_type, bytes.as_slice())
    }

    fn cdx(version: &str, doc: &Value) -> Validation {
        check(&format!("CycloneDX/{version}"), CYCLONEDX_JSON, doc)
    }

    fn spdx(version: &str, doc: &Value) -> Validation {
        check(&format!("SPDX/{version}"), SPDX_JSON, doc)
    }

    fn cyclonedx_doc(version: &str) -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": version,
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "version": 1,
            "metadata": {
                "timestamp": "2024-06-05T10:00:00Z",
                "component": {"type": "application", "name": "demo", "version": "1.0.0",
                              "purl": "pkg:maven/com.example/demo@1.0.0", "bom-ref": "demo"}
            },
            "components": [{
                "type": "library", "group": "org.springframework", "name": "spring-core", "version": "6.2.0",
                "hashes": [{"alg": "SHA-256", "content": "a".repeat(64)}],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "bom-ref": "spring-core",
                "components": [{"type": "library", "name": "nested"}]
            }],
            "dependencies": [{"ref": "demo", "dependsOn": ["spring-core"]}]
        })
    }

    fn spdx_doc(version: &str) -> Value {
        json!({
            "spdxVersion": format!("SPDX-{version}"),
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "demo",
            "documentNamespace": "https://example.com/demo-1.0.0",
            "creationInfo": {"created": "2024-06-05T10:00:00Z", "creators": ["Tool: test"]},
            "packages": [{
                "SPDXID": "SPDXRef-Package-demo", "name": "demo", "downloadLocation": "NOASSERTION",
                "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "a".repeat(64)}]
            }],
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                               "relatedSpdxElement": "SPDXRef-Package-demo"}]
        })
    }

    fn invalid(v: &Validation, needle: &str) {
        match v {
            Validation::Invalid(e) => assert!(e.contains(needle), "{e:?} lacks {needle:?}"),
            other => panic!("expected invalid ({needle}), got {other:?}"),
        }
    }

    #[test]
    fn every_vendored_schema_compiles() {
        let s = schemas();
        for v in [
            &s.cyclonedx_1_4,
            &s.cyclonedx_1_5,
            &s.cyclonedx_1_6,
            &s.spdx_2_2,
            &s.spdx_2_3,
        ] {
            assert!(v.nodes.len() > 10);
        }
    }

    #[test]
    fn valid_documents() {
        for version in ["1.4", "1.5", "1.6"] {
            assert_eq!(cdx(version, &cyclonedx_doc(version)), Validation::Valid, "{version}");
        }
        for version in ["2.2", "2.3"] {
            assert_eq!(spdx(version, &spdx_doc(version)), Validation::Valid, "{version}");
        }
        // A byte order mark is skipped.
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend(serde_json::to_vec(&cyclonedx_doc("1.6")).unwrap());
        assert_eq!(
            validate("CycloneDX/1.6", CYCLONEDX_JSON, bytes.as_slice()),
            Validation::Valid
        );
    }

    fn spdx3_doc() -> Value {
        json!({
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [
                {"type": "CreationInfo", "@id": "_:creationinfo", "specVersion": "3.0.1",
                 "created": "2026-12-01T10:00:00Z", "createdBy": ["https://example.com/agent/tool"]},
                {"type": "Tool", "spdxId": "https://example.com/agent/tool", "name": "rusty-springboard",
                 "creationInfo": "_:creationinfo"},
                {"type": "software_Package", "spdxId": "https://example.com/pkg/demo", "name": "demo",
                 "software_packageVersion": "1.0.0", "creationInfo": "_:creationinfo"},
                {"type": "SpdxDocument", "spdxId": "https://example.com/doc", "creationInfo": "_:creationinfo",
                 "rootElement": ["https://example.com/pkg/demo"], "element": ["https://example.com/pkg/demo"]}
            ]
        })
    }

    #[test]
    fn spdx_3() {
        let check = |doc: &Value| validate("SPDX/3.0.1", SPDX_JSON, serde_json::to_vec(doc).unwrap().as_slice());
        assert_eq!(check(&spdx3_doc()), Validation::Valid);
        let mut doc = spdx3_doc();
        doc["@graph"][2]["surprise"] = json!(1);
        invalid(&check(&doc), "unevaluatedProperties");
        let mut doc = spdx3_doc();
        doc["@graph"][2]["type"] = json!("NoSuchClass");
        invalid(&check(&doc), "/@graph/2");
        let mut doc = spdx3_doc();
        doc["@graph"][2]["spdxId"] = json!("_:blank");
        invalid(&check(&doc), "spdxId");
        let mut doc = spdx3_doc();
        doc["@graph"][2].as_object_mut().unwrap().remove("creationInfo");
        invalid(&check(&doc), "creationInfo");
    }

    #[test]
    fn rules_beyond_types() {
        // uniqueItems: equal items, whatever their key order, are duplicates.
        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["components"] = json!([
            {"type": "library", "name": "x", "version": "1", "properties": [{"name": "a", "value": "1"}]},
            {"version": "1", "properties": [{"value": "1", "name": "a"}], "name": "x", "type": "library"}
        ]);
        invalid(&cdx("1.6", &doc), "uniqueItems");
        let mut doc = cyclonedx_doc("1.6");
        doc["dependencies"][0]["dependsOn"] = json!(["spring-core", "spring-core"]);
        invalid(&cdx("1.6", &doc), "/dependencies/0/dependsOn/1");
        let mut doc = cyclonedx_doc("1.6");
        doc["dependencies"][0]["dependsOn"] = json!(["spring-core", "nested"]);
        assert_eq!(cdx("1.6", &doc), Validation::Valid);

        // A bom-ref used twice, anywhere in the document.
        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["components"][0]["bom-ref"] = json!("demo");
        invalid(&cdx("1.6", &doc), "bom-ref");

        // Formats: an IRI reference and an e-mail address.
        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["externalReferences"] = json!([{"type": "website", "url": "https://example.com/a b"}]);
        invalid(&cdx("1.6", &doc), "IRI reference");
        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["externalReferences"] = json!([{"type": "website", "url": "https://example.com/ä?q=%20"}]);
        assert_eq!(cdx("1.6", &doc), Validation::Valid);
        let mut doc = cyclonedx_doc("1.6");
        doc["metadata"]["supplier"] = json!({"name": "Example", "contact": [{"email": "not an address"}]});
        invalid(&cdx("1.6", &doc), "e-mail");
        doc["metadata"]["supplier"]["contact"][0]["email"] = json!("sbom@exämple.com");
        assert_eq!(cdx("1.6", &doc), Validation::Valid);
        assert!(is_iri_reference("#fragment") && !is_iri_reference("%zz"));
        assert!(is_email("a@b.c") && !is_email("@b.c") && !is_email("a@b..c"));
    }

    #[test]
    fn invalid_cyclonedx() {
        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["type"] = json!("widget");
        invalid(&cdx("1.6", &doc), "/components/0");

        // A type that only exists in later versions.
        let mut doc = cyclonedx_doc("1.4");
        doc["components"][0]["type"] = json!("machine-learning-model");
        invalid(&cdx("1.4", &doc), "/components/0");
        let mut doc = cyclonedx_doc("1.5");
        doc["components"][0]["type"] = json!("machine-learning-model");
        assert_eq!(cdx("1.5", &doc), Validation::Valid);

        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["components"][0]
            .as_object_mut()
            .unwrap()
            .remove("name");
        invalid(&cdx("1.6", &doc), "\"name\" is missing");

        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["hashes"][0]["alg"] = json!("CRC32");
        invalid(&cdx("1.6", &doc), "/components/0/hashes/0");

        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["hashes"][0]["content"] = json!("xyz");
        invalid(&cdx("1.6", &doc), "/components/0/hashes/0");

        let mut doc = cyclonedx_doc("1.6");
        doc["surprise"] = json!(true);
        invalid(&cdx("1.6", &doc), "/surprise: is not an allowed property");

        let mut doc = cyclonedx_doc("1.6");
        doc["version"] = json!(0);
        invalid(&cdx("1.6", &doc), "/version");

        let mut doc = cyclonedx_doc("1.6");
        doc["serialNumber"] = json!("not-a-urn");
        invalid(&cdx("1.6", &doc), "/serialNumber");

        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["licenses"][0]["license"]["id"] = json!("Apache-2");
        invalid(&cdx("1.6", &doc), "/components/0/licenses");

        let mut doc = cyclonedx_doc("1.6");
        doc["metadata"]["timestamp"] = json!("2020-04-13");
        invalid(&cdx("1.6", &doc), "/metadata/timestamp");

        let mut doc = cyclonedx_doc("1.6");
        doc["bomFormat"] = json!("SPDX");
        invalid(&cdx("1.6", &doc), "/bomFormat");

        // A licence is a oneOf of an id or a name: neither, or both, fails.
        let mut doc = cyclonedx_doc("1.6");
        doc["components"][0]["licenses"][0]["license"] = json!({"url": "https://example.com"});
        invalid(&cdx("1.6", &doc), "/components/0/licenses/0");
    }

    #[test]
    fn invalid_spdx() {
        let mut doc = spdx_doc("2.3");
        doc.as_object_mut().unwrap().remove("creationInfo");
        invalid(&spdx("2.3", &doc), "\"creationInfo\" is missing");

        let mut doc = spdx_doc("2.3");
        doc["packages"][0]["checksums"][0]["algorithm"] = json!("CRC32");
        invalid(&spdx("2.3", &doc), "/packages/0/checksums/0/algorithm");

        // BLAKE3 only exists from 2.3.
        let mut doc = spdx_doc("2.2");
        doc["packages"][0]["checksums"][0]["algorithm"] = json!("BLAKE3");
        invalid(&spdx("2.2", &doc), "/packages/0/checksums/0/algorithm");

        // 2.2 requires licence fields 2.3 made optional.
        let mut doc = spdx_doc("2.2");
        doc["packages"][0].as_object_mut().unwrap().remove("copyrightText");
        invalid(&spdx("2.2", &doc), "copyrightText");
        let mut doc = spdx_doc("2.3");
        doc["packages"][0].as_object_mut().unwrap().remove("copyrightText");
        assert_eq!(spdx("2.3", &doc), Validation::Valid);

        let mut doc = spdx_doc("2.3");
        doc["packages"] = json!({});
        invalid(&spdx("2.3", &doc), "/packages: expected array, found object");
    }

    #[test]
    fn malformed_and_unchecked() {
        invalid(
            &validate("CycloneDX/1.6", CYCLONEDX_JSON, &b"{\"bomFormat\": "[..]),
            "not valid JSON",
        );
        invalid(
            &validate("CycloneDX/1.6", CYCLONEDX_JSON, &b"{} trailing"[..]),
            "not valid JSON",
        );
        for (format, media_type) in [
            ("CycloneDX/1.6", crate::sbom_format::CYCLONEDX_XML),
            ("CycloneDX/1.3", CYCLONEDX_JSON),
            // SPDX 3.0.0 (only 3.0.1 has its schema vendored), and tag-value of no known version.
            ("SPDX/3.0", SPDX_JSON),
            ("SPDX/2.1", crate::sbom_format::SPDX_TAG_VALUE),
        ] {
            assert_eq!(validate(format, media_type, &b"{}"[..]), Validation::NotChecked);
        }
    }

    #[test]
    fn long_tokens_end_the_pass() {
        let long = "x".repeat(MAX_TOKEN_BYTES + 1);
        let doc = format!("{{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"x\":\"{long}\"}}");
        invalid(
            &validate("CycloneDX/1.6", CYCLONEDX_JSON, doc.as_bytes()),
            "longer than",
        );
        let digits = "1".repeat(MAX_TOKEN_BYTES + 1);
        let doc = format!("{{\"version\":{digits}}}");
        invalid(
            &validate("CycloneDX/1.6", CYCLONEDX_JSON, doc.as_bytes()),
            "longer than",
        );
        // Escaped quotes don't end a string early.
        let mut guard = TokenGuard::new(&br#"{"a":"\"\"\"","b":1}"#[..], 4);
        assert!(io::copy(&mut guard, &mut io::sink()).is_err());
        let mut guard = TokenGuard::new(&br#"{"a":"\"","b":1}"#[..], 4);
        assert!(io::copy(&mut guard, &mut io::sink()).is_ok());
    }

    /// A CycloneDX document of `n` components, generated as it is read: never in memory whole.
    pub(crate) struct Generated {
        n: usize,
        next: usize,
        pending: Vec<u8>,
        pos: usize,
        done: bool,
    }

    impl Generated {
        pub(crate) fn new(n: usize) -> Self {
            Self {
                n,
                next: 0,
                pending: br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":["#.to_vec(),
                pos: 0,
                done: false,
            }
        }
    }

    impl Read for Generated {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos == self.pending.len() {
                if self.done {
                    return Ok(0);
                }
                self.pos = 0;
                self.pending = if self.next < self.n {
                    let comma = if self.next > 0 { "," } else { "" };
                    self.next += 1;
                    format!(
                        r#"{comma}{{"type":"library","name":"lib-{0}","version":"1.{0}.0","purl":"pkg:maven/org.example/lib-{0}@1.{0}.0","hashes":[{{"alg":"SHA-256","content":"{1}"}}],"description":"{2}"}}"#,
                        self.next,
                        "b".repeat(64),
                        "d".repeat(400)
                    )
                    .into_bytes()
                } else {
                    self.done = true;
                    b"]}".to_vec()
                };
            }
            let n = buf.len().min(self.pending.len() - self.pos);
            buf[..n].copy_from_slice(&self.pending[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn large_documents_are_streamed() {
        // About 40 MB, generated on the fly: validation reads it through without buffering it.
        assert_eq!(
            validate("CycloneDX/1.6", CYCLONEDX_JSON, Generated::new(60_000)),
            Validation::Valid
        );
    }
}
