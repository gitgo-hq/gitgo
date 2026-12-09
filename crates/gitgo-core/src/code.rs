//! Source-code coordinates and API usages.
//!
//! `gitgo-ast` produces [`ApiUsage`] values from a repository, matches them
//! against a [`SpecDiff`](crate::SpecDiff) to get [`Impact`] values, and
//! A patcher rewrites exactly the [`Span`] an impact points at.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{FieldPath, HttpMethod, SemanticChange};

/// The language of a source file.
///
/// The syntax-tree scanner (`gitgo-ast`) parses the first four. Every other
/// language is [`Language::Other`], read by the model-backed scanner
/// (`gitgo-llmscan`). `Other` never holds `typescript`, `tsx`, `javascript`
/// or `python`: [`Language::from_name`] and `From<LangId>` map those to their
/// own variants.
///
/// Serialized as the lower-case id: `"typescript"`, `"go"`, `"csharp"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Language {
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    /// Any other language: an id from [`crate::languages`], or a name a
    /// scanner config or the model gave.
    Other(LangId),
}

impl Language {
    /// The languages the syntax-tree scanner parses.
    pub const ALL: [Self; 4] = [Self::TypeScript, Self::Tsx, Self::JavaScript, Self::Python];

    /// The language of a file the syntax-tree scanner parses, from its
    /// extension. `None` for anything else, including files in languages
    /// only the model-backed scanner reads (see [`Language::detect`]).
    pub fn from_path(path: &str) -> Option<Self> {
        let ext = path.rsplit_once('.')?.1;
        match ext.to_ascii_lowercase().as_str() {
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            "py" | "pyi" => Some(Self::Python),
            _ => None,
        }
    }

    /// The language of any file, from its name, extension or `#!` line
    /// ([`crate::languages::detect`]). `None` when the table names none.
    pub fn detect(path: &str, head: &[u8]) -> Option<Self> {
        crate::languages::detect(path, head).map(|info| Self::from(LangId(info.id)))
    }

    /// The language with this id, alias or display name (`go`, `golang`,
    /// `C#`). A name the table does not know becomes a new [`LangId`] when
    /// it is a plausible language name (see [`LangId::new`]).
    pub fn from_name(name: &str) -> Option<Self> {
        LangId::new(name).map(Self::from)
    }

    /// The lower-case id: `typescript`, `go`, `csharp`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Other(id) => id.as_str(),
        }
    }

    /// The display name: `TypeScript`, `Go`, `C#`. For a language the table
    /// does not list, its id.
    pub fn name(self) -> &'static str {
        crate::languages::by_id_or_name(self.as_str())
            .filter(|info| info.id == self.as_str())
            .map_or(self.as_str(), |info| info.name)
    }

    /// True for the languages the syntax-tree scanner parses.
    pub const fn has_syntax_tree(self) -> bool {
        !matches!(self, Self::Other(_))
    }
}

impl From<LangId> for Language {
    fn from(id: LangId) -> Self {
        match id.as_str() {
            "typescript" => Self::TypeScript,
            "tsx" => Self::Tsx,
            "javascript" => Self::JavaScript,
            "python" => Self::Python,
            _ => Self::Other(id),
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Language {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::from_name(&name)
            .ok_or_else(|| serde::de::Error::custom(format!("not a language name: {name:?}")))
    }
}

/// The id of a language outside the four the syntax-tree scanner parses:
/// lower-case, at most [`LangId::MAX_LEN`] bytes, letters, digits and
/// `+ # . _ -`. Ids from [`crate::languages`] are static; other names (from a
/// scanner config or a model's answer) are interned once per process, at
/// most [`LangId::MAX_INTERNED`] of them; past that they all become
/// `unknown`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LangId(&'static str);

static INTERNED: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

impl LangId {
    pub const MAX_LEN: usize = 40;
    pub const MAX_INTERNED: usize = 512;
    /// A text file in a language the table does not name.
    pub const UNKNOWN: Self = Self(crate::languages::UNKNOWN_ID);

    /// The id for `name`: the table's id when it knows the name (by id,
    /// alias, display name or extension), else `name` normalised (lower
    /// case, spaces and `/` to `-`, other characters dropped). `None` for a
    /// name that is empty or longer than [`Self::MAX_LEN`] once normalised.
    pub fn new(name: &str) -> Option<Self> {
        Self::make(name, Self::MAX_INTERNED)
    }

    /// [`Self::new`], interning a new name only while fewer than `cap`
    /// names are.
    fn make(name: &str, cap: usize) -> Option<Self> {
        if let Some(info) = crate::languages::by_id_or_name(name) {
            return Some(Self(info.id));
        }
        let mut id = String::with_capacity(name.len());
        for c in name.trim().chars() {
            match c {
                'a'..='z' | '0'..='9' | '+' | '#' | '.' | '_' => id.push(c),
                'A'..='Z' => id.push(c.to_ascii_lowercase()),
                ' ' | '/' | '-' if !id.ends_with('-') && !id.is_empty() => id.push('-'),
                _ => {}
            }
        }
        let id = id.trim_end_matches('-');
        if id.is_empty() || id.len() > Self::MAX_LEN {
            return None;
        }
        if let Some(info) = crate::languages::by_id_or_name(id) {
            return Some(Self(info.id));
        }
        let mut interned = INTERNED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(found) = interned.iter().find(|s| **s == id) {
            return Some(Self(found));
        }
        if interned.len() >= cap {
            return Some(Self::UNKNOWN);
        }
        let leaked: &'static str = Box::leak(id.to_owned().into_boxed_str());
        interned.push(leaked);
        Some(Self(leaked))
    }

    /// A name from outside the repository (a model's answer): the table's
    /// id, or `name` interned while fewer than half of
    /// [`Self::MAX_INTERNED`] names are, so names from config files always
    /// find room; else [`Self::UNKNOWN`].
    pub fn guess(name: &str) -> Self {
        Self::make(name, Self::MAX_INTERNED / 2).unwrap_or(Self::UNKNOWN)
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }

    /// The table's entry, when the table lists this language.
    pub fn info(self) -> Option<&'static crate::languages::LanguageInfo> {
        crate::languages::by_id_or_name(self.0).filter(|info| info.id == self.0)
    }
}

impl fmt::Debug for LangId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LangId({:?})", self.0)
    }
}

impl fmt::Display for LangId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// A half-open byte range `[start, end)` into a UTF-8 source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ByteRange {
    pub start: usize,
    pub end: usize,
}

impl ByteRange {
    /// `None` when `end < start`.
    pub const fn new(start: usize, end: usize) -> Option<Self> {
        if end < start {
            None
        } else {
            Some(Self { start, end })
        }
    }

    /// Zero for a range whose `end` is before its `start`, which
    /// [`Self::new`] never makes but deserialising can.
    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// True when `other` lies entirely inside `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    /// True when the two ranges share at least one byte.
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// The text this range covers, or `None` when it is out of bounds or not
    /// on character boundaries.
    pub fn slice(self, source: &str) -> Option<&str> {
        source.get(self.start..self.end)
    }
}

impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..{}", self.start, self.end)
    }
}

/// A zero-based line and byte column.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Point {
    pub line: u32,
    pub column: u32,
}

/// A region of one file: repository-relative path with `/` separators, the
/// byte range, and the start and end points for display.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Span {
    pub file: String,
    pub bytes: ByteRange,
    pub start: Point,
    pub end: Point,
}

impl fmt::Display for Span {
    /// `path:line:column`, one-based like compilers print it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.file,
            u64::from(self.start.line) + 1,
            u64::from(self.start.column) + 1
        )
    }
}

/// What a matched piece of code does with a vendor API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageKind {
    /// `new Stripe(key)`, `stripe.api_key = ...`, `shopify.clients.Rest(...)`.
    ClientInit,
    /// A call that maps (or may map) to one API operation.
    Call,
    /// Webhook signature verification or event dispatch.
    WebhookHandler,
    /// A pinned API version literal, such as `apiVersion: '2022-08-01'`.
    VersionPin,
    /// A value the code types as a vendor object (`subscription:
    /// Stripe.Subscription`), whose fields it reads.
    TypedValue,
}

impl UsageKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientInit => "client_init",
            Self::Call => "call",
            Self::WebhookHandler => "webhook_handler",
            Self::VersionPin => "version_pin",
            Self::TypedValue => "typed_value",
        }
    }
}

/// An `OpenAPI` operation a call resolves to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OperationRef {
    pub method: HttpMethod,
    /// The path template as the vendor's spec writes it, e.g. `/v1/charges/{charge}`.
    pub path: String,
}

impl fmt::Display for OperationRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method.as_str(), self.path)
    }
}

/// A field the code names: a request argument key, or a property read on a
/// response value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldUse {
    pub path: FieldPath,
    pub span: Span,
}

/// One place where code touches a vendor API.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApiUsage {
    /// Lower-case vendor id: `stripe`, `shopify`, or a custom contract name.
    pub vendor: String,
    pub kind: UsageKind,
    pub language: Language,
    /// The whole expression (call, constructor, or literal).
    pub span: Span,
    /// The SDK member chain as written after the client, e.g.
    /// `paymentIntents.retrieve` or `PaymentIntent.retrieve`. For a
    /// [`UsageKind::VersionPin`] it is the pinned version string.
    pub sdk_path: String,
    pub operation: Option<OperationRef>,
    /// The HTTP method the call names when its operation is not resolved,
    /// such as a raw request to a computed URL. `None` when the operation is
    /// resolved (it carries the method) or the method is not known either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<HttpMethod>,
    /// Keys of the request object literal or keyword arguments.
    pub arguments: Vec<FieldUse>,
    /// Properties read from the call's result in the same scope.
    pub response_fields: Vec<FieldUse>,
}

/// How sure the matcher is that a change affects a usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchConfidence {
    /// Matched by field name only, without a resolved operation.
    Heuristic,
    /// The operation matches; the change is not tied to a field the code names.
    Operation,
    /// The operation and the field both match.
    Exact,
}

/// A spec change that affects one usage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Impact {
    pub change: SemanticChange,
    pub usage: ApiUsage,
    /// The field use the change hits, when there is one.
    pub field: Option<FieldUse>,
    pub confidence: MatchConfidence,
}

impl Impact {
    /// The narrowest span to show or patch: the field when known, else the usage.
    pub fn focus(&self) -> &Span {
        self.field.as_ref().map_or(&self.usage.span, |f| &f.span)
    }

    /// Whether this impact may be patched without a person deciding: only at
    /// [`MatchConfidence::Operation`] or [`MatchConfidence::Exact`].
    /// [`MatchConfidence::Heuristic`] impacts (the "unsure" bucket) are for
    /// review only. An operation the differ could not compare
    /// ([`ChangeKind::OperationNotCompared`](crate::ChangeKind::OperationNotCompared))
    /// is never patchable: there is no known change to patch, only a warning.
    /// The scanner, the patcher and the pipeline all use this one rule.
    pub fn auto_patchable(&self) -> bool {
        self.confidence >= MatchConfidence::Operation
            && !matches!(
                self.change.kind,
                crate::ChangeKind::OperationNotCompared { .. }
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// W2-L9: a range or span read from JSON can hold any numbers; length
    /// and display never overflow.
    #[test]
    fn ranges_and_spans_from_any_json_are_total() {
        let reversed: ByteRange = serde_json::from_str(r#"{"start": 5, "end": 2}"#).unwrap();
        assert_eq!(reversed.len(), 0);
        assert!(reversed.is_empty());
        assert_eq!(ByteRange { start: 2, end: 5 }.len(), 3);
        let far = Point {
            line: u32::MAX,
            column: u32::MAX,
        };
        let span = Span {
            file: "a.ts".into(),
            bytes: ByteRange { start: 0, end: 0 },
            start: far,
            end: far,
        };
        assert_eq!(span.to_string(), "a.ts:4294967296:4294967296");
    }

    #[test]
    fn languages_from_extensions() {
        assert_eq!(Language::from_path("src/a.ts"), Some(Language::TypeScript));
        assert_eq!(Language::from_path("src/A.TSX"), Some(Language::Tsx));
        assert_eq!(Language::from_path("lib/x.mjs"), Some(Language::JavaScript));
        assert_eq!(Language::from_path("app/models.py"), Some(Language::Python));
        assert_eq!(Language::from_path("README"), None);
        assert_eq!(Language::from_path("main.rs"), None);
    }

    #[test]
    fn any_language_detects_names_and_round_trips() {
        assert_eq!(
            Language::detect("src/a.ts", b""),
            Some(Language::TypeScript)
        );
        let go = Language::detect("cmd/main.go", b"").unwrap();
        assert!(!go.has_syntax_tree());
        assert_eq!(go.as_str(), "go");
        assert_eq!(go.name(), "Go");
        assert_eq!(Language::from_name("golang"), Some(go));
        assert_eq!(Language::from_name("Python"), Some(Language::Python));
        assert_eq!(Language::from_name("JS"), Some(Language::JavaScript));
        assert_eq!(serde_json::to_string(&go).unwrap(), "\"go\"");
        assert_eq!(serde_json::to_string(&Language::Tsx).unwrap(), "\"tsx\"");
        let back: Language = serde_json::from_str("\"csharp\"").unwrap();
        assert_eq!(back.name(), "C#");
        let back: Language = serde_json::from_str("\"python\"").unwrap();
        assert_eq!(back, Language::Python);
        // A language the table does not list keeps its own name.
        let zimbu = Language::from_name("Zimbu Lang").unwrap();
        assert_eq!(zimbu.as_str(), "zimbu-lang");
        assert_eq!(zimbu.name(), "zimbu-lang");
        assert_eq!(Language::from_name("zimbu-lang"), Some(zimbu));
        assert!(serde_json::from_str::<Language>("\"\"").is_err());
        assert!(Language::from_name(&"x".repeat(41)).is_none());
        assert_eq!(
            Language::from_name("<script>"),
            Language::from_name("script")
        );
    }

    #[test]
    fn byte_ranges() {
        assert!(ByteRange::new(3, 2).is_none());
        let outer = ByteRange::new(0, 10).unwrap();
        let inner = ByteRange::new(2, 5).unwrap();
        assert!(outer.contains(inner));
        assert!(!inner.contains(outer));
        assert!(inner.overlaps(outer));
        assert!(
            !ByteRange::new(5, 7)
                .unwrap()
                .overlaps(ByteRange::new(7, 9).unwrap())
        );
        assert_eq!(inner.slice("abcdefgh"), Some("cde"));
        assert_eq!(ByteRange::new(1, 2).unwrap().slice("é"), None);
        assert_eq!(inner.len(), 3);
    }

    #[test]
    fn span_displays_one_based() {
        let span = Span {
            file: "src/pay.ts".into(),
            bytes: ByteRange::new(10, 20).unwrap(),
            start: Point { line: 4, column: 2 },
            end: Point {
                line: 4,
                column: 12,
            },
        };
        assert_eq!(span.to_string(), "src/pay.ts:5:3");
    }

    #[test]
    fn only_operation_or_exact_impacts_are_auto_patchable() {
        use crate::{
            ApiLocation, ChangeKind, ContractPart, Direction, FieldPath, FieldSegment, HttpMethod,
            SemanticChange, Severity, Surface,
        };
        let span = Span {
            file: "src/pay.ts".into(),
            bytes: ByteRange::new(0, 10).unwrap(),
            start: Point { line: 0, column: 0 },
            end: Point {
                line: 0,
                column: 10,
            },
        };
        let impact_of = |kind, confidence| Impact {
            change: SemanticChange {
                severity: Severity::Breaking,
                direction: Some(Direction::Inbound),
                kind,
                location: ApiLocation {
                    surface: Surface::Operation {
                        method: HttpMethod::Get,
                        path: "/v1/payment_intents/{intent}".into(),
                        operation_id: None,
                    },
                    part: ContractPart::Response {
                        status: "200".into(),
                        media_type: Some("application/json".into()),
                    },
                    field_path: FieldPath::root().child(FieldSegment::Property("charges".into())),
                    schema: Some("payment_intent".into()),
                },
                message: String::new(),
            },
            usage: ApiUsage {
                vendor: "stripe".into(),
                kind: UsageKind::Call,
                language: Language::TypeScript,
                span: span.clone(),
                sdk_path: "stripe.paymentIntents.retrieve".into(),
                operation: None,
                method: None,
                arguments: Vec::new(),
                response_fields: Vec::new(),
            },
            field: None,
            confidence,
        };
        let impact = |confidence| impact_of(ChangeKind::PropertyRemoved, confidence);
        assert!(!impact(MatchConfidence::Heuristic).auto_patchable());
        assert!(impact(MatchConfidence::Operation).auto_patchable());
        assert!(impact(MatchConfidence::Exact).auto_patchable());

        // An operation that could not be compared is a warning, not a change.
        let not_compared = || ChangeKind::OperationNotCompared {
            reason: "in the 2 version, unresolved $ref".into(),
        };
        assert!(!impact_of(not_compared(), MatchConfidence::Operation).auto_patchable());
        assert!(!impact_of(not_compared(), MatchConfidence::Exact).auto_patchable());
    }
}
