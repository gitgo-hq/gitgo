//! The two documents that link a hosted fix to the customer's own CI run.
//!
//! * [`ChangeManifest`]: written by the hosted pipeline into the pull
//!   request body as a fenced `gitgo-change` block. It names the vendor, the
//!   two spec versions (by `gitgo_spec::canonical_hash`) and the operations
//!   the change touches.
//! * [`ReplayEvidence`] (`gitgo.replay-evidence/v1`): written by the replay
//!   command in the customer's CI after it replays the test suite against the
//!   change, and posted as the check run [`EVIDENCE_CHECK_NAME`] on the pull
//!   request's head commit. Its `output.text` ends with a fenced `json` block
//!   holding the document, at most [`MAX_EVIDENCE_BYTES`] long.
//!
//! The hosted verifier trusts neither document on its own: it compares the evidence's
//! spec hashes and head SHA with what the pipeline registered, and derives
//! the changed operations from its own copy of the diff.

use serde::{Deserialize, Serialize};

use crate::HttpMethod;

/// `schema` of a [`ChangeManifest`].
pub const CHANGE_SCHEMA: &str = "gitgo.change/v1";
/// Info string of the fenced block that holds a [`ChangeManifest`].
pub const CHANGE_FENCE: &str = "gitgo-change";
/// `schema` of a [`ReplayEvidence`].
pub const EVIDENCE_SCHEMA: &str = "gitgo.replay-evidence/v1";
/// Name of the check run that carries the evidence.
pub const EVIDENCE_CHECK_NAME: &str = "gitgo/replay-evidence";
/// Largest serialized evidence document accepted. GitHub caps a check run's
/// `output.text` at [`MAX_CHECK_TEXT_CHARS`] characters, and the document
/// travels in that text, so this leaves room for the fence and a short
/// preamble.
pub const MAX_EVIDENCE_BYTES: usize = 60_000;
/// GitHub's limit on a check run's `output.summary` and `output.text`, in
/// characters.
pub const MAX_CHECK_TEXT_CHARS: usize = 65_535;
/// Largest number of operations in either document (the hosted verifier's limit).
pub const MAX_OPERATIONS: usize = 500;
/// Longest spec hash accepted.
pub const MAX_HASH_LEN: usize = 128;
/// Largest text [`ChangeManifest::from_text`] reads: a pull request body is
/// at most 65,536 characters, so at most four times as many bytes.
pub const MAX_MANIFEST_TEXT_BYTES: usize = 4 * 65_536;

/// Why a manifest or evidence document was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    /// The text has no fenced block of the expected kind.
    #[error("no `{0}` block found")]
    NotFound(&'static str),
    #[error("evidence is {0} bytes; the limit is {MAX_EVIDENCE_BYTES}")]
    TooLarge(usize),
    #[error("not valid JSON for this document: {0}")]
    Json(String),
    #[error("{0}")]
    Invalid(String),
}

/// One operation: uppercase method and the `OpenAPI` path template.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OperationKey {
    pub method: String,
    pub path: String,
}

impl OperationKey {
    pub fn new(method: HttpMethod, path: impl Into<String>) -> Self {
        Self {
            method: method.as_str().to_owned(),
            path: path.into(),
        }
    }

    fn validate(&self) -> Result<(), EvidenceError> {
        let known = HttpMethod::ALL.iter().any(|m| m.as_str() == self.method);
        if !known {
            return Err(EvidenceError::Invalid(format!(
                "method `{}` is not an uppercase HTTP method",
                self.method
            )));
        }
        if !self.path.starts_with('/') || self.path.len() > 2048 {
            return Err(EvidenceError::Invalid(format!(
                "path `{}` is not an OpenAPI path template",
                self.path
            )));
        }
        Ok(())
    }
}

/// What the hosted pipeline changed, as recorded in the pull request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeManifest {
    pub schema: String,
    /// Lower-case vendor id, such as `stripe`.
    pub vendor: String,
    pub old_spec_hash: String,
    pub new_spec_hash: String,
    /// The vendor's version labels, for people; hashes are what count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_version: Option<String>,
    /// Operations the change touches, which the replay must exercise.
    pub operations: Vec<OperationKey>,
}

impl ChangeManifest {
    pub fn new(
        vendor: impl Into<String>,
        old_spec_hash: impl Into<String>,
        new_spec_hash: impl Into<String>,
        operations: Vec<OperationKey>,
    ) -> Self {
        Self {
            schema: CHANGE_SCHEMA.to_owned(),
            vendor: vendor.into(),
            old_spec_hash: old_spec_hash.into(),
            new_spec_hash: new_spec_hash.into(),
            old_version: None,
            new_version: None,
            operations,
        }
    }

    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.schema != CHANGE_SCHEMA {
            return Err(EvidenceError::Invalid(format!(
                "schema must be `{CHANGE_SCHEMA}`, not `{}`",
                self.schema
            )));
        }
        check_vendor(&self.vendor)?;
        check_hash("old_spec_hash", &self.old_spec_hash)?;
        check_hash("new_spec_hash", &self.new_spec_hash)?;
        check_operations(self.operations.iter().cloned())
    }

    /// The manifest as a fenced `gitgo-change` block for a pull request body.
    pub fn to_block(&self) -> String {
        // Serializing plain strings, bools and numbers cannot fail.
        let json = serde_json::to_string_pretty(self).unwrap_or_default();
        format!("```{CHANGE_FENCE}\n{json}\n```\n")
    }

    /// The last `gitgo-change` block in `text` (a pull request body, at most
    /// [`MAX_MANIFEST_TEXT_BYTES`]), parsed and validated.
    pub fn from_text(text: &str) -> Result<Self, EvidenceError> {
        if text.len() > MAX_MANIFEST_TEXT_BYTES {
            return Err(EvidenceError::Invalid(format!(
                "the text is {} bytes; the limit is {MAX_MANIFEST_TEXT_BYTES}",
                text.len()
            )));
        }
        let body = last_fenced(text, CHANGE_FENCE).ok_or(EvidenceError::NotFound(CHANGE_FENCE))?;
        let manifest: Self =
            serde_json::from_str(body).map_err(|e| EvidenceError::Json(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }
}

/// How much of an operation the replay checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// Requests were validated and recorded responses compared.
    RequestAndResponse,
    /// Requests were validated; no recorded response to compare against.
    RequestOnly,
}

/// Replay results for one operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationEvidence {
    pub method: String,
    pub path: String,
    /// Whether the test suite sent at least one request to it.
    pub exercised: bool,
    pub requests: u32,
    pub mismatches: u32,
    pub coverage: Coverage,
}

/// `gitgo.replay-evidence/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEvidence {
    pub schema: String,
    pub version: u32,
    /// `gitgo-cli <semver>` or the replay tool's own name and version.
    pub tool: String,
    /// The commit the replay ran on: 40 lower-case hex characters (SHA-1),
    /// or 64 (a SHA-256 repository).
    pub head_sha: String,
    pub vendor: String,
    pub old_spec_hash: String,
    pub new_spec_hash: String,
    pub operations: Vec<OperationEvidence>,
    pub cassettes: u32,
    pub passed: bool,
}

impl ReplayEvidence {
    /// Internal consistency only; see [`ReplayEvidence::from_check_text`] for
    /// what a reader must check before accepting the evidence.
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.schema != EVIDENCE_SCHEMA || self.version != 1 {
            return Err(EvidenceError::Invalid(format!(
                "schema must be `{EVIDENCE_SCHEMA}` version 1"
            )));
        }
        if self.tool.is_empty() || self.tool.len() > 128 {
            return Err(EvidenceError::Invalid(
                "tool must be 1-128 characters".into(),
            ));
        }
        let sha_ok = matches!(self.head_sha.len(), 40 | 64)
            && self
                .head_sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !sha_ok {
            return Err(EvidenceError::Invalid(
                "head_sha must be 40 or 64 lower-case hex characters".into(),
            ));
        }
        check_vendor(&self.vendor)?;
        check_hash("old_spec_hash", &self.old_spec_hash)?;
        check_hash("new_spec_hash", &self.new_spec_hash)?;
        check_operations(self.operations.iter().map(|op| OperationKey {
            method: op.method.clone(),
            path: op.path.clone(),
        }))?;
        if let Some(op) = self
            .operations
            .iter()
            .find(|op| op.exercised != (op.requests > 0))
        {
            return Err(EvidenceError::Invalid(format!(
                "operation {} {} says exercised is {} with {} request(s)",
                op.method, op.path, op.exercised, op.requests
            )));
        }
        if self.passed
            && self
                .operations
                .iter()
                .any(|op| !op.exercised || op.mismatches > 0)
        {
            return Err(EvidenceError::Invalid(
                "passed is true but an operation was not exercised or had mismatches".into(),
            ));
        }
        Ok(())
    }

    /// Check run `output.text`: `preamble`, then the document as a fenced
    /// `json` block. Fails when the document is invalid or larger than
    /// [`MAX_EVIDENCE_BYTES`]. The preamble is cut short (ending in `…`) when
    /// the whole text would pass [`MAX_CHECK_TEXT_CHARS`], so keep long
    /// per-operation lists in `output.summary`, not here.
    pub fn to_check_text(&self, preamble: &str) -> Result<String, EvidenceError> {
        self.validate()?;
        let json = serde_json::to_string(self).map_err(|e| EvidenceError::Json(e.to_string()))?;
        if json.len() > MAX_EVIDENCE_BYTES {
            return Err(EvidenceError::TooLarge(json.len()));
        }
        let block = format!("```json\n{json}\n```\n");
        // Two line breaks and a possible `…` sit between the preamble and
        // the block.
        let room = MAX_CHECK_TEXT_CHARS.saturating_sub(block.chars().count() + 3);
        let preamble = preamble.trim_end();
        let preamble = if preamble.chars().count() > room {
            let cut: String = preamble.chars().take(room).collect();
            format!("{}…", cut.trim_end())
        } else {
            preamble.to_owned()
        };
        Ok(format!("{preamble}\n\n{block}"))
    }

    /// The last fenced `json` block of a check run's `output.text`, parsed
    /// and validated.
    ///
    /// A successful parse is NOT an acceptance. [`ReplayEvidence::validate`]
    /// only checks that the document agrees with itself: `passed` implies
    /// every *listed* operation was exercised, and says nothing about
    /// operations the writer left off the list. Before trusting it, the
    /// reader must also check, against its own records:
    /// * `head_sha` is the exact commit it expects to merge;
    /// * `old_spec_hash` and `new_spec_hash` equal the pair it registered;
    /// * every operation in its own diff between those two specs appears
    ///   here, exercised, with 0 mismatches, and with `coverage` that fits
    ///   the change: [`Coverage::RequestAndResponse`] when the response side
    ///   changed;
    /// * the check run came from the app it expects.
    pub fn from_check_text(text: &str) -> Result<Self, EvidenceError> {
        let body = last_fenced(text, "json").ok_or(EvidenceError::NotFound("json"))?;
        if body.len() > MAX_EVIDENCE_BYTES {
            return Err(EvidenceError::TooLarge(body.len()));
        }
        let evidence: Self =
            serde_json::from_str(body).map_err(|e| EvidenceError::Json(e.to_string()))?;
        evidence.validate()?;
        Ok(evidence)
    }
}

fn check_vendor(vendor: &str) -> Result<(), EvidenceError> {
    let ok = !vendor.is_empty()
        && vendor.len() <= 64
        && vendor
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(EvidenceError::Invalid(format!(
            "vendor `{vendor}` must be 1-64 lower-case letters, digits, `-` or `_`"
        )))
    }
}

fn check_hash(name: &str, hash: &str) -> Result<(), EvidenceError> {
    let ok = !hash.is_empty()
        && hash.len() <= MAX_HASH_LEN
        && hash.bytes().all(|b| b.is_ascii_hexdigit());
    if ok {
        Ok(())
    } else {
        Err(EvidenceError::Invalid(format!(
            "{name} must be 1-{MAX_HASH_LEN} hex characters"
        )))
    }
}

fn check_operations(ops: impl Iterator<Item = OperationKey>) -> Result<(), EvidenceError> {
    let mut seen = std::collections::BTreeSet::new();
    for op in ops {
        op.validate()?;
        if !seen.insert(op.clone()) {
            return Err(EvidenceError::Invalid(format!(
                "operation {} {} is listed twice",
                op.method, op.path
            )));
        }
        if seen.len() > MAX_OPERATIONS {
            return Err(EvidenceError::Invalid(format!(
                "more than {MAX_OPERATIONS} operations"
            )));
        }
    }
    Ok(())
}

/// Contents of the last fenced block whose info string is exactly `info`.
/// The fence is three backticks at the start of a line.
fn last_fenced<'a>(text: &'a str, info: &str) -> Option<&'a str> {
    let open = format!("```{info}\n");
    let mut found = None;
    let mut search = 0;
    while let Some(at) = text[search..].find(&open) {
        let start = search + at;
        let line_start = start == 0 || text.as_bytes()[start - 1] == b'\n';
        let content = start + open.len();
        search = content;
        if !line_start {
            continue;
        }
        let rest = &text[content..];
        let end = if rest.starts_with("```") {
            Some(0)
        } else {
            rest.find("\n```").map(|e| e + 1)
        };
        if let Some(end) = end {
            found = Some(rest[..end].trim_end_matches('\n'));
            search = content + end + 3;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn manifest() -> ChangeManifest {
        ChangeManifest::new(
            "stripe",
            "aa11",
            "bb22",
            vec![OperationKey::new(HttpMethod::Post, "/v1/customers")],
        )
    }

    fn evidence() -> ReplayEvidence {
        ReplayEvidence {
            schema: EVIDENCE_SCHEMA.into(),
            version: 1,
            tool: "gitgo-cli 1.1.0".into(),
            head_sha: SHA.into(),
            vendor: "stripe".into(),
            old_spec_hash: "aa11".into(),
            new_spec_hash: "bb22".into(),
            operations: vec![OperationEvidence {
                method: "POST".into(),
                path: "/v1/customers".into(),
                exercised: true,
                requests: 3,
                mismatches: 0,
                coverage: Coverage::RequestAndResponse,
            }],
            cassettes: 12,
            passed: true,
        }
    }

    #[test]
    fn manifest_round_trips_through_a_pr_body() {
        let body = format!(
            "## Fix\n\nText.\n\n{}\n<!-- footer -->\n",
            manifest().to_block()
        );
        assert_eq!(ChangeManifest::from_text(&body).unwrap(), manifest());
    }

    #[test]
    fn the_last_block_wins_and_inline_fences_are_ignored() {
        let mut later = manifest();
        later.new_spec_hash = "cc33".into();
        let body = format!(
            "{}\nquote: ```{CHANGE_FENCE}\n{{}}\n```\n{}",
            manifest().to_block(),
            later.to_block()
        );
        assert_eq!(ChangeManifest::from_text(&body).unwrap(), later);
    }

    #[test]
    fn manifests_are_validated() {
        assert_eq!(
            ChangeManifest::from_text("no block"),
            Err(EvidenceError::NotFound(CHANGE_FENCE))
        );
        let mut bad = manifest();
        bad.operations.push(OperationKey {
            method: "post".into(),
            path: "/v1/x".into(),
        });
        assert!(ChangeManifest::from_text(&bad.to_block()).is_err());
        let mut bad = manifest();
        bad.old_spec_hash = "not hex".into();
        assert!(ChangeManifest::from_text(&bad.to_block()).is_err());
        let mut dup = manifest();
        dup.operations.push(dup.operations[0].clone());
        assert!(dup.validate().is_err());
    }

    /// W2-L9: a manifest is read only from text the size of a pull request
    /// body.
    #[test]
    fn manifest_text_is_capped() {
        let block = manifest().to_block();
        let padding = "x".repeat(MAX_MANIFEST_TEXT_BYTES - block.len());
        let fits = format!("{padding}\n{block}");
        assert!(fits.len() <= MAX_MANIFEST_TEXT_BYTES + 1);
        let fits = &fits[1..];
        assert_eq!(ChangeManifest::from_text(fits).unwrap(), manifest());
        let over = format!("{padding}xx\n{block}");
        let err = ChangeManifest::from_text(&over).unwrap_err();
        assert!(err.to_string().contains("limit"), "{err}");
    }

    #[test]
    fn evidence_matches_the_agreed_wire_format() {
        let value = serde_json::to_value(evidence()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "schema": "gitgo.replay-evidence/v1", "version": 1, "tool": "gitgo-cli 1.1.0",
                "head_sha": SHA, "vendor": "stripe", "old_spec_hash": "aa11", "new_spec_hash": "bb22",
                "operations": [{"method": "POST", "path": "/v1/customers", "exercised": true,
                                "requests": 3, "mismatches": 0, "coverage": "request_and_response"}],
                "cassettes": 12, "passed": true
            })
        );
    }

    #[test]
    fn evidence_round_trips_through_check_text() {
        let text = evidence().to_check_text("3 requests replayed.").unwrap();
        assert!(text.ends_with("```\n"));
        assert_eq!(ReplayEvidence::from_check_text(&text).unwrap(), evidence());
    }

    #[test]
    fn evidence_is_validated() {
        let mut bad = evidence();
        bad.head_sha = SHA.to_uppercase();
        assert!(bad.to_check_text("").is_err());
        let mut bad = evidence();
        bad.operations[0].mismatches = 1;
        assert!(bad.validate().is_err(), "passed with a mismatch");
        bad.passed = false;
        assert!(bad.validate().is_ok());
        let mut bad = evidence();
        bad.version = 2;
        assert!(bad.validate().is_err());
        let big = format!("```json\n{}\n```\n", "x".repeat(MAX_EVIDENCE_BYTES + 1));
        assert!(matches!(
            ReplayEvidence::from_check_text(&big),
            Err(EvidenceError::TooLarge(_))
        ));
        // `exercised` means at least one request, and only then.
        let mut bad = evidence();
        bad.operations[0].requests = 0;
        assert!(bad.validate().is_err(), "exercised with no requests");
        let mut bad = evidence();
        bad.passed = false;
        bad.operations[0].exercised = false;
        assert!(bad.validate().is_err(), "requests but not exercised");
        bad.operations[0].requests = 0;
        assert!(bad.validate().is_ok());
    }

    #[test]
    fn sha256_heads_are_accepted() {
        let mut ok = evidence();
        ok.head_sha = "c".repeat(64);
        let text = ok.to_check_text("").unwrap();
        assert_eq!(ReplayEvidence::from_check_text(&text).unwrap(), ok);
        for len in [39, 41, 63, 65] {
            let mut bad = evidence();
            bad.head_sha = "c".repeat(len);
            assert!(bad.validate().is_err(), "{len}-character head_sha passed");
        }
    }

    /// A document at the size limit still fits GitHub's text limit, whatever
    /// the preamble. A larger one (several hundred operations with long
    /// paths) is refused, so no evidence is posted and the gate waits.
    #[test]
    fn check_text_fits_github() {
        let op = |n: usize| OperationEvidence {
            method: "POST".into(),
            path: format!("/v1/customers/{{customer}}/sources/{{id}}/n{n}"),
            exercised: true,
            requests: 3,
            mismatches: 0,
            coverage: Coverage::RequestAndResponse,
        };
        let mut full = evidence();
        full.operations.clear();
        while full.operations.len() < MAX_OPERATIONS {
            full.operations.push(op(full.operations.len()));
            if serde_json::to_string(&full).unwrap().len() > MAX_EVIDENCE_BYTES {
                full.operations.pop();
                break;
            }
        }
        assert!(full.operations.len() > 300, "{}", full.operations.len());
        let text = full
            .to_check_text(&"é".repeat(MAX_CHECK_TEXT_CHARS))
            .unwrap();
        assert!(text.chars().count() <= MAX_CHECK_TEXT_CHARS);
        assert_eq!(ReplayEvidence::from_check_text(&text).unwrap(), full);
        let short = full.to_check_text("3 requests replayed.").unwrap();
        assert!(short.starts_with("3 requests replayed.\n\n```json\n"));
        let mut over = full.clone();
        over.operations.push(op(over.operations.len()));
        assert!(matches!(
            over.to_check_text(""),
            Err(EvidenceError::TooLarge(_))
        ));
    }
}
