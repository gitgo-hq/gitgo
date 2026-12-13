//! The check run text and the pull request comment for a version change.
//!
//! One check run per head commit, named [`CHECK_NAME`] (the single GitGo
//! check on a pull request, shared with the hosted service), and at most one
//! comment, found again by [`COMMENT_MARKER`] and edited in place. The
//! comment is written only when a breaking or risky change reaches the
//! code; when a later push clears them, [`resolved_comment`] replaces it.

use std::fmt::Write as _;

use gitgo_core::{Impact, Severity, SpecDiff};
use serde::Serialize;

use crate::detect::SourceKind;
use crate::resolve::{VersionChange, Why};

/// The GitGo pull request check.
pub const CHECK_NAME: &str = "gitgo/deprecations";
/// The hidden marker of the one GitGo comment about API versions.
pub const COMMENT_MARKER: &str = "api-versions";

/// Rows listed per version change before "and N more".
const MAX_ROWS: usize = 50;
/// GitHub refuses comments and check output longer than 65,536 characters.
const MAX_BODY: usize = 60_000;

/// What checking one [`VersionChange`] found.
#[derive(Debug, Clone, Copy)]
pub enum Outcome<'a> {
    /// The requests keep their API version: nothing to compare.
    Unchanged,
    /// Both versions' API descriptions were compared and the head tree
    /// scanned for the changes.
    Compared {
        diff: &'a SpecDiff,
        impacts: &'a [Impact],
    },
    /// The version moves but could not be checked; the reason is one
    /// sentence a reader can act on.
    NotCompared { reason: &'a str },
}

#[derive(Debug, Clone, Copy)]
pub struct Finding<'a> {
    pub change: &'a VersionChange,
    pub outcome: Outcome<'a>,
}

/// The lowest severity that fails the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailOn {
    #[default]
    Breaking,
    Risky,
    Never,
}

impl FailOn {
    const fn threshold(self) -> Option<Severity> {
        match self {
            Self::Breaking => Some(Severity::Breaking),
            Self::Risky => Some(Severity::Risky),
            Self::Never => None,
        }
    }
}

/// What the comment offers when changes reach the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixAction {
    /// The plan includes fix pull requests: a link that opens one.
    Open(String),
    /// The plan does not: a link to the plans.
    Upgrade(String),
    None,
}

#[derive(Debug, Clone)]
pub struct Context<'a> {
    pub head_sha: &'a str,
    /// `https://github.com/{owner}/{repo}/blob/{sha}/`; locations become
    /// links when set.
    pub blob_base: Option<&'a str>,
    pub fail_on: FailOn,
    pub fix: FixAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Conclusion {
    Success,
    Neutral,
    Failure,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rendered {
    pub conclusion: Conclusion,
    /// The check run title: one line.
    pub title: String,
    /// The check run summary (Markdown).
    pub summary: String,
    /// The pull request comment (Markdown, without the marker), only when
    /// a breaking or risky change reaches the code.
    pub comment: Option<String>,
}

fn short(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

/// Text from the pull request (a path, a version as written) as an inline
/// code span: inside one, Markdown, mentions, links and HTML are not
/// rendered. Backticks and line breaks are dropped, pipes escaped for
/// tables, and the text cut to a sane length. Text with a backslash is
/// escaped as a [`cell`] instead: GitHub splits a table row on `|` before it
/// reads code spans, and in a span a backslash cannot be escaped, so `\|`
/// would end the cell.
fn code(text: &str) -> String {
    const MAX: usize = 120;
    let normalized: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| *c != '`' && !c.is_control())
        .collect();
    let mut clean: String = normalized.chars().take(MAX).collect();
    if normalized.chars().count() > MAX {
        clean.push('…');
    }
    if clean.is_empty() {
        return "` `".to_owned();
    }
    if clean.contains('\\') {
        return cell(&clean);
    }
    format!("`{}`", clean.replace('|', "\\|"))
}

fn location(ctx: &Context<'_>, path: &str, line: Option<u32>) -> String {
    let label = code(&line.map_or_else(|| path.to_owned(), |l| format!("{path}:{l}")));
    match ctx.blob_base {
        Some(base) => {
            let base = base.trim_end_matches('/');
            let encoded = encode_path(path);
            let anchor = line.map(|l| format!("#L{l}")).unwrap_or_default();
            format!("[{label}]({base}/{encoded}{anchor})")
        }
        None => label,
    }
}

/// Percent-encodes what would break a Markdown link or URL path.
fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// One table cell: one line, backslashes and pipes escaped, no HTML, no
/// links or images, no mentions. Messages can carry names from the pull
/// request. The backslash goes first: else `\[` would become `\\[`, a
/// literal backslash before a live bracket.
fn cell(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('@', "@\u{200b}")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Breaking => "Breaking",
        Severity::Risky => "Risky",
        Severity::Info => "Info",
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn counts(impacts: &[Impact]) -> (usize, usize) {
    let breaking = impacts
        .iter()
        .filter(|i| i.change.severity == Severity::Breaking)
        .count();
    let risky = impacts
        .iter()
        .filter(|i| i.change.severity == Severity::Risky)
        .count();
    (breaking, risky)
}

fn heading(change: &VersionChange) -> String {
    if change.moves() {
        format!(
            "{} API: {} to {}",
            change.vendor.display(),
            change.from,
            change.to
        )
    } else {
        format!("{} API: {} (unchanged)", change.vendor.display(), change.to)
    }
}

fn pin_also_in_suffix(also_in: &[String], ctx: &Context<'_>) -> String {
    const SHOWN: usize = 3;
    if also_in.is_empty() {
        return String::new();
    }
    let mut names: Vec<String> = also_in
        .iter()
        .take(SHOWN)
        .map(|p| location(ctx, p, None))
        .collect();
    if also_in.len() > SHOWN {
        names.push("…".to_owned());
    }
    format!(" (+{} more: {})", also_in.len(), names.join(", "))
}

/// What changed and where, in a sentence or two.
fn evidence(out: &mut String, change: &VersionChange, ctx: &Context<'_>) {
    for sdk in &change.sdk_changes {
        let what = match sdk.source {
            SourceKind::Lockfile => "installed",
            SourceKind::Manifest => "required",
        };
        let _ = writeln!(
            out,
            "- {} {what} version {} to {} in {}",
            code(&sdk.package),
            sdk.from.as_deref().map_or_else(|| "none".to_owned(), code),
            sdk.to.as_deref().map_or_else(|| "none".to_owned(), code),
            location(ctx, &sdk.path, sdk.line),
        );
    }
    for pin in &change.pin_changes {
        let list = |values: &[String]| {
            if values.is_empty() {
                "none".to_owned()
            } else {
                values
                    .iter()
                    .map(|v| code(v))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        let also = pin_also_in_suffix(&pin.also_in, ctx);
        let _ = writeln!(
            out,
            "- Pinned version {} to {} in {}{also}",
            list(&pin.from),
            list(&pin.to),
            location(ctx, &pin.path, pin.line),
        );
    }
    out.push('\n');
    match change.why {
        Why::PinnedInCode => {
            let _ = writeln!(
                out,
                "The code pins {}, so requests keep that version. Clients created without an \
                 API version would move to the new release's default.\n",
                change.to
            );
            match &change.sdk_built_for {
                Some((old, new)) if new < old => {
                    let _ = writeln!(
                        out,
                        "The SDK itself moves back from API version {} to {}: it has no methods \
                         for endpoints the API added in between, whatever version the code pins.\n",
                        code(old),
                        code(new)
                    );
                }
                Some((old, new)) => {
                    let _ = writeln!(
                        out,
                        "The SDK itself moves from API version {} to {}: it has no methods for \
                         endpoints the API removed in between, whatever version the code pins.\n",
                        code(old),
                        code(new)
                    );
                }
                None => {}
            }
        }
        Why::SdkDefault if change.moves() => {
            let _ = writeln!(
                out,
                "The code pins no API version, so requests use the SDK's: {} before, {} after.\n",
                change.from, change.to
            );
        }
        Why::PinChanged | Why::SdkDefault => {}
    }
    for note in &change.notes {
        match note.source {
            Some(source) => {
                let _ = writeln!(out, "{} ([source]({source}))\n", note.text);
            }
            None => {
                let _ = writeln!(out, "{}\n", note.text);
            }
        }
    }
    if !change.sources.is_empty() {
        let links: Vec<String> = change
            .sources
            .iter()
            .enumerate()
            .map(|(i, s)| format!("[{}]({s})", i + 1))
            .collect();
        let _ = writeln!(
            out,
            "Which API version each release sends: SDK release notes {}.\n",
            links.join(", ")
        );
    }
}

fn impact_table(out: &mut String, impacts: &[Impact], ctx: &Context<'_>) {
    let mut sorted: Vec<&Impact> = impacts
        .iter()
        .filter(|i| i.change.severity >= Severity::Risky)
        .collect();
    sorted.sort_by(|a, b| {
        b.change
            .severity
            .cmp(&a.change.severity)
            .then_with(|| a.focus().file.cmp(&b.focus().file))
            .then_with(|| a.focus().start.line.cmp(&b.focus().start.line))
            .then_with(|| a.change.message.cmp(&b.change.message))
    });
    // The table shows a line, not a column, so two uses of one change on
    // one line (`item.price && item.price.recurring`) are one row that says
    // how many there are.
    let mut rows: Vec<(&Impact, usize)> = Vec::new();
    for impact in sorted {
        let key = |i: &Impact| {
            (
                i.change.severity,
                i.focus().file.clone(),
                i.focus().start.line,
                i.change.message.clone(),
            )
        };
        match rows.last_mut() {
            Some((last, n)) if key(last) == key(impact) => *n += 1,
            _ => rows.push((impact, 1)),
        }
    }
    if rows.is_empty() {
        return;
    }
    out.push_str("| Severity | Where | Change |\n|---|---|---|\n");
    for (impact, n) in rows.iter().take(MAX_ROWS) {
        let span = impact.focus();
        let times = if *n > 1 {
            format!(" ({n} uses on this line)")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "| {} | {} | {}{times} |",
            severity_label(impact.change.severity),
            location(ctx, &span.file, Some(span.start.line + 1)),
            cell(&impact.change.message),
        );
    }
    if rows.len() > MAX_ROWS {
        let _ = writeln!(
            out,
            "\nAnd {} more, listed as annotations on the check run.",
            rows.len() - MAX_ROWS
        );
    }
    out.push('\n');
}

fn section(out: &mut String, finding: &Finding<'_>, ctx: &Context<'_>) {
    let _ = writeln!(out, "### {}\n", heading(finding.change));
    evidence(out, finding.change, ctx);
    match finding.outcome {
        Outcome::Unchanged => {}
        Outcome::NotCompared { reason } => {
            let _ = writeln!(out, "Not checked: {reason}\n");
            // Without descriptions the known releases are not compared
            // either; the unknown ones are still named.
            if let Some(unknown) = finding
                .change
                .built_for_unknown_reason()
                .filter(|unknown| unknown != reason)
            {
                let _ = writeln!(out, "Not checked: {unknown}\n");
            }
        }
        Outcome::Compared { diff, impacts } => {
            let summary = diff.summary();
            let (breaking, risky) = counts(impacts);
            if diff.changes.is_empty() && !finding.change.moves() {
                let _ = writeln!(
                    out,
                    "The SDK release this pull request moves to has every method the previous \
                     one had.\n"
                );
            } else if breaking + risky == 0 && !finding.change.moves() {
                // Only the SDK's methods were compared.
                let _ = writeln!(
                    out,
                    "The SDK release this pull request moves to has no methods for {} the \
                     previous one had. The code GitGo found on this branch calls none of them.\n",
                    plural(diff.changes.len(), "endpoint", "endpoints"),
                );
            } else if breaking + risky == 0 {
                let _ = writeln!(
                    out,
                    "The new version has {} and {}. None of them reach the code GitGo found on \
                     this branch.\n",
                    plural(summary.breaking, "breaking change", "breaking changes"),
                    plural(summary.risky, "risky change", "risky changes"),
                );
            } else {
                let _ = writeln!(
                    out,
                    "**{} and {}** reach the code on this branch:\n",
                    plural(breaking, "breaking change", "breaking changes"),
                    plural(risky, "risky change", "risky changes"),
                );
                impact_table(out, impacts, ctx);
            }
            if let Some(reason) = finding.change.built_for_unknown_reason() {
                let _ = writeln!(out, "Not checked: {reason}\n");
            }
        }
    }
}

fn clip(mut text: String) -> String {
    if text.len() > MAX_BODY {
        let mut cut = MAX_BODY;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n\n(Cut to fit GitHub's limit. The check run lists every finding.)\n");
    }
    text
}

fn footer(ctx: &Context<'_>) -> String {
    format!(
        "<sub>Checked at `{}`. GitGo compares the vendor's API descriptions for both versions \
         and scans this branch for code that uses what changed.</sub>\n",
        short(ctx.head_sha)
    )
}

/// The footer when no API version was compared: it says nothing about a
/// comparison that did not happen.
fn footer_unchanged(ctx: &Context<'_>) -> String {
    format!("<sub>Checked at `{}`.</sub>\n", short(ctx.head_sha))
}

/// The check run's title.
fn title(findings: &[Finding<'_>], breaking: usize, risky: usize, unchecked: bool) -> String {
    if breaking + risky > 0 {
        format!(
            "{} and {} reach this branch",
            plural(breaking, "breaking API change", "breaking API changes"),
            plural(risky, "risky change", "risky changes"),
        )
    } else if unchecked {
        if findings
            .iter()
            .filter(|f| matches!(f.outcome, Outcome::NotCompared { .. }))
            .any(|f| f.change.moves())
        {
            "API version change not checked".to_owned()
        } else if findings
            .iter()
            .any(|f| matches!(f.outcome, Outcome::NotCompared { .. }))
        {
            "SDK release change not checked".to_owned()
        } else {
            "SDK release change partly checked".to_owned()
        }
    } else if findings
        .iter()
        .any(|f| f.change.moves() || f.change.sdk_methods_change())
    {
        "No breaking API changes reach this branch".to_owned()
    } else {
        "API versions unchanged".to_owned()
    }
}

/// The check run and, when something reaches the code, the comment.
pub fn render(findings: &[Finding<'_>], ctx: &Context<'_>) -> Rendered {
    let all: Vec<&Impact> = findings
        .iter()
        .filter_map(|f| match f.outcome {
            Outcome::Compared { impacts, .. } => Some(impacts),
            _ => None,
        })
        .flatten()
        .collect();
    let breaking = all
        .iter()
        .filter(|i| i.change.severity == Severity::Breaking)
        .count();
    let risky = all
        .iter()
        .filter(|i| i.change.severity == Severity::Risky)
        .count();
    let worst = all.iter().map(|i| i.change.severity).max();
    // A new SDK release under pinned code changes the SDK's methods even
    // though no request changes version: not comparing it is not a pass.
    let not_compared = |f: &&Finding<'_>| matches!(f.outcome, Outcome::NotCompared { .. });
    // Compared from the releases GitGo knows, with another it does not.
    let partly = |f: &Finding<'_>| {
        matches!(f.outcome, Outcome::Compared { .. }) && !f.change.sdk_built_for_unknown.is_empty()
    };
    let unchecked = findings
        .iter()
        .filter(not_compared)
        .any(|f| f.change.moves() || f.change.sdk_methods_change())
        || findings.iter().any(partly);
    let fails = matches!((worst, ctx.fail_on.threshold()), (Some(w), Some(t)) if w >= t);
    let conclusion = if fails {
        Conclusion::Failure
    } else if unchecked {
        Conclusion::Neutral
    } else {
        Conclusion::Success
    };

    let title = title(findings, breaking, risky, unchecked);

    let mut body = String::new();
    for finding in findings {
        section(&mut body, finding, ctx);
    }
    let compared = findings
        .iter()
        .any(|f| matches!(f.outcome, Outcome::Compared { .. }));
    let end = if compared {
        footer(ctx)
    } else {
        footer_unchanged(ctx)
    };
    let summary = clip(format!("{body}{end}"));

    let comment = (breaking + risky > 0).then(|| {
        let mut text = String::from("## GitGo: this pull request changes a vendor API version\n\n");
        text.push_str(&body);
        match &ctx.fix {
            FixAction::Open(url) => {
                let _ = writeln!(
                    text,
                    "[Open a pull request that fixes these]({url}). GitGo writes the change, \
                     replays recorded requests against it and opens it for review.\n"
                );
            }
            FixAction::Upgrade(url) => {
                let _ = writeln!(
                    text,
                    "GitGo can write and test the fix as a pull request on the Pro plan and \
                     above. [See plans]({url}).\n"
                );
            }
            FixAction::None => {}
        }
        text.push_str(&footer(ctx));
        clip(text)
    });

    Rendered {
        conclusion,
        title,
        summary,
        comment,
    }
}

/// Replaces an earlier comment once nothing reaches the code any more.
pub fn resolved_comment(ctx: &Context<'_>) -> String {
    format!(
        "## GitGo: this pull request changes a vendor API version\n\nNo breaking or risky \
         changes reach this branch any more.\n\n{}",
        footer(ctx)
    )
}

/// Replaces an earlier comment when the latest commit could not be checked,
/// so it does not keep findings that may no longer hold.
pub fn unchecked_comment(ctx: &Context<'_>) -> String {
    format!(
        "## GitGo: this pull request changes a vendor API version\n\nThe latest commit could not \
         be checked; the check run says why.\n\n{}",
        footer(ctx)
    )
}

/// Replaces an earlier comment once a push takes the version change out
/// of the pull request.
pub fn withdrawn_comment(head_sha: &str) -> String {
    format!(
        "## GitGo: this pull request changes a vendor API version\n\nNot any more: at `{}` \
         it changes no SDK or API version GitGo follows.\n",
        short(head_sha)
    )
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;
    use crate::resolve::ApiRef;
    use crate::vendor::Vendor;

    #[test]
    fn paths_and_cells() {
        assert_eq!(encode_path("src/a b#c.ts"), "src/a%20b%23c.ts");
        assert_eq!(cell("a |b\n c"), "a \\|b c");
        let ctx = Context {
            head_sha: "0123456789abcdef",
            blob_base: Some("https://github.com/o/r/blob/0123456789abcdef/"),
            fail_on: FailOn::Breaking,
            fix: FixAction::None,
        };
        assert_eq!(
            location(&ctx, "src/pay.ts", Some(12)),
            "[`src/pay.ts:12`](https://github.com/o/r/blob/0123456789abcdef/src/pay.ts#L12)"
        );
        assert_eq!(short(ctx.head_sha), "0123456");
        // Text from the pull request cannot mention, link or break out.
        assert_eq!(
            code(">=9 @acme/everyone [Fix](https://e.example) `x`\n<!-- gitgo:a --> |"),
            "`>=9 @acme/everyone [Fix](https://e.example) x <!-- gitgo:a --> \\|`"
        );
        assert_eq!(
            location(&ctx, "a`b.ts", None),
            "[`ab.ts`](https://github.com/o/r/blob/0123456789abcdef/a%60b.ts)"
        );
    }

    /// No `[`, `]` or `|` that a backslash does not escape, no trailing
    /// lone backslash, no HTML and no live mention.
    fn markdown_inert(text: &str) -> bool {
        let mut run = 0;
        for c in text.chars() {
            if matches!(c, '[' | ']' | '|') && run % 2 == 0 {
                return false;
            }
            run = if c == '\\' { run + 1 } else { 0 };
        }
        run % 2 == 0 && !text.contains(['<', '>']) && !text.contains("@a")
    }

    /// An inline code span holds no backslash but those escaping a pipe
    /// (GitHub splits a table row on `|` before it reads code spans); other
    /// output must be inert Markdown.
    fn code_inert(out: &str) -> bool {
        match out.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
            Some(inner) => !inner.replace("\\|", "").contains(['\\', '|', '`']),
            None => markdown_inert(out),
        }
    }

    /// W2-M15: a path or message from the pull request cannot end its table
    /// cell, link, show an image, mention anyone or leave a live backslash.
    #[test]
    fn pull_request_text_cannot_break_out_of_a_cell() {
        for text in [
            "src/a\\|[x](https://evil)|.ts",
            "a\\\\|b",
            "\\|",
            "[Fix](https://evil.example)",
            "\\[x\\](https://evil.example)",
            "![i](https://evil.example/p.png)",
            "@acme/everyone",
            "<img src=x onerror=1>",
            "trailing\\",
        ] {
            let c = cell(text);
            assert!(markdown_inert(&c), "cell({text:?}) = {c:?}");
            let k = code(text);
            assert!(code_inert(&k), "code({text:?}) = {k:?}");
        }
        assert_eq!(cell("a \\| b"), "a \\\\\\| b");
        assert_eq!(code("src/a|b.ts"), "`src/a\\|b.ts`");
        let ctx = Context {
            head_sha: "0123456789abcdef",
            blob_base: Some("https://github.com/o/r/blob/0123456789abcdef/"),
            fail_on: FailOn::Breaking,
            fix: FixAction::None,
        };
        let link = location(&ctx, "src/a\\|[x](https://evil)|.ts", Some(3));
        let label = link
            .strip_prefix('[')
            .and_then(|l| l.split_once("](https://github.com/"))
            .map(|(label, _)| label)
            .unwrap();
        assert!(markdown_inert(label), "{link:?}");
    }

    /// gitgo-scenario-action-node, a pull request that changes no version:
    /// the summary claimed a comparison that never ran.
    #[test]
    fn nothing_compared_claims_no_comparison() {
        let ctx = Context {
            head_sha: "0123456789abcdef",
            blob_base: None,
            fail_on: FailOn::Breaking,
            fix: FixAction::None,
        };
        let rendered = render(&[], &ctx);
        assert_eq!(rendered.title, "API versions unchanged");
        assert_eq!(rendered.summary, "<sub>Checked at `0123456`.</sub>\n");
        assert_eq!(rendered.comment, None);
    }

    /// Engine review R2: stripe 17 -> 18 under `apiVersion: '2022-08-01'`
    /// without API descriptions. The requests keep their version but the
    /// SDK's methods change, and the check passed as "API versions
    /// unchanged".
    #[test]
    fn a_pinned_sdk_release_that_was_not_compared_is_not_a_pass() {
        let ctx = plain_ctx();
        let change = sdk_release_under_pin();
        let reason = "GitGo could not read Stripe's API descriptions.";
        let not_compared = render(
            &[Finding {
                change: &change,
                outcome: Outcome::NotCompared { reason },
            }],
            &ctx,
        );
        assert_eq!(not_compared.conclusion, Conclusion::Neutral);
        assert_eq!(not_compared.title, "SDK release change not checked");
        // The same release with no SDK change under the pin stays a pass.
        let still = VersionChange {
            sdk_built_for: None,
            ..change.clone()
        };
        let unchanged = render(
            &[Finding {
                change: &still,
                outcome: Outcome::Unchanged,
            }],
            &ctx,
        );
        assert_eq!(unchanged.conclusion, Conclusion::Success);
        assert_eq!(unchanged.title, "API versions unchanged");
    }

    /// A breaking removed-field impact at zero-based `line` and `column`.
    fn removed(file: &str, line: u32, column: u32, message: &str) -> Impact {
        use gitgo_core::{
            ApiLocation, ApiUsage, ByteRange, ChangeKind, ContractPart, Direction, FieldPath,
            HttpMethod, Language, MatchConfidence, Point, SemanticChange, Span, Surface, UsageKind,
        };
        let span = Span {
            file: file.into(),
            bytes: ByteRange::new(column as usize, column as usize + 5).unwrap(),
            start: Point { line, column },
            end: Point {
                line,
                column: column + 5,
            },
        };
        Impact {
            change: SemanticChange {
                severity: Severity::Breaking,
                direction: Some(Direction::Inbound),
                kind: ChangeKind::PropertyRemoved,
                location: ApiLocation {
                    surface: Surface::Operation {
                        method: HttpMethod::Get,
                        path: "/v1/invoices/{invoice}".into(),
                        operation_id: None,
                    },
                    part: ContractPart::Response {
                        status: "200".into(),
                        media_type: None,
                    },
                    field_path: FieldPath::root(),
                    schema: None,
                },
                message: message.into(),
            },
            usage: ApiUsage {
                vendor: "stripe".into(),
                kind: UsageKind::Call,
                language: Language::TypeScript,
                span,
                sdk_path: "invoices.retrieve".into(),
                operation: None,
                method: None,
                arguments: vec![],
                response_fields: vec![],
            },
            field: None,
            confidence: MatchConfidence::Exact,
        }
    }

    /// papermark `invoice-upcoming.ts:27`, `item.price && item.price.recurring`
    /// under 2025-03-31.basil: two reads of one removed field on one line
    /// were two identical rows in the pull request comment.
    #[test]
    fn uses_of_one_change_on_one_line_are_one_row() {
        let price = "LineItem.price was removed in Stripe API 2025-03-31.basil";
        let period = "Subscription.current_period_end was removed in Stripe API 2025-03-31.basil";
        let impacts = [
            removed("hooks/upcoming.ts", 26, 22, price),
            removed("hooks/upcoming.ts", 28, 8, price),
            removed("hooks/upcoming.ts", 26, 8, price),
            removed("hooks/upcoming.ts", 26, 30, period),
        ];
        let mut out = String::new();
        impact_table(&mut out, &impacts, &plain_ctx());
        assert_eq!(
            out,
            "| Severity | Where | Change |\n|---|---|---|\n\
             | Breaking | `hooks/upcoming.ts:27` | LineItem.price was removed in Stripe API 2025-03-31.basil (2 uses on this line) |\n\
             | Breaking | `hooks/upcoming.ts:27` | Subscription.current_period_end was removed in Stripe API 2025-03-31.basil |\n\
             | Breaking | `hooks/upcoming.ts:29` | LineItem.price was removed in Stripe API 2025-03-31.basil |\n\n"
        );
    }

    /// No check run or comment.
    fn plain_ctx() -> Context<'static> {
        Context {
            head_sha: "0123456789abcdef",
            blob_base: None,
            fail_on: FailOn::Breaking,
            fix: FixAction::None,
        }
    }

    /// `apiVersion: '2022-08-01'` in code, under an SDK release whose
    /// methods move from one basil to the next.
    fn sdk_release_under_pin() -> VersionChange {
        let pinned = ApiRef::Version("2022-08-01".to_owned());
        VersionChange {
            vendor: Vendor::Stripe,
            from: pinned.clone(),
            to: pinned,
            why: Why::PinnedInCode,
            sdk_changes: Vec::new(),
            pin_changes: Vec::new(),
            notes: Vec::new(),
            sources: Vec::new(),
            sdk_built_for: Some(("2025-03-31.basil".to_owned(), "2025-04-30.basil".to_owned())),
            sdk_built_for_unknown: Vec::new(),
        }
    }

    /// A release GitGo has no API version for (`stripe 99.0.0`) is not a
    /// pass, alone, beside a span with no descriptions to compare it, or
    /// beside a span that was compared; it is named each time.
    #[test]
    fn an_sdk_release_with_no_known_version_is_named() {
        let ctx = plain_ctx();
        let change = sdk_release_under_pin();
        let reason = "GitGo could not read Stripe's API descriptions.";
        let unknown = VersionChange {
            sdk_built_for: None,
            sdk_built_for_unknown: vec!["stripe 99.0.0".to_owned()],
            ..change.clone()
        };
        let unknown_reason = unknown.built_for_unknown_reason().unwrap();
        let rendered = render(
            &[Finding {
                change: &unknown,
                outcome: Outcome::NotCompared {
                    reason: &unknown_reason,
                },
            }],
            &ctx,
        );
        assert_eq!(rendered.conclusion, Conclusion::Neutral);
        assert_eq!(rendered.title, "SDK release change not checked");
        assert_eq!(
            rendered.summary.matches(unknown_reason.as_str()).count(),
            1,
            "said once: {}",
            rendered.summary
        );
        // With a span too, but no descriptions to compare it: the unknown
        // release is still named.
        let both = VersionChange {
            sdk_built_for_unknown: vec!["stripe 99.0.0".to_owned()],
            ..change.clone()
        };
        let rendered = render(
            &[Finding {
                change: &both,
                outcome: Outcome::NotCompared { reason },
            }],
            &ctx,
        );
        assert_eq!(rendered.title, "SDK release change not checked");
        assert!(
            rendered
                .summary
                .contains(&format!("Not checked: {reason}\n"))
                && rendered
                    .summary
                    .contains(&format!("Not checked: {unknown_reason}\n")),
            "{}",
            rendered.summary
        );
        // Compared from the releases GitGo knows, with one it does not.
        let partly = VersionChange {
            sdk_built_for_unknown: vec!["stripe 99.0.0".to_owned()],
            ..change.clone()
        };
        let diff = SpecDiff {
            title: None,
            from_version: "2025-03-31.basil".to_owned(),
            to_version: "2025-04-30.basil".to_owned(),
            changes: Vec::new(),
        };
        let partly = render(
            &[Finding {
                change: &partly,
                outcome: Outcome::Compared {
                    diff: &diff,
                    impacts: &[],
                },
            }],
            &ctx,
        );
        assert_eq!(partly.conclusion, Conclusion::Neutral);
        assert_eq!(partly.title, "SDK release change partly checked");
        assert!(
            partly
                .summary
                .contains(&format!("Not checked: {unknown_reason}\n")),
            "{}",
            partly.summary
        );
        // Nothing dropped between the known releases: said plainly, not as
        // "no methods for 0 endpoints".
        assert!(
            partly
                .summary
                .contains("moves to has every method the previous one had."),
            "{}",
            partly.summary
        );
        assert!(
            !partly.summary.contains("0 endpoints"),
            "{}",
            partly.summary
        );
    }

    #[test]
    fn long_bodies_are_cut_on_a_character_boundary() {
        let text = clip("é".repeat(MAX_BODY));
        assert!(text.len() < MAX_BODY + 200);
        assert!(text.ends_with("finding.)\n"));
    }

    #[test]
    fn code_checks_length_after_collapsing_whitespace_and_stripping_backticks() {
        let padded = format!("{}short", "   ".repeat(50));
        assert_eq!(code(&padded), "`short`");
        let ticks = format!("{}ab", "`".repeat(130));
        assert_eq!(code(&ticks), "`ab`");
        let exact = "a".repeat(120);
        assert_eq!(code(&exact), format!("`{exact}`"));
        let over = "a".repeat(121);
        assert_eq!(code(&over), format!("`{}…`", "a".repeat(120)));
    }

    #[test]
    fn location_normalizes_missing_or_extra_trailing_slash_on_blob_base() {
        for base in [
            "https://github.com/o/r/blob/0123456789abcdef",
            "https://github.com/o/r/blob/0123456789abcdef/",
            "https://github.com/o/r/blob/0123456789abcdef///",
        ] {
            let ctx = Context {
                head_sha: "0123456789abcdef",
                blob_base: Some(base),
                fail_on: FailOn::Breaking,
                fix: FixAction::None,
            };
            assert_eq!(
                location(&ctx, "src/pay.ts", Some(12)),
                "[`src/pay.ts:12`](https://github.com/o/r/blob/0123456789abcdef/src/pay.ts#L12)",
                "blob_base={base:?}"
            );
        }
    }

    #[test]
    fn evidence_renders_multi_file_pin_summary_with_also_in() {
        let change = VersionChange {
            vendor: Vendor::Stripe,
            from: ApiRef::Version("2023-10-16".into()),
            to: ApiRef::Version("2024-06-20".into()),
            why: Why::PinChanged,
            sdk_changes: Vec::new(),
            pin_changes: vec![crate::detect::PinChange {
                vendor: Vendor::Stripe,
                ecosystem: crate::vendor::Ecosystem::Npm,
                path: "src/a.ts".into(),
                line: Some(4),
                from: vec!["2023-10-16".into()],
                to: vec!["2024-06-20".into()],
                also_in: vec!["src/b.ts".into(), "src/c.ts".into()],
            }],
            notes: Vec::new(),
            sources: Vec::new(),
            sdk_built_for: None,
            sdk_built_for_unknown: Vec::new(),
        };
        let rendered = render(
            &[Finding {
                change: &change,
                outcome: Outcome::NotCompared {
                    reason: "missing spec",
                },
            }],
            &plain_ctx(),
        );
        assert!(
            rendered
                .summary
                .contains("`src/a.ts:4` (+2 more: `src/b.ts`, `src/c.ts`)"),
            "{}",
            rendered.summary
        );
    }
}
