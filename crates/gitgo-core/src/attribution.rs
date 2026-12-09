//! Canonical `GitGo` contributor and pull-request attribution helpers.
//!
//! `GitGo` uses the verified `gitgo-hq[bot]` GitHub App bot identity so GitHub
//! resolves `Co-authored-by:` trailers directly to the `GitGo` App avatar and
//! `/apps/gitgo-hq` profile link.

/// Canonical GitHub App bot login for `GitGo`.
pub const GITGO_BOT_NAME: &str = "gitgo-hq[bot]";

/// Verified GitHub user ID for `gitgo-hq[bot]`.
pub const GITGO_BOT_ID: u64 = 365_745_435;

/// Verified GitHub noreply email for `gitgo-hq[bot]`.
pub const GITGO_BOT_EMAIL: &str = "365745435+gitgo-hq[bot]@users.noreply.github.com";

/// Default Git `Co-authored-by` trailer appended to `GitGo`-aided commits.
pub const DEFAULT_CO_AUTHOR_TRAILER: &str =
    "Co-authored-by: gitgo-hq[bot] <365745435+gitgo-hq[bot]@users.noreply.github.com>";

/// Default Markdown attribution line appended to `GitGo`-created pull requests.
pub const PR_ATTRIBUTION_FOOTER: &str = "Verified by [GitGo](https://gitgo.dev)";

const CO_AUTHOR_PREFIX: &str = "Co-authored-by:";
const CHANGE_FENCE_OPEN: &str = "```gitgo-change\n";

/// Formats a Git `Co-authored-by` trailer from a display name and email.
pub fn co_author_trailer(name: &str, email: &str) -> String {
    let clean_name = sanitize_single_line(name);
    let clean_email = sanitize_single_line(email);
    let clean_email = clean_email
        .strip_prefix('<')
        .unwrap_or(&clean_email)
        .strip_suffix('>')
        .unwrap_or(&clean_email)
        .trim();
    format!("{CO_AUTHOR_PREFIX} {clean_name} <{clean_email}>")
}

/// Formats a GitHub App bot `Co-authored-by` trailer for self-hosted apps:
/// `Co-authored-by: {slug}[bot] <{bot_id}+{slug}[bot]@users.noreply.github.com>`.
pub fn bot_co_author_trailer(bot_id: u64, slug: &str) -> String {
    let clean_slug = sanitize_single_line(slug);
    let base = clean_slug.strip_suffix("[bot]").unwrap_or(&clean_slug);
    let login = format!("{base}[bot]");
    format!("{CO_AUTHOR_PREFIX} {login} <{bot_id}+{login}@users.noreply.github.com>")
}

/// Validates a configured `Co-authored-by` trailer override: single line, no
/// control characters, starts with `Co-authored-by:`, and carries a non-empty
/// identity.
pub fn validate_co_author_trailer(trailer: &str) -> Result<(), String> {
    if trailer.contains(['\n', '\r']) || trailer.chars().any(char::is_control) {
        return Err(
            "co-author trailer must be a single line with no control characters".to_owned(),
        );
    }
    let trimmed = trailer.trim();
    let Some(prefix) = trimmed.get(..CO_AUTHOR_PREFIX.len()) else {
        return Err("co-author trailer must start with `Co-authored-by:`".to_owned());
    };
    if !prefix.eq_ignore_ascii_case(CO_AUTHOR_PREFIX) {
        return Err("co-author trailer must start with `Co-authored-by:`".to_owned());
    }
    if trimmed[CO_AUTHOR_PREFIX.len()..].trim().is_empty() {
        return Err("co-author trailer must include a co-author identity".to_owned());
    }
    Ok(())
}

/// Appends a Git `Co-authored-by` trailer to `message` cleanly and idempotently.
///
/// - Normalizes CRLF line endings when appending.
/// - Joins an existing trailing Git trailer block (`Signed-off-by:`,
///   `Co-authored-by:`, `Reviewed-by:`, `Fixes:`, `Gitgo-Branch:`, etc.) with
///   a single `\n`, and starts a new trailer block after `\n\n` otherwise.
/// - Deduplicates case-insensitively by exact trailer line OR matching `<email>`
///   in an existing `Co-authored-by:` line, returning `message` unchanged when
///   already present.
/// - Preserves all existing human `Co-authored-by:` trailers verbatim.
pub fn append_co_author_trailer(message: &str, trailer: &str) -> String {
    let target = trailer.trim();
    if target.is_empty() {
        return message.to_owned();
    }
    let target_email = extract_co_author_email(target);
    for raw_line in message.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.eq_ignore_ascii_case(target) {
            return message.to_owned();
        }
        if let Some(want_email) = target_email
            && extract_co_author_email(line)
                .is_some_and(|found| found.eq_ignore_ascii_case(want_email))
        {
            return message.to_owned();
        }
    }

    let normalized = normalize_lf(message);
    let trimmed = normalized.trim_end();
    if trimmed.is_empty() {
        return format!("{target}\n");
    }

    let lines: Vec<&str> = trimmed.split('\n').collect();
    let joins_existing_trailers = lines
        .iter()
        .rposition(|line| line.trim().is_empty())
        .is_some_and(|blank_idx| is_trailer_block(&lines[blank_idx + 1..]));

    if joins_existing_trailers {
        format!("{trimmed}\n{target}\n")
    } else {
        format!("{trimmed}\n\n{target}\n")
    }
}

/// Appends a clean Markdown `GitGo` attribution footer to a pull request body.
///
/// Idempotent: if `body` already links to `gitgo.dev` or contains `footer`
/// (case-insensitively), returns `body` unchanged. When `body` ends with a
/// trailing ` ```gitgo-change ` manifest block, inserts the attribution right
/// before that block so machine-readable manifests remain last.
pub fn append_pr_attribution(body: &str, footer: &str) -> String {
    let footer_trimmed = footer.trim();
    if footer_trimmed.is_empty() {
        return body.to_owned();
    }
    let lower = body.to_ascii_lowercase();
    if lower.contains(&footer_trimmed.to_ascii_lowercase())
        || lower.contains("](https://gitgo.dev")
        || lower.contains("](http://gitgo.dev")
    {
        return body.to_owned();
    }

    if body.trim().is_empty() {
        return format!("<sub>{footer_trimmed}</sub>\n");
    }

    if let Some((prefix, manifest)) = split_trailing_manifest_block(body) {
        let before = prefix.trim_end();
        if before.is_empty() {
            return format!("<sub>{footer_trimmed}</sub>\n\n{manifest}\n");
        }
        if before == "---" || before.ends_with("\n---") {
            return format!("{before}\n<sub>{footer_trimmed}</sub>\n\n{manifest}\n");
        }
        return format!("{before}\n\n---\n<sub>{footer_trimmed}</sub>\n\n{manifest}\n");
    }

    let trimmed = body.trim_end();
    if trimmed == "---" || trimmed.ends_with("\n---") {
        format!("{trimmed}\n<sub>{footer_trimmed}</sub>\n")
    } else {
        format!("{trimmed}\n\n---\n<sub>{footer_trimmed}</sub>\n")
    }
}

fn sanitize_single_line(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

fn normalize_lf(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_owned();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn extract_co_author_email(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let prefix = trimmed.get(..CO_AUTHOR_PREFIX.len())?;
    if !prefix.eq_ignore_ascii_case(CO_AUTHOR_PREFIX) {
        return None;
    }
    let rest = &trimmed[CO_AUTHOR_PREFIX.len()..];
    let (_, after_lt) = rest.rsplit_once('<')?;
    let (email, _) = after_lt.split_once('>')?;
    let email = email.trim();
    (!email.is_empty()).then_some(email)
}

fn is_trailer_line(line: &str) -> bool {
    let Some((key, val)) = line.split_once(':') else {
        return false;
    };
    if key.is_empty() || !val.starts_with([' ', '\t']) || val.trim().is_empty() {
        return false;
    }
    let mut bytes = key.bytes();
    let first_ok = bytes.next().is_some_and(|b| b.is_ascii_alphabetic());
    let rest_ok = bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (first_ok && rest_ok) || key.eq_ignore_ascii_case("BREAKING CHANGE")
}

fn is_trailer_block(lines: &[&str]) -> bool {
    let Some((first, rest)) = lines.split_first() else {
        return false;
    };
    if !is_trailer_line(first) {
        return false;
    }
    rest.iter().all(|line| {
        is_trailer_line(line) || (line.starts_with([' ', '\t']) && !line.trim().is_empty())
    })
}

fn split_trailing_manifest_block(body: &str) -> Option<(&str, &str)> {
    let trimmed = body.trim_end();
    if !trimmed.ends_with("```") {
        return None;
    }
    let start = if let Some(pos) = trimmed.rfind(&format!("\n{CHANGE_FENCE_OPEN}")) {
        pos + 1
    } else if trimmed.starts_with(CHANGE_FENCE_OPEN) {
        0
    } else {
        return None;
    };
    let manifest = &trimmed[start..];
    let after_open = manifest.strip_prefix(CHANGE_FENCE_OPEN)?;
    let close_pos = after_open.find("\n```")?;
    let after_close = &after_open[close_pos + "\n```".len()..];
    if !after_close.is_empty() {
        return None;
    }
    Some((&trimmed[..start], manifest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_constants_match_verified_bot_identity() {
        assert_eq!(GITGO_BOT_NAME, "gitgo-hq[bot]");
        assert_eq!(GITGO_BOT_ID, 365_745_435);
        assert_eq!(
            GITGO_BOT_EMAIL,
            "365745435+gitgo-hq[bot]@users.noreply.github.com"
        );
        assert_eq!(
            DEFAULT_CO_AUTHOR_TRAILER,
            "Co-authored-by: gitgo-hq[bot] <365745435+gitgo-hq[bot]@users.noreply.github.com>"
        );
        assert_eq!(
            bot_co_author_trailer(GITGO_BOT_ID, "gitgo-hq"),
            DEFAULT_CO_AUTHOR_TRAILER
        );
        assert_eq!(
            bot_co_author_trailer(GITGO_BOT_ID, "gitgo-hq[bot]"),
            DEFAULT_CO_AUTHOR_TRAILER
        );
        assert_eq!(
            co_author_trailer(GITGO_BOT_NAME, GITGO_BOT_EMAIL),
            DEFAULT_CO_AUTHOR_TRAILER
        );
        assert_eq!(
            co_author_trailer("Alice", "<alice@example.com>"),
            "Co-authored-by: Alice <alice@example.com>"
        );
        assert_eq!(
            bot_co_author_trailer(42, "acme-bot"),
            "Co-authored-by: acme-bot[bot] <42+acme-bot[bot]@users.noreply.github.com>"
        );
    }

    #[test]
    fn append_co_author_handles_empty_and_subject_only() {
        assert_eq!(
            append_co_author_trailer("", DEFAULT_CO_AUTHOR_TRAILER),
            format!("{DEFAULT_CO_AUTHOR_TRAILER}\n")
        );
        assert_eq!(
            append_co_author_trailer("   \n\n", DEFAULT_CO_AUTHOR_TRAILER),
            format!("{DEFAULT_CO_AUTHOR_TRAILER}\n")
        );
        // Subject line containing `:` (Conventional Commits) is NOT a trailer block.
        assert_eq!(
            append_co_author_trailer("fix: handle timeout", DEFAULT_CO_AUTHOR_TRAILER),
            format!("fix: handle timeout\n\n{DEFAULT_CO_AUTHOR_TRAILER}\n")
        );
        assert_eq!(
            append_co_author_trailer("fix: handle timeout\n\n", DEFAULT_CO_AUTHOR_TRAILER),
            format!("fix: handle timeout\n\n{DEFAULT_CO_AUTHOR_TRAILER}\n")
        );
    }

    #[test]
    fn append_co_author_handles_body_and_crlf() {
        let msg = "feat: add retries\r\n\r\nRetry transient 5xx responses.\r\n\r\n";
        assert_eq!(
            append_co_author_trailer(msg, DEFAULT_CO_AUTHOR_TRAILER),
            format!(
                "feat: add retries\n\nRetry transient 5xx responses.\n\n{DEFAULT_CO_AUTHOR_TRAILER}\n"
            )
        );
        let url_body = "docs: update link\n\nSee https://example.com/guide\n";
        assert_eq!(
            append_co_author_trailer(url_body, DEFAULT_CO_AUTHOR_TRAILER),
            format!(
                "docs: update link\n\nSee https://example.com/guide\n\n{DEFAULT_CO_AUTHOR_TRAILER}\n"
            )
        );
    }

    #[test]
    fn append_co_author_joins_existing_trailer_block_and_preserves_humans() {
        let with_signoff =
            "fix: race condition\n\nDetailed body.\n\nSigned-off-by: Alice <alice@example.com>\n";
        assert_eq!(
            append_co_author_trailer(with_signoff, DEFAULT_CO_AUTHOR_TRAILER),
            format!(
                "fix: race condition\n\nDetailed body.\n\nSigned-off-by: Alice <alice@example.com>\n{DEFAULT_CO_AUTHOR_TRAILER}\n"
            )
        );

        let with_human_coauthor = "feat: pair session\n\nCo-authored-by: Alice <alice@example.com>\nReviewed-by: Bob <bob@example.com>\n";
        let result = append_co_author_trailer(with_human_coauthor, DEFAULT_CO_AUTHOR_TRAILER);
        assert_eq!(
            result,
            format!(
                "feat: pair session\n\nCo-authored-by: Alice <alice@example.com>\nReviewed-by: Bob <bob@example.com>\n{DEFAULT_CO_AUTHOR_TRAILER}\n"
            )
        );
        assert!(result.contains("Co-authored-by: Alice <alice@example.com>"));

        let merge_msg = "Merge branch 'feat/a' into main\n\n* add feature\n\nGitgo-Branch: feat/a\nGitgo-Tip: deadbeef\n";
        assert_eq!(
            append_co_author_trailer(merge_msg, DEFAULT_CO_AUTHOR_TRAILER),
            format!(
                "Merge branch 'feat/a' into main\n\n* add feature\n\nGitgo-Branch: feat/a\nGitgo-Tip: deadbeef\n{DEFAULT_CO_AUTHOR_TRAILER}\n"
            )
        );
    }

    #[test]
    fn append_co_author_is_idempotent_case_insensitively_and_by_email() {
        let once = append_co_author_trailer("feat: ship it", DEFAULT_CO_AUTHOR_TRAILER);
        let twice = append_co_author_trailer(&once, DEFAULT_CO_AUTHOR_TRAILER);
        assert_eq!(once, twice);

        // Exact trailer with different capitalization is left unchanged.
        let mixed_case = "feat: ship it\n\nCo-Authored-By: GitGo-HQ[BOT] <365745435+GITGO-HQ[BOT]@users.noreply.github.com>\n";
        assert_eq!(
            append_co_author_trailer(mixed_case, DEFAULT_CO_AUTHOR_TRAILER),
            mixed_case
        );

        // Same email under a different display name in a Co-authored-by line is deduplicated.
        let same_email = "feat: ship it\n\nCo-authored-by: GitGo Bot <365745435+gitgo-hq[bot]@users.noreply.github.com>\n";
        assert_eq!(
            append_co_author_trailer(same_email, DEFAULT_CO_AUTHOR_TRAILER),
            same_email
        );

        // Empty trailer leaves message untouched.
        assert_eq!(append_co_author_trailer("feat: ok", "   "), "feat: ok");
    }

    #[test]
    fn validate_co_author_trailer_enforces_rules() {
        assert!(validate_co_author_trailer(DEFAULT_CO_AUTHOR_TRAILER).is_ok());
        assert!(validate_co_author_trailer("Co-Authored-By: Alice <alice@example.com>").is_ok());
        assert!(validate_co_author_trailer("Signed-off-by: Alice <alice@example.com>").is_err());
        assert!(validate_co_author_trailer("Co-authored-by:   ").is_err());
        assert!(validate_co_author_trailer("Co-authored-by: A <a@b>\nExtra: x").is_err());
        assert!(validate_co_author_trailer("Co-authored-by: A\x07 <a@b>").is_err());
    }

    #[test]
    fn append_pr_attribution_is_idempotent_and_preserves_manifest_block() {
        let basic = append_pr_attribution("Fixes a bug in checkout.", PR_ATTRIBUTION_FOOTER);
        assert_eq!(
            basic,
            "Fixes a bug in checkout.\n\n---\n<sub>Verified by [GitGo](https://gitgo.dev)</sub>\n"
        );
        // Idempotent on second call.
        assert_eq!(append_pr_attribution(&basic, PR_ATTRIBUTION_FOOTER), basic);

        // Does not duplicate when another gitgo.dev attribution link is already present.
        let existing_badge =
            "Summary\n\n---\nChecked by [GitGo](https://gitgo.dev) — 2 branches verified\n";
        assert_eq!(
            append_pr_attribution(existing_badge, PR_ATTRIBUTION_FOOTER),
            existing_badge
        );

        // Empty body gets clean attribution without leading divider.
        assert_eq!(
            append_pr_attribution("", PR_ATTRIBUTION_FOOTER),
            "<sub>Verified by [GitGo](https://gitgo.dev)</sub>\n"
        );

        // Trailing gitgo-change manifest block stays at the very end.
        let with_manifest =
            "**GitGo:** Updated Stripe.\n\n```gitgo-change\n{\"vendor\":\"stripe\"}\n```\n";
        let attributed = append_pr_attribution(with_manifest, PR_ATTRIBUTION_FOOTER);
        assert!(attributed.trim_end().ends_with("```"), "{attributed}");
        assert!(
            attributed
                .contains("<sub>Verified by [GitGo](https://gitgo.dev)</sub>\n\n```gitgo-change\n"),
            "{attributed}"
        );
        assert_eq!(
            append_pr_attribution(&attributed, PR_ATTRIBUTION_FOOTER),
            attributed
        );
    }
}
