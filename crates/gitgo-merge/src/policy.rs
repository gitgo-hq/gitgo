//! What gets merged and what a merge may not do.

use serde::{Deserialize, Serialize};

/// Default Git `Co-authored-by` trailer appended to `GitGo`-aided commits.
pub const DEFAULT_CO_AUTHOR_TRAILER: &str =
    "Co-authored-by: gitgo-hq[bot] <365745435+gitgo-hq[bot]@users.noreply.github.com>";

/// Limits and rules for the map, the train and the gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// The branch everything merges into.
    pub target: String,
    /// Branches merged per train run, at most.
    pub batch: usize,
    /// A file larger than this in a merge's changes stops it.
    pub max_file_bytes: u64,
    /// Deleting at least this many files in one merge stops it.
    pub mass_delete: usize,
    /// A branch whose fork point with the target is older than this many
    /// days waits for a person (`None`: no limit). Its owner may not know
    /// how far the target has moved.
    pub stale_days: Option<u32>,
    /// A branch whose tip is younger than this many seconds is still being
    /// written and waits.
    pub settle_secs: u64,
    /// Branch name prefixes that never merge, besides the built-in ones.
    pub exclude_prefixes: Vec<String>,
    /// Paths (prefixes, `/`-separated) whose changes never stop a merge for
    /// size or duplicate lines: generated files, vendored code.
    pub ignore_paths: Vec<String>,
    /// Merge branches whose commits declare a breaking change (`feat!:`,
    /// `BREAKING CHANGE:`) without a person.
    pub allow_breaking: bool,
    /// Merge branches that change CI configuration or git hooks without a
    /// person. They run with the repository's secrets, so by default such a
    /// branch waits.
    pub allow_ci: bool,
    /// Scan newly added lines for obvious security defects (`BiDi` trojans,
    /// disabled TLS verification, dynamic SQL/shell injection, insecure CORS,
    /// unsafe HTML sinks, weak auth hashes).
    #[serde(default = "default_true")]
    pub security_scan: bool,
    /// Custom bounded literal substring pattern rules enforced on added lines.
    #[serde(default)]
    pub pattern_rules: Vec<crate::security_gate::PatternRule>,
    /// `Co-authored-by` trailer appended to merge and conflict-resolution
    /// commits created by `GitGo` (default: `Some(DEFAULT_CO_AUTHOR_TRAILER)`).
    /// Set to `None` to opt out (`--no-co-author` or `[git] co_author = false`).
    #[serde(default = "default_co_author")]
    pub co_author: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "serde default signature for Option<String>"
)]
fn default_co_author() -> Option<String> {
    Some(DEFAULT_CO_AUTHOR_TRAILER.to_owned())
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            target: "main".into(),
            batch: 8,
            max_file_bytes: 50 * 1024 * 1024,
            mass_delete: 300,
            stale_days: Some(7),
            settle_secs: 0,
            exclude_prefixes: Vec::new(),
            ignore_paths: Vec::new(),
            allow_breaking: false,
            allow_ci: false,
            security_scan: true,
            pattern_rules: Vec::new(),
            co_author: default_co_author(),
        }
    }
}

/// Appends a Git `Co-authored-by` trailer to `message` cleanly and idempotently.
///
/// Joins an existing trailing Git trailer block with a single `\n`, starts a new
/// trailer block after `\n\n` otherwise, deduplicates case-insensitively by exact
/// trailer line or matching `<email>` in an existing `Co-authored-by:` line, and
/// preserves all existing human `Co-authored-by:` trailers verbatim.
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

    let normalized = if message.contains('\r') {
        message.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        message.to_owned()
    };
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

fn extract_co_author_email(line: &str) -> Option<&str> {
    const PREFIX: &str = "Co-authored-by:";
    let trimmed = line.trim();
    let head = trimmed.get(..PREFIX.len())?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let rest = &trimmed[PREFIX.len()..];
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

/// Prefixes that name a branch as work (`feat/…`): their names are read
/// literally, never as a backup.
const WORK_PREFIXES: &[&str] = &[
    "feat/",
    "feature/",
    "fix/",
    "bugfix/",
    "hotfix/",
    "chore/",
    "refactor/",
    "docs/",
    "perf/",
    "build/",
    "ci/",
    "style/",
    "test/",
    "tests/",
];

/// Prefixes coding agents put on every branch they push (`claude/…`). They
/// say who wrote the branch, not what it is: `claude/add-backup-command` is
/// work about backups, while `claude/backup-main` or `claude/main-backup` is
/// a backup an agent was only allowed to push under its own prefix.
const AGENT_PREFIXES: &[&str] = &[
    "claude/", "codex/", "copilot/", "cursor/", "devin/", "jules/",
];

/// Verbs that open the name of a change, so `claude/add-backup-command` is
/// work on backups rather than a backup.
const WORK_VERBS: &[&str] = &[
    "add",
    "allow",
    "clean",
    "cleanup",
    "document",
    "docs",
    "enable",
    "fix",
    "handle",
    "harden",
    "implement",
    "improve",
    "make",
    "refactor",
    "remove",
    "rename",
    "show",
    "support",
    "test",
    "tests",
    "update",
    "use",
    "validate",
];

/// Built-in name prefixes for branches that are never merged automatically.
const NEVER_PREFIXES: &[&str] = &[
    "scratch/",
    "wip/",
    "tmp/",
    "temp/",
    "backup/",
    "backups/",
    "archive/",
    "attic/",
    "experiment/",
    "test/",
    "dependabot-dry-run/",
    "gitgo/",
];

impl Policy {
    /// Why `name` is never merged automatically, or `None` when it may be.
    pub fn excluded(&self, name: &str) -> Option<String> {
        // The policy's own prefixes see the name as it is: `resolve/` there
        // keeps every resolution for a person to land.
        let raw = name.to_ascii_lowercase();
        if let Some(p) = self
            .exclude_prefixes
            .iter()
            .find(|p| !p.is_empty() && raw.starts_with(&p.to_ascii_lowercase()))
        {
            return Some(format!("`{p}` branches never merge (policy)"));
        }
        // A resolution (`resolve/<tip>/<branch>`) is judged by the branch
        // it resolves: `resolve/1a2b3c4d/feat/backup-scheduler` is work.
        let name = name
            .strip_prefix("resolve/")
            .and_then(|rest| rest.split_once('/'))
            .filter(|(tip, _)| tip.len() >= 7 && tip.chars().all(|c| c.is_ascii_hexdigit()))
            .map_or(name, |(_, branch)| branch);
        let lower = name.to_ascii_lowercase();
        if name == self.target || lower == "head" || lower == "main" || lower == "master" {
            return Some("the target or a default branch".into());
        }
        if let Some(p) = NEVER_PREFIXES.iter().find(|p| lower.starts_with(*p)) {
            return Some(format!("`{p}` branches never merge"));
        }
        if let Some(p) = self
            .exclude_prefixes
            .iter()
            .find(|p| !p.is_empty() && lower.starts_with(&p.to_ascii_lowercase()))
        {
            return Some(format!("`{p}` branches never merge (policy)"));
        }
        // `feat/backup-scheduler` and `fix/db-backup-retention` are work
        // about backups, not backups: under a work prefix only a whole
        // `backup` segment or a `.bak` ending counts.
        let work = WORK_PREFIXES.iter().any(|p| lower.starts_with(p));
        let last = lower.rsplit('/').next().unwrap_or(&lower);
        // Under an agent prefix a name that mentions a backup is one, unless
        // a verb comes first: `claude/add-backup-command` is work, while
        // `claude/main-backup-2026-12-03` and `devin/1733300000-backup-main`
        // are backups.
        let agent_backup = AGENT_PREFIXES
            .iter()
            .find_map(|p| lower.strip_prefix(p))
            .map(|rest| {
                let words: Vec<&str> = rest
                    .split(['-', '_', '/', '.'])
                    .filter(|w| !w.is_empty())
                    .collect();
                words
                    .iter()
                    .position(|w| w.contains("backup"))
                    .is_some_and(|i| !words[..i].iter().any(|w| WORK_VERBS.contains(w)))
            });
        if lower.starts_with("verify-")
            || lower.split('/').any(|s| s == "backup" || s == "backups")
            || agent_backup == Some(true)
            || (!work && agent_backup.is_none() && lower.contains("backup"))
            || last.ends_with(".bak")
            || last.ends_with("-bak")
            || last.ends_with("_bak")
            || lower.contains("do-not-merge")
            || lower.contains("dont-merge")
        {
            return Some("named as a backup or not for merging".into());
        }
        None
    }

    /// Whether `path` is under one of [`Policy::ignore_paths`].
    pub fn ignored_path(&self, path: &str) -> bool {
        let norm_path = normalize_policy_path(path);
        if norm_path.is_empty() {
            return false;
        }
        self.ignore_paths.iter().any(|p| {
            let norm_p = normalize_policy_path(p);
            !norm_p.is_empty()
                && (norm_path == norm_p
                    || norm_path
                        .strip_prefix(norm_p.as_str())
                        .is_some_and(|rest| rest.starts_with('/')))
        })
    }
}

fn normalize_policy_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(seg);
    }
    out
}

/// Whether a commit subject marks work not ready to merge: `fixup!`,
/// `squash!`, `amend!` (meant to be folded into another commit) or a `WIP`
/// commit.
pub fn draft_subject(subject: &str) -> bool {
    let s = subject.trim_start();
    let lower = s.to_ascii_lowercase();
    lower.starts_with("fixup!")
        || lower.starts_with("squash!")
        || lower.starts_with("amend!")
        || lower == "wip"
        || lower.starts_with("wip:")
        || lower.starts_with("wip ")
        || lower.starts_with("[wip]")
        || lower.starts_with("do not merge")
}

/// Whether a path looks like it holds a credential: private keys, `.env`
/// files, cloud and package-registry credentials. `.example`, `.sample`,
/// `.template` and `.dist` copies are fine, and so are public keys. The
/// path is judged in each of its [`crate::pathname::spellings`]: as written,
/// and as a macOS or Windows checkout names it (`.env `, `.pgpass.` and
/// `id_r\u{17f}a` are `.env`, `.pgpass` and `id_rsa` there).
pub fn secret_path(path: &str) -> bool {
    crate::pathname::spellings(path)
        .iter()
        .any(|s| secret_name(s))
}

/// [`secret_path`] on one spelling of a path, lower-cased.
fn secret_name(lower: &str) -> bool {
    let base = lower.rsplit('/').next().unwrap_or(lower);
    if [".example", ".sample", ".template", ".dist", ".pub"]
        .iter()
        .any(|s| base.ends_with(s))
    {
        return false;
    }
    if base == ".env" || base.starts_with(".env.") || base.ends_with(".env") {
        return true;
    }
    let ext = base.rsplit_once('.').map(|(_, e)| e);
    if matches!(
        ext,
        Some(
            "pem"
                | "key"
                | "p12"
                | "pfx"
                | "jks"
                | "keystore"
                | "ppk"
                | "kdbx"
                | "tfvars"
                | "ovpn"
                | "gpg"
        )
    ) && base != "pubkey.pem"
    {
        return true;
    }
    if ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|k| {
            base == *k || base.starts_with(&format!("{k}_")) || base.starts_with(&format!("{k}."))
        })
    {
        return true;
    }
    if base.ends_with(".tfstate")
        || base.ends_with(".tfstate.backup")
        || base.starts_with("client_secret") && base.ends_with(".json")
        || base.contains("-firebase-adminsdk-") && base.ends_with(".json")
    {
        return true;
    }
    if base == "credentials.json"
        || base == ".dev.vars"
        || base.starts_with(".dev.vars.")
        || base == ".pgpass"
        || base == ".s3cfg"
        || base == ".boto"
        || base == ".vault-token"
        || base == ".dockercfg"
        || base == ".pypirc"
        || base == ".netrc"
        || base == "_netrc"
        || base == ".git-credentials"
        || base == "htpasswd"
        || base == ".htpasswd"
    {
        return true;
    }
    if (base.starts_with("service-account")
        || base.starts_with("service_account")
        || base.starts_with("serviceaccount"))
        && base.ends_with(".json")
    {
        return true;
    }
    if let Some(stem) = base.strip_prefix("secret") {
        let stem = stem.strip_prefix('s').unwrap_or(stem);
        if matches!(stem, ".json" | ".yaml" | ".yml" | ".toml" | ".env") {
            return true;
        }
    }
    lower.ends_with(".aws/credentials")
        || lower.ends_with(".kube/config")
        || lower.ends_with(".docker/config.json")
}

/// Whether a path is inside a `node_modules` directory, in any of its
/// [`crate::pathname::spellings`].
pub fn node_modules(path: &str) -> bool {
    crate::pathname::spellings(path).iter().any(|p| {
        p == "node_modules"
            || p.starts_with("node_modules/")
            || p.contains("/node_modules/")
            || p.ends_with("/node_modules")
    })
}

/// Whether any path component is `.jj` (Jujutsu's local metadata directory,
/// or a filesystem alias of it such as `.JJ`, `.jj.`, or `.jj::$DATA`).
pub fn jj_dir(path: &str) -> bool {
    path.split(['/', '\\']).any(crate::pathname::is_dot_jj)
}

#[cfg(test)]
mod tests {
    use super::secret_path;

    // NTFS drops trailing dots and spaces and reads `name:stream` as the
    // file `name`; HFS+ ignores some invisible characters: the checkout
    // holds the credential file all the same.
    #[test]
    fn secret_paths_as_a_checkout_names_them() {
        for p in [
            ".env ",
            ".env.",
            "config/.env::$DATA",
            "credentials.json ",
            ".pgpass.",
            ".e\u{200b}nv",
            "deploy\\id_rsa",
            ".dev.vars",
            ".dev.vars.production",
            "id_r\u{17f}a",
            "\u{17f}ecrets.yaml",
            ".pg\u{200c}pass",
            "creds/CREDENTIALS.JSON",
            "x.\u{212a}EY",
        ] {
            assert!(secret_path(p), "{p:?}");
        }
        for p in [".dev.vars.example", "src/env.rs", "README.md", "key:1.txt"] {
            assert!(!secret_path(p), "{p:?}");
        }
        assert!(secret_path("certs/key:1.pem"));
        assert!(super::node_modules("NODE_MODULE\u{17f}/x/index.js"));
        for p in [
            ".jj",
            ".jj/repo/store/type",
            "sub/.JJ/op_store",
            ".jj\\working_copy\\checkout",
        ] {
            assert!(super::jj_dir(p), "{p:?}");
        }
        for p in ["src/jj.rs", ".jjconfig.toml", ".jjignore"] {
            assert!(!super::jj_dir(p), "{p:?}");
        }
    }
}
