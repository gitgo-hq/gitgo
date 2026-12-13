//! Shared CLI conventions, exit-code contract, output helpers, `NO_COLOR`-aware
//! styling, repository path resolution, cache paths, and hardened `git`
//! command construction for `gitgo` subcommands.
//!
//! ## Exit-code contract
//!
//! Every `gitgo` subcommand follows the POSIX/ripgrep/diff convention:
//! - [`EXIT_CODE_OK`] (`0`): clean run, gate passed, or requested action succeeded.
//! - [`EXIT_CODE_FINDINGS`] (`1`): gate refused, findings reached `--fail-on`, or
//!   a status check reported a non-ready state (e.g. hook not installed, account
//!   not connected, git older than 2.42).
//! - [`EXIT_CODE_ERROR`] (`2`): usage/argument error, I/O or git failure,
//!   `--strict` incomplete scan, GraphQL match cap exceeded, or incomplete model
//!   scan. (Single-line error on stderr.)
//!
//! `gitgo merge ship` additionally reserves exit codes `3` (retryable race) and
//! `4` (local rollback failed), documented in `merge::GUIDE`.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::OnceLock;

use serde::Serialize;

use crate::{CliError, render};

/// Clean run / gate passed / action succeeded.
pub(crate) const EXIT_CODE_OK: u8 = 0;
/// Findings reached `--fail-on`, gate refused, or status check unhealthy/not ready.
pub(crate) const EXIT_CODE_FINDINGS: u8 = 1;
/// Usage error, I/O or git error, `--strict` incomplete scan, or tool failure.
pub(crate) const EXIT_CODE_ERROR: u8 = 2;

/// Returns exit code `0` ([`EXIT_CODE_OK`]).
pub(crate) fn exit_ok() -> ExitCode {
    ExitCode::from(EXIT_CODE_OK)
}

/// Returns exit code `1` ([`EXIT_CODE_FINDINGS`]).
pub(crate) fn exit_findings() -> ExitCode {
    ExitCode::from(EXIT_CODE_FINDINGS)
}

/// Returns exit code `2` ([`EXIT_CODE_ERROR`]).
pub(crate) fn exit_error() -> ExitCode {
    ExitCode::from(EXIT_CODE_ERROR)
}

/// Returns [`exit_findings`] when `failed` is `true`, otherwise [`exit_ok`].
pub(crate) fn exit_gate(failed: bool) -> ExitCode {
    if failed { exit_findings() } else { exit_ok() }
}

/// Writes `text` to stdout, silently ignoring `BrokenPipe` (for pipelines like
/// `gitgo usages | head`).
pub(crate) fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Err(err) if err.kind() != std::io::ErrorKind::BrokenPipe => Err(CliError::Write(err)),
        _ => Ok(()),
    }
}

/// Serializes `value` as pretty-printed JSON terminated with a trailing newline
/// and writes it to stdout.
pub(crate) fn write_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    write_stdout(&text)
}

/// Collapses whitespace into a single line with terminal control and `BiDi`
/// characters escaped. Used for single-line stderr errors and warnings.
pub(crate) fn one_line(text: &str) -> String {
    render::clean(&text.split_whitespace().collect::<Vec<_>>().join(" ")).into_owned()
}

/// Validates that `host_port` is either a bracketed IPv6 literal (`[...]` with
/// optional `:u16` port) or an ASCII hostname/IPv4 (`[A-Za-z0-9.-]+`, no `_`,
/// with optional `:u16` port).
fn is_valid_host_port(host_port: &str) -> bool {
    if host_port.is_empty() {
        return false;
    }
    let (host, port_part) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some((ipv6, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.is_empty()
            || !ipv6.contains(':')
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return false;
        }
        if after_bracket.is_empty() {
            return true;
        }
        let Some(port) = after_bracket.strip_prefix(':') else {
            return false;
        };
        return !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok();
    } else if let Some((h, p)) = host_port.split_once(':') {
        (h, Some(p))
    } else {
        (host_port, None)
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || host.starts_with(['.', '-'])
        || host.ends_with(['.', '-'])
    {
        return false;
    }
    match port_part {
        None => true,
        Some(port) => {
            !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        }
    }
}

/// Strict origin-only redactor for an invalid URL read from a config file or
/// CLI/environment input.
///
/// * Requires an `http` or `https` scheme (ASCII case-insensitive); any other
///   scheme or schemeless secret returns `"<invalid URL>"`.
/// * Splits the authority at the first `/`, `?`, `#`, `\`, whitespace, or
///   control character, and strips any `userinfo@` prefix inside the authority
///   only (replacing it with `***@`).
/// * Validates `host_port` strictly (bracketed IPv6 or `[A-Za-z0-9.-]+` with
///   no `_`, plus optional `:u16` port); anything else returns `"<invalid URL>"`.
/// * Redacts any path, query, fragment, backslash, or trailing suffix so
///   embedded tokens or control characters are never echoed.
pub(crate) fn redact_invalid_url(raw: &str) -> String {
    let Some((scheme, after_scheme)) = raw.split_once("://") else {
        return "<invalid URL>".to_owned();
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return "<invalid URL>".to_owned();
    }
    let authority_end = after_scheme
        .find(|c: char| matches!(c, '/' | '?' | '#' | '\\') || c.is_whitespace() || c.is_control())
        .unwrap_or(after_scheme.len());
    let (authority, rest) = after_scheme.split_at(authority_end);
    let (had_userinfo, host_port) = match authority.rsplit_once('@') {
        Some((_, hp)) => (true, hp),
        None => (false, authority),
    };
    if !is_valid_host_port(host_port) {
        return "<invalid URL>".to_owned();
    }
    let suffix = if rest.is_empty() {
        ""
    } else if rest == "/" {
        "/"
    } else if rest.starts_with(['/', '\\']) {
        "/..."
    } else if rest.starts_with('?') {
        "?..."
    } else if rest.starts_with('#') {
        "#..."
    } else {
        "..."
    };
    if had_userinfo {
        format!("{scheme}://***@{host_port}{suffix}")
    } else {
        format!("{scheme}://{host_port}{suffix}")
    }
}

/// English count with singular or plural noun: `1 file`, `2 files`.
pub(crate) fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Resolves a repository path from paired `--repo <PATH>` and positional
/// `[PATH]` flags, defaulting to `.` when neither is supplied.
pub(crate) fn resolve_repo_path<'a>(
    repo: Option<&'a PathBuf>,
    path: Option<&'a PathBuf>,
) -> &'a Path {
    repo.or(path)
        .map_or_else(|| Path::new("."), PathBuf::as_path)
}

/// Canonicalizes `path` and verifies that it refers to an existing directory.
pub(crate) fn canonical_dir(path: &Path) -> Result<PathBuf, CliError> {
    let root = path.canonicalize().map_err(|source| CliError::Root {
        path: path.display().to_string(),
        source,
    })?;
    if !root.is_dir() {
        return Err(CliError::Git(format!(
            "`{}` is not a directory",
            path.display()
        )));
    }
    Ok(root)
}

/// Resolves a user-private cache subdirectory under `$XDG_CACHE_HOME/gitgo/<subdir>`
/// (falling back to `$HOME/.cache/gitgo/<subdir>`), requiring an absolute base path.
pub(crate) fn gitgo_cache_dir(subdir: &str) -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".cache"))
        })?;
    Some(base.join("gitgo").join(subdir))
}

/// `NO_COLOR`-compliant terminal styling for human-readable text output.
///
/// Emits ANSI SGR escape codes ONLY when stdout is an interactive terminal and
/// neither `NO_COLOR` (per <https://no-color.org/>), `CLICOLOR=0`, nor
/// `TERM=dumb` disables color. When stdout is piped, captured in CI/tests, or
/// invoked under `gitgo mcp`, every styling method is a zero-allocation pass-through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Style {
    color: bool,
}

impl Style {
    /// Detects styling capability for stdout from the current process environment.
    pub(crate) fn stdout() -> Self {
        Self::from_env(
            std::io::stdout().is_terminal(),
            std::env::var_os("NO_COLOR").as_deref(),
            std::env::var_os("CLICOLOR").as_deref(),
            std::env::var_os("TERM").as_deref(),
        )
    }

    /// Plain text styling (zero ANSI escapes).
    pub(crate) const fn plain() -> Self {
        Self { color: false }
    }

    /// Pure decision logic for [`Style::stdout`], exposed for deterministic tests.
    pub(crate) fn from_env(
        is_tty: bool,
        no_color: Option<&OsStr>,
        clicolor: Option<&OsStr>,
        term: Option<&OsStr>,
    ) -> Self {
        if !is_tty {
            return Self::plain();
        }
        // Per https://no-color.org/: present and non-empty disables ANSI color.
        if no_color.is_some_and(|v| !v.is_empty()) {
            return Self::plain();
        }
        if clicolor.is_some_and(|v| v == "0") {
            return Self::plain();
        }
        if term.is_some_and(|v| v.eq_ignore_ascii_case("dumb")) {
            return Self::plain();
        }
        Self { color: true }
    }

    fn paint<'a>(self, code: &str, text: &'a str) -> Cow<'a, str> {
        if self.color {
            Cow::Owned(format!("\x1b[{code}m{text}\x1b[0m"))
        } else {
            Cow::Borrowed(text)
        }
    }

    pub(crate) fn bold(self, text: &str) -> Cow<'_, str> {
        self.paint("1", text)
    }

    pub(crate) fn dim(self, text: &str) -> Cow<'_, str> {
        self.paint("2", text)
    }

    pub(crate) fn red_bold(self, text: &str) -> Cow<'_, str> {
        self.paint("1;31", text)
    }

    pub(crate) fn yellow(self, text: &str) -> Cow<'_, str> {
        self.paint("33", text)
    }

    pub(crate) fn green(self, text: &str) -> Cow<'_, str> {
        self.paint("32", text)
    }

    pub(crate) fn cyan(self, text: &str) -> Cow<'_, str> {
        self.paint("36", text)
    }
}

/// How [`hardened_git`] treats ambient `GIT_*` environment variables and git
/// config overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GitEnvPolicy {
    /// Scrub all ambient `GIT_*` environment variables except `GIT_INDEX_FILE`
    /// captured from [`hook_index_file`], disable all hooks/transports/filters,
    /// and run with `current_dir(dir)` and `LC_ALL=C`. Used by `gitgo check`.
    ScrubAllExceptHookIndex,
    /// Keep global/system git config (e.g. CI `safe.directory`), disable
    /// untrusted repo-local execution vectors (fsmonitor, hooks, external diff,
    /// every transport protocol, lazy fetch, replace refs), and run with `-C dir`.
    /// Used by `gitgo bump`.
    PreserveMachineConfig,
}

/// Safe `-c` settings common to read-only hardened `git` invocations on
/// potentially untrusted checkouts: no fsmonitor, no hooks, no bare-repo
/// discovery, no external diff, no SSH helper, no transport of any protocol
/// (named individually so repo-local `protocol.<name>.allow=always` cannot
/// beat `protocol.allow=never`), no custom pager, and no external attributes.
const HARDENED_GIT_PINS: [&str; 29] = [
    "--no-pager",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "safe.bareRepository=explicit",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.sshCommand=false",
    "-c",
    "diff.external=",
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "protocol.git.allow=never",
    "-c",
    "protocol.http.allow=never",
    "-c",
    "protocol.https.allow=never",
    "-c",
    "protocol.ssh.allow=never",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "core.pager=cat",
    "-c",
    "core.attributesFile=/dev/null",
];

/// `GIT_INDEX_FILE` as `gitgo` received it at startup, resolved to an absolute
/// path against the startup working directory. Git sets it for pre-commit hooks
/// (`git commit -a` and `git commit <path>` stage into a temporary index file).
pub(crate) fn hook_index_file() -> Option<&'static Path> {
    static INDEX: OnceLock<Option<PathBuf>> = OnceLock::new();
    INDEX
        .get_or_init(|| {
            let raw = PathBuf::from(std::env::var_os("GIT_INDEX_FILE")?);
            if raw.as_os_str().is_empty() {
                None
            } else if raw.is_absolute() {
                Some(raw)
            } else {
                std::env::current_dir().ok().map(|cwd| cwd.join(raw))
            }
        })
        .as_deref()
}

/// Builds a hardened read-only `git` [`Command`] for `dir` under `policy`.
pub(crate) fn hardened_git(dir: &Path, policy: GitEnvPolicy) -> Command {
    let mut cmd = Command::new("git");
    match policy {
        GitEnvPolicy::ScrubAllExceptHookIndex => {
            for (key, _) in std::env::vars_os() {
                if key.to_string_lossy().starts_with("GIT_") {
                    cmd.env_remove(&key);
                }
            }
            if let Some(index) = hook_index_file() {
                cmd.env("GIT_INDEX_FILE", index);
            }
            cmd.args(HARDENED_GIT_PINS)
                .current_dir(dir)
                .env("LC_ALL", "C")
                .env("GIT_OPTIONAL_LOCKS", "0");
        }
        GitEnvPolicy::PreserveMachineConfig => {
            cmd.args(HARDENED_GIT_PINS).arg("-C").arg(dir);
        }
    }
    cmd.env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_PAGER", "cat");
    cmd
}

/// Platform `O_NOFOLLOW` bit for `open(2)` so the crate keeps
/// `#![forbid(unsafe_code)]` with zero C-FFI dependencies.
#[cfg(unix)]
pub(crate) const fn open_nofollow_flags() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        // O_NOFOLLOW (0x0100)
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
        )
    ))]
    {
        // O_NOFOLLOW (0x8000)
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
        ))
    ))]
    {
        // O_NOFOLLOW (0x20000)
        0x20000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        // O_NOFOLLOW (0x20000)
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    {
        0
    }
}

/// Platform `O_NONBLOCK | O_NOFOLLOW` flags for reading files without
/// following trailing symlinks or blocking on FIFOs.
#[cfg(unix)]
pub(crate) const fn open_nofollow_nonblock_flags() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        // O_NONBLOCK (0x0004) | O_NOFOLLOW (0x0100)
        0x0004 | 0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
        )
    ))]
    {
        // O_NONBLOCK (0x0800) | O_NOFOLLOW (0x8000)
        0x0800 | 0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        // O_NONBLOCK (0x0080) | O_NOFOLLOW (0x20000)
        0x0080 | 0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        // O_NONBLOCK (0x4000) | O_NOFOLLOW (0x20000)
        0x4000 | 0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
        ))
    ))]
    {
        // O_NONBLOCK (0x0800) | O_NOFOLLOW (0x20000)
        0x0800 | 0x20000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        // O_NONBLOCK (0x0080) | O_NOFOLLOW (0x20000)
        0x0080 | 0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    {
        0
    }
}

/// Effective UID of the current process without `unsafe` FFI: reads
/// `/proc/self` on Linux or creates a one-time `0600` ephemeral probe file on
/// other Unix targets (where `open(2)` sets `st_uid = geteuid()`).
#[cfg(unix)]
pub(crate) fn current_uid() -> Option<u32> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt as _};
    use std::time::{SystemTime, UNIX_EPOCH};
    static UID: OnceLock<Option<u32>> = OnceLock::new();
    *UID.get_or_init(|| {
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return Some(meta.uid());
        }
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..8u32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let probe = tmp_dir.join(format!(".gitgo-uid-{pid}-{nanos}-{attempt}.tmp"));
            if let Ok(f) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&probe)
            {
                let uid = f.metadata().ok().as_ref().map(MetadataExt::uid);
                drop(f);
                let _ = std::fs::remove_file(&probe);
                if uid.is_some() {
                    return uid;
                }
            }
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_contract_is_consistent() {
        assert_eq!(exit_ok(), ExitCode::from(0));
        assert_eq!(exit_findings(), ExitCode::from(1));
        assert_eq!(exit_error(), ExitCode::from(2));
        assert_eq!(exit_gate(false), ExitCode::from(0));
        assert_eq!(exit_gate(true), ExitCode::from(1));
    }

    #[test]
    fn style_respects_tty_no_color_clicolor_and_dumb_term() {
        let on = Style::from_env(true, None, None, Some(OsStr::new("xterm-256color")));
        assert!(on.color);
        assert_eq!(on.bold("hi"), "\x1b[1mhi\x1b[0m");
        assert_eq!(on.red_bold("block"), "\x1b[1;31mblock\x1b[0m");
        assert_eq!(on.yellow("warn"), "\x1b[33mwarn\x1b[0m");
        assert_eq!(on.green("ok"), "\x1b[32mok\x1b[0m");
        assert_eq!(on.cyan("hint"), "\x1b[36mhint\x1b[0m");
        assert_eq!(on.dim("meta"), "\x1b[2mmeta\x1b[0m");

        // Non-TTY always disables color and borrows without allocation.
        let piped = Style::from_env(false, None, None, Some(OsStr::new("xterm-256color")));
        assert!(!piped.color);
        assert!(matches!(piped.bold("plain"), Cow::Borrowed("plain")));

        // NO_COLOR per no-color.org: non-empty disables, empty does not.
        assert!(!Style::from_env(true, Some(OsStr::new("1")), None, None).color);
        assert!(Style::from_env(true, Some(OsStr::new("")), None, None).color);

        // CLICOLOR=0 and TERM=dumb disable color.
        assert!(!Style::from_env(true, None, Some(OsStr::new("0")), None).color);
        assert!(Style::from_env(true, None, Some(OsStr::new("1")), None).color);
        assert!(!Style::from_env(true, None, None, Some(OsStr::new("dumb"))).color);
        assert!(!Style::from_env(true, None, None, Some(OsStr::new("DUMB"))).color);
    }

    #[test]
    fn plural_and_one_line_and_resolve_repo_path() {
        assert_eq!(plural(0, "warning", "warnings"), "0 warnings");
        assert_eq!(plural(1, "warning", "warnings"), "1 warning");
        assert_eq!(plural(5, "warning", "warnings"), "5 warnings");
        assert_eq!(
            one_line("  hello\n\tworld  \x1b[31m!"),
            "hello world \\x1b[31m!"
        );

        let a = PathBuf::from("/tmp/repo-a");
        let b = PathBuf::from("/tmp/repo-b");
        assert_eq!(resolve_repo_path(None, None), Path::new("."));
        assert_eq!(resolve_repo_path(Some(&a), None), Path::new("/tmp/repo-a"));
        assert_eq!(resolve_repo_path(None, Some(&b)), Path::new("/tmp/repo-b"));
        assert_eq!(
            resolve_repo_path(Some(&a), Some(&b)),
            Path::new("/tmp/repo-a")
        );
    }
}
