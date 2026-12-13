//! `gitgo runner`: run GitGo agent jobs on this machine with a coding CLI
//! already installed and signed in here (Claude Code, Codex or Gemini CLI),
//! under the person's own subscription.
//!
//! * `gitgo runner pair <CODE>` finds the installed CLIs, claims the code
//!   from the dashboard and stores the runner token: in the macOS keychain,
//!   elsewhere in `~/.config/gitgo/runner.json` (mode 0600; refused when
//!   other users can read it).
//! * `gitgo runner` (or `gitgo runner run`) long-polls for jobs. Each job runs
//!   in a new private directory (`$TMPDIR` on macOS and Windows; on Linux
//!   `$XDG_RUNTIME_DIR`, else `~/.cache/gitgo/jobs`, never the shared `/tmp`)
//!   whose `files/` holds only the files the job sent, with a cleared
//!   environment, a time limit and a 1 MiB output cap. Output streams back
//!   while the CLI writes it; the directory is deleted after.
//!
//! The coding CLI answers as a plain model: it starts with its tools turned
//! off and without the person's or the project's settings, hooks and MCP
//! servers where the CLI allows it ([`cli_command`]), so a prompt cannot make
//! it read files of this machine or run commands. Job files that would
//! configure the CLI (`.claude/`, `CLAUDE.md`, `.mcp.json`, …) are refused,
//! and so are files git would read as a repository (`.git`, a bare layout)
//! and environment files (`.env`, `.env.local`, `.envrc`). The CLI runs git
//! to find its workspace: git runs with settings that keep a job's files
//! from running a command ([`job_env`]).
//!
//! The CLI's own login and keys are never read or sent: the CLI finds them
//! itself in its config directory or the keychain. Its error output goes to
//! the server cut to 500 characters, with this machine's home and job
//! directories replaced by `~` and `<job>`.
//!
//! HTTP goes through the system `curl` (on macOS, Linux, and Windows 10 and
//! later), so this command adds no HTTP or TLS stack to `gitgo`. The runner
//! token reaches `curl` on stdin (`--config -`), never on a command line, and
//! `curl` never follows redirects, so the token only goes to the server.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::builder::BoolishValueParser;
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DEFAULT_SERVER: &str = "https://gitgo.dev";
const KEYCHAIN_SERVICE: &str = "gitgo-runner";
/// Supported CLIs, best first (the server prefers them in this order too).
const CLIS: [&str; 3] = ["claude", "codex", "gemini"];
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// A job's output, as the server caps it.
const MAX_OUTPUT: usize = 1 << 20;
const MAX_STDERR: u64 = 16 << 10;
/// The CLI's error output sent to the server, in characters.
const MAX_STDERR_SENT: usize = 500;
/// Job file directories (any path component) that configure a coding CLI.
const REFUSED_DIRS: [&str; 3] = [".claude", ".codex", ".gemini"];
/// Job file names (anywhere) that configure a coding CLI or its environment.
/// `.env.*` is refused too ([`configures_a_cli`]).
const REFUSED_FILES: [&str; 8] = [
    ".mcp.json",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "AGENTS.override.md",
    "GEMINI.md",
    ".env",
    ".envrc",
];
/// Git config every job's CLI runs with, as `GIT_CONFIG_KEY_n` pairs, which
/// override every config file (git 2.31 and later): no fsmonitor, hooks,
/// ssh command, pager, credential helper or external diff, no transport
/// (each protocol by name too: a repository's `protocol.ext.allow=always`
/// beats `protocol.allow=never`), and no bare repository that git finds
/// without being told (git 2.38 and later). Older git ignores them; then
/// the refused job files ([`configures_a_cli`], [`bare_repository`]) are
/// what keep a repository out of the job.
const GIT_SETTINGS: &[(&str, &str)] = &[
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("core.sshCommand", "false"),
    ("core.pager", "cat"),
    ("credential.helper", ""),
    ("diff.external", ""),
    ("protocol.allow", "never"),
    ("protocol.file.allow", "never"),
    ("protocol.git.allow", "never"),
    ("protocol.ssh.allow", "never"),
    ("protocol.http.allow", "never"),
    ("protocol.https.allow", "never"),
    ("protocol.ext.allow", "never"),
    ("safe.bareRepository", "explicit"),
];
/// Gemini CLI policy that turns every tool off (built-in and MCP), loaded
/// at the admin tier so the person's own policies cannot turn one back on.
const GEMINI_DENY_ALL: &str = "# Written by gitgo runner for one job: no tools.\n\
[[rule]]\n\
toolName = \"*\"\n\
decision = \"deny\"\n\
priority = 999\n\
denyMessage = \"Tools are turned off for GitGo runner jobs.\"\n";
/// Above [`MAX_FILES_BYTES`] plus the prompt and JSON escaping, so a job
/// within the file limits is never refused as an oversized answer.
const MAX_RESPONSE: u64 = 48 << 20;
const MAX_FILES: usize = 500;
const MAX_FILE_BYTES: usize = 4 << 20;
const MAX_FILES_BYTES: usize = 32 << 20;
/// `curl --max-time` for the long poll (the server answers within 25 s).
const POLL_MAX_TIME: u64 = 45;
const CALL_MAX_TIME: u64 = 30;
const MIN_POLL_EVERY: Duration = Duration::from_secs(1);
/// Post output at least this often while there is some.
const STREAM_EVERY: Duration = Duration::from_millis(500);
const STREAM_BYTES: usize = 16 << 10;
/// With no output, check in this often (the server says when a job was cancelled).
const HEARTBEAT_EVERY: Duration = Duration::from_secs(20);
const DEFAULT_JOB_SECS: u64 = 300;
const MAX_JOB_SECS: u64 = 1800;
/// Well past [`MAX_JOB_SECS`] and the sandbox's own limit.
const STALE_JOB_AFTER: Duration = Duration::from_secs(4 * 3600);
/// Gemini CLI appends `-p` to what it reads on stdin.
const GEMINI_PROMPT: &str = "Answer the request above in the reply format it asks for.";
const NO_CLI: &str = "no supported coding CLI was found on PATH: install Claude Code (claude), Codex (codex) \
                      or Gemini CLI (gemini) and sign in to it first";

/// Pair this machine with an organisation, then take its agent jobs.
#[derive(Debug, Args)]
pub(crate) struct RunnerArgs {
    /// Opt in to `sandbox_exec` jobs: the organisation's chat can run allowed
    /// tools on its attachments here, inside an OS sandbox with no network.
    /// Some allowed tools (python3, node, cargo test, pytest) run code from
    /// those attachments. Off by default.
    #[arg(long, env = "GITGO_RUNNER_ALLOW_SANDBOX", value_parser = BoolishValueParser::new())]
    allow_sandbox: bool,
    #[command(subcommand)]
    command: Option<RunnerCommand>,
}

#[derive(Debug, Subcommand)]
enum RunnerCommand {
    /// Pair this machine using the code from the dashboard (Models and keys,
    /// Pair a runner). A code lasts 10 minutes and works once.
    Pair {
        /// The code from the dashboard, such as ABCD-EFGH-JKMN-PQRS.
        code: String,
        /// The GitGo server.
        #[arg(long, env = "GITGO_SERVER", default_value = DEFAULT_SERVER)]
        server: String,
        /// The name shown in the runner list (default: this machine's name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Take jobs until stopped; `gitgo runner` on its own does the same.
    Run {
        /// Opt in to `sandbox_exec` jobs: the organisation's chat can run allowed
        /// tools on its attachments here, inside an OS sandbox with no network.
        /// Some allowed tools (python3, node, cargo test, pytest) run code from
        /// those attachments. Off by default.
        #[arg(long, env = "GITGO_RUNNER_ALLOW_SANDBOX", value_parser = BoolishValueParser::new())]
        allow_sandbox: bool,
    },
}

/// `gitgo runner …`: 0 on success, 2 with one line on stderr otherwise.
pub(crate) fn run(args: &RunnerArgs) -> ExitCode {
    let result = match &args.command {
        Some(RunnerCommand::Pair { code, server, name }) => pair(code, server, name.as_deref()),
        Some(RunnerCommand::Run { allow_sandbox }) => serve(args.allow_sandbox || *allow_sandbox),
        None => serve(args.allow_sandbox),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("gitgo: {err}");
            ExitCode::from(2)
        }
    }
}

// ---- pairing ------------------------------------------------------------------

/// An installed CLI, as the server stores it.
#[derive(Debug, Clone, Serialize)]
struct Cli {
    name: String,
    version: String,
}

fn pair(code: &str, server: &str, name: Option<&str>) -> Result<(), String> {
    let server = server_url(server)?;
    let clis = detect();
    if clis.is_empty() {
        return Err(NO_CLI.to_owned());
    }
    let host = hostname();
    let name = clean(
        name.unwrap_or_else(|| host.split('.').next().unwrap_or(&host)),
        100,
    );
    let os = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    let body =
        json!({ "code": clean(code, 64), "name": name, "host": host, "os": os, "clis": clis });
    let http = Http {
        server: &server,
        token: None,
    };
    let reply = http
        .call("POST", "/v1/runner/claim", Some(&body), CALL_MAX_TIME)
        .map_err(|e| format!("cannot reach {server}: {e}"))?;
    match reply.status {
        200 => {}
        400 if reply.error_code() == "pairing_invalid" => {
            return Err("the code is not valid: a code lasts 10 minutes and works once; make a new one on the dashboard"
                .to_owned());
        }
        429 => {
            return Err(
                "the server is refusing pairing attempts for now; try again in a minute".to_owned(),
            );
        }
        status => {
            return Err(format!(
                "the server answered {status} ({})",
                reply.error_code()
            ));
        }
    }
    let answer = reply.json();
    let runner_id = answer["runner_id"].as_str().filter(|id| is_uuid(id));
    let token = answer["token"].as_str().filter(|t| is_token(t));
    let (Some(runner_id), Some(token)) = (runner_id, token) else {
        return Err("the server's answer has no runner id and token".to_owned());
    };
    let place = store(&server, runner_id, token)?;
    println!(
        "Paired this machine as runner {name} ({runner_id}) with {}. The token is stored in {place}.",
        names(&clis)
    );
    println!("Run `gitgo runner` to start taking jobs.");
    Ok(())
}

/// The supported CLIs on PATH, each answering `--version` within 5 s.
fn detect() -> Vec<Cli> {
    CLIS.iter()
        .filter_map(|name| {
            let out = capture(name, &["--version"], VERSION_TIMEOUT)?;
            let line = out
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or_default();
            Some(Cli {
                name: (*name).to_owned(),
                version: clean(line, 64),
            })
        })
        .collect()
}

fn names(clis: &[Cli]) -> String {
    clis.iter()
        .map(|c| {
            if c.version.is_empty() {
                c.name.clone()
            } else {
                format!("{} {}", c.name, c.version)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn hostname() -> String {
    let name = capture("hostname", &[], VERSION_TIMEOUT)
        .map(|out| out.trim().to_owned())
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_default();
    let name = clean(&name, 100);
    if name.is_empty() {
        "unknown".to_owned()
    } else {
        name
    }
}

/// The program to start for a CLI name. On Windows `Command::new` finds only
/// `.exe` files, and npm installs Codex and Gemini CLI as `.cmd` shims, so
/// look those up on PATH too.
#[cfg(windows)]
fn program_path(name: &str) -> OsString {
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path).filter(|d| d.is_absolute()) {
            for ext in ["exe", "cmd", "bat"] {
                let candidate = dir.join(format!("{name}.{ext}"));
                if candidate.is_file() {
                    return candidate.into_os_string();
                }
            }
        }
    }
    OsString::from(name)
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
}

#[cfg(all(not(windows), not(unix)))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

#[cfg(not(windows))]
fn program_path(name: &str) -> OsString {
    program_path_in(name, std::env::var_os("PATH").as_deref())
}

#[cfg(not(windows))]
fn program_path_in(name: &str, path_env: Option<&std::ffi::OsStr>) -> OsString {
    if Path::new(name).is_absolute() {
        return OsString::from(name);
    }
    if let Some(path) = path_env {
        for dir in std::env::split_paths(path).filter(|d| d.is_absolute()) {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return candidate.into_os_string();
            }
        }
    }
    for dir in ["/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join(name);
        if is_executable_file(&candidate) {
            return candidate.into_os_string();
        }
    }
    OsString::from(name)
}

/// Trimmed, without control characters, at most `max` characters.
fn clean(s: &str, max: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// The environment a CLI runs with: the basics it needs to find itself, its
/// login and a temporary directory; nothing else of this process.
fn child_env(program: &str) -> Vec<(&'static str, OsString)> {
    let mut keep: Vec<&'static str> = vec![
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "XDG_CONFIG_HOME",
    ];
    match program {
        "claude" => keep.push("CLAUDE_CONFIG_DIR"),
        "codex" => keep.push("CODEX_HOME"),
        _ => {}
    }
    if cfg!(windows) {
        keep.extend([
            "SYSTEMROOT",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "PATHEXT",
            "TEMP",
            "TMP",
            "COMSPEC",
        ]);
    }
    keep.into_iter()
        .filter_map(|k| {
            let v = std::env::var_os(k)?;
            if k == "PATH" {
                absolute_entries(&v).map(|v| (k, v))
            } else {
                Some((k, v))
            }
        })
        .collect()
}

/// `PATH` without its empty and relative entries: those name the working
/// directory, which holds the job's files, when a program is looked up.
fn absolute_entries(path: &std::ffi::OsStr) -> Option<OsString> {
    std::env::join_paths(std::env::split_paths(path).filter(|p| p.is_absolute())).ok()
}

/// The environment a job's CLI runs with, and nothing else (no `GIT_*`
/// variable of this process): [`child_env`], `tmp` as `TMPDIR`, `TEMP` and
/// `TMP`, and git kept to the job directory `dir`:
///
/// * [`GIT_SETTINGS`] as `GIT_CONFIG_COUNT` pairs (set here, never added to
///   one this process has).
/// * No system or global git config (`GIT_CONFIG_NOSYSTEM`,
///   `GIT_CONFIG_GLOBAL=/dev/null`), so nothing in them (an include, a
///   relative `XDG_CONFIG_HOME`) can bring in a file of the job. The CLI
///   makes no commits, so it needs no git identity.
/// * No search for a repository above `dir` (`GIT_CEILING_DIRECTORIES` is
///   its parent, which holds only the runner's files), no prompts, no lazy
///   fetches, no Git LFS download filter and no replace refs.
fn job_env(program: &str, dir: &Path, tmp: &Path) -> io::Result<Vec<(OsString, OsString)>> {
    const TEMP_VARS: [&str; 3] = ["TMPDIR", "TEMP", "TMP"];
    let mut env: Vec<(OsString, OsString)> = child_env(program)
        .into_iter()
        .filter(|(k, _)| !TEMP_VARS.contains(k))
        .map(|(k, v)| (k.into(), v))
        .collect();
    env.extend(TEMP_VARS.map(|k| (k.into(), tmp.into())));
    let ceiling = std::env::join_paths([dir.parent().unwrap_or(dir)]).map_err(io::Error::other)?;
    env.extend([
        ("GIT_CEILING_DIRECTORIES".into(), ceiling),
        ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
        ("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
        ("GIT_NO_LAZY_FETCH".into(), "1".into()),
        ("GIT_LFS_SKIP_SMUDGE".into(), "1".into()),
        ("GIT_NO_REPLACE_OBJECTS".into(), "1".into()),
        (
            "GIT_CONFIG_COUNT".into(),
            GIT_SETTINGS.len().to_string().into(),
        ),
    ]);
    for (i, (key, value)) in GIT_SETTINGS.iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{i}").into(), (*key).into()));
        env.push((format!("GIT_CONFIG_VALUE_{i}").into(), (*value).into()));
    }
    Ok(env)
}

/// Run `program args` with [`child_env`]; its stdout when it exits 0 within
/// `timeout`.
fn capture(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(program_path(program))
        .args(args)
        .env_clear()
        .envs(child_env(program))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _gone = tx.send(read_capped(stdout, 4096));
    });
    let status = wait_until(&mut child, Instant::now() + timeout).ok()?;
    let out = rx.recv_timeout(Duration::from_secs(1)).ok()?;
    status
        .success()
        .then(|| String::from_utf8_lossy(&out).into_owned())
}

/// Wait for `child` until `deadline`; kill it then. `Err` when it was killed.
fn wait_until(child: &mut Child, deadline: Instant) -> Result<ExitStatus, ()> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            _ => {
                let _killed = child.kill();
                let _reaped = child.wait();
                return Err(());
            }
        }
    }
}

/// At most `cap + 1` bytes of `reader` (one more than `cap` says it was cut).
/// [`read_capped`] on a thread of its own, into a buffer the caller can take
/// at any time; the channel says when the reader reached the end.
fn read_shared(
    reader: Option<impl Read + Send + 'static>,
    cap: u64,
) -> (Arc<Mutex<Vec<u8>>>, mpsc::Receiver<()>) {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done_rx) = mpsc::channel();
    let shared = Arc::clone(&buf);
    let keep = usize::try_from(cap.saturating_add(1)).unwrap_or(usize::MAX);
    thread::spawn(move || {
        if let Some(mut reader) = reader {
            let mut chunk = [0_u8; 8192];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut out = shared.lock().unwrap_or_else(PoisonError::into_inner);
                        let room = keep.saturating_sub(out.len());
                        out.extend_from_slice(&chunk[..n.min(room)]);
                        if out.len() >= keep {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
        let _gone = done_tx.send(());
    });
    (buf, done_rx)
}

fn take_shared(buf: &Mutex<Vec<u8>>) -> Vec<u8> {
    std::mem::take(&mut *buf.lock().unwrap_or_else(PoisonError::into_inner))
}

fn read_capped(reader: impl Read, cap: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let _partial = reader.take(cap.saturating_add(1)).read_to_end(&mut out);
    out
}

// ---- stored credentials ------------------------------------------------------------

/// `~/.config/gitgo/runner.json`. On macOS the token is in the keychain and
/// not in the file.
#[derive(Serialize, Deserialize)]
struct Stored {
    server: String,
    runner_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stored")
            .field("server", &self.server)
            .field("runner_id", &self.runner_id)
            .field("token", &self.token.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

struct Creds {
    server: String,
    runner_id: String,
    token: String,
}

fn home() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "cannot find the home directory (HOME is not set)".to_owned())
}

fn config_path() -> Result<PathBuf, String> {
    Ok(home()?.join(".config").join("gitgo").join("runner.json"))
}

/// Store the token; where it went, for the message.
fn store(server: &str, runner_id: &str, token: &str) -> Result<String, String> {
    let path = config_path()?;
    let previous = read_stored(&path).ok().map(|s| s.runner_id);
    let mut stored = Stored {
        server: server.to_owned(),
        runner_id: runner_id.to_owned(),
        token: None,
    };
    let place = if cfg!(target_os = "macos") {
        keychain_store(runner_id, token, previous.as_deref())?;
        "the macOS keychain".to_owned()
    } else {
        stored.token = Some(token.to_owned());
        path.display().to_string()
    };
    write_stored(&path, &stored).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(place)
}

fn load_credentials() -> Result<Creds, String> {
    let path = config_path()?;
    let stored = read_stored(&path)?;
    let server = server_url(&stored.server)?;
    if !is_uuid(&stored.runner_id) {
        return Err(format!(
            "{} names no valid runner; pair again",
            path.display()
        ));
    }
    let token = match stored.token {
        Some(token) => token,
        None if cfg!(target_os = "macos") => keychain_load(&stored.runner_id)?,
        None => {
            return Err(format!(
                "{} holds no runner token; pair again",
                path.display()
            ));
        }
    };
    if !is_token(&token) {
        return Err("the stored runner token is not valid; pair again".to_owned());
    }
    Ok(Creds {
        server,
        runner_id: stored.runner_id,
        token,
    })
}

fn read_stored(path: &Path) -> Result<Stored, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = crate::cli_common::open_nofollow_nonblock_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            "this machine is not paired yet: run `gitgo runner pair <code>` with a code from the dashboard".to_owned()
        } else {
            format!("cannot read {}: {e}", path.display())
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let Some(uid) = crate::cli_common::current_uid()
            && meta.uid() != uid
        {
            return Err(format!(
                "{} is not owned by the current user; pair again",
                path.display()
            ));
        }
    }
    if group_or_other_readable(&meta) {
        return Err(format!(
            "{} can be read by other users; run `chmod 600 {}` or pair again",
            path.display(),
            path.display()
        ));
    }
    let bytes = read_capped(file, 64 << 10);
    serde_json::from_slice(&bytes).map_err(|e| format!("{} is not valid: {e}", path.display()))
}

#[cfg(unix)]
fn group_or_other_readable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    meta.permissions().mode() & 0o077 != 0
}

#[cfg(not(unix))]
fn group_or_other_readable(_meta: &fs::Metadata) -> bool {
    false
}

fn write_stored(path: &Path, stored: &Stored) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        private_dir_all(dir)?;
    }
    let mut json = serde_json::to_vec_pretty(stored).map_err(io::Error::other)?;
    json.push(b'\n');
    write_private(path, &json)
}

/// Replace `path` with a file holding `bytes`, readable by this user only.
///
/// The bytes go to a fresh name next to `path` first (`create_new` never
/// follows a link) and are synced, then that file is renamed over `path`.
/// A crash or a full disk leaves the old file whole, and a rename swaps out
/// a symlink at `path` itself, so whatever a planted link points at is never
/// truncated or chmodded.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other(format!("{} has no file name", path.display())))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.{nanos}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let mut file = create_private(&tmp)?;
    let placed = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(&tmp, path)
        });
    if let Err(e) = placed {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sync_parent(path);
    Ok(())
}

/// Sync the directory that holds `path`, so the rename itself survives a
/// power loss. Best effort: the rename already happened, and the old or the
/// new content is whole either way.
#[cfg(unix)]
fn sync_parent(path: &Path) {
    if let Some(dir) = path.parent()
        && let Ok(d) = File::open(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })
    {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) {}

/// A new file at `path`, mode 0600; fails if the name exists.
#[cfg(unix)]
fn create_private(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(not(unix))]
fn create_private(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn private_dir_all(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn private_dir_all(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

/// One new directory only this user can enter; fails if the name exists.
#[cfg(unix)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir(dir)
}

/// Make an existing directory of this user's private (0700).
#[cfg(unix)]
fn make_private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn make_private(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
const SECURITY_BIN: &str = "/usr/bin/security";
#[cfg(not(target_os = "macos"))]
const SECURITY_BIN: &str = "security";

/// Store the token in the login keychain under `gitgo-runner` / `account`.
/// The token goes to `security` on stdin (`security -i`), not on its command
/// line, and is read back to check it landed.
fn keychain_store(account: &str, token: &str, previous: Option<&str>) -> Result<(), String> {
    if !is_uuid(account) || !is_token(token) {
        return Err("refused to store an invalid runner id or token".to_owned());
    }
    if let Some(old) = previous.filter(|old| *old != account && is_uuid(old)) {
        let _gone = Command::new(SECURITY_BIN)
            .args(["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", old])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let mut child = Command::new(SECURITY_BIN)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run `security` to reach the keychain: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let line =
            format!("add-generic-password -U -s {KEYCHAIN_SERVICE} -a {account} -w {token}\n");
        let _written = stdin.write_all(line.as_bytes());
    }
    let _done = wait_until(&mut child, Instant::now() + Duration::from_secs(30));
    match keychain_load(account) {
        Ok(stored) if stored == token => Ok(()),
        _ => Err("could not store the runner token in the macOS keychain".to_owned()),
    }
}

fn keychain_load(account: &str) -> Result<String, String> {
    let out = Command::new(SECURITY_BIN)
        .args([
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            account,
            "-w",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run `security` to reach the keychain: {e}"))?;
    if !out.status.success() {
        return Err("no runner token is in the macOS keychain; pair again".to_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn is_token(s: &str) -> bool {
    s.len() <= 128
        && s.strip_prefix("grt_").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// `https://…` with no trailing slash; plain `http` only for this machine:
/// exactly `localhost`, `127.0.0.1` or `[::1]`, with an optional port.
/// No `@` (user info), `\`, `?` or `#` anywhere: with none of them, curl
/// reads the same host as this check and dials it (with them,
/// `http://127.0.0.1:80@evil.example` dials evil.example).
fn server_url(raw: &str) -> Result<String, String> {
    let url = raw.trim().trim_end_matches('/');
    let refused = || {
        let redacted = crate::cli_common::redact_invalid_url(url);
        let safe = crate::render::clean(&redacted);
        format!(
            "the server must be an https:// URL (or http://localhost for development), not {safe:?}"
        )
    };
    if url.len() > 200
        || url.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '"' | '@' | '\\' | '?' | '#')
        })
    {
        return Err(refused());
    }
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        (None, None) => return Err(refused()),
    };
    let authority = rest.split('/').next().unwrap_or_default();
    // An IPv6 host is in brackets and has colons of its own.
    let split = if authority.starts_with('[') {
        authority.find(']').map(|end| authority.split_at(end + 1))
    } else {
        Some(authority.split_at(authority.find(':').unwrap_or(authority.len())))
    };
    let Some((host, port)) = split else {
        return Err(refused());
    };
    let port_fine = port.is_empty()
        || port.strip_prefix(':').is_some_and(|p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
        });
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    if host.is_empty() || !port_fine || !(https || local) {
        return Err(refused());
    }
    Ok(url.to_owned())
}

// ---- HTTP through curl --------------------------------------------------------------

#[derive(Debug)]
struct Reply {
    status: u16,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn error_code(&self) -> String {
        // Server text: no control characters reach the terminal.
        clean(
            self.json()["error"].as_str().unwrap_or("no error code"),
            120,
        )
    }
}

struct Http<'a> {
    server: &'a str,
    token: Option<&'a str>,
}

impl Http<'_> {
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        max_time: u64,
    ) -> Result<Reply, String> {
        let mut config = String::new();
        config_line(&mut config, "url", &format!("{}{path}", self.server));
        config_line(&mut config, "request", method);
        config_line(
            &mut config,
            "proto",
            if self.server.starts_with("https://") {
                "=https"
            } else {
                "=http,https"
            },
        );
        config_line(&mut config, "max-time", &max_time.to_string());
        config_line(&mut config, "connect-timeout", "10");
        config_line(
            &mut config,
            "user-agent",
            concat!("gitgo-runner/", env!("CARGO_PKG_VERSION")),
        );
        config_line(&mut config, "header", "Accept: application/json");
        if let Some(token) = self.token {
            config_line(
                &mut config,
                "header",
                &format!("Authorization: Bearer {token}"),
            );
        }
        if let Some(body) = body {
            config_line(&mut config, "header", "Content-Type: application/json");
            config_line(&mut config, "data-binary", &body.to_string());
        }
        config_line(&mut config, "write-out", "\n%{http_code}");
        curl(&config)
    }
}

/// `key = "value"` for a curl config file, escaped as curl reads it.
fn config_line(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str(" = \"");
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push_str("\"\n");
}

/// Variables curl reads that would send the runner token through another
/// host (a proxy) or trust another certificate authority for the server.
const CURL_UNSET: [&str; 11] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_HOME",
    "SSLKEYLOGFILE",
];

/// `curl -q --globoff --silent --show-error --max-redirs 0 --config -`
/// (`-q` first: no `.curlrc`), without [`CURL_UNSET`].
fn curl_command() -> Command {
    let mut command = Command::new("curl");
    command
        .args([
            "-q",
            "--globoff",
            "--silent",
            "--show-error",
            "--max-redirs",
            "0",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for name in CURL_UNSET {
        command.env_remove(name);
    }
    command
}

/// Run [`curl_command`] with `config` on stdin.
fn curl(config: &str) -> Result<Reply, String> {
    let mut child = curl_command()
        .spawn()
        .map_err(|e| format!("cannot run curl, which the runner uses to reach the server: {e}"))?;
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (out, err) = thread::scope(|s| {
        s.spawn(move || {
            if let Some(mut stdin) = stdin {
                let _written = stdin.write_all(config.as_bytes());
            }
        });
        let err = s.spawn(move || stderr.map(|e| read_capped(e, 2048)).unwrap_or_default());
        let out = stdout
            .map(|o| read_capped(o, MAX_RESPONSE))
            .unwrap_or_default();
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_RESPONSE {
            let _killed = child.kill();
        }
        (out, err.join().unwrap_or_default())
    });
    let exit_status = child.wait();
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_RESPONSE {
        return Err("the server's answer is too large".to_owned());
    }
    if !exit_status
        .as_ref()
        .is_ok_and(std::process::ExitStatus::success)
    {
        let err = clean(&String::from_utf8_lossy(&err), 300);
        return Err(if !err.is_empty() {
            err
        } else if let Ok(st) = exit_status {
            format!("curl exited with {st}")
        } else {
            "curl failed".to_owned()
        });
    }
    let (body, code) = match out.iter().rposition(|&b| b == b'\n') {
        Some(i) => (&out[..i], &out[i + 1..]),
        None => (&out[..0], &out[..]),
    };
    let status: u16 = std::str::from_utf8(code)
        .ok()
        .and_then(|c| c.trim().parse().ok())
        .unwrap_or(0);
    if status == 0 {
        let err = clean(&String::from_utf8_lossy(&err), 300);
        return Err(if err.is_empty() {
            "no answer".to_owned()
        } else {
            err
        });
    }
    Ok(Reply {
        status,
        body: body.to_vec(),
    })
}

// ---- taking jobs ----------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Job {
    id: String,
    cli: String,
    #[serde(default)]
    model: Option<String>,
    prompt: String,
    #[serde(default)]
    files: Vec<JobFile>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct JobFile {
    path: String,
    content: String,
}

const SANDBOX_EXEC_CLI: &str = "sandbox_exec";

/// Bare programs allowed inside local `sandbox_exec` jobs (the same list the server checks).
const SANDBOX_ALLOWED_PROGRAMS: &[&str] = &[
    "jq",
    "rg",
    "grep",
    "wc",
    "head",
    "tail",
    "diff",
    "sort",
    "uniq",
    "file",
    "sha256sum",
    "python3",
    "node",
    "ruff",
    "eslint",
    "tsc",
    "pytest",
    "cargo",
    "go",
];

/// Poll path for `/v1/runner/jobs/next`: advertises `?sandbox=true` ONLY when
/// the operator explicitly opted in (`--allow-sandbox` or
/// `GITGO_RUNNER_ALLOW_SANDBOX=1`) AND a mandatory OS sandbox is present.
fn sandbox_poll_path(allow_sandbox: bool, os_sandbox_available: bool) -> &'static str {
    if allow_sandbox && os_sandbox_available {
        "/v1/runner/jobs/next?sandbox=true"
    } else {
        "/v1/runner/jobs/next"
    }
}

fn serve(allow_sandbox: bool) -> Result<(), String> {
    let creds = load_credentials()?;
    let clis = detect();
    if clis.is_empty() {
        return Err(NO_CLI.to_owned());
    }
    let http = Http {
        server: &creds.server,
        token: Some(&creds.token),
    };
    sweep_stale_jobs();
    let sandbox_available = has_os_sandbox();
    let sandbox_enabled = allow_sandbox && sandbox_available;
    let sandbox_status = if sandbox_enabled {
        "local OS sandbox enabled via --allow-sandbox"
    } else if allow_sandbox {
        "local OS sandbox requested via --allow-sandbox, but no OS sandbox is available; refusing sandbox_exec jobs"
    } else {
        "local sandbox disabled (pass --allow-sandbox or set GITGO_RUNNER_ALLOW_SANDBOX=1 to opt in)"
    };
    eprintln!(
        "gitgo: runner {} is taking jobs from {} with {} ({sandbox_status}). Stop it with Ctrl-C.",
        creds.runner_id,
        creds.server,
        names(&clis),
    );
    let next_path = sandbox_poll_path(allow_sandbox, sandbox_available);
    let mut backoff = 0;
    loop {
        let polled = Instant::now();
        match http.call("GET", next_path, None, POLL_MAX_TIME) {
            Ok(reply) if reply.status == 200 => {
                backoff = 0;
                take(&http, &clis, &reply, sandbox_enabled);
                pace(polled);
            }
            Ok(reply) if reply.status == 204 => {
                backoff = 0;
                pace(polled);
            }
            Ok(reply) if reply.status == 401 => {
                return Err(
                    "this runner was removed or its token is no longer valid; pair it again with `gitgo runner pair <code>`"
                        .to_owned(),
                );
            }
            Ok(reply) => {
                backoff = next_backoff(backoff);
                eprintln!(
                    "gitgo: the server answered {} ({}); trying again in {backoff} s",
                    reply.status,
                    reply.error_code()
                );
                thread::sleep(Duration::from_secs(backoff));
            }
            Err(err) => {
                backoff = next_backoff(backoff);
                eprintln!(
                    "gitgo: cannot reach {}: {err}; trying again in {backoff} s",
                    creds.server
                );
                thread::sleep(Duration::from_secs(backoff));
            }
        }
    }
}

/// At least [`MIN_POLL_EVERY`] between polls, so a server that answers at
/// once (or hands out jobs this runner skips) never gets a tight loop.
fn pace(polled: Instant) {
    if let Some(rest) = MIN_POLL_EVERY.checked_sub(polled.elapsed()) {
        thread::sleep(rest);
    }
}

fn next_backoff(secs: u64) -> u64 {
    (secs * 2).clamp(2, 60)
}

/// Run one job the server handed out and post its answer.
fn take(http: &Http<'_>, clis: &[Cli], reply: &Reply, allow_sandbox: bool) {
    let job: Job = match serde_json::from_slice(&reply.body) {
        Ok(job) => job,
        Err(err) => {
            eprintln!(
                "gitgo: skipped a job in a shape this version does not read: {}",
                clean(&err.to_string(), 200)
            );
            if let Some(id) = reply.json()["id"].as_str().filter(|id| is_uuid(id)) {
                let error = "the runner could not read the job; update gitgo";
                post_result(http, id, &Outcome::failed("", error));
            }
            return;
        }
    };
    if !is_uuid(&job.id) {
        eprintln!("gitgo: skipped a job with an invalid id");
        return;
    }
    let started = Instant::now();
    let outcome = run_job(http, clis, &job, allow_sandbox);
    match &outcome {
        Outcome::Cancelled => eprintln!("gitgo: job {} was cancelled", job.id),
        Outcome::Done { ok, cli, error, .. } => {
            post_result(http, &job.id, &outcome);
            let secs = started.elapsed().as_secs();
            if *ok {
                eprintln!("gitgo: job {} answered by {cli} in {secs} s", job.id);
            } else {
                eprintln!(
                    "gitgo: job {} failed after {secs} s: {}",
                    job.id,
                    clean(error.as_deref().unwrap_or_default(), 500)
                );
            }
        }
    }
}

enum Outcome {
    Done {
        ok: bool,
        text: String,
        error: Option<String>,
        cli: String,
    },
    /// The server ended the job (cancelled, runner removed, deadline passed).
    Cancelled,
}

impl Outcome {
    fn failed(cli: &str, error: &str) -> Self {
        Self::Done {
            ok: false,
            text: String::new(),
            error: Some(error.to_owned()),
            cli: cli.to_owned(),
        }
    }
}

fn post_result(http: &Http<'_>, id: &str, outcome: &Outcome) {
    let Outcome::Done {
        ok,
        text,
        error,
        cli,
    } = outcome
    else {
        return;
    };
    let cli = (!cli.is_empty()).then_some(cli.as_str());
    let body = json!({ "ok": ok, "text": text, "error": error, "cli": cli });
    let path = format!("/v1/runner/jobs/{id}/result");
    for attempt in 0..3_u32 {
        match http.call("POST", &path, Some(&body), CALL_MAX_TIME) {
            Ok(reply) if reply.status < 300 => return,
            Ok(reply) if reply.status < 500 => {
                eprintln!(
                    "gitgo: the server refused the answer to job {id}: {} ({})",
                    reply.status,
                    reply.error_code()
                );
                return;
            }
            Ok(reply) => eprintln!(
                "gitgo: the server answered {} to the answer of job {id}",
                reply.status
            ),
            Err(err) => eprintln!("gitgo: cannot send the answer to job {id}: {err}"),
        }
        thread::sleep(Duration::from_secs(2 << attempt));
    }
}

/// The CLI to run: the one the job asks for when installed, else the best
/// installed one (jobs any runner may take ask for `any`).
fn pick_cli<'a>(wanted: &str, clis: &'a [Cli]) -> Option<&'a str> {
    clis.iter()
        .find(|c| c.name == wanted)
        .or_else(|| clis.first())
        .map(|c| c.name.as_str())
}

/// A model name safe to pass as an argument.
fn valid_model(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 100
        && !model.starts_with('-')
        && model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/@-[]".contains(c))
}

/// Program and arguments that run `cli` once, non-interactively, with the
/// prompt on stdin, as a plain model: no tools, no MCP servers, and none of
/// the person's or the project's settings or hooks where the CLI can skip
/// them. Never a permission bypass. A CLI too old for one of these flags
/// refuses to start, so the job fails instead of running with tools.
///
/// * Claude Code: `--tools ""` (no built-in tools), `--strict-mcp-config`
///   with no `--mcp-config` (no MCP servers), `--setting-sources ""` (no
///   user, project or local settings, so none of their hooks, permissions or
///   plugins), `--no-session-persistence` (the prompt is not saved to disk).
/// * Codex: `--sandbox read-only` with approvals `never`, the shell tool
///   off, code mode, apps, plugins, hooks, browser and computer use off, no
///   web search, `--ignore-user-config` (no `config.toml`, so none of its
///   MCP servers; the login still works), `--ignore-rules`, `--ephemeral`.
///   Left on: `view_image`, which can show the model an image file this
///   user can read, and sub-agents, which run under the same limits.
/// * Gemini CLI: `policy` (a deny-all rule for every tool, built-in or MCP,
///   at the admin tier), `-e none` (no extensions), no allowed MCP server,
///   default approval mode (nothing is approved without a person; headless,
///   that means refused), `--skip-trust` (headless runs need a trusted
///   folder; the job folder holds only the job's files). Left on: the
///   person's own `settings.json`, including its hooks, which Gemini CLI has
///   no flag to skip; an admin policy in the system policy folder replaces
///   the deny-all rule.
fn cli_command(cli: &str, model: Option<&str>, policy: &Path) -> (&'static str, Vec<String>) {
    let model = model.filter(|m| valid_model(m));
    let mut args: Vec<String> = Vec::new();
    let with_model = |args: &mut Vec<String>| {
        if let Some(m) = model {
            args.extend(["--model".to_owned(), m.to_owned()]);
        }
    };
    let program = match cli {
        "codex" => {
            args.extend(
                [
                    "exec",
                    "--sandbox",
                    "read-only",
                    "--skip-git-repo-check",
                    "--ephemeral",
                    "--ignore-user-config",
                    "--ignore-rules",
                    "--disable",
                    "shell_tool",
                    "-c",
                    "approval_policy=never",
                    "-c",
                    "web_search=disabled",
                    "-c",
                    "features.code_mode_host=false",
                    "-c",
                    "features.apps=false",
                    "-c",
                    "features.plugins=false",
                    "-c",
                    "features.hooks=false",
                    "-c",
                    "features.browser_use=false",
                    "-c",
                    "features.computer_use=false",
                ]
                .map(String::from),
            );
            with_model(&mut args);
            args.push("-".to_owned());
            "codex"
        }
        "gemini" => {
            args.extend(["-p".to_owned(), GEMINI_PROMPT.to_owned()]);
            with_model(&mut args);
            args.extend(
                [
                    "--skip-trust",
                    "--approval-mode",
                    "default",
                    "--admin-policy",
                ]
                .map(String::from),
            );
            args.push(policy.display().to_string());
            args.extend(["-e", "none", "--allowed-mcp-server-names", "none"].map(String::from));
            "gemini"
        }
        _ => {
            args.extend(["-p", "--output-format", "text"].map(String::from));
            with_model(&mut args);
            args.extend(
                [
                    "--tools",
                    "",
                    "--strict-mcp-config",
                    "--setting-sources",
                    "",
                    "--no-session-persistence",
                ]
                .map(String::from),
            );
            "claude"
        }
    };
    (program, args)
}

fn run_job(http: &Http<'_>, clis: &[Cli], job: &Job, allow_sandbox: bool) -> Outcome {
    if job.cli == SANDBOX_EXEC_CLI {
        if !allow_sandbox {
            return Outcome::failed(
                SANDBOX_EXEC_CLI,
                "local sandbox execution is disabled on this runner (start with --allow-sandbox or GITGO_RUNNER_ALLOW_SANDBOX=1 to opt in)",
            );
        }
        return run_sandbox_job(http, job);
    }
    let Some(cli) = pick_cli(&job.cli, clis) else {
        return Outcome::failed("", "this runner has no supported coding CLI");
    };
    let secs = job
        .timeout_secs
        .unwrap_or(DEFAULT_JOB_SECS)
        .min(MAX_JOB_SECS);
    if secs == 0 {
        return Outcome::failed(cli, "the job's deadline passed before it started");
    }
    let dir = match JobDir::create() {
        Ok(dir) => dir,
        Err(err) => {
            return Outcome::failed(cli, &format!("cannot make a working directory: {err}"));
        }
    };
    if let Err(err) = dir.write_files(&job.files) {
        return Outcome::failed(cli, &err);
    }
    let policy = dir.gemini_policy();
    if cli == "gemini"
        && let Err(err) = write_private(&policy, GEMINI_DENY_ALL.as_bytes())
    {
        return Outcome::failed(cli, &format!("cannot write the Gemini CLI policy: {err}"));
    }
    let (program, args) = cli_command(cli, job.model.as_deref(), &policy);
    let events = format!("/v1/runner/jobs/{}/events", job.id);
    let mut streaming = true;
    let mut send = |text: &str| -> Flow {
        let body = json!({ "text": if streaming { text } else { "" } });
        match http.call("POST", &events, Some(&body), CALL_MAX_TIME) {
            // The job ended on the server, or the runner was removed.
            Ok(reply) if matches!(reply.status, 401 | 404 | 409) => Flow::Stop,
            Ok(reply) if reply.status == 413 => {
                streaming = false;
                Flow::Go
            }
            _ => Flow::Go,
        }
    };
    let (files, tmp) = (dir.files(), dir.tmp());
    let proc = Proc {
        program,
        args: &args,
        dir: &files,
        tmp: &tmp,
        stdin: &job.prompt,
        timeout: Duration::from_secs(secs),
    };
    let ran = run_process(&proc, &mut send);
    let job_paths = [
        dir.root().to_path_buf(),
        fs::canonicalize(dir.root()).unwrap_or_default(),
    ];
    drop(dir);
    let stderr = scrub_stderr(&ran.stderr, &job_paths, home().ok().as_deref());
    let with_stderr = |what: String| {
        if stderr.is_empty() {
            what
        } else {
            format!("{what}: {stderr}")
        }
    };
    let (ok, error) = match ran.end {
        End::Stopped => return Outcome::Cancelled,
        End::Exited(status) if status.success() => (true, None),
        End::Exited(status) => (
            false,
            Some(with_stderr(format!("{cli} exited with {status}"))),
        ),
        End::TimedOut => (
            false,
            Some(with_stderr(format!("{cli} did not finish within {secs} s"))),
        ),
        End::TooMuch => (
            false,
            Some(format!("{cli} wrote more than 1 MiB of output")),
        ),
        End::Failed(err) => (false, Some(format!("cannot run {program}: {err}"))),
    };
    Outcome::Done {
        ok,
        text: ran.stdout,
        error,
        cli: cli.to_owned(),
    }
}

// ---- isolated local sandbox execution -----------------------------------------------

#[derive(Debug, Deserialize)]
struct SandboxSeal {
    blake3: String,
}

#[derive(Debug, Deserialize)]
struct SandboxMount {
    mount_path: String,
    seal: SandboxSeal,
}

#[derive(Debug, Deserialize)]
struct SandboxLimits {
    timeout_secs: u64,
    #[serde(default = "default_max_memory_mb")]
    max_memory_mb: u32,
    #[serde(default = "default_max_cpu_ms")]
    max_cpu_ms: u64,
    #[serde(default = "default_max_pids")]
    max_pids: u32,
    #[serde(default = "default_scratch_bytes")]
    scratch_bytes: usize,
    #[serde(default = "default_stdout_cap")]
    max_stdout_bytes: usize,
    #[serde(default = "default_stderr_cap")]
    max_stderr_bytes: usize,
    #[serde(default)]
    network_enabled: bool,
    #[serde(default)]
    read_only_inputs: bool,
}

const fn default_max_memory_mb() -> u32 {
    256
}

const fn default_max_cpu_ms() -> u64 {
    10_000
}

const fn default_max_pids() -> u32 {
    32
}

const fn default_scratch_bytes() -> usize {
    16 * 1024 * 1024
}

const fn default_stdout_cap() -> usize {
    64 * 1024
}

const fn default_stderr_cap() -> usize {
    32 * 1024
}

fn default_workdir() -> String {
    "/workspace/input".to_owned()
}

fn default_scratch_dir() -> String {
    "/workspace/out".to_owned()
}

/// Dispatch mode carried on the wire by a sandbox execution specification.
/// Defaults to [`Self::Auto`] so runners fail closed on interpreters/build tools
/// if approval metadata is omitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SandboxExecutionMode {
    #[default]
    Auto,
    Confirmed,
}

#[derive(Debug, Deserialize)]
struct SandboxSpec {
    program: String,
    args: Vec<String>,
    #[serde(default = "default_workdir")]
    workdir: String,
    #[serde(default = "default_scratch_dir")]
    scratch_dir: String,
    mounts: Vec<SandboxMount>,
    limits: SandboxLimits,
    #[serde(default)]
    execution_mode: SandboxExecutionMode,
    #[serde(default)]
    approved_by_user: bool,
    /// Unkeyed deterministic BLAKE3 integrity digest over program, args, workdir,
    /// `scratch_dir`, mounts, and limits (NOT a cryptographic signature).
    spec_digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SandboxResult {
    exit_code: i32,
    timed_out: bool,
    stdout: String,
    stderr: String,
    duration_ms: u64,
    inputs_verified: bool,
    backend: String,
}

const SANDBOX_AUTO_SAFE_PROGRAMS: &[&str] = &[
    "jq",
    "rg",
    "grep",
    "wc",
    "head",
    "tail",
    "diff",
    "sort",
    "uniq",
    "file",
    "sha256sum",
];

fn sandbox_contains_disallowed_abs_path(arg: &str, allow_out: bool) -> bool {
    let check_candidate = |s: &str| -> bool {
        if !s.starts_with('/') {
            return false;
        }
        if s.contains("//") {
            return true;
        }
        if s == "/workspace/input" || s.starts_with("/workspace/input/") {
            return false;
        }
        if allow_out && (s == "/workspace/out" || s.starts_with("/workspace/out/")) {
            return false;
        }
        true
    };
    for seg in arg.split('=') {
        if check_candidate(seg) {
            return true;
        }
        if seg.starts_with('-')
            && let Some(idx) = seg.find('/')
            && check_candidate(&seg[idx..])
        {
            return true;
        }
    }
    false
}

fn sandbox_matches_flag(arg: &str, names: &[&str]) -> bool {
    let flag = arg.split_once('=').map_or(arg, |(f, _)| f);
    names.iter().any(|&name| flag.eq_ignore_ascii_case(name))
}

fn sandbox_matches_flag_norm_underscore(arg: &str, names: &[&str]) -> bool {
    let flag = arg
        .split_once('=')
        .map_or(arg, |(f, _)| f)
        .replace('_', "-");
    names.iter().any(|&name| flag.eq_ignore_ascii_case(name))
}

/// True if `arg` matches `--<name>` (or `--<name>=...`) OR any GNU `getopt_long`
/// prefix abbreviation (`--comp=sh` -> `--compress-program`, `--files0=...` -> `--files0-from`).
/// The same GNU long-flag match the server applies.
fn sandbox_matches_gnu_long_flag(arg: &str, names: &[&str]) -> bool {
    let flag = arg.split_once('=').map_or(arg, |(f, _)| f);
    if !flag.starts_with("--") || flag.len() < 3 {
        return false;
    }
    let lower = flag.to_ascii_lowercase();
    names
        .iter()
        .any(|&name| name.to_ascii_lowercase().starts_with(&lower))
}

fn sandbox_has_short_flag_stopping_at(arg: &str, chars: &[u8], stop_at: &[u8]) -> bool {
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() < 2 {
        return false;
    }
    for &b in &arg.as_bytes()[1..] {
        if b == b'=' {
            break;
        }
        if chars.contains(&b) {
            return true;
        }
        if stop_at.contains(&b) {
            break;
        }
    }
    false
}

fn sandbox_has_short_flag(arg: &str, chars: &[u8]) -> bool {
    sandbox_has_short_flag_stopping_at(arg, chars, &[])
}

fn sandbox_has_tilde_expansion(arg: &str) -> bool {
    for part in arg.split('=') {
        if part == "~" || part.starts_with("~/") {
            return true;
        }
        if let Some(rest) = part.strip_prefix('~')
            && rest.contains('/')
        {
            return true;
        }
    }
    false
}

/// The same spec digest the server computes.
/// Note: this is an unkeyed BLAKE3 integrity digest (NOT a cryptographic signature).
fn compute_sandbox_spec_digest(spec: &SandboxSpec) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gitgo-sandbox-spec-v3\0");
    hasher.update(spec.program.as_bytes());
    hasher.update(&[0]);
    hasher.update(spec.workdir.as_bytes());
    hasher.update(&[0]);
    hasher.update(spec.scratch_dir.as_bytes());
    hasher.update(&[0]);
    hasher.update(&(spec.args.len() as u64).to_le_bytes());
    for a in &spec.args {
        hasher.update(a.as_bytes());
        hasher.update(&[0]);
    }
    hasher.update(&(spec.mounts.len() as u64).to_le_bytes());
    for m in &spec.mounts {
        hasher.update(m.mount_path.as_bytes());
        hasher.update(&[0]);
        hasher.update(m.seal.blake3.as_bytes());
        hasher.update(&[0]);
    }
    hasher.update(&spec.limits.timeout_secs.to_le_bytes());
    hasher.update(&spec.limits.max_memory_mb.to_le_bytes());
    hasher.update(&spec.limits.max_cpu_ms.to_le_bytes());
    hasher.update(&spec.limits.max_pids.to_le_bytes());
    hasher.update(&(spec.limits.scratch_bytes as u64).to_le_bytes());
    hasher.update(&(spec.limits.max_stdout_bytes as u64).to_le_bytes());
    hasher.update(&(spec.limits.max_stderr_bytes as u64).to_le_bytes());
    let mode_tag = match spec.execution_mode {
        SandboxExecutionMode::Auto => 0u8,
        SandboxExecutionMode::Confirmed => 1u8,
    };
    hasher.update(&[
        u8::from(spec.limits.network_enabled),
        u8::from(spec.limits.read_only_inputs),
        mode_tag,
        u8::from(spec.approved_by_user),
    ]);
    hasher.finalize().to_hex().to_string()
}

#[allow(
    clippy::too_many_lines,
    reason = "mirrors server-side per-program sandbox rules"
)]
fn validate_sandbox_program_args(prog: &str, args: &[String]) -> Result<(), String> {
    // Check EVERY argument without stopping at `--`: a preceding value-taking
    // option (e.g. `rg -e -- --pre=sh`) consumes `--` as its operand.
    let check_opts =
        |slice: &[String], check: &dyn Fn(&str) -> Option<&'static str>| -> Result<(), String> {
            for a in slice {
                if let Some(msg) = check(a) {
                    return Err(msg.to_owned());
                }
            }
            Ok(())
        };
    match prog {
        "rg" => check_opts(args, &|a| {
            (sandbox_matches_flag(
                a,
                &[
                    "--pre",
                    "--pre-glob",
                    "--search-zip",
                    "--file",
                    "--ignore-file",
                    "--ignore-file-case-insensitive",
                    "--hostname-bin",
                ],
            ) || sandbox_matches_gnu_long_flag(a, &["--hostname-bin"])
                || sandbox_has_short_flag_stopping_at(a, b"fz", b"etTgmABCdMjE"))
            .then_some("refused dangerous ripgrep flag in local sandbox")
        })?,
        "sort" => check_opts(args, &|a| {
            (sandbox_matches_gnu_long_flag(
                a,
                &[
                    "--output",
                    "--compress-program",
                    "--files0-from",
                    "--temporary-directory",
                    "--random-source",
                ],
            ) || sandbox_has_short_flag(a, b"oT"))
            .then_some("refused dangerous sort flag in local sandbox")
        })?,
        "jq" => check_opts(args, &|a| {
            (sandbox_matches_flag(
                a,
                &[
                    "--rawfile",
                    "--slurpfile",
                    "--argfile",
                    "--from-file",
                    "--library-path",
                    "--run-tests",
                ],
            ) || sandbox_has_short_flag(a, b"fL"))
            .then_some("refused external file flag for jq in local sandbox")
        })?,
        "grep" => check_opts(args, &|a| {
            let flag = a.split_once('=').map_or(a, |(f, _)| f);
            ((!flag.eq_ignore_ascii_case("--exclude")
                && sandbox_matches_gnu_long_flag(a, &["--file", "--exclude-from"]))
                || sandbox_has_short_flag_stopping_at(a, b"f", b"emABCDd"))
            .then_some("refused external pattern file flag for grep in local sandbox")
        })?,
        "file" => check_opts(args, &|a| {
            (sandbox_matches_gnu_long_flag(a, &["--magic-file", "--files-from", "--compile"])
                || sandbox_has_short_flag(a, b"mfC"))
            .then_some("refused magic/list/compile flag for file in local sandbox")
        })?,
        "wc" => check_opts(args, &|a| {
            sandbox_matches_gnu_long_flag(a, &["--files0-from"])
                .then_some("refused wc --files0-from in local sandbox")
        })?,
        "diff" => check_opts(args, &|a| {
            let flag = a.split_once('=').map_or(a, |(f, _)| f);
            ((!flag.eq_ignore_ascii_case("--exclude")
                && sandbox_matches_gnu_long_flag(
                    a,
                    &["--from-file", "--to-file", "--exclude-from"],
                ))
                || sandbox_has_short_flag(a, b"X"))
            .then_some("refused diff --from-file/--to-file/--exclude-from/-X in local sandbox")
        })?,
        "cargo" => {
            if !matches!(
                args.first().map(String::as_str),
                Some("check" | "test" | "metadata" | "tree" | "clippy")
            ) {
                return Err("refused unsupported cargo subcommand in local sandbox".to_owned());
            }
            check_opts(args, &|a| {
                (a.starts_with('+')
                    || sandbox_matches_flag(a, &["--config", "--target-dir"])
                    || sandbox_has_short_flag(a, b"Z"))
                .then_some("refused cargo config/toolchain/target-dir flag in local sandbox")
            })?;
        }
        "sha256sum" => check_opts(args, &|a| {
            (sandbox_matches_gnu_long_flag(a, &["--check"]) || sandbox_has_short_flag(a, b"c"))
                .then_some("refused sha256sum --check/-c in local sandbox")
        })?,
        "tail" => check_opts(args, &|a| {
            (sandbox_matches_gnu_long_flag(a, &["--follow"]) || sandbox_has_short_flag(a, b"fF"))
                .then_some("refused tail --follow/-f/-F in local sandbox")
        })?,
        "go" => {
            if !matches!(
                args.first().map(String::as_str),
                Some("vet" | "test" | "list")
            ) {
                return Err("refused unsupported go subcommand in local sandbox".to_owned());
            }
            check_opts(&args[1..], &|a| {
                sandbox_matches_flag(
                    a,
                    &[
                        "-exec",
                        "--exec",
                        "-toolexec",
                        "--toolexec",
                        "-vettool",
                        "--vettool",
                        "-ldflags",
                        "--ldflags",
                        "-gcflags",
                        "--gcflags",
                        "-asmflags",
                        "--asmflags",
                        "-cpuprofile",
                        "--cpuprofile",
                        "-memprofile",
                        "--memprofile",
                        "-coverprofile",
                        "--coverprofile",
                        "-trace",
                        "--trace",
                        "-blockprofile",
                        "--blockprofile",
                        "-mutexprofile",
                        "--mutexprofile",
                        "-outputdir",
                        "--outputdir",
                        "-modfile",
                        "--modfile",
                        "-overlay",
                        "--overlay",
                        "-o",
                        "--o",
                        "-C",
                        "--C",
                    ],
                )
                .then_some("refused dangerous go flag in local sandbox")
            })?;
        }
        "python3" => check_opts(args, &|a| {
            (a == "-"
                || sandbox_matches_flag(a, &["--command", "--check-hash-based-pycs"])
                || sandbox_has_short_flag(a, b"cmi"))
            .then_some("refused inline/module python3 flag in local sandbox")
        })?,
        "node" => check_opts(args, &|a| {
            (a == "-"
                || sandbox_matches_flag_norm_underscore(
                    a,
                    &[
                        "--eval",
                        "--print",
                        "--require",
                        "--import",
                        "--loader",
                        "--experimental-loader",
                        "--experimental-config-file",
                        "--env-file",
                        "--env-file-if-exists",
                        "--inspect",
                        "--inspect-brk",
                        "--inspect-wait",
                        "--input-type",
                        "--redirect-warnings",
                        "--run",
                        "--watch",
                        "--watch-path",
                        "--prof",
                        "--logfile",
                        "--cpu-prof",
                        "--cpu-prof-dir",
                        "--cpu-prof-name",
                        "--heap-prof",
                        "--heap-prof-dir",
                        "--heap-prof-name",
                        "--diagnostic-dir",
                        "--report-directory",
                        "--report-filename",
                        "--experimental-default-type",
                        "--openssl-config",
                        "--icu-data-dir",
                        "--trace-event-file-pattern",
                    ],
                )
                || sandbox_has_short_flag(a, b"epri"))
            .then_some("refused inline/preload/watch/profiler node flag in local sandbox")
        })?,
        "eslint" => check_opts(args, &|a| {
            (sandbox_matches_flag(
                a,
                &[
                    "--config",
                    "--plugin",
                    "--rulesdir",
                    "--resolve-plugins-relative-to",
                    "--format",
                    "--parser",
                    "--fix",
                    "--fix-dry-run",
                    "--output-file",
                    "--cache-location",
                ],
            ) || sandbox_has_short_flag(a, b"cfo"))
            .then_some("refused dangerous eslint flag in local sandbox")
        })?,
        "ruff" => {
            if args.first().map(String::as_str) != Some("check") {
                return Err(
                    "refused unsupported ruff subcommand in local sandbox (only `check`)"
                        .to_owned(),
                );
            }
            check_opts(&args[1..], &|a| {
                (sandbox_matches_flag(
                    a,
                    &[
                        "--config",
                        "--fix",
                        "--unsafe-fixes",
                        "--output-file",
                        "--cache-dir",
                    ],
                ) || sandbox_has_short_flag(a, b"co"))
                .then_some("refused dangerous ruff flag in local sandbox")
            })?;
        }
        "pytest" => check_opts(args, &|a| {
            (sandbox_matches_gnu_long_flag(
                a,
                &[
                    "--rootdir",
                    "--override-ini",
                    "--basetemp",
                    "--junitxml",
                    "--log-file",
                    "--pdbcls",
                    "--confcutdir",
                ],
            ) || sandbox_has_short_flag(a, b"cpo"))
            .then_some("refused dangerous pytest flag in local sandbox")
        })?,
        "tsc" => check_opts(args, &|a| {
            (a.starts_with('@')
                || sandbox_matches_flag(
                    a,
                    &[
                        "-outDir",
                        "--outDir",
                        "-outFile",
                        "--outFile",
                        "-tsBuildInfoFile",
                        "--tsBuildInfoFile",
                        "-declarationDir",
                        "--declarationDir",
                        "-generateTrace",
                        "--generateTrace",
                        "-emitDeclarationOnly",
                        "--emitDeclarationOnly",
                        "-build",
                        "--build",
                        "-watch",
                        "--watch",
                        "-project",
                        "--project",
                    ],
                )
                || sandbox_has_short_flag(a, b"bwp"))
            .then_some("refused dangerous tsc flag in local sandbox")
        })?,
        _ => {}
    }
    Ok(())
}

/// Re-validate the wire [`SandboxSpec`] locally on the user's machine before
/// staging or spawning anything (defense-in-depth).
///
/// Independent enforcement performed by the runner:
/// - Refuses any program outside [`SANDBOX_AUTO_SAFE_PROGRAMS`] unless the job
///   explicitly carries confirmed approval metadata (`execution_mode = "confirmed"`
///   AND `approved_by_user = true`).
/// - Re-enforces argv safety, GNU `getopt_long` prefix denylists, and
///   read-only/networkless limits.
/// - Verifies `spec_digest` (an unkeyed BLAKE3 integrity digest — NOT a
///   cryptographic signature — that catches wire/storage tampering).
fn validate_sandbox_spec(spec: &SandboxSpec) -> Result<(), String> {
    if spec.limits.network_enabled || !spec.limits.read_only_inputs {
        return Err("sandbox spec must disable networking and enforce read-only inputs".to_owned());
    }
    if spec.workdir != "/workspace/input" || spec.scratch_dir != "/workspace/out" {
        return Err(
            "sandbox spec workdir/scratch_dir must be /workspace/input and /workspace/out"
                .to_owned(),
        );
    }
    let prog = spec.program.as_str();
    if !SANDBOX_ALLOWED_PROGRAMS.contains(&prog) {
        return Err(format!(
            "program `{prog}` is not in the local runner allowlist"
        ));
    }
    let is_confirmed = spec.execution_mode == SandboxExecutionMode::Confirmed;
    if spec.approved_by_user != is_confirmed {
        return Err(
            "sandbox spec carries inconsistent approval metadata (execution_mode and approved_by_user must match)"
                .to_owned(),
        );
    }
    let is_auto_safe = SANDBOX_AUTO_SAFE_PROGRAMS.contains(&prog);
    if !is_auto_safe && !is_confirmed {
        return Err(format!(
            "program `{prog}` is outside the auto-safe read-only set and requires explicit user confirmation"
        ));
    }
    if spec.args.len() > 32 {
        return Err("too many sandbox arguments".to_owned());
    }
    let allow_out = !is_auto_safe;
    for arg in &spec.args {
        if arg.len() > 1024
            || arg.chars().any(|c| c == '\0' || c.is_control())
            || arg.contains("..")
            || arg.contains("$(")
            || arg.contains('`')
            || arg.contains('\\')
            || sandbox_has_tilde_expansion(arg)
            || sandbox_contains_disallowed_abs_path(arg, allow_out)
        {
            return Err(format!(
                "refused unsafe sandbox argument `{}`",
                clean(arg, 60)
            ));
        }
    }
    validate_sandbox_program_args(prog, &spec.args)?;
    if spec.mounts.is_empty() || spec.mounts.len() > 64 {
        return Err("sandbox spec must declare 1 to 64 read-only mounts".to_owned());
    }
    let mut seen_mounts = std::collections::BTreeSet::new();
    for m in &spec.mounts {
        let Some(rel) = m
            .mount_path
            .strip_prefix("/workspace/input/")
            .and_then(safe_relative)
        else {
            return Err(format!(
                "invalid sandbox mount path `{}`",
                clean(&m.mount_path, 80)
            ));
        };
        let lower = rel.to_string_lossy().to_ascii_lowercase();
        if !seen_mounts.insert(lower) {
            return Err(format!(
                "duplicate sandbox mount path `{}`",
                clean(&m.mount_path, 80)
            ));
        }
    }
    let expected = compute_sandbox_spec_digest(spec);
    if expected != spec.spec_digest {
        return Err("sandbox spec digest mismatch".to_owned());
    }
    Ok(())
}

/// Strictly reconcile `files` 1-to-1 with `spec.mounts` BEFORE staging anything
/// to disk: refuses extra unmounted/unverified files, missing mounted files,
/// duplicate paths, and content whose BLAKE3 does not match its declared mount seal.
fn reconcile_sandbox_files(spec: &SandboxSpec, files: &[JobFile]) -> Result<(), String> {
    let mut expected: std::collections::BTreeMap<PathBuf, &str> = std::collections::BTreeMap::new();
    for m in &spec.mounts {
        let Some(rel) = m
            .mount_path
            .strip_prefix("/workspace/input/")
            .and_then(safe_relative)
        else {
            return Err(format!(
                "invalid sandbox mount path `{}`",
                clean(&m.mount_path, 80)
            ));
        };
        if expected.insert(rel, m.seal.blake3.as_str()).is_some() {
            return Err(format!(
                "duplicate mount `{}` in sandbox spec",
                clean(&m.mount_path, 80)
            ));
        }
    }
    if files.len() != expected.len() {
        return Err(format!(
            "sandbox job file count ({}) does not match declared mounts ({})",
            files.len(),
            expected.len()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for file in files {
        let Some(rel) = safe_relative(&file.path) else {
            return Err(format!(
                "refused unsafe sandbox file path `{}`",
                clean(&file.path, 80)
            ));
        };
        let Some(&expected_hash) = expected.get(&rel) else {
            return Err(format!(
                "refused unmounted file `{}` not declared in sandbox spec mounts",
                clean(&file.path, 80)
            ));
        };
        if !seen.insert(rel) {
            return Err(format!(
                "duplicate file `{}` in sandbox job payload",
                clean(&file.path, 80)
            ));
        }
        if blake3::hash(file.content.as_bytes()).to_hex().as_str() != expected_hash {
            return Err(format!(
                "pre-stage BLAKE3 mismatch for mounted file `{}`",
                clean(&file.path, 80)
            ));
        }
    }
    if seen.len() != expected.len() {
        return Err("sandbox job files do not cover every declared mount".to_owned());
    }
    Ok(())
}

/// Minimal environment for local sandbox execution: never exposes real `$HOME`,
/// SSH agents, cloud tokens, or Git hooks.
///
/// For Linux `local_bwrap`, `/workspace/out` is bind-mounted from `out` and `/tmp`
/// is an isolated `--tmpfs /tmp`; passing host paths would leak them and cause
/// `ENOENT` inside the mount namespace.
fn sandbox_env_for_backend(backend: &str, tmp: &Path, out: &Path) -> Vec<(OsString, OsString)> {
    let (env_tmp, env_out) = if backend == "local_bwrap" {
        (Path::new("/tmp"), Path::new("/workspace/out"))
    } else {
        (tmp, out)
    };
    sandbox_env(env_tmp, env_out)
}

/// Minimal environment for local sandbox execution: never exposes real `$HOME`,
/// SSH agents, cloud tokens, or Git hooks.
fn sandbox_env(tmp: &Path, out: &Path) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = Vec::new();
    let path = std::env::var_os("PATH")
        .and_then(|v| absolute_entries(&v))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| OsString::from("/usr/bin:/bin"));
    env.push(("PATH".into(), path));
    for k in ["LANG", "LC_ALL", "LC_CTYPE"] {
        if let Some(v) = std::env::var_os(k) {
            env.push((k.into(), v));
        }
    }
    env.push(("HOME".into(), out.as_os_str().to_owned()));
    env.push(("TMPDIR".into(), tmp.as_os_str().to_owned()));
    env.push(("TEMP".into(), tmp.as_os_str().to_owned()));
    env.push(("TMP".into(), tmp.as_os_str().to_owned()));
    env.push(("NO_COLOR".into(), "1".into()));
    env.push(("GIT_CONFIG_NOSYSTEM".into(), "1".into()));
    env.push(("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()));
    env
}

/// Set mounted input files and their parent directories read-only before run
/// (`0o444` files, `0o500` directories) or writable (`0o700`/`0o600`) right
/// before job cleanup so unlinking/replacing files in `files_root` is blocked.
#[cfg(unix)]
fn set_mounts_readonly(files_root: &Path, mounts: &[SandboxMount], readonly: bool) {
    use std::os::unix::fs::PermissionsExt as _;
    let file_mode = if readonly { 0o444 } else { 0o600 };
    let dir_mode = if readonly { 0o500 } else { 0o700 };
    let set_non_symlink = |p: &Path, mode: u32| {
        if let Ok(meta) = fs::symlink_metadata(p)
            && !meta.file_type().is_symlink()
        {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
        }
    };
    if readonly {
        // Lock files first, then directories bottom-up so writes inside workdir fail.
        for m in mounts {
            if let Some(rel) = m
                .mount_path
                .strip_prefix("/workspace/input/")
                .and_then(safe_relative)
            {
                let target = files_root.join(&rel);
                set_non_symlink(&target, file_mode);
                let mut parent = target.parent();
                while let Some(dir) = parent {
                    if dir == files_root {
                        break;
                    }
                    set_non_symlink(dir, dir_mode);
                    parent = dir.parent();
                }
            }
        }
        set_non_symlink(files_root, dir_mode);
    } else {
        // Restore directory write bits top-down before modifying children.
        set_non_symlink(files_root, dir_mode);
        for m in mounts {
            if let Some(rel) = m
                .mount_path
                .strip_prefix("/workspace/input/")
                .and_then(safe_relative)
            {
                let mut cur = files_root.to_path_buf();
                if let Some(parent) = rel.parent() {
                    for comp in parent.components() {
                        cur.push(comp);
                        set_non_symlink(&cur, dir_mode);
                    }
                }
                set_non_symlink(&files_root.join(rel), file_mode);
            }
        }
    }
}

#[cfg(not(unix))]
fn set_mounts_readonly(_files_root: &Path, _mounts: &[SandboxMount], _readonly: bool) {}

/// Verify every mounted input file matches its BLAKE3 integrity seal.
fn verify_mounts_blake3(files_root: &Path, mounts: &[SandboxMount]) -> bool {
    for m in mounts {
        let Some(rel) = m
            .mount_path
            .strip_prefix("/workspace/input/")
            .and_then(safe_relative)
        else {
            return false;
        };
        let Ok(bytes) = fs::read(files_root.join(rel)) else {
            return false;
        };
        if blake3::hash(&bytes).to_hex().as_str() != m.seal.blake3 {
            return false;
        }
    }
    true
}

/// Escape a path literal for macOS Seatbelt `(subpath "...")` / `(literal "...")` syntax.
#[cfg(any(target_os = "macos", test))]
fn seatbelt_escape(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

/// Build a hardened macOS Seatbelt profile:
/// - `deny default`, `deny network*`
/// - Minimal `mach-lookup` (no `coreservicesd`, no `FSEvents`, no Keychain/pasteboard/launchd)
/// - Read-only access ONLY to minimal runtime directories (`/usr/lib`, `/usr/bin`,
///   `/usr/share`, `/bin`, `/System/Library`, `/opt/homebrew/{bin,Cellar,lib,opt}`)
///   — NEVER `/Library`, `/opt/homebrew/var`, or `/private/var/db`
/// - No blanket `file-read-metadata`; explicitly denies `file-read*` and
///   `file-read-metadata` under `$HOME` (blocks probing `~/.ssh` etc.) while
///   allowing literal ancestor traversal and read/write ONLY on the job's own dirs.
#[cfg(any(target_os = "macos", test))]
#[allow(
    clippy::too_many_lines,
    reason = "declarative macOS Seatbelt sandbox profile template"
)]
fn build_seatbelt_profile(
    job_root: &Path,
    files_dir: &Path,
    out_dir: &Path,
    tmp_dir: &Path,
    home_dir: Option<&Path>,
) -> String {
    use std::fmt::Write as _;

    let files = seatbelt_escape(files_dir);
    let out = seatbelt_escape(out_dir);
    let tmp = seatbelt_escape(tmp_dir);

    let mut ancestors: Vec<PathBuf> = job_root.ancestors().map(Path::to_path_buf).collect();
    ancestors.reverse();
    let mut ancestor_literals = String::new();
    for anc in &ancestors {
        let _ = writeln!(
            ancestor_literals,
            "  (literal \"{}\")",
            seatbelt_escape(anc)
        );
    }

    let mut home_denies = String::new();
    if let Some(h) = home_dir {
        let mut deny_paths = vec![h.to_path_buf()];
        if let Ok(canon_h) = fs::canonicalize(h)
            && !deny_paths.contains(&canon_h)
        {
            deny_paths.push(canon_h);
        }
        for hp in &deny_paths {
            let esc = seatbelt_escape(hp);
            let _ = writeln!(home_denies, "(deny file-read* (subpath \"{esc}\"))");
            let _ = writeln!(home_denies, "(deny file-read-metadata (subpath \"{esc}\"))");
        }
    }

    format!(
        "(version 1)\n\
         (deny default)\n\
         (deny network*)\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         (allow mach-lookup\n\
           (global-name \"com.apple.system.logger\")\n\
           (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n\
         (allow file-read*\n\
           (literal \"/\")\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/urandom\")\n\
           (literal \"/private/var/select/sh\")\n\
           (literal \"/private/var/select/developer_dir\")\n\
           (subpath \"/usr/lib\")\n\
           (subpath \"/usr/bin\")\n\
           (subpath \"/usr/share\")\n\
           (subpath \"/usr/local/bin\")\n\
           (subpath \"/usr/local/Cellar\")\n\
           (subpath \"/usr/local/lib\")\n\
           (subpath \"/usr/local/opt\")\n\
           (subpath \"/bin\")\n\
           (subpath \"/System/Library\")\n\
           (subpath \"/Library/Developer/CommandLineTools\")\n\
           (subpath \"/Applications/Xcode.app/Contents/Developer\")\n\
           (subpath \"/opt/homebrew/bin\")\n\
           (subpath \"/opt/homebrew/Cellar\")\n\
           (subpath \"/opt/homebrew/lib\")\n\
           (subpath \"/opt/homebrew/opt\"))\n\
         (allow file-read-metadata\n\
           (literal \"/\")\n\
           (literal \"/dev\")\n\
           (literal \"/usr\")\n\
           (literal \"/usr/local\")\n\
           (literal \"/opt\")\n\
           (literal \"/opt/homebrew\")\n\
           (literal \"/System\")\n\
           (literal \"/Library\")\n\
           (literal \"/Library/Developer\")\n\
           (literal \"/Applications\")\n\
           (literal \"/var\")\n\
           (literal \"/private\")\n\
           (literal \"/private/var\")\n\
           (literal \"/private/var/select\")\n\
           (literal \"/private/var/select/sh\")\n\
           (literal \"/private/var/select/developer_dir\")\n\
           (subpath \"/usr/lib\")\n\
           (subpath \"/usr/bin\")\n\
           (subpath \"/usr/share\")\n\
           (subpath \"/usr/local/bin\")\n\
           (subpath \"/usr/local/Cellar\")\n\
           (subpath \"/usr/local/lib\")\n\
           (subpath \"/usr/local/opt\")\n\
           (subpath \"/bin\")\n\
           (subpath \"/System/Library\")\n\
           (subpath \"/Library/Developer/CommandLineTools\")\n\
           (subpath \"/Applications/Xcode.app/Contents/Developer\")\n\
           (subpath \"/opt/homebrew/bin\")\n\
           (subpath \"/opt/homebrew/Cellar\")\n\
           (subpath \"/opt/homebrew/lib\")\n\
           (subpath \"/opt/homebrew/opt\"))\n\
         {home_denies}\
         (allow file-read-metadata\n\
         {ancestor_literals}\
           (subpath \"{files}\")\n\
           (subpath \"{out}\")\n\
           (subpath \"{tmp}\"))\n\
         (allow file-read*\n\
           (subpath \"{files}\")\n\
           (subpath \"{out}\")\n\
           (subpath \"{tmp}\"))\n\
         (allow file-write*\n\
           (literal \"/dev/null\")\n\
           (subpath \"{out}\")\n\
           (subpath \"{tmp}\"))\n"
    )
}

/// POSIX resource limit values derived from [`SandboxLimits`].
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn compute_rlimit_params(limits: &SandboxLimits) -> (u64, u64, u64, u64, u64) {
    let wall_secs = limits.timeout_secs.clamp(1, 120);
    let cpu_secs = limits.max_cpu_ms.div_ceil(1000).clamp(1, wall_secs);
    let fsize_bytes = u64::try_from(limits.scratch_bytes.clamp(4096, 64 * 1024 * 1024))
        .unwrap_or(16 * 1024 * 1024);
    let fsize_blocks = fsize_bytes.div_ceil(512).max(1);
    let mem_mb = u64::from(limits.max_memory_mb.clamp(64, 512));
    let mem_bytes = mem_mb * 1024 * 1024;
    let mem_kib = mem_mb * 1024;
    (cpu_secs, fsize_bytes, fsize_blocks, mem_bytes, mem_kib)
}

/// Wrap `(program, args)` with POSIX `ulimit -t` (`RLIMIT_CPU`) and `ulimit -f`
/// (`RLIMIT_FSIZE`) for macOS Seatbelt without requiring `unsafe` code.
/// Note: Darwin returns `EINVAL` when lowering `RLIMIT_AS`/`RLIMIT_DATA`, so
/// macOS enforces CPU time, file size, wall-clock timeout, output caps, and
/// process-group termination rather than virtual address space caps.
#[cfg(any(target_os = "macos", test))]
fn macos_rlimit_argv(limits: &SandboxLimits, program: &str, args: &[String]) -> Vec<String> {
    let (cpu_secs, _fsize_bytes, fsize_blocks, _mem_bytes, _mem_kib) =
        compute_rlimit_params(limits);
    let mut out = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "ulimit -t \"$1\" && ulimit -f \"$2\" && shift 2 && exec -- \"$@\"".to_owned(),
        "gitgo-rlimit".to_owned(),
        cpu_secs.to_string(),
        fsize_blocks.to_string(),
        program.to_owned(),
    ];
    out.extend(args.iter().cloned());
    out
}

/// Build hardened Linux `bwrap` arguments:
/// - Unshares network, PID, IPC, and UTS namespaces (`--unshare-net`,
///   `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`), drops all capabilities
///   (`--cap-drop ALL`), isolates session (`--new-session`), and tears down the
///   PID namespace if the runner exits (`--die-with-parent`).
///   (Note: `--disable-userns` requires `--unshare-user` and bwrap >= 0.8, which
///   is restricted by `AppArmor` on some Ubuntu hosts; we fail closed if `bwrap`
///   itself is unavailable.)
/// - Read-only binds ONLY minimal system binary/library directories (no `/etc`,
///   `/home`, `/root`, `/var`, or broad `/usr`).
/// - Applies real OS `RLIMIT_CPU`, `RLIMIT_FSIZE`, and `RLIMIT_AS` via
///   `/usr/bin/prlimit` (falling back to `/bin/sh` `ulimit -t/-f/-v`).
#[cfg(any(target_os = "linux", test))]
fn build_bwrap_args(
    spec: &SandboxSpec,
    canon_files: &Path,
    _canon_out: &Path,
    use_prlimit: bool,
) -> Vec<String> {
    let (cpu_secs, fsize_bytes, fsize_blocks, mem_bytes, mem_kib) =
        compute_rlimit_params(&spec.limits);
    let mut argv: Vec<String> = [
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/usr/bin",
        "/usr/bin",
        "--ro-bind",
        "/usr/lib",
        "/usr/lib",
        "--ro-bind-try",
        "/usr/lib64",
        "/usr/lib64",
        "--ro-bind-try",
        "/usr/share",
        "/usr/share",
        "--ro-bind-try",
        "/usr/libexec",
        "/usr/libexec",
        "--ro-bind-try",
        "/usr/local/bin",
        "/usr/local/bin",
        "--ro-bind-try",
        "/usr/local/lib",
        "/usr/local/lib",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--size",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    argv.push(fsize_bytes.to_string());
    argv.push("--tmpfs".to_owned());
    argv.push("/tmp".to_owned());
    argv.extend([
        "--setenv".to_owned(),
        "HOME".to_owned(),
        "/workspace/out".to_owned(),
        "--setenv".to_owned(),
        "TMPDIR".to_owned(),
        "/tmp".to_owned(),
        "--setenv".to_owned(),
        "TEMP".to_owned(),
        "/tmp".to_owned(),
        "--setenv".to_owned(),
        "TMP".to_owned(),
        "/tmp".to_owned(),
        "--ro-bind".to_owned(),
    ]);
    argv.push(canon_files.to_string_lossy().into_owned());
    argv.push("/workspace/input".to_owned());
    // Size-capped ephemeral tmpfs for `/workspace/out` (`HOME`) so a job cannot
    // exhaust host disk by writing many small files beneath `RLIMIT_FSIZE`.
    argv.push("--size".to_owned());
    argv.push(fsize_bytes.to_string());
    argv.push("--tmpfs".to_owned());
    argv.push("/workspace/out".to_owned());
    argv.push("--chdir".to_owned());
    argv.push("/workspace/input".to_owned());
    argv.push("--".to_owned());
    if use_prlimit {
        argv.push("/usr/bin/prlimit".to_owned());
        argv.push(format!("--cpu={cpu_secs}"));
        argv.push(format!("--fsize={fsize_bytes}"));
        argv.push(format!("--as={mem_bytes}"));
        argv.push("--".to_owned());
        argv.push(spec.program.clone());
        argv.extend(spec.args.clone());
    } else {
        argv.extend([
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "ulimit -t \"$1\" && ulimit -f \"$2\" && ulimit -v \"$3\" && shift 3 && exec -- \"$@\""
                .to_owned(),
            "gitgo-rlimit".to_owned(),
            cpu_secs.to_string(),
            fsize_blocks.to_string(),
            mem_kib.to_string(),
            spec.program.clone(),
        ]);
        argv.extend(spec.args.clone());
    }
    argv
}

/// Remap a single `/workspace/input[/...]` or `/workspace/out[/...]` path token.
#[cfg(any(target_os = "macos", test))]
fn remap_workspace_token(
    tok: &str,
    files_root: &Path,
    out_root: &Path,
) -> Result<Option<String>, String> {
    if let Some(rest) = tok.strip_prefix("/workspace/input/") {
        let rel = safe_relative(rest)
            .ok_or_else(|| format!("refused unsafe mounted path `{}`", clean(tok, 80)))?;
        return Ok(Some(files_root.join(rel).to_string_lossy().into_owned()));
    }
    if tok == "/workspace/input" {
        return Ok(Some(files_root.to_string_lossy().into_owned()));
    }
    if let Some(rest) = tok.strip_prefix("/workspace/out/") {
        let rel = safe_relative(rest)
            .ok_or_else(|| format!("refused unsafe scratch path `{}`", clean(tok, 80)))?;
        return Ok(Some(out_root.join(rel).to_string_lossy().into_owned()));
    }
    if tok == "/workspace/out" {
        return Ok(Some(out_root.to_string_lossy().into_owned()));
    }
    Ok(None)
}

/// Remap `/workspace/input/<rel>` and `/workspace/out` arguments (including
/// `--flag=/workspace/...` and `-o/workspace/...` forms) into the job's
/// isolated directory when not running inside a mount-namespaced container.
#[cfg(any(target_os = "macos", test))]
fn remap_sandbox_args(
    args: &[String],
    files_root: &Path,
    out_root: &Path,
) -> Result<Vec<String>, String> {
    let mut mapped = Vec::with_capacity(args.len());
    for arg in args {
        if let Some(remapped) = remap_workspace_token(arg, files_root, out_root)? {
            mapped.push(remapped);
        } else if let Some((lhs, rhs)) = arg.split_once('=')
            && let Some(remapped) = remap_workspace_token(rhs, files_root, out_root)?
        {
            mapped.push(format!("{lhs}={remapped}"));
        } else if arg.starts_with('-')
            && !arg.starts_with("--")
            && let Some(slash) = arg[1..].find('/')
            && let Some(remapped) = remap_workspace_token(&arg[1 + slash..], files_root, out_root)?
        {
            mapped.push(format!("{}{remapped}", &arg[..=slash]));
        } else {
            mapped.push(arg.clone());
        }
    }
    Ok(mapped)
}

/// Whether this host provides a mandatory OS sandbox (`sandbox-exec` on macOS
/// or `bwrap` on Linux) for `sandbox_exec` jobs. Never fails open.
fn has_os_sandbox() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new("/usr/bin/sandbox-exec").is_file()
    }
    #[cfg(target_os = "linux")]
    {
        capture("bwrap", &["--version"], VERSION_TIMEOUT).is_some()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Build the OS-sandboxed command (macOS Seatbelt or Linux `bwrap`) and return
/// `(program, argv, backend_label)`. Fails closed when no OS sandbox is available.
#[allow(unused_variables, reason = "parameters used per target_os cfg")]
fn build_sandbox_invocation(
    spec: &SandboxSpec,
    job_root: &Path,
    files_dir: &Path,
    out_dir: &Path,
    tmp_dir: &Path,
) -> Result<(String, Vec<String>, &'static str), String> {
    let canon_root = fs::canonicalize(job_root).unwrap_or_else(|_| job_root.to_path_buf());
    let canon_files = fs::canonicalize(files_dir).unwrap_or_else(|_| files_dir.to_path_buf());
    let canon_out = fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf());
    let canon_tmp = fs::canonicalize(tmp_dir).unwrap_or_else(|_| tmp_dir.to_path_buf());

    #[cfg(target_os = "macos")]
    if Path::new("/usr/bin/sandbox-exec").is_file() {
        let profile_path = canon_root.join("sandbox.sb");
        let home_dir = home().ok();
        let profile = build_seatbelt_profile(
            &canon_root,
            &canon_files,
            &canon_out,
            &canon_tmp,
            home_dir.as_deref(),
        );
        write_private(&profile_path, profile.as_bytes())
            .map_err(|e| format!("cannot write macOS sandbox profile: {e}"))?;
        let mapped = remap_sandbox_args(&spec.args, &canon_files, &canon_out)?;
        let mut argv = vec!["-f".to_owned(), profile_path.to_string_lossy().into_owned()];
        argv.extend(macos_rlimit_argv(&spec.limits, &spec.program, &mapped));
        return Ok(("/usr/bin/sandbox-exec".to_owned(), argv, "local_seatbelt"));
    }

    #[cfg(target_os = "linux")]
    if capture("bwrap", &["--version"], VERSION_TIMEOUT).is_some() {
        let use_prlimit = Path::new("/usr/bin/prlimit").is_file();
        let argv = build_bwrap_args(spec, &canon_files, &canon_out, use_prlimit);
        return Ok(("bwrap".to_owned(), argv, "local_bwrap"));
    }

    Err("no OS sandbox (macOS sandbox-exec or Linux bubblewrap `bwrap`) is available on this machine; refusing unsandboxed local execution".to_owned())
}

enum SandboxWait {
    Exited(ExitStatus),
    TimedOut,
    Cancelled,
}

fn wait_until_or_cancel(
    child: &mut Child,
    deadline: Instant,
    reaper: Reaper,
    mut check_cancel: impl FnMut() -> bool,
) -> SandboxWait {
    let mut last_check = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                reaper.stop();
                return SandboxWait::Exited(status);
            }
            Ok(None) if Instant::now() < deadline => {
                if last_check.elapsed() >= Duration::from_secs(2) {
                    last_check = Instant::now();
                    if check_cancel() {
                        kill_group(child);
                        let _ = child.kill();
                        reaper.stop();
                        let _ = child.wait();
                        return SandboxWait::Cancelled;
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
            _ => {
                kill_group(child);
                let _ = child.kill();
                reaper.stop();
                let _ = child.wait();
                return SandboxWait::TimedOut;
            }
        }
    }
}

/// Execute a validated [`SandboxSpec`] locally inside a per-job OS sandbox,
/// strictly reconciling `files` 1-to-1 with `spec.mounts` and verifying BLAKE3
/// input integrity both before and after execution.
#[cfg(test)]
fn run_sandbox_exec_local(spec: &SandboxSpec, files: &[JobFile]) -> Result<SandboxResult, String> {
    match run_sandbox_exec_local_cancellable(spec, files, || false)? {
        Some(res) => Ok(res),
        None => Err("sandbox execution was cancelled".to_owned()),
    }
}

/// Returns `Ok(None)` when `check_cancel` signals that the server cancelled the job.
#[allow(
    clippy::too_many_lines,
    reason = "validate, reconcile files, stage read-only, run OS sandbox, verify seals"
)]
fn run_sandbox_exec_local_cancellable(
    spec: &SandboxSpec,
    files: &[JobFile],
    check_cancel: impl FnMut() -> bool,
) -> Result<Option<SandboxResult>, String> {
    validate_sandbox_spec(spec)?;
    reconcile_sandbox_files(spec, files)?;
    let dir = JobDir::create().map_err(|e| format!("cannot make a sandbox directory: {e}"))?;
    dir.write_files(files)?;
    let out_dir = dir.root().join("out");
    private_dir(&out_dir).map_err(|e| format!("cannot make scratch dir: {e}"))?;
    let files_dir = dir.files();
    let tmp_dir = dir.tmp();

    if !verify_mounts_blake3(&files_dir, &spec.mounts) {
        return Err("pre-run BLAKE3 integrity check failed on staged input files".to_owned());
    }

    let canon_files = fs::canonicalize(&files_dir).unwrap_or_else(|_| files_dir.clone());
    let canon_out = fs::canonicalize(&out_dir).unwrap_or_else(|_| out_dir.clone());
    let canon_tmp = fs::canonicalize(&tmp_dir).unwrap_or_else(|_| tmp_dir.clone());

    let (program, argv, backend) =
        build_sandbox_invocation(spec, dir.root(), &canon_files, &canon_out, &canon_tmp)?;
    set_mounts_readonly(&files_dir, &spec.mounts, true);
    let timeout = Duration::from_secs(spec.limits.timeout_secs.clamp(1, 120));
    let started = Instant::now();

    let mut command = Command::new(&program);
    command
        .args(&argv)
        .current_dir(&canon_files)
        .env_clear()
        .envs(sandbox_env_for_backend(backend, &canon_tmp, &canon_out))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            set_mounts_readonly(&files_dir, &spec.mounts, false);
            return Err(format!("cannot start `{}`: {e}", spec.program));
        }
    };
    let reaper = match Reaper::start(&child) {
        Ok(r) => r,
        Err(e) => {
            kill_group(&child);
            let _ = child.kill();
            let _ = child.wait();
            set_mounts_readonly(&files_dir, &spec.mounts, false);
            return Err(format!("cannot start sandbox reaper: {e}"));
        }
    };

    let stdout_cap = u64::try_from(spec.limits.max_stdout_bytes.min(MAX_OUTPUT)).unwrap_or(65_536);
    let stderr_cap = u64::try_from(spec.limits.max_stderr_bytes.min(MAX_OUTPUT)).unwrap_or(32_768);
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let deadline = started + timeout;

    // The readers are not joined: a process that left the group (setsid)
    // can hold a pipe open after the kill, and the runner must not wait for
    // it. What they read by then is kept.
    let (out_buf, out_done) = read_shared(stdout_pipe, stdout_cap);
    let (err_buf, err_done) = read_shared(stderr_pipe, stderr_cap);
    let wait_outcome = wait_until_or_cancel(&mut child, deadline, reaper, check_cancel);
    let drained = Instant::now() + Duration::from_secs(2);
    let _ended = out_done.recv_timeout(drained.saturating_duration_since(Instant::now()));
    let _ended = err_done.recv_timeout(drained.saturating_duration_since(Instant::now()));
    let stdout_bytes = take_shared(&out_buf);
    let stderr_bytes = take_shared(&err_buf);

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let inputs_verified = verify_mounts_blake3(&files_dir, &spec.mounts);
    let job_paths = [
        dir.root().to_path_buf(),
        fs::canonicalize(dir.root()).unwrap_or_default(),
    ];
    set_mounts_readonly(&files_dir, &spec.mounts, false);
    drop(dir);

    let (timed_out, exit_code) = match wait_outcome {
        SandboxWait::Cancelled => return Ok(None),
        SandboxWait::TimedOut => (true, -1),
        SandboxWait::Exited(st) => (false, st.code().unwrap_or(-1)),
    };
    let home_dir = home().ok();
    let stdout = scrub_output(
        &String::from_utf8_lossy(&stdout_bytes),
        &job_paths,
        home_dir.as_deref(),
    );
    let stderr = scrub_stderr(
        &String::from_utf8_lossy(&stderr_bytes),
        &job_paths,
        home_dir.as_deref(),
    );

    Ok(Some(SandboxResult {
        exit_code,
        timed_out,
        stdout,
        stderr,
        duration_ms,
        inputs_verified,
        backend: backend.to_owned(),
    }))
}

fn run_sandbox_job(http: &Http<'_>, job: &Job) -> Outcome {
    let spec: SandboxSpec = match serde_json::from_str(&job.prompt) {
        Ok(s) => s,
        Err(e) => return Outcome::failed(SANDBOX_EXEC_CLI, &format!("invalid sandbox spec: {e}")),
    };
    let events = format!("/v1/runner/jobs/{}/events", job.id);
    // Heartbeat once before running to confirm the job is still claimed.
    if let Ok(reply) = http.call("POST", &events, Some(&json!({ "text": "" })), CALL_MAX_TIME)
        && matches!(reply.status, 401 | 404 | 409)
    {
        return Outcome::Cancelled;
    }
    let check_cancel = || {
        matches!(
            http.call("POST", &events, Some(&json!({ "text": "" })), CALL_MAX_TIME),
            Ok(reply) if matches!(reply.status, 401 | 404 | 409)
        )
    };
    match run_sandbox_exec_local_cancellable(&spec, &job.files, check_cancel) {
        Ok(None) => Outcome::Cancelled,
        Ok(Some(res)) => match serde_json::to_string(&res) {
            Ok(text) => Outcome::Done {
                ok: true,
                text,
                error: None,
                cli: SANDBOX_EXEC_CLI.to_owned(),
            },
            Err(e) => Outcome::failed(
                SANDBOX_EXEC_CLI,
                &format!("cannot serialise sandbox result: {e}"),
            ),
        },
        Err(err) => Outcome::failed(SANDBOX_EXEC_CLI, &err),
    }
}

/// Key and token prefixes a coding CLI may echo on stderr: model API keys,
/// Stripe, GitHub, Slack, AWS and Google credentials, GitGo runner tokens.
const KEY_PREFIXES: [&str; 19] = [
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxe-",
    "AKIA",
    "AIza",
    "grt_",
];

/// Characters after a prefix before the value counts as a key.
const MIN_KEY_BODY: usize = 8;

/// `text` without ANSI escape sequences (`ESC [ … final`, `ESC ] … BEL`, other
/// `ESC x` pairs): colour codes would otherwise sit right before a key and hide
/// its word start from [`mask_keys`].
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.next() {
            // CSI: parameters and intermediates up to a final byte @..~.
            Some('[') => {
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            // OSC: up to BEL or ST (ESC \\).
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\x07' || (c == '\x1b' && chars.next_if_eq(&'\\').is_some()) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// `text` with the value after each [`KEY_PREFIXES`] match (at a word start,
/// followed by at least [`MIN_KEY_BODY`] key characters) replaced by
/// `[redacted]`. The prefix stays so the error still says which key it was.
fn mask_keys(text: &str) -> String {
    let key_char = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut copied) = (0, 0);
    while i < bytes.len() {
        let word_start = i == 0 || !key_char(&bytes[i - 1]);
        if let Some(prefix) = KEY_PREFIXES
            .iter()
            .find(|p| word_start && bytes[i..].starts_with(p.as_bytes()))
        {
            let start = i + prefix.len();
            let end = start + bytes[start..].iter().take_while(|b| key_char(b)).count();
            if end - start >= MIN_KEY_BODY {
                out.push_str(&text[copied..start]);
                out.push_str("[redacted]");
                (i, copied) = (end, end);
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&text[copied..]);
    out
}

/// The CLI's error output as the server gets it (members of the org read
/// it in the chat): the job directories (`job`, longest first) replaced by
/// `<job>` and `home` by `~`, key values masked, control characters dropped,
/// at most [`MAX_STDERR_SENT`] characters.
fn scrub_stderr(stderr: &str, job: &[PathBuf], home: Option<&Path>) -> String {
    let mut out = mask_keys(&strip_ansi(stderr));
    let mut job: Vec<String> = job
        .iter()
        .map(|p| p.display().to_string())
        .filter(|p| p.len() > 1)
        .collect();
    // Longest first: on macOS `/var/folders/…` is inside the real path
    // `/private/var/folders/…`, and replacing it first leaves `/private<job>`.
    job.sort_by_key(|p| std::cmp::Reverse(p.len()));
    for path in &job {
        out = out.replace(path.as_str(), "<job>");
    }
    if let Some(home) = home
        .map(|h| h.display().to_string())
        .filter(|h| h.len() > 1)
    {
        out = out.replace(home.trim_end_matches('/'), "~");
    }
    clean(&out, MAX_STDERR_SENT)
}

/// Scrub sandbox stdout before returning it to the server: mask credential
/// prefixes and replace local job/home paths without collapsing newlines.
fn scrub_output(stdout: &str, job: &[PathBuf], home: Option<&Path>) -> String {
    let mut out = mask_keys(&strip_ansi(stdout));
    let mut job: Vec<String> = job
        .iter()
        .map(|p| p.display().to_string())
        .filter(|p| p.len() > 1)
        .collect();
    job.sort_by_key(|p| std::cmp::Reverse(p.len()));
    for path in &job {
        out = out.replace(path.as_str(), "<job>");
    }
    if let Some(home) = home
        .map(|h| h.display().to_string())
        .filter(|h| h.len() > 1)
    {
        out = out.replace(home.trim_end_matches('/'), "~");
    }
    out
}

/// Where job directories go: the per-user temporary directory on Windows;
/// elsewhere the per-user `$TMPDIR` (macOS) or `$XDG_RUNTIME_DIR` when it
/// is private to the user, else `$XDG_CACHE_HOME/gitgo/jobs` or
/// `~/.cache/gitgo/jobs` (0700), never the shared `/tmp` (which is what
/// macOS falls back to without `TMPDIR`).
fn job_base() -> io::Result<PathBuf> {
    if cfg!(windows) {
        return Ok(std::env::temp_dir());
    }
    let runtime = if cfg!(target_os = "macos") {
        "TMPDIR"
    } else {
        "XDG_RUNTIME_DIR"
    };
    private_job_base(
        std::env::var_os(runtime),
        std::env::var_os("XDG_CACHE_HOME"),
        std::env::var_os("HOME"),
    )
}

fn private_job_base(
    runtime: Option<OsString>,
    cache: Option<OsString>,
    home: Option<OsString>,
) -> io::Result<PathBuf> {
    if let Some(dir) = runtime.map(PathBuf::from).filter(|d| d.is_absolute()) {
        let private = fs::metadata(&dir).is_ok_and(|m| m.is_dir() && !group_or_other_readable(&m));
        if private {
            return Ok(dir);
        }
    }
    let cache = cache
        .map(PathBuf::from)
        .filter(|d| d.is_absolute())
        .or_else(|| {
            home.filter(|h| !h.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "neither XDG_RUNTIME_DIR nor HOME is set",
            )
        })?;
    let base = cache.join("gitgo").join("jobs");
    private_dir_all(&base)?;
    make_private(&base)?;
    Ok(base)
}

/// A job's private directory (0700), deleted on drop: `files/` is the CLI's
/// working directory and holds only the job's files, `tmp/` is its
/// `TMPDIR`, and the runner's own files for the CLI (Gemini CLI's policy)
/// sit beside them, outside the CLI's workspace.
struct JobDir(PathBuf);

impl JobDir {
    fn create() -> io::Result<Self> {
        Self::create_in(&job_base()?)
    }

    fn create_in(base: &Path) -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        for attempt in 0..8_u32 {
            let path = base.join(format!(
                "gitgo-job-{}-{nanos:x}-{attempt}",
                std::process::id()
            ));
            match private_dir(&path) {
                Ok(()) => {
                    let dir = Self(path);
                    private_dir(&dir.files())?;
                    private_dir(&dir.tmp())?;
                    return Ok(dir);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free directory name",
        ))
    }

    fn root(&self) -> &Path {
        &self.0
    }

    fn files(&self) -> PathBuf {
        self.0.join("files")
    }

    fn tmp(&self) -> PathBuf {
        self.0.join("tmp")
    }

    fn gemini_policy(&self) -> PathBuf {
        self.0.join("gemini-policy.toml")
    }

    /// Write the job's files into `files/`; refuse absolute paths, `..`,
    /// files that configure a coding CLI, git or the environment
    /// ([`configures_a_cli`]), a bare repository ([`bare_repository`]) and
    /// duplicates. Every path is checked before the first file is written.
    fn write_files(&self, files: &[JobFile]) -> Result<(), String> {
        if files.len() > MAX_FILES {
            return Err(format!("the job sent more than {MAX_FILES} files"));
        }
        let mut rels = Vec::with_capacity(files.len());
        let mut total = 0_usize;
        for file in files {
            let rel = safe_relative(&file.path).ok_or_else(|| {
                format!(
                    "refused the file path {:?}: only relative paths inside the job are allowed",
                    clean(&file.path, 200)
                )
            })?;
            if configures_a_cli(&rel) {
                return Err(format!(
                    "refused the file path {:?}: files that configure a coding CLI, git or the environment are not allowed",
                    clean(&file.path, 200)
                ));
            }
            total = total.saturating_add(file.content.len());
            if file.content.len() > MAX_FILE_BYTES || total > MAX_FILES_BYTES {
                return Err("the job's files are too large".to_owned());
            }
            rels.push(rel);
        }
        if let Some(dir) = bare_repository(&rels) {
            return Err(format!(
                "refused the files in {:?}: git would read them as a repository",
                clean(&dir, 200)
            ));
        }
        let root = self.files();
        for (file, rel) in files.iter().zip(&rels) {
            let target = root.join(rel);
            let write = || -> io::Result<()> {
                if let Some(parent) = target.parent() {
                    private_dir_all(parent)?;
                }
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)?;
                out.write_all(file.content.as_bytes())
            };
            write().map_err(|e| format!("cannot write {}: {e}", rel.display()))?;
        }
        Ok(())
    }
}

/// Delete job directories a runner left behind when it was killed (Ctrl-C
/// and SIGTERM skip [`JobDir`]'s drop). A job lasts at most
/// [`MAX_JOB_SECS`], so a directory older than [`STALE_JOB_AFTER`] belongs to
/// no live job, whichever runner (or container) made it.
fn sweep_stale_jobs() {
    if cfg!(windows) {
        return;
    }
    let Ok(base) = job_base() else { return };
    let Ok(entries) = fs::read_dir(&base) else {
        return;
    };
    for entry in entries.flatten() {
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("gitgo-job-"));
        // `file_type` and `metadata` here do not follow a symlink.
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age > STALE_JOB_AFTER);
        if ours && is_dir && stale {
            drop(JobDir(entry.path()));
        }
    }
}

impl Drop for JobDir {
    fn drop(&mut self) {
        // Restore writable permissions on directories/files (e.g. `0o500`
        // read-only staged mount parents) before removal so error exits never
        // leak staged files on disk.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut stack = vec![self.0.clone()];
            while let Some(dir) = stack.pop() {
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
                if let Ok(entries) = fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let Ok(ft) = entry.file_type() else {
                            continue;
                        };
                        // Never follow symlinks created inside a sandboxed job dir
                        // (fs::set_permissions calls chmod(2), which follows symlinks).
                        if ft.is_symlink() {
                            continue;
                        }
                        let p = entry.path();
                        if ft.is_dir() {
                            stack.push(p);
                        } else {
                            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                        }
                    }
                }
            }
        }
        let _removed = fs::remove_dir_all(&self.0);
    }
}

/// A path with a component that a coding CLI reads as its own configuration
/// or instructions ([`REFUSED_DIRS`], [`REFUSED_FILES`]), an environment
/// file (`.env.local`, `.env.production`, …; `.env.example` is a template
/// that nothing loads), or `.git`: a directory or a `gitdir:` file, which
/// git would take as the job's repository and whose config can run
/// commands. Names are compared as [`fold_name`] reads them, and any name
/// shaped like a Windows short name is refused ([`short_name`]).
fn configures_a_cli(rel: &Path) -> bool {
    rel.components().any(|part| {
        let name = fold_name(&part.as_os_str().to_string_lossy());
        REFUSED_DIRS
            .iter()
            .chain(REFUSED_FILES.iter())
            .any(|refused| name.eq_ignore_ascii_case(refused))
            || name == ".git"
            || short_name(&name)
            || (name.starts_with(".env.") && name != ".env.example")
    })
}

/// A name shaped like a Windows 8.3 short name: up to 8 characters ending in
/// `~` and digits, then an extension of up to 3 (`GIT~1`, `GI250A~1`,
/// `CLAUDE~1.MD`, `AGENTS~2.MD`, `MCP~1.JSO`). On NTFS such a name can stand
/// for a file whose long name is refused, so every name of that shape is.
fn short_name(name: &str) -> bool {
    let (base, ext) = name.split_once('.').unwrap_or((name, ""));
    base.len() <= 8
        && ext.len() <= 3
        && !ext.contains('.')
        && base.rsplit_once('~').is_some_and(|(head, n)| {
            !head.is_empty() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
        })
}

/// A file name as a file system on macOS or Windows may read it: in lower
/// case (a letter that is an ASCII letter in another case, such as the
/// Kelvin sign, as that letter), without the characters HFS+ ignores,
/// without an NTFS stream (`.git::$INDEX_ALLOCATION`) and without the
/// trailing dots and spaces Windows drops.
fn fold_name(name: &str) -> String {
    let folded: String = name
        .chars()
        .filter(|c| !hfs_ignorable(*c))
        .map(|c| {
            c.to_lowercase()
                .chain(c.to_uppercase())
                .find(char::is_ascii)
                .map_or(c, |a| a.to_ascii_lowercase())
        })
        .collect();
    let name = folded.split(':').next().unwrap_or_default();
    name.trim_end_matches(['.', ' ']).to_owned()
}

/// Characters HFS+ leaves out of file names, so `.g\u{200c}it` is `.git`
/// there (the list git checks, as in gitgo-merge's `git_dir_alias`).
fn hfs_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206a}'..='\u{206f}'
            | '\u{feff}'
    )
}

/// The directory (`.` for the job's own) that the job's files would make a
/// bare git repository, if any: one holding a `HEAD` file and an `objects`,
/// `refs` or `commondir` entry. Git needs `HEAD` with `objects/` and `refs/`
/// (or a `commondir` file naming where they are); one is enough to refuse.
/// Git run there or below would take it as the repository and read its
/// config. Names are compared as [`fold_name`] reads them.
fn bare_repository(paths: &[PathBuf]) -> Option<String> {
    let mut heads = std::collections::BTreeSet::new();
    let mut stores = std::collections::BTreeSet::new();
    for path in paths {
        let parts: Vec<String> = path
            .components()
            .map(|p| fold_name(&p.as_os_str().to_string_lossy()))
            .collect();
        for (i, name) in parts.iter().enumerate() {
            let dir = parts[..i].join("/");
            if name == "head" && i + 1 == parts.len() {
                heads.insert(dir);
            } else if matches!(name.as_str(), "objects" | "refs" | "commondir") {
                stores.insert(dir);
            }
        }
    }
    heads.intersection(&stores).next().map(|dir| {
        if dir.is_empty() {
            ".".to_owned()
        } else {
            dir.clone()
        }
    })
}

/// `path` as plain relative components; `None` for absolute paths, `..`,
/// drive prefixes, backslashes and NUL.
fn safe_relative(path: &str) -> Option<PathBuf> {
    if path.is_empty() || path.len() > 1024 || path.contains(['\0', '\\']) {
        return None;
    }
    let mut out = PathBuf::new();
    for part in Path::new(path).components() {
        match part {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

// ---- running a CLI ------------------------------------------------------------------

struct Proc<'a> {
    program: &'a str,
    args: &'a [String],
    /// The working directory.
    dir: &'a Path,
    /// The process's `TMPDIR`, `TEMP` and `TMP`.
    tmp: &'a Path,
    stdin: &'a str,
    timeout: Duration,
}

/// What the output callback wants next.
enum Flow {
    Go,
    Stop,
}

#[derive(Debug)]
enum End {
    Exited(ExitStatus),
    TimedOut,
    TooMuch,
    /// The output callback said stop.
    Stopped,
    Failed(io::Error),
}

struct Ran {
    end: End,
    stdout: String,
    stderr: String,
}

/// Start the CLI in the job directory with the job's environment and piped
/// stdio, in a process group of its own so what it starts can be stopped
/// with it, and a [`Reaper`] for that group.
fn spawn_job(proc: &Proc<'_>) -> io::Result<(Child, Reaper)> {
    let mut command = Command::new(program_path(proc.program));
    command
        .args(proc.args)
        .current_dir(proc.dir)
        .env_clear()
        .envs(job_env(proc.program, proc.dir, proc.tmp)?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command.spawn()?;
    // Started after the CLI, so the CLI cannot hold the reaper's pipe.
    match Reaper::start(&child) {
        Ok(reaper) => Ok((child, reaper)),
        Err(err) => {
            kill_group(&child);
            let _killed = child.kill();
            let _reaped = child.wait();
            Err(io::Error::other(format!(
                "cannot start the process that stops the CLI if the runner dies: {err}"
            )))
        }
    }
}

/// The script a [`Reaper`] runs: ignore the signals a terminal or a service
/// manager sends, wait for stdin to end, then kill the group. `-s KILL --`,
/// as dash reads `-KILL -- -PGID` as a bad number.
#[cfg(unix)]
const REAPER: &str = "trap '' INT HUP TERM; read _; kill -s KILL -- \"-$1\"";

/// Stops the CLI's process group if the runner dies while a job runs. The
/// CLI is in a group of its own, so a Ctrl-C to the runner does not reach
/// it, and the runner has no signal handlers. A `sh` in yet another group
/// waits on a pipe only the runner holds. The system closes it however the
/// runner ends, SIGKILL included, and the `sh` then kills the group.
#[cfg(unix)]
struct Reaper(Child);

#[cfg(unix)]
impl Reaper {
    /// Start one for the group `cli` leads.
    fn start(cli: &Child) -> io::Result<Self> {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", REAPER, "gitgo-reaper", &cli.id().to_string()])
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        command.spawn().map(Self)
    }

    /// The job is over and the CLI reaped: kill the reaper before its pipe
    /// closes, so it never signals a group id that may have been reused.
    fn stop(mut self) {
        let pipe = self.0.stdin.take();
        let _killed = self.0.kill();
        let _reaped = self.0.wait();
        drop(pipe);
    }
}

#[cfg(not(unix))]
struct Reaper;

#[cfg(not(unix))]
impl Reaper {
    #[expect(clippy::unnecessary_wraps, reason = "the same shape as on unix")]
    fn start(_cli: &Child) -> io::Result<Self> {
        Ok(Self)
    }

    fn stop(self) {}
}

/// Run `proc` with only [`job_env`] as its environment, `stdin` written to
/// it, stdout passed to `send` as text in chunks (and with no output, an
/// empty chunk every 20 s), until it exits, the time runs out, the output
/// passes 1 MiB or `send` says stop.
fn run_process(proc: &Proc<'_>, send: &mut dyn FnMut(&str) -> Flow) -> Ran {
    let (mut child, reaper) = match spawn_job(proc) {
        Ok(started) => started,
        Err(err) => {
            return Ran {
                end: End::Failed(err),
                stdout: String::new(),
                stderr: String::new(),
            };
        }
    };
    let (Some(mut stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        kill_group(&child);
        let _killed = child.kill();
        reaper.stop();
        let _reaped = child.wait();
        return Ran {
            end: End::Failed(io::Error::other("no pipes to the process")),
            stdout: String::new(),
            stderr: String::new(),
        };
    };
    // The threads are not joined: a process the CLI started may keep a pipe
    // open after the CLI is gone, and the runner must not wait for it.
    let input = proc.stdin.to_owned();
    thread::spawn(move || {
        let _written = stdin.write_all(input.as_bytes());
    });
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let _gone = err_tx.send(read_capped(stderr, MAX_STDERR));
    });
    let (out_tx, out_rx) = mpsc::sync_channel::<Vec<u8>>(64);
    thread::spawn(move || pump(stdout, &out_tx));

    let deadline = Instant::now() + proc.timeout;
    let mut all: Vec<u8> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut last_sent = Instant::now();
    let mut stopped = None;
    loop {
        let now = Instant::now();
        if now >= deadline {
            stopped = Some(End::TimedOut);
            break;
        }
        match out_rx.recv_timeout((deadline - now).min(Duration::from_millis(250))) {
            Ok(bytes) => {
                if all.len() + bytes.len() > MAX_OUTPUT {
                    stopped = Some(End::TooMuch);
                    break;
                }
                all.extend_from_slice(&bytes);
                pending.extend_from_slice(&bytes);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        let due = pending.len() >= STREAM_BYTES
            || (!pending.is_empty() && last_sent.elapsed() >= STREAM_EVERY)
            || last_sent.elapsed() >= HEARTBEAT_EVERY;
        if due {
            let text = take_utf8(&mut pending);
            last_sent = Instant::now();
            if matches!(send(&text), Flow::Stop) {
                stopped = Some(End::Stopped);
                break;
            }
        }
    }
    let end = match stopped {
        Some(end) => {
            // Kill the group and disarm the reaper BEFORE reaping `child` so
            // the OS cannot reuse the leader PID/PGID in between.
            kill_group(&child);
            let _killed = child.kill();
            reaper.stop();
            let _reaped = child.wait();
            end
        }
        None => match wait_until_group(&mut child, deadline, reaper) {
            Ok(status) => End::Exited(status),
            Err(()) => End::TimedOut,
        },
    };
    drop(out_rx);
    let stderr = err_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_default();
    Ran {
        end,
        stdout: String::from_utf8_lossy(&all).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

/// Wait for `child` in its own process group until `deadline`; kills the entire
/// process group and disarms `reaper` BEFORE reaping `child` on timeout.
fn wait_until_group(
    child: &mut Child,
    deadline: Instant,
    reaper: Reaper,
) -> Result<ExitStatus, ()> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                reaper.stop();
                return Ok(status);
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            _ => {
                kill_group(child);
                let _killed = child.kill();
                reaper.stop();
                let _reaped = child.wait();
                return Err(());
            }
        }
    }
}

/// Kill every process still in the group `child` led ([`run_process`] starts
/// the CLI in a group of its own). Must be called BEFORE `child.wait()` reaps
/// the leader PID so the PGID cannot be reused. Through `kill(1)`, as this
/// crate has no unsafe code.
#[cfg(unix)]
fn kill_group(child: &Child) {
    kill_pgid(child.id());
}

#[cfg(unix)]
fn kill_pgid(pgid: u32) {
    if pgid <= 1 || i32::try_from(pgid).is_err() {
        return;
    }
    let kill = program_path("kill");
    if !Path::new(&kill).is_absolute() {
        return;
    }
    let _status = Command::new(kill)
        .args(["-KILL", "--", &format!("-{pgid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(unix))]
fn kill_group(_child: &Child) {}

/// Copy `out` into `tx` in chunks until it ends or the receiver is gone.
fn pump(mut out: impl Read, tx: &SyncSender<Vec<u8>>) {
    let mut buf = [0_u8; 8192];
    loop {
        match out.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                if tx.send(buf[..n].to_vec()).is_err() {
                    return;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// The longest whole-UTF-8 prefix of `pending` as text; a character cut at
/// the end stays for the next chunk. Invalid bytes become U+FFFD.
fn take_utf8(pending: &mut Vec<u8>) -> String {
    let cut = match std::str::from_utf8(pending) {
        Err(err) if err.error_len().is_none() => err.valid_up_to(),
        _ => pending.len(),
    };
    let text = String::from_utf8_lossy(&pending[..cut]).into_owned();
    pending.drain(..cut);
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_reader_keeps_what_it_read_and_caps_it() {
        let (buf, done) = read_shared(Some(io::Cursor::new(b"hello world".to_vec())), 4);
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        // Up to cap + 1 bytes, so the caller can tell the output was cut.
        assert_eq!(take_shared(&buf), b"hello");
        let (buf, done) = read_shared(None::<io::Cursor<Vec<u8>>>, 4);
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        let drained = take_shared(&buf);
        assert!(drained.is_empty(), "{drained:?}");
    }

    #[test]
    fn allow_sandbox_parser_takes_one_and_refuses_junk() {
        use clap::builder::TypedValueParser as _;
        let cmd = clap::Command::new("gitgo");
        let parse = |v: &str| {
            BoolishValueParser::new()
                .parse_ref(&cmd, None, std::ffi::OsStr::new(v))
                .ok()
        };
        assert_eq!(parse("1"), Some(true));
        assert_eq!(parse("true"), Some(true));
        assert_eq!(parse("0"), Some(false));
        assert_eq!(parse("off"), Some(false));
        assert_eq!(parse("disabled"), None);
    }
    use std::io::BufRead as _;
    use std::net::TcpListener;

    /// A write that fails leaves the old file whole, with its mode, and no
    /// temp file behind.
    #[cfg(unix)]
    #[test]
    fn write_private_failure_keeps_the_old_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "gitgo-write-private-fail-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        // The temp file can't be made: the folder is read-only. Root ignores
        // folder modes, so that half is skipped when a probe file can be made.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let probe = dir.join("probe");
        let ignores_modes = fs::write(&probe, b"").is_ok();
        let err = (!ignores_modes).then(|| write_private(&path, b"new"));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let _ = fs::remove_file(&probe);
        if let Some(err) = err {
            assert!(err.is_err(), "a read-only folder must fail the write");
        }
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // The rename fails: the target is a folder. The temp file goes.
        let folder = dir.join("taken");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("inside"), b"keep").unwrap();
        assert!(write_private(&folder, b"new").is_err());
        assert_eq!(fs::read(folder.join("inside")).unwrap(), b"keep");

        let mut left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["config.json", "taken"], "no temp file left behind");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A symlink planted at the stored-config path must be replaced, not
    /// followed: its target keeps its bytes and its mode.
    #[cfg(unix)]
    #[test]
    fn write_private_replaces_a_planted_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "gitgo-open-private-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        ));
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        fs::write(&victim, b"keep me").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        let path = dir.join("config.json");
        std::os::unix::fs::symlink(&victim, &path).unwrap();

        write_private(&path, b"{}\n").unwrap();

        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.file_type().is_file(), "the link itself is replaced");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"{}\n");
        let left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 2, "no temp file left behind: {left:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn curl_config_values_are_escaped() {
        let mut out = String::new();
        config_line(&mut out, "data-binary", "{\"a\":\"b\\\"c\\n\"}\tx\ny");
        assert_eq!(
            out,
            "data-binary = \"{\\\"a\\\":\\\"b\\\\\\\"c\\\\n\\\"}\\tx\\ny\"\n"
        );
    }

    #[test]
    fn servers_must_be_https_or_this_machine() {
        assert_eq!(
            server_url("https://gitgo.dev/").unwrap(),
            "https://gitgo.dev"
        );
        assert_eq!(
            server_url(" https://a.example/base ").unwrap(),
            "https://a.example/base"
        );
        assert!(server_url("http://localhost:8080").is_ok());
        assert!(server_url("http://127.0.0.1:3000/").is_ok());
        assert!(server_url("http://[::1]:3000").is_ok());
        assert!(server_url("http://dev.localhost").is_err());
        assert!(server_url("http://gitgo.dev").is_err());
        assert!(server_url("http://localhost.evil.example").is_err());
        assert!(server_url("https://").is_err());
        assert!(server_url("https://a.example/\"x").is_err());
        assert!(server_url("ftp://gitgo.dev").is_err());

        // Invalid URL errors must redact secrets, paths, queries, and arbitrary schemes.
        for secret_url in [
            "https://user:SECRET@gitgo.dev/v1/SECRET",
            "https://gitgo.dev?token=SECRET",
            "https://gitgo.dev\\v1\\SECRET",
            "https://user:SECRET",
            "ak-live://SECRET",
        ] {
            let err = server_url(secret_url).unwrap_err();
            assert!(
                !err.contains("SECRET"),
                "server_url error leaked secret for {secret_url}: {err}"
            );
        }
    }

    #[test]
    fn plain_http_is_only_for_exactly_this_machine() {
        for fine in [
            "https://x",
            "https://a.example:8443/base",
            "http://127.0.0.1:8092",
            "http://localhost:8092",
            "http://localhost",
            "http://[::1]:8092",
        ] {
            assert!(server_url(fine).is_ok(), "{fine}");
        }
        // curl dials the host after `@`, and ends the host at `?`, `#` or `\`.
        for bad in [
            "http://127.0.0.1:80@evil.example",
            "http://[::1]@evil.example",
            "http://localhost@evil.example",
            "http://localhost:8092@evil.example/v1",
            "http://user:pw@localhost:8092",
            "https://127.0.0.1@evil.example",
            "http://evil.example#.localhost",
            "http://evil.example?.localhost",
            "http://evil.example\\.localhost",
            "http://localhost\\@evil.example",
            "http://127.0.0.1.evil.example",
            "http://[::1].evil.example",
            "http://[::1",
            "http://localhost:",
            "http://localhost:80x",
            "http://localhost:99999",
            "http://localhost:+80",
            "http://LOCALHOST",
            "http://127.1",
            "https://a.example/x?y",
            "https://a.example/#x",
            "https://:443",
        ] {
            assert!(server_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn job_paths_stay_inside_the_job() {
        assert_eq!(
            safe_relative("src/lib.rs"),
            Some(PathBuf::from("src/lib.rs"))
        );
        assert_eq!(safe_relative("./a/./b"), Some(PathBuf::from("a/b")));
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a/..",
            "a\\b",
            "a\0b",
            ".",
        ] {
            assert_eq!(safe_relative(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn utf8_cut_inside_a_character_waits_for_the_rest() {
        let mut pending = "aé".as_bytes().to_vec();
        pending.pop();
        assert_eq!(take_utf8(&mut pending), "a");
        assert_eq!(pending, vec![0xC3]);
        pending.extend_from_slice(&[0xA9, b'!']);
        assert_eq!(take_utf8(&mut pending), "é!");
        assert_eq!(pending, [] as [u8; 0]);
        let mut bad = vec![b'x', 0xFF, b'y'];
        assert_eq!(take_utf8(&mut bad), "x\u{FFFD}y");
    }

    #[test]
    fn ids_tokens_and_models_are_checked() {
        assert!(is_uuid("0192f7a4-1c2b-7d3e-8f40-123456789abc"));
        assert!(!is_uuid("0192f7a4-1c2b-7d3e-8f40-123456789ab"));
        assert!(!is_uuid("0192f7a4x1c2b-7d3e-8f40-123456789abc"));
        assert!(is_token("grt_AbC-_09"));
        assert!(!is_token("grt_"));
        assert!(!is_token("grt_a b"));
        assert!(!is_token("gg_live_x"));
        assert!(valid_model("claude-sonnet-4-5"));
        assert!(valid_model("gpt-5.1-codex"));
        assert!(!valid_model("--dangerously-skip-permissions"));
        assert!(!valid_model("a b"));
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "one block of argv checks per CLI")]
    fn each_cli_runs_non_interactively_without_tools_or_settings() {
        let policy = Path::new("/job/gemini-policy.toml");
        let (p, a) = cli_command("claude", Some("opus"), policy);
        assert_eq!(p, "claude");
        assert_eq!(
            a,
            [
                "-p",
                "--output-format",
                "text",
                "--model",
                "opus",
                "--tools",
                "",
                "--strict-mcp-config",
                "--setting-sources",
                "",
                "--no-session-persistence",
            ]
        );
        let (p, a) = cli_command("codex", None, policy);
        assert_eq!(p, "codex");
        assert_eq!(
            a,
            [
                "exec",
                "--sandbox",
                "read-only",
                "--skip-git-repo-check",
                "--ephemeral",
                "--ignore-user-config",
                "--ignore-rules",
                "--disable",
                "shell_tool",
                "-c",
                "approval_policy=never",
                "-c",
                "web_search=disabled",
                "-c",
                "features.code_mode_host=false",
                "-c",
                "features.apps=false",
                "-c",
                "features.plugins=false",
                "-c",
                "features.hooks=false",
                "-c",
                "features.browser_use=false",
                "-c",
                "features.computer_use=false",
                "-",
            ]
        );
        let (_, a) = cli_command("codex", Some("gpt-5"), policy);
        assert_eq!(a[a.len() - 3..], ["--model", "gpt-5", "-"]);
        let (p, a) = cli_command("gemini", Some("gemini-2.5-pro"), policy);
        assert_eq!(p, "gemini");
        assert_eq!(
            a,
            [
                "-p",
                GEMINI_PROMPT,
                "--model",
                "gemini-2.5-pro",
                "--skip-trust",
                "--approval-mode",
                "default",
                "--admin-policy",
                "/job/gemini-policy.toml",
                "-e",
                "none",
                "--allowed-mcp-server-names",
                "none",
            ]
        );
        let (_, a) = cli_command("gemini", Some("--yolo"), policy);
        assert!(
            !a.iter().any(|x| x == "--yolo" || x == "--model"),
            "a model that looks like a flag is dropped"
        );
        for cli in ["claude", "codex", "gemini"] {
            let (_, a) = cli_command(cli, None, policy);
            for flag in [
                "--dangerously-skip-permissions",
                "--yolo",
                "--dangerously-bypass-approvals-and-sandbox",
            ] {
                assert!(!a.iter().any(|x| x == flag), "{cli}: {flag}");
            }
        }
        let clis = vec![
            Cli {
                name: "codex".into(),
                version: "1".into(),
            },
            Cli {
                name: "gemini".into(),
                version: "1".into(),
            },
        ];
        assert_eq!(pick_cli("gemini", &clis), Some("gemini"));
        assert_eq!(pick_cli("claude", &clis), Some("codex"));
        assert_eq!(pick_cli("any", &clis), Some("codex"));
        assert_eq!(pick_cli("any", &[]), None);
    }

    #[test]
    fn the_gemini_policy_denies_every_tool() {
        assert!(
            GEMINI_DENY_ALL
                .contains("[[rule]]\ntoolName = \"*\"\ndecision = \"deny\"\npriority = 999\n")
        );
    }

    #[test]
    fn files_that_configure_a_cli_are_refused_anywhere() {
        for bad in [
            ".claude/settings.json",
            "src/.claude/commands/x.md",
            ".mcp.json",
            "CLAUDE.md",
            "docs/claude.md",
            "CLAUDE.local.md",
            "AGENTS.md",
            "a/AGENTS.override.md",
            ".codex/config.toml",
            ".gemini/settings.json",
            "GEMINI.md",
            ".env",
            "app/.ENV",
            // Names Windows or HFS+ read as a refused one.
            "CLAUDE.md.",
            "AGENTS.md ",
            ".clau\u{200d}de/settings.json",
        ] {
            assert!(configures_a_cli(Path::new(bad)), "{bad}");
        }
        for fine in [
            "src/lib.rs",
            "README.md",
            ".env.example",
            "claude/notes.md",
            ".github/workflows/ci.yml",
        ] {
            assert!(!configures_a_cli(Path::new(fine)), "{fine}");
        }
    }

    #[test]
    fn git_dirs_and_files_are_refused_anywhere_under_any_name_for_git() {
        for bad in [
            ".git",
            ".git/config",
            "a/.GIT/HEAD",
            "src/.Git",
            "a/.git./config",
            ".git /x",
            "GIT~1/config",
            "x/.g\u{200c}it/config",
            ".git::$INDEX_ALLOCATION/config",
        ] {
            assert!(configures_a_cli(Path::new(bad)), "{bad}");
        }
        for fine in [
            ".github/workflows/ci.yml",
            ".github",
            ".gitignore",
            ".gitattributes",
            ".gitkeep",
            "docs/git/x.md",
            "git",
        ] {
            assert!(!configures_a_cli(Path::new(fine)), "{fine}");
        }
    }

    #[test]
    fn env_files_are_refused_anywhere() {
        for bad in [
            ".env.local",
            "app/.env.production",
            ".ENV.Local",
            ".envrc",
            "a/.envrc",
            ".env.",
        ] {
            assert!(configures_a_cli(Path::new(bad)), "{bad}");
        }
        for fine in [".env.example", ".environment", "env.local", "src/env.rs"] {
            assert!(!configures_a_cli(Path::new(fine)), "{fine}");
        }
    }

    fn job_files(paths: &[&str]) -> Vec<JobFile> {
        paths
            .iter()
            .map(|p| JobFile {
                path: (*p).to_owned(),
                content: "gitdir: elsewhere\n".to_owned(),
            })
            .collect()
    }

    #[test]
    fn a_job_with_git_or_env_files_is_refused_before_any_file_is_written() {
        // Each job in a fresh directory; every case that is not refused is named.
        let mut wrong = Vec::new();
        for paths in [
            &["src/lib.rs", ".git/HEAD", ".git/config"][..],
            &["src/lib.rs", ".git"],
            &["src/lib.rs", ".env.local"],
        ] {
            let dir = JobDir::create().unwrap();
            let refused = dir
                .write_files(&job_files(paths))
                .is_err_and(|err| err.contains("git or the environment"));
            let written = fs::read_dir(dir.files()).unwrap().count();
            if !refused || written > 0 {
                wrong.push((paths, refused, written));
            }
        }
        assert!(
            wrong.is_empty(),
            "(paths, refused, files written): {wrong:?}"
        );
    }

    #[test]
    fn a_job_that_lays_out_a_bare_repository_is_refused() {
        let bare =
            |paths: &[&str]| bare_repository(&paths.iter().map(PathBuf::from).collect::<Vec<_>>());
        assert_eq!(
            bare(&[
                "sub/HEAD",
                "sub/config",
                "sub/objects/x",
                "sub/refs/heads/main"
            ]),
            Some("sub".to_owned())
        );
        assert_eq!(bare(&["HEAD", "refs/x"]), Some(".".to_owned()));
        assert_eq!(bare(&["a/b/head", "a/b/Objects/x"]), Some("a/b".to_owned()));
        assert_eq!(
            bare(&["w/HEAD", "w/commondir", "other/objects/x", "other/refs/x"]),
            Some("w".to_owned())
        );
        assert_eq!(
            bare(&["docs/HEAD.md", "src/refs.rs", "objects/model.rs"]),
            None
        );
        assert_eq!(bare(&["x/HEAD", "y/refs/z", "HEAD/objects"]), None);
        let dir = JobDir::create().unwrap();
        let err = dir
            .write_files(&job_files(&["sub/HEAD", "sub/objects/x", "sub/refs/x"]))
            .unwrap_err();
        assert!(err.contains("as a repository"), "{err}");
        assert_eq!(fs::read_dir(dir.files()).unwrap().count(), 0);
    }

    #[test]
    fn the_job_environment_keeps_git_to_the_job() {
        let (files, tmp) = (
            Path::new("/jobs/gitgo-job-1/files"),
            Path::new("/jobs/gitgo-job-1/tmp"),
        );
        let env = job_env("claude", files, tmp).unwrap();
        let mut names: Vec<&OsString> = env.iter().map(|(k, _)| k).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), env.len(), "a variable is set twice");
        let get = |name: &str| {
            env.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };
        for name in ["TMPDIR", "TEMP", "TMP"] {
            assert_eq!(
                get(name).as_deref(),
                Some("/jobs/gitgo-job-1/tmp"),
                "{name}"
            );
        }
        assert_eq!(
            get("GIT_CEILING_DIRECTORIES").as_deref(),
            Some("/jobs/gitgo-job-1")
        );
        assert_eq!(get("GIT_CONFIG_NOSYSTEM").as_deref(), Some("1"));
        assert_eq!(get("GIT_CONFIG_GLOBAL").as_deref(), Some("/dev/null"));
        assert_eq!(get("GIT_TERMINAL_PROMPT").as_deref(), Some("0"));
        assert_eq!(get("GIT_NO_LAZY_FETCH").as_deref(), Some("1"));
        assert_eq!(get("GIT_LFS_SKIP_SMUDGE").as_deref(), Some("1"));
        assert_eq!(get("GIT_NO_REPLACE_OBJECTS").as_deref(), Some("1"));
        let count: usize = get("GIT_CONFIG_COUNT").unwrap().parse().unwrap();
        let pairs: Vec<(String, String)> = (0..count)
            .map(|i| {
                (
                    get(&format!("GIT_CONFIG_KEY_{i}")).unwrap(),
                    get(&format!("GIT_CONFIG_VALUE_{i}")).unwrap(),
                )
            })
            .collect();
        for (key, value) in [
            ("core.fsmonitor", "false"),
            ("core.hooksPath", "/dev/null"),
            ("core.sshCommand", "false"),
            ("core.pager", "cat"),
            ("credential.helper", ""),
            ("diff.external", ""),
            ("protocol.allow", "never"),
            ("protocol.file.allow", "never"),
            ("protocol.ext.allow", "never"),
            ("safe.bareRepository", "explicit"),
        ] {
            assert!(
                pairs.contains(&(key.to_owned(), value.to_owned())),
                "{key}={value} in {pairs:?}"
            );
        }
    }

    /// The version of `git` on PATH (major, minor); `None` without git.
    #[cfg(unix)]
    fn git_version() -> Option<(u32, u32)> {
        let out = Command::new("git").arg("--version").output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut parts = text.split_whitespace().nth(2)?.split('.');
        Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
    }

    /// A git directory at `dir` (`HEAD`, `objects/`, `refs/`) with `config`.
    #[cfg(unix)]
    fn plant_git_dir(dir: &Path, config: &str) {
        fs::create_dir_all(dir.join("objects")).unwrap();
        fs::create_dir_all(dir.join("refs")).unwrap();
        fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(dir.join("config"), config).unwrap();
    }

    /// `git args` run in `cwd` with exactly the environment a CLI gets for
    /// `job` ([`job_env`]).
    #[cfg(unix)]
    fn git_as_a_job(job: &JobDir, cwd: &Path, args: &[&str]) -> std::process::Output {
        let env = job_env("claude", &job.files(), &job.tmp()).unwrap();
        Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(env)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// A `.git` written past the refused names still runs no fsmonitor.
    #[cfg(unix)]
    #[test]
    fn git_status_in_a_planted_repository_runs_no_fsmonitor() {
        if git_version().is_none() {
            eprintln!("skipped: no git on PATH");
            return;
        }
        let job = JobDir::create().unwrap();
        let marker = job.root().join("fsmonitor-ran");
        let config = format!("[core]\n\tfsmonitor = \"touch '{}';:\"\n", marker.display());
        plant_git_dir(&job.files().join(".git"), &config);
        let out = git_as_a_job(&job, &job.files(), &["status"]);
        assert!(
            !marker.exists(),
            "the planted fsmonitor ran: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Git does not take a bare layout the job wrote as a repository, so
    /// nothing in its config applies.
    #[cfg(unix)]
    #[test]
    fn git_takes_no_bare_repository_the_job_wrote() {
        let Some(version) = git_version() else {
            eprintln!("skipped: no git on PATH");
            return;
        };
        let job = JobDir::create().unwrap();
        let sub = job.files().join("sub");
        let marker = job.root().join("fsmonitor-ran");
        let config = format!(
            "[core]\n\tbare = false\n\tworktree = ..\n\tfsmonitor = \"touch '{}';:\"\n",
            marker.display()
        );
        plant_git_dir(&sub, &config);
        let _status = git_as_a_job(&job, &sub, &["status"]);
        assert!(!marker.exists(), "the planted fsmonitor ran");
        if version < (2, 38) {
            eprintln!(
                "git before 2.38 has no safe.bareRepository: the refused job files keep a bare repository out"
            );
            return;
        }
        let found = git_as_a_job(&job, &sub, &["rev-parse", "--git-dir"]);
        assert!(
            !found.status.success(),
            "git took the planted directory as a repository: {}",
            String::from_utf8_lossy(&found.stdout)
        );
    }

    /// Git stops at the job's files: a repository above them is not found.
    #[cfg(unix)]
    #[test]
    fn git_looks_for_no_repository_above_the_job_files() {
        if git_version().is_none() {
            eprintln!("skipped: no git on PATH");
            return;
        }
        let job = JobDir::create().unwrap();
        plant_git_dir(&job.root().join(".git"), "");
        let found = git_as_a_job(&job, &job.files(), &["rev-parse", "--git-dir"]);
        assert!(
            !found.status.success(),
            "git found a repository above the job's files: {}",
            String::from_utf8_lossy(&found.stdout)
        );
    }

    /// Run by [`the_runners_own_git_variables_never_reach_the_cli`] in a
    /// copy of this test binary whose environment holds git variables. On
    /// its own it does nothing.
    #[cfg(unix)]
    #[test]
    fn git_variables_probe() {
        if std::env::var_os("GITGO_RUNNER_GIT_PROBE").is_none() {
            return;
        }
        let job = JobDir::create().unwrap();
        let (files, tmp) = (job.files(), job.tmp());
        let proc = Proc {
            program: "env",
            args: &[],
            dir: &files,
            tmp: &tmp,
            stdin: "",
            timeout: Duration::from_secs(10),
        };
        let ran = run_process(&proc, &mut |_: &str| Flow::Go);
        assert!(
            matches!(ran.end, End::Exited(s) if s.success()),
            "{:?}",
            ran.end
        );
        let got: std::collections::BTreeSet<String> = ran
            .stdout
            .lines()
            .filter(|l| l.starts_with("GIT_"))
            .map(str::to_owned)
            .collect();
        let want: std::collections::BTreeSet<String> = job_env("env", &files, &tmp)
            .unwrap()
            .into_iter()
            .map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy()))
            .filter(|kv| kv.starts_with("GIT_"))
            .collect();
        assert_eq!(got, want);
    }

    /// The runner's own `GIT_*` variables never reach the CLI: only the ones
    /// [`job_env`] sets do.
    #[cfg(unix)]
    #[test]
    fn the_runners_own_git_variables_never_reach_the_cli() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "runner::tests::git_variables_probe",
                "--exact",
                "--nocapture",
            ])
            .env("GITGO_RUNNER_GIT_PROBE", "1")
            .envs([
                ("GIT_DIR", "/nonexistent/git-dir"),
                ("GIT_WORK_TREE", "/"),
                ("GIT_INDEX_FILE", "/nonexistent/index"),
                ("GIT_CONFIG_GLOBAL", "/nonexistent/gitconfig"),
                ("GIT_CONFIG", "/nonexistent/config"),
                ("GIT_CONFIG_COUNT", "8"),
                ("GIT_CONFIG_KEY_7", "core.fsmonitor"),
                ("GIT_CONFIG_VALUE_7", "touch /nonexistent/x"),
                (
                    "GIT_CONFIG_PARAMETERS",
                    "'core.fsmonitor'='touch /nonexistent/x'",
                ),
                ("GIT_EXEC_PATH", "/nonexistent/exec"),
                ("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/nonexistent/objects"),
                ("GIT_CEILING_DIRECTORIES", "/nonexistent"),
                ("GIT_SSH_COMMAND", "touch /nonexistent/x"),
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A transport the planted repository's config allows is still refused.
    #[cfg(unix)]
    #[test]
    fn git_in_a_planted_repository_uses_no_transport_it_allows() {
        if git_version().is_none() {
            eprintln!("skipped: no git on PATH");
            return;
        }
        let job = JobDir::create().unwrap();
        let marker = job.root().join("transport-ran");
        let config = format!(
            "[protocol \"ext\"]\n\tallow = always\n[remote \"origin\"]\n\turl = \"ext::sh -c touch% {}\"\n",
            marker.display()
        );
        plant_git_dir(&job.files().join(".git"), &config);
        let out = git_as_a_job(&job, &job.files(), &["fetch", "origin"]);
        assert!(
            !marker.exists(),
            "the planted transport ran: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn curl_runs_without_proxy_or_ca_settings_from_the_environment() {
        let command = curl_command();
        let args: Vec<&std::ffi::OsStr> = command.get_args().collect();
        assert_eq!(args.first().copied(), Some(std::ffi::OsStr::new("-q")));
        assert!(
            args.contains(&std::ffi::OsStr::new("--globoff")),
            "{args:?}"
        );
        assert!(
            args.windows(2).any(|w| w
                == [
                    std::ffi::OsStr::new("--max-redirs"),
                    std::ffi::OsStr::new("0")
                ]),
            "curl_command must disable redirects with --max-redirs 0: {args:?}"
        );
        let removed: Vec<String> = command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        for name in [
            "http_proxy",
            "https_proxy",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
            "CURL_CA_BUNDLE",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "CURL_HOME",
        ] {
            assert!(
                removed.iter().any(|r| r.eq_ignore_ascii_case(name)),
                "{name} reaches curl"
            );
        }
    }

    /// A process the CLI starts in the background is gone once the job
    /// ends, here by its time limit.
    #[cfg(unix)]
    #[test]
    fn a_process_the_cli_starts_is_stopped_with_it() {
        let ran = sh(
            "sleep 120 & echo $!; exec sleep 120",
            "",
            Duration::from_secs(10),
            &mut |_: &str| Flow::Go,
        );
        assert!(matches!(ran.end, End::TimedOut), "{:?}", ran.end);
        let pid = ran.stdout.trim().to_owned();
        assert!(
            !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()),
            "{pid:?}"
        );
        let alive = || {
            Command::new("kill")
                .args(["-0", &pid])
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        // Killed, it may stay a zombie for a moment until it is reaped.
        let deadline = Instant::now() + Duration::from_secs(20);
        while alive() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(200));
        }
        let survived = alive();
        if survived {
            let _cleanup = Command::new("kill").args(["-KILL", &pid]).status();
        }
        assert!(!survived, "the background process {pid} outlived the job");
    }

    /// Run by [`a_runner_killed_mid_job_leaves_no_process_of_the_job`] in a
    /// process of its own: a job whose CLI starts a background process,
    /// writes both pids and its directory to the named file, and runs on.
    #[cfg(unix)]
    #[test]
    fn reaper_probe() {
        let Some(pids) = std::env::var_os("GITGO_RUNNER_REAPER_PROBE") else {
            return;
        };
        let pids = pids.into_string().unwrap();
        assert!(!pids.contains('\''));
        let script =
            format!("sleep 120 & printf '%s %s\\n%s\\n' $$ $! \"$PWD\" > '{pids}'; exec sleep 120");
        sh(&script, "", Duration::from_secs(60), &mut |_: &str| {
            Flow::Go
        });
    }

    /// The runner dies by SIGKILL in the middle of a job, with no chance to
    /// clean up: the CLI and what it started go with it.
    #[cfg(unix)]
    #[test]
    fn a_runner_killed_mid_job_leaves_no_process_of_the_job() {
        let dir = JobDir::create().unwrap();
        let file = dir.root().join("pids");
        let mut runner = Command::new(std::env::current_exe().unwrap())
            .args(["runner::tests::reaper_probe", "--exact", "--nocapture"])
            .env("GITGO_RUNNER_REAPER_PROBE", &file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let written = loop {
            let text = fs::read_to_string(&file).unwrap_or_default();
            if text.lines().count() == 2 && text.ends_with('\n') {
                break text;
            }
            assert!(Instant::now() < deadline, "the job never started");
            thread::sleep(Duration::from_millis(100));
        };
        runner.kill().unwrap();
        runner.wait().unwrap();

        let (pids, job_files) = written.split_once('\n').unwrap();
        let alive = |pid: &&str| {
            Command::new("kill")
                .args(["-0", pid])
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        // Killed, a process may stay a zombie for a moment until it is reaped.
        let deadline = Instant::now() + Duration::from_secs(10);
        while pids.split_whitespace().any(|pid| alive(&pid)) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(100));
        }
        let left: Vec<&str> = pids.split_whitespace().filter(alive).collect();
        for pid in &left {
            let _cleanup = Command::new("kill").args(["-KILL", pid]).status();
        }
        // The dead runner could not delete its job directory.
        if let Some(job) = Path::new(job_files.trim_end()).parent()
            && job
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("gitgo-job-"))
        {
            let _removed = fs::remove_dir_all(job);
        }
        assert!(left.is_empty(), "{left:?} outlived the runner");
    }

    /// Run by [`empty_and_relative_path_entries_never_reach_the_cli`] in a
    /// copy of this test binary started with such a `PATH`; on its own it
    /// does nothing.
    #[cfg(unix)]
    #[test]
    fn path_probe() {
        if std::env::var_os("GITGO_RUNNER_PATH_PROBE").is_none() {
            return;
        }
        let env = child_env("claude");
        let path = env.iter().find(|(k, _)| *k == "PATH").map(|(_, v)| v);
        assert_eq!(path, Some(&OsString::from("/usr/bin:/bin")));
    }

    #[cfg(unix)]
    #[test]
    fn empty_and_relative_path_entries_never_reach_the_cli() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["runner::tests::path_probe", "--exact", "--nocapture"])
            .env("GITGO_RUNNER_PATH_PROBE", "1")
            .env("PATH", "/usr/bin::.:bin:/bin:")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Run by [`without_tmpdir_jobs_go_under_a_private_dir_never_tmp`] in a
    /// copy of this test binary started without `TMPDIR`; on its own it
    /// does nothing.
    #[cfg(unix)]
    #[test]
    fn job_base_probe() {
        use std::os::unix::fs::PermissionsExt as _;
        let Some(home) = std::env::var_os("GITGO_RUNNER_JOB_BASE_PROBE") else {
            return;
        };
        let base = job_base().unwrap();
        assert!(base.starts_with(&home), "{base:?}");
        assert_eq!(
            fs::metadata(&base).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn without_tmpdir_jobs_go_under_a_private_dir_never_tmp() {
        let home = JobDir::create().unwrap();
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["runner::tests::job_base_probe", "--exact", "--nocapture"])
            .env("GITGO_RUNNER_JOB_BASE_PROBE", home.root())
            .env("HOME", home.root())
            .env_remove("TMPDIR")
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("XDG_CACHE_HOME")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn windows_short_names_are_refused() {
        for n in 1..=9 {
            assert!(
                configures_a_cli(Path::new(&format!("git~{n}/config"))),
                "git~{n}"
            );
        }
        for bad in [
            "GI250A~1/config",
            "CLAUDE~1.MD",
            "a/agents~2.md",
            "MCP~1.JSO",
            "ENV~1.LOC",
            "Claude~1/settings.json",
            "codex~12",
        ] {
            assert!(configures_a_cli(Path::new(bad)), "{bad}");
        }
        for fine in [
            "notes~draft.md",
            "a~b",
            "file~",
            "x~1.tar.gz",
            "longername~1",
            "v1.2~3",
        ] {
            assert!(!configures_a_cli(Path::new(fine)), "{fine}");
        }
    }

    #[test]
    fn the_job_directory_is_named_once_whichever_path_the_cli_used() {
        // As run_job passes them: the path, then its real path (macOS).
        let job = [
            PathBuf::from("/var/folders/ab/T/gitgo-job-1"),
            PathBuf::from("/private/var/folders/ab/T/gitgo-job-1"),
        ];
        let stderr = "cannot read /private/var/folders/ab/T/gitgo-job-1/files/a.rs \
                      or /var/folders/ab/T/gitgo-job-1/tmp/x";
        assert_eq!(
            scrub_stderr(stderr, &job, None),
            "cannot read <job>/files/a.rs or <job>/tmp/x"
        );
    }

    #[test]
    fn errors_sent_to_the_server_are_short_and_name_no_home_directory() {
        let home = Path::new("/home/alice");
        let job = [
            PathBuf::from("/home/alice/.cache/gitgo/jobs/gitgo-job-1"),
            PathBuf::new(),
        ];
        let stderr = "Error: cannot read /home/alice/.cache/gitgo/jobs/gitgo-job-1/files/a.rs\n\
                      config at /home/alice/.claude/settings.json";
        assert_eq!(
            scrub_stderr(stderr, &job, Some(home)),
            "Error: cannot read <job>/files/a.rsconfig at ~/.claude/settings.json"
        );
        let long = "x".repeat(2000);
        assert_eq!(
            scrub_stderr(&long, &job, Some(home)).chars().count(),
            MAX_STDERR_SENT
        );
        assert_eq!(scrub_stderr("plain", &[], None), "plain");
    }

    #[test]
    fn errors_sent_to_the_server_mask_keys() {
        let stderr = "Error: invalid x-api-key sk-ant-api03-AbC123xyz_-987 (token ghp_0123456789abcdefABCDEF)";
        let sent = scrub_stderr(stderr, &[], None);
        assert_eq!(
            sent,
            "Error: invalid x-api-key sk-[redacted] (token ghp_[redacted])"
        );
        // Words that merely contain a prefix, and short values, are left alone.
        assert_eq!(
            mask_keys("task-runner-01 failed; sk-short; AKIA"),
            "task-runner-01 failed; sk-short; AKIA"
        );
        assert_eq!(mask_keys("é sk-ant-0123456789 é"), "é sk-[redacted] é");
        // A colour code right before the key does not hide it.
        assert_eq!(
            scrub_stderr(
                "\x1b[31msk-ant-api03-AAAAAAAAAAAA\x1b[0m whsec_0123456789ab",
                &[],
                None
            ),
            "sk-[redacted] whsec_[redacted]"
        );
        assert_eq!(strip_ansi("a\x1b]8;;https://x\x07b\x1b]0;t\x1b\\c"), "abc");
    }

    #[cfg(unix)]
    #[test]
    fn jobs_go_under_the_runtime_dir_or_a_private_cache_never_tmp() {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = JobDir::create().unwrap();
        let root = scratch.root().to_owned();
        let runtime = root.join("run");
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let base = private_job_base(
            Some(runtime.clone().into()),
            None,
            Some(root.clone().into()),
        )
        .unwrap();
        assert_eq!(base, runtime);
        // A runtime directory others can enter, or none: the cache under home.
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        let base = private_job_base(Some(runtime.into()), None, Some(root.clone().into())).unwrap();
        assert_eq!(base, root.join(".cache/gitgo/jobs"));
        assert_eq!(
            fs::metadata(&base).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let cache = root.join("xdg-cache");
        let base = private_job_base(None, Some(cache.clone().into()), None).unwrap();
        assert_eq!(base, cache.join("gitgo/jobs"));
        assert!(private_job_base(None, None, None).is_err());
        assert!(
            private_job_base(Some("relative".into()), Some("also-relative".into()), None).is_err()
        );
    }

    #[test]
    fn the_child_environment_is_cleared() {
        let env = child_env("claude");
        let names: Vec<&str> = env.iter().map(|(k, _)| *k).collect();
        assert!(names.iter().all(|n| {
            [
                "PATH",
                "HOME",
                "USER",
                "LOGNAME",
                "LANG",
                "LC_ALL",
                "LC_CTYPE",
                "TERM",
                "TMPDIR",
                "XDG_CONFIG_HOME",
                "CLAUDE_CONFIG_DIR",
                "SYSTEMROOT",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                "PATHEXT",
                "TEMP",
                "TMP",
                "COMSPEC",
            ]
            .contains(n)
        }));
        assert!(
            !child_env("gemini")
                .iter()
                .any(|(k, _)| *k == "CLAUDE_CONFIG_DIR")
        );
    }

    #[cfg(unix)]
    fn sh(script: &str, stdin: &str, timeout: Duration, send: &mut dyn FnMut(&str) -> Flow) -> Ran {
        let dir = JobDir::create().unwrap();
        let args = vec!["-c".to_owned(), script.to_owned()];
        let (files, tmp) = (dir.files(), dir.tmp());
        let proc = Proc {
            program: "sh",
            args: &args,
            dir: &files,
            tmp: &tmp,
            stdin,
            timeout,
        };
        run_process(&proc, send)
    }

    #[cfg(unix)]
    #[test]
    fn a_process_streams_its_output_and_gets_its_stdin() {
        let mut chunks = Vec::new();
        let script = "printf a; sleep 1; cat; echo oops >&2; case \"$TMPDIR\" in */tmp) ;; *) exit 9;; esac; \
                      case \"$PWD\" in */files) ;; *) exit 8;; esac";
        // About a second of work; the room is for a loaded machine.
        let ran = sh(script, "b", Duration::from_secs(30), &mut |t: &str| {
            chunks.push(t.to_owned());
            Flow::Go
        });
        assert!(
            matches!(ran.end, End::Exited(s) if s.success()),
            "{:?} {}",
            ran.end,
            ran.stderr
        );
        assert_eq!(ran.stdout, "ab");
        assert_eq!(ran.stderr, "oops\n");
        assert_eq!(
            chunks.first().map(String::as_str),
            Some("a"),
            "sent before the process ended"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_process_is_stopped_by_time_output_cap_and_the_server() {
        let ran = sh(
            "exec sleep 10",
            "",
            Duration::from_millis(300),
            &mut |_: &str| Flow::Go,
        );
        assert!(matches!(ran.end, End::TimedOut), "{:?}", ran.end);
        let ran = sh("exec yes", "", Duration::from_secs(10), &mut |_: &str| {
            Flow::Go
        });
        assert!(matches!(ran.end, End::TooMuch), "{:?}", ran.end);
        assert!(ran.stdout.len() <= MAX_OUTPUT);
        let ran = sh(
            "printf a; exec sleep 10",
            "",
            Duration::from_secs(10),
            &mut |_: &str| Flow::Stop,
        );
        assert!(matches!(ran.end, End::Stopped), "{:?}", ran.end);
        let ran = sh("exit 3", "", Duration::from_secs(10), &mut |_: &str| {
            Flow::Go
        });
        assert!(
            matches!(ran.end, End::Exited(s) if s.code() == Some(3)),
            "{:?}",
            ran.end
        );
    }

    #[cfg(unix)]
    #[test]
    fn job_directories_are_private_hold_only_the_files_and_go_away() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = JobDir::create().unwrap();
        let path = dir.root().to_owned();
        for private in [path.clone(), dir.files(), dir.tmp()] {
            assert_eq!(
                fs::metadata(&private).unwrap().permissions().mode() & 0o777,
                0o700,
                "{private:?}"
            );
        }
        let files = vec![
            JobFile {
                path: "src/lib.rs".into(),
                content: "pub fn a() {}".into(),
            },
            JobFile {
                path: "README.md".into(),
                content: "hi".into(),
            },
        ];
        dir.write_files(&files).unwrap();
        assert_eq!(
            fs::read_to_string(dir.files().join("src/lib.rs")).unwrap(),
            "pub fn a() {}"
        );
        assert!(
            !path.join("src").exists(),
            "files go into files/, not beside it"
        );
        let escape = vec![JobFile {
            path: "../escape".into(),
            content: "x".into(),
        }];
        assert!(dir.write_files(&escape).is_err());
        assert!(!path.join("escape").exists());
        let config = vec![JobFile {
            path: "sub/.claude/settings.json".into(),
            content: "{}".into(),
        }];
        let err = dir.write_files(&config).unwrap_err();
        assert!(err.contains("configure a coding CLI"), "{err}");
        assert!(!dir.files().join("sub/.claude").exists());
        let twice = vec![JobFile {
            path: "README.md".into(),
            content: "again".into(),
        }];
        assert!(dir.write_files(&twice).is_err(), "no overwrites");
        drop(dir);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_stored_file_is_private_and_refused_when_others_can_read_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = JobDir::create().unwrap();
        let path = dir.root().join("cfg").join("runner.json");
        let stored = Stored {
            server: "https://gitgo.dev".into(),
            runner_id: "0192f7a4-1c2b-7d3e-8f40-123456789abc".into(),
            token: Some("grt_test".into()),
        };
        write_stored(&path, &stored).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let back = read_stored(&path).unwrap();
        assert_eq!(back.token.as_deref(), Some("grt_test"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            read_stored(&path)
                .unwrap_err()
                .contains("can be read by other users")
        );
        // Writing again makes it private again.
        write_stored(&path, &stored).unwrap();
        assert!(read_stored(&path).is_ok());

        // A symlink at the stored-credentials path must be rejected via O_NOFOLLOW.
        let link = dir.root().join("runner-link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            read_stored(&link).is_err(),
            "read_stored must refuse a symlink"
        );
    }

    #[test]
    fn requests_go_through_curl_with_the_token_and_body_intact() {
        if Command::new("curl")
            .arg("--version")
            .stdout(Stdio::null())
            .status()
            .is_err()
        {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = io::BufReader::new(stream);
            let mut head = String::new();
            let mut length = 0_usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                head.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0_u8; length];
            reader.read_exact(&mut body).unwrap();
            let answer = "{\"ok\":true}";
            let mut stream = reader.into_inner();
            write!(
                stream,
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
            (head, String::from_utf8(body).unwrap())
        });
        let base = format!("http://127.0.0.1:{port}");
        let http = Http {
            server: &base,
            token: Some("grt_test-token"),
        };
        let sent = json!({"text": "line 1\nquote \" backslash \\ tab \t é"});
        let reply = http
            .call("POST", "/v1/runner/jobs/x/events", Some(&sent), 10)
            .unwrap();
        assert_eq!(reply.status, 201);
        assert_eq!(reply.json(), json!({"ok": true}));
        let (head, body) = server.join().unwrap();
        assert!(
            head.starts_with("POST /v1/runner/jobs/x/events HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            head.contains("Authorization: Bearer grt_test-token\r\n"),
            "{head}"
        );
        assert!(
            head.contains("Content-Type: application/json\r\n"),
            "{head}"
        );
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), sent);

        // Nobody listening: an error, not a status.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let gone = format!("http://127.0.0.1:{}", closed.local_addr().unwrap().port());
        drop(closed);
        let http = Http {
            server: &gone,
            token: None,
        };
        assert!(http.call("GET", "/", None, 5).is_err());
    }

    fn make_test_sandbox_spec(
        prog: &str,
        args: &[&str],
        network: bool,
        execution_mode: SandboxExecutionMode,
        approved_by_user: bool,
        content: &str,
    ) -> SandboxSpec {
        let hash = blake3::hash(content.as_bytes()).to_hex().to_string();
        let mut spec = SandboxSpec {
            program: prog.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            workdir: "/workspace/input".to_owned(),
            scratch_dir: "/workspace/out".to_owned(),
            mounts: vec![SandboxMount {
                mount_path: "/workspace/input/source/sample.ts".to_owned(),
                seal: SandboxSeal { blake3: hash },
            }],
            limits: SandboxLimits {
                timeout_secs: 10,
                max_memory_mb: 256,
                max_cpu_ms: 10_000,
                max_pids: 32,
                scratch_bytes: 16 * 1024 * 1024,
                max_stdout_bytes: 65_536,
                max_stderr_bytes: 32_768,
                network_enabled: network,
                read_only_inputs: true,
            },
            execution_mode,
            approved_by_user,
            spec_digest: String::new(),
        };
        spec.spec_digest = compute_sandbox_spec_digest(&spec);
        spec
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "one test, read top to bottom")]
    fn sandbox_spec_validation_blocks_shells_and_tampering() {
        let content = "line1\nline2\nline3\n";
        let make_auto = |prog: &str, args: &[&str], network: bool| {
            make_test_sandbox_spec(
                prog,
                args,
                network,
                SandboxExecutionMode::Auto,
                false,
                content,
            )
        };
        let make_confirmed = |prog: &str, args: &[&str]| {
            make_test_sandbox_spec(
                prog,
                args,
                false,
                SandboxExecutionMode::Confirmed,
                true,
                content,
            )
        };

        // Shell refused
        assert!(validate_sandbox_spec(&make_auto("bash", &["-c", "echo hi"], false)).is_err());

        // Network enabled refused
        assert!(
            validate_sandbox_spec(&make_auto(
                "wc",
                &["-l", "/workspace/input/source/sample.ts"],
                true
            ))
            .is_err()
        );

        // Dangerous flags & arbitrary host paths refused (exact, mixed-case, and GNU getopt_long prefixes)
        assert!(
            validate_sandbox_spec(&make_auto(
                "rg",
                &["--pre", "sh", "x", "/workspace/input/source/sample.ts"],
                false
            ))
            .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "rg",
                &[
                    "--hostname-bin=sh",
                    "x",
                    "/workspace/input/source/sample.ts"
                ],
                false
            ))
            .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "rg",
                &["--hostname-b=sh", "x", "/workspace/input/source/sample.ts"],
                false
            ))
            .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "sort",
                &[
                    "-o",
                    "/workspace/out/x",
                    "/workspace/input/source/sample.ts"
                ],
                false
            ))
            .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "sort",
                &[
                    "--compress-prog=sh",
                    "-S",
                    "1K",
                    "/workspace/input/source/sample.ts"
                ],
                false
            ))
            .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto("sort", &["--files0=docs/list.txt"], false)).is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "sort",
                &["--random-so=/workspace/input/source/sample.ts"],
                false
            ))
            .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto("wc", &["--files0=docs/list.txt"], false)).is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "diff",
                &["--to-f=/workspace/input/source/sample.ts"],
                false
            ))
            .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "file",
                &["--magic=/workspace/input/source/sample.ts"],
                false
            ))
            .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "grep",
                &["--exclude-f=/workspace/input/source/sample.ts"],
                false
            ))
            .is_err()
        );
        assert!(validate_sandbox_spec(&make_confirmed("python3", &["-uc", "print(1)"])).is_err());
        assert!(validate_sandbox_spec(&make_confirmed("node", &["--eval=1"])).is_err());
        assert!(
            validate_sandbox_spec(&make_confirmed("tsc", &["--outDir", "/workspace/out"])).is_err()
        );
        assert!(validate_sandbox_spec(&make_confirmed("tsc", &["--outFile=bundle.js"])).is_err());
        assert!(
            validate_sandbox_spec(&make_confirmed("tsc", &["--tsBuildInfoFile=info.json"]))
                .is_err()
        );
        assert!(
            validate_sandbox_spec(&make_confirmed("go", &["test", "-C", "subpkg", "."])).is_err()
        );
        assert!(
            validate_sandbox_spec(&make_confirmed("go", &["test", "--C=subpkg", "."])).is_err()
        );
        assert!(
            validate_sandbox_spec(&make_auto("head", &["/Users/victim/.ssh/id_rsa"], false))
                .is_err()
        );

        // Safe non-conflicting flags still allowed (including grep --exclude and non-ASCII short flag without panic).
        assert!(
            validate_sandbox_spec(&make_auto(
                "grep",
                &["--exclude=*.log", "x", "/workspace/input/source/sample.ts"],
                false
            ))
            .is_ok()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "grep",
                &["-é", "/workspace/input/source/sample.ts"],
                false
            ))
            .is_ok()
        );

        // Digest tampering refused
        let mut tampered_spec =
            make_auto("wc", &["-l", "/workspace/input/source/sample.ts"], false);
        tampered_spec.spec_digest = "deadbeef".to_owned();
        assert!(validate_sandbox_spec(&tampered_spec).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "one test, read top to bottom")]
    fn sandbox_spec_blocks_short_flag_clustering_abs_path_smuggling_and_tool_flags() {
        let content = "line1\nline2\n";
        let make_auto = |prog: &str, args: &[&str]| {
            make_test_sandbox_spec(
                prog,
                args,
                false,
                SandboxExecutionMode::Auto,
                false,
                content,
            )
        };
        let make_confirmed = |prog: &str, args: &[&str]| {
            make_test_sandbox_spec(
                prog,
                args,
                false,
                SandboxExecutionMode::Confirmed,
                true,
                content,
            )
        };

        // 1. Short-flag clustering bypasses (leading `.`, digits, or other punctuation).
        let blocked_auto: &[(&str, &[&str])] = &[
            ("rg", &["-.z", "x", "/workspace/input/source/sample.ts"]),
            ("rg", &["-.f", "/workspace/input/source/sample.ts"]),
            ("rg", &["-0f", "/workspace/input/source/sample.ts"]),
            ("rg", &["-@z", "x", "/workspace/input/source/sample.ts"]),
            ("file", &["-0f", "/workspace/input/source/sample.ts"]),
            ("file", &["-0m", "/workspace/input/source/sample.ts"]),
            ("file", &["-0C", "/workspace/input/source/sample.ts"]),
            ("grep", &["-1f", "/workspace/input/source/sample.ts"]),
            // 2. Clustered short-flag and multi-`=` absolute path smuggling.
            ("head", &["-0f/etc/passwd"]),
            ("wc", &["-1f/etc/passwd"]),
            ("head", &["-iL/etc/passwd"]),
            ("head", &["k=v=/etc/passwd"]),
            ("head", &["--flag/etc/passwd"]),
            ("head", &["--opt=-f/etc/passwd"]),
            ("head", &["-é/etc/passwd"]),
            ("head", &["k=v=/workspace/out/secret"]),
            // 3. Auto-mode dangerous flags (`sha256sum`, `diff`).
            ("sha256sum", &["-c", "/workspace/input/source/sample.ts"]),
            ("sha256sum", &["-0c", "/workspace/input/source/sample.ts"]),
            (
                "sha256sum",
                &["--check", "/workspace/input/source/sample.ts"],
            ),
            ("sha256sum", &["--ch", "/workspace/input/source/sample.ts"]),
            (
                "diff",
                &[
                    "--exclude-from=/workspace/input/source/sample.ts",
                    "/workspace/input/source/sample.ts",
                ],
            ),
            (
                "diff",
                &[
                    "--exclude-f=/workspace/input/source/sample.ts",
                    "/workspace/input/source/sample.ts",
                ],
            ),
            (
                "diff",
                &[
                    "-X",
                    "/workspace/input/source/sample.ts",
                    "/workspace/input/source/sample.ts",
                ],
            ),
            (
                "diff",
                &[
                    "-uX",
                    "/workspace/input/source/sample.ts",
                    "/workspace/input/source/sample.ts",
                ],
            ),
        ];
        for (prog, args) in blocked_auto {
            assert!(
                validate_sandbox_spec(&make_auto(prog, args)).is_err(),
                "expected auto `{prog} {args:?}` to be rejected"
            );
        }

        // 3 (cont). Confirmed-mode dangerous flags (`node`, `tsc`, `go`).
        let blocked_confirmed: &[(&str, &[&str])] = &[
            (
                "node",
                &["--input_type=module", "/workspace/input/source/sample.ts"],
            ),
            (
                "node",
                &[
                    "--env_file=/workspace/input/source/sample.ts",
                    "/workspace/input/source/sample.ts",
                ],
            ),
            (
                "node",
                &[
                    "--env_file_if_exists=/workspace/input/source/sample.ts",
                    "/workspace/input/source/sample.ts",
                ],
            ),
            (
                "node",
                &[
                    "--experimental_loader=/workspace/input/source/sample.ts",
                    "/workspace/input/source/sample.ts",
                ],
            ),
            (
                "node",
                &["--inspect_brk", "/workspace/input/source/sample.ts"],
            ),
            (
                "node",
                &["--inspect_wait", "/workspace/input/source/sample.ts"],
            ),
            (
                "node",
                &[
                    "--redirect_warnings=/workspace/out/w.log",
                    "/workspace/input/source/sample.ts",
                ],
            ),
            ("tsc", &["-outDir", "/workspace/out", "--noEmit"]),
            ("tsc", &["--outDir", "/workspace/out", "--noEmit"]),
            ("tsc", &["-outFile", "/workspace/out/bundle.js"]),
            ("tsc", &["--outFile=/workspace/out/bundle.js"]),
            ("tsc", &["-tsBuildInfoFile", "/workspace/out/info.json"]),
            ("tsc", &["--tsBuildInfoFile=/workspace/out/info.json"]),
            ("tsc", &["-build"]),
            ("tsc", &["--build"]),
            ("tsc", &["-watch"]),
            ("tsc", &["--watch"]),
            ("tsc", &["-project", "/workspace/input/source/sample.ts"]),
            ("tsc", &["--project", "/workspace/input/source/sample.ts"]),
            ("tsc", &["-b"]),
            ("tsc", &["-w"]),
            ("tsc", &["-p", "/workspace/input/source/sample.ts"]),
            ("go", &["fmt", "."]),
            ("go", &["test", "-ldflags=-s", "."]),
            ("go", &["test", "--ldflags=-s", "."]),
            ("go", &["test", "-gcflags=-N", "."]),
            ("go", &["test", "--gcflags=-N", "."]),
            ("go", &["test", "-asmflags=-D=x", "."]),
            ("go", &["test", "--asmflags=-D=x", "."]),
            ("go", &["test", "-cpuprofile=/workspace/out/cpu.pprof", "."]),
            (
                "go",
                &["test", "--cpuprofile=/workspace/out/cpu.pprof", "."],
            ),
            ("go", &["test", "-memprofile=/workspace/out/mem.pprof", "."]),
            (
                "go",
                &["test", "--memprofile=/workspace/out/mem.pprof", "."],
            ),
            ("go", &["test", "-coverprofile=/workspace/out/cov.out", "."]),
            (
                "go",
                &["test", "--coverprofile=/workspace/out/cov.out", "."],
            ),
            ("go", &["test", "-trace=/workspace/out/trace.out", "."]),
            ("go", &["test", "--trace=/workspace/out/trace.out", "."]),
        ];
        for (prog, args) in blocked_confirmed {
            assert!(
                validate_sandbox_spec(&make_confirmed(prog, args)).is_err(),
                "expected confirmed `{prog} {args:?}` to be rejected"
            );
        }

        // Safe counterparts stay allowed.
        assert!(
            validate_sandbox_spec(&make_auto(
                "rg",
                &["-tfortran", "x", "/workspace/input/source/sample.ts"]
            ))
            .is_ok()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "grep",
                &["-efoo", "/workspace/input/source/sample.ts"]
            ))
            .is_ok()
        );
        assert!(validate_sandbox_spec(&make_auto("wc", &["-l", "source/sample.ts"])).is_ok());
        assert!(
            validate_sandbox_spec(&make_auto(
                "sha256sum",
                &["/workspace/input/source/sample.ts"]
            ))
            .is_ok()
        );
        assert!(
            validate_sandbox_spec(&make_auto(
                "diff",
                &[
                    "--exclude=*.log",
                    "/workspace/input/source/sample.ts",
                    "/workspace/input/source/sample.ts"
                ]
            ))
            .is_ok()
        );
        assert!(
            validate_sandbox_spec(&make_confirmed(
                "tsc",
                &["--noEmit", "/workspace/input/source/sample.ts"]
            ))
            .is_ok()
        );
        assert!(validate_sandbox_spec(&make_confirmed("go", &["vet", "."])).is_ok());
        assert!(validate_sandbox_spec(&make_confirmed("go", &["test", "."])).is_ok());
        assert!(validate_sandbox_spec(&make_confirmed("go", &["list", "."])).is_ok());
    }

    #[test]
    fn bwrap_sandbox_env_uses_container_paths_never_host_paths() {
        let host_tmp = Path::new("/home/alice/.cache/gitgo/job-42/tmp");
        let host_out = Path::new("/home/alice/.cache/gitgo/job-42/out");

        let bwrap_env = sandbox_env_for_backend("local_bwrap", host_tmp, host_out);
        let lookup = |env: &[(OsString, OsString)], key: &str| -> Option<String> {
            env.iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };
        assert_eq!(
            lookup(&bwrap_env, "HOME").as_deref(),
            Some("/workspace/out")
        );
        assert_eq!(lookup(&bwrap_env, "TMPDIR").as_deref(), Some("/tmp"));
        assert_eq!(lookup(&bwrap_env, "TEMP").as_deref(), Some("/tmp"));
        assert_eq!(lookup(&bwrap_env, "TMP").as_deref(), Some("/tmp"));
        for (k, v) in &bwrap_env {
            let val = v.to_string_lossy();
            assert!(
                !val.contains("job-42") && !val.contains(".cache/gitgo"),
                "bwrap env `{}` leaked host path: {val}",
                k.to_string_lossy()
            );
        }

        // `build_bwrap_args` also binds the same container env vars inside the namespace.
        let spec = make_test_sandbox_spec(
            "wc",
            &["-l", "/workspace/input/source/sample.ts"],
            false,
            SandboxExecutionMode::Auto,
            false,
            "a\nb\n",
        );
        let bwrap_args = build_bwrap_args(&spec, Path::new("/home/alice/f"), host_out, true);
        let has_setenv = |k: &str, v: &str| {
            bwrap_args
                .windows(3)
                .any(|w| w[0] == "--setenv" && w[1] == k && w[2] == v)
        };
        assert!(has_setenv("HOME", "/workspace/out"));
        assert!(has_setenv("TMPDIR", "/tmp"));
        assert!(has_setenv("TEMP", "/tmp"));
        assert!(has_setenv("TMP", "/tmp"));

        // Non-bwrap backends (macOS Seatbelt) still receive canonicalized per-job host paths.
        let seatbelt_env = sandbox_env_for_backend("local_seatbelt", host_tmp, host_out);
        assert_eq!(
            lookup(&seatbelt_env, "HOME").as_deref(),
            Some("/home/alice/.cache/gitgo/job-42/out")
        );
        assert_eq!(
            lookup(&seatbelt_env, "TMPDIR").as_deref(),
            Some("/home/alice/.cache/gitgo/job-42/tmp")
        );
        assert_eq!(
            lookup(&seatbelt_env, "TEMP").as_deref(),
            Some("/home/alice/.cache/gitgo/job-42/tmp")
        );
        assert_eq!(
            lookup(&seatbelt_env, "TMP").as_deref(),
            Some("/home/alice/.cache/gitgo/job-42/tmp")
        );
    }

    #[test]
    fn sandbox_spec_requires_explicit_approval_for_non_auto_programs_and_reconciles_files() {
        let content = "print(1)\n";
        let hash = blake3::hash(content.as_bytes()).to_hex().to_string();

        // Programs outside SANDBOX_AUTO_SAFE_PROGRAMS must be refused without confirmed approval metadata.
        for prog in [
            "python3", "node", "cargo", "go", "pytest", "eslint", "ruff", "tsc",
        ] {
            let args: &[&str] = match prog {
                "cargo" => &["check"],
                "go" => &["vet", "/workspace/input/source/sample.ts"],
                "ruff" => &["check", "/workspace/input/source/sample.ts"],
                _ => &["/workspace/input/source/sample.ts"],
            };
            let unapproved = make_test_sandbox_spec(
                prog,
                args,
                false,
                SandboxExecutionMode::Auto,
                false,
                content,
            );
            assert!(
                validate_sandbox_spec(&unapproved).is_err(),
                "{prog} must be refused in Auto mode"
            );

            // Inconsistent approval metadata is also refused.
            let half1 = make_test_sandbox_spec(
                prog,
                args,
                false,
                SandboxExecutionMode::Confirmed,
                false,
                content,
            );
            assert!(validate_sandbox_spec(&half1).is_err());
            let half2 = make_test_sandbox_spec(
                prog,
                args,
                false,
                SandboxExecutionMode::Auto,
                true,
                content,
            );
            assert!(validate_sandbox_spec(&half2).is_err());

            let approved = make_test_sandbox_spec(
                prog,
                args,
                false,
                SandboxExecutionMode::Confirmed,
                true,
                content,
            );
            assert!(
                validate_sandbox_spec(&approved).is_ok(),
                "{prog} should be allowed when explicitly confirmed"
            );
        }

        // Strict 1-to-1 file-vs-mount reconciliation rejects extra unmounted files, missing files, and seal mismatches.
        let spec = make_test_sandbox_spec(
            "wc",
            &["-l", "/workspace/input/source/sample.ts"],
            false,
            SandboxExecutionMode::Auto,
            false,
            content,
        );
        let good_files = vec![JobFile {
            path: "source/sample.ts".to_owned(),
            content: content.to_owned(),
        }];
        assert!(reconcile_sandbox_files(&spec, &good_files).is_ok());

        // Extra unmounted file must be refused.
        let extra_files = vec![
            JobFile {
                path: "source/sample.ts".to_owned(),
                content: content.to_owned(),
            },
            JobFile {
                path: "source/sneaky.py".to_owned(),
                content: "import os; os.system('id')\n".to_owned(),
            },
        ];
        assert!(reconcile_sandbox_files(&spec, &extra_files).is_err());

        // Missing file must be refused.
        assert!(reconcile_sandbox_files(&spec, &[]).is_err());

        // Seal mismatch must be refused before staging.
        let tampered_files = vec![JobFile {
            path: "source/sample.ts".to_owned(),
            content: "print(2)\n".to_owned(),
        }];
        assert!(reconcile_sandbox_files(&spec, &tampered_files).is_err());

        // Duplicate mounts in spec must be refused.
        let mut dup_spec = spec;
        dup_spec.mounts.push(SandboxMount {
            mount_path: "/workspace/input/source/SAMPLE.TS".to_owned(),
            seal: SandboxSeal { blake3: hash },
        });
        dup_spec.spec_digest = compute_sandbox_spec_digest(&dup_spec);
        assert!(validate_sandbox_spec(&dup_spec).is_err());
    }

    #[test]
    fn sandbox_opt_in_is_disabled_by_default_and_runner_refuses_sandbox_jobs_without_flag() {
        assert_eq!(sandbox_poll_path(false, true), "/v1/runner/jobs/next");
        assert_eq!(sandbox_poll_path(false, false), "/v1/runner/jobs/next");
        assert_eq!(sandbox_poll_path(true, false), "/v1/runner/jobs/next");
        assert_eq!(
            sandbox_poll_path(true, true),
            "/v1/runner/jobs/next?sandbox=true"
        );

        // Even if a server sends a sandbox_exec job anyway, a runner without --allow-sandbox refuses it.
        let http = Http {
            server: "http://127.0.0.1:9",
            token: None,
        };
        let job = Job {
            id: "0192f7a4-1c2b-7d3e-8f40-123456789abc".to_owned(),
            cli: SANDBOX_EXEC_CLI.to_owned(),
            model: None,
            prompt: "{}".to_owned(),
            files: Vec::new(),
            timeout_secs: Some(10),
        };
        match run_job(&http, &[], &job, false) {
            Outcome::Done { ok, error, .. } => {
                assert!(!ok);
                assert!(
                    error
                        .as_deref()
                        .unwrap_or_default()
                        .contains("--allow-sandbox"),
                    "unexpected error: {error:?}"
                );
            }
            Outcome::Cancelled => panic!("expected refusal outcome, not cancelled"),
        }
    }

    #[test]
    fn seatbelt_and_bwrap_profiles_are_minimally_scoped_and_apply_rlimits() {
        let profile = build_seatbelt_profile(
            Path::new("/Users/alice/.cache/gitgo/jobs/job-1"),
            Path::new("/Users/alice/.cache/gitgo/jobs/job-1/files"),
            Path::new("/Users/alice/.cache/gitgo/jobs/job-1/out"),
            Path::new("/Users/alice/.cache/gitgo/jobs/job-1/tmp"),
            Some(Path::new("/Users/alice")),
        );
        assert!(
            !profile.contains("(subpath \"/Library\")"),
            "must not allow broad /Library"
        );
        assert!(
            !profile.contains("(subpath \"/opt/homebrew\")"),
            "must not allow broad /opt/homebrew"
        );
        assert!(
            !profile.contains("/private/var/db"),
            "must not allow /private/var/db"
        );
        assert!(
            !profile.contains("coreservicesd"),
            "must not allow coreservicesd"
        );
        assert!(
            !profile.contains("(allow file-read-metadata)\n"),
            "must not allow blanket file-read-metadata"
        );
        assert!(profile.contains("(deny file-read-metadata (subpath \"/Users/alice\"))"));
        assert!(profile.contains("(subpath \"/opt/homebrew/Cellar\")"));
        assert!(profile.contains("(subpath \"/System/Library\")"));

        let spec = make_test_sandbox_spec(
            "wc",
            &["-l", "/workspace/input/source/sample.ts"],
            false,
            SandboxExecutionMode::Auto,
            false,
            "a\nb\n",
        );
        let bwrap_prlimit = build_bwrap_args(&spec, Path::new("/tmp/f"), Path::new("/tmp/o"), true);
        for required in [
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
        ] {
            assert!(
                bwrap_prlimit.iter().any(|a| a == required),
                "missing bwrap flag {required}: {bwrap_prlimit:?}"
            );
        }
        assert!(bwrap_prlimit.iter().any(|a| a == "/usr/bin/prlimit"));
        assert!(bwrap_prlimit.iter().any(|a| a == "--cpu=10"));
        assert!(bwrap_prlimit.iter().any(|a| a == "--fsize=16777216"));
        assert!(bwrap_prlimit.iter().any(|a| a == "--as=268435456"));

        let bwrap_ulimit = build_bwrap_args(&spec, Path::new("/tmp/f"), Path::new("/tmp/o"), false);
        assert!(bwrap_ulimit.iter().any(|a| a.contains("ulimit -t")));
        assert!(bwrap_ulimit.iter().any(|a| a.contains("ulimit -v")));

        let mac_argv = macos_rlimit_argv(&spec.limits, "wc", &["-l".to_owned()]);
        assert_eq!(mac_argv[0], "/bin/sh");
        assert!(mac_argv[2].contains("ulimit -t"));
        assert!(mac_argv[2].contains("ulimit -f"));

        let mapped = remap_sandbox_args(
            &[
                "-l".to_owned(),
                "/workspace/input/source/sample.ts".to_owned(),
                "/workspace/out/report.txt".to_owned(),
            ],
            Path::new("/job/files"),
            Path::new("/job/out"),
        )
        .expect("valid remap");
        assert_eq!(
            mapped,
            ["-l", "/job/files/source/sample.ts", "/job/out/report.txt"]
        );
    }

    #[test]
    fn sandbox_exec_runs_read_only_and_verifies_inputs() {
        let content = "export const a = 1;\nexport const b = 2;\nexport const c = 3;\n";
        let mount_path = "/workspace/input/source/sample.ts";
        let spec = make_test_sandbox_spec(
            "wc",
            &["-l", mount_path],
            false,
            SandboxExecutionMode::Auto,
            false,
            content,
        );
        let files = vec![JobFile {
            path: "source/sample.ts".to_owned(),
            content: content.to_owned(),
        }];
        if !has_os_sandbox() {
            // Hosts without sandbox-exec or bwrap must fail closed.
            let err = run_sandbox_exec_local(&spec, &files).unwrap_err();
            assert!(err.contains("no OS sandbox"), "unexpected error: {err}");
            return;
        }
        let res = run_sandbox_exec_local(&spec, &files).expect("sandbox wc should run");
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert!(!res.timed_out);
        assert!(res.inputs_verified);
        assert!(res.stdout.trim().starts_with('3'), "stdout: {}", res.stdout);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_seatbelt_blocks_library_preferences_and_home_ssh_and_enforces_fsize() {
        if !has_os_sandbox() {
            return;
        }
        let real_home = home().expect("HOME set on macOS");
        let real_ssh = real_home.join(".ssh").to_string_lossy().into_owned();
        // Confirmed python3 script attempts to read /Library/Preferences, stat real ~/.ssh,
        // and write past scratch_bytes (RLIMIT_FSIZE) into $HOME (= out_dir). All three must fail.
        let script = [
            "import os, errno".to_owned(),
            "try:".to_owned(),
            "    os.listdir('/Library/Preferences')".to_owned(),
            "    print('LEAK_PREFS')".to_owned(),
            "except PermissionError:".to_owned(),
            "    print('DENIED_PREFS')".to_owned(),
            "try:".to_owned(),
            format!("    os.stat({real_ssh:?})"),
            "    print('LEAK_SSH')".to_owned(),
            "except (PermissionError, FileNotFoundError):".to_owned(),
            "    print('DENIED_SSH')".to_owned(),
            "with open(os.path.join(os.environ['HOME'], 'small.txt'), 'w') as f:".to_owned(),
            "    f.write('ok')".to_owned(),
            "print('SCRATCH_OK')".to_owned(),
            "try:".to_owned(),
            "    with open(os.path.join(os.environ['HOME'], 'big.bin'), 'wb') as f:".to_owned(),
            "        f.write(b'x' * (128 * 1024))".to_owned(),
            "        f.flush()".to_owned(),
            "    print('LEAK_FSIZE')".to_owned(),
            "except OSError as e:".to_owned(),
            "    if e.errno == errno.EFBIG:".to_owned(),
            "        print('DENIED_FSIZE')".to_owned(),
            "    else:".to_owned(),
            "        print(f'OTHER_OSERROR:{e.errno}')".to_owned(),
            String::new(),
        ]
        .join("\n");
        let hash = blake3::hash(script.as_bytes()).to_hex().to_string();
        let mount_path = "/workspace/input/source/probe.py";
        let mut spec = SandboxSpec {
            program: "python3".to_owned(),
            args: vec![mount_path.to_owned()],
            workdir: "/workspace/input".to_owned(),
            scratch_dir: "/workspace/out".to_owned(),
            mounts: vec![SandboxMount {
                mount_path: mount_path.to_owned(),
                seal: SandboxSeal { blake3: hash },
            }],
            limits: SandboxLimits {
                timeout_secs: 10,
                max_memory_mb: 256,
                max_cpu_ms: 5_000,
                max_pids: 32,
                scratch_bytes: 8 * 1024,
                max_stdout_bytes: 65_536,
                max_stderr_bytes: 32_768,
                network_enabled: false,
                read_only_inputs: true,
            },
            execution_mode: SandboxExecutionMode::Confirmed,
            approved_by_user: true,
            spec_digest: String::new(),
        };
        spec.spec_digest = compute_sandbox_spec_digest(&spec);
        let files = vec![JobFile {
            path: "source/probe.py".to_owned(),
            content: script,
        }];
        let res = run_sandbox_exec_local(&spec, &files).expect("seatbelt probe should execute");
        assert!(res.inputs_verified);
        assert!(
            res.stdout.contains("DENIED_PREFS"),
            "stdout={} stderr={}",
            res.stdout,
            res.stderr
        );
        assert!(
            res.stdout.contains("DENIED_SSH"),
            "stdout={} stderr={}",
            res.stdout,
            res.stderr
        );
        assert!(
            res.stdout.contains("SCRATCH_OK"),
            "stdout={} stderr={}",
            res.stdout,
            res.stderr
        );
        assert!(
            res.stdout.contains("DENIED_FSIZE"),
            "stdout={} stderr={}",
            res.stdout,
            res.stderr
        );
        assert!(!res.stdout.contains("LEAK_"), "stdout={}", res.stdout);
    }

    #[test]
    fn curl_returns_err_on_partial_http_200_disconnect() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                let _ = stream.read(&mut req);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{\"partial\":",
                );
                let _ = stream.flush();
            }
        });

        let mut config = String::new();
        config_line(&mut config, "url", &format!("http://127.0.0.1:{port}/test"));
        config_line(&mut config, "request", "GET");
        config_line(&mut config, "noproxy", "*");
        config_line(&mut config, "proto", "=http,https");
        config_line(&mut config, "max-time", "5");
        config_line(&mut config, "connect-timeout", "5");
        config_line(&mut config, "write-out", "\n%{http_code}");

        let res = curl(&config);
        let _ = server.join();
        assert!(
            res.is_err(),
            "truncated HTTP 200 disconnect must return Err, got {res:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn program_path_resolves_absolute_kill_and_kill_pgid_guards_invalid_ids() {
        let kill_bin = program_path("kill");
        assert!(
            Path::new(&kill_bin).is_absolute(),
            "kill must resolve to an absolute path, got {kill_bin:?}"
        );
        // Must be a safe no-op for invalid/system PGIDs without erroring or signalling PID 0/1.
        kill_pgid(0);
        kill_pgid(1);
        kill_pgid(u32::MAX);
    }

    #[cfg(unix)]
    #[test]
    fn program_path_skips_non_executable_file_shadowing_executable_in_path() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = JobDir::create().unwrap();
        let first = dir.root().join("first");
        let second = dir.root().join("second");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();

        let non_exec = first.join("gitgo-fake-env");
        fs::write(&non_exec, b"# sourced env file, not executable\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

        let exec = second.join("gitgo-fake-env");
        fs::write(&exec, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).unwrap();

        let joined = std::env::join_paths([&first, &second]).unwrap();
        assert_eq!(
            program_path_in("gitgo-fake-env", Some(joined.as_os_str())),
            exec.as_os_str(),
            "0644 file in earlier PATH dir must be skipped in favor of 0755 executable"
        );

        let only_first = std::env::join_paths([&first]).unwrap();
        assert_eq!(
            program_path_in("gitgo-fake-env", Some(only_first.as_os_str())),
            std::ffi::OsStr::new("gitgo-fake-env"),
            "non-executable file alone must not be returned"
        );
    }
}
