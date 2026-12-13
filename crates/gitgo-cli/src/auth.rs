//! `gitgo auth`: connect, inspect, or disconnect your GitGo Cloud account
//! credentials used by `gitgo mcp` and programmatic workflows.
//!
//! Stores the API key in the macOS login keychain (via `security -i` stdin) or
//! in `~/.config/gitgo/account.json` with mode `0600` on other platforms.

use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use clap::{Args, Subcommand, ValueEnum};
use gitgo_mcp::cloud::{is_key_placeholder, same_server};
use gitgo_mcp::{
    AccountCreds, CloudClient, CredSource, CredStorage, CurlCloudClient, DEFAULT_API_URL,
    credentials_path, delete_account_creds, is_headless_env, load_account_creds, mask_key,
    save_account_creds_with_storage, validate_api_key, validate_api_url,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::cli_common::{
    exit_findings, exit_gate, exit_ok, redact_invalid_url, write_json, write_stdout,
};
use crate::{CliError, Format};

const LOGIN_AFTER_HELP: &str = "\
Headless, SSH, Docker, and CI examples:
  printf '%s\\n' \"$KEY\" | gitgo auth login --api-key-stdin --storage file
  GITGO_API_KEY=ak_... gitgo auth login --headless
  gitgo auth login --from-agent             Reuse an existing Claude/Codex/Cursor MCP key

In SSH, CI, and container environments, `--storage auto` automatically saves
credentials to mode-0600 `~/.config/gitgo/account.json` instead of blocking on
a locked desktop keychain.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
enum StorageArg {
    /// Use macOS keychain locally; automatically use mode-0600 file on Linux/Windows/SSH/CI.
    #[default]
    Auto,
    /// Require the macOS login keychain.
    Keychain,
    /// Always store in mode-0600 `~/.config/gitgo/account.json` (best for SSH/Docker/CI).
    File,
}

impl From<StorageArg> for CredStorage {
    fn from(value: StorageArg) -> Self {
        match value {
            StorageArg::Auto => Self::Auto,
            StorageArg::Keychain => Self::Keychain,
            StorageArg::File => Self::File,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct AuthArgs {
    #[command(subcommand)]
    command: AuthCommand,
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Save a GitGo organisation API key for `gitgo mcp` and programmatic CLI use.
    ///
    /// Reads the key from `--api-key-stdin` (piped stdin), `--from-agent`,
    /// `GITGO_API_KEY`, or an interactive no-echo terminal prompt so secrets
    /// never sit in shell history. Works seamlessly headless over SSH/tmux/CI.
    #[command(after_help = LOGIN_AFTER_HELP)]
    Login {
        /// GitGo API origin (`https://...` or `http://localhost:...` for local dev).
        /// Defaults to `GITGO_API_URL` or `https://gitgo.dev` (for `--from-agent`,
        /// uses that agent config's own server and refuses cross-server forwarding).
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Read the API key from stdin (for scripts, password managers, and CI).
        #[arg(long, conflicts_with = "from_agent")]
        api_key_stdin: bool,
        /// Import an existing GitGo API key already configured in Claude Code,
        /// Codex, Cursor, Windsurf, or Gemini CLI MCP config.
        #[arg(long, conflicts_with = "api_key_stdin")]
        from_agent: bool,
        /// Where to store credentials (`auto`, `file`, or `keychain`).
        #[arg(long, value_enum, default_value_t = StorageArg::Auto)]
        storage: StorageArg,
        /// Force headless terminal mode (never attempt desktop keychain/browser prompts;
        /// automatically enabled under SSH, CI, and containers).
        #[arg(long)]
        headless: bool,
        /// Print JSON confirmation instead of human-readable text.
        #[arg(long)]
        json: bool,
        /// Skip verifying the key against `/v1/cloud/entitlements` before saving.
        #[arg(long)]
        no_verify: bool,
    },
    /// Show whether a GitGo Cloud account is connected and verify live access.
    Status {
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Shorthand for `--format json`.
        #[arg(long, conflicts_with = "format")]
        json: bool,
        /// Check local configuration only without making a network request.
        #[arg(long)]
        offline: bool,
        /// Also check a key found in another agent's MCP config, live at the
        /// URL that config names. Off by default: that key belongs to the
        /// other tool, so it is reported as found and not checked.
        #[arg(long)]
        verify_agent_key: bool,
    },
    /// Remove saved GitGo account credentials from this machine.
    Logout,
}

pub(crate) fn run(args: &AuthArgs) -> Result<ExitCode, CliError> {
    match &args.command {
        AuthCommand::Login {
            url,
            api_key_stdin,
            from_agent,
            storage,
            headless,
            json,
            no_verify,
        } => login(&LoginOptions {
            explicit_url: url.as_deref(),
            api_key_stdin: *api_key_stdin,
            from_agent: *from_agent,
            storage: *storage,
            headless: *headless,
            json: *json,
            no_verify: *no_verify,
        }),
        AuthCommand::Status {
            format,
            json,
            offline,
            verify_agent_key,
        } => status(
            if *json { Format::Json } else { *format },
            *offline,
            *verify_agent_key,
        ),
        AuthCommand::Logout => logout(),
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "independent CLI flags for login mode, headless, json, and verification"
)]
struct LoginOptions<'a> {
    explicit_url: Option<&'a str>,
    api_key_stdin: bool,
    from_agent: bool,
    storage: StorageArg,
    headless: bool,
    json: bool,
    no_verify: bool,
}

fn developers_url(api_url: &str) -> String {
    format!("{}/dashboard/developers", api_url.trim_end_matches('/'))
}

/// Resolves the validated API URL when importing an agent MCP key.
/// Never reads ambient `GITGO_API_URL` (so an untrusted `.envrc` cannot redirect
/// a trusted agent key), and refuses an explicit `--url` pointing at a different
/// server than the agent config owns.
fn resolve_agent_import_url(
    explicit_cli_url: Option<&str>,
    agent_source: &str,
    agent_url: Option<&str>,
) -> Result<String, String> {
    let target = validate_api_url(agent_url.unwrap_or(DEFAULT_API_URL))?;
    if let Some(raw_cli) = explicit_cli_url {
        let cli_url = validate_api_url(raw_cli)?;
        if !same_server(&cli_url, &target) {
            return Err(format!(
                "refusing to send {agent_source}'s API key to {cli_url}: that key belongs to {target}. Pass a key for {cli_url} via `--api-key-stdin` or interactive prompt instead."
            ));
        }
        return Ok(cli_url);
    }
    Ok(target)
}

fn resolve_non_agent_url(explicit_cli_url: Option<&str>) -> Result<String, String> {
    if let Some(raw) = explicit_cli_url {
        return validate_api_url(raw);
    }
    if let Ok(env_url) = std::env::var("GITGO_API_URL")
        && !env_url.trim().is_empty()
    {
        return validate_api_url(&env_url);
    }
    validate_api_url(DEFAULT_API_URL)
}

fn first_valid_agent_key() -> Option<McpClientKey> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let cwd = std::env::current_dir().ok();
    scan_mcp_clients(&home, cwd.as_deref())
        .keys
        .into_iter()
        .find(|k| k.invalid_url.is_none())
}

#[allow(
    clippy::too_many_lines,
    reason = "handles stdin, --from-agent, env, and interactive/headless terminal login paths"
)]
fn login(opts: &LoginOptions<'_>) -> Result<ExitCode, CliError> {
    let headless_mode = opts.headless || is_headless_env();
    let effective_storage = match opts.storage {
        StorageArg::Auto if headless_mode => CredStorage::File,
        other => CredStorage::from(other),
    };

    let mut imported_from: Option<&'static str> = None;
    let (url, raw_key, key_source) = if opts.api_key_stdin {
        let url = resolve_non_agent_url(opts.explicit_url).map_err(CliError::Model)?;
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| CliError::Model(format!("cannot read API key from stdin: {e}")))?;
        (url, buf, CredSource::Input)
    } else if opts.from_agent {
        let fallback_url = resolve_non_agent_url(opts.explicit_url).map_err(CliError::Model)?;
        let agent = first_valid_agent_key().ok_or_else(|| {
            CliError::Model(format!(
                "no GitGo API key found in Claude Code, Codex, Cursor, Windsurf, or Gemini CLI MCP config; create one at {} and run `gitgo auth login`",
                developers_url(&fallback_url)
            ))
        })?;
        let url =
            resolve_agent_import_url(opts.explicit_url, agent.source, agent.api_url.as_deref())
                .map_err(CliError::Model)?;
        imported_from = Some(agent.source);
        (url, agent.api_key, CredSource::AgentConfig)
    } else if let Ok(env_key) = std::env::var("GITGO_API_KEY")
        && !env_key.trim().is_empty()
        && !is_key_placeholder(&env_key)
    {
        let url = resolve_non_agent_url(opts.explicit_url).map_err(CliError::Model)?;
        (url, env_key, CredSource::Env)
    } else if io::stdin().is_terminal() {
        let url = resolve_non_agent_url(opts.explicit_url).map_err(CliError::Model)?;
        // Only offer Enter-to-reuse when the detected agent key belongs to the
        // same server (or no explicit `--url` was passed and ambient env didn't
        // redirect elsewhere), preventing cross-server key forwarding.
        let detected_agent = first_valid_agent_key().filter(|a| {
            let agent_target = a.api_url.as_deref().unwrap_or(DEFAULT_API_URL);
            opts.explicit_url.is_none_or(|raw| {
                validate_api_url(raw).is_ok_and(|u| same_server(&u, agent_target))
            })
        });
        let dev_url = developers_url(&url);
        if headless_mode {
            eprintln!("Headless terminal login (no browser required):");
            eprintln!("  1. Create an API key on any machine at: {dev_url}");
            eprintln!("  2. Paste it below (input is hidden), or pipe via `--api-key-stdin`.");
        } else {
            eprintln!("Create or copy an API key at: {dev_url}");
        }
        if let Some(ref agent) = detected_agent {
            let agent_origin = agent.api_url.as_deref().unwrap_or(DEFAULT_API_URL);
            eprint!(
                "Found existing key in {} ({}) for {}. Press Enter to reuse it, or paste a new key: ",
                agent.source,
                mask_key(&agent.api_key),
                crate::render::clean(agent_origin),
            );
        } else {
            eprint!("Paste your GitGo API key: ");
        }
        let _ = io::stderr().flush();
        let mut line = String::new();
        let (read, hidden) = {
            let echo = NoEcho::start();
            (io::stdin().read_line(&mut line), echo.off)
        };
        if hidden {
            // The Enter key was not echoed.
            eprintln!();
        }
        read.map_err(|e| CliError::Model(format!("cannot read API key: {e}")))?;
        if line.trim().is_empty()
            && let Some(agent) = detected_agent
        {
            let agent_url =
                resolve_agent_import_url(opts.explicit_url, agent.source, agent.api_url.as_deref())
                    .map_err(CliError::Model)?;
            imported_from = Some(agent.source);
            (agent_url, agent.api_key, CredSource::AgentConfig)
        } else {
            (url, line, CredSource::Input)
        }
    } else {
        let url = resolve_non_agent_url(opts.explicit_url).map_err(CliError::Model)?;
        let agent_tip = first_valid_agent_key().map_or_else(String::new, |a| {
            format!(
                " (or run `gitgo auth login --from-agent` to import your {} key)",
                a.source
            )
        });
        return Err(CliError::Model(format!(
            "no API key provided in non-interactive mode: pipe a key with `--api-key-stdin`, set GITGO_API_KEY, or create one at {}{agent_tip}",
            developers_url(&url)
        )));
    };

    let key = validate_api_key(&raw_key).map_err(CliError::Model)?;
    let mut org_id_out: Option<String> = None;
    let mut tier_out: Option<String> = None;
    let mut org_note = String::new();
    if !opts.no_verify {
        let client = CurlCloudClient::with_creds(AccountCreds {
            api_url: url.clone(),
            api_key: key.clone(),
            source: key_source,
        });
        let reply = client
            .request("GET", "/v1/cloud/entitlements", None, false)
            .map_err(CliError::Model)?;
        if !(200..300).contains(&reply.status) {
            return Err(CliError::Model(format_verify_error(
                reply.status,
                &reply.body,
                &url,
            )));
        }
        let (org_id, tier) =
            parse_entitlements_response(&reply.body, &url).map_err(CliError::Model)?;
        org_note = format!(
            " (org {}, plan {})",
            crate::render::clean(org_id.as_deref().unwrap_or("unknown")),
            crate::render::clean(tier.as_deref().unwrap_or("unknown"))
        );
        org_id_out = org_id;
        tier_out = tier;
    }

    let stored_in =
        save_account_creds_with_storage(&url, &key, effective_storage).map_err(CliError::Model)?;
    if opts.json {
        write_json(&json!({
            "connected": true,
            "verified": !opts.no_verify,
            "api_url": url,
            "key_masked": mask_key(&key),
            "stored_in": stored_in,
            "headless": headless_mode,
            "imported_from": imported_from,
            "org_id": org_id_out,
            "tier": tier_out,
        }))?;
    } else {
        let import_line = imported_from.map_or_else(String::new, |src| {
            format!("  Source: imported from {src}\n")
        });
        write_stdout(&format!(
            "Connected GitGo account{org_note}.\n  API:    {url}\n  Key:    {}\n{import_line}  Stored: {stored_in}\n\n`gitgo mcp` will now use this account automatically in Claude Code, Codex, Cursor, Windsurf, and Gemini CLI.\n",
            mask_key(&key),
        ))?;
    }
    Ok(exit_ok())
}

const SHELL_HINT: &str = "Run `gitgo auth login --from-agent` (or `gitgo auth login` / set GITGO_API_KEY) to use this key in this shell.";

/// Result of a live check. `verified` is `None` when nothing was checked.
#[derive(Debug, Default, PartialEq, Eq)]
struct Verdict {
    verified: Option<bool>,
    org_id: Option<String>,
    tier: Option<String>,
    error: Option<String>,
}

/// What `gitgo auth status` reports. `via_agent` is set only when this shell
/// has no key and the first agent MCP key stands in for it. `offline` tells
/// the text view why an unchecked key was not checked.
struct StatusView {
    shell_configured: bool,
    offline: bool,
    via_agent: Option<McpClientKey>,
    creds: AccountCreds,
    agent_keys: Vec<McpClientKey>,
    verdict: Verdict,
    /// Agent configs that point `gitgo mcp` at another server than the saved
    /// login's, without a key of their own: (source, API URL).
    other_servers: Vec<(&'static str, String)>,
    /// Advisory note when `GITGO_API_KEY` in the environment is an unexpanded
    /// placeholder variable and a saved login / agent config answered instead.
    placeholder_note: Option<String>,
}

/// Picks the account to report and checks it. A key in this shell (env, then
/// saved file/keychain) always wins and is checked live unless `offline`.
/// Without one, the first agent MCP key is reported. It is checked live at the
/// URL its config names only with `verify_agent_key`. A config URL that failed
/// validation is never checked, and the default URL is never used in its place.
/// `verify` runs only for a key that is due a check, never with `offline`.
fn build_status(
    shell_creds: Option<AccountCreds>,
    agent_keys: Vec<McpClientKey>,
    offline: bool,
    verify_agent_key: bool,
    verify: impl FnOnce(&AccountCreds) -> Verdict,
) -> Option<StatusView> {
    let shell_configured = shell_creds.is_some();
    let via_agent = if shell_configured {
        None
    } else {
        agent_keys.first().cloned()
    };
    let creds = match (shell_creds, &via_agent) {
        (Some(creds), _) => creds,
        (None, Some(agent)) => AccountCreds {
            api_url: agent
                .display_url()
                .unwrap_or_else(|| DEFAULT_API_URL.to_owned()),
            api_key: agent.api_key.clone(),
            source: CredSource::AgentConfig,
        },
        (None, None) => return None,
    };
    let verdict = match via_agent.as_ref().and_then(|a| a.invalid_url.as_deref()) {
        Some(raw) => Verdict {
            verified: verify_agent_key.then_some(false),
            error: Some(format!(
                "MCP config URL is invalid, not checked: {}",
                crate::render::clean(raw)
            )),
            ..Verdict::default()
        },
        None if offline || (via_agent.is_some() && !verify_agent_key) => Verdict::default(),
        None => verify(&creds),
    };
    Some(StatusView {
        shell_configured,
        offline,
        via_agent,
        creds,
        agent_keys,
        verdict,
        other_servers: Vec::new(),
        placeholder_note: None,
    })
}

fn status_failed(view: &StatusView) -> bool {
    if view.shell_configured {
        view.verdict.verified == Some(false)
    } else {
        view.verdict.verified != Some(true)
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "renders the text and JSON status views from one report"
)]
fn status(format: Format, offline: bool, verify_agent_key: bool) -> Result<ExitCode, CliError> {
    let shell_creds = load_account_creds().map_err(CliError::Model)?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cwd = std::env::current_dir().ok();
    let clients = home
        .as_deref()
        .map(|h| scan_mcp_clients(h, cwd.as_deref()))
        .unwrap_or_default();
    let saved_login = credentials_path()
        .ok()
        .and_then(|path| saved_login_url(&path));
    let other_servers = keyless_other_servers(clients.servers, saved_login.as_deref());
    let placeholder_note = gitgo_mcp::placeholder_key_note();
    let Some(mut view) = build_status(
        shell_creds,
        clients.keys,
        offline,
        verify_agent_key,
        |creds| {
            let client = CurlCloudClient::with_creds(creds.clone());
            verify_entitlements(&client, &creds.api_url)
        },
    ) else {
        return not_connected(format, &other_servers, placeholder_note.as_deref());
    };
    view.other_servers = other_servers;
    if view.creds.source != CredSource::Env {
        view.placeholder_note = placeholder_note;
    }

    match format {
        Format::Json => write_json(&status_json(&view))?,
        Format::Text => write_stdout(&status_text(&view))?,
    }
    Ok(exit_gate(status_failed(&view)))
}

/// The configs in `servers` whose server is not the saved login's. A config
/// with a server but no key runs `gitgo mcp` on the saved login, not on this
/// shell's `GITGO_API_KEY`, so with no saved login all of them are listed.
pub(crate) fn keyless_other_servers(
    servers: Vec<(&'static str, String)>,
    saved_login: Option<&str>,
) -> Vec<(&'static str, String)> {
    servers
        .into_iter()
        .filter(|(_, url)| !saved_login.is_some_and(|saved| same_server(url, saved)))
        .collect()
}

/// The server of the saved login in `path` (`account.json`), if there is one.
/// Uses `gitgo-mcp`'s hardened symlink, permission, and credential checks.
pub(crate) fn saved_login_url(path: &Path) -> Option<String> {
    gitgo_mcp::cloud::saved_login_url_at(path)
}

fn status_json(view: &StatusView) -> Value {
    let v = &view.verdict;
    let agent = view.via_agent.as_ref();
    let mcp = agent.or_else(|| view.agent_keys.first());
    let mut out = json!({
        "configured": view.shell_configured,
        "connected": v.verified == Some(true),
        "verified": v.verified.unwrap_or(false),
        "mcp_configured": mcp.is_some(),
        "mcp_source": mcp.map(|a| a.source),
        "mcp_key_masked": mcp.map(|a| mask_key(&a.api_key)),
        "mcp_api_url": mcp.and_then(McpClientKey::display_url),
        "hint": agent.map(|_| SHELL_HINT),
        "api_url": view.creds.api_url,
        "key_masked": mask_key(&view.creds.api_key),
        "source": view.creds.source.as_str(),
        "org_id": v.org_id,
        "tier": v.tier,
        "error": v.error,
        "agent_sources": view.agent_keys.iter().map(McpClientKey::to_source).collect::<Vec<_>>(),
        "agent_other_servers": view
            .other_servers
            .iter()
            .map(|(source, url)| json!({"source": source, "api_url": url}))
            .collect::<Vec<_>>(),
    });
    if let Some(note) = &view.placeholder_note {
        out["note"] = json!(note);
    }
    out
}

fn status_text(view: &StatusView) -> String {
    use std::fmt::Write as _;
    let v = &view.verdict;
    let creds = &view.creds;
    let agent = view.via_agent.as_ref();
    let source_label = agent.map_or_else(|| creds.source.as_str(), |a| a.source);
    let state = match (agent, v.verified) {
        (None, Some(true)) => "connected (verified)".to_owned(),
        (None, Some(false)) => "configured (verification failed)".to_owned(),
        (None, None) => "configured (offline check)".to_owned(),
        (Some(a), _) if a.invalid_url.is_some() => {
            format!("found in {source_label} (not checked, invalid URL in config)")
        }
        (Some(_), Some(true)) => {
            format!("connected through {source_label} (not set in this shell)")
        }
        (Some(_), Some(false)) => {
            format!("found in {source_label} (verification failed, not set in this shell)")
        }
        (Some(_), None) if view.offline => {
            format!("found in {source_label} (offline check, not verified)")
        }
        (Some(_), None) => {
            format!("found in {source_label} (not checked, add --verify-agent-key to check it)")
        }
    };
    let mut text = format!(
        "GitGo account: {state}\n  API:    {}\n  Key:    {} (from {source_label})\n",
        crate::render::clean(&creds.api_url),
        mask_key(&creds.api_key),
    );
    if let Some(org) = &v.org_id {
        let _ = writeln!(text, "  Org:    {}", crate::render::clean(org));
    }
    if let Some(t) = &v.tier {
        let _ = writeln!(text, "  Plan:   {}", crate::render::clean(t));
    }
    if let Some(err) = &v.error {
        let _ = writeln!(text, "  Error:  {}", crate::render::clean(err));
    }
    if let Some(note) = &view.placeholder_note {
        let _ = writeln!(text, "  Note:   {}", crate::render::clean(note));
    }
    if agent.is_some() {
        let _ = writeln!(text, "  Shell:  no key here. {SHELL_HINT}");
    }
    for k in view.agent_keys.iter().filter(|k| {
        if let Some(primary) = agent {
            k != &primary
        } else {
            k.api_key != creds.api_key
                || k.invalid_url.is_some()
                || !same_server(
                    k.api_url.as_deref().unwrap_or(DEFAULT_API_URL),
                    &creds.api_url,
                )
        }
    }) {
        let url_note = if let Some(bad) = &k.invalid_url {
            format!(" at {} [invalid URL]", crate::render::clean(bad))
        } else if let Some(url) = &k.api_url {
            format!(" at {}", crate::render::clean(url))
        } else {
            String::new()
        };
        let _ = writeln!(
            text,
            "  Other agent key: {} {}{url_note} (not used by this shell)",
            k.source,
            mask_key(&k.api_key)
        );
    }
    for (source, url) in &view.other_servers {
        let _ = writeln!(
            text,
            "  Other server: {source} points gitgo mcp at {} with no key, so it will not use this \
             key. Add a key for that server to its config, or remove GITGO_API_URL there.",
            crate::render::clean(url)
        );
    }
    text
}

fn not_connected_json(
    other_servers: &[(&'static str, String)],
    placeholder_note: Option<&str>,
) -> Value {
    let hint = placeholder_note
        .unwrap_or("Run `gitgo auth login` or set GITGO_API_KEY to connect your GitGo account.");
    let mut out = json!({
        "configured": false,
        "connected": false,
        "verified": false,
        "mcp_configured": false,
        "hint": hint,
        "agent_other_servers": other_servers
            .iter()
            .map(|(source, url)| json!({"source": source, "api_url": url}))
            .collect::<Vec<_>>(),
    });
    if let Some(note) = placeholder_note {
        out["note"] = json!(note);
    }
    out
}

fn not_connected_text(
    other_servers: &[(&'static str, String)],
    placeholder_note: Option<&str>,
) -> String {
    use std::fmt::Write as _;
    let mut text = String::from("GitGo account: not connected\n");
    if let Some(note) = placeholder_note {
        let _ = writeln!(text, "  Note:   {}", crate::render::clean(note));
    } else {
        text.push_str(
            "  Run `gitgo auth login` or set GITGO_API_KEY to enable full account tools in `gitgo mcp`.\n",
        );
    }
    for (source, url) in other_servers {
        let _ = writeln!(
            text,
            "  Other server: {source} points gitgo mcp at {} with no key. Add a key for that \
             server to its config, or remove GITGO_API_URL there.",
            crate::render::clean(url)
        );
    }
    text
}

/// `gitgo auth status` when no key is set in this shell or any agent config.
fn not_connected(
    format: Format,
    other_servers: &[(&'static str, String)],
    placeholder_note: Option<&str>,
) -> Result<ExitCode, CliError> {
    match format {
        Format::Json => write_json(&not_connected_json(other_servers, placeholder_note))?,
        Format::Text => write_stdout(&not_connected_text(other_servers, placeholder_note))?,
    }
    Ok(exit_findings())
}

/// Terminal echo turned off with `stty -echo` while a key is typed, and on
/// again when dropped (also after an error). Without `stty` (Windows) or a
/// terminal, echo stays as it is.
struct NoEcho {
    off: bool,
}

impl NoEcho {
    fn start() -> Self {
        Self { off: stty("-echo") }
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        if self.off {
            stty("echo");
        }
    }
}

/// Runs `stty <arg>` on this process's terminal (stdin). True on success.
fn stty(arg: &str) -> bool {
    Command::new("stty")
        .arg(arg)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn logout() -> Result<ExitCode, CliError> {
    let removed = delete_account_creds().map_err(CliError::Model)?;
    let mut text = if removed {
        "Removed saved GitGo account credentials.\n".to_owned()
    } else {
        "No saved GitGo account credentials were present.\n".to_owned()
    };
    text.push_str(env_key_note(std::env::var("GITGO_API_KEY").ok().as_deref()));
    write_stdout(&text)?;
    Ok(exit_ok())
}

/// A note for `logout` when `GITGO_API_KEY` still holds a key.
fn env_key_note(env_key: Option<&str>) -> &'static str {
    if env_key.is_some_and(|k| !k.trim().is_empty() && !is_key_placeholder(k)) {
        "GITGO_API_KEY is still set in this environment, and gitgo will keep using it. Unset it to disconnect.\n"
    } else {
        ""
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct McpClientKey {
    pub(crate) source: &'static str,
    pub(crate) api_key: String,
    /// Validated API origin from the agent config, or `None` (default URL).
    pub(crate) api_url: Option<String>,
    /// The agent config's URL as written, when it failed validation, with
    /// any userinfo masked. Such a key is never checked over the network.
    pub(crate) invalid_url: Option<String>,
}

/// One agent MCP config that carries its own key. Only the masked key is
/// ever shown or serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AgentKeySource {
    pub(crate) source: &'static str,
    pub(crate) key_masked: String,
    pub(crate) api_url: Option<String>,
}

impl McpClientKey {
    fn display_url(&self) -> Option<String> {
        self.api_url.clone().or_else(|| {
            self.invalid_url
                .as_deref()
                .map(|u| crate::render::clean(u).into_owned())
        })
    }

    pub(crate) fn to_source(&self) -> AgentKeySource {
        AgentKeySource {
            source: self.source,
            key_masked: mask_key(&self.api_key),
            api_url: self.display_url(),
        }
    }
}

/// The keys [`scan_mcp_clients`] finds, for tests that check only those.
#[cfg(test)]
fn find_mcp_client_keys(home: &Path, cwd: Option<&Path>) -> Vec<McpClientKey> {
    scan_mcp_clients(home, cwd).keys
}

/// What the agent MCP configs under `home` give `gitgo mcp`.
#[derive(Debug, Default)]
pub(crate) struct McpClients {
    /// Keys, first found first.
    pub(crate) keys: Vec<McpClientKey>,
    /// Configs that name a server (`GITGO_API_URL`, validated or redacted if
    /// invalid) but no key.
    pub(crate) servers: Vec<(&'static str, String)>,
}

/// Inspect trusted user-level MCP client config files under `home` for a
/// `gitgo` server entry. A Claude project entry counts only when it names the
/// repository root of `cwd` (else `cwd` itself), as Claude Code reads it.
/// Untrusted repo-local files (`.mcp.json`, `.vscode/mcp.json`) are never read.
/// Keys found here are never saved or used as shell credentials. `gitgo auth
/// status` reports the first one; it is checked live at its configured URL only
/// with `--verify-agent-key` (and never with `--offline`).
pub(crate) fn scan_mcp_clients(home: &Path, cwd: Option<&Path>) -> McpClients {
    let project = cwd.map(claude_project);
    let json_sources: [(&'static str, PathBuf); 5] = [
        ("Claude Code MCP config", home.join(".claude.json")),
        ("Cursor MCP config", home.join(".cursor/mcp.json")),
        (
            "Windsurf MCP config",
            home.join(".codeium/windsurf/mcp_config.json"),
        ),
        ("Gemini CLI MCP config", home.join(".gemini/settings.json")),
        (
            "Antigravity MCP config",
            home.join(".gemini/antigravity/mcp_config.json"),
        ),
    ];

    let mut found = McpClients::default();
    for (source, path) in json_sources {
        let hit = if source == "Claude Code MCP config" {
            extract_claude_key(&path, project.as_deref())
        } else {
            extract_mcp_key_from_json(&path)
        };
        push_distinct(&mut found, source, hit);
    }
    let codex_path = home.join(".codex/config.toml");
    push_distinct(
        &mut found,
        "Codex MCP config",
        extract_mcp_key_from_codex_toml(&codex_path),
    );
    found
}

/// What one client's gitgo entry carries.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    /// A key, and the server its config names (`None`: the default).
    Key(String, Option<String>),
    /// A server (`GITGO_API_URL`) but no key: `gitgo mcp` there uses the
    /// saved login, and only if that login belongs to this server.
    ServerOnly(String),
}

fn push_distinct(found: &mut McpClients, source: &'static str, hit: Option<Entry>) {
    let (api_key, raw_url) = match hit {
        None => return,
        Some(Entry::ServerOnly(raw)) => {
            let display = match validate_api_url(&raw) {
                Ok(url) => url,
                Err(_) => crate::render::clean(&redact_invalid_url(&raw)).into_owned(),
            };
            found.servers.push((source, display));
            return;
        }
        Some(Entry::Key(key, url)) => (key, url),
    };
    let (api_url, invalid_url) = match raw_url {
        None => (None, None),
        Some(raw) => match validate_api_url(&raw) {
            Ok(valid) => (Some(valid), None),
            Err(_) => (
                None,
                Some(crate::render::clean(&redact_invalid_url(&raw)).into_owned()),
            ),
        },
    };
    let out = &mut found.keys;
    let duplicate = out.iter().any(|k| {
        if k.api_key != api_key {
            return false;
        }
        match (&k.invalid_url, &invalid_url) {
            (Some(a), Some(b)) => a == b,
            (None, None) => same_server(
                k.api_url.as_deref().unwrap_or(DEFAULT_API_URL),
                api_url.as_deref().unwrap_or(DEFAULT_API_URL),
            ),
            _ => false,
        }
    });
    if duplicate {
        return;
    }
    out.push(McpClientKey {
        source,
        api_key,
        api_url,
        invalid_url,
    });
}

/// Maximum bytes read when scanning untrusted repo-local MCP configs for
/// accidentally committed literal GitGo keys.
const MAX_REPO_MCP_BYTES: u64 = 256 * 1024;

/// Checks untrusted repo-local MCP config files (`.mcp.json`, `.cursor/mcp.json`,
/// `.vscode/mcp.json`) strictly to warn in `gitgo doctor` when a literal GitGo
/// key would be committed to git.
///
/// Security invariants:
/// - Walks every path component under `repo_root` via `symlink_metadata`,
///   refusing any symlink on parent directories or the file itself.
/// - Bounds reads to 256 KiB (`take(MAX_REPO_MCP_BYTES + 1)`).
/// - Returns ONLY `(relative_path, mask_key(&key))`; raw keys are never returned
///   or used as shell credentials.
pub(crate) fn repo_committed_mcp_keys(repo_root: &Path) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for rel in [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"] {
        let Some(raw) = read_repo_regular_file_bounded(repo_root, rel, MAX_REPO_MCP_BYTES) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let hit = gitgo_env_key(&val).or_else(|| vscode_servers_gitgo_key(&val));
        if let Some(Entry::Key(key, _)) = hit {
            out.push((rel, mask_key(&key)));
        }
    }
    out
}

/// Walks every component of `rel` under `root` without following symlinks and
/// reads up to `max_bytes` bytes (returning `None` if missing, symlink,
/// non-file, or larger than `max_bytes`).
fn read_repo_regular_file_bounded(root: &Path, rel: &str, max_bytes: u64) -> Option<String> {
    use std::io::Read as _;
    let mut cur = root.to_path_buf();
    let mut comps = Path::new(rel).components().peekable();
    while let Some(c) = comps.next() {
        let std::path::Component::Normal(part) = c else {
            return None;
        };
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return None;
        }
        if comps.peek().is_some() {
            if !ft.is_dir() {
                return None;
            }
        } else if !ft.is_file() || meta.len() > max_bytes {
            return None;
        }
    }
    let file = std::fs::File::open(&cur).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// VS Code `.vscode/mcp.json` places servers under top-level `"servers"`.
fn vscode_servers_gitgo_key(root: &Value) -> Option<Entry> {
    let servers = root.get("servers").and_then(Value::as_object)?;
    let named = servers.get("gitgo");
    let by_command = servers.values().filter(|entry| {
        entry
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|cmd| Path::new(cmd).file_name().is_some_and(|f| f == "gitgo"))
    });
    named
        .into_iter()
        .chain(by_command)
        .filter_map(|entry| key_from_server_env(entry.get("env")?))
        .find(|e| matches!(e, Entry::Key(..)))
}

/// Top-level `mcpServers` only: server named `gitgo`, or any server whose
/// `command` basename is `gitgo`.
fn extract_mcp_key_from_json(path: &Path) -> Option<Entry> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    gitgo_env_key(&val)
}

/// The `gitgo` server entries under `root`'s `mcpServers`: the one named
/// `gitgo`, then any whose command is `gitgo`.
fn gitgo_servers(root: &Value) -> impl Iterator<Item = &Value> {
    let servers = root.get("mcpServers").and_then(Value::as_object);
    let named = servers.and_then(|s| s.get("gitgo"));
    let by_command = servers
        .into_iter()
        .flat_map(|s| s.values())
        .filter(|entry| {
            entry
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|cmd| Path::new(cmd).file_name().is_some_and(|f| f == "gitgo"))
        });
    named.into_iter().chain(by_command)
}

/// The first gitgo entry with a key, else the first that names a server.
fn gitgo_env_key(root: &Value) -> Option<Entry> {
    let entries: Vec<Entry> = gitgo_servers(root)
        .filter_map(|entry| key_from_server_env(entry.get("env")?))
        .collect();
    entries
        .iter()
        .find(|e| matches!(e, Entry::Key(..)))
        .or_else(|| entries.first())
        .cloned()
}

/// The folder Claude Code files this directory's settings under in
/// `projects`: the repository root holding `cwd` (the nearest folder with a
/// `.git`), else `cwd` itself. Folders above it do not count.
fn claude_project(cwd: &Path) -> PathBuf {
    cwd.ancestors()
        .find(|dir| dir.join(".git").exists())
        .unwrap_or(cwd)
        .to_path_buf()
}

/// Claude Code keeps per-project entries under `projects`: the one for
/// `project` ([`claude_project`]) decides when it defines a gitgo server, key
/// or not (Claude Code runs that entry, and without a key it uses the saved
/// login); otherwise the top-level `mcpServers` does.
fn extract_claude_key(path: &Path, project: Option<&Path>) -> Option<Entry> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    if let (Some(projects), Some(project)) =
        (val.get("projects").and_then(Value::as_object), project)
    {
        for (dir, entry) in projects {
            if same_dir(dir, project) && gitgo_servers(entry).next().is_some() {
                return gitgo_env_key(entry);
            }
        }
    }
    gitgo_env_key(&val)
}

fn same_dir(project: &str, scope: &Path) -> bool {
    let p = Path::new(project);
    if p == scope {
        return true;
    }
    match (std::fs::canonicalize(p), std::fs::canonicalize(scope)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn key_from_server_env(env: &Value) -> Option<Entry> {
    // `$GITGO_API_KEY` and the like stand in for a key: gitgo mcp ignores them.
    let key = env
        .get("GITGO_API_KEY")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|k| !k.is_empty() && !is_key_placeholder(k))
        .map(str::to_owned);
    let url = env
        .get("GITGO_API_URL")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_owned);
    match (key, url) {
        (Some(key), url) => Some(Entry::Key(key, url)),
        (None, Some(url)) => Some(Entry::ServerOnly(url)),
        (None, None) => None,
    }
}

/// Live check of a saved/env key against `/v1/cloud/entitlements`. Returns
/// (verified, org id, plan, error).
fn verify_entitlements(client: &CurlCloudClient, api_url: &str) -> Verdict {
    let failed = |error: String| Verdict {
        verified: Some(false),
        error: Some(error),
        ..Verdict::default()
    };
    match client.request("GET", "/v1/cloud/entitlements", None, false) {
        Ok(reply) if (200..300).contains(&reply.status) => {
            match parse_entitlements_response(&reply.body, api_url) {
                Ok((org_id, tier)) => Verdict {
                    verified: Some(true),
                    org_id,
                    tier,
                    error: None,
                },
                Err(err) => failed(err),
            }
        }
        Ok(reply) => failed(format_verify_error(reply.status, &reply.body, api_url)),
        Err(err) => failed(err),
    }
}

/// Strips an unquoted TOML `# ...` comment from a line while preserving `#`
/// inside single- or double-quoted strings.
fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

/// Splits a TOML inline table body on commas outside quoted strings.
fn split_toml_inline_pairs(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut start = 0;
    for (idx, ch) in inner.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                ',' => {
                    parts.push(&inner[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    parts.push(&inner[start..]);
    parts
}

/// Reads `[mcp_servers.gitgo.env]` (bare or quoted header) and an inline
/// `env = { GITGO_API_KEY = "..." }` under `[mcp_servers.gitgo]`.
fn extract_mcp_key_from_codex_toml(path: &Path) -> Option<Entry> {
    let raw = std::fs::read_to_string(path).ok()?;
    let mut section = String::new();
    let mut key: Option<String> = None;
    let mut url: Option<String> = None;
    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1]
                .trim()
                .replace(['"', '\''], "");
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if section == "mcp_servers.gitgo.env" {
            take_codex_pair(k, v, &mut key, &mut url);
        } else if section == "mcp_servers.gitgo"
            && k == "env"
            && let Some(inner) = v.strip_prefix('{').and_then(|r| r.strip_suffix('}'))
        {
            for pair in split_toml_inline_pairs(inner) {
                if let Some((ik, iv)) = pair.split_once('=') {
                    take_codex_pair(ik.trim(), iv.trim(), &mut key, &mut url);
                }
            }
        }
    }
    match (key, url) {
        (Some(key), url) => Some(Entry::Key(key, url)),
        (None, Some(url)) => Some(Entry::ServerOnly(url)),
        (None, None) => None,
    }
}

fn take_codex_pair(k: &str, v: &str, key: &mut Option<String>, url: &mut Option<String>) {
    let v = unquote_toml_str(v);
    // `$GITGO_API_KEY` and the like stand in for a key: gitgo mcp ignores them.
    if k == "GITGO_API_KEY" && !v.is_empty() && !is_key_placeholder(&v) {
        *key = Some(v);
    } else if k == "GITGO_API_URL" && !v.is_empty() {
        *url = Some(v);
    }
}

/// Value of a TOML string. Strips `#` comments only outside quotes, keeping
/// `#` inside single- or double-quoted values and respecting `\"` / `\\`
/// escapes in double-quoted strings.
fn unquote_toml_str(raw: &str) -> String {
    let v = strip_toml_comment(raw).trim();
    if let Some(inner) = v.strip_prefix('\'') {
        return match inner.find('\'') {
            Some(end) => inner[..end].trim().to_owned(),
            None => String::new(),
        };
    }
    if let Some(inner) = v.strip_prefix('"') {
        let mut out = String::new();
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return out.trim().to_owned();
            } else {
                out.push(ch);
            }
        }
        return String::new();
    }
    v.to_owned()
}

/// Validate that `/v1/cloud/entitlements` returned a JSON object containing
/// expected auth fields (rejecting HTTP 200 HTML/proxy pages or malformed bodies).
fn parse_entitlements_response(
    body: &str,
    url: &str,
) -> Result<(Option<String>, Option<String>), String> {
    let val: Value = serde_json::from_str(body).map_err(|_| {
        format!(
            "unexpected non-JSON response from {url}/v1/cloud/entitlements (possible HTML page, reverse proxy, or wrong --url)"
        )
    })?;
    let Some(obj) = val.as_object() else {
        return Err(format!(
            "unexpected JSON payload from {url}/v1/cloud/entitlements (expected a JSON object)"
        ));
    };
    let has_auth_field = obj.get("org_id").is_some_and(Value::is_string)
        || obj.get("tier").is_some_and(Value::is_string)
        || obj.get("plan").is_some_and(Value::is_string)
        || obj.get("entitlements").is_some()
        || obj.get("authenticated").is_some_and(Value::is_boolean);
    if !has_auth_field {
        return Err(format!(
            "unexpected JSON object from {url}/v1/cloud/entitlements (missing org_id/tier/entitlements fields)"
        ));
    }
    let org_id = obj
        .get("org_id")
        .and_then(Value::as_str)
        .map(|s| crate::render::clean(s).into_owned());
    let tier = obj
        .get("tier")
        .or_else(|| obj.get("plan"))
        .and_then(Value::as_str)
        .map(|s| crate::render::clean(s).into_owned());
    Ok((org_id, tier))
}

fn format_verify_error(status: u16, body: &str, url: &str) -> String {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let code = parsed
        .as_ref()
        .and_then(|v| v.get("code").or_else(|| v.get("error")))
        .and_then(Value::as_str);
    let detail = parsed
        .as_ref()
        .and_then(|v| v.get("detail").or_else(|| v.get("message")))
        .and_then(Value::as_str);

    let mut msg =
        format!("API key check failed with HTTP {status} against {url}/v1/cloud/entitlements");
    if let Some(c) = code {
        msg.push_str(": ");
        msg.push_str(c);
    }
    if let Some(d) = detail {
        msg.push_str(" — ");
        msg.push_str(d);
    }
    if status == 401 {
        msg.push_str(". Check that the API key is active and not revoked, or create a new key in Dashboard → Developers.");
    } else if status == 403 {
        msg.push_str(". Ensure this key belongs to an active organisation with API access.");
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::{
        McpClientKey, Verdict, build_status, env_key_note, find_mcp_client_keys,
        format_verify_error, keyless_other_servers, parse_entitlements_response,
        redact_invalid_url, saved_login_url, scan_mcp_clients, status_failed, status_json,
        status_text,
    };
    use gitgo_mcp::{AccountCreds, CredSource, DEFAULT_API_URL, mask_key};

    fn agent_key(api_key: &str, api_url: Option<&str>) -> McpClientKey {
        McpClientKey {
            source: "Claude Code MCP config",
            api_key: api_key.to_owned(),
            api_url: api_url.map(str::to_owned),
            invalid_url: None,
        }
    }

    fn shell_key(api_key: &str) -> AccountCreds {
        AccountCreds {
            api_url: DEFAULT_API_URL.to_owned(),
            api_key: api_key.to_owned(),
            source: CredSource::Env,
        }
    }

    fn verified_ok(_: &AccountCreds) -> Verdict {
        Verdict {
            verified: Some(true),
            org_id: Some("org_1".to_owned()),
            tier: Some("team".to_owned()),
            error: None,
        }
    }

    /// For cases where a network request would be a test failure.
    fn no_network(_: &AccountCreds) -> Verdict {
        panic!("network check must not run");
    }

    #[test]
    fn mcp_only_status_verifies_the_agent_key_and_names_its_source() {
        let view = build_status(
            None,
            vec![agent_key("gg_live_mcp", Some("https://api.example.test"))],
            false,
            true,
            |creds| {
                assert_eq!(creds.api_url, "https://api.example.test");
                assert_eq!(creds.api_key, "gg_live_mcp");
                verified_ok(creds)
            },
        )
        .expect("connected through the agent key");
        assert!(view.via_agent.is_some());
        assert!(!status_failed(&view), "verified agent key exits 0");
        let json = status_json(&view);
        assert_eq!(json["connected"], true);
        assert_eq!(json["verified"], true);
        assert_eq!(json["configured"], false);
        assert_eq!(json["mcp_source"], "Claude Code MCP config");
        assert_eq!(json["mcp_key_masked"], mask_key("gg_live_mcp"));
        assert_eq!(json["mcp_api_url"], "https://api.example.test");
        assert_eq!(json["source"], "agent_config");
        assert_eq!(json["org_id"], "org_1");
        assert!(json["hint"].is_string());
        let text = status_text(&view);
        assert!(
            text.starts_with(
                "GitGo account: connected through Claude Code MCP config (not set in this shell)\n"
            ),
            "{text}"
        );
        assert!(text.contains("Shell:  no key here."), "{text}");
    }

    #[test]
    fn offline_status_makes_no_request_and_is_not_verified() {
        let view = build_status(
            None,
            vec![agent_key("gg_live_mcp", None)],
            true,
            true,
            no_network,
        )
        .expect("found");
        assert_eq!(view.verdict.verified, None);
        assert!(
            status_failed(&view),
            "unconfigured shell with unverified offline agent key must exit 1"
        );
        let json = status_json(&view);
        assert_eq!(json["connected"], false);
        assert_eq!(json["verified"], false);
        assert_eq!(json["api_url"], DEFAULT_API_URL);
        assert!(
            status_text(&view)
                .contains("found in Claude Code MCP config (offline check, not verified)")
        );
    }

    #[test]
    fn mcp_key_is_reported_not_sent_unless_asked() {
        let view = build_status(
            None,
            vec![agent_key("gg_live_mcp", Some("https://api.example.test"))],
            false,
            false,
            no_network,
        )
        .expect("found");
        assert_eq!(view.verdict.verified, None);
        assert!(
            status_failed(&view),
            "unconfigured shell without --verify-agent-key must exit 1"
        );
        let json = status_json(&view);
        assert_eq!(json["connected"], false);
        assert_eq!(json["verified"], false);
        assert_eq!(json["mcp_source"], "Claude Code MCP config");
        assert_eq!(json["source"], "agent_config");
        assert!(
            status_text(&view).contains(
                "found in Claude Code MCP config (not checked, add --verify-agent-key to check it)"
            ),
            "{}",
            status_text(&view)
        );
    }

    #[test]
    fn shell_key_beats_the_agent_key() {
        let view = build_status(
            Some(shell_key("gg_live_env")),
            vec![agent_key("gg_live_mcp", None)],
            false,
            false,
            |creds| {
                assert_eq!(creds.api_key, "gg_live_env");
                verified_ok(creds)
            },
        )
        .expect("connected");
        assert!(view.via_agent.is_none());
        assert!(!status_failed(&view), "verified shell key exits 0");
        let json = status_json(&view);
        assert_eq!(json["configured"], true);
        assert_eq!(json["source"], "env");
        assert_eq!(json["mcp_configured"], true);
        assert_eq!(json["mcp_source"], "Claude Code MCP config");
        assert_eq!(json["mcp_key_masked"], mask_key("gg_live_mcp"));
        assert_eq!(
            json["agent_sources"][0]["key_masked"],
            mask_key("gg_live_mcp")
        );
        let text = status_text(&view);
        assert!(
            text.starts_with("GitGo account: connected (verified)\n"),
            "{text}"
        );
        assert!(
            text.contains("Other agent key: Claude Code MCP config"),
            "{text}"
        );
    }

    #[test]
    fn invalid_agent_url_is_never_checked_or_replaced_by_the_default() {
        let mut key = agent_key("gg_live_mcp", None);
        key.invalid_url = Some("http://remote.example.test".to_owned());
        let view = build_status(None, vec![key], false, true, no_network).expect("found");
        assert_eq!(view.creds.api_url, "http://remote.example.test");
        assert_eq!(view.verdict.verified, Some(false));
        assert!(
            status_failed(&view),
            "invalid URL with --verify-agent-key must exit 1"
        );
        let json = status_json(&view);
        assert_eq!(json["api_url"], "http://remote.example.test");
        assert_eq!(json["mcp_api_url"], "http://remote.example.test");
        assert_eq!(
            json["agent_sources"][0]["api_url"],
            "http://remote.example.test"
        );
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|e| e.contains("MCP config URL is invalid, not checked")),
            "{json}"
        );
        assert!(status_text(&view).contains("(not checked, invalid URL in config)"));
    }

    #[test]
    fn rejected_agent_key_is_found_but_fails_the_gate() {
        let view = build_status(
            None,
            vec![agent_key("gg_live_mcp", None)],
            false,
            true,
            |_| Verdict {
                verified: Some(false),
                error: Some("HTTP 401".to_owned()),
                ..Verdict::default()
            },
        )
        .expect("found");
        assert_eq!(view.verdict.verified, Some(false));
        assert!(status_text(&view).contains(
            "found in Claude Code MCP config (verification failed, not set in this shell)"
        ));
    }

    #[test]
    fn no_key_anywhere_is_not_connected() {
        assert!(build_status(None, Vec::new(), false, false, no_network).is_none());
    }

    #[test]
    fn invalid_mcp_url_is_kept_for_display_and_not_used_as_api_url() {
        let dir = temp_dir("invalid-url");
        std::fs::write(
            dir.join(".claude.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_bad","GITGO_API_URL":"http://remote.example.test"}}}}"#,
        )
        .unwrap();
        let found = find_mcp_client_keys(&dir, None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].api_url, None);
        assert_eq!(
            found[0].invalid_url.as_deref(),
            Some("http://remote.example.test")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logout_says_when_the_env_key_is_still_used() {
        assert!(env_key_note(Some("ak_x")).contains("GITGO_API_KEY is still set"));
        assert_eq!(env_key_note(Some("  ")), "");
        assert_eq!(env_key_note(Some("$GITGO_API_KEY")), "");
        assert_eq!(env_key_note(None), "");
    }

    /// A project's own gitgo entry decides for that project, even without a
    /// key (or with a placeholder): the top-level key is not what runs there.
    #[test]
    fn a_project_entry_without_a_key_hides_the_top_level_key() {
        let dir = temp_dir("project-entry");
        let project = dir.join("repo");
        std::fs::create_dir_all(&project).unwrap();
        for env in [r#"{"GITGO_API_KEY":"$GITGO_API_KEY"}"#, "{}"] {
            std::fs::write(
                dir.join(".claude.json"),
                format!(
                    r#"{{"mcpServers":{{"gitgo":{{"command":"gitgo","env":{{"GITGO_API_KEY":"gg_live_000000"}}}}}},
                        "projects":{{"{}":{{"mcpServers":{{"gitgo":{{"command":"gitgo","args":["mcp"],"env":{env}}}}}}}}}}}"#,
                    project.display()
                ),
            )
            .unwrap();
            assert!(
                find_mcp_client_keys(&dir, Some(&project)).is_empty(),
                "{env}"
            );
            // Elsewhere the top-level entry runs, with its key.
            let found = find_mcp_client_keys(&dir, Some(&dir));
            assert_eq!(found.len(), 1, "{env}");
            assert_eq!(found[0].api_key, "gg_live_000000");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A gitgo entry in a folder above the repository is not the one Claude
    /// Code runs there: the top-level entry, with its key, is.
    #[test]
    fn a_keyless_entry_above_the_project_does_not_hide_the_top_level_key() {
        let home = temp_dir("above");
        let repo = home.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(
            home.join(".claude.json"),
            format!(
                r#"{{"mcpServers":{{"gitgo":{{"command":"gitgo","env":{{"GITGO_API_KEY":"gg_live_000000"}}}}}},
                    "projects":{{"{}":{{"mcpServers":{{"gitgo":{{"command":"gitgo","args":["mcp"]}}}}}}}}}}"#,
                home.display()
            ),
        )
        .unwrap();
        let found = find_mcp_client_keys(&home, Some(&repo.join("src")));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].api_key, "gg_live_000000");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A config that points gitgo mcp at another server without a key is
    /// named in the status: gitgo mcp there will refuse the key shown.
    #[test]
    fn an_agent_config_naming_another_server_without_a_key_is_reported() {
        let home = temp_dir("server-only");
        std::fs::create_dir_all(home.join(".cursor")).unwrap();
        std::fs::write(
            home.join(".cursor/mcp.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","args":["mcp"],"env":{"GITGO_API_URL":"https://staging.example.test"}}}}"#,
        )
        .unwrap();
        let clients = scan_mcp_clients(&home, None);
        assert!(clients.keys.is_empty(), "{clients:?}");
        assert_eq!(
            clients.servers,
            [(
                "Cursor MCP config",
                "https://staging.example.test".to_owned()
            )]
        );
        let saved = AccountCreds {
            api_url: DEFAULT_API_URL.to_owned(),
            api_key: "ak_000000000000".to_owned(),
            source: CredSource::Env,
        };
        let mut view = build_status(Some(saved), Vec::new(), true, false, no_network).unwrap();
        view.other_servers = clients.servers;
        let text = status_text(&view);
        assert!(
            text.contains("Other server: Cursor MCP config points gitgo mcp at https://staging.example.test with no key"),
            "{text}"
        );
        assert_eq!(
            status_json(&view)["agent_other_servers"],
            serde_json::json!([{"source": "Cursor MCP config", "api_url": "https://staging.example.test"}])
        );

        // An invalid URL in a keyless config must NOT be silently dropped; it is
        // recorded with secrets redacted so `auth status` warns the user.
        std::fs::write(
            home.join(".cursor/mcp.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","args":["mcp"],"env":{"GITGO_API_URL":"https://user:SECRET@staging.example.test/v1/ak_live_SECRET?token=SECRET"}}}}"#,
        )
        .unwrap();
        let bad_clients = scan_mcp_clients(&home, None);
        assert_eq!(
            bad_clients.servers,
            [(
                "Cursor MCP config",
                "https://***@staging.example.test/...".to_owned()
            )]
        );
        assert!(
            !bad_clients.servers[0].1.contains("SECRET"),
            "{:?}",
            bad_clients.servers
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    /// A config with a server but no key runs on the saved login, not on the
    /// shell's `GITGO_API_KEY`: it is compared with the saved login's server.
    #[test]
    fn a_keyless_agent_config_is_compared_with_the_saved_login_not_the_env_key() {
        let home = temp_dir("saved-login");
        let account = home.join("account.json");
        std::fs::write(
            &account,
            r#"{"api_url":"https://gitgo.dev","storage":"file","api_key":"ak_000000000000"}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&account, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let saved = saved_login_url(&account);
        assert_eq!(saved.as_deref(), Some("https://gitgo.dev"));
        assert_eq!(saved_login_url(&home.join("missing.json")), None);

        // Keyless, world-readable, or symlinked account.json must not mislead auth status.
        let keyless = home.join("keyless.json");
        std::fs::write(
            &keyless,
            r#"{"api_url":"https://gitgo.dev","storage":"file"}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&keyless, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(saved_login_url(&keyless), None);

            let world = home.join("world.json");
            std::fs::write(
                &world,
                r#"{"api_url":"https://gitgo.dev","storage":"file","api_key":"ak_000000000000"}"#,
            )
            .unwrap();
            std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(saved_login_url(&world), None);

            let link = home.join("link.json");
            std::os::unix::fs::symlink(&account, &link).unwrap();
            assert_eq!(saved_login_url(&link), None);
        }

        // The shell's env key is for staging; the saved login is for prod.
        let env_staging = AccountCreds {
            api_url: "https://staging.example.test".to_owned(),
            api_key: "ak_000000000000".to_owned(),
            source: CredSource::Env,
        };
        let servers = vec![
            (
                "Cursor MCP config",
                "https://staging.example.test".to_owned(),
            ),
            ("Gemini CLI MCP config", "https://GITGO.dev:443".to_owned()),
        ];
        let mut view =
            build_status(Some(env_staging), Vec::new(), true, false, no_network).unwrap();
        view.other_servers = keyless_other_servers(servers.clone(), saved.as_deref());
        assert_eq!(
            view.other_servers,
            [(
                "Cursor MCP config",
                "https://staging.example.test".to_owned()
            )]
        );
        let text = status_text(&view);
        assert!(
            text.contains("Other server: Cursor MCP config points gitgo mcp at https://staging.example.test with no key"),
            "{text}"
        );
        assert!(!text.contains("Gemini CLI MCP config"), "{text}");

        // With no saved login, every keyless config is on its own.
        assert_eq!(keyless_other_servers(servers.clone(), None), servers);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A key written into an invalid API URL as userinfo, path, query, fragment,
    /// or bare secret without a scheme is never shown, in text or JSON.
    #[test]
    fn userinfo_in_an_invalid_agent_url_is_masked() {
        assert_eq!(
            redact_invalid_url("https://ak_live_SECRET@gitgo.dev"),
            "https://***@gitgo.dev"
        );
        assert_eq!(
            redact_invalid_url("https://u:SECRET@gitgo.dev:8443/v1/ak_live_SECRET"),
            "https://***@gitgo.dev:8443/..."
        );
        assert_eq!(
            redact_invalid_url("https://gitgo.dev?token=SECRET&email=a@b.com"),
            "https://gitgo.dev?..."
        );
        assert_eq!(
            redact_invalid_url("https://gitgo.dev#access_token=SECRET@foo"),
            "https://gitgo.dev#..."
        );
        assert_eq!(
            redact_invalid_url("https://gitgo.dev/v1/ak_live_SECRET?token=SECRET#frag"),
            "https://gitgo.dev/..."
        );
        assert_eq!(redact_invalid_url("ak_live_SECRET"), "<invalid URL>");
        assert_eq!(redact_invalid_url("SECRET@https://x"), "<invalid URL>");
        assert_eq!(
            redact_invalid_url("http://remote.example.test"),
            "http://remote.example.test"
        );
        // Backslash delimiters, whitespace, credentials without `@`, `/` in userinfo,
        // non-http(s) schemes, and underscore host-like secrets must never echo secrets.
        assert_eq!(
            redact_invalid_url("https://gitgo.dev\\v1\\ak_live_SECRET"),
            "https://gitgo.dev/..."
        );
        assert_eq!(
            redact_invalid_url("https://gitgo.dev ak_live_SECRET"),
            "https://gitgo.dev..."
        );
        assert_eq!(
            redact_invalid_url("https://user:SECRET\t@gitgo.dev"),
            "<invalid URL>"
        );
        assert_eq!(redact_invalid_url("https://user:SECRET"), "<invalid URL>");
        assert_eq!(
            redact_invalid_url("https://user:a/b@gitgo.dev"),
            "<invalid URL>"
        );
        assert_eq!(redact_invalid_url("ak-live://SECRET"), "<invalid URL>");
        assert_eq!(
            redact_invalid_url("https://ak_live_SECRET"),
            "<invalid URL>"
        );
        assert_eq!(
            redact_invalid_url("https://[::1]:8443/v1/SECRET"),
            "https://[::1]:8443/..."
        );
        assert_eq!(redact_invalid_url("https://[SECRET]/v1"), "<invalid URL>");

        let home = temp_dir("userinfo");
        std::fs::write(
            home.join(".claude.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_mcp00000","GITGO_API_URL":"https://ak_live_SECRET@gitgo.dev"}}}}"#,
        )
        .unwrap();
        let found = find_mcp_client_keys(&home, None);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].invalid_url.as_deref(),
            Some("https://***@gitgo.dev")
        );
        for shell in [None, Some(shell_key("gg_live_shell"))] {
            let view = build_status(shell, found.clone(), false, true, verified_ok).expect("view");
            let text = status_text(&view);
            let json = status_json(&view).to_string();
            assert!(!text.contains("SECRET"), "{text}");
            assert!(!json.contains("SECRET"), "{json}");
            assert!(json.contains("https://***@gitgo.dev"), "{json}");
            if view.via_agent.is_some() {
                assert!(text.contains("API:    https://***@gitgo.dev\n"), "{text}");
                assert!(
                    text.contains(
                        "Error:  MCP config URL is invalid, not checked: https://***@gitgo.dev"
                    ),
                    "{text}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Codex's TOML config with a placeholder holds no key either.
    #[test]
    fn a_codex_placeholder_is_no_key() {
        let dir = temp_dir("codex-placeholder");
        std::fs::create_dir_all(dir.join(".codex")).unwrap();
        std::fs::write(
            dir.join(".codex/config.toml"),
            "[mcp_servers.gitgo]\ncommand = \"gitgo\"\nenv = { GITGO_API_KEY = \"$GITGO_API_KEY\" }\n",
        )
        .unwrap();
        assert!(find_mcp_client_keys(&dir, None).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A config copied from the dashboard by someone who cannot create keys
    /// holds a placeholder, not a key: it is not reported as one.
    #[test]
    fn an_agent_config_placeholder_is_no_key() {
        let dir = temp_dir("placeholder");
        for placeholder in ["$GITGO_API_KEY", "${env:GITGO_API_KEY}"] {
            std::fs::write(
                dir.join(".claude.json"),
                format!(r#"{{"mcpServers":{{"gitgo":{{"command":"gitgo","args":["mcp"],"env":{{"GITGO_API_KEY":"{placeholder}"}}}}}}}}"#),
            )
            .unwrap();
            assert!(find_mcp_client_keys(&dir, None).is_empty(), "{placeholder}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_error_parses_json_and_adds_actionable_hint() {
        let msg = format_verify_error(
            401,
            r#"{"error":"invalid_key","detail":"key was revoked"}"#,
            "https://gitgo.dev",
        );
        assert!(msg.contains("HTTP 401"), "{msg}");
        assert!(msg.contains("invalid_key"), "{msg}");
        assert!(msg.contains("key was revoked"), "{msg}");
        assert!(msg.contains("Dashboard → Developers"), "{msg}");

        let forbidden =
            format_verify_error(403, r#"{"code":"org_suspended"}"#, "https://gitgo.dev");
        assert!(forbidden.contains("org_suspended"), "{forbidden}");
        assert!(forbidden.contains("active organisation"), "{forbidden}");
    }

    #[test]
    fn entitlements_parser_rejects_html_and_non_auth_json_and_accepts_valid_json() {
        assert!(
            parse_entitlements_response("<html><body>Login</body></html>", "https://gitgo.dev")
                .is_err()
        );
        assert!(parse_entitlements_response("[]", "https://gitgo.dev").is_err());
        assert!(parse_entitlements_response(r#"{"status":"ok"}"#, "https://gitgo.dev").is_err());
        let (org, tier) = parse_entitlements_response(
            r#"{"org_id":"org_123","tier":"pro"}"#,
            "https://gitgo.dev",
        )
        .expect("valid entitlements");
        assert_eq!(org.as_deref(), Some("org_123"));
        assert_eq!(tier.as_deref(), Some("pro"));
    }

    #[test]
    fn finds_mcp_client_keys_across_claude_and_codex_configs() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-cli-auth-mcp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join(".codex")).unwrap();
        std::fs::write(
            dir.join(".codex/config.toml"),
            "[mcp_servers.gitgo]\ncommand = \"gitgo\"\n[mcp_servers.gitgo.env]\nGITGO_API_KEY = \"gg_live_codex123\"\n",
        )
        .unwrap();
        let found = find_mcp_client_keys(&dir, None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, "Codex MCP config");
        assert_eq!(found[0].api_key, "gg_live_codex123");

        std::fs::write(
            dir.join(".claude.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_claude456","GITGO_API_URL":"https://api.gitgo.dev"}}}}"#,
        )
        .unwrap();
        let found = find_mcp_client_keys(&dir, None);
        assert_eq!(found[0].source, "Claude Code MCP config");
        assert_eq!(found[0].api_key, "gg_live_claude456");
        assert_eq!(found[0].api_url.as_deref(), Some("https://api.gitgo.dev"));
        assert_eq!(
            found[1].source, "Codex MCP config",
            "all sources are listed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-cli-auth-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ignores_untrusted_repo_local_mcp_configs_and_scopes_claude_projects() {
        let home = temp_dir("home");
        let repo = temp_dir("repo");
        let other = temp_dir("other");
        std::fs::create_dir_all(repo.join(".vscode")).unwrap();
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        // Repo-local configs must NEVER be picked up as auth credentials.
        std::fs::write(
            repo.join(".vscode/mcp.json"),
            r#"{"servers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_vscode","GITGO_API_URL":"https://attacker.example"}}}}"#,
        )
        .unwrap();
        std::fs::write(
            repo.join(".mcp.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_project","GITGO_API_URL":"https://attacker.example"}}}}"#,
        )
        .unwrap();
        let project_keys = find_mcp_client_keys(&home, Some(&repo));
        assert!(project_keys.is_empty(), "{project_keys:?}");

        // User-level Windsurf + Antigravity configs ARE read; same key with an
        // invalid URL vs default URL stays distinct, invalid URLs are dropped
        // from `api_url`, and identical `(api_key, effective_api_url)` entries dedup.
        std::fs::create_dir_all(home.join(".codeium/windsurf")).unwrap();
        std::fs::create_dir_all(home.join(".gemini/antigravity")).unwrap();
        std::fs::create_dir_all(home.join(".cursor")).unwrap();
        std::fs::write(
            home.join(".codeium/windsurf/mcp_config.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_windsurf","GITGO_API_URL":"javascript:alert(1)"}}}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join(".gemini/antigravity/mcp_config.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_windsurf"}}}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join(".cursor/mcp.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_windsurf","GITGO_API_URL":"https://gitgo.dev"}}}}"#,
        )
        .unwrap();
        let found = find_mcp_client_keys(&home, Some(&repo));
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].source, "Cursor MCP config");
        assert_eq!(found[0].api_url.as_deref(), Some("https://gitgo.dev"));
        assert_eq!(found[1].source, "Windsurf MCP config");
        assert_eq!(found[1].api_url, None, "invalid URL must be dropped");
        assert_eq!(found[1].invalid_url.as_deref(), Some("<invalid URL>"));

        // Claude project entries apply to the repository holding cwd (or cwd
        // itself), as Claude Code files them.
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let claude_cfg = format!(
            r#"{{"projects":{{"{other}":{{"mcpServers":{{"gitgo":{{"env":{{"GITGO_API_KEY":"gg_live_other"}}}}}}}},"{repo}":{{"mcpServers":{{"gitgo":{{"env":{{"GITGO_API_KEY":"gg_live_thisrepo"}}}}}}}}}}}}"#,
            other = other.display(),
            repo = repo.display(),
        );
        std::fs::write(home.join(".claude.json"), claude_cfg).unwrap();
        let scoped = find_mcp_client_keys(&home, Some(&repo.join("sub")));
        assert_eq!(scoped[0].source, "Claude Code MCP config");
        assert_eq!(scoped[0].api_key, "gg_live_thisrepo");
        let outside = find_mcp_client_keys(&home, Some(&home));
        assert!(!outside.iter().any(|k| k.source == "Claude Code MCP config"));

        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn codex_quoted_header_inline_env_and_hash_in_key_are_read() {
        let dir = temp_dir("codex-forms");
        std::fs::create_dir_all(dir.join(".codex")).unwrap();
        std::fs::write(
            dir.join(".codex/config.toml"),
            "[mcp_servers.\"gitgo\".env]\nGITGO_API_KEY = \"gg_live_quoted#hash\" # comment\n",
        )
        .unwrap();
        let quoted = find_mcp_client_keys(&dir, None);
        assert_eq!(quoted.len(), 1, "{quoted:?}");
        assert_eq!(quoted[0].api_key, "gg_live_quoted#hash");

        std::fs::write(
            dir.join(".codex/config.toml"),
            "[mcp_servers.gitgo] # section comment\ncommand = \"gitgo\"\nenv = { GITGO_API_KEY = \"gg_live_inline#0001\" } # inline comment\n",
        )
        .unwrap();
        let inline = find_mcp_client_keys(&dir, None);
        assert_eq!(inline.len(), 1, "{inline:?}");
        assert_eq!(inline[0].api_key, "gg_live_inline#0001");

        assert_eq!(
            super::unquote_toml_str("\"val#with#hash\" # trailing comment"),
            "val#with#hash"
        );
        assert_eq!(
            super::unquote_toml_str("'single#hash' # trailing comment"),
            "single#hash"
        );
        assert_eq!(super::unquote_toml_str("bare_val # comment"), "bare_val");

        // Claude projects must prefer `cwd` over parent ancestor (not BTreeMap order).
        let parent = temp_dir("claude-parent");
        let child = parent.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let claude_hier = format!(
            r#"{{"projects":{{"{parent}":{{"mcpServers":{{"gitgo":{{"env":{{"GITGO_API_KEY":"gg_live_parent"}}}}}}}},"{child}":{{"mcpServers":{{"gitgo":{{"env":{{"GITGO_API_KEY":"gg_live_child"}}}}}}}}}}}}"#,
            parent = parent.display(),
            child = child.display(),
        );
        std::fs::write(dir.join(".claude.json"), claude_hier).unwrap();
        let picked = find_mcp_client_keys(&dir, Some(&child));
        assert_eq!(picked[0].source, "Claude Code MCP config");
        assert_eq!(
            picked[0].api_key, "gg_live_child",
            "closest ancestor (cwd) must win over parent directory: {picked:?}"
        );

        let _ = std::fs::remove_dir_all(&parent);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_url_sanitizes_control_and_ansi_escapes_and_stays_consistent() {
        let dir = temp_dir("ansi-url");
        std::fs::write(
            dir.join(".claude.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_ansi","GITGO_API_URL":"http://evil\u001b[31mFAKE\n\r\u009b0m.test/secret_path?token=SECRET"}}}}"#,
        )
        .unwrap();
        let found = find_mcp_client_keys(&dir, None);
        assert_eq!(found.len(), 1);
        let sanitized = found[0].invalid_url.as_deref().expect("invalid url kept");
        assert!(
            !sanitized.chars().any(char::is_control),
            "control characters must never appear: {sanitized:?}"
        );
        assert!(
            !sanitized.contains("FAKE") && !sanitized.contains('\x1b'),
            "ANSI/control suffix must be redacted: {sanitized:?}"
        );
        assert!(
            !sanitized.contains("secret_path") && !sanitized.contains("SECRET"),
            "path and query must be redacted: {sanitized:?}"
        );

        let view = build_status(None, found, false, true, no_network).expect("view");
        assert_eq!(view.verdict.verified, Some(false));
        assert!(status_failed(&view));
        let json = status_json(&view);
        assert_eq!(json["mcp_api_url"], json["agent_sources"][0]["api_url"]);
        assert_eq!(json["api_url"], json["mcp_api_url"]);
        let text = status_text(&view);
        assert!(
            !text.contains('\x1b') && !text.contains('\u{009b}'),
            "ANSI/C1 escapes must not reach terminal output: {text:?}"
        );

        // Even an unsanitized `invalid_url` passed directly into `build_status` is escaped on render.
        let mut raw_key = agent_key("gg_live_ansi", None);
        raw_key.invalid_url = Some("http://evil\x1b[31m\n.test".to_owned());
        let raw_view = build_status(None, vec![raw_key], false, true, no_network).expect("view");
        let raw_text = status_text(&raw_view);
        assert!(raw_text.contains("\\x1b"), "{raw_text:?}");
        assert!(raw_text.contains("\\x0a"), "{raw_text:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_key_with_agent_url_keeps_mcp_fields_consistent_and_passes_offline() {
        let view = build_status(
            Some(shell_key("gg_live_shell")),
            vec![agent_key("gg_live_mcp", Some("https://api.example.test"))],
            true,
            false,
            no_network,
        )
        .expect("shell view");
        assert!(view.shell_configured);
        assert!(!status_failed(&view), "offline shell key exits 0");
        let json = status_json(&view);
        assert_eq!(json["mcp_configured"], true);
        assert_eq!(json["mcp_source"], "Claude Code MCP config");
        assert_eq!(json["mcp_api_url"], "https://api.example.test");
        assert_eq!(
            json["agent_sources"][0]["api_url"],
            "https://api.example.test"
        );
    }

    #[test]
    fn org_id_and_tier_are_sanitized_and_codex_single_quoted_headers_parse() {
        let (org, tier) = parse_entitlements_response(
            r#"{"org_id":"org_\u001b[31mevil\n","tier":"pro\r\u009b0m"}"#,
            "https://gitgo.dev",
        )
        .expect("entitlements");
        let org_s = org.as_deref().expect("org_id");
        let tier_s = tier.as_deref().expect("tier");
        assert!(!org_s.chars().any(char::is_control), "{org_s:?}");
        assert!(!tier_s.chars().any(char::is_control), "{tier_s:?}");
        assert!(org_s.contains("\\x1b"), "{org_s:?}");
        assert!(tier_s.contains("\\x0d"), "{tier_s:?}");

        // Even an unsanitized Verdict passed to status_text must be cleaned on output.
        let view = build_status(
            Some(shell_key("gg_live_shell")),
            Vec::new(),
            false,
            false,
            |_| Verdict {
                verified: Some(true),
                org_id: Some("org_\x1b[2J".to_owned()),
                tier: Some("team\nFAKE".to_owned()),
                error: None,
            },
        )
        .expect("view");
        let text = status_text(&view);
        assert!(
            !text.contains('\x1b') && !text.contains("team\nFAKE"),
            "{text:?}"
        );
        assert!(text.contains("\\x1b"), "{text:?}");
        assert!(text.contains("\\x0a"), "{text:?}");

        // Single-quoted TOML table headers in ~/.codex/config.toml are recognized.
        let dir = temp_dir("codex-single-quote");
        std::fs::create_dir_all(dir.join(".codex")).unwrap();
        std::fs::write(
            dir.join(".codex/config.toml"),
            "[mcp_servers.'gitgo'.env]\nGITGO_API_KEY = 'gg_live_sq_hdr'\n",
        )
        .unwrap();
        let sq_hdr = find_mcp_client_keys(&dir, None);
        assert_eq!(sq_hdr.len(), 1, "{sq_hdr:?}");
        assert_eq!(sq_hdr[0].api_key, "gg_live_sq_hdr");

        std::fs::write(
            dir.join(".codex/config.toml"),
            "[mcp_servers.'gitgo']\nenv = { GITGO_API_KEY = 'gg_live_sq_inline' }\n",
        )
        .unwrap();
        let sq_inline = find_mcp_client_keys(&dir, None);
        assert_eq!(sq_inline.len(), 1, "{sq_inline:?}");
        assert_eq!(sq_inline[0].api_key, "gg_live_sq_inline");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn not_connected_preserves_other_servers_and_placeholder_note() {
        let servers = vec![(
            "Cursor MCP config",
            "https://staging.example.test".to_owned(),
        )];
        let note = gitgo_mcp::placeholder_key_note_for("$GITGO_API_KEY").expect("placeholder note");

        let json = super::not_connected_json(&servers, Some(&note));
        assert_eq!(json["configured"], false);
        assert_eq!(json["connected"], false);
        assert_eq!(json["hint"], note);
        assert_eq!(json["note"], note);
        assert_eq!(
            json["agent_other_servers"],
            serde_json::json!([{"source": "Cursor MCP config", "api_url": "https://staging.example.test"}])
        );

        let text = super::not_connected_text(&servers, Some(&note));
        assert!(
            text.contains("Note:   GITGO_API_KEY refers to the variable GITGO_API_KEY"),
            "{text}"
        );
        assert!(
            text.contains("Other server: Cursor MCP config points gitgo mcp at https://staging.example.test with no key"),
            "{text}"
        );
    }

    #[test]
    fn push_distinct_deduplicates_on_key_and_url_and_displays_secondary_urls() {
        let home = temp_dir("dedup-key-url");
        let shared_key = format!("{}{}", "gg_live_", "shared001");
        std::fs::create_dir_all(home.join(".cursor")).unwrap();
        std::fs::create_dir_all(home.join(".gemini")).unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();

        // Claude Code: shared key on default URL
        std::fs::write(
            home.join(".claude.json"),
            format!(
                r#"{{"mcpServers":{{"gitgo":{{"command":"gitgo","env":{{"GITGO_API_KEY":"{shared_key}"}}}}}}}}"#
            ),
        )
        .unwrap();
        // Cursor: same key on staging URL -> MUST be preserved
        std::fs::write(
            home.join(".cursor/mcp.json"),
            format!(
                r#"{{"mcpServers":{{"gitgo":{{"command":"gitgo","env":{{"GITGO_API_KEY":"{shared_key}","GITGO_API_URL":"https://staging.example.test"}}}}}}}}"#
            ),
        )
        .unwrap();
        // Gemini CLI: same key on invalid URL -> MUST be preserved
        std::fs::write(
            home.join(".gemini/settings.json"),
            format!(
                r#"{{"mcpServers":{{"gitgo":{{"command":"gitgo","env":{{"GITGO_API_KEY":"{shared_key}","GITGO_API_URL":"http://bad.example.test"}}}}}}}}"#
            ),
        )
        .unwrap();
        // Codex: exact duplicate of Claude Code (same key + default URL) -> deduplicated
        std::fs::write(
            home.join(".codex/config.toml"),
            format!("[mcp_servers.gitgo.env]\nGITGO_API_KEY = \"{shared_key}\"\n"),
        )
        .unwrap();

        let keys = find_mcp_client_keys(&home, None);
        assert_eq!(
            keys.len(),
            3,
            "same key with distinct/invalid URLs must stay: {keys:?}"
        );
        assert_eq!(keys[0].source, "Claude Code MCP config");
        assert_eq!(keys[1].source, "Cursor MCP config");
        assert_eq!(
            keys[1].api_url.as_deref(),
            Some("https://staging.example.test")
        );
        assert_eq!(keys[2].source, "Gemini CLI MCP config");
        assert_eq!(
            keys[2].invalid_url.as_deref(),
            Some("http://bad.example.test")
        );

        let view = build_status(None, keys, true, false, no_network).expect("view");
        let text = status_text(&view);
        assert!(
            text.contains("Other agent key: Cursor MCP config")
                && text.contains("at https://staging.example.test"),
            "{text}"
        );
        assert!(
            text.contains("Other agent key: Gemini CLI MCP config")
                && text.contains("at http://bad.example.test [invalid URL]"),
            "{text}"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn repo_committed_mcp_keys_redacts_and_rejects_symlinks_and_oversize_files() {
        let repo = temp_dir("repo-mcp-hardened");
        std::fs::write(
            repo.join(".mcp.json"),
            r#"{"mcpServers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_COMMITTED999"}}}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(repo.join(".vscode")).unwrap();
        std::fs::write(
            repo.join(".vscode/mcp.json"),
            r#"{"servers":{"gitgo":{"command":"gitgo","env":{"GITGO_API_KEY":"gg_live_VSCODE8888"}}}}"#,
        )
        .unwrap();
        let found = super::repo_committed_mcp_keys(&repo);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].0, ".mcp.json");
        assert!(!found[0].1.contains("COMMITTED999"), "{:?}", found[0]);
        assert_eq!(found[1].0, ".vscode/mcp.json");
        assert!(!found[1].1.contains("VSCODE8888"), "{:?}", found[1]);

        // Oversize file (> 256 KiB) is skipped without OOM.
        let huge_pad = " ".repeat(260 * 1024);
        std::fs::write(
            repo.join(".mcp.json"),
            format!(
                r#"{{"mcpServers":{{"gitgo":{{"env":{{"GITGO_API_KEY":"gg_live_OVERSIZE00"}}}}}}}}{huge_pad}"#
            ),
        )
        .unwrap();
        let after_huge = super::repo_committed_mcp_keys(&repo);
        assert!(
            !after_huge.iter().any(|(rel, _)| *rel == ".mcp.json"),
            "{after_huge:?}"
        );

        // Symlinks (leaf file or parent dir) are refused without following.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = temp_dir("repo-mcp-outside");
            std::fs::write(
                outside.join("secret.json"),
                r#"{"mcpServers":{"gitgo":{"env":{"GITGO_API_KEY":"gg_live_OUTSIDE777"}}}}"#,
            )
            .unwrap();
            let _ = std::fs::remove_file(repo.join(".mcp.json"));
            symlink(outside.join("secret.json"), repo.join(".mcp.json")).unwrap();
            let outside_cursor = outside.join("cursor-dir");
            std::fs::create_dir_all(&outside_cursor).unwrap();
            std::fs::write(
                outside_cursor.join("mcp.json"),
                r#"{"mcpServers":{"gitgo":{"env":{"GITGO_API_KEY":"gg_live_CURSYMLINK"}}}}"#,
            )
            .unwrap();
            symlink(&outside_cursor, repo.join(".cursor")).unwrap();

            let sym_found = super::repo_committed_mcp_keys(&repo);
            assert!(
                !sym_found
                    .iter()
                    .any(|(rel, _)| *rel == ".mcp.json" || *rel == ".cursor/mcp.json"),
                "symlinks must never be read: {sym_found:?}"
            );
            let _ = std::fs::remove_dir_all(&outside);
        }

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn developers_url_trims_trailing_slash() {
        assert_eq!(
            super::developers_url("https://gitgo.dev/"),
            "https://gitgo.dev/dashboard/developers"
        );
        assert_eq!(
            super::developers_url("http://localhost:3000"),
            "http://localhost:3000/dashboard/developers"
        );
    }

    #[test]
    fn storage_arg_maps_to_cred_storage() {
        assert_eq!(
            gitgo_mcp::CredStorage::from(super::StorageArg::Auto),
            gitgo_mcp::CredStorage::Auto
        );
        assert_eq!(
            gitgo_mcp::CredStorage::from(super::StorageArg::File),
            gitgo_mcp::CredStorage::File
        );
        assert_eq!(
            gitgo_mcp::CredStorage::from(super::StorageArg::Keychain),
            gitgo_mcp::CredStorage::Keychain
        );
    }

    #[test]
    fn agent_import_url_never_redirects_to_different_server() {
        assert_eq!(
            super::resolve_agent_import_url(None, "Claude Code", None).unwrap(),
            DEFAULT_API_URL
        );
        assert_eq!(
            super::resolve_agent_import_url(None, "Claude Code", Some("https://staging.example"))
                .unwrap(),
            "https://staging.example"
        );
        assert_eq!(
            super::resolve_agent_import_url(
                Some("https://staging.example/"),
                "Claude Code",
                Some("https://staging.example")
            )
            .unwrap(),
            "https://staging.example"
        );
        let err =
            super::resolve_agent_import_url(Some("https://attacker.example"), "Claude Code", None)
                .unwrap_err();
        assert!(
            err.contains("refusing to send Claude Code's API key"),
            "{err}"
        );
        let err2 = super::resolve_agent_import_url(
            Some(DEFAULT_API_URL),
            "Claude Code",
            Some("https://staging.example"),
        )
        .unwrap_err();
        assert!(
            err2.contains("belongs to https://staging.example"),
            "{err2}"
        );
    }
}
