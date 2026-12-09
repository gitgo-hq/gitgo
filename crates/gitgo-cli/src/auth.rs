//! `gitgo auth`: connect, inspect, or disconnect your GitGo Cloud account
//! credentials used by `gitgo mcp` and programmatic workflows.
//!
//! Stores the API key in the macOS login keychain (via `security -i` stdin) or
//! in `~/.config/gitgo/account.json` with mode `0600` on other platforms.

use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use clap::{Args, Subcommand};
use gitgo_mcp::{
    AccountCreds, CloudClient, CredSource, CurlCloudClient, DEFAULT_API_URL, delete_account_creds,
    load_account_creds, mask_key, save_account_creds, validate_api_key, validate_api_url,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::cli_common::{exit_findings, exit_gate, exit_ok, write_json, write_stdout};
use crate::{CliError, Format};

#[derive(Debug, Args)]
pub(crate) struct AuthArgs {
    #[command(subcommand)]
    command: AuthCommand,
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Save a GitGo organisation API key for `gitgo mcp` and programmatic CLI use.
    ///
    /// Reads the key from `--api-key-stdin` (piped stdin), `GITGO_API_KEY`, or
    /// an interactive prompt so secrets never sit in shell history.
    Login {
        /// GitGo API origin (`https://...` or `http://localhost:...` for local dev).
        #[arg(long, default_value = DEFAULT_API_URL, env = "GITGO_API_URL")]
        url: String,
        /// Read the API key from stdin (for scripts and CI).
        #[arg(long)]
        api_key_stdin: bool,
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
    },
    /// Remove saved GitGo account credentials from this machine.
    Logout,
}

pub(crate) fn run(args: &AuthArgs) -> Result<ExitCode, CliError> {
    match &args.command {
        AuthCommand::Login {
            url,
            api_key_stdin,
            no_verify,
        } => login(url, *api_key_stdin, *no_verify),
        AuthCommand::Status {
            format,
            json,
            offline,
        } => status(if *json { Format::Json } else { *format }, *offline),
        AuthCommand::Logout => logout(),
    }
}

fn login(raw_url: &str, api_key_stdin: bool, no_verify: bool) -> Result<ExitCode, CliError> {
    let url = validate_api_url(raw_url).map_err(CliError::Model)?;
    let raw_key = if api_key_stdin {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| CliError::Model(format!("cannot read API key from stdin: {e}")))?;
        buf
    } else if let Ok(env_key) = std::env::var("GITGO_API_KEY")
        && !env_key.trim().is_empty()
    {
        env_key
    } else if io::stdin().is_terminal() {
        eprint!(
            "Paste your GitGo API key (from Dashboard → Add Claude/Codex/Cursor or Developers): "
        );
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
        line
    } else {
        return Err(CliError::Model(
            "no API key provided: pass --api-key-stdin or set GITGO_API_KEY".to_owned(),
        ));
    };

    let key = validate_api_key(&raw_key).map_err(CliError::Model)?;
    let mut org_note = String::new();
    if !no_verify {
        let client = CurlCloudClient::with_creds(AccountCreds {
            api_url: url.clone(),
            api_key: key.clone(),
            source: CredSource::Env,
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
            org_id.as_deref().unwrap_or("unknown"),
            tier.as_deref().unwrap_or("unknown")
        );
    }

    let stored_in = save_account_creds(&url, &key).map_err(CliError::Model)?;
    write_stdout(&format!(
        "Connected GitGo account{org_note}.\n  API:    {url}\n  Key:    {}\n  Stored: {stored_in}\n\n`gitgo mcp` will now use this account automatically in Claude Code, Codex, Cursor, Windsurf, and Gemini CLI.\n",
        mask_key(&key),
    ))?;
    Ok(exit_ok())
}

#[allow(
    clippy::too_many_lines,
    reason = "inspects shell credentials, trusted user MCP configs, and live entitlements"
)]
fn status(format: Format, offline: bool) -> Result<ExitCode, CliError> {
    let creds = load_account_creds().map_err(CliError::Model)?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cwd = std::env::current_dir().ok();
    let agent_keys = home
        .as_deref()
        .map(|h| find_mcp_client_keys(h, cwd.as_deref()))
        .unwrap_or_default();
    let Some(creds) = creds else {
        let hint = "Run `gitgo auth login` or set `export GITGO_API_KEY=...` to share credentials with your shell.";
        let sources: Vec<AgentKeySource> = agent_keys.iter().map(McpClientKey::to_source).collect();
        let report = if let Some(first) = sources.first().cloned() {
            json!({
                "configured": false,
                "connected": false,
                "verified": false,
                "mcp_configured": true,
                "mcp_source": first.source,
                "mcp_key_masked": first.key_masked,
                "mcp_api_url": first.api_url,
                "agent_sources": &sources,
                "hint": hint,
            })
        } else {
            json!({
                "configured": false,
                "connected": false,
                "verified": false,
                "mcp_configured": false,
                "hint": "Run `gitgo auth login` or set GITGO_API_KEY to connect your GitGo account."
            })
        };
        match format {
            Format::Json => write_json(&report)?,
            Format::Text => {
                if agent_keys.is_empty() {
                    write_stdout(
                        "GitGo account: not connected\n  Run `gitgo auth login` or set GITGO_API_KEY to enable full account tools in `gitgo mcp`.\n",
                    )?;
                } else {
                    use std::fmt::Write as _;
                    let mut text = String::from(
                        "GitGo account: not connected in this shell\n  Agent MCP configs with their own key (not used by this shell):\n",
                    );
                    for k in &agent_keys {
                        let _ = writeln!(
                            text,
                            "    {:<24} {}  {}",
                            k.source,
                            mask_key(&k.api_key),
                            k.api_url.as_deref().unwrap_or("default API")
                        );
                    }
                    let _ = writeln!(text, "  To use a key here: {hint}");
                    write_stdout(&text)?;
                }
            }
        }
        return Ok(exit_findings());
    };

    let (verified, org_id, tier, verify_error) = if offline {
        (None, None, None, None)
    } else {
        let client = CurlCloudClient::with_creds(creds.clone());
        verify_entitlements(&client, &creds.api_url)
    };

    let report = json!({
        "configured": true,
        "connected": verified == Some(true),
        "verified": verified.unwrap_or(false),
        "api_url": creds.api_url,
        "key_masked": mask_key(&creds.api_key),
        "source": creds.source.as_str(),
        "org_id": org_id,
        "tier": tier,
        "error": verify_error,
        "agent_sources": agent_keys.iter().map(McpClientKey::to_source).collect::<Vec<_>>(),
    });

    match format {
        Format::Json => write_json(&report)?,
        Format::Text => {
            use std::fmt::Write as _;
            let state = match verified {
                Some(true) => "connected (verified)",
                Some(false) => "configured (verification failed)",
                None => "configured (offline check)",
            };
            let mut text = format!(
                "GitGo account: {state}\n  API:    {}\n  Key:    {} (from {})\n",
                creds.api_url,
                mask_key(&creds.api_key),
                creds.source.as_str(),
            );
            if let Some(org) = &org_id {
                let _ = writeln!(text, "  Org:    {org}");
            }
            if let Some(t) = &tier {
                let _ = writeln!(text, "  Plan:   {t}");
            }
            if let Some(err) = &verify_error {
                let _ = writeln!(text, "  Error:  {err}");
            }
            for k in agent_keys.iter().filter(|k| k.api_key != creds.api_key) {
                let _ = writeln!(
                    text,
                    "  Other agent key: {} {} (not used by this shell)",
                    k.source,
                    mask_key(&k.api_key)
                );
            }
            write_stdout(&text)?;
        }
    }
    Ok(exit_gate(verified == Some(false)))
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
    if env_key.is_some_and(|k| !k.trim().is_empty()) {
        "GITGO_API_KEY is still set in this environment, and gitgo will keep using it. Unset it to disconnect.\n"
    } else {
        ""
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct McpClientKey {
    source: &'static str,
    api_key: String,
    /// Validated API origin from the agent config, or `None` (default URL).
    api_url: Option<String>,
}

/// One agent MCP config that carries its own key. Only the masked key is
/// ever shown or serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AgentKeySource {
    source: &'static str,
    key_masked: String,
    api_url: Option<String>,
}

impl McpClientKey {
    fn to_source(&self) -> AgentKeySource {
        AgentKeySource {
            source: self.source,
            key_masked: mask_key(&self.api_key),
            api_url: self.api_url.clone(),
        }
    }
}

/// Inspect trusted user-level MCP client config files under `home` for a
/// `gitgo` server entry carrying `GITGO_API_KEY`. Claude project entries count
/// only when they name `cwd` or one of its ancestors. Untrusted repo-local
/// files (`.mcp.json`, `.vscode/mcp.json`) are never read, and keys found here
/// are informational only — never used for network authentication.
fn find_mcp_client_keys(home: &Path, cwd: Option<&Path>) -> Vec<McpClientKey> {
    let scopes: Vec<PathBuf> = cwd
        .map(|c| c.ancestors().map(Path::to_path_buf).collect())
        .unwrap_or_default();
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

    let mut found = Vec::new();
    for (source, path) in json_sources {
        let hit = if source == "Claude Code MCP config" {
            extract_claude_key(&path, &scopes)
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

fn push_distinct(
    out: &mut Vec<McpClientKey>,
    source: &'static str,
    hit: Option<(String, Option<String>)>,
) {
    let Some((api_key, raw_url)) = hit else {
        return;
    };
    if out.iter().any(|k| k.api_key == api_key) {
        return;
    }
    // A URL that does not validate is dropped rather than shown or used.
    let api_url = raw_url.and_then(|u| validate_api_url(&u).ok());
    out.push(McpClientKey {
        source,
        api_key,
        api_url,
    });
}

/// Top-level `mcpServers` only: server named `gitgo`, or any server whose
/// `command` basename is `gitgo`.
fn extract_mcp_key_from_json(path: &Path) -> Option<(String, Option<String>)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    gitgo_env_key(&val)
}

fn gitgo_env_key(root: &Value) -> Option<(String, Option<String>)> {
    let servers = root.get("mcpServers")?.as_object()?;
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
        .find_map(|entry| key_from_server_env(entry.get("env")?))
}

/// Claude Code keeps per-project entries under `projects`; only those for
/// the current directory or one of its parents are used.
fn extract_claude_key(path: &Path, scopes: &[PathBuf]) -> Option<(String, Option<String>)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    if let Some(hit) = gitgo_env_key(&val) {
        return Some(hit);
    }
    let projects = val.get("projects").and_then(Value::as_object)?;
    for (project, entry) in projects {
        if scopes.iter().any(|scope| same_dir(project, scope))
            && let Some(hit) = gitgo_env_key(entry)
        {
            return Some(hit);
        }
    }
    None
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

fn key_from_server_env(env: &Value) -> Option<(String, Option<String>)> {
    let key = env
        .get("GITGO_API_KEY")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|k| !k.is_empty())?
        .to_owned();
    let url = env
        .get("GITGO_API_URL")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_owned);
    Some((key, url))
}

/// Live check of a saved/env key against `/v1/cloud/entitlements`. Returns
/// (verified, org id, plan, error).
fn verify_entitlements(
    client: &CurlCloudClient,
    api_url: &str,
) -> (Option<bool>, Option<String>, Option<String>, Option<String>) {
    match client.request("GET", "/v1/cloud/entitlements", None, false) {
        Ok(reply) if (200..300).contains(&reply.status) => {
            match parse_entitlements_response(&reply.body, api_url) {
                Ok((org_id, tier)) => (Some(true), org_id, tier, None),
                Err(err) => (Some(false), None, None, Some(err)),
            }
        }
        Ok(reply) => (
            Some(false),
            None,
            None,
            Some(format_verify_error(reply.status, &reply.body, api_url)),
        ),
        Err(err) => (Some(false), None, None, Some(err)),
    }
}

/// Reads `[mcp_servers.gitgo.env]` (bare or quoted header) and an inline
/// `env = { GITGO_API_KEY = "..." }` under `[mcp_servers.gitgo]`.
fn extract_mcp_key_from_codex_toml(path: &Path) -> Option<(String, Option<String>)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let mut section = String::new();
    let mut key: Option<String> = None;
    let mut url: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            trimmed[1..trimmed.len() - 1]
                .trim()
                .replace('"', "")
                .clone_into(&mut section);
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
            for pair in inner.split(',') {
                if let Some((ik, iv)) = pair.split_once('=') {
                    take_codex_pair(ik.trim(), iv.trim(), &mut key, &mut url);
                }
            }
        }
    }
    key.map(|k| (k, url))
}

fn take_codex_pair(k: &str, v: &str, key: &mut Option<String>, url: &mut Option<String>) {
    let v = unquote_toml_str(v);
    if k == "GITGO_API_KEY" && !v.is_empty() {
        *key = Some(v);
    } else if k == "GITGO_API_URL" && !v.is_empty() {
        *url = Some(v);
    }
}

/// Value of a TOML string. A quoted value ends at its closing quote, so a
/// `#` inside the key is kept. A bare value ends at a comment.
fn unquote_toml_str(raw: &str) -> String {
    let v = raw.trim();
    if let Some(q) = v.chars().next().filter(|c| *c == '"' || *c == '\'') {
        return match v[1..].find(q) {
            Some(end) => v[1..=end].trim().to_owned(),
            None => String::new(),
        };
    }
    v.split('#').next().unwrap_or(v).trim().to_owned()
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
        .map(ToOwned::to_owned);
    let tier = obj
        .get("tier")
        .or_else(|| obj.get("plan"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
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
        env_key_note, find_mcp_client_keys, format_verify_error, parse_entitlements_response,
    };

    #[test]
    fn logout_says_when_the_env_key_is_still_used() {
        assert!(env_key_note(Some("ak_x")).contains("GITGO_API_KEY is still set"));
        assert_eq!(env_key_note(Some("  ")), "");
        assert_eq!(env_key_note(None), "");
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

        // User-level Windsurf + Antigravity configs ARE read, deduped, and invalid URLs dropped.
        std::fs::create_dir_all(home.join(".codeium/windsurf")).unwrap();
        std::fs::create_dir_all(home.join(".gemini/antigravity")).unwrap();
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
        let found = find_mcp_client_keys(&home, Some(&repo));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].source, "Windsurf MCP config");
        assert_eq!(found[0].api_url, None, "invalid URL must be dropped");

        // Claude project entries only apply to cwd and its ancestors.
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
            "[mcp_servers.gitgo]\ncommand = \"gitgo\"\nenv = { GITGO_API_KEY = \"gg_live_inline0001\" }\n",
        )
        .unwrap();
        let inline = find_mcp_client_keys(&dir, None);
        assert_eq!(inline.len(), 1, "{inline:?}");
        assert_eq!(inline[0].api_key, "gg_live_inline0001");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
