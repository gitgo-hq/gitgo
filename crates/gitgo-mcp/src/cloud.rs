//! Hardened HTTP client and credential store for programmatic access to a user's
//! GitGo Cloud account from MCP tools and `gitgo auth`.
//!
//! Security properties:
//! * Zero extra crate dependencies: talks to the server over the system `curl`
//!   with `-q --config -` (secrets go on stdin, never on a command line).
//! * Never follows redirects, and clears proxy/CA environment variables so a
//!   compromised environment cannot intercept the API key.
//! * Enforces `https://` for all non-loopback hosts (`http://127.0.0.1`,
//!   `http://localhost`, and `http://[::1]` are permitted for local dev only).
//! * Rejects group/world-readable credential files on Unix (`mode & 0o077 != 0`),
//!   and stores the key in the macOS login keychain via `security -i` stdin when
//!   available.
//! * Never echoes raw API keys in errors, logs, or responses.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

/// Default hosted GitGo API origin.
pub const DEFAULT_API_URL: &str = "https://gitgo.dev";

/// macOS login keychain service name for account credentials.
const KEYCHAIN_SERVICE: &str = "gitgo-account";
const KEYCHAIN_ACCOUNT: &str = "default";

/// Largest HTTP response body read from the server (8 MiB).
const MAX_RESPONSE: usize = 8 << 20;
const MAX_STDERR: usize = 4096;

/// Default per-request HTTP timeout in seconds.
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 45;
/// Timeout for streaming chat messages (assistant turns can invoke multiple tools).
const STREAM_HTTP_TIMEOUT_SECS: u64 = 240;

/// Environment variables `curl` honours that could redirect, MITM, or log TLS keys.
const CURL_UNSET: [&str; 14] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
    "CURL_CA_BUNDLE",
    "CURL_SSL_BACKEND",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_HOME",
    "SSLKEYLOGFILE",
];

#[cfg(target_os = "macos")]
const SECURITY_BIN: &str = "/usr/bin/security";
#[cfg(not(target_os = "macos"))]
const SECURITY_BIN: &str = "security";

/// Where active account credentials were loaded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredSource {
    Env,
    Keychain,
    File,
}

impl CredSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Keychain => "keychain",
            Self::File => "file",
        }
    }
}

/// Resolved credentials for calling the GitGo API.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountCreds {
    pub api_url: String,
    pub api_key: String,
    pub source: CredSource,
}

impl std::fmt::Debug for AccountCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountCreds")
            .field("api_url", &self.api_url)
            .field("api_key", &mask_key(&self.api_key))
            .field("source", &self.source)
            .finish()
    }
}

/// One HTTP response from the GitGo API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudReply {
    pub status: u16,
    pub body: String,
}

/// Abstraction over GitGo Cloud HTTP calls so MCP tests run offline without network I/O.
pub trait CloudClient {
    /// Current credential summary (without returning the raw key), or `None` if unconfigured.
    fn auth_info(&self) -> Result<Option<(String, String, CredSource)>, String>;

    /// Perform an authenticated JSON HTTP call against `/v1/...`.
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        accept_sse: bool,
    ) -> Result<CloudReply, String>;
}

/// Real `curl`-backed GitGo Cloud HTTP client.
#[derive(Debug, Clone, Default)]
pub struct CurlCloudClient {
    /// Optional explicit credentials override (used by `gitgo auth login` before saving).
    override_creds: Option<AccountCreds>,
}

impl CurlCloudClient {
    pub const fn from_env() -> Self {
        Self {
            override_creds: None,
        }
    }

    pub const fn with_creds(creds: AccountCreds) -> Self {
        Self {
            override_creds: Some(creds),
        }
    }

    fn resolve(&self) -> Result<AccountCreds, String> {
        if let Some(c) = &self.override_creds {
            return Ok(c.clone());
        }
        load_account_creds()?.ok_or_else(|| {
            "GitGo account is not connected. Set GITGO_API_KEY (or run `gitgo auth login`), \
                 or click \"Add Claude/Codex/Cursor\" in the top-right of the GitGo dashboard to \
                 generate an MCP API key."
                .to_owned()
        })
    }
}

impl CloudClient for CurlCloudClient {
    fn auth_info(&self) -> Result<Option<(String, String, CredSource)>, String> {
        if let Some(c) = &self.override_creds {
            return Ok(Some((c.api_url.clone(), mask_key(&c.api_key), c.source)));
        }
        Ok(load_account_creds()?.map(|c| (c.api_url, mask_key(&c.api_key), c.source)))
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        accept_sse: bool,
    ) -> Result<CloudReply, String> {
        let creds = self.resolve()?;
        let base = validate_api_url(&creds.api_url)?;
        let api_key = validate_api_key(&creds.api_key)?;
        if !path.starts_with("/v1/") || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("refused to call an invalid or non-/v1/ API path".to_owned());
        }
        let url = format!("{base}{path}");
        let timeout = if accept_sse {
            STREAM_HTTP_TIMEOUT_SECS
        } else {
            DEFAULT_HTTP_TIMEOUT_SECS
        };

        let mut config = String::new();
        config_line(&mut config, "url", &url);
        config_line(&mut config, "request", method);
        config_line(&mut config, "connect-timeout", "10");
        config_line(&mut config, "max-time", &timeout.to_string());
        config_line(
            &mut config,
            "header",
            if accept_sse {
                "Accept: text/event-stream"
            } else {
                "Accept: application/json"
            },
        );
        config_line(
            &mut config,
            "header",
            &format!("User-Agent: gitgo-mcp/{}", env!("CARGO_PKG_VERSION")),
        );
        config_line(
            &mut config,
            "header",
            &format!("Authorization: Bearer {api_key}"),
        );
        if let Some(payload) = body {
            config_line(&mut config, "header", "Content-Type: application/json");
            config_line(&mut config, "data-binary", &payload.to_string());
        }
        config_line(&mut config, "write-out", "\n%{http_code}");

        run_curl(&config, &api_key)
    }
}

/// Mask an API key for safe display (`ak_1234…abcd` or `****`).
pub fn mask_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 10 {
        return "****".to_owned();
    }
    let head: String = chars.iter().take(6).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{head}…{tail}")
}

/// Validate a GitGo API base URL: HTTPS for remote hosts, HTTP allowed only for loopback.
pub fn validate_api_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("API URL must not be empty".to_owned());
    }
    if trimmed.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '@' | '\\' | '{' | '}')
    }) {
        return Err("API URL contains disallowed characters".to_owned());
    }
    let (rest, is_https) = if let Some(r) = trimmed.strip_prefix("https://") {
        (r, true)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (r, false)
    } else {
        return Err(
            "API URL must start with https:// (or http://localhost for local development)"
                .to_owned(),
        );
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("API URL is missing a host".to_owned());
    }
    if !is_https && !is_loopback_authority(authority) {
        return Err(
            "plain http:// is only allowed for localhost / 127.0.0.1 / [::1]; use https:// for remote servers"
                .to_owned(),
        );
    }
    Ok(trimmed.to_owned())
}

/// True when two validated API URLs name the same server: scheme and host
/// in any case, a default port (`:443`, `:80`) or none, and a trailing
/// slash or none are the same. The path is compared as it is.
fn same_server(a: &str, b: &str) -> bool {
    normalized_api_url(a) == normalized_api_url(b)
}

fn normalized_api_url(url: &str) -> String {
    let url = url.trim().trim_end_matches('/');
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let authority = authority.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let host = authority
        .strip_suffix(default_port)
        .filter(|host| !host.is_empty())
        .unwrap_or(&authority);
    format!("{scheme}://{host}{path}")
}

fn is_loopback_authority(authority: &str) -> bool {
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((h, "")) => (h, None),
            Some((h, port_part)) => match port_part.strip_prefix(':') {
                Some(p) => (h, Some(p)),
                None => return false,
            },
            None => return false,
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if let Some(p) = port
        && (p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

/// Validate that a candidate API key has no whitespace/control chars and sane length.
pub fn validate_api_key(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("API key must not be empty".to_owned());
    }
    if trimmed.len() > 512 {
        return Err("API key is unexpectedly long".to_owned());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("API key must not contain whitespace or control characters".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Strict path segment encoding that refuses empty, `.`, `..`, `/`, `\`, and control chars.
pub fn encode_segment(raw: &str, name: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.contains('/')
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(format!("`{name}` is not a valid identifier"));
    }
    Ok(percent_encode(raw))
}

/// Percent-encode a query string value per RFC 3986 unreserved characters.
pub fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Build a query string from non-empty `(key, value)` pairs.
pub fn build_query(pairs: &[(&str, Option<String>)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        if let Some(val) = v
            && !val.is_empty()
        {
            out.push(if out.is_empty() { '?' } else { '&' });
            out.push_str(k);
            out.push('=');
            out.push_str(&percent_encode(val));
        }
    }
    out
}

/// Path to `~/.config/gitgo/account.json` (respecting `XDG_CONFIG_HOME`).
pub fn credentials_path() -> Result<PathBuf, String> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("gitgo").join("account.json"));
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home)
            .join(".config")
            .join("gitgo")
            .join("account.json"));
    }
    if let Some(appdata) = std::env::var_os("APPDATA")
        && !appdata.is_empty()
    {
        return Ok(PathBuf::from(appdata).join("gitgo").join("account.json"));
    }
    Err("cannot determine config directory (HOME / XDG_CONFIG_HOME not set)".to_owned())
}

type SavedCredsMeta = Option<(String, String, Option<String>)>;

/// Load credentials from `GITGO_API_KEY` env or stored config (`~/.config/gitgo/account.json` / keychain).
pub fn load_account_creds() -> Result<Option<AccountCreds>, String> {
    let env_url = std::env::var("GITGO_API_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_key = std::env::var("GITGO_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    resolve_account_creds(env_key.as_deref(), env_url.as_deref(), read_saved_metadata)
}

fn resolve_account_creds(
    env_key: Option<&str>,
    env_url: Option<&str>,
    read_saved: impl FnOnce() -> Result<SavedCredsMeta, String>,
) -> Result<Option<AccountCreds>, String> {
    if let Some(env_key) = env_key.filter(|k| !k.trim().is_empty()) {
        let api_key = validate_api_key(env_key)?;
        // Never inherit an unrelated saved server URL from account.json when an
        // API key is supplied via environment variable.
        let api_url = validate_api_url(env_url.unwrap_or(DEFAULT_API_URL))?;
        return Ok(Some(AccountCreds {
            api_url,
            api_key,
            source: CredSource::Env,
        }));
    }

    let Some((saved_url, saved_storage, saved_key)) = read_saved()? else {
        return Ok(None);
    };
    // A saved key goes only to the server it was saved for: a GITGO_API_URL
    // from a repository's agent config or .envrc must not redirect it.
    let api_url = validate_api_url(&saved_url)?;
    if let Some(env_url) = env_url
        && !same_server(&validate_api_url(env_url)?, &api_url)
    {
        return Err(format!(
            "GITGO_API_URL ({env_url}) is not the server the saved key belongs to ({api_url}); \
             unset it, set GITGO_API_KEY for that server, or run `gitgo auth login --url {env_url}`"
        ));
    }
    if saved_storage == "keychain" && cfg!(target_os = "macos") {
        let api_key = validate_api_key(&keychain_load()?)?;
        return Ok(Some(AccountCreds {
            api_url,
            api_key,
            source: CredSource::Keychain,
        }));
    }
    let Some(raw_key) = saved_key else {
        return Err(
            "account credentials file has no API key; run `gitgo auth login` again".to_owned(),
        );
    };
    let api_key = validate_api_key(&raw_key)?;
    Ok(Some(AccountCreds {
        api_url,
        api_key,
        source: CredSource::File,
    }))
}

/// Read `(api_url, storage, optional_api_key)` from `~/.config/gitgo/account.json`.
fn read_saved_metadata() -> Result<Option<(String, String, Option<String>)>, String> {
    let path = credentials_path()?;
    read_saved_metadata_at(&path)
}

fn read_saved_metadata_at(path: &Path) -> Result<Option<(String, String, Option<String>)>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    }
    check_file_permissions(path)?;
    let raw =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    let api_url = parsed
        .get("api_url")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_API_URL)
        .to_owned();
    let storage = parsed
        .get("storage")
        .and_then(Value::as_str)
        .unwrap_or("file")
        .to_owned();
    let api_key = parsed
        .get("api_key")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Ok(Some((api_url, storage, api_key)))
}

#[cfg(unix)]
fn check_file_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing to read non-regular credential file {}",
            path.display()
        ));
    }
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} is readable by other users (mode {:04o}); run `chmod 600 {}`",
            path.display(),
            mode & 0o777,
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_file_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Save GitGo account credentials (macOS login keychain + metadata file, or mode-0600 file).
pub fn save_account_creds(api_url: &str, api_key: &str) -> Result<String, String> {
    let api_url = validate_api_url(api_url)?;
    let api_key = validate_api_key(api_key)?;
    let path = credentials_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let (payload, where_saved) = if cfg!(target_os = "macos") && keychain_store(&api_key).is_ok() {
        (
            json!({
                "api_url": api_url,
                "storage": "keychain",
            }),
            format!("the macOS keychain (metadata in {})", path.display()),
        )
    } else {
        (
            json!({
                "api_url": api_url,
                "storage": "file",
                "api_key": api_key,
            }),
            path.display().to_string(),
        )
    };

    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("cannot encode credentials: {e}"))?;
    write_private_file(&path, &bytes)?;
    Ok(where_saved)
}

/// Remove saved GitGo account credentials from disk and macOS keychain.
pub fn delete_account_creds() -> Result<bool, String> {
    let mut removed = false;
    if cfg!(target_os = "macos") {
        let ok = Command::new(SECURITY_BIN)
            .args([
                "delete-generic-password",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                KEYCHAIN_ACCOUNT,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            removed = true;
        }
    }
    let path = credentials_path()?;
    if fs::symlink_metadata(&path).is_ok() {
        fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        removed = true;
    }
    Ok(removed)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write through symlink {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("cannot determine parent directory of {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("account.json");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut tmp_path = None;
    let mut file = None;
    for attempt in 0..16u32 {
        let candidate = parent.join(format!(".{name}.tmp.{pid}.{nanos}.{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot create {}: {e}", candidate.display())),
        }
    }
    let (Some(tmp), Some(mut file)) = (tmp_path, file) else {
        return Err(format!(
            "cannot allocate temporary file for {}",
            path.display()
        ));
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = file
        .write_all(bytes)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", path.display()));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot replace {}: {e}", path.display()));
    }
    Ok(())
}

/// Store the API key in macOS login keychain via `security -i` stdin (never argv).
fn keychain_store(token: &str) -> Result<(), String> {
    if !token
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\' && b != b'\'')
    {
        return Err("API key cannot be stored via keychain interactive mode".to_owned());
    }
    let mut child = Command::new(SECURITY_BIN)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run `security`: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let line = format!(
            "add-generic-password -U -s {KEYCHAIN_SERVICE} -a {KEYCHAIN_ACCOUNT} -w {token}\n"
        );
        let _ = stdin.write_all(line.as_bytes());
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timed out storing API key in macOS keychain".to_owned());
            }
        }
    }
    match keychain_load() {
        Ok(loaded) if loaded == token => Ok(()),
        _ => Err("could not verify API key in macOS keychain".to_owned()),
    }
}

fn keychain_load() -> Result<String, String> {
    let out = Command::new(SECURITY_BIN)
        .args([
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run `security`: {e}"))?;
    if !out.status.success() {
        return Err(
            "no GitGo account API key found in macOS keychain; run `gitgo auth login`".to_owned(),
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Write a `key = "escaped-value"` line for `curl --config -`.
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
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push_str("\"\n");
}

fn run_curl(config: &str, secret: &str) -> Result<CloudReply, String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "--globoff",
        "--proto",
        "=https,http",
        "--proto-redir",
        "=https",
        "--silent",
        "--show-error",
        "--config",
        "-",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    for var in CURL_UNSET {
        cmd.env_remove(var);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot run `curl` to reach the GitGo API: {e}"))?;

    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (out, err) = thread::scope(|s| {
        s.spawn(move || {
            if let Some(mut stdin) = stdin {
                let _ = stdin.write_all(config.as_bytes());
            }
        });
        let err_handle = s.spawn(move || {
            stderr
                .map(|pipe| read_capped(pipe, MAX_STDERR))
                .unwrap_or_default()
        });
        let out = stdout
            .map(|pipe| read_capped(pipe, MAX_RESPONSE + 1))
            .unwrap_or_default();
        if out.len() > MAX_RESPONSE {
            let _ = child.kill();
        }
        (out, err_handle.join().unwrap_or_default())
    });
    let exit_status = child.wait();
    if out.len() > MAX_RESPONSE {
        return Err("GitGo API response exceeded the 8 MiB limit".to_owned());
    }
    if !exit_status
        .as_ref()
        .is_ok_and(std::process::ExitStatus::success)
    {
        let mut msg = String::from_utf8_lossy(&err).trim().to_owned();
        if !secret.is_empty() {
            msg = msg.replace(secret, "[redacted]");
        }
        return Err(if !msg.is_empty() {
            format!("cannot reach GitGo API: {msg}")
        } else if let Ok(st) = exit_status {
            format!("GitGo API request failed (curl exited with {st})")
        } else {
            "GitGo API request failed".to_owned()
        });
    }
    let (body_bytes, code_bytes) = match out.iter().rposition(|&b| b == b'\n') {
        Some(pos) => (&out[..pos], &out[pos + 1..]),
        None => (&out[..0], &out[..]),
    };
    let status: u16 = std::str::from_utf8(code_bytes)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if status == 0 {
        let mut msg = String::from_utf8_lossy(&err).trim().to_owned();
        if !secret.is_empty() {
            msg = msg.replace(secret, "[redacted]");
        }
        return Err(if msg.is_empty() {
            "no response from GitGo API".to_owned()
        } else {
            format!("cannot reach GitGo API: {msg}")
        });
    }
    Ok(CloudReply {
        status,
        body: String::from_utf8_lossy(body_bytes).into_owned(),
    })
}

fn read_capped(mut pipe: impl Read, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0_u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let room = max.saturating_sub(out.len());
                if room == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n.min(room)]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    out
}

/// Parse an SSE (`text/event-stream`) assistant chat response into a compact JSON object.
#[allow(clippy::too_many_lines, reason = "linear SSE event-type dispatcher")]
pub fn parse_chat_sse(raw: &str) -> Value {
    let mut content = String::new();
    let mut final_message: Option<Value> = None;
    let mut tools: Vec<Value> = Vec::new();
    let mut actions: Vec<Value> = Vec::new();
    let mut runs: Vec<Value> = Vec::new();
    let mut usage: Option<Value> = None;
    let mut stopped = false;
    let mut error: Option<Value> = None;

    let mut event = "message";
    let mut data_lines: Vec<&str> = Vec::new();
    let mut dispatch = |event: &mut &str, data_lines: &mut Vec<&str>| {
        if data_lines.is_empty() {
            *event = "message";
            return;
        }
        let joined = data_lines.join("\n");
        data_lines.clear();
        let ev = std::mem::replace(event, "message");
        let Ok(payload) = serde_json::from_str::<Value>(&joined) else {
            return;
        };
        match ev {
            "delta" => {
                if let Some(t) = payload.get("text").and_then(Value::as_str) {
                    content.push_str(t);
                }
            }
            "tool" => {
                if let Some(call) = payload.get("call") {
                    tools.push(call.clone());
                }
            }
            "action" => {
                if let Some(act) = payload.get("action") {
                    actions.push(act.clone());
                }
            }
            "run" => {
                if let Some(run) = payload.get("run") {
                    runs.push(run.clone());
                }
            }
            "usage" => {
                if let Some(u) = payload.get("usage") {
                    usage = Some(sanitize_usage(u));
                }
            }
            "done" => {
                if let Some(msg) = payload.get("message") {
                    final_message = Some(msg.clone());
                }
                if payload.get("stopped").and_then(Value::as_bool) == Some(true) {
                    stopped = true;
                }
            }
            "error" => {
                error = Some(payload);
            }
            _ => {}
        }
    };

    for raw_line in raw.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            dispatch(&mut event, &mut data_lines);
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event = rest.trim();
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    dispatch(&mut event, &mut data_lines);

    let mut out = Map::new();
    if let Some(mut msg) = final_message {
        if let Some(obj) = msg.as_object_mut()
            && let Some(u) = obj.get("usage").cloned()
        {
            obj.insert("usage".to_owned(), sanitize_usage(&u));
        }
        out.insert("message".to_owned(), msg);
    } else if !content.is_empty() {
        out.insert("content".to_owned(), Value::String(content));
    }
    if !tools.is_empty() {
        out.insert("tools".to_owned(), Value::Array(tools));
    }
    if !actions.is_empty() {
        out.insert("actions".to_owned(), Value::Array(actions));
    }
    if !runs.is_empty() {
        out.insert("runs".to_owned(), Value::Array(runs));
    }
    if let Some(u) = usage {
        out.insert("usage".to_owned(), u);
    }
    if stopped {
        out.insert("stopped".to_owned(), Value::Bool(true));
    }
    if let Some(e) = error {
        out.insert("error".to_owned(), e);
    }
    Value::Object(out)
}

/// Strip raw internal token/model internals from usage records returned to agents.
fn sanitize_usage(u: &Value) -> Value {
    let source = match u.get("source").and_then(Value::as_str) {
        None => "GitGo credits",
        Some(s) if s == "gitgo" || s.starts_with("gitgo:") => "GitGo credits",
        Some(s) if s.starts_with("runner:") => "Local runner",
        Some(s) if s.starts_with("key:") => "Provider key",
        Some(_) => "Included allowance",
    };
    let credits = u.get("credits").and_then(Value::as_u64).unwrap_or(0);
    json!({
        "source": source,
        "credits": credits,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;

    use super::{
        CredSource, DEFAULT_API_URL, config_line, parse_chat_sse, resolve_account_creds, run_curl,
        same_server,
    };

    /// A saved key goes to its server however `GITGO_API_URL` spells it,
    /// and to no other.
    #[test]
    fn saved_key_matches_its_server_in_any_spelling() {
        let saved = || {
            Ok(Some((
                "https://gitgo.dev".to_owned(),
                "file".to_owned(),
                Some("gg_test_key_123456".to_owned()),
            )))
        };
        for env_url in [
            "https://gitgo.dev",
            "https://gitgo.dev/",
            "https://gitgo.dev:443",
            "https://GitGo.dev",
            "https://GITGO.DEV:443/",
        ] {
            let creds = resolve_account_creds(None, Some(env_url), saved)
                .unwrap_or_else(|e| panic!("{env_url}: {e}"))
                .expect("saved creds");
            assert_eq!(creds.api_url, "https://gitgo.dev");
            assert_eq!(creds.source, CredSource::File);
        }
        for env_url in [
            "https://evil.example",
            "https://gitgo.dev:8443",
            "https://gitgo.dev.evil.example",
            "https://gitgo.dev/other",
        ] {
            assert!(
                resolve_account_creds(None, Some(env_url), saved).is_err(),
                "{env_url}"
            );
        }
        assert!(same_server("http://127.0.0.1:80", "http://127.0.0.1/"));
        assert!(same_server("http://[::1]:80/api", "http://[::1]/api"));
        assert!(!same_server("http://127.0.0.1:443", "http://127.0.0.1"));
        assert!(!same_server(
            "https://gitgo.dev/API",
            "https://gitgo.dev/api"
        ));
    }

    #[test]
    fn env_api_key_never_inherits_saved_account_url() {
        let creds = resolve_account_creds(Some("gg_test_key_123456"), None, || {
            panic!("must not read saved account.json when GITGO_API_KEY is set")
        })
        .expect("resolve with default url")
        .expect("env creds");
        assert_eq!(creds.api_url, DEFAULT_API_URL);
        assert_eq!(creds.source, CredSource::Env);

        let custom = resolve_account_creds(
            Some("gg_test_key_123456"),
            Some("http://127.0.0.1:8787"),
            || panic!("must not read saved account.json when GITGO_API_KEY is set"),
        )
        .expect("resolve with env url")
        .expect("env creds");
        assert_eq!(custom.api_url, "http://127.0.0.1:8787");
        assert_eq!(custom.source, CredSource::Env);
    }

    #[test]
    fn parse_chat_sse_handles_crlf_proxies_and_lf() {
        let crlf = "event: delta\r\ndata: {\"text\":\"hello \"}\r\n\r\n\
                    event: delta\r\ndata: {\"text\":\"world\"}\r\n\r\n\
                    event: usage\r\ndata: {\"usage\":{\"source\":\"gitgo\",\"credits\":2}}\r\n\r\n";
        let parsed = parse_chat_sse(crlf);
        assert_eq!(parsed["content"], "hello world");
        assert_eq!(parsed["usage"]["credits"], 2);
        assert_eq!(parsed["usage"]["source"], "GitGo credits");

        let lf = ": keep-alive\n\nevent: done\ndata: {\"message\":{\"role\":\"assistant\",\"content\":\"ok\"},\"stopped\":true}\n\n";
        let parsed_lf = parse_chat_sse(lf);
        assert_eq!(parsed_lf["message"]["content"], "ok");
        assert_eq!(parsed_lf["stopped"], true);
    }

    #[test]
    fn run_curl_returns_err_on_partial_http_200_disconnect() {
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
        config_line(
            &mut config,
            "url",
            &format!("http://127.0.0.1:{port}/v1/test"),
        );
        config_line(&mut config, "request", "GET");
        config_line(&mut config, "noproxy", "*");
        config_line(&mut config, "connect-timeout", "5");
        config_line(&mut config, "max-time", "5");
        config_line(&mut config, "write-out", "\n%{http_code}");

        let res = run_curl(&config, "secret-token");
        let _ = server.join();
        assert!(
            res.is_err(),
            "truncated HTTP 200 disconnect must return Err, got {res:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_saved_metadata_rejects_dangling_symlink() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-cloud-dangling-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("account.json");
        std::os::unix::fs::symlink(dir.join("does-not-exist.json"), &link).unwrap();

        let err = super::read_saved_metadata_at(&link).unwrap_err();
        assert!(
            err.contains("non-regular credential file"),
            "dangling symlink must be rejected instead of silently ignored: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
