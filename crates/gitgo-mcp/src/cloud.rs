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

use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher as _, Hasher as _};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{PoisonError, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Map, Value, json};

/// Default hosted GitGo API origin.
pub const DEFAULT_API_URL: &str = "https://gitgo.dev";

/// macOS login keychain service name for account credentials.
const KEYCHAIN_SERVICE: &str = "gitgo-account";
const KEYCHAIN_ACCOUNT: &str = "default";

/// Largest HTTP response body read from the server (8 MiB).
const MAX_RESPONSE: usize = 8 << 20;
/// Largest combined stdout read from one multi-request `curl` batch (32 MiB).
const MAX_BATCH_RESPONSE: usize = 32 << 20;
const MAX_STDERR: usize = 4096;
/// Maximum concurrent worker threads for parallel batch requests.
const MAX_BATCH_CONCURRENCY: usize = 6;
/// Maximum TTL for cached macOS Keychain credentials so out-of-band rotation or
/// revocation in Keychain takes effect promptly even when `account.json` is unchanged.
const KEYCHAIN_CREDS_TTL: Duration = Duration::from_secs(60);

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
    /// Key typed or piped into `gitgo auth login` before it is saved.
    Input,
    /// Key read from an agent's MCP client config (not this shell).
    AgentConfig,
}

impl CredSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Keychain => "keychain",
            Self::File => "file",
            Self::Input => "input",
            Self::AgentConfig => "agent_config",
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

/// One HTTP request inside a [`CloudClient::request_batch`] call.
#[derive(Debug, Clone)]
pub struct BatchRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub body: Option<&'a Value>,
    pub accept_sse: bool,
}

impl<'a> BatchRequest<'a> {
    /// Construct a read-only JSON `GET` request for `/v1/...`.
    pub const fn get(path: &'a str) -> Self {
        Self {
            method: "GET",
            path,
            body: None,
            accept_sse: false,
        }
    }
}

/// Abstraction over GitGo Cloud HTTP calls so MCP tests run offline without network I/O.
pub trait CloudClient: Sync {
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

    /// Perform multiple authenticated HTTP calls, preserving input order in the returned vector.
    fn request_batch(&self, reqs: &[BatchRequest<'_>]) -> Vec<Result<CloudReply, String>> {
        run_bounded_batch(reqs, |req| {
            self.request(req.method, req.path, req.body, req.accept_sse)
        })
    }
}

fn run_bounded_batch<F>(reqs: &[BatchRequest<'_>], call: F) -> Vec<Result<CloudReply, String>>
where
    F: Fn(&BatchRequest<'_>) -> Result<CloudReply, String> + Sync,
{
    match reqs {
        [] => Vec::new(),
        [single] => vec![call(single)],
        many => {
            let next_idx = AtomicUsize::new(0);
            let workers = many.len().min(MAX_BATCH_CONCURRENCY);
            let mut pairs: Vec<(usize, Result<CloudReply, String>)> = thread::scope(|s| {
                let handles: Vec<_> = (0..workers)
                    .map(|_| {
                        s.spawn(|| {
                            let mut local = Vec::new();
                            loop {
                                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                                let Some(req) = many.get(idx) else {
                                    break;
                                };
                                local.push((idx, call(req)));
                            }
                            local
                        })
                    })
                    .collect();
                let mut collected = Vec::with_capacity(many.len());
                for handle in handles {
                    if let Ok(part) = handle.join() {
                        collected.extend(part);
                    }
                }
                collected
            });
            pairs.sort_by_key(|(idx, _)| *idx);
            let mut out: Vec<Option<Result<CloudReply, String>>> =
                std::iter::repeat_with(|| None).take(many.len()).collect();
            for (idx, res) in pairs {
                if let Some(slot) = out.get_mut(idx) {
                    *slot = Some(res);
                }
            }
            out.into_iter()
                .map(|slot| slot.unwrap_or_else(|| Err("batch request worker failed".to_owned())))
                .collect()
        }
    }
}

/// On-disk fingerprint of `account.json` used to invalidate cached credentials immediately
/// whenever `gitgo auth login` / `gitgo auth logout` / `chmod` touches the file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CredsFileStamp {
    path: PathBuf,
    mtime: Option<SystemTime>,
    size: u64,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(unix)]
    uid: u32,
}

#[derive(Clone)]
struct CachedCreds {
    key: CredsCacheKey,
    creds: AccountCreds,
    cached_at: Instant,
}

impl CachedCreds {
    fn is_fresh(&self, now: Instant) -> bool {
        if self.creds.source == CredSource::Keychain {
            now.saturating_duration_since(self.cached_at) < KEYCHAIN_CREDS_TTL
        } else {
            true
        }
    }
}

/// Cache key for [`CurlCloudClient`]: env overrides + `account.json` stat fingerprint.
#[derive(Clone, PartialEq, Eq)]
struct CredsCacheKey {
    env_api_key: Option<String>,
    env_api_url: Option<String>,
    file: Option<CredsFileStamp>,
}

impl std::fmt::Debug for CredsCacheKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredsCacheKey")
            .field("env_api_key", &self.env_api_key.as_deref().map(mask_key))
            .field("env_api_url", &self.env_api_url)
            .field("file", &self.file)
            .finish()
    }
}

fn file_stamp_at(path: &Path) -> Option<CredsFileStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let (mode, ino, ctime, ctime_nsec, uid) = {
        use std::os::unix::fs::MetadataExt as _;
        (
            meta.mode(),
            meta.ino(),
            meta.ctime(),
            meta.ctime_nsec(),
            meta.uid(),
        )
    };
    Some(CredsFileStamp {
        path: path.to_path_buf(),
        mtime: meta.modified().ok(),
        size: meta.len(),
        #[cfg(unix)]
        mode,
        #[cfg(unix)]
        ino,
        #[cfg(unix)]
        ctime,
        #[cfg(unix)]
        ctime_nsec,
        #[cfg(unix)]
        uid,
    })
}

/// The variable `raw` names when it is only a plausible uppercase environment
/// variable reference standing in for the key: `$NAME`, `${NAME}`,
/// `${env:NAME}` or `%NAME%`, where `NAME` matches `[A-Z][A-Z0-9_]*` and either
/// contains `_` (e.g. `GITGO_API_KEY`) or is a known single-word variable name
/// (`APIKEY`, `TOKEN`, `SECRET`), excluding known credential prefixes (`AKIA`,
/// `ASIA`, `ABSK`, `ATATT`, `AK_`, `AS_`, `GG_`, `GRT_`, `SK_`, `GHP_`,
/// `GHO_`, `GSK_`, `GITHUB_PAT_`, `WHSEC_`, `SB_SECRET_`, ...).
///
/// The dashboard's MCP setup once copied `$GITGO_API_KEY` into JSON configs,
/// and a client that does not expand variables passes it on as written.
/// Anything else, a default (`${NAME:-…}`) included, is not a reference: it
/// is used as a key.
fn placeholder_var(raw: &str) -> Option<&str> {
    let k = raw.trim();
    let name = if let Some(inner) = k.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
        inner.strip_prefix("env:").unwrap_or(inner)
    } else if let Some(name) = k.strip_prefix('$') {
        name
    } else {
        k.strip_prefix('%').and_then(|r| r.strip_suffix('%'))?
    };
    let mut chars = name.chars();
    let first = chars.next()?;
    if !first.is_ascii_uppercase()
        || name.len() < 2
        || name.len() > 64
        || name.ends_with('_')
        || !chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    let plausible_var = name.contains('_') || matches!(name, "APIKEY" | "TOKEN" | "SECRET");
    if !plausible_var {
        return None;
    }
    // A key after a stray `$` is still a key (and must never be echoed).
    let keyish = [
        "AKIA",
        "ASIA",
        "ABSK",
        "ATATT",
        "AK_",
        "AS_",
        "GG_",
        "GRT_",
        "SK_",
        "RK_",
        "GHP_",
        "GHO_",
        "GHU_",
        "GHS_",
        "GHR_",
        "GSK_",
        "GITHUB_PAT_",
        "WHSEC_",
        "SB_SECRET_",
        "SBP_",
        "HF_",
        "NPM_",
        "CFUT_",
        "LIN_API_",
        "DCKR_PAT_",
        "DOP_V1_",
        "RZP_",
        "SHPAT_",
        "SHPCA_",
        "SHPPA_",
        "SHPSS_",
    ]
    .iter()
    .any(|p| name.starts_with(p));
    (!keyish).then_some(name)
}

/// Whether `raw` is a [variable reference](placeholder_var) standing in for
/// the key, not a key.
pub fn is_key_placeholder(raw: &str) -> bool {
    placeholder_var(raw).is_some()
}

/// `GITGO_API_KEY` from the environment, unless unset, blank or a
/// [placeholder](is_key_placeholder): then the saved login is used.
fn env_api_key() -> Option<String> {
    std::env::var("GITGO_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty() && !is_key_placeholder(s))
}

fn current_creds_cache_key() -> CredsCacheKey {
    let env_api_key = env_api_key();
    let env_api_url = std::env::var("GITGO_API_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let file = if env_api_key.is_some() {
        None
    } else {
        credentials_path().ok().and_then(|p| file_stamp_at(&p))
    };
    CredsCacheKey {
        env_api_key,
        env_api_url,
        file,
    }
}

/// Real `curl`-backed GitGo Cloud HTTP client.
pub struct CurlCloudClient {
    /// Optional explicit credentials override (used by `gitgo auth login` before saving).
    override_creds: Option<AccountCreds>,
    /// Cached resolved credentials keyed by env vars and `account.json` stat fingerprint
    /// so repeated requests avoid re-spawning macOS `/usr/bin/security`.
    cache: RwLock<Option<CachedCreds>>,
}

impl Default for CurlCloudClient {
    fn default() -> Self {
        Self::from_env()
    }
}

impl Clone for CurlCloudClient {
    fn clone(&self) -> Self {
        let cached = self
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Self {
            override_creds: self.override_creds.clone(),
            cache: RwLock::new(cached),
        }
    }
}

impl std::fmt::Debug for CurlCloudClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cached = self
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        f.debug_struct("CurlCloudClient")
            .field("override_creds", &self.override_creds)
            .field("cached", &cached)
            .finish()
    }
}

impl CurlCloudClient {
    pub const fn from_env() -> Self {
        Self {
            override_creds: None,
            cache: RwLock::new(None),
        }
    }

    pub const fn with_creds(creds: AccountCreds) -> Self {
        Self {
            override_creds: Some(creds),
            cache: RwLock::new(None),
        }
    }

    fn invalidate_cache(&self) {
        let mut guard = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        *guard = None;
    }

    fn resolve_cached<F>(
        &self,
        key: CredsCacheKey,
        load_fn: F,
    ) -> Result<Option<AccountCreds>, String>
    where
        F: FnOnce() -> Result<Option<AccountCreds>, String>,
    {
        let now = Instant::now();
        if let Some(entry) = self
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            && entry.key == key
            && entry.is_fresh(now)
        {
            return Ok(Some(entry.creds.clone()));
        }
        let mut guard = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if let Some(entry) = guard.as_ref()
            && entry.key == key
            && entry.is_fresh(now)
        {
            return Ok(Some(entry.creds.clone()));
        }
        let loaded = match load_fn() {
            Ok(loaded) => loaded,
            Err(err) => {
                *guard = None;
                return Err(err);
            }
        };
        if let Some(creds) = loaded {
            *guard = Some(CachedCreds {
                key,
                creds: creds.clone(),
                cached_at: Instant::now(),
            });
            Ok(Some(creds))
        } else {
            *guard = None;
            Ok(None)
        }
    }

    fn resolve_optional(&self) -> Result<Option<AccountCreds>, String> {
        if let Some(c) = &self.override_creds {
            return Ok(Some(c.clone()));
        }
        self.resolve_cached(current_creds_cache_key(), load_account_creds)
    }

    fn resolve(&self) -> Result<AccountCreds, String> {
        self.resolve_optional()?.ok_or_else(not_connected)
    }

    fn request_with_validated(
        base: &str,
        api_key: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
        accept_sse: bool,
    ) -> Result<CloudReply, String> {
        validate_api_path(path)?;
        let url = format!("{base}{path}");
        let mut config = String::new();
        write_curl_stanza(
            &mut config,
            &url,
            method,
            api_key,
            body,
            accept_sse,
            "\n%{http_code}",
        );
        run_curl(&config, api_key)
    }
}

impl CloudClient for CurlCloudClient {
    fn auth_info(&self) -> Result<Option<(String, String, CredSource)>, String> {
        Ok(self
            .resolve_optional()?
            .map(|c| (c.api_url, mask_key(&c.api_key), c.source)))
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
        let reply = Self::request_with_validated(&base, &api_key, method, path, body, accept_sse);
        if matches!(&reply, Ok(r) if r.status == 401) {
            self.invalidate_cache();
        }
        reply
    }

    fn request_batch(&self, reqs: &[BatchRequest<'_>]) -> Vec<Result<CloudReply, String>> {
        match reqs {
            [] => return Vec::new(),
            [single] => {
                return vec![self.request(
                    single.method,
                    single.path,
                    single.body,
                    single.accept_sse,
                )];
            }
            _ => {}
        }
        let creds = match self.resolve() {
            Ok(c) => c,
            Err(err) => return vec![Err(err); reqs.len()],
        };
        let base = match validate_api_url(&creds.api_url) {
            Ok(b) => b,
            Err(err) => return vec![Err(err); reqs.len()],
        };
        let api_key = match validate_api_key(&creds.api_key) {
            Ok(k) => k,
            Err(err) => return vec![Err(err); reqs.len()],
        };

        let all_non_sse_gets = reqs
            .iter()
            .all(|r| !r.accept_sse && r.method.eq_ignore_ascii_case("GET") && r.body.is_none());
        if !all_non_sse_gets {
            let replies = run_bounded_batch(reqs, |req| {
                Self::request_with_validated(
                    &base,
                    &api_key,
                    req.method,
                    req.path,
                    req.body,
                    req.accept_sse,
                )
            });
            if replies
                .iter()
                .any(|r| matches!(r, Ok(ok) if ok.status == 401))
            {
                self.invalidate_cache();
            }
            return replies;
        }

        let mut results: Vec<Option<Result<CloudReply, String>>> =
            std::iter::repeat_with(|| None).take(reqs.len()).collect();
        let mut valid: Vec<(usize, &BatchRequest<'_>)> = Vec::with_capacity(reqs.len());
        for (idx, req) in reqs.iter().enumerate() {
            match validate_api_path(req.path) {
                Ok(()) => valid.push((idx, req)),
                Err(err) => results[idx] = Some(Err(err)),
            }
        }
        match valid.as_slice() {
            [] => {}
            [(idx, req)] => {
                results[*idx] = Some(Self::request_with_validated(
                    &base,
                    &api_key,
                    req.method,
                    req.path,
                    req.body,
                    req.accept_sse,
                ));
            }
            many => {
                let sentinel = batch_sentinel();
                let write_out = format!("\n{sentinel}%{{http_code}}:%{{exitcode}}\n");
                let mut config = String::new();
                for (pos, (_, req)) in many.iter().enumerate() {
                    if pos > 0 {
                        config.push_str("next\n");
                    }
                    let url = format!("{base}{}", req.path);
                    write_curl_stanza(
                        &mut config,
                        &url,
                        req.method,
                        &api_key,
                        None,
                        false,
                        &write_out,
                    );
                }
                let batch_replies = run_curl_batch(&config, many.len(), &sentinel, &api_key);
                for ((orig_idx, _), reply) in many.iter().zip(batch_replies) {
                    results[*orig_idx] = Some(reply);
                }
            }
        }
        let out: Vec<Result<CloudReply, String>> = results
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Err("missing batch response".to_owned())))
            .collect();
        if out.iter().any(|r| matches!(r, Ok(ok) if ok.status == 401)) {
            self.invalidate_cache();
        }
        out
    }
}

fn validate_api_path(path: &str) -> Result<(), String> {
    if !path.starts_with("/v1/")
        || path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '#' | '\\'))
    {
        return Err("refused to call an invalid or non-/v1/ API path".to_owned());
    }
    let path_only = path.split('?').next().unwrap_or(path);
    if path_only.split('/').any(|seg| seg == "..") {
        return Err("refused to call a path containing traversal segments".to_owned());
    }
    Ok(())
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
pub fn same_server(a: &str, b: &str) -> bool {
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
/// Relative `XDG_CONFIG_HOME`, `HOME`, and `APPDATA` values are ignored.
pub fn credentials_path() -> Result<PathBuf, String> {
    credentials_path_from(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
        std::env::var_os("APPDATA").as_deref(),
    )
}

fn credentials_path_from(
    xdg: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
    appdata: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, String> {
    if let Some(xdg) = xdg
        && !xdg.is_empty()
        && Path::new(xdg).is_absolute()
    {
        return Ok(PathBuf::from(xdg).join("gitgo").join("account.json"));
    }
    if let Some(home) = home
        && !home.is_empty()
        && Path::new(home).is_absolute()
    {
        return Ok(PathBuf::from(home)
            .join(".config")
            .join("gitgo")
            .join("account.json"));
    }
    if let Some(appdata) = appdata
        && !appdata.is_empty()
        && Path::new(appdata).is_absolute()
    {
        return Ok(PathBuf::from(appdata).join("gitgo").join("account.json"));
    }
    Err("cannot determine config directory (HOME / XDG_CONFIG_HOME not set)".to_owned())
}

type SavedCredsMeta = Option<(String, String, Option<String>)>;

/// What to do when a raw `GITGO_API_KEY` value is still a
/// [placeholder](is_key_placeholder), or `None` when it is not one. Echoes
/// only `GITGO_*` variable names, never arbitrary values.
pub fn placeholder_key_note_for(raw: &str) -> Option<String> {
    let name = placeholder_var(raw)?;
    let var_desc = if name == "GITGO_API_KEY" || name.starts_with("GITGO_") {
        format!("the variable {name}")
    } else {
        "an unexpanded environment variable".to_owned()
    };
    Some(format!(
        "GITGO_API_KEY refers to {var_desc}, which your MCP client did not replace. \
         Put the key itself in its MCP config, or run `gitgo auth login`."
    ))
}

/// What to do when `GITGO_API_KEY` is still a [placeholder](is_key_placeholder),
/// or `None` when it is not one. Echoes only `GITGO_*` variable names, never
/// arbitrary values.
pub fn placeholder_key_note() -> Option<String> {
    let raw = std::env::var("GITGO_API_KEY").ok()?;
    placeholder_key_note_for(&raw)
}

/// Why no account is connected, in words.
fn not_connected() -> String {
    match placeholder_key_note() {
        Some(note) => format!("GitGo account is not connected: {note}"),
        None => "GitGo account is not connected. Set GITGO_API_KEY (or run `gitgo auth login`), \
                 or click \"Add Claude/Codex/Cursor\" in the top-right of the GitGo dashboard to \
                 generate an MCP API key."
            .to_owned(),
    }
}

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
    // A placeholder is no key: the saved login (if any) answers instead.
    if let Some(env_key) = env_key.filter(|k| !k.trim().is_empty() && !is_key_placeholder(k)) {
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

/// Platform `O_NONBLOCK | O_NOFOLLOW` flags for reading credential files
/// without following symlinks or blocking on FIFOs (`unsafe_code = "forbid"`).
#[cfg(unix)]
const fn open_nofollow_nonblock_flags() -> i32 {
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
        0x0800 | 0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080 | 0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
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
        0x0800 | 0x20000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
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

/// Returns the validated API origin of the saved login at `path`
/// (`account.json`), applying the same symlink, permission, and credential
/// checks as [`load_account_creds`].
pub fn saved_login_url_at(path: &Path) -> Option<String> {
    let (saved_url, saved_storage, saved_key) = read_saved_metadata_at(path).ok()??;
    let api_url = validate_api_url(&saved_url).ok()?;
    if saved_storage == "keychain" && cfg!(target_os = "macos") {
        return Some(api_url);
    }
    let raw_key = saved_key?;
    let _ = validate_api_key(&raw_key).ok()?;
    Some(api_url)
}

/// Read `(api_url, storage, optional_api_key)` from `~/.config/gitgo/account.json`.
fn read_saved_metadata() -> Result<Option<(String, String, Option<String>)>, String> {
    let path = credentials_path()?;
    read_saved_metadata_at(&path)
}

const MAX_CREDS_FILE_BYTES: u64 = 64 * 1024;

#[cfg(unix)]
fn is_symlink_open_error(err: &io::Error) -> bool {
    #[cfg(target_os = "freebsd")]
    const SYMLINK_ERRNOS: &[i32] = &[62, 31]; // ELOOP, EMLINK
    #[cfg(target_os = "netbsd")]
    const SYMLINK_ERRNOS: &[i32] = &[62, 79]; // ELOOP, EFTYPE
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    const SYMLINK_ERRNOS: &[i32] = &[62]; // ELOOP
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    const SYMLINK_ERRNOS: &[i32] = &[90]; // ELOOP
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    const SYMLINK_ERRNOS: &[i32] = &[62]; // ELOOP
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
        ))
    ))]
    const SYMLINK_ERRNOS: &[i32] = &[40]; // ELOOP
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    const SYMLINK_ERRNOS: &[i32] = &[90]; // ELOOP
    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    const SYMLINK_ERRNOS: &[i32] = &[];
    err.raw_os_error()
        .is_some_and(|code| SYMLINK_ERRNOS.contains(&code))
}

#[cfg(not(unix))]
fn is_symlink_open_error(_err: &io::Error) -> bool {
    false
}

fn read_saved_metadata_at(path: &Path) -> Result<Option<(String, String, Option<String>)>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = open_nofollow_nonblock_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            if is_symlink_open_error(&e)
                || fs::symlink_metadata(path)
                    .is_ok_and(|m| m.file_type().is_symlink() || !m.is_file())
            {
                return Err(format!(
                    "refusing to read non-regular credential file {}",
                    path.display()
                ));
            }
            return Err(format!("cannot read {}: {e}", path.display()));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "refusing to read non-regular credential file {}",
            path.display()
        ));
    }
    check_open_file_permissions(path, &meta)?;
    let mut bytes = Vec::new();
    file.take(MAX_CREDS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CREDS_FILE_BYTES {
        return Err(format!(
            "credential file {} exceeds {} bytes",
            path.display(),
            MAX_CREDS_FILE_BYTES
        ));
    }
    let parsed: Value = serde_json::from_slice(&bytes)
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
fn check_open_file_permissions(path: &Path, meta: &fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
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
fn check_open_file_permissions(_path: &Path, _meta: &fs::Metadata) -> Result<(), String> {
    Ok(())
}

/// Where saved GitGo account credentials should be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CredStorage {
    /// Use the macOS login keychain on local interactive macOS sessions, and
    /// automatically use mode-`0600` `~/.config/gitgo/account.json` on Linux,
    /// Windows, CI, SSH, containers, or when keychain access is unavailable.
    #[default]
    Auto,
    /// Require the macOS login keychain (errors if unavailable or locked).
    Keychain,
    /// Always store in mode-`0600` `~/.config/gitgo/account.json` (best for
    /// headless servers, SSH, tmux, Docker, and devcontainers).
    File,
}

/// Returns true when the current process is running in a headless, remote SSH,
/// container, or CI environment where interactive GUI prompts (browser launch
/// or macOS Keychain unlock dialogs) are unavailable or unreliable.
#[must_use]
pub fn is_headless_env() -> bool {
    is_headless_from_env(|key| std::env::var(key).ok())
}

fn is_truthy_env(v: &str) -> bool {
    let trimmed = v.trim();
    if trimmed.is_empty() {
        return false;
    }
    !matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn is_headless_from_env(get: impl Fn(&str) -> Option<String>) -> bool {
    if let Some(flag) = get("GITGO_HEADLESS") {
        let lower = flag.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "1" | "true" | "yes") {
            return true;
        }
        if matches!(lower.as_str(), "0" | "false" | "no") {
            return false;
        }
    }
    let non_empty = |k: &str| get(k).is_some_and(|v| !v.trim().is_empty());
    let truthy = |k: &str| get(k).is_some_and(|v| is_truthy_env(&v));
    if non_empty("SSH_CONNECTION")
        || non_empty("SSH_TTY")
        || non_empty("SSH_CLIENT")
        || truthy("CI")
        || truthy("GITHUB_ACTIONS")
        || truthy("GITLAB_CI")
        || truthy("BUILDKITE")
        || truthy("CIRCLECI")
        || non_empty("JENKINS_URL")
        || truthy("CODESPACES")
        || truthy("REMOTE_CONTAINERS")
        || truthy("DEVCONTAINER")
    {
        return true;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if !non_empty("DISPLAY") && !non_empty("WAYLAND_DISPLAY") {
            return true;
        }
    }
    false
}

/// Save GitGo account credentials (macOS login keychain + metadata file, or mode-0600 file).
pub fn save_account_creds(api_url: &str, api_key: &str) -> Result<String, String> {
    save_account_creds_with_storage(api_url, api_key, CredStorage::Auto)
}

/// Save GitGo account credentials using the requested [`CredStorage`] backend.
pub fn save_account_creds_with_storage(
    api_url: &str,
    api_key: &str,
    storage: CredStorage,
) -> Result<String, String> {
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

    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write through symlink {}",
            path.display()
        ));
    }

    let (payload, where_saved, saved_to_file) = match storage {
        CredStorage::File => (
            json!({
                "api_url": api_url,
                "storage": "file",
                "api_key": api_key,
            }),
            format!("{} (mode 0600)", path.display()),
            true,
        ),
        CredStorage::Keychain => {
            if !cfg!(target_os = "macos") {
                return Err(
                    "keychain storage is only supported on macOS; use `--storage file` or `--storage auto`"
                        .to_owned(),
                );
            }
            keychain_store(&api_key)?;
            (
                json!({
                    "api_url": api_url,
                    "storage": "keychain",
                }),
                format!("the macOS keychain (metadata in {})", path.display()),
                false,
            )
        }
        CredStorage::Auto => {
            if cfg!(target_os = "macos") && !is_headless_env() && keychain_store(&api_key).is_ok() {
                (
                    json!({
                        "api_url": api_url,
                        "storage": "keychain",
                    }),
                    format!("the macOS keychain (metadata in {})", path.display()),
                    false,
                )
            } else {
                (
                    json!({
                        "api_url": api_url,
                        "storage": "file",
                        "api_key": api_key,
                    }),
                    format!("{} (mode 0600)", path.display()),
                    true,
                )
            }
        }
    };

    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("cannot encode credentials: {e}"))?;
    write_private_file(&path, &bytes)?;
    // When switching to file storage on an interactive Mac, remove any stale
    // keychain entry best-effort so rotated credentials do not linger.
    if saved_to_file && cfg!(target_os = "macos") && !is_headless_env() {
        let _ = keychain_delete(Duration::from_secs(2));
    }
    Ok(where_saved)
}

/// Remove saved GitGo account credentials from disk and macOS keychain.
pub fn delete_account_creds() -> Result<bool, String> {
    let mut removed = false;
    if cfg!(target_os = "macos") && keychain_delete(Duration::from_secs(4)) {
        removed = true;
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

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Formats one `security -i` stdin command storing `token` via `-X <hex>`, so
/// tokens containing `#`, quotes, backslashes, or a leading `-` are parsed
/// unambiguously without ever appearing in argv.
fn keychain_store_line(token: &str) -> String {
    let hex = encode_hex(token.as_bytes());
    format!("add-generic-password -U -s {KEYCHAIN_SERVICE} -a {KEYCHAIN_ACCOUNT} -X {hex}\n")
}

/// Store the API key in macOS login keychain via `security -i` stdin (never argv).
fn keychain_store(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("API key cannot be empty".to_owned());
    }
    let mut child = Command::new(SECURITY_BIN)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run `security`: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let line = keychain_store_line(token);
        let _ = stdin.write_all(line.as_bytes());
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timed out storing API key in macOS keychain".to_owned());
            }
        }
    };
    if !status.success() {
        return Err("could not store API key in macOS keychain".to_owned());
    }
    match keychain_load() {
        Ok(loaded) if loaded == token => Ok(()),
        _ => Err("could not verify API key in macOS keychain".to_owned()),
    }
}

fn run_security_with_timeout(
    args: &[&str],
    timeout: Duration,
    capture_stdout: bool,
) -> Result<(bool, Vec<u8>), String> {
    let mut cmd = Command::new(SECURITY_BIN);
    cmd.args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot run `security`: {e}"))?;
    let stdout_handle = child.stdout.take().map(|pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.take(MAX_CREDS_FILE_BYTES + 1).read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timed out accessing macOS keychain".to_owned());
            }
        }
    };
    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok((status.success(), stdout))
}

fn keychain_delete(timeout: Duration) -> bool {
    run_security_with_timeout(
        &[
            "delete-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
        ],
        timeout,
        false,
    )
    .is_ok_and(|(ok, _)| ok)
}

fn keychain_load() -> Result<String, String> {
    let (ok, stdout) = run_security_with_timeout(
        &[
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
        ],
        Duration::from_secs(4),
        true,
    )
    .map_err(|e| {
        if is_headless_env() {
            format!(
                "{e} (often locked in SSH/headless sessions); unlock with `security unlock-keychain`, set GITGO_API_KEY, or run `gitgo auth login --storage file`"
            )
        } else {
            e
        }
    })?;
    if !ok {
        if is_headless_env() {
            return Err(
                "cannot read GitGo API key from macOS keychain (often locked in SSH/headless sessions); unlock with `security unlock-keychain`, set GITGO_API_KEY, or run `gitgo auth login --storage file`"
                    .to_owned(),
            );
        }
        return Err(
            "no GitGo account API key found in macOS keychain; run `gitgo auth login`".to_owned(),
        );
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_owned())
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

/// Write one complete `curl --config -` request stanza (safe to repeat after `next`).
fn write_curl_stanza(
    config: &mut String,
    url: &str,
    method: &str,
    api_key: &str,
    body: Option<&Value>,
    accept_sse: bool,
    write_out: &str,
) {
    let timeout = if accept_sse {
        STREAM_HTTP_TIMEOUT_SECS
    } else {
        DEFAULT_HTTP_TIMEOUT_SECS
    };
    // Re-declare per-URL safety options on every stanza because `curl`'s `next`
    // resets per-URL options back to defaults.
    let allowed_proto = if url.starts_with("https://") {
        "=https"
    } else {
        "=https,http"
    };
    config_line(config, "proto", allowed_proto);
    config_line(config, "proto-redir", "=https");
    config_line(config, "max-redirs", "0");
    config.push_str("globoff\n");
    config_line(config, "url", url);
    config_line(config, "request", method);
    config_line(config, "connect-timeout", "10");
    config_line(config, "max-time", &timeout.to_string());
    // Request compressed responses for non-SSE JSON calls; keep SSE uncompressed so streaming never buffers.
    if !accept_sse {
        config.push_str("compressed\n");
    }
    config_line(
        config,
        "header",
        if accept_sse {
            "Accept: text/event-stream"
        } else {
            "Accept: application/json"
        },
    );
    config_line(
        config,
        "header",
        &format!("User-Agent: gitgo-mcp/{}", env!("CARGO_PKG_VERSION")),
    );
    config_line(
        config,
        "header",
        &format!("Authorization: Bearer {api_key}"),
    );
    if let Some(payload) = body {
        config_line(config, "header", "Content-Type: application/json");
        config_line(config, "data-binary", &payload.to_string());
    }
    config_line(config, "write-out", write_out);
}

fn batch_sentinel() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let h1 = RandomState::new().build_hasher().finish();
    let h2 = RandomState::new().build_hasher().finish();
    format!("__GITGO_BATCH_{h1:016x}_{h2:016x}_{seq:x}__")
}

struct CurlRawOutput {
    stdout: Vec<u8>,
    stderr: String,
    exit_status: io::Result<std::process::ExitStatus>,
}

fn exec_curl(config: &str, max_response: usize, secret: &str) -> Result<CurlRawOutput, String> {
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
            .map(|pipe| read_capped(pipe, max_response.saturating_add(1)))
            .unwrap_or_default();
        if out.len() > max_response {
            let _ = child.kill();
        }
        (out, err_handle.join().unwrap_or_default())
    });
    let exit_status = child.wait();
    if out.len() > max_response {
        return Err(format!(
            "GitGo API response exceeded the {} MiB limit",
            max_response >> 20
        ));
    }
    let mut redacted_err = String::from_utf8_lossy(&err).trim().to_owned();
    if !secret.is_empty() {
        redacted_err = redacted_err.replace(secret, "[redacted]");
    }
    Ok(CurlRawOutput {
        stdout: out,
        stderr: redacted_err,
        exit_status,
    })
}

fn run_curl(config: &str, secret: &str) -> Result<CloudReply, String> {
    let raw = exec_curl(config, MAX_RESPONSE, secret)?;
    if !raw
        .exit_status
        .as_ref()
        .is_ok_and(std::process::ExitStatus::success)
    {
        return Err(if !raw.stderr.is_empty() {
            format!("cannot reach GitGo API: {}", raw.stderr)
        } else if let Ok(st) = raw.exit_status {
            format!("GitGo API request failed (curl exited with {st})")
        } else {
            "GitGo API request failed".to_owned()
        });
    }
    let (body_bytes, code_bytes) = match raw.stdout.iter().rposition(|&b| b == b'\n') {
        Some(pos) => (&raw.stdout[..pos], &raw.stdout[pos + 1..]),
        None => (&raw.stdout[..0], &raw.stdout[..]),
    };
    let status: u16 = std::str::from_utf8(code_bytes)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if status == 0 {
        return Err(if raw.stderr.is_empty() {
            "no response from GitGo API".to_owned()
        } else {
            format!("cannot reach GitGo API: {}", raw.stderr)
        });
    }
    Ok(CloudReply {
        status,
        body: String::from_utf8_lossy(body_bytes).into_owned(),
    })
}

fn run_curl_batch(
    config: &str,
    expected: usize,
    sentinel: &str,
    secret: &str,
) -> Vec<Result<CloudReply, String>> {
    let cap = MAX_RESPONSE
        .saturating_mul(expected.max(1))
        .min(MAX_BATCH_RESPONSE);
    let raw = match exec_curl(config, cap, secret) {
        Ok(r) => r,
        Err(err) => return vec![Err(err); expected],
    };
    let exit_ok = raw
        .exit_status
        .as_ref()
        .is_ok_and(std::process::ExitStatus::success);
    match parse_batch_output(&raw.stdout, expected, sentinel, &raw.stderr) {
        Ok(replies) => {
            // Fail closed on older `curl` versions without `%{exitcode}` if the process
            // exited non-zero yet no per-request status recorded an error.
            if !exit_ok && replies.iter().all(Result::is_ok) {
                let msg = if !raw.stderr.is_empty() {
                    format!("cannot reach GitGo API: {}", raw.stderr)
                } else if let Ok(st) = raw.exit_status {
                    format!("GitGo API request failed (curl exited with {st})")
                } else {
                    "GitGo API request failed".to_owned()
                };
                return vec![Err(msg); expected];
            }
            replies
        }
        Err(parse_err) => {
            let msg = if !raw.stderr.is_empty() {
                format!("cannot reach GitGo API: {}", raw.stderr)
            } else if !exit_ok {
                if let Ok(st) = raw.exit_status {
                    format!("GitGo API request failed (curl exited with {st})")
                } else {
                    "GitGo API request failed".to_owned()
                }
            } else {
                parse_err
            };
            vec![Err(msg); expected]
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut offset = 0;
    while offset + needle.len() <= haystack.len() {
        let rel = haystack[offset..haystack.len() - rest.len()]
            .iter()
            .position(|&b| b == first)?;
        let pos = offset + rel;
        if haystack[pos + 1..].starts_with(rest) {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

/// Split stdout from a multi-request `curl --config -` (`next`) invocation where each request
/// emits `write-out = "\n<sentinel>%{http_code}:%{exitcode}\n"` (or `"\n<sentinel>%{http_code}\n"`).
fn parse_batch_output(
    out: &[u8],
    expected: usize,
    sentinel: &str,
    err_detail: &str,
) -> Result<Vec<Result<CloudReply, String>>, String> {
    if sentinel.is_empty() {
        return Err("batch sentinel must not be empty".to_owned());
    }
    if expected == 0 {
        return if out.is_empty() {
            Ok(Vec::new())
        } else {
            Err("unexpected output for empty batch".to_owned())
        };
    }
    let needle = format!("\n{sentinel}");
    let needle_bytes = needle.as_bytes();
    let mut rest = out;
    let mut replies = Vec::with_capacity(expected);

    for idx in 0..expected {
        let Some(pos) = find_subslice(rest, needle_bytes) else {
            return Err(format!(
                "incomplete batch response (got {idx} of {expected} responses)"
            ));
        };
        let body_bytes = &rest[..pos];
        let after_sentinel = &rest[pos + needle_bytes.len()..];
        let (meta_bytes, next_rest) = match after_sentinel.iter().position(|&b| b == b'\n') {
            Some(nl) => (&after_sentinel[..nl], &after_sentinel[nl + 1..]),
            None => (after_sentinel, &after_sentinel[after_sentinel.len()..]),
        };
        rest = next_rest;

        let meta = std::str::from_utf8(meta_bytes).unwrap_or("").trim();
        let (code_str, exit_str) = match meta.split_once(':') {
            Some((c, e)) => (c.trim(), Some(e.trim())),
            None => (meta, None),
        };
        let status: u16 = code_str.parse().unwrap_or(0);
        let curl_exit: u32 = match exit_str {
            Some("") | None => 0,
            Some(s) => s.parse().unwrap_or(1),
        };

        if curl_exit != 0 {
            let msg = if err_detail.is_empty() {
                format!("GitGo API request failed (curl exited with code {curl_exit})")
            } else {
                format!("cannot reach GitGo API: {err_detail}")
            };
            replies.push(Err(msg));
        } else if status == 0 {
            let msg = if err_detail.is_empty() {
                "no response from GitGo API".to_owned()
            } else {
                format!("cannot reach GitGo API: {err_detail}")
            };
            replies.push(Err(msg));
        } else {
            replies.push(Ok(CloudReply {
                status,
                body: String::from_utf8_lossy(body_bytes).into_owned(),
            }));
        }
    }

    if !rest.is_empty() {
        return Err("unexpected trailing data after batch response".to_owned());
    }
    Ok(replies)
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
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{
        AccountCreds, BatchRequest, CloudClient as _, CloudReply, CredSource, CredsCacheKey,
        CredsFileStamp, CurlCloudClient, DEFAULT_API_URL, batch_sentinel, config_line,
        file_stamp_at, is_key_placeholder, parse_batch_output, parse_chat_sse, placeholder_var,
        resolve_account_creds, run_curl, same_server, write_curl_stanza,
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

    /// A JSON config copied from the dashboard holds `$GITGO_API_KEY`; a
    /// client that does not expand it passes it on as written. That is no
    /// key: the saved login answers, and without one nothing is connected.
    #[test]
    fn an_unexpanded_key_placeholder_falls_back_to_the_saved_login() {
        // A dummy saved login (no entropy, so the release's secret scan leaves it alone).
        const SAVED: &str = "ak_000000000000";
        for raw in [
            "$GITGO_API_KEY",
            " ${GITGO_API_KEY} ",
            "${env:GITGO_API_KEY}",
            "%GITGO_API_KEY%",
        ] {
            // The hint names this variable, never the value itself.
            assert_eq!(placeholder_var(raw), Some("GITGO_API_KEY"), "{raw}");
            let saved = resolve_account_creds(Some(raw), None, || {
                Ok(Some((
                    "https://gitgo.dev".to_owned(),
                    "file".to_owned(),
                    Some(SAVED.to_owned()),
                )))
            })
            .expect("resolve")
            .expect("saved creds");
            assert_eq!(saved.api_key, SAVED, "{raw}");
            assert_ne!(saved.source, CredSource::Env, "{raw}");
            let none = resolve_account_creds(Some(raw), None, || Ok(None)).expect("resolve");
            assert!(none.is_none(), "{raw}");
        }
        // Not a bare reference: used as written (and never echoed as one).
        for key in [
            "ak_live_123456",
            "gg_test_key_123456",
            "%",
            "50%",
            "$",
            "${GITGO_API_KEY:-ak_live_000}",
            "$GITGO_API_KEY ak_live_000",
            "${1X}",
            "$ak_live_000-000",
            "$ak_live000",
            "${env:GG_live000}",
            // A runner token too.
            "$grt_000000000000",
            "${GRT_live000}",
            // Session tokens and provider secrets must never be treated as variable placeholders.
            "$as_live_000000",
            "${AS_session000}",
            "$sk_live_000000",
            "${env:ghp_000000}",
            "%gho_000000%",
            "$gsk_000000",
            "$MySecretToken12345",
            "$SUPERSECRETVALUE12345",
            "$AK_LIVE_000000",
        ] {
            assert!(!is_key_placeholder(key), "{key}");
        }
        for synthetic_secret in [
            format!("${}{}", "github_pat_", "11AAAAAA00000000000000"),
            format!("${}{}", "AKIA", "Q3EGUKZP7RT2NV4X"),
            format!("${}{}", "ASIA", "Q3EGUKZP7RT2NV4X"),
            format!("${}{}", "whsec_", "000000000000000000"),
            format!("${}{}", "sb_secret_", "0000000000000000000000"),
        ] {
            assert!(!is_key_placeholder(&synthetic_secret), "{synthetic_secret}");
        }
    }

    #[test]
    fn placeholder_note_redacts_non_gitgo_vars_and_credentials_path_requires_absolute_dirs() {
        use std::ffi::OsStr;

        let gitgo_note = super::placeholder_key_note_for("$GITGO_API_KEY").expect("gitgo note");
        assert!(
            gitgo_note.contains("the variable GITGO_API_KEY"),
            "{gitgo_note}"
        );
        let other_note =
            super::placeholder_key_note_for("$OTHER_SECRET_VAR").expect("generic note");
        assert!(
            other_note.contains("an unexpanded environment variable")
                && !other_note.contains("OTHER_SECRET_VAR"),
            "{other_note}"
        );
        assert!(super::placeholder_key_note_for("$MySecretToken12345").is_none());

        let fallback = super::credentials_path_from(
            Some(OsStr::new("relative/xdg")),
            Some(OsStr::new("/home/alice")),
            None,
        )
        .expect("fallback to absolute HOME");
        assert_eq!(
            fallback,
            PathBuf::from("/home/alice/.config/gitgo/account.json")
        );
        assert!(
            super::credentials_path_from(
                Some(OsStr::new("relative/xdg")),
                Some(OsStr::new("relative/home")),
                None,
            )
            .is_err()
        );
        let xdg_abs = super::credentials_path_from(
            Some(OsStr::new("/etc/xdg")),
            Some(OsStr::new("/home/alice")),
            None,
        )
        .expect("absolute XDG");
        assert_eq!(xdg_abs, PathBuf::from("/etc/xdg/gitgo/account.json"));
    }

    #[test]
    fn keychain_store_line_uses_hex_encoding_for_special_tokens() {
        let line = super::keychain_store_line("-tok#with'\"\\chars");
        assert_eq!(
            line,
            "add-generic-password -U -s gitgo-account -a default -X 2d746f6b237769746827225c6368617273\n"
        );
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
        use std::os::unix::fs::PermissionsExt as _;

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

        // Live symlink to a valid 0600 file must also be rejected via O_NOFOLLOW.
        let real = dir.join("real-account.json");
        std::fs::write(
            &real,
            r#"{"api_url":"https://gitgo.dev","storage":"file","api_key":"ak_000000000000"}"#,
        )
        .unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let live_link = dir.join("live-link.json");
        std::os::unix::fs::symlink(&real, &live_link).unwrap();
        let live_err = super::read_saved_metadata_at(&live_link).unwrap_err();
        assert!(
            live_err.contains("non-regular credential file"),
            "live symlink must be rejected via O_NOFOLLOW: {live_err}"
        );
        assert_eq!(super::saved_login_url_at(&live_link), None);
        assert_eq!(
            super::saved_login_url_at(&real).as_deref(),
            Some("https://gitgo.dev")
        );

        // World-readable 0644 file and keyless file must return None from saved_login_url_at.
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(super::saved_login_url_at(&real), None);
        let keyless = dir.join("keyless.json");
        std::fs::write(
            &keyless,
            r#"{"api_url":"https://gitgo.dev","storage":"file"}"#,
        )
        .unwrap();
        std::fs::set_permissions(&keyless, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(super::saved_login_url_at(&keyless), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn creds_cache_hits_and_invalidates_on_env_file_or_logout() {
        let client = CurlCloudClient::from_env();
        let loads = AtomicUsize::new(0);
        let mk_creds = |key: &str| AccountCreds {
            api_url: "https://gitgo.dev".to_owned(),
            api_key: key.to_owned(),
            source: CredSource::Keychain,
        };
        let stamp_v1 = CredsFileStamp {
            path: PathBuf::from("/tmp/account.json"),
            mtime: Some(UNIX_EPOCH + Duration::from_secs(100)),
            size: 56,
            #[cfg(unix)]
            mode: 0o100_600,
            #[cfg(unix)]
            ino: 11,
            #[cfg(unix)]
            ctime: 100,
            #[cfg(unix)]
            ctime_nsec: 0,
            #[cfg(unix)]
            uid: 501,
        };
        let key_v1 = CredsCacheKey {
            env_api_key: None,
            env_api_url: None,
            file: Some(stamp_v1.clone()),
        };
        let tok_v1 = concat!("gg_mock_", "tok_v1_alpha");
        let tok_v2 = concat!("gg_mock_", "tok_v2_beta");
        let tok_env = concat!("gg_mock_", "env_tok_999999");
        let tok_coal = concat!("gg_mock_", "coal_tok_123456");

        // Cold load calls loader once; repeat call with identical key hits cache.
        let c1 = client
            .resolve_cached(key_v1.clone(), || {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Some(mk_creds(tok_v1)))
            })
            .unwrap()
            .unwrap();
        let c2 = client
            .resolve_cached(key_v1.clone(), || {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Some(mk_creds("gg_should_not_be_loaded")))
            })
            .unwrap()
            .unwrap();
        assert_eq!(c1.api_key, tok_v1);
        assert_eq!(c2.api_key, tok_v1);
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        // Changing account.json mtime invalidates immediately.
        let mut stamp_v2 = stamp_v1.clone();
        stamp_v2.mtime = Some(UNIX_EPOCH + Duration::from_secs(101));
        let key_v2 = CredsCacheKey {
            file: Some(stamp_v2),
            ..key_v1.clone()
        };
        let c3 = client
            .resolve_cached(key_v2, || {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Some(mk_creds(tok_v2)))
            })
            .unwrap()
            .unwrap();
        assert_eq!(c3.api_key, tok_v2);
        assert_eq!(loads.load(Ordering::SeqCst), 2);

        // Changing GITGO_API_KEY env invalidates immediately and Debug never leaks raw key.
        let key_env = CredsCacheKey {
            env_api_key: Some(tok_env.to_owned()),
            env_api_url: Some("https://gitgo.dev".to_owned()),
            file: None,
        };
        let dbg_key = format!("{key_env:?}");
        assert!(
            !dbg_key.contains(tok_env),
            "Debug must mask env_api_key: {dbg_key}"
        );
        let c4 = client
            .resolve_cached(key_env, || {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Some(mk_creds(tok_env)))
            })
            .unwrap()
            .unwrap();
        assert_eq!(c4.api_key, tok_env);
        assert_eq!(loads.load(Ordering::SeqCst), 3);

        // Loader error clears any previously cached entry rather than retaining stale credentials.
        let err_res = client.resolve_cached(key_v1.clone(), || Err("keychain locked".to_owned()));
        assert!(err_res.is_err());
        assert!(
            format!("{client:?}").contains("cached: false"),
            "loader error must clear cached entry: {client:?}"
        );

        // Logout (file missing -> Ok(None)) clears cache immediately.
        let key_logged_out = CredsCacheKey {
            env_api_key: None,
            env_api_url: None,
            file: None,
        };
        let c5 = client
            .resolve_cached(key_logged_out, || {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
            .unwrap();
        assert!(c5.is_none());
        assert_eq!(loads.load(Ordering::SeqCst), 4);
        assert!(
            format!("{client:?}").contains("cached: false"),
            "logout must clear cached entry: {client:?}"
        );

        // Concurrent cold requests coalesce so the underlying loader runs only once.
        let cold = CurlCloudClient::from_env();
        let cold_loads = AtomicUsize::new(0);
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let res = cold
                        .resolve_cached(key_v1.clone(), || {
                            thread::sleep(Duration::from_millis(30));
                            cold_loads.fetch_add(1, Ordering::SeqCst);
                            Ok(Some(mk_creds(tok_coal)))
                        })
                        .unwrap()
                        .unwrap();
                    assert_eq!(res.api_key, tok_coal);
                });
            }
        });
        assert_eq!(cold_loads.load(Ordering::SeqCst), 1);

        // invalidate_cache drops the entry immediately (e.g. on HTTP 401).
        cold.invalidate_cache();
        assert!(format!("{cold:?}").contains("cached: false"));

        // Real filesystem stamp tracks rewrite size changes and deletion.
        let dir = std::env::temp_dir().join(format!(
            "gitgo-cloud-stamp-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("account.json");
        assert!(file_stamp_at(&path).is_none());
        std::fs::write(&path, "{\"api_url\":\"https://gitgo.dev\"}\n").unwrap();
        let s1 = file_stamp_at(&path).expect("regular file stamp");
        std::fs::write(
            &path,
            "{\"api_url\":\"https://gitgo.dev\",\"storage\":\"keychain\"}\n",
        )
        .unwrap();
        let s2 = file_stamp_at(&path).expect("updated file stamp");
        assert_ne!(s1, s2);
        std::fs::remove_file(&path).unwrap();
        assert!(file_stamp_at(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_curl_stanza_enables_compression_only_for_non_sse_and_preserves_guards() {
        let mut json_cfg = String::new();
        write_curl_stanza(
            &mut json_cfg,
            "https://gitgo.dev/v1/cloud/overview",
            "GET",
            "gg_test_key_123456",
            None,
            false,
            "\n%{http_code}",
        );
        assert!(json_cfg.contains("\ncompressed\n"), "{json_cfg}");
        assert!(json_cfg.contains("proto = \"=https\"\n"), "{json_cfg}");
        assert!(
            json_cfg.contains("proto-redir = \"=https\"\n"),
            "{json_cfg}"
        );
        assert!(json_cfg.contains("max-redirs = \"0\"\n"), "{json_cfg}");
        assert!(json_cfg.contains("globoff\n"), "{json_cfg}");
        assert!(
            json_cfg.contains("header = \"Accept: application/json\"\n"),
            "{json_cfg}"
        );

        let mut sse_cfg = String::new();
        write_curl_stanza(
            &mut sse_cfg,
            "https://gitgo.dev/v1/cloud/agents/threads/t1/messages",
            "POST",
            "gg_test_key_123456",
            Some(&serde_json::json!({"content": "hi"})),
            true,
            "\n%{http_code}",
        );
        assert!(!sse_cfg.contains("\ncompressed\n"), "{sse_cfg}");
        assert!(
            sse_cfg.contains("header = \"Accept: text/event-stream\"\n"),
            "{sse_cfg}"
        );
    }

    #[test]
    fn parse_batch_output_handles_empty_mixed_status_errors_and_sentinel_safety() {
        let marker = "__GITGO_TEST_MARK_9f2a__";

        // 1. Mix of 200, 404 error JSON body, empty 204 body, and trailing-newline 500 body.
        let raw = format!(
            "{{\"org\":\"acme\"}}\n{marker}200:0\n\
             {{\"error\":\"not_found\"}}\n{marker}404:0\n\
             \n{marker}204:0\n\
             {{\"error\":\"boom\"}}\n\n{marker}500:0\n"
        );
        let parsed = parse_batch_output(raw.as_bytes(), 4, marker, "").unwrap();
        assert_eq!(
            parsed,
            vec![
                Ok(CloudReply {
                    status: 200,
                    body: r#"{"org":"acme"}"#.to_owned()
                }),
                Ok(CloudReply {
                    status: 404,
                    body: r#"{"error":"not_found"}"#.to_owned()
                }),
                Ok(CloudReply {
                    status: 204,
                    body: String::new()
                }),
                Ok(CloudReply {
                    status: 500,
                    body: "{\"error\":\"boom\"}\n".to_owned()
                }),
            ]
        );

        // 2. Per-request curl transport error (`200:18`) stays isolated from succeeding sibling.
        let partial = format!("{{\"partial\":\n{marker}200:18\n{{\"ok\":true}}\n{marker}200:0\n");
        let parsed_partial =
            parse_batch_output(partial.as_bytes(), 2, marker, "curl: (18) transfer closed")
                .unwrap();
        assert!(parsed_partial[0].is_err());
        assert_eq!(
            parsed_partial[1],
            Ok(CloudReply {
                status: 200,
                body: r#"{"ok":true}"#.to_owned()
            })
        );

        // 3. Legacy write-out without `:exitcode` (`\n<marker>%{http_code}\n`) still parses.
        let legacy = format!("{{\"v\":1}}\n{marker}200\n\n{marker}204\n");
        let parsed_legacy = parse_batch_output(legacy.as_bytes(), 2, marker, "").unwrap();
        assert_eq!(parsed_legacy[0].as_ref().unwrap().status, 200);
        assert_eq!(parsed_legacy[1].as_ref().unwrap().status, 204);
        assert!(parsed_legacy[1].as_ref().unwrap().body.is_empty());

        // 4. Incomplete batch fails closed.
        let short = format!("{{\"only\":1}}\n{marker}200:0\n");
        assert!(parse_batch_output(short.as_bytes(), 2, marker, "").is_err());

        // 5. Forged sentinel inside a response body causes trailing data -> fails closed!
        let forged = format!("before\n{marker}200:0\ninjected\n{marker}200:0\n");
        assert!(parse_batch_output(forged.as_bytes(), 1, marker, "").is_err());

        // 6. Empty sentinel rejected; generated sentinels are unique.
        assert!(parse_batch_output(b"", 1, "", "").is_err());
        let s1 = batch_sentinel();
        let s2 = batch_sentinel();
        assert_ne!(s1, s2);
        assert!(s1.starts_with("__GITGO_BATCH_"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn curl_cloud_client_request_batch_reuses_single_connection_and_decompresses_gzip() {
        // Static RFC 1952 gzip for `{"ok":true,"compressed":1}`.
        const GZIP_BODY: &[u8] = &[
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 202, 207, 86, 178, 42, 41, 42, 77, 213, 81,
            74, 206, 207, 45, 40, 74, 45, 46, 78, 77, 81, 178, 50, 172, 5, 0, 70, 245, 190, 250,
            26, 0, 0, 0,
        ];

        fn read_http_request(stream: &mut std::net::TcpStream) -> Option<String> {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => {
                        return (!buf.is_empty())
                            .then(|| String::from_utf8_lossy(&buf).into_owned());
                    }
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            return Some(String::from_utf8_lossy(&buf).into_owned());
                        }
                    }
                    Err(_) => return None,
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let tcp_conns = Arc::new(AtomicUsize::new(0));
        let saw_accept_encoding = Arc::new(AtomicUsize::new(0));
        let conns_srv = Arc::clone(&tcp_conns);
        let ae_srv = Arc::clone(&saw_accept_encoding);

        let server = thread::spawn(move || {
            let mut handled = 0usize;
            while handled < 3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                conns_srv.fetch_add(1, Ordering::SeqCst);
                while handled < 3 {
                    let Some(req) = read_http_request(&mut stream) else {
                        break;
                    };
                    if req.to_ascii_lowercase().contains("accept-encoding:") {
                        ae_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.contains("/v1/cloud/overview") {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            GZIP_BODY.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(GZIP_BODY);
                    } else if first_line.contains("/v1/cloud/entitlements") {
                        let body = b"{\"error\":\"not_found\"}";
                        let head = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(body);
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    let _ = stream.flush();
                    handled += 1;
                }
            }
        });

        let client = CurlCloudClient::with_creds(AccountCreds {
            api_url: format!("http://127.0.0.1:{port}"),
            api_key: "gg_test_batch_key_123456".to_owned(),
            source: CredSource::Input,
        });
        let replies = client.request_batch(&[
            BatchRequest::get("/v1/cloud/overview?days=7"),
            BatchRequest::get("/v1/cloud/entitlements"),
            BatchRequest::get("/v1/cloud/agents/status"),
        ]);
        let _ = server.join();

        assert_eq!(
            tcp_conns.load(Ordering::SeqCst),
            1,
            "all 3 batched GETs must reuse a single TCP connection"
        );
        assert_eq!(
            saw_accept_encoding.load(Ordering::SeqCst),
            3,
            "every non-SSE GET must advertise Accept-Encoding via `compressed`"
        );
        assert_eq!(
            replies,
            vec![
                Ok(CloudReply {
                    status: 200,
                    body: r#"{"ok":true,"compressed":1}"#.to_owned(),
                }),
                Ok(CloudReply {
                    status: 404,
                    body: r#"{"error":"not_found"}"#.to_owned(),
                }),
                Ok(CloudReply {
                    status: 204,
                    body: String::new(),
                }),
            ]
        );
    }

    #[test]
    fn curl_cloud_client_request_batch_isolates_truncated_200_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            // Connection 1: truncated 200 disconnect
            if let Ok((mut s1, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s1.read(&mut buf);
                let _ = s1.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n{\"partial\":",
                );
                let _ = s1.flush();
            }
            // Connection 2: valid 200 response
            if let Ok((mut s2, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s2.read(&mut buf);
                let _ = s2.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                );
                let _ = s2.flush();
            }
        });

        let client = CurlCloudClient::with_creds(AccountCreds {
            api_url: format!("http://127.0.0.1:{port}"),
            api_key: "gg_test_batch_key_123456".to_owned(),
            source: CredSource::Input,
        });
        let replies = client.request_batch(&[
            BatchRequest::get("/v1/cloud/entitlements"),
            BatchRequest::get("/v1/cloud/agents/status"),
        ]);
        let _ = server.join();

        assert!(
            replies[0].is_err(),
            "truncated HTTP 200 must return Err, got {:?}",
            replies[0]
        );
        assert_eq!(
            replies[1],
            Ok(CloudReply {
                status: 200,
                body: r#"{"ok":true}"#.to_owned(),
            })
        );
    }

    #[test]
    fn headless_env_detects_ssh_ci_and_explicit_override() {
        assert!(super::is_headless_from_env(
            |k| (k == "SSH_CONNECTION").then(|| "10.0.0.1 1234 10.0.0.2 22".to_owned())
        ));
        assert!(super::is_headless_from_env(
            |k| (k == "CI").then(|| "true".to_owned())
        ));
        assert!(super::is_headless_from_env(
            |k| (k == "GITGO_HEADLESS").then(|| "1".to_owned())
        ));
        assert!(!super::is_headless_from_env(|k| match k {
            "GITGO_HEADLESS" => Some("0".to_owned()),
            "SSH_CONNECTION" => Some("10.0.0.1".to_owned()),
            _ => None,
        }));
        assert!(!super::is_headless_from_env(|k| match k {
            "CI" => Some("false".to_owned()),
            "CODESPACES" => Some("0".to_owned()),
            "DISPLAY" => Some(":0".to_owned()),
            _ => None,
        }));
    }
}
