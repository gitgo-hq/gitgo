//! `gitgo scan --model`: the model-backed scan of every language the
//! syntax-tree scanner does not parse, with the person's own API key.
//!
//! HTTP goes through the system `curl`, as in `gitgo runner`, so `gitgo`
//! keeps no HTTP or TLS stack of its own. The key reaches `curl` on stdin
//! (`--config -`), never on a command line or in a file; redirects are never
//! followed, so the key only goes to the provider's host. Each call runs on
//! its own thread; [`block_on`] drives the scan.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::Duration;

use clap::ValueEnum;
use gitgo_llmscan::{
    BoxFuture, ModelAnswer, ModelError, ModelRequest, ScanModel, TokenUsage, Turn,
};
use serde_json::{Value, json};

/// Default Anthropic model.
pub(crate) const DEFAULT_ANTHROPIC_MODEL: &str = "claude-opus-5-5";
const ANTHROPIC_VERSION: &str = "2026-10-21";
const MAX_TOKENS: u32 = 16_000;
/// `max_tokens` for other OpenAI-compatible servers. `api.openai.com` gets
/// [`MAX_TOKENS`]: its limit counts hidden reasoning tokens too.
const OPENAI_MAX_TOKENS: u32 = 8192;
/// One call, retries excluded.
const CALL_TIMEOUT: Duration = Duration::from_secs(300);
/// Largest answer read.
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Provider {
    /// The Anthropic Messages API: `ANTHROPIC_API_KEY`, and
    /// `ANTHROPIC_BASE_URL` to use another host.
    Anthropic,
    /// An OpenAI-compatible Chat Completions API: `OPENAI_API_KEY`,
    /// `OPENAI_BASE_URL` (default `https://api.openai.com/v1`) and the model
    /// in `--model-id` or `OPENAI_MODEL`.
    Openai,
}

/// A provider reached with `curl`.
pub(crate) struct CurlModel {
    provider: Provider,
    url: String,
    model: String,
    key: String,
    /// `http://` is allowed only for a loopback host (a local proxy).
    https_only: bool,
}

impl std::fmt::Debug for CurlModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CurlModel")
            .field("provider", &self.provider)
            .field("url", &self.url)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl CurlModel {
    /// The provider's key, host and model from the environment. `Err` is one
    /// line for stderr.
    pub(crate) fn from_env(provider: Provider, model_id: Option<&str>) -> Result<Self, String> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let (key_var, base, model) = match provider {
            Provider::Anthropic => (
                "ANTHROPIC_API_KEY",
                var("ANTHROPIC_BASE_URL").unwrap_or_else(|| "https://api.anthropic.com".into()),
                model_id.map_or_else(|| DEFAULT_ANTHROPIC_MODEL.to_owned(), str::to_owned),
            ),
            Provider::Openai => (
                "OPENAI_API_KEY",
                var("OPENAI_BASE_URL").unwrap_or_else(|| "https://api.openai.com/v1".into()),
                model_id
                    .map(str::to_owned)
                    .or_else(|| var("OPENAI_MODEL"))
                    .ok_or("--model openai needs --model-id or OPENAI_MODEL")?,
            ),
        };
        let key = var(key_var).ok_or_else(|| format!("--model needs {key_var} set"))?;
        if key.contains(['\n', '\r', '"', '\\']) {
            return Err(format!("{key_var} holds characters a key never has"));
        }
        if model.is_empty() || model.len() > 200 || model.contains(char::is_whitespace) {
            return Err("the model id is not valid".into());
        }
        let base = base.trim_end_matches('/');
        let https_only = !is_loopback_http(base);
        if https_only && !base.starts_with("https://") {
            return Err(
                "the API base URL must start with https:// (http:// only for localhost)".into(),
            );
        }
        let url = match provider {
            Provider::Anthropic => format!("{base}/v1/messages"),
            Provider::Openai => format!("{base}/chat/completions"),
        };
        Ok(Self {
            provider,
            url,
            model,
            key,
            https_only,
        })
    }

    pub(crate) fn model(&self) -> &str {
        &self.model
    }

    fn body(&self, request: &ModelRequest) -> Value {
        match self.provider {
            Provider::Anthropic => json!({
                "model": self.model,
                "max_tokens": MAX_TOKENS,
                "system": [{
                    "type": "text",
                    "text": request.system,
                    "cache_control": {"type": "ephemeral"}
                }],
                "messages": request.messages.iter().map(|turn| match turn {
                    Turn::User(text) => json!({"role": "user", "content": text}),
                    Turn::Assistant(text) => json!({"role": "assistant", "content": text}),
                }).collect::<Vec<_>>(),
                "output_config": {"format": {"type": "json_schema", "schema": request.schema}}
            }),
            Provider::Openai => {
                let mut messages = vec![json!({
                    "role": "system",
                    "content": format!("{}\n\n{}", request.system, request.instructions),
                })];
                messages.extend(request.messages.iter().map(|turn| match turn {
                    Turn::User(text) => json!({"role": "user", "content": text}),
                    Turn::Assistant(text) => json!({"role": "assistant", "content": text}),
                }));
                // OpenAI's reasoning models refuse `max_tokens`, and count
                // their hidden reasoning in `max_completion_tokens`; other
                // OpenAI-compatible servers may not know the newer name.
                let (field, limit) = if openai_host(&self.url) {
                    ("max_completion_tokens", MAX_TOKENS)
                } else {
                    ("max_tokens", OPENAI_MAX_TOKENS)
                };
                let mut body = json!({
                    "model": self.model,
                    "messages": messages,
                    "response_format": {"type": "json_object"}
                });
                body[field] = limit.into();
                body
            }
        }
    }

    /// `curl` config text: the URL, the headers (the key among them) and the
    /// body, each a quoted config string.
    fn curl_config(&self, body: &str) -> String {
        let mut config = format!("url = {}\n", quote(&self.url));
        let headers: Vec<String> = match self.provider {
            Provider::Anthropic => vec![
                format!("x-api-key: {}", self.key),
                format!("anthropic-version: {ANTHROPIC_VERSION}"),
                "content-type: application/json".into(),
            ],
            Provider::Openai => vec![
                format!("Authorization: Bearer {}", self.key),
                "content-type: application/json".into(),
            ],
        };
        for header in headers {
            let _ = writeln!(config, "header = {}", quote(&header));
        }
        let _ = writeln!(config, "data-binary = {}", quote(body));
        config
    }

    /// The `curl` command, config on stdin. `-q` first: no `~/.curlrc`
    /// (`insecure`, `proxy`, `trace-ascii`) applies to a request that
    /// carries the key. No proxy from the environment either.
    fn command(&self) -> Command {
        let mut command = Command::new("curl");
        command
            .args([
                "-q",
                "--globoff",
                "--silent",
                "--show-error",
                "--config",
                "-",
            ])
            .args(["--max-time", &CALL_TIMEOUT.as_secs().to_string()])
            .args(["--max-filesize", &MAX_RESPONSE_BYTES.to_string()])
            .args(["--max-redirs", "0", "--write-out", "\n%{http_code}"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in [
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
        ] {
            command.env_remove(var);
        }
        if self.https_only {
            command.args(["--proto", "=https", "--proto-redir", "=https"]);
        } else {
            command.args(["--proto", "=https,http", "--proto-redir", "=https,http"]);
        }
        command
    }

    /// One blocking call.
    fn call(&self, request: &ModelRequest) -> Result<ModelAnswer, ModelError> {
        let body = self.body(request).to_string();
        let mut child = self
            .command()
            .spawn()
            .map_err(|e| ModelError::new(format!("could not run curl: {e}"), false))?;
        let config = self.curl_config(&body);
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| ModelError::new("curl has no stdin", false))?;
        let (stdout, stderr) = drain_child_pipes(
            stdin,
            child.stdout.take(),
            child.stderr.take(),
            config.as_bytes(),
        );
        let status = child
            .wait()
            .map_err(|e| ModelError::new(format!("curl: {e}"), false))?;
        if !status.success() {
            // curl exits 6, 7, 28, 35, 52, 55, 56 on network failures.
            let unavailable = matches!(status.code(), Some(6 | 7 | 28 | 35 | 52 | 55 | 56));
            return Err(ModelError::new(
                format!("curl failed: {}", scrub(stderr.trim(), &self.key)),
                unavailable,
            ));
        }
        let text = String::from_utf8_lossy(&stdout);
        let (payload, code) = text.rsplit_once('\n').unwrap_or(("", &text));
        let code: u16 = code.trim().parse().unwrap_or(0);
        if !(200..300).contains(&code) {
            let unavailable = matches!(code, 0 | 408 | 429 | 500..=599);
            let detail = serde_json::from_str::<Value>(payload)
                .ok()
                .and_then(|v| {
                    v.pointer("/error/message")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            return Err(ModelError::new(
                format!(
                    "the model API answered HTTP {code}{}{}",
                    if detail.is_empty() { "" } else { ": " },
                    scrub(&detail.chars().take(300).collect::<String>(), &self.key)
                ),
                unavailable,
            ));
        }
        let value: Value = serde_json::from_str(payload).map_err(|_| {
            ModelError::new(
                "the model API answered with something that is not JSON",
                false,
            )
        })?;
        match self.provider {
            Provider::Anthropic => anthropic_answer(&value),
            Provider::Openai => openai_answer(&value),
        }
    }
}

fn drain_child_pipes(
    mut stdin: ChildStdin,
    stdout_pipe: Option<ChildStdout>,
    stderr_pipe: Option<ChildStderr>,
    input: &[u8],
) -> (Vec<u8>, String) {
    thread::scope(|s| {
        s.spawn(move || {
            let _ = stdin.write_all(input);
        });
        let err_reader = s.spawn(move || {
            let mut captured = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let _ = (&mut err).take(4096).read_to_end(&mut captured);
                // Keep draining any remaining stderr so a noisy child can never
                // fill the OS pipe buffer (>64 KiB) and deadlock while writing stdout.
                let _ = std::io::copy(&mut err, &mut std::io::sink());
            }
            String::from_utf8_lossy(&captured).into_owned()
        });
        let mut stdout = Vec::new();
        if let Some(out) = stdout_pipe {
            let _ = out.take(MAX_RESPONSE_BYTES + 16).read_to_end(&mut stdout);
        }
        let stderr = err_reader.join().unwrap_or_default();
        (stdout, stderr)
    })
}

fn anthropic_answer(value: &Value) -> Result<ModelAnswer, ModelError> {
    let number = |p: &str| value.pointer(p).and_then(Value::as_u64).unwrap_or(0);
    let usage = TokenUsage {
        input_tokens: number("/usage/input_tokens"),
        output_tokens: number("/usage/output_tokens"),
        cached_input_tokens: number("/usage/cache_read_input_tokens")
            + number("/usage/cache_creation_input_tokens"),
    };
    let fail = |message: &str| ModelError {
        message: message.to_owned(),
        unavailable: false,
        usage,
    };
    match value.get("stop_reason").and_then(Value::as_str) {
        Some("refusal") => return Err(fail("the model declined the request")),
        Some("max_tokens") => return Err(fail("the model reached its output limit")),
        _ => {}
    }
    let text = value
        .get("content")
        .and_then(Value::as_array)
        .and_then(|blocks| {
            blocks
                .iter()
                .find(|b| b.get("type").and_then(Value::as_str) == Some("text"))
        })
        .and_then(|b| b.get("text"))
        .and_then(Value::as_str)
        .ok_or_else(|| fail("the answer has no text"))?;
    Ok(ModelAnswer {
        text: text.to_owned(),
        usage,
        model: value
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn openai_answer(value: &Value) -> Result<ModelAnswer, ModelError> {
    let number = |p: &str| value.pointer(p).and_then(Value::as_u64).unwrap_or(0);
    let usage = TokenUsage {
        input_tokens: number("/usage/prompt_tokens"),
        output_tokens: number("/usage/completion_tokens"),
        cached_input_tokens: number("/usage/prompt_tokens_details/cached_tokens"),
    };
    let fail = |message: &str| ModelError {
        message: message.to_owned(),
        unavailable: false,
        usage,
    };
    let choice = value
        .pointer("/choices/0")
        .ok_or_else(|| fail("the answer has no choices"))?;
    match choice.get("finish_reason").and_then(Value::as_str) {
        Some("length") => return Err(fail("the model reached its output limit")),
        Some("content_filter") => return Err(fail("the model declined the request")),
        _ => {}
    }
    let text = choice
        .pointer("/message/content")
        .and_then(Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| fail("the answer has no text"))?;
    Ok(ModelAnswer {
        text: text.to_owned(),
        usage,
        model: value
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

impl ScanModel for CurlModel {
    fn complete<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> BoxFuture<'a, Result<ModelAnswer, ModelError>> {
        let slot = Arc::new(Mutex::new(Slot::default()));
        let model = Self {
            provider: self.provider,
            url: self.url.clone(),
            model: self.model.clone(),
            key: self.key.clone(),
            https_only: self.https_only,
        };
        let request = request.clone();
        let filled = Arc::clone(&slot);
        thread::spawn(move || {
            let result = model.call(&request);
            let mut slot = filled.lock().unwrap_or_else(PoisonError::into_inner);
            slot.result = Some(result);
            if let Some(waker) = slot.waker.take() {
                waker.wake();
            }
        });
        Box::pin(Pending { slot })
    }
}

#[derive(Default)]
struct Slot {
    result: Option<Result<ModelAnswer, ModelError>>,
    waker: Option<Waker>,
}

/// The result of a call running on its own thread.
struct Pending {
    slot: Arc<Mutex<Slot>>,
}

impl std::future::Future for Pending {
    type Output = Result<ModelAnswer, ModelError>;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(result) = slot.result.take() {
            return Poll::Ready(result);
        }
        slot.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

struct ThreadWaker(thread::Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `future` to completion on this thread.
pub(crate) fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        thread::park();
    }
}

/// A `curl` config string: double-quoted, with `\`, `"` and control
/// characters escaped.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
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
    out.push('"');
    out
}

/// `text` with the key replaced, so no message prints it.
fn scrub(text: &str, key: &str) -> String {
    if key.len() >= 8 {
        text.replace(key, "[key]")
    } else {
        text.to_owned()
    }
}

/// True when `url` goes to `api.openai.com` itself.
fn openai_host(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    host.eq_ignore_ascii_case("api.openai.com")
}

fn is_loopback_http(base: &str) -> bool {
    let Some(rest) = base.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('\\') {
        return false;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit_once(':').map_or(host, |(h, port)| {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(provider: Provider) -> CurlModel {
        CurlModel {
            provider,
            url: "https://api.example.com/v1/messages".into(),
            model: "m-1".into(),
            key: "sk-test-1234567890".into(),
            https_only: true,
        }
    }

    fn request() -> ModelRequest {
        ModelRequest {
            system: "sys".into(),
            messages: vec![Turn::User("hi \"there\"\n".into())],
            schema: json!({"type": "object"}),
            instructions: "Answer JSON.".into(),
        }
    }

    #[test]
    fn config_quotes_body_and_headers() {
        let m = model(Provider::Anthropic);
        let body = m.body(&request()).to_string();
        let config = m.curl_config(&body);
        assert!(config.starts_with("url = \"https://api.example.com/v1/messages\"\n"));
        assert!(config.contains("header = \"x-api-key: sk-test-1234567890\"\n"));
        assert!(config.contains("data-binary = \"{"));
        // The body's own quotes and the user's newline are escaped once more.
        assert!(config.contains("hi \\\\\\\"there\\\\\\\"\\\\n"), "{config}");
        assert_eq!(config.lines().count(), 5);
        assert_eq!(quote("a\"b\\c\nd\u{7}"), "\"a\\\"b\\\\c\\nd\"");
    }

    /// `-q` must be curl's first argument to keep `~/.curlrc` out, and no
    /// proxy variable curl reads may reach it.
    #[test]
    fn curl_reads_no_curlrc_and_no_proxy_from_the_environment() {
        let command = model(Provider::Anthropic).command();
        let args: Vec<&std::ffi::OsStr> = command.get_args().collect();
        assert_eq!(
            args.first().copied(),
            Some(std::ffi::OsStr::new("-q")),
            "{args:?}"
        );
        assert!(args.iter().skip(1).all(|a| *a != "-q"), "{args:?}");
        let removed: Vec<&std::ffi::OsStr> = command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(key, _)| key)
            .collect();
        for proxy in [
            "http_proxy",
            "https_proxy",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
        ] {
            assert!(
                removed.contains(&std::ffi::OsStr::new(proxy)),
                "{proxy}: {removed:?}"
            );
        }
    }

    #[test]
    fn bodies_match_each_api() {
        let a = model(Provider::Anthropic).body(&request());
        assert_eq!(a["output_config"]["format"]["schema"]["type"], "object");
        assert_eq!(a["system"][0]["cache_control"]["type"], "ephemeral");
        let o = model(Provider::Openai).body(&request());
        assert_eq!(o["response_format"]["type"], "json_object");
        assert_eq!(o["messages"][0]["content"], "sys\n\nAnswer JSON.");
        assert_eq!(o["messages"][1]["role"], "user");
        // Other OpenAI-compatible servers get `max_tokens`.
        assert_eq!(o["max_tokens"], OPENAI_MAX_TOKENS);
        assert!(o.get("max_completion_tokens").is_none());
    }

    /// `api.openai.com` gets `max_completion_tokens`, which its reasoning
    /// models need, with room for their hidden reasoning tokens.
    #[test]
    fn openai_gets_max_completion_tokens() {
        let mut m = model(Provider::Openai);
        m.url = "https://api.openai.com/v1/chat/completions".into();
        let o = m.body(&request());
        assert_eq!(o["max_completion_tokens"], MAX_TOKENS);
        assert!(o["max_completion_tokens"].as_u64() >= Some(16_000));
        assert!(o.get("max_tokens").is_none());
        assert!(openai_host("https://API.openai.com:443/v1"));
        assert!(!openai_host("https://api.openai.com.evil.test/v1"));
        assert!(!openai_host("http://localhost:8080/v1"));
        assert!(!openai_host("https://openrouter.ai/api/v1"));
    }

    #[test]
    fn answers_are_read() {
        let a = anthropic_answer(&json!({
            "model": "claude-x", "stop_reason": "end_turn",
            "content": [{"type": "thinking"}, {"type": "text", "text": "{\"sites\":[]}"}],
            "usage": {"input_tokens": 5, "output_tokens": 2, "cache_read_input_tokens": 3}
        }))
        .unwrap();
        assert_eq!(a.text, "{\"sites\":[]}");
        assert_eq!(a.usage.cached_input_tokens, 3);
        assert!(anthropic_answer(&json!({"stop_reason": "refusal", "content": []})).is_err());
        let o = openai_answer(&json!({
            "choices": [{"finish_reason": "stop", "message": {"content": "{}"}}],
            "usage": {"prompt_tokens": 9, "completion_tokens": 1}
        }))
        .unwrap();
        assert_eq!(o.usage.input_tokens, 9);
        assert!(
            openai_answer(&json!({"choices": [{"finish_reason": "length", "message": {}}]}))
                .is_err()
        );
    }

    #[test]
    fn loopback_http_only() {
        assert!(is_loopback_http("http://localhost:8080"));
        assert!(is_loopback_http("http://127.0.0.1/v1"));
        assert!(!is_loopback_http("http://api.example.com"));
        assert!(!is_loopback_http("https://localhost"));
        assert_eq!(
            scrub("bad key sk-test-1234567890", "sk-test-1234567890"),
            "bad key [key]"
        );
    }

    #[test]
    fn block_on_drives_thread_futures() {
        struct Echo;
        impl ScanModel for Echo {
            fn complete<'a>(
                &'a self,
                _: &'a ModelRequest,
            ) -> BoxFuture<'a, Result<ModelAnswer, ModelError>> {
                let slot = Arc::new(Mutex::new(Slot::default()));
                let filled = Arc::clone(&slot);
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(20));
                    let mut slot = filled.lock().unwrap();
                    slot.result = Some(Ok(ModelAnswer {
                        text: "{}".into(),
                        usage: TokenUsage::default(),
                        model: None,
                    }));
                    if let Some(w) = slot.waker.take() {
                        w.wake();
                    }
                });
                Box::pin(Pending { slot })
            }
        }
        let request = request();
        let answer = block_on(Echo.complete(&request)).unwrap();
        assert_eq!(answer.text, "{}");
    }

    #[cfg(unix)]
    #[test]
    fn drain_child_pipes_does_not_deadlock_on_large_stderr_before_stdout() {
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "dd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'E' >&2; printf 'ok\\n200'",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn /bin/sh");
        let stdin = child.stdin.take().expect("stdin");
        let (stdout, stderr) =
            drain_child_pipes(stdin, child.stdout.take(), child.stderr.take(), b"");
        let status = child.wait().expect("wait");
        assert!(status.success(), "child exited with {status}");
        assert_eq!(stdout, b"ok\n200");
        assert_eq!(stderr.len(), 4096);
        assert!(stderr.bytes().all(|b| b == b'E'));
    }
}
