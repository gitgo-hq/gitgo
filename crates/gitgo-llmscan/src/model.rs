//! The model interface the scanner calls. It is small on purpose: the
//! `gitgo` CLI implements it over the system `curl` (no HTTP stack in the
//! binary); other callers can bring their own client.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A boxed, sendable future, so `&dyn ScanModel` works.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A model that answers with one JSON object of the shape a request asks.
pub trait ScanModel: Send + Sync {
    fn complete<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> BoxFuture<'a, Result<ModelAnswer, ModelError>>;
}

/// One conversation.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelRequest {
    /// The same for every call of one scan, so a provider's prompt cache
    /// reuses it.
    pub system: String,
    /// Alternating user and assistant turns, ending with a user turn.
    pub messages: Vec<Turn>,
    /// JSON schema of the answer, for providers with structured output:
    /// every object closed, every field required.
    pub schema: Value,
    /// The same shape in words, for providers in plain JSON mode; added to
    /// the system prompt by the client.
    pub instructions: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Turn {
    User(String),
    Assistant(String),
}

/// Token counts for one call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Input tokens read from or written to a prompt cache.
    #[serde(default)]
    pub cached_input_tokens: u64,
}

impl TokenUsage {
    #[must_use]
    pub const fn plus(self, other: Self) -> Self {
        Self {
            input_tokens: self.input_tokens.saturating_add(other.input_tokens),
            output_tokens: self.output_tokens.saturating_add(other.output_tokens),
            cached_input_tokens: self
                .cached_input_tokens
                .saturating_add(other.cached_input_tokens),
        }
    }
}

/// A model's answer: the JSON text as written, not yet parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelAnswer {
    pub text: String,
    pub usage: TokenUsage,
    /// The model that answered, as the provider names it.
    pub model: Option<String>,
}

impl ModelAnswer {
    /// The JSON object in the text: the whole text, or from its first `{`
    /// to its last `}` when the model added fences or prose, after a
    /// reasoning model's leading `<think>…</think>` block.
    pub fn object(&self) -> Result<Value, String> {
        let mut text = self.text.trim_start();
        if text.starts_with("<think>")
            && let Some(end) = text.find("</think>")
        {
            text = &text[end + "</think>".len()..];
        }
        let value = serde_json::from_str::<Value>(text.trim()).or_else(|first| {
            match (text.find('{'), text.rfind('}')) {
                (Some(start), Some(end)) if start < end => {
                    serde_json::from_str::<Value>(&text[start..=end]).map_err(|_| first.to_string())
                }
                _ => Err(first.to_string()),
            }
        })?;
        if value.is_object() {
            Ok(value)
        } else {
            Err("the answer is not a JSON object".to_owned())
        }
    }
}

/// Why a call gave no answer. The message never holds an API key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ModelError {
    pub message: String,
    /// The service is out of reach or out of capacity (timeouts, 429, 5xx):
    /// the scan stops instead of failing file after file.
    pub unavailable: bool,
    /// Tokens the failed call still used.
    pub usage: TokenUsage,
}

impl ModelError {
    pub fn new(message: impl Into<String>, unavailable: bool) -> Self {
        Self {
            message: message.into(),
            unavailable,
            usage: TokenUsage::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_objects_are_found_inside_fences_and_after_thoughts() {
        let answer = |text: &str| ModelAnswer {
            text: text.to_owned(),
            usage: TokenUsage::default(),
            model: None,
        };
        assert_eq!(answer(r#"{"a":1}"#).object().unwrap()["a"], 1);
        assert_eq!(answer("```json\n{\"a\":2}\n```").object().unwrap()["a"], 2);
        assert_eq!(
            answer("<think>{x}</think>{\"a\":3}").object().unwrap()["a"],
            3
        );
        assert!(answer("[1,2]").object().is_err());
        assert!(answer("nothing").object().is_err());
    }
}
