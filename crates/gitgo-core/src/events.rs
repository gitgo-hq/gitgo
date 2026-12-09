//! Streaming event primitives.
//!
//! Every long-running stage (scan, patch, replay, pull request, sentinel
//! detection) reports progress as [`Event`] values through an [`EventSink`].
//! The server wraps them in an [`Envelope`] and streams them to clients.

use std::sync::Mutex;
use std::sync::mpsc;

use serde::{Deserialize, Serialize};

use crate::{ApiUsage, ByteRange, Impact, Language, Summary};

/// One progress or result event. Serialized with a `type` tag in snake case,
/// e.g. `{"type":"scan_started",...}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    ScanStarted {
        scan_id: String,
        repo: String,
    },
    FileScanned {
        scan_id: String,
        file: String,
        language: Language,
        bytes: u64,
        usages: u32,
    },
    UsageFound {
        scan_id: String,
        usage: ApiUsage,
    },
    ImpactFound {
        scan_id: String,
        impact: Box<Impact>,
    },
    ScanFinished {
        scan_id: String,
        files: u64,
        usages: u64,
        impacts: u64,
        elapsed_ms: u64,
    },
    /// The sentinel confirmed a breaking change in a vendor API.
    ChangeDetected {
        vendor: String,
        from_version: String,
        to_version: String,
        summary: Summary,
    },
    PatchProposed {
        scan_id: String,
        file: String,
        bytes: ByteRange,
        /// 1-based attempt number within the bounded retry loop.
        attempt: u8,
        accepted: bool,
        reason: Option<String>,
    },
    ReplayFinished {
        scan_id: String,
        requests: u32,
        mismatches: u32,
        passed: bool,
    },
    PullRequestOpened {
        repo: String,
        number: u64,
        url: String,
        draft: bool,
    },
    /// A stage failed; the run stops or degrades as `stage` describes.
    Failed {
        scan_id: Option<String>,
        stage: String,
        message: String,
    },
}

impl Event {
    /// The snake-case tag, as serialized.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ScanStarted { .. } => "scan_started",
            Self::FileScanned { .. } => "file_scanned",
            Self::UsageFound { .. } => "usage_found",
            Self::ImpactFound { .. } => "impact_found",
            Self::ScanFinished { .. } => "scan_finished",
            Self::ChangeDetected { .. } => "change_detected",
            Self::PatchProposed { .. } => "patch_proposed",
            Self::ReplayFinished { .. } => "replay_finished",
            Self::PullRequestOpened { .. } => "pull_request_opened",
            Self::Failed { .. } => "failed",
        }
    }
}

/// An event with its stream position and time, as sent to clients.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// Strictly increasing within one stream; clients resume after it.
    pub seq: u64,
    /// Unix time in milliseconds.
    pub at_ms: u64,
    /// The organization the event belongs to; `None` for public events.
    pub org: Option<String>,
    pub event: Event,
}

/// Where a stage sends its events. Implementations must not block for long:
/// stages call `emit` on their hot path.
pub trait EventSink: Send + Sync {
    fn emit(&self, event: Event);
}

/// Drops every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullSink;

impl EventSink for NullSink {
    fn emit(&self, _event: Event) {}
}

/// Keeps every event in memory; for tests and the CLI's JSON report.
#[derive(Debug, Default)]
pub struct VecSink(Mutex<Vec<Event>>);

impl VecSink {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the events collected so far.
    pub fn take(&self) -> Vec<Event> {
        std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl EventSink for VecSink {
    fn emit(&self, event: Event) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    }
}

/// Forwards to a channel; a closed receiver drops events.
impl EventSink for mpsc::Sender<Event> {
    fn emit(&self, event: Event) {
        let _closed = self.send(event);
    }
}

/// Forwards to a bounded channel without blocking; a full or closed channel drops the event.
impl EventSink for mpsc::SyncSender<Event> {
    fn emit(&self, event: Event) {
        let _full_or_closed = self.try_send(event);
    }
}

impl<S: EventSink + ?Sized> EventSink for std::sync::Arc<S> {
    fn emit(&self, event: Event) {
        (**self).emit(event);
    }
}

impl<S: EventSink + ?Sized> EventSink for &S {
    fn emit(&self, event: Event) {
        (**self).emit(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialize_with_a_type_tag() {
        let e = Event::ScanStarted {
            scan_id: "s1".into(),
            repo: "acme/shop".into(),
        };
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["type"], "scan_started");
        assert_eq!(json["repo"], "acme/shop");
        assert_eq!(e.kind(), "scan_started");
        let back: Event = serde_json::from_value(json).unwrap();
        assert_eq!(back, e);
    }

    #[test]
    fn sinks_collect_and_forward() {
        let sink = VecSink::new();
        sink.emit(Event::Failed {
            scan_id: None,
            stage: "scan".into(),
            message: "x".into(),
        });
        assert_eq!(sink.take().len(), 1);
        assert_eq!(sink.take(), []);

        let (tx, rx) = mpsc::channel();
        let shared = std::sync::Arc::new(tx);
        shared.emit(Event::ReplayFinished {
            scan_id: "s".into(),
            requests: 2,
            mismatches: 0,
            passed: true,
        });
        assert_eq!(rx.recv().unwrap().kind(), "replay_finished");

        let (tx, rx) = mpsc::sync_channel(1);
        tx.emit(Event::ScanStarted {
            scan_id: "a".into(),
            repo: "r".into(),
        });
        tx.emit(Event::ScanStarted {
            scan_id: "b".into(),
            repo: "r".into(),
        });
        assert_eq!(
            rx.try_iter().count(),
            1,
            "a full bounded channel drops instead of blocking"
        );
    }
}
