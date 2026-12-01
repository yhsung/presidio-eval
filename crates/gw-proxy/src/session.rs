use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::HeaderMap;
use serde::Serialize;

/// Atomic runtime counters exposed via `GET /admin/stats` (contains zero PII).
#[derive(Debug, Default)]
pub struct ProxyStats {
    pub requests: AtomicU64,
    pub masked_spans: AtomicU64,
    pub rehydrated_tool_calls: AtomicU64,
    pub exfil_blocked: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub requests: u64,
    pub masked_spans: u64,
    pub rehydrated_tool_calls: u64,
    pub exfil_blocked: u64,
    pub active_sessions: usize,
}

impl ProxyStats {
    pub fn record_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_masked_spans(&self, count: usize) {
        if count > 0 {
            self.masked_spans.fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    pub fn record_rehydrated_tool_call(&self) {
        self.rehydrated_tool_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_exfil_blocked(&self) {
        self.exfil_blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self, active_sessions: usize) -> StatsSnapshot {
        StatsSnapshot {
            requests: self.requests.load(Ordering::Relaxed),
            masked_spans: self.masked_spans.load(Ordering::Relaxed),
            rehydrated_tool_calls: self.rehydrated_tool_calls.load(Ordering::Relaxed),
            exfil_blocked: self.exfil_blocked.load(Ordering::Relaxed),
            active_sessions,
        }
    }
}

/// Extracts the session ID from request headers, defaulting to `"default"`.
pub fn extract_session_id(headers: &HeaderMap) -> String {
    for name in ["x-presidio-session-id", "x-session-id"] {
        if let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "default".to_owned()
}
