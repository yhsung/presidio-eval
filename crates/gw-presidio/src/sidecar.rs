use serde::{Deserialize, Serialize};

/// Placeholder configuration for the Phase 3 Python Presidio Sidecar (Stage-2 NER).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SidecarConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub timeout_ms: u64,
}

impl Default for SidecarConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://127.0.0.1:8788".to_owned(),
            timeout_ms: 1500,
        }
    }
}
