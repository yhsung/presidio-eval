use std::time::Duration;

use gw_core::{DetectionSource, EntityKind, Span};
use serde::{Deserialize, Serialize};

/// Configuration for the Phase 3 Python Presidio Sidecar (Stage-2 NER).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SidecarConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub timeout_ms: u64,
    pub language: String,
    pub entities: Option<Vec<String>>,
    pub score_threshold: Option<f32>,
    pub allow_list: Vec<String>,
}

impl Default for SidecarConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://127.0.0.1:8788".to_owned(),
            timeout_ms: 1500,
            language: "en".to_owned(),
            entities: None,
            score_threshold: None,
            allow_list: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct AnalyzeRequest<'a> {
    text: &'a str,
    language: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    entities: &'a Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    score_threshold: Option<f32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allow_list: &'a Vec<String>,
}

#[derive(Deserialize)]
struct AnalyzeResponse {
    spans: Vec<AnalyzeSpan>,
}

#[derive(Deserialize)]
struct AnalyzeSpan {
    byte_start: usize,
    byte_end: usize,
    entity_type: String,
    score: f32,
}

/// Async HTTP client for the local Python `presidio-sidecar` service.
#[derive(Clone, Debug)]
pub struct SidecarClient {
    client: reqwest::Client,
    config: SidecarConfig,
}

impl SidecarClient {
    /// Creates a new [`SidecarClient`] from `config`.
    pub fn new(config: SidecarConfig) -> Self {
        let timeout = Duration::from_millis(config.timeout_ms.max(50));
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client, config }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Queries `/analyze` and returns UTF-8 byte-aligned Stage-2 spans.
    ///
    /// Fails open (returns empty spans with a metadata-only warning) when the sidecar
    /// is unreachable or times out so Stage-1 protections keep running.
    pub async fn analyze(&self, text: &str) -> Vec<Span> {
        if !self.config.enabled || text.is_empty() {
            return Vec::new();
        }

        let url = format!("{}/analyze", self.config.endpoint.trim_end_matches('/'));
        let req_body = AnalyzeRequest {
            text,
            language: &self.config.language,
            entities: &self.config.entities,
            score_threshold: self.config.score_threshold,
            allow_list: &self.config.allow_list,
        };

        let resp = match self.client.post(&url).json(&req_body).send().await {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(
                    endpoint = %self.config.endpoint,
                    error = %err,
                    "presidio sidecar request failed; continuing with Stage-1 only"
                );
                return Vec::new();
            }
        };

        if !resp.status().is_success() {
            tracing::warn!(
                endpoint = %self.config.endpoint,
                status = resp.status().as_u16(),
                "presidio sidecar returned non-2xx; continuing with Stage-1 only"
            );
            return Vec::new();
        }

        let parsed: AnalyzeResponse = match resp.json().await {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(
                    endpoint = %self.config.endpoint,
                    error = %err,
                    "presidio sidecar returned invalid JSON"
                );
                return Vec::new();
            }
        };

        let mut spans = Vec::with_capacity(parsed.spans.len());
        for s in parsed.spans {
            if s.byte_start >= s.byte_end
                || s.byte_end > text.len()
                || !text.is_char_boundary(s.byte_start)
                || !text.is_char_boundary(s.byte_end)
            {
                continue;
            }
            if let Some(kind) = map_presidio_entity(&s.entity_type) {
                spans.push(Span {
                    start: s.byte_start,
                    end: s.byte_end,
                    kind,
                    score: s.score,
                    source: DetectionSource::Stage2Presidio,
                });
            }
        }
        spans
    }
}

/// Maps Presidio / custom recognizer entity names to [`EntityKind`].
pub fn map_presidio_entity(entity_type: &str) -> Option<EntityKind> {
    match entity_type {
        "PERSON" => Some(EntityKind::Person),
        "LOCATION" | "GPE" => Some(EntityKind::Location),
        "ORGANIZATION" | "ORG" | "NRP" => Some(EntityKind::Organization),
        "CREDIT_CARD" => Some(EntityKind::CreditCard),
        "EMAIL_ADDRESS" => Some(EntityKind::Email),
        "PHONE_NUMBER" => Some(EntityKind::Phone),
        "IP_ADDRESS" => Some(EntityKind::IpV4),
        "IMSI" => Some(EntityKind::Imsi),
        "IMEI" => Some(EntityKind::Imei),
        "MSISDN" => Some(EntityKind::Msisdn),
        "CELL_ID" => Some(EntityKind::CellId),
        "TAC" => Some(EntityKind::Tac),
        "API_KEY" => Some(EntityKind::ApiKey),
        "JWT" => Some(EntityKind::Jwt),
        "PRIVATE_KEY" => Some(EntityKind::PrivateKey),
        "DB_PASSWORD" => Some(EntityKind::DbPassword),
        "CUSTOM_TERM" => Some(EntityKind::CustomTerm),
        "MAC_ADDRESS" => Some(EntityKind::MacAddress),
        _ => None,
    }
}
