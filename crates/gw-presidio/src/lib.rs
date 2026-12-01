pub mod config;
pub mod sidecar;
pub mod stage1;

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;

pub use config::DetectorConfig;
use gw_core::{resolve_overlaps, EntityKind, Span};
pub use sidecar::{map_presidio_entity, SidecarClient, SidecarConfig};
pub use stage1::{is_test_or_loopback_ipv4, is_valid_luhn, Stage1Detector};

/// Common synchronous interface for rule/dictionary detectors.
pub trait Detector: Send + Sync {
    fn detect(&self, text: &str) -> Vec<Span>;
}

/// Asynchronous detector interface supporting Stage-1 rules + Stage-2 sidecar fusion.
pub trait AsyncDetector: Send + Sync {
    fn detect_async<'a>(
        &'a self,
        text: &'a str,
    ) -> Pin<Box<dyn Future<Output = Vec<Span>> + Send + 'a>>;
}

/// Combines multiple synchronous [`Detector`] implementations and resolves overlapping spans.
pub struct CompositeDetector {
    detectors: Vec<Box<dyn Detector>>,
}

impl CompositeDetector {
    pub fn new(detectors: Vec<Box<dyn Detector>>) -> Self {
        Self { detectors }
    }
}

impl Detector for CompositeDetector {
    fn detect(&self, text: &str) -> Vec<Span> {
        let mut all = Vec::new();
        for detector in &self.detectors {
            all.extend(detector.detect(text));
        }
        resolve_overlaps(all, text.len())
    }
}

/// Fuses pure-Rust Stage-1 rules with optional Python Presidio Stage-2 NER sidecar.
pub struct HybridDetector {
    stage1: Stage1Detector,
    sidecar: Option<SidecarClient>,
    enabled_kinds: HashSet<EntityKind>,
    min_score: f32,
    allow_list: HashSet<String>,
}

impl HybridDetector {
    /// Builds a [`HybridDetector`] from `config`.
    pub fn from_config(config: DetectorConfig) -> Self {
        let enabled_kinds: HashSet<EntityKind> = config.enabled_kinds.iter().copied().collect();
        let allow_list: HashSet<String> = config.allow_list.iter().cloned().collect();
        let min_score = config.min_score;

        let sidecar = if config.sidecar.enabled {
            let mut sidecar_cfg = config.sidecar.clone();
            if sidecar_cfg.allow_list.is_empty() {
                sidecar_cfg.allow_list = config.allow_list.clone();
            }
            Some(SidecarClient::new(sidecar_cfg))
        } else {
            None
        };

        let stage1 = Stage1Detector::new(config);
        Self {
            stage1,
            sidecar,
            enabled_kinds,
            min_score,
            allow_list,
        }
    }
}

impl Detector for HybridDetector {
    fn detect(&self, text: &str) -> Vec<Span> {
        self.stage1.detect(text)
    }
}

impl AsyncDetector for HybridDetector {
    fn detect_async<'a>(
        &'a self,
        text: &'a str,
    ) -> Pin<Box<dyn Future<Output = Vec<Span>> + Send + 'a>> {
        Box::pin(async move {
            let mut spans = self.stage1.detect(text);
            if let Some(sidecar) = &self.sidecar {
                let stage2_spans = sidecar.analyze(text).await;
                for span in stage2_spans {
                    if !self.enabled_kinds.contains(&span.kind) || span.score < self.min_score {
                        continue;
                    }
                    let slice = &text[span.start..span.end];
                    if self.allow_list.contains(slice)
                        || slice.contains("__PII_")
                        || (span.kind == EntityKind::IpV4 && is_test_or_loopback_ipv4(slice))
                    {
                        continue;
                    }
                    spans.push(span);
                }
            }
            resolve_overlaps(spans, text.len())
        })
    }
}
