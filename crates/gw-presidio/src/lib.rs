pub mod config;
pub mod sidecar;
pub mod stage1;

pub use config::DetectorConfig;
use gw_core::{resolve_overlaps, Span};
pub use sidecar::SidecarConfig;
pub use stage1::{is_valid_luhn, Stage1Detector};

/// Common interface for Stage-1 rule detectors and Stage-2 Presidio sidecar detectors.
pub trait Detector: Send + Sync {
    fn detect(&self, text: &str) -> Vec<Span>;
}

/// Combines multiple [`Detector`] implementations and resolves overlapping spans.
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
