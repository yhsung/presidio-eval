use gw_core::EntityKind;
use serde::{Deserialize, Serialize};

use crate::sidecar::SidecarConfig;

/// Configuration for Stage-1 rule detection and optional Stage-2 Presidio sidecar.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DetectorConfig {
    pub enabled_kinds: Vec<EntityKind>,
    pub min_score: f32,
    pub allow_list: Vec<String>,
    pub custom_terms: Vec<String>,
    pub sidecar: SidecarConfig,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            enabled_kinds: vec![
                EntityKind::Email,
                EntityKind::Phone,
                EntityKind::IpV4,
                EntityKind::IpV6,
                EntityKind::ApiKey,
                EntityKind::BearerToken,
                EntityKind::Jwt,
                EntityKind::PrivateKey,
                EntityKind::DbPassword,
                EntityKind::Imsi,
                EntityKind::Imei,
                EntityKind::Msisdn,
                EntityKind::CellId,
                EntityKind::Tac,
                EntityKind::CustomTerm,
                EntityKind::Person,
                EntityKind::Location,
                EntityKind::Organization,
                EntityKind::CreditCard,
                EntityKind::MacAddress,
            ],
            min_score: 0.7,
            allow_list: vec![
                "127.0.0.1".to_owned(),
                "0.0.0.0".to_owned(),
                "::1".to_owned(),
                "localhost".to_owned(),
            ],
            custom_terms: Vec::new(),
            sidecar: SidecarConfig::default(),
        }
    }
}
