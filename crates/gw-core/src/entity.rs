use std::cmp::Reverse;

use serde::{Deserialize, Serialize};

/// Supported sensitive entity categories across Stage-1 rules and Stage-2 NER.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EntityKind {
    Email,
    Phone,
    IpV4,
    IpV6,
    ApiKey,
    BearerToken,
    Jwt,
    PrivateKey,
    DbPassword,
    Imsi,
    Imei,
    Msisdn,
    CellId,
    Tac,
    CustomTerm,
    Person,
    Location,
    Organization,
    CreditCard,
    MacAddress,
}

impl EntityKind {
    /// Returns the short uppercase tag embedded in `__PII_<TAG>_<N>__` surrogates.
    pub fn tag(self) -> &'static str {
        match self {
            Self::Email => "EMAIL",
            Self::Phone => "PHONE",
            Self::IpV4 => "IP",
            Self::IpV6 => "IPV6",
            Self::ApiKey => "API_KEY",
            Self::BearerToken => "BEARER",
            Self::Jwt => "JWT",
            Self::PrivateKey => "PRIVATE_KEY",
            Self::DbPassword => "DB_PASSWORD",
            Self::Imsi => "IMSI",
            Self::Imei => "IMEI",
            Self::Msisdn => "MSISDN",
            Self::CellId => "CELL_ID",
            Self::Tac => "TAC",
            Self::CustomTerm => "CUSTOM",
            Self::Person => "PERSON",
            Self::Location => "LOCATION",
            Self::Organization => "ORG",
            Self::CreditCard => "CREDIT_CARD",
            Self::MacAddress => "MAC",
        }
    }
}

/// Identifies which detection layer produced a [`Span`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionSource {
    Stage1Rule,
    Stage1Dictionary,
    Stage2Presidio,
}

/// Byte-offset span of a detected sensitive entity in UTF-8 text.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: EntityKind,
    pub score: f32,
    pub source: DetectionSource,
}

/// Resolves overlapping or out-of-bounds spans deterministically.
///
/// Priority: higher `score` -> longer byte span -> earlier `start` -> `kind` order.
/// Returned spans are non-overlapping and sorted by `start` ascending.
pub fn resolve_overlaps(spans: Vec<Span>, text_len: usize) -> Vec<Span> {
    let mut valid: Vec<Span> = spans
        .into_iter()
        .filter(|s| s.start < s.end && s.end <= text_len)
        .collect();

    valid.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    let mut chosen: Vec<Span> = Vec::with_capacity(valid.len());
    for candidate in valid {
        let overlaps = chosen
            .iter()
            .any(|existing| candidate.start < existing.end && candidate.end > existing.start);
        if !overlaps {
            chosen.push(candidate);
        }
    }

    chosen.sort_by_key(|s| (s.start, Reverse(s.end)));
    chosen
}
