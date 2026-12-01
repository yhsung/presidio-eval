use std::collections::HashSet;
use std::net::Ipv6Addr;

use aho_corasick::{AhoCorasick, MatchKind};
use gw_core::{resolve_overlaps, DetectionSource, EntityKind, Span};
use regex::Regex;

use crate::config::DetectorConfig;
use crate::Detector;

/// High-speed Stage-1 rule and dictionary detector implemented in pure Rust.
pub struct Stage1Detector {
    enabled_kinds: HashSet<EntityKind>,
    min_score: f32,
    allow_list: HashSet<String>,
    custom_ac: Option<AhoCorasick>,
    pii_token_re: Regex,
    private_key_re: Regex,
    jwt_re: Regex,
    api_key_prefix_re: Regex,
    api_key_ctx_re: Regex,
    bearer_re: Regex,
    db_password_re: Regex,
    email_re: Regex,
    ipv4_re: Regex,
    ipv6_re: Regex,
    phone_re: Regex,
    imei_re: Regex,
    imsi_re: Regex,
    msisdn_re: Regex,
    cell_id_re: Regex,
    tac_re: Regex,
    mac_re: Regex,
}

impl Stage1Detector {
    /// Builds a [`Stage1Detector`] from `config`.
    pub fn new(config: DetectorConfig) -> Self {
        let enabled_kinds: HashSet<EntityKind> = config.enabled_kinds.into_iter().collect();
        let allow_list: HashSet<String> = config.allow_list.into_iter().collect();

        let non_empty_terms: Vec<String> = config
            .custom_terms
            .into_iter()
            .filter(|t| !t.trim().is_empty())
            .collect();

        let custom_ac = if non_empty_terms.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::LeftmostLongest)
                .build(non_empty_terms)
                .ok()
        };

        Self {
            enabled_kinds,
            min_score: config.min_score,
            allow_list,
            custom_ac,
            pii_token_re: Regex::new(r"__PII_[A-Z0-9_]+__").expect("valid regex"),
            private_key_re: Regex::new(
                r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
            )
            .expect("valid regex"),
            jwt_re: Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
                .expect("valid regex"),
            api_key_prefix_re: Regex::new(
                r"(?:sk-ant-[A-Za-z0-9_-]{12,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})",
            )
            .expect("valid regex"),
            api_key_ctx_re: Regex::new(
                r#"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']?([A-Za-z0-9_./-]{16,})["']?"#,
            )
            .expect("valid regex"),
            bearer_re: Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9._~+/-]{12,}=*)")
                .expect("valid regex"),
            db_password_re: Regex::new(
                r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:([^\s/@]{3,})@[^\s/]+",
            )
            .expect("valid regex"),
            email_re: Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
                .expect("valid regex"),
            ipv4_re: Regex::new(
                r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}",
            )
            .expect("valid regex"),
            ipv6_re: Regex::new(r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}")
                .expect("valid regex"),
            phone_re: Regex::new(
                r"(?:\+[1-9]\d{1,2}[-.\s]?\d{2,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}|09\d{2}[-\s]?\d{3}[-\s]?\d{3}|\(\d{3}\)[-\s]?\d{3}[-\s]?\d{4})",
            )
            .expect("valid regex"),
            imei_re: Regex::new(
                r"(?i)(?:^|[^a-z0-9])(?:[a-z0-9_]*_)?(?:imei|imeisv)\b\s*[:=#]?\s*([0-9]{15})\b",
            )
            .expect("valid regex"),
            imsi_re: Regex::new(
                r"(?i)(?:^|[^a-z0-9])(?:[a-z0-9_]*_)?(?:imsi|supi)\b\s*[:=#]?\s*([0-9]{14,15})\b",
            )
            .expect("valid regex"),
            msisdn_re: Regex::new(
                r"(?i)(?:^|[^a-z0-9])(?:[a-z0-9_]*_)?msisdn\b\s*[:=#]?\s*(\+?[0-9]{10,15})\b",
            )
            .expect("valid regex"),
            cell_id_re: Regex::new(
                r"(?i)(?:^|[^a-z0-9])(?:[a-z0-9_]*_)?(?:cell[_-]?id|cellid|ecgi|ncgi|eci|nci)\b\s*[:=#]?\s*((?:0x[0-9a-fA-F]{4,12})|[0-9]{5,12}|[0-9]{3}-[0-9]{2,3}-[0-9a-fA-F]{4,10})\b",
            )
            .expect("valid regex"),
            tac_re: Regex::new(
                r"(?i)(?:^|[^a-z0-9])(?:[a-z0-9_]*_)?tac\b\s*[:=#]?\s*((?:0x[0-9a-fA-F]{4,8})|[0-9]{4,8})\b",
            )
            .expect("valid regex"),
            mac_re: Regex::new(
                r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}",
            )
            .expect("valid regex"),
        }
    }

    fn is_enabled(&self, kind: EntityKind, score: f32) -> bool {
        self.enabled_kinds.contains(&kind) && score >= self.min_score
    }

    fn is_allowed_or_surrogate(
        &self,
        slice: &str,
        start: usize,
        end: usize,
        protected: &[(usize, usize)],
    ) -> bool {
        if self.allow_list.contains(slice) {
            return true;
        }
        protected.iter().any(|&(ps, pe)| start < pe && end > ps)
    }
}

impl Detector for Stage1Detector {
    fn detect(&self, text: &str) -> Vec<Span> {
        if text.is_empty() {
            return Vec::new();
        }

        let protected: Vec<(usize, usize)> = self
            .pii_token_re
            .find_iter(text)
            .map(|m| (m.start(), m.end()))
            .collect();

        let mut spans = Vec::new();

        let mut push_span =
            |start: usize, end: usize, kind: EntityKind, score: f32, source: DetectionSource| {
                if !self.is_enabled(kind, score) || start >= end || end > text.len() {
                    return;
                }
                let slice = &text[start..end];
                if self.is_allowed_or_surrogate(slice, start, end, &protected) {
                    return;
                }
                spans.push(Span {
                    start,
                    end,
                    kind,
                    score,
                    source,
                });
            };

        // 1. Private Key PEM blocks
        for m in self.private_key_re.find_iter(text) {
            push_span(
                m.start(),
                m.end(),
                EntityKind::PrivateKey,
                0.99,
                DetectionSource::Stage1Rule,
            );
        }

        // 2. JWT
        for m in self.jwt_re.find_iter(text) {
            if !has_ident_adjacent(text, m.start(), m.end(), true) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::Jwt,
                    0.95,
                    DetectionSource::Stage1Rule,
                );
            }
        }

        // 3. API Keys (prefix + context)
        for m in self.api_key_prefix_re.find_iter(text) {
            if !has_ident_adjacent(text, m.start(), m.end(), true) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::ApiKey,
                    0.95,
                    DetectionSource::Stage1Rule,
                );
            }
        }
        for caps in self.api_key_ctx_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let val = m.as_str();
                if !val.starts_with("__PII_")
                    && val
                        .bytes()
                        .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
                {
                    push_span(
                        m.start(),
                        m.end(),
                        EntityKind::ApiKey,
                        0.85,
                        DetectionSource::Stage1Rule,
                    );
                }
            }
        }

        // 4. Bearer token
        for caps in self.bearer_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::BearerToken,
                    0.92,
                    DetectionSource::Stage1Rule,
                );
            }
        }

        // 5. DB password in URI
        for caps in self.db_password_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::DbPassword,
                    0.93,
                    DetectionSource::Stage1Rule,
                );
            }
        }

        // 6. Email
        for m in self.email_re.find_iter(text) {
            let slice = m.as_str();
            if slice.ends_with(".invalid") {
                continue;
            }
            if !has_email_adjacent(text, m.start(), m.end()) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::Email,
                    0.92,
                    DetectionSource::Stage1Rule,
                );
            }
        }

        // 7. IPv4
        for m in self.ipv4_re.find_iter(text) {
            let slice = m.as_str();
            if is_test_or_loopback_ipv4(slice)
                || has_version_or_ip_adjacent(text, m.start(), m.end())
            {
                continue;
            }
            push_span(
                m.start(),
                m.end(),
                EntityKind::IpV4,
                0.90,
                DetectionSource::Stage1Rule,
            );
        }

        // 8. IPv6
        for m in self.ipv6_re.find_iter(text) {
            let slice = m.as_str();
            if slice == "::1"
                || slice == "::"
                || has_hex_or_colon_adjacent(text, m.start(), m.end())
            {
                continue;
            }
            if slice.parse::<Ipv6Addr>().is_ok() {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::IpV6,
                    0.88,
                    DetectionSource::Stage1Rule,
                );
            }
        }

        // 9. Phone
        for m in self.phone_re.find_iter(text) {
            if has_digit_adjacent(text, m.start(), m.end()) {
                continue;
            }
            let digits = m.as_str().bytes().filter(|b| b.is_ascii_digit()).count();
            if (9..=15).contains(&digits) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::Phone,
                    0.82,
                    DetectionSource::Stage1Rule,
                );
            }
        }

        // 10. Telecom / Modem fields
        for caps in self.imei_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                if is_valid_luhn(m.as_str()) {
                    push_span(
                        m.start(),
                        m.end(),
                        EntityKind::Imei,
                        0.96,
                        DetectionSource::Stage1Rule,
                    );
                }
            }
        }
        for caps in self.imsi_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::Imsi,
                    0.95,
                    DetectionSource::Stage1Rule,
                );
            }
        }
        for caps in self.msisdn_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::Msisdn,
                    0.95,
                    DetectionSource::Stage1Rule,
                );
            }
        }
        for caps in self.cell_id_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::CellId,
                    0.90,
                    DetectionSource::Stage1Rule,
                );
            }
        }
        for caps in self.tac_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                push_span(
                    m.start(),
                    m.end(),
                    EntityKind::Tac,
                    0.88,
                    DetectionSource::Stage1Rule,
                );
            }
        }

        // 10b. IEEE 802 MAC Address
        for m in self.mac_re.find_iter(text) {
            let slice = m.as_str();
            if is_zero_or_broadcast_mac(slice) || has_mac_adjacent(text, m.start(), m.end()) {
                continue;
            }
            push_span(
                m.start(),
                m.end(),
                EntityKind::MacAddress,
                0.91,
                DetectionSource::Stage1Rule,
            );
        }

        // 11. Custom dictionary terms
        if let Some(ac) = &self.custom_ac {
            for m in ac.find_iter(text) {
                if !has_word_adjacent(text, m.start(), m.end()) {
                    push_span(
                        m.start(),
                        m.end(),
                        EntityKind::CustomTerm,
                        0.94,
                        DetectionSource::Stage1Dictionary,
                    );
                }
            }
        }

        resolve_overlaps(spans, text.len())
    }
}

fn prev_char(text: &str, start: usize) -> Option<char> {
    text[..start].chars().next_back()
}

fn next_char(text: &str, end: usize) -> Option<char> {
    text[end..].chars().next()
}

fn has_ident_adjacent(text: &str, start: usize, end: usize, include_dash: bool) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || (include_dash && c == '-');
    prev_char(text, start).is_some_and(is_ident) || next_char(text, end).is_some_and(is_ident)
}

fn has_email_adjacent(text: &str, start: usize, end: usize) -> bool {
    let left = prev_char(text, start)
        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'));
    let right =
        next_char(text, end).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    left || right
}

fn has_version_or_ip_adjacent(text: &str, start: usize, end: usize) -> bool {
    if let Some(p) = prev_char(text, start) {
        if p.is_ascii_digit() || p == '.' {
            return true;
        }
        if matches!(p, 'v' | 'V') {
            let before_v = text[..start - 1].chars().next_back();
            if before_v.is_none_or(|c| !c.is_ascii_alphanumeric()) {
                return true;
            }
        }
    }
    if let Some(n) = next_char(text, end) {
        if n.is_ascii_digit() {
            return true;
        }
        if n == '.' {
            let after_dot = text[end + 1..].chars().next();
            if after_dot.is_some_and(|c| c.is_ascii_alphanumeric()) {
                return true;
            }
        }
    }
    false
}

fn has_hex_or_colon_adjacent(text: &str, start: usize, end: usize) -> bool {
    let is_v6 = |c: char| c.is_ascii_hexdigit() || c == ':';
    prev_char(text, start).is_some_and(is_v6) || next_char(text, end).is_some_and(is_v6)
}

fn has_mac_adjacent(text: &str, start: usize, end: usize) -> bool {
    let is_mac = |c: char| c.is_ascii_hexdigit() || matches!(c, ':' | '-');
    prev_char(text, start).is_some_and(is_mac) || next_char(text, end).is_some_and(is_mac)
}

fn is_zero_or_broadcast_mac(mac: &str) -> bool {
    let lower = mac.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "00:00:00:00:00:00" | "ff:ff:ff:ff:ff:ff" | "00-00-00-00-00-00" | "ff-ff-ff-ff-ff-ff"
    )
}

fn has_digit_adjacent(text: &str, start: usize, end: usize) -> bool {
    prev_char(text, start).is_some_and(|c| c.is_ascii_digit())
        || next_char(text, end).is_some_and(|c| c.is_ascii_digit())
}

fn has_word_adjacent(text: &str, start: usize, end: usize) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    prev_char(text, start).is_some_and(is_word) || next_char(text, end).is_some_and(is_word)
}

pub fn is_test_or_loopback_ipv4(ip: &str) -> bool {
    ip == "127.0.0.1"
        || ip == "0.0.0.0"
        || ip.starts_with("198.51.100.")
        || ip.starts_with("203.0.113.")
        || ip.starts_with("192.0.2.")
}

/// Validates a numeric string with the Luhn checksum algorithm (used for 15-digit IMEIs).
pub fn is_valid_luhn(digits: &str) -> bool {
    if digits.len() != 15 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    for (idx, b) in digits.bytes().rev().enumerate() {
        let mut d = u32::from(b - b'0');
        if idx % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}
