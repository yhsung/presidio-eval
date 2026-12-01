use crate::vault::SessionVault;

const TOKEN_PREFIX: &str = "__PII_";
const MAX_TOKEN_HOLD_BYTES: usize = 64;

/// Streaming holdback buffer for SSE text deltas.
///
/// Buffers trailing partial surrogate prefixes across arbitrary chunk boundaries so
/// surrogates like `__PII_EMAIL_1__` or `pii-1@example.invalid` are never emitted
/// half-split without being unmasked.
#[derive(Debug, Default, Clone)]
pub struct HoldbackBuffer {
    pending: String,
}

impl HoldbackBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Pushes an incoming text chunk and returns the safe prefix already unmasked.
    pub fn push(&mut self, chunk: &str, vault: &SessionVault) -> String {
        if chunk.is_empty() && self.pending.is_empty() {
            return String::new();
        }
        self.pending.push_str(chunk);

        let split_idx = holdback_split_index(&self.pending, vault);
        if split_idx == 0 {
            return String::new();
        }

        let safe = vault.unmask_text(&self.pending[..split_idx]);
        self.pending.drain(..split_idx);
        safe
    }

    /// Flushes and unmasks any remaining buffered bytes at stream completion.
    pub fn finish(&mut self, vault: &SessionVault) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let out = vault.unmask_text(&self.pending);
        self.pending.clear();
        out
    }
}

fn holdback_split_index(s: &str, vault: &SessionVault) -> usize {
    if s.is_empty() {
        return 0;
    }

    let max_unit = MAX_TOKEN_HOLD_BYTES.max(vault.max_surrogate_len());
    let lookback = max_unit.saturating_mul(2);
    let mut idx = s.len().saturating_sub(lookback);
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }

    while idx < s.len() {
        let suffix = &s[idx..];

        // 1. If `suffix` could still grow into a token (`__PII_...`) or a longer active
        //    surrogate in the vault, hold from `idx`.
        if is_potential_token_prefix(suffix) || is_proper_surrogate_prefix(suffix, vault) {
            return idx;
        }

        // 2. If a complete closed token or active surrogate starts right at `idx`,
        //    consume it whole so its trailing characters (e.g. `__` or `1`) are not
        //    misread as the start of a new prefix.
        if let Some(advance) = complete_match_len(suffix, vault) {
            idx += advance;
            continue;
        }

        if let Some(ch) = suffix.chars().next() {
            idx += ch.len_utf8();
        } else {
            break;
        }
    }

    s.len()
}

fn is_proper_surrogate_prefix(suffix: &str, vault: &SessionVault) -> bool {
    if suffix.len() >= vault.max_surrogate_len() {
        return false;
    }
    vault
        .active_surrogates()
        .any(|sur| sur.len() > suffix.len() && sur.starts_with(suffix))
}

fn complete_match_len(s: &str, vault: &SessionVault) -> Option<usize> {
    let mut best: Option<usize> = closed_token_len(s);

    for sur in vault.active_surrogates() {
        if s.starts_with(sur) {
            best = Some(best.map_or(sur.len(), |b| b.max(sur.len())));
        }
    }

    best
}

fn closed_token_len(s: &str) -> Option<usize> {
    let rest = s.strip_prefix(TOKEN_PREFIX)?;
    let limit = rest.len().min(MAX_TOKEN_HOLD_BYTES - TOKEN_PREFIX.len());
    let bytes = rest.as_bytes();
    let mut cur = 0usize;
    while cur + 1 < limit {
        if bytes[cur] == b'_' && bytes[cur + 1] == b'_' {
            if cur > 0 {
                return Some(TOKEN_PREFIX.len() + cur + 2);
            }
            return None;
        }
        if !(bytes[cur].is_ascii_uppercase() || bytes[cur].is_ascii_digit() || bytes[cur] == b'_') {
            return None;
        }
        cur += 1;
    }
    None
}

fn is_potential_token_prefix(suffix: &str) -> bool {
    if suffix.is_empty() || suffix.len() > MAX_TOKEN_HOLD_BYTES {
        return false;
    }
    if TOKEN_PREFIX.starts_with(suffix) && suffix.len() < TOKEN_PREFIX.len() {
        return true;
    }
    if suffix == TOKEN_PREFIX {
        return true;
    }
    if let Some(rest) = suffix.strip_prefix(TOKEN_PREFIX) {
        if rest.is_empty() {
            return true;
        }
        let valid_chars = rest
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !valid_chars {
            return false;
        }
        return !rest.contains("__");
    }
    false
}
