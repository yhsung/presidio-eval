use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use aho_corasick::{AhoCorasick, MatchKind};
use serde::{Deserialize, Serialize};

use crate::entity::{resolve_overlaps, EntityKind, Span};
use crate::error::CoreError;
use crate::secret::SecretText;

/// Controls how sensitive values are represented on the outbound LLM path.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SurrogateStyle {
    /// Deterministic bounded tokens such as `__PII_EMAIL_1__`.
    #[default]
    Token,
    /// Syntax-valid surrogates (e.g. RFC 5737 IPs, `example.invalid` emails) where supported.
    FormatPreserving,
}

/// Per-session reversible mapping between real sensitive values and deterministic surrogates.
pub struct SessionVault {
    session_id: String,
    style: SurrogateStyle,
    forward: HashMap<SecretText, String>,
    reverse: HashMap<String, SecretText>,
    counters: HashMap<EntityKind, u32>,
    ac: Option<AhoCorasick>,
    ac_values: Vec<SecretText>,
    max_surrogate_len: usize,
}

impl fmt::Debug for SessionVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionVault")
            .field("session_id", &self.session_id)
            .field("style", &self.style)
            .field("entry_count", &self.reverse.len())
            .finish()
    }
}

impl SessionVault {
    /// Creates an empty vault for the given `session_id` and surrogate style.
    pub fn new(session_id: impl Into<String>, style: SurrogateStyle) -> Self {
        Self {
            session_id: session_id.into(),
            style,
            forward: HashMap::new(),
            reverse: HashMap::new(),
            counters: HashMap::new(),
            ac: None,
            ac_values: Vec::new(),
            max_surrogate_len: 0,
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn style(&self) -> SurrogateStyle {
        self.style
    }

    pub fn len(&self) -> usize {
        self.reverse.len()
    }

    pub fn is_empty(&self) -> bool {
        self.reverse.is_empty()
    }

    /// Returns an iterator over all surrogate strings currently registered in this session.
    pub fn active_surrogates(&self) -> impl Iterator<Item = &str> {
        self.reverse.keys().map(String::as_str)
    }

    /// Returns the maximum byte length among all active surrogates in this session.
    pub fn max_surrogate_len(&self) -> usize {
        self.max_surrogate_len
    }

    /// Looks up the deterministic surrogate for `secret`, inserting a new one if absent.
    pub fn get_or_insert(
        &mut self,
        kind: EntityKind,
        secret: SecretText,
    ) -> Result<String, CoreError> {
        if let Some(existing) = self.forward.get(&secret) {
            return Ok(existing.clone());
        }

        let counter = self.counters.entry(kind).or_insert(0);
        *counter += 1;
        let idx = *counter;

        let surrogate = format_surrogate(self.style, kind, idx);
        if let Some(existing_secret) = self.reverse.get(&surrogate) {
            if existing_secret != &secret {
                return Err(CoreError::SurrogateCollision { surrogate });
            }
        }

        self.max_surrogate_len = self.max_surrogate_len.max(surrogate.len());
        self.forward.insert(secret.clone(), surrogate.clone());
        self.reverse.insert(surrogate.clone(), secret);
        self.rebuild_automaton();

        Ok(surrogate)
    }

    /// Replaces detected non-overlapping spans in `text` with deterministic surrogates.
    ///
    /// Existing `__PII_*__` tokens and registered surrogates are skipped to guarantee
    /// idempotency across multiple conversation turns.
    pub fn mask_text(&mut self, text: &str, spans: &[Span]) -> Result<String, CoreError> {
        if text.is_empty() || spans.is_empty() {
            return Ok(text.to_owned());
        }

        let resolved = resolve_overlaps(spans.to_vec(), text.len());
        if resolved.is_empty() {
            return Ok(text.to_owned());
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;

        for span in resolved {
            if span.start < cursor
                || !text.is_char_boundary(span.start)
                || !text.is_char_boundary(span.end)
            {
                continue;
            }

            let slice = &text[span.start..span.end];
            if self.reverse.contains_key(slice) || is_token_surrogate(slice) {
                continue;
            }

            out.push_str(&text[cursor..span.start]);
            let surrogate = self.get_or_insert(span.kind, SecretText::new(slice))?;
            out.push_str(&surrogate);
            cursor = span.end;
        }

        out.push_str(&text[cursor..]);
        Ok(out)
    }

    /// Rehydrates all surrogates in `text` back to their local plaintext values in a single pass.
    pub fn unmask_text(&self, text: &str) -> String {
        let Some(ac) = &self.ac else {
            return text.to_owned();
        };
        if text.is_empty() {
            return String::new();
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for mat in ac.find_iter(text) {
            out.push_str(&text[cursor..mat.start()]);
            let secret = &self.ac_values[mat.pattern().as_usize()];
            out.push_str(secret.expose_for_local_boundary());
            cursor = mat.end();
        }
        out.push_str(&text[cursor..]);
        out
    }

    /// Clears and zeroizes all session secret mappings.
    pub fn clear(&mut self) {
        self.forward.clear();
        self.reverse.clear();
        self.counters.clear();
        self.ac = None;
        self.ac_values.clear();
        self.max_surrogate_len = 0;
    }

    fn rebuild_automaton(&mut self) {
        if self.reverse.is_empty() {
            self.ac = None;
            self.ac_values.clear();
            return;
        }

        let mut patterns = Vec::with_capacity(self.reverse.len());
        let mut values = Vec::with_capacity(self.reverse.len());
        for (surrogate, secret) in &self.reverse {
            patterns.push(surrogate.as_str());
            values.push(secret.clone());
        }

        if let Ok(ac) = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(patterns)
        {
            self.ac = Some(ac);
            self.ac_values = values;
        }
    }
}

fn format_surrogate(style: SurrogateStyle, kind: EntityKind, idx: u32) -> String {
    match style {
        SurrogateStyle::Token => format!("__PII_{}_{}__", kind.tag(), idx),
        SurrogateStyle::FormatPreserving => match kind {
            EntityKind::IpV4 => {
                if idx <= 254 {
                    format!("198.51.100.{idx}")
                } else if idx <= 508 {
                    format!("203.0.113.{}", idx - 254)
                } else {
                    format!("__PII_IP_{idx}__")
                }
            }
            EntityKind::Email => format!("pii-{idx}@example.invalid"),
            EntityKind::Phone | EntityKind::Msisdn => {
                if idx <= 9999 {
                    format!("+1555010{idx:04}")
                } else {
                    format!("+155501{idx:05}")
                }
            }
            _ => format!("__PII_{}_{}__", kind.tag(), idx),
        },
    }
}

/// Returns `true` if `s` is already formatted like a `__PII_<TAG>_<N>__` surrogate.
pub fn is_token_surrogate(s: &str) -> bool {
    if !(s.starts_with("__PII_") && s.ends_with("__") && s.len() > 8) {
        return false;
    }
    let body = &s[6..s.len() - 2];
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !body.contains("__")
}

/// Thread-safe registry of active [`SessionVault`] instances keyed by session ID.
#[derive(Debug)]
pub struct VaultStore {
    default_style: SurrogateStyle,
    sessions: RwLock<HashMap<String, Arc<RwLock<SessionVault>>>>,
}

impl VaultStore {
    /// Creates a new `VaultStore` with the given default [`SurrogateStyle`].
    pub fn new(default_style: SurrogateStyle) -> Self {
        Self {
            default_style,
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// Returns the vault for `session_id`, creating it if it does not exist.
    pub fn get_or_create_session(&self, session_id: &str) -> Arc<RwLock<SessionVault>> {
        {
            let guard = self
                .sessions
                .read()
                .expect("vault store read lock poisoned");
            if let Some(vault) = guard.get(session_id) {
                return Arc::clone(vault);
            }
        }

        let mut guard = self
            .sessions
            .write()
            .expect("vault store write lock poisoned");
        Arc::clone(guard.entry(session_id.to_owned()).or_insert_with(|| {
            Arc::new(RwLock::new(SessionVault::new(
                session_id,
                self.default_style,
            )))
        }))
    }

    /// Clears and removes the specified session vault, returning `true` if it existed.
    pub fn clear_session(&self, session_id: &str) -> bool {
        let removed = {
            let mut guard = self
                .sessions
                .write()
                .expect("vault store write lock poisoned");
            guard.remove(session_id)
        };
        if let Some(vault) = removed {
            if let Ok(mut inner) = vault.write() {
                inner.clear();
            }
            true
        } else {
            false
        }
    }

    /// Returns the number of currently active sessions.
    pub fn session_count(&self) -> usize {
        self.sessions
            .read()
            .expect("vault store read lock poisoned")
            .len()
    }
}
