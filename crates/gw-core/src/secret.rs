use std::fmt;
use std::hash::{Hash, Hasher};

use zeroize::Zeroizing;

/// Newtype wrapper around sensitive plaintext stored in the local vault.
///
/// Intentionally does not implement `Display` or `serde::Serialize`, and its
/// `Debug` output always redacts the underlying value to prevent accidental
/// plaintext leakage into logs or error messages.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(Zeroizing<String>);

impl Hash for SecretText {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl SecretText {
    /// Creates a new `SecretText` owning the sensitive string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Returns the byte length of the underlying secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the underlying secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Explicit escape hatch for local-boundary rehydration (e.g., local tool execution).
    pub fn expose_for_local_boundary(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretText([REDACTED; len={}])", self.0.len())
    }
}
