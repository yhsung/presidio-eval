use thiserror::Error;

/// Errors returned by `gw-core` operations.
///
/// Error variants intentionally never embed raw secret values.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid JSON payload at line {line}, column {column}")]
    InvalidJson { line: usize, column: usize },

    #[error("surrogate collision detected for token {surrogate}")]
    SurrogateCollision { surrogate: String },

    #[error("exfiltration guard blocked tool call ({rule}): {reason}")]
    ExfiltrationBlocked { rule: String, reason: String },

    #[error("session not found: {session_id}")]
    SessionNotFound { session_id: String },

    #[error("configuration error: {0}")]
    ConfigError(String),
}
