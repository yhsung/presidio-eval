pub mod entity;
pub mod error;
pub mod exfil;
pub mod json_rehydrate;
pub mod secret;
pub mod sse_holdback;
pub mod vault;

pub use entity::{resolve_overlaps, DetectionSource, EntityKind, Span};
pub use error::CoreError;
pub use exfil::{ExfilPolicy, ExfilVerdict};
pub use json_rehydrate::{mask_json_value, rehydrate_tool_arguments, unmask_json_value};
pub use secret::SecretText;
pub use sse_holdback::HoldbackBuffer;
pub use vault::{is_token_surrogate, SessionVault, SurrogateStyle, VaultStore};
