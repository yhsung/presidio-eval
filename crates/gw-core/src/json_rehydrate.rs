use serde_json::Value;

use crate::error::CoreError;
use crate::vault::SessionVault;

/// Recursively applies `mask_fn` to every string leaf in `value`, leaving object keys intact.
pub fn mask_json_value(
    value: &mut Value,
    mask_fn: &mut impl FnMut(&str) -> Result<String, CoreError>,
) -> Result<(), CoreError> {
    match value {
        Value::String(s) => {
            *s = mask_fn(s)?;
        }
        Value::Array(items) => {
            for item in items {
                mask_json_value(item, mask_fn)?;
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                mask_json_value(val, mask_fn)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

/// Recursively unmasks every string leaf in `value` using `vault`, leaving object keys intact.
pub fn unmask_json_value(value: &mut Value, vault: &SessionVault) {
    match value {
        Value::String(s) => {
            *s = vault.unmask_text(s);
        }
        Value::Array(items) => {
            for item in items {
                unmask_json_value(item, vault);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                unmask_json_value(val, vault);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Parses a serialized JSON tool-argument string, unmasks all string leaves, and re-serializes.
///
/// Parsing before unmasking ensures secrets containing quotes, newlines, or backslashes
/// are properly escaped in the resulting JSON string.
pub fn rehydrate_tool_arguments(
    raw_json_args: &str,
    vault: &SessionVault,
) -> Result<String, CoreError> {
    if raw_json_args.trim().is_empty() {
        return Ok(raw_json_args.to_owned());
    }

    let mut parsed: Value =
        serde_json::from_str(raw_json_args).map_err(|err| CoreError::InvalidJson {
            line: err.line(),
            column: err.column(),
        })?;
    unmask_json_value(&mut parsed, vault);
    serde_json::to_string(&parsed).map_err(|err| CoreError::InvalidJson {
        line: err.line(),
        column: err.column(),
    })
}
