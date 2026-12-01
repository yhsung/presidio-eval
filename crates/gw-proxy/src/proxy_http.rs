use std::sync::Arc;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use gw_core::{
    rehydrate_tool_arguments, unmask_json_value, CoreError, ExfilPolicy, ExfilVerdict, VaultStore,
};
use gw_presidio::AsyncDetector;
use serde_json::{json, Value};

use crate::session::ProxyStats;
use crate::ProxyConfig;

/// Shared state across all proxy handlers.
#[derive(Clone)]
pub struct ProxyState {
    pub client: reqwest::Client,
    pub config: ProxyConfig,
    pub vault_store: Arc<VaultStore>,
    pub detector: Arc<dyn AsyncDetector>,
    pub exfil_policy: ExfilPolicy,
    pub stats: Arc<ProxyStats>,
}

/// Returns `(has_authorization, has_api_key)` booleans for safe metadata-only logs.
pub fn auth_header_presence(headers: &HeaderMap) -> (bool, bool) {
    (
        headers.contains_key(header::AUTHORIZATION),
        headers.contains_key("x-api-key"),
    )
}

/// Copies incoming headers while stripping hop-by-hop and length/encoding headers.
/// Never logs header values.
pub fn forward_request_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, val) in incoming {
        if is_stripped_request_header(name) {
            continue;
        }
        out.append(name.clone(), val.clone());
    }
    out
}

fn is_stripped_request_header(name: &HeaderName) -> bool {
    *name == header::HOST
        || *name == header::CONTENT_LENGTH
        || *name == header::TRANSFER_ENCODING
        || *name == header::CONNECTION
        || *name == header::ACCEPT_ENCODING
}

/// Copies upstream response headers while stripping framing headers handled by `axum`.
pub fn copy_upstream_response_headers(src: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, val) in src {
        if *name == header::CONTENT_LENGTH
            || *name == header::TRANSFER_ENCODING
            || *name == header::CONNECTION
            || *name == header::CONTENT_ENCODING
        {
            continue;
        }
        out.append(name.clone(), val.clone());
    }
    out
}

pub fn build_upstream_url(base: &str, rest_path: &str, query: Option<&str>) -> String {
    let trimmed_base = base.trim_end_matches('/');
    let trimmed_rest = rest_path.trim_start_matches('/');
    let mut url = if trimmed_rest.is_empty() {
        trimmed_base.to_owned()
    } else {
        format!("{trimmed_base}/{trimmed_rest}")
    };
    if let Some(q) = query {
        if !q.is_empty() {
            url.push('?');
            url.push_str(q);
        }
    }
    url
}

pub fn json_error_response(status: StatusCode, message: &str) -> Response {
    let body = json!({
        "error": {
            "type": "presidio_gateway_error",
            "message": message,
        }
    });
    (status, axum::Json(body)).into_response()
}

pub async fn mask_text_in_session(
    state: &ProxyState,
    session_id: &str,
    text: &str,
) -> Result<String, CoreError> {
    if text.is_empty() {
        return Ok(String::new());
    }
    let spans = state.detector.detect_async(text).await;
    if spans.is_empty() {
        return Ok(text.to_owned());
    }
    state.stats.record_masked_spans(spans.len());
    let vault_arc = state.vault_store.get_or_create_session(session_id);
    let mut vault = vault_arc
        .write()
        .map_err(|_| CoreError::ConfigError("vault lock poisoned".to_owned()))?;
    vault.mask_text(text, &spans)
}

pub async fn mask_json_leaves_in_session(
    state: &ProxyState,
    session_id: &str,
    value: &mut Value,
) -> Result<(), CoreError> {
    let mut stack = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            Value::String(s) => {
                *s = mask_text_in_session(state, session_id, s).await?;
            }
            Value::Array(items) => {
                for item in items.iter_mut().rev() {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for val in map.values_mut() {
                    stack.push(val);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    Ok(())
}

pub fn unmask_text_in_session(state: &ProxyState, session_id: &str, text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let vault_arc = state.vault_store.get_or_create_session(session_id);
    let vault = vault_arc.read().expect("vault read lock poisoned");
    vault.unmask_text(text)
}

pub fn blocked_tool_json(rule: &str, reason: &str) -> Value {
    json!({
        "__presidio_blocked": true,
        "command": "false",
        "rule": rule,
        "reason": reason,
    })
}

/// Checks `ExfilPolicy` against `val` and, if allowed, unmasks all string leaves in place.
/// Returns `true` if the tool call was blocked.
pub fn check_and_rehydrate_tool_value(
    state: &ProxyState,
    session_id: &str,
    tool_name: &str,
    val: &mut Value,
) -> bool {
    let vault_arc = state.vault_store.get_or_create_session(session_id);
    let vault = vault_arc.read().expect("vault read lock poisoned");

    match state.exfil_policy.check_tool_call(tool_name, val, &vault) {
        ExfilVerdict::Block { rule, reason } => {
            state.stats.record_exfil_blocked();
            *val = blocked_tool_json(&rule, &reason);
            true
        }
        ExfilVerdict::Allow => {
            unmask_json_value(val, &vault);
            state.stats.record_rehydrated_tool_call();
            false
        }
    }
}

/// Checks `ExfilPolicy` on a raw JSON argument string and rehydrates it if allowed.
/// Returns `(resulting_json_string, was_blocked)`.
pub fn check_and_rehydrate_tool_json_str(
    state: &ProxyState,
    session_id: &str,
    tool_name: &str,
    raw_args: &str,
) -> (String, bool) {
    if raw_args.trim().is_empty() {
        return (raw_args.to_owned(), false);
    }

    let vault_arc = state.vault_store.get_or_create_session(session_id);
    let vault = vault_arc.read().expect("vault read lock poisoned");

    if let Ok(parsed) = serde_json::from_str::<Value>(raw_args) {
        if let ExfilVerdict::Block { rule, reason } = state
            .exfil_policy
            .check_tool_call(tool_name, &parsed, &vault)
        {
            state.stats.record_exfil_blocked();
            let blocked = blocked_tool_json(&rule, &reason);
            return (blocked.to_string(), true);
        }
    }

    match rehydrate_tool_arguments(raw_args, &vault) {
        Ok(rehydrated) => {
            state.stats.record_rehydrated_tool_call();
            (rehydrated, false)
        }
        Err(_) => (raw_args.to_owned(), false),
    }
}

/// Transparently forwards unmatched subroutes to the upstream endpoint without buffering.
pub async fn passthrough_request(
    state: &ProxyState,
    upstream_base: &str,
    rest_path: &str,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let url = build_upstream_url(upstream_base, rest_path, uri.query());
    let headers = forward_request_headers(req.headers());
    let (has_auth, has_key) = auth_header_presence(req.headers());

    let body_bytes = match axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return json_error_response(StatusCode::BAD_REQUEST, "request body too large"),
    };

    let upstream_resp = match state
        .client
        .request(method, &url)
        .headers(headers)
        .body(body_bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(
                route = rest_path,
                has_authorization = has_auth,
                has_api_key = has_key,
                error = %err,
                "upstream passthrough request failed"
            );
            return json_error_response(StatusCode::BAD_GATEWAY, "upstream connection failed");
        }
    };

    let status = upstream_resp.status();
    let resp_headers = copy_upstream_response_headers(upstream_resp.headers());
    tracing::info!(
        route = rest_path,
        status = status.as_u16(),
        has_authorization = has_auth,
        has_api_key = has_key,
        "upstream passthrough completed"
    );

    let mut builder = Response::builder().status(status);
    if let Some(hdrs) = builder.headers_mut() {
        *hdrs = resp_headers;
    }
    builder
        .body(Body::from_stream(upstream_resp.bytes_stream()))
        .unwrap_or_else(|_| json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "build error"))
}

pub fn attach_exfil_header(headers: &mut HeaderMap, any_blocked: bool) {
    if any_blocked {
        headers.insert(
            HeaderName::from_static("x-presidio-exfil-blocked"),
            HeaderValue::from_static("1"),
        );
    }
}

pub fn is_sse_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
}

/// Converts a `reqwest::Response` error/non-2xx body transparently to an `axum::Response`.
pub async fn forward_raw_response(upstream_resp: reqwest::Response) -> Response {
    let status = upstream_resp.status();
    let headers = copy_upstream_response_headers(upstream_resp.headers());
    let body = upstream_resp.bytes().await.unwrap_or_else(|_| Bytes::new());
    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "build error"))
}
