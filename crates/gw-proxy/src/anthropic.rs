use std::collections::HashMap;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt;
use gw_core::{CoreError, HoldbackBuffer};
use serde_json::{json, Value};

use crate::proxy_http::{
    attach_exfil_header, auth_header_presence, build_upstream_url,
    check_and_rehydrate_tool_json_str, check_and_rehydrate_tool_value,
    copy_upstream_response_headers, forward_raw_response, forward_request_headers,
    is_sse_content_type, json_error_response, mask_json_leaves_in_session, mask_text_in_session,
    passthrough_request, unmask_text_in_session, ProxyState,
};
use crate::session::extract_session_id;
use crate::sse::{SseDecoder, SseEvent, SseFrame};

#[derive(Debug)]
enum AnthropicBlockState {
    Text { holdback: HoldbackBuffer },
    Thinking { holdback: HoldbackBuffer },
    ToolUse { name: String, raw_json: String },
}

pub async fn handle_messages(
    State(state): State<ProxyState>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_messages_inner(state, uri, headers, body, "v1/messages", true).await
}

pub async fn handle_count_tokens(
    State(state): State<ProxyState>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_messages_inner(state, uri, headers, body, "v1/messages/count_tokens", false).await
}

pub async fn handle_fallback(
    State(state): State<ProxyState>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    passthrough_request(&state, &state.config.anthropic_upstream, &rest, req).await
}

async fn handle_messages_inner(
    state: ProxyState,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    upstream_path: &str,
    rehydrate_response: bool,
) -> Response {
    let started = Instant::now();
    state.stats.record_request();
    let session_id = extract_session_id(&headers);
    let (has_auth, has_key) = auth_header_presence(&headers);

    let mut payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return json_error_response(StatusCode::BAD_REQUEST, "invalid JSON request body"),
    };

    if let Err(err) = mask_anthropic_request(&state, &session_id, &mut payload).await {
        return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string());
    }

    let masked_bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(_) => return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "encode error"),
    };

    let url = build_upstream_url(&state.config.anthropic_upstream, upstream_path, uri.query());
    let fwd_headers = forward_request_headers(&headers);

    let upstream_resp = match state
        .client
        .post(&url)
        .headers(fwd_headers)
        .body(masked_bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(
                route = upstream_path,
                has_authorization = has_auth,
                has_api_key = has_key,
                elapsed_ms = started.elapsed().as_millis() as u64,
                error = %err,
                "anthropic upstream request failed"
            );
            return json_error_response(StatusCode::BAD_GATEWAY, "upstream connection failed");
        }
    };

    let status = upstream_resp.status();
    if !status.is_success() || !rehydrate_response {
        tracing::info!(
            route = upstream_path,
            status = status.as_u16(),
            has_authorization = has_auth,
            has_api_key = has_key,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "anthropic request completed"
        );
        return forward_raw_response(upstream_resp).await;
    }

    let resp_headers = copy_upstream_response_headers(upstream_resp.headers());
    if is_sse_content_type(upstream_resp.headers()) {
        tracing::info!(
            route = upstream_path,
            status = status.as_u16(),
            stream = true,
            has_authorization = has_auth,
            has_api_key = has_key,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "anthropic SSE stream started"
        );
        return stream_anthropic_sse(state, session_id, status, resp_headers, upstream_resp);
    }

    let resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(_) => return json_error_response(StatusCode::BAD_GATEWAY, "failed reading upstream"),
    };

    let mut resp_json: Value = match serde_json::from_slice(&resp_bytes) {
        Ok(v) => v,
        Err(_) => {
            let mut builder = Response::builder().status(status);
            if let Some(h) = builder.headers_mut() {
                *h = resp_headers;
            }
            return builder.body(Body::from(resp_bytes)).unwrap_or_else(|_| {
                json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "build error")
            });
        }
    };

    let blocked = unmask_anthropic_response(&state, &session_id, &mut resp_json);
    let mut final_headers = resp_headers;
    attach_exfil_header(&mut final_headers, blocked);

    let out_bytes = serde_json::to_vec(&resp_json).unwrap_or_default();
    tracing::info!(
        route = upstream_path,
        status = status.as_u16(),
        stream = false,
        exfil_blocked = blocked,
        has_authorization = has_auth,
        has_api_key = has_key,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "anthropic response rehydrated"
    );

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = final_headers;
    }
    builder
        .body(Body::from(out_bytes))
        .unwrap_or_else(|_| json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "build error"))
}

async fn mask_anthropic_request(
    state: &ProxyState,
    session_id: &str,
    payload: &mut Value,
) -> Result<(), CoreError> {
    if let Some(system) = payload.get_mut("system") {
        mask_system_field(state, session_id, system).await?;
    }

    if let Some(messages) = payload.get_mut("messages").and_then(Value::as_array_mut) {
        for msg in messages {
            if let Some(content) = msg.get_mut("content") {
                mask_message_content(state, session_id, content).await?;
            }
        }
    }

    Ok(())
}

async fn mask_system_field(
    state: &ProxyState,
    session_id: &str,
    system: &mut Value,
) -> Result<(), CoreError> {
    match system {
        Value::String(s) => {
            *s = mask_text_in_session(state, session_id, s).await?;
        }
        Value::Array(blocks) => {
            for block in blocks {
                if let Some(text) = block.get("text").and_then(Value::as_str) {
                    let masked = mask_text_in_session(state, session_id, text).await?;
                    block["text"] = Value::String(masked);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

async fn mask_message_content(
    state: &ProxyState,
    session_id: &str,
    content: &mut Value,
) -> Result<(), CoreError> {
    let mut stack = vec![content];
    while let Some(node) = stack.pop() {
        match node {
            Value::String(s) => {
                *s = mask_text_in_session(state, session_id, s).await?;
            }
            Value::Array(blocks) => {
                for block in blocks {
                    let block_type = block.get("type").and_then(Value::as_str).unwrap_or("");
                    match block_type {
                        "text" => {
                            if let Some(s) = block.get("text").and_then(Value::as_str) {
                                let masked = mask_text_in_session(state, session_id, s).await?;
                                block["text"] = Value::String(masked);
                            }
                        }
                        "thinking" => {
                            if let Some(s) = block.get("thinking").and_then(Value::as_str) {
                                let masked = mask_text_in_session(state, session_id, s).await?;
                                block["thinking"] = Value::String(masked);
                            }
                        }
                        "tool_result" => {
                            if let Some(inner) = block.get_mut("content") {
                                stack.push(inner);
                            }
                        }
                        "tool_use" => {
                            if let Some(input) = block.get_mut("input") {
                                mask_json_leaves_in_session(state, session_id, input).await?;
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn unmask_anthropic_response(state: &ProxyState, session_id: &str, resp: &mut Value) -> bool {
    let mut any_blocked = false;
    if let Some(blocks) = resp.get_mut("content").and_then(Value::as_array_mut) {
        for block in blocks {
            let block_type = block.get("type").and_then(Value::as_str).unwrap_or("");
            match block_type {
                "text" => {
                    if let Some(s) = block.get("text").and_then(Value::as_str) {
                        block["text"] = Value::String(unmask_text_in_session(state, session_id, s));
                    }
                }
                "thinking" => {
                    if let Some(s) = block.get("thinking").and_then(Value::as_str) {
                        block["thinking"] =
                            Value::String(unmask_text_in_session(state, session_id, s));
                    }
                }
                "tool_use" => {
                    let tool_name = block
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    if let Some(input) = block.get_mut("input") {
                        if check_and_rehydrate_tool_value(state, session_id, &tool_name, input) {
                            any_blocked = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    any_blocked
}

fn stream_anthropic_sse(
    state: ProxyState,
    session_id: String,
    status: StatusCode,
    resp_headers: HeaderMap,
    upstream_resp: reqwest::Response,
) -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);

    tokio::spawn(async move {
        let mut byte_stream = upstream_resp.bytes_stream();
        let mut decoder = SseDecoder::new();
        let mut blocks: HashMap<u64, AnthropicBlockState> = HashMap::new();

        while let Some(chunk_res) = byte_stream.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(err) => {
                    let _ = tx.send(Err(std::io::Error::other(err.to_string()))).await;
                    return;
                }
            };

            for frame in decoder.push(&chunk) {
                if !emit_anthropic_frame(&tx, &state, &session_id, &mut blocks, frame).await {
                    return;
                }
            }
        }

        for frame in decoder.finish() {
            if !emit_anthropic_frame(&tx, &state, &session_id, &mut blocks, frame).await {
                return;
            }
        }
    });

    let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = resp_headers;
    }
    builder
        .body(Body::from_stream(body_stream))
        .unwrap_or_else(|_| json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "stream error"))
}

async fn emit_anthropic_frame(
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    state: &ProxyState,
    session_id: &str,
    blocks: &mut HashMap<u64, AnthropicBlockState>,
    frame: SseFrame,
) -> bool {
    let ev = match frame {
        SseFrame::Comment(_) => return tx.send(Ok(frame.to_bytes())).await.is_ok(),
        SseFrame::Event(ev) => ev,
    };

    let raw_data = ev.data();
    let Ok(mut val) = serde_json::from_str::<Value>(&raw_data) else {
        return tx.send(Ok(ev.to_bytes())).await.is_ok();
    };

    let msg_type = val
        .get("type")
        .and_then(Value::as_str)
        .or(ev.event.as_deref())
        .unwrap_or("");

    match msg_type {
        "content_block_start" => {
            if let Some(idx) = val.get("index").and_then(Value::as_u64) {
                let cb_type = val
                    .pointer("/content_block/type")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match cb_type {
                    "text" => {
                        blocks.insert(
                            idx,
                            AnthropicBlockState::Text {
                                holdback: HoldbackBuffer::new(),
                            },
                        );
                        if let Some(t) = val.pointer("/content_block/text").and_then(Value::as_str)
                        {
                            if !t.is_empty() {
                                let unmasked = unmask_text_in_session(state, session_id, t);
                                val["content_block"]["text"] = Value::String(unmasked);
                            }
                        }
                    }
                    "thinking" => {
                        blocks.insert(
                            idx,
                            AnthropicBlockState::Thinking {
                                holdback: HoldbackBuffer::new(),
                            },
                        );
                    }
                    "tool_use" => {
                        let name = val
                            .pointer("/content_block/name")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned();
                        blocks.insert(
                            idx,
                            AnthropicBlockState::ToolUse {
                                name: name.clone(),
                                raw_json: String::new(),
                            },
                        );
                        if let Some(input) = val.pointer_mut("/content_block/input") {
                            if input.as_object().is_some_and(|m| !m.is_empty()) {
                                check_and_rehydrate_tool_value(state, session_id, &name, input);
                            }
                        }
                    }
                    _ => {}
                }
            }
            send_json_event(tx, &ev, &val).await
        }
        "content_block_delta" => {
            let Some(idx) = val.get("index").and_then(Value::as_u64) else {
                return tx.send(Ok(ev.to_bytes())).await.is_ok();
            };
            let delta_type = val
                .pointer("/delta/type")
                .and_then(Value::as_str)
                .unwrap_or("");

            match (delta_type, blocks.get_mut(&idx)) {
                ("text_delta", Some(AnthropicBlockState::Text { holdback })) => {
                    let chunk = val
                        .pointer("/delta/text")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let vault_arc = state.vault_store.get_or_create_session(session_id);
                    let safe = {
                        let vault = vault_arc.read().expect("vault read lock poisoned");
                        holdback.push(chunk, &vault)
                    };
                    if safe.is_empty() {
                        return true;
                    }
                    val["delta"]["text"] = Value::String(safe);
                    send_json_event(tx, &ev, &val).await
                }
                ("thinking_delta", Some(AnthropicBlockState::Thinking { holdback })) => {
                    let chunk = val
                        .pointer("/delta/thinking")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let vault_arc = state.vault_store.get_or_create_session(session_id);
                    let safe = {
                        let vault = vault_arc.read().expect("vault read lock poisoned");
                        holdback.push(chunk, &vault)
                    };
                    if safe.is_empty() {
                        return true;
                    }
                    val["delta"]["thinking"] = Value::String(safe);
                    send_json_event(tx, &ev, &val).await
                }
                ("input_json_delta", Some(AnthropicBlockState::ToolUse { raw_json, .. })) => {
                    if let Some(part) = val.pointer("/delta/partial_json").and_then(Value::as_str) {
                        raw_json.push_str(part);
                    }
                    true
                }
                _ => tx.send(Ok(ev.to_bytes())).await.is_ok(),
            }
        }
        "content_block_stop" => {
            if let Some(idx) = val.get("index").and_then(Value::as_u64) {
                if let Some(block_state) = blocks.remove(&idx) {
                    match block_state {
                        AnthropicBlockState::Text { mut holdback } => {
                            let rem = {
                                let vault_arc = state.vault_store.get_or_create_session(session_id);
                                let vault = vault_arc.read().expect("vault read lock poisoned");
                                holdback.finish(&vault)
                            };
                            if !rem.is_empty() {
                                let delta_ev = SseEvent {
                                    event: Some("content_block_delta".to_owned()),
                                    data_lines: vec![json!({
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": { "type": "text_delta", "text": rem }
                                    })
                                    .to_string()],
                                    ..Default::default()
                                };
                                if tx.send(Ok(delta_ev.to_bytes())).await.is_err() {
                                    return false;
                                }
                            }
                        }
                        AnthropicBlockState::Thinking { mut holdback } => {
                            let rem = {
                                let vault_arc = state.vault_store.get_or_create_session(session_id);
                                let vault = vault_arc.read().expect("vault read lock poisoned");
                                holdback.finish(&vault)
                            };
                            if !rem.is_empty() {
                                let delta_ev = SseEvent {
                                    event: Some("content_block_delta".to_owned()),
                                    data_lines: vec![json!({
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": { "type": "thinking_delta", "thinking": rem }
                                    })
                                    .to_string()],
                                    ..Default::default()
                                };
                                if tx.send(Ok(delta_ev.to_bytes())).await.is_err() {
                                    return false;
                                }
                            }
                        }
                        AnthropicBlockState::ToolUse { name, raw_json } => {
                            if !raw_json.is_empty() {
                                let (rehydrated, _) = check_and_rehydrate_tool_json_str(
                                    state, session_id, &name, &raw_json,
                                );
                                let delta_ev = SseEvent {
                                    event: Some("content_block_delta".to_owned()),
                                    data_lines: vec![json!({
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": {
                                            "type": "input_json_delta",
                                            "partial_json": rehydrated
                                        }
                                    })
                                    .to_string()],
                                    ..Default::default()
                                };
                                if tx.send(Ok(delta_ev.to_bytes())).await.is_err() {
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
            tx.send(Ok(ev.to_bytes())).await.is_ok()
        }
        _ => tx.send(Ok(ev.to_bytes())).await.is_ok(),
    }
}

async fn send_json_event(
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    template: &SseEvent,
    val: &Value,
) -> bool {
    let updated = template.with_data(&val.to_string());
    tx.send(Ok(updated.to_bytes())).await.is_ok()
}
