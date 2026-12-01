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
    check_and_rehydrate_tool_json_str, copy_upstream_response_headers, forward_raw_response,
    forward_request_headers, is_sse_content_type, json_error_response, mask_json_leaves_in_session,
    mask_text_in_session, passthrough_request, unmask_text_in_session, ProxyState,
};
use crate::session::extract_session_id;
use crate::sse::{SseDecoder, SseEvent, SseFrame};

pub async fn handle_responses(
    State(state): State<ProxyState>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_openai_endpoint(
        state,
        uri,
        headers,
        body,
        "responses",
        OpenAiWire::Responses,
    )
    .await
}

pub async fn handle_chat_completions(
    State(state): State<ProxyState>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_openai_endpoint(
        state,
        uri,
        headers,
        body,
        "chat/completions",
        OpenAiWire::ChatCompletions,
    )
    .await
}

pub async fn handle_fallback(
    State(state): State<ProxyState>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    let normalized = if state
        .config
        .openai_upstream
        .trim_end_matches('/')
        .ends_with("/v1")
    {
        rest.strip_prefix("v1/").unwrap_or(&rest)
    } else {
        rest.as_str()
    };
    passthrough_request(&state, &state.config.openai_upstream, normalized, req).await
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum OpenAiWire {
    Responses,
    ChatCompletions,
}

async fn handle_openai_endpoint(
    state: ProxyState,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    upstream_path: &str,
    wire: OpenAiWire,
) -> Response {
    let started = Instant::now();
    state.stats.record_request();
    let session_id = extract_session_id(&headers);
    let (has_auth, has_key) = auth_header_presence(&headers);

    let mut payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return json_error_response(StatusCode::BAD_REQUEST, "invalid JSON request body"),
    };

    let mask_res = match wire {
        OpenAiWire::Responses => mask_responses_request(&state, &session_id, &mut payload).await,
        OpenAiWire::ChatCompletions => mask_chat_request(&state, &session_id, &mut payload).await,
    };
    if let Err(err) = mask_res {
        return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string());
    }

    let masked_bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(_) => return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "encode error"),
    };

    let url = build_upstream_url(&state.config.openai_upstream, upstream_path, uri.query());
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
                "openai upstream request failed"
            );
            return json_error_response(StatusCode::BAD_GATEWAY, "upstream connection failed");
        }
    };

    let status = upstream_resp.status();
    if !status.is_success() {
        tracing::info!(
            route = upstream_path,
            status = status.as_u16(),
            has_authorization = has_auth,
            has_api_key = has_key,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "openai upstream returned non-2xx"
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
            "openai SSE stream started"
        );
        return stream_openai_sse(state, session_id, status, resp_headers, upstream_resp, wire);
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

    let blocked = match wire {
        OpenAiWire::Responses => unmask_responses_payload(&state, &session_id, &mut resp_json),
        OpenAiWire::ChatCompletions => unmask_chat_response(&state, &session_id, &mut resp_json),
    };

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
        "openai response rehydrated"
    );

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = final_headers;
    }
    builder
        .body(Body::from(out_bytes))
        .unwrap_or_else(|_| json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "build error"))
}

async fn mask_json_string_or_value(
    state: &ProxyState,
    session_id: &str,
    raw: &str,
) -> Result<String, CoreError> {
    if let Ok(mut parsed) = serde_json::from_str::<Value>(raw) {
        mask_json_leaves_in_session(state, session_id, &mut parsed).await?;
        Ok(parsed.to_string())
    } else {
        mask_text_in_session(state, session_id, raw).await
    }
}

async fn mask_responses_request(
    state: &ProxyState,
    session_id: &str,
    payload: &mut Value,
) -> Result<(), CoreError> {
    if let Some(instr) = payload.get("instructions").and_then(Value::as_str) {
        let masked = mask_text_in_session(state, session_id, instr).await?;
        payload["instructions"] = Value::String(masked);
    }

    let Some(input) = payload.get_mut("input") else {
        return Ok(());
    };

    match input {
        Value::String(s) => {
            *s = mask_text_in_session(state, session_id, s).await?;
        }
        Value::Array(items) => {
            for item in items {
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                match item_type {
                    "function_call" => {
                        if let Some(args) = item.get("arguments").and_then(Value::as_str) {
                            let masked = mask_json_string_or_value(state, session_id, args).await?;
                            item["arguments"] = Value::String(masked);
                        }
                    }
                    "function_call_output" => {
                        if let Some(output) = item.get_mut("output") {
                            mask_json_leaves_in_session(state, session_id, output).await?;
                        }
                    }
                    _ => {
                        if let Some(content) = item.get_mut("content") {
                            mask_openai_content(state, session_id, content).await?;
                        }
                    }
                }
            }
        }
        _ => {}
    }

    Ok(())
}

async fn mask_chat_request(
    state: &ProxyState,
    session_id: &str,
    payload: &mut Value,
) -> Result<(), CoreError> {
    if let Some(messages) = payload.get_mut("messages").and_then(Value::as_array_mut) {
        for msg in messages {
            if let Some(content) = msg.get_mut("content") {
                mask_openai_content(state, session_id, content).await?;
            }
            if let Some(tool_calls) = msg.get_mut("tool_calls").and_then(Value::as_array_mut) {
                for tc in tool_calls {
                    if let Some(args) = tc.pointer("/function/arguments").and_then(Value::as_str) {
                        let masked = mask_json_string_or_value(state, session_id, args).await?;
                        tc["function"]["arguments"] = Value::String(masked);
                    }
                }
            }
        }
    }
    Ok(())
}

async fn mask_openai_content(
    state: &ProxyState,
    session_id: &str,
    content: &mut Value,
) -> Result<(), CoreError> {
    match content {
        Value::String(s) => {
            *s = mask_text_in_session(state, session_id, s).await?;
        }
        Value::Array(parts) => {
            for part in parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    let masked = mask_text_in_session(state, session_id, text).await?;
                    part["text"] = Value::String(masked);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn unmask_responses_payload(state: &ProxyState, session_id: &str, resp: &mut Value) -> bool {
    let mut blocked = false;
    if let Some(s) = resp.get("output_text").and_then(Value::as_str) {
        resp["output_text"] = Value::String(unmask_text_in_session(state, session_id, s));
    }
    if let Some(items) = resp.get_mut("output").and_then(Value::as_array_mut) {
        for item in items {
            if unmask_responses_item(state, session_id, item) {
                blocked = true;
            }
        }
    }
    blocked
}

fn unmask_responses_item(state: &ProxyState, session_id: &str, item: &mut Value) -> bool {
    let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
    match item_type {
        "message" => {
            if let Some(parts) = item.get_mut("content").and_then(Value::as_array_mut) {
                for part in parts {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        part["text"] =
                            Value::String(unmask_text_in_session(state, session_id, text));
                    }
                }
            }
            false
        }
        "function_call" => {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            if let Some(args) = item.get("arguments").and_then(Value::as_str) {
                let (rehydrated, blocked) =
                    check_and_rehydrate_tool_json_str(state, session_id, &name, args);
                item["arguments"] = Value::String(rehydrated);
                return blocked;
            }
            false
        }
        _ => false,
    }
}

fn unmask_chat_response(state: &ProxyState, session_id: &str, resp: &mut Value) -> bool {
    let mut blocked = false;
    if let Some(choices) = resp.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices {
            if let Some(msg) = choice.get_mut("message") {
                if let Some(content) = msg.get("content").and_then(Value::as_str) {
                    msg["content"] =
                        Value::String(unmask_text_in_session(state, session_id, content));
                }
                if let Some(tool_calls) = msg.get_mut("tool_calls").and_then(Value::as_array_mut) {
                    for tc in tool_calls {
                        let name = tc
                            .pointer("/function/name")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned();
                        if let Some(args) =
                            tc.pointer("/function/arguments").and_then(Value::as_str)
                        {
                            let (rehydrated, is_blocked) =
                                check_and_rehydrate_tool_json_str(state, session_id, &name, args);
                            tc["function"]["arguments"] = Value::String(rehydrated);
                            if is_blocked {
                                blocked = true;
                            }
                        }
                    }
                }
            }
        }
    }
    blocked
}

#[derive(Default)]
struct ResponsesStreamState {
    text_holdbacks: HashMap<String, HoldbackBuffer>,
    fn_buffers: HashMap<String, String>,
    item_names: HashMap<String, String>,
}

#[derive(Default)]
struct ChatStreamState {
    text_holdbacks: HashMap<u64, HoldbackBuffer>,
    tool_buffers: HashMap<(u64, u64), (String, String)>,
}

fn stream_openai_sse(
    state: ProxyState,
    session_id: String,
    status: StatusCode,
    resp_headers: HeaderMap,
    upstream_resp: reqwest::Response,
    wire: OpenAiWire,
) -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);

    tokio::spawn(async move {
        let mut byte_stream = upstream_resp.bytes_stream();
        let mut decoder = SseDecoder::new();
        let mut resp_state = ResponsesStreamState::default();
        let mut chat_state = ChatStreamState::default();

        while let Some(chunk_res) = byte_stream.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(err) => {
                    let _ = tx.send(Err(std::io::Error::other(err.to_string()))).await;
                    return;
                }
            };

            for frame in decoder.push(&chunk) {
                let ok = match wire {
                    OpenAiWire::Responses => {
                        emit_responses_frame(&tx, &state, &session_id, &mut resp_state, frame).await
                    }
                    OpenAiWire::ChatCompletions => {
                        emit_chat_frame(&tx, &state, &session_id, &mut chat_state, frame).await
                    }
                };
                if !ok {
                    return;
                }
            }
        }

        for frame in decoder.finish() {
            let ok = match wire {
                OpenAiWire::Responses => {
                    emit_responses_frame(&tx, &state, &session_id, &mut resp_state, frame).await
                }
                OpenAiWire::ChatCompletions => {
                    emit_chat_frame(&tx, &state, &session_id, &mut chat_state, frame).await
                }
            };
            if !ok {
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

async fn emit_responses_frame(
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    state: &ProxyState,
    session_id: &str,
    stream_state: &mut ResponsesStreamState,
    frame: SseFrame,
) -> bool {
    let ev = match frame {
        SseFrame::Comment(_) => return tx.send(Ok(frame.to_bytes())).await.is_ok(),
        SseFrame::Event(ev) => ev,
    };

    let raw_data = ev.data();
    if raw_data.trim() == "[DONE]" {
        return tx.send(Ok(ev.to_bytes())).await.is_ok();
    }

    let Ok(mut val) = serde_json::from_str::<Value>(&raw_data) else {
        return tx.send(Ok(ev.to_bytes())).await.is_ok();
    };

    let ev_type = val
        .get("type")
        .and_then(Value::as_str)
        .or(ev.event.as_deref())
        .unwrap_or("");

    let item_key = val
        .get("item_id")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_owned();

    match ev_type {
        "response.output_item.added" => {
            if val.pointer("/item/type").and_then(Value::as_str) == Some("function_call") {
                if let (Some(id), Some(name)) = (
                    val.pointer("/item/id").and_then(Value::as_str),
                    val.pointer("/item/name").and_then(Value::as_str),
                ) {
                    stream_state
                        .item_names
                        .insert(id.to_owned(), name.to_owned());
                }
            }
            tx.send(Ok(ev.to_bytes())).await.is_ok()
        }
        "response.output_text.delta" => {
            let chunk = val.get("delta").and_then(Value::as_str).unwrap_or("");
            let holdback = stream_state.text_holdbacks.entry(item_key).or_default();
            let safe = {
                let vault_arc = state.vault_store.get_or_create_session(session_id);
                let vault = vault_arc.read().expect("vault read lock poisoned");
                holdback.push(chunk, &vault)
            };
            if safe.is_empty() {
                return true;
            }
            val["delta"] = Value::String(safe);
            send_sse_json(tx, &ev, &val).await
        }
        "response.output_text.done" => {
            if let Some(mut holdback) = stream_state.text_holdbacks.remove(&item_key) {
                let rem = {
                    let vault_arc = state.vault_store.get_or_create_session(session_id);
                    let vault = vault_arc.read().expect("vault read lock poisoned");
                    holdback.finish(&vault)
                };
                if !rem.is_empty() {
                    let mut delta_val = json!({
                        "type": "response.output_text.delta",
                        "item_id": item_key,
                        "delta": rem
                    });
                    if let Some(ci) = val.get("content_index") {
                        delta_val["content_index"] = ci.clone();
                    }
                    if let Some(oi) = val.get("output_index") {
                        delta_val["output_index"] = oi.clone();
                    }
                    let delta_ev = SseEvent {
                        event: Some("response.output_text.delta".to_owned()),
                        data_lines: vec![delta_val.to_string()],
                        ..Default::default()
                    };
                    if tx.send(Ok(delta_ev.to_bytes())).await.is_err() {
                        return false;
                    }
                }
            }
            if let Some(t) = val.get("text").and_then(Value::as_str) {
                val["text"] = Value::String(unmask_text_in_session(state, session_id, t));
            }
            send_sse_json(tx, &ev, &val).await
        }
        "response.function_call_arguments.delta" => {
            if let Some(chunk) = val.get("delta").and_then(Value::as_str) {
                stream_state
                    .fn_buffers
                    .entry(item_key)
                    .or_default()
                    .push_str(chunk);
            }
            true
        }
        "response.function_call_arguments.done" => {
            let buffered = stream_state
                .fn_buffers
                .remove(&item_key)
                .unwrap_or_default();
            let raw_args = if !buffered.is_empty() {
                buffered
            } else {
                val.get("arguments")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned()
            };
            let tool_name = stream_state
                .item_names
                .get(&item_key)
                .map(String::as_str)
                .unwrap_or("function_call");
            let (rehydrated, _) =
                check_and_rehydrate_tool_json_str(state, session_id, tool_name, &raw_args);

            if !rehydrated.is_empty() {
                let mut delta_val = json!({
                    "type": "response.function_call_arguments.delta",
                    "item_id": item_key,
                    "delta": rehydrated
                });
                if let Some(oi) = val.get("output_index") {
                    delta_val["output_index"] = oi.clone();
                }
                let delta_ev = SseEvent {
                    event: Some("response.function_call_arguments.delta".to_owned()),
                    data_lines: vec![delta_val.to_string()],
                    ..Default::default()
                };
                if tx.send(Ok(delta_ev.to_bytes())).await.is_err() {
                    return false;
                }
            }
            val["arguments"] = Value::String(rehydrated);
            send_sse_json(tx, &ev, &val).await
        }
        "response.output_item.done" => {
            if let Some(item) = val.get_mut("item") {
                unmask_responses_item(state, session_id, item);
            }
            send_sse_json(tx, &ev, &val).await
        }
        "response.completed" => {
            if let Some(resp) = val.get_mut("response") {
                unmask_responses_payload(state, session_id, resp);
            }
            send_sse_json(tx, &ev, &val).await
        }
        _ => tx.send(Ok(ev.to_bytes())).await.is_ok(),
    }
}

async fn emit_chat_frame(
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    state: &ProxyState,
    session_id: &str,
    stream_state: &mut ChatStreamState,
    frame: SseFrame,
) -> bool {
    let ev = match frame {
        SseFrame::Comment(_) => return tx.send(Ok(frame.to_bytes())).await.is_ok(),
        SseFrame::Event(ev) => ev,
    };

    let raw_data = ev.data();
    if raw_data.trim() == "[DONE]" {
        // Flush any pending text holdbacks before [DONE]
        for (idx, mut hb) in stream_state.text_holdbacks.drain() {
            let rem = {
                let vault_arc = state.vault_store.get_or_create_session(session_id);
                let vault = vault_arc.read().expect("vault read lock poisoned");
                hb.finish(&vault)
            };
            if !rem.is_empty() {
                let chunk_ev = SseEvent {
                    data_lines: vec![json!({
                        "choices": [{
                            "index": idx,
                            "delta": { "content": rem },
                            "finish_reason": Value::Null
                        }]
                    })
                    .to_string()],
                    ..Default::default()
                };
                if tx.send(Ok(chunk_ev.to_bytes())).await.is_err() {
                    return false;
                }
            }
        }
        return tx.send(Ok(ev.to_bytes())).await.is_ok();
    }

    let Ok(mut val) = serde_json::from_str::<Value>(&raw_data) else {
        return tx.send(Ok(ev.to_bytes())).await.is_ok();
    };

    let mut flushed_tool_calls: Vec<(u64, u64, String, String)> = Vec::new();
    let mut flushed_texts: Vec<(u64, String)> = Vec::new();

    if let Some(choices) = val.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices {
            let c_idx = choice.get("index").and_then(Value::as_u64).unwrap_or(0);
            let finished = choice.get("finish_reason").is_some_and(|v| !v.is_null());

            if let Some(delta) = choice.get_mut("delta") {
                if let Some(content) = delta.get("content").and_then(Value::as_str) {
                    let hb = stream_state.text_holdbacks.entry(c_idx).or_default();
                    let safe = {
                        let vault_arc = state.vault_store.get_or_create_session(session_id);
                        let vault = vault_arc.read().expect("vault read lock poisoned");
                        hb.push(content, &vault)
                    };
                    delta["content"] = Value::String(safe);
                }

                if let Some(tcs) = delta.get_mut("tool_calls").and_then(Value::as_array_mut) {
                    for tc in tcs {
                        let t_idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0);
                        let entry = stream_state
                            .tool_buffers
                            .entry((c_idx, t_idx))
                            .or_insert_with(|| ("unknown".to_owned(), String::new()));
                        if let Some(name) = tc.pointer("/function/name").and_then(Value::as_str) {
                            entry.0 = name.to_owned();
                        }
                        if let Some(args) =
                            tc.pointer("/function/arguments").and_then(Value::as_str)
                        {
                            entry.1.push_str(args);
                            tc["function"]["arguments"] = Value::String(String::new());
                        }
                    }
                }
            }

            if finished {
                if let Some(mut hb) = stream_state.text_holdbacks.remove(&c_idx) {
                    let rem = {
                        let vault_arc = state.vault_store.get_or_create_session(session_id);
                        let vault = vault_arc.read().expect("vault read lock poisoned");
                        hb.finish(&vault)
                    };
                    if !rem.is_empty() {
                        flushed_texts.push((c_idx, rem));
                    }
                }
                let keys: Vec<(u64, u64)> = stream_state
                    .tool_buffers
                    .keys()
                    .copied()
                    .filter(|(ci, _)| *ci == c_idx)
                    .collect();
                for k in keys {
                    if let Some((name, raw_args)) = stream_state.tool_buffers.remove(&k) {
                        if !raw_args.is_empty() {
                            let (rehydrated, _) = check_and_rehydrate_tool_json_str(
                                state, session_id, &name, &raw_args,
                            );
                            flushed_tool_calls.push((k.0, k.1, name, rehydrated));
                        }
                    }
                }
            }
        }
    }

    for (c_idx, rem) in flushed_texts {
        let extra = SseEvent {
            data_lines: vec![json!({
                "choices": [{
                    "index": c_idx,
                    "delta": { "content": rem },
                    "finish_reason": Value::Null
                }]
            })
            .to_string()],
            ..Default::default()
        };
        if tx.send(Ok(extra.to_bytes())).await.is_err() {
            return false;
        }
    }

    for (c_idx, t_idx, name, rehydrated) in flushed_tool_calls {
        let extra = SseEvent {
            data_lines: vec![json!({
                "choices": [{
                    "index": c_idx,
                    "delta": {
                        "tool_calls": [{
                            "index": t_idx,
                            "function": { "name": name, "arguments": rehydrated }
                        }]
                    },
                    "finish_reason": Value::Null
                }]
            })
            .to_string()],
            ..Default::default()
        };
        if tx.send(Ok(extra.to_bytes())).await.is_err() {
            return false;
        }
    }

    send_sse_json(tx, &ev, &val).await
}

async fn send_sse_json(
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    template: &SseEvent,
    val: &Value,
) -> bool {
    let updated = template.with_data(&val.to_string());
    tx.send(Ok(updated.to_bytes())).await.is_ok()
}
