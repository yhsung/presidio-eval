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
    attach_exfil_header, auth_header_presence, build_upstream_url, check_and_rehydrate_tool_value,
    copy_upstream_response_headers, forward_raw_response, forward_request_headers,
    is_sse_content_type, json_error_response, mask_json_leaves_in_session, mask_text_in_session,
    passthrough_request, unmask_text_in_session, ProxyState,
};
use crate::session::extract_session_id;
use crate::sse::{SseDecoder, SseEvent, SseFrame};

pub async fn handle_models_post(
    State(state): State<ProxyState>,
    Path(rest): Path<String>,
    uri: Uri,
    req: Request,
) -> Response {
    let upstream_path = format!("v1beta/models/{rest}");
    if !(rest.ends_with(":generateContent") || rest.ends_with(":streamGenerateContent")) {
        return passthrough_request(&state, &state.config.gemini_upstream, &upstream_path, req)
            .await;
    }

    let started = Instant::now();
    state.stats.record_request();
    let headers = req.headers().clone();
    let session_id = extract_session_id(&headers);
    let (has_auth, has_api_key) = auth_header_presence(&headers);
    let has_goog_key = headers.contains_key("x-goog-api-key");

    let body = match axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return json_error_response(StatusCode::BAD_REQUEST, "request body too large"),
    };

    let mut payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return json_error_response(StatusCode::BAD_REQUEST, "invalid JSON request body"),
    };

    if let Err(err) = mask_gemini_request(&state, &session_id, &mut payload).await {
        return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string());
    }

    let masked_bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(_) => return json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "encode error"),
    };

    // Never log `uri.query()` because Gemini clients may pass `?key=...` in the query string.
    let url = build_upstream_url(&state.config.gemini_upstream, &upstream_path, uri.query());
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
                route = "v1beta/models",
                has_authorization = has_auth,
                has_api_key = has_api_key || has_goog_key,
                elapsed_ms = started.elapsed().as_millis() as u64,
                error = %err,
                "gemini upstream request failed"
            );
            return json_error_response(StatusCode::BAD_GATEWAY, "upstream connection failed");
        }
    };

    let status = upstream_resp.status();
    if !status.is_success() {
        tracing::info!(
            route = "v1beta/models",
            status = status.as_u16(),
            has_authorization = has_auth,
            has_api_key = has_api_key || has_goog_key,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "gemini upstream returned non-2xx"
        );
        return forward_raw_response(upstream_resp).await;
    }

    let resp_headers = copy_upstream_response_headers(upstream_resp.headers());
    if is_sse_content_type(upstream_resp.headers()) {
        tracing::info!(
            route = "v1beta/models",
            status = status.as_u16(),
            stream = true,
            has_authorization = has_auth,
            has_api_key = has_api_key || has_goog_key,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "gemini SSE stream started"
        );
        return stream_gemini_sse(state, session_id, status, resp_headers, upstream_resp);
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

    let blocked = unmask_gemini_response(&state, &session_id, &mut resp_json);
    let mut final_headers = resp_headers;
    attach_exfil_header(&mut final_headers, blocked);

    let out_bytes = serde_json::to_vec(&resp_json).unwrap_or_default();
    tracing::info!(
        route = "v1beta/models",
        status = status.as_u16(),
        stream = false,
        exfil_blocked = blocked,
        has_authorization = has_auth,
        has_api_key = has_api_key || has_goog_key,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "gemini response rehydrated"
    );

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = final_headers;
    }
    builder
        .body(Body::from(out_bytes))
        .unwrap_or_else(|_| json_error_response(StatusCode::INTERNAL_SERVER_ERROR, "build error"))
}

pub async fn handle_fallback(
    State(state): State<ProxyState>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    passthrough_request(&state, &state.config.gemini_upstream, &rest, req).await
}

async fn mask_gemini_request(
    state: &ProxyState,
    session_id: &str,
    payload: &mut Value,
) -> Result<(), CoreError> {
    for sys_key in ["systemInstruction", "system_instruction"] {
        if let Some(parts) = payload
            .pointer_mut(&format!("/{sys_key}/parts"))
            .and_then(Value::as_array_mut)
        {
            mask_gemini_parts(state, session_id, parts).await?;
        }
    }

    if let Some(contents) = payload.get_mut("contents").and_then(Value::as_array_mut) {
        for content in contents {
            if let Some(parts) = content.get_mut("parts").and_then(Value::as_array_mut) {
                mask_gemini_parts(state, session_id, parts).await?;
            }
        }
    }

    Ok(())
}

async fn mask_gemini_parts(
    state: &ProxyState,
    session_id: &str,
    parts: &mut [Value],
) -> Result<(), CoreError> {
    for part in parts {
        if let Some(text) = part.get("text").and_then(Value::as_str) {
            let masked = mask_text_in_session(state, session_id, text).await?;
            part["text"] = Value::String(masked);
        }
        if let Some(args) = part.pointer_mut("/functionCall/args") {
            mask_json_leaves_in_session(state, session_id, args).await?;
        }
        if let Some(resp) = part.pointer_mut("/functionResponse/response") {
            mask_json_leaves_in_session(state, session_id, resp).await?;
        }
    }
    Ok(())
}

fn unmask_gemini_response(state: &ProxyState, session_id: &str, resp: &mut Value) -> bool {
    let mut any_blocked = false;
    if let Some(candidates) = resp.get_mut("candidates").and_then(Value::as_array_mut) {
        for cand in candidates {
            if let Some(parts) = cand
                .pointer_mut("/content/parts")
                .and_then(Value::as_array_mut)
            {
                for part in parts {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        part["text"] =
                            Value::String(unmask_text_in_session(state, session_id, text));
                    }
                    if let Some(fc) = part.get_mut("functionCall") {
                        let tool_name = fc
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned();
                        if let Some(args) = fc.get_mut("args") {
                            if check_and_rehydrate_tool_value(state, session_id, &tool_name, args) {
                                any_blocked = true;
                            }
                        }
                    }
                }
            }
        }
    }
    any_blocked
}

fn stream_gemini_sse(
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
        let mut holdbacks: HashMap<u64, HoldbackBuffer> = HashMap::new();

        while let Some(chunk_res) = byte_stream.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(err) => {
                    let _ = tx.send(Err(std::io::Error::other(err.to_string()))).await;
                    return;
                }
            };

            for frame in decoder.push(&chunk) {
                if !emit_gemini_frame(&tx, &state, &session_id, &mut holdbacks, frame).await {
                    return;
                }
            }
        }

        for frame in decoder.finish() {
            if !emit_gemini_frame(&tx, &state, &session_id, &mut holdbacks, frame).await {
                return;
            }
        }

        // Flush any leftover buffered surrogate prefix if the stream ended without finishReason.
        let mut trailing_cands = Vec::new();
        for (idx, mut hb) in holdbacks {
            let rem = {
                let vault_arc = state.vault_store.get_or_create_session(&session_id);
                let vault = vault_arc.read().expect("vault read lock poisoned");
                hb.finish(&vault)
            };
            if !rem.is_empty() {
                trailing_cands.push(json!({
                    "index": idx,
                    "content": { "role": "model", "parts": [{ "text": rem }] }
                }));
            }
        }
        if !trailing_cands.is_empty() {
            let flush_ev = SseEvent {
                data_lines: vec![json!({ "candidates": trailing_cands }).to_string()],
                ..Default::default()
            };
            let _ = tx.send(Ok(flush_ev.to_bytes())).await;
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

async fn emit_gemini_frame(
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    state: &ProxyState,
    session_id: &str,
    holdbacks: &mut HashMap<u64, HoldbackBuffer>,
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

    if let Some(candidates) = val.get_mut("candidates").and_then(Value::as_array_mut) {
        for (pos, cand) in candidates.iter_mut().enumerate() {
            let c_idx = cand
                .get("index")
                .and_then(Value::as_u64)
                .unwrap_or(pos as u64);
            let finished = cand
                .get("finishReason")
                .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));

            let mut saw_text_part = false;
            if let Some(parts) = cand
                .pointer_mut("/content/parts")
                .and_then(Value::as_array_mut)
            {
                for part in parts {
                    if let Some(chunk) = part.get("text").and_then(Value::as_str) {
                        saw_text_part = true;
                        let hb = holdbacks.entry(c_idx).or_default();
                        let mut safe = {
                            let vault_arc = state.vault_store.get_or_create_session(session_id);
                            let vault = vault_arc.read().expect("vault read lock poisoned");
                            hb.push(chunk, &vault)
                        };
                        if finished {
                            let rem = {
                                let vault_arc = state.vault_store.get_or_create_session(session_id);
                                let vault = vault_arc.read().expect("vault read lock poisoned");
                                hb.finish(&vault)
                            };
                            safe.push_str(&rem);
                        }
                        part["text"] = Value::String(safe);
                    }
                    if let Some(fc) = part.get_mut("functionCall") {
                        let tool_name = fc
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned();
                        if let Some(args) = fc.get_mut("args") {
                            check_and_rehydrate_tool_value(state, session_id, &tool_name, args);
                        }
                    }
                }
            }

            if finished {
                if let Some(mut hb) = holdbacks.remove(&c_idx) {
                    if !saw_text_part {
                        let rem = {
                            let vault_arc = state.vault_store.get_or_create_session(session_id);
                            let vault = vault_arc.read().expect("vault read lock poisoned");
                            hb.finish(&vault)
                        };
                        if !rem.is_empty() {
                            if let Some(parts) = cand
                                .pointer_mut("/content/parts")
                                .and_then(Value::as_array_mut)
                            {
                                parts.push(json!({ "text": rem }));
                            }
                        }
                    }
                }
            }
        }
    }

    let updated = ev.with_data(&val.to_string());
    tx.send(Ok(updated.to_bytes())).await.is_ok()
}
