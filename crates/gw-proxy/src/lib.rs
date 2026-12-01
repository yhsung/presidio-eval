pub mod anthropic;
pub mod gemini;
pub mod openai;
pub mod proxy_http;
pub mod session;
pub mod sse;

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use gw_core::{unmask_json_value, ExfilPolicy, SurrogateStyle, VaultStore};
use gw_presidio::{AsyncDetector, DetectorConfig, HybridDetector};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::proxy_http::{check_and_rehydrate_tool_value, mask_json_leaves_in_session, ProxyState};
use crate::session::{extract_session_id, ProxyStats};

/// Configuration for the local reverse proxy gateway.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub bind_addr: String,
    pub anthropic_upstream: String,
    pub openai_upstream: String,
    pub gemini_upstream: String,
    pub surrogate_style: SurrogateStyle,
    pub exfil_guard: bool,
    pub detector: DetectorConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8787".to_owned(),
            anthropic_upstream: "https://api.anthropic.com".to_owned(),
            openai_upstream: "https://api.openai.com/v1".to_owned(),
            gemini_upstream: "https://generativelanguage.googleapis.com".to_owned(),
            surrogate_style: SurrogateStyle::Token,
            exfil_guard: true,
            detector: DetectorConfig::default(),
        }
    }
}

/// Builds the shared [`ProxyState`] from `config`.
pub fn build_state(config: ProxyConfig) -> ProxyState {
    let client = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .build()
        .expect("reqwest client build failed");
    let detector: Arc<dyn AsyncDetector> =
        Arc::new(HybridDetector::from_config(config.detector.clone()));
    let vault_store = Arc::new(VaultStore::new(config.surrogate_style));
    let exfil_policy = ExfilPolicy::new(config.exfil_guard);
    let stats = Arc::new(ProxyStats::default());

    ProxyState {
        client,
        config,
        vault_store,
        detector,
        exfil_policy,
        stats,
    }
}

/// Constructs the Axum router serving `/health`, `/admin/*`, `/anthropic/*`, and `/openai/*`.
pub fn build_router(state: ProxyState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/admin/stats", get(stats_handler))
        .route("/admin/sessions/{id}/clear", post(clear_session_handler))
        .route("/v1/vault/mask", post(vault_mask_handler))
        .route("/v1/vault/unmask", post(vault_unmask_handler))
        .route("/anthropic/v1/messages", post(anthropic::handle_messages))
        .route(
            "/anthropic/v1/messages/count_tokens",
            post(anthropic::handle_count_tokens),
        )
        .route("/anthropic/{*rest}", any(anthropic::handle_fallback))
        .route("/openai/responses", post(openai::handle_responses))
        .route(
            "/openai/chat/completions",
            post(openai::handle_chat_completions),
        )
        .route("/openai/v1/responses", post(openai::handle_responses))
        .route(
            "/openai/v1/chat/completions",
            post(openai::handle_chat_completions),
        )
        .route("/openai/{*rest}", any(openai::handle_fallback))
        .route(
            "/gemini/v1beta/models/{*rest}",
            post(gemini::handle_models_post),
        )
        .route("/gemini/{*rest}", any(gemini::handle_fallback))
        .with_state(state)
}

/// Starts the Axum HTTP server on `listener` using `config`.
pub async fn serve(listener: tokio::net::TcpListener, config: ProxyConfig) -> std::io::Result<()> {
    let state = build_state(config);
    let app = build_router(state);
    axum::serve(listener, app).await
}

async fn health_handler() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn stats_handler(State(state): State<ProxyState>) -> Json<Value> {
    let snapshot = state.stats.snapshot(state.vault_store.session_count());
    Json(json!(snapshot))
}

async fn clear_session_handler(
    State(state): State<ProxyState>,
    Path(id): Path<String>,
) -> Json<Value> {
    let cleared = state.vault_store.clear_session(&id);
    Json(json!({ "session_id": id, "cleared": cleared }))
}

#[derive(Deserialize)]
struct VaultMaskRequest {
    session_id: Option<String>,
    content: Value,
}

#[derive(Deserialize)]
struct VaultUnmaskRequest {
    session_id: Option<String>,
    tool_name: Option<String>,
    input: Value,
}

async fn vault_mask_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Json(mut req): Json<VaultMaskRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state.stats.record_request();
    let session_id = req
        .session_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| extract_session_id(&headers));
    mask_json_leaves_in_session(&state, &session_id, &mut req.content)
        .await
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
        })?;
    Ok(Json(json!({
        "session_id": session_id,
        "content": req.content,
    })))
}

async fn vault_unmask_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    Json(mut req): Json<VaultUnmaskRequest>,
) -> Json<Value> {
    state.stats.record_request();
    let session_id = req
        .session_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| extract_session_id(&headers));

    let blocked = if let Some(tool_name) = req.tool_name.as_deref() {
        check_and_rehydrate_tool_value(&state, &session_id, tool_name, &mut req.input)
    } else {
        let vault_arc = state.vault_store.get_or_create_session(&session_id);
        let vault = vault_arc.read().expect("vault read lock poisoned");
        unmask_json_value(&mut req.input, &vault);
        state.stats.record_rehydrated_tool_call();
        false
    };

    if blocked {
        let rule = req.input["rule"].as_str().unwrap_or("exfil_guard");
        let reason = req.input["reason"]
            .as_str()
            .unwrap_or("blocked by presidio-gw exfiltration guard");
        Json(json!({
            "session_id": session_id,
            "blocked": true,
            "rule": rule,
            "reason": reason,
            "input": req.input,
        }))
    } else {
        Json(json!({
            "session_id": session_id,
            "blocked": false,
            "input": req.input,
        }))
    }
}
