//! Aegis-PromptGuard — Rust reverse-proxy firewall.
//!
//! Request flow:
//! 1. Client POSTs `{"prompt": "..."}` to `/v1/guard`.
//! 2. The proxy forwards the prompt to the Python detection engine.
//! 3. The engine's verdict is mapped to a [`Decision`] via the pure, unit-tested
//!    [`decide`] core in `lib.rs`.
//! 4. Hostile or untrusted requests get a `403`; safe ones are forwarded to the
//!    (mocked) upstream LLM.
//!
//! The proxy is **fail-closed**: any engine error, timeout, or malformed reply
//! results in a block rather than a forward.

use std::time::{Duration, Instant};

use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{info, warn};

use aegis_promptguard::{decide, AnalyzeResponse, Decision, EngineOutcome};

/// Shared, cheaply-cloneable runtime configuration.
#[derive(Clone)]
struct AppState {
    http: reqwest::Client,
    engine_url: String,
    upstream_url: String,
}

/// Inbound client payload.
#[derive(Debug, Deserialize)]
struct GuardRequest {
    prompt: String,
}

/// What the engine forwarder returns to the handler.
#[derive(Debug, Serialize)]
struct GuardResponse {
    verdict: String,
    threat_score: f64,
    upstream_response: Option<String>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let state = AppState {
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("failed to build HTTP client"),
        engine_url: std::env::var("AEGIS_ENGINE_URL")
            .unwrap_or_else(|_| "http://localhost:8000/analyze".into()),
        upstream_url: std::env::var("AEGIS_UPSTREAM_URL")
            .unwrap_or_else(|_| "mock://upstream-llm".into()),
    };

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/guard", post(guard))
        .with_state(state);

    let addr = "0.0.0.0:8080";
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind");
    info!(%addr, "Aegis-PromptGuard proxy listening");
    axum::serve(listener, app).await.expect("server error");
}

/// Liveness probe.
async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

/// Core firewall handler.
async fn guard(State(state): State<AppState>, Json(req): Json<GuardRequest>) -> impl IntoResponse {
    let started = Instant::now();
    let outcome = analyze(&state, &req.prompt).await;
    let decision = decide(&outcome);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;

    let score = match &outcome {
        EngineOutcome::Scored(r) => r.score,
        _ => 1.0,
    };

    match decision {
        Decision::Block => {
            warn!(score, latency_ms = elapsed_ms, "request BLOCKED");
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "verdict": "BLOCK",
                    "threat_score": score,
                    "alert": "Request rejected by Aegis-PromptGuard firewall.",
                    "latency_ms": elapsed_ms,
                })),
            )
                .into_response()
        }
        Decision::Forward => {
            info!(score, latency_ms = elapsed_ms, "request FORWARDED");
            let upstream = forward_upstream(&state, &req.prompt).await;
            (
                StatusCode::OK,
                Json(GuardResponse {
                    verdict: "ALLOW".into(),
                    threat_score: score,
                    upstream_response: Some(upstream),
                }),
            )
                .into_response()
        }
    }
}

/// Call the Python detection engine and normalise the result into an
/// [`EngineOutcome`]. Every failure path collapses to `Unavailable` (fail-closed).
async fn analyze(state: &AppState, prompt: &str) -> EngineOutcome {
    let resp = state
        .http
        .post(&state.engine_url)
        .json(&json!({ "prompt": prompt }))
        .send()
        .await;

    let resp = match resp {
        Ok(r) => r,
        Err(err) => {
            warn!(%err, "engine unreachable");
            return EngineOutcome::Unavailable;
        }
    };

    if resp.status() == reqwest::StatusCode::FORBIDDEN {
        return EngineOutcome::Forbidden;
    }
    if !resp.status().is_success() {
        return EngineOutcome::Unavailable;
    }

    match resp.json::<EnginePayload>().await {
        Ok(p) => EngineOutcome::Scored(AnalyzeResponse {
            score: p.threat_score,
            verdict: p.verdict,
        }),
        Err(err) => {
            warn!(%err, "malformed engine response");
            EngineOutcome::Unavailable
        }
    }
}

/// The engine's wire payload (`threat_score` rather than `score`).
#[derive(Debug, Deserialize)]
struct EnginePayload {
    threat_score: f64,
    #[serde(default)]
    verdict: String,
}

/// Mocked upstream LLM forward — kept offline so the stack runs end-to-end
/// without external credentials. Swap `AEGIS_UPSTREAM_URL` for a real endpoint.
async fn forward_upstream(state: &AppState, prompt: &str) -> String {
    if state.upstream_url.starts_with("mock://") {
        return format!("[mock-llm] processed {} characters", prompt.len());
    }
    match state
        .http
        .post(&state.upstream_url)
        .json(&json!({ "prompt": prompt }))
        .send()
        .await
    {
        Ok(r) => r
            .text()
            .await
            .unwrap_or_else(|_| "[upstream: empty]".into()),
        Err(err) => format!("[upstream error: {err}]"),
    }
}
