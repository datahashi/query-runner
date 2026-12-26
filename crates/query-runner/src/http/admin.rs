//! Admin HTTP router and handlers (`/admin/v1/*`), served only on the admin listener.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Serialize;

use crate::audit;
use crate::log::Event;

use super::ServerInner;
use super::error::{ApiError, header_request_id, json_response};
use super::public::query_param;

const DEFAULT_LOG_TAIL: usize = 100;

/// Builds the admin HTTP router. Never shared with the public router.
pub(crate) fn router(state: Arc<ServerInner>) -> Router {
    Router::new()
        .route("/admin/v1/pause", post(handle_pause))
        .route("/admin/v1/resume", post(handle_resume))
        .route("/admin/v1/status", get(handle_status))
        .route("/admin/v1/logs", get(handle_logs))
        .route("/admin/v1/reload", post(handle_reload))
        .route("/metrics", get(handle_metrics))
        .fallback(super::not_found)
        .method_not_allowed_fallback(super::method_not_allowed)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_admin_token,
        ))
        .with_state(state)
}

async fn handle_metrics(State(server): State<Arc<ServerInner>>) -> Response {
    (
        [(CONTENT_TYPE, "text/plain; version=0.0.4")],
        server
            .metrics
            .render(server.in_flight.load(Ordering::Acquire), server.enabled()),
    )
        .into_response()
}

async fn require_admin_token(
    State(server): State<Arc<ServerInner>>,
    request: Request,
    next: Next,
) -> Response {
    // WHY: admin_token_sha256 is restart-only, so check against startup_snapshot
    // rather than the hot-reloaded snapshot.
    let authorized = if server.startup_snapshot.admin_token_sha256().is_none() {
        true
    } else {
        request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|raw| raw.strip_prefix("Bearer "))
            .is_some_and(|bearer| server.startup_snapshot.admin_allows(bearer))
    };
    if !authorized {
        let request_id = header_request_id(request.headers());
        return ApiError::simple(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "admin token required",
        )
        .into_response(&request_id);
    }
    next.run(request).await
}

#[derive(Serialize)]
struct LogsResponse<T> {
    items: Vec<T>,
}

#[derive(Serialize)]
struct EnabledResponse {
    enabled: bool,
}

#[derive(Serialize)]
struct PauseResponse {
    enabled: bool,
    /// Whether a restart keeps this.
    persisted: bool,
}

#[derive(Serialize)]
struct StatusResponse<'a> {
    enabled: bool,
    /// Whether a pause would survive a restart.
    pause_is_durable: bool,
    sources: Vec<&'a str>,
    keys: Vec<&'a str>,
    /// Matches the digest of the files on disk once they have been loaded.
    fingerprint: &'a str,
    in_flight: usize,
}

async fn handle_pause(State(server): State<Arc<ServerInner>>) -> Response {
    let persisted = server.pause();
    json_response(
        StatusCode::OK,
        &PauseResponse {
            enabled: false,
            persisted,
        },
    )
}

async fn handle_resume(State(server): State<Arc<ServerInner>>) -> Response {
    let persisted = server.resume();
    json_response(
        StatusCode::OK,
        &PauseResponse {
            enabled: true,
            persisted,
        },
    )
}

async fn handle_status(State(server): State<Arc<ServerInner>>) -> Response {
    let snap = server.snapshot();
    json_response(
        StatusCode::OK,
        &StatusResponse {
            enabled: server.enabled(),
            pause_is_durable: server.pause_file.is_durable(),
            sources: snap.source_names(),
            keys: snap.key_ids(),
            fingerprint: &snap.fingerprint,
            in_flight: server.in_flight(),
        },
    )
}

async fn handle_logs(State(server): State<Arc<ServerInner>>, request: Request) -> Response {
    let raw_n = query_param(request.uri().query(), "n");
    let count = raw_n
        .parse::<usize>()
        .ok()
        .filter(|&value| value > 0)
        .unwrap_or(DEFAULT_LOG_TAIL)
        .min(audit::MAX_TAIL_LIMIT);

    let mut records = server
        .audit
        .as_ref()
        .map(|logger| logger.tail(count))
        .unwrap_or_default();

    if records.is_empty()
        && let Some(path) = server.snapshot().log.path.as_deref()
    {
        records = audit::read_file_tail(path, count);
    }

    json_response(StatusCode::OK, &LogsResponse { items: records })
}

async fn handle_reload(State(server): State<Arc<ServerInner>>, request: Request) -> Response {
    let request_id = header_request_id(request.headers());
    let Some(reload) = &server.reload else {
        return ApiError::simple(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "reload is not configured",
        )
        .into_response(&request_id);
    };

    match reload.call().await {
        Ok(next_snap) => {
            server.swap(next_snap).await;
            json_response(
                StatusCode::OK,
                &EnabledResponse {
                    enabled: server.enabled(),
                },
            )
        }
        Err(err) => {
            server.warn(&Event::new("reload refused").field("error", &err));
            ApiError::simple(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "reload refused; previous snapshot kept",
            )
            .into_response(&request_id)
        }
    }
}
