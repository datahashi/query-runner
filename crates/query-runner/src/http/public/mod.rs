//! Public HTTP router and handlers (`/healthz`, `/v1/readyz`, `/v1/ping`, `/v1/sql`, `/v1/schema`).

mod schema;
mod sql;

pub use schema::filter_catalog;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Router, middleware};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit;
use crate::config::{DEFAULT_MAX_REQUEST_BYTES, Key, Snapshot};
use crate::http::ServerInner;
use crate::http::error::{ApiError, header_request_id, json_response};
use crate::log::Event;

use schema::handle_schema;
use sql::{handle_sql, sql_sha256};

/// Builds the public HTTP router (never mounts admin routes).
pub(crate) fn router(state: Arc<ServerInner>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/v1/readyz", get(handle_readyz))
        .route("/v1/ping", post(handle_ping))
        .route("/v1/sql", post(handle_sql))
        .route("/v1/schema", post(handle_schema))
        .fallback(crate::http::not_found)
        .method_not_allowed_fallback(crate::http::method_not_allowed)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            enforce_allow_cidrs,
        ))
        .with_state(state)
}

async fn enforce_allow_cidrs(
    State(server): State<Arc<ServerInner>>,
    request: Request,
    next: Next,
) -> Response {
    if request.uri().path() != "/healthz" {
        let snap = server.snapshot();
        if !snap.allow_cidrs.is_empty() {
            let peer_ip = request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0.ip());
            if !snap.allows_ip(peer_ip) {
                let request_id = header_request_id(request.headers());
                return ApiError::simple(StatusCode::FORBIDDEN, "forbidden", "address not allowed")
                    .into_response(&request_id);
            }
        }
    }
    next.run(request).await
}

#[derive(Serialize)]
struct HealthzResponse {
    status: &'static str,
    enabled: bool,
}

async fn handle_healthz(State(server): State<Arc<ServerInner>>) -> Response {
    json_response(
        StatusCode::OK,
        &HealthzResponse {
            status: "ok",
            enabled: server.enabled(),
        },
    )
}

#[derive(Debug, Default, Deserialize)]
struct RequestMeta {
    #[serde(default)]
    pub(super) request_id: Option<String>,
    #[serde(default)]
    pub(super) tenant_id: Option<String>,
    #[serde(default)]
    pub(super) source: Option<String>,
}

#[derive(Serialize)]
struct OkResponse<'a> {
    status: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub(super) request_id: &'a str,
}

pub(crate) fn is_not_positive(value: &i64) -> bool {
    *value <= 0
}

pub(crate) struct RequestContext {
    pub(crate) server: Arc<ServerInner>,
    op: &'static str,
    pub(crate) start: SystemTime,
    header_request_id: String,
    key: Option<Key>,
    pub(crate) request_id: String,
    pub(crate) tenant_id: String,
    pub(crate) source: String,
    sql: String,
    args: Vec<Value>,
}

impl RequestContext {
    pub(super) fn new(server: Arc<ServerInner>, op: &'static str, request: &Request) -> Self {
        let header_request_id = header_request_id(request.headers());
        let source = query_param(request.uri().query(), "source");
        let start = server.now();
        Self {
            server,
            op,
            start,
            request_id: header_request_id.clone(),
            header_request_id,
            key: None,
            tenant_id: String::new(),
            source,
            sql: String::new(),
            args: Vec::new(),
        }
    }

    fn apply_meta(&mut self, meta: RequestMeta) {
        if let Some(request_id) = meta.request_id {
            self.request_id = request_id;
        }
        if let Some(tenant_id) = meta.tenant_id {
            self.tenant_id = tenant_id;
        }
        if let Some(source) = meta.source {
            self.source = source;
        }
    }

    pub(crate) fn clone_meta_only(&self) -> Self {
        Self {
            server: Arc::clone(&self.server),
            op: self.op,
            start: self.start,
            header_request_id: self.header_request_id.clone(),
            key: self.key.clone(),
            request_id: self.request_id.clone(),
            tenant_id: self.tenant_id.clone(),
            source: self.source.clone(),
            sql: self.sql.clone(),
            args: self.args.clone(),
        }
    }

    pub(crate) fn effective_request_id(&self) -> &str {
        if self.request_id.is_empty() {
            &self.header_request_id
        } else {
            &self.request_id
        }
    }

    pub(crate) fn fail(&self, err: ApiError) -> Response {
        self.record(err.status, Some(err.code), 0, Some(&err));
        err.into_response(self.effective_request_id())
    }

    pub(crate) fn ok(&self, rows: usize) {
        self.record(StatusCode::OK, None, rows, None);
    }

    pub(crate) fn record(
        &self,
        status: StatusCode,
        error_code: Option<&str>,
        rows: usize,
        err: Option<&ApiError>,
    ) {
        let now = self.server.now();
        let duration_ms = now
            .duration_since(self.start)
            .unwrap_or_default()
            .as_millis() as i64;
        self.server.metrics.record(
            self.op,
            status.as_u16(),
            error_code.unwrap_or_default(),
            now.duration_since(self.start).unwrap_or_default(),
        );
        let include_sql = self.server.snapshot().log.include_sql;
        let record = audit::Record {
            ts: Some(now),
            request_id: self.request_id.clone(),
            tenant_id: non_empty(&self.tenant_id),
            source: non_empty(&self.source),
            key_id: self.key.as_ref().map(|key| key.id.clone()),
            policy: self.key.as_ref().map(|key| key.policy.clone()),
            op: self.op.to_owned(),
            status: status.as_u16(),
            error_code: error_code.map(str::to_owned),
            rows,
            duration_ms,
            sql_sha256: Some(sql_sha256(&self.sql)),
            sql: if include_sql {
                non_empty(&self.sql)
            } else {
                None
            },
            arg_count: self.args.len(),
            grain: err.and_then(|e| e.grain).map(str::to_owned),
            object: err.and_then(|e| e.object.clone()),
            rule: err.and_then(|e| e.rule.clone()),
        };
        self.server.append_audit(record);
    }
}

async fn authenticate_and_read(
    server: Arc<ServerInner>,
    op: &'static str,
    request: Request,
) -> Result<(RequestContext, Key, Vec<u8>), Response> {
    let snap = server.snapshot();
    let mut ctx = RequestContext::new(Arc::clone(&server), op, &request);

    let Some(key) = bearer_key(request.headers(), &snap) else {
        return Err(ctx.fail(ApiError::simple(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or unknown key",
        )));
    };
    ctx.key = Some(key.clone());

    let method = request.method().clone();
    let body = if method == Method::GET {
        Vec::new()
    } else {
        let read = read_body_limited(request.into_body(), snap.ops.max_request_bytes);
        match tokio::time::timeout(BODY_READ_TIMEOUT, read)
            .await
            .unwrap_or(Err(ReadBodyError::TimedOut))
        {
            Ok(bytes) => bytes,
            Err(ReadBodyError::TimedOut) => {
                return Err(ctx.fail(ApiError::simple(
                    StatusCode::REQUEST_TIMEOUT,
                    "request_timeout",
                    "the request body did not arrive in time",
                )));
            }
            Err(ReadBodyError::TooLarge) => {
                return Err(ctx.fail(ApiError::simple(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request_too_large",
                    "request body is too large",
                )));
            }
            Err(ReadBodyError::ReadFailed) => {
                return Err(ctx.fail(ApiError::simple(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    "the request body could not be read",
                )));
            }
        }
    };

    if method == Method::POST && !body.is_empty() {
        match serde_json::from_slice::<RequestMeta>(&body) {
            Ok(meta) => ctx.apply_meta(meta),
            Err(_) => {
                return Err(ctx.fail(ApiError::simple(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    "invalid json",
                )));
            }
        }
    }

    Ok((ctx, key, body))
}

async fn handle_readyz(State(server): State<Arc<ServerInner>>, request: Request) -> Response {
    match authenticate_and_read(server, "readyz", request).await {
        Ok((ctx, key, _)) => ping_source(&ctx, &key).await,
        Err(response) => response,
    }
}

async fn handle_ping(State(server): State<Arc<ServerInner>>, request: Request) -> Response {
    match authenticate_and_read(server, "ping", request).await {
        Ok((ctx, key, _)) => ping_source(&ctx, &key).await,
        Err(response) => response,
    }
}

async fn ping_source(ctx: &RequestContext, key: &Key) -> Response {
    if !ctx.server.enabled() {
        return ctx.fail(ApiError::simple(
            StatusCode::SERVICE_UNAVAILABLE,
            "runner_paused",
            "Query runner is turned off",
        ));
    }
    let snap = ctx.server.snapshot();
    let Some(warehouse) = snap.warehouse_for(key, &ctx.source).cloned() else {
        return ctx.fail(ApiError::simple(
            StatusCode::NOT_FOUND,
            "unknown_source",
            "source is not configured",
        ));
    };
    if !warehouse.enabled {
        return ctx.fail(source_off());
    }
    let exec = match ctx
        .server
        .pools
        .get_or_open(&warehouse, snap.ops.concurrency)
        .await
    {
        Ok(exec) => exec,
        Err(err) => {
            ctx.server.warn(
                &Event::new("warehouse ping failed to get executor")
                    .field("request_id", &ctx.request_id)
                    .field("source", &ctx.source)
                    .field("error", &err),
            );
            return ctx.fail(ApiError::simple(
                StatusCode::SERVICE_UNAVAILABLE,
                "warehouse_unreachable",
                "warehouse is unreachable",
            ));
        }
    };
    if let Err(err) = exec.ping(None).await {
        ctx.server.warn(
            &Event::new("warehouse ping failed")
                .field("request_id", &ctx.request_id)
                .field("source", &ctx.source)
                .field("error", &err),
        );
        return ctx.fail(ApiError::simple(
            StatusCode::SERVICE_UNAVAILABLE,
            "warehouse_unreachable",
            "warehouse is unreachable",
        ));
    }
    ctx.ok(0);
    json_response(
        StatusCode::OK,
        &OkResponse {
            status: "ok",
            request_id: &ctx.request_id,
        },
    )
}

/// A source turned off in the configuration.
fn source_off() -> ApiError {
    ApiError::simple(
        StatusCode::SERVICE_UNAVAILABLE,
        "runner_paused",
        "source is turned off",
    )
}

fn bearer_key(headers: &HeaderMap, snap: &Snapshot) -> Option<Key> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    snap.key_for(token).cloned()
}

/// How long a caller has to send the whole request body. A slow sender would otherwise hold
/// a connection and a concurrency slot for as long as it likes.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

enum ReadBodyError {
    TooLarge,
    ReadFailed,
    TimedOut,
}

async fn read_body_limited(body: Body, max_bytes: u64) -> Result<Vec<u8>, ReadBodyError> {
    let cap = if max_bytes < 1 {
        DEFAULT_MAX_REQUEST_BYTES
    } else {
        max_bytes
    } as usize;
    let mut stream = body.into_data_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|_| ReadBodyError::ReadFailed)?;
        if out.len().saturating_add(bytes.len()) > cap {
            return Err(ReadBodyError::TooLarge);
        }
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

pub(crate) fn query_param(query: Option<&str>, key: &str) -> String {
    let Some(query) = query else {
        return String::new();
    };
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name == key {
            return percent_decode(value);
        }
    }
    String::new()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) =
                    (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2]))
                {
                    out.push((hi << 4) | lo);
                    index += 3;
                    continue;
                }
                out.push(b'%');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}
