//! `POST /v1/sql`: the request, its limits, the policy check and the run.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{Key, Ops, Warehouse};
use crate::http::ServerInner;
use crate::http::error::{ApiError, json_response};
use crate::http::stream::stream_sql;
use crate::run::{Executor, RunError};
use crate::{policy, run};

use super::{RequestContext, authenticate_and_read, is_not_positive};

#[derive(Debug, Default, Deserialize)]
pub(super) struct SqlRequest {
    #[serde(default)]
    pub(super) request_id: Option<String>,
    #[serde(default)]
    pub(super) tenant_id: Option<String>,
    #[serde(default)]
    pub(super) source: Option<String>,
    #[serde(default)]
    pub(super) sql: Option<String>,
    #[serde(default)]
    pub(super) args: Option<Vec<Value>>,
    #[serde(default)]
    timeout_ms: Option<i64>,
    #[serde(default)]
    max_rows: Option<i64>,
    #[serde(default)]
    stream: bool,
}

#[derive(Serialize)]
pub(super) struct SqlResponse<'a> {
    #[serde(skip_serializing_if = "str::is_empty")]
    pub(super) request_id: &'a str,
    pub(super) columns: Vec<run::Column>,
    pub(super) rows: Vec<Vec<Value>>,
    row_count: usize,
    truncated: bool,
    duration_ms: i64,
    #[serde(skip_serializing_if = "is_not_positive")]
    bytes_scanned: i64,
}

pub(super) async fn handle_sql(
    State(server): State<Arc<ServerInner>>,
    request: Request,
) -> Response {
    let (mut ctx, key, body) = match authenticate_and_read(server, "sql", request).await {
        Ok(parts) => parts,
        Err(response) => return response,
    };

    let parsed = match parse_sql_request(&body) {
        Ok(parsed) => parsed,
        Err(err) => return ctx.fail(err),
    };

    ctx.request_id = parsed.request_id.unwrap_or_default();
    ctx.tenant_id = parsed.tenant_id.unwrap_or_default();
    ctx.source = parsed.source.unwrap_or_default();
    ctx.sql = parsed.sql.unwrap_or_default();
    ctx.args = parsed.args.unwrap_or_default();

    if ctx.sql.trim().is_empty() || ctx.request_id.is_empty() || ctx.tenant_id.is_empty() {
        return ctx.fail(ApiError::simple(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "request_id, tenant_id, and sql are required",
        ));
    }

    if !ctx.server.enabled() {
        return ctx.fail(ApiError::simple(
            StatusCode::SERVICE_UNAVAILABLE,
            "runner_paused",
            "Query runner is turned off",
        ));
    }

    let snap = ctx.server.snapshot();
    let Some(in_flight_guard) =
        ctx.server
            .try_enter(snap.ops.concurrency, &key.id, snap.ops.key_concurrency)
    else {
        return ctx.fail(ApiError::simple(
            StatusCode::TOO_MANY_REQUESTS,
            "busy",
            "runner is busy",
        ));
    };

    let Some(warehouse) = snap.warehouse_for(&key, &ctx.source).cloned() else {
        return ctx.fail(ApiError::simple(
            StatusCode::NOT_FOUND,
            "unknown_source",
            "source is not configured",
        ));
    };
    if !warehouse.enabled {
        return ctx.fail(super::source_off());
    }

    let doc = snap.policy_for(&key);
    let (allow_sql, allow_args) = match check_policy(&ctx, &key, &warehouse, doc) {
        Ok(allowed) => allowed,
        Err(err) => return ctx.fail(err),
    };

    let (max_rows, timeout) =
        sql_limits(parsed.stream, parsed.max_rows, parsed.timeout_ms, &snap.ops);

    let exec = match ctx
        .server
        .pools
        .get_or_open(&warehouse, snap.ops.concurrency)
        .await
    {
        Ok(exec) => exec,
        Err(_) => {
            return ctx.fail(ApiError::simple(
                StatusCode::SERVICE_UNAVAILABLE,
                "warehouse_unreachable",
                "warehouse is unreachable",
            ));
        }
    };

    if parsed.stream {
        return stream_sql(
            ctx,
            exec,
            allow_sql,
            allow_args,
            max_rows,
            timeout,
            in_flight_guard,
        )
        .await;
    }

    let _in_flight_guard = in_flight_guard;
    run_sql(ctx, exec, &allow_sql, &allow_args, max_rows, timeout).await
}

/// An empty body is an empty request; the checks for required fields come after.
fn parse_sql_request(body: &[u8]) -> Result<SqlRequest, ApiError> {
    if body.is_empty() {
        return Ok(SqlRequest::default());
    }
    serde_json::from_slice(body)
        .map_err(|_| ApiError::simple(StatusCode::BAD_REQUEST, "bad_request", "invalid json"))
}

/// The row cap and timeout for one statement: the configured ones for buffered or streamed
/// answers, lowered (never raised) by what the request asks for.
fn sql_limits(
    stream: bool,
    requested_rows: Option<i64>,
    requested_ms: Option<i64>,
    ops: &Ops,
) -> (usize, Duration) {
    let (max_rows, timeout) = if stream {
        (ops.max_stream_rows, ops.stream_timeout)
    } else {
        (ops.max_rows, ops.statement_timeout)
    };
    let max_rows = requested_rows
        .and_then(|requested| usize::try_from(requested).ok())
        .filter(|&requested| requested > 0)
        .map_or(max_rows, |requested| requested.min(max_rows));
    let timeout = requested_ms
        .and_then(|requested| u64::try_from(requested).ok())
        .filter(|&requested| requested > 0)
        .map_or(timeout, |requested| {
            Duration::from_millis(requested).min(timeout)
        });
    (max_rows, timeout)
}

/// Runs a buffered statement and answers with all its rows.
async fn run_sql(
    ctx: RequestContext,
    exec: Arc<dyn Executor>,
    sql: &str,
    args: &[Value],
    max_rows: usize,
    timeout: Duration,
) -> Response {
    let query_outcome =
        match tokio::time::timeout(timeout, exec.query(sql, args, max_rows, Some(timeout))).await {
            Ok(result) => result,
            Err(_) => Err(RunError::Timeout),
        };

    let result = match query_outcome {
        Ok(res) => res,
        Err(err) => {
            let (api_err, warning) =
                ApiError::from_run_error(&err, &ctx.request_id, &ctx.tenant_id, &ctx.source);
            if let Some(event) = warning {
                ctx.server.warn(&event);
            }
            return ctx.fail(api_err);
        }
    };

    ctx.ok(result.row_count);
    let duration_ms = ctx
        .server
        .now()
        .duration_since(ctx.start)
        .unwrap_or_default()
        .as_millis();
    json_response(
        StatusCode::OK,
        &SqlResponse {
            request_id: &ctx.request_id,
            columns: result.columns,
            rows: result.rows,
            row_count: result.row_count,
            truncated: result.truncated,
            duration_ms: i64::try_from(duration_ms).unwrap_or(i64::MAX),
            bytes_scanned: result.bytes_scanned,
        },
    )
}

fn check_policy(
    ctx: &RequestContext,
    key: &Key,
    warehouse: &Warehouse,
    doc: Option<&policy::Document>,
) -> Result<(String, Vec<Value>), ApiError> {
    policy::enforce(
        &ctx.sql,
        &ctx.args,
        doc,
        warehouse.engine.has_table_rules(),
        &warehouse.schemas,
    )
    .map(|allowed| (allowed.sql, allowed.args))
    .map_err(|refusal| match refusal {
        policy::Refusal::NoPolicy => ApiError::simple(
            StatusCode::FORBIDDEN,
            "policy_denied",
            "policy is not configured",
        ),
        policy::Refusal::Unpoliced => ApiError::simple(
            StatusCode::FORBIDDEN,
            "unpoliced_backend_denied",
            unpoliced_deny_message(key, warehouse),
        ),
        policy::Refusal::Denied(deny) => ApiError::from_policy_deny(&deny),
        policy::Refusal::Arguments(message) => {
            ApiError::simple(StatusCode::BAD_REQUEST, "bad_request", message)
        }
    })
}

pub(super) fn unpoliced_deny_message(key: &Key, warehouse: &Warehouse) -> String {
    format!(
        "policy {:?} does not permit querying a {} source: table/field/value enforcement is unavailable for this backend",
        key.policy, warehouse.engine
    )
}

pub(super) fn sql_sha256(sql: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sql.as_bytes());
    hex::encode(hasher.finalize())
}
