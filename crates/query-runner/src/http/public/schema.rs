//! `POST /v1/schema`: the catalog a key may see.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};

use crate::http::ServerInner;
use crate::http::error::{ApiError, json_response};
use crate::log::Event;
use crate::run::{RunError, load_error_class};
use crate::schema::SchemaError;
use crate::{policy, schema};

use super::sql::unpoliced_deny_message;
use super::{RequestContext, authenticate_and_read};

#[derive(Debug, Default, Deserialize)]
pub(super) struct SchemaRequest {
    #[serde(default)]
    pub(super) request_id: Option<String>,
    #[serde(default)]
    pub(super) tenant_id: Option<String>,
    #[serde(default)]
    pub(super) source: Option<String>,
    #[serde(default)]
    pub(super) schemas: Option<Vec<String>>,
}

#[derive(Serialize)]
pub(super) struct SchemaResponse<'a> {
    #[serde(skip_serializing_if = "str::is_empty")]
    pub(super) request_id: &'a str,
    tables: Vec<schema::Table>,
    pub(super) columns: Vec<schema::Column>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    errors: BTreeMap<String, String>,
}

pub(super) async fn handle_schema(
    State(server): State<Arc<ServerInner>>,
    request: Request,
) -> Response {
    let (mut ctx, key, body) = match authenticate_and_read(server, "schema", request).await {
        Ok(parts) => parts,
        Err(response) => return response,
    };

    let parsed: SchemaRequest = if body.is_empty() {
        SchemaRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(req) => req,
            Err(_) => {
                return ctx.fail(ApiError::simple(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    "invalid json",
                ));
            }
        }
    };

    ctx.request_id = parsed.request_id.unwrap_or_default();
    ctx.tenant_id = parsed.tenant_id.unwrap_or_default();
    ctx.source = parsed.source.unwrap_or_default();

    if !ctx.server.enabled() {
        return ctx.fail(ApiError::simple(
            StatusCode::SERVICE_UNAVAILABLE,
            "runner_paused",
            "Query runner is turned off",
        ));
    }

    let snap = ctx.server.snapshot();
    let Some(_in_flight_guard) =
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
    if !warehouse.engine.has_table_rules()
        && !doc.is_some_and(|policy_doc| policy_doc.allow_unpoliced())
    {
        return ctx.fail(ApiError::simple(
            StatusCode::FORBIDDEN,
            "unpoliced_backend_denied",
            unpoliced_deny_message(&key, &warehouse),
        ));
    }

    let schemas = match parsed.schemas {
        Some(list) if !list.is_empty() => list,
        _ => warehouse.schemas.clone(),
    };

    let exec = match ctx
        .server
        .pools
        .get_or_open(&warehouse, snap.ops.concurrency)
        .await
    {
        Ok(exec) => exec,
        Err(err) => {
            ctx.server.warn(
                &Event::new("schema introspect failed to get executor")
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

    // WHY: one limit over both catalog queries. Dropping the call cancels the running one.
    let timeout = snap.ops.statement_timeout;
    let introspection =
        ctx.server
            .introspector
            .introspect(exec, warehouse.engine, &schemas, timeout);
    let outcome = match tokio::time::timeout(timeout, introspection).await {
        Ok(outcome) => outcome,
        Err(_) => Err(SchemaError::Query(RunError::Timeout)),
    };
    let catalog = match outcome {
        Ok(cat) => cat,
        Err(SchemaError::UnsupportedEngine { engine }) => {
            let message = if engine.is_empty() {
                "schema introspection is not implemented for this engine".to_owned()
            } else {
                SchemaError::UnsupportedEngine { engine }.to_string()
            };
            return ctx.fail(ApiError::simple(
                StatusCode::NOT_IMPLEMENTED,
                "unsupported_backend",
                message,
            ));
        }
        Err(SchemaError::Query(err @ RunError::Timeout)) => {
            let (timed_out, _) =
                ApiError::from_run_error(&err, &ctx.request_id, &ctx.tenant_id, &ctx.source);
            return ctx.fail(timed_out);
        }
        Err(err) => {
            ctx.server.warn(
                &Event::new("schema introspect failed")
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

    let catalog = hide_load_errors(&ctx, catalog);
    let out = if warehouse.engine.has_table_rules() {
        filter_catalog(&catalog, doc)
    } else {
        catalog
    };

    ctx.ok(0);
    json_response(
        StatusCode::OK,
        &SchemaResponse {
            request_id: &ctx.request_id,
            tables: out.tables,
            columns: out.columns,
            errors: out.errors,
        },
    )
}

/// Replaces each table's load error with its class and logs what it said.
fn hide_load_errors(ctx: &RequestContext, mut catalog: schema::Catalog) -> schema::Catalog {
    for (table, message) in &mut catalog.errors {
        ctx.server.warn(
            &Event::new("table failed to load")
                .field("request_id", &ctx.request_id)
                .field("source", &ctx.source)
                .field("table", table)
                .field("error", message.as_str()),
        );
        *message = load_error_class(message).to_owned();
    }
    for table in &mut catalog.tables {
        if let Some(message) = &mut table.error {
            *message = load_error_class(message).to_owned();
        }
    }
    catalog
}

/// Filters `catalog` to include only tables and columns allowed by `policy_doc`.
///
/// Returns an empty catalog when `policy_doc` is `None`.
pub fn filter_catalog(
    catalog: &schema::Catalog,
    policy_doc: Option<&policy::Document>,
) -> schema::Catalog {
    let Some(doc) = policy_doc else {
        return schema::Catalog::default();
    };
    let tables = catalog
        .tables
        .iter()
        .filter(|table| doc.allows_table(&format!("{}.{}", table.schema, table.name)))
        .cloned()
        .collect();
    let columns = catalog
        .columns
        .iter()
        .filter(|column| {
            doc.allows_field(&format!("{}.{}", column.schema, column.table), &column.name)
        })
        .cloned()
        .collect();
    schema::Catalog {
        tables,
        columns,
        errors: BTreeMap::new(),
    }
}
