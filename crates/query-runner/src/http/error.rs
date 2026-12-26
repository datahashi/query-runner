//! Unified HTTP JSON response and contract error mapping for the Query Runner.

use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::log::Event;
use crate::policy::{Deny, Grain};
use crate::run::RunError;

/// Wire content type required by JSON responses in the Query Runner HTTP contract.
pub const JSON_CONTENT_TYPE: HeaderValue =
    HeaderValue::from_static("application/json; charset=utf-8");

/// Wire content type required by NDJSON streaming responses in the Query Runner HTTP contract.
pub const NDJSON_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("application/x-ndjson");

const HEADER_REQUEST_ID: &str = "x-request-id";

/// Extracts the caller's `X-Request-Id` header value, or an empty string if absent.
pub(crate) fn header_request_id(headers: &HeaderMap) -> String {
    headers
        .get(HEADER_REQUEST_ID)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// Content type of every error body (RFC 9457).
pub const PROBLEM_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("application/problem+json");

/// An error as an RFC 9457 problem document. `type` is `about:blank`, so `title` is the
/// status's reason phrase; clients switch on the `code` extension member. A failure after
/// a stream has started is the same document on the stream's last line.
#[derive(Debug, Serialize)]
pub(crate) struct Problem<'a> {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub title: &'static str,
    pub status: u16,
    pub detail: &'a str,
    pub code: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub request_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grain: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<&'a str>,
}

/// Structured HTTP error ready to be logged, audited, and encoded into the
/// contract error body.
#[derive(Debug, Clone)]
pub(crate) struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub grain: Option<&'static str>,
    pub object: Option<String>,
    pub rule: Option<String>,
}

impl ApiError {
    pub fn simple(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            grain: None,
            object: None,
            rule: None,
        }
    }

    pub fn from_policy_deny(deny: &Deny) -> Self {
        if deny.grain == Grain::ForbiddenStatement {
            // A refused function still names itself in `object`; only the grain is dropped.
            return Self {
                object: deny.object.clone(),
                rule: deny.rule.clone(),
                ..Self::simple(
                    StatusCode::FORBIDDEN,
                    "forbidden_statement",
                    deny.message.clone(),
                )
            };
        }
        Self {
            status: StatusCode::FORBIDDEN,
            code: "policy_denied",
            message: deny.message.clone(),
            grain: Some(deny.grain.as_str()),
            object: deny.object.clone(),
            rule: deny.rule.clone(),
        }
    }

    /// Maps a warehouse execution failure to the contract HTTP status, error
    /// code, and safe caller message. Returns an optional operator warning
    /// when the failure is not a normal timeout.
    pub fn from_run_error(
        err: &RunError,
        request_id: &str,
        tenant_id: &str,
        source: &str,
    ) -> (Self, Option<Event>) {
        let about = |message| {
            Event::new(message)
                .field("request_id", request_id)
                .field("tenant_id", tenant_id)
                .field("source", source)
                .field("error", err)
        };
        match err {
            RunError::Timeout => (
                Self::simple(
                    StatusCode::GATEWAY_TIMEOUT,
                    "timeout",
                    "statement timed out",
                ),
                None,
            ),
            RunError::QueryFailed { class, .. } => {
                // WHY: driver messages can quote cell values; only the error class leaves the runner.
                let warning = about("warehouse rejected the query");
                (
                    Self::simple(
                        StatusCode::BAD_REQUEST,
                        "query_failed",
                        format!("the warehouse rejected the query ({class})"),
                    ),
                    Some(warning),
                )
            }
            RunError::Unreachable { .. } | RunError::Sink(_) => {
                let warning = about("warehouse query failed");
                (
                    Self::simple(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "warehouse_unreachable",
                        "warehouse is unreachable",
                    ),
                    Some(warning),
                )
            }
        }
    }

    /// This error as a problem document.
    pub fn problem<'a>(&'a self, request_id: &'a str) -> Problem<'a> {
        Problem {
            kind: "about:blank",
            title: self.status.canonical_reason().unwrap_or_default(),
            status: self.status.as_u16(),
            detail: &self.message,
            code: self.code,
            request_id,
            grain: self.grain,
            object: self.object.as_deref(),
            rule: self.rule.as_deref(),
        }
    }

    pub fn into_response(self, request_id: &str) -> Response {
        let mut response = json_response(self.status, &self.problem(request_id));
        response
            .headers_mut()
            .insert(CONTENT_TYPE, PROBLEM_CONTENT_TYPE);
        response
    }
}

/// Serializes `value` as JSON with `Content-Type: application/json; charset=utf-8`.
pub(crate) fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => {
            let mut response = (status, bytes).into_response();
            response
                .headers_mut()
                .insert(CONTENT_TYPE, JSON_CONTENT_TYPE);
            response
        }
        Err(_) => {
            let fallback = br#"{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"failed to encode response","code":"internal"}"#;
            let mut response =
                (StatusCode::INTERNAL_SERVER_ERROR, fallback.as_slice()).into_response();
            response
                .headers_mut()
                .insert(CONTENT_TYPE, JSON_CONTENT_TYPE);
            response
        }
    }
}
