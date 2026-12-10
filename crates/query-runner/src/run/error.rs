//! Execution error classification and secret redaction.

use std::fmt;

/// Error returned by a [`RowSink`](super::RowSink) implementation.
pub type SinkError = Box<dyn std::error::Error + Send + Sync>;

/// Error returned by warehouse execution and connection setup.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// Statement timeout or caller deadline elapsed, or the database canceled the statement.
    #[error("timeout")]
    Timeout,

    /// The warehouse rejected the statement itself (bad cast, division by zero,
    /// unknown column, syntax error). Only `class` is safe to expose to callers;
    /// `detail` stays for operator logs.
    #[error("query_failed ({class}): {detail}")]
    QueryFailed { class: String, detail: String },

    /// The warehouse could not be reached, rejected configuration/auth, or failed
    /// with a transient or driver-level error. Never contains the DSN, host, or password.
    #[error("{}", format_unreachable(detail.as_deref()))]
    Unreachable { detail: Option<String> },

    /// The caller's [`RowSink`](super::RowSink) returned an error while writing output.
    #[error("sink error: {0}")]
    Sink(#[source] SinkError),
}

impl RunError {
    /// Constructs an opaque `warehouse_unreachable` error with no detail text.
    pub fn opaque_unreachable() -> Self {
        Self::Unreachable { detail: None }
    }

    /// Constructs a `query_failed` error carrying the safe error class and internal detail.
    pub fn query_failed(class: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::QueryFailed {
            class: class.into(),
            detail: detail.into(),
        }
    }

    /// Returns the safe error class when this error is [`RunError::QueryFailed`].
    pub fn query_error_class(&self) -> Option<&str> {
        match self {
            Self::QueryFailed { class, .. } => Some(class.as_str()),
            _ => None,
        }
    }
}

fn format_unreachable(detail: Option<&str>) -> String {
    match detail {
        Some(text) if !text.is_empty() => format!("warehouse_unreachable: {text}"),
        _ => "warehouse_unreachable".to_owned(),
    }
}

/// Reports whether a 5-character SQLSTATE blames the statement itself.
///
/// Transient and configuration classes remain `warehouse_unreachable` so callers
/// still treat them as retryable or operational faults:
/// `08` (connection), `28` (authorization), `3D` (invalid catalog/database),
/// `40` (transaction rollback / serialization / deadlock), `53` (resources),
/// `57` (operator intervention), `58` (system error), `XX` (internal error).
pub fn is_statement_sqlstate(code: &str) -> bool {
    if code.len() != 5 {
        return false;
    }
    !matches!(
        &code[..2],
        "08" | "28" | "3D" | "40" | "53" | "57" | "58" | "XX"
    )
}

/// Classifies a SQLSTATE and message into a [`RunError`]. Postgres, MySQL and the
/// sidecar's Snowflake and Databricks errors all go through this one rule.
pub fn classify_sqlstate(code: &str, detail: &str) -> RunError {
    // WHY: 57014 is query_canceled, which includes a statement timeout.
    if code == "57014" {
        return RunError::Timeout;
    }
    if is_statement_sqlstate(code) {
        return RunError::QueryFailed {
            class: format!("SQLSTATE {code}"),
            detail: detail.to_owned(),
        };
    }
    RunError::Unreachable {
        detail: Some(detail.to_owned()),
    }
}

/// Classifies a non-SQLSTATE driver error as [`RunError::Unreachable`].
pub fn classify_driver_error(detail: impl fmt::Display) -> RunError {
    RunError::Unreachable {
        detail: Some(detail.to_string()),
    }
}

/// Scrubs any configured secret (DSN, password, host) from an error string so
/// warehouse credentials and endpoints never leak in error messages.
pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_owned();
    for secret in secrets {
        if !secret.is_empty() && out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), "[redacted]");
        }
    }
    out
}
