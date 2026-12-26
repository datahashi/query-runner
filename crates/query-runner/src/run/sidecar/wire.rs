//! The line protocol spoken with the sidecar: messages each way and how cells are encoded.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::run::value::{decode_numeric_text, encode_f64};
use crate::run::{Column, RunError};

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum ClientMessage<'a> {
    Open {
        engine: &'a str,
        dsn: &'a str,
        max_conns: usize,
        egress: &'a str,
        allow_private: bool,
    },
    Query {
        id: u64,
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        timeout_ms: u64,
    },
    Cancel {
        id: u64,
    },
    Ping {
        id: u64,
    },
    Close,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum OpenReply {
    Opened,
    OpenError {
        #[serde(default)]
        detail: String,
    },
}

#[derive(Deserialize)]
pub(super) struct WireDone {
    #[serde(default)]
    pub(super) truncated: bool,
    #[serde(default)]
    pub(super) bytes_scanned: i64,
}

/// A failure as the sidecar reports it: `timeout`, `argument` for `args` the statement cannot
/// take, or `driver` with the SQLSTATE or BigQuery reason when the driver gave one. The runner
/// classifies it.
#[derive(Deserialize)]
pub(super) struct WireError {
    pub(super) class: String,
    #[serde(default)]
    pub(super) sqlstate: Option<String>,
    #[serde(default)]
    pub(super) reason: Option<String>,
    #[serde(default)]
    pub(super) detail: String,
}

/// BigQuery reasons that blame the statement. Every other reason is a connection,
/// permission, quota or service fault.
const BIGQUERY_STATEMENT_REASONS: &[&str] = &["invalidQuery", "invalid", "notFound", "duplicate"];

pub(super) fn classify_bigquery_reason(reason: &str, detail: String) -> RunError {
    if BIGQUERY_STATEMENT_REASONS.contains(&reason) {
        return RunError::QueryFailed {
            class: format!("bigquery {reason}"),
            detail,
        };
    }
    RunError::Unreachable {
        detail: (!detail.is_empty()).then_some(detail),
    }
}

/// How a sidecar cell is encoded, from its column's type name, so that the answer is the
/// one a native driver gives for the same value.
#[derive(Clone, Copy)]
pub(super) enum CellRule {
    /// Integers and decimals: an exact JSON number with the scale the warehouse sent.
    Exact,
    /// Binary floating point: encoded as native floats are, non-finite values included.
    Float,
    /// Text, booleans, bytes and times: the sidecar already sends the answer form.
    AsSent,
}

pub(super) fn cell_rule(type_name: &str) -> CellRule {
    let base = type_name
        .split('(')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();
    match base.as_str() {
        "FIXED" | "NUMBER" | "NUMERIC" | "DECIMAL" | "BIGNUMERIC" | "BIGDECIMAL" | "DECFLOAT"
        | "INT" | "INTEGER" | "INT64" | "BIGINT" | "SMALLINT" | "TINYINT" | "BYTEINT" => {
            CellRule::Exact
        }
        "REAL" | "FLOAT" | "FLOAT4" | "FLOAT8" | "FLOAT64" | "DOUBLE" => CellRule::Float,
        _ => CellRule::AsSent,
    }
}

fn encode_cell(rule: CellRule, cell: Value) -> Result<Value, RunError> {
    let unreadable = || RunError::Unreachable {
        detail: Some("sidecar sent an unreadable number".to_owned()),
    };
    match (rule, cell) {
        (CellRule::Exact, Value::String(text)) => decode_numeric_text(&text),
        (CellRule::Float, Value::String(text)) => {
            encode_f64(text.parse::<f64>().map_err(|_| unreadable())?)
        }
        (CellRule::Float, Value::Number(number)) => {
            encode_f64(number.as_f64().ok_or_else(unreadable)?)
        }
        (_, cell) => Ok(cell),
    }
}

pub(super) fn encode_row(rules: &[CellRule], row: Vec<Value>) -> Result<Vec<Value>, RunError> {
    row.into_iter()
        .enumerate()
        .map(|(i, cell)| encode_cell(rules.get(i).copied().unwrap_or(CellRule::AsSent), cell))
        .collect()
}

#[derive(Deserialize)]
pub(super) struct ServerMessage {
    pub(super) id: u64,
    pub(super) columns: Option<Vec<Column>>,
    pub(super) row: Option<Vec<Value>>,
    pub(super) done: Option<WireDone>,
    pub(super) error: Option<WireError>,
}
