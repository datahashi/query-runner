//! The sidecar's answers match the native drivers' answers.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use query_runner::run::{
    Executor, RunError, SidecarExecutor, classify_driver_error, classify_sqlstate, decode_pg_text,
};
use serde_json::{Value, json};
use tokio::io::BufReader;

use super::{DuplexSpawner, read_json_line, test_config, write_json_line};

fn answer_json(result: Result<query_runner::run::QueryResult, RunError>) -> Value {
    match result {
        Ok(got) => json!({ "columns": got.columns, "rows": got.rows }),
        Err(err) => {
            let kind = match &err {
                RunError::Timeout => "timeout",
                RunError::QueryFailed { .. } => "query_failed",
                RunError::Unreachable { .. } => "unreachable",
                RunError::Sink(_) => "sink",
            };
            json!({ "error": kind, "class": err.query_error_class() })
        }
    }
}

fn native_rows(cells: &[&[(u32, Option<&str>)]]) -> Value {
    let rows: Vec<Vec<Value>> = cells
        .iter()
        .map(|row| {
            row.iter()
                .map(|(oid, text)| text.map_or(Value::Null, |t| decode_pg_text(*oid, t).unwrap()))
                .collect()
        })
        .collect();
    json!(rows)
}

fn native_error(err: RunError) -> Value {
    answer_json(Err(err))
}

/// Plays `sidecar/wire.json`, which the sidecar's own tests write from fake driver outcomes,
/// and checks each answer against a native driver's answer for the same value or the same
/// SQLSTATE: the Postgres decoders and the shared SQLSTATE rule stand in for a native
/// driver. `sidecar/answers.json` keeps every answer for review.
#[tokio::test]
async fn sidecar_answers_match_native_answers() {
    let wire: Value = snapshots::read(&snapshots::path(
        env!("CARGO_MANIFEST_DIR"),
        "sidecar/wire.json",
    ));
    let lines: Arc<HashMap<String, Vec<Value>>> = Arc::new(
        wire["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| {
                (
                    case["name"].as_str().unwrap().to_owned(),
                    case["lines"].as_array().unwrap().clone(),
                )
            })
            .collect(),
    );
    let names: Vec<String> = wire["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| case["name"].as_str().unwrap().to_owned())
        .collect();

    let (spawner, _) = DuplexSpawner::new(move |_attempt, stream| {
        let lines = Arc::clone(&lines);
        async move {
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            let _ = read_json_line(&mut reader).await;
            write_json_line(&mut w, &json!({"op": "opened"})).await;
            while let Some(msg) = read_json_line(&mut reader).await {
                match msg["op"].as_str() {
                    Some("query") => {
                        let name = msg["sql"].as_str().unwrap();
                        for line in &lines[name] {
                            let mut line = line.clone();
                            line["id"] = msg["id"].clone();
                            write_json_line(&mut w, &line).await;
                        }
                    }
                    Some("close") => break,
                    _ => {}
                }
            }
        }
    });
    let exec = SidecarExecutor::with_spawner(test_config("wire", 1), Arc::new(spawner));

    let mut answers = serde_json::Map::new();
    for name in &names {
        let got = exec
            .query(name, &[], 10, Some(Duration::from_secs(5)))
            .await;
        answers.insert(name.clone(), answer_json(got));
    }
    exec.close().await;

    let native_errors = [
        ("snowflake_statement_error", classify_sqlstate("42000", "")),
        ("snowflake_connection_error", classify_sqlstate("08001", "")),
        (
            "snowflake_statement_timeout",
            classify_sqlstate("57014", ""),
        ),
        ("databricks_statement_error", classify_sqlstate("42P01", "")),
        ("driver_error_without_code", classify_driver_error("")),
    ];
    for (name, native) in native_errors {
        assert_eq!(answers[name], native_error(native), "{name}");
    }

    const NUMERIC: u32 = 1700;
    const FLOAT8: u32 = 701;
    let native_values = [
        (
            "snowflake_non_finite_real",
            native_rows(&[&[(FLOAT8, Some("NaN"))]]),
        ),
        (
            "bigquery_non_finite_float",
            native_rows(&[&[(FLOAT8, Some("-Infinity"))]]),
        ),
        (
            "snowflake_numbers",
            native_rows(&[
                &[
                    (NUMERIC, Some("42")),
                    (NUMERIC, Some("-12345678901234567890.50")),
                    (NUMERIC, Some("0.000")),
                    (FLOAT8, Some("1.5")),
                    (FLOAT8, Some("2.5e-07")),
                ],
                &[
                    (NUMERIC, None),
                    (NUMERIC, Some("7")),
                    (NUMERIC, Some("1")),
                    (FLOAT8, Some("-0")),
                    (FLOAT8, Some("1e+21")),
                ],
            ]),
        ),
        (
            "databricks_values",
            native_rows(&[&[
                (NUMERIC, Some("-9876.543210")),
                (FLOAT8, Some("1e-07")),
                (20, Some("9007199254740993")),
                (16, Some("t")),
                (25, Some("café")),
                (17, Some("\\xdead")),
                (1184, Some("2026-08-15 12:34:56.789012+00")),
                (1082, Some("2026-08-15")),
            ]]),
        ),
    ];
    for (name, native) in native_values {
        assert_eq!(answers[name]["rows"], native, "{name}");
    }

    snapshots::check_json(
        &snapshots::path(env!("CARGO_MANIFEST_DIR"), "sidecar/answers.json"),
        &Value::Object(answers),
    );
}
