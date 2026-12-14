//! The sidecar executor against a fake over pipes: streaming, cancel, timeouts, crashes,
//! multiplexing and back-pressure.

use query_runner::BoxFuture;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use query_runner::egress::Mode;
use query_runner::run::{
    Column, Executor, RowControl, RowSink, RunError, SidecarExecutor, SinkError, open_backend,
};
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::sync::{Mutex, Notify};

use super::{DuplexSpawner, StopAfterSink, read_json_line, test_config, write_json_line};

#[tokio::test]
async fn sidecar_query_streams_rows_truncation_and_bytes_scanned_lazily() {
    let seen_open = Arc::new(Mutex::new(None::<Value>));
    let seen_open_clone = Arc::clone(&seen_open);

    let (spawner, spawns) = DuplexSpawner::new(move |_attempt, stream| {
        let seen_open = Arc::clone(&seen_open_clone);
        async move {
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            let open = read_json_line(&mut reader).await.expect("open msg");
            *seen_open.lock().await = Some(open);
            write_json_line(&mut w, &json!({"op": "opened"})).await;

            while let Some(msg) = read_json_line(&mut reader).await {
                match msg["op"].as_str() {
                    Some("query") => {
                        let id = msg["id"].as_u64().unwrap();
                        assert_eq!(msg["sql"], "SELECT id, name FROM t WHERE id > ?");
                        assert_eq!(msg["args"], json!([10]));
                        assert_eq!(msg["max_rows"], 2);
                        write_json_line(
                            &mut w,
                            &json!({
                                "id": id,
                                "columns": [
                                    {"name": "id", "type": "NUMBER"},
                                    {"name": "name", "type": "VARCHAR"}
                                ]
                            }),
                        )
                        .await;
                        write_json_line(&mut w, &json!({"id": id, "row": [11, "alpha"]})).await;
                        write_json_line(&mut w, &json!({"id": id, "row": [12, "beta"]})).await;
                        write_json_line(
                            &mut w,
                            &json!({
                                "id": id,
                                "done": {"rows": 2, "truncated": true, "bytes_scanned": 4096}
                            }),
                        )
                        .await;
                    }
                    Some("close") => break,
                    _ => {}
                }
            }
        }
    });

    let exec = SidecarExecutor::with_spawner(test_config("secret-dsn-value", 2), Arc::new(spawner));
    assert_eq!(
        spawns.load(Ordering::SeqCst),
        0,
        "sidecar must start lazily"
    );

    let res = exec
        .query(
            "SELECT id, name FROM t WHERE id > ?",
            &[json!(10)],
            2,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("query succeeds");

    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    assert_eq!(
        res.columns,
        vec![
            Column {
                name: "id".to_owned(),
                type_name: "NUMBER".to_owned()
            },
            Column {
                name: "name".to_owned(),
                type_name: "VARCHAR".to_owned()
            },
        ]
    );
    assert_eq!(
        res.rows,
        vec![
            vec![json!(11), json!("alpha")],
            vec![json!(12), json!("beta")]
        ]
    );
    assert_eq!(res.row_count, 2);
    assert!(res.truncated);
    assert_eq!(res.bytes_scanned, 4096);

    let open = seen_open.lock().await.clone().expect("open recorded");
    assert_eq!(open["op"], "open");
    assert_eq!(open["engine"], "snowflake");
    assert_eq!(open["dsn"], "secret-dsn-value");
    assert_eq!(open["max_conns"], 2);
    assert_eq!(open["egress"], "public_only");
    assert_eq!(open["allow_private"], false);

    // Second query reuses the same child process.
    let _ = exec
        .query(
            "SELECT id, name FROM t WHERE id > ?",
            &[json!(10)],
            2,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("second query succeeds");
    assert_eq!(spawns.load(Ordering::SeqCst), 1);

    exec.close().await;
}

#[tokio::test]
async fn sidecar_stream_stop_sends_cancel_and_marks_truncated() {
    let canceled = Arc::new(Mutex::new(Vec::<u64>::new()));
    let canceled_clone = Arc::clone(&canceled);
    let cancel_notify = Arc::new(Notify::new());
    let cancel_notify_clone = Arc::clone(&cancel_notify);

    let (spawner, _) = DuplexSpawner::new(move |_attempt, stream| {
        let canceled = Arc::clone(&canceled_clone);
        let cancel_notify = Arc::clone(&cancel_notify_clone);
        async move {
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            let _ = read_json_line(&mut reader).await;
            write_json_line(&mut w, &json!({"op": "opened"})).await;

            while let Some(msg) = read_json_line(&mut reader).await {
                match msg["op"].as_str() {
                    Some("query") => {
                        let id = msg["id"].as_u64().unwrap();
                        write_json_line(
                            &mut w,
                            &json!({"id": id, "columns": [{"name": "n", "type": "INT"}]}),
                        )
                        .await;
                        write_json_line(&mut w, &json!({"id": id, "row": [1]})).await;
                        write_json_line(&mut w, &json!({"id": id, "row": [2]})).await;
                        write_json_line(&mut w, &json!({"id": id, "row": [3]})).await;
                    }
                    Some("cancel") => {
                        let id = msg["id"].as_u64().unwrap();
                        canceled.lock().await.push(id);
                        cancel_notify.notify_one();
                        write_json_line(
                            &mut w,
                            &json!({"id": id, "done": {"rows": 1, "truncated": true, "bytes_scanned": 0}}),
                        )
                        .await;
                    }
                    Some("close") => break,
                    _ => {}
                }
            }
        }
    });

    let exec = SidecarExecutor::with_spawner(test_config("dsn", 1), Arc::new(spawner));
    let mut sink = StopAfterSink::new(1);
    let summary = exec
        .stream(
            "SELECT n FROM t",
            &[],
            100,
            Some(Duration::from_secs(5)),
            &mut sink,
        )
        .await
        .expect("stream stops cleanly");

    assert_eq!(sink.columns_called, 1);
    assert_eq!(sink.rows, vec![vec![json!(1)]]);
    assert_eq!(summary.row_count, 1);
    assert!(summary.truncated);
    tokio::time::timeout(Duration::from_secs(2), cancel_notify.notified())
        .await
        .expect("cancel must be sent on early stop");
    assert!(!canceled.lock().await.is_empty());
    exec.close().await;
}

#[tokio::test]
async fn sidecar_ping_timeout_cancel_and_error_classes_scrub_dsn() {
    const SECRET_DSN: &str = "user:top-secret-password@acct.snowflakecomputing.com:443/DB";
    let canceled = Arc::new(Mutex::new(Vec::<u64>::new()));
    let canceled_clone = Arc::clone(&canceled);

    let (spawner, _) = DuplexSpawner::new(move |_attempt, stream| {
        let canceled = Arc::clone(&canceled_clone);
        async move {
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            let _ = read_json_line(&mut reader).await;
            write_json_line(&mut w, &json!({"op": "opened"})).await;

            while let Some(msg) = read_json_line(&mut reader).await {
                match msg["op"].as_str() {
                    Some("ping") => {
                        let id = msg["id"].as_u64().unwrap();
                        write_json_line(
                            &mut w,
                            &json!({"id": id, "done": {"rows": 0, "truncated": false, "bytes_scanned": 0}}),
                        )
                        .await;
                    }
                    Some("query") => {
                        let id = msg["id"].as_u64().unwrap();
                        match msg["sql"].as_str().unwrap_or("") {
                            "FAIL_QUERY" => {
                                write_json_line(
                                    &mut w,
                                    &json!({
                                        "id": id,
                                        "error": {"class": "driver", "sqlstate": "42601", "detail": "syntax error near X"}
                                    }),
                                )
                                .await;
                            }
                            "FAIL_UNREACHABLE_LEAK" => {
                                write_json_line(
                                    &mut w,
                                    &json!({
                                        "id": id,
                                        "error": {
                                            "class": "driver",
                                            "detail": format!("failed dialing {SECRET_DSN}")
                                        }
                                    }),
                                )
                                .await;
                            }
                            "FAIL_TIMEOUT" => {
                                write_json_line(
                                    &mut w,
                                    &json!({
                                        "id": id,
                                        "error": {"class": "timeout", "detail": "deadline exceeded"}
                                    }),
                                )
                                .await;
                            }
                            "HANG" => {
                                // Wait for cancel from client timeout.
                            }
                            _ => {}
                        }
                    }
                    Some("cancel") => {
                        let id = msg["id"].as_u64().unwrap();
                        canceled.lock().await.push(id);
                    }
                    Some("close") => break,
                    _ => {}
                }
            }
        }
    });

    let exec = SidecarExecutor::with_spawner(test_config(SECRET_DSN, 2), Arc::new(spawner));

    exec.ping(Some(Duration::from_secs(5)))
        .await
        .expect("ping ok");

    let err = exec
        .query("FAIL_QUERY", &[], 10, Some(Duration::from_secs(5)))
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::QueryFailed { .. }), "got {err:?}");

    let err = exec
        .query(
            "FAIL_UNREACHABLE_LEAK",
            &[],
            10,
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::Unreachable { .. }), "got {err:?}");
    assert!(
        !err.to_string().contains("top-secret-password"),
        "DSN secret leaked: {err}"
    );

    let err = exec
        .query("FAIL_TIMEOUT", &[], 10, Some(Duration::from_secs(5)))
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::Timeout), "got {err:?}");

    // Client-side timeout sends cancel and returns Timeout.
    let err = exec
        .query("HANG", &[], 10, Some(Duration::from_millis(80)))
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::Timeout), "got {err:?}");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!canceled.lock().await.is_empty(), "cancel sent on timeout");

    // Debug output never contains the DSN.
    let debug_text = format!("{exec:?}");
    assert!(
        !debug_text.contains("top-secret-password"),
        "Debug leaked DSN: {debug_text}"
    );
    exec.close().await;
}

#[tokio::test]
async fn sidecar_crash_mid_query_fails_unreachable_and_next_query_respawns() {
    let (spawner, spawns) = DuplexSpawner::new(move |attempt, stream| async move {
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let _ = read_json_line(&mut reader).await;
        write_json_line(&mut w, &json!({"op": "opened"})).await;

        while let Some(msg) = read_json_line(&mut reader).await {
            if msg["op"] == "query" {
                let id = msg["id"].as_u64().unwrap();
                if attempt == 1 {
                    // Send columns then die immediately without done.
                    write_json_line(
                        &mut w,
                        &json!({"id": id, "columns": [{"name": "x", "type": "INT"}]}),
                    )
                    .await;
                    return;
                }
                write_json_line(
                    &mut w,
                    &json!({"id": id, "columns": [{"name": "x", "type": "INT"}]}),
                )
                .await;
                write_json_line(&mut w, &json!({"id": id, "row": [42]})).await;
                write_json_line(
                    &mut w,
                    &json!({"id": id, "done": {"rows": 1, "truncated": false, "bytes_scanned": 0}}),
                )
                .await;
            } else if msg["op"] == "close" {
                return;
            }
        }
    });

    let exec = SidecarExecutor::with_spawner(test_config("dsn", 2), Arc::new(spawner));

    let err = exec
        .query("SELECT 1", &[], 10, Some(Duration::from_secs(5)))
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::Unreachable { .. }), "got {err:?}");
    assert_eq!(spawns.load(Ordering::SeqCst), 1);

    let res = exec
        .query("SELECT 42", &[], 10, Some(Duration::from_secs(5)))
        .await
        .expect("respawned sidecar answers");
    assert_eq!(spawns.load(Ordering::SeqCst), 2);
    assert_eq!(res.rows, vec![vec![json!(42)]]);
    exec.close().await;
}

#[tokio::test]
async fn sidecar_multiplexes_up_to_max_conns_concurrent_queries() {
    let max_seen_in_flight = Arc::new(AtomicUsize::new(0));
    let max_seen_clone = Arc::clone(&max_seen_in_flight);

    let (spawner, _) = DuplexSpawner::new(move |_attempt, stream| {
        let max_seen = Arc::clone(&max_seen_clone);
        async move {
            let (r, w) = tokio::io::split(stream);
            let writer = Arc::new(Mutex::new(w));
            let mut reader = BufReader::new(r);
            let _ = read_json_line(&mut reader).await;
            {
                let mut guard = writer.lock().await;
                write_json_line(&mut *guard, &json!({"op": "opened"})).await;
            }

            let in_flight = Arc::new(AtomicUsize::new(0));
            let mut handles = Vec::new();
            while let Some(msg) = read_json_line(&mut reader).await {
                if msg["op"] == "query" {
                    let id = msg["id"].as_u64().unwrap();
                    let tag = msg["sql"].as_str().unwrap_or("").to_owned();
                    let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_seen.fetch_max(cur, Ordering::SeqCst);
                    let w = Arc::clone(&writer);
                    let in_flight = Arc::clone(&in_flight);
                    handles.push(tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        {
                            let mut guard = w.lock().await;
                            write_json_line(
                                &mut *guard,
                                &json!({"id": id, "columns": [{"name": "tag", "type": "TEXT"}]}),
                            )
                            .await;
                            write_json_line(&mut *guard, &json!({"id": id, "row": [tag]})).await;
                            write_json_line(
                                &mut *guard,
                                &json!({"id": id, "done": {"rows": 1, "truncated": false, "bytes_scanned": 0}}),
                            )
                            .await;
                        }
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }));
                } else if msg["op"] == "close" {
                    break;
                }
            }
            for h in handles {
                let _ = h.await;
            }
        }
    });

    let exec = Arc::new(SidecarExecutor::with_spawner(
        test_config("dsn", 2),
        Arc::new(spawner),
    ));

    let mut tasks = Vec::new();
    for i in 0..4 {
        let exec = Arc::clone(&exec);
        tasks.push(tokio::spawn(async move {
            let sql = format!("q{i}");
            let res = exec
                .query(&sql, &[], 10, Some(Duration::from_secs(5)))
                .await
                .expect("concurrent query succeeds");
            (sql, res.rows[0][0].clone())
        }));
    }

    let mut got = HashMap::new();
    for task in tasks {
        let (sql, cell) = task.await.expect("task joins");
        got.insert(sql, cell);
    }
    for i in 0..4 {
        assert_eq!(got.get(&format!("q{i}")), Some(&json!(format!("q{i}"))));
    }
    assert_eq!(
        max_seen_in_flight.load(Ordering::SeqCst),
        2,
        "at most max_conns queries should be in flight on the child at once"
    );
    exec.close().await;
}

#[tokio::test]
async fn open_backend_dispatches_sidecar_engines() {
    for engine in ["snowflake", "bigquery", "databricks"] {
        let exec = open_backend(engine, "placeholder-dsn", 2, Mode::PublicOnly)
            .await
            .expect("sidecar engine dispatches lazily");
        exec.close().await;
    }
}

/// Blocks on its first row until released, then stops the query.
struct GatedSink {
    release: Arc<Notify>,
}

impl RowSink for GatedSink {
    fn columns<'a>(&'a mut self, _columns: Vec<Column>) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move { Ok(()) })
    }

    fn row<'a>(&'a mut self, _row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>> {
        Box::pin(async move {
            self.release.notified().await;
            Ok(RowControl::Stop)
        })
    }
}

#[tokio::test]
async fn slow_consumer_holds_the_sidecar_back_instead_of_buffering_every_row() {
    const TOTAL_ROWS: usize = 20_000;
    let written = Arc::new(AtomicUsize::new(0));
    let written_by_fake = Arc::clone(&written);
    let (spawner, _) = DuplexSpawner::new(move |_, stream| {
        let written = Arc::clone(&written_by_fake);
        async move {
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let _open = read_json_line(&mut reader).await;
            write_json_line(&mut write_half, &json!({"op": "opened"})).await;
            let query = read_json_line(&mut reader).await.expect("query line");
            let id = query["id"].as_u64().unwrap();
            write_json_line(
                &mut write_half,
                &json!({"id": id, "columns": [{"name": "n", "type": "NUMBER"}]}),
            )
            .await;
            for n in 0..TOTAL_ROWS {
                write_json_line(&mut write_half, &json!({"id": id, "row": [n]})).await;
                written.fetch_add(1, Ordering::SeqCst);
            }
            write_json_line(
                &mut write_half,
                &json!({"id": id, "done": {"rows": TOTAL_ROWS, "truncated": false, "bytes_scanned": 0}}),
            )
            .await;
            // Keep the pipe open so the cancel the executor sends has somewhere to go.
            let _ = read_json_line(&mut reader).await;
        }
    });
    let exec = Arc::new(SidecarExecutor::with_spawner(
        test_config("snowflake://u:p@acct/db", 1),
        Arc::new(spawner),
    ));
    let release = Arc::new(Notify::new());
    let mut sink = GatedSink {
        release: Arc::clone(&release),
    };
    let task_exec = Arc::clone(&exec);
    let query = tokio::spawn(async move {
        task_exec
            .stream(
                "SELECT n",
                &[],
                TOTAL_ROWS,
                Some(Duration::from_secs(30)),
                &mut sink,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent_while_blocked = written.load(Ordering::SeqCst);
    assert!(
        sent_while_blocked < TOTAL_ROWS / 2,
        "sidecar wrote {sent_while_blocked} of {TOTAL_ROWS} rows while the consumer was blocked"
    );

    release.notify_one();
    let result = query
        .await
        .unwrap()
        .expect("stream ends after the sink stops");
    assert!(result.truncated);
}
