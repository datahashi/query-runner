//! The sidecar's limits and error edges: the stderr capture cap, an unclassified driver error's
//! detail, and the cancel sent when a caller drops a query in flight.

use std::sync::Arc;
use std::time::Duration;

use query_runner::run::{Executor, RunError, SidecarExecutor};
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::sync::mpsc;

use super::{DuplexSpawner, read_json_line, test_config, write_json_line};

/// A sidecar that opens, then answers each query with `answer(id, sql)` (nothing for `None`)
/// and reports each query and cancel it reads to `seen`.
fn fake(
    answer: fn(u64, &str) -> Option<Value>,
    seen: mpsc::UnboundedSender<String>,
) -> DuplexSpawner {
    DuplexSpawner::new(move |_attempt, stream| {
        let seen = seen.clone();
        async move {
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            let _ = read_json_line(&mut reader).await;
            write_json_line(&mut w, &json!({"op": "opened"})).await;
            while let Some(msg) = read_json_line(&mut reader).await {
                if let Some(op) = msg["op"].as_str() {
                    let _ = seen.send(op.to_owned());
                }
                match msg["op"].as_str() {
                    Some("query") => {
                        let id = msg["id"].as_u64().unwrap();
                        if let Some(line) = answer(id, msg["sql"].as_str().unwrap_or("")) {
                            write_json_line(&mut w, &line).await;
                        }
                    }
                    Some("close") => break,
                    _ => {}
                }
            }
        }
    })
    .0
}

#[tokio::test]
async fn an_unclassified_driver_error_keeps_its_detail() {
    let spawner = fake(
        |id, _| Some(json!({"id": id, "error": {"class": "driver", "detail": "connection reset"}})),
        mpsc::unbounded_channel().0,
    );
    let exec = SidecarExecutor::with_spawner(test_config("dsn", 1), Arc::new(spawner));
    let err = exec
        .query("SELECT 1", &[], 10, Some(Duration::from_secs(5)))
        .await
        .unwrap_err();
    match err {
        RunError::Unreachable { detail } => {
            assert_eq!(detail.as_deref(), Some("connection reset"));
        }
        other => panic!("got {other:?}"),
    }
    exec.close().await;
}

#[tokio::test]
async fn a_query_dropped_in_flight_is_canceled_on_the_sidecar() {
    let (seen, mut ops) = mpsc::unbounded_channel();
    let exec =
        SidecarExecutor::with_spawner(test_config("dsn", 1), Arc::new(fake(|_, _| None, seen)));
    let wait = Duration::from_secs(10);
    {
        let query = exec.query("SELECT pg_sleep(60)", &[], 10, None);
        tokio::pin!(query);
        // WHY: the query is dropped only once the sidecar has it, so a slow start never
        // turns into a query that was never sent and so never canceled.
        tokio::select! {
            done = &mut query => panic!("the fake never answers: {done:?}"),
            op = tokio::time::timeout(wait, ops.recv()) => {
                assert_eq!(op.unwrap().as_deref(), Some("query"));
            }
        }
    }
    let next = tokio::time::timeout(wait, ops.recv()).await;
    assert_eq!(
        next.unwrap().as_deref(),
        Some("cancel"),
        "dropping the query sends cancel"
    );
    exec.close().await;
}

/// A sidecar binary that writes three stderr lines (one longer than the capture cap, one of
/// 2048 bytes, one short) and exits before opening.
fn noisy_binary() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("qr-noisy-sidecar-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sidecar.sh");
    let script = "#!/bin/sh
long=y; i=0; while [ $i -lt 15 ]; do long=$long$long; i=$((i+1)); done
mid=x; i=0; while [ $i -lt 11 ]; do mid=$mid$mid; i=$((i+1)); done
printf '%s\\n' \"$long\" >&2
printf '%s\\n' \"$mid\" >&2
printf 'last\\n' >&2
";
    std::fs::write(&path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[tokio::test]
async fn stderr_capture_keeps_lines_up_to_16_kib_and_drops_a_longer_one() {
    let mut config = test_config("dsn", 1);
    config.binary = noisy_binary();
    let exec = SidecarExecutor::new(config);
    let _ = exec.ping(Some(Duration::from_secs(5))).await;
    let want = format!("{}\nlast\n", "x".repeat(2048));
    let mut captured = String::new();
    for _ in 0..100 {
        captured = exec.captured_stderr();
        if captured.ends_with("last\n") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // WHY: the 32 KiB line alone passes the 16 KiB cap, so it is dropped whole; the
    // 2 KiB line and the last one fit under it.
    assert_eq!(
        captured.len(),
        want.len(),
        "captured {} bytes",
        captured.len()
    );
    assert_eq!(captured, want);
    exec.close().await;
}

#[tokio::test]
async fn an_argument_the_driver_cannot_bind_is_the_callers_error() {
    let spawner = fake(
        |id, _| {
            Some(json!({"id": id, "error": {"class": "argument", "detail": "unsupported type"}}))
        },
        mpsc::unbounded_channel().0,
    );
    let exec = SidecarExecutor::with_spawner(test_config("dsn", 1), Arc::new(spawner));
    let err = exec
        .query("SELECT ?", &[json!([1])], 10, Some(Duration::from_secs(5)))
        .await
        .unwrap_err();
    assert_eq!(err.query_error_class(), Some("invalid argument"), "{err:?}");
    exec.close().await;
}
