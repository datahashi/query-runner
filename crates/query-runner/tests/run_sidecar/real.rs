//! The real sidecar binary: its own tests and its egress guard.

use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use query_runner::egress::Mode;
use query_runner::run::{
    Executor, RunError, SIDECAR_ENV_ALLOWLIST, SidecarConfig, SidecarExecutor,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};

/// The sidecar's source folder, when its toolchain is on `PATH`.
fn sidecar_source() -> Option<PathBuf> {
    let probe = StdCommand::new("go").arg("version").output();
    if !matches!(probe, Ok(out) if out.status.success()) {
        // WHY: a CI job without the toolchain would pass with none of the sidecar's tests run.
        assert!(
            std::env::var_os("CI").is_none(),
            "the sidecar's toolchain is not on PATH, and CI must run the sidecar's tests"
        );
        eprintln!("SKIPPED: the sidecar's toolchain is not on PATH");
        return None;
    }
    Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sidecar"))
}

fn build_real_sidecar_binary() -> Option<PathBuf> {
    static BIN: OnceLock<Option<PathBuf>> = OnceLock::new();
    BIN.get_or_init(|| {
        let sidecar_dir = sidecar_source()?;
        let repo_root = sidecar_dir.join("..");
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| repo_root.join("target"));
        let bin_path = target_dir.join("query-runner-sidecar-test");
        let output = StdCommand::new("go")
            .current_dir(&sidecar_dir)
            .args(["build", "-o"])
            .arg(&bin_path)
            .arg(".")
            .output()
            .expect("invoke sidecar build");
        assert!(
            output.status.success(),
            "sidecar build failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Some(bin_path)
    })
    .clone()
}

#[tokio::test]
async fn real_sidecar_snowflake_public_only_blocks_loopback_and_never_leaks_dsn() {
    let Some(bin_path) = build_real_sidecar_binary() else {
        return;
    };

    const SECRET: &str = "secret-sidecar-pass-987654";

    // 1. public_only without allow_private refuses loopback before dialing.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_clone = Arc::clone(&accepted);
    let accept_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepted_clone.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let blocked_dsn = format!(
        "u:{SECRET}@127.0.0.1:{port}/db?account=acct&protocol=http&loginTimeout=2&maxRetryCount=1"
    );
    let exec = SidecarExecutor::new(SidecarConfig {
        engine: "snowflake".to_owned(),
        dsn: blocked_dsn.clone(),
        max_conns: 1,
        egress: Mode::PublicOnly,
        allow_private: false,
        binary: bin_path.clone(),
    });

    let err = exec
        .ping(Some(Duration::from_secs(5)))
        .await
        .expect_err("public_only must reject loopback snowflake target");
    assert!(
        matches!(err, RunError::Unreachable { .. }),
        "expected unreachable, got {err:?}"
    );
    assert!(
        !err.to_string().contains(SECRET),
        "error text leaked DSN secret: {err}"
    );
    let stderr_text = exec.captured_stderr();
    assert!(
        !stderr_text.contains(SECRET),
        "stderr leaked DSN secret: {stderr_text}"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "public_only must not attempt any TCP dial to loopback"
    );
    accept_task.abort();
    exec.close().await;

    // 2. allow_private = true attempts the dial; verify /proc/<pid>/cmdline & environ never hold DSN.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port2 = listener2.local_addr().unwrap().port();
    let dialed = Arc::new(Notify::new());
    let dialed_clone = Arc::clone(&dialed);
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let accepted2 = Arc::new(AtomicUsize::new(0));
    let accepted2_clone = Arc::clone(&accepted2);
    let accept_task2 = tokio::spawn(async move {
        if let Ok((stream, _)) = listener2.accept().await {
            accepted2_clone.fetch_add(1, Ordering::SeqCst);
            dialed_clone.notify_one();
            let _ = release_rx.await;
            drop(stream);
        }
    });

    let allowed_dsn = format!(
        "u:{SECRET}@127.0.0.1:{port2}/db?account=acct&protocol=http&loginTimeout=3&maxRetryCount=1"
    );
    let exec2 = Arc::new(SidecarExecutor::new(SidecarConfig {
        engine: "snowflake".to_owned(),
        dsn: allowed_dsn.clone(),
        max_conns: 1,
        egress: Mode::PublicOnly,
        allow_private: true,
        binary: bin_path,
    }));

    let exec2_ping = Arc::clone(&exec2);
    let ping_task =
        tokio::spawn(async move { exec2_ping.ping(Some(Duration::from_secs(6))).await });

    tokio::time::timeout(Duration::from_secs(5), dialed.notified())
        .await
        .expect("allow_private must attempt dialing the loopback listener");
    assert!(accepted2.load(Ordering::SeqCst) > 0);

    #[cfg(target_os = "linux")]
    {
        let pid = exec2
            .child_pid()
            .expect("live sidecar child must report its PID");
        let cmdline =
            std::fs::read(format!("/proc/{pid}/cmdline")).expect("read /proc/<pid>/cmdline");
        let cmdline_str = String::from_utf8_lossy(&cmdline);
        assert!(
            !cmdline_str.contains(SECRET),
            "DSN leaked into /proc/{pid}/cmdline: {cmdline_str}"
        );
        let environ =
            std::fs::read(format!("/proc/{pid}/environ")).expect("read /proc/<pid>/environ");
        let environ_str = String::from_utf8_lossy(&environ);
        assert!(
            !environ_str.contains(SECRET),
            "DSN leaked into /proc/{pid}/environ"
        );
        assert!(
            !environ_str.contains("QUERY_RUNNER_ALLOW_PRIVATE_EGRESS="),
            "sidecar child must not inherit QUERY_RUNNER_ALLOW_PRIVATE_EGRESS"
        );
        for entry in environ.split(|b| *b == 0).filter(|e| !e.is_empty()) {
            let entry = String::from_utf8_lossy(entry);
            let name = entry.split('=').next().unwrap_or_default();
            assert!(
                SIDECAR_ENV_ALLOWLIST.contains(&name),
                "sidecar child inherited {name} from the runner's environment"
            );
        }
    }

    let _ = release_tx.send(());
    let _ = accept_task2.await;
    let err2 = ping_task
        .await
        .expect("ping task joins")
        .expect_err("closed loopback socket fails ping");
    assert!(
        !err2.to_string().contains(SECRET),
        "error text leaked DSN secret: {err2}"
    );
    let stderr2 = exec2.captured_stderr();
    assert!(
        !stderr2.contains(SECRET),
        "stderr leaked DSN secret: {stderr2}"
    );
    exec2.close().await;
}

/// The sidecar's own tests. One of them keeps `sidecar/wire.json` in step with the lines the
/// sidecar writes, which `sidecar_answers_match_native_answers` plays.
#[test]
fn sidecar_own_tests_pass() {
    let Some(sidecar_dir) = sidecar_source() else {
        return;
    };
    let output = StdCommand::new("go")
        .current_dir(&sidecar_dir)
        .args(["test", "./..."])
        .output()
        .expect("run the sidecar's tests");
    assert!(
        output.status.success(),
        "sidecar tests failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
