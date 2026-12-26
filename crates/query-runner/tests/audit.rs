use parking_lot::Mutex;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use query_runner::audit::{Logger, Record, read_file_tail, utc_timestamp};
use query_runner::log::Event;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("qr-audit-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn process_uids() -> (u32, u32) {
    let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let real: u32 = parts.next().unwrap().parse().unwrap();
            let effective: u32 = parts.next().unwrap().parse().unwrap();
            return (real, effective);
        }
    }
    panic!("Uid line not found in /proc/self/status");
}

#[test]
fn append_writes_single_jsonl_line_with_expected_field_order_and_no_result_cells() {
    let dir = TempDir::new("jsonl");
    let path = dir.path().join("queries.jsonl");
    let logger = Logger::open(path.to_str().unwrap(), None).expect("open audit log");

    logger.append(Record {
        ts: Some(utc_timestamp(2026, 8, 15, 12, 0, 0, 0)),
        request_id: "req_1".into(),
        tenant_id: Some("org_1".into()),
        source: Some("warehouse_main".into()),
        key_id: Some("prod".into()),
        policy: Some("analytics".into()),
        op: "sql".into(),
        status: 200,
        error_code: None,
        rows: 2,
        duration_ms: 12,
        sql_sha256: Some("abc".into()),
        sql: Some("SELECT 1".into()),
        arg_count: 1,
        grain: None,
        object: None,
        rule: None,
    });
    logger.close().expect("close audit log");

    let raw = fs::read_to_string(&path).expect("read audit file");
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 1, "expected exactly one JSONL line: {raw:?}");
    let line = lines[0];

    assert_eq!(
        line,
        concat!(
            r#"{"time":"2026-08-15T12:00:00Z","#,
            r#""request_id":"req_1","#,
            r#""tenant_id":"org_1","#,
            r#""source":"warehouse_main","#,
            r#""key_id":"prod","#,
            r#""policy":"analytics","#,
            r#""op":"sql","#,
            r#""status":200,"#,
            r#""rows":2,"#,
            r#""duration_ms":12,"#,
            r#""sql_sha256":"abc","#,
            r#""sql":"SELECT 1","#,
            r#""arg_count":1}"#,
        ),
        "field names, values, or order did not match"
    );

    let parsed: serde_json::Value = serde_json::from_str(line).expect("valid json");
    let obj = parsed.as_object().expect("json object");
    assert!(!obj.contains_key("rows_data"), "result cells present");
    assert!(!line.contains("postgres://"), "dsn in log");

    let got = logger.tail(1);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].request_id, "req_1");
}

#[test]
fn append_writes_all_seventeen_fields_in_wire_order_when_populated() {
    let dir = TempDir::new("all-fields");
    let path = dir.path().join("queries.jsonl");
    let logger = Logger::open(path.to_str().unwrap(), None).expect("open audit log");

    logger.append(Record {
        ts: Some(utc_timestamp(2026, 8, 15, 12, 0, 0, 500_000_000)),
        request_id: "req_deny".into(),
        tenant_id: Some("org_1".into()),
        source: Some("warehouse_main".into()),
        key_id: Some("prod".into()),
        policy: Some("analytics".into()),
        op: "sql".into(),
        status: 403,
        error_code: Some("policy_denied".into()),
        rows: 0,
        duration_ms: 3,
        sql_sha256: Some("deadbeef".into()),
        sql: Some("SELECT ssn FROM employees".into()),
        arg_count: 2,
        grain: Some("field".into()),
        object: Some("public.employees.ssn".into()),
        rule: Some("fields.deny".into()),
    });

    let raw = fs::read_to_string(&path).expect("read audit file");
    let line = raw.trim();
    assert_eq!(
        line,
        concat!(
            r#"{"time":"2026-08-15T12:00:00.5Z","#,
            r#""request_id":"req_deny","#,
            r#""tenant_id":"org_1","#,
            r#""source":"warehouse_main","#,
            r#""key_id":"prod","#,
            r#""policy":"analytics","#,
            r#""op":"sql","#,
            r#""status":403,"#,
            r#""error_code":"policy_denied","#,
            r#""rows":0,"#,
            r#""duration_ms":3,"#,
            r#""sql_sha256":"deadbeef","#,
            r#""sql":"SELECT ssn FROM employees","#,
            r#""arg_count":2,"#,
            r#""grain":"field","#,
            r#""object":"public.employees.ssn","#,
            r#""rule":"fields.deny"}"#,
        )
    );
}

#[test]
fn append_reports_write_failure_via_warn_callback_without_failing() {
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = Arc::clone(&warnings);
    let logger = Logger::with_writer(
        Box::new(FailingWriter),
        10,
        Some(Box::new(move |event: &Event| {
            captured.lock().push(event.to_string());
        })),
    );

    logger.append(Record {
        request_id: "x".into(),
        op: "sql".into(),
        status: 200,
        ..Record::default()
    });

    let warnings = warnings.lock();
    assert_eq!(warnings.len(), 1, "expected exactly one warning");
    assert!(
        warnings[0].contains("audit write failed"),
        "unexpected warning: {}",
        warnings[0]
    );
    // Record is still kept in the in-memory ring even when file write fails.
    let tail = logger.tail(1);
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].request_id, "x");
    assert!(tail[0].ts.is_some(), "timestamp should be auto-populated");
}

#[test]
fn tail_ring_keeps_newest_records_in_order_after_wrap() {
    let logger = Logger::with_writer(Box::new(io::sink()), 3, None);
    for id in ["a", "b", "c", "d", "e"] {
        logger.append(Record {
            ts: Some(utc_timestamp(1970, 1, 1, 0, 0, 1, 0)),
            request_id: id.into(),
            op: "sql".into(),
            status: 200,
            ..Record::default()
        });
    }

    let ids = |records: Vec<Record>| -> Vec<String> {
        records.into_iter().map(|r| r.request_id).collect()
    };

    assert_eq!(ids(logger.tail(10)), vec!["c", "d", "e"]);
    assert_eq!(ids(logger.tail(1)), vec!["e"]);
    assert_eq!(ids(logger.tail(2)), vec!["d", "e"]);
    assert_eq!(ids(logger.tail(0)), vec!["c", "d", "e"]);
}

#[test]
fn read_file_tail_skips_corrupt_lines_and_caps_at_requested_count() {
    let dir = TempDir::new("file-tail");
    let path = dir.path().join("queries.jsonl");
    let body = concat!(
        r#"{"request_id":"a","op":"sql","status":200}"#,
        "\n",
        "not json\n",
        r#"{"request_id":"b","op":"sql","status":200}"#,
        "\n",
    );
    fs::write(&path, body).expect("write jsonl");

    let got = read_file_tail(path.to_str().unwrap(), 10);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].request_id, "a");
    assert_eq!(got[1].request_id, "b");

    let got = read_file_tail(path.to_str().unwrap(), 1);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].request_id, "b");

    assert!(read_file_tail("", 10).is_empty());
    assert!(read_file_tail("-", 10).is_empty());
    assert!(read_file_tail(path.to_str().unwrap(), 0).is_empty());
    assert!(read_file_tail(dir.path().join("missing.jsonl").to_str().unwrap(), 10).is_empty());
}

#[test]
fn reopen_starts_new_file_after_log_rotation() {
    let dir = TempDir::new("reopen");
    let path = dir.path().join("queries.jsonl");
    let logger = Logger::open(path.to_str().unwrap(), None).expect("open audit log");

    logger.append(Record {
        request_id: "before_rotate".into(),
        op: "sql".into(),
        status: 200,
        ..Record::default()
    });

    let rotated = dir.path().join("queries.jsonl.1");
    fs::rename(&path, &rotated).expect("rotate log file");

    logger.reopen().expect("reopen audit log");

    logger.append(Record {
        request_id: "after_rotate".into(),
        op: "sql".into(),
        status: 200,
        ..Record::default()
    });
    logger.close().expect("close audit log");

    let new_content = fs::read_to_string(&path).expect("read new file");
    assert!(
        new_content.contains("after_rotate") && !new_content.contains("before_rotate"),
        "unexpected new file content: {new_content}"
    );

    let old_content = fs::read_to_string(&rotated).expect("read rotated file");
    assert!(
        old_content.contains("before_rotate") && !old_content.contains("after_rotate"),
        "unexpected rotated file content: {old_content}"
    );
}

#[test]
fn open_in_unwritable_directory_names_uid_and_chown_fix() {
    let (uid, euid) = process_uids();
    if euid == 0 {
        // Root ignores directory permission bits; skip permission check under root.
        return;
    }

    let dir = TempDir::new("unwritable");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).expect("chmod 0500");

    let err = Logger::open(dir.path().join("queries.jsonl").to_str().unwrap(), None)
        .expect_err("expected error for unwritable directory");
    let msg = err.to_string();
    let want_uid = format!("uid {uid}");
    assert!(
        msg.contains(&want_uid) && msg.contains("chown"),
        "error {msg:?} should name {want_uid:?} and the chown fix"
    );
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn open_stdout_and_reopen_stdout_succeed_cleanly() {
    for path in ["", "-"] {
        let logger = Logger::open(path, None).expect("open stdout logger");
        logger.reopen().expect("reopen stdout is a no-op");
        logger.close().expect("close stdout is a no-op");
    }
}

#[test]
fn reopen_failure_reports_warning_with_uid_and_chown_hint() {
    let (uid, euid) = process_uids();
    if euid == 0 {
        return;
    }

    let dir = TempDir::new("reopen-fail");
    let path = dir.path().join("queries.jsonl");
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = Arc::clone(&warnings);
    let logger = Logger::open(
        path.to_str().unwrap(),
        Some(Box::new(move |event: &Event| {
            captured.lock().push(event.to_string());
        })),
    )
    .expect("open initial audit log");

    let rotated = dir.path().join("queries.jsonl.1");
    fs::rename(&path, &rotated).expect("rotate log file");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).expect("chmod 0500");

    let err = logger
        .reopen()
        .expect_err("reopen in unwritable dir should fail");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    let want_uid = format!("uid {uid}");
    assert!(err.to_string().contains(&want_uid) && err.to_string().contains("chown"));

    let warnings = warnings.lock();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].starts_with("audit reopen failed error="));
    assert!(warnings[0].contains(&want_uid));
}

#[test]
fn read_file_tail_round_trips_timestamps_and_creates_private_file_mode() {
    let dir = TempDir::new("roundtrip");
    let path = dir.path().join("queries.jsonl");
    let logger = Logger::open(path.to_str().unwrap(), None).expect("open audit log");

    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode & 0o077,
        0,
        "audit log should not be group/world accessible: {mode:o}"
    );

    let ts = utc_timestamp(2026, 8, 15, 12, 34, 56, 123_456_000);
    logger.append(Record {
        ts: Some(ts),
        request_id: "req_rt".into(),
        op: "sql".into(),
        status: 200,
        rows: 5,
        duration_ms: 42,
        arg_count: 3,
        ..Record::default()
    });
    logger.close().expect("close audit log");

    let records = read_file_tail(path.to_str().unwrap(), 10);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].ts, Some(ts));
    assert_eq!(records[0].request_id, "req_rt");
    assert_eq!(records[0].rows, 5);
    assert_eq!(records[0].duration_ms, 42);
    assert_eq!(records[0].arg_count, 3);
}

/// `?n=` reaches this from the request, so no count may size a buffer or grow past the limit.
#[test]
fn read_file_tail_returns_at_most_a_thousand_records() {
    let dir = TempDir::new("file-tail-limit");
    let path = dir.path().join("queries.jsonl");
    let body: String = (0..1001)
        .map(|n| format!("{{\"request_id\":\"r{n}\",\"op\":\"sql\",\"status\":200}}\n"))
        .collect();
    fs::write(&path, body).expect("write jsonl");

    let got = read_file_tail(path.to_str().unwrap(), usize::MAX);
    assert_eq!(got.len(), 1000);
    assert_eq!(got[0].request_id, "r1");
    assert_eq!(got[999].request_id, "r1000");
}
