//! JSONL audit logger with a bounded in-memory tail ring.
//!
//! Records capture request metadata, policy decisions, and execution metrics,
//! never query result cells or warehouse credentials. Write failures report
//! through the warning callback and never fail a query.

use parking_lot::Mutex;
use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::log::Event;

use crate::timestamp;
pub use crate::timestamp::utc_timestamp;

/// Default number of records retained in the in-memory ring.
pub const DEFAULT_RING_CAPACITY: usize = 1000;

/// Default number of records returned by [`Logger::tail`] when `0` is passed.
pub const DEFAULT_TAIL_LIMIT: usize = 100;

/// Most records a tail returns, from the ring or from the file.
pub const MAX_TAIL_LIMIT: usize = 1000;

/// Maximum JSONL line length read by [`read_file_tail`].
const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Callback invoked when audit serialization, writing, or reopening fails.
pub type WarnCallback = Box<dyn Fn(&Event) + Send + Sync>;

/// One JSONL audit record. Optional fields are omitted when unset so deny-only
/// fields stay off successful query lines. Result cells are never part of a
/// record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    #[serde(default, rename = "time", alias = "ts", with = "timestamp::serde_opt")]
    pub ts: Option<SystemTime>,
    #[serde(default)]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub policy: Option<String>,
    #[serde(default)]
    pub op: String,
    #[serde(default)]
    pub status: u16,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub error_code: Option<String>,
    #[serde(default)]
    pub rows: usize,
    #[serde(default)]
    pub duration_ms: i64,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub sql_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub sql: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub arg_count: usize,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub grain: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub object: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub rule: Option<String>,
}

fn is_none_or_empty(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(str::is_empty)
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Error returned when opening or reopening an audit log file fails.
#[derive(Debug)]
pub struct OpenError {
    source: io::Error,
    hint: Option<String>,
}

impl OpenError {
    /// Returns the underlying I/O error kind.
    pub fn kind(&self) -> io::ErrorKind {
        self.source.kind()
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.hint {
            Some(hint) => write!(f, "{} ({hint})", self.source),
            None => fmt::Display::fmt(&self.source, f),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

enum Sink {
    File(File),
    Stdout,
    Custom(Box<dyn Write + Send>),
    Closed,
}

impl Sink {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::File(file) => file.write_all(bytes),
            Self::Stdout => io::stdout().write_all(bytes),
            Self::Custom(writer) => writer.write_all(bytes),
            Self::Closed => Ok(()),
        }
    }
}

struct LoggerState {
    sink: Sink,
    ring: VecDeque<Record>,
    ring_max: usize,
}

/// Thread-safe JSONL audit logger backed by a file, stdout, or custom writer,
/// plus a bounded in-memory ring for admin log inspection.
pub struct Logger {
    path: Option<PathBuf>,
    state: Mutex<LoggerState>,
    warn: Option<WarnCallback>,
}

impl fmt::Debug for Logger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Logger")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Logger {
    /// Opens an audit log at `path`, or writes to stdout when `path` is empty
    /// or `"-"`. Permission failures include the current process uid/gid and a
    /// `chown` remediation hint.
    pub fn open(path: &str, warn: Option<WarnCallback>) -> Result<Self, OpenError> {
        if path.is_empty() || path == "-" {
            return Ok(Self {
                path: None,
                state: Mutex::new(LoggerState {
                    sink: Sink::Stdout,
                    ring: VecDeque::with_capacity(DEFAULT_RING_CAPACITY),
                    ring_max: DEFAULT_RING_CAPACITY,
                }),
                warn,
            });
        }

        let path_buf = PathBuf::from(path);
        let file = open_append_file(&path_buf)?;
        Ok(Self {
            path: Some(path_buf),
            state: Mutex::new(LoggerState {
                sink: Sink::File(file),
                ring: VecDeque::with_capacity(DEFAULT_RING_CAPACITY),
                ring_max: DEFAULT_RING_CAPACITY,
            }),
            warn,
        })
    }

    /// Creates a logger writing to a custom sink with the given ring capacity
    /// (defaulting to [`DEFAULT_RING_CAPACITY`] if `0`).
    pub fn with_writer(
        writer: Box<dyn Write + Send>,
        ring_capacity: usize,
        warn: Option<WarnCallback>,
    ) -> Self {
        let ring_max = if ring_capacity == 0 {
            DEFAULT_RING_CAPACITY
        } else {
            ring_capacity
        };
        Self {
            path: None,
            state: Mutex::new(LoggerState {
                sink: Sink::Custom(writer),
                ring: VecDeque::with_capacity(ring_max),
                ring_max,
            }),
            warn,
        }
    }

    /// Appends one record to the in-memory ring and writes one JSON line to the
    /// configured sink. Serialization or write errors are reported via the warn
    /// callback and never returned or panicked.
    pub fn append(&self, mut record: Record) {
        if record.ts.is_none() {
            record.ts = Some(SystemTime::now());
        }
        let mut line = match serde_json::to_vec(&record) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.note(&Event::new("audit marshal failed").field("error", err));
                return;
            }
        };
        line.push(b'\n');

        let mut state = self.state.lock();
        if state.ring.len() == state.ring_max {
            state.ring.pop_front();
        }
        state.ring.push_back(record);

        if let Err(err) = state.sink.write_all(&line) {
            self.note(&Event::new("audit write failed").field("error", err));
        }
    }

    /// Returns up to the newest `n` records in chronological order. Passing `0`
    /// defaults to [`DEFAULT_TAIL_LIMIT`].
    pub fn tail(&self, n: usize) -> Vec<Record> {
        let limit = if n == 0 { DEFAULT_TAIL_LIMIT } else { n };
        let state = self.state.lock();
        let len = state.ring.len();
        let take = limit.min(len);
        state.ring.iter().skip(len - take).cloned().collect()
    }

    /// Closes the underlying log file if owned by this logger. Stdout and
    /// custom writers are left untouched.
    pub fn close(&self) -> io::Result<()> {
        let mut state = self.state.lock();
        if matches!(state.sink, Sink::File(_))
            && let Sink::File(mut file) = std::mem::replace(&mut state.sink, Sink::Closed)
        {
            file.flush()?;
        }
        Ok(())
    }

    /// Reopens the configured log file at its path so log rotation can proceed
    /// without restarting the runner. Stdout and custom writers are a no-op.
    pub fn reopen(&self) -> Result<(), OpenError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let file = match open_append_file(path) {
            Ok(file) => file,
            Err(err) => {
                self.note(&Event::new("audit reopen failed").field("error", &err));
                return Err(err);
            }
        };
        let mut state = self.state.lock();
        state.sink = Sink::File(file);
        Ok(())
    }

    fn note(&self, event: &Event) {
        if let Some(warn) = &self.warn {
            warn(event);
        }
    }
}

/// Reads the last `n` (at most [`MAX_TAIL_LIMIT`]) valid JSONL records from `path`. Returns an empty vector
/// when `n == 0`, `path` is empty or `"-"`, or the file cannot be opened.
/// Corrupt lines are skipped.
pub fn read_file_tail(path: &str, n: usize) -> Vec<Record> {
    if path.is_empty() || path == "-" || n == 0 {
        return Vec::new();
    }
    // WHY: `n` comes from a request and sizes the buffer below.
    let n = n.min(MAX_TAIL_LIMIT);
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let mut reader = BufReader::new(file);
    let mut lines = VecDeque::with_capacity(n);

    while let Some(line) = read_bounded_line(&mut reader, MAX_LINE_BYTES) {
        if lines.len() == n {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    let mut records = Vec::with_capacity(lines.len());
    for line in lines {
        if let Ok(record) = serde_json::from_str::<Record>(&line) {
            records.push(record);
        }
    }
    records
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Option<String> {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(_) => return None,
        };
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                return None;
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Some(String::from_utf8_lossy(&buf).into_owned());
        }
        let len = available.len();
        if buf.len() + len > max_bytes {
            return None;
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    if buf.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
}

fn open_append_file(path: &Path) -> Result<File, OpenError> {
    let mut options = OpenOptions::new();
    options.create(true).append(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);

    options
        .open(path)
        .map_err(|source| with_chown_hint(source, parent_dir(path)))
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

// WHY: the container runs as a non-root uid, so a host-mounted volume left
// root-owned is the usual reason opening the audit file fails with EACCES.
fn with_chown_hint(source: io::Error, dir: &Path) -> OpenError {
    let hint = if source.kind() == io::ErrorKind::PermissionDenied {
        let (uid, gid) = current_uid_gid();
        Some(format!(
            "the runner runs as uid {uid}; make {} writable by it, e.g. chown -R {uid}:{gid} on the host directory mounted there",
            dir.display()
        ))
    } else {
        None
    };
    OpenError { source, hint }
}

fn current_uid_gid() -> (u32, u32) {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        let mut uid = None;
        let mut gid = None;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
            } else if let Some(rest) = line.strip_prefix("Gid:") {
                gid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
            }
        }
        if let (Some(u), Some(g)) = (uid, gid) {
            return (u, g);
        }
    }
    (0, 0)
}
