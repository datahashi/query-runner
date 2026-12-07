//! The server log: one line an event on stderr, one JSON object a line.
//!
//! `LOG_FORMAT` is `json` (the default) or `text`; `LOG_LEVEL` is `info` (the default), `warn`
//! or `error`. A message is a fixed sentence and its values are fields. This is not the query
//! audit trail: that is [`crate::audit`].

use std::fmt;
use std::sync::OnceLock;
use std::time::SystemTime;

use serde_json::{Map, Value};

use crate::timestamp::format_rfc3339_utc;

const TARGET: &str = "query_runner";

/// What happened, and the values that go with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    message: &'static str,
    fields: Vec<(&'static str, String)>,
}

impl Event {
    pub fn new(message: &'static str) -> Self {
        Self {
            message,
            fields: Vec::new(),
        }
    }

    /// Adds `name=value`.
    #[must_use]
    pub fn field(mut self, name: &'static str, value: impl fmt::Display) -> Self {
        self.fields.push((name, value.to_string()));
        self
    }

    pub fn message(&self) -> &'static str {
        self.message
    }
}

/// The message followed by `name=value` for each field.
impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)?;
        for (name, value) in &self.fields {
            write!(f, " {name}={value}")?;
        }
        Ok(())
    }
}

/// How severe an event is; a level below `LOG_LEVEL` is not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    fn parse(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "warn" => Self::Warn,
            "error" => Self::Error,
            _ => Self::Info,
        }
    }
}

/// Writes `event` at `level` to stderr.
pub fn emit(level: Level, event: &Event) {
    static SETTINGS: OnceLock<(bool, Level)> = OnceLock::new();
    let (text, lowest) = *SETTINGS.get_or_init(|| {
        let read = |name| std::env::var(name).unwrap_or_default();
        let text = read("LOG_FORMAT").trim().eq_ignore_ascii_case("text");
        (text, Level::parse(&read("LOG_LEVEL")))
    });
    if level >= lowest {
        eprintln!("{}", line(level, event, SystemTime::now(), text));
    }
}

/// The line written for `event`, without its newline.
pub fn line(level: Level, event: &Event, at: SystemTime, text: bool) -> String {
    let time = format_rfc3339_utc(at);
    if text {
        return format!("{time} {:>5} {event}", level.name());
    }
    let mut payload = Map::new();
    let mut put = |name: &str, value: &str| {
        payload.insert(name.to_owned(), Value::String(value.to_owned()));
    };
    put("time", &time);
    put("level", level.name());
    put("target", TARGET);
    put("msg", event.message);
    for (name, value) in &event.fields {
        put(name, value);
    }
    Value::Object(payload).to_string()
}
