//! Counts of what the runner answered, for `GET /metrics`. Labels name an operation and an
//! outcome, never a key, a tenant or a source.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// The upper edges of the duration buckets, in seconds.
const BUCKETS: [f64; 9] = [0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0];

#[derive(Default)]
struct Durations {
    buckets: [u64; BUCKETS.len()],
    count: u64,
    seconds: f64,
}

#[derive(Default)]
struct Counts {
    answered: BTreeMap<(&'static str, u16, String), u64>,
    durations: BTreeMap<&'static str, Durations>,
}

#[derive(Default)]
pub(crate) struct Metrics(Mutex<Counts>);

impl Metrics {
    pub(crate) fn record(&self, op: &'static str, status: u16, code: &str, took: Duration) {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *counts
            .answered
            .entry((op, status, code.to_owned()))
            .or_default() += 1;
        let durations = counts.durations.entry(op).or_default();
        let seconds = took.as_secs_f64();
        for (count, edge) in durations.buckets.iter_mut().zip(BUCKETS) {
            if seconds <= edge {
                *count += 1;
            }
        }
        durations.count += 1;
        durations.seconds += seconds;
    }

    /// The Prometheus text format.
    pub(crate) fn render(&self, in_flight: usize, enabled: bool) -> String {
        let counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = String::new();
        let _ = writeln!(out, "# TYPE query_runner_requests_total counter");
        for ((op, status, code), count) in &counts.answered {
            let _ = writeln!(
                out,
                "query_runner_requests_total{{op=\"{op}\",status=\"{status}\",code=\"{code}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "# TYPE query_runner_request_duration_seconds histogram"
        );
        for (op, durations) in &counts.durations {
            let name = "query_runner_request_duration_seconds";
            for (count, edge) in durations.buckets.iter().zip(BUCKETS) {
                let _ = writeln!(out, "{name}_bucket{{op=\"{op}\",le=\"{edge}\"}} {count}");
            }
            let _ = writeln!(
                out,
                "{name}_bucket{{op=\"{op}\",le=\"+Inf\"}} {}",
                durations.count
            );
            let _ = writeln!(out, "{name}_sum{{op=\"{op}\"}} {}", durations.seconds);
            let _ = writeln!(out, "{name}_count{{op=\"{op}\"}} {}", durations.count);
        }
        let _ = writeln!(
            out,
            "# TYPE query_runner_in_flight gauge\nquery_runner_in_flight {in_flight}"
        );
        let _ = writeln!(
            out,
            "# TYPE query_runner_enabled gauge\nquery_runner_enabled {}",
            u8::from(enabled)
        );
        out
    }
}
