//! Where the live backend tests find their servers.

/// The DSN in `var`, or `None` when it is unset or empty.
///
/// A missing DSN skips the test, and the skip is printed. When `RUNNER_REQUIRE_LIVE` names
/// `var` (a comma-separated list, or `all`), a missing DSN fails the test instead, so a CI job
/// that is meant to provide the server cannot pass without reaching it.
pub(crate) fn live_dsn(var: &str) -> Option<String> {
    let dsn = std::env::var(var).unwrap_or_default();
    if !dsn.trim().is_empty() {
        return Some(dsn);
    }
    let required = std::env::var("RUNNER_REQUIRE_LIVE").unwrap_or_default();
    if required
        .split(',')
        .map(str::trim)
        .any(|name| name == var || name == "all")
    {
        panic!("{var} is required by RUNNER_REQUIRE_LIVE but is unset");
    }
    // WHY: eprintln is shown with --nocapture; the count of these lines is what a skipped live
    // test leaves behind, because cargo reports it as passed.
    eprintln!("SKIPPED: {var} is unset");
    None
}
