use query_runner::audit::utc_timestamp;
use query_runner::log::{Event, Level, line};

#[test]
fn a_line_names_its_time_level_and_fields() {
    let event = Event::new("warehouse ping failed")
        .field("request_id", "req_1")
        .field("error", "refused");
    let at = utc_timestamp(2026, 8, 15, 12, 0, 0, 0);

    let json: serde_json::Value =
        serde_json::from_str(&line(Level::Warn, &event, at, false)).expect("json");
    assert_eq!(
        json,
        serde_json::json!({
            "time": "2026-08-15T12:00:00Z",
            "level": "WARN",
            "target": "query_runner",
            "msg": "warehouse ping failed",
            "request_id": "req_1",
            "error": "refused"
        })
    );
    assert_eq!(
        line(Level::Warn, &event, at, true),
        "2026-08-15T12:00:00Z  WARN warehouse ping failed request_id=req_1 error=refused"
    );
}
