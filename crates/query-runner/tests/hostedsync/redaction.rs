//! Secret values never reach errors or debug output.

use query_runner::hostedsync::{AwsSetup, Syncer};

// --- Secret values, DSNs, and keys never appear in logs or errors ---

use super::{FakeSecretFetcher, TempDir};

#[tokio::test]
async fn secret_values_dsns_keys_and_tokens_never_appear_in_errors_or_debug() {
    let dir = TempDir::new("redaction");
    let secret_dsn = "postgres://admin:UltraSecretPass99@prod-db.internal:5432/billing";
    let secret_key_hash = "9999deadbeef_secret_hash_value";
    let aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    // 1. Type mismatch in secret JSON must NOT leak offending string values via serde_json error.
    let type_mismatch = format!(
        r#"{{"warehouses":{{"t1":{{"engine":"postgresql","dsn":"{secret_dsn}","schemas":"{secret_dsn}"}}}},"keys":{{"k1":{{"sha256":"{secret_key_hash}","policy":123}}}}}}"#
    );
    let err = Syncer::new(FakeSecretFetcher::ok(&type_mismatch), "sec", dir.path())
        .sync()
        .await
        .expect_err("type mismatch must fail");
    let err_display = err.to_string();
    let err_debug = format!("{err:?}");
    assert!(
        !err_display.contains(secret_dsn),
        "DSN leaked: {err_display}"
    );
    assert!(
        !err_debug.contains(secret_dsn),
        "DSN leaked in Debug: {err_debug}"
    );
    assert!(
        !err_display.contains(secret_key_hash),
        "key hash leaked: {err_display}"
    );

    // 2. Missing engine error must not leak DSN.
    let missing_engine =
        format!(r#"{{"warehouses":{{"t1":{{"dsn":"{secret_dsn}"}}}},"keys":{{}}}}"#);
    let err = Syncer::new(FakeSecretFetcher::ok(&missing_engine), "sec", dir.path())
        .sync()
        .await
        .expect_err("missing engine must fail");
    assert!(!err.to_string().contains(secret_dsn));
    assert!(!format!("{err:?}").contains(secret_dsn));

    // 3. AwsSetup Debug must redact static credentials.
    let setup = AwsSetup::discover(|key| match key {
        "AWS_REGION" => Some("us-east-1".to_owned()),
        "AWS_ACCESS_KEY_ID" => Some("AKIAEXAMPLE".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some(aws_secret.to_owned()),
        _ => None,
    });
    let setup_debug = format!("{setup:?}");
    assert!(
        !setup_debug.contains(aws_secret),
        "AWS secret leaked: {setup_debug}"
    );
    assert!(setup_debug.contains("[REDACTED]"));
}
