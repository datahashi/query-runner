//! AWS credentials: the default chain and role assumption, against stub endpoints.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use md5::Md5;
use query_runner::hostedsync::{
    AwsS3Client, AwsSecretFetcher, AwsSetup, CredentialPlan, FileSyncer, SecretFetcher, SyncError,
};
use sha2::Digest;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

// --- STS, Secrets Manager, and S3 with stub HTTP servers ---

use super::TempDir;

#[test]
fn aws_setup_plans_the_credential_chain_or_a_role_to_assume() {
    let role = "arn:aws:iam::123456789012:role/runner";
    let region = |key: &str| (key == "AWS_REGION").then(|| "us-east-1".to_owned());

    let setup = AwsSetup::discover(|_| None);
    assert!(matches!(setup.plan(), Err(SyncError::MissingRegion)));

    let setup = AwsSetup::discover(region);
    assert_eq!(setup.plan().expect("chain"), CredentialPlan::DefaultChain);

    // A platform's web identity token: the chain assumes the role itself.
    let setup = AwsSetup::discover(|key| match key {
        "AWS_ROLE_ARN" => Some(role.to_owned()),
        "AWS_WEB_IDENTITY_TOKEN_FILE" => Some("/var/run/token".to_owned()),
        other => region(other),
    });
    assert!(setup.web_identity);
    assert_eq!(setup.plan().expect("chain"), CredentialPlan::DefaultChain);

    // A role and no token: assumed with the chain's credentials. The S3 endpoint wins over the
    // shared one.
    let setup = AwsSetup::discover(|key| match key {
        "AWS_ROLE_ARN" => Some(role.to_owned()),
        "AWS_ENDPOINT_URL" => Some("http://127.0.0.1:4566".to_owned()),
        "AWS_ENDPOINT_URL_S3" => Some("http://127.0.0.1:9000".to_owned()),
        other => region(other),
    });
    assert_eq!(
        setup.plan().expect("assume role"),
        CredentialPlan::AssumeRole(role.to_owned())
    );
    assert_eq!(
        setup.s3_endpoint_url.as_deref(),
        Some("http://127.0.0.1:9000")
    );
    assert_eq!(
        setup.sts_endpoint_url.as_deref(),
        Some("http://127.0.0.1:4566")
    );
}

struct StubAwsState {
    sts_assume_role_calls: AtomicUsize,
    secret_auth_headers: Mutex<Vec<(String, Option<String>)>>,
    s3_auth_headers: Mutex<Vec<(String, Option<String>)>>,
    secret_payload: String,
    s3_objects: BTreeMap<String, Vec<u8>>,
}

async fn stub_aws_post(
    State(state): State<Arc<StubAwsState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let target = headers
        .get("x-amz-target")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if target == "secretsmanager.GetSecretValue" {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let session = headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        state.secret_auth_headers.lock().await.push((auth, session));

        let req_json: serde_json::Value =
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        let secret_id = req_json
            .get("SecretId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if secret_id == "empty-secret" {
            return (
                StatusCode::OK,
                [("content-type", "application/x-amz-json-1.1")],
                r#"{"SecretString":""}"#.to_owned(),
            );
        }
        let resp = serde_json::json!({ "SecretString": state.secret_payload }).to_string();
        return (
            StatusCode::OK,
            [("content-type", "application/x-amz-json-1.1")],
            resp,
        );
    }

    // STS Query protocol (form-encoded body).
    let text = String::from_utf8_lossy(&body);
    let params: HashMap<String, String> = text
        .split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((k.to_owned(), percent_decode(v)))
        })
        .collect();

    match params.get("Action").map(String::as_str) {
        Some("AssumeRole") => {
            let n = state.sts_assume_role_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let xml = format!(
                r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>ASIAASSUMED{n}</AccessKeyId>
      <SecretAccessKey>assumed-secret-{n}</SecretAccessKey>
      <SessionToken>assumed-session-token-{n}</SessionToken>
      <Expiration>2099-01-01T00:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>req-ar-{n}</RequestId></ResponseMetadata>
</AssumeRoleResponse>"#
            );
            (StatusCode::OK, [("content-type", "text/xml")], xml)
        }
        _ => (
            StatusCode::BAD_REQUEST,
            [("content-type", "text/plain")],
            "unexpected POST".to_owned(),
        ),
    }
}

async fn stub_s3_list(
    State(state): State<Arc<StubAwsState>>,
    AxumPath(bucket): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let session = headers
        .get("x-amz-security-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state.s3_auth_headers.lock().await.push((auth, session));

    let prefix = uri
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(k, v)| (k == "prefix").then(|| percent_decode(v)))
        .unwrap_or_default();
    let mut items = String::new();
    for (key, data) in &state.s3_objects {
        if key.starts_with(&prefix) {
            let etag = hex::encode(Md5::digest(data));
            items.push_str(&format!(
                "<Contents><Key>{key}</Key><Size>{}</Size><ETag>&quot;{etag}&quot;</ETag></Contents>",
                data.len()
            ));
        }
    }
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>{bucket}</Name>
  <Prefix>{prefix}</Prefix>
  <IsTruncated>false</IsTruncated>
  {items}
</ListBucketResult>"#
    );
    (StatusCode::OK, [("content-type", "application/xml")], xml)
}

async fn stub_s3_get(
    State(state): State<Arc<StubAwsState>>,
    AxumPath((_bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let session = headers
        .get("x-amz-security-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state.s3_auth_headers.lock().await.push((auth, session));

    match state.s3_objects.get(&key) {
        Some(data) => (StatusCode::OK, data.clone()).into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex_str, 16)
        {
            out.push(byte);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn start_stub_aws_server(state: Arc<StubAwsState>) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/", post(stub_aws_post))
        .route("/{bucket}", get(stub_s3_list))
        .route("/{bucket}/", get(stub_s3_list))
        .route("/{bucket}/{*key}", get(stub_s3_get))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub aws server");
    let addr = listener.local_addr().expect("stub local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn uses_default_chain_and_assume_role_against_stub_aws_endpoints() {
    let dir = TempDir::new("aws-e2e");

    let mut s3_objects = BTreeMap::new();
    s3_objects.insert("source1/data.csv".to_owned(), b"k\n1\n".to_vec());
    let state = Arc::new(StubAwsState {
        sts_assume_role_calls: AtomicUsize::new(0),
        secret_auth_headers: Mutex::new(Vec::new()),
        s3_auth_headers: Mutex::new(Vec::new()),
        secret_payload:
            r#"{"warehouses":{"ten_local":{"engine":"duckdb","dsn":"/tmp/x"}},"keys":{}}"#
                .to_owned(),
        s3_objects,
    });
    let (endpoint, aws_task) = start_stub_aws_server(state.clone()).await;

    // 1. Default credential chain (no AWS_ROLE_ARN).
    let chain_setup = AwsSetup::discover(|key| match key {
        "AWS_REGION" => Some("us-west-2".to_owned()),
        "AWS_ACCESS_KEY_ID" => Some("AKIACHANINTEST".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("super-secret-chain-key".to_owned()),
        "AWS_ENDPOINT_URL" => Some(endpoint.clone()),
        _ => None,
    });
    let fetcher = AwsSecretFetcher::from_setup(&chain_setup)
        .await
        .expect("chain fetcher");
    let secret = fetcher
        .fetch_secret("runner/config")
        .await
        .expect("fetch secret");
    assert!(secret.contains("ten_local"));
    assert!(
        state
            .secret_auth_headers
            .lock()
            .await
            .iter()
            .any(|(auth, _)| auth.contains("AKIACHANINTEST"))
    );

    let s3_client = Arc::new(
        AwsS3Client::from_setup(&chain_setup)
            .await
            .expect("chain s3"),
    );
    let target = dir.path().join("source1");
    let changed = FileSyncer::new(s3_client, Some("bucket".to_owned()), None)
        .sync_source("bucket", "source1", &target)
        .await
        .expect("s3 sync");
    assert!(changed);
    assert_eq!(
        fs::read_to_string(target.join("data.csv")).expect("csv"),
        "k\n1\n"
    );

    // 2. With AWS_ROLE_ARN -> STS AssumeRole.
    let role_setup = AwsSetup::discover(|key| match key {
        "AWS_REGION" => Some("us-west-2".to_owned()),
        "AWS_ROLE_ARN" => Some("arn:aws:iam::123456789012:role/assumed".to_owned()),
        "AWS_ACCESS_KEY_ID" => Some("AKIASTATICBASE".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("base-secret-access-key".to_owned()),
        "AWS_ENDPOINT_URL" => Some(endpoint.clone()),
        _ => None,
    });
    let role_fetcher = AwsSecretFetcher::from_setup(&role_setup)
        .await
        .expect("role fetcher");
    let _ = role_fetcher
        .fetch_secret("runner/config")
        .await
        .expect("fetch via assumed role");
    assert_eq!(state.sts_assume_role_calls.load(Ordering::SeqCst), 1);
    assert!(
        state
            .secret_auth_headers
            .lock()
            .await
            .iter()
            .any(|(auth, session)| auth.contains("ASIAASSUMED1")
                && session.as_deref() == Some("assumed-session-token-1"))
    );

    // 3. Empty SecretString is rejected with secret id only.
    let empty_err = role_fetcher
        .fetch_secret("empty-secret")
        .await
        .expect_err("empty secret rejected");
    assert_eq!(
        empty_err.to_string(),
        r#"secret "empty-secret" has an empty SecretString"#
    );

    aws_task.abort();
}
