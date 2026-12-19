//! Hosted sync tests: Secrets Manager tenant config sync, S3 DuckDB file mirroring,
//! AWS credentials, the syncers, and secret redaction.

use query_runner::BoxFuture;
mod aws;
mod files;
mod provisioner_contract;
mod redaction;
mod syncer;

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use md5::Md5;
use query_runner::config;
use query_runner::config::Snapshot;
use query_runner::hostedsync::{
    ListPage, Listed, S3Api, S3ByteReader, S3Object, SecretFetcher, SyncError, Syncer,
};
use sha2::Digest;
use tokio::sync::Mutex;

struct FakeSecretFetcher {
    payload: Mutex<Result<String, String>>,
    calls: AtomicUsize,
}

impl FakeSecretFetcher {
    fn ok(payload: &str) -> Arc<Self> {
        Arc::new(Self {
            payload: Mutex::new(Ok(payload.to_owned())),
            calls: AtomicUsize::new(0),
        })
    }

    async fn set_payload(&self, payload: &str) {
        *self.payload.lock().await = Ok(payload.to_owned());
    }
}

impl SecretFetcher for FakeSecretFetcher {
    fn fetch_secret<'a>(&'a self, _secret_id: &'a str) -> BoxFuture<'a, Result<String, SyncError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.payload.lock().await.clone() {
                Ok(value) => Ok(value),
                Err(message) => Err(SyncError::FetchSecret(message)),
            }
        })
    }
}

struct FakeS3 {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    page_size: usize,
    get_calls: AtomicUsize,
    list_calls: AtomicUsize,
}

impl FakeS3 {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            objects: Mutex::new(BTreeMap::new()),
            page_size: usize::MAX,
            get_calls: AtomicUsize::new(0),
            list_calls: AtomicUsize::new(0),
        })
    }

    fn with_page_size(page_size: usize) -> Arc<Self> {
        Arc::new(Self {
            objects: Mutex::new(BTreeMap::new()),
            page_size,
            get_calls: AtomicUsize::new(0),
            list_calls: AtomicUsize::new(0),
        })
    }

    async fn put(&self, key: &str, content: &[u8]) {
        self.objects
            .lock()
            .await
            .insert(key.to_owned(), content.to_vec());
    }

    async fn delete(&self, key: &str) {
        self.objects.lock().await.remove(key);
    }

    fn get_count(&self) -> usize {
        self.get_calls.load(Ordering::SeqCst)
    }
}

impl S3Api for FakeS3 {
    fn list_objects<'a>(
        &'a self,
        _bucket: &'a str,
        prefix: &'a str,
        continuation_token: Option<&'a str>,
    ) -> BoxFuture<'a, Result<ListPage, SyncError>> {
        Box::pin(async move {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            let store = self.objects.lock().await;
            let matching: Vec<S3Object> = store
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| {
                    let digest = hex::encode(Md5::digest(v));
                    S3Object {
                        key: k.clone(),
                        size: v.len() as i64,
                        etag: Some(format!("\"{digest}\"")),
                    }
                })
                .collect();

            let start: usize = continuation_token.and_then(|t| t.parse().ok()).unwrap_or(0);
            let end = start.saturating_add(self.page_size).min(matching.len());
            let page = matching[start.min(matching.len())..end].to_vec();
            let next = (end < matching.len()).then(|| end.to_string());
            Ok(ListPage {
                objects: page,
                next_continuation_token: next,
            })
        })
    }

    fn get_object<'a>(
        &'a self,
        _bucket: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<S3ByteReader, SyncError>> {
        Box::pin(async move {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            let store = self.objects.lock().await;
            let data = store
                .get(key)
                .cloned()
                .ok_or_else(|| SyncError::Io(format!("missing object {key}")))?;
            Ok(Box::new(Cursor::new(data)) as S3ByteReader)
        })
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("qr-hostedsync-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn snapshot_with_warehouses(dir: &Path, entries: &[(&str, &str, &str)]) -> Snapshot {
    let key_hash = "b".repeat(64);
    let mut yaml = format!(
        "listen: 127.0.0.1:8080\npolicies:\n  open:\n    default: deny\n    tables:\n      'public.*':\n        effect: allow\n        fields:\n          allow: ['*']\nkeys:\n  - id: test_key\n    sha256: {key_hash}\n    policy: open\nwarehouses:\n"
    );
    for (name, engine, dsn) in entries {
        yaml.push_str(&format!(
            "  {name}:\n    engine: {engine}\n    dsn: {dsn:?}\n"
        ));
    }
    let path = dir.join("snapshot-config.yaml");
    fs::write(&path, yaml).expect("write snapshot config");
    config::load(&path, |_| None).expect("load snapshot config")
}

fn current_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }
    None
}

/// Secrets under a prefix, each with a stamp; counts the values fetched.
#[derive(Default)]
struct FakeStore {
    secrets: std::sync::Mutex<std::collections::BTreeMap<String, (u32, String)>>,
    fetched: std::sync::atomic::AtomicUsize,
    listing_fails: std::sync::atomic::AtomicBool,
}

impl FakeStore {
    fn put(&self, id: &str, value: &str) {
        let mut secrets = self.secrets.lock().unwrap();
        let stamp = secrets.get(id).map_or(0, |(stamp, _)| stamp + 1);
        secrets.insert(id.to_owned(), (stamp, value.to_owned()));
    }

    fn remove(&self, id: &str) {
        self.secrets.lock().unwrap().remove(id);
    }

    fn fetched(&self) -> usize {
        self.fetched.load(Ordering::SeqCst)
    }
}

impl SecretFetcher for FakeStore {
    fn fetch_secret<'a>(&'a self, secret_id: &'a str) -> BoxFuture<'a, Result<String, SyncError>> {
        Box::pin(async move {
            self.fetched.fetch_add(1, Ordering::SeqCst);
            self.secrets
                .lock()
                .unwrap()
                .get(secret_id)
                .map(|(_, value)| value.clone())
                .ok_or_else(|| SyncError::FetchSecret("no such secret".to_owned()))
        })
    }

    fn list_secrets<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<Listed>, SyncError>> {
        Box::pin(async move {
            if self.listing_fails.load(Ordering::SeqCst) {
                return Err(SyncError::FetchSecret("listing refused".to_owned()));
            }
            Ok(self
                .secrets
                .lock()
                .unwrap()
                .iter()
                .filter(|(id, _)| id.starts_with(prefix))
                .map(|(id, (stamp, _))| Listed {
                    id: id.clone(),
                    changed: stamp.to_string(),
                })
                .collect())
        })
    }
}

fn source_secret(source: &str, schema: &str) -> String {
    format!(
        r#"{{"warehouses":{{"{source}":{{"engine":"postgresql","dsn":"postgres://u:p@db.example/x","schemas":["{schema}"]}}}},
            "keys":{{"{source}":{{"sha256":"{hash}","policy":"{source}","sources":["{source}"]}}}},
            "policies":{{"{source}":{{"default":"deny","tables":{{"{schema}.*":{{"effect":"allow","fields":{{"allow":["*"]}}}}}}}}}}}}"#,
        hash = "a".repeat(64),
    )
}

fn prefix_syncer(store: &Arc<FakeStore>, dir: &Path) -> Syncer {
    Syncer::new(Arc::clone(store) as Arc<dyn SecretFetcher>, "", dir).with_prefix("runner/sources")
}

fn hosted_load(dir: &Path) -> query_runner::config::Snapshot {
    fs::write(dir.join("config.yaml"), "listen: \":8443\"\n").unwrap();
    query_runner::config::load(dir, |_| None).unwrap()
}

#[tokio::test]
async fn each_source_has_its_own_secret_and_policy_for_its_schemas() {
    let dir = TempDir::new("per-source");
    let store = Arc::new(FakeStore::default());
    store.put(
        "runner/sources/ten_a--conn_1",
        &source_secret("ten_a--conn_1", "sales"),
    );
    store.put(
        "runner/sources/ten_b--conn_2",
        &source_secret("ten_b--conn_2", "public"),
    );
    let syncer = prefix_syncer(&store, dir.path());

    assert!(syncer.sync().await.unwrap());
    let snapshot = hosted_load(dir.path());
    assert_eq!(snapshot.warehouses.len(), 2);
    assert_eq!(snapshot.policies.len(), 2);

    // Nothing changed: nothing is fetched again.
    assert!(!syncer.sync().await.unwrap());
    assert_eq!(store.fetched(), 2);

    store.remove("runner/sources/ten_b--conn_2");
    assert!(syncer.sync().await.unwrap());
    assert_eq!(hosted_load(dir.path()).warehouses.len(), 1);
}

#[tokio::test]
async fn one_bad_source_secret_leaves_the_others_and_its_own_last_good_copy() {
    let dir = TempDir::new("bad-source");
    let store = Arc::new(FakeStore::default());
    store.put("runner/sources/ten_a", &source_secret("ten_a", "public"));
    // A secret may not speak for another source.
    store.put("runner/sources/ten_x", &source_secret("ten_a", "private"));
    store.put("runner/sources/ten_y", "not json");
    let syncer = prefix_syncer(&store, dir.path());
    syncer.sync().await.unwrap();
    assert_eq!(hosted_load(dir.path()).warehouses.len(), 1);

    store.put("runner/sources/ten_a", "not json");
    assert!(!syncer.sync().await.unwrap());
    assert_eq!(hosted_load(dir.path()).warehouses.len(), 1);

    // A restart has no last copy in memory: the files on disk stay.
    let restarted = prefix_syncer(&store, dir.path());
    restarted.sync().await.unwrap();
    assert_eq!(hosted_load(dir.path()).warehouses.len(), 1);

    store.listing_fails.store(true, Ordering::SeqCst);
    assert!(restarted.sync().await.is_err());
    assert_eq!(hosted_load(dir.path()).warehouses.len(), 1);
}

#[tokio::test]
async fn hundreds_of_sources_sync_and_load() {
    let dir = TempDir::new("many-sources");
    let store = Arc::new(FakeStore::default());
    for index in 0..400 {
        let source = format!("ten_{index:03}");
        store.put(
            &format!("runner/sources/{source}"),
            &source_secret(&source, "public"),
        );
    }
    let syncer = prefix_syncer(&store, dir.path());
    syncer.sync().await.unwrap();
    assert_eq!(hosted_load(dir.path()).warehouses.len(), 400);
    store.put("runner/sources/ten_007", &source_secret("ten_007", "sales"));
    assert!(syncer.sync().await.unwrap());
    assert_eq!(store.fetched(), 401);
}
