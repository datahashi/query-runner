//! S3 file synchronization for hosted DuckDB warehouse directories.

use crate::BoxFuture;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use md5::{Digest, Md5};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Mutex;

use crate::config;

use super::SyncError;

/// Environment variable naming the S3 bucket holding DuckDB warehouse files.
pub const FILES_BUCKET_ENV: &str = "QUERY_RUNNER_FILES_BUCKET";

/// Environment variable naming the local root directory for relative DuckDB warehouses.
pub const FILES_ROOT_ENV: &str = "QUERY_RUNNER_FILES_ROOT";

/// Stream of bytes returned by [`S3Api::get_object`].
pub type S3ByteReader = Box<dyn AsyncRead + Unpin + Send>;

/// Environment lookup callback used by [`FileSyncer`].
type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Summary of one S3 object returned by [`S3Api::list_objects`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Object {
    pub key: String,
    pub size: i64,
    pub etag: Option<String>,
}

/// One page of S3 listing results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPage {
    pub objects: Vec<S3Object>,
    pub next_continuation_token: Option<String>,
}

/// Minimal S3 surface required to mirror warehouse directories.
pub trait S3Api: Send + Sync {
    fn list_objects<'a>(
        &'a self,
        bucket: &'a str,
        prefix: &'a str,
        continuation_token: Option<&'a str>,
    ) -> BoxFuture<'a, Result<ListPage, SyncError>>;

    fn get_object<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<S3ByteReader, SyncError>>;
}

/// Mirrors S3 object prefixes to local DuckDB warehouse directories.
pub struct FileSyncer {
    sync_lock: Mutex<()>,
    client: Arc<dyn S3Api>,
    bucket: Option<String>,
    files_root: Option<PathBuf>,
    env: EnvLookup,
}

impl fmt::Debug for FileSyncer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSyncer")
            .field("bucket", &self.bucket)
            .field("files_root", &self.files_root)
            .finish_non_exhaustive()
    }
}

impl FileSyncer {
    /// Creates a new file syncer. Empty `bucket` or `files_root` fall back to
    /// [`FILES_BUCKET_ENV`] and [`FILES_ROOT_ENV`] from the process environment.
    pub fn new(
        client: Arc<dyn S3Api>,
        bucket: Option<String>,
        files_root: Option<PathBuf>,
    ) -> Self {
        Self::with_env(client, bucket, files_root, |key| std::env::var(key).ok())
    }

    /// Creates a new file syncer using a custom environment lookup callback.
    pub fn with_env(
        client: Arc<dyn S3Api>,
        bucket: Option<String>,
        files_root: Option<PathBuf>,
        env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            sync_lock: Mutex::new(()),
            client,
            bucket,
            files_root,
            env: Arc::new(env),
        }
    }

    /// Synchronizes all DuckDB warehouses present in `snapshot`.
    /// Does nothing and returns `Ok(false)` when no bucket is configured.
    pub async fn sync(&self, snapshot: &config::Snapshot) -> Result<bool, SyncError> {
        let _guard = self.sync_lock.lock().await;

        let Some(bucket) = self.resolve_bucket() else {
            return Ok(false);
        };
        let files_root = self.resolve_files_root();

        let mut any_changed = false;
        for (name, warehouse) in &snapshot.warehouses {
            if !warehouse.engine.reads_files() {
                continue;
            }
            let dsn_path = Path::new(&warehouse.dsn);
            let target_dir = if dsn_path.is_absolute() {
                dsn_path.to_path_buf()
            } else {
                validate_source_name(name).map_err(|err| SyncError::SyncSource {
                    source_name: name.clone(),
                    source: Box::new(err),
                })?;
                files_root.join(name)
            };

            let changed = self
                .sync_source_locked(&bucket, name, &target_dir)
                .await
                .map_err(|err| SyncError::SyncSource {
                    source_name: name.clone(),
                    source: Box::new(err),
                })?;
            any_changed |= changed;
        }

        Ok(any_changed)
    }

    /// Mirrors `<bucket>/<source>/` into `target_dir`.
    pub async fn sync_source(
        &self,
        bucket: &str,
        source: &str,
        target_dir: &Path,
    ) -> Result<bool, SyncError> {
        let _guard = self.sync_lock.lock().await;
        self.sync_source_locked(bucket, source, target_dir).await
    }

    fn resolve_bucket(&self) -> Option<String> {
        self.bucket
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                (self.env)(FILES_BUCKET_ENV)
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty())
            })
    }

    fn resolve_files_root(&self) -> PathBuf {
        self.files_root
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .or_else(|| {
                (self.env)(FILES_ROOT_ENV)
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("."))
    }

    async fn sync_source_locked(
        &self,
        bucket: &str,
        source: &str,
        target_dir: &Path,
    ) -> Result<bool, SyncError> {
        validate_source_name(source)?;

        // WHY: refuse a pre-planted symlink at target_dir itself so objects cannot be written
        // outside the intended directory.
        if let Ok(meta) = fs::symlink_metadata(target_dir)
            && meta.file_type().is_symlink()
        {
            return Err(SyncError::PathTraversal {
                key: format!("{source}/"),
            });
        }

        fs::create_dir_all(target_dir)
            .map_err(|err| SyncError::Io(with_chown_hint(&err, parent_dir(target_dir))))?;

        let prefix = format!("{source}/");
        let objects = self.list_all_objects(bucket, &prefix).await?;

        let mut remote_files = BTreeMap::new();
        for obj in objects {
            let Some(rel) = obj.key.strip_prefix(&prefix) else {
                return Err(SyncError::PathTraversal { key: obj.key });
            };
            if rel.is_empty() {
                continue;
            }
            if is_unsafe_relative_key(rel) {
                return Err(SyncError::PathTraversal { key: obj.key });
            }
            remote_files.insert(rel.to_owned(), obj);
        }

        let mut local_files = BTreeSet::new();
        let entries = fs::read_dir(target_dir)
            .map_err(|err| SyncError::Io(with_chown_hint(&err, target_dir)))?;
        for entry in entries {
            let entry = entry.map_err(|err| SyncError::Io(err.to_string()))?;
            let file_type = entry
                .file_type()
                .map_err(|err| SyncError::Io(err.to_string()))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if file_type.is_dir() || name.starts_with('.') {
                continue;
            }
            local_files.insert(name);
        }

        let mut changed = false;
        for (name, obj) in &remote_files {
            let local_path = target_dir.join(name);
            let mut need_download = true;

            match fs::symlink_metadata(&local_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SyncError::PathTraversal {
                            key: obj.key.clone(),
                        });
                    }
                    if meta.is_file() && obj.size >= 0 && meta.len() == obj.size as u64 {
                        let etag = obj.etag.as_deref().unwrap_or("").trim_matches('"');
                        if !etag.is_empty() && !etag.contains('-') {
                            if let Ok(local_sum) = file_md5(&local_path)
                                && local_sum.eq_ignore_ascii_case(etag)
                            {
                                need_download = false;
                            }
                        } else if etag.is_empty() {
                            need_download = false;
                        }
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(SyncError::Io(with_chown_hint(&err, target_dir)));
                }
            }

            if !need_download {
                continue;
            }

            let tmp_path = target_dir.join(format!(".{name}.tmp"));
            if let Ok(meta) = fs::symlink_metadata(&tmp_path) {
                if meta.file_type().is_symlink() {
                    return Err(SyncError::PathTraversal {
                        key: obj.key.clone(),
                    });
                }
                // WHY: a temp file left by an interrupted sync; the download creates a fresh one.
                fs::remove_file(&tmp_path)
                    .map_err(|err| SyncError::Io(with_chown_hint(&err, target_dir)))?;
            }

            if let Err(err) = self.download_file(bucket, &obj.key, &tmp_path).await {
                let _ = fs::remove_file(&tmp_path);
                return Err(match err {
                    SyncError::PathTraversal { .. } => err,
                    other => SyncError::S3Download {
                        name: name.clone(),
                        message: other.to_string(),
                    },
                });
            }

            if let Err(err) = fs::rename(&tmp_path, &local_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(SyncError::Io(format!(
                    "rename {name}: {}",
                    with_chown_hint(&err, target_dir)
                )));
            }
            changed = true;
        }

        for name in local_files {
            if remote_files.contains_key(&name) {
                continue;
            }
            let stale_path = target_dir.join(&name);
            fs::remove_file(&stale_path).map_err(|err| {
                SyncError::Io(format!(
                    "remove stale {name}: {}",
                    with_chown_hint(&err, target_dir)
                ))
            })?;
            changed = true;
        }

        Ok(changed)
    }

    async fn list_all_objects(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<S3Object>, SyncError> {
        let mut all = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self
                .client
                .list_objects(bucket, prefix, token.as_deref())
                .await?;
            all.extend(page.objects);
            match page.next_continuation_token {
                Some(next) if !next.is_empty() && token.as_deref() != Some(next.as_str()) => {
                    token = Some(next);
                }
                _ => break,
            }
        }
        Ok(all)
    }

    async fn download_file(
        &self,
        bucket: &str,
        key: &str,
        tmp_path: &Path,
    ) -> Result<(), SyncError> {
        let mut reader = self.client.get_object(bucket, key).await?;

        // WHY: create_new never follows a symlink, so one planted after the check above makes
        // the open fail instead of writing through it.
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);

        let mut file = options
            .open(tmp_path)
            .map_err(|err| SyncError::Io(with_chown_hint(&err, parent_dir(tmp_path))))?;

        let mut buf = [0u8; 8192];
        loop {
            let read = reader
                .read(&mut buf)
                .await
                .map_err(|err| SyncError::Io(err.to_string()))?;
            if read == 0 {
                break;
            }
            file.write_all(&buf[..read])
                .map_err(|err| SyncError::Io(err.to_string()))?;
        }
        file.sync_all()
            .map_err(|err| SyncError::Io(err.to_string()))
    }
}

fn validate_source_name(source: &str) -> Result<(), SyncError> {
    if source.is_empty()
        || source == "."
        || source == ".."
        || source.contains("..")
        || source.contains('/')
        || source.contains('\\')
        || source.contains('\0')
    {
        return Err(SyncError::PathTraversal {
            key: source.to_owned(),
        });
    }
    Ok(())
}

fn is_unsafe_relative_key(rel: &str) -> bool {
    rel == "."
        || rel == ".."
        || rel.starts_with('.')
        || rel.contains("..")
        || rel.contains('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || Path::new(rel).is_absolute()
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

// WHY: the container runs as a non-root uid, so a host-mounted volume left
// root-owned is the usual reason creating or writing files fails with EACCES.
fn with_chown_hint(err: &io::Error, dir: &Path) -> String {
    if err.kind() == io::ErrorKind::PermissionDenied {
        let (uid, gid) = current_uid_gid();
        format!(
            "{err} (the runner runs as uid {uid}; make {} writable by it, e.g. chown -R {uid}:{gid} on the host directory mounted there)",
            dir.display()
        )
    } else {
        err.to_string()
    }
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

fn file_md5(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Md5::new();
    let mut buf = [0u8; 8192];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}
