//! Secrets Manager tenant configuration synchronization into `warehouses/` and `keys/`.

use crate::BoxFuture;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize};

use tokio::sync::Mutex;

use crate::{egress, policy};

use super::SyncError;

/// One secret under a prefix, and a stamp that changes whenever its value does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub id: String,
    pub changed: String,
}

/// Reads secrets from a secret store.
pub trait SecretFetcher: Send + Sync {
    fn fetch_secret<'a>(&'a self, secret_id: &'a str) -> BoxFuture<'a, Result<String, SyncError>>;

    /// Every secret whose name starts with `prefix`.
    fn list_secrets<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<Listed>, SyncError>> {
        Box::pin(async move {
            Err(SyncError::FetchSecret(format!(
                "listing secrets under {prefix:?} is not supported"
            )))
        })
    }
}

/// Wire JSON document stored in Secrets Manager, keyed by tenant identifier.
#[derive(Clone, Default, Deserialize)]
struct SecretDocument {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    warehouses: BTreeMap<String, WarehouseEntry>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    keys: BTreeMap<String, KeyEntry>,
    /// Read from a source's own secret only; the aggregate document has none.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    policies: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Deserialize, Serialize)]
struct WarehouseEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    engine: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    dsn: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_null_default"
    )]
    schemas: Vec<String>,
    // WHY: every hosted warehouse is forced to public_only egress; never read from the secret.
    #[serde(skip_deserializing)]
    egress: String,
}

#[derive(Clone, Deserialize, Serialize)]
struct KeyEntry {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    sha256: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    policy: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_null_default"
    )]
    sources: Vec<String>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Synchronizes hosted runner secrets into `dir/warehouses`, `dir/keys` and, when sources have
/// secrets of their own, `dir/policies`.
///
/// Two layouts are read, together during a move from one to the other: an aggregate document
/// holding every source, and one document a source under a prefix, which wins for its source.
pub struct Syncer {
    fetcher: Arc<dyn SecretFetcher>,
    secret_id: String,
    prefix: Option<String>,
    dir: PathBuf,
    /// Each source's last good document and the stamp it was read at.
    seen: Mutex<BTreeMap<String, (String, SecretDocument)>>,
}

impl fmt::Debug for Syncer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Syncer")
            .field("secret_id", &self.secret_id)
            .field("prefix", &self.prefix)
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// The documents of the sources under a prefix, and the sources whose secret could not be read
/// this time and was never read before.
#[derive(Default)]
struct Sources {
    documents: Vec<SecretDocument>,
    unread: BTreeSet<String>,
}

impl Syncer {
    /// Creates a new syncer targeting `dir` (the parent of `warehouses/` and `keys/`). An empty
    /// `secret_id` reads no aggregate document.
    pub fn new(
        fetcher: Arc<dyn SecretFetcher>,
        secret_id: impl Into<String>,
        dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            fetcher,
            secret_id: secret_id.into(),
            prefix: None,
            dir: dir.into(),
            seen: Mutex::new(BTreeMap::new()),
        }
    }

    /// Also reads the secret `<prefix>/<source>` of every source.
    #[must_use]
    pub fn with_prefix(mut self, prefix: &str) -> Self {
        let prefix = prefix.trim_end_matches('/');
        self.prefix = (!prefix.is_empty()).then(|| format!("{prefix}/"));
        self
    }

    /// Rewrites the folders to match the secrets, removing files of sources that are gone.
    /// Returns `Ok(false)` when every file's bytes already match. When the aggregate document or
    /// the listing cannot be read, nothing is written. A source's own secret that cannot be read
    /// or makes no sense affects that source alone.
    pub async fn sync(&self) -> Result<bool, SyncError> {
        let mut doc = if self.secret_id.is_empty() {
            SecretDocument::default()
        } else {
            self.aggregate().await?
        };
        let sources = match &self.prefix {
            Some(prefix) => self.sources(prefix).await?,
            None => Sources::default(),
        };
        for source in sources.documents {
            doc.warehouses.extend(source.warehouses);
            doc.keys.extend(source.keys);
            doc.policies.extend(source.policies);
        }

        let mut sections = vec![
            (
                "warehouses",
                render_yaml_files("warehouse", &doc.warehouses)?,
            ),
            ("keys", render_yaml_files("key", &doc.keys)?),
        ];
        if self.prefix.is_some() {
            // WHY: a key names its policy, so the policy has to be there first.
            sections.insert(0, ("policies", render_yaml_files("policy", &doc.policies)?));
        }
        let kept: BTreeSet<String> = sources
            .unread
            .iter()
            .map(|source| format!("{source}.yaml"))
            .collect();

        let mut changed = false;
        for (section, files) in sections {
            changed |= sync_dir(&self.dir.join(section), &files, &kept)
                .map_err(|message| SyncError::SyncDirectory { section, message })?;
        }
        Ok(changed)
    }

    async fn fetch(&self, secret_id: &str) -> Result<String, SyncError> {
        self.fetcher
            .fetch_secret(secret_id)
            .await
            .map_err(|err| match err {
                SyncError::FetchSecret(_) => err,
                other => SyncError::FetchSecret(other.to_string()),
            })
    }

    async fn aggregate(&self) -> Result<SecretDocument, SyncError> {
        let mut doc = parse_secret_document(&self.fetch(&self.secret_id).await?)?;
        for (name, warehouse) in &mut doc.warehouses {
            validate_tenant_name("warehouse", name)?;
            if warehouse.engine.trim().is_empty() {
                return Err(SyncError::MissingEngine {
                    warehouse: name.clone(),
                });
            }
            warehouse.egress = egress::Mode::PublicOnly.as_str().to_owned();
        }
        for name in doc.keys.keys() {
            validate_tenant_name("key", name)?;
        }
        doc.policies.clear();
        Ok(doc)
    }

    async fn sources(&self, prefix: &str) -> Result<Sources, SyncError> {
        let listed = self.fetcher.list_secrets(prefix).await?;
        let mut seen = self.seen.lock().await;
        let mut next = BTreeMap::new();
        let mut out = Sources::default();
        for secret in listed {
            let Some(source) = secret.id.strip_prefix(prefix) else {
                continue;
            };
            let previous = seen.remove(source);
            if let Some((stamp, document)) = &previous
                && *stamp == secret.changed
            {
                out.documents.push(document.clone());
                next.insert(source.to_owned(), (stamp.clone(), document.clone()));
                continue;
            }
            let read = match self.fetch(&secret.id).await {
                Ok(raw) => source_document(source, &raw),
                Err(err) => Err(err),
            };
            match read {
                Ok(document) => {
                    out.documents.push(document.clone());
                    next.insert(source.to_owned(), (secret.changed, document));
                }
                Err(err) => {
                    crate::log::emit(
                        crate::log::Level::Warn,
                        &crate::log::Event::new("hosted source not synced")
                            .field("source", source)
                            .field("error", err),
                    );
                    match previous {
                        Some(last) => {
                            out.documents.push(last.1.clone());
                            next.insert(source.to_owned(), last);
                        }
                        None => {
                            out.unread.insert(source.to_owned());
                        }
                    }
                }
            }
        }
        *seen = next;
        Ok(out)
    }
}

/// The document of the secret for `source`. It may describe that source and no other, so that
/// one bad write cannot take over another tenant's entry.
fn source_document(source: &str, raw: &str) -> Result<SecretDocument, SyncError> {
    validate_tenant_name("source", source)?;
    let mut doc = parse_secret_document(raw)?;
    let other = doc
        .warehouses
        .keys()
        .chain(doc.keys.keys())
        .chain(doc.policies.keys())
        .find(|name| *name != source);
    if let Some(name) = other {
        return Err(SyncError::InvalidTenantName {
            kind: "source",
            name: name.clone(),
        });
    }
    for (name, warehouse) in &mut doc.warehouses {
        if warehouse.engine.trim().is_empty() {
            return Err(SyncError::MissingEngine {
                warehouse: name.clone(),
            });
        }
        warehouse.egress = egress::Mode::PublicOnly.as_str().to_owned();
    }
    for (name, value) in &doc.policies {
        let compiled = serde_json::from_value::<policy::Raw>(value.clone())
            .ok()
            .is_some_and(|raw| policy::compile(name, raw).is_ok());
        if !compiled {
            return Err(SyncError::ParseSecret(format!(
                "policy {name:?} does not compile"
            )));
        }
    }
    Ok(doc)
}

fn parse_secret_document(raw: &str) -> Result<SecretDocument, SyncError> {
    serde_json::from_str::<SecretDocument>(raw).map_err(|err| {
        // WHY: serde_json's Display output can echo offending string values (such as a DSN or
        // key hash) on type mismatches. Report only the error category and source coordinates.
        let kind = match err.classify() {
            serde_json::error::Category::Io => "read error",
            serde_json::error::Category::Syntax => "invalid JSON syntax",
            serde_json::error::Category::Data => "invalid JSON shape",
            serde_json::error::Category::Eof => "unexpected end of JSON",
        };
        SyncError::ParseSecret(format!(
            "{kind} at line {}, column {}",
            err.line(),
            err.column()
        ))
    })
}

fn validate_tenant_name(kind: &'static str, name: &str) -> Result<(), SyncError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(SyncError::InvalidTenantName {
            kind,
            name: name.to_owned(),
        });
    }
    Ok(())
}

fn render_yaml_files<T: Serialize>(
    kind: &'static str,
    entries: &BTreeMap<String, T>,
) -> Result<BTreeMap<String, Vec<u8>>, SyncError> {
    let mut out = BTreeMap::new();
    for (name, value) in entries {
        let yaml = serde_yaml_ng::to_string(value).map_err(|_| SyncError::MarshalYaml {
            kind,
            name: name.clone(),
            // WHY: never include serialized fields in error text so DSNs and keys cannot leak.
            message: "YAML serialization failed".to_owned(),
        })?;
        out.insert(format!("{name}.yaml"), yaml.into_bytes());
    }
    Ok(out)
}

fn sync_dir(
    dir: &Path,
    want: &BTreeMap<String, Vec<u8>>,
    kept: &BTreeSet<String>,
) -> Result<bool, String> {
    create_dir_all_0700(dir).map_err(|err| format!("create {}: {err}", dir.display()))?;

    let mut existing = BTreeSet::new();
    let entries = fs::read_dir(dir).map_err(|err| format!("read {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("read {}: {err}", dir.display()))?;
        let file_type = entry
            .file_type()
            .map_err(|err| format!("stat {}: {err}", entry.path().display()))?;
        if file_type.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.ends_with(".yaml") || name.ends_with(".yml") {
            existing.insert(name);
        }
    }

    let mut changed = false;
    for (name, content) in want {
        let path = dir.join(name);
        if let Ok(current) = fs::read(&path)
            && current == *content
        {
            // WHY: identical bytes must not bump mtime or count as a change.
            continue;
        }
        let tmp_path = dir.join(format!(".{name}.tmp"));
        write_file_0600(&tmp_path, content)
            .map_err(|err| format!("write {}: {err}", tmp_path.display()))?;
        if let Err(err) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "rename {} to {}: {err}",
                tmp_path.display(),
                path.display()
            ));
        }
        changed = true;
    }

    for name in existing {
        if want.contains_key(&name) || kept.contains(&name) {
            continue;
        }
        let stale_path = dir.join(&name);
        fs::remove_file(&stale_path).map_err(|err| format!("remove stale {name}: {err}"))?;
        changed = true;
    }

    Ok(changed)
}

fn create_dir_all_0700(dir: &Path) -> std::io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)
}

fn write_file_0600(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(content)?;
    file.sync_all()
}
