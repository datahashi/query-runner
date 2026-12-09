//! What the files say, without opening anything they name: for listing and editing a
//! configuration where the warehouse variables may not be set.

use std::fs;
use std::path::{Path, PathBuf};

use crate::policy;

use super::{ConfigError, DEFAULT_ADMIN_LISTEN, merged};

/// A configuration as written.
#[derive(Debug)]
pub struct Outline {
    /// The folder that holds `config.yaml` and the `warehouses/`, `keys/`, `policies/` folders.
    pub dir: PathBuf,
    pub admin_listen: String,
    pub tls_cert: Option<String>,
    pub sources: Vec<SourceEntry>,
    pub keys: Vec<KeyEntry>,
    pub policies: Vec<PolicyEntry>,
    /// Changes whenever a file does.
    pub digest: String,
}

#[derive(Debug)]
pub struct SourceEntry {
    pub name: String,
    pub enabled: bool,
    pub engine: String,
    pub schemas: Vec<String>,
    /// The variable holding the connection string; absent when it is written in the file.
    pub dsn_env: Option<String>,
    /// The file of its own that defines it; absent when it sits in a shared file.
    pub file: Option<PathBuf>,
}

#[derive(Debug)]
pub struct KeyEntry {
    pub id: String,
    pub policy: String,
    pub sources: Vec<String>,
    pub file: Option<PathBuf>,
}

#[derive(Debug)]
pub struct PolicyEntry {
    pub name: String,
    pub raw: policy::Raw,
    pub file: Option<PathBuf>,
}

/// Reads the configuration at `path`, a file or a folder, as written.
pub fn outline(path: impl AsRef<Path>) -> Result<Outline, ConfigError> {
    let path = path.as_ref();
    let (raw, digest) = merged(path)?;
    let dir = if fs::metadata(path).is_ok_and(|meta| meta.is_dir()) {
        path.to_path_buf()
    } else {
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    };
    let own_file = |kind: &str, name: &str| {
        ["yaml", "yml"]
            .iter()
            .map(|extension| dir.join(kind).join(format!("{name}.{extension}")))
            .find(|file| file.is_file())
    };
    let sources = raw
        .warehouses
        .into_iter()
        .map(|(name, warehouse)| SourceEntry {
            file: own_file("warehouses", &name),
            name,
            enabled: warehouse.enabled.unwrap_or(true),
            engine: warehouse.engine,
            schemas: warehouse.schemas,
            dsn_env: Some(warehouse.dsn_env).filter(|variable| !variable.is_empty()),
        })
        .collect();
    let keys = raw
        .keys
        .into_iter()
        .map(|key| KeyEntry {
            file: own_file("keys", &key.id),
            id: key.id,
            policy: key.policy,
            sources: key.sources,
        })
        .collect();
    let policies = raw
        .policies
        .into_iter()
        .map(|(name, body)| PolicyEntry {
            file: own_file("policies", &name),
            name,
            raw: body,
        })
        .collect();
    Ok(Outline {
        admin_listen: if raw.admin_listen.is_empty() {
            DEFAULT_ADMIN_LISTEN.to_owned()
        } else {
            raw.admin_listen
        },
        tls_cert: raw.tls.map(|tls| tls.cert),
        dir,
        sources,
        keys,
        policies,
        digest,
    })
}
