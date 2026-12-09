//! Reading `config.yaml` and optional sibling `policies/`, `warehouses/`, and
//! `keys/` directories.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use sha2::{Digest as _, Sha256};

use crate::policy;

use super::ConfigError;
use super::raw::{RawConfig, RawKey, RawWarehouse, decode_strict, format_yaml_error};

pub(crate) struct RawBundle {
    pub(crate) config: RawConfig,
    pub(crate) policies: BTreeMap<String, policy::Raw>,
    pub(crate) warehouses: BTreeMap<String, RawWarehouse>,
    pub(crate) keys: Vec<RawKey>,
    pub(crate) digest: String,
}

struct YamlFile {
    name: String,
    stem: String,
    body: Vec<u8>,
}

/// Reads the primary config file and any sibling `policies/`, `warehouses/`,
/// and `keys/` directories next to it.
pub(crate) fn read_files(path: &Path) -> Result<RawBundle, ConfigError> {
    let meta = fs::metadata(path).map_err(at(path))?;
    let (cfg_path, dir) = if meta.is_dir() {
        (path.join("config.yaml"), path.to_path_buf())
    } else {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        (path.to_path_buf(), parent)
    };

    let body = fs::read(&cfg_path).map_err(at(&cfg_path))?;
    let config: RawConfig = decode_strict(&body).map_err(|message| ConfigError::Parse {
        file: cfg_path.display().to_string(),
        message,
    })?;

    let mut digest = Sha256::new();
    digest.update(&body);
    for kind in ["policies", "warehouses", "keys"] {
        for file in read_yaml_dir(&dir.join(kind))? {
            // WHY: the lengths keep one file's bytes from reading as another's name.
            for part in [kind.as_bytes(), file.name.as_bytes(), &file.body] {
                digest.update(part.len().to_le_bytes());
                digest.update(part);
            }
        }
    }

    let policies = load_policy_dir(&dir.join("policies"))?;
    // WHY: one file per warehouse or key lets a provisioner add or remove a tenant
    // without editing config.yaml.
    let warehouses = load_warehouse_dir(&dir.join("warehouses"))?;
    let keys = load_key_dir(&dir.join("keys"))?;

    Ok(RawBundle {
        config,
        policies,
        warehouses,
        keys,
        digest: hex::encode(digest.finalize()),
    })
}

/// A read failure that says which path it was.
fn at(path: &Path) -> impl FnOnce(io::Error) -> ConfigError {
    move |err| {
        let message = format!("{}: {err}", path.display());
        ConfigError::Io(io::Error::new(err.kind(), message))
    }
}

/// Reads every `*.yaml` and `*.yml` file directly under `dir`, sorted by name.
/// A missing directory yields an empty list.
fn read_yaml_dir(dir: &Path) -> Result<Vec<YamlFile>, ConfigError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(at(dir)(err)),
    };

    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(at(dir))?;
        let file_type = entry.file_type().map_err(at(dir))?;
        if file_type.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".yaml") && !name.ends_with(".yml") {
            continue;
        }
        names.push(name);
    }
    names.sort();

    let mut files = Vec::with_capacity(names.len());
    for name in names {
        let body = fs::read(dir.join(&name)).map_err(at(&dir.join(&name)))?;
        let stem = name
            .strip_suffix(".yaml")
            .or_else(|| name.strip_suffix(".yml"))
            .unwrap_or(&name)
            .to_owned();
        files.push(YamlFile { name, stem, body });
    }
    Ok(files)
}

/// Reads one warehouse per file; the filename stem is the warehouse name.
fn load_warehouse_dir(dir: &Path) -> Result<BTreeMap<String, RawWarehouse>, ConfigError> {
    let files = read_yaml_dir(dir)?;
    let mut out = BTreeMap::new();
    for file in files {
        let warehouse: RawWarehouse =
            decode_strict(&file.body).map_err(|message| ConfigError::Parse {
                file: file.name.clone(),
                message,
            })?;
        if out.contains_key(&file.stem) {
            return Err(ConfigError::Validation(format!(
                "duplicate warehouse {:?}",
                file.stem
            )));
        }
        out.insert(file.stem, warehouse);
    }
    Ok(out)
}

/// Reads one key per file; the filename stem is the key id and any explicit `id`
/// field must match it.
fn load_key_dir(dir: &Path) -> Result<Vec<RawKey>, ConfigError> {
    let files = read_yaml_dir(dir)?;
    let mut out = Vec::with_capacity(files.len());
    for file in files {
        let mut key: RawKey = decode_strict(&file.body).map_err(|message| ConfigError::Parse {
            file: file.name.clone(),
            message,
        })?;
        if key.id.is_empty() {
            key.id = file.stem;
        } else if key.id != file.stem {
            return Err(ConfigError::Validation(format!(
                "key file {:?}: id {:?} does not match its filename",
                file.name, key.id
            )));
        }
        out.push(key);
    }
    Ok(out)
}

/// Reads policy files under `policies/`. Each file holds either a single policy
/// named after its filename stem or a map of named policies.
fn load_policy_dir(dir: &Path) -> Result<BTreeMap<String, policy::Raw>, ConfigError> {
    let files = read_yaml_dir(dir)?;
    let mut out = BTreeMap::new();
    for file in files {
        if is_named_policy_map(&file)? {
            let as_map: BTreeMap<String, policy::Raw> =
                decode_strict(&file.body).map_err(|message| ConfigError::Parse {
                    file: file.name.clone(),
                    message,
                })?;
            for (name, raw) in as_map {
                if out.contains_key(&name) {
                    return Err(ConfigError::Validation(format!(
                        "duplicate policy {name:?}"
                    )));
                }
                out.insert(name, raw);
            }
            continue;
        }

        let one: policy::Raw = decode_strict(&file.body).map_err(|message| ConfigError::Parse {
            file: file.name.clone(),
            message,
        })?;
        if out.contains_key(&file.stem) {
            return Err(ConfigError::Validation(format!(
                "duplicate policy {:?}",
                file.stem
            )));
        }
        out.insert(file.stem, one);
    }
    Ok(out)
}

/// Reports whether a policy file holds a map of named policies rather than a
/// single policy document. Any top-level policy field selects the single-policy form.
fn is_named_policy_map(file: &YamlFile) -> Result<bool, ConfigError> {
    let top: Option<BTreeMap<String, serde_yaml_ng::Value>> = serde_yaml_ng::from_slice(&file.body)
        .map_err(|err| ConfigError::Parse {
            file: file.name.clone(),
            message: format_yaml_error(&err),
        })?;
    let Some(map) = top else {
        return Ok(false);
    };
    if map.is_empty() {
        return Ok(false);
    }
    for key in map.keys() {
        if matches!(
            key.as_str(),
            "default" | "tables" | "rules" | "allow_unpoliced_backends"
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}
