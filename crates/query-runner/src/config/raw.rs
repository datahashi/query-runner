//! Raw YAML configuration structures decoded with strict unknown-field checks.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};

use crate::policy;

/// Top-level `config.yaml` layout before defaults, overlays, and validation.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawConfig {
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) listen: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) admin_listen: String,
    #[serde(
        rename = "admin_token_sha256",
        default,
        deserialize_with = "null_as_default"
    )]
    pub(crate) admin_token: String,
    #[serde(default)]
    pub(crate) tls: Option<RawTls>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) policy: RawOps,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) policies: BTreeMap<String, policy::Raw>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) keys: Vec<RawKey>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) warehouses: BTreeMap<String, RawWarehouse>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) log: RawLog,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) allow_cidrs: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTls {
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) cert: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) key: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawOps {
    #[serde(default)]
    pub(crate) enabled: Option<bool>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) statement_timeout: String,
    #[serde(default)]
    pub(crate) concurrency: Option<i64>,
    #[serde(default)]
    pub(crate) key_concurrency: Option<i64>,
    #[serde(default)]
    pub(crate) max_rows: Option<i64>,
    #[serde(default)]
    pub(crate) max_request_bytes: Option<i64>,
    #[serde(default)]
    pub(crate) max_stream_rows: Option<i64>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) stream_timeout: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawKey {
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) sha256: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) policy: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) sources: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawWarehouse {
    #[serde(default)]
    pub(crate) enabled: Option<bool>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) engine: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) dsn: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) dsn_env: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) schemas: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) memory_limit: String,
    #[serde(default)]
    pub(crate) threads: Option<i64>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) egress: String,
}

impl std::fmt::Debug for RawWarehouse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawWarehouse")
            .field("engine", &self.engine)
            .field("dsn", &"[REDACTED]")
            .field("dsn_env", &self.dsn_env)
            .field("schemas", &self.schemas)
            .field("memory_limit", &self.memory_limit)
            .field("threads", &self.threads)
            .field("egress", &self.egress)
            .finish()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawLog {
    #[serde(default, deserialize_with = "null_as_default")]
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) include_sql: Option<bool>,
}

/// Decodes a YAML document strictly, treating an empty or null document as `T::default()`.
pub(crate) fn decode_strict<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T, String> {
    match serde_yaml_ng::from_slice::<Option<T>>(body) {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Ok(T::default()),
        Err(err) => Err(format_yaml_error(&err)),
    }
}

pub(crate) fn format_yaml_error(err: &serde_yaml_ng::Error) -> String {
    let text = err.to_string();
    if let Some(loc) = err.location()
        && !text.contains("line ")
    {
        return format!("line {}: {text}", loc.line());
    }
    text
}

/// Accepts YAML `null` (for example `tables:` with no body) as `T::default()`.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}
