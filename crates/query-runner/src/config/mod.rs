//! Configuration loading from files, sibling directories, and environment overlays,
//! plus load-time validation and atomic runtime snapshot swaps.

mod compile;
mod dirs;
mod env;
mod outline;
use compile::DEFAULT_ADMIN_LISTEN;
mod raw;
mod shared;

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::egress;
use crate::policy;

pub(crate) use compile::parse_duration;
pub(crate) use compile::parse_sha256;
pub use env::{ENABLED_ENV, FILES_ROOT_ENV, ID_ENV, LISTEN_ENV, STATE_DIR_ENV, system_env};
pub use outline::{KeyEntry, Outline, PolicyEntry, SourceEntry, outline};
pub use shared::SharedConfig;

/// Default request body size cap (1 MiB) when `policy.max_request_bytes` is omitted.
pub const DEFAULT_MAX_REQUEST_BYTES: u64 = 1 << 20;

/// Validated, immutable runner configuration snapshot.
#[derive(Clone)]
pub struct Snapshot {
    pub listen: String,
    pub admin_listen: String,
    pub(crate) admin_token_sha256: Option<[u8; 32]>,
    pub tls: Option<Tls>,
    pub ops: Ops,
    pub policies: BTreeMap<String, policy::Document>,
    pub keys: Vec<Key>,
    pub warehouses: BTreeMap<String, Warehouse>,
    pub log: Log,
    pub allow_cidrs: Vec<Cidr>,
    /// A digest of the files this came from, to tell a running configuration from the one on
    /// disk.
    pub fingerprint: String,
}

impl Snapshot {
    /// Returns the SHA-256 digest of the configured admin bearer token, if any.
    pub fn admin_token_sha256(&self) -> Option<&[u8; 32]> {
        self.admin_token_sha256.as_ref()
    }

    /// Reports whether `bearer` is authorized for admin endpoints.
    /// When no `admin_token_sha256` is configured, every caller is allowed.
    pub fn admin_allows(&self, bearer: &str) -> bool {
        let Some(expected) = &self.admin_token_sha256 else {
            return true;
        };
        let sum = sha256_bytes(bearer.as_bytes());
        bool::from(sum.ct_eq(expected))
    }

    /// Returns the key matching `bearer`, comparing SHA-256 digests in constant
    /// time across every configured key without early exit.
    pub fn key_for(&self, bearer: &str) -> Option<&Key> {
        let sum = sha256_bytes(bearer.as_bytes());
        let mut matched: Option<&Key> = None;
        for key in &self.keys {
            if bool::from(sum.ct_eq(&key.sha256)) {
                matched = Some(key);
            }
        }
        matched
    }

    /// Returns the compiled policy referenced by `key`.
    pub fn policy_for(&self, key: &Key) -> Option<&policy::Document> {
        self.policies.get(&key.policy)
    }

    /// Returns the warehouse named `name`. An empty name resolves to the sole
    /// warehouse when the snapshot defines exactly one.
    pub fn warehouse(&self, name: &str) -> Option<&Warehouse> {
        if name.is_empty() && self.warehouses.len() == 1 {
            return self.warehouses.values().next();
        }
        self.warehouses.get(name)
    }

    /// Resolves `name` applying `key`'s warehouse scope. A warehouse outside
    /// the key's scope returns `None`, indistinguishable from an unknown name.
    pub fn warehouse_for(&self, key: &Key, name: &str) -> Option<&Warehouse> {
        let warehouse = self.warehouse(name)?;
        key.allows_source(&warehouse.name).then_some(warehouse)
    }

    /// Returns all configured warehouse names in sorted order.
    pub fn source_names(&self) -> Vec<&str> {
        self.warehouses.keys().map(String::as_str).collect()
    }

    /// Returns all configured key IDs in configuration order.
    pub fn key_ids(&self) -> Vec<&str> {
        self.keys.iter().map(|key| key.id.as_str()).collect()
    }

    /// Reports whether `ip` may call the public listener.
    /// An empty allow list allows every address; when an allow list is set,
    /// `None` is refused.
    pub fn allows_ip(&self, ip: Option<IpAddr>) -> bool {
        if self.allow_cidrs.is_empty() {
            return true;
        }
        let Some(addr) = ip else {
            return false;
        };
        self.allow_cidrs.iter().any(|cidr| cidr.contains(addr))
    }
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("listen", &self.listen)
            .field("admin_listen", &self.admin_listen)
            .field(
                "admin_token_sha256",
                &self.admin_token_sha256.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls", &self.tls)
            .field("ops", &self.ops)
            .field("policies", &self.policies)
            .field("keys", &self.keys)
            .field("warehouses", &self.warehouses)
            .field("log", &self.log)
            .field("allow_cidrs", &self.allow_cidrs)
            .finish()
    }
}

/// TLS certificate and private key paths for the public listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    pub cert: String,
    pub key: String,
}

/// Operational kill switch and execution limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ops {
    pub enabled: bool,
    pub statement_timeout: Duration,
    pub concurrency: usize,
    /// Queries one key may run at once, within `concurrency`. None sets no such limit.
    pub key_concurrency: Option<usize>,
    pub max_rows: usize,
    pub max_request_bytes: u64,
    pub max_stream_rows: usize,
    pub stream_timeout: Duration,
}

/// Caller API key entry holding only the SHA-256 digest of the bearer token.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    pub id: String,
    pub(crate) sha256: [u8; 32],
    pub policy: String,
    pub sources: Vec<String>,
}

impl Key {
    /// Constructs a key entry from an already-computed SHA-256 digest.
    pub fn with_sha256(
        id: impl Into<String>,
        sha256: [u8; 32],
        policy: impl Into<String>,
        sources: Vec<String>,
    ) -> Self {
        Self {
            id: id.into(),
            sha256,
            policy: policy.into(),
            sources,
        }
    }

    /// Returns the raw 32-byte SHA-256 digest of this key.
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Returns the lower-case 64-character hex digest of this key.
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }

    /// Reports whether this key is permitted to query the named warehouse.
    /// An empty `sources` list allows every warehouse in the snapshot.
    pub fn allows_source(&self, name: &str) -> bool {
        self.sources.is_empty() || self.sources.iter().any(|src| src == name)
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("id", &self.id)
            .field("sha256", &"[REDACTED]")
            .field("policy", &self.policy)
            .field("sources", &self.sources)
            .finish()
    }
}

/// Supported warehouse backend engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Engine {
    Postgresql,
    Mysql,
    Snowflake,
    Bigquery,
    Clickhouse,
    Redshift,
    Sqlserver,
    Databricks,
    Duckdb,
}

impl Engine {
    /// Whether a policy's table, column and row rules are enforced for this engine. Every other
    /// engine is all or nothing, behind `allow_unpoliced_backends`.
    pub fn has_table_rules(self) -> bool {
        self == Self::Postgresql
    }

    /// Whether the warehouse is a folder of files on this machine, not a server.
    pub fn reads_files(self) -> bool {
        self == Self::Duckdb
    }

    /// The schema read when a warehouse names none.
    pub fn default_schema(self) -> &'static str {
        if self.reads_files() { "main" } else { "public" }
    }

    /// Returns the canonical configuration spelling of this engine.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgresql => "postgresql",
            Self::Mysql => "mysql",
            Self::Snowflake => "snowflake",
            Self::Bigquery => "bigquery",
            Self::Clickhouse => "clickhouse",
            Self::Redshift => "redshift",
            Self::Sqlserver => "sqlserver",
            Self::Databricks => "databricks",
            Self::Duckdb => "duckdb",
        }
    }
}

impl fmt::Display for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Engine {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "postgresql" => Ok(Self::Postgresql),
            "mysql" => Ok(Self::Mysql),
            "snowflake" => Ok(Self::Snowflake),
            "bigquery" => Ok(Self::Bigquery),
            "clickhouse" => Ok(Self::Clickhouse),
            "redshift" => Ok(Self::Redshift),
            "sqlserver" => Ok(Self::Sqlserver),
            "databricks" => Ok(Self::Databricks),
            "duckdb" => Ok(Self::Duckdb),
            other => Err(other.to_owned()),
        }
    }
}

/// Warehouse connection definition. `Debug` always redacts `dsn`.
#[derive(Clone, PartialEq, Eq)]
pub struct Warehouse {
    pub name: String,
    /// `false` turns this source alone off: its queries answer as a paused runner does.
    pub enabled: bool,
    pub engine: Engine,
    pub dsn: String,
    pub schemas: Vec<String>,
    pub memory_limit: Option<String>,
    pub threads: Option<usize>,
    pub egress: egress::Mode,
}

impl fmt::Debug for Warehouse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Warehouse")
            .field("name", &self.name)
            .field("engine", &self.engine)
            .field("dsn", &"[REDACTED]")
            .field("schemas", &self.schemas)
            .field("memory_limit", &self.memory_limit)
            .field("threads", &self.threads)
            .field("egress", &self.egress)
            .finish()
    }
}

/// Audit log output settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub path: Option<String>,
    pub include_sql: bool,
}

/// Parsed IPv4 or IPv6 CIDR network block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub(crate) network: IpAddr,
    pub(crate) prefix_len: u8,
}

impl Cidr {
    /// Reports whether `ip` falls within this CIDR network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => matches_v4(net, addr, self.prefix_len),
            (IpAddr::V4(net), IpAddr::V6(addr)) => addr
                .to_ipv4_mapped()
                .is_some_and(|v4| matches_v4(net, v4, self.prefix_len)),
            (IpAddr::V6(net), IpAddr::V6(addr)) => matches_v6(net, addr, self.prefix_len),
            (IpAddr::V6(net), IpAddr::V4(addr)) => {
                matches_v6(net, addr.to_ipv6_mapped(), self.prefix_len)
            }
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        compile::parse_cidr(s)
    }
}

fn matches_v4(net: Ipv4Addr, addr: Ipv4Addr, prefix_len: u8) -> bool {
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    (u32::from(net) & mask) == (u32::from(addr) & mask)
}

fn matches_v6(net: Ipv6Addr, addr: Ipv6Addr, prefix_len: u8) -> bool {
    let mask = if prefix_len == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix_len)
    };
    (u128::from(net) & mask) == (u128::from(addr) & mask)
}

/// Error returned when configuration files or environment overlays fail to load or validate.
#[derive(Debug)]
pub enum ConfigError {
    Io(io::Error),
    Parse { file: String, message: String },
    Policy(policy::CompileError),
    Validation(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::Parse { file, message } => write!(f, "parse {file}: {message}"),
            Self::Policy(err) => fmt::Display::fmt(err, f),
            Self::Validation(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Policy(err) => Some(err),
            Self::Parse { .. } | Self::Validation(_) => None,
        }
    }
}

/// Loads and validates a runner configuration from `path` (a YAML file or a
/// directory containing `config.yaml`) using `getenv` for environment lookups.
pub fn load<F>(path: impl AsRef<Path>, getenv: F) -> Result<Snapshot, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let (raw, digest) = merged(path.as_ref())?;
    let mut snapshot = compile::compile(raw, &getenv)?;
    snapshot.fingerprint = digest;
    Ok(snapshot)
}

/// `config.yaml` with the files beside it folded in, and a digest of them all.
pub(crate) fn merged(path: &Path) -> Result<(raw::RawConfig, String), ConfigError> {
    let mut bundle = dirs::read_files(path)?;

    for (name, body) in bundle.policies {
        if bundle.config.policies.contains_key(&name) {
            return Err(ConfigError::Validation(format!(
                "duplicate policy {name:?}"
            )));
        }
        bundle.config.policies.insert(name, body);
    }

    for (name, warehouse) in bundle.warehouses {
        if bundle.config.warehouses.contains_key(&name) {
            return Err(ConfigError::Validation(format!(
                "duplicate warehouse {name:?}"
            )));
        }
        bundle.config.warehouses.insert(name, warehouse);
    }

    // WHY: compile rejects a key id that appears in both config.yaml and keys/.
    bundle.config.keys.extend(bundle.keys);

    Ok((bundle.config, bundle.digest))
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}
