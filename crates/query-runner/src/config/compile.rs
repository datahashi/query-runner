//! Load-time validation and compilation of raw configuration into a [`Snapshot`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::egress;
use crate::policy;

use super::env;
use super::raw::{RawConfig, RawKey, RawOps, RawTls, RawWarehouse};
use super::{
    Cidr, ConfigError, DEFAULT_MAX_REQUEST_BYTES, Engine, Key, Log, Ops, Snapshot, Tls, Warehouse,
};

const DEFAULT_LISTEN: &str = ":8443";
pub(super) const DEFAULT_ADMIN_LISTEN: &str = "127.0.0.1:9090";
const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_CONCURRENCY: usize = 8;
const DEFAULT_MAX_ROWS: usize = 100_000;
const DEFAULT_MAX_STREAM_ROWS: usize = 10_000_000;
const DEFAULT_STREAM_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Validates `raw` and applies environment overlays to produce an immutable [`Snapshot`].
pub(crate) fn compile(
    raw: RawConfig,
    getenv: &dyn Fn(&str) -> Option<String>,
) -> Result<Snapshot, ConfigError> {
    let mut listen = if raw.listen.is_empty() {
        DEFAULT_LISTEN.to_owned()
    } else {
        raw.listen
    };
    env::overlay_listen(&mut listen, getenv);

    let admin_listen = if raw.admin_listen.is_empty() {
        DEFAULT_ADMIN_LISTEN.to_owned()
    } else {
        raw.admin_listen
    };

    let admin_token =
        env::non_empty(getenv, env::ADMIN_TOKEN_SHA256_ENV).unwrap_or(raw.admin_token);
    let admin_token_sha256 = if admin_token.is_empty() {
        None
    } else {
        let digest = parse_sha256(&admin_token)
            .map_err(|msg| ConfigError::Validation(format!("admin_token_sha256: {msg}")))?;
        Some(digest)
    };

    // WHY: the admin API pauses, reloads and reads the audit trail; off this machine it must not
    // answer anyone who can reach the port.
    if admin_token_sha256.is_none() && !is_loopback(&admin_listen) {
        return Err(ConfigError::Validation(format!(
            "admin_listen {admin_listen:?} is reachable from other machines: set \
             admin_token_sha256, or listen on 127.0.0.1"
        )));
    }

    let tls = raw.tls.map(compile_tls).transpose()?;

    let ops = compile_ops(raw.policy, getenv)?;

    let mut policies = BTreeMap::new();
    for (name, body) in raw.policies {
        let doc = policy::compile(&name, body).map_err(ConfigError::Policy)?;
        policies.insert(name, doc);
    }

    let keys = compile_keys(raw.keys, &policies)?;

    if raw.warehouses.is_empty() {
        return Err(ConfigError::Validation(
            "at least one warehouse is required".to_owned(),
        ));
    }
    let mut warehouses = BTreeMap::new();
    for (name, raw_wh) in raw.warehouses {
        let warehouse = compile_warehouse(name.clone(), raw_wh, getenv)?;
        warehouses.insert(name, warehouse);
    }

    check_key_sources(&keys, &warehouses)?;

    let include_sql = raw.log.include_sql.unwrap_or(true);
    let expanded_path = env::expand_log_instance(&raw.log.path, getenv);
    let log = Log {
        path: (!expanded_path.is_empty()).then_some(expanded_path),
        include_sql,
    };

    let allow_cidrs = raw
        .allow_cidrs
        .iter()
        .map(|raw_cidr| {
            parse_cidr(raw_cidr)
                .map_err(|err| ConfigError::Validation(format!("allow_cidrs {raw_cidr:?}: {err}")))
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Snapshot {
        listen,
        admin_listen,
        admin_token_sha256,
        tls,
        ops,
        policies,
        keys,
        warehouses,
        log,
        allow_cidrs,
        fingerprint: String::new(),
    })
}

fn compile_tls(raw_tls: RawTls) -> Result<Tls, ConfigError> {
    if raw_tls.cert.is_empty() || raw_tls.key.is_empty() {
        return Err(ConfigError::Validation(
            "tls requires cert and key".to_owned(),
        ));
    }
    Ok(Tls {
        cert: raw_tls.cert,
        key: raw_tls.key,
    })
}

/// Keys need a unique id, a known policy and a SHA-256 digest; at least one is required.
fn compile_keys(
    raw_keys: Vec<RawKey>,
    policies: &BTreeMap<String, policy::Document>,
) -> Result<Vec<Key>, ConfigError> {
    if raw_keys.is_empty() {
        return Err(ConfigError::Validation(
            "at least one key is required".to_owned(),
        ));
    }
    let mut seen_keys = BTreeSet::new();
    let mut keys = Vec::with_capacity(raw_keys.len());
    for (index, raw_key) in raw_keys.into_iter().enumerate() {
        if raw_key.id.is_empty() {
            return Err(ConfigError::Validation(format!(
                "key {index}: id is required"
            )));
        }
        if !seen_keys.insert(raw_key.id.clone()) {
            return Err(ConfigError::Validation(format!(
                "duplicate key id {:?}",
                raw_key.id
            )));
        }
        if raw_key.policy.is_empty() {
            return Err(ConfigError::Validation(format!(
                "key {:?}: policy is required",
                raw_key.id
            )));
        }
        if !policies.contains_key(&raw_key.policy) {
            return Err(ConfigError::Validation(format!(
                "key {:?} names missing policy {:?}",
                raw_key.id, raw_key.policy
            )));
        }
        let sha256 = parse_sha256(&raw_key.sha256)
            .map_err(|msg| ConfigError::Validation(format!("key {:?}: {msg}", raw_key.id)))?;
        keys.push(Key {
            id: raw_key.id,
            sha256,
            policy: raw_key.policy,
            sources: raw_key.sources,
        });
    }
    Ok(keys)
}

fn compile_warehouse(
    name: String,
    raw_wh: RawWarehouse,
    getenv: &dyn Fn(&str) -> Option<String>,
) -> Result<Warehouse, ConfigError> {
    if raw_wh.engine.is_empty() {
        return Err(ConfigError::Validation(format!(
            "warehouse {name:?}: engine is required"
        )));
    }
    let engine = raw_wh.engine.parse::<Engine>().map_err(|bad| {
        ConfigError::Validation(format!(
            "warehouse {name:?}: engine {bad:?} is not supported"
        ))
    })?;

    let mut dsn = if !raw_wh.dsn_env.is_empty() {
        env::non_empty(getenv, &raw_wh.dsn_env).ok_or_else(|| {
            ConfigError::Validation(format!(
                "warehouse {name:?}: env {} is empty",
                raw_wh.dsn_env
            ))
        })?
    } else {
        raw_wh.dsn
    };
    if dsn.is_empty() {
        return Err(ConfigError::Validation(format!(
            "warehouse {name:?}: dsn or dsn_env is required"
        )));
    }
    if engine.reads_files() {
        dsn = env::resolve_duckdb_dsn(dsn, getenv);
    }

    let threads = match raw_wh.threads {
        Some(count) if count < 1 => {
            return Err(ConfigError::Validation(format!(
                "warehouse {name:?}: threads must be >= 1"
            )));
        }
        Some(count) => Some(usize::try_from(count).map_err(|_| {
            ConfigError::Validation(format!("warehouse {name:?}: threads out of range"))
        })?),
        None => None,
    };

    let mode = egress::parse_mode(&raw_wh.egress)
        .map_err(|err| ConfigError::Validation(format!("warehouse {name:?}: {err}")))?;

    let schemas = if raw_wh.schemas.is_empty() {
        vec![engine.default_schema().to_owned()]
    } else {
        raw_wh.schemas
    };

    let memory_limit = (!raw_wh.memory_limit.is_empty()).then_some(raw_wh.memory_limit);

    Ok(Warehouse {
        enabled: raw_wh.enabled.unwrap_or(true) && !env::source_disabled(&name, getenv),
        name,
        engine,
        dsn,
        schemas,
        memory_limit,
        threads,
        egress: mode,
    })
}

/// Every warehouse a key's `sources` names must exist.
fn check_key_sources(
    keys: &[Key],
    warehouses: &BTreeMap<String, Warehouse>,
) -> Result<(), ConfigError> {
    for key in keys {
        for source in &key.sources {
            if !warehouses.contains_key(source) {
                return Err(ConfigError::Validation(format!(
                    "key {:?}: sources names unknown warehouse {source:?}",
                    key.id
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn compile_ops(
    raw: RawOps,
    getenv: &dyn Fn(&str) -> Option<String>,
) -> Result<Ops, ConfigError> {
    let mut ops = Ops {
        enabled: raw.enabled.unwrap_or(true),
        statement_timeout: DEFAULT_STATEMENT_TIMEOUT,
        concurrency: DEFAULT_CONCURRENCY,
        key_concurrency: None,
        max_rows: DEFAULT_MAX_ROWS,
        max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
        max_stream_rows: DEFAULT_MAX_STREAM_ROWS,
        stream_timeout: DEFAULT_STREAM_TIMEOUT,
    };

    env::overlay_enabled(&mut ops.enabled, getenv)?;

    if !raw.statement_timeout.is_empty() {
        ops.statement_timeout =
            parse_positive_duration("statement_timeout", &raw.statement_timeout)?;
    }

    if let Some(concurrency) = raw.concurrency {
        if concurrency < 1 {
            return Err(ConfigError::Validation(
                "concurrency must be >= 1".to_owned(),
            ));
        }
        ops.concurrency = usize::try_from(concurrency)
            .map_err(|_| ConfigError::Validation("concurrency out of range".to_owned()))?;
    }

    if let Some(key_concurrency) = raw.key_concurrency {
        ops.key_concurrency = Some(
            usize::try_from(key_concurrency)
                .ok()
                .filter(|cap| *cap >= 1)
                .ok_or_else(|| {
                    ConfigError::Validation("key_concurrency must be >= 1".to_owned())
                })?,
        );
    }

    if let Some(max_rows) = raw.max_rows {
        if max_rows < 1 {
            return Err(ConfigError::Validation("max_rows must be >= 1".to_owned()));
        }
        ops.max_rows = usize::try_from(max_rows)
            .map_err(|_| ConfigError::Validation("max_rows out of range".to_owned()))?;
    }

    if let Some(max_request_bytes) = raw.max_request_bytes {
        if max_request_bytes < 1 {
            return Err(ConfigError::Validation(
                "max_request_bytes must be >= 1".to_owned(),
            ));
        }
        ops.max_request_bytes = max_request_bytes as u64;
    }

    if let Some(max_stream_rows) = raw.max_stream_rows {
        if max_stream_rows < 1 {
            return Err(ConfigError::Validation(
                "max_stream_rows must be >= 1".to_owned(),
            ));
        }
        ops.max_stream_rows = usize::try_from(max_stream_rows)
            .map_err(|_| ConfigError::Validation("max_stream_rows out of range".to_owned()))?;
    }

    if !raw.stream_timeout.is_empty() {
        ops.stream_timeout = parse_positive_duration("stream_timeout", &raw.stream_timeout)?;
    }

    Ok(ops)
}

/// Whether `address` (`host:port`) is reachable only from this machine. No host means every
/// interface.
fn is_loopback(address: &str) -> bool {
    let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub(crate) fn parse_sha256(raw: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err("sha256 must be 64 hex characters");
    }
    let mut digest = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut digest).map_err(|_| "sha256 must be 64 hex characters")?;
    Ok(digest)
}

fn parse_positive_duration(field: &str, raw: &str) -> Result<Duration, ConfigError> {
    let (negative, duration) =
        parse_duration(raw).map_err(|err| ConfigError::Validation(format!("{field}: {err}")))?;
    if negative || duration.is_zero() {
        return Err(ConfigError::Validation(format!("{field} must be > 0")));
    }
    Ok(duration)
}

/// Parses a duration string (`30s`, `10m`, `1h30m`, `500ms`, `1.5s`, `0`, `-1s`).
pub(crate) fn parse_duration(raw: &str) -> Result<(bool, Duration), String> {
    let orig = raw;
    if orig.is_empty() {
        return Err(format!("invalid duration {orig:?}"));
    }

    let (negative, mut rest) = if let Some(stripped) = orig.strip_prefix('-') {
        (true, stripped)
    } else if let Some(stripped) = orig.strip_prefix('+') {
        (false, stripped)
    } else {
        (false, orig)
    };

    if rest == "0" {
        return Ok((false, Duration::ZERO));
    }
    if rest.is_empty() {
        return Err(format!("invalid duration {orig:?}"));
    }

    let mut total_nanos: u128 = 0;

    while !rest.is_empty() {
        let bytes = rest.as_bytes();
        if !(bytes[0].is_ascii_digit() || bytes[0] == b'.') {
            return Err(format!("invalid duration {orig:?}"));
        }

        let int_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let int_part = &rest[..int_end];
        rest = &rest[int_end..];

        let mut frac_part = "";
        if let Some(after_dot) = rest.strip_prefix('.') {
            let frac_end = after_dot
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(after_dot.len());
            frac_part = &after_dot[..frac_end];
            rest = &after_dot[frac_end..];
        }

        if int_part.is_empty() && frac_part.is_empty() {
            return Err(format!("invalid duration {orig:?}"));
        }

        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];

        let unit_nanos: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            "" => return Err(format!("missing unit in duration {orig:?}")),
            other => return Err(format!("unknown unit {other:?} in duration {orig:?}")),
        };

        let whole: u128 = if int_part.is_empty() {
            0
        } else {
            int_part
                .parse()
                .map_err(|_| format!("invalid duration {orig:?}"))?
        };

        let whole_nanos = whole
            .checked_mul(unit_nanos)
            .ok_or_else(|| format!("invalid duration {orig:?}"))?;

        let frac_nanos = if frac_part.is_empty() {
            0
        } else {
            // WHY: keep up to 9 fractional digits; anything smaller than 1ns is truncated.
            let mut scale: u128 = 1;
            let mut value: u128 = 0;
            for byte in frac_part.bytes().take(12) {
                scale *= 10;
                value = value * 10 + u128::from(byte - b'0');
            }
            value
                .checked_mul(unit_nanos)
                .ok_or_else(|| format!("invalid duration {orig:?}"))?
                / scale
        };

        total_nanos = total_nanos
            .checked_add(whole_nanos)
            .and_then(|n| n.checked_add(frac_nanos))
            .ok_or_else(|| format!("invalid duration {orig:?}"))?;
    }

    let secs = u64::try_from(total_nanos / 1_000_000_000)
        .map_err(|_| format!("invalid duration {orig:?}"))?;
    let subsec_nanos = (total_nanos % 1_000_000_000) as u32;
    Ok((negative, Duration::new(secs, subsec_nanos)))
}

/// Parses an IPv4 or IPv6 CIDR string into a normalized network [`Cidr`].
pub(crate) fn parse_cidr(raw: &str) -> Result<Cidr, String> {
    let Some((addr_str, prefix_str)) = raw.split_once('/') else {
        return Err(format!("invalid CIDR address: {raw}"));
    };
    let addr: IpAddr = addr_str
        .parse()
        .map_err(|_| format!("invalid CIDR address: {raw}"))?;
    let prefix_len: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid CIDR address: {raw}"))?;

    let network = match addr {
        IpAddr::V4(v4) => {
            if prefix_len > 32 {
                return Err(format!("invalid CIDR address: {raw}"));
            }
            let mask = if prefix_len == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix_len)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            if prefix_len > 128 {
                return Err(format!("invalid CIDR address: {raw}"));
            }
            let mask = if prefix_len == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix_len)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    };

    Ok(Cidr {
        network,
        prefix_len,
    })
}
