//! Turning a ClickHouse DSN into an HTTP endpoint.

use std::fmt;
use std::time::Duration;

use crate::egress::DEFAULT_DIAL_TIMEOUT;
use crate::run::{parse_short_duration, percent_decode, split_host_port};

/// Translated ClickHouse HTTP endpoint derived from a warehouse DSN.
#[derive(Clone, PartialEq, Eq)]
pub struct ClickhouseEndpoint {
    /// Base HTTP(S) URL without credentials or query string (e.g. `http://host:8123`).
    pub url: String,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub skip_verify: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub database: Option<String>,
    pub compress: bool,
    pub dial_timeout: Duration,
}

impl fmt::Debug for ClickhouseEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClickhouseEndpoint")
            .field("url", &self.url)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("skip_verify", &self.skip_verify)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("database", &self.database)
            .field("compress", &self.compress)
            .field("dial_timeout", &self.dial_timeout)
            .finish()
    }
}

/// Error returned when translating a ClickHouse DSN into an HTTP endpoint.
///
/// Error messages never contain passwords, credentials, or hostnames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClickhouseDsnError {
    #[error("invalid clickhouse DSN")]
    Malformed,
    #[error("unsupported clickhouse DSN option {0:?}")]
    UnsupportedOption(String),
    #[error("invalid value for clickhouse DSN option {0:?}")]
    InvalidOptionValue(String),
}

/// Translates a ClickHouse DSN into its HTTP endpoint configuration.
///
/// Rules:
/// - `clickhouse://user:pass@host:9000/db` → `http://host:8123` (or `https://host:8443` when `secure=true`)
/// - `clickhouse://user:pass@host:9440/db` → `https://host:8443`
/// - `clickhouse://user:pass@host/db` → `http://host:8123` (or `https://host:8443` when `secure=true`)
/// - `clickhouse://user:pass@host:<custom>/db` → `http(s)://host:<custom>`
/// - `http://...` and `https://...` pass through unchanged (preserving host and port).
///
/// Unsupported query options are rejected with [`ClickhouseDsnError::UnsupportedOption`]
/// naming the option key and never the option value, host, or password.
pub fn translate_clickhouse_dsn(dsn: &str) -> Result<ClickhouseEndpoint, ClickhouseDsnError> {
    let trimmed = dsn.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or(ClickhouseDsnError::Malformed)?;

    let scheme_lower = scheme.to_ascii_lowercase();
    if !matches!(scheme_lower.as_str(), "clickhouse" | "http" | "https") {
        return Err(ClickhouseDsnError::Malformed);
    }

    let (before_query, query_str) = match rest.split_once('?') {
        Some((head, q)) => (head, Some(q)),
        None => (rest, None),
    };

    let (authority, path_db) = match before_query.split_once('/') {
        Some((auth, path)) => (auth, path.trim_matches('/')),
        None => (before_query, ""),
    };

    let (user_info, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    let (username, password) = match user_info {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (
                (!u.is_empty()).then(|| percent_decode(u)),
                Some(percent_decode(p)),
            ),
            None => ((!ui.is_empty()).then(|| percent_decode(ui)), None),
        },
        None => (None, None),
    };

    let explicit_port = has_explicit_port(host_port);
    let default_raw_port = match scheme_lower.as_str() {
        "clickhouse" => 9000,
        "https" => 443,
        _ => 80,
    };
    let (host, raw_port) =
        split_host_port(host_port, default_raw_port).map_err(|_| ClickhouseDsnError::Malformed)?;
    if host.is_empty() {
        return Err(ClickhouseDsnError::Malformed);
    }

    let mut secure_opt: Option<bool> = None;
    let mut skip_verify = false;
    let mut compress = false;
    let mut dial_timeout = DEFAULT_DIAL_TIMEOUT;
    let mut database = (!path_db.is_empty()).then(|| percent_decode(path_db));

    if let Some(q) = query_str {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(raw_key);
            let val = percent_decode(raw_val);
            match key.as_str() {
                "secure" => {
                    secure_opt = Some(parse_bool_option(&key, &val)?);
                }
                "skip_verify" => {
                    skip_verify = parse_bool_option(&key, &val)?;
                }
                "compress" => {
                    compress = match val.to_ascii_lowercase().as_str() {
                        "" | "false" | "0" | "none" => false,
                        "true" | "1" | "lz4" => true,
                        _ => return Err(ClickhouseDsnError::InvalidOptionValue(key)),
                    };
                }
                "dial_timeout" => {
                    dial_timeout = parse_short_duration(&val)
                        .ok_or(ClickhouseDsnError::InvalidOptionValue(key))?;
                }
                "read_timeout" => {
                    if parse_short_duration(&val).is_none() {
                        return Err(ClickhouseDsnError::InvalidOptionValue(key));
                    }
                }
                "max_execution_time" => {
                    if val.parse::<u64>().is_err() {
                        return Err(ClickhouseDsnError::InvalidOptionValue(key));
                    }
                }
                "database" => {
                    if !val.is_empty() && database.is_none() {
                        database = Some(val);
                    }
                }
                _ => return Err(ClickhouseDsnError::UnsupportedOption(key)),
            }
        }
    }

    let (tls, http_port) = match scheme_lower.as_str() {
        "clickhouse" => {
            let tls = secure_opt.unwrap_or(raw_port == 9440);
            let port = if !explicit_port {
                if tls { 8443 } else { 8123 }
            } else {
                match raw_port {
                    9000 => {
                        if tls {
                            8443
                        } else {
                            8123
                        }
                    }
                    9440 => 8443,
                    other => other,
                }
            };
            (tls, port)
        }
        "https" => {
            if secure_opt == Some(false) {
                return Err(ClickhouseDsnError::InvalidOptionValue("secure".into()));
            }
            (true, raw_port)
        }
        "http" => {
            if secure_opt == Some(true) {
                (true, if explicit_port { raw_port } else { 443 })
            } else {
                (false, raw_port)
            }
        }
        _ => unreachable!(),
    };

    let url_scheme = if tls { "https" } else { "http" };
    let host_formatted = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let url = format!("{url_scheme}://{host_formatted}:{http_port}");

    Ok(ClickhouseEndpoint {
        url,
        host,
        port: http_port,
        tls,
        skip_verify,
        username,
        password,
        database,
        compress,
        dial_timeout,
    })
}

fn has_explicit_port(host_port: &str) -> bool {
    let trimmed = host_port.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        return rest
            .split_once(']')
            .is_some_and(|(_, after)| after.starts_with(':'));
    }
    if let Some((host, _)) = trimmed.rsplit_once(':') {
        return !host.contains(':');
    }
    false
}

fn parse_bool_option(key: &str, val: &str) -> Result<bool, ClickhouseDsnError> {
    match val.to_ascii_lowercase().as_str() {
        "true" | "1" | "" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(ClickhouseDsnError::InvalidOptionValue(key.to_owned())),
    }
}
