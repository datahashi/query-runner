//! Parsing a SQL Server DSN, in URL or ADO form, into a Tiberius config.

use std::fmt;
use std::time::Duration;

use tiberius::{AuthMethod, Config, EncryptionLevel};

use crate::egress::DEFAULT_DIAL_TIMEOUT;
use crate::run::{parse_short_duration, percent_decode, split_host_port};

use super::DEFAULT_SQLSERVER_PORT;

/// Parsed SQL Server connection settings from either `sqlserver://...` URL
/// syntax or ADO semicolon-delimited (`server=...;user id=...;...`) syntax.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedSqlServerDsn {
    pub host: String,
    pub port: u16,
    pub instance: Option<String>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub encryption: SqlServerEncryption,
    pub trust_server_certificate: bool,
    pub connect_timeout: Duration,
    pub app_name: Option<String>,
}

impl fmt::Debug for ParsedSqlServerDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedSqlServerDsn")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("instance", &self.instance)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("encryption", &self.encryption)
            .field("trust_server_certificate", &self.trust_server_certificate)
            .field("connect_timeout", &self.connect_timeout)
            .field("app_name", &self.app_name)
            .finish()
    }
}

/// TLS encryption policy parsed from a SQL Server DSN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlServerEncryption {
    Disable,
    Off,
    Required,
    Strict,
}

/// Parses a SQL Server DSN in either `sqlserver://...` URL form or ADO
/// semicolon-delimited (`server=...;user id=...;password=...;database=...`) form.
pub fn parse_sqlserver_dsn(dsn: &str) -> Result<ParsedSqlServerDsn, String> {
    let trimmed = dsn.trim();
    if trimmed.is_empty() {
        return Err("empty sqlserver dsn".into());
    }
    if trimmed.starts_with("sqlserver://") || trimmed.starts_with("SQLSERVER://") {
        let rest = &trimmed["sqlserver://".len()..];
        return parse_sqlserver_url(rest);
    }
    if trimmed.contains('=') && !trimmed.contains("://") {
        return parse_sqlserver_ado(trimmed);
    }
    Err("unsupported sqlserver dsn scheme".into())
}

fn parse_sqlserver_url(rest: &str) -> Result<ParsedSqlServerDsn, String> {
    let (before_query, query_str) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (rest, None),
    };
    let (authority, path_instance) = match before_query.split_once('/') {
        Some((a, p)) => (a, p.trim_matches('/')),
        None => (before_query, ""),
    };
    let (user_info, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    let (mut username, mut password) = match user_info {
        Some(ui) => match ui.split_once(':') {
            Some((u, p)) => (
                (!u.is_empty()).then(|| percent_decode(u)),
                Some(percent_decode(p)),
            ),
            None => ((!ui.is_empty()).then(|| percent_decode(ui)), None),
        },
        None => (None, None),
    };

    let (host, port) = split_host_port(host_port, DEFAULT_SQLSERVER_PORT)?;
    if host.is_empty() {
        return Err("sqlserver dsn missing host".into());
    }

    let instance = (!path_instance.is_empty()).then(|| percent_decode(path_instance));
    let mut database = None;
    let mut encryption = SqlServerEncryption::Required;
    let mut trust_server_certificate = false;
    let mut connect_timeout = DEFAULT_DIAL_TIMEOUT;
    let mut app_name = None;

    if let Some(q) = query_str {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = percent_decode(&raw_k.replace('+', " ")).to_ascii_lowercase();
            let v = percent_decode(&raw_v.replace('+', " "));
            match k.as_str() {
                "database" | "initial catalog" => {
                    if !v.is_empty() {
                        database = Some(v);
                    }
                }
                "user id" | "uid" | "user" => {
                    if !v.is_empty() && username.is_none() {
                        username = Some(v);
                    }
                }
                "password" | "pwd" => {
                    if password.is_none() {
                        password = Some(v);
                    }
                }
                "encrypt" => {
                    encryption = parse_sqlserver_encryption(&v)?;
                }
                "trustservercertificate" | "trust server certificate" => {
                    trust_server_certificate = parse_sqlserver_bool(&v)?;
                }
                "connection timeout" | "connect timeout" | "dial timeout" => {
                    if let Some(dur) = parse_short_duration(&v) {
                        connect_timeout = dur;
                    }
                }
                "app name" | "application name" if !v.is_empty() => {
                    app_name = Some(v);
                }
                _ => {}
            }
        }
    }

    Ok(ParsedSqlServerDsn {
        host,
        port,
        instance,
        database,
        username,
        password,
        encryption,
        trust_server_certificate,
        connect_timeout,
        app_name,
    })
}

fn parse_sqlserver_ado(dsn: &str) -> Result<ParsedSqlServerDsn, String> {
    let mut server_raw: Option<String> = None;
    let mut port_override: Option<u16> = None;
    let mut database = None;
    let mut username = None;
    let mut password = None;
    let mut encryption = SqlServerEncryption::Required;
    let mut trust_server_certificate = false;
    let mut connect_timeout = DEFAULT_DIAL_TIMEOUT;
    let mut app_name = None;

    for part in dsn.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = trimmed
            .split_once('=')
            .ok_or_else(|| "malformed ado key=value pair".to_owned())?;
        let k = k_raw.trim().to_ascii_lowercase();
        let v = v_raw.trim().trim_matches('"').trim_matches('\'');
        match k.as_str() {
            "server" | "data source" | "addr" | "address" | "network address" => {
                server_raw = Some(v.to_owned());
            }
            "port" => {
                let p: u16 = v.parse().map_err(|_| "invalid ado port".to_owned())?;
                port_override = Some(p);
            }
            "database" | "initial catalog" => {
                if !v.is_empty() {
                    database = Some(v.to_owned());
                }
            }
            "user id" | "uid" | "user" => {
                if !v.is_empty() {
                    username = Some(v.to_owned());
                }
            }
            "password" | "pwd" => {
                password = Some(v.to_owned());
            }
            "encrypt" => {
                encryption = parse_sqlserver_encryption(v)?;
            }
            "trustservercertificate" | "trust server certificate" => {
                trust_server_certificate = parse_sqlserver_bool(v)?;
            }
            "connection timeout" | "connect timeout" | "dial timeout" => {
                if let Some(dur) = parse_short_duration(v) {
                    connect_timeout = dur;
                }
            }
            "app name" | "application name" if !v.is_empty() => {
                app_name = Some(v.to_owned());
            }
            _ => {}
        }
    }

    let server = server_raw.ok_or_else(|| "ado dsn missing server".to_owned())?;
    let server = server.strip_prefix("tcp:").unwrap_or(&server);

    // ADO server syntax supports `host,port`, `host:port`, `host\instance`, or `host\instance,port`.
    let (host_and_instance, comma_port) = match server.rsplit_once(',') {
        Some((hi, p_str)) => {
            let p: u16 = p_str
                .trim()
                .parse()
                .map_err(|_| "invalid ado server port".to_owned())?;
            (hi, Some(p))
        }
        None => (server, None),
    };

    let (host_part, instance) = match host_and_instance.split_once('\\') {
        Some((h, inst)) => (h, (!inst.is_empty()).then(|| inst.to_owned())),
        None => (host_and_instance, None),
    };

    let (host, parsed_port) = split_host_port(host_part, DEFAULT_SQLSERVER_PORT)?;
    let port = port_override.or(comma_port).unwrap_or(parsed_port);

    Ok(ParsedSqlServerDsn {
        host,
        port,
        instance,
        database,
        username,
        password,
        encryption,
        trust_server_certificate,
        connect_timeout,
        app_name,
    })
}

fn parse_sqlserver_encryption(raw: &str) -> Result<SqlServerEncryption, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "disable" => Ok(SqlServerEncryption::Disable),
        "false" | "0" | "no" | "off" => Ok(SqlServerEncryption::Off),
        "true" | "1" | "yes" | "on" | "mandatory" | "required" => Ok(SqlServerEncryption::Required),
        "strict" => Ok(SqlServerEncryption::Strict),
        other => Err(format!("unsupported sqlserver encrypt mode {other:?}")),
    }
}

fn parse_sqlserver_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(format!("invalid boolean {other:?}")),
    }
}

pub(super) fn build_tiberius_config(parsed: &ParsedSqlServerDsn) -> Config {
    let mut config = Config::new();
    config.host(&parsed.host);
    config.port(parsed.port);
    if let Some(ref instance) = parsed.instance {
        config.instance_name(instance);
    }
    if let Some(ref db) = parsed.database {
        config.database(db);
    }
    if let Some(ref user) = parsed.username {
        let pass = parsed.password.as_deref().unwrap_or("");
        config.authentication(AuthMethod::sql_server(user, pass));
    }
    config.encryption(parsed.encryption.into());
    if parsed.trust_server_certificate {
        config.trust_cert();
    }
    if let Some(ref app) = parsed.app_name {
        config.application_name(app);
    }
    config
}

impl From<SqlServerEncryption> for EncryptionLevel {
    fn from(value: SqlServerEncryption) -> Self {
        match value {
            SqlServerEncryption::Disable => Self::NotSupported,
            SqlServerEncryption::Off => Self::Off,
            SqlServerEncryption::Required => Self::Required,
            SqlServerEncryption::Strict => Self::Strict,
        }
    }
}
