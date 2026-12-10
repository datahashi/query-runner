//! Parsing a DSN: sslmode spellings and the host targets it names.

use std::str::FromStr;

use tokio_postgres::Config;
use tokio_postgres::config::{Host, SslMode};

use super::tls::TlsPolicy;

pub(super) struct ParsedDsn {
    pub(super) config: Config,
    pub(super) tls_policy: TlsPolicy,
    pub(super) secrets: Vec<String>,
}

pub(super) fn parse_dsn(dsn: &str) -> Result<ParsedDsn, String> {
    let trimmed = dsn.trim();
    if trimmed.is_empty() {
        return Err("empty dsn".into());
    }

    let (rewritten, explicit_policy) = rewrite_verify_sslmode(trimmed)?;
    let config = Config::from_str(&rewritten).map_err(|_| "invalid dsn".to_owned())?;

    let tls_policy = match explicit_policy {
        Some(policy) => policy,
        None => match config.get_ssl_mode() {
            SslMode::Disable => TlsPolicy::Disable,
            SslMode::Require => TlsPolicy::RequireUnverified,
            SslMode::Prefer | _ => TlsPolicy::PreferUnverified,
        },
    };

    let mut secrets = vec![trimmed.to_owned()];
    if let Some(pass_bytes) = config.get_password()
        && let Ok(pass) = std::str::from_utf8(pass_bytes)
        && !pass.is_empty()
    {
        secrets.push(pass.to_owned());
    }
    for host in config.get_hosts() {
        if let Host::Tcp(h) = host
            && !h.is_empty()
        {
            secrets.push(h.clone());
        }
    }

    Ok(ParsedDsn {
        config,
        tls_policy,
        secrets,
    })
}

/// Translates `sslmode=verify-ca` and `sslmode=verify-full` to `sslmode=require`
/// before passing the DSN to `tokio_postgres::Config::from_str`, which rejects
/// those libpq spellings.
fn rewrite_verify_sslmode(dsn: &str) -> Result<(String, Option<TlsPolicy>), String> {
    if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
        let Some((base, query)) = dsn.split_once('?') else {
            return Ok((dsn.to_owned(), None));
        };
        let mut policy = None;
        let mut pairs = Vec::new();
        for part in query.split('&') {
            if let Some((k, v)) = part.split_once('=')
                && k == "sslmode"
            {
                let (mapped_v, p) = map_sslmode_value(v)?;
                policy = Some(p);
                pairs.push(format!("sslmode={mapped_v}"));
                continue;
            }
            pairs.push(part.to_owned());
        }
        return Ok((format!("{base}?{}", pairs.join("&")), policy));
    }

    // Key-value libpq format.
    let mut policy = None;
    let mut out = Vec::new();
    for token in dsn.split_whitespace() {
        if let Some((k, v)) = token.split_once('=')
            && k == "sslmode"
        {
            let clean_v = v.trim_matches('\'');
            let (mapped_v, p) = map_sslmode_value(clean_v)?;
            policy = Some(p);
            out.push(format!("sslmode={mapped_v}"));
            continue;
        }
        out.push(token.to_owned());
    }
    Ok((out.join(" "), policy))
}

fn map_sslmode_value(val: &str) -> Result<(&'static str, TlsPolicy), String> {
    match val {
        "disable" => Ok(("disable", TlsPolicy::Disable)),
        "allow" | "prefer" => Ok(("prefer", TlsPolicy::PreferUnverified)),
        "require" => Ok(("require", TlsPolicy::RequireUnverified)),
        "verify-ca" => Ok(("require", TlsPolicy::VerifyCa)),
        "verify-full" => Ok(("require", TlsPolicy::VerifyFull)),
        _ => Err("unsupported sslmode".into()),
    }
}

pub(super) fn extract_targets(
    config: &Config,
    restricted: bool,
) -> Result<Vec<(String, u16)>, String> {
    let hosts = config.get_hosts();
    if hosts.is_empty() {
        return Err("dsn missing host".into());
    }
    let ports = config.get_ports();
    let mut targets = Vec::with_capacity(hosts.len());
    for (idx, host) in hosts.iter().enumerate() {
        let port = ports
            .get(idx)
            .or_else(|| ports.first())
            .copied()
            .unwrap_or(5432);
        match host {
            Host::Tcp(h) => {
                if h.is_empty() {
                    return Err("empty host".into());
                }
                targets.push((h.clone(), port));
            }
            Host::Unix(_) => {
                // WHY: unix domain sockets bypass TCP egress checks and are refused under public_only.
                if restricted {
                    return Err("unix socket not permitted under public_only egress".into());
                }
                return Err("unix socket dsn is not supported".into());
            }
        }
    }
    Ok(targets)
}
