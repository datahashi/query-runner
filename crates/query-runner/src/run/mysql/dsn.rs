//! Parsing a MySQL DSN, as a URL or as `user:pass@tcp(host:port)/db`, and its TLS mode.

use std::time::Duration;

use mysql_async::SslOpts;

use crate::egress::DEFAULT_DIAL_TIMEOUT;
use crate::run::{parse_short_duration, percent_decode, split_host_port};

/// Parsed MySQL connection parameters from either `user:pass@tcp(host:port)/db?params`
/// or `mysql://user:pass@host:port/db?params`.
#[derive(Debug, Clone)]
pub(super) struct ParsedMysqlDsn {
    pub(super) username: Option<String>,
    pub(super) password: Option<String>,
    pub(super) protocol: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) database: Option<String>,
    pub(super) tls: MysqlTlsMode,
    pub(super) connect_timeout: Duration,
    pub(super) secrets: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MysqlTlsMode {
    Disabled,
    Preferred,
    VerifyFull,
    SkipVerify,
}

/// Parses a MySQL DSN in either `user:pass@tcp(host:port)/db?params` or
/// `mysql://user:pass@host:port/db?params` syntax.
pub(super) fn parse_mysql_dsn(dsn: &str) -> Result<ParsedMysqlDsn, String> {
    let trimmed = dsn.trim();
    if trimmed.is_empty() {
        return Err("empty mysql dsn".into());
    }

    if let Some(rest) = trimmed.strip_prefix("mysql://") {
        return parse_mysql_url_dsn(trimmed, rest);
    }

    // Classic `[user[:pass]@][net[(addr)]]/dbname[?params]` form.
    // Must contain `/` separating address and database name.
    let (before_query, query_str) = match trimmed.split_once('?') {
        Some((head, q)) => (head, Some(q)),
        None => (trimmed, None),
    };

    // Split from the last `/` (database name follows the last `/`).
    let (addr_and_auth, db_part) = before_query
        .rsplit_once('/')
        .ok_or_else(|| "mysql dsn missing /dbname".to_owned())?;

    let (auth_part, net_addr) = match addr_and_auth.rsplit_once('@') {
        Some((auth, net)) => (Some(auth), net),
        None => (None, addr_and_auth),
    };

    let (username, password) = match auth_part {
        Some(auth) => match auth.split_once(':') {
            Some((u, p)) => ((!u.is_empty()).then(|| u.to_owned()), Some(p.to_owned())),
            None => ((!auth.is_empty()).then(|| auth.to_owned()), None),
        },
        None => (None, None),
    };

    let (protocol, host, port) = parse_mysql_net_addr(net_addr)?;
    let database = (!db_part.is_empty()).then(|| db_part.to_owned());

    let mut tls = MysqlTlsMode::Disabled;
    let mut connect_timeout = DEFAULT_DIAL_TIMEOUT;

    if let Some(q) = query_str {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "tls" => {
                    tls = parse_mysql_tls_param(v)?;
                }
                "timeout" => {
                    if let Some(dur) = parse_short_duration(v) {
                        connect_timeout = dur;
                    }
                }
                _ => {}
            }
        }
    }

    let mut secrets = vec![trimmed.to_owned()];
    if let Some(ref p) = password
        && !p.is_empty()
    {
        secrets.push(p.clone());
    }
    if !host.is_empty() {
        secrets.push(host.clone());
    }

    Ok(ParsedMysqlDsn {
        username,
        password,
        protocol,
        host,
        port,
        database,
        tls,
        connect_timeout,
        secrets,
    })
}

fn parse_mysql_url_dsn(full: &str, rest: &str) -> Result<ParsedMysqlDsn, String> {
    let (before_query, query_str) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (rest, None),
    };
    let (authority, db_part) = match before_query.split_once('/') {
        Some((a, d)) => (a, d),
        None => (before_query, ""),
    };
    let (auth_part, host_port) = match authority.rsplit_once('@') {
        Some((a, hp)) => (Some(a), hp),
        None => (None, authority),
    };
    let (username, password) = match auth_part {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (
                (!u.is_empty()).then(|| percent_decode(u)),
                Some(percent_decode(p)),
            ),
            None => ((!a.is_empty()).then(|| percent_decode(a)), None),
        },
        None => (None, None),
    };
    let (host, port) = split_host_port(host_port, 3306)?;
    let database = (!db_part.is_empty()).then(|| db_part.to_owned());

    let mut tls = MysqlTlsMode::Disabled;
    let mut connect_timeout = DEFAULT_DIAL_TIMEOUT;
    if let Some(q) = query_str {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "tls" => tls = parse_mysql_tls_param(v)?,
                "timeout" => {
                    if let Some(dur) = parse_short_duration(v) {
                        connect_timeout = dur;
                    }
                }
                _ => {}
            }
        }
    }

    let mut secrets = vec![full.to_owned()];
    if let Some(ref p) = password
        && !p.is_empty()
    {
        secrets.push(p.clone());
    }
    if !host.is_empty() {
        secrets.push(host.clone());
    }

    Ok(ParsedMysqlDsn {
        username,
        password,
        protocol: "tcp".into(),
        host,
        port,
        database,
        tls,
        connect_timeout,
        secrets,
    })
}

fn parse_mysql_net_addr(net_addr: &str) -> Result<(String, String, u16), String> {
    if net_addr.is_empty() {
        return Ok(("tcp".into(), "127.0.0.1".into(), 3306));
    }
    let open = net_addr
        .find('(')
        .ok_or_else(|| "mysql dsn missing network address parentheses".to_owned())?;
    let close = net_addr
        .rfind(')')
        .ok_or_else(|| "mysql dsn missing closing parenthesis".to_owned())?;
    if close <= open || close != net_addr.len() - 1 {
        return Err("malformed mysql network address".into());
    }
    let proto_raw = &net_addr[..open];
    let protocol = if proto_raw.is_empty() {
        "tcp".to_owned()
    } else {
        proto_raw.to_owned()
    };
    let inner = &net_addr[open + 1..close];
    if !protocol.eq_ignore_ascii_case("tcp") {
        return Ok((protocol, inner.to_owned(), 0));
    }
    let (host, port) = split_host_port(inner, 3306)?;
    Ok((protocol, host, port))
}

fn parse_mysql_tls_param(raw: &str) -> Result<MysqlTlsMode, String> {
    match raw.to_ascii_lowercase().as_str() {
        "" | "false" | "0" => Ok(MysqlTlsMode::Disabled),
        "true" | "1" => Ok(MysqlTlsMode::VerifyFull),
        "skip-verify" => Ok(MysqlTlsMode::SkipVerify),
        "preferred" => Ok(MysqlTlsMode::Preferred),
        other => Err(format!("unsupported mysql tls mode {other:?}")),
    }
}

pub(super) fn build_ssl_opts(
    tls: MysqlTlsMode,
    original_host: &str,
    pinned_ip: bool,
) -> Option<SslOpts> {
    match tls {
        MysqlTlsMode::Disabled => None,
        MysqlTlsMode::Preferred => {
            let mut opts = SslOpts::default().with_danger_accept_invalid_certs(true);
            if pinned_ip {
                opts = opts.with_danger_tls_hostname_override(Some(original_host.to_owned()));
            }
            Some(opts)
        }
        MysqlTlsMode::SkipVerify => {
            let mut opts = SslOpts::default()
                .with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true);
            if pinned_ip {
                opts = opts.with_danger_tls_hostname_override(Some(original_host.to_owned()));
            }
            Some(opts)
        }
        MysqlTlsMode::VerifyFull => {
            let mut opts = SslOpts::default();
            if pinned_ip {
                opts = opts.with_danger_tls_hostname_override(Some(original_host.to_owned()));
            }
            Some(opts)
        }
    }
}
