//! Outbound address guard for warehouse connections.
//!
//! Under [`Mode::PublicOnly`], every address a hostname resolves to is checked
//! before any socket connects, and the TCP connection targets only those
//! checked addresses so a DNS answer that changes between check and connect
//! cannot reach a private network or metadata endpoint.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::Instant;

pub mod http_connector;

/// Environment variable that disables [`Mode::PublicOnly`] enforcement when set
/// to a truthy boolean (`1`, `t`, `T`, `true`, `TRUE`, `True`).
pub const ALLOW_PRIVATE_ENV: &str = "QUERY_RUNNER_ALLOW_PRIVATE_EGRESS";

/// Default timeout for DNS resolution and TCP connection establishment.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// A warehouse's egress rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Allows dialing every address. Default for self-hosted deployments.
    #[default]
    Any,
    /// Refuses non-public addresses. Used for hosted tenant warehouses.
    PublicOnly,
}

impl Mode {
    /// Returns the configuration spelling of this mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::PublicOnly => "public_only",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Mode {
    type Err = ParseModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_mode(s)
    }
}

/// Error returned when an egress mode string is not recognized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseModeError(String);

impl fmt::Display for ParseModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "egress {:?}: want any or public_only", self.0)
    }
}

impl std::error::Error for ParseModeError {}

/// Maps a configuration value to a [`Mode`]. Empty string maps to [`Mode::Any`].
pub fn parse_mode(raw: &str) -> Result<Mode, ParseModeError> {
    match raw {
        "" | "any" => Ok(Mode::Any),
        "public_only" => Ok(Mode::PublicOnly),
        other => Err(ParseModeError(other.to_owned())),
    }
}

/// Error returned when an egress check or guarded connection fails.
#[derive(Debug)]
pub enum EgressError {
    /// Target resolved to (or named) a non-public address under `public_only`.
    Blocked { ip: IpAddr },
    /// Hostname resolved to an empty address list.
    NoAddress { host: String },
    /// DNS resolution failed.
    Resolve { host: String, source: io::Error },
    /// Resolution or TCP connection exceeded the timeout.
    Timeout { host: String },
    /// TCP connection to the checked address failed.
    Connect { addr: SocketAddr, source: io::Error },
}

impl fmt::Display for EgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked { ip } => {
                write!(
                    f,
                    "egress blocked: {} is a non-public address",
                    shown_ip(*ip)
                )
            }
            Self::NoAddress { host } => write!(f, "{host} did not resolve to any address"),
            Self::Resolve { host, source } => write!(f, "resolve {host}: {source}"),
            Self::Timeout { host } => write!(f, "connect {host}: timed out"),
            Self::Connect { addr, source } => write!(f, "connect {addr}: {source}"),
        }
    }
}

impl std::error::Error for EgressError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve { source, .. } | Self::Connect { source, .. } => Some(source),
            Self::Blocked { .. } | Self::NoAddress { .. } | Self::Timeout { .. } => None,
        }
    }
}

/// Enforces an egress [`Mode`] on warehouse dials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guard {
    mode: Mode,
    restricted: bool,
}

impl Guard {
    /// Constructs a guard for `mode`, consulting [`ALLOW_PRIVATE_ENV`] from the
    /// current process environment.
    pub fn new(mode: Mode) -> Self {
        let env_val = std::env::var(ALLOW_PRIVATE_ENV).ok();
        Self::from_env(mode, env_val.as_deref())
    }

    /// Constructs a guard for `mode` using an explicit [`ALLOW_PRIVATE_ENV`]
    /// value instead of reading the process environment.
    pub fn from_env(mode: Mode, allow_private_env: Option<&str>) -> Self {
        let allow_private = allow_private_env.is_some_and(parse_env_bool);
        let restricted = mode == Mode::PublicOnly && !allow_private;
        Self { mode, restricted }
    }

    /// Returns the configured egress mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Reports whether this guard currently refuses non-public addresses.
    pub fn is_restricted(&self) -> bool {
        self.restricted
    }

    /// Checks whether `ip` is permitted by this guard.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), EgressError> {
        if self.restricted && !is_public(ip) {
            return Err(EgressError::Blocked { ip });
        }
        Ok(())
    }

    /// Checks a resolved address list. Under [`Mode::PublicOnly`], any single
    /// non-public address refuses the entire answer.
    pub fn check_ips(&self, ips: &[IpAddr]) -> Result<(), EgressError> {
        if ips.is_empty() {
            return Err(EgressError::NoAddress {
                host: String::new(),
            });
        }
        for &ip in ips {
            self.check_ip(ip)?;
        }
        Ok(())
    }

    /// Resolves `(host, port)` within `timeout`, checks every address, and
    /// returns the checked socket addresses for drivers that require a literal
    /// target address.
    pub async fn checked_addrs(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, EgressError> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            self.check_ip(ip)?;
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if let Some((ip_part, _zone)) = bare.split_once('%')
            && let Ok(ip) = ip_part.parse::<IpAddr>()
        {
            self.check_ip(ip)?;
        }

        let resolved = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| EgressError::Timeout {
                host: host.to_owned(),
            })?
            .map_err(|source| EgressError::Resolve {
                host: host.to_owned(),
                source,
            })?;

        let addrs: Vec<SocketAddr> = resolved.collect();
        if addrs.is_empty() {
            return Err(EgressError::NoAddress {
                host: host.to_owned(),
            });
        }
        for addr in &addrs {
            self.check_ip(addr.ip())?;
        }
        Ok(addrs)
    }

    /// Resolves `(host, port)`, checks every address against this guard, and
    /// opens a TCP connection exclusively to one of those checked addresses
    /// within `timeout`.
    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, EgressError> {
        let deadline = Instant::now() + timeout;
        let addrs = self.checked_addrs(host, port, timeout).await?;

        let mut last_error: Option<(SocketAddr, io::Error)> = None;
        for addr in addrs {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(EgressError::Timeout {
                    host: host.to_owned(),
                });
            }
            match tokio::time::timeout(remaining, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(source)) => last_error = Some((addr, source)),
                Err(_) => {
                    return Err(EgressError::Timeout {
                        host: host.to_owned(),
                    });
                }
            }
        }

        match last_error {
            Some((addr, source)) => Err(EgressError::Connect { addr, source }),
            None => Err(EgressError::NoAddress {
                host: host.to_owned(),
            }),
        }
    }
}

/// Reports whether `ip` is a globally routable unicast address.
///
/// Loopback, private, link-local (including cloud metadata), CGNAT,
/// unspecified, multicast, unique-local (including `fdaa::/16`), local-use
/// NAT64 (`64:ff9b:1::/48`), and tunneling/reserved ranges are refused.
/// IPv4-mapped (`::ffff:0:0/96`), SIIT (`::ffff:0:0:0/96`), and well-known
/// NAT64 (`64:ff9b::/96`) addresses are judged by their embedded IPv4 address.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6
            .to_ipv4_mapped()
            .or_else(|| siit_embedded(v6))
            .or_else(|| nat64_embedded(v6))
        {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let non_public = ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 0.0.0.0/8 ("this network")
        || a == 0
        // 100.64.0.0/10 (carrier-grade NAT)
        || (a == 100 && (64..128).contains(&b))
        // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 192 && b == 0 && c == 0)
        // 198.18.0.0/15 (benchmarking)
        || (a == 198 && (b == 18 || b == 19))
        // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (documentation, RFC 5737)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        // 240.0.0.0/4 (reserved, including broadcast)
        || a >= 240;
    !non_public
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    let non_public = ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // WHY: fe80::/10 is link-local unicast.
        || segments[0] & 0xffc0 == 0xfe80
        // WHY: fec0::/10 is deprecated site-local (RFC 3879).
        || segments[0] & 0xffc0 == 0xfec0
        // WHY: fc00::/7 is unique-local (includes fdaa::/16 private networks).
        || segments[0] & 0xfe00 == 0xfc00
        // WHY: 100::/64 is the RFC 6666 discard-only prefix.
        || segments[..4] == [0x0100, 0, 0, 0]
        // WHY: 64:ff9b:1::/48 is local-use NAT64 (RFC 8215) with operator-defined mapping.
        || segments[..3] == [0x0064, 0xff9b, 0x0001]
        // WHY: 2002::/16 is 6to4, which embeds an IPv4 address.
        || segments[0] == 0x2002
        // WHY: 2001::/32 is Teredo, which tunnels to an IPv4 address.
        || segments[..2] == [0x2001, 0x0000]
        // WHY: 2001:db8::/32 is the RFC 3849 documentation prefix.
        || segments[..2] == [0x2001, 0x0db8]
        // WHY: 2001:2::/48 is RFC 5180 benchmarking.
        || segments[..3] == [0x2001, 0x0002, 0]
        // WHY: 3fff::/20 is the RFC 9637 documentation prefix.
        || (segments[0] == 0x3fff && segments[1] & 0xf000 == 0)
        // WHY: 5f00::/16 holds RFC 9602 SRv6 SIDs.
        || segments[0] == 0x5f00
        // WHY: ::/96 is the retired IPv4-compatible prefix.
        || segments[..6] == [0; 6];
    !non_public
}

/// Extracts the IPv4 address inside an RFC 2765 SIIT `::ffff:0:0:0/96` address.
fn siit_embedded(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = ip.octets();
    let prefix = [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0];
    (octets[..12] == prefix).then(|| Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]))
}

/// Extracts the IPv4 address inside an RFC 6052 well-known NAT64 `64:ff9b::/96`
/// address.
fn nat64_embedded(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = ip.octets();
    let prefix = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
    (octets[..12] == prefix).then(|| Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]))
}

fn shown_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        IpAddr::V4(v4) => v4.to_string(),
    }
}

fn parse_env_bool(raw: &str) -> bool {
    matches!(raw, "1" | "t" | "T" | "TRUE" | "true" | "True")
}
