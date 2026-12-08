use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use query_runner::egress::{ALLOW_PRIVATE_ENV, Guard, Mode, is_public, parse_mode};
use tokio::net::TcpListener;

/// Every address in the shared IANA-derived list is judged as the list says. The sidecar reads
/// the same file.
#[test]
fn every_special_purpose_address_is_judged_as_the_registry_says() {
    let path = snapshots::snapshot_path!("contracts/egress_addresses.json");
    let list: serde_json::Value = snapshots::read(&path);
    let wrong: Vec<String> = list["addresses"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| {
            let raw = entry["ip"].as_str().unwrap();
            let ip: IpAddr = raw.parse().unwrap_or_else(|_| panic!("{raw} parses"));
            let want = entry["public"].as_bool().unwrap();
            (is_public(ip) != want)
                .then(|| format!("{raw} ({}): want public={want}", entry["block"]))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn is_public_classifies_global_unicast_and_non_public_ranges() {
    let cases = [
        ("8.8.8.8", true),
        ("2606:4700:4700::1111", true),
        ("127.0.0.1", false),
        ("::1", false),
        ("10.1.2.3", false),
        ("172.16.0.1", false),
        ("192.168.1.1", false),
        ("169.254.169.254", false),
        ("100.64.0.1", false),
        ("0.0.0.0", false),
        ("224.0.0.1", false),
        ("240.0.0.1", false),
        ("198.18.0.1", false),
        ("192.0.0.1", false),
        ("fe80::1", false),
        ("fdaa:0:1::3", false),
        ("fc00::1", false),
        ("::ffff:10.0.0.1", false),
        ("::ffff:127.0.0.1", false),
        ("64:ff9b::a00:1", false),
        ("2002:a00:1::", false),
        ("2001:0::1", false),
    ];

    for (raw, want) in cases {
        let ip: IpAddr = raw.parse().unwrap_or_else(|_| panic!("valid ip: {raw}"));
        assert_eq!(is_public(ip), want, "is_public({raw})");
    }
}

#[test]
fn is_public_judges_nat64_well_known_by_embedded_ipv4_and_blocks_local_use() {
    let cases = [
        ("64:ff9b::808:808", true),
        ("64:ff9b::34d4:9744", true),
        ("::ffff:8.8.8.8", true),
        ("64:ff9b::a00:1", false),
        ("64:ff9b::7f00:1", false),
        ("64:ff9b::a9fe:a9fe", false),
        ("64:ff9b::c0a8:101", false),
        ("64:ff9b::ac10:1", false),
        ("64:ff9b::6440:1", false),
        ("64:ff9b::", false),
        ("64:ff9b::ffff:ffff", false),
        ("64:ff9b::e000:1", false),
        ("64:ff9b:1::808:808", false),
        ("64:ff9b:1::a00:1", false),
        ("::ffff:10.0.0.1", false),
    ];

    for (raw, want) in cases {
        let ip: IpAddr = raw.parse().unwrap_or_else(|_| panic!("valid ip: {raw}"));
        assert_eq!(is_public(ip), want, "is_public({raw})");
    }
}

#[tokio::test]
async fn a_dial_past_its_deadline_is_timed_out_not_another_error() {
    use tower_service::Service as _;
    let mut connector = query_runner::egress::http_connector::GuardedTcpConnector::new(
        Guard::new(Mode::Any),
        Duration::ZERO,
    );
    let err = connector
        .call("http://127.0.0.1:9/".parse().unwrap())
        .await
        .expect_err("no time is left to dial");
    // WHY: hyper reports a TimedOut dial as a timeout, which callers retry differently.
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
}

#[tokio::test]
async fn a_refused_dial_is_permission_denied() {
    use tower_service::Service as _;
    let mut connector = query_runner::egress::http_connector::GuardedTcpConnector::new(
        Guard::from_env(Mode::PublicOnly, None),
        Duration::from_secs(5),
    );
    std::future::poll_fn(|cx| connector.poll_ready(cx))
        .await
        .unwrap();
    let err = connector
        .call("http://127.0.0.1:9/".parse().unwrap())
        .await
        .expect_err("loopback is not public");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
}

#[test]
fn parse_mode_accepts_expected_spellings_and_rejects_unknown_modes() {
    for (input, want) in [
        ("", Mode::Any),
        ("any", Mode::Any),
        ("public_only", Mode::PublicOnly),
    ] {
        assert_eq!(
            parse_mode(input).expect("valid mode"),
            want,
            "input {input:?}"
        );
        assert_eq!(input.parse::<Mode>().expect("FromStr mode"), want);
    }

    let err = parse_mode("private").expect_err("unknown mode should fail");
    assert_eq!(
        err.to_string(),
        r#"egress "private": want any or public_only"#
    );
}

#[tokio::test]
async fn public_only_connect_refuses_localhost_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let guard = Guard::from_env(Mode::PublicOnly, None);
    assert!(guard.is_restricted());

    let err = guard
        .connect("localhost", port, Duration::from_secs(2))
        .await
        .expect_err("localhost must be refused under public_only");
    assert!(
        err.to_string().contains("egress blocked"),
        "expected egress blocked error, got: {err}"
    );

    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "listener should never receive a connection when egress refuses"
    );
}

#[tokio::test]
async fn any_mode_connect_allows_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move { listener.accept().await });

    let guard = Guard::from_env(Mode::Any, None);
    assert!(!guard.is_restricted());

    let stream = guard
        .connect("127.0.0.1", port, Duration::from_secs(2))
        .await
        .expect("any mode allows loopback");
    assert_eq!(stream.peer_addr().unwrap().port(), port);
    drop(stream);
    accept_task
        .await
        .unwrap()
        .expect("server accepted connection");
}

#[tokio::test]
async fn env_escape_hatch_disables_public_only_guard() {
    if std::env::var(ALLOW_PRIVATE_ENV).ok().as_deref() == Some("true") {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move { listener.accept().await });

        let guard = Guard::new(Mode::PublicOnly);
        assert!(
            !guard.is_restricted(),
            "escape hatch env var should turn off restriction"
        );
        let stream = guard
            .connect("127.0.0.1", port, Duration::from_secs(2))
            .await
            .expect("escape hatch allows loopback");
        drop(stream);
        accept_task
            .await
            .unwrap()
            .expect("server accepted connection");
        return;
    }

    // Re-invoke this exact test in a child process with the env var set, avoiding unsafe env mutation.
    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("egress::env_escape_hatch_disables_public_only_guard")
        .env(ALLOW_PRIVATE_ENV, "true")
        .output()
        .expect("spawn child test process");
    assert!(
        output.status.success(),
        "child test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn public_only_connect_refuses_loopback_and_ignores_proxy_env() {
    if std::env::var("HTTP_PROXY").ok().as_deref() == Some("http://203.0.113.9:3128") {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let guard = Guard::from_env(Mode::PublicOnly, None);
        let err = guard
            .connect("127.0.0.1", port, Duration::from_secs(2))
            .await
            .expect_err("loopback must be refused even when HTTP_PROXY is set");
        assert!(
            err.to_string().contains("egress blocked"),
            "expected egress blocked error, got: {err}"
        );
        return;
    }

    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("egress::public_only_connect_refuses_loopback_and_ignores_proxy_env")
        .env("HTTP_PROXY", "http://203.0.113.9:3128")
        .output()
        .expect("spawn child test process");
    assert!(
        output.status.success(),
        "child test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn checked_addrs_returns_checked_socket_addresses_and_refuses_non_public() {
    let public_guard = Guard::from_env(Mode::PublicOnly, None);

    let addrs = public_guard
        .checked_addrs("8.8.8.8", 5432, Duration::from_secs(2))
        .await
        .expect("public literal is allowed");
    assert_eq!(addrs, vec!["8.8.8.8:5432".parse().unwrap()]);

    let err = public_guard
        .checked_addrs("127.0.0.1", 5432, Duration::from_secs(2))
        .await
        .expect_err("loopback literal is refused");
    assert!(err.to_string().contains("egress blocked"));

    let any_guard = Guard::from_env(Mode::Any, None);
    let any_addrs = any_guard
        .checked_addrs("127.0.0.1", 5432, Duration::from_secs(2))
        .await
        .expect("any mode returns loopback literal");
    assert_eq!(any_addrs, vec!["127.0.0.1:5432".parse().unwrap()]);
}

#[test]
fn check_resolved_refuses_host_when_any_answer_is_non_public() {
    let guard = Guard::from_env(Mode::PublicOnly, None);
    let mixed: Vec<IpAddr> = vec!["8.8.8.8".parse().unwrap(), "10.0.0.1".parse().unwrap()];
    let err = guard
        .check_ips(&mixed)
        .expect_err("any non-public address must refuse the whole answer");
    assert!(err.to_string().contains("egress blocked"));
    assert!(err.to_string().contains("10.0.0.1"));

    let empty: Vec<IpAddr> = vec![];
    assert!(guard.check_ips(&empty).is_err());

    let public_only: Vec<IpAddr> = vec![
        "8.8.8.8".parse().unwrap(),
        "2606:4700:4700::1111".parse().unwrap(),
    ];
    assert!(guard.check_ips(&public_only).is_ok());
}

#[test]
fn from_env_parses_standard_boolean_spellings() {
    for truthy in ["1", "t", "T", "true", "TRUE", "True"] {
        assert!(
            !Guard::from_env(Mode::PublicOnly, Some(truthy)).is_restricted(),
            "{truthy:?} should disable public_only"
        );
    }
    for falsy in [
        "", "0", "f", "F", "false", "FALSE", "False", "yes", "invalid",
    ] {
        assert!(
            Guard::from_env(Mode::PublicOnly, Some(falsy)).is_restricted(),
            "{falsy:?} should keep public_only active"
        );
    }
    assert!(Guard::from_env(Mode::PublicOnly, None).is_restricted());
}

#[test]
fn a_mode_shows_as_its_config_spelling_and_a_guard_keeps_its_mode() {
    assert_eq!(Mode::Any.to_string(), "any");
    assert_eq!(Mode::PublicOnly.to_string(), "public_only");
    assert_eq!(
        Guard::from_env(Mode::PublicOnly, None).mode(),
        Mode::PublicOnly
    );
    assert_eq!(Guard::from_env(Mode::Any, None).mode(), Mode::Any);
}

#[test]
fn a_resolve_or_connect_error_keeps_its_cause_and_a_refusal_has_none() {
    use query_runner::egress::EgressError;
    use std::error::Error as _;

    let cause = || std::io::Error::other("unreachable");
    let connect = EgressError::Connect {
        addr: "192.0.2.1:5432".parse().unwrap(),
        source: cause(),
    };
    let resolve = EgressError::Resolve {
        host: "db.example".to_owned(),
        source: cause(),
    };
    assert_eq!(connect.source().unwrap().to_string(), "unreachable");
    assert_eq!(resolve.source().unwrap().to_string(), "unreachable");
    let blocked = EgressError::Blocked {
        ip: "127.0.0.1".parse().unwrap(),
    };
    assert!(blocked.source().is_none());
}
