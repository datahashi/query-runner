//! Talking to the running runner's admin listener on this machine.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Empty};
use hyper::body::Bytes;
use hyper::header::{AUTHORIZATION, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::config;

use super::{CliError, Env, fail};

/// The variable holding the admin token itself; the config file holds only its hash.
const TOKEN_ENV: &str = "QUERY_RUNNER_ADMIN_TOKEN";

const TIMEOUT: Duration = Duration::from_secs(10);

/// Where to dial the admin listener from this machine.
fn local_address(listen: &str) -> String {
    let (host, port) = listen.rsplit_once(':').unwrap_or(("", listen));
    match host {
        "" | "0.0.0.0" | "[::]" => format!("127.0.0.1:{port}"),
        _ => format!("{host}:{port}"),
    }
}

/// Trusts exactly the certificate the runner is configured with. It is made for the runner's
/// public name, which is not the address dialled here.
#[derive(Debug)]
struct Pinned {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.certificate.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the certificate is not the configured one".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Whether something accepts connections where the admin listener should be.
pub(super) async fn listening(path: &Path) -> bool {
    let Ok(outline) = config::outline(path) else {
        return false;
    };
    let address = local_address(&outline.admin_listen);
    matches!(
        tokio::time::timeout(TIMEOUT, TcpStream::connect(&address)).await,
        Ok(Ok(_))
    )
}

async fn send<S>(stream: S, request: Request<Empty<Bytes>>) -> Result<(StatusCode, Bytes), CliError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(fail)?;
    tokio::spawn(connection);
    let response = sender.send_request(request).await.map_err(fail)?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(fail)?
        .to_bytes();
    Ok((status, body))
}

async fn call(path: &Path, env: Env<'_>, method: Method, route: &str) -> Result<Value, CliError> {
    let outline = config::outline(path).map_err(fail)?;
    let address = local_address(&outline.admin_listen);
    let mut request = Request::builder()
        .method(method)
        .uri(format!("/admin/v1/{route}"))
        .header(HOST, &address);
    if let Some(token) = env(TOKEN_ENV).filter(|token| !token.is_empty()) {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = request.body(Empty::<Bytes>::new()).map_err(fail)?;
    let exchange = async {
        let stream = TcpStream::connect(&address)
            .await
            .map_err(|err| fail(format!("no runner answers on {address}: {err}")))?;
        let Some(cert) = &outline.tls_cert else {
            return send(stream, request).await;
        };
        let certificate = CertificateDer::pem_file_iter(cert)
            .map_err(|err| fail(format!("read cert {cert}: {err}")))?
            .next()
            .ok_or_else(|| fail(format!("no certificate in {cert}")))?
            .map_err(|err| fail(format!("parse cert {cert}: {err}")))?;
        let provider = crate::tls::crypto_provider();
        let settings = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(fail)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned {
                certificate,
                provider,
            }))
            .with_no_client_auth();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(settings))
            .connect(ServerName::try_from("localhost").map_err(fail)?, stream)
            .await
            .map_err(|err| fail(format!("tls to {address}: {err}")))?;
        send(stream, request).await
    };
    let (status, body) = tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| fail(format!("{address} did not answer")))??;
    let answer: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    match status {
        StatusCode::OK => Ok(answer),
        StatusCode::UNAUTHORIZED => Err(fail(format!(
            "the admin API wants a token: set {TOKEN_ENV}"
        ))),
        other => Err(fail(format!(
            "the runner answered {other}: {}",
            answer["detail"].as_str().unwrap_or("")
        ))),
    }
}

/// The digest of the configuration the running runner holds, if one can be asked.
pub(super) async fn fingerprint(path: &Path, env: Env<'_>) -> Option<String> {
    let status = call(path, env, Method::GET, "status").await.ok()?;
    status["fingerprint"].as_str().map(str::to_owned)
}

fn names(value: &Value) -> String {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

pub(super) async fn status(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
) -> Result<(), CliError> {
    let status = call(path, env, Method::GET, "status").await?;
    let digest = config::outline(path).map_err(fail)?.digest;
    writeln!(
        out,
        "serving queries: {}\nin flight: {}\nsources: {}\nkeys: {}\npause survives a restart: {}\nfiles loaded: {}",
        if status["enabled"] == true { "yes" } else { "no (paused)" },
        status["in_flight"],
        names(&status["sources"]),
        names(&status["keys"]),
        if status["pause_is_durable"] == true { "yes" } else { "no" },
        if status["fingerprint"].as_str() == Some(&digest) { "current" } else { "out of date, run `query-runner reload`" },
    )
    .map_err(fail)
}

pub(super) async fn post(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    action: &str,
) -> Result<(), CliError> {
    let answer = call(path, env, Method::POST, action).await?;
    let state = if answer["enabled"] == true {
        "serving queries"
    } else {
        "paused"
    };
    let lost = if answer["persisted"] == false {
        " (a restart will undo this: set QUERY_RUNNER_STATE_DIR)"
    } else {
        ""
    };
    writeln!(out, "{action} done: {state}{lost}").map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::local_address;

    #[test]
    fn a_listen_address_is_dialled_on_this_machine() {
        assert_eq!(local_address(":9090"), "127.0.0.1:9090");
        assert_eq!(local_address("[::]:9090"), "127.0.0.1:9090");
        assert_eq!(local_address("127.0.0.1:9090"), "127.0.0.1:9090");
        assert_eq!(local_address("[::1]:9090"), "[::1]:9090");
    }
}
