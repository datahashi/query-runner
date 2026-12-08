//! Egress-guarded HTTP/HTTPS connector for `hyper` clients.
//!
//! Every outbound TCP connection resolves and checks target addresses through
//! [`Guard::connect`], ignores proxy environment variables, and layers `rustls`
//! TLS over the checked socket for `https://` targets.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http::Uri;
use hyper::body::Body;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tower_service::Service;

use super::Guard;

/// Default idle timeout for pooled HTTP connections.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(2);

/// Hyper TCP connector that routes every dial through an egress [`Guard`].
#[derive(Debug, Clone)]
pub struct GuardedTcpConnector {
    guard: Guard,
    timeout: Duration,
}

impl GuardedTcpConnector {
    /// Creates a connector enforcing `guard` with `timeout` per dial.
    pub fn new(guard: Guard, timeout: Duration) -> Self {
        Self { guard, timeout }
    }
}

impl Service<Uri> for GuardedTcpConnector {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let guard = self.guard;
        let timeout = self.timeout;
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "uri missing host"))?;
            let default_port = match uri.scheme_str() {
                Some("https") => 443,
                Some("http") => 80,
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unsupported http scheme {other:?}"),
                    ));
                }
            };
            let port = uri.port_u16().unwrap_or(default_port);
            let stream = guard.connect(host, port, timeout).await.map_err(|err| {
                let kind = match err {
                    super::EgressError::Blocked { .. } => io::ErrorKind::PermissionDenied,
                    super::EgressError::Timeout { .. } => io::ErrorKind::TimedOut,
                    _ => io::ErrorKind::Other,
                };
                io::Error::new(kind, err.to_string())
            })?;
            let _ = stream.set_nodelay(true);
            Ok(TokioIo::new(stream))
        })
    }
}

/// HTTPS/HTTP hyper connector layered over [`GuardedTcpConnector`].
pub type GuardedHttpsConnector = HttpsConnector<GuardedTcpConnector>;

/// Builds an HTTPS-capable hyper connector that enforces `guard` on every dial.
///
/// When `insecure_skip_verify` is `true`, server TLS certificates are not verified
/// (used only when a warehouse DSN explicitly opts out of verification).
pub fn guarded_https_connector(
    guard: Guard,
    timeout: Duration,
    insecure_skip_verify: bool,
) -> Result<GuardedHttpsConnector, io::Error> {
    let tls_config = build_tls_config(insecure_skip_verify)?;
    let tcp = GuardedTcpConnector::new(guard, timeout);
    Ok(HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .wrap_connector(tcp))
}

/// Builds a pooled `hyper` HTTP/1 client backed by [`guarded_https_connector`].
///
/// Proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`) are never consulted.
pub fn guarded_http_client<B>(
    guard: Guard,
    timeout: Duration,
    insecure_skip_verify: bool,
) -> Result<Client<GuardedHttpsConnector, B>, io::Error>
where
    B: Body + Send,
    B::Data: Send,
{
    let connector = guarded_https_connector(guard, timeout, insecure_skip_verify)?;
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .build(connector))
}

fn build_tls_config(insecure_skip_verify: bool) -> Result<ClientConfig, io::Error> {
    let provider = crate::tls::crypto_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| io::Error::other(format!("tls protocol config failed: {err}")))?;

    if insecure_skip_verify {
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyCerts::new(provider)))
            .with_no_client_auth());
    }

    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

#[derive(Debug)]
struct NoVerifyCerts {
    algs: WebPkiSupportedAlgorithms,
}

impl NoVerifyCerts {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self {
            algs: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for NoVerifyCerts {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
