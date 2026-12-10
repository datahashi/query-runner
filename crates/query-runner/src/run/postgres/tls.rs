//! TLS for Postgres connections: the sslmode policy, root certificates, and the verifiers for
//! `require` and `verify-ca`.

use std::collections::VecDeque;
use std::sync::Arc;

use parking_lot::Mutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_postgres::tls::MakeTlsConnect;
use tokio_postgres::{CancelToken, Client, Config, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

use super::sniff::{
    OidQueue, RowDescSniffer, SimpleOidRegistry, SniffMode, SniffingStream, SniffingTlsConnect,
};

/// Effective TLS verification policy parsed from the DSN's `sslmode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TlsPolicy {
    Disable,
    PreferUnverified,
    RequireUnverified,
    VerifyCa,
    VerifyFull,
}

/// TLS connector wrapper supporting `NoTls` and `rustls` with configurable verification.
#[derive(Clone)]
pub(super) enum PgTls {
    Plain,
    Rustls(MakeRustlsConnect),
}

impl PgTls {
    pub(super) fn new(policy: TlsPolicy) -> Result<Self, String> {
        match policy {
            TlsPolicy::Disable => Ok(Self::Plain),
            TlsPolicy::PreferUnverified | TlsPolicy::RequireUnverified => {
                let provider = crate::tls::crypto_provider();
                let algs = provider.signature_verification_algorithms;
                let cfg = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoCertificateVerification(algs)))
                    .with_no_client_auth();
                Ok(Self::Rustls(MakeRustlsConnect::new(cfg)))
            }
            TlsPolicy::VerifyCa => {
                let roots = load_root_store()?;
                let provider = crate::tls::crypto_provider();
                let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|e| e.to_string())?;
                let cfg = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(VerifyCaOnly(webpki)))
                    .with_no_client_auth();
                Ok(Self::Rustls(MakeRustlsConnect::new(cfg)))
            }
            TlsPolicy::VerifyFull => {
                let roots = load_root_store()?;
                let provider = crate::tls::crypto_provider();
                let cfg = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Ok(Self::Rustls(MakeRustlsConnect::new(cfg)))
            }
        }
    }

    pub(super) async fn connect_raw(
        &self,
        config: &Config,
        host: &str,
        stream: TcpStream,
    ) -> Result<(Client, JoinHandle<()>), tokio_postgres::Error> {
        match self {
            Self::Plain => {
                let (client, connection) = config.connect_raw(stream, NoTls).await?;
                let task = tokio::spawn(async move {
                    let _ = connection.await;
                });
                Ok((client, task))
            }
            Self::Rustls(make_tls) => {
                let mut maker = make_tls.clone();
                // WHY: making the connector cannot fail; an invalid server name fails in the
                // handshake below.
                let Ok(tls_conn) = MakeTlsConnect::<TcpStream>::make_tls_connect(&mut maker, host);
                let (client, connection) = config.connect_raw(stream, tls_conn).await?;
                let task = tokio::spawn(async move {
                    let _ = connection.await;
                });
                Ok((client, task))
            }
        }
    }

    pub(super) async fn connect_raw_sniffed(
        &self,
        config: &Config,
        host: &str,
        stream: TcpStream,
        policy: TlsPolicy,
        registry: Arc<SimpleOidRegistry>,
    ) -> Result<(Client, JoinHandle<()>), tokio_postgres::Error> {
        let queue: OidQueue = Arc::new(Mutex::new(VecDeque::new()));
        let outer_mode = match policy {
            TlsPolicy::Disable => SniffMode::Framing,
            TlsPolicy::PreferUnverified => SniffMode::AwaitSslReply,
            TlsPolicy::RequireUnverified | TlsPolicy::VerifyCa | TlsPolicy::VerifyFull => {
                SniffMode::Passthrough
            }
        };
        let outer = SniffingStream {
            inner: stream,
            sniffer: RowDescSniffer::new(outer_mode, Arc::clone(&queue), Arc::clone(&registry)),
        };

        match self {
            Self::Plain => {
                let (client, connection) = config.connect_raw(outer, NoTls).await?;
                let task = tokio::spawn(async move {
                    let _ = connection.await;
                });
                Ok((client, task))
            }
            Self::Rustls(make_tls) => {
                let mut maker = make_tls.clone();
                let Ok(inner) =
                    MakeTlsConnect::<SniffingStream<TcpStream>>::make_tls_connect(&mut maker, host);
                let tls_conn = SniffingTlsConnect {
                    inner,
                    queue,
                    registry,
                };
                let (client, connection) = config.connect_raw(outer, tls_conn).await?;
                let task = tokio::spawn(async move {
                    let _ = connection.await;
                });
                Ok((client, task))
            }
        }
    }

    pub(super) async fn cancel(
        &self,
        token: CancelToken,
        host: &str,
        stream: TcpStream,
    ) -> Result<(), tokio_postgres::Error> {
        match self {
            Self::Plain => token.cancel_query_raw(stream, NoTls).await,
            Self::Rustls(make_tls) => {
                let mut maker = make_tls.clone();
                let Ok(tls_conn) = MakeTlsConnect::<TcpStream>::make_tls_connect(&mut maker, host);
                token.cancel_query_raw(stream, tls_conn).await
            }
        }
    }
}

fn load_root_store() -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    let result = rustls_native_certs::load_native_certs();
    for cert in result.certs {
        let _ = store.add(cert);
    }
    if store.is_empty() {
        return Err("no system root certificates available".into());
    }
    Ok(store)
}

/// Certificate verifier for `sslmode=prefer` and `sslmode=require`, which encrypt
/// transport without verifying certificate chains or hostnames per libpq semantics.
#[derive(Debug)]
pub(super) struct NoCertificateVerification(pub(super) WebPkiSupportedAlgorithms);

impl ServerCertVerifier for NoCertificateVerification {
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
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Certificate verifier for `sslmode=verify-ca`: verifies the certificate chain
/// against system roots while ignoring hostname mismatch errors.
#[derive(Debug)]
pub(super) struct VerifyCaOnly(pub(super) Arc<rustls::client::WebPkiServerVerifier>);

impl ServerCertVerifier for VerifyCaOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(v) => Ok(v),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(other) => Err(other),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}
