//! The one TLS crypto provider every listener and client in the runner uses.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// Returns the `ring` crypto provider.
#[allow(deprecated)]
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    // WHY: ring builds cleanly without CMake/C++ toolchains on aarch64.
    Arc::new(rustls::crypto::ring::default_provider())
}
