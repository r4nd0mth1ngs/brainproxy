//! The rustls crypto provider every TLS client and server in brainproxy is built with.

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

/// The ring provider, built once.
// ponytail: rustls 0.23.48 deprecated its ring provider because ring has no post-quantum key
// exchange (X25519MLKEM768). aws-lc-rs has it but brings a C and CMake build to every platform
// and to quinn. Revisit when rustls removes ring, or when a target needs a post-quantum handshake.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

/// Makes [`provider`] the process default, for code that builds rustls configs without naming one.
pub fn install() {
    // Err means a provider is already installed, which is fine: ours, from an earlier call.
    let _ = CryptoProvider::clone(&provider()).install_default();
}

/// A client config builder on [`provider`] with rustls's default protocol versions (TLS 1.2 and 1.3).
pub fn client_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3, rustls's defaults")
}

/// A server config builder on [`provider`] with rustls's default protocol versions (TLS 1.2 and 1.3).
pub fn server_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3, rustls's defaults")
}
