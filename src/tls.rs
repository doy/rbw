/// Installs the process-wide default rustls crypto provider.
///
/// rbw uses the `aws-lc-rs` provider rather than `ring`, because it is the
/// one that supports the hybrid post-quantum key exchange
/// (`X25519MLKEM768`), which some servers now require. It is still offered
/// alongside the classical groups, so servers that don't support it keep
/// working.
///
/// This must be called once, before any TLS connection is made.
pub fn install_default_crypto_provider() {
    // an error here just means that a provider was already installed, which
    // is fine
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
