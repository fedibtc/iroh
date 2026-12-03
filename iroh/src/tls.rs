//! TLS configuration for iroh.
//!
//! Currently there are two mechanisms available
//! - Raw Public Keys, using the TLS extension described in [RFC 7250]
//! - libp2p-tls, based on <https://github.com/libp2p/specs/blob/master/tls/tls.md>.
//!
//! [RFC 7250]: https://datatracker.ietf.org/doc/html/rfc7250

use std::sync::Arc;

use iroh_base::SecretKey;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use tracing::warn;

use self::resolver::AlwaysResolvesCert;

pub(crate) mod certificate;
pub(crate) mod name;
mod resolver;
mod verifier;

/// Maximum amount of TLS tickets we will cache (by default) for 0-RTT connection
/// establishment.
///
/// 8 tickets per remote endpoint, 32 different endpoints would max out the required storage:
/// ~200 bytes per session + certificates (which are ~387 bytes)
/// So 8 * 32 * (200 + 387) = 150.272 bytes, assuming pointers to certificates
/// are never aliased pointers (they're Arc'ed).
/// I think 150KB is an acceptable default upper limit for such a cache.
const MAX_TLS_TICKETS: usize = 8 * 32;

/// The rustls provider for iroh connections.
///
/// Outside browsers it is aws-lc-rs with the hybrid post-quantum key exchange
/// `X25519MLKEM768` first, so traffic recorded today cannot be decrypted later
/// with a quantum computer. Peers without ML-KEM negotiate `X25519` from the
/// same `ClientHello`. Browsers keep ring, since aws-lc-rs does not build for
/// them.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(not(wasm_browser))]
    {
        use rustls::crypto::aws_lc_rs::{self, kx_group};

        Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![
                kx_group::X25519MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ],
            ..aws_lc_rs::default_provider()
        })
    }
    #[cfg(wasm_browser)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS Authentication mechanism
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Authentication {
    /// Self signed certificates, based on libp2p-tls
    X509,
    /// RFC 7250 TLS extension: Raw Public Keys.
    #[default]
    RawPublicKey,
}

/// Configuration for TLS.
///
/// The main point of this struct is to keep state that should be kept the same
/// over multiple TLS sessions the same.
/// E.g. the `server_verifier` and `client_verifier` Arc pointers are checked to be
/// the same between different TLS session calls with 0-RTT data in rustls.
/// This makes sure that's the case.
#[derive(Debug)]
pub(crate) struct TlsConfig {
    pub(crate) auth: Authentication,
    pub(crate) secret_key: SecretKey,
    cert_resolver: Arc<AlwaysResolvesCert>,
    server_verifier: Arc<verifier::ServerCertificateVerifier>,
    client_verifier: Arc<verifier::ClientCertificateVerifier>,
    session_store: Arc<dyn rustls::client::ClientSessionStore>,
}

impl TlsConfig {
    pub(crate) fn new(auth: Authentication, secret_key: SecretKey) -> Self {
        let cert_resolver = Arc::new(
            AlwaysResolvesCert::new(auth, &secret_key).expect("Client cert key DER is valid; qed"),
        );
        Self {
            auth,
            secret_key,
            cert_resolver,
            server_verifier: Arc::new(verifier::ServerCertificateVerifier::new(auth)),
            client_verifier: Arc::new(verifier::ClientCertificateVerifier::new(auth)),
            session_store: Arc::new(rustls::client::ClientSessionMemoryCache::new(
                MAX_TLS_TICKETS,
            )),
        }
    }

    /// Create a TLS client configuration.
    ///
    /// If *keylog* is `true` this will enable logging of the pre-master key to the file in the
    /// `SSLKEYLOGFILE` environment variable.  This can be used to inspect the traffic for
    /// debugging purposes.
    pub(crate) fn make_client_config(
        &self,
        alpn_protocols: Vec<Vec<u8>>,
        keylog: bool,
    ) -> QuicClientConfig {
        self.rustls_client_config(alpn_protocols, keylog)
            .try_into()
            .expect("expected to have a TLS1.3-compatible crypto provider set (hardcoded)")
    }

    fn rustls_client_config(
        &self,
        alpn_protocols: Vec<Vec<u8>>,
        keylog: bool,
    ) -> rustls::ClientConfig {
        let mut crypto = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(verifier::PROTOCOL_VERSIONS)
            .expect("version supported by the provider")
            .dangerous()
            .with_custom_certificate_verifier(self.server_verifier.clone())
            .with_client_cert_resolver(self.cert_resolver.clone());
        crypto.alpn_protocols = alpn_protocols;

        // TODO: enable/disable 0-RTT/storing tickets
        crypto.resumption = rustls::client::Resumption::store(self.session_store.clone());
        crypto.enable_early_data = true;

        if keylog {
            warn!("enabling SSLKEYLOGFILE for TLS pre-master keys");
            crypto.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        crypto
    }

    /// Create a TLS server configuration.
    ///
    /// If *keylog* is `true` this will enable logging of the pre-master key to the file in the
    /// `SSLKEYLOGFILE` environment variable.  This can be used to inspect the traffic for
    /// debugging purposes.
    pub(crate) fn make_server_config(
        &self,
        alpn_protocols: Vec<Vec<u8>>,
        keylog: bool,
    ) -> QuicServerConfig {
        self.rustls_server_config(alpn_protocols, keylog)
            .try_into()
            .expect("expected to have a TLS1.3-compatible crypto provider set (hardcoded)")
    }

    fn rustls_server_config(
        &self,
        alpn_protocols: Vec<Vec<u8>>,
        keylog: bool,
    ) -> rustls::ServerConfig {
        let mut crypto = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(verifier::PROTOCOL_VERSIONS)
            .expect("fixed config")
            .with_client_cert_verifier(self.client_verifier.clone())
            .with_cert_resolver(self.cert_resolver.clone());
        crypto.alpn_protocols = alpn_protocols;
        if keylog {
            warn!("enabling SSLKEYLOGFILE for TLS pre-master keys");
            crypto.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        // must be u32::MAX or 0 (the default). Any other value panics with QUIC
        // This is specified in RFC 9001: https://www.rfc-editor.org/rfc/rfc9001#section-4.6.1
        crypto.max_early_data_size = u32::MAX;

        crypto
    }
}

#[cfg(all(test, not(wasm_browser)))]
mod tests {
    use std::sync::Arc;

    use iroh_base::SecretKey;
    use rustls::{pki_types::ServerName, ClientConnection, NamedGroup, ServerConnection};

    use super::{name, verifier, Authentication, TlsConfig};

    const ALPN: &[u8] = b"test";

    /// Runs a TLS handshake in memory and returns the key exchange group that
    /// both sides agreed on.
    fn negotiated_group(client: rustls::ClientConfig, server: rustls::ServerConfig) -> NamedGroup {
        let server_name =
            ServerName::try_from(name::encode(server_key().public())).expect("valid server name");
        let mut client = ClientConnection::new(Arc::new(client), server_name).expect("client");
        let mut server = ServerConnection::new(Arc::new(server)).expect("server");
        while client.is_handshaking() || server.is_handshaking() {
            let mut buf = Vec::new();
            client.write_tls(&mut buf).expect("client writes");
            server.read_tls(&mut buf.as_slice()).expect("server reads");
            server.process_new_packets().expect("server handshake");
            let mut buf = Vec::new();
            server.write_tls(&mut buf).expect("server writes");
            client.read_tls(&mut buf.as_slice()).expect("client reads");
            client.process_new_packets().expect("client handshake");
        }
        let client_group = client
            .negotiated_key_exchange_group()
            .expect("group")
            .name();
        let server_group = server
            .negotiated_key_exchange_group()
            .expect("group")
            .name();
        assert_eq!(client_group, server_group);
        client_group
    }

    fn server_key() -> SecretKey {
        SecretKey::from_bytes(&[1; 32])
    }

    fn client_tls() -> TlsConfig {
        TlsConfig::new(
            Authentication::RawPublicKey,
            SecretKey::from_bytes(&[2; 32]),
        )
    }

    fn server_tls() -> TlsConfig {
        TlsConfig::new(Authentication::RawPublicKey, server_key())
    }

    /// The client config of releases before the post-quantum key exchange.
    fn ring_client_config(tls: &TlsConfig) -> rustls::ClientConfig {
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(verifier::PROTOCOL_VERSIONS)
        .expect("version supported by ring")
        .dangerous()
        .with_custom_certificate_verifier(tls.server_verifier.clone())
        .with_client_cert_resolver(tls.cert_resolver.clone());
        config.alpn_protocols = vec![ALPN.to_vec()];
        config
    }

    /// The server config of releases before the post-quantum key exchange.
    fn ring_server_config(tls: &TlsConfig) -> rustls::ServerConfig {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(verifier::PROTOCOL_VERSIONS)
        .expect("version supported by ring")
        .with_client_cert_verifier(tls.client_verifier.clone())
        .with_cert_resolver(tls.cert_resolver.clone());
        config.alpn_protocols = vec![ALPN.to_vec()];
        config
    }

    #[test]
    fn current_peers_agree_on_post_quantum_key_exchange() {
        let group = negotiated_group(
            client_tls().rustls_client_config(vec![ALPN.to_vec()], false),
            server_tls().rustls_server_config(vec![ALPN.to_vec()], false),
        );
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn older_peers_fall_back_to_x25519() {
        let old_server = negotiated_group(
            client_tls().rustls_client_config(vec![ALPN.to_vec()], false),
            ring_server_config(&server_tls()),
        );
        assert_eq!(old_server, NamedGroup::X25519);
        let old_client = negotiated_group(
            ring_client_config(&client_tls()),
            server_tls().rustls_server_config(vec![ALPN.to_vec()], false),
        );
        assert_eq!(old_client, NamedGroup::X25519);
    }
}
