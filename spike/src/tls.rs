//! TLS 1.3 against the management server.
//!
//! Replica of the behavior of `client/grpc/dialer.go` from upstream:
//! uses the SYSTEM trust store (x509.SystemCertPool) and only falls back to
//! embedded roots if none are available. In Rust that is
//! `rustls-native-certs`, which reads /etc/ssl/certs at runtime → 0 bytes of
//! binary (vs ~250 KB of embedded `webpki-roots`).

use std::io;
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Builds the client TLS configuration using the system roots.
pub fn client_config() -> Result<ClientConfig, io::Error> {
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    for cert in rustls_native_certs::load_native_certs().certs {
        if roots.add(cert).is_ok() {
            count += 1;
        }
    }
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no system trust store",
        ));
    }
    // The provider carries the algorithms of the verification of the
    // signatures, so the verifier of the certificates uses them.
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .with_root_certificates(roots)
        .with_no_client_auth();


    let mut cfg = cfg;
    // ALPN: only HTTP/2 (gRPC).
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// The provider of the cryptography.
///
/// The server presents a certificate with RSA, so the verification with
/// ECDSA is left out: the table of the pre-computed points of P-256 of
/// ring is 148 KB of the binary, and nothing needs it.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let ring = rustls::crypto::ring::default_provider();
    let algorithms = ring.signature_verification_algorithms;

    // The schemes with ECDSA go out, and with them the table of the
    // pre-computed points of the curve.
    let mut kept_all: Vec<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm> = Vec::new();
    for algorithm in algorithms.all.iter() {
        if !is_ecdsa(algorithm) {
            kept_all.push(*algorithm);
        }
    }
    let all = kept_all;
    let all: &'static [&'static dyn rustls_pki_types::SignatureVerificationAlgorithm] =
        Box::leak(all.into_boxed_slice());
    let mut kept_mapping: Vec<(
        rustls::SignatureScheme,
        &'static [&'static dyn rustls_pki_types::SignatureVerificationAlgorithm],
    )> = Vec::new();
    for (scheme, list) in algorithms.mapping.iter() {
        if matches!(
            scheme,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256
                | rustls::SignatureScheme::ECDSA_NISTP384_SHA384
                | rustls::SignatureScheme::ECDSA_NISTP521_SHA512
        ) {
            continue;
        }
        let mut kept: Vec<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm> = Vec::new();
        for algorithm in list.iter() {
            if !is_ecdsa(algorithm) {
                kept.push(*algorithm);
            }
        }
        kept_mapping.push((*scheme, Box::leak(kept.into_boxed_slice())));
    }
    let mapping = kept_mapping;
    let mapping: &'static [(
        rustls::SignatureScheme,
        &'static [&'static dyn rustls_pki_types::SignatureVerificationAlgorithm],
    )] = Box::leak(mapping.into_boxed_slice());

    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: ring.cipher_suites.clone(),
        kx_groups: ring.kx_groups.clone(),
        signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms { all, mapping },
        secure_random: ring.secure_random.clone(),
        // The client does not present a certificate, so the module of the
        // signatures of ring is not needed: with it goes the table of the
        // pre-computed points of P-256, 148 KB of the binary.
        key_provider: &NoKeys,
    })
}

/// The provider of the private keys of the client: the client does not
/// use them.
#[derive(Debug)]
struct NoKeys;

impl rustls::crypto::KeyProvider for NoKeys {
    fn load_private_key(
        &self,
        _key_der: rustls::pki_types::PrivateKeyDer<'_>,
    ) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        Err(rustls::Error::General("the client has no private key".into()))
    }
}

/// Whether the algorithm verifies a signature with ECDSA.
///
/// The algorithms of the provider of ring are the ones of RSA, of ECDSA
/// and of Ed25519: the ones of ECDSA are left out.
fn is_ecdsa(
    algorithm: &&dyn rustls_pki_types::SignatureVerificationAlgorithm,
) -> bool {
    use rustls_pki_types::alg_id;
    let id = algorithm.signature_alg_id();
    id == alg_id::ECDSA_SHA256
        || id == alg_id::ECDSA_SHA384
        || id == alg_id::ECDSA_SHA512
        || id == alg_id::ECDSA_P256
        || id == alg_id::ECDSA_P384
        || id == alg_id::ECDSA_P521
}

/// Number of roots available in the system trust store.
pub fn native_roots_count() -> usize {
    rustls_native_certs::load_native_certs().certs.len()
}

/// TLS connection ready to speak HTTP/2.
pub fn connect(
    host: &str,
    port: u16,
    cfg: &Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, io::Error> {
    let sock = TcpStream::connect((host, port))?;
    crate::conn::set_stream_mark(&sock, crate::firewall::FW_MARK);
    let name = ServerName::try_from(host.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn = ClientConnection::new(cfg.clone(), name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut stream = StreamOwned::new(conn, sock);
    // Handshake.
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    stream.sock.flush()?;
    Ok(stream)
}

/// TLS connection ready to speak HTTP/1.1 (the relay uses WebSocket).
pub fn connect_http1(
    host: &str,
    port: u16,
    cfg: &Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, io::Error> {
    let sock = TcpStream::connect((host, port))?;
    crate::conn::set_stream_mark(&sock, crate::firewall::FW_MARK);
    let name = ServerName::try_from(host.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn = ClientConnection::new(cfg.clone(), name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut stream = StreamOwned::new(conn, sock);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    stream.sock.flush()?;
    Ok(stream)
}

/// TLS configuration for the HTTP/1.1 connections (the relay).
pub fn client_config_http1() -> Result<ClientConfig, io::Error> {
    let mut cfg = client_config()?;
    // The relay speaks WebSocket over HTTP/1.1.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Dummy verifier: only for the "no trust store" variant (self-signed).
#[derive(Debug)]
pub struct NoVerification;

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
