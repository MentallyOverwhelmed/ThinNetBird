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
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let mut cfg = cfg;
    // ALPN: only HTTP/2 (gRPC).
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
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
