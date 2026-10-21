//! TLS 1.3 contra el servidor de gestión.
//!
//! Réplica del comportamiento de `client/grpc/dialer.go` del upstream:
//! usa el trust store del SISTEMA (x509.SystemCertPool) y sólo recurre a
//! roots embebidos si no hay ninguno disponible. En Rust eso es
//! `rustls-native-certs`, que lee /etc/ssl/certs en runtime → 0 bytes de
//! binario (frente a los ~250 KB de `webpki-roots` embebido).

use std::io;
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Construye la configuración TLS del cliente usando las raíces del sistema.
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
            "sin trust store del sistema",
        ));
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let mut cfg = cfg;
    // ALPN: sólo HTTP/2 (gRPC).
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// Número de raíces disponibles en el trust store del sistema.
pub fn native_roots_count() -> usize {
    rustls_native_certs::load_native_certs().certs.len()
}

/// Conexión TLS lista para hablar HTTP/2.
pub fn connect(
    host: &str,
    port: u16,
    cfg: &Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, io::Error> {
    let sock = TcpStream::connect((host, port))?;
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

/// Verificador dummy: sólo para la variante "sin trust store" (auto-firmado).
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
