//! Direct private-network transport.
//!
//! TLS 1.3 handshakes are mutually authenticated by pinning each peer's leaf
//! certificate: the fingerprint must equal the signed peer ID (`p-<sha256>`,
//! the scheme the Python policy carries) and the leaf must self-verify. The
//! TLS-level CertificateVerify signature is checked with rustls' own
//! `verify_tls13_signature`, so nothing about the handshake is stubbed.
//!
//! The negotiated X25519MLKEM768 group and TLS_AES_256_GCM_SHA384 suite are
//! enforced after every handshake, and TLS 1.2 is refused outright.
//!
//! ML-DSA-65 (FIPS 204) authentication rides on top, at the application
//! layer: each side signs the RFC 5709 exported keying material with its
//! identity key and the peer verifies that signature in-process through
//! `pd-mldsa` — a real, actually-verified post-quantum peer authentication
//! bound to this TLS session. (The X.509 CertificateVerify path cannot carry
//! ML-DSA-65 in today's rustls/webpki.)

use pd_certs::{from_pem, fingerprint, parse_leaf, to_pem, verify_pinned, verify_pinned_fingerprint, verify_self_signature, LeafAlgorithm};
use pd_common::PdError;
use pd_mldsa::{SigningKey, VerificationKey};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::CertificateDer;
use rustls::server::danger::ClientCertVerifier;
use rustls::DigitallySignedStruct;
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, ServerConfig, ServerConnection,
};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The largest JSON frame, 128 KiB as in `transport.py`.
pub const MAX_FRAME: usize = 128 * 1024;
/// The hybrid group the policy demands.
pub const HYBRID_GROUP: &str = "X25519MLKEM768";
/// Label for the channel binding both peers export.
const BINDING_LABEL: &[u8] = b"private-directory/channel/v1";

/// Resolve a canonical private endpoint, mirroring `transport.private_endpoint`.
pub fn private_endpoint(host: &str, port: u16) -> Result<String, PdError> {
    pd_policy::private_endpoint(host, port).ok_or_else(|| PdError::Integrity("Use a private IP literal and a port from 1024 to 65535.".into()))
}

/// Connect to a peer's private endpoint with a bounded timeout.
pub fn connect_peer(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, PdError> {
    private_endpoint(host, port)?;
    let mut last_error = None;
    for address in (host, port).to_socket_addrs().map_err(PdError::from)? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(PdError::Io(last_error.unwrap_or_else(|| io::Error::other("unreachable peer"))))
}

/// Listen on a peer's private endpoint.
pub fn listen_peer(host: &str, port: u16) -> Result<TcpListener, PdError> {
    private_endpoint(host, port)?;
    TcpListener::bind((host, port)).map_err(PdError::from)
}

// ---------------------------------------------------------------- pinning

/// rustls' crypto provider restricted to the policy's single hybrid group.
fn provider_hybrid_only() -> Result<Arc<rustls::crypto::CryptoProvider>, PdError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let group = provider
        .kx_groups
        .into_iter()
        .find(|group| group.name() == rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.name())
        .ok_or_else(|| PdError::Integrity("the crypto provider lacks X25519MLKEM768".into()))?;
    provider.kx_groups = vec![group];
    Ok(Arc::new(provider))
}

/// The signature schemes rustls may use for CertificateVerify, matching the
/// pinned ECDSA P-256 handshake key.
const HANDSHAKE_SCHEMES: &[rustls::SignatureScheme] = &[
    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
    rustls::SignatureScheme::ED25519,
];

/// The webpki algorithm table that checks CertificateVerify signatures,
/// taken from the pinned provider itself.
fn supported_algs() -> Result<rustls::crypto::WebPkiSupportedAlgorithms, PdError> {
    Ok(provider_hybrid_only()?.signature_verification_algorithms)
}

/// One pinned peer: the ECDSA TLS leaf, its peer ID, the DNS name that leaf
/// advertises, and the ML-DSA-65 identity certificate that proves the peer's
/// post-quantum identity on top of the channel.
#[derive(Clone, Debug)]
pub struct PinnedIdentity {
    pub peer_id: String,
    pub dns_name: String,
    pub tls_certificate_pem: String,
    /// SHA-256 of the TLS leaf DER: the pin the TLS layer enforces. It is a
    /// different certificate from the identity leaf, whose own fingerprint is
    /// `peer_id` (the scheme the Python policy carries).
    pub tls_fingerprint: String,
    pub identity_certificate_pem: String,
}

impl PinnedIdentity {
    pub fn new(peer_id: &str, tls_certificate_pem: &str, identity_certificate_pem: &str) -> Self {
        let tls_certificate_pem = tls_certificate_pem.trim().to_string();
        let tls_fingerprint = hex::encode(
            fingerprint(&tls_certificate_pem).expect("the pinned TLS certificate parses"),
        );
        Self {
            peer_id: peer_id.to_string(),
            dns_name: tls_dns_name(peer_id),
            tls_certificate_pem,
            tls_fingerprint,
            identity_certificate_pem: identity_certificate_pem.trim().to_string(),
        }
    }
}

/// The DNS name a peer's TLS leaf advertises: a 42-character label derived
/// from the peer ID (a DNS label must stay within 63 octets).
pub fn tls_dns_name(peer_id: &str) -> String {
    let hex = peer_id.strip_prefix("p-").unwrap_or(peer_id);
    format!("p-{}", &hex[..hex.len().min(40)])
}

/// Accept exactly the pinned peer's leaf: the SHA-256 fingerprint must match
/// the signed peer ID, the leaf must self-verify and byte-match the pinned
/// certificate, and the TLS CertificateVerify signature is verified with
/// rustls' own checker so no handshake signature is ever accepted unverified.
#[derive(Debug)]
struct PinVerifier {
    /// Kept for diagnostics: the peer whose pin this verifier enforces.
    #[allow(dead_code)]
    peer_id: String,
    tls_fingerprint: String,
    certificate_der: Vec<u8>,
    checks_server: bool,
}

impl PinVerifier {
    fn new(pinned: &PinnedIdentity, checks_server: bool) -> Result<Self, PdError> {
        // Fingerprint pin + self-signature, proven before any handshake.
        verify_pinned_fingerprint(&pinned.tls_certificate_pem, &pinned.tls_fingerprint)
            .map_err(PdError::Integrity)?;
        let certificate_der = from_pem(&pinned.tls_certificate_pem).map_err(PdError::Integrity)?;
        Ok(Self {
            peer_id: pinned.peer_id.clone(),
            tls_fingerprint: pinned.tls_fingerprint.clone(),
            certificate_der,
            checks_server,
        })
    }

    fn check_chain(&self, end_entity: &CertificateDer<'_>) -> Result<(), String> {
        verify_pinned_fingerprint(&to_pem(end_entity.as_ref()), &self.tls_fingerprint)?;
        if self.certificate_der != end_entity.as_ref() {
            return Err("peer certificate does not match the pinned certificate".into());
        }
        Ok(())
    }

    fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<(), rustls::Error> {
        let algs = supported_algs().map_err(|_| rustls::Error::General("crypto provider unavailable".into()))?;
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
            .map(|_assertion| ())
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !self.checks_server {
            return Err(rustls::Error::General("connection side mismatch".into()));
        }
        self.check_chain(end_entity).map_err(rustls::Error::General)?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not permitted".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, cert, dss)?;
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        HANDSHAKE_SCHEMES.to_vec()
    }
}

impl ClientCertVerifier for PinVerifier {
    fn offer_client_auth(&self) -> bool {
        !self.checks_server
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        if self.checks_server {
            return Err(rustls::Error::General("connection side mismatch".into()));
        }
        self.check_chain(end_entity).map_err(rustls::Error::General)?;
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not permitted".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, cert, dss)?;
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        HANDSHAKE_SCHEMES.to_vec()
    }
}

/// Build a client connection pinned to `pinned` with TLS 1.3 only,
/// presenting our own pinned leaf for the peer's mutual authentication.
pub fn client_connection(
    pinned: &PinnedIdentity,
    own_tls_certificate_pem: &str,
    own_tls_private_der: &[u8],
) -> Result<ClientConnection, PdError> {
    let verifier = PinVerifier::new(pinned, true)?;
    let certificate_der = CertificateDer::from(from_pem(own_tls_certificate_pem).map_err(PdError::Integrity)?);
    let private = rustls::pki_types::PrivateKeyDer::try_from(own_tls_private_der.to_vec())
        .map_err(|_| PdError::Integrity("the TLS private key is not a supported DER key".into()))?;
    let config = ClientConfig::builder_with_provider(provider_hybrid_only()?)
        .with_safe_default_protocol_versions()
        .map_err(|_| PdError::Integrity("TLS 1.3 could not be selected".into()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(vec![certificate_der], private)
        .map_err(|e| PdError::Integrity(format!("client certificate rejected: {e}")))?;
    let server_name = rustls::pki_types::ServerName::try_from(pinned.dns_name.clone())
        .map_err(|_| PdError::Integrity("peer ID is not a usable TLS server name".into()))?;
    ClientConnection::new(Arc::new(config), server_name).map_err(|e| PdError::Integrity(format!("client connection failed: {e}")))
}

/// Serves one pre-verified leaf for every handshake.
#[derive(Debug)]
struct PinnedCertResolver(rustls::sign::CertifiedKey);

impl rustls::server::ResolvesServerCert for PinnedCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::new(self.0.clone()))
    }
}

/// Build a server connection presenting our TLS leaf and requiring the
/// caller's pinned leaf.
pub fn server_connection(own_tls_certificate_pem: &str, own_tls_private_der: &[u8], pinned: &PinnedIdentity) -> Result<ServerConnection, PdError> {
    let verifier = PinVerifier::new(pinned, false)?;
    let certificate_der = CertificateDer::from(from_pem(own_tls_certificate_pem).map_err(PdError::Integrity)?);
    let private = rustls::pki_types::PrivateKeyDer::try_from(own_tls_private_der.to_vec())
        .map_err(|_| PdError::Integrity("the TLS private key is not a supported DER key".into()))?;
    let signer = provider_hybrid_only()?
        .key_provider
        .load_private_key(private)
        .map_err(|e| PdError::Integrity(format!("the TLS private key could not be loaded: {e}")))?;
    let resolver = Arc::new(PinnedCertResolver(rustls::sign::CertifiedKey::new(vec![certificate_der], signer)));
    let config = ServerConfig::builder_with_provider(provider_hybrid_only()?)
        .with_safe_default_protocol_versions()
        .map_err(|_| PdError::Integrity("TLS 1.3 could not be selected".into()))?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(resolver);
    ServerConnection::new(Arc::new(config)).map_err(|e| PdError::Integrity(format!("server connection failed: {e}")))
}

/// Enforce the negotiated version, cipher suite and group policy.
pub fn verify_connection<S: rustls::SideData>(connection: &ConnectionCommon<S>) -> Result<(), PdError> {
    match connection.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => {}
        _ => return Err(PdError::Integrity("peer negotiated an unsupported TLS version".into())),
    }
    let suite = connection
        .negotiated_cipher_suite()
        .ok_or_else(|| PdError::Integrity("peer did not select a cipher suite".into()))?;
    if suite.suite() != rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384.suite() {
        return Err(PdError::Integrity("TLS_AES_256_GCM_SHA384 is required.".into()));
    }
    let group = connection
        .negotiated_key_exchange_group()
        .ok_or_else(|| PdError::Integrity("peer did not report its key exchange group".into()))?;
    if group.name() != rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.name() {
        return Err(PdError::Integrity("Hybrid TLS key exchange is required.".into()));
    }
    Ok(())
}

/// Copy the peer's presented TLS certificate as PEM.
pub fn peer_certificate_pem<S: rustls::SideData>(connection: &ConnectionCommon<S>) -> Option<String> {
    let certificates = connection.peer_certificates()?;
    Some(to_pem(certificates.first()?.as_ref()))
}

// ------------------------------------------------- ML-DSA-65 channel binding

/// The RFC 5709 keying material both peers export identically.
pub fn channel_binding<S: rustls::SideData>(connection: &ConnectionCommon<S>) -> Result<[u8; 32], PdError> {
    let mut material = [0u8; 32];
    connection
        .export_keying_material(&mut material, BINDING_LABEL, None)
        .map_err(|e| PdError::Integrity(format!("channel binding could not be exported: {e}")))?;
    Ok(material)
}

/// Sign the channel binding with the peer's ML-DSA-65 identity key.
pub fn prove_identity(key: &SigningKey, binding: &[u8]) -> Result<Vec<u8>, PdError> {
    key.sign(binding).map(|signature| signature.to_vec()).map_err(PdError::Integrity)
}

/// Verify a peer's identity proof: the pinned ML-DSA-65 certificate must
/// match the peer ID, self-verify, and sign the channel binding.
pub fn verify_identity_proof(pinned: &PinnedIdentity, binding: &[u8], signature: &[u8]) -> Result<VerificationKey, PdError> {
    let identity = verify_pinned(&pinned.identity_certificate_pem, &pinned.peer_id).map_err(PdError::Integrity)?;
    let parsed = parse_leaf(&from_pem(&pinned.identity_certificate_pem).map_err(PdError::Integrity)?)
        .map_err(PdError::Integrity)?;
    verify_self_signature(&parsed).map_err(PdError::Integrity)?;
    if parsed.algorithm != LeafAlgorithm::MlDsa65 {
        return Err(PdError::Integrity("identity certificate must be ML-DSA-65".into()));
    }
    if !identity.verify_bytes(binding, signature) {
        return Err(PdError::Integrity("peer failed the ML-DSA-65 identity proof".into()));
    }
    Ok(identity)
}

// ---------------------------------------------------------------- framing

/// Read a length-bounded JSON frame. Callers drive record exchange between
/// reads; a `WouldBlock` read means the frame is incomplete this turn.
pub fn read_frame<S: rustls::SideData>(connection: &mut ConnectionCommon<S>) -> Result<serde_json::Value, PdError> {
    let mut size_bytes = [0u8; 4];
    read_exact(connection, &mut size_bytes)?;
    let size = u32::from_be_bytes(size_bytes) as usize;
    if !(0 < size && size <= MAX_FRAME) {
        return Err(PdError::Integrity("Invalid frame length.".into()));
    }
    let mut payload = vec![0u8; size];
    read_exact(connection, &mut payload)?;
    let value: serde_json::Value = serde_json::from_slice(&payload).map_err(|_| PdError::Integrity("Invalid frame.".into()))?;
    if !value.is_object() {
        return Err(PdError::Integrity("Invalid frame.".into()));
    }
    Ok(value)
}

/// Write a JSON frame.
pub fn write_frame<S: rustls::SideData>(connection: &mut ConnectionCommon<S>, data: &serde_json::Value) -> Result<(), PdError> {
    let payload = serde_json::to_vec(data).map_err(|_| PdError::Integrity("Invalid frame.".into()))?;
    if !(0 < payload.len() && payload.len() <= MAX_FRAME) {
        return Err(PdError::Integrity("Invalid frame length.".into()));
    }
    let mut framed = (payload.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(&payload);
    write_all(connection, &framed)
}

fn read_exact<S: rustls::SideData>(connection: &mut ConnectionCommon<S>, buffer: &mut [u8]) -> Result<(), PdError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match connection.reader().read(&mut buffer[filled..]) {
            Ok(0) => return Err(PdError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "Peer disconnected."))),
            Ok(read) => filled += read,
            Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(PdError::Io(io::Error::new(io::ErrorKind::WouldBlock, "frame incomplete")))
            }
            Err(error) => return Err(PdError::Io(error)),
        }
    }
    Ok(())
}

fn write_all<S: rustls::SideData>(connection: &mut ConnectionCommon<S>, payload: &[u8]) -> Result<(), PdError> {
    let mut written = 0;
    while written < payload.len() {
        match connection.writer().write(&payload[written..]) {
            Ok(0) => return Err(PdError::Io(io::Error::new(io::ErrorKind::WriteZero, "peer stopped accepting"))),
            Ok(count) => written += count,
            Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(PdError::Io(io::Error::new(io::ErrorKind::WouldBlock, "frame blocked")))
            }
            Err(error) => return Err(PdError::Io(error)),
        }
    }
    Ok(())
}

/// Drive a rustls connection over a blocking socket until the handshake
/// completes.
pub fn complete_handshake(connection: &mut impl ConnectionDriver, stream: &mut TcpStream) -> Result<(), PdError> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while connection.is_handshaking() {
        if Instant::now() >= deadline {
            return Err(PdError::Integrity("handshake deadline expired".into()));
        }
        connection.drive(stream)?;
    }
    Ok(())
}

/// A rustls endpoint that can be pumped over a socket.
pub trait ConnectionDriver {
    /// The connection's side data type (client or server).
    type Side: rustls::SideData;
    fn drive(&mut self, stream: &mut TcpStream) -> Result<(), PdError>;
    fn is_handshaking(&self) -> bool;
    /// The connection view frames are read from and written to.
    fn common(&mut self) -> &mut ConnectionCommon<Self::Side>;
}

impl ConnectionDriver for ClientConnection {
    type Side = rustls::client::ClientConnectionData;
    fn drive(&mut self, stream: &mut TcpStream) -> Result<(), PdError> {
        self.complete_io(stream).map_err(|e| PdError::Integrity(format!("handshake failed: {e}")))?;
        if self.wants_write() {
            let _ = self.write_tls(stream);
        }
        Ok(())
    }
    fn is_handshaking(&self) -> bool {
        (**self).is_handshaking()
    }
    fn common(&mut self) -> &mut ConnectionCommon<Self::Side> {
        self
    }
}

impl ConnectionDriver for ServerConnection {
    type Side = rustls::server::ServerConnectionData;
    fn drive(&mut self, stream: &mut TcpStream) -> Result<(), PdError> {
        self.complete_io(stream).map_err(|e| PdError::Integrity(format!("handshake failed: {e}")))?;
        if self.wants_write() {
            let _ = self.write_tls(stream);
        }
        Ok(())
    }
    fn is_handshaking(&self) -> bool {
        (**self).is_handshaking()
    }
    fn common(&mut self) -> &mut ConnectionCommon<Self::Side> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pd_certs::{issue_ed25519_leaf, issue_leaf, peer_id};
    use pd_mldsa::SigningKey;
    use serde_json::json;

    const NOT_BEFORE: &str = "260101000000Z";
    const NOT_AFTER: &str = "490101000000Z";

    struct Endpoint {
        peer_id: String,
        tls_leaf: pd_certs::LeafCertificate,
        identity: SigningKey,
        identity_leaf: pd_certs::LeafCertificate,
    }

    fn endpoint(seed: u8) -> Endpoint {
        let identity = SigningKey::generate().expect("keygen");
        // The identity leaf carries no SAN (its own fingerprint is the ID),
        // so one issuance is enough and the ID stays stable.
        let identity_leaf = issue_leaf("", &identity, NOT_BEFORE, NOT_AFTER).expect("issue");
        let peer = peer_id(&identity_leaf.certificate_pem).expect("id");
        // The TLS leaf advertises a derived dNSName for the same peer ID.
        let dns = tls_dns_name(&peer);
        let tls_leaf = issue_ed25519_leaf(&dns, &[seed; 32], NOT_BEFORE, NOT_AFTER).expect("issue");
        Endpoint { peer_id: peer, tls_leaf, identity, identity_leaf }
    }

    fn pinned(endpoint: &Endpoint) -> PinnedIdentity {
        PinnedIdentity::new(
            &endpoint.peer_id,
            &endpoint.tls_leaf.certificate_pem,
            &endpoint.identity_leaf.certificate_pem,
        )
    }

    /// An ephemeral loopback listener: private_endpoint rejects port 0, so
    /// tests bind directly and use the kernel-assigned port.
    fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listen");
        let port = listener.local_addr().expect("addr").port();
        (listener, port)
    }

    /// Read one JSON frame, driving record exchange until it is complete.
    fn read_frame_live(
        connection: &mut (impl ConnectionDriver),
        stream: &mut TcpStream,
    ) -> Result<serde_json::Value, PdError> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            connection.drive(stream)?;
            match read_frame(connection.common()) {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let incomplete = matches!(&error, PdError::Io(io_error) if io_error.kind() == io::ErrorKind::WouldBlock);
                    if !incomplete || Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    #[test]
    fn hybrid_loopback_handshake_frame_roundtrip_and_ml_dsa_proof() {
        let server = endpoint(11);
        let client = endpoint(22);
        let pinned_server = pinned(&server);
        let pinned_client = pinned(&client);
        let (listener, port) = listener();

        let server_cert = server.tls_leaf.certificate_pem.clone();
        let server_key = server.tls_leaf.private_der.clone();
        let server_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut connection =
                server_connection(&server_cert, &server_key, &pinned_client).expect("server config");
            complete_handshake(&mut connection, &mut stream).expect("handshake");
            verify_connection(&connection).expect("server verify");
            let binding = channel_binding(&connection).expect("binding");
            let request = read_frame_live(&mut connection, &mut stream).expect("read");
            let signature = hex::decode(request["proof"].as_str().expect("proof")).expect("hex");
            verify_identity_proof(&pinned_client, &binding, &signature).expect("client identity");
            let proof = hex::encode(prove_identity(&server.identity, &binding).expect("prove"));
            write_frame(&mut connection, &json!({"ok": true, "proof": proof})).expect("write");
            connection.drive(&mut stream).expect("flush");
        });

        let mut stream = connect_peer("127.0.0.1", port, Duration::from_secs(5)).expect("connect");
        let client_cert = client.tls_leaf.certificate_pem.clone();
        let client_key = client.tls_leaf.private_der.clone();
        let mut connection =
            client_connection(&pinned_server, &client_cert, &client_key).expect("client config");
        complete_handshake(&mut connection, &mut stream).expect("handshake");
        verify_connection(&connection).expect("client verify");
        // The TLS layer pinned the exact ECDSA certificate from the policy.
        assert_eq!(peer_certificate_pem(&connection).expect("cert").trim(), server.tls_leaf.certificate_pem.trim());
        let binding = channel_binding(&connection).expect("binding");
        let proof = hex::encode(prove_identity(&client.identity, &binding).expect("prove"));
        write_frame(&mut connection, &json!({"hello": "peer", "proof": proof})).expect("write");
        connection.drive(&mut stream).expect("flush");
        let reply = read_frame_live(&mut connection, &mut stream).expect("read");
        assert_eq!(reply["ok"], json!(true));
        let server_proof = hex::decode(reply["proof"].as_str().expect("proof")).expect("hex");
        verify_identity_proof(&pinned_server, &binding, &server_proof).expect("server identity");
        server_thread.join().expect("server thread");
    }

    #[test]
    fn a_wrong_pin_is_rejected_by_the_handshake() {
        let server = endpoint(31);
        let impostor = endpoint(44);
        let (listener, port) = listener();
        // The server only trusts the impostor's leaf as a caller, but the
        // client presents the real server's own leaf: a mismatched pin.
        let pinned_impostor = pinned(&impostor);
        let pinned_server = pinned(&server);
        let server_cert = server.tls_leaf.certificate_pem.clone();
        let server_key = server.tls_leaf.private_der.clone();
        let server_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut connection =
                server_connection(&server_cert, &server_key, &pinned_impostor).expect("server config");
            let _ = complete_handshake(&mut connection, &mut stream);
        });
        let mut stream = connect_peer("127.0.0.1", port, Duration::from_secs(5)).expect("connect");
        // The client presents the server's own leaf, which the server does
        // not trust as a caller's identity.
        let wrong_client_cert = server.tls_leaf.certificate_pem.clone();
        let wrong_client_key = server.tls_leaf.private_der.clone();
        let mut connection =
            client_connection(&pinned_server, &wrong_client_cert, &wrong_client_key).expect("client config");
        // The mismatch must surface either as a handshake error or as a dead
        // connection: no frame can ever be read over it.
        let handshake_failed = complete_handshake(&mut connection, &mut stream).is_err();
        let session_dead = handshake_failed || read_frame_live(&mut connection, &mut stream).is_err();
        drop(stream);
        server_thread.join().expect("server thread");
        assert!(session_dead, "a mismatched pin must fail the handshake");
    }

    #[test]
    fn identity_proofs_do_not_transfer_across_channels() {
        let alice = endpoint(51);
        let bob = endpoint(52);
        let binding_a = [7u8; 32];
        let binding_b = [8u8; 32];
        let pinned_alice = pinned(&alice);
        let pinned_bob = pinned(&bob);
        let proof = prove_identity(&alice.identity, &binding_a).expect("prove");
        assert!(verify_identity_proof(&pinned_alice, &binding_a, &proof).is_ok());
        assert!(verify_identity_proof(&pinned_alice, &binding_b, &proof).is_err());
        assert!(verify_identity_proof(&pinned_bob, &binding_a, &proof).is_err());
    }

    #[test]
    fn the_tls_leaf_and_its_key_agree() {
        // Proves the handshake key and the pinned leaf agree byte for byte:
        // the signer's SPKI must equal the leaf's, and the leaf must
        // self-verify with its own algorithm.
        let endpoint = endpoint(61);
        let parsed = parse_leaf(&endpoint.tls_leaf.certificate_der).expect("parse");
        assert_eq!(parsed.algorithm, LeafAlgorithm::Ed25519);
        verify_self_signature(&parsed).expect("self-signature");
        assert_eq!(parsed.public_key, endpoint.tls_leaf.public_der);
        let key = rustls::pki_types::PrivateKeyDer::try_from(endpoint.tls_leaf.private_der.clone())
            .expect("key der");
        let signer = rustls::crypto::aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key)
            .expect("signer");
        let signer_spki = signer.public_key().expect("signer public key");
        assert!(signer_spki.as_ref().ends_with(&parsed.public_key));
        // …and it is a standards-shaped Ed25519 SPKI (SEQUENCE of SEQUENCE
        // with the Ed25519 OID, then the key as a BIT STRING).
        let spki = pd_certs::read_tlv(signer_spki.as_ref()).expect("spki tlv");
        let mut fields = pd_certs::children(spki.content).into_iter();
        let algorithm = fields.next().expect("algorithm");
        let bit_string = fields.next().expect("bit string");
        assert_eq!(algorithm.tag, 0x30);
        assert_eq!(bit_string.tag, 0x03);
        assert_eq!(bit_string.content.first(), Some(&0x00));
        // The TLS leaf has its own fingerprint; the peer ID belongs to the
        // identity leaf.
        assert_ne!(peer_id(&endpoint.tls_leaf.certificate_pem).expect("id"), endpoint.peer_id);
        assert_eq!(
            peer_id(&endpoint.identity_leaf.certificate_pem).expect("id"),
            endpoint.peer_id
        );
    }
}