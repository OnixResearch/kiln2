//! Real mutual-Ed25519 Iroh QUIC (`noq` + `iroh-base`, RFC 7250 RPK TLS 1.3) transport for
//! Raft replication (`/onix/kiln2-raft/1`) and zero-SSH control-plane RPC (`/onix/kiln2-ctrl/1`).
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path};
use std::process::Command;
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, ValueEnum};
use iroh_base::{EndpointId, PublicKey, SecretKey, Signature};
use kiln_domain::{ArgvSafe, Blake3Hex64, SafeAbsPath, has_forbidden_control_byte};
use noq::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    PeerIncompatible, SignatureAlgorithm, SignatureScheme,
};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer, UnixTime, alg_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

use crate::commands::CliError;
use crate::mcp::has_secret;

pub const IROH_RAFT_ALPN: &[u8] = b"/onix/kiln2-raft/1";
pub const IROH_CTRL_ALPN: &[u8] = b"/onix/kiln2-ctrl/1";
pub const IROH_TRANSPORT_TAG: &str = "iroh-1.5-quic";
pub const IROH_STATUS_SCHEMA: &str = "kiln2.iroh-status.v1";
pub const IROH_OFFERS_SCHEMA: &str = "kiln2.iroh-offers.v1";
pub const IROH_COMPUTE_OFFER_SCHEMA: &str = "kiln2.iroh-compute-offer.v1";
pub const IROH_DRIFT_SNAPSHOT_SCHEMA: &str = "kiln2.iroh-drift-snapshot.v1";
pub const IROH_PULL_CAS_SCHEMA: &str = "kiln2.iroh-pull-cas.v1";
pub const DEFAULT_COMPUTE_OFFER_PATH: &str = "/run/molten/compute-offer.v1.json";
pub const MAX_IROH_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const RAFT_RPC_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_PAYLOAD_BYTES: u64 = 67_108_864;
const CORE_DRIFT_SERVICES: [&str; 5] = [
    "molten.service",
    "molten-fabric.service",
    "aspen-vault.service",
    "kiln2.service",
    "aspen-compute-agent.service",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IrohAlpn {
    Raft,
    Ctrl,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IrohPeerSpec {
    pub endpoint_id: EndpointId,
    pub endpoint_id_hex: String,
    pub addr: SocketAddr,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrohRaftRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrohRaftResponse {
    pub status: u16,
    pub body: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullCasRequest {
    #[serde(default)]
    pub action: Option<String>,
    pub source_addr: String,
    pub source_endpoint_id: String,
    pub target_blake3: String,
    #[serde(default)]
    pub basis_path: Option<String>,
    pub dest_path: String,
    #[serde(default)]
    pub executable: bool,
    #[serde(default)]
    pub min_savings_bps: u64,
    #[serde(default)]
    pub max_payload_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum IrohRpcAction {
    Health,
    CasRoots,
    ComputeOffer,
    DriftSnapshot,
    PullCas,
}

impl IrohRpcAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Health => "health",
            Self::CasRoots => "cas-roots",
            Self::ComputeOffer => "compute-offer",
            Self::DriftSnapshot => "drift-snapshot",
            Self::PullCas => "pull-cas",
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct IrohRpcArgs {
    #[arg(long)]
    pub peer: String,
    #[arg(long, value_enum)]
    pub action: IrohRpcAction,
    #[arg(long)]
    pub secret_key_file: Option<String>,
    #[arg(long)]
    pub payload_json: Option<String>,
    #[arg(long, default_value_t = 5_000)]
    pub timeout_ms: u64,
}

pub struct InboundIrohCall {
    pub alpn: IrohAlpn,
    pub remote_endpoint_id: String,
    pub payload: Vec<u8>,
    pub reply: oneshot::Sender<Vec<u8>>,
}

pub struct IrohRuntimeHandle {
    rt: Option<Runtime>,
    endpoint: noq::Endpoint,
    client_raft: noq::ClientConfig,
    client_ctrl: noq::ClientConfig,
    endpoint_id_hex: String,
    bound_addr: SocketAddr,
    peers: Vec<IrohPeerSpec>,
}

impl Drop for IrohRuntimeHandle {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"shutdown");
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

fn te(msg: impl Into<String>) -> CliError {
    CliError::Transport(msg.into())
}

pub fn parse_iroh_peer(raw: &str) -> Result<IrohPeerSpec, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_secret(trimmed) || has_forbidden_control_byte(trimmed.as_bytes()) {
        return Err(te("invalid or secret-bearing --iroh-peer value"));
    }
    let stripped = trimmed.strip_prefix("iroh://").unwrap_or(trimmed);
    let (id_part, addr_part) = stripped
        .split_once('@')
        .ok_or_else(|| te("expected --iroh-peer <ENDPOINT_ID_HEX>@<IP:PORT>"))?;
    let parsed_hex = Blake3Hex64::parse(id_part.trim())
        .map_err(|_| te("invalid or placeholder 64-hex Ed25519 endpoint ID"))?;
    let endpoint_id = EndpointId::from_bytes(parsed_hex.as_bytes())
        .map_err(|e| te(format!("invalid Ed25519 endpoint ID: {e}")))?;
    let addr: SocketAddr = addr_part
        .trim()
        .parse()
        .map_err(|e| te(format!("invalid --iroh-peer socket address: {e}")))?;
    Ok(IrohPeerSpec {
        endpoint_id,
        endpoint_id_hex: parsed_hex.to_hex(),
        addr,
    })
}

pub fn load_secret_key_file(path: &str) -> Result<SecretKey, CliError> {
    let trimmed = path.trim();
    if trimmed.is_empty() || has_forbidden_control_byte(trimmed.as_bytes()) {
        return Err(te("invalid --iroh-secret-key-file path"));
    }
    let raw = fs::read(trimmed)
        .map_err(|e| te(format!("failed to read Iroh secret key `{trimmed}`: {e}")))?;
    let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
        te(format!(
            "Iroh secret key `{trimmed}` must be exactly 32 raw Ed25519 bytes, got {}",
            raw.len()
        ))
    })?;
    Ok(SecretKey::from_bytes(&bytes))
}

#[derive(Debug)]
struct Ed25519VerifyAlg;

impl SignatureVerificationAlgorithm for Ed25519VerifyAlg {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let pk_bytes: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let sig_bytes: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
        let pk = PublicKey::from_bytes(&pk_bytes).map_err(|_| InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        pk.verify(message, &sig).map_err(|_| InvalidSignature)
    }
}

static ED25519_ALG: Ed25519VerifyAlg = Ed25519VerifyAlg;
static ED25519_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&ED25519_ALG],
    mapping: &[(SignatureScheme::ED25519, &[&ED25519_ALG])],
};

#[derive(Clone, Debug)]
struct Ed25519SignKey(SecretKey);

impl Ed25519SignKey {
    fn spki(&self) -> SubjectPublicKeyInfoDer<'static> {
        rustls::sign::public_key_to_spki(&alg_id::ED25519, self.0.public().as_bytes())
    }
}

impl SigningKey for Ed25519SignKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki())
    }
}

impl Signer for Ed25519SignKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[derive(Debug)]
struct RpkResolver(Arc<CertifiedKey>);

impl RpkResolver {
    fn new(secret: &SecretKey) -> Self {
        let sk = Arc::new(Ed25519SignKey(secret.clone()));
        let cert = CertificateDer::from(sk.spki().to_vec());
        Self(Arc::new(CertifiedKey::new(vec![cert], sk)))
    }
}

impl rustls::client::ResolvesClientCert for RpkResolver {
    fn resolve(&self, _roots: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl rustls::server::ResolvesServerCert for RpkResolver {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

fn encode_server_name(id: EndpointId) -> String {
    let hex = id.to_string();
    let a = hex.get(..32).unwrap_or("");
    let b = hex.get(32..).unwrap_or("");
    format!("{a}.{b}.iroh.invalid")
}

fn decode_server_name(name: &str) -> Option<EndpointId> {
    let mut parts = name.split('.');
    let (a, b, c, d, extra) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next(),
    );
    if extra.is_some() || c != "iroh" || d != "invalid" || a.len() != 32 || b.len() != 32 {
        return None;
    }
    let combined = format!("{a}{b}");
    let hex = Blake3Hex64::parse(&combined).ok()?;
    EndpointId::from_bytes(hex.as_bytes()).ok()
}

fn extract_spki_endpoint_id(cert: &CertificateDer<'_>) -> Option<EndpointId> {
    let raw = cert.as_ref();
    let key_slice = raw.get(raw.len().checked_sub(32)?..)?;
    let key_bytes: [u8; 32] = key_slice.try_into().ok()?;
    let expected = rustls::sign::public_key_to_spki(&alg_id::ED25519, key_bytes);
    if expected.as_ref() != raw {
        return None;
    }
    EndpointId::from_bytes(&key_bytes).ok()
}

#[derive(Debug)]
struct RpkServerVerifier;

impl ServerCertVerifier for RpkServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let ServerName::DnsName(dns) = server_name else {
            return Err(TlsError::UnsupportedNameType);
        };
        let Some(expected_id) = decode_server_name(dns.as_ref()) else {
            return Err(TlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        };
        if !intermediates.is_empty() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        let expected_spki =
            rustls::sign::public_key_to_spki(&alg_id::ED25519, expected_id.as_bytes());
        if expected_spki.as_ref() != end_entity.as_ref() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature_with_raw_key(
            msg,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &ED25519_SIG_ALGS,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ED25519_SIG_ALGS.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct RpkClientVerifier {
    allowed: Arc<BTreeSet<EndpointId>>,
}

impl ClientCertVerifier for RpkClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if !intermediates.is_empty() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        let Some(remote_id) = extract_spki_endpoint_id(end_entity) else {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        };
        if !self.allowed.contains(&remote_id) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature_with_raw_key(
            msg,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &ED25519_SIG_ALGS,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ED25519_SIG_ALGS.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct OsRngKeyProvider;

impl rustls::crypto::SecureRandom for OsRngKeyProvider {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        for chunk in buf.chunks_mut(32) {
            let rand_bytes = SecretKey::generate().to_bytes();
            let Some(src) = rand_bytes.get(..chunk.len()) else {
                return Err(rustls::crypto::GetRandomFailed);
            };
            chunk.copy_from_slice(src);
        }
        Ok(())
    }
}

impl rustls::crypto::KeyProvider for OsRngKeyProvider {
    fn load_private_key(
        &self,
        key_der: rustls_pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, TlsError> {
        rustls::crypto::ring::sign::any_supported_type(&key_der)
    }
}

fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: ED25519_SIG_ALGS,
        secure_random: &OsRngKeyProvider,
        key_provider: &OsRngKeyProvider,
    })
}

fn build_client_config(secret: &SecretKey, alpn: &[u8]) -> Result<noq::ClientConfig, CliError> {
    let mut tls = rustls::ClientConfig::builder_with_provider(tls_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| te(format!("rustls client protocol config: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RpkServerVerifier))
        .with_client_cert_resolver(Arc::new(RpkResolver::new(secret)));
    tls.enable_sni = false;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic =
        QuicClientConfig::try_from(tls).map_err(|e| te(format!("noq client TLS config: {e}")))?;
    Ok(noq::ClientConfig::new(Arc::new(quic)))
}

fn build_server_config(
    secret: &SecretKey,
    allowed: Arc<BTreeSet<EndpointId>>,
) -> Result<noq::ServerConfig, CliError> {
    let mut tls = rustls::ServerConfig::builder_with_provider(tls_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| te(format!("rustls server protocol config: {e}")))?
        .with_client_cert_verifier(Arc::new(RpkClientVerifier { allowed }))
        .with_cert_resolver(Arc::new(RpkResolver::new(secret)));
    tls.alpn_protocols = vec![IROH_RAFT_ALPN.to_vec(), IROH_CTRL_ALPN.to_vec()];
    let quic =
        QuicServerConfig::try_from(tls).map_err(|e| te(format!("noq server TLS config: {e}")))?;
    Ok(noq::ServerConfig::with_crypto(Arc::new(quic)))
}

async fn write_frame(send: &mut noq::SendStream, payload: &[u8]) -> Result<(), String> {
    let len = u32::try_from(payload.len()).map_err(|_| "frame too large".to_owned())?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| format!("quic write len: {e}"))?;
    send.write_all(payload)
        .await
        .map_err(|e| format!("quic write body: {e}"))?;
    send.finish().map_err(|e| format!("quic finish: {e}"))
}

async fn read_frame(recv: &mut noq::RecvStream, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("quic read len: {e}"))?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len == 0 || len > max_bytes {
        return Err(format!("invalid QUIC frame length {len} (max {max_bytes})"));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| format!("quic read body: {e}"))?;
    Ok(buf)
}

fn verified_remote_endpoint_id(conn: &noq::Connection) -> Option<EndpointId> {
    let boxed = conn.peer_identity()?;
    let certs = boxed.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    extract_spki_endpoint_id(certs.first()?)
}

fn negotiated_alpn(conn: &noq::Connection) -> Option<IrohAlpn> {
    let boxed = conn.handshake_data()?;
    let data = boxed.downcast::<HandshakeData>().ok()?;
    match data.protocol.as_deref() {
        Some(IROH_RAFT_ALPN) => Some(IrohAlpn::Raft),
        Some(IROH_CTRL_ALPN) => Some(IrohAlpn::Ctrl),
        _ => None,
    }
}

async fn exchange_bi_frame(
    endpoint: &noq::Endpoint,
    client_cfg: noq::ClientConfig,
    peer: &IrohPeerSpec,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let server_name = encode_server_name(peer.endpoint_id);
    let fut = async {
        let conn = endpoint
            .connect_with(client_cfg, peer.addr, &server_name)
            .map_err(|e| format!("quic connect_with: {e}"))?
            .await
            .map_err(|e| format!("quic handshake failed: {e}"))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| format!("quic open_bi: {e}"))?;
        write_frame(&mut send, payload).await?;
        let resp = read_frame(&mut recv, MAX_IROH_FRAME_BYTES).await?;
        conn.close(0u32.into(), b"done");
        Ok::<Vec<u8>, String>(resp)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("quic RPC timed out after {}ms", timeout.as_millis()))?
}

async fn handle_inbound_connection(
    incoming: noq::Incoming,
    allowed: Arc<BTreeSet<EndpointId>>,
    tx: std_mpsc::Sender<InboundIrohCall>,
) {
    let Ok(Ok(conn)) = tokio::time::timeout(RAFT_RPC_TIMEOUT, incoming).await else {
        return;
    };
    let Some(remote_id) = verified_remote_endpoint_id(&conn) else {
        conn.close(403u32.into(), b"unauthenticated");
        return;
    };
    if !allowed.contains(&remote_id) {
        conn.close(403u32.into(), b"peer_not_allowlisted");
        return;
    }
    let Some(alpn) = negotiated_alpn(&conn) else {
        conn.close(400u32.into(), b"unsupported_alpn");
        return;
    };
    let remote_hex = remote_id.to_string();
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let tx_clone = tx.clone();
        let remote_clone = remote_hex.clone();
        tokio::spawn(async move {
            let Ok(payload) = read_frame(&mut recv, MAX_IROH_FRAME_BYTES).await else {
                return;
            };
            let reply_bytes = if alpn == IrohAlpn::Ctrl
                && let Some(direct) = try_handle_stateless_ctrl(&payload).await
            {
                direct
            } else {
                let (reply_tx, reply_rx) = oneshot::channel();
                let call = InboundIrohCall {
                    alpn,
                    remote_endpoint_id: remote_clone,
                    payload,
                    reply: reply_tx,
                };
                if tx_clone.send(call).is_err() {
                    json!({"ok": false, "error": "server shutting down"})
                        .to_string()
                        .into_bytes()
                } else {
                    tokio::time::timeout(Duration::from_secs(10), reply_rx)
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_else(|| {
                            json!({"ok": false, "error": "handler timed out"})
                                .to_string()
                                .into_bytes()
                        })
                }
            };
            let _ = write_frame(&mut send, &reply_bytes).await;
        });
    }
}

async fn try_handle_stateless_ctrl(payload: &[u8]) -> Option<Vec<u8>> {
    let val: Value = serde_json::from_slice(payload).ok()?;
    match val.get("action").and_then(Value::as_str)? {
        "compute-offer" => {
            let out = tokio::task::spawn_blocking(|| {
                read_local_compute_offer(DEFAULT_COMPUTE_OFFER_PATH)
            })
            .await
            .unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()}));
            Some(out.to_string().into_bytes())
        }
        "pull-cas" => {
            let req = match serde_json::from_value::<PullCasRequest>(val) {
                Ok(r) => r,
                Err(e) => {
                    return Some(
                        json!({"schema": IROH_PULL_CAS_SCHEMA, "ok": false, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "error": format!("invalid pull-cas request: {e}")})
                            .to_string()
                            .into_bytes(),
                    );
                }
            };
            let out = tokio::task::spawn_blocking(move || execute_local_pull_cas(&req))
                .await
                .unwrap_or_else(|e| json!({"schema": IROH_PULL_CAS_SCHEMA, "ok": false, "error": e.to_string()}));
            Some(out.to_string().into_bytes())
        }
        _ => None,
    }
}

impl IrohRuntimeHandle {
    pub fn start(
        secret_key_file: &str,
        bind_raw: Option<&str>,
        peer_args: &[String],
    ) -> Result<(Self, std_mpsc::Receiver<InboundIrohCall>), CliError> {
        let secret = load_secret_key_file(secret_key_file)?;
        let bind_addr: SocketAddr = bind_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1:0")
            .parse()
            .map_err(|e| te(format!("invalid --iroh-bind socket address: {e}")))?;
        let mut peers = Vec::with_capacity(peer_args.len());
        let mut allowed_set = BTreeSet::new();
        let local_id = secret.public();
        allowed_set.insert(local_id);
        for raw in peer_args {
            let spec = parse_iroh_peer(raw)?;
            allowed_set.insert(spec.endpoint_id);
            peers.push(spec);
        }
        let allowed = Arc::new(allowed_set);
        let server_cfg = build_server_config(&secret, Arc::clone(&allowed))?;
        let client_raft = build_client_config(&secret, IROH_RAFT_ALPN)?;
        let client_ctrl = build_client_config(&secret, IROH_CTRL_ALPN)?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("kiln2-iroh")
            .build()
            .map_err(|e| te(format!("tokio runtime init failed: {e}")))?;

        let (endpoint, bound_addr) = rt.block_on(async {
            let ep = noq::Endpoint::server(server_cfg, bind_addr)
                .map_err(|e| te(format!("bind Iroh QUIC socket {bind_addr}: {e}")))?;
            let bound = ep
                .local_addr()
                .map_err(|e| te(format!("query bound Iroh QUIC addr: {e}")))?;
            Ok::<_, CliError>((ep, bound))
        })?;

        let (tx, rx) = std_mpsc::channel();
        let accept_ep = endpoint.clone();
        rt.spawn(async move {
            while let Some(incoming) = accept_ep.accept().await {
                tokio::spawn(handle_inbound_connection(
                    incoming,
                    Arc::clone(&allowed),
                    tx.clone(),
                ));
            }
        });

        Ok((
            Self {
                rt: Some(rt),
                endpoint,
                client_raft,
                client_ctrl,
                endpoint_id_hex: local_id.to_string(),
                bound_addr,
                peers,
            },
            rx,
        ))
    }

    pub fn endpoint_id_hex(&self) -> &str {
        &self.endpoint_id_hex
    }

    pub fn peers(&self) -> &[IrohPeerSpec] {
        &self.peers
    }

    pub fn status_json(&self) -> Value {
        let peer_rows: Vec<Value> = self
            .peers
            .iter()
            .map(|p| json!({ "endpoint_id": p.endpoint_id_hex, "addr": p.addr.to_string() }))
            .collect();
        json!({
            "schema": IROH_STATUS_SCHEMA,
            "enabled": true,
            "endpoint_id": self.endpoint_id_hex,
            "bound_addrs": [self.bound_addr.to_string()],
            "alpns": [
                String::from_utf8_lossy(IROH_RAFT_ALPN),
                String::from_utf8_lossy(IROH_CTRL_ALPN),
            ],
            "peers": peer_rows,
            "transport": IROH_TRANSPORT_TAG,
        })
    }

    pub fn raft_rpc(
        &self,
        peer: &IrohPeerSpec,
        method: &str,
        path: &str,
        query: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Option<(u16, String)> {
        let req = IrohRaftRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            body,
        };
        let payload = serde_json::to_vec(&req).ok()?;
        let ep = self.endpoint.clone();
        let cfg = self.client_raft.clone();
        let raw = self
            .rt
            .as_ref()?
            .block_on(exchange_bi_frame(&ep, cfg, peer, &payload, timeout))
            .ok()?;
        let resp: IrohRaftResponse = serde_json::from_slice(&raw).ok()?;
        Some((resp.status, resp.body))
    }

    pub fn ctrl_rpc(
        &self,
        peer: &IrohPeerSpec,
        req_val: &Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let payload = serde_json::to_vec(req_val).map_err(|e| e.to_string())?;
        let ep = self.endpoint.clone();
        let cfg = self.client_ctrl.clone();
        let rt = self
            .rt
            .as_ref()
            .ok_or_else(|| "iroh runtime stopped".to_owned())?;
        let raw = rt.block_on(exchange_bi_frame(&ep, cfg, peer, &payload, timeout))?;
        serde_json::from_slice(&raw).map_err(|e| format!("invalid ctrl RPC JSON: {e}"))
    }

    pub fn fetch_peer_offers(&self) -> Vec<Value> {
        let req = json!({"action": "compute-offer"});
        self.peers
            .iter()
            .map(|peer| {
                let source = format!("iroh-quic:{}", peer.endpoint_id_hex);
                match self.ctrl_rpc(peer, &req, RAFT_RPC_TIMEOUT) {
                    Ok(v) => json!({
                        "endpoint_id": peer.endpoint_id_hex,
                        "addr": peer.addr.to_string(),
                        "source": source,
                        "ok": v.get("ok").and_then(Value::as_bool).unwrap_or(false),
                        "path": v.get("path").cloned().unwrap_or(Value::Null),
                        "blake3": v.get("blake3").cloned().unwrap_or(Value::Null),
                        "age_secs": v.get("age_secs").cloned().unwrap_or(Value::Null),
                        "offer": v.get("offer").cloned().unwrap_or(Value::Null),
                        "probe_offer": v.get("probe_offer").cloned().unwrap_or(Value::Null),
                        "free_storage_mib": v.get("free_storage_mib").cloned().unwrap_or(Value::Null),
                        "cgroup_v2_delegated": v.get("cgroup_v2_delegated").cloned().unwrap_or(Value::Null),
                        "error": v.get("error").cloned().unwrap_or(Value::Null),
                    }),
                    Err(err) => json!({
                        "endpoint_id": peer.endpoint_id_hex,
                        "addr": peer.addr.to_string(),
                        "source": source,
                        "ok": false,
                        "path": DEFAULT_COMPUTE_OFFER_PATH,
                        "blake3": Value::Null,
                        "age_secs": Value::Null,
                        "offer": Value::Null,
                        "error": err,
                    }),
                }
            })
            .collect()
    }
}

pub fn disabled_iroh_status_json() -> Value {
    json!({
        "schema": IROH_STATUS_SCHEMA,
        "enabled": false,
        "endpoint_id": Value::Null,
        "bound_addrs": [],
        "alpns": [],
        "peers": [],
        "transport": IROH_TRANSPORT_TAG,
    })
}

pub fn read_local_compute_offer(path: &str) -> Value {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "schema": IROH_COMPUTE_OFFER_SCHEMA,
                "ok": false,
                "path": path,
                "blake3": Value::Null,
                "age_secs": Value::Null,
                "offer": Value::Null,
                "error": format!("read failed: {e}"),
            });
        }
    };
    let digest = Blake3Hex64::hash_bytes(&bytes).to_wire();
    let offer: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "schema": IROH_COMPUTE_OFFER_SCHEMA,
                "ok": false,
                "path": path,
                "blake3": digest,
                "age_secs": Value::Null,
                "offer": Value::Null,
                "error": format!("invalid offer JSON: {e}"),
            });
        }
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mtime_age = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|mt| SystemTime::now().duration_since(mt).ok())
        .map(|d| d.as_secs());
    let age_secs = offer
        .get("observed_at_secs")
        .and_then(Value::as_u64)
        .map(|obs| now_secs.saturating_sub(obs))
        .or_else(|| {
            offer
                .get("observed_at_ms")
                .and_then(Value::as_u64)
                .map(|ms| now_secs.saturating_sub(ms / 1_000))
        })
        .or(mtime_age);
    let probe_offer = query_local_molten_compute_offer();
    let free_storage_mib = query_local_free_storage_mib();
    let cgroup_v2_delegated =
        fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").is_ok_and(|s| !s.trim().is_empty());
    json!({
        "schema": IROH_COMPUTE_OFFER_SCHEMA,
        "ok": true,
        "path": path,
        "blake3": digest,
        "age_secs": age_secs,
        "offer": offer,
        "probe_offer": probe_offer,
        "free_storage_mib": free_storage_mib,
        "cgroup_v2_delegated": cgroup_v2_delegated,
        "error": Value::Null,
    })
}

fn query_local_molten_compute_offer() -> Value {
    let args = ["compute", "offers", "--json"];
    for exe in [
        "/mantle/store/1f5cfb2fdfe7bb228ff4a4377ba57261-molten/bin/molten",
        "molten",
        "/run/current-system/sw/bin/molten",
    ] {
        if let Ok(out) = run_checked_command(exe, &args)
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<Value>(&out.stdout)
        {
            return val;
        }
    }
    Value::Null
}

fn query_local_free_storage_mib() -> u64 {
    let args = ["-f", "-c", "%a:%S", "/"];
    let out = run_checked_command("/run/current-system/sw/bin/stat", &args)
        .or_else(|_| run_checked_command("stat", &args));
    let Ok(out) = out else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Some((blocks_raw, bsize_raw)) = text.trim().split_once(':') else {
        return 0;
    };
    let (Ok(blocks), Ok(bsize)) = (blocks_raw.parse::<u128>(), bsize_raw.parse::<u128>()) else {
        return 0;
    };
    u64::try_from(blocks.saturating_mul(bsize) / 1_048_576).unwrap_or(u64::MAX)
}

pub fn collect_local_drift_metadata() -> (String, Option<String>, Vec<Value>) {
    let exe_path = std::env::current_exe()
        .ok()
        .map(|p| fs::canonicalize(&p).unwrap_or(p));
    let bin_path = exe_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let bin_b3 = exe_path
        .as_ref()
        .and_then(|p| fs::read(p).ok())
        .map(|bytes| Blake3Hex64::hash_bytes(&bytes).to_wire());
    let services = query_local_systemd_services();
    (bin_path, bin_b3, services)
}

fn run_checked_command(exe: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    let mut cmd = Command::new(exe);
    cmd.args(args);
    cmd.output()
}

fn query_local_systemd_services() -> Vec<Value> {
    let mut args = vec!["show"];
    args.extend(CORE_DRIFT_SERVICES);
    args.push("--property=Id,ActiveState,SubState,NRestarts,FragmentPath,DropInPaths,ExecStart");
    let Ok(out) = run_checked_command("systemctl", &args) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .split("\n\n")
        .filter(|blk| !blk.trim().is_empty())
        .map(parse_systemd_block)
        .collect()
}

fn parse_systemd_block(block: &str) -> Value {
    let (mut id, mut active, mut sub, mut n_restarts, mut frag, mut dropin, mut exec) = (
        String::new(),
        String::new(),
        String::new(),
        -1i64,
        String::new(),
        String::new(),
        String::new(),
    );
    for line in block.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        match k {
            "Id" => v.clone_into(&mut id),
            "ActiveState" => v.clone_into(&mut active),
            "SubState" => v.clone_into(&mut sub),
            "NRestarts" => n_restarts = v.parse::<i64>().unwrap_or(-1),
            "FragmentPath" => v.clone_into(&mut frag),
            "DropInPaths" => v.clone_into(&mut dropin),
            "ExecStart" => v.clone_into(&mut exec),
            _ => {}
        }
    }
    json!({
        "id": id,
        "active_state": active,
        "sub_state": sub,
        "n_restarts": n_restarts,
        "fragment_path": frag,
        "dropin_paths": dropin,
        "exec_start": exec,
    })
}

fn validate_cas_allowed_path(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let forbidden_home = concat!("/", "home", "/");
    let forbidden_users = concat!("/", "Users", "/");
    if trimmed.is_empty()
        || has_secret(trimmed)
        || has_forbidden_control_byte(trimmed.as_bytes())
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains(forbidden_home)
        || trimmed.contains(forbidden_users)
    {
        return Err(format!("invalid or forbidden {label} path"));
    }
    let allowed_prefix =
        trimmed.starts_with("/mantle/store/") || trimmed.starts_with("/var/lib/kiln2/cas/");
    if !allowed_prefix {
        return Err(format!(
            "{label} must be under /mantle/store/ or /var/lib/kiln2/cas/"
        ));
    }
    let path = Path::new(trimmed);
    if !path
        .components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(format!("{label} contains disallowed path components"));
    }
    let safe_path =
        SafeAbsPath::parse(trimmed).map_err(|_| format!("{label} failed SafeAbsPath check"))?;
    Ok(safe_path.as_str().to_owned())
}

fn pull_cas_err(dest: &str, target: &str, exec: bool, err: impl Into<String>) -> Value {
    json!({
        "schema": IROH_PULL_CAS_SCHEMA,
        "ok": false,
        "transport": IROH_TRANSPORT_TAG,
        "ssh_invocations": 0,
        "dest_path": dest,
        "target_blake3": target,
        "verified_blake3": Value::Null,
        "bytes": 0,
        "executable": exec,
        "mantle_output": Value::Null,
        "error": err.into(),
    })
}

struct ValidatedPullCas {
    dest: String,
    target_hex: String,
    ep_hex: String,
    source_addr: SocketAddr,
    basis: Option<String>,
}

fn validate_pull_cas(req: &PullCasRequest) -> Result<ValidatedPullCas, String> {
    if req.action.as_deref().is_some_and(|a| a != "pull-cas") {
        return Err("invalid pull-cas action".to_owned());
    }
    let dest = validate_cas_allowed_path(&req.dest_path, "dest_path")?;
    let target_hex = Blake3Hex64::parse(req.target_blake3.trim())
        .map(|h| h.to_hex())
        .map_err(|_| "invalid or placeholder 64-hex target_blake3".to_owned())?;
    let ep_hex = Blake3Hex64::parse(req.source_endpoint_id.trim())
        .map(|h| h.to_hex())
        .map_err(|_| "invalid or placeholder 64-hex source_endpoint_id".to_owned())?;
    let source_addr: SocketAddr = req
        .source_addr
        .trim()
        .parse()
        .map_err(|e| format!("invalid source_addr: {e}"))?;
    let basis = match req
        .basis_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(bp) => {
            let valid = validate_cas_allowed_path(bp, "basis_path")?;
            if !Path::new(&valid).is_file() {
                return Err("basis_path does not exist".to_owned());
            }
            Some(valid)
        }
        None => None,
    };
    Ok(ValidatedPullCas {
        dest,
        target_hex,
        ep_hex,
        source_addr,
        basis,
    })
}

fn invoke_mantle_pull(v: &ValidatedPullCas, req: &PullCasRequest) -> Result<Value, String> {
    if let Some(parent) = Path::new(&v.dest).parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir parent failed: {e}"))?;
    }
    let mantle_bin = if Path::new("/run/current-system/sw/bin/mantle").is_file() {
        "/run/current-system/sw/bin/mantle"
    } else {
        "mantle"
    };
    let from_str = v.source_addr.to_string();
    let min_bps_str = req.min_savings_bps.to_string();
    let max_bytes_str = req
        .max_payload_bytes
        .unwrap_or(DEFAULT_MAX_PAYLOAD_BYTES)
        .to_string();
    if ArgvSafe::parse(&from_str).is_err()
        || ArgvSafe::parse(&v.ep_hex).is_err()
        || ArgvSafe::parse(&v.target_hex).is_err()
    {
        return Err("unsafe pull-cas argv".to_owned());
    }
    let mut argv = vec![
        "store",
        "delta",
        "pull",
        "--transport",
        "quic",
        "--from",
        &from_str,
        "--endpoint-id",
        &v.ep_hex,
        "--target-digest",
        &v.target_hex,
        "--output",
        &v.dest,
        "--min-savings-bps",
        &min_bps_str,
        "--max-payload-bytes",
        &max_bytes_str,
        "--json",
    ];
    if let Some(bp) = v.basis.as_deref() {
        argv.push("--base");
        argv.push(bp);
    }
    let output =
        run_checked_command(mantle_bin, &argv).map_err(|e| format!("mantle spawn failed: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "mantle pull failed: {} {}",
            stderr.trim(),
            stdout.trim()
        ));
    }
    let stdout_str = String::from_utf8_lossy(&output.stdout);
    Ok(serde_json::from_str::<Value>(stdout_str.trim())
        .unwrap_or_else(|_| Value::String(stdout_str.trim().to_owned())))
}

pub fn execute_local_pull_cas(req: &PullCasRequest) -> Value {
    let v = match validate_pull_cas(req) {
        Ok(v) => v,
        Err(e) => return pull_cas_err(&req.dest_path, &req.target_blake3, req.executable, e),
    };
    let mantle_output = match invoke_mantle_pull(&v, req) {
        Ok(out) => out,
        Err(e) => return pull_cas_err(&v.dest, &v.target_hex, req.executable, e),
    };
    let bytes = match fs::read(&v.dest) {
        Ok(b) => b,
        Err(e) => {
            return pull_cas_err(
                &v.dest,
                &v.target_hex,
                req.executable,
                format!("read pulled artifact failed: {e}"),
            );
        }
    };
    let verified = Blake3Hex64::hash_bytes(&bytes).to_hex();
    if verified != v.target_hex {
        let _ = fs::remove_file(&v.dest);
        return pull_cas_err(
            &v.dest,
            &v.target_hex,
            req.executable,
            format!("BLAKE3 mismatch: expected {}, got {verified}", v.target_hex),
        );
    }
    if req.executable {
        let _ = run_checked_command("chmod", &["0755", &v.dest]);
    } else if let Ok(meta) = fs::metadata(&v.dest) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(&v.dest, perms);
    }
    json!({
        "schema": IROH_PULL_CAS_SCHEMA, "ok": true, "transport": IROH_TRANSPORT_TAG,
        "ssh_invocations": 0, "dest_path": v.dest, "target_blake3": v.target_hex,
        "verified_blake3": verified, "bytes": bytes.len(), "executable": req.executable,
        "mantle_output": mantle_output, "error": Value::Null,
    })
}

pub fn run_iroh_rpc_cli(args: &IrohRpcArgs) -> Result<(Value, bool), CliError> {
    let peer = parse_iroh_peer(&args.peer)?;
    let secret = match args.secret_key_file.as_deref() {
        Some(path) => load_secret_key_file(path)?,
        None => SecretKey::generate(),
    };
    let mut req_obj = match args.payload_json.as_deref() {
        Some(raw) => {
            if has_secret(raw) {
                return Err(te("secret-bearing --payload-json rejected"));
            }
            let val: Value = serde_json::from_str(raw)?;
            match val {
                Value::Object(map) => map,
                _ => return Err(te("--payload-json must be a JSON object")),
            }
        }
        None => serde_json::Map::new(),
    };
    req_obj.insert(
        "action".to_owned(),
        Value::String(args.action.as_str().to_owned()),
    );
    let payload = serde_json::to_vec(&Value::Object(req_obj))?;
    let client_cfg = build_client_config(&secret, IROH_CTRL_ALPN)?;
    let bind_addr = match peer.addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let timeout = Duration::from_millis(args.timeout_ms.max(100));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|e| te(format!("tokio runtime init failed: {e}")))?;
    let resp_res = rt.block_on(async {
        let ep = noq::Endpoint::client(bind_addr)
            .map_err(|e| format!("create client QUIC endpoint: {e}"))?;
        let out = exchange_bi_frame(&ep, client_cfg, &peer, &payload, timeout).await;
        ep.close(0u32.into(), b"done");
        out
    });
    rt.shutdown_background();
    let resp_bytes = resp_res.map_err(te)?;
    let val: Value = serde_json::from_slice(&resp_bytes)?;
    let ok = val.get("ok").and_then(Value::as_bool).unwrap_or_else(|| {
        val.get("status").and_then(Value::as_str) == Some("ok") || val.get("error").is_none()
    });
    Ok((val, ok))
}
