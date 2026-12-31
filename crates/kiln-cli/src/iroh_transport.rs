//! Mutual-Ed25519 Iroh QUIC (`noq` + `iroh-base`, RFC 7250 RPK TLS 1.3 + `aws-lc-rs` PQ KEX)
//! transport for Raft replication (`/onix/kiln2-raft/1`) and zero-SSH control-plane RPC (`/onix/kiln2-ctrl/1`).
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, ValueEnum};
use iroh_base::{EndpointId, PublicKey, SecretKey, Signature};
use kiln_domain::{
    ArgvSafe, Blake3Hex64, CRYPTO_AGILITY_POSTURE_SCHEMA, CryptoAgilityDescriptor, SafeAbsPath,
    SignatureAlgorithm as DomainSignatureAlgorithm, TlsKexGroup, TlsKexPolicy,
    has_forbidden_control_byte, verify_negotiated_kex_group,
};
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
use tokio::sync::{mpsc, oneshot};

use crate::commands::{CliError, consts, def_fns, dto, mk};
use crate::mcp::has_secret;

consts! {
    pub IROH_RAFT_ALPN: &[u8] = b"/onix/kiln2-raft/1", pub IROH_CTRL_ALPN: &[u8] = b"/onix/kiln2-ctrl/1",
    pub IROH_TRANSPORT_TAG: &str = "iroh-1.5-quic", pub IROH_TLS_PROVIDER: &str = "aws-lc-rs",
    pub IROH_STATUS_SCHEMA: &str = "kiln2.iroh-status.v1", pub IROH_OFFERS_SCHEMA: &str = "kiln2.iroh-offers.v1",
    pub IROH_COMPUTE_OFFER_SCHEMA: &str = "kiln2.iroh-compute-offer.v1",
    pub IROH_DRIFT_SNAPSHOT_SCHEMA: &str = "kiln2.iroh-drift-snapshot.v1",
    pub IROH_PULL_CAS_SCHEMA: &str = "kiln2.iroh-pull-cas.v1",
    pub DEFAULT_COMPUTE_OFFER_PATH: &str = "/run/molten/compute-offer.v1.json",
    pub MAX_IROH_FRAME_BYTES: usize = 2 * 1024 * 1024, pub RAFT_RPC_TIMEOUT: Duration = Duration::from_secs(3),
    DEFAULT_MAX_PAYLOAD_BYTES: u64 = 67_108_864,
    CORE_DRIFT_SERVICES: [&str; 5] = ["molten.service", "molten-fabric.service", "aspen-vault.service", "kiln2.service", "aspen-compute-agent.service"],
}
dto! {
    pub IrohRaftRequest { pub method: String, pub path: String, #[serde(default)] pub query: String, #[serde(default)] pub body: Vec<u8> }
    pub IrohRaftResponse { pub status: u16, pub body: String }
}

def_fns! {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub enum IrohAlpn { Raft, Ctrl }
    #[derive(Clone, Debug, Eq, PartialEq)] pub struct IrohPeerSpec { pub endpoint_id: EndpointId, pub endpoint_id_hex: String, pub addr: SocketAddr }
    #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] pub struct PullCasRequest { #[serde(default)] pub action: Option<String>, pub source_addr: String, pub source_endpoint_id: String, pub target_blake3: String, #[serde(default)] pub basis_path: Option<String>, pub dest_path: String, #[serde(default)] pub executable: bool, #[serde(default)] pub min_savings_bps: u64, #[serde(default)] pub max_payload_bytes: Option<u64> }
    #[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)] pub enum IrohRpcAction { Health, CasRoots, ComputeOffer, DriftSnapshot, PullCas }
    impl IrohRpcAction { pub const fn as_str(self) -> &'static str { match self { Self::Health => "health", Self::CasRoots => "cas-roots", Self::ComputeOffer => "compute-offer", Self::DriftSnapshot => "drift-snapshot", Self::PullCas => "pull-cas" } } }
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Deserialize)] #[serde(rename_all = "snake_case")]
    pub enum IrohTlsKexPolicyArg {
        #[default] #[value(name = "hybrid-pq-preferred", alias = "hybrid-x25519-mlkem768-preferred")] HybridPqPreferred,
        #[value(name = "strict-pq-only", alias = "strict-hybrid-pq-only")] StrictPqOnly,
        #[value(name = "cnsa20-mlkem1024-only", alias = "strict-cnsa20-mlkem1024-only")] Cnsa20MlKem1024Only,
        #[value(name = "classical-x25519-only")] ClassicalX25519Only,
    }
    impl IrohTlsKexPolicyArg { pub const fn into_domain(self) -> TlsKexPolicy { match self { Self::HybridPqPreferred => TlsKexPolicy::HybridX25519MlKem768Preferred, Self::StrictPqOnly => TlsKexPolicy::StrictHybridPqOnly, Self::Cnsa20MlKem1024Only => TlsKexPolicy::StrictCnsa20MlKem1024Only, Self::ClassicalX25519Only => TlsKexPolicy::ClassicalX25519Only } } }
    #[derive(Clone, Debug, Args)] pub struct IrohRpcArgs { #[arg(long)] pub peer: String, #[arg(long, value_enum)] pub action: IrohRpcAction, #[arg(long)] pub secret_key_file: Option<String>, #[arg(long)] pub payload_json: Option<String>, #[arg(long, default_value_t = 5_000)] pub timeout_ms: u64, #[arg(long, value_enum, default_value_t = IrohTlsKexPolicyArg::HybridPqPreferred)] pub tls_kex_policy: IrohTlsKexPolicyArg }
    pub struct InboundIrohCall { pub alpn: IrohAlpn, pub remote_endpoint_id: String, pub payload: Vec<u8>, pub reply: oneshot::Sender<Vec<u8>> }
    pub struct IrohRuntimeHandle { rt: Option<Runtime>, endpoint: noq::Endpoint, client_raft: noq::ClientConfig, client_ctrl: noq::ClientConfig, endpoint_id_hex: String, bound_addr: SocketAddr, peers: Vec<IrohPeerSpec>, tls_kex_policy: TlsKexPolicy }
    impl Drop for IrohRuntimeHandle { fn drop(&mut self) { self.endpoint.close(0u32.into(), b"shutdown"); if let Some(rt) = self.rt.take() { rt.shutdown_background(); } } }
    fn te(msg: impl Into<String>) -> CliError { CliError::Transport(msg.into()) }
    pub fn parse_iroh_peer(raw: &str) -> Result<IrohPeerSpec, CliError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || has_secret(trimmed) || has_forbidden_control_byte(trimmed.as_bytes()) { return Err(te("invalid or secret-bearing --iroh-peer value")); }
        let stripped = trimmed.strip_prefix("iroh://").unwrap_or(trimmed);
        let (id_part, addr_part) = stripped.split_once('@').ok_or_else(|| te("expected --iroh-peer <ENDPOINT_ID_HEX>@<IP:PORT>"))?;
        let parsed_hex = Blake3Hex64::parse(id_part.trim()).map_err(|_| te("invalid or placeholder 64-hex Ed25519 endpoint ID"))?;
        let endpoint_id = EndpointId::from_bytes(parsed_hex.as_bytes()).map_err(|e| te(format!("invalid Ed25519 endpoint ID: {e}")))?;
        let addr: SocketAddr = addr_part.trim().parse().map_err(|e| te(format!("invalid --iroh-peer socket address: {e}")))?;
        Ok(mk! { IrohPeerSpec { endpoint_id, endpoint_id_hex: parsed_hex.to_hex(), addr } })
    }
    pub fn load_secret_key_file(path: &str) -> Result<SecretKey, CliError> {
        let trimmed = path.trim();
        if trimmed.is_empty() || has_forbidden_control_byte(trimmed.as_bytes()) { return Err(te("invalid --iroh-secret-key-file path")); }
        let raw = fs::read(trimmed).map_err(|e| te(format!("failed to read Iroh secret key `{trimmed}`: {e}")))?;
        let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| te(format!("Iroh secret key `{trimmed}` must be exactly 32 raw Ed25519 bytes, got {}", raw.len())))?;
        Ok(SecretKey::from_bytes(&bytes))
    }
    #[derive(Debug)] struct Ed25519VerifyAlg;
    impl SignatureVerificationAlgorithm for Ed25519VerifyAlg {
        fn public_key_alg_id(&self) -> AlgorithmIdentifier { alg_id::ED25519 }
        fn signature_alg_id(&self) -> AlgorithmIdentifier { alg_id::ED25519 }
        fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
            let pk_bytes: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
            let sig_bytes: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
            PublicKey::from_bytes(&pk_bytes).map_err(|_| InvalidSignature)?.verify(message, &Signature::from_bytes(&sig_bytes)).map_err(|_| InvalidSignature)
        }
    }
    static ED25519_ALG: Ed25519VerifyAlg = Ed25519VerifyAlg;
    static ED25519_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms { all: &[&ED25519_ALG], mapping: &[(SignatureScheme::ED25519, &[&ED25519_ALG])] };
    #[derive(Clone, Debug)] struct Ed25519SignKey(SecretKey);
    impl Ed25519SignKey { fn spki(&self) -> SubjectPublicKeyInfoDer<'static> { rustls::sign::public_key_to_spki(&alg_id::ED25519, self.0.public().as_bytes()) } }
    impl SigningKey for Ed25519SignKey {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> { offered.contains(&SignatureScheme::ED25519).then(|| Box::new(self.clone()) as Box<dyn Signer>) }
        fn algorithm(&self) -> SignatureAlgorithm { SignatureAlgorithm::ED25519 }
        fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> { Some(self.spki()) }
    }
    impl Signer for Ed25519SignKey {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> { Ok(self.0.sign(message).to_bytes().to_vec()) }
        fn scheme(&self) -> SignatureScheme { SignatureScheme::ED25519 }
    }
    #[derive(Debug)] struct RpkResolver(Arc<CertifiedKey>);
    impl RpkResolver {
        fn new(secret: &SecretKey) -> Self { let sk = Arc::new(Ed25519SignKey(secret.clone())); let cert = CertificateDer::from(sk.spki().to_vec()); Self(Arc::new(CertifiedKey::new(vec![cert], sk))) }
    }
    impl rustls::client::ResolvesClientCert for RpkResolver {
        fn resolve(&self, _roots: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> { Some(Arc::clone(&self.0)) }
        fn only_raw_public_keys(&self) -> bool { true }
        fn has_certs(&self) -> bool { true }
    }
    impl rustls::server::ResolvesServerCert for RpkResolver {
        fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> { Some(Arc::clone(&self.0)) }
        fn only_raw_public_keys(&self) -> bool { true }
    }
    fn encode_server_name(id: EndpointId) -> String { let hex = id.to_string(); format!("{}.{}.iroh.invalid", hex.get(..32).unwrap_or(""), hex.get(32..).unwrap_or("")) }
    fn decode_server_name(name: &str) -> Option<EndpointId> {
        let mut parts = name.split('.');
        let (hi, lo, dom, tld, extra) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?, parts.next());
        if extra.is_some() || dom != "iroh" || tld != "invalid" || hi.len() != 32 || lo.len() != 32 { return None; }
        EndpointId::from_bytes(Blake3Hex64::parse(&format!("{hi}{lo}")).ok()?.as_bytes()).ok()
    }
    fn extract_spki_endpoint_id(cert: &CertificateDer<'_>) -> Option<EndpointId> {
        let raw = cert.as_ref();
        let key_bytes: [u8; 32] = raw.get(raw.len().checked_sub(32)?..)?.try_into().ok()?;
        (rustls::sign::public_key_to_spki(&alg_id::ED25519, key_bytes).as_ref() == raw).then(|| EndpointId::from_bytes(&key_bytes).ok()).flatten()
    }
    #[derive(Debug)] struct RpkServerVerifier;
    impl ServerCertVerifier for RpkServerVerifier {
        fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], server_name: &ServerName<'_>, _ocsp: &[u8], _now: UnixTime) -> Result<ServerCertVerified, TlsError> {
            let ServerName::DnsName(dns) = server_name else { return Err(TlsError::UnsupportedNameType); };
            let Some(expected_id) = decode_server_name(dns.as_ref()) else { return Err(TlsError::InvalidCertificate(CertificateError::NotValidForName)); };
            if !intermediates.is_empty() { return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)); }
            if rustls::sign::public_key_to_spki(&alg_id::ED25519, expected_id.as_bytes()).as_ref() != end_entity.as_ref() { return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)); }
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered)) }
        fn verify_tls13_signature(&self, msg: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { verify_tls13_signature_with_raw_key(msg, &SubjectPublicKeyInfoDer::from(cert.as_ref()), dss, &ED25519_SIG_ALGS) }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { ED25519_SIG_ALGS.supported_schemes() }
        fn requires_raw_public_keys(&self) -> bool { true }
    }
    #[derive(Debug)] struct RpkClientVerifier { allowed: Arc<BTreeSet<EndpointId>> }
    impl ClientCertVerifier for RpkClientVerifier {
        fn root_hint_subjects(&self) -> &[DistinguishedName] { &[] }
        fn verify_client_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], _now: UnixTime) -> Result<ClientCertVerified, TlsError> {
            if !intermediates.is_empty() { return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)); }
            let Some(remote_id) = extract_spki_endpoint_id(end_entity) else { return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding)); };
            if !self.allowed.contains(&remote_id) { return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)); }
            Ok(ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered)) }
        fn verify_tls13_signature(&self, msg: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { verify_tls13_signature_with_raw_key(msg, &SubjectPublicKeyInfoDer::from(cert.as_ref()), dss, &ED25519_SIG_ALGS) }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { ED25519_SIG_ALGS.supported_schemes() }
        fn requires_raw_public_keys(&self) -> bool { true }
    }
    fn kx_groups_for_policy(policy: TlsKexPolicy) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
        use rustls::crypto::aws_lc_rs::kx_group;
        let candidates: &[(&'static dyn rustls::crypto::SupportedKxGroup, TlsKexGroup)] = &[(kx_group::X25519MLKEM768, TlsKexGroup::X25519MlKem768), (kx_group::MLKEM1024, TlsKexGroup::MlKem1024), (kx_group::X25519, TlsKexGroup::X25519)];
        candidates.iter().filter(|(_, group)| verify_negotiated_kex_group(policy, *group).is_ok()).map(|(kx, _)| *kx).collect()
    }
    pub fn crypto_agility_non_claims(policy: TlsKexPolicy) -> Vec<String> {
        let mut non_claims = vec!["Iroh RFC 7250 RPK endpoint authentication uses classical Ed25519 signatures (not post-quantum); CNSA 2.0 ML-DSA-87 identity migration is tracked separately".to_owned()];
        let transport_nc = match policy {
            TlsKexPolicy::ClassicalX25519Only => "classical-x25519-only TLS KEX transport is classical and not post-quantum",
            TlsKexPolicy::HybridX25519MlKem768Preferred => "hybrid-x25519-mlkem768-preferred TLS KEX permits classical X25519 fallback for rolling upgrades against older peers",
            TlsKexPolicy::StrictHybridPqOnly => "strict-pq-only TLS KEX enforces X25519MLKEM768/MLKEM1024 key exchange and does not upgrade Ed25519 RPK endpoint signatures",
            TlsKexPolicy::StrictCnsa20MlKem1024Only => "strict-cnsa20-mlkem1024-only TLS KEX enforces FIPS 203 ML-KEM-1024 key exchange and does not upgrade Ed25519 RPK endpoint signatures",
        };
        non_claims.push(transport_nc.to_owned());
        non_claims
    }
    pub fn crypto_agility_posture_for_policy(policy: TlsKexPolicy) -> CryptoAgilityDescriptor {
        mk! { CryptoAgilityDescriptor { schema: CRYPTO_AGILITY_POSTURE_SCHEMA.to_owned(), signature_algorithm: DomainSignatureAlgorithm::Ed25519, tls_kex_policy: policy, tls_provider: IROH_TLS_PROVIDER.to_owned(), non_claims: crypto_agility_non_claims(policy) } }
    }
    fn tls_crypto_provider(policy: TlsKexPolicy) -> Arc<rustls::crypto::CryptoProvider> {
        let base = rustls::crypto::aws_lc_rs::default_provider();
        Arc::new(rustls::crypto::CryptoProvider { cipher_suites: base.cipher_suites, kx_groups: kx_groups_for_policy(policy), signature_verification_algorithms: ED25519_SIG_ALGS, secure_random: base.secure_random, key_provider: base.key_provider })
    }
    fn build_client_config(secret: &SecretKey, alpn: &[u8], policy: TlsKexPolicy) -> Result<noq::ClientConfig, CliError> {
        let mut tls = rustls::ClientConfig::builder_with_provider(tls_crypto_provider(policy)).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| te(format!("rustls client protocol config: {e}")))?.dangerous().with_custom_certificate_verifier(Arc::new(RpkServerVerifier)).with_client_cert_resolver(Arc::new(RpkResolver::new(secret)));
        tls.enable_sni = false;
        tls.alpn_protocols = vec![alpn.to_vec()];
        Ok(noq::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(|e| te(format!("noq client TLS config: {e}")))?)))
    }
    fn build_server_config(secret: &SecretKey, allowed: Arc<BTreeSet<EndpointId>>, policy: TlsKexPolicy) -> Result<noq::ServerConfig, CliError> {
        let mut tls = rustls::ServerConfig::builder_with_provider(tls_crypto_provider(policy)).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| te(format!("rustls server protocol config: {e}")))?.with_client_cert_verifier(Arc::new(RpkClientVerifier { allowed })).with_cert_resolver(Arc::new(RpkResolver::new(secret)));
        tls.alpn_protocols = vec![IROH_RAFT_ALPN.to_vec(), IROH_CTRL_ALPN.to_vec()];
        Ok(noq::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).map_err(|e| te(format!("noq server TLS config: {e}")))?)))
    }
    async fn write_frame(send: &mut noq::SendStream, payload: &[u8]) -> Result<(), String> {
        let len = u32::try_from(payload.len()).map_err(|_| "frame too large".to_owned())?;
        send.write_all(&len.to_be_bytes()).await.map_err(|e| format!("quic write len: {e}"))?;
        send.write_all(payload).await.map_err(|e| format!("quic write body: {e}"))?;
        send.finish().map_err(|e| format!("quic finish: {e}"))
    }
    async fn read_frame(recv: &mut noq::RecvStream, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await.map_err(|e| format!("quic read len: {e}"))?;
        let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
        if len == 0 || len > max_bytes { return Err(format!("invalid QUIC frame length {len} (max {max_bytes})")); }
        let mut buf = vec![0u8; len];
        recv.read_exact(&mut buf).await.map_err(|e| format!("quic read body: {e}"))?;
        Ok(buf)
    }
    fn verified_remote_endpoint_id(conn: &noq::Connection) -> Option<EndpointId> { extract_spki_endpoint_id(conn.peer_identity()?.downcast::<Vec<CertificateDer<'static>>>().ok()?.first()?) }
    fn negotiated_alpn(conn: &noq::Connection) -> Option<IrohAlpn> {
        match conn.handshake_data()?.downcast::<HandshakeData>().ok()?.protocol.as_deref() { Some(IROH_RAFT_ALPN) => Some(IrohAlpn::Raft), Some(IROH_CTRL_ALPN) => Some(IrohAlpn::Ctrl), _ => None }
    }
    async fn exchange_bi_frame(endpoint: &noq::Endpoint, client_cfg: noq::ClientConfig, peer: &IrohPeerSpec, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let server_name = encode_server_name(peer.endpoint_id);
        let fut = async {
            let conn = endpoint.connect_with(client_cfg, peer.addr, &server_name).map_err(|e| format!("quic connect_with: {e}"))?.await.map_err(|e| format!("quic handshake failed: {e}"))?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| format!("quic open_bi: {e}"))?;
            write_frame(&mut send, payload).await?;
            let resp = read_frame(&mut recv, MAX_IROH_FRAME_BYTES).await?;
            conn.close(0u32.into(), b"done");
            Ok::<Vec<u8>, String>(resp)
        };
        tokio::time::timeout(timeout, fut).await.map_err(|_| format!("quic RPC timed out after {}ms", timeout.as_millis()))?
    }
    async fn handle_inbound_connection(incoming: noq::Incoming, allowed: Arc<BTreeSet<EndpointId>>, tx: mpsc::UnboundedSender<InboundIrohCall>) {
        let Ok(Ok(conn)) = tokio::time::timeout(RAFT_RPC_TIMEOUT, incoming).await else { return; };
        let Some(remote_id) = verified_remote_endpoint_id(&conn) else { conn.close(403u32.into(), b"unauthenticated"); return; };
        if !allowed.contains(&remote_id) { conn.close(403u32.into(), b"peer_not_allowlisted"); return; }
        let Some(alpn) = negotiated_alpn(&conn) else { conn.close(400u32.into(), b"unsupported_alpn"); return; };
        let remote_hex = remote_id.to_string();
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let (tx_clone, remote_clone) = (tx.clone(), remote_hex.clone());
            tokio::spawn(async move {
                let Ok(payload) = read_frame(&mut recv, MAX_IROH_FRAME_BYTES).await else { return; };
                let reply_bytes = if alpn == IrohAlpn::Ctrl && let Some(direct) = try_handle_stateless_ctrl(&payload).await { direct } else {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    if tx_clone.send(mk! { InboundIrohCall { alpn, remote_endpoint_id: remote_clone, payload, reply: reply_tx } }).is_err() {
                        json!({"ok": false, "error": "server shutting down"}).to_string().into_bytes()
                    } else {
                        tokio::time::timeout(Duration::from_secs(10), reply_rx).await.ok().and_then(Result::ok).unwrap_or_else(|| json!({"ok": false, "error": "handler timed out"}).to_string().into_bytes())
                    }
                };
                let _ = write_frame(&mut send, &reply_bytes).await;
            });
        }
    }
    async fn try_handle_stateless_ctrl(payload: &[u8]) -> Option<Vec<u8>> {
        let val: Value = serde_json::from_slice(payload).ok()?;
        match val.get("action").and_then(Value::as_str)? {
            "compute-offer" => Some(tokio::task::spawn_blocking(|| read_local_compute_offer(DEFAULT_COMPUTE_OFFER_PATH)).await.unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()})).to_string().into_bytes()),
            "pull-cas" => {
                let req = match serde_json::from_value::<PullCasRequest>(val) {
                    Ok(r) => r,
                    Err(e) => return Some(json!({"schema": IROH_PULL_CAS_SCHEMA, "ok": false, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "error": format!("invalid pull-cas request: {e}")}).to_string().into_bytes()),
                };
                Some(tokio::task::spawn_blocking(move || execute_local_pull_cas(&req)).await.unwrap_or_else(|e| json!({"schema": IROH_PULL_CAS_SCHEMA, "ok": false, "error": e.to_string()})).to_string().into_bytes())
            }
            _ => None,
        }
    }
    impl IrohRuntimeHandle {
        pub fn start(secret_key_file: &str, bind_raw: Option<&str>, peer_args: &[String], tls_kex_policy: TlsKexPolicy) -> Result<(Self, mpsc::UnboundedReceiver<InboundIrohCall>), CliError> {
            let secret = load_secret_key_file(secret_key_file)?;
            let bind_addr: SocketAddr = bind_raw.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("127.0.0.1:0").parse().map_err(|e| te(format!("invalid --iroh-bind socket address: {e}")))?;
            let (mut peers, mut allowed_set, local_id) = (Vec::with_capacity(peer_args.len()), BTreeSet::new(), secret.public());
            allowed_set.insert(local_id);
            for raw in peer_args { let spec = parse_iroh_peer(raw)?; allowed_set.insert(spec.endpoint_id); peers.push(spec); }
            let allowed = Arc::new(allowed_set);
            let (server_cfg, client_raft, client_ctrl) = (build_server_config(&secret, Arc::clone(&allowed), tls_kex_policy)?, build_client_config(&secret, IROH_RAFT_ALPN, tls_kex_policy)?, build_client_config(&secret, IROH_CTRL_ALPN, tls_kex_policy)?);
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().thread_name("kiln2-iroh").build().map_err(|e| te(format!("tokio runtime init failed: {e}")))?;
            let (endpoint, bound_addr) = rt.block_on(async {
                let ep = noq::Endpoint::server(server_cfg, bind_addr).map_err(|e| te(format!("bind Iroh QUIC socket {bind_addr}: {e}")))?;
                let bound = ep.local_addr().map_err(|e| te(format!("query bound Iroh QUIC addr: {e}")))?;
                Ok::<_, CliError>((ep, bound))
            })?;
            let (tx, rx) = mpsc::unbounded_channel();
            let accept_ep = endpoint.clone();
            rt.spawn(async move { while let Some(incoming) = accept_ep.accept().await { tokio::spawn(handle_inbound_connection(incoming, Arc::clone(&allowed), tx.clone())); } });
            Ok((mk! { Self { rt: Some(rt), endpoint, client_raft, client_ctrl, endpoint_id_hex: local_id.to_string(), bound_addr, peers, tls_kex_policy } }, rx))
        }
        pub fn endpoint_id_hex(&self) -> &str { &self.endpoint_id_hex }
        pub fn peers(&self) -> &[IrohPeerSpec] { &self.peers }
        pub fn status_json(&self) -> Value {
            let posture = crypto_agility_posture_for_policy(self.tls_kex_policy);
            let peer_rows: Vec<Value> = self.peers.iter().map(|p| json!({ "endpoint_id": p.endpoint_id_hex, "addr": p.addr.to_string() })).collect();
            json!({ "schema": IROH_STATUS_SCHEMA, "enabled": true, "endpoint_id": self.endpoint_id_hex, "bound_addrs": [self.bound_addr.to_string()], "alpns": [String::from_utf8_lossy(IROH_RAFT_ALPN), String::from_utf8_lossy(IROH_CTRL_ALPN)], "peers": peer_rows, "transport": IROH_TRANSPORT_TAG, "tls_provider": posture.tls_provider, "tls_kex_policy": posture.tls_kex_policy.as_str(), "offered_kx_groups": posture.tls_kex_policy.offered_named_groups(), "pq_kex_enabled": posture.tls_kex_policy.offers_post_quantum_kex(), "strict_pq_kex": posture.tls_kex_policy.is_strict_pq(), "identity_signature_algorithm": posture.signature_algorithm.wire_id(), "non_claims": posture.non_claims })
        }
        pub async fn raft_rpc_async(&self, peer: &IrohPeerSpec, method: &str, path: &str, query: &str, body: Vec<u8>, timeout: Duration) -> Option<(u16, String)> {
            let payload = serde_json::to_vec(&mk! { IrohRaftRequest { method: method.to_owned(), path: path.to_owned(), query: query.to_owned(), body } }).ok()?;
            let (ep, cfg, peer) = (self.endpoint.clone(), self.client_raft.clone(), peer.clone());
            let raw = self.rt.as_ref()?.spawn(async move { exchange_bi_frame(&ep, cfg, &peer, &payload, timeout).await }).await.ok()?.ok()?;
            let resp: IrohRaftResponse = serde_json::from_slice(&raw).ok()?;
            Some((resp.status, resp.body))
        }
        pub async fn ctrl_rpc_async(&self, peer: &IrohPeerSpec, req_val: &Value, timeout: Duration) -> Result<Value, String> {
            let payload = serde_json::to_vec(req_val).map_err(|e| e.to_string())?;
            let (ep, cfg, peer) = (self.endpoint.clone(), self.client_ctrl.clone(), peer.clone());
            let rt = self.rt.as_ref().ok_or_else(|| "iroh runtime stopped".to_owned())?;
            let raw = rt.spawn(async move { exchange_bi_frame(&ep, cfg, &peer, &payload, timeout).await }).await.map_err(|e| e.to_string())??;
            serde_json::from_slice(&raw).map_err(|e| format!("invalid ctrl RPC JSON: {e}"))
        }
        pub async fn fetch_peer_offers_async(&self) -> Vec<Value> {
            let req = json!({"action": "compute-offer"});
            let mut out = Vec::with_capacity(self.peers.len());
            for peer in &self.peers {
                let source = format!("iroh-quic:{}", peer.endpoint_id_hex);
                let row = match self.ctrl_rpc_async(peer, &req, RAFT_RPC_TIMEOUT).await {
                    Ok(v) => json!({ "endpoint_id": peer.endpoint_id_hex, "addr": peer.addr.to_string(), "source": source, "ok": v.get("ok").and_then(Value::as_bool).unwrap_or(false), "path": v.get("path").cloned().unwrap_or(Value::Null), "blake3": v.get("blake3").cloned().unwrap_or(Value::Null), "age_secs": v.get("age_secs").cloned().unwrap_or(Value::Null), "offer": v.get("offer").cloned().unwrap_or(Value::Null), "probe_offer": v.get("probe_offer").cloned().unwrap_or(Value::Null), "free_storage_mib": v.get("free_storage_mib").cloned().unwrap_or(Value::Null), "cgroup_v2_delegated": v.get("cgroup_v2_delegated").cloned().unwrap_or(Value::Null), "error": v.get("error").cloned().unwrap_or(Value::Null) }),
                    Err(err) => json!({ "endpoint_id": peer.endpoint_id_hex, "addr": peer.addr.to_string(), "source": source, "ok": false, "path": DEFAULT_COMPUTE_OFFER_PATH, "blake3": Value::Null, "age_secs": Value::Null, "offer": Value::Null, "error": err }),
                };
                out.push(row);
            }
            out
        }
    }
    pub fn disabled_iroh_status_json() -> Value {
        let posture = crypto_agility_posture_for_policy(TlsKexPolicy::HybridX25519MlKem768Preferred);
        json!({ "schema": IROH_STATUS_SCHEMA, "enabled": false, "endpoint_id": Value::Null, "bound_addrs": [], "alpns": [], "peers": [], "transport": IROH_TRANSPORT_TAG, "tls_provider": posture.tls_provider, "tls_kex_policy": posture.tls_kex_policy.as_str(), "offered_kx_groups": posture.tls_kex_policy.offered_named_groups(), "pq_kex_enabled": posture.tls_kex_policy.offers_post_quantum_kex(), "strict_pq_kex": posture.tls_kex_policy.is_strict_pq(), "identity_signature_algorithm": posture.signature_algorithm.wire_id(), "non_claims": posture.non_claims })
    }
    pub fn read_local_compute_offer(path: &str) -> Value {
        let bytes = match fs::read(path) { Ok(b) => b, Err(e) => return json!({ "schema": IROH_COMPUTE_OFFER_SCHEMA, "ok": false, "path": path, "blake3": Value::Null, "age_secs": Value::Null, "offer": Value::Null, "error": format!("read failed: {e}") }) };
        let digest = Blake3Hex64::hash_bytes(&bytes).to_wire();
        let offer: Value = match serde_json::from_slice(&bytes) { Ok(v) => v, Err(e) => return json!({ "schema": IROH_COMPUTE_OFFER_SCHEMA, "ok": false, "path": path, "blake3": digest, "age_secs": Value::Null, "offer": Value::Null, "error": format!("invalid offer JSON: {e}") }) };
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mtime_age = fs::metadata(path).ok().and_then(|m| m.modified().ok()).and_then(|mt| SystemTime::now().duration_since(mt).ok()).map(|d| d.as_secs());
        let age_secs = offer.get("observed_at_secs").and_then(Value::as_u64).map(|obs| now_secs.saturating_sub(obs)).or_else(|| offer.get("observed_at_ms").and_then(Value::as_u64).map(|ms| now_secs.saturating_sub(ms / 1_000))).or(mtime_age);
        let cgroup_v2_delegated = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").is_ok_and(|s| !s.trim().is_empty());
        json!({ "schema": IROH_COMPUTE_OFFER_SCHEMA, "ok": true, "path": path, "blake3": digest, "age_secs": age_secs, "offer": offer, "probe_offer": query_local_molten_compute_offer(), "free_storage_mib": query_local_free_storage_mib(), "cgroup_v2_delegated": cgroup_v2_delegated, "error": Value::Null })
    }
    fn query_local_molten_compute_offer() -> Value {
        for exe in ["/mantle/store/1f5cfb2fdfe7bb228ff4a4377ba57261-molten/bin/molten", "molten", "/run/current-system/sw/bin/molten"] {
            if let Ok(out) = run_checked_command(exe, &["compute", "offers", "--json"]) && out.status.success() && let Ok(val) = serde_json::from_slice::<Value>(&out.stdout) { return val; }
        }
        Value::Null
    }
    fn query_local_free_storage_mib() -> u64 {
        let args = ["-f", "-c", "%a:%S", "/"];
        let Ok(out) = run_checked_command("/run/current-system/sw/bin/stat", &args).or_else(|_| run_checked_command("stat", &args)) else { return 0; };
        if !out.status.success() { return 0; }
        let text = String::from_utf8_lossy(&out.stdout);
        let Some((b_raw, s_raw)) = text.trim().split_once(':') else { return 0; };
        let (Ok(blocks), Ok(bsize)) = (b_raw.parse::<u128>(), s_raw.parse::<u128>()) else { return 0; };
        u64::try_from(blocks.saturating_mul(bsize) / 1_048_576).unwrap_or(u64::MAX)
    }
    pub fn collect_local_drift_metadata() -> (String, Option<String>, Vec<Value>) {
        static BIN_META: OnceLock<(String, Option<String>)> = OnceLock::new();
        let (bin_path, bin_b3) = BIN_META.get_or_init(|| {
            let exe = std::env::current_exe().ok().map(|p| fs::canonicalize(&p).unwrap_or(p));
            let path = exe.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            let b3 = exe.as_ref().and_then(|p| fs::read(p).ok()).map(|bytes| Blake3Hex64::hash_bytes(&bytes).to_wire());
            (path, b3)
        });
        (bin_path.clone(), bin_b3.clone(), query_local_systemd_services())
    }
    fn run_checked_command(exe: &str, args: &[&str]) -> std::io::Result<std::process::Output> { let mut cmd = Command::new(exe); cmd.args(args); cmd.output() }
    fn query_local_systemd_services() -> Vec<Value> {
        let mut args = vec!["show"];
        args.extend(CORE_DRIFT_SERVICES);
        args.push("--property=Id,ActiveState,SubState,NRestarts,FragmentPath,DropInPaths,ExecStart");
        let Ok(out) = run_checked_command("systemctl", &args) else { return Vec::new(); };
        if !out.status.success() { return Vec::new(); }
        String::from_utf8_lossy(&out.stdout).trim().split("\n\n").filter(|b| !b.trim().is_empty()).map(parse_systemd_block).collect()
    }
    fn parse_systemd_block(block: &str) -> Value {
        let (mut id, mut active, mut sub, mut n_restarts, mut frag, mut dropin, mut exec) = (String::new(), String::new(), String::new(), -1i64, String::new(), String::new(), String::new());
        for line in block.lines() {
            let Some((k, v)) = line.trim().split_once('=') else { continue; };
            match k { "Id" => v.clone_into(&mut id), "ActiveState" => v.clone_into(&mut active), "SubState" => v.clone_into(&mut sub), "NRestarts" => n_restarts = v.parse::<i64>().unwrap_or(-1), "FragmentPath" => v.clone_into(&mut frag), "DropInPaths" => v.clone_into(&mut dropin), "ExecStart" => v.clone_into(&mut exec), _ => {} }
        }
        json!({ "id": id, "active_state": active, "sub_state": sub, "n_restarts": n_restarts, "fragment_path": frag, "dropin_paths": dropin, "exec_start": exec })
    }
    fn validate_cas_allowed_path(raw: &str, label: &str) -> Result<String, String> {
        let trimmed = raw.trim();
        let (fh, fu) = (concat!("/", "home", "/"), concat!("/", "Users", "/"));
        if trimmed.is_empty() || has_secret(trimmed) || has_forbidden_control_byte(trimmed.as_bytes()) || trimmed.contains("..") || trimmed.contains('\\') || trimmed.contains(fh) || trimmed.contains(fu) { return Err(format!("invalid or forbidden {label} path")); }
        if !trimmed.starts_with("/mantle/store/") && !trimmed.starts_with("/var/lib/kiln2/cas/") { return Err(format!("{label} must be under /mantle/store/ or /var/lib/kiln2/cas/")); }
        if !Path::new(trimmed).components().all(|c| matches!(c, Component::RootDir | Component::Normal(_))) { return Err(format!("{label} contains disallowed path components")); }
        Ok(SafeAbsPath::parse(trimmed).map_err(|_| format!("{label} failed SafeAbsPath check"))?.as_str().to_owned())
    }
    fn pull_cas_err(dest: &str, target: &str, exec: bool, err: impl Into<String>) -> Value {
        json!({ "schema": IROH_PULL_CAS_SCHEMA, "ok": false, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "dest_path": dest, "target_blake3": target, "verified_blake3": Value::Null, "bytes": 0, "executable": exec, "mantle_output": Value::Null, "error": err.into() })
    }
    struct ValidatedPullCas { dest: String, target_hex: String, ep_hex: String, source_addr: SocketAddr, basis: Option<String> }
    fn validate_pull_cas(req: &PullCasRequest) -> Result<ValidatedPullCas, String> {
        if req.action.as_deref().is_some_and(|a| a != "pull-cas") { return Err("invalid pull-cas action".to_owned()); }
        let dest = validate_cas_allowed_path(&req.dest_path, "dest_path")?;
        let target_hex = Blake3Hex64::parse(req.target_blake3.trim()).map(|h| h.to_hex()).map_err(|_| "invalid or placeholder 64-hex target_blake3".to_owned())?;
        let ep_hex = Blake3Hex64::parse(req.source_endpoint_id.trim()).map(|h| h.to_hex()).map_err(|_| "invalid or placeholder 64-hex source_endpoint_id".to_owned())?;
        let source_addr: SocketAddr = req.source_addr.trim().parse().map_err(|e| format!("invalid source_addr: {e}"))?;
        let basis = match req.basis_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(bp) => { let valid = validate_cas_allowed_path(bp, "basis_path")?; if !Path::new(&valid).is_file() { return Err("basis_path does not exist".to_owned()); } Some(valid) }
            None => None,
        };
        Ok(mk! { ValidatedPullCas { dest, target_hex, ep_hex, source_addr, basis } })
    }
    fn invoke_mantle_pull(v: &ValidatedPullCas, req: &PullCasRequest) -> Result<Value, String> {
        if let Some(parent) = Path::new(&v.dest).parent() { fs::create_dir_all(parent).map_err(|e| format!("mkdir parent failed: {e}"))?; }
        let mantle_bin = if Path::new("/run/current-system/sw/bin/mantle").is_file() { "/run/current-system/sw/bin/mantle" } else { "mantle" };
        let (from_str, min_bps_str, max_bytes_str) = (v.source_addr.to_string(), req.min_savings_bps.to_string(), req.max_payload_bytes.unwrap_or(DEFAULT_MAX_PAYLOAD_BYTES).to_string());
        if ArgvSafe::parse(&from_str).is_err() || ArgvSafe::parse(&v.ep_hex).is_err() || ArgvSafe::parse(&v.target_hex).is_err() { return Err("unsafe pull-cas argv".to_owned()); }
        let mut argv = vec!["store", "delta", "pull", "--transport", "quic", "--from", &from_str, "--endpoint-id", &v.ep_hex, "--target-digest", &v.target_hex, "--output", &v.dest, "--min-savings-bps", &min_bps_str, "--max-payload-bytes", &max_bytes_str, "--json"];
        if let Some(bp) = v.basis.as_deref() { argv.push("--base"); argv.push(bp); }
        let output = run_checked_command(mantle_bin, &argv).map_err(|e| format!("mantle spawn failed: {e}"))?;
        if !output.status.success() { return Err(format!("mantle pull failed: {} {}", String::from_utf8_lossy(&output.stderr).trim(), String::from_utf8_lossy(&output.stdout).trim())); }
        let stdout_str = String::from_utf8_lossy(&output.stdout);
        Ok(serde_json::from_str::<Value>(stdout_str.trim()).unwrap_or_else(|_| Value::String(stdout_str.trim().to_owned())))
    }
    pub fn execute_local_pull_cas(req: &PullCasRequest) -> Value {
        let v = match validate_pull_cas(req) { Ok(v) => v, Err(e) => return pull_cas_err(&req.dest_path, &req.target_blake3, req.executable, e) };
        let mantle_output = match invoke_mantle_pull(&v, req) { Ok(out) => out, Err(e) => return pull_cas_err(&v.dest, &v.target_hex, req.executable, e) };
        let bytes = match fs::read(&v.dest) { Ok(b) => b, Err(e) => return pull_cas_err(&v.dest, &v.target_hex, req.executable, format!("read pulled artifact failed: {e}")) };
        let verified = Blake3Hex64::hash_bytes(&bytes).to_hex();
        if verified != v.target_hex { let _ = fs::remove_file(&v.dest); return pull_cas_err(&v.dest, &v.target_hex, req.executable, format!("BLAKE3 mismatch: expected {}, got {verified}", v.target_hex)); }
        if req.executable { let _ = run_checked_command("chmod", &["0755", &v.dest]); } else if let Ok(meta) = fs::metadata(&v.dest) { let mut perms = meta.permissions(); perms.set_readonly(true); let _ = fs::set_permissions(&v.dest, perms); }
        json!({ "schema": IROH_PULL_CAS_SCHEMA, "ok": true, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "dest_path": v.dest, "target_blake3": v.target_hex, "verified_blake3": verified, "bytes": bytes.len(), "executable": req.executable, "mantle_output": mantle_output, "error": Value::Null })
    }
    pub fn run_iroh_rpc_cli(args: &IrohRpcArgs) -> Result<(Value, bool), CliError> {
        let peer = parse_iroh_peer(&args.peer)?;
        let secret = match args.secret_key_file.as_deref() { Some(path) => load_secret_key_file(path)?, None => SecretKey::generate() };
        let mut req_obj = match args.payload_json.as_deref() {
            Some(raw) => {
                if has_secret(raw) { return Err(te("secret-bearing --payload-json rejected")); }
                match serde_json::from_str::<Value>(raw)? { Value::Object(map) => map, _ => return Err(te("--payload-json must be a JSON object")) }
            }
            None => serde_json::Map::new(),
        };
        req_obj.insert("action".to_owned(), Value::String(args.action.as_str().to_owned()));
        let payload = serde_json::to_vec(&Value::Object(req_obj))?;
        let client_cfg = build_client_config(&secret, IROH_CTRL_ALPN, args.tls_kex_policy.into_domain())?;
        let bind_addr = match peer.addr.ip() { IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0) };
        let timeout = Duration::from_millis(args.timeout_ms.max(100));
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().map_err(|e| te(format!("tokio runtime init failed: {e}")))?;
        let resp_res = rt.block_on(async {
            let ep = noq::Endpoint::client(bind_addr).map_err(|e| format!("create client QUIC endpoint: {e}"))?;
            let out = exchange_bi_frame(&ep, client_cfg, &peer, &payload, timeout).await;
            ep.close(0u32.into(), b"done");
            out
        });
        rt.shutdown_background();
        let val: Value = serde_json::from_slice(&resp_res.map_err(te)?)?;
        let ok = val.get("ok").and_then(Value::as_bool).unwrap_or_else(|| val.get("status").and_then(Value::as_str) == Some("ok") || val.get("error").is_none());
        Ok((val, ok))
    }
}
