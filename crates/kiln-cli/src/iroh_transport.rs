//! Mutual-Ed25519 Iroh QUIC (`noq` + `iroh-base`, RFC 7250 RPK TLS 1.3 + `aws-lc-rs` PQ KEX)
//! transport for Raft replication (`/onix/kiln2-raft/1`) and zero-SSH control-plane RPC (`/onix/kiln2-ctrl/1`).
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, ValueEnum};
use durable_file_publication::{core as dfp_core, shell as dfp_shell};
// pqc-interop-quarantine: trusted-source-gate-pubkeys.json Ed25519 deploy capability verification
use ed25519_dalek as dalek;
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
use tokio::sync::{mpsc, oneshot, watch};

use crate::commands::{CliError, consts, def_fns, dto, mk};
use crate::mcp::has_secret;

consts! {
    pub IROH_RAFT_ALPN: &[u8] = b"/onix/kiln2-raft/1", pub IROH_CTRL_ALPN: &[u8] = b"/onix/kiln2-ctrl/1",
    pub IROH_TRANSPORT_TAG: &str = "iroh-1.5-quic", pub IROH_TLS_PROVIDER: &str = "aws-lc-rs",
    pub IROH_STATUS_SCHEMA: &str = "kiln2.iroh-status.v1", pub IROH_OFFERS_SCHEMA: &str = "kiln2.iroh-offers.v1",
    pub IROH_COMPUTE_OFFER_SCHEMA: &str = "kiln2.iroh-compute-offer.v1", pub IROH_DRIFT_SNAPSHOT_SCHEMA: &str = "kiln2.iroh-drift-snapshot.v1", pub IROH_PULL_CAS_SCHEMA: &str = "kiln2.iroh-pull-cas.v1",
    pub IROH_PROMOTE_STORE_SCHEMA: &str = "kiln2.iroh-promote-store.v1", pub IROH_FLIP_GEN_SCHEMA: &str = "kiln2.iroh-flip-gen.v1",
    DEFAULT_GEN_LINK: &str = "/var/lib/kiln2/current-gen", DEFAULT_PREV_GEN_LINK: &str = "/var/lib/kiln2/prev-gen", TRUSTED_PUBKEYS_PATH: &str = "/etc/molten/trusted-source-gate-pubkeys.json",
    pub DEFAULT_COMPUTE_OFFER_PATH: &str = "/run/molten/compute-offer.v1.json", pub MAX_IROH_FRAME_BYTES: usize = 2 * 1024 * 1024, pub RAFT_RPC_TIMEOUT: Duration = Duration::from_secs(3),
    pub RAFT_WIRE_V2_MAGIC: &[u8; 4] = b"K2R2", OFFER_CACHE_TTL: Duration = Duration::from_secs(2), QUIC_KEEP_ALIVE: Duration = Duration::from_secs(10), QUIC_IDLE_TIMEOUT: Duration = Duration::from_mins(1), DEFAULT_MAX_PAYLOAD_BYTES: u64 = 67_108_864,
    CORE_DRIFT_SERVICES: [&str; 5] = ["molten.service", "molten-fabric.service", "aspen-vault.service", "kiln2.service", "aspen-compute-agent.service"], pub DEPLOY_CAP_VERSION: u32 = 1,
}
dto! {
    pub IrohRaftRequest { pub method: String, pub path: String, #[serde(default)] pub query: String, #[serde(default)] pub body: Vec<u8> }
    pub IrohRaftResponse { pub status: u16, pub body: String }
    pub DeployCapabilityToken { pub version: u32, pub action: String, pub store_dir: String, #[serde(default)] pub target_blake3: Option<String>, pub expires_at_ms: u64, pub issuer_pubkey_hex: String, pub signature_hex: String }
}

def_fns! {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub enum IrohAlpn { Raft, Ctrl }
    #[derive(Clone, Debug, Eq, PartialEq)] pub struct IrohPeerSpec { pub endpoint_id: EndpointId, pub endpoint_id_hex: String, pub addr: SocketAddr }
    #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] pub struct PullCasRequest { #[serde(default)] pub action: Option<String>, pub source_addr: String, pub source_endpoint_id: String, pub target_blake3: String, #[serde(default)] pub basis_path: Option<String>, pub dest_path: String, #[serde(default)] pub executable: bool, #[serde(default)] pub min_savings_bps: u64, #[serde(default)] pub max_payload_bytes: Option<u64> }
    #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] pub struct PromoteStoreRequest { #[serde(default)] pub action: Option<String>, pub staged_path: String, pub store_dir: String, pub trusted_pubkey: String, pub target_blake3: String, #[serde(default)] pub deploy_cap: Option<DeployCapabilityToken> }
    #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] pub struct FlipGenRequest { #[serde(default)] pub action: Option<String>, pub store_dir: String, pub trusted_pubkey: String, #[serde(default)] pub restart_service: bool, #[serde(default)] pub link_path: Option<String>, #[serde(default)] pub prev_link_path: Option<String>, #[serde(default)] pub deploy_cap: Option<DeployCapabilityToken> }
    #[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)] pub enum IrohRpcAction { Health, CasRoots, ComputeOffer, DriftSnapshot, PullCas, PromoteStore, FlipGen }
    impl IrohRpcAction { pub const fn as_str(self) -> &'static str { match self { Self::Health => "health", Self::CasRoots => "cas-roots", Self::ComputeOffer => "compute-offer", Self::DriftSnapshot => "drift-snapshot", Self::PullCas => "pull-cas", Self::PromoteStore => "promote-store", Self::FlipGen => "flip-gen" } } }
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Deserialize)] #[serde(rename_all = "snake_case")] pub enum IrohTlsKexPolicyArg { #[default] #[value(name = "hybrid-pq-preferred", alias = "hybrid-x25519-mlkem768-preferred")] HybridPqPreferred, #[value(name = "strict-pq-only", alias = "strict-hybrid-pq-only")] StrictPqOnly, #[value(name = "cnsa20-mlkem1024-only", alias = "strict-cnsa20-mlkem1024-only")] Cnsa20MlKem1024Only, #[value(name = "classical-x25519-only")] ClassicalX25519Only }
    impl IrohTlsKexPolicyArg { pub const fn into_domain(self) -> TlsKexPolicy { match self { Self::HybridPqPreferred => TlsKexPolicy::HybridX25519MlKem768Preferred, Self::StrictPqOnly => TlsKexPolicy::StrictHybridPqOnly, Self::Cnsa20MlKem1024Only => TlsKexPolicy::StrictCnsa20MlKem1024Only, Self::ClassicalX25519Only => TlsKexPolicy::ClassicalX25519Only } } }
    #[derive(Clone, Debug, Args)] pub struct IrohRpcArgs { #[arg(long)] pub peer: String, #[arg(long, value_enum)] pub action: IrohRpcAction, #[arg(long)] pub secret_key_file: Option<String>, #[arg(long)] pub payload_json: Option<String>, #[arg(long, default_value_t = 5_000)] pub timeout_ms: u64, #[arg(long, value_enum, default_value_t = IrohTlsKexPolicyArg::HybridPqPreferred)] pub tls_kex_policy: IrohTlsKexPolicyArg, #[arg(long)] pub deploy_cap_signing_key_file: Option<String>, #[arg(long, default_value_t = 300)] pub deploy_cap_ttl_secs: u64 }
    pub struct InboundIrohCall { pub alpn: IrohAlpn, pub remote_endpoint_id: String, pub payload: Vec<u8>, pub reply: oneshot::Sender<Vec<u8>> }
    #[derive(Clone, Debug, Default, Serialize)] pub struct IrohPoolStatsSnapshot { pub pool_hits: u64, pub pool_connects: u64, pub pool_reconnects: u64, pub wire_bytes_saved: u64 }
    #[derive(Default)] struct IrohPoolCounters { pool_hits: AtomicU64, pool_connects: AtomicU64, pool_reconnects: AtomicU64, wire_bytes_saved: AtomicU64 }
    impl IrohPoolCounters { fn snapshot(&self) -> IrohPoolStatsSnapshot { mk! { IrohPoolStatsSnapshot { pool_hits: self.pool_hits.load(Ordering::Relaxed), pool_connects: self.pool_connects.load(Ordering::Relaxed), pool_reconnects: self.pool_reconnects.load(Ordering::Relaxed), wire_bytes_saved: self.wire_bytes_saved.load(Ordering::Relaxed) } } } }
    type PoolKey = (EndpointId, u8);
    enum PoolLookup { Hit(noq::Connection), EvictedClosed, Miss }
    enum PoolCmd { Get(PoolKey, oneshot::Sender<PoolLookup>), Put(PoolKey, noq::Connection), Evict(PoolKey, usize) }
    #[derive(Clone)] struct QuicConnPool(mpsc::Sender<PoolCmd>);
    impl QuicConnPool {
        fn spawn(rt: &Runtime) -> Self { let (tx, mut rx) = mpsc::channel::<PoolCmd>(256); rt.spawn(async move { let mut map: BTreeMap<PoolKey, noq::Connection> = BTreeMap::new(); while let Some(cmd) = rx.recv().await { match cmd { PoolCmd::Get(k, reply) => { let res = match map.get(&k) { Some(c) if c.close_reason().is_none() => PoolLookup::Hit(c.clone()), Some(_) => { map.remove(&k); PoolLookup::EvictedClosed } None => PoolLookup::Miss }; let _ = reply.send(res); } PoolCmd::Put(k, c) => { map.insert(k, c); } PoolCmd::Evict(k, sid) => { if map.get(&k).is_some_and(|cur| cur.stable_id() == sid) { map.remove(&k); } } } } }); Self(tx) }
        async fn get(&self, k: PoolKey) -> PoolLookup { let (tx, rx) = oneshot::channel(); if self.0.send(PoolCmd::Get(k, tx)).await.is_err() { return PoolLookup::Miss; } rx.await.unwrap_or(PoolLookup::Miss) }
        async fn put(&self, k: PoolKey, c: noq::Connection) { let _ = self.0.send(PoolCmd::Put(k, c)).await; }
        async fn evict(&self, k: PoolKey, sid: usize) { let _ = self.0.send(PoolCmd::Evict(k, sid)).await; }
    }
    type OffersCache = watch::Sender<Arc<Option<(Instant, Vec<Value>)>>>;
    #[derive(Clone)] struct PooledClient { endpoint: noq::Endpoint, client_cfg: noq::ClientConfig, pool: QuicConnPool, stats: Arc<IrohPoolCounters>, alpn_tag: u8 }
    pub struct IrohRuntimeHandle { rt: Option<Runtime>, endpoint: noq::Endpoint, client_raft: noq::ClientConfig, client_ctrl: noq::ClientConfig, pool: QuicConnPool, stats: Arc<IrohPoolCounters>, offers_cache: OffersCache, endpoint_id_hex: String, bound_addr: SocketAddr, peers: Vec<IrohPeerSpec>, tls_kex_policy: TlsKexPolicy }
    impl Drop for IrohRuntimeHandle { fn drop(&mut self) { self.endpoint.close(0u32.into(), b"shutdown"); if let Some(rt) = self.rt.take() { rt.shutdown_background(); } } }
    #[derive(Serialize, Deserialize)] struct RaftWireV2Header { method: String, path: String, #[serde(default)] query: String }
    pub fn encode_raft_wire_req(method: &str, path: &str, query: &str, body: &[u8]) -> Result<Vec<u8>, String> { let hdr = serde_json::to_vec(&mk! { RaftWireV2Header { method: method.to_owned(), path: path.to_owned(), query: query.to_owned() } }).map_err(|e| e.to_string())?; let hdr_len = u32::try_from(hdr.len()).map_err(|_| "raft wire header too large".to_owned())?; let mut out = Vec::with_capacity(8 + hdr.len() + body.len()); out.extend_from_slice(RAFT_WIRE_V2_MAGIC); out.extend_from_slice(&hdr_len.to_be_bytes()); out.extend_from_slice(&hdr); out.extend_from_slice(body); Ok(out) }
    pub fn decode_raft_wire_req(payload: &[u8]) -> Result<IrohRaftRequest, String> { if payload.get(..4) == Some(RAFT_WIRE_V2_MAGIC.as_slice()) { let lb: [u8; 4] = payload.get(4..8).and_then(|s| s.try_into().ok()).ok_or_else(|| "truncated K2R2 raft wire header length".to_owned())?; let hdr_end = 8usize.checked_add(usize::try_from(u32::from_be_bytes(lb)).unwrap_or(usize::MAX)).filter(|&end| end <= payload.len()).ok_or_else(|| "invalid K2R2 raft wire header length".to_owned())?; let hdr: RaftWireV2Header = serde_json::from_slice(payload.get(8..hdr_end).unwrap_or(&[])).map_err(|e| format!("invalid K2R2 raft wire header: {e}"))?; return Ok(mk! { IrohRaftRequest { method: hdr.method, path: hdr.path, query: hdr.query, body: payload.get(hdr_end..).unwrap_or(&[]).to_vec() } }); } serde_json::from_slice::<IrohRaftRequest>(payload).map_err(|e| e.to_string()) }
    fn te(msg: impl Into<String>) -> CliError { CliError::Transport(msg.into()) }
    pub fn parse_iroh_peer(raw: &str) -> Result<IrohPeerSpec, CliError> { let trimmed = raw.trim(); if trimmed.is_empty() || has_secret(trimmed) || has_forbidden_control_byte(trimmed.as_bytes()) { return Err(te("invalid or secret-bearing --iroh-peer value")); } let (id_part, addr_part) = trimmed.strip_prefix("iroh://").unwrap_or(trimmed).split_once('@').ok_or_else(|| te("expected --iroh-peer <ENDPOINT_ID_HEX>@<IP:PORT>"))?; let parsed_hex = Blake3Hex64::parse(id_part.trim()).map_err(|_| te("invalid or placeholder 64-hex Ed25519 endpoint ID"))?; let endpoint_id = EndpointId::from_bytes(parsed_hex.as_bytes()).map_err(|e| te(format!("invalid Ed25519 endpoint ID: {e}")))?; let addr: SocketAddr = addr_part.trim().parse().map_err(|e| te(format!("invalid --iroh-peer socket address: {e}")))?; Ok(mk! { IrohPeerSpec { endpoint_id, endpoint_id_hex: parsed_hex.to_hex(), addr } }) }
    pub fn load_secret_key_file(path: &str) -> Result<SecretKey, CliError> { let trimmed = path.trim(); if trimmed.is_empty() || has_forbidden_control_byte(trimmed.as_bytes()) { return Err(te("invalid --iroh-secret-key-file path")); } let raw = fs::read(trimmed).map_err(|e| te(format!("failed to read Iroh secret key `{trimmed}`: {e}")))?; let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| te(format!("Iroh secret key `{trimmed}` must be exactly 32 raw Ed25519 bytes, got {}", raw.len())))?; Ok(SecretKey::from_bytes(&bytes)) }
    #[derive(Debug)] struct Ed25519VerifyAlg;
    impl SignatureVerificationAlgorithm for Ed25519VerifyAlg { fn public_key_alg_id(&self) -> AlgorithmIdentifier { alg_id::ED25519 } fn signature_alg_id(&self) -> AlgorithmIdentifier { alg_id::ED25519 } fn verify_signature(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), InvalidSignature> { let (p, s): ([u8; 32], [u8; 64]) = (pk.try_into().map_err(|_| InvalidSignature)?, sig.try_into().map_err(|_| InvalidSignature)?); PublicKey::from_bytes(&p).map_err(|_| InvalidSignature)?.verify(msg, &Signature::from_bytes(&s)).map_err(|_| InvalidSignature) } }
    static ED25519_ALG: Ed25519VerifyAlg = Ed25519VerifyAlg;
    static ED25519_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms { all: &[&ED25519_ALG], mapping: &[(SignatureScheme::ED25519, &[&ED25519_ALG])] };
    #[derive(Clone, Debug)] struct Ed25519SignKey(SecretKey);
    impl Ed25519SignKey { fn spki(&self) -> SubjectPublicKeyInfoDer<'static> { rustls::sign::public_key_to_spki(&alg_id::ED25519, self.0.public().as_bytes()) } }
    impl SigningKey for Ed25519SignKey { fn choose_scheme(&self, o: &[SignatureScheme]) -> Option<Box<dyn Signer>> { o.contains(&SignatureScheme::ED25519).then(|| Box::new(self.clone()) as Box<dyn Signer>) } fn algorithm(&self) -> SignatureAlgorithm { SignatureAlgorithm::ED25519 } fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> { Some(self.spki()) } }
    impl Signer for Ed25519SignKey { fn sign(&self, m: &[u8]) -> Result<Vec<u8>, TlsError> { Ok(self.0.sign(m).to_bytes().to_vec()) } fn scheme(&self) -> SignatureScheme { SignatureScheme::ED25519 } }
    #[derive(Debug)] struct RpkResolver(Arc<CertifiedKey>);
    impl RpkResolver { fn new(secret: &SecretKey) -> Self { let sk = Arc::new(Ed25519SignKey(secret.clone())); let cert = CertificateDer::from(sk.spki().to_vec()); Self(Arc::new(CertifiedKey::new(vec![cert], sk))) } }
    impl rustls::client::ResolvesClientCert for RpkResolver { fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> { Some(Arc::clone(&self.0)) } fn only_raw_public_keys(&self) -> bool { true } fn has_certs(&self) -> bool { true } }
    impl rustls::server::ResolvesServerCert for RpkResolver { fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> { Some(Arc::clone(&self.0)) } fn only_raw_public_keys(&self) -> bool { true } }
    fn encode_server_name(id: EndpointId) -> String { let hex = id.to_string(); format!("{}.{}.iroh.invalid", hex.get(..32).unwrap_or(""), hex.get(32..).unwrap_or("")) }
    fn decode_server_name(name: &str) -> Option<EndpointId> { let mut p = name.split('.'); let (hi, lo, dom, tld, extra) = (p.next()?, p.next()?, p.next()?, p.next()?, p.next()); if extra.is_some() || dom != "iroh" || tld != "invalid" || hi.len() != 32 || lo.len() != 32 { return None; } EndpointId::from_bytes(Blake3Hex64::parse(&format!("{hi}{lo}")).ok()?.as_bytes()).ok() }
    fn extract_spki_endpoint_id(cert: &CertificateDer<'_>) -> Option<EndpointId> { let raw = cert.as_ref(); let kb: [u8; 32] = raw.get(raw.len().checked_sub(32)?..)?.try_into().ok()?; (rustls::sign::public_key_to_spki(&alg_id::ED25519, kb).as_ref() == raw).then(|| EndpointId::from_bytes(&kb).ok()).flatten() }
    #[derive(Debug)] struct RpkServerVerifier;
    impl ServerCertVerifier for RpkServerVerifier { fn verify_server_cert(&self, ee: &CertificateDer<'_>, ints: &[CertificateDer<'_>], sn: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, TlsError> { let ServerName::DnsName(dns) = sn else { return Err(TlsError::UnsupportedNameType); }; let Some(exp) = decode_server_name(dns.as_ref()) else { return Err(TlsError::InvalidCertificate(CertificateError::NotValidForName)); }; if !ints.is_empty() || rustls::sign::public_key_to_spki(&alg_id::ED25519, exp.as_bytes()).as_ref() != ee.as_ref() { return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)); } Ok(ServerCertVerified::assertion()) } fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered)) } fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { verify_tls13_signature_with_raw_key(m, &SubjectPublicKeyInfoDer::from(c.as_ref()), d, &ED25519_SIG_ALGS) } fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { ED25519_SIG_ALGS.supported_schemes() } fn requires_raw_public_keys(&self) -> bool { true } }
    #[derive(Debug)] struct RpkClientVerifier { allowed: Arc<BTreeSet<EndpointId>> }
    impl ClientCertVerifier for RpkClientVerifier { fn root_hint_subjects(&self) -> &[DistinguishedName] { &[] } fn verify_client_cert(&self, ee: &CertificateDer<'_>, ints: &[CertificateDer<'_>], _: UnixTime) -> Result<ClientCertVerified, TlsError> { if !ints.is_empty() { return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)); } let Some(rid) = extract_spki_endpoint_id(ee) else { return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding)); }; if !self.allowed.contains(&rid) { return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)); } Ok(ClientCertVerified::assertion()) } fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered)) } fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { verify_tls13_signature_with_raw_key(m, &SubjectPublicKeyInfoDer::from(c.as_ref()), d, &ED25519_SIG_ALGS) } fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { ED25519_SIG_ALGS.supported_schemes() } fn requires_raw_public_keys(&self) -> bool { true } }
    fn kx_groups_for_policy(policy: TlsKexPolicy) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> { use rustls::crypto::aws_lc_rs::kx_group as k; [(k::X25519MLKEM768 as &'static dyn rustls::crypto::SupportedKxGroup, TlsKexGroup::X25519MlKem768), (k::MLKEM1024, TlsKexGroup::MlKem1024), (k::X25519, TlsKexGroup::X25519)].into_iter().filter(|(_, g)| verify_negotiated_kex_group(policy, *g).is_ok()).map(|(x, _)| x).collect() }
    pub fn crypto_agility_non_claims(policy: TlsKexPolicy) -> Vec<String> { let t = match policy { TlsKexPolicy::ClassicalX25519Only => "classical-x25519-only TLS KEX transport is classical and not post-quantum", TlsKexPolicy::HybridX25519MlKem768Preferred => "hybrid-x25519-mlkem768-preferred TLS KEX permits classical X25519 fallback for rolling upgrades against older peers", TlsKexPolicy::StrictHybridPqOnly => "strict-pq-only TLS KEX enforces X25519MLKEM768/MLKEM1024 key exchange and does not upgrade Ed25519 RPK endpoint signatures", TlsKexPolicy::StrictCnsa20MlKem1024Only => "strict-cnsa20-mlkem1024-only TLS KEX enforces FIPS 203 ML-KEM-1024 key exchange and does not upgrade Ed25519 RPK endpoint signatures" }; vec!["Iroh RFC 7250 RPK endpoint authentication uses classical Ed25519 signatures (not post-quantum); CNSA 2.0 ML-DSA-87 identity migration is tracked separately".to_owned(), t.to_owned()] }
    pub fn crypto_agility_posture_for_policy(policy: TlsKexPolicy) -> CryptoAgilityDescriptor { mk! { CryptoAgilityDescriptor { schema: CRYPTO_AGILITY_POSTURE_SCHEMA.to_owned(), signature_algorithm: DomainSignatureAlgorithm::Ed25519, tls_kex_policy: policy, tls_provider: IROH_TLS_PROVIDER.to_owned(), non_claims: crypto_agility_non_claims(policy) } } }
    fn tls_crypto_provider(policy: TlsKexPolicy) -> Arc<rustls::crypto::CryptoProvider> { let b = rustls::crypto::aws_lc_rs::default_provider(); Arc::new(rustls::crypto::CryptoProvider { cipher_suites: b.cipher_suites, kx_groups: kx_groups_for_policy(policy), signature_verification_algorithms: ED25519_SIG_ALGS, secure_random: b.secure_random, key_provider: b.key_provider }) }
    fn build_transport_config() -> Arc<noq::TransportConfig> { let mut tc = noq::TransportConfig::default(); tc.keep_alive_interval(Some(QUIC_KEEP_ALIVE)); if let Ok(idle) = noq::IdleTimeout::try_from(QUIC_IDLE_TIMEOUT) { tc.max_idle_timeout(Some(idle)); } Arc::new(tc) }
    fn build_client_config(secret: &SecretKey, alpn: &[u8], policy: TlsKexPolicy) -> Result<noq::ClientConfig, CliError> { let mut tls = rustls::ClientConfig::builder_with_provider(tls_crypto_provider(policy)).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| te(format!("rustls client protocol config: {e}")))?.dangerous().with_custom_certificate_verifier(Arc::new(RpkServerVerifier)).with_client_cert_resolver(Arc::new(RpkResolver::new(secret))); tls.enable_sni = false; tls.alpn_protocols = vec![alpn.to_vec()]; let mut cc = noq::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(|e| te(format!("noq client TLS config: {e}")))?)); cc.transport_config(build_transport_config()); Ok(cc) }
    fn build_server_config(secret: &SecretKey, allowed: Arc<BTreeSet<EndpointId>>, policy: TlsKexPolicy) -> Result<noq::ServerConfig, CliError> { let mut tls = rustls::ServerConfig::builder_with_provider(tls_crypto_provider(policy)).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| te(format!("rustls server protocol config: {e}")))?.with_client_cert_verifier(Arc::new(RpkClientVerifier { allowed })).with_cert_resolver(Arc::new(RpkResolver::new(secret))); tls.alpn_protocols = vec![IROH_RAFT_ALPN.to_vec(), IROH_CTRL_ALPN.to_vec()]; let mut sc = noq::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).map_err(|e| te(format!("noq server TLS config: {e}")))?)); sc.transport_config(build_transport_config()); Ok(sc) }
    async fn write_frame(send: &mut noq::SendStream, payload: &[u8]) -> Result<(), String> { let len = u32::try_from(payload.len()).map_err(|_| "frame too large".to_owned())?; send.write_all(&len.to_be_bytes()).await.map_err(|e| format!("quic write len: {e}"))?; send.write_all(payload).await.map_err(|e| format!("quic write body: {e}"))?; send.finish().map_err(|e| format!("quic finish: {e}")) }
    async fn read_frame(recv: &mut noq::RecvStream, max_bytes: usize) -> Result<Vec<u8>, String> { let mut lb = [0u8; 4]; recv.read_exact(&mut lb).await.map_err(|e| format!("quic read len: {e}"))?; let len = usize::try_from(u32::from_be_bytes(lb)).unwrap_or(usize::MAX); if len == 0 || len > max_bytes { return Err(format!("invalid QUIC frame length {len} (max {max_bytes})")); } let mut buf = vec![0u8; len]; recv.read_exact(&mut buf).await.map_err(|e| format!("quic read body: {e}"))?; Ok(buf) }
    fn verified_remote_endpoint_id(conn: &noq::Connection) -> Option<EndpointId> { extract_spki_endpoint_id(conn.peer_identity()?.downcast::<Vec<CertificateDer<'static>>>().ok()?.first()?) }
    fn negotiated_alpn(conn: &noq::Connection) -> Option<IrohAlpn> { match conn.handshake_data()?.downcast::<HandshakeData>().ok()?.protocol.as_deref() { Some(IROH_RAFT_ALPN) => Some(IrohAlpn::Raft), Some(IROH_CTRL_ALPN) => Some(IrohAlpn::Ctrl), _ => None } }
    async fn roundtrip_on_conn(conn: &noq::Connection, payload: &[u8]) -> Result<Vec<u8>, String> { let (mut s, mut r) = conn.open_bi().await.map_err(|e| format!("quic open_bi: {e}"))?; write_frame(&mut s, payload).await?; read_frame(&mut r, MAX_IROH_FRAME_BYTES).await }
    async fn exchange_bi_frame(endpoint: &noq::Endpoint, client_cfg: noq::ClientConfig, peer: &IrohPeerSpec, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, String> { let sn = encode_server_name(peer.endpoint_id); tokio::time::timeout(timeout, async { let conn = endpoint.connect_with(client_cfg, peer.addr, &sn).map_err(|e| format!("quic connect_with: {e}"))?.await.map_err(|e| format!("quic handshake failed: {e}"))?; let resp = roundtrip_on_conn(&conn, payload).await?; conn.close(0u32.into(), b"done"); Ok::<Vec<u8>, String>(resp) }).await.map_err(|_| format!("quic RPC timed out after {}ms", timeout.as_millis()))? }
    fn pooled_cached_timeout(timeout: Duration) -> Duration { let half = timeout / 2; let upper = Duration::from_millis(750).min(half); let lower = Duration::from_millis(250).min(upper); (timeout / 3).clamp(lower, upper).max(Duration::from_millis(1).min(timeout)) }
    async fn exchange_pooled_frame(pc: PooledClient, peer: &IrohPeerSpec, payload: &[u8], timeout: Duration) -> Result<Vec<u8>, String> { let (key, sn) = ((peer.endpoint_id, pc.alpn_tag), encode_server_name(peer.endpoint_id)); let cached_timeout = pooled_cached_timeout(timeout); tokio::time::timeout(timeout, async { let retried = match pc.pool.get(key).await { PoolLookup::Hit(conn) => { if let Ok(Ok(resp)) = tokio::time::timeout(cached_timeout, roundtrip_on_conn(&conn, payload)).await { pc.stats.pool_hits.fetch_add(1, Ordering::Relaxed); return Ok(resp); } conn.close(1u32.into(), b"stale_evict"); pc.pool.evict(key, conn.stable_id()).await; true } PoolLookup::EvictedClosed => true, PoolLookup::Miss => false }; let conn = pc.endpoint.connect_with(pc.client_cfg, peer.addr, &sn).map_err(|e| format!("quic connect_with: {e}"))?.await.map_err(|e| format!("quic handshake failed: {e}"))?; pc.stats.pool_connects.fetch_add(1, Ordering::Relaxed); if retried { pc.stats.pool_reconnects.fetch_add(1, Ordering::Relaxed); } let sid = conn.stable_id(); pc.pool.put(key, conn.clone()).await; match roundtrip_on_conn(&conn, payload).await { Ok(resp) => Ok::<Vec<u8>, String>(resp), Err(e) => { conn.close(1u32.into(), b"rpc_err"); pc.pool.evict(key, sid).await; Err(e) } } }).await.map_err(|_| format!("quic RPC timed out after {}ms", timeout.as_millis()))? }
    async fn handle_inbound_connection(incoming: noq::Incoming, allowed: Arc<BTreeSet<EndpointId>>, tx: mpsc::UnboundedSender<InboundIrohCall>) { let Ok(Ok(conn)) = tokio::time::timeout(RAFT_RPC_TIMEOUT, incoming).await else { return; }; let Some(remote_id) = verified_remote_endpoint_id(&conn) else { conn.close(403u32.into(), b"unauthenticated"); return; }; if !allowed.contains(&remote_id) { conn.close(403u32.into(), b"peer_not_allowlisted"); return; } let Some(alpn) = negotiated_alpn(&conn) else { conn.close(400u32.into(), b"unsupported_alpn"); return; }; let remote_hex = remote_id.to_string(); while let Ok((mut send, mut recv)) = conn.accept_bi().await { let (tx_c, rem_c) = (tx.clone(), remote_hex.clone()); tokio::spawn(async move { let Ok(payload) = read_frame(&mut recv, MAX_IROH_FRAME_BYTES).await else { return; }; let reply_bytes = if alpn == IrohAlpn::Ctrl && let Some(direct) = try_handle_stateless_ctrl(&payload).await { direct } else { let (rtx, rrx) = oneshot::channel(); if tx_c.send(mk! { InboundIrohCall { alpn, remote_endpoint_id: rem_c, payload, reply: rtx } }).is_err() { json!({"ok": false, "error": "server shutting down"}).to_string().into_bytes() } else { tokio::time::timeout(Duration::from_secs(10), rrx).await.ok().and_then(Result::ok).unwrap_or_else(|| json!({"ok": false, "error": "handler timed out"}).to_string().into_bytes()) } }; let _ = write_frame(&mut send, &reply_bytes).await; }); } }
    async fn try_handle_stateless_ctrl(payload: &[u8]) -> Option<Vec<u8>> { let val: Value = serde_json::from_slice(payload).ok()?; match val.get("action").and_then(Value::as_str)? { "compute-offer" => Some(tokio::task::spawn_blocking(|| read_local_compute_offer_cached(DEFAULT_COMPUTE_OFFER_PATH, false)).await.unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()})).to_string().into_bytes()), "pull-cas" => { let req = match serde_json::from_value::<PullCasRequest>(val) { Ok(r) => r, Err(e) => return Some(json!({"schema": IROH_PULL_CAS_SCHEMA, "ok": false, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "error": format!("invalid pull-cas request: {e}")}).to_string().into_bytes()) }; Some(tokio::task::spawn_blocking(move || execute_local_pull_cas(&req)).await.unwrap_or_else(|e| json!({"schema": IROH_PULL_CAS_SCHEMA, "ok": false, "error": e.to_string()})).to_string().into_bytes()) } "promote-store" => Some(ctrl_blocking(val, IROH_PROMOTE_STORE_SCHEMA, execute_local_promote_store).await), "flip-gen" => Some(ctrl_blocking(val, IROH_FLIP_GEN_SCHEMA, execute_local_flip_gen).await), _ => None } }
    async fn ctrl_blocking<T: serde::de::DeserializeOwned + Send + 'static>(val: Value, schema: &'static str, f: fn(&T) -> Result<Value, String>) -> Vec<u8> { let out = match serde_json::from_value::<T>(val) { Ok(r) => tokio::task::spawn_blocking(move || f(&r)).await.unwrap_or_else(|e| Err(e.to_string())), Err(e) => Err(format!("invalid request: {e}")) }; out.unwrap_or_else(|e| json!({"schema": schema, "ok": false, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "error": e})).to_string().into_bytes() }
    impl IrohRuntimeHandle {
        pub fn start(secret_key_file: &str, bind_raw: Option<&str>, peer_args: &[String], tls_kex_policy: TlsKexPolicy) -> Result<(Self, mpsc::UnboundedReceiver<InboundIrohCall>), CliError> {
            let (secret, bind_addr): (SecretKey, SocketAddr) = (load_secret_key_file(secret_key_file)?, bind_raw.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("127.0.0.1:0").parse().map_err(|e| te(format!("invalid --iroh-bind socket address: {e}")))?);
            let (mut peers, mut allowed_set, local_id) = (Vec::with_capacity(peer_args.len()), BTreeSet::new(), secret.public());
            allowed_set.insert(local_id);
            for raw in peer_args { let spec = parse_iroh_peer(raw)?; allowed_set.insert(spec.endpoint_id); peers.push(spec); }
            let allowed = Arc::new(allowed_set);
            let (server_cfg, client_raft, client_ctrl) = (build_server_config(&secret, Arc::clone(&allowed), tls_kex_policy)?, build_client_config(&secret, IROH_RAFT_ALPN, tls_kex_policy)?, build_client_config(&secret, IROH_CTRL_ALPN, tls_kex_policy)?);
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().thread_name("kiln2-iroh").build().map_err(|e| te(format!("tokio runtime init failed: {e}")))?;
            let (endpoint, bound_addr) = rt.block_on(async { let ep = noq::Endpoint::server(server_cfg, bind_addr).map_err(|e| te(format!("bind Iroh QUIC socket {bind_addr}: {e}")))?; let b = ep.local_addr().map_err(|e| te(format!("query bound Iroh QUIC addr: {e}")))?; Ok::<_, CliError>((ep, b)) })?;
            let ((tx, rx), accept_ep) = (mpsc::unbounded_channel(), endpoint.clone());
            rt.spawn(async move { while let Some(incoming) = accept_ep.accept().await { tokio::spawn(handle_inbound_connection(incoming, Arc::clone(&allowed), tx.clone())); } });
            let (pool, (offers_cache, _)) = (QuicConnPool::spawn(&rt), watch::channel(Arc::new(None)));
            Ok((mk! { Self { rt: Some(rt), endpoint, client_raft, client_ctrl, pool, stats: Arc::new(IrohPoolCounters::default()), offers_cache, endpoint_id_hex: local_id.to_string(), bound_addr, peers, tls_kex_policy } }, rx))
        }
        pub fn endpoint_id_hex(&self) -> &str { &self.endpoint_id_hex }
        pub fn peers(&self) -> &[IrohPeerSpec] { &self.peers }
        pub fn pool_stats(&self) -> IrohPoolStatsSnapshot { self.stats.snapshot() }
        pub fn record_wire_bytes_saved(&self, bytes: u64) { self.stats.wire_bytes_saved.fetch_add(bytes, Ordering::Relaxed); }
        pub fn status_json(&self) -> Value {
            let (posture, ps) = (crypto_agility_posture_for_policy(self.tls_kex_policy), self.stats.snapshot());
            let peer_rows: Vec<Value> = self.peers.iter().map(|p| json!({ "endpoint_id": p.endpoint_id_hex, "addr": p.addr.to_string() })).collect();
            json!({ "schema": IROH_STATUS_SCHEMA, "enabled": true, "endpoint_id": self.endpoint_id_hex, "bound_addrs": [self.bound_addr.to_string()], "alpns": [String::from_utf8_lossy(IROH_RAFT_ALPN), String::from_utf8_lossy(IROH_CTRL_ALPN)], "peers": peer_rows, "transport": IROH_TRANSPORT_TAG, "raft_wire_framing": "K2R2-binary-pooled", "quic_pool": ps, "tls_provider": posture.tls_provider, "tls_kex_policy": posture.tls_kex_policy.as_str(), "offered_kx_groups": posture.tls_kex_policy.offered_named_groups(), "pq_kex_enabled": posture.tls_kex_policy.offers_post_quantum_kex(), "strict_pq_kex": posture.tls_kex_policy.is_strict_pq(), "identity_signature_algorithm": posture.signature_algorithm.wire_id(), "non_claims": posture.non_claims })
        }
        fn pooled_client(&self, alpn_tag: u8) -> PooledClient { mk! { PooledClient { endpoint: self.endpoint.clone(), client_cfg: if alpn_tag == 0 { self.client_raft.clone() } else { self.client_ctrl.clone() }, pool: self.pool.clone(), stats: Arc::clone(&self.stats), alpn_tag } } }
        pub async fn raft_rpc_async(&self, peer: &IrohPeerSpec, method: &str, path: &str, query: &str, body: Vec<u8>, timeout: Duration) -> Option<(u16, String)> {
            let payload = encode_raft_wire_req(method, path, query, &body).ok()?;
            let (legacy_est, wire_sz) = (u64::try_from(body.len()).unwrap_or(0).saturating_mul(3), u64::try_from(payload.len()).unwrap_or(0));
            if legacy_est > wire_sz { self.stats.wire_bytes_saved.fetch_add(legacy_est - wire_sz, Ordering::Relaxed); }
            let (pc, peer_c) = (self.pooled_client(0), peer.clone());
            let raw = self.rt.as_ref()?.spawn(async move { exchange_pooled_frame(pc, &peer_c, &payload, timeout).await }).await.ok()?.ok()?;
            let resp: IrohRaftResponse = serde_json::from_slice(&raw).ok()?;
            if resp.status == 400 && resp.body.contains("invalid iroh raft frame") { let (leg, pc2, p2) = (serde_json::to_vec(&mk! { IrohRaftRequest { method: method.to_owned(), path: path.to_owned(), query: query.to_owned(), body } }).ok()?, self.pooled_client(0), peer.clone()); let raw2 = self.rt.as_ref()?.spawn(async move { exchange_pooled_frame(pc2, &p2, &leg, timeout).await }).await.ok()?.ok()?; let r2: IrohRaftResponse = serde_json::from_slice(&raw2).ok()?; return Some((r2.status, r2.body)); }
            Some((resp.status, resp.body))
        }
        pub async fn fetch_peer_offers_async(&self, force_fresh: bool) -> Vec<Value> {
            if !force_fresh { let snap = Arc::clone(&self.offers_cache.borrow()); if let Some((ts, cached)) = snap.as_ref() && ts.elapsed() < OFFER_CACHE_TTL { return cached.clone(); } }
            let Some(rt) = self.rt.as_ref() else { return Vec::new(); };
            let (req_bytes, tasks): (Vec<u8>, Vec<(usize, PooledClient, IrohPeerSpec)>) = (serde_json::to_vec(&json!({"action": "compute-offer"})).unwrap_or_default(), self.peers.iter().enumerate().map(|(i, p)| (i, self.pooled_client(1), p.clone())).collect());
            let out = rt.spawn(async move {
                let (mut set, total) = (tokio::task::JoinSet::new(), tasks.len());
                for (idx, pc, p) in tasks {
                    let payload = req_bytes.clone();
                    set.spawn(async move { let src = format!("iroh-quic:{}", p.endpoint_id_hex); let row = match exchange_pooled_frame(pc, &p, &payload, RAFT_RPC_TIMEOUT).await.and_then(|raw| serde_json::from_slice::<Value>(&raw).map_err(|e| e.to_string())) { Ok(v) => json!({ "endpoint_id": p.endpoint_id_hex, "addr": p.addr.to_string(), "source": src, "ok": v.get("ok").and_then(Value::as_bool).unwrap_or(false), "path": v.get("path").cloned().unwrap_or(Value::Null), "blake3": v.get("blake3").cloned().unwrap_or(Value::Null), "age_secs": v.get("age_secs").cloned().unwrap_or(Value::Null), "offer": v.get("offer").cloned().unwrap_or(Value::Null), "probe_offer": v.get("probe_offer").cloned().unwrap_or(Value::Null), "free_storage_mib": v.get("free_storage_mib").cloned().unwrap_or(Value::Null), "cgroup_v2_delegated": v.get("cgroup_v2_delegated").cloned().unwrap_or(Value::Null), "error": v.get("error").cloned().unwrap_or(Value::Null) }), Err(err) => json!({ "endpoint_id": p.endpoint_id_hex, "addr": p.addr.to_string(), "source": src, "ok": false, "path": DEFAULT_COMPUTE_OFFER_PATH, "blake3": Value::Null, "age_secs": Value::Null, "offer": Value::Null, "error": err }) }; (idx, row) });
                }
                let mut rows = Vec::with_capacity(total);
                while let Some(res) = set.join_next().await { if let Ok(r) = res { rows.push(r); } }
                rows.sort_by_key(|(i, _)| *i); rows.into_iter().map(|(_, v)| v).collect::<Vec<Value>>()
            }).await.unwrap_or_default();
            let _ = self.offers_cache.send(Arc::new(Some((Instant::now(), out.clone())))); out
        }
    }
    pub fn disabled_iroh_status_json() -> Value { let posture = crypto_agility_posture_for_policy(TlsKexPolicy::HybridX25519MlKem768Preferred); json!({ "schema": IROH_STATUS_SCHEMA, "enabled": false, "endpoint_id": Value::Null, "bound_addrs": [], "alpns": [], "peers": [], "transport": IROH_TRANSPORT_TAG, "tls_provider": posture.tls_provider, "tls_kex_policy": posture.tls_kex_policy.as_str(), "offered_kx_groups": posture.tls_kex_policy.offered_named_groups(), "pq_kex_enabled": posture.tls_kex_policy.offers_post_quantum_kex(), "strict_pq_kex": posture.tls_kex_policy.is_strict_pq(), "identity_signature_algorithm": posture.signature_algorithm.wire_id(), "non_claims": posture.non_claims }) }
    pub fn read_local_compute_offer_cached(path: &str, force_fresh: bool) -> Value { static LOCAL_OFFER_CACHE: OnceLock<watch::Sender<Option<(Instant, String, Value)>>> = OnceLock::new(); let cache = LOCAL_OFFER_CACHE.get_or_init(|| watch::channel(None).0); if !force_fresh { let snap = cache.borrow().clone(); if let Some((ts, p, v)) = snap && p == path && ts.elapsed() < OFFER_CACHE_TTL { return v; } } let val = read_local_compute_offer(path); let _ = cache.send_replace(Some((Instant::now(), path.to_owned(), val.clone()))); val }
    pub fn read_local_compute_offer(path: &str) -> Value { let bytes = match fs::read(path) { Ok(b) => b, Err(e) => return json!({ "schema": IROH_COMPUTE_OFFER_SCHEMA, "ok": false, "path": path, "blake3": Value::Null, "age_secs": Value::Null, "offer": Value::Null, "error": format!("read failed: {e}") }) }; let digest = Blake3Hex64::hash_bytes(&bytes).to_wire(); let offer: Value = match serde_json::from_slice(&bytes) { Ok(v) => v, Err(e) => return json!({ "schema": IROH_COMPUTE_OFFER_SCHEMA, "ok": false, "path": path, "blake3": digest, "age_secs": Value::Null, "offer": Value::Null, "error": format!("invalid offer JSON: {e}") }) }; let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()); let mtime_age = fs::metadata(path).ok().and_then(|m| m.modified().ok()).and_then(|mt| SystemTime::now().duration_since(mt).ok()).map(|d| d.as_secs()); let age_secs = offer.get("observed_at_secs").and_then(Value::as_u64).map(|obs| now_secs.saturating_sub(obs)).or_else(|| offer.get("observed_at_ms").and_then(Value::as_u64).map(|ms| now_secs.saturating_sub(ms / 1_000))).or(mtime_age); let cgroup_v2_delegated = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").is_ok_and(|s| !s.trim().is_empty()); json!({ "schema": IROH_COMPUTE_OFFER_SCHEMA, "ok": true, "path": path, "blake3": digest, "age_secs": age_secs, "offer": offer, "probe_offer": query_local_molten_compute_offer(), "free_storage_mib": query_local_free_storage_mib(), "cgroup_v2_delegated": cgroup_v2_delegated, "error": Value::Null }) }
    fn query_local_molten_compute_offer() -> Value { let env_bin = std::env::var("MOLTEN_BIN").ok().filter(|s| !s.trim().is_empty()); for exe in env_bin.as_deref().into_iter().chain(["molten", "/run/current-system/sw/bin/molten"]) { if let Ok(out) = run_checked_command(exe, &["compute", "offers", "--json"]) && out.status.success() && let Ok(val) = serde_json::from_slice::<Value>(&out.stdout) { return val; } } Value::Null }
    fn query_local_free_storage_mib() -> u64 { let args = ["-f", "-c", "%a:%S", "/"]; let Ok(out) = run_checked_command("/run/current-system/sw/bin/stat", &args).or_else(|_| run_checked_command("stat", &args)) else { return 0; }; if !out.status.success() { return 0; } let text = String::from_utf8_lossy(&out.stdout); let Some((b_raw, s_raw)) = text.trim().split_once(':') else { return 0; }; let (Ok(blocks), Ok(bsize)) = (b_raw.parse::<u128>(), s_raw.parse::<u128>()) else { return 0; }; u64::try_from(blocks.saturating_mul(bsize) / 1_048_576).unwrap_or(u64::MAX) }
    pub fn collect_local_drift_metadata() -> (String, Option<String>, Vec<Value>) { static BIN_META: OnceLock<(String, Option<String>)> = OnceLock::new(); let (bin_path, bin_b3) = BIN_META.get_or_init(|| { let exe = std::env::current_exe().ok().map(|p| fs::canonicalize(&p).unwrap_or(p)); (exe.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(), exe.as_ref().and_then(|p| fs::read(p).ok()).map(|bytes| Blake3Hex64::hash_bytes(&bytes).to_wire())) }); (bin_path.clone(), bin_b3.clone(), query_local_systemd_services()) }
    fn run_checked_command(exe: &str, args: &[&str]) -> std::io::Result<std::process::Output> { run_checked_command_timeout(exe, args, Duration::from_secs(2)) }
    fn run_checked_command_timeout(exe: &str, args: &[&str], timeout: Duration) -> std::io::Result<std::process::Output> { let mut cmd = Command::new(exe); cmd.args(args); cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()); let mut child = cmd.spawn()?; let out_t = child.stdout.take().map(|mut r| std::thread::spawn(move || { let mut b = Vec::new(); let _ = r.read_to_end(&mut b); b })); let err_t = child.stderr.take().map(|mut r| std::thread::spawn(move || { let mut b = Vec::new(); let _ = r.read_to_end(&mut b); b })); let start = Instant::now(); loop { match child.try_wait()? { Some(status) => return Ok(std::process::Output { status, stdout: out_t.and_then(|t| t.join().ok()).unwrap_or_default(), stderr: err_t.and_then(|t| t.join().ok()).unwrap_or_default() }), None if start.elapsed() >= timeout => { let _ = child.kill(); let _ = child.wait(); return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "subprocess timed out")); } None => std::thread::sleep(Duration::from_millis(20)) } } }
    fn query_local_systemd_services() -> Vec<Value> { let mut args = vec!["show"]; args.extend(CORE_DRIFT_SERVICES); args.push("--property=Id,ActiveState,SubState,NRestarts,FragmentPath,DropInPaths,ExecStart"); let Ok(out) = run_checked_command("systemctl", &args) else { return Vec::new(); }; if !out.status.success() { return Vec::new(); } String::from_utf8_lossy(&out.stdout).trim().split("\n\n").filter(|b| !b.trim().is_empty()).map(parse_systemd_block).collect() }
    fn parse_systemd_block(block: &str) -> Value { let (mut id, mut active, mut sub, mut n_restarts, mut frag, mut dropin, mut exec) = (String::new(), String::new(), String::new(), -1i64, String::new(), String::new(), String::new()); for (k, v) in block.lines().filter_map(|l| l.trim().split_once('=')) { match k { "Id" => v.clone_into(&mut id), "ActiveState" => v.clone_into(&mut active), "SubState" => v.clone_into(&mut sub), "NRestarts" => n_restarts = v.parse::<i64>().unwrap_or(-1), "FragmentPath" => v.clone_into(&mut frag), "DropInPaths" => v.clone_into(&mut dropin), "ExecStart" => v.clone_into(&mut exec), _ => {} } } json!({ "id": id, "active_state": active, "sub_state": sub, "n_restarts": n_restarts, "fragment_path": frag, "dropin_paths": dropin, "exec_start": exec }) }
    fn validate_cas_allowed_path(raw: &str, label: &str) -> Result<String, String> { safe_path_under(raw, label, &["/mantle/store/", "/var/lib/kiln2/cas/"]) }
    fn safe_path_under(raw: &str, label: &str, prefixes: &[&str]) -> Result<String, String> { let t = raw.trim(); let (fh, fu) = (concat!("/", "home", "/"), concat!("/", "Users", "/")); if t.is_empty() || has_secret(t) || has_forbidden_control_byte(t.as_bytes()) || t.contains("..") || t.contains('\\') || t.contains(fh) || t.contains(fu) { return Err(format!("invalid or forbidden {label} path")); } else if !prefixes.iter().any(|p| t.starts_with(p) && t.len() > p.len()) { return Err(format!("{label} must be under {}", prefixes.join(" or "))); } else if !Path::new(t).components().all(|c| matches!(c, Component::RootDir | Component::Normal(_))) { return Err(format!("{label} contains disallowed path components")); } Ok(SafeAbsPath::parse(t).map_err(|_| format!("{label} failed SafeAbsPath check"))?.as_str().to_owned()) }
    fn store_entry_dir(raw: &str) -> Result<String, String> { let p = safe_path_under(raw, "store_dir", &["/mantle/store/", "/var/lib/kiln2/releases/"])?; match p.strip_prefix("/mantle/store/").or_else(|| p.strip_prefix("/var/lib/kiln2/releases/")) { Some(e) if p == raw.trim() && !e.is_empty() && !e.starts_with(['.', '-']) && e.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b)) => Ok(p), _ => Err("store_dir must be a single /mantle/store/<entry> or /var/lib/kiln2/releases/<entry> directory".to_owned()) } }
    fn parse_hex64(raw: &str, label: &str) -> Result<String, String> { Blake3Hex64::parse(&raw.trim().to_ascii_lowercase()).ok().filter(|h| !h.is_repeated_byte_placeholder()).map(|h| h.to_hex()).ok_or_else(|| format!("invalid or placeholder 64-hex {label}")) }
    fn verify_digest(bytes: &[u8], target_hex: &str) -> Result<String, String> { let got = Blake3Hex64::hash_bytes(bytes).to_hex(); if got == target_hex { Ok(got) } else { Err(format!("BLAKE3 mismatch: expected {target_hex}, got {got}")) } }
    fn mantle_bin() -> &'static str { if Path::new("/run/current-system/sw/bin/mantle").is_file() { "/run/current-system/sw/bin/mantle" } else { "mantle" } }
    fn run_ok(exe: &str, args: &[&str]) -> Result<String, String> { let sw = format!("/run/current-system/sw/bin/{exe}"); let bin = if !exe.starts_with('/') && Path::new(&sw).is_file() { sw.as_str() } else { exe }; let o = run_checked_command_timeout(bin, args, Duration::from_secs(30)).map_err(|e| format!("{exe} spawn failed: {e}"))?; let txt = format!("{} {}", String::from_utf8_lossy(&o.stdout).trim(), String::from_utf8_lossy(&o.stderr).trim()).trim().to_owned(); if o.status.success() { Ok(txt) } else { Err(format!("{exe} failed: {txt}")) } }
    const fn hex_nibble(b: u8) -> Option<u8> { match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None } }
    fn decode_hex_arr<const N: usize>(raw: &str) -> Option<[u8; N]> { let b = raw.trim().as_bytes(); if b.len() != N * 2 { return None; } let mut out = [0u8; N]; for (dst, pair) in out.iter_mut().zip(b.chunks_exact(2)) { *dst = (hex_nibble(*pair.first()?)? << 4) | hex_nibble(*pair.get(1)?)?; } Some(out) }
    fn encode_hex_lower(bytes: &[u8]) -> String { const HEX: &[u8; 16] = b"0123456789abcdef"; let mut s = String::with_capacity(bytes.len() * 2); for &b in bytes { s.push(char::from(*HEX.get(usize::from(b >> 4)).unwrap_or(&b'0'))); s.push(char::from(*HEX.get(usize::from(b & 0x0f)).unwrap_or(&b'0'))); } s }
    fn deploy_cap_signing_bytes(version: u32, action: &str, store_dir: &str, target_blake3: Option<&str>, expires_at_ms: u64, issuer_pubkey_hex: &str) -> Vec<u8> { format!("kiln2.deploy-cap.v1\0{version}\0{action}\0{store_dir}\0{}\0{expires_at_ms}\0{issuer_pubkey_hex}", target_blake3.unwrap_or("")).into_bytes() }
    pub fn mint_deploy_capability(signing_key_bytes: &[u8; 32], action: &str, store_dir: &str, target_blake3: Option<&str>, expires_at_ms: u64) -> Result<DeployCapabilityToken, String> { if action != "promote-store" && action != "flip-gen" { return Err(format!("unsupported deploy_cap action `{action}`")); } let store = store_entry_dir(store_dir)?; let target = match target_blake3.map(str::trim).filter(|s| !s.is_empty()) { Some(t) => Some(parse_hex64(t, "target_blake3")?), None if action == "promote-store" => return Err("promote-store deploy_cap requires target_blake3".to_owned()), None => None }; let sk = dalek::SigningKey::from_bytes(signing_key_bytes); let issuer_pubkey_hex = encode_hex_lower(sk.verifying_key().as_bytes()); let msg = deploy_cap_signing_bytes(DEPLOY_CAP_VERSION, action, &store, target.as_deref(), expires_at_ms, &issuer_pubkey_hex); let sig = dalek::Signer::sign(&sk, &msg); Ok(mk! { DeployCapabilityToken { version: DEPLOY_CAP_VERSION, action: action.to_owned(), store_dir: store, target_blake3: target, expires_at_ms, issuer_pubkey_hex, signature_hex: encode_hex_lower(&sig.to_bytes()) } }) }
    pub fn verify_deploy_capability(cap: &DeployCapabilityToken, expected_action: &str, expected_store_dir: &str, expected_target_blake3: Option<&str>, now_ms: u64, allowed_pubkeys: &[String]) -> Result<String, String> { if cap.version != DEPLOY_CAP_VERSION { return Err(format!("unsupported deploy_cap version {}", cap.version)); } else if (expected_action != "promote-store" && expected_action != "flip-gen") || cap.action != expected_action { return Err(format!("deploy_cap action mismatch: expected {expected_action}, got {}", cap.action)); } else if cap.store_dir != expected_store_dir || has_forbidden_control_byte(cap.store_dir.as_bytes()) { return Err("deploy_cap store_dir mismatch".to_owned()); } else if cap.expires_at_ms == 0 || now_ms > cap.expires_at_ms { return Err("deploy_cap expired".to_owned()); } let cap_target = match cap.target_blake3.as_deref().map(str::trim).filter(|s| !s.is_empty()) { Some(t) => Some(parse_hex64(t, "deploy_cap.target_blake3")?), None => None }; if let Some(want) = expected_target_blake3 { let norm_want = parse_hex64(want, "expected_target_blake3")?; if cap_target.as_deref() != Some(norm_want.as_str()) { return Err("deploy_cap target_blake3 mismatch".to_owned()); } } let issuer = parse_hex64(&cap.issuer_pubkey_hex, "deploy_cap.issuer_pubkey_hex")?; if !allowed_pubkeys.iter().any(|k| parse_hex64(k, "allowed_pubkey").is_ok_and(|n| n == issuer)) { return Err(format!("deploy_cap issuer_pubkey_hex {issuer} not allowlisted")); } let pk_bytes: [u8; 32] = decode_hex_arr(&issuer).ok_or_else(|| "invalid deploy_cap issuer pubkey hex".to_owned())?; let sig_bytes: [u8; 64] = decode_hex_arr(&cap.signature_hex).ok_or_else(|| "invalid 128-hex deploy_cap signature_hex".to_owned())?; let vk = dalek::VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "malformed deploy_cap Ed25519 issuer pubkey".to_owned())?; let msg = deploy_cap_signing_bytes(cap.version, &cap.action, &cap.store_dir, cap_target.as_deref(), cap.expires_at_ms, &issuer); dalek::Verifier::verify(&vk, &msg, &dalek::Signature::from_bytes(&sig_bytes)).map_err(|_| "deploy_cap Ed25519 signature verification failed".to_owned())?; Ok(issuer) }
    fn read_trusted_pubkeys_file(path: &str) -> Result<Vec<String>, String> { #[derive(Deserialize)] struct TrustedPubkeysFile { ed25519_public_keys: Vec<String> } let raw = fs::read(path).map_err(|e| format!("read trusted pubkeys `{path}` failed: {e}"))?; serde_json::from_slice::<TrustedPubkeysFile>(&raw).map(|c| c.ed25519_public_keys).map_err(|e| format!("parse trusted pubkeys `{path}` failed: {e}")) }
    fn verify_trusted_pubkey_in_file(pk: &str, path: &str) -> Result<String, String> { let norm = pk.trim().to_ascii_lowercase(); if norm.len() != 64 { return Err("invalid or placeholder 64-hex trusted_pubkey".to_owned()); } let want = parse_hex64(&norm, "trusted_pubkey")?; if read_trusted_pubkeys_file(path)?.iter().any(|k| { let s = k.trim().to_ascii_lowercase(); s.len() == 64 && parse_hex64(&s, "trusted_pubkey").is_ok_and(|n| n == want) }) { Ok(want) } else { Err(format!("trusted_pubkey {want} not allowlisted in {path}")) } }
    fn enforce_deploy_cap(cap: Option<&DeployCapabilityToken>, action: &str, store_dir: &str, target_blake3: Option<&str>, pubkeys_path: &str, require_cap: bool) -> Result<bool, String> { let Some(c) = cap else { return if require_cap { Err(format!("deploy_cap required for {action} when KILN2_REQUIRE_DEPLOY_CAP=1")) } else { Ok(false) }; }; let now_ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis())).unwrap_or(u64::MAX); let allowed = read_trusted_pubkeys_file(pubkeys_path)?; verify_deploy_capability(c, action, store_dir, target_blake3, now_ms, &allowed)?; Ok(true) }
    fn verify_provenance(bin: &str, pk_hex: &str) -> Result<(), String> { let pk = verify_trusted_pubkey_in_file(pk_hex, TRUSTED_PUBKEYS_PATH)?; let o = run_checked_command_timeout(mantle_bin(), &["elf", "verify-provenance", bin, "--trusted-pubkey", &pk, "--json"], Duration::from_secs(30)).map_err(|e| format!("mantle spawn failed: {e}"))?; let verified = serde_json::from_slice::<Value>(&o.stdout).ok().and_then(|v| v.get("verified").and_then(Value::as_bool)) == Some(true); if o.status.success() && verified { Ok(()) } else { Err(format!("mantle elf verify-provenance did not verify {bin}: {} {}", String::from_utf8_lossy(&o.stderr).trim(), String::from_utf8_lossy(&o.stdout).trim())) } }
    struct FlipStageNames { leaf: String, seq: usize }
    impl dfp_shell::StageNameSource for FlipStageNames { fn next_stage_leaf(&mut self) -> String { let s = self.seq; self.seq = s.saturating_add(1); format!(".{}.flip-{}-{s}", self.leaf, std::process::id()) } }
    fn swap_symlink(target: &str, link: &str) -> Result<(), String> { let p = Path::new(link); let (Some(parent), Some(leaf)) = (p.parent(), p.file_name().and_then(std::ffi::OsStr::to_str)) else { return Err(format!("invalid symlink path `{link}`")); }; fs::create_dir_all(parent).map_err(|e| format!("create symlink parent failed: {e}"))?; let dir_file = fs::File::open(parent).map_err(|e| format!("open symlink parent failed: {e}"))?; let mut dir = dfp_shell::UnixDirectory::from_open_directory(dir_file).map_err(|e| format!("invalid symlink parent dir: {e}"))?; let mut names = FlipStageNames { leaf: leaf.to_owned(), seq: 0 }; let req = dfp_shell::SymlinkPublicationRequest { destination_leaf: leaf.to_owned(), target: target.to_owned(), collision_attempt_limit: 8, replacement: dfp_core::ReplacementMode::Replace, durability: dfp_core::DurabilityMode::DurabilityRequired }; match dfp_shell::publish_symlink(&mut dir, &mut names, &req) { Ok(c) if matches!(c.disposition, dfp_core::PublicationDisposition::CommittedAndParentSynchronized | dfp_core::PublicationDisposition::CommittedVisibilityOnly) => Ok(()), Ok(c) => Err(format!("atomic symlink swap failed: {:?}", c.disposition)), Err(e) => Err(format!("invalid symlink swap request: {e:?}")) } }
    fn check_action(got: Option<&str>, want: &str) -> Result<(), String> { if got.is_some_and(|a| a != want) { Err(format!("invalid {want} action")) } else { Ok(()) } }
    pub fn execute_local_promote_store(r: &PromoteStoreRequest) -> Result<Value, String> { check_action(r.action.as_deref(), "promote-store")?; let (staged, store, target, _pk) = (safe_path_under(&r.staged_path, "staged_path", &["/var/lib/kiln2/cas/"])?, store_entry_dir(&r.store_dir)?, parse_hex64(&r.target_blake3, "target_blake3")?, parse_hex64(&r.trusted_pubkey, "trusted_pubkey")?); let cap_ok = enforce_deploy_cap(r.deploy_cap.as_ref(), "promote-store", &store, Some(&target), TRUSTED_PUBKEYS_PATH, std::env::var("KILN2_REQUIRE_DEPLOY_CAP").as_deref() == Ok("1"))?; let bytes = fs::read(&staged).map_err(|e| format!("read staged_path failed: {e}"))?; let verified = verify_digest(&bytes, &target)?; let pk = verify_trusted_pubkey_in_file(&r.trusted_pubkey, TRUSTED_PUBKEYS_PATH)?; let (tmp, dst) = (format!("{store}/bin/.kiln2.promote-{verified}"), format!("{store}/bin/kiln2")); let installed = fs::create_dir_all(format!("{store}/bin")).and_then(|()| fs::write(&tmp, &bytes)).map_err(|e| format!("stage {tmp} failed: {e}")).and_then(|()| run_ok("chmod", &["0755", &tmp])).and_then(|_| verify_provenance(&tmp, &pk)).and_then(|()| fs::rename(&tmp, &dst).map_err(|e| format!("atomic rename failed: {e}"))); if let Err(e) = installed { let _ = fs::remove_file(&tmp); return Err(e); } else if let Ok(d) = fs::File::open(format!("{store}/bin")) { let _ = d.sync_all(); } let (pin_ok, pin_output) = if store.starts_with("/mantle/store/") { match run_ok(mantle_bin(), &["store", "pin", &store, "--owner", "kiln2", "--reason", "kiln2-iroh-promote"]) { Ok(o) => (true, o), Err(e) => (false, e) } } else { (true, "writable_release_dir_under_var_lib_kiln2".to_owned()) }; Ok(json!({ "schema": IROH_PROMOTE_STORE_SCHEMA, "ok": true, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "store_dir": store, "binary_path": dst, "verified_blake3": verified, "provenance_verified": true, "deploy_cap_verified": cap_ok, "pin_ok": pin_ok, "pin_output": pin_output, "error": Value::Null })) }
    pub fn execute_local_flip_gen(r: &FlipGenRequest) -> Result<Value, String> { check_action(r.action.as_deref(), "flip-gen")?; let (store, link, prev, _pk) = (store_entry_dir(&r.store_dir)?, safe_path_under(r.link_path.as_deref().unwrap_or(DEFAULT_GEN_LINK), "link_path", &["/var/lib/kiln2/"])?, safe_path_under(r.prev_link_path.as_deref().unwrap_or(DEFAULT_PREV_GEN_LINK), "prev_link_path", &["/var/lib/kiln2/"])?, parse_hex64(&r.trusted_pubkey, "trusted_pubkey")?); let cap_ok = enforce_deploy_cap(r.deploy_cap.as_ref(), "flip-gen", &store, None, TRUSTED_PUBKEYS_PATH, std::env::var("KILN2_REQUIRE_DEPLOY_CAP").as_deref() == Ok("1"))?; let bin = format!("{store}/bin/kiln2"); if link == prev { return Err("link_path and prev_link_path must differ".to_owned()); } else if !Path::new(&bin).is_file() { return Err(format!("{bin} does not exist")); } else if let Some(pin) = r.deploy_cap.as_ref().and_then(|c| c.target_blake3.as_deref()).map(str::trim).filter(|s| !s.is_empty()) { let bin_bytes = fs::read(&bin).map_err(|e| format!("read {bin} failed: {e}"))?; verify_digest(&bin_bytes, &parse_hex64(pin, "deploy_cap.target_blake3")?)?; } verify_provenance(&bin, &r.trusted_pubkey)?; let prior = fs::read_link(&link).ok().map(|p| p.to_string_lossy().into_owned()); if let Some(p) = prior.as_deref() { swap_symlink(p, &prev)?; } swap_symlink(&store, &link)?; let (restart_scheduled, restart_method) = if !r.restart_service { (false, "none") } else if run_ok("systemctl", &["restart", "--no-block", "kiln2.service"]).is_ok() { (true, "systemctl") } else { std::thread::spawn(|| { std::thread::sleep(Duration::from_millis(150)); std::process::exit(75); }); (true, "systemd_on_failure_exit75") }; Ok(json!({ "schema": IROH_FLIP_GEN_SCHEMA, "ok": true, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "unit_mutations": 0, "store_dir": store, "prior_store_dir": prior, "link_path": link, "prev_link_path": prev, "deploy_cap_verified": cap_ok, "restart_scheduled": restart_scheduled, "restart_method": restart_method, "error": Value::Null })) }
    fn pull_cas_err(dest: &str, target: &str, exec: bool, err: impl Into<String>) -> Value { json!({ "schema": IROH_PULL_CAS_SCHEMA, "ok": false, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "dest_path": dest, "target_blake3": target, "verified_blake3": Value::Null, "bytes": 0, "executable": exec, "mantle_output": Value::Null, "error": err.into() }) }
    struct ValidatedPullCas { dest: String, target_hex: String, ep_hex: String, source_addr: SocketAddr, basis: Option<String> }
    fn validate_pull_cas(req: &PullCasRequest) -> Result<ValidatedPullCas, String> { if req.action.as_deref().is_some_and(|a| a != "pull-cas") { return Err("invalid pull-cas action".to_owned()); } let (dest, target_hex, ep_hex, source_addr) = (validate_cas_allowed_path(&req.dest_path, "dest_path")?, Blake3Hex64::parse(req.target_blake3.trim()).map(|h| h.to_hex()).map_err(|_| "invalid or placeholder 64-hex target_blake3".to_owned())?, Blake3Hex64::parse(req.source_endpoint_id.trim()).map(|h| h.to_hex()).map_err(|_| "invalid or placeholder 64-hex source_endpoint_id".to_owned())?, req.source_addr.trim().parse().map_err(|e| format!("invalid source_addr: {e}"))?); let basis = match req.basis_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) { Some(bp) => { let valid = validate_cas_allowed_path(bp, "basis_path")?; if !Path::new(&valid).is_file() { return Err("basis_path does not exist".to_owned()); } Some(valid) } None => None }; Ok(mk! { ValidatedPullCas { dest, target_hex, ep_hex, source_addr, basis } }) }
    fn invoke_mantle_pull(v: &ValidatedPullCas, req: &PullCasRequest) -> Result<Value, String> { if let Some(parent) = Path::new(&v.dest).parent() { fs::create_dir_all(parent).map_err(|e| format!("mkdir parent failed: {e}"))?; } let mantle_bin = mantle_bin(); let (from_str, min_bps_str, max_bytes_str) = (v.source_addr.to_string(), req.min_savings_bps.to_string(), req.max_payload_bytes.unwrap_or(DEFAULT_MAX_PAYLOAD_BYTES).to_string()); if ArgvSafe::parse(&from_str).is_err() || ArgvSafe::parse(&v.ep_hex).is_err() || ArgvSafe::parse(&v.target_hex).is_err() { return Err("unsafe pull-cas argv".to_owned()); } let mut argv = vec!["store", "delta", "pull", "--transport", "quic", "--from", &from_str, "--endpoint-id", &v.ep_hex, "--target-digest", &v.target_hex, "--output", &v.dest, "--min-savings-bps", &min_bps_str, "--max-payload-bytes", &max_bytes_str, "--json"]; if let Some(bp) = v.basis.as_deref() { argv.push("--base"); argv.push(bp); } let output = run_checked_command_timeout(mantle_bin, &argv, Duration::from_secs(30)).map_err(|e| format!("mantle spawn failed: {e}"))?; if !output.status.success() { return Err(format!("mantle pull failed: {} {}", String::from_utf8_lossy(&output.stderr).trim(), String::from_utf8_lossy(&output.stdout).trim())); } let s = String::from_utf8_lossy(&output.stdout); Ok(serde_json::from_str::<Value>(s.trim()).unwrap_or_else(|_| Value::String(s.trim().to_owned()))) }
    pub fn execute_local_pull_cas(req: &PullCasRequest) -> Value { let v = match validate_pull_cas(req) { Ok(v) => v, Err(e) => return pull_cas_err(&req.dest_path, &req.target_blake3, req.executable, e) }; let mantle_output = match invoke_mantle_pull(&v, req) { Ok(out) => out, Err(e) => return pull_cas_err(&v.dest, &v.target_hex, req.executable, e) }; let bytes = match fs::read(&v.dest) { Ok(b) => b, Err(e) => return pull_cas_err(&v.dest, &v.target_hex, req.executable, format!("read pulled artifact failed: {e}")) }; let verified = Blake3Hex64::hash_bytes(&bytes).to_hex(); if verified != v.target_hex { let _ = fs::remove_file(&v.dest); return pull_cas_err(&v.dest, &v.target_hex, req.executable, format!("BLAKE3 mismatch: expected {}, got {verified}", v.target_hex)); } else if req.executable { let _ = run_checked_command("chmod", &["0755", &v.dest]); } else if let Ok(meta) = fs::metadata(&v.dest) { let mut perms = meta.permissions(); perms.set_readonly(true); let _ = fs::set_permissions(&v.dest, perms); } json!({ "schema": IROH_PULL_CAS_SCHEMA, "ok": true, "transport": IROH_TRANSPORT_TAG, "ssh_invocations": 0, "dest_path": v.dest, "target_blake3": v.target_hex, "verified_blake3": verified, "bytes": bytes.len(), "executable": req.executable, "mantle_output": mantle_output, "error": Value::Null }) }
    pub(crate) fn load_signing_key_bytes(path: &str) -> Result<[u8; 32], CliError> { let t = path.trim(); if t.is_empty() || has_forbidden_control_byte(t.as_bytes()) { return Err(te("invalid --deploy-cap-signing-key-file path")); } let raw = fs::read(t).map_err(|e| te(format!("read signing key `{t}` failed: {e}")))?; if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) { return Ok(arr); } std::str::from_utf8(&raw).ok().and_then(decode_hex_arr::<32>).ok_or_else(|| te("signing key must be 32 raw bytes or 64 hex chars")) }
    pub fn run_iroh_rpc_cli(args: &IrohRpcArgs) -> Result<(Value, bool), CliError> { let (peer, secret) = (parse_iroh_peer(&args.peer)?, match args.secret_key_file.as_deref() { Some(path) => load_secret_key_file(path)?, None => SecretKey::generate() }); let mut req_obj = match args.payload_json.as_deref() { Some(raw) => { if has_secret(raw) { return Err(te("secret-bearing --payload-json rejected")); } match serde_json::from_str::<Value>(raw)? { Value::Object(map) => map, _ => return Err(te("--payload-json must be a JSON object")) } } None => serde_json::Map::new() }; req_obj.insert("action".to_owned(), Value::String(args.action.as_str().to_owned())); if let Some(kp) = args.deploy_cap_signing_key_file.as_deref() { let sk = load_signing_key_bytes(kp)?; let store = req_obj.get("store_dir").and_then(Value::as_str).ok_or_else(|| te("--deploy-cap-signing-key-file requires store_dir in --payload-json"))?.to_owned(); let target = req_obj.get("target_blake3").and_then(Value::as_str).map(str::to_owned); let now_ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis())).unwrap_or(u64::MAX); let exp_ms = now_ms.saturating_add(args.deploy_cap_ttl_secs.clamp(1, 3_600).saturating_mul(1_000)); let cap = mint_deploy_capability(&sk, args.action.as_str(), &store, target.as_deref(), exp_ms).map_err(te)?; req_obj.insert("deploy_cap".to_owned(), serde_json::to_value(&cap)?); } let (payload, client_cfg, bind_addr, timeout) = (serde_json::to_vec(&Value::Object(req_obj))?, build_client_config(&secret, IROH_CTRL_ALPN, args.tls_kex_policy.into_domain())?, match peer.addr.ip() { IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0) }, Duration::from_millis(args.timeout_ms.max(100))); let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().map_err(|e| te(format!("tokio runtime init failed: {e}")))?; let resp_res = rt.block_on(async { let ep = noq::Endpoint::client(bind_addr).map_err(|e| format!("create client QUIC endpoint: {e}"))?; let out = exchange_bi_frame(&ep, client_cfg, &peer, &payload, timeout).await; ep.close(0u32.into(), b"done"); out }); rt.shutdown_background(); let val: Value = serde_json::from_slice(&resp_res.map_err(te)?)?; let ok = val.get("ok").and_then(Value::as_bool).unwrap_or_else(|| val.get("status").and_then(Value::as_str) == Some("ok") || val.get("error").is_none()); Ok((val, ok)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave42_quic_conn_pool_actor_handles_concurrent_ops() -> Result<(), Box<dyn std::error::Error>>
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let pool = QuicConnPool::spawn(&rt);
        let key: PoolKey = (SecretKey::generate().public(), 0);
        rt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..16usize {
                let p = pool.clone();
                set.spawn(async move {
                    assert!(matches!(p.get(key).await, PoolLookup::Miss));
                    p.evict(key, i).await;
                    assert!(matches!(p.get(key).await, PoolLookup::Miss));
                });
            }
            while let Some(res) = set.join_next().await {
                res?;
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
        rt.shutdown_background();
        Ok(())
    }

    #[test]
    fn wave46_run_checked_command_timeout_kills_hung_subprocess()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let res = run_checked_command_timeout("sleep", &["10"], Duration::from_millis(120));
        let elapsed = start.elapsed();
        let Err(err) = res else {
            return Err("expected hung subprocess to time out".into());
        };
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout took too long: {elapsed:?}"
        );
        Ok(())
    }

    #[test]
    fn wave49_local_compute_offer_watch_cache_concurrent_reads()
    -> Result<(), Box<dyn std::error::Error>> {
        let missing = "/tmp/kiln2-w49-nonexistent-offer-cache-test.json";
        let first = read_local_compute_offer_cached(missing, true);
        assert_eq!(first.get("ok").and_then(Value::as_bool), Some(false));
        let mut threads = Vec::new();
        for _ in 0..8usize {
            threads.push(std::thread::spawn(move || {
                for _ in 0..16 {
                    let v = read_local_compute_offer_cached(missing, false);
                    assert_eq!(v.get("path").and_then(Value::as_str), Some(missing));
                    assert_eq!(v.get("ok").and_then(Value::as_bool), Some(false));
                }
            }));
        }
        for th in threads {
            if th.join().is_err() {
                return Err("offer cache reader panicked".into());
            }
        }
        Ok(())
    }

    #[test]
    fn wave52_pooled_quic_evicts_and_reconnects_after_peer_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            pooled_cached_timeout(RAFT_RPC_TIMEOUT),
            Duration::from_millis(750)
        );
        assert!(pooled_cached_timeout(Duration::from_millis(100)) <= Duration::from_millis(50));
        assert_eq!(
            pooled_cached_timeout(Duration::from_millis(1)),
            Duration::from_millis(1)
        );
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("kiln2-w52-quic-evict-{nanos}"));
        fs::create_dir_all(&dir)?;
        let k1 = dir.join("k1.key");
        let k2 = dir.join("k2.key");
        fs::write(&k1, [0x41u8; 32])?;
        fs::write(&k2, [0x42u8; 32])?;
        let s1 = SecretKey::from_bytes(&[0x41u8; 32]).public().to_string();
        let s2 = SecretKey::from_bytes(&[0x42u8; 32]).public().to_string();
        let (h2, mut rx2) = IrohRuntimeHandle::start(
            &k2.display().to_string(),
            Some("127.0.0.1:0"),
            &[format!("{s1}@127.0.0.1:1")],
            TlsKexPolicy::StrictHybridPqOnly,
        )?;
        let p2_addr = h2.bound_addr;
        let (h1, _rx1) = IrohRuntimeHandle::start(
            &k1.display().to_string(),
            Some("127.0.0.1:0"),
            &[format!("{s2}@{p2_addr}")],
            TlsKexPolicy::StrictHybridPqOnly,
        )?;
        let peer2 = h1.peers()[0].clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let srv1 = rt.spawn(async move {
            if let Some(call) = rx2.recv().await {
                let _ = call.reply.send(
                    serde_json::to_vec(&IrohRaftResponse {
                        status: 200,
                        body: r#"{"ok":true,"gen":1}"#.into(),
                    })
                    .unwrap_or_default(),
                );
            }
        });
        let r1 = rt.block_on(h1.raft_rpc_async(
            &peer2,
            "GET",
            "/v1/health",
            "",
            Vec::new(),
            RAFT_RPC_TIMEOUT,
        ));
        assert!(matches!(r1, Some((200, ref b)) if b.contains("\"gen\":1")));
        let _ = rt.block_on(srv1);
        // Simulate abrupt peer restart on the exact same UDP port (drop h2 without graceful drain, rebind same addr).
        drop(h2);
        let mut h2_restart = None;
        let peer_arg = format!("{s1}@{}", h1.bound_addr);
        for _ in 0..40 {
            match IrohRuntimeHandle::start(
                &k2.display().to_string(),
                Some(&p2_addr.to_string()),
                std::slice::from_ref(&peer_arg),
                TlsKexPolicy::StrictHybridPqOnly,
            ) {
                Ok(pair) => {
                    h2_restart = Some(pair);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(25)),
            }
        }
        let Some((h2_new, mut rx2_new)) = h2_restart else {
            return Err("rebind after drop(h2) did not succeed within 1s".into());
        };
        let srv2 = rt.spawn(async move {
            if let Some(call) = rx2_new.recv().await {
                let _ = call.reply.send(
                    serde_json::to_vec(&IrohRaftResponse {
                        status: 200,
                        body: r#"{"ok":true,"gen":2}"#.into(),
                    })
                    .unwrap_or_default(),
                );
            }
        });
        let r2 = rt.block_on(h1.raft_rpc_async(
            &peer2,
            "GET",
            "/v1/health",
            "",
            Vec::new(),
            RAFT_RPC_TIMEOUT,
        ));
        assert!(
            matches!(r2, Some((200, ref b)) if b.contains("\"gen\":2")),
            "expected reconnect to gen 2, got {r2:?}"
        );
        assert!(
            h1.pool_stats().pool_reconnects >= 1,
            "expected pool_reconnects >= 1"
        );
        let _ = rt.block_on(srv2);
        drop(h2_new);
        drop(h1);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    fn promote_req(staged: &str, store: &str, target: &str, pk: &str) -> PromoteStoreRequest {
        PromoteStoreRequest {
            action: Some("promote-store".to_owned()),
            staged_path: staged.to_owned(),
            store_dir: store.to_owned(),
            trusted_pubkey: pk.to_owned(),
            target_blake3: target.to_owned(),
            deploy_cap: None,
        }
    }

    fn flip_req(store: &str, link: Option<&str>, prev: Option<&str>) -> FlipGenRequest {
        FlipGenRequest {
            action: Some("flip-gen".to_owned()),
            store_dir: store.to_owned(),
            trusted_pubkey: Blake3Hex64::hash_bytes(b"kiln2-w55-pk").to_hex(),
            restart_service: false,
            link_path: link.map(str::to_owned),
            prev_link_path: prev.map(str::to_owned),
            deploy_cap: None,
        }
    }

    #[test]
    fn wave55_iroh_rpc_action_as_str_roundtrips_through_value_enum() {
        for action in IrohRpcAction::value_variants() {
            assert_eq!(IrohRpcAction::from_str(action.as_str(), false), Ok(*action));
        }
        assert_eq!(IrohRpcAction::PromoteStore.as_str(), "promote-store");
        assert_eq!(IrohRpcAction::FlipGen.as_str(), "flip-gen");
    }

    #[test]
    fn wave55_release_paths_accept_valid_and_reject_traversal_or_foreign_roots() {
        assert_eq!(
            store_entry_dir("/mantle/store/0123abcd-kiln2").as_deref(),
            Ok("/mantle/store/0123abcd-kiln2")
        );
        for bad in [
            "/mantle/store/../etc",
            "/mantle/store/",
            "/mantle/store/a/b",
            "/mantle/store/.hidden",
            "/mantle/store/-flag",
            "/var/lib/kiln2/cas/x",
            "/etc/kiln2",
            "",
        ] {
            assert!(store_entry_dir(bad).is_err(), "store_dir {bad:?} accepted");
        }
        let gen_ok = safe_path_under(DEFAULT_GEN_LINK, "link_path", &["/var/lib/kiln2/"]);
        assert_eq!(gen_ok.as_deref(), Ok(DEFAULT_GEN_LINK));
        for bad in [
            "/etc/systemd/system/kiln2.service",
            "/var/lib/kiln2/../../etc/systemd/system/kiln2.service",
            "/var/lib/kiln2/",
            "var/lib/kiln2/current-gen",
        ] {
            assert!(safe_path_under(bad, "link_path", &["/var/lib/kiln2/"]).is_err());
        }
        assert!(validate_cas_allowed_path("/var/lib/kiln2/cas/k", "p").is_ok());
        assert!(validate_cas_allowed_path("/tmp/k", "p").is_err());
    }

    #[test]
    fn wave55_promote_store_denies_forged_digest_traversal_and_foreign_store() {
        let good = Blake3Hex64::hash_bytes(b"kiln2-w55-good").to_hex();
        let pk = Blake3Hex64::hash_bytes(b"kiln2-w55-pk").to_hex();
        assert_eq!(
            verify_digest(b"kiln2-w55-good", &good).as_deref(),
            Ok(good.as_str())
        );
        assert!(
            verify_digest(b"kiln2-w55-forged", &good).is_err_and(|e| e.contains("BLAKE3 mismatch"))
        );
        let cas = "/var/lib/kiln2/cas/w55-nonexistent";
        let store = "/mantle/store/w55-nonexistent-kiln2";
        let cases = [
            (
                promote_req(cas, store, &"0".repeat(64), &pk),
                "target_blake3",
            ),
            (promote_req(cas, store, "zz-not-hex", &pk), "target_blake3"),
            (promote_req(cas, store, &good, "short"), "trusted_pubkey"),
            (
                promote_req("/var/lib/kiln2/cas/../../etc/shadow", store, &good, &pk),
                "staged_path",
            ),
            (
                promote_req("/mantle/store/x/bin/kiln2", store, &good, &pk),
                "staged_path",
            ),
            (promote_req(cas, "/opt/kiln2", &good, &pk), "store_dir"),
            (
                promote_req(cas, "/mantle/store/../../etc", &good, &pk),
                "store_dir",
            ),
        ];
        for (req, label) in cases {
            let err = execute_local_promote_store(&req).err().unwrap_or_default();
            assert!(err.contains(label), "expected {label} denial, got {err:?}");
        }
        let missing = execute_local_promote_store(&promote_req(cas, store, &good, &pk));
        assert!(missing.is_err_and(|e| e.contains("read staged_path failed")));
    }

    #[test]
    fn wave55_flip_gen_denies_unit_paths_and_missing_store_binary() {
        let store = "/mantle/store/w55-nonexistent-kiln2";
        let unit = "/etc/systemd/system/kiln2.service";
        for (req, label) in [
            (flip_req(store, Some(unit), None), "link_path"),
            (flip_req(store, None, Some(unit)), "prev_link_path"),
            (
                flip_req(store, Some("/var/lib/kiln2/../x"), None),
                "link_path",
            ),
            (flip_req("/opt/store/abc-kiln2", None, None), "store_dir"),
            (
                flip_req(store, Some(DEFAULT_GEN_LINK), Some(DEFAULT_GEN_LINK)),
                "must differ",
            ),
            (flip_req(store, None, None), "does not exist"),
        ] {
            let err = execute_local_flip_gen(&req).err().unwrap_or_default();
            assert!(err.contains(label), "expected {label} denial, got {err:?}");
        }
        let mut bad_pk = flip_req(store, None, None);
        bad_pk.trusted_pubkey = "f".repeat(64);
        let err = execute_local_flip_gen(&bad_pk).err().unwrap_or_default();
        assert!(err.contains("trusted_pubkey"), "got {err:?}");
    }

    #[test]
    fn wave55_stateless_ctrl_dispatches_release_rpcs_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        for (payload, schema) in [
            (
                json!({"action": "promote-store", "staged_path": "/tmp/x"}),
                IROH_PROMOTE_STORE_SCHEMA,
            ),
            (
                json!({"action": "flip-gen", "store_dir": "/etc", "link_path": "/etc/systemd/system/kiln2.service"}),
                IROH_FLIP_GEN_SCHEMA,
            ),
        ] {
            let reply = rt
                .block_on(try_handle_stateless_ctrl(&serde_json::to_vec(&payload)?))
                .ok_or("expected stateless ctrl reply")?;
            let val: Value = serde_json::from_slice(&reply)?;
            assert_eq!(val.get("schema").and_then(Value::as_str), Some(schema));
            assert_eq!(val.get("ok").and_then(Value::as_bool), Some(false));
            assert_eq!(val.get("ssh_invocations").and_then(Value::as_u64), Some(0));
        }
        Ok(())
    }

    #[test]
    fn wave56_flip_gen_request_requires_trusted_pubkey_on_wire()
    -> Result<(), Box<dyn std::error::Error>> {
        let missing_pk = serde_json::from_value::<FlipGenRequest>(json!({
            "action": "flip-gen",
            "store_dir": "/var/lib/kiln2/releases/abc-kiln2",
            "restart_service": false,
        }));
        assert!(
            missing_pk
                .as_ref()
                .is_err_and(|e| e.to_string().contains("trusted_pubkey")),
            "expected missing trusted_pubkey wire error, got {missing_pk:?}"
        );
        let pk = Blake3Hex64::hash_bytes(b"kiln2-w56-wire-pk").to_hex();
        let ok: FlipGenRequest = serde_json::from_value(json!({
            "action": "flip-gen",
            "store_dir": "/var/lib/kiln2/releases/abc-kiln2",
            "trusted_pubkey": pk,
        }))?;
        assert_eq!(ok.store_dir, "/var/lib/kiln2/releases/abc-kiln2");
        assert_eq!(ok.trusted_pubkey, pk);
        assert!(!ok.restart_service);
        assert!(ok.link_path.is_none());
        assert!(ok.prev_link_path.is_none());
        let mut empty_pk = flip_req("/var/lib/kiln2/releases/abc-kiln2", None, None);
        empty_pk.trusted_pubkey.clear();
        assert!(
            execute_local_flip_gen(&empty_pk).is_err_and(|e| e.contains("trusted_pubkey")),
            "expected empty trusted_pubkey rejection"
        );
        Ok(())
    }

    #[test]
    fn wave56_verify_trusted_pubkey_in_file_enforces_host_allowlist_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir =
            std::env::temp_dir().join(format!("kiln2-w56-trust-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let trust_file = dir.join("trusted-source-gate-pubkeys.json");
        let missing_file = dir.join("does-not-exist.json");
        let malformed_file = dir.join("malformed.json");
        let empty_file = dir.join("empty.json");

        let allowed_pk = Blake3Hex64::hash_bytes(b"kiln2-w56-allowed-pk").to_hex();
        let unlisted_pk = Blake3Hex64::hash_bytes(b"kiln2-w56-unlisted-pk").to_hex();
        let placeholder_pk = "0".repeat(64);
        fs::write(
            &trust_file,
            json!({
                "schema": "molten-trusted-source-gate-pubkeys-v1",
                "ed25519_public_keys": [allowed_pk.to_ascii_uppercase(), placeholder_pk],
            })
            .to_string(),
        )?;
        fs::write(&malformed_file, r#"{"schema":"missing-keys"}"#)?;
        fs::write(&empty_file, r#"{"ed25519_public_keys":[]}"#)?;

        let trust_path = trust_file.display().to_string();
        assert_eq!(
            verify_trusted_pubkey_in_file(&allowed_pk, &trust_path).as_deref(),
            Ok(allowed_pk.as_str())
        );
        assert_eq!(
            verify_trusted_pubkey_in_file(&allowed_pk.to_ascii_uppercase(), &trust_path).as_deref(),
            Ok(allowed_pk.as_str())
        );
        assert!(
            verify_trusted_pubkey_in_file(&unlisted_pk, &trust_path)
                .is_err_and(|e| e.contains("not allowlisted"))
        );
        assert!(
            verify_trusted_pubkey_in_file(&placeholder_pk, &trust_path)
                .is_err_and(|e| e.contains("trusted_pubkey"))
        );
        assert!(
            verify_trusted_pubkey_in_file(&allowed_pk, &missing_file.display().to_string())
                .is_err_and(|e| e.contains("read trusted pubkeys"))
        );
        assert!(
            verify_trusted_pubkey_in_file(&allowed_pk, &malformed_file.display().to_string())
                .is_err_and(|e| e.contains("parse trusted pubkeys"))
        );
        assert!(
            verify_trusted_pubkey_in_file(&allowed_pk, &empty_file.display().to_string())
                .is_err_and(|e| e.contains("not allowlisted"))
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave56_store_entry_dir_accepts_store_and_var_lib_releases_and_rejects_escapes() {
        for ok in [
            "/mantle/store/abc-kiln2",
            "/var/lib/kiln2/releases/abc-kiln2",
            "/var/lib/kiln2/releases/0123abcd-kiln2_v1.2+rc1",
        ] {
            assert_eq!(store_entry_dir(ok).as_deref(), Ok(ok));
        }
        for bad in [
            "/var/lib/kiln2/releases/../etc",
            "/var/lib/kiln2/releases/a/b",
            "/var/lib/kiln2/releases/.hidden",
            "/var/lib/kiln2/releases/-flag",
            "/var/lib/kiln2/releases/",
            "/var/lib/kiln2/releases/abc/",
            "/var/lib/kiln2/releases/a\nb",
            "/tmp/evil",
            "/var/lib/kiln2/cas/abc-kiln2",
        ] {
            assert!(
                store_entry_dir(bad).is_err(),
                "store_entry_dir accepted forbidden path {bad:?}"
            );
        }
    }

    #[test]
    fn wave58_swap_symlink_is_zero_subprocess_atomic_fresh_and_replace()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kiln2-w58-swap-symlink-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let link = dir.join("current-gen");
        let link_str = link.display().to_string();

        // 1. Fresh symlink creation.
        swap_symlink("/mantle/store/gen-1-kiln2", &link_str)?;
        assert_eq!(
            fs::read_link(&link)?,
            Path::new("/mantle/store/gen-1-kiln2")
        );

        // 2. Atomic replacement of existing symlink.
        swap_symlink("/mantle/store/gen-2-kiln2", &link_str)?;
        assert_eq!(
            fs::read_link(&link)?,
            Path::new("/mantle/store/gen-2-kiln2")
        );

        // 3. Collision against an existing directory fails closed and cleans up stage.
        let dir_dst = dir.join("dir-target");
        fs::create_dir(&dir_dst)?;
        assert!(swap_symlink("/mantle/store/gen-3-kiln2", &dir_dst.display().to_string()).is_err());

        // Zero leftover temporary flip stages remain in parent dir.
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".flip-"), "leftover stage entry: {name}");
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave58_deploy_capability_mint_verify_and_fail_closed_denies()
    -> Result<(), Box<dyn std::error::Error>> {
        let seed = [0x37u8; 32];
        let other_seed = [0x59u8; 32];
        let store = "/var/lib/kiln2/releases/abc123-kiln2";
        let target = Blake3Hex64::hash_bytes(b"kiln2-w58-binary").to_hex();
        let wrong_target = Blake3Hex64::hash_bytes(b"kiln2-w58-other-binary").to_hex();
        let now_ms = 1_770_000_000_000u64;
        let exp_ms = now_ms + 300_000;

        let promote_cap =
            mint_deploy_capability(&seed, "promote-store", store, Some(&target), exp_ms)?;
        let flip_cap = mint_deploy_capability(&seed, "flip-gen", store, None, exp_ms)?;
        let other_cap =
            mint_deploy_capability(&other_seed, "promote-store", store, Some(&target), exp_ms)?;
        let allowed = vec![promote_cap.issuer_pubkey_hex.clone()];

        // Valid verifications pass.
        assert_eq!(
            verify_deploy_capability(
                &promote_cap,
                "promote-store",
                store,
                Some(&target),
                now_ms,
                &allowed
            )?,
            promote_cap.issuer_pubkey_hex
        );
        assert_eq!(
            verify_deploy_capability(&flip_cap, "flip-gen", store, None, now_ms, &allowed)?,
            flip_cap.issuer_pubkey_hex
        );
        // Minting promote-store without target_blake3 is denied.
        assert!(mint_deploy_capability(&seed, "promote-store", store, None, exp_ms).is_err());

        // Expired token fails closed.
        assert!(
            verify_deploy_capability(
                &promote_cap,
                "promote-store",
                store,
                Some(&target),
                exp_ms + 1,
                &allowed
            )
            .is_err_and(|e| e.contains("expired"))
        );
        // Wrong action fails closed.
        assert!(
            verify_deploy_capability(&promote_cap, "flip-gen", store, None, now_ms, &allowed)
                .is_err_and(|e| e.contains("action mismatch"))
        );
        assert!(
            verify_deploy_capability(
                &flip_cap,
                "promote-store",
                store,
                Some(&target),
                now_ms,
                &allowed
            )
            .is_err_and(|e| e.contains("action mismatch"))
        );
        // Wrong store_dir fails closed.
        assert!(
            verify_deploy_capability(
                &promote_cap,
                "promote-store",
                "/var/lib/kiln2/releases/other-kiln2",
                Some(&target),
                now_ms,
                &allowed
            )
            .is_err_and(|e| e.contains("store_dir mismatch"))
        );
        // Wrong target_blake3 fails closed.
        assert!(
            verify_deploy_capability(
                &promote_cap,
                "promote-store",
                store,
                Some(&wrong_target),
                now_ms,
                &allowed
            )
            .is_err_and(|e| e.contains("target_blake3 mismatch"))
        );
        // Unlisted issuer pubkey fails closed.
        assert!(
            verify_deploy_capability(
                &other_cap,
                "promote-store",
                store,
                Some(&target),
                now_ms,
                &allowed
            )
            .is_err_and(|e| e.contains("not allowlisted"))
        );
        // Tampered signature fails closed.
        let mut tampered_sig = promote_cap.clone();
        let mut sig_bytes = tampered_sig.signature_hex.into_bytes();
        if let Some(first) = sig_bytes.first_mut() {
            *first = if *first == b'0' { b'1' } else { b'0' };
        }
        tampered_sig.signature_hex = String::from_utf8(sig_bytes)?;
        assert!(
            verify_deploy_capability(
                &tampered_sig,
                "promote-store",
                store,
                Some(&target),
                now_ms,
                &allowed
            )
            .is_err_and(|e| e.contains("signature verification failed"))
        );
        // Unsupported version fails closed.
        let mut bad_ver = promote_cap.clone();
        bad_ver.version = 2;
        assert!(
            verify_deploy_capability(
                &bad_ver,
                "promote-store",
                store,
                Some(&target),
                now_ms,
                &allowed
            )
            .is_err_and(|e| e.contains("version"))
        );

        // Wire compatibility: PromoteStoreRequest & FlipGenRequest accept with and without deploy_cap.
        let p_with: PromoteStoreRequest = serde_json::from_value(json!({
            "action": "promote-store",
            "staged_path": "/var/lib/kiln2/cas/stage",
            "store_dir": store,
            "trusted_pubkey": promote_cap.issuer_pubkey_hex,
            "target_blake3": target,
            "deploy_cap": promote_cap,
        }))?;
        assert!(p_with.deploy_cap.is_some());
        let f_with: FlipGenRequest = serde_json::from_value(json!({
            "action": "flip-gen",
            "store_dir": store,
            "trusted_pubkey": flip_cap.issuer_pubkey_hex,
            "deploy_cap": flip_cap,
        }))?;
        assert!(f_with.deploy_cap.is_some());
        Ok(())
    }

    #[test]
    fn wave58_enforce_deploy_cap_honors_present_token_and_require_flag()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kiln2-w58-cap-enforce-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let trust_file = dir.join("trusted-source-gate-pubkeys.json");

        let seed = [0x61u8; 32];
        let store = "/var/lib/kiln2/releases/w58-cap-kiln2";
        let target = Blake3Hex64::hash_bytes(b"kiln2-w58-enforce-bin").to_hex();
        let now_ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
            .unwrap_or(u64::MAX);
        let valid_cap = mint_deploy_capability(
            &seed,
            "promote-store",
            store,
            Some(&target),
            now_ms + 120_000,
        )?;
        let expired_cap = mint_deploy_capability(
            &seed,
            "promote-store",
            store,
            Some(&target),
            now_ms.saturating_sub(1_000),
        )?;
        fs::write(
            &trust_file,
            json!({
                "schema": "molten-trusted-source-gate-pubkeys-v1",
                "ed25519_public_keys": [valid_cap.issuer_pubkey_hex],
            })
            .to_string(),
        )?;
        let trust_path = trust_file.display().to_string();

        assert_eq!(
            enforce_deploy_cap(
                None,
                "promote-store",
                store,
                Some(&target),
                &trust_path,
                false
            ),
            Ok(false)
        );
        assert!(
            enforce_deploy_cap(
                None,
                "promote-store",
                store,
                Some(&target),
                &trust_path,
                true
            )
            .is_err_and(|e| e.contains("deploy_cap required"))
        );
        assert_eq!(
            enforce_deploy_cap(
                Some(&valid_cap),
                "promote-store",
                store,
                Some(&target),
                &trust_path,
                false
            ),
            Ok(true)
        );
        assert!(
            enforce_deploy_cap(
                Some(&expired_cap),
                "promote-store",
                store,
                Some(&target),
                &trust_path,
                false
            )
            .is_err_and(|e| e.contains("expired"))
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
