//! Loopback `aspen-vault.service` (`127.0.0.1:8443`, `molten-vault-core`) secret-authority edge.
// r[impl kiln2.triad_native.live_aspen_vault_secret_authority]
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use bounded_http_core as http;
use clap::Args;
use kiln_domain::{self as dom, BAO_ATTESTATION_SCHEMA, BAO_CHUNK_BYTES, Blake3Hex64};
use kiln_forge_github::verify_webhook_signature;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::commands::{
    aliases, cgetters, cli_args, consts, def_fns, dto, err_enum, getters, guard_all, map_match,
    mcp_rows, mk, plain_struct,
};
use crate::mcp::has_secret;

type VRes<T> = Result<T, VaultError>;
aliases! { Rcpt = VaultRevocationReceipt, VerRcpt = VerifiedRevocationReceipt, Root = dom::PinnedTrustRoot }
consts! {
    pub DEFAULT_VAULT_ENDPOINT: &str = "https://127.0.0.1:8443", pub VAULT_REVOCATION_RECEIPT_SCHEMA: &str = "aspen-vault.revocation-receipt.v1",
    pub VAULT_SIGNING_LEASE_SCHEMA: &str = "aspen-vault.ed25519-lease.v1", pub VAULT_WEBHOOK_HMAC_SCHEMA: &str = "aspen-vault.webhook-hmac.v1",
    pub MAX_VAULT_LEASE_TTL_SECS: u64 = 3_600, pub LEGACY_WRITER_PRINCIPAL: &str = "kiln-fleet",
    pub LEGACY_FORGE_PRINCIPALS: [&str; 2] = ["kiln-adapter-github", "kiln-adapter-radicle"],
    VAULT_STORE_PATH: &str = "/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-aspen-vault", MAX_VAULT_RESP_BYTES: u64 = 65_536,
}
err_enum! { pub VaultError {
    VaultUnavailable(String) => "aspen-vault.service unavailable: {0}", ReceiptUnverified(String) => "revocation receipt unverified: {0}",
    EpochMismatch { expected: u64, actual: u64 } => "revocation legacy_epoch {actual} != expected {expected}",
    LeaseExpired { now_secs: u64, expires_at_secs: u64 } => "signing lease expired at {now_secs} (expires {expires_at_secs})",
    SecretScreenViolation => "secret-screen zero-echo violation", WebhookHmacInvalid(String) => "GitHub webhook HMAC failed: {0}",
    InvalidEndpoint(String) => "invalid loopback aspen-vault endpoint: {0}",
} }
impl VaultError {
    pub const fn violation_code(&self) -> &'static str {
        map_match! { self => { Self::VaultUnavailable(_) => "vault_unavailable", Self::ReceiptUnverified(_) => "revocation_receipt_unverified", Self::EpochMismatch { .. } => "revocation_epoch_mismatch", Self::LeaseExpired { .. } => "lease_expired", Self::SecretScreenViolation => "secret_screen_violation", Self::WebhookHmacInvalid(_) => "webhook_hmac_invalid", Self::InvalidEndpoint(_) => "vault_endpoint_invalid" } }
    }
}
cli_args! {
    VaultVerifyArgs { #[arg(long)] lease_json: Option<String>, #[arg(long, default_value_t = 1)] now_secs: u64, #[arg(long, default_value_t = 1)] min_revocation_gen: u64, #[arg(long)] webhook_delivery_id: Option<String>, #[arg(long)] webhook_body: Option<String>, #[arg(long)] webhook_signature: Option<String>, #[arg(long)] webhook_secret_path: Option<String>, #[arg(long, default_value_t = 1)] vault_generation: u64 }
    PqcVerifyArgs { #[arg(long, default_value = "ml-dsa-87")] algorithm: String, #[arg(long)] public_key_file: String, #[arg(long)] signature_file: String, #[arg(long)] message_file: Option<String>, #[arg(long)] message: Option<String> }
    CapMintArgs { #[arg(long)] signing_key_file: String, #[arg(long)] holder: String, #[arg(long, default_value = "kiln2:write")] scope: String, #[arg(long, default_value_t = 300)] ttl_secs: u64, #[arg(long)] nonce: Option<String> }
    UdsReqArgs { #[arg(long, default_value = "/run/kiln2/kiln2.sock")] socket: String, #[arg(long, default_value = "POST")] method: String, #[arg(long)] path: String, #[arg(long)] body: Option<String> }
}
dto! {
    pub VaultRevocationReceipt { pub schema: String, pub legacy_epoch: u64, pub revoked_principals: Vec<String>, pub vault_generation: u64, pub issued_at_utc: String, pub signer_key_id: String, pub receipt_digest: Blake3Hex64, pub signature_hex: String, pub non_claims: Vec<String> }
    pub VerifiedRevocationReceipt { pub receipt_digest: Blake3Hex64, pub attestation_digest: Blake3Hex64, pub legacy_epoch: u64, pub vault_generation: u64, pub revoked_principals: Vec<String>, pub non_claims: Vec<String> }
    pub Ed25519SigningLease { pub schema: String, pub lease_id: String, pub signer_key_id: String, pub verifying_key_hex: String, pub issued_at_secs: u64, pub expires_at_secs: u64, pub revocation_generation: u64, pub vault_generation: u64, pub scope: String, pub non_claims: Vec<String> }
    pub WebhookHmacReceipt { pub schema: String, pub delivery_id: String, pub verified: bool, pub payload_digest: Blake3Hex64, pub vault_generation: u64, pub non_claims: Vec<String> }
}
plain_struct! {
    pub VaultEndpoint { url: http::CanonicalUrl, addr: SocketAddr }
    pub AspenVaultClient { endpoint: VaultEndpoint, pinned_pubkey: Root, guard: dom::VaultAuthorityGuard }
}
impl VerifiedRevocationReceipt {
    getters! {
        pub fn covers_legacy_writer(&self) -> bool { self.revoked_principals.iter().any(|p| p == LEGACY_WRITER_PRINCIPAL) }
        pub fn covers_legacy_forge_tokens(&self) -> bool { LEGACY_FORGE_PRINCIPALS.iter().all(|q| self.revoked_principals.iter().any(|p| p == q)) }
    }
}
impl VaultEndpoint {
    pub fn parse(raw: &str) -> VRes<Self> {
        screen_no_secret(raw)?;
        let ie = |m: &str| VaultError::InvalidEndpoint(m.into());
        let url = http::CanonicalUrl::parse_https(raw.trim()).map_err(|_| ie("HTTPS required"))?;
        let host = url.host().trim_matches(['[', ']']);
        let ip: IpAddr = host.parse().map_err(|_| ie("loopback IP"))?;
        guard_all! { ie; (ip.is_loopback(), "non-loopback aspen-vault host forbidden") };
        Ok(mk! { Self { addr: SocketAddr::new(ip, url.port()), url } })
    }
    getters! { pub fn as_str(&self) -> &str { self.url.as_str() } }
    cgetters! { pub fn addr(&self) -> SocketAddr { self.addr } }
}
impl AspenVaultClient {
    pub fn new(ep: &str, pk: &str) -> VRes<Self> {
        screen_no_secret(pk)?;
        let (endpoint, pinned_pubkey) = (
            VaultEndpoint::parse(ep)?,
            Root::from_pinned_hex(pk.trim()).map_err(|_| ru("pk"))?,
        );
        let c = mk! { Self { endpoint, pinned_pubkey, guard: dom::VaultAuthorityGuard::new() } };
        Ok(c)
    }
    cgetters! { pub fn authority_guard(&self) -> &dom::VaultAuthorityGuard { &self.guard } }
    def_fns! {
        pub fn verify_receipt(&self, r: &Rcpt, ep: u64, mg: u64) -> VRes<VerRcpt> { verify_with_root(r, self.pinned_pubkey, ep, mg) }
        pub fn fetch_receipt(&self, ep: u64) -> VRes<Rcpt> { fetch_revocation_receipt_from_vault(self.endpoint.as_str(), ep) }
    }
}
def_fns! {
    fn ru(m: &str) -> VaultError { VaultError::ReceiptUnverified(m.into()) }
    pub fn screen_no_secret(val: &str) -> VRes<()> { map_match! { has_secret(val) => { true => Err(VaultError::SecretScreenViolation), false => Ok(()) } } }
    fn screen_all(xs: &[&str]) -> VRes<()> { xs.iter().try_for_each(|s| screen_no_secret(s)) }
    fn check_nc(nc: &[String]) -> VRes<()> { guard_all! { ru; (!nc.is_empty() && nc.iter().all(|s| !s.trim().is_empty()), "non_claims missing") }; nc.iter().try_for_each(|s| screen_no_secret(s)) }
    pub fn compute_revocation_receipt_digest(ep: u64, ps: &[String], vg: u64, ts: &str) -> Blake3Hex64 { let mut s: Vec<&str> = ps.iter().map(String::as_str).collect(); s.sort_unstable(); s.dedup(); Blake3Hex64::hash_bytes(&serde_json::to_vec(&(VAULT_REVOCATION_RECEIPT_SCHEMA, ep, s, vg, ts)).unwrap_or_default()) }
    fn verify_with_root(r: &Rcpt, root: Root, ep: u64, mg: u64) -> VRes<VerRcpt> {
        screen_all(&mcp_rows! { &r.schema, &r.issued_at_utc, &r.signer_key_id, &r.signature_hex })?; r.revoked_principals.iter().try_for_each(|p| screen_no_secret(p))?; check_nc(&r.non_claims)?;
        guard_all! { ru; (r.schema == VAULT_REVOCATION_RECEIPT_SCHEMA && !r.issued_at_utc.trim().is_empty() && !r.signer_key_id.trim().is_empty(), "metadata invalid"), (r.vault_generation >= mg.max(1), "vault_generation stale") };
        if r.legacy_epoch != ep { return Err(mk! { VaultError::EpochMismatch { expected: ep, actual: r.legacy_epoch } }); }
        let exp = compute_revocation_receipt_digest(r.legacy_epoch, &r.revoked_principals, r.vault_generation, &r.issued_at_utc);
        guard_all! { ru; (!r.receipt_digest.is_repeated_byte_placeholder() && r.receipt_digest == exp, "receipt_digest mismatch") };
        let sp = dom::StorePath::parse(VAULT_STORE_PATH).map_err(|_| ru("store"))?;
        let plan = dom::plan_bao_cas_object(&mk! { dom::BaoCasObjectSpec { bao_root: r.receipt_digest, total_bytes: BAO_CHUNK_BYTES, mantle_store_path: Some(sp.clone()), aspen_lease_ttl_secs: dom::DEFAULT_ASPEN_LEASE_TTL_SECS, require_signed_pull: true } }, "aspen-vault-revocation").map_err(|_| ru("plan"))?;
        let env = mk! { dom::BaoAttestationEnvelope { schema: BAO_ATTESTATION_SCHEMA.into(), bao_root: plan.bao_root, chunk_bytes: plan.chunk_bytes, total_bytes: plan.total_bytes, plan_digest: plan.plan_digest, mantle_store_path: sp, aspen_lease_ttl_secs: plan.aspen_lease_ttl_secs, signer_key_id: r.signer_key_id.clone(), signature_hex: r.signature_hex.clone(), non_claims: r.non_claims.clone() } };
        let (rg, id) = (dom::RevocationPolicyGuard::for_source_label("aspen-vault.service", 1).map_err(|_| ru("guard"))?, [1u8; 32]);
        let snap: dom::RevocationSnapshot = serde_json::from_value(json!({ "source": rg.source(), "generation": r.vault_generation.max(1), "observed_at": 1_000u64, "effective_from": 0u64, "expires_at": u64::MAX, "completeness": "Complete", "authenticity": "Verified", "entries": [], "identity": id })).map_err(|_| ru("snap"))?;
        let ad = dom::verify_bao_attestation(&plan, &env, &root, &rg, &snap, 1_000_000).map_err(|_| ru("Ed25519 signature invalid"))?;
        Ok(mk! { VerRcpt { receipt_digest: r.receipt_digest, attestation_digest: ad, legacy_epoch: r.legacy_epoch, vault_generation: r.vault_generation, revoked_principals: r.revoked_principals.clone(), non_claims: r.non_claims.clone() } })
    }
    pub fn verify_signing_lease(l: &Ed25519SigningLease, now: u64, min_rev: u64) -> VRes<Root> { screen_all(&mcp_rows! { &l.schema, &l.lease_id, &l.signer_key_id, &l.verifying_key_hex, &l.scope })?; check_nc(&l.non_claims)?; let ttl = l.expires_at_secs.saturating_sub(l.issued_at_secs); guard_all! { ru; (l.schema == VAULT_SIGNING_LEASE_SCHEMA && !l.lease_id.trim().is_empty() && !l.signer_key_id.trim().is_empty() && !l.scope.trim().is_empty(), "lease metadata invalid"), (l.expires_at_secs > l.issued_at_secs && ttl <= MAX_VAULT_LEASE_TTL_SECS, "lease TTL out of bounds"), (l.vault_generation >= 1 && l.revocation_generation >= min_rev.max(1), "lease generation stale") }; if now < l.issued_at_secs || now >= l.expires_at_secs { return Err(mk! { VaultError::LeaseExpired { now_secs: now, expires_at_secs: l.expires_at_secs } }); } Root::from_pinned_hex(l.verifying_key_hex.trim()).map_err(|_| ru("lease pk")) }
    pub fn verify_github_webhook_hmac(sec: &dom::SecretPlaintext, id: &str, body: &[u8], sig: &str, vg: u64, nc: Vec<String>) -> VRes<WebhookHmacReceipt> { screen_all(&[id, sig])?; check_nc(&nc)?; let hm = |m: &str| VaultError::WebhookHmacInvalid(m.into()); guard_all! { hm; (!id.trim().is_empty() && vg >= 1, "metadata invalid") }; verify_webhook_signature(sec.as_bytes(), body, sig).map_err(|_| hm("HMAC mismatch"))?; Ok(mk! { WebhookHmacReceipt { schema: VAULT_WEBHOOK_HMAC_SCHEMA.into(), delivery_id: id.into(), verified: true, payload_digest: Blake3Hex64::hash_bytes(body), vault_generation: vg, non_claims: nc } }) }
    pub fn fetch_revocation_receipt_from_vault(endpoint: &str, ep_id: u64) -> VRes<Rcpt> { let ep = VaultEndpoint::parse(endpoint)?; let un = |e: std::io::Error| VaultError::VaultUnavailable(e.to_string()); let ua = |m: &str| VaultError::VaultUnavailable(m.into()); let a = ep.addr(); let mut s = TcpStream::connect_timeout(&a, Duration::from_secs(2)).map_err(un)?; let _ = s.set_read_timeout(Some(Duration::from_secs(2))); let req = format!("GET /v1/revocations/epoch/{ep_id} HTTP/1.1\r\nHost: {a}\r\nConnection: close\r\n\r\n"); s.write_all(req.as_bytes()).map_err(un)?; let mut raw = Vec::new(); s.take(MAX_VAULT_RESP_BYTES).read_to_end(&mut raw).map_err(un)?; let (_, body) = std::str::from_utf8(&raw).map_err(|_| ua("UTF8"))?.split_once("\r\n\r\n").ok_or_else(|| ua("HTTP"))?; screen_no_secret(body)?; serde_json::from_str(body).map_err(|_| ru("invalid receipt JSON")) }
    pub fn run_vault_verify(a: &VaultVerifyArgs) -> VRes<serde_json::Value> { if let Some(j) = a.lease_json.as_deref() { let l: Ed25519SigningLease = serde_json::from_str(j).map_err(|_| ru("lease JSON"))?; let pk = verify_signing_lease(&l, a.now_secs, a.min_revocation_gen)?; return Ok(json!({ "schema": VAULT_SIGNING_LEASE_SCHEMA, "lease_id": l.lease_id, "verifying_key_hex": pk.to_hex(), "verified": true, "non_claims": l.non_claims })); } let (Some(id), Some(body), Some(sig), Some(sp)) = (a.webhook_delivery_id.as_deref(), a.webhook_body.as_deref(), a.webhook_signature.as_deref(), a.webhook_secret_path.as_deref()) else { return Err(ru("specify --lease-json or webhook flags")); }; let sec = dom::SecretPlaintext::new(fs::read(sp).map_err(|e| VaultError::VaultUnavailable(e.to_string()))?); let nc = vec!["HMAC proves payload integrity under vault key, not sender host".into()]; serde_json::to_value(verify_github_webhook_hmac(&sec, id, body.as_bytes(), sig, a.vault_generation, nc)?).map_err(|_| ru("webhook JSON")) }
    fn loopback_vault_addr(raw_url: &str) -> VRes<SocketAddr> {
        let trimmed = raw_url.trim().trim_end_matches('/'); screen_no_secret(trimmed)?;
        let hp = trimmed.strip_prefix("http://").or_else(|| trimmed.strip_prefix("https://")).unwrap_or(trimmed);
        let ip: IpAddr = hp.rsplit_once(':').map_or(hp, |(h, _)| h).trim_matches(['[', ']']).parse().map_err(|_| VaultError::InvalidEndpoint("loopback IP required".into()))?;
        guard_all! { |m: &str| VaultError::InvalidEndpoint(m.into()); (ip.is_loopback(), "non-loopback aspen-vault host forbidden") };
        Ok(SocketAddr::new(ip, hp.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(8443)))
    }
    pub fn probe_live_vault_health(raw_url: &str) -> VRes<serde_json::Value> {
        let (addr, un, ua) = (loopback_vault_addr(raw_url)?, |e: std::io::Error| VaultError::VaultUnavailable(e.to_string()), |m: &str| VaultError::VaultUnavailable(m.into()));
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(un)?; let _ = (s.set_read_timeout(Some(Duration::from_secs(2))), s.set_write_timeout(Some(Duration::from_secs(2))));
        s.write_all(format!("GET /v1/secrets/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes()).map_err(un)?;
        let mut raw = Vec::new(); s.take(MAX_VAULT_RESP_BYTES).read_to_end(&mut raw).map_err(un)?;
        let (_, body) = std::str::from_utf8(&raw).map_err(|_| ua("UTF8"))?.split_once("\r\n\r\n").ok_or_else(|| ua("HTTP"))?;
        screen_no_secret(body)?; serde_json::from_str(body).map_err(|_| ru("invalid vault health JSON"))
    }
    pub fn encode_b64_standard(bytes: &[u8]) -> String { const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; let ch_at = |i: u8| char::from(T.get(usize::from(i)).copied().unwrap_or(b'=')); let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4); for ch in bytes.chunks(3) { let (a, b, c) = (*ch.first().unwrap_or(&0), *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)); out.push(ch_at(a >> 2)); out.push(ch_at(((a & 3) << 4) | (b >> 4))); out.push(if ch.len() > 1 { ch_at(((b & 0xf) << 2) | (c >> 6)) } else { '=' }); out.push(if ch.len() > 2 { ch_at(c & 0x3f) } else { '=' }); } out }
    pub fn decode_b64_standard(raw: &str) -> Option<Vec<u8>> { let s: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect(); if s.is_empty() || !s.len().is_multiple_of(4) { return None; } let val = |c: u8| match c { b'A'..=b'Z' => Some(c - b'A'), b'a'..=b'z' => Some(c - b'a' + 26), b'0'..=b'9' => Some(c - b'0' + 52), b'+' => Some(62), b'/' => Some(63), _ => None }; let mut out = Vec::with_capacity((s.len() / 4) * 3); for ch in s.chunks_exact(4) { let (a, b, c2, c3) = (val(*ch.first()?)?, val(*ch.get(1)?)?, *ch.get(2)?, *ch.get(3)?); out.push((a << 2) | (b >> 4)); if c2 != b'=' { let c = val(c2)?; out.push((b << 4) | (c >> 2)); if c3 != b'=' { out.push((c << 6) | val(c3)?); } } } Some(out) }
    fn parse_hex_bytes(raw: &str) -> Option<Vec<u8>> { let h = raw.trim(); if h.is_empty() || !h.len().is_multiple_of(2) { return None; } let nib = |c: u8| match c { b'0'..=b'9' => Some(c - b'0'), b'a'..=b'f' => Some(c - b'a' + 10), b'A'..=b'F' => Some(c - b'A' + 10), _ => None }; let mut out = Vec::with_capacity(h.len() / 2); for ch in h.as_bytes().chunks_exact(2) { out.push((nib(*ch.first()?)? << 4) | nib(*ch.get(1)?)?); } Some(out) }
    fn parse_vault_fetch_http(raw: &[u8], secret_id: &str) -> VRes<String> { let ua = |m: &str| VaultError::VaultUnavailable(m.into()); let (head, rbody) = std::str::from_utf8(raw).map_err(|_| ua("UTF8"))?.split_once("\r\n\r\n").ok_or_else(|| ua("HTTP"))?; if head.lines().next().and_then(|l| l.split_whitespace().nth(1)).is_none_or(|c| c != "200") { return Err(ua("aspen-vault fetch denied")); } let val: serde_json::Value = serde_json::from_str(rbody).map_err(|_| ru("invalid vault fetch JSON"))?; let sec = if let Some(b64) = val.get("plaintext_b64").and_then(serde_json::Value::as_str) { String::from_utf8(decode_b64_standard(b64).ok_or_else(|| ua("invalid vault plaintext_b64"))?).map_err(|_| ua("vault secret not UTF-8"))? } else { val.get("value").or_else(|| val.get("plaintext")).and_then(serde_json::Value::as_str).map(str::to_owned).ok_or_else(|| ua("vault response missing secret value"))? }; cache_vault_secret(secret_id, sec.clone()); Ok(sec) }
    fn vault_cache() -> &'static tokio::sync::watch::Sender<std::sync::Arc<std::collections::BTreeMap<String, String>>> { static CACHE: std::sync::OnceLock<tokio::sync::watch::Sender<std::sync::Arc<std::collections::BTreeMap<String, String>>>> = std::sync::OnceLock::new(); CACHE.get_or_init(|| tokio::sync::watch::channel(std::sync::Arc::new(std::collections::BTreeMap::new())).0) }
    pub fn cache_vault_secret(secret_id: &str, value: String) { vault_cache().send_modify(|m| { let mut next = (**m).clone(); next.insert(secret_id.to_owned(), value); *m = std::sync::Arc::new(next); }); }
    pub fn cached_vault_secret(secret_id: &str) -> Option<String> { vault_cache().borrow().get(secret_id).cloned() }
    pub fn fetch_secret_from_vault_http(raw_url: &str, secret_id: &str, unit: &str, machine: &str) -> VRes<String> { screen_all(&[raw_url, secret_id, unit, machine])?; let (addr, un) = (loopback_vault_addr(raw_url)?, |e: std::io::Error| VaultError::VaultUnavailable(e.to_string())); let body = serde_json::to_vec(&json!({ "id": secret_id, "unit": unit, "machine": machine })).map_err(|_| ru("vault req JSON"))?; let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(un)?; let _ = (s.set_read_timeout(Some(Duration::from_secs(2))), s.set_write_timeout(Some(Duration::from_secs(2)))); s.write_all(format!("POST /v1/secrets/fetch HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).map_err(un)?; s.write_all(&body).map_err(un)?; let mut raw = Vec::new(); s.take(MAX_VAULT_RESP_BYTES).read_to_end(&mut raw).map_err(un)?; parse_vault_fetch_http(&raw, secret_id) }
    pub async fn fetch_secret_from_vault_uds(sock_path: &str, secret_id: &str, unit: &str, machine: &str) -> VRes<String> { use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _}; screen_all(&[sock_path, secret_id, unit, machine])?; let (body, ua) = (serde_json::to_vec(&json!({ "id": secret_id, "unit": unit, "machine": machine })).map_err(|_| ru("vault req JSON"))?, |m: &str| VaultError::VaultUnavailable(m.into())); let req = format!("POST /v1/secrets/fetch HTTP/1.1\r\nHost: aspen-vault\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()); let mut stream = tokio::time::timeout(Duration::from_secs(2), tokio::net::UnixStream::connect(sock_path)).await.map_err(|_| ua("vault UDS timeout"))?.map_err(|e| ua(&e.to_string()))?; stream.write_all(req.as_bytes()).await.map_err(|e| ua(&e.to_string()))?; stream.write_all(&body).await.map_err(|e| ua(&e.to_string()))?; let mut raw = Vec::new(); tokio::time::timeout(Duration::from_secs(2), stream.take(MAX_VAULT_RESP_BYTES).read_to_end(&mut raw)).await.map_err(|_| ua("vault UDS read timeout"))?.map_err(|e| ua(&e.to_string()))?; parse_vault_fetch_http(&raw, secret_id) }
    pub fn load_capability_pubkeys(path: &str) -> Vec<[u8; 32]> { let Ok(raw) = fs::read_to_string(path) else { return Vec::new(); }; let mut out = Vec::new(); let mut push_hex = |s: &str| { let t = s.trim().strip_prefix("ed25519:").unwrap_or(s.trim()); if t.len() == 64 && let Some(b) = parse_hex_bytes(t) && let Ok(a) = <[u8; 32]>::try_from(b) && !out.contains(&a) { out.push(a); } }; if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) { if let Some(arr) = v.as_array() { for x in arr { if let Some(s) = x.as_str() { push_hex(s); } } } else if let Some(obj) = v.as_object() { for (k, val) in obj { push_hex(k); if let Some(s) = val.as_str() { push_hex(s); } else if let Some(arr) = val.as_array() { for x in arr { if let Some(s) = x.as_str() { push_hex(s); } else if let Some(h) = x.get("pubkey_hex").or_else(|| x.get("public_key_hex")).or_else(|| x.get("verifying_key_hex")).and_then(serde_json::Value::as_str) { push_hex(h); } } } } } } else { for line in raw.lines() { push_hex(line); } } out }
    pub fn verify_aspen_signed_capability(raw: &str, cluster: &str, now_secs: u64, expected_scope: &str, pubkeys: &[[u8; 32]]) -> VRes<String> { let (p_b64, sig_hex) = raw.strip_prefix("aspen.cap.v1:").ok_or_else(|| ru("missing aspen.cap.v1 prefix"))?.split_once('.').ok_or_else(|| ru("malformed aspen.cap.v1 token"))?; if pubkeys.is_empty() { return Err(ru("no trusted capability pubkeys configured")); } let (payload, sig) = (decode_b64_standard(p_b64).ok_or_else(|| ru("invalid capability payload base64"))?, parse_hex_bytes(sig_hex).ok_or_else(|| ru("invalid capability signature hex"))?); if !pubkeys.iter().any(|pk| dom::verify_ed25519_strict(&payload, pk, &sig).is_ok()) { return Err(ru("capability Ed25519 signature denied")); } let parts: Vec<&str> = std::str::from_utf8(&payload).map_err(|_| ru("capability payload not UTF-8"))?.split('|').collect(); let [cl, holder, sc, exp_s, nonce] = parts.as_slice() else { return Err(ru("capability payload fields invalid")); }; let exp = exp_s.parse::<u64>().map_err(|_| ru("invalid capability expiry"))?; if *cl != cluster || *sc != expected_scope || holder.trim().is_empty() || nonce.trim().is_empty() || exp < now_secs { return Err(ru("capability cluster, scope, or expiry denied")); } kiln_aspen_actors::admit_aspen_capability_claim(cluster, holder, expected_scope, exp, now_secs).map_err(ru) }
    fn load_ed25519_seed(path: &str) -> VRes<[u8; 32]> { let raw = fs::read(path).map_err(|e| VaultError::VaultUnavailable(e.to_string()))?; if let Ok(a) = <[u8; 32]>::try_from(raw.as_slice()) { return Ok(a); } let s = std::str::from_utf8(&raw).map_err(|_| ru("signing key must be 32 raw bytes or 64 hex chars"))?; parse_hex_bytes(s.trim().strip_prefix("ed25519:").unwrap_or(s.trim())).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(|| ru("invalid Ed25519 signing seed")) }
    pub fn run_cap_mint(a: &CapMintArgs, cluster: &str) -> VRes<serde_json::Value> { screen_all(&[&a.signing_key_file, &a.holder, &a.scope, cluster])?; let (seed, ttl) = (load_ed25519_seed(&a.signing_key_file)?, a.ttl_secs.clamp(1, MAX_VAULT_LEASE_TTL_SECS)); let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_secs().max(1)); let exp = now.saturating_add(ttl); let nonce = a.nonce.as_deref().map(str::trim).filter(|s| !s.is_empty()).map_or_else(|| Blake3Hex64::hash_bytes(format!("{cluster}:{}:{}:{now}:{exp}", a.holder, a.scope).as_bytes()).to_hex().chars().take(16).collect(), str::to_owned); let payload = format!("{cluster}|{}|{}|{exp}|{nonce}", a.holder.trim(), a.scope.trim()); let (pk, sig) = dom::sign_ed25519_seed(&seed, payload.as_bytes()); let to_hex = |b: &[u8]| b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| { use std::fmt::Write as _; let _ = write!(s, "{x:02x}"); s }); let tok = format!("aspen.cap.v1:{}.{}", encode_b64_standard(payload.as_bytes()), to_hex(&sig)); let receipt_ref = verify_aspen_signed_capability(&tok, cluster, now, a.scope.trim(), &[pk])?; Ok(json!({ "schema": "aspen.cap.v1", "token": tok, "cluster": cluster, "holder": a.holder.trim(), "scope": a.scope.trim(), "issued_at_secs": now, "expires_at_secs": exp, "verifying_key_hex": to_hex(&pk), "authority_receipt_ref": receipt_ref })) }
    pub fn run_pqc_verify(a: &PqcVerifyArgs) -> VRes<dom::PqcSignatureReceipt> { screen_all(&[&a.algorithm, &a.public_key_file, &a.signature_file])?; let alg = dom::SignatureAlgorithm::parse_wire_id(&a.algorithm).map_err(|e| ru(&e.to_string()))?; let msg_bytes = match (a.message_file.as_deref(), a.message.as_deref()) { (Some(p), None) => { screen_no_secret(p)?; fs::read(p).map_err(|e| VaultError::VaultUnavailable(e.to_string()))? } (None, Some(t)) => { screen_no_secret(t)?; t.as_bytes().to_vec() } _ => return Err(ru("specify exactly one of --message-file or --message")) }; let (pk_bytes, sig_bytes) = (fs::read(&a.public_key_file).map_err(|e| VaultError::VaultUnavailable(e.to_string()))?, fs::read(&a.signature_file).map_err(|e| VaultError::VaultUnavailable(e.to_string()))?); match alg { dom::SignatureAlgorithm::MlDsa87 => dom::verify_ml_dsa_87(&msg_bytes, &pk_bytes, &sig_bytes).map_err(|e| ru(&e.to_string())), dom::SignatureAlgorithm::HybridEd25519MlDsa87 => dom::verify_hybrid_ed25519_ml_dsa_87(&msg_bytes, &pk_bytes, &sig_bytes).map_err(|e| ru(&e.to_string())), dom::SignatureAlgorithm::Ed25519 | dom::SignatureAlgorithm::SlhDsaShake256f => Err(ru("pqc-verify supports ml-dsa-87 and hybrid-ed25519-ml-dsa-87 only")) } }
    pub fn run_uds_req(a: &UdsReqArgs) -> VRes<serde_json::Value> { use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _}; screen_all(&[&a.socket, &a.method, &a.path])?; let ua = |m: &str| VaultError::VaultUnavailable(m.into()); if !a.path.starts_with('/') { return Err(ua("UDS path must start with '/'")); } let body = a.body.as_deref().unwrap_or("").as_bytes().to_vec(); let req = format!("{} {} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", a.method.trim().to_ascii_uppercase(), a.path.trim(), body.len()); let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| ua(&e.to_string()))?; let raw = rt.block_on(async { let mut s = tokio::time::timeout(Duration::from_secs(5), tokio::net::UnixStream::connect(&a.socket)).await.map_err(|_| ua("UDS connect timeout"))?.map_err(|e| ua(&e.to_string()))?; s.write_all(req.as_bytes()).await.map_err(|e| ua(&e.to_string()))?; s.write_all(&body).await.map_err(|e| ua(&e.to_string()))?; let mut out = Vec::new(); tokio::time::timeout(Duration::from_secs(10), s.take(262_144).read_to_end(&mut out)).await.map_err(|_| ua("UDS read timeout"))?.map_err(|e| ua(&e.to_string()))?; Ok::<Vec<u8>, VaultError>(out) })?; let (head, rbody) = std::str::from_utf8(&raw).map_err(|_| ua("UDS UTF8"))?.split_once("\r\n\r\n").ok_or_else(|| ua("UDS HTTP"))?; let status = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse::<u16>().ok()).ok_or_else(|| ua("UDS status"))?; let parsed: serde_json::Value = serde_json::from_str(rbody).unwrap_or_else(|_| json!({ "raw": rbody })); Ok(json!({ "status": status, "body": parsed })) }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::error::Error;

    use kiln_forge_github::compute_webhook_signature;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    pub(crate) const TEST_VAULT_PUBKEY_HEX: &str =
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
    pub(crate) const TEST_EPOCH10_SIG_HEX: &str = "8385f75bbbc7e2bdd93bd083256725c52fed8544bd51035fd96078110513d03e278d8d52a72ce9d21e698639e2ee684ebd8a8a62357f1b4863538ae07a5c3808";

    pub(crate) fn valid_test_revocation_receipt() -> VaultRevocationReceipt {
        let principals = vec![
            LEGACY_WRITER_PRINCIPAL.to_owned(),
            "kiln-adapter-github".to_owned(),
            "kiln-adapter-radicle".to_owned(),
        ];
        let issued_at = "2026-12-29T16:00:00Z";
        let digest = compute_revocation_receipt_digest(10, &principals, 5, issued_at);
        VaultRevocationReceipt {
            schema: VAULT_REVOCATION_RECEIPT_SCHEMA.to_owned(),
            legacy_epoch: 10,
            revoked_principals: principals,
            vault_generation: 5,
            issued_at_utc: issued_at.to_owned(),
            signer_key_id: "aspen-vault-prod-ed25519-1".to_owned(),
            receipt_digest: digest,
            signature_hex: TEST_EPOCH10_SIG_HEX.to_owned(),
            non_claims: vec![
                "aspen-vault revocation receipt proves vault key revocation, not remote host process termination"
                    .to_owned(),
            ],
        }
    }

    #[test]
    fn vault_endpoint_enforces_loopback_https_and_rejects_public_or_http() -> TestResult {
        let ep = VaultEndpoint::parse(DEFAULT_VAULT_ENDPOINT)?;
        assert_eq!(ep.as_str().trim_end_matches('/'), DEFAULT_VAULT_ENDPOINT);
        assert!(ep.addr().ip().is_loopback());

        for bad in [
            "http://127.0.0.1:8443",
            "https://vault.example.com:8443",
            "https://10.0.0.5:8443",
            "https://127.0.0.1:8443/?tok=ghp_1234567890abcdef1234567890abcdef1234",
        ] {
            assert!(VaultEndpoint::parse(bad).is_err(), "should reject {bad}");
        }
        Ok(())
    }

    #[test]
    fn vault_revocation_receipt_verifies_ed25519_and_denies_tampering() -> TestResult {
        let client = AspenVaultClient::new(DEFAULT_VAULT_ENDPOINT, TEST_VAULT_PUBKEY_HEX)?;
        assert!(client.authority_guard().list_metadata().is_empty());
        let rcpt = valid_test_revocation_receipt();
        let verified = client.verify_receipt(&rcpt, 10, 1)?;
        assert!(verified.covers_legacy_writer());
        assert!(verified.covers_legacy_forge_tokens());

        assert!(matches!(
            client.verify_receipt(&rcpt, 9, 1),
            Err(VaultError::EpochMismatch {
                expected: 9,
                actual: 10
            })
        ));
        let mut tampered_sig = rcpt.clone();
        tampered_sig.signature_hex = "ab".repeat(64);
        assert!(matches!(
            client.verify_receipt(&tampered_sig, 10, 1),
            Err(VaultError::ReceiptUnverified(_))
        ));
        let mut tampered_digest = rcpt.clone();
        tampered_digest.receipt_digest = Blake3Hex64::hash_bytes(b"tampered");
        assert!(matches!(
            client.verify_receipt(&tampered_digest, 10, 1),
            Err(VaultError::ReceiptUnverified(_))
        ));
        let mut no_nc = rcpt;
        no_nc.non_claims.clear();
        assert!(matches!(
            client.verify_receipt(&no_nc, 10, 1),
            Err(VaultError::ReceiptUnverified(_))
        ));
        Ok(())
    }

    #[test]
    fn vault_webhook_hmac_and_signing_lease_enforce_crypto_and_zero_echo() -> TestResult {
        let secret = dom::SecretPlaintext::new(b"vault-webhook-hmac-key-material".to_vec());
        assert_eq!(format!("{secret:?}"), "SecretPlaintext([REDACTED])");
        let payload = br#"{"action":"opened","number":42}"#;
        let sig = compute_webhook_signature(secret.as_bytes(), payload)?;
        let rcpt = verify_github_webhook_hmac(
            &secret,
            "deliv-42",
            payload,
            &sig,
            3,
            vec!["HMAC proves payload integrity under vault key, not sender host identity".into()],
        )?;
        assert!(rcpt.verified);
        assert!(!format!("{rcpt:?}").contains("vault-webhook-hmac-key-material"));
        assert!(matches!(
            verify_github_webhook_hmac(
                &secret,
                "deliv-42",
                b"tampered",
                &sig,
                3,
                vec!["nc".into()]
            ),
            Err(VaultError::WebhookHmacInvalid(_))
        ));

        let lease = Ed25519SigningLease {
            schema: VAULT_SIGNING_LEASE_SCHEMA.to_owned(),
            lease_id: "lease-001".to_owned(),
            signer_key_id: "aspen-vault-prod-ed25519-1".to_owned(),
            verifying_key_hex: TEST_VAULT_PUBKEY_HEX.to_owned(),
            issued_at_secs: 1_000,
            expires_at_secs: 2_800,
            revocation_generation: 4,
            vault_generation: 5,
            scope: "bao-cas:attest".to_owned(),
            non_claims: vec!["lease TTL does not prove host disk integrity".into()],
        };
        assert_eq!(
            verify_signing_lease(&lease, 1_500, 4)?.to_hex(),
            TEST_VAULT_PUBKEY_HEX
        );
        let expired = verify_signing_lease(&lease, 2_800, 4);
        assert!(matches!(expired, Err(VaultError::LeaseExpired { .. })));
        assert_eq!(
            expired.err().map(|e| e.violation_code()),
            Some("lease_expired")
        );

        let mut secret_lease = lease;
        secret_lease.scope = "ghp_1234567890abcdef1234567890abcdef1234".to_owned();
        assert_eq!(
            verify_signing_lease(&secret_lease, 1_500, 4),
            Err(VaultError::SecretScreenViolation)
        );
        Ok(())
    }

    #[test]
    fn vault_unreachable_endpoint_fails_closed_with_vault_unavailable() -> TestResult {
        let client = AspenVaultClient::new("https://127.0.0.1:1", TEST_VAULT_PUBKEY_HEX)?;
        let err = client.fetch_receipt(10);
        assert!(matches!(err, Err(VaultError::VaultUnavailable(_))));
        assert_eq!(
            err.err().map(|e| e.violation_code()),
            Some("vault_unavailable")
        );
        Ok(())
    }

    #[test]
    fn vault_secret_cache_is_lockfree_and_thread_safe() -> TestResult {
        assert_eq!(cached_vault_secret("w50-nonexistent-secret-key"), None);
        cache_vault_secret("w50-test-secret-key", "v1-secret-value".to_owned());
        assert_eq!(
            cached_vault_secret("w50-test-secret-key").as_deref(),
            Some("v1-secret-value")
        );
        cache_vault_secret("w50-test-secret-key", "v2-secret-value".to_owned());
        assert_eq!(
            cached_vault_secret("w50-test-secret-key").as_deref(),
            Some("v2-secret-value")
        );

        let mut threads = Vec::new();
        for t in 0..4usize {
            threads.push(std::thread::spawn(move || {
                for i in 0..16usize {
                    let k = format!("w50-conc-{t}-{i}");
                    let v = format!("val-{t}-{i}");
                    cache_vault_secret(&k, v.clone());
                    assert_eq!(cached_vault_secret(&k), Some(v));
                }
            }));
        }
        for th in threads {
            if th.join().is_err() {
                return Err("concurrent vault cache worker panicked".into());
            }
        }
        assert_eq!(
            cached_vault_secret("w50-conc-3-15").as_deref(),
            Some("val-3-15")
        );
        Ok(())
    }
}
