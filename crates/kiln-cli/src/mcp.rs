//! Bounded JSON-RPC 2.0 stdio MCP server with capability-gated Aspen command dispatch.
// r[impl kiln2.triad_native.live_mcp_jsonrpc_server]
use std::io::{BufRead, Read, Write};

use kiln_aspen_actors::{SdlcCommand, SdlcDataspaceActor, aspen_ref_to_blake3};
use kiln_domain::contains_secret_token;
use kiln_projections as proj;
use secret_screen_core::is_secret_value;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::commands::{
    self as cmd, CliError, McpToolDescriptor, consts, copy_enum, def_fns, dto, getters, map_match,
    mk, plain_struct,
};

consts! {
    pub MAX_MCP_FRAME_BYTES: usize = 262_144, PROD_WIRE_PREFIX: &str = "aspen.trust.production.v1:",
    DEV_WIRE_PREFIX: &str = "aspen.trust.dev-ephemeral.v1:", OVER_MSG: &str = "MCP frame exceeds MAX_MCP_FRAME_BYTES",
}
copy_enum! { pub McpTrustDomain { Production, DevEphemeral } pub McpWriteMode { ReadWrite, ShadowReadOnly } }
dto! {
    pub McpErrorBody { pub code: i32, pub message: String }
    pub McpResponse { pub jsonrpc: String, pub id: Value, #[serde(skip_serializing_if = "Option::is_none")] pub result: Option<Value>, #[serde(skip_serializing_if = "Option::is_none")] pub error: Option<McpErrorBody> }
    ApplyCommandArgs { capability_token: String, group_id: String, profile: String, generation: u64, group_binding_ref: String, command: SdlcCommand }
}
plain_struct! {
    pub McpServerState { pub actor: SdlcDataspaceActor, pub trust_domain: McpTrustDomain, pub now_secs: u64, pub shadow_readonly: bool, pub live_endpoint: Option<String>, pub live_uds_socket: Option<String> }
}
type RpcRes<T = Value> = Result<T, (i32, String)>;
def_fns! {
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] pub struct McpRequest { pub jsonrpc: String, #[serde(default)] pub id: Value, pub method: String, #[serde(default)] pub params: Value }
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] struct ToolCallParams { name: String, #[serde(default)] arguments: Value, #[serde(default, rename = "_meta")] _meta: Option<Value> }
    pub(crate) fn has_secret(s: &str) -> bool { is_secret_value(s) || contains_secret_token(s) }
    fn chk(ok: bool, code: i32, msg: &str) -> RpcRes<()> { map_match! { ok => { true => Ok(()), false => Err((code, msg.into())) } } }
    fn resp(id: Value, r: RpcRes) -> McpResponse { map_match! { r => { Ok(v) => mk! { McpResponse { jsonrpc: "2.0".into(), id, result: Some(v), error: None } }, Err((code, msg)) => mk! { McpResponse { jsonrpc: "2.0".into(), id, result: None, error: Some(McpErrorBody { code, message: if has_secret(&msg) { "redacted error".into() } else { msg } }) } } } } }
    fn screen_secrets(v: &Value) -> RpcRes<()> { map_match! { v => { Value::String(s) => chk(!has_secret(s), -32003, "secret-bearing arg rejected"), Value::Array(xs) => xs.iter().try_for_each(screen_secrets), Value::Object(m) => m.values().try_for_each(screen_secrets), _ => Ok(()) } } }
    fn parse_arg<T: for<'de> Deserialize<'de>>(a: Value) -> RpcRes<T> { serde_json::from_value(map_match! { a.is_null() => { true => json!({}), false => a } }).map_err(|_| (-32602, "invalid tool arguments".into())) }
    fn to_json<T: Serialize>(r: Result<T, CliError>) -> RpcRes { let v = serde_json::to_value(r.map_err(|e| (-32000, e.to_string()))?).map_err(|e| (-32603, e.to_string()))?; let n = serde_json::to_vec(&v).map_err(|e| (-32603, e.to_string()))?.len(); chk(n <= MAX_MCP_FRAME_BYTES, -32600, OVER_MSG)?; Ok(v) }
    fn e2<E: std::fmt::Display>(e: E) -> (i32, String) { (-32002, e.to_string()) }
    fn cap_body(raw: &str, td: McpTrustDomain) -> Result<&str, bool> { let (w, o) = map_match! { td => { McpTrustDomain::Production => (PROD_WIRE_PREFIX, DEV_WIRE_PREFIX), McpTrustDomain::DevEphemeral => (DEV_WIRE_PREFIX, PROD_WIRE_PREFIX) } }; raw.strip_prefix(w).ok_or_else(|| raw.starts_with(o)) }
    fn cap_fields_ok(cl: &str, cid: &str, exp_s: &str, now: u64, n: &str, d: &str, no_ph: bool) -> bool { let exp = exp_s.parse::<u64>().unwrap_or(0); let ok_ref = |r| aspen_ref_to_blake3(r).is_ok_and(|b| !no_ph || !b.is_repeated_byte_placeholder()); cl == cid && exp >= now && exp > 0 && ok_ref(n) && ok_ref(d) }
    pub(crate) fn verify_scoped_cap_token(raw: &str, trust_domain: McpTrustDomain, cluster_id: &str, now_secs: u64, expected_scope: &str) -> Result<(), CliError> {
        let body = cap_body(raw, trust_domain).map_err(|cross| CliError::Transport(if cross { "cross-domain capability token rejected" } else { "missing or invalid capability token" }.into()))?;
        let ps: Vec<_> = body.split('|').collect();
        let [cl, exp_s, n, d, sc] = ps.as_slice() else { return Err(CliError::Transport("malformed scoped capability token".into())); };
        if !cap_fields_ok(cl, cluster_id, exp_s, now_secs, n, d, true) || expected_scope.is_empty() || *sc != expected_scope { return Err(CliError::Transport("capability token scope, expiry, or digest denied".into())); }
        Ok(())
    }
    impl McpServerState {
        pub fn new(c: &str, trust_domain: McpTrustDomain, now_secs: u64) -> Result<Self, CliError> { Self::new_with_mode(c, trust_domain, now_secs, McpWriteMode::ReadWrite) }
        pub fn new_with_mode(c: &str, trust_domain: McpTrustDomain, now_secs: u64, mode: McpWriteMode) -> Result<Self, CliError> { Ok(mk! { Self { actor: SdlcDataspaceActor::new(c, "kiln2-mcp", 1)?, trust_domain, now_secs, shadow_readonly: mode == McpWriteMode::ShadowReadOnly, live_endpoint: None, live_uds_socket: None } }) }
        getters! { fn cid(&self) -> &str { self.actor.partitions().cluster_id() } }
        fn snap_for(&self, args: &Value) -> RpcRes<kiln_aspen_actors::SdlcDataspaceSnapshot> {
            let cid = self.cid();
            let t = map_match! { args => { Value::Null => cid, Value::Object(m) if m.keys().all(|k| k == "cluster") => m.get("cluster").and_then(Value::as_str).unwrap_or(cid), _ => return Err((-32602, "invalid tool arguments".into())) } };
            Ok(if t == cid { self.actor.snapshot() } else { SdlcDataspaceActor::new(t, "kiln2-mcp", 1).map_err(|e| (-32000, e.to_string()))?.snapshot() })
        }
    }
    fn verify_cap_token(raw: &str, st: &McpServerState) -> RpcRes<()> {
        let body = cap_body(raw, st.trust_domain).map_err(|cross| (-32001, if cross { "cross-domain token" } else { "missing/invalid token" }.into()))?;
        let ps: Vec<_> = body.split('|').collect();
        let [cl, exp_s, n, d] = ps.as_slice() else { return Err((-32001, "malformed token".into())); };
        chk(cap_fields_ok(cl, st.cid(), exp_s, st.now_secs, n, d, false), -32001, "capability token denied")
    }
    fn apply_mutation(arg: ApplyCommandArgs, st: &mut McpServerState) -> RpcRes {
        chk(!st.shadow_readonly, -32001, "shadow_readonly forbids mutations")?;
        verify_cap_token(&arg.capability_token, st)?;
        let part = arg.command.partition();
        chk(arg.group_id == part.group_id().as_label(), -32002, "group_id mismatch")?;
        let key = part.routing_key_from_profile_id(&arg.profile, arg.generation).map_err(e2)?;
        st.actor.partitions().validate_envelope(part, &key, &arg.group_binding_ref).map_err(e2)?;
        let rcpt = st.actor.apply(arg.command).map_err(e2)?;
        let frame = st.actor.encode_receipt_transport_frame(&rcpt).map_err(e2)?;
        st.actor.validate_transport_frame(&frame).map_err(e2)?;
        Ok(json!({ "partition": part.as_str(), "group_id": frame.group_id.as_label(), "profile": frame.profile.as_str(), "generation": frame.generation, "group_binding_ref": frame.group_binding_ref, "frame_digest": frame.frame_digest, "state_digest": rcpt.state_digest, "sequence": rcpt.sequence, "preserves_bytes_len": frame.encode_preserves_bytes().len(), "outcome": rcpt.outcome }))
    }
    fn epistemic_cockpit_tool(a: Value, st: &McpServerState) -> RpcRes { let (cl, finp) = map_match! { a => { Value::Null => (None, None), Value::Object(mut m) if m.keys().all(|k| matches!(k.as_str(), "cluster" | "factory")) => (m.remove("cluster").and_then(|v| v.as_str().map(str::to_owned)), m.remove("factory").map(parse_arg::<proj::FactoryEpistemicInput>).transpose()?), _ => return Err((-32602, "invalid tool arguments".into())) } }; let snap = map_match! { cl.as_deref() => { Some(c) if c != st.cid() => SdlcDataspaceActor::new(c, "kiln2-mcp", 1).map_err(|e| (-32000, e.to_string()))?.snapshot(), _ => st.actor.snapshot() } }; let inp = finp.unwrap_or_else(|| proj::default_factory_epistemic_input(&snap)); let ef = proj::project_epistemic_cockpit_frame(None, proj::StreamResumeMode::FullResync, &snap, &[], &[], &[], &inp).map_err(|e| (-32000, e.to_string()))?; proj::verify_epistemic_cockpit_frame(&ef, None).map_err(|e| (-32000, e.to_string()))?; to_json(Ok(ef)) }
    fn cockpit_steer_tool(a: Value, st: &McpServerState) -> RpcRes { chk(!st.shadow_readonly, -32001, "shadow_readonly forbids operator steering mutations")?; let req: crate::server::OperatorSteeringRequest = parse_arg(a)?; let dec = crate::server::evaluate_operator_steering(st.shadow_readonly, st.cid(), st.trust_domain, st.now_secs, &req).map_err(|e| (-32001, e.to_string()))?; to_json(Ok(dec)) }
    fn claim_err_rpc((code, body): (u16, String)) -> (i32, String) { let rc = map_match! { code => { 403 => -32001, 404 => -32004, 409 => -32009, _ => -32002 } }; let msg = serde_json::from_str::<Value>(&body).ok().and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned)).unwrap_or(body); (rc, msg) }
    fn proxy_live(ep: &str, uds: Option<&str>, method: &str, path: &str, body: Option<&Value>) -> RpcRes {
        if let Some(sock) = uds && (ep.contains("127.0.0.1") || ep.contains("localhost") || ep.contains("[::1]")) && std::path::Path::new(sock).exists() {
            let body_str = body.map(serde_json::to_string).transpose().map_err(|e| (-32602, e.to_string()))?;
            if let Ok(v) = crate::vault::run_uds_req(&mk! { crate::vault::UdsReqArgs { socket: sock.to_owned(), method: method.to_owned(), path: path.to_owned(), body: body_str } }) {
                let code = u16::try_from(v.get("status").and_then(Value::as_u64).unwrap_or(500)).unwrap_or(500);
                let out = v.get("body").cloned().unwrap_or(Value::Null);
                return if code == 200 { Ok(out) } else { Err(claim_err_rpc((code, out.to_string()))) };
            }
        }
        let raw = body.map(serde_json::to_vec).transpose().map_err(|e| (-32602, e.to_string()))?;
        let (code, txt) = crate::server::peer_http(ep, method, path, "", raw.as_deref(), MAX_MCP_FRAME_BYTES as u64).ok_or_else(|| (-32000, format!("kiln2 endpoint unreachable: {ep}")))?;
        if code != 200 { return Err(claim_err_rpc((code, txt))); }
        serde_json::from_str(&txt).map_err(|e| (-32603, e.to_string()))
    }
    fn wrap_live_mcp(v: Value) -> Value {
        let txt = serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string());
        let content = json!([{ "type": "text", "text": txt }]);
        match v { Value::Object(mut m) => { m.insert("content".into(), content); Value::Object(m) } other => json!({ "content": content, "data": other }) }
    }
    fn claim_write_tool(op: &str, mut a: Value, st: &mut McpServerState) -> RpcRes {
        chk(!st.shadow_readonly, -32001, "shadow_readonly forbids claim mutations")?;
        if let Some(tok) = a.as_object_mut().and_then(|m| m.remove("capability_token")) { let raw = tok.as_str().ok_or((-32001, "invalid capability_token".into()))?; verify_cap_token(raw, st)?; }
        if let Some(ep) = st.live_endpoint.as_deref() { return proxy_live(ep, st.live_uds_socket.as_deref(), "POST", &format!("/v1/claims/{op}"), Some(&a)); }
        let mut last_ms = st.actor.claims().active_claims().map(|c| c.created_at_ms).max().unwrap_or(0).max(st.now_secs.saturating_mul(1_000));
        let res = map_match! { op => {
            "acquire" => crate::server::apply_claim_acquire(&mut st.actor, &mut last_ms, parse_arg(a)?),
            "touch" => crate::server::apply_claim_touch(&mut st.actor, parse_arg(a)?),
            "renew" => crate::server::apply_claim_renew(&mut st.actor, &mut last_ms, &parse_arg(a)?),
            "release" => crate::server::apply_claim_release(&mut st.actor, parse_arg(a)?),
            "widen" => crate::server::apply_claim_resize(&mut st.actor, parse_arg(a)?, true),
            _ => crate::server::apply_claim_resize(&mut st.actor, parse_arg(a)?, false),
        } }.map_err(claim_err_rpc)?;
        st.now_secs = st.now_secs.max(last_ms / 1_000);
        to_json(Ok(res))
    }
    fn dispatch_tool(c: ToolCallParams, st: &mut McpServerState) -> RpcRes {
        let (a, ep, uds) = (c.arguments, st.live_endpoint.clone(), st.live_uds_socket.clone());
        let res = map_match! { c.name.as_str() => {
            "kiln2_status" => if let Some(u) = ep.as_deref() { proxy_live(u, uds.as_deref(), "GET", "/v1/status", None) } else { to_json(Ok(proj::project_fleet_status(&st.snap_for(&a)?, &[], &[]))) },
            "kiln2_claims" => if let Some(u) = ep.as_deref() { proxy_live(u, uds.as_deref(), "GET", "/v1/claims", None) } else { to_json(Ok(proj::project_claims(&st.snap_for(&a)?))) },
            "kiln2_projects" => if let Some(u) = ep.as_deref() { proxy_live(u, uds.as_deref(), "GET", "/v1/projects", None) } else { Ok(json!({ "count": 0, "projects": [] })) },
            "kiln2_cockpit_envelope" => if let Some(u) = ep.as_deref() { proxy_live(u, uds.as_deref(), "GET", "/v1/cockpit/contract", None) } else { to_json(Ok(proj::project_cockpit_envelope(&st.snap_for(&a)?, &[], &[], &[]))) },
            "kiln2_epistemic_cockpit" => if let Some(u) = ep.as_deref() { proxy_live(u, uds.as_deref(), "GET", "/v1/cockpit/factory", None) } else { epistemic_cockpit_tool(a, st) },
            "kiln2_triad_status" => to_json(Ok(cmd::triad_status_from_snap(&st.snap_for(&a)?))), "kiln2_drain_plan" => to_json(cmd::run_drain_plan(parse_arg(a)?)),
            "kiln2_train_compile" => to_json(cmd::run_train_compile(parse_arg(a)?)),
            "kiln2_rising_tide_check" => { let mut r: cmd::RisingTideCheckArgs = parse_arg(a)?; if r.subject_id.is_empty() { st.cid().clone_into(&mut r.subject_id); } to_json(cmd::run_rising_tide_check(r)) },
            "kiln2_ouroboros_check" => to_json(cmd::run_ouroboros_check(parse_arg(a)?)), "kiln2_cas_plan" => to_json(cmd::run_cas_plan(parse_arg(a)?)),
            "kiln2_rsi_gate" => to_json(cmd::run_rsi_gate(parse_arg(a)?)), "kiln2_cairn_build_gate" => to_json(cmd::run_cairn_build_gate(parse_arg(a)?)),
            "kiln2_ouroboros_daemon" => to_json(crate::ouroboros_daemon::run_ouroboros_daemon_cycle(parse_arg(a)?)),
            "kiln2_review_inversion_gate" => to_json(crate::ouroboros_daemon::run_review_inversion_gate(parse_arg(a)?)),
            "kiln2_cutover_gate" => to_json(Ok(cmd::run_cutover_gate(parse_arg(a)?))),
            "kiln2_cockpit_steer" => cockpit_steer_tool(a, st), "kiln2_apply_command" => apply_mutation(parse_arg(a)?, st),
            "kiln2_claim_acquire" => claim_write_tool("acquire", a, st), "kiln2_claim_touch" => claim_write_tool("touch", a, st),
            "kiln2_claim_renew" => claim_write_tool("renew", a, st), "kiln2_claim_release" => claim_write_tool("release", a, st),
            "kiln2_claim_widen" => claim_write_tool("widen", a, st), "kiln2_claim_narrow" => claim_write_tool("narrow", a, st),
            _ => Err((-32601, "unknown MCP tool".into())),
        } };
        if ep.is_some() { res.map(wrap_live_mcp) } else { res }
    }
    fn eval_mcp(req: McpRequest, st: &mut McpServerState) -> RpcRes {
        chk(req.jsonrpc == "2.0", -32600, "jsonrpc version must be 2.0")?;
        screen_secrets(&req.params)?;
        map_match! { req.method.as_str() => {
            "initialize" => Ok(json!({"protocolVersion":"2024-11-05","serverInfo":{"name":"kiln2","version":"0.1.0"},"capabilities":{"tools":{}}})),
            "ping" => Ok(json!({})),
            "tools/list" => {
                let mut tools = cmd::describe_mcp_surface().tools;
                let writes = cmd::mcp_rows! {
                    ("kiln2_cockpit_steer", crate::server::OPERATOR_STEERING_SCHEMA, "Capability-verified TCB steering"), ("kiln2_apply_command", "aspen.sdlc_command.v1", "Aspen SdlcCommand"),
                    ("kiln2_claim_acquire", "aspen.claims.acquire.v1", "Acquire fenced claim lease"), ("kiln2_claim_touch", "aspen.claims.touch.v1", "Record touched paths on claim"),
                    ("kiln2_claim_renew", "aspen.claims.renew.v1", "Renew active claim lease"), ("kiln2_claim_release", "aspen.claims.release.v1", "Release claim with fence check"),
                    ("kiln2_claim_widen", "aspen.claims.widen.v1", "Idempotently widen claim scopes"), ("kiln2_claim_narrow", "aspen.claims.narrow.v1", "Idempotently narrow claim scopes"),
                };
                tools.extend(writes.into_iter().map(|(n, b, d)| mk! { McpToolDescriptor { name: n.into(), read_only: false, backed_by: b.into(), description: d.into() } }));
                if st.live_endpoint.is_some() {
                    tools.push(mk! { McpToolDescriptor { name: "kiln2_projects".into(), read_only: true, backed_by: "kiln2.projects.v1".into(), description: "Enrolled fleet projects".into() } });
                    let schema = json!({ "type": "object", "properties": {}, "additionalProperties": true });
                    let wire: Vec<Value> = tools.into_iter().map(|t| json!({ "name": t.name, "read_only": t.read_only, "backed_by": t.backed_by, "description": t.description, "inputSchema": schema })).collect();
                    return Ok(json!({ "tools": wire }));
                }
                Ok(json!({ "tools": tools }))
            },
            "tools/call" => dispatch_tool(parse_arg(req.params)?, st),
            _ => Err((-32601, "unknown JSON-RPC method".into())),
        } }
    }
    pub fn handle_mcp_jsonrpc_line(line: &str, state: &mut McpServerState) -> McpResponse {
        if line.len() > MAX_MCP_FRAME_BYTES { return resp(Value::Null, Err((-32600, OVER_MSG.into()))); }
        map_match! { serde_json::from_str::<McpRequest>(line) => { Ok(req) => resp(req.id.clone(), eval_mcp(req, state)), Err(_) => resp(Value::Null, Err((-32700, "invalid JSON-RPC 2.0".into()))) } }
    }
    pub fn run_mcp_stdio_loop<R: BufRead, W: Write>(mut r: R, w: &mut W, st: &mut McpServerState) -> Result<usize, CliError> {
        let (mut buf, mut n_ok, cap, me) = (Vec::new(), 0usize, MAX_MCP_FRAME_BYTES.saturating_add(2) as u64, |e: std::io::Error| CliError::Transport(e.to_string()));
        loop {
            buf.clear();
            if r.by_ref().take(cap).read_until(b'\n', &mut buf).map_err(me)? == 0 { break; }
            let line = std::str::from_utf8(&buf).map_or("", str::trim_end);
            if !line.is_empty() {
                let over = buf.len() > MAX_MCP_FRAME_BYTES && !buf.ends_with(b"\n");
                if !over && serde_json::from_str::<McpRequest>(line).is_ok_and(|q| q.id.is_null() && q.method.starts_with("notifications/")) { continue; }
                let out = map_match! { over => { true => resp(Value::Null, Err((-32600, OVER_MSG.into()))), false => handle_mcp_jsonrpc_line(line, st) } };
                serde_json::to_writer(&mut *w, &out)?; w.write_all(b"\n").map_err(me)?; w.flush().map_err(me)?; n_ok = n_ok.saturating_add(1);
            }
        }
        w.flush().map_err(me)?; Ok(n_ok)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::error::Error;
    use std::io::Cursor;

    use kiln_aspen_actors::SdlcPartition;
    use kiln_domain::{Blake3Hex64, ClaimRequest, ClaimScope, HolderId};

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn prod_token(cluster: &str, expires: u64) -> String {
        let r1 = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(b"mcp-nonce-1").to_hex()
        );
        let r2 = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(b"mcp-digest-2").to_hex()
        );
        format!("{PROD_WIRE_PREFIX}{cluster}|{expires}|{r1}|{r2}")
    }

    fn dev_token(cluster: &str, expires: u64) -> String {
        let r1 = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(b"mcp-nonce-1").to_hex()
        );
        let r2 = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(b"mcp-digest-2").to_hex()
        );
        format!("{DEV_WIRE_PREFIX}{cluster}|{expires}|{r1}|{r2}")
    }

    fn sample_claim_command() -> SdlcCommand {
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: "crates/kiln-cli".to_owned(),
        });
        SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-mcp-1".to_owned(),
                host: "aspen1".to_owned(),
            },
            scopes,
            purpose: "mcp live claim mutation".to_owned(),
            lease_ms: 60_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        })
    }

    #[test]
    fn mcp_initialize_tools_list_parity_and_read_only_tools_succeed() -> TestResult {
        let mut state = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        let before_digest = state.actor.snapshot().state_digest;

        let init = handle_mcp_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            &mut state,
        );
        assert!(init.error.is_none());
        assert_eq!(init.id, json!(1));

        let list = handle_mcp_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            &mut state,
        );
        let tools_val = list
            .result
            .as_ref()
            .and_then(|v| v.get("tools"))
            .ok_or("missing tools")?;
        let tools: Vec<McpToolDescriptor> = serde_json::from_value(tools_val.clone())?;
        let canonical = cmd::describe_mcp_surface().tools;
        assert_eq!(canonical.len(), 15);
        assert_eq!(tools.len(), canonical.len() + 8);
        for (i, expected) in canonical.iter().enumerate() {
            assert_eq!(tools.get(i), Some(expected));
        }
        let expected_writes = [
            "kiln2_cockpit_steer",
            "kiln2_apply_command",
            "kiln2_claim_acquire",
            "kiln2_claim_touch",
            "kiln2_claim_renew",
            "kiln2_claim_release",
            "kiln2_claim_widen",
            "kiln2_claim_narrow",
        ];
        for (offset, name) in expected_writes.iter().enumerate() {
            let tool = tools
                .get(canonical.len() + offset)
                .ok_or("missing write tool")?;
            assert_eq!(tool.name, *name);
            assert!(!tool.read_only);
        }

        let status = handle_mcp_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kiln2_status","arguments":{}}}"#,
            &mut state,
        );
        assert!(status.error.is_none());
        assert_eq!(state.actor.snapshot().state_digest, before_digest);
        Ok(())
    }

    #[test]
    fn mcp_capability_authorized_mutation_emits_preserves_frame() -> TestResult {
        let mut state = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        let summary = state.actor.partitions().summary(SdlcPartition::Claims)?;
        let req = json!({
            "jsonrpc": "2.0",
            "id": "mut-1",
            "method": "tools/call",
            "params": {
                "name": "kiln2_apply_command",
                "arguments": {
                    "capability_token": prod_token("onix-prod", 5_000),
                    "group_id": summary.group_label,
                    "profile": summary.profile_id,
                    "generation": 1,
                    "group_binding_ref": summary.group_binding_ref,
                    "command": sample_claim_command()
                }
            }
        });
        let resp = handle_mcp_jsonrpc_line(&req.to_string(), &mut state);
        assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
        let res = resp.result.ok_or("missing result")?;
        assert_eq!(res.get("partition"), Some(&json!("claims")));
        assert_eq!(state.actor.snapshot().active_claims.len(), 1);
        Ok(())
    }

    #[test]
    fn mcp_rejects_unknown_tool_unknown_field_oversized_frame_and_secrets() -> TestResult {
        let mut state = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        let before = state.actor.snapshot().state_digest;

        let unknown_tool = handle_mcp_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kiln2_nonexistent","arguments":{}}}"#,
            &mut state,
        );
        assert_eq!(unknown_tool.error.as_ref().map(|e| e.code), Some(-32601));

        let unknown_field = handle_mcp_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kiln2_status","arguments":{"rogue":true}}}"#,
            &mut state,
        );
        assert_eq!(unknown_field.error.as_ref().map(|e| e.code), Some(-32602));

        let malformed = handle_mcp_jsonrpc_line(r#"{"jsonrpc":"2.0""#, &mut state);
        assert_eq!(malformed.error.as_ref().map(|e| e.code), Some(-32700));

        let oversized = "x".repeat(MAX_MCP_FRAME_BYTES + 1);
        let over_resp = handle_mcp_jsonrpc_line(&oversized, &mut state);
        assert_eq!(over_resp.error.as_ref().map(|e| e.code), Some(-32600));

        let secret = "ghp_1234567890abcdef1234567890abcdef1234";
        let secret_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "kiln2_status",
                "arguments": { "cluster": secret }
            }
        });
        let secret_resp = handle_mcp_jsonrpc_line(&secret_req.to_string(), &mut state);
        let err = secret_resp.error.ok_or("expected secret rejection")?;
        assert_eq!(err.code, -32003);
        assert!(!err.message.contains(secret));
        assert_eq!(state.actor.snapshot().state_digest, before);
        Ok(())
    }

    #[test]
    fn mcp_rejects_missing_and_cross_domain_capability_tokens_without_mutating() -> TestResult {
        let mut state = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        let before = state.actor.snapshot().state_digest;
        let summary = state.actor.partitions().summary(SdlcPartition::Claims)?;
        let make_req = |tok: String| {
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "kiln2_apply_command",
                    "arguments": {
                        "capability_token": tok,
                        "group_id": summary.group_label,
                        "profile": summary.profile_id,
                        "generation": 1,
                        "group_binding_ref": summary.group_binding_ref,
                        "command": sample_claim_command()
                    }
                }
            })
            .to_string()
        };
        assert_eq!(
            handle_mcp_jsonrpc_line(&make_req(String::new()), &mut state)
                .error
                .as_ref()
                .map(|e| e.code),
            Some(-32001)
        );
        let cross = handle_mcp_jsonrpc_line(&make_req(dev_token("onix-prod", 5_000)), &mut state);
        assert_eq!(cross.error.as_ref().map(|e| e.code), Some(-32001));
        assert_eq!(state.actor.snapshot().state_digest, before);
        Ok(())
    }

    #[test]
    fn mcp_stdio_loop_processes_multiple_frames_and_bounds_output() -> TestResult {
        let mut state = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
        );
        let mut out = Vec::new();
        let handled = run_mcp_stdio_loop(Cursor::new(input.as_bytes()), &mut out, &mut state)?;
        assert_eq!(handled, 2);
        Ok(())
    }

    fn scoped_token(prefix: &str, cluster: &str, expires: u64, scope: &str) -> String {
        let r1 = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(b"steer-nonce-1").to_hex()
        );
        let r2 = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(b"steer-digest-2").to_hex()
        );
        format!("{prefix}{cluster}|{expires}|{r1}|{r2}|{scope}")
    }

    #[test]
    fn mcp_epistemic_cockpit_and_capability_verified_steering_succeed() -> TestResult {
        let mut state = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        let before = state.actor.snapshot().state_digest;

        let proj_resp = handle_mcp_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"kiln2_epistemic_cockpit","arguments":{},"_meta":{"progressToken":"tok-1"}}}"#,
            &mut state,
        );
        assert!(proj_resp.error.is_none(), "err: {:?}", proj_resp.error);
        let ef: proj::EpistemicCockpitFrame =
            serde_json::from_value(proj_resp.result.ok_or("missing epistemic frame")?)?;
        proj::verify_epistemic_cockpit_frame(&ef, None)?;
        assert_eq!(ef.factory.shadow_parity_diffs.len(), 5);
        assert_eq!(state.actor.snapshot().state_digest, before);

        let dig = Blake3Hex64::hash_bytes(b"tcb-approval-proposal-1").to_wire();
        let steer_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "kiln2_cockpit_steer",
                "arguments": {
                    "capability_token": scoped_token(PROD_WIRE_PREFIX, "onix-prod", 2_000, crate::server::SCOPE_LATTICE_APPROVALS),
                    "capability_scope": crate::server::SCOPE_LATTICE_APPROVALS,
                    "target_cluster": "onix-prod",
                    "action": {
                        "action": "lattice_approval_decide",
                        "approval_id": "appr-42",
                        "proposal_wire": dig,
                        "expected_proposal_wire": dig,
                        "decision": "approve"
                    },
                    "non_claims": ["steering receipt verifies capability binding only"]
                }
            }
        });
        let steer_resp = handle_mcp_jsonrpc_line(&steer_req.to_string(), &mut state);
        assert!(steer_resp.error.is_none(), "err: {:?}", steer_resp.error);
        let dec: crate::server::OperatorSteeringDecision =
            serde_json::from_value(steer_resp.result.ok_or("missing decision")?)?;
        assert!(dec.admitted);
        assert_eq!(dec.nix_invocations, 0);
        assert_eq!(dec.external_write_count, 0);
        assert_eq!(
            dec.command_argv.first().map(String::as_str),
            Some("lattice")
        );
        Ok(())
    }

    fn rollback_steer_rpc(
        tok: &str,
        scope: &str,
        dig_a: &str,
        dig_b: &str,
        exe: Option<&str>,
    ) -> String {
        let mut obj = json!({
            "capability_token": tok,
            "capability_scope": scope,
            "target_cluster": "onix-prod",
            "action": {
                "action": "mantle_generation_rollback",
                "host": "aspen3",
                "previous_generation_wire": dig_a,
                "expected_generation_wire": dig_b
            },
            "non_claims": ["rollback steering receipt does not mutate remote host directly"]
        });
        if let (Some(e), Some(m)) = (exe, obj.as_object_mut()) {
            m.insert("requested_executable".to_owned(), json!(e));
        }
        json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": { "name": "kiln2_cockpit_steer", "arguments": obj }
        })
        .to_string()
    }

    #[test]
    fn negative_deny_mcp_steering_rejects_shadow_expired_wrong_scope_placeholder_and_nix()
    -> TestResult {
        use crate::server::{SCOPE_LATTICE_APPROVALS, SCOPE_MANTLE_ROLLBACK};
        let dig = Blake3Hex64::hash_bytes(b"mantle-prev-gen-7").to_wire();
        let tok = scoped_token(PROD_WIRE_PREFIX, "onix-prod", 5_000, SCOPE_MANTLE_ROLLBACK);

        let mut shadow = McpServerState::new_with_mode(
            "onix-prod",
            McpTrustDomain::Production,
            1_000,
            McpWriteMode::ShadowReadOnly,
        )?;
        let shadow_rpc = rollback_steer_rpc(&tok, SCOPE_MANTLE_ROLLBACK, &dig, &dig, None);
        assert!(
            handle_mcp_jsonrpc_line(&shadow_rpc, &mut shadow)
                .error
                .is_some()
        );

        let mut live = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        let ph = format!("b3:{}", "f".repeat(64));
        let other = Blake3Hex64::hash_bytes(b"wrong-gen").to_wire();
        let exp = scoped_token(PROD_WIRE_PREFIX, "onix-prod", 999, SCOPE_MANTLE_ROLLBACK);
        let cross = scoped_token(DEV_WIRE_PREFIX, "onix-prod", 5_000, SCOPE_MANTLE_ROLLBACK);
        let wrong = scoped_token(
            PROD_WIRE_PREFIX,
            "onix-prod",
            5_000,
            SCOPE_LATTICE_APPROVALS,
        );
        for bad in [
            rollback_steer_rpc(&exp, SCOPE_MANTLE_ROLLBACK, &dig, &dig, None),
            rollback_steer_rpc(&cross, SCOPE_MANTLE_ROLLBACK, &dig, &dig, None),
            rollback_steer_rpc(&wrong, SCOPE_LATTICE_APPROVALS, &dig, &dig, None),
            rollback_steer_rpc(&tok, SCOPE_MANTLE_ROLLBACK, &ph, &ph, None),
            rollback_steer_rpc(&tok, SCOPE_MANTLE_ROLLBACK, &dig, &other, None),
            rollback_steer_rpc(
                &tok,
                SCOPE_MANTLE_ROLLBACK,
                &dig,
                &dig,
                Some("nixos-rebuild"),
            ),
            rollback_steer_rpc(&tok, SCOPE_MANTLE_ROLLBACK, &dig, &dig, Some("sqlite3")),
        ] {
            assert!(handle_mcp_jsonrpc_line(&bad, &mut live).error.is_some());
        }
        Ok(())
    }

    #[test]
    fn every_listed_mcp_tool_is_dispatched_not_unknown() -> TestResult {
        let mut st = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        let list_resp = handle_mcp_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
            &mut st,
        );
        assert!(list_resp.error.is_none());
        let tools = list_resp
            .result
            .and_then(|v| v.get("tools").and_then(Value::as_array).cloned())
            .ok_or("missing tools list")?;
        assert!(!tools.is_empty());
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .ok_or("missing tool name")?;
            let req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": name, "arguments": {}, "_meta": { "progressToken": "t" } }
            });
            let resp = handle_mcp_jsonrpc_line(&req.to_string(), &mut st);
            if let Some(err) = resp.error {
                assert_ne!(
                    err.code, -32601,
                    "listed MCP tool `{name}` was not wired into dispatch_tool"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn mcp_2025_envelope_extra_fields_succeed_and_secret_args_rejected() -> TestResult {
        let mut st = McpServerState::new("onix-prod", McpTrustDomain::Production, 1_000)?;
        for name in ["kiln2_status", "kiln2_claims"] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "clientTraceId": "mcp-2025-ext",
                "params": {
                    "name": name,
                    "arguments": {},
                    "_meta": { "progressToken": 1 },
                    "progressToken": 1,
                    "task": {}
                }
            });
            let resp = handle_mcp_jsonrpc_line(&req.to_string(), &mut st);
            assert!(resp.error.is_none(), "{name} failed: {:?}", resp.error);
        }

        let acq = json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "kiln2_claim_acquire",
                "arguments": {
                    "holder": { "session_id": "sess-mcp-2025", "host": "aspen1" },
                    "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
                    "lease_secs": 60,
                    "purpose": "mcp 2025 envelope compatibility test",
                    "now_secs": 1_000
                },
                "_meta": { "progressToken": "p-2" },
                "progressToken": 2,
                "task": { "ttl": 30 }
            }
        });
        let acq_resp = handle_mcp_jsonrpc_line(&acq.to_string(), &mut st);
        assert!(
            acq_resp.error.is_none(),
            "acquire failed: {:?}",
            acq_resp.error
        );

        let secret = "ghp_1234567890abcdef1234567890abcdef1234";
        let secret_req = json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "kiln2_status",
                "arguments": { "cluster": secret },
                "_meta": { "progressToken": 3 },
                "progressToken": 3,
                "task": {}
            }
        });
        let secret_resp = handle_mcp_jsonrpc_line(&secret_req.to_string(), &mut st);
        let err = secret_resp.error.ok_or("expected secret rejection")?;
        assert_eq!(err.code, -32003);
        assert!(!err.message.contains(secret));
        Ok(())
    }
}
