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
copy_enum! { pub McpTrustDomain { Production, DevEphemeral } }
dto! {
    pub McpRequest { pub jsonrpc: String, #[serde(default)] pub id: Value, pub method: String, #[serde(default)] pub params: Value }
    pub McpErrorBody { pub code: i32, pub message: String }
    pub McpResponse { pub jsonrpc: String, pub id: Value, #[serde(skip_serializing_if = "Option::is_none")] pub result: Option<Value>, #[serde(skip_serializing_if = "Option::is_none")] pub error: Option<McpErrorBody> }
    ToolCallParams { name: String, #[serde(default)] arguments: Value }
    ApplyCommandArgs { capability_token: String, group_id: String, profile: String, generation: u64, group_binding_ref: String, command: SdlcCommand }
}
plain_struct! {
    pub McpServerState { pub actor: SdlcDataspaceActor, pub trust_domain: McpTrustDomain, pub now_secs: u64 }
}
type RpcRes<T = Value> = Result<T, (i32, String)>;
def_fns! {
    pub(crate) fn has_secret(s: &str) -> bool { is_secret_value(s) || contains_secret_token(s) }
    fn chk(ok: bool, code: i32, msg: &str) -> RpcRes<()> { map_match! { ok => { true => Ok(()), false => Err((code, msg.into())) } } }
    fn resp(id: Value, r: RpcRes) -> McpResponse { map_match! { r => { Ok(v) => mk! { McpResponse { jsonrpc: "2.0".into(), id, result: Some(v), error: None } }, Err((code, msg)) => mk! { McpResponse { jsonrpc: "2.0".into(), id, result: None, error: Some(McpErrorBody { code, message: if has_secret(&msg) { "redacted error".into() } else { msg } }) } } } } }
    fn screen_secrets(v: &Value) -> RpcRes<()> { map_match! { v => { Value::String(s) => chk(!has_secret(s), -32003, "secret-bearing arg rejected"), Value::Array(xs) => xs.iter().try_for_each(screen_secrets), Value::Object(m) => m.values().try_for_each(screen_secrets), _ => Ok(()) } } }
    fn parse_arg<T: for<'de> Deserialize<'de>>(a: Value) -> RpcRes<T> { serde_json::from_value(map_match! { a.is_null() => { true => json!({}), false => a } }).map_err(|_| (-32602, "invalid tool arguments".into())) }
    fn to_json<T: Serialize>(r: Result<T, CliError>) -> RpcRes { serde_json::to_value(r.map_err(|e| (-32000, e.to_string()))?).map_err(|e| (-32603, e.to_string())) }
    fn e2<E: std::fmt::Display>(e: E) -> (i32, String) { (-32002, e.to_string()) }
}
impl McpServerState {
    pub fn new(c: &str, trust_domain: McpTrustDomain, now_secs: u64) -> Result<Self, CliError> {
        let actor = SdlcDataspaceActor::new(c, "kiln2-mcp", 1)?;
        Ok(mk! { Self { actor, trust_domain, now_secs } })
    }
    getters! { fn cid(&self) -> &str { self.actor.partitions().cluster_id() } }
    fn snap_for(&self, args: &Value) -> RpcRes<kiln_aspen_actors::SdlcDataspaceSnapshot> {
        let cid = self.cid();
        let t = map_match! { args => { Value::Null => cid, Value::Object(m) if m.keys().all(|k| k == "cluster") => m.get("cluster").and_then(Value::as_str).unwrap_or(cid), _ => return Err((-32602, "invalid tool arguments".into())) } };
        if t == cid {
            return Ok(self.actor.snapshot());
        }
        let a = SdlcDataspaceActor::new(t, "kiln2-mcp", 1).map_err(|e| (-32000, e.to_string()))?;
        Ok(a.snapshot())
    }
}
fn verify_cap_token(raw: &str, st: &McpServerState) -> RpcRes<()> {
    let (want, other) = map_match! { st.trust_domain => { McpTrustDomain::Production => (PROD_WIRE_PREFIX, DEV_WIRE_PREFIX), McpTrustDomain::DevEphemeral => (DEV_WIRE_PREFIX, PROD_WIRE_PREFIX) } };
    let msg = map_match! { raw.starts_with(other) => { true => "cross-domain token", false => "missing/invalid token" } };
    let body = raw.strip_prefix(want).ok_or_else(|| (-32001, msg.into()))?;
    let ps: Vec<_> = body.split('|').collect();
    let [cl, exp_s, n, d] = ps.as_slice() else {
        return Err((-32001, "malformed token".into()));
    };
    let exp = exp_s.parse::<u64>().unwrap_or(0);
    let ok = *cl == st.cid()
        && exp >= st.now_secs
        && exp > 0
        && aspen_ref_to_blake3(n).is_ok()
        && aspen_ref_to_blake3(d).is_ok();
    chk(ok, -32001, "capability token denied")
}
fn apply_mutation(arg: ApplyCommandArgs, st: &mut McpServerState) -> RpcRes {
    verify_cap_token(&arg.capability_token, st)?;
    let part = arg.command.partition();
    chk(
        arg.group_id == part.group_id().as_label(),
        -32002,
        "group_id mismatch",
    )?;
    let key = part
        .routing_key_from_profile_id(&arg.profile, arg.generation)
        .map_err(e2)?;
    let parts = st.actor.partitions();
    parts
        .validate_envelope(part, &key, &arg.group_binding_ref)
        .map_err(e2)?;
    let rcpt = st.actor.apply(arg.command).map_err(e2)?;
    let frame = st.actor.encode_receipt_transport_frame(&rcpt).map_err(e2)?;
    st.actor.validate_transport_frame(&frame).map_err(e2)?;
    let val = json!({ "partition": part.as_str(), "group_id": frame.group_id.as_label(), "profile": frame.profile.as_str(), "generation": frame.generation, "group_binding_ref": frame.group_binding_ref, "frame_digest": frame.frame_digest, "state_digest": rcpt.state_digest, "sequence": rcpt.sequence, "preserves_bytes_len": frame.encode_preserves_bytes().len(), "outcome": rcpt.outcome });
    Ok(val)
}
fn dispatch_tool(c: ToolCallParams, st: &mut McpServerState) -> RpcRes {
    let a = c.arguments;
    map_match! { c.name.as_str() => {
        "kiln2_status" => to_json(Ok(proj::project_fleet_status(&st.snap_for(&a)?, &[], &[]))),
        "kiln2_claims" => to_json(Ok(proj::project_claims(&st.snap_for(&a)?))),
        "kiln2_cockpit_envelope" => to_json(Ok(proj::project_cockpit_envelope(&st.snap_for(&a)?, &[], &[], &[]))),
        "kiln2_triad_status" => to_json(Ok(cmd::triad_status_from_snap(&st.snap_for(&a)?))),
        "kiln2_drain_plan" => to_json(cmd::run_drain_plan(parse_arg(a)?)),
        "kiln2_train_compile" => to_json(cmd::run_train_compile(parse_arg(a)?)),
        "kiln2_rising_tide_check" => { let mut r: cmd::RisingTideCheckArgs = parse_arg(a)?; if r.subject_id.is_empty() { st.cid().clone_into(&mut r.subject_id); } to_json(cmd::run_rising_tide_check(r)) },
        "kiln2_ouroboros_check" => to_json(cmd::run_ouroboros_check(parse_arg(a)?)),
        "kiln2_cas_plan" => to_json(cmd::run_cas_plan(parse_arg(a)?)),
        "kiln2_rsi_gate" => to_json(cmd::run_rsi_gate(parse_arg(a)?)),
        "kiln2_cairn_build_gate" => to_json(cmd::run_cairn_build_gate(parse_arg(a)?)),
        "kiln2_apply_command" => apply_mutation(parse_arg(a)?, st),
        _ => Err((-32601, "unknown MCP tool".into())),
    } }
}
fn eval_mcp(req: McpRequest, st: &mut McpServerState) -> RpcRes {
    chk(req.jsonrpc == "2.0", -32600, "jsonrpc version must be 2.0")?;
    screen_secrets(&req.params)?;
    map_match! { req.method.as_str() => {
        "initialize" => Ok(json!({"protocolVersion":"2024-11-05","serverInfo":{"name":"kiln2","version":"0.1.0"},"capabilities":{"tools":{}}})),
        "tools/list" => { let mut tools = cmd::describe_mcp_surface().tools; tools.push(mk! { McpToolDescriptor { name: "kiln2_apply_command".into(), read_only: false, backed_by: "aspen.sdlc_command.v1".into(), description: "Aspen SdlcCommand".into() } }); Ok(json!({ "tools": tools })) },
        "tools/call" => dispatch_tool(parse_arg(req.params)?, st),
        _ => Err((-32601, "unknown JSON-RPC method".into())),
    } }
}
pub fn handle_mcp_jsonrpc_line(line: &str, state: &mut McpServerState) -> McpResponse {
    if line.len() > MAX_MCP_FRAME_BYTES {
        return resp(Value::Null, Err((-32600, OVER_MSG.into())));
    }
    map_match! { serde_json::from_str::<McpRequest>(line) => { Ok(req) => resp(req.id.clone(), eval_mcp(req, state)), Err(_) => resp(Value::Null, Err((-32700, "invalid JSON-RPC 2.0".into()))) } }
}
pub fn run_mcp_stdio_loop<R: BufRead, W: Write>(
    mut r: R,
    w: &mut W,
    st: &mut McpServerState,
) -> Result<usize, CliError> {
    let (mut buf, mut n_ok) = (Vec::new(), 0usize);
    let cap = MAX_MCP_FRAME_BYTES.saturating_add(2) as u64;
    let me = |e: std::io::Error| CliError::Transport(e.to_string());
    loop {
        buf.clear();
        if r.by_ref()
            .take(cap)
            .read_until(b'\n', &mut buf)
            .map_err(me)?
            == 0
        {
            break;
        }
        let line = std::str::from_utf8(&buf).map_or("", str::trim_end);
        if !line.is_empty() {
            let over = buf.len() > MAX_MCP_FRAME_BYTES && !buf.ends_with(b"\n");
            let out = map_match! { over => { true => resp(Value::Null, Err((-32600, OVER_MSG.into()))), false => handle_mcp_jsonrpc_line(line, st) } };
            serde_json::to_writer(&mut *w, &out)?;
            w.write_all(b"\n").map_err(me)?;
            n_ok = n_ok.saturating_add(1);
        }
    }
    w.flush().map_err(me)?;
    Ok(n_ok)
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
        assert_eq!(tools.len(), canonical.len() + 1);
        for (i, expected) in canonical.iter().enumerate() {
            assert_eq!(tools.get(i), Some(expected));
        }
        let mut_tool = tools.last().ok_or("missing mutation tool")?;
        assert_eq!(mut_tool.name, "kiln2_apply_command");
        assert!(!mut_tool.read_only);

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
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{},"rogue":true}"#,
            &mut state,
        );
        assert_eq!(unknown_field.error.as_ref().map(|e| e.code), Some(-32700));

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
}
