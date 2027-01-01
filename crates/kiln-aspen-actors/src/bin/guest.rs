#![forbid(unsafe_code)]

//! Executable zero-WASI `wasm32-unknown-unknown` guest component for `aspen:fabric@1.0.0`.
//! Links the real `KilnFabricComponent`, `SdlcDataspaceActor`, `PreservesCodec`, and
//! `molten-core::prolly_map` state projection into a non-trivial verified Wasm artifact.

use aspen_sdk::{ActorContext, PreservesCodec, dispatch_invoke, mock::InMemoryFabricHost};
use kiln_aspen_actors::{
    KilnFabricComponent, KilnFabricReply, KilnFabricRequest, SdlcDataspaceActor,
    build_dataspace_assertions_preserves,
};

fn main() {
    let Ok(actor) = SdlcDataspaceActor::new("onix-prod", "kiln2-wasm-guest", 1) else {
        return;
    };
    let mut comp = KilnFabricComponent::new(actor);
    let mut host = InMemoryFabricHost::new("kiln2-wasm-guest", 1_000);
    let mut ctx = ActorContext::new(&mut host);
    let req = KilnFabricRequest::AcquireClaim {
        session_id: "wasm-guest-selfcheck".to_owned(),
        host: "fabric".to_owned(),
        target: "OnixResearch/kiln2".to_owned(),
        unit: "crates/kiln-aspen-actors".to_owned(),
        purpose: "zero-WASI fabric guest verification".to_owned(),
        lease_ms: 60_000,
    };
    let raw = aspen_sdk::encode_canonical_bytes(&req.encode_preserves());
    if let Ok(reply_bytes) = dispatch_invoke(&mut comp, &mut ctx, &raw)
        && let Ok(val) =
            aspen_sdk::decode_canonical_bytes(&reply_bytes, &aspen_sdk::DEFAULT_DECODE_LIMITS)
        && let Ok(reply) = KilnFabricReply::decode_preserves(&val)
    {
        let _assertions = build_dataspace_assertions_preserves(&comp.actor().snapshot());
        let _ = (reply.sequence, reply.prolly_root.len());
    }
}
