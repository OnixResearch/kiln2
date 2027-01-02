# Add Bottleneck Summary and Error Span Count to `/v1/otel/spans`

## Motivation

Live `kiln2` production telemetry exposes per-stage histograms and ranked bottlenecks on `GET /v1/metrics` (`TelemetryRegistry::snapshot_json`), while `GET /v1/otel/spans` (`TelemetryRegistry::otel_spans_json`) currently omits both `bottleneck_summary` and `error_span_count`. Operators and autonomous hillclimbing probes querying `GET /v1/otel/spans` cannot see the current top latency stage or whether retained spans contain non-`OK` errors in a single lock-free request.

## Scope

- Target file: `crates/kiln-cli/src/telemetry.rs`
- Extract the bottleneck ranking logic shared with `TelemetryRegistry::snapshot_json` into a pure helper method on `TelemetryRegistry` so both endpoints stay consistent with zero duplication.
- Extend `TelemetryRegistry::otel_spans_json(&self)` to include:
  - `error_span_count`: `usize` count of retained spans in the bounded watch ring whose `status_code != "OK"`.
  - `bottleneck_summary`: identical structured ranking object (`top_stage`, `top_p95_us`, `top_avg_us`, `ranked`) produced by the shared helper.
- Preserve all existing fields (`schema`, `max_retained_spans`, `count`, `spans`) and all `kiln2` architectural invariants (`unsafe_code = forbid`, zero `unwrap`/`expect`/`panic!` in production code, zero `StdMutex`/`StdRwLock`/`AsyncMutex`, `clippy::pedantic` clean, and production Rust LOC well below `MAX_PROD_RUST_LOC`).
