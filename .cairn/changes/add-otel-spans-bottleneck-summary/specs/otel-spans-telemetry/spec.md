## ADDED Requirements

### Requirement: OTel Spans Bottleneck Summary & Error Span Count (`GET /v1/otel/spans`)

r[kiln2.telemetry.otel_spans_bottleneck_summary] `TelemetryRegistry::otel_spans_json` in `crates/kiln-cli/src/telemetry.rs` MUST include `error_span_count` (the exact count of retained spans whose `status_code != "OK"`) and `bottleneck_summary` (computed via a single shared helper with `TelemetryRegistry::snapshot_json` ranking non-`TotalRequest` stages with `count > 0` by `p95_us` descending, `avg_us` descending, and stage name ascending) while preserving all existing keys (`schema`, `max_retained_spans`, `count`, `spans`), lock-free watch/atomic storage, and Day-0 `kiln2` ceilings (`#![forbid(unsafe_code)]`, zero production `unwrap`/`expect`/`panic!`, zero `StdMutex`/`StdRwLock`/`AsyncMutex`, `<= 12_000` prod LOC).

#### Scenario: Mixed OK and error spans with recorded component stages report exact summary parity

r[kiln2.telemetry.otel_spans_bottleneck_summary.accepted]
- GIVEN a `TelemetryRegistry` with recorded non-`TotalRequest` stage latencies and retained spans containing both `"OK"` and non-`"OK"` (e.g. `"ERROR"`, `"UNSET"`) status codes
- WHEN `TelemetryRegistry::otel_spans_json()` is called
- THEN `error_span_count` MUST equal the exact number of retained spans whose `status_code != "OK"`, and `bottleneck_summary` MUST equal `TelemetryRegistry::snapshot_json()["bottleneck_summary"]` with `top_stage`, `top_p95_us`, `top_avg_us`, and `ranked` populated.

#### Scenario: Empty, TotalRequest-only, and evicted error spans remain bounded and accurate

r[kiln2.telemetry.otel_spans_bottleneck_summary.rejected]
- GIVEN a `TelemetryRegistry` that is empty, has only `ComponentStage::TotalRequest` samples, or has pushed more than `MAX_RETAINED_SPANS` subsequent `"OK"` spans evicting earlier error spans
- WHEN `TelemetryRegistry::otel_spans_json()` is called
- THEN `bottleneck_summary.top_stage` MUST be `null` with an empty `ranked` array when no non-`TotalRequest` stage has samples, and `error_span_count` MUST drop to `0` once older non-`"OK"` spans are evicted from the bounded ring.
