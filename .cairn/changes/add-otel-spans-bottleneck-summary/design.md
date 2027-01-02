# Design: OTel Spans Bottleneck Summary and Error Count

## Architecture

- Keep all telemetry storage lock-free (`AtomicU64` stage histograms + `watch::Sender<Arc<VecDeque<OtelSpan>>>` bounded ring of `MAX_RETAINED_SPANS = 256` entries) inside `crates/kiln-cli/src/telemetry.rs`.
- Extract a shared pure helper on `TelemetryRegistry` (e.g. `stages_and_bottleneck_summary(&self) -> (Map<String, Value>, Value)` or `bottleneck_summary_json(&self) -> Value`) that ranks all non-`TotalRequest` stages with `count > 0` by `(p95_us DESC, avg_us DESC, stage ASC)` so `snapshot_json` and `otel_spans_json` always report identical bottleneck data without duplicated logic.
- In `otel_spans_json(&self)`:
  - Compute `error_span_count = snap.iter().filter(|s| s.status_code != "OK").count()`.
  - Attach `error_span_count` and `bottleneck_summary` alongside `schema`, `max_retained_spans`, `count`, and `spans`.
- Preserve Day-0 ceilings (`<= 12,000` prod LOC, zero `unsafe`, zero `unwrap`/`expect`/`panic!` in production, zero `StdMutex`/`StdRwLock`/`AsyncMutex`).
