## ADDED Requirements

### Requirement: Hillclimb worker_phase.agy_ms.p95_ms

r[kiln2.perf_hillclimb.hillclimb_worker_phase_agy_ms] The implementation under `scripts` MUST reduce `worker_phase.agy_ms.p95_ms` from its BEFORE baseline of 901943.0 ms toward the goal of 450971.5 ms while keeping live `/v1/otel/spans` `error_span_count` at 0 after restart and `bottleneck_summary.top_p95_us` within 12500 bps of the BEFORE value.

#### Scenario: Candidate meets the measured goal

r[kiln2.perf_hillclimb.hillclimb_worker_phase_agy_ms.accepted]
- GIVEN the BEFORE baseline 901943.0 ms recorded for `worker_phase.agy_ms.p95_ms`
- WHEN the candidate generation is rolled out with the metric gate enabled and the audit is re-run under the same workload
- THEN the AFTER `worker_phase.agy_ms.p95_ms` MUST be at most 450971.5 ms and the metric gate MUST report `passed: true`.

#### Scenario: Regressing candidate is rolled back

r[kiln2.perf_hillclimb.hillclimb_worker_phase_agy_ms.rejected]
- GIVEN a candidate whose AFTER `error_span_count` exceeds the ceiling or whose AFTER `top_p95_us` exceeds 12500 bps of BEFORE
- WHEN `rollout-with-rollback --metric-gate` evaluates the candidate
- THEN the rollout MUST restore prev-gen with `unit_mutations: 0` and record `metric_gate.passed: false` with a reason.

