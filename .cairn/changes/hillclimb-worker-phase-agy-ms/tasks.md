## Phase 1: Baseline, Optimization and Metric-Gated Acceptance for worker_phase.agy_ms.p95_ms

- [ ] [serial] Capture the BEFORE baseline: `worker_phase.agy_ms.p95_ms` = 901943.0 ms; `/v1/otel/spans` top_stage `iroh_replicate` top_p95_us = 3006312; error_span_count = 14; save the `audit --json` receipt linked to r[kiln2.perf_hillclimb.hillclimb_worker_phase_agy_ms].
- [ ] [serial] Implement the targeted optimization under `scripts` reducing `worker_phase.agy_ms.p95_ms` toward 450971.5 ms without lint suppressions or Nix calls linked to r[kiln2.perf_hillclimb.hillclimb_worker_phase_agy_ms].
- [ ] [serial] Add deterministic positive and negative-deny tests for the optimized path linked to r[kiln2.perf_hillclimb.hillclimb_worker_phase_agy_ms.accepted] and r[kiln2.perf_hillclimb.hillclimb_worker_phase_agy_ms.rejected].
- [ ] [serial] Acceptance (AFTER): re-run the audit and confirm `worker_phase.agy_ms.p95_ms` <= 450971.5 ms, AFTER `error_span_count` = 0 and AFTER `top_p95_us` <= 1.25x 3006312 us, then land through the canary `rollout-with-rollback --metric-gate` linked to r[kiln2.perf_hillclimb.hillclimb_worker_phase_agy_ms.accepted].

