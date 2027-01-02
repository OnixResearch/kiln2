# Design: Hillclimb worker_phase.agy_ms.p95_ms

## Approach

- Capture a deterministic BEFORE snapshot with `nu scripts/kiln2_perf_hillclimb.nu audit --json` and `GET /v1/otel/spans`.
- Optimize the code under `scripts` that dominates `worker_phase.agy_ms` without widening any Day-0 ceiling.
- Re-measure under an identical workload and roll out through the metric-gated canary.

## Acceptance Gate

- The rollout uses `rollout-with-rollback --metric-gate` with `--max-error-spans 0` and `--max-p95-ratio-bps 12500`, so a regression auto-rolls back to prev-gen.

