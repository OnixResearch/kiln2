# Hillclimb: worker_phase.agy_ms.p95_ms

## Motivation

Live telemetry seeded by `scripts/kiln2_ouroboros_train.nu auto-seed-cairn` ranked `worker_phase.agy_ms` as the top measured bottleneck in OnixResearch/kiln2: Worker phase agy_ms p95 is 901943.0ms across 75 runs [failed_runs=64/78].
Audit digest `b3:6639356f1d52e3a1db9e4a7a47977f57531bb190709b6213198fdab2f0dd083d`; proposal digest `b3:51ad14529497108309ed0dc49cd5ed91a3e784185712dc47177bb31ce9762db8`.

## Measured Baseline

| Metric | BEFORE | Goal |
| :--- | ---: | ---: |
| `worker_phase.agy_ms.p95_ms` | 901943.0 ms | 450971.5 ms |
| `/v1/otel/spans` `bottleneck_summary.top_p95_us` | 3006312 us | no more than 1.25x BEFORE |
| `/v1/otel/spans` `error_span_count` | 14 | 0 on the restarted canary |
| `/v1/metrics` `http_requests_total` / `read_cache_hit_bps` | 268 / 8163 | informational |

## Scope

- Footprint unit: `scripts`
- Target metric: `worker_phase.agy_ms.p95_ms` from 901943.0 toward 450971.5 ms.
- No lint suppressions, no Nix invocations, no Python or POSIX shell glue.

## Non-Claims

- Seeded from point-in-time telemetry; improvement is claimed only after AFTER metrics confirm it.

