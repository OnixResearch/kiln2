//! Pure-core autonomous worker self-improvement FSMs: failure classification, poison-pill quarantine,
//! cargo failure-tail extraction, affected-crate test-receipt keys, canary promotion gate, and Ban-5 admission.
use crate::{b3_done, b3_init, def_fns, dto, wire_enum};
def_fns! {
    pub const CODE_SELF_HEAL_MAX_ATTEMPTS: u32 = 3; pub const TEST_RECEIPT_CAS_KEY_DOMAIN: &[u8] = b"kiln2.test-receipt-cas-key.v1"; const WORKSPACE_WIDE_FILES: [&str; 3] = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"]; const TAIL_MARKERS: [&str; 5] = ["failures:", "error[E", "FAILED", "panicked at", "error:"];
    pub const WORKSPACE_CRATES: [&str; 8] = ["kiln-aspen-actors", "kiln-cli", "kiln-conformance", "kiln-domain", "kiln-forge-github", "kiln-forge-radicle", "kiln-lattice-compiler", "kiln-projections"];
    const TIMEOUT_MARKERS: [&str; 4] = ["timed out", "timeout", "deadline exceeded", "lease expired"]; const POISON_MARKERS: [&str; 4] = ["stack overflow", "panicked while panicking", "segmentation fault", "double free"];
    const INFRA_MARKERS: [&str; 8] = ["connection refused", "connection reset", "no space left", "could not resolve", "temporary failure", "too many open files", "service unavailable", "broken pipe"];
    wire_enum! { pub enum FailureClass(as_str) { InfraRetryable => "infra-retryable", TimeoutExtendable => "timeout-extendable", CodeSelfHeal => "code-self-heal", PoisonPill => "poison-pill" } }
    wire_enum! { pub enum WorkerAction(as_str) { RetrySameBudget => "retry-same-budget", RetryExtendedTimeout => "retry-extended-timeout", DispatchSelfHeal => "dispatch-self-heal", Quarantine => "quarantine" } }
    dto! { pub struct CanaryMetricPolicy { pub min_samples: u64, pub max_error_spans: u64, pub max_p95_ratio_bps: u64 } pub struct CanarySample { pub sample_count: u64, pub p95_us: u64, pub error_span_count: u64 } pub struct ProofCarryingCard { pub prod_loc_delta: i64, pub test_count_delta: i64, pub clippy_warnings: u32, pub critic_passed: bool, pub tpm2_attested: bool } }
    #[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)] #[serde(rename_all = "snake_case")] pub enum CanaryVerdict { PromoteLeader, RollbackMetricRegression(String), InsufficientSamples }
    fn has_any(hay: &str, needles: &[&str]) -> bool { needles.iter().any(|n| hay.contains(n)) } fn floor_boundary(s: &str, mut i: usize) -> usize { i = i.min(s.len()); while !s.is_char_boundary(i) { i = i.saturating_sub(1); } i } fn ceil_boundary(s: &str, mut i: usize) -> usize { i = i.min(s.len()); while !s.is_char_boundary(i) { i = i.saturating_add(1); } i }
    #[must_use] pub fn classify_worker_failure(exit_code: i32, stderr_tail: &str) -> FailureClass { let t = stderr_tail.to_ascii_lowercase(); if exit_code == 124 || has_any(&t, &TIMEOUT_MARKERS) { FailureClass::TimeoutExtendable } else if exit_code == 75 || has_any(&t, &INFRA_MARKERS) { FailureClass::InfraRetryable } else if matches!(exit_code, 134 | 139) || has_any(&t, &POISON_MARKERS) { FailureClass::PoisonPill } else { FailureClass::CodeSelfHeal } }
    /// Invariant: `InfraRetryable` and `TimeoutExtendable` never quarantine, whatever the failure count.
    #[must_use] pub const fn should_quarantine(class: FailureClass, failure_count: u32) -> bool { match class { FailureClass::InfraRetryable | FailureClass::TimeoutExtendable => false, FailureClass::CodeSelfHeal => failure_count >= CODE_SELF_HEAL_MAX_ATTEMPTS, FailureClass::PoisonPill => failure_count >= 1 } }
    #[must_use] pub const fn next_worker_action(class: FailureClass, failure_count: u32) -> WorkerAction { if should_quarantine(class, failure_count) { return WorkerAction::Quarantine; } match class { FailureClass::InfraRetryable => WorkerAction::RetrySameBudget, FailureClass::TimeoutExtendable => WorkerAction::RetryExtendedTimeout, FailureClass::CodeSelfHeal | FailureClass::PoisonPill => WorkerAction::DispatchSelfHeal } }
    /// Window starts at the highest-priority failure marker (`failures:` > `error[E` > `FAILED` > ...), else keeps the last `max_bytes`.
    #[must_use] pub fn extract_cargo_failure_tail(stdout: &str, stderr: &str, max_bytes: usize) -> String { let all = format!("{stdout}\n{stderr}"); let start = TAIL_MARKERS.iter().find_map(|m| all.find(m)).unwrap_or_else(|| ceil_boundary(&all, all.len().saturating_sub(max_bytes))); all.get(start..floor_boundary(&all, start.saturating_add(max_bytes))).map_or_else(String::new, str::to_owned) }
    #[must_use] pub fn compute_affected_crates(changed_files: &[&str]) -> Vec<&'static str> { let files: Vec<&str> = changed_files.iter().map(|f| f.trim_start_matches("./")).collect(); if files.iter().any(|f| WORKSPACE_WIDE_FILES.contains(f)) { return WORKSPACE_CRATES.to_vec(); } WORKSPACE_CRATES.iter().copied().filter(|c| files.iter().any(|f| f.strip_prefix("crates/").and_then(|r| r.strip_prefix(c)).is_some_and(|r| r.starts_with('/')))).collect() }
    #[must_use] pub fn test_receipt_cas_key(crate_tree_b3: &str, deps_b3: &str, rustc_b3: &str) -> String { b3_done(&b3_init(TEST_RECEIPT_CAS_KEY_DOMAIN, &[crate_tree_b3.as_bytes(), deps_b3.as_bytes(), rustc_b3.as_bytes()])).to_wire() }
    #[must_use] pub fn evaluate_canary_gate(before: &CanarySample, after: &CanarySample, policy: &CanaryMetricPolicy) -> CanaryVerdict { let min = policy.min_samples.max(1); if before.sample_count < min || after.sample_count < min { CanaryVerdict::InsufficientSamples } else if after.error_span_count > policy.max_error_spans { CanaryVerdict::RollbackMetricRegression(format!("error spans {} > max {}", after.error_span_count, policy.max_error_spans)) } else if before.p95_us > 0 && u128::from(after.p95_us) * 10_000 > u128::from(before.p95_us) * u128::from(policy.max_p95_ratio_bps) { CanaryVerdict::RollbackMetricRegression(format!("p95 {}us exceeds {}us * {}bps", after.p95_us, before.p95_us, policy.max_p95_ratio_bps)) } else { CanaryVerdict::PromoteLeader } }
    pub fn can_enter_ban5_queue(card: &ProofCarryingCard) -> Result<(), &'static str> { if card.clippy_warnings != 0 { Err("clippy warnings must be zero") } else if !card.critic_passed { Err("adversarial critic must pass") } else if !card.tpm2_attested { Err("TPM2 attestation required") } else if card.test_count_delta < 0 { Err("test count must not decrease") } else if card.prod_loc_delta > 0 && card.test_count_delta == 0 { Err("production growth requires new tests") } else { Ok(()) } }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_CLASSES: [FailureClass; 4] = [
        FailureClass::InfraRetryable,
        FailureClass::TimeoutExtendable,
        FailureClass::CodeSelfHeal,
        FailureClass::PoisonPill,
    ];

    fn policy() -> CanaryMetricPolicy {
        CanaryMetricPolicy {
            min_samples: 10,
            max_error_spans: 0,
            max_p95_ratio_bps: 11_000,
        }
    }

    fn sample(sample_count: u64, p95_us: u64, error_span_count: u64) -> CanarySample {
        CanarySample {
            sample_count,
            p95_us,
            error_span_count,
        }
    }

    fn card() -> ProofCarryingCard {
        ProofCarryingCard {
            prod_loc_delta: 40,
            test_count_delta: 6,
            clippy_warnings: 0,
            critic_passed: true,
            tpm2_attested: true,
        }
    }

    #[test]
    fn classify_covers_every_variant_by_exit_code_and_stderr() {
        assert_eq!(
            classify_worker_failure(124, ""),
            FailureClass::TimeoutExtendable
        );
        assert_eq!(
            classify_worker_failure(1, "error: test run TIMED OUT after 300s"),
            FailureClass::TimeoutExtendable
        );
        assert_eq!(
            classify_worker_failure(1, "kiln lease expired mid-run"),
            FailureClass::TimeoutExtendable
        );
        assert_eq!(
            classify_worker_failure(75, ""),
            FailureClass::InfraRetryable
        );
        assert_eq!(
            classify_worker_failure(101, "Connection refused (os error 111)"),
            FailureClass::InfraRetryable
        );
        assert_eq!(
            classify_worker_failure(1, "No space left on device"),
            FailureClass::InfraRetryable
        );
        assert_eq!(classify_worker_failure(139, ""), FailureClass::PoisonPill);
        assert_eq!(classify_worker_failure(134, ""), FailureClass::PoisonPill);
        assert_eq!(
            classify_worker_failure(
                101,
                "thread 'main' has overflowed its stack\nfatal runtime error: stack overflow"
            ),
            FailureClass::PoisonPill
        );
        assert_eq!(
            classify_worker_failure(101, "error[E0308]: mismatched types"),
            FailureClass::CodeSelfHeal
        );
        assert_eq!(
            classify_worker_failure(101, "test result: FAILED. 1 passed; 1 failed"),
            FailureClass::CodeSelfHeal
        );
        assert_eq!(classify_worker_failure(1, ""), FailureClass::CodeSelfHeal);
    }

    #[test]
    fn classify_priority_timeout_beats_infra_beats_poison_beats_code() {
        let both = "connection refused; then timed out; stack overflow; error[E0425]";
        assert_eq!(
            classify_worker_failure(139, both),
            FailureClass::TimeoutExtendable
        );
        assert_eq!(
            classify_worker_failure(139, "connection reset by peer; stack overflow"),
            FailureClass::InfraRetryable
        );
        assert_eq!(
            classify_worker_failure(101, "segmentation fault after error[E0425]"),
            FailureClass::PoisonPill
        );
    }

    #[test]
    fn quarantine_thresholds_and_retryable_invariant() {
        for n in [0, 1, 2, 3, 10, u32::MAX] {
            assert!(!should_quarantine(FailureClass::InfraRetryable, n));
            assert!(!should_quarantine(FailureClass::TimeoutExtendable, n));
        }
        assert!(!should_quarantine(FailureClass::PoisonPill, 0));
        assert!(should_quarantine(FailureClass::PoisonPill, 1));
        assert!(!should_quarantine(
            FailureClass::CodeSelfHeal,
            CODE_SELF_HEAL_MAX_ATTEMPTS - 1
        ));
        assert!(should_quarantine(
            FailureClass::CodeSelfHeal,
            CODE_SELF_HEAL_MAX_ATTEMPTS
        ));
        assert!(should_quarantine(FailureClass::CodeSelfHeal, u32::MAX));
    }

    #[test]
    fn worker_fsm_actions_cover_every_class() {
        assert_eq!(
            next_worker_action(FailureClass::InfraRetryable, 99),
            WorkerAction::RetrySameBudget
        );
        assert_eq!(
            next_worker_action(FailureClass::TimeoutExtendable, 99),
            WorkerAction::RetryExtendedTimeout
        );
        assert_eq!(
            next_worker_action(FailureClass::CodeSelfHeal, 1),
            WorkerAction::DispatchSelfHeal
        );
        assert_eq!(
            next_worker_action(FailureClass::CodeSelfHeal, 3),
            WorkerAction::Quarantine
        );
        assert_eq!(
            next_worker_action(FailureClass::PoisonPill, 0),
            WorkerAction::DispatchSelfHeal
        );
        assert_eq!(
            next_worker_action(FailureClass::PoisonPill, 1),
            WorkerAction::Quarantine
        );
        let wires: Vec<_> = ALL_CLASSES.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            wires,
            [
                "infra-retryable",
                "timeout-extendable",
                "code-self-heal",
                "poison-pill"
            ]
        );
        assert_eq!(WorkerAction::Quarantine.to_string(), "quarantine");
    }

    #[test]
    fn failure_tail_prefers_failures_section_over_head() {
        let noise = "   Compiling foo v0.1.0\n".repeat(200);
        let stdout = format!(
            "{noise}running 2 tests\nfailures:\n---- t stdout ----\npanicked at src/lib.rs:9\n"
        );
        let tail = extract_cargo_failure_tail(&stdout, "", 800);
        assert!(tail.starts_with("failures:"));
        assert!(tail.contains("panicked at src/lib.rs:9"));
        assert!(!tail.contains("Compiling"));
        let comp = extract_cargo_failure_tail(
            &noise,
            "error[E0308]: mismatched types\n --> src/a.rs:1",
            64,
        );
        assert!(comp.starts_with("error[E0308]"));
        assert!(comp.len() <= 64);
        let failed = extract_cargo_failure_tail("ok\ntest result: FAILED. 0 passed", "", 800);
        assert!(failed.starts_with("FAILED"));
    }

    #[test]
    fn failure_tail_without_marker_keeps_tail_and_char_boundaries() {
        let out = format!("{}END", "x".repeat(5_000));
        let tail = extract_cargo_failure_tail(&out, "", 10);
        assert!(tail.ends_with("END\n"));
        assert_eq!(tail.len(), 10);
        let uni = "é".repeat(100);
        let t = extract_cargo_failure_tail(&uni, "", 7);
        assert!(t.len() <= 7);
        let t2 = extract_cargo_failure_tail("failures:é", "", 10);
        assert_eq!(t2, "failures:");
        assert_eq!(extract_cargo_failure_tail("", "", 0), "");
        assert_eq!(extract_cargo_failure_tail("abc", "def", 0), "");
    }

    #[test]
    fn affected_crates_are_deterministic_and_scoped() {
        assert_eq!(
            compute_affected_crates(&[
                "crates/kiln-cli/src/hotpath_cli.rs",
                "./crates/kiln-domain/src/lib.rs",
                "crates/kiln-cli/Cargo.toml"
            ]),
            ["kiln-cli", "kiln-domain"]
        );
        assert!(
            compute_affected_crates(&[
                "docs/README.md",
                "crates/kiln-clix/src/a.rs",
                "crates/kiln-cli"
            ])
            .is_empty()
        );
        assert_eq!(
            compute_affected_crates(&["Cargo.lock"]),
            WORKSPACE_CRATES.to_vec()
        );
        assert_eq!(
            compute_affected_crates(&["rust-toolchain.toml"]).len(),
            WORKSPACE_CRATES.len()
        );
        assert!(compute_affected_crates(&[]).is_empty());
    }

    #[test]
    fn test_receipt_key_is_deterministic_and_input_separated() {
        let k = test_receipt_cas_key("b3:aa", "b3:bb", "b3:cc");
        assert_eq!(k, test_receipt_cas_key("b3:aa", "b3:bb", "b3:cc"));
        assert!(k.starts_with("b3:"));
        assert_eq!(k.len(), 67);
        assert_ne!(k, test_receipt_cas_key("b3:aa", "b3:bb", "b3:cd"));
        assert_ne!(k, test_receipt_cas_key("b3:bb", "b3:aa", "b3:cc"));
        assert_ne!(
            test_receipt_cas_key("ab", "c", ""),
            test_receipt_cas_key("a", "bc", "")
        );
    }

    #[test]
    fn canary_gate_promote_and_boundaries() {
        let p = policy();
        assert_eq!(
            evaluate_canary_gate(&sample(10, 1_000, 0), &sample(10, 1_100, 0), &p),
            CanaryVerdict::PromoteLeader
        );
        assert!(matches!(
            evaluate_canary_gate(&sample(10, 1_000, 0), &sample(10, 1_101, 0), &p),
            CanaryVerdict::RollbackMetricRegression(m) if m.contains("p95")
        ));
        assert!(matches!(
            evaluate_canary_gate(&sample(10, 1_000, 0), &sample(10, 900, 1), &p),
            CanaryVerdict::RollbackMetricRegression(m) if m.contains("error spans")
        ));
        let lax = CanaryMetricPolicy {
            max_error_spans: 2,
            ..p.clone()
        };
        assert_eq!(
            evaluate_canary_gate(&sample(10, 1_000, 0), &sample(10, 1_000, 2), &lax),
            CanaryVerdict::PromoteLeader
        );
    }

    #[test]
    fn canary_gate_insufficient_samples_and_empty_baseline() {
        let p = policy();
        assert_eq!(
            evaluate_canary_gate(&sample(0, 0, 0), &sample(10, 1, 0), &p),
            CanaryVerdict::InsufficientSamples
        );
        assert_eq!(
            evaluate_canary_gate(&sample(10, 0, 0), &sample(10, 1, 0), &p),
            CanaryVerdict::PromoteLeader
        );
        assert!(matches!(
            evaluate_canary_gate(&sample(10, 0, 0), &sample(10, 1, 1), &p),
            CanaryVerdict::RollbackMetricRegression(m) if m.contains("error spans")
        ));
        assert_eq!(
            evaluate_canary_gate(&sample(9, 500, 0), &sample(10, 1, 0), &p),
            CanaryVerdict::InsufficientSamples
        );
        assert_eq!(
            evaluate_canary_gate(&sample(10, 500, 0), &sample(9, 1, 0), &p),
            CanaryVerdict::InsufficientSamples
        );
        let zero_min = CanaryMetricPolicy {
            min_samples: 0,
            ..p
        };
        assert_eq!(
            evaluate_canary_gate(&sample(0, 500, 0), &sample(0, 1, 0), &zero_min),
            CanaryVerdict::InsufficientSamples
        );
    }

    #[test]
    fn canary_gate_no_overflow_at_extremes() {
        let p = CanaryMetricPolicy {
            max_p95_ratio_bps: u64::MAX,
            ..policy()
        };
        assert_eq!(
            evaluate_canary_gate(&sample(10, u64::MAX, 0), &sample(10, u64::MAX, 0), &p),
            CanaryVerdict::PromoteLeader
        );
        let strict = CanaryMetricPolicy {
            max_p95_ratio_bps: 0,
            ..policy()
        };
        assert!(matches!(
            evaluate_canary_gate(&sample(10, u64::MAX, 0), &sample(10, 1, 0), &strict),
            CanaryVerdict::RollbackMetricRegression(_)
        ));
    }

    #[test]
    fn ban5_gate_admits_clean_card_and_denies_each_violation() {
        assert_eq!(can_enter_ban5_queue(&card()), Ok(()));
        assert_eq!(
            can_enter_ban5_queue(&ProofCarryingCard {
                prod_loc_delta: -30,
                test_count_delta: 0,
                ..card()
            }),
            Ok(())
        );
        let denials = [
            (
                ProofCarryingCard {
                    clippy_warnings: 1,
                    ..card()
                },
                "clippy warnings must be zero",
            ),
            (
                ProofCarryingCard {
                    critic_passed: false,
                    ..card()
                },
                "adversarial critic must pass",
            ),
            (
                ProofCarryingCard {
                    tpm2_attested: false,
                    ..card()
                },
                "TPM2 attestation required",
            ),
            (
                ProofCarryingCard {
                    test_count_delta: -1,
                    ..card()
                },
                "test count must not decrease",
            ),
            (
                ProofCarryingCard {
                    test_count_delta: 0,
                    ..card()
                },
                "production growth requires new tests",
            ),
        ];
        for (c, why) in denials {
            assert_eq!(can_enter_ban5_queue(&c), Err(why));
        }
    }

    /// Deterministic xorshift64* PRNG so the DST oracle is reproducible from its seed.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> Option<&'a T> {
            let len = u64::try_from(xs.len()).ok()?;
            xs.get(usize::try_from(self.next() % len.max(1)).ok()?)
        }
    }

    /// Independent reference model of the classifier (differential oracle).
    fn oracle_class(exit: i32, stderr: &str) -> FailureClass {
        let s = stderr.to_lowercase();
        let t = ["timed out", "timeout", "deadline exceeded", "lease expired"];
        let i = [
            "connection refused",
            "connection reset",
            "no space left",
            "could not resolve",
            "temporary failure",
            "too many open files",
            "service unavailable",
            "broken pipe",
        ];
        let p = [
            "stack overflow",
            "panicked while panicking",
            "segmentation fault",
            "double free",
        ];
        if exit == 124 || t.iter().any(|m| s.contains(m)) {
            FailureClass::TimeoutExtendable
        } else if exit == 75 || i.iter().any(|m| s.contains(m)) {
            FailureClass::InfraRetryable
        } else if exit == 134 || exit == 139 || p.iter().any(|m| s.contains(m)) {
            FailureClass::PoisonPill
        } else {
            FailureClass::CodeSelfHeal
        }
    }

    #[test]
    fn dst_fault_injection_oracle_never_quarantines_retryable_faults() {
        let exits = [0, 1, 75, 101, 124, 134, 137, 139, 255, -1];
        let faults = [
            "",
            "test result: FAILED",
            "error[E0599]: no method",
            "Connection refused",
            "Temporary failure in name resolution",
            "cargo test timed out",
            "DEADLINE EXCEEDED",
            "fatal runtime error: stack overflow",
            "Segmentation fault (core dumped)",
            "broken pipe while streaming logs",
            "thread panicked while panicking. aborting.",
            "warning: unused",
        ];
        for seed in 1..=64u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let (mut failures, mut quarantined, mut steps) = (0u32, false, 0u32);
            while !quarantined && steps < 200 {
                steps += 1;
                let exit = rng.pick(&exits).copied().unwrap_or(1);
                let a = rng.pick(&faults).copied().unwrap_or("");
                let b = rng.pick(&faults).copied().unwrap_or("");
                let tail = format!("{a}\n{b}");
                let class = classify_worker_failure(exit, &tail);
                assert_eq!(
                    class,
                    oracle_class(exit, &tail),
                    "seed {seed} exit {exit} tail {tail:?}"
                );
                assert_eq!(class, classify_worker_failure(exit, &tail));
                failures = match class {
                    FailureClass::InfraRetryable | FailureClass::TimeoutExtendable => failures,
                    FailureClass::CodeSelfHeal | FailureClass::PoisonPill => {
                        failures.saturating_add(1)
                    }
                };
                let action = next_worker_action(class, failures);
                quarantined = action == WorkerAction::Quarantine;
                if quarantined {
                    assert!(matches!(
                        class,
                        FailureClass::CodeSelfHeal | FailureClass::PoisonPill
                    ));
                    assert!(should_quarantine(class, failures));
                } else {
                    assert!(!should_quarantine(class, failures));
                }
                match class {
                    FailureClass::InfraRetryable => {
                        assert_eq!(action, WorkerAction::RetrySameBudget);
                    }
                    FailureClass::TimeoutExtendable => {
                        assert_eq!(action, WorkerAction::RetryExtendedTimeout);
                    }
                    FailureClass::CodeSelfHeal => {
                        assert!(failures < CODE_SELF_HEAL_MAX_ATTEMPTS || quarantined);
                    }
                    FailureClass::PoisonPill => assert!(quarantined),
                }
            }
        }
    }

    #[test]
    fn dst_canary_oracle_matches_reference_under_random_metrics() {
        let mut rng = Rng(0xC0FF_EE00_D15E_A5E5);
        for i in 0..2_000u64 {
            let p = CanaryMetricPolicy {
                min_samples: rng.next() % 5,
                max_error_spans: rng.next() % 3,
                max_p95_ratio_bps: 5_000 + rng.next() % 20_000,
            };
            let before_p95 = if i % 20 == 0 { 0 } else { rng.next() % 4_000 };
            let before = sample(rng.next() % 8, before_p95, 0);
            let after = sample(rng.next() % 8, rng.next() % 8_000, rng.next() % 4);
            let v = evaluate_canary_gate(&before, &after, &p);
            let min = p.min_samples.max(1);
            let expected = if before.sample_count < min || after.sample_count < min {
                "insufficient"
            } else if after.error_span_count > p.max_error_spans {
                "errors"
            } else if before.p95_us > 0
                && f64::from(u32::try_from(after.p95_us).unwrap_or(u32::MAX)) * 10_000.0
                    > f64::from(u32::try_from(before.p95_us).unwrap_or(u32::MAX))
                        * f64::from(u32::try_from(p.max_p95_ratio_bps).unwrap_or(u32::MAX))
            {
                "latency"
            } else {
                "promote"
            };
            let got = match &v {
                CanaryVerdict::InsufficientSamples => "insufficient",
                CanaryVerdict::RollbackMetricRegression(m) if m.starts_with("error spans") => {
                    "errors"
                }
                CanaryVerdict::RollbackMetricRegression(_) => "latency",
                CanaryVerdict::PromoteLeader => "promote",
            };
            assert_eq!(got, expected, "{before:?} {after:?} {p:?}");
        }
    }
}
