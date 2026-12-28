#!/usr/bin/env nu
# Positive and negative fixture test suite for Octet anti-theater Bans 1-4 in OnixResearch/kiln2.

def assert_negative [check_script: string, allowlist: string, fixture: string, expected_rule: string] {
  let res = (do -i { nu $check_script --allowlist $allowlist --json $fixture } | complete)
  if $res.exit_code == 0 {
    print -e $"FAIL: negative fixture ($fixture) unexpectedly exited 0"
    exit 1
  }
  let report = ($res.stdout | from json)
  let matched = ($report.findings | any {|f| $f.rule_id == $expected_rule })
  if not $matched {
    print -e $"FAIL: negative fixture ($fixture) did not emit ($expected_rule); got: ($res.stdout)"
    exit 1
  }
  print $"  OK negative: ($fixture) -> ($expected_rule) \(violations=($report.violation_count)\)"
}

def main [--repo-root: string = "."] {
  let check_script = ($repo_root | path join "checks/octet-anti-theater/check.nu")
  let allowlist = ($repo_root | path join "checks/octet-anti-theater/allowlist-ratchet.json")
  let fixtures = ($repo_root | path join "checks/octet-anti-theater/fixtures")

  # 1. Negative fixtures for Bans 1-4 MUST fail closed with distinct rule IDs.
  assert_negative $check_script $allowlist ($fixtures | path join "negative_ban1_self_hash.rs") "octet.anti_theater.ban1_self_hash_tautology"
  assert_negative $check_script $allowlist ($fixtures | path join "negative_ban2_self_referential_pubkey.rs") "octet.anti_theater.ban2_self_referential_pubkey"
  assert_negative $check_script $allowlist ($fixtures | path join "negative_ban3_regalloc_unwrap_or_zero.rs") "octet.anti_theater.ban3_regalloc_unwrap_or_zero"
  assert_negative $check_script $allowlist ($fixtures | path join "negative_ban4_raw_fs_and_command_arg.rs") "octet.anti_theater.ban4_raw_fs_or_command_arg"

  # 2. Positive clean fixture MUST pass with 0 findings.
  let clean = (do -i { nu $check_script --allowlist $allowlist --json ($fixtures | path join "positive_clean.rs") } | complete)
  if $clean.exit_code != 0 {
    print -e $"FAIL: positive_clean.rs failed: ($clean.stdout) ($clean.stderr)"
    exit 1
  }
  let clean_report = ($clean.stdout | from json)
  if $clean_report.violation_count != 0 {
    print -e $"FAIL: positive_clean.rs had non-zero violations: ($clean.stdout)"
    exit 1
  }
  print "  OK positive: positive_clean.rs -> 0 violations"

  # 3. Scan ALL kiln2 production crates fail-closed against Bans 1-4.
  let prod_targets = [
    ($repo_root | path join "crates/kiln-domain/src")
    ($repo_root | path join "crates/kiln-aspen-actors/src")
    ($repo_root | path join "crates/kiln-lattice-compiler/src")
    ($repo_root | path join "crates/kiln-projections/src")
    ($repo_root | path join "crates/kiln-forge-github/src")
    ($repo_root | path join "crates/kiln-forge-radicle/src")
    ($repo_root | path join "crates/kiln-cli/src")
  ]
  let prod = (do -i { nu $check_script --allowlist $allowlist --json ...$prod_targets } | complete)
  if $prod.exit_code != 0 {
    print -e $"FAIL: kiln2 production crates violated anti-theater bans:\n($prod.stdout)\n($prod.stderr)"
    exit 1
  }
  print $"  OK production scan: ($prod_targets | length) kiln2 crate trees -> 0 violations"

  # 4. Verify .cairn/quality-ratchet.json ratchets all required scopes at 0 bug-class allows.
  let qr_path = ($repo_root | path join ".cairn/quality-ratchet.json")
  let qr = (open $qr_path)
  let ratchet = (open $allowlist)
  for scope in $ratchet.required_zero_ceiling_quality_ratchet_scopes {
    if not ($scope in ($qr.scopes | columns)) {
      print -e $"FAIL: .cairn/quality-ratchet.json missing required scope ($scope)"
      exit 1
    }
    let entry = ($qr.scopes | get $scope)
    if $entry.bug_class_allow_max != 0 {
      print -e $"FAIL: quality ratchet scope ($scope) has bug_class_allow_max=($entry.bug_class_allow_max), expected 0"
      exit 1
    }
  }
  print "PASS: Octet anti-theater Bans 1-4 fixture suite and quality-ratchet checks passed"
}
