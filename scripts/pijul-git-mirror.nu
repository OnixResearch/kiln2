#!/usr/bin/env nu
# Pure-Nushell 1-way Pijul -> Git mirror synchronization helper for OnixResearch/kiln2.
#
# Pijul (`.pijul/`) is the canonical patch-based VCS. `.git/` is a strict 1-way mirror
# used for Lattice pre-commit hooks, GitHub/CI mirrors, and tools expecting a Git index.
#
# Usage:
#   nu scripts/pijul-git-mirror.nu [--check] [--allow-dirty-pijul] [--message <MSG>]

def resolve-pijul [] {
    let direct = (which pijul | get -o 0.path | default "")
    if not ($direct | is-empty) {
        return $direct
    }
    for root in ["/mantle/store", "/nix/store"] {
        if not ($root | path exists) { continue }
        let candidates = (
            if $root == "/nix/store" and ("/nix/var/nix/db/db.sqlite" | path exists) {
                try {
                    open /nix/var/nix/db/db.sqlite
                    | query db "SELECT path FROM ValidPaths WHERE instr(path, '-pijul-') > 0"
                    | get path
                } catch {
                    []
                }
            } else {
                try {
                    glob --depth 1 ($root | path join "*-pijul-*")
                } catch {
                    []
                }
            }
        )
        let hits = (
            $candidates
            | where {|p| not ($p | str ends-with ".drv") }
            | sort --reverse
        )
        for h in $hits {
            let cand = ($h | path join "bin" "pijul")
            if ($cand | path exists) {
                return $cand
            }
        }
    }
    error make { msg: "pijul binary not found in PATH or store roots" }
}

def latest-pijul-change [pijul_bin: string] {
    let out = (^$pijul_bin log --limit 1 --hash-only | complete)
    if $out.exit_code != 0 {
        error make { msg: $"pijul log failed: ($out.stderr)" }
    }
    let hash = ($out.stdout | lines | where {|l| not ($l | str trim | is-empty) } | get -o 0 | default "" | str trim)
    if ($hash | is-empty) {
        error make { msg: "no Pijul changes recorded yet; run `pijul record` before mirroring to Git" }
    }
    let full = (^$pijul_bin log --limit 1 | complete)
    let msg_line = (
        $full.stdout
        | lines
        | where {|l|
            let t = ($l | str trim)
            ((not ($t | is-empty)) and (not ($t | str starts-with "Change ")) and (not ($t | str starts-with "Author:")) and (not ($t | str starts-with "Date:")))
        }
        | get -o 0
        | default $"mirror pijul change ($hash)"
        | str trim
    )
    { hash: $hash, summary: $msg_line }
}

def main [
    --check              # Verify Pijul working tree and Git mirror parity without mutating
    --allow-dirty-pijul  # Skip clean Pijul diff gate (only for diagnostic dry runs)
    --message: string = ""
] {
    let pijul_bin = (resolve-pijul)
    if not (".pijul" | path exists) {
        print -e "FAIL: .pijul/ not found in current directory"
        exit 1
    }
    if not (".git" | path exists) {
        print -e "FAIL: .git/ mirror not found in current directory"
        exit 1
    }

    let diff_res = (^$pijul_bin diff --short | complete)
    if $diff_res.exit_code != 0 {
        print -e $"FAIL: pijul diff failed: ($diff_res.stderr)"
        exit 1
    }
    let pijul_dirty = (not ($diff_res.stdout | str trim | is-empty))
    if $pijul_dirty and (not $allow_dirty_pijul) {
        print -e "FAIL: canonical Pijul working copy has unrecorded changes; record in Pijul first:"
        print -e $diff_res.stdout
        exit 1
    }

    let head_change = (latest-pijul-change $pijul_bin)

    if $check {
        let git_status = (^git status --porcelain | complete)
        let last_msg = (do -i { ^git log -1 --pretty=%B } | complete)
        let trailer = $"Pijul-Change: ($head_change.hash)"
        let synced = (($git_status.stdout | str trim | is-empty) and ($last_msg.stdout | str contains $trailer))
        if $synced {
            print $"PASS: Git mirror matches canonical Pijul change ($head_change.hash)"
            return
        }
        print -e $"FAIL: Git mirror out of sync with canonical Pijul change ($head_change.hash)"
        exit 1
    }

    # Stage exact Pijul-tracked working tree into the 1-way Git mirror.
    ^git add -A
    let staged = (^git diff --cached --name-only | complete)
    if ($staged.stdout | str trim | is-empty) {
        print $"OK: Git mirror already clean for Pijul change ($head_change.hash)"
        return
    }

    let title = (if ($message | is-empty) { $head_change.summary } else { $message })
    let body = $"($title)\n\nPijul-Change: ($head_change.hash)\n"
    # Committing runs the installed Lattice pre-commit hook automatically (fail-closed).
    ^git commit -m $body
    print $"PASS: Mirrored canonical Pijul change ($head_change.hash) -> Git HEAD"
}
