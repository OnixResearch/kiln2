#!/usr/bin/env nu
# Thin shim delegating Octet anti-theater Bans 1-4 checks to Rust `kiln-conformance`.

def main [--repo-root: string = "."] {
  let preset = ($env.CARGO_TARGET_DIR? | default "")
  let ephemeral = ($preset | is-empty)
  let target_dir = if $ephemeral { mktemp -d -p /tmp kiln2-at-XXXXXX } else { $preset }
  let res = (try {
    with-env {
      CARGO_TARGET_DIR: $target_dir
      CARGO_INCREMENTAL: "0"
      TMPDIR: "/tmp"
    } {
      cd $repo_root
      ^cargo test -p kiln-conformance --test octet_anti_theater --locked | complete
    }
  } catch {|err| { exit_code: 1, stdout: "", stderr: ($err | to text) } })
  if $ephemeral { rm -rf $target_dir }
  if ($res.stdout | is-not-empty) { print -n $res.stdout }
  if ($res.stderr | is-not-empty) { print -e -n $res.stderr }
  if $res.exit_code != 0 { exit $res.exit_code }
}
