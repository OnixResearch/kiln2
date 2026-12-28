# Declarative zero-Nix Mantle developer shell for OnixResearch/kiln2.
#
# Validated directly via `nickel eval mantle.devshell.ncl` (zero `nix` binary
# invoked) and consumed by `scripts/mantle_shell.nu`.
# Zero OpenSSL/zlib/CMake native dependencies: pure Rust + Aspen + Lattice + Mantle CA store.
let NonEmptyString =
  std.contract.from_predicate (fun s => std.is_string s && std.string.length s > 0)
in

let ToolSpec = {
  bin | NonEmptyString,
  description | NonEmptyString,
  store_name_prefixes | Array NonEmptyString,
  exclude_patterns | Array NonEmptyString | default = [".drv", "-musl-", "-aarch64-", "-doc", "-man", "-nls", "-dev"],
  version_args | Array NonEmptyString | default = ["--version"],
  prefer_local_bin | Bool | default = false,
}
in

let DevShell = {
  schema | std.contract.Equal "mantle.devshell.v2",
  repo | NonEmptyString,
  nix_invocations_allowed | std.contract.Equal 0,
  store_prefix | std.contract.Equal "/mantle/store",
  store_roots | Array NonEmptyString,
  required_tools | { _ : ToolSpec },
  optional_tools | { _ : ToolSpec },
  env_policy | {
    RUSTC_WRAPPER | String,
    RUSTC_WRAPPER_OPT_IN | NonEmptyString,
    MANTLE_RUST_CACHE_CAS_URL | NonEmptyString,
    MANTLE_STORE_PREFIX | std.contract.Equal "/mantle/store",
    CARGO_INCREMENTAL | std.contract.Equal "0",
    TMPDIR | NonEmptyString,
  },
  linker_policy | {
    linker | NonEmptyString,
    mold_flag | NonEmptyString,
  },
}
in

{
  schema = "mantle.devshell.v2",
  repo = "OnixResearch/kiln2",
  nix_invocations_allowed = 0,
  store_prefix = "/mantle/store",
  store_roots = [
    "/mantle/store",
    "/nix/store",
  ],
  required_tools = {
    rustc = {
      bin = "rustc",
      description = "Rust compiler matching rust-toolchain.toml",
      store_name_prefixes = ["rust-default-", "rustc-"],
    },
    cargo = {
      bin = "cargo",
      description = "Cargo workspace build driver",
      store_name_prefixes = ["rust-default-", "cargo-"],
    },
    rustfmt = {
      bin = "rustfmt",
      description = "Rust 2024 source formatter",
      store_name_prefixes = ["rust-default-", "rustfmt-"],
    },
    clang = {
      bin = "clang",
      description = "Clang linker driver for glibc/crt sysroot",
      store_name_prefixes = ["clang-wrapper-", "clang-"],
    },
    mold = {
      bin = "mold",
      description = "Fast ELF linker used via -C link-arg=-fuse-ld=mold",
      store_name_prefixes = ["mold-unwrapped-wrapper-", "mold-"],
    },
    nu = {
      bin = "nu",
      description = "Nushell interpreter for scripts, mirror sync, and anti-theater gates",
      store_name_prefixes = ["nushell-"],
    },
    nickel = {
      bin = "nickel",
      description = "Nickel configuration evaluator and contract verifier",
      store_name_prefixes = ["nickel-1.", "nickel-lang-1."],
    },
    pijul = {
      bin = "pijul",
      description = "Canonical patch-based VCS for kiln2",
      store_name_prefixes = ["pijul-"],
    },
    git = {
      bin = "git",
      description = "1-way Git mirror VCS and Lattice pre-commit hook surface",
      store_name_prefixes = ["git-minimal-", "git-"],
    },
    mantle = {
      bin = "mantle",
      description = "Mantle content-addressed build and store CLI",
      store_name_prefixes = ["mantle-"],
      prefer_local_bin = true,
    },
    lattice = {
      bin = "lattice",
      description = "Lattice workflow compiler, simulator, and pre-commit guard",
      store_name_prefixes = ["lattice-"],
      prefer_local_bin = true,
    },
    molten = {
      bin = "molten",
      description = "Aspen (Molten) distributed runtime, dataspace, Multi-Raft, and Rising-Tide CLI",
      store_name_prefixes = ["molten-", "aspen-"],
      prefer_local_bin = true,
    },
    b3sum = {
      bin = "b3sum",
      description = "BLAKE3 content-addressing digest utility",
      store_name_prefixes = ["b3sum-"],
    },
  },
  optional_tools = {
    cairn = {
      bin = "cairn",
      description = "Cairn change-policy and specification validator",
      store_name_prefixes = ["cairn-"],
      prefer_local_bin = true,
    },
    vein = {
      bin = "vein",
      description = "Vein semantic deduplication and fixpoint convergence engine",
      store_name_prefixes = ["vein-"],
      prefer_local_bin = true,
    },
    "cargo-octet" = {
      bin = "cargo-octet",
      description = "Octet architectural boundary and pure-core seam guard",
      store_name_prefixes = ["cargo-octet-", "octet-"],
      prefer_local_bin = true,
    },
    "mantle-rustc-wrapper" = {
      bin = "mantle-rustc-wrapper",
      description = "Mantle content-addressed rustc compilation cache wrapper",
      store_name_prefixes = ["mantle-rustc-wrapper-", "mantle-"],
      prefer_local_bin = true,
      version_args = ["--help"],
    },
    lean = {
      bin = "lean",
      description = "Lean 4 theorem prover for Vermilion claim/FDB proofs",
      store_name_prefixes = ["lean4-", "lean-"],
      prefer_local_bin = true,
    },
    "kamacite-validate" = {
      bin = "kamacite-validate",
      description = "Kamacite lossless Nickel/Rust/Preserves interchange and proof-cert validator",
      store_name_prefixes = ["kamacite-"],
      prefer_local_bin = true,
      version_args = ["--help"],
    },
    mneme = {
      bin = "mneme",
      description = "Mneme epistemic memory consistency checker and lab-run receipt ingestor",
      store_name_prefixes = ["mneme-"],
      prefer_local_bin = true,
    },
  },
  env_policy = {
    RUSTC_WRAPPER = "",
    RUSTC_WRAPPER_OPT_IN = "mantle-rustc-wrapper",
    MANTLE_RUST_CACHE_CAS_URL = "http://127.0.0.1:7780",
    MANTLE_STORE_PREFIX = "/mantle/store",
    CARGO_INCREMENTAL = "0",
    TMPDIR = "/tmp",
  },
  linker_policy = {
    linker = "clang",
    mold_flag = "-fuse-ld=mold",
  },
} | DevShell
