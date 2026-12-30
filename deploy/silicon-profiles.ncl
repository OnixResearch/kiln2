# Declarative Wave 15 Local Silicon Accelerator Workload Profiles for OnixResearch/kiln2.
#
# Validated in-process via `mantle eval deploy/silicon-profiles.ncl` (zero `nix` invocations,
# zero hardcoded host home paths, zero placeholder digests, mandatory non-empty `non_claims`).
# Matched deterministically against live `/run/molten/compute-offer.v1.json` inventories on
# `britton-desktop` and `aspen3` by `scripts/silicon_scheduler.nu`.

let NonEmptyString =
  std.contract.from_predicate (fun s =>
    std.is_string s && std.string.length s > 0
  )
in

let NonEmptyStringArray =
  std.contract.from_predicate (fun arr =>
    std.is_array arr
    && std.array.length arr > 0
    && std.array.all (fun s => std.is_string s && std.string.length s > 0) arr
  )
in

let NonNegInt =
  std.contract.from_predicate (fun n =>
    std.is_number n && (n % 1 == 0) && n >= 0
  )
in

let PosInt =
  std.contract.from_predicate (fun n =>
    std.is_number n && (n % 1 == 0) && n >= 1
  )
in

let BoundedInt = fun min max =>
  std.contract.from_predicate (fun n =>
    std.is_number n && (n % 1 == 0) && n >= min && n <= max
  )
in

let forbidden_host_prefixes = [
  "/" ++ "home" ++ "/",
  "/" ++ "Users" ++ "/",
] in

let PortablePath =
  std.contract.custom (fun _label value =>
    if !(std.is_string value) || std.string.length value == 0 then
      'Error { message = "path must be a non-empty String" }
    else if std.array.any (fun p => std.string.contains p value) forbidden_host_prefixes then
      'Error { message = "path contains a forbidden hardcoded host path prefix" }
    else
      'Ok value
  )
in

let RankingStrategy =
  std.contract.from_predicate (fun s =>
    std.is_string s
    && (
      s == "highest_ram_headroom"
      || s == "preferred_accelerator_then_ram"
      || s == "required_accelerator_then_ram"
    )
  )
in

let HostTransport =
  std.contract.from_predicate (fun s =>
    std.is_string s && (s == "local" || s == "ssh_read_only")
  )
in

let FleetHostProbeSpec = {
  host_id | NonEmptyString,
  transport | HostTransport,
  ssh_target | String,
  offer_path | PortablePath,
  expected_architecture | std.contract.Equal "x86_64-linux",
  hardware_summary | NonEmptyString,
}
in

let AcceleratorRequirement = {
  kind_token | String,
  min_count | NonNegInt,
  min_vram_mib_each | NonNegInt,
  require_unified_memory | Bool,
}
in

let WorkloadProfileSpec = {
  name | NonEmptyString,
  description | NonEmptyString,
  min_ram_mib | PosInt,
  min_cpu_threads | PosInt,
  required_accelerator | AcceleratorRequirement,
  preferred_accelerator | AcceleratorRequirement,
  fallback_accelerator | AcceleratorRequirement,
  ranking_strategy | RankingStrategy,
  prefer_highest_ram_headroom | Bool,
}
in

let SiliconProfilesManifest = {
  schema_version | std.contract.Equal "kiln2.silicon-profiles.v1",
  repo | std.contract.Equal "OnixResearch/kiln2",
  nix_invocations_allowed | std.contract.Equal 0,
  offer_schema | std.contract.Equal "molten.compute.offer.v1",
  offer_path | PortablePath,
  max_offer_age_secs | BoundedInt 5 300,
  fleet_hosts | Array FleetHostProbeSpec,
  workloads | {
    rust_build_heavy | WorkloadProfileSpec,
    llm_triage_inference | WorkloadProfileSpec,
    npu_lightweight_classifier | WorkloadProfileSpec,
    chaos_simulation | WorkloadProfileSpec,
  },
  non_claims | NonEmptyStringArray,
}
in

{
  schema_version = "kiln2.silicon-profiles.v1",
  repo = "OnixResearch/kiln2",
  nix_invocations_allowed = 0,
  offer_schema = "molten.compute.offer.v1",
  offer_path = "/run/molten/compute-offer.v1.json",
  max_offer_age_secs = 60,
  fleet_hosts = [
    {
      host_id = "britton-desktop",
      transport = "local",
      ssh_target = "",
      offer_path = "/run/molten/compute-offer.v1.json",
      expected_architecture = "x86_64-linux",
      hardware_summary = "AMD Ryzen 9 9950X3D 32T, 61913 MiB RAM, AMD ROCm GPU 33004 MiB, 2x Tenstorrent Blackhole P150a 32768 MiB",
    },
    {
      host_id = "aspen3",
      transport = "ssh_read_only",
      ssh_target = "root@100.108.13.4",
      offer_path = "/run/molten/compute-offer.v1.json",
      expected_architecture = "x86_64-linux",
      hardware_summary = "AMD Ryzen AI Max+ 395 Strix Halo 32T, 124411 MiB RAM, Radeon 8060S 66301 MiB unified GPU, AMD XDNA 2 NPU",
    },
  ],
  workloads = {
    rust_build_heavy = {
      name = "rust_build_heavy",
      description = "High-memory multi-crate Rust workspace build and link workload requiring >= 64 GiB RAM and >= 16 CPU threads",
      min_ram_mib = 65536,
      min_cpu_threads = 16,
      required_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      preferred_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      fallback_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      ranking_strategy = "highest_ram_headroom",
      prefer_highest_ram_headroom = true,
    },
    llm_triage_inference = {
      name = "llm_triage_inference",
      description = "Local LLM triage and review inference preferring >= 2 Tenstorrent Blackhole P150a cards with fallback to unified GPU >= 48 GiB",
      min_ram_mib = 16384,
      min_cpu_threads = 8,
      required_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      preferred_accelerator = {
        kind_token = "tenstorrent",
        min_count = 2,
        min_vram_mib_each = 32768,
        require_unified_memory = false,
      },
      fallback_accelerator = {
        kind_token = "amd_rocm_gpu",
        min_count = 1,
        min_vram_mib_each = 49152,
        require_unified_memory = true,
      },
      ranking_strategy = "preferred_accelerator_then_ram",
      prefer_highest_ram_headroom = true,
    },
    npu_lightweight_classifier = {
      name = "npu_lightweight_classifier",
      description = "Low-power continuous event and PR classifier requiring an attached AMD XDNA NPU accelerator",
      min_ram_mib = 4096,
      min_cpu_threads = 4,
      required_accelerator = {
        kind_token = "amd-xdna",
        min_count = 1,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      preferred_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      fallback_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      ranking_strategy = "required_accelerator_then_ram",
      prefer_highest_ram_headroom = true,
    },
    chaos_simulation = {
      name = "chaos_simulation",
      description = "Deterministic multi-node Raft and fault-injection chaos simulation requiring >= 32 GiB RAM and >= 16 CPU threads, preferring highest RAM headroom",
      min_ram_mib = 32768,
      min_cpu_threads = 16,
      required_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      preferred_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      fallback_accelerator = {
        kind_token = "",
        min_count = 0,
        min_vram_mib_each = 0,
        require_unified_memory = false,
      },
      ranking_strategy = "highest_ram_headroom",
      prefer_highest_ram_headroom = true,
    },
  },
  non_claims = [
    "declarative silicon workload profiles define deterministic hardware admission rules and do not prove live accelerator availability without querying /run/molten/compute-offer.v1.json",
    "workload placement matches static capacity floors and attached accelerators at observation time and does not acquire cgroup v2 or accelerator device leases",
    "hardware summary strings are operator documentation and are never used as a substitute for live compute-offer telemetry",
  ],
} | SiliconProfilesManifest
