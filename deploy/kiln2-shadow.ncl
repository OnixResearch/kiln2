# Declarative Mantle-native zero-Nix shadow deployment manifest for OnixResearch/kiln2.
#
# Validated in-process via `mantle eval deploy/kiln2-shadow.ncl` (zero `nix` invocations).
# Binds the portable OnixOS module `onix/kiln2-shadow` (`onixos/modules/kiln2-shadow.ncl`)
# with strict read-only shadow isolation, zero write credentials, and Merkle generation rollback.
let NonEmptyString =
  std.contract.from_predicate (fun s => std.is_string s && std.string.length s > 0)
in

let ShadowClusterId =
  std.contract.from_predicate (fun s =>
    std.is_string s && std.string.is_match "^shadow-[a-z0-9-]+$" s
  )
in

let ShadowNamespace =
  std.contract.from_predicate (fun s =>
    std.is_string s && std.string.is_match "^shadow/.+" s
  )
in

let NonEmptyStringArray =
  std.contract.from_predicate (fun arr =>
    std.is_array arr
    && std.array.length arr > 0
    && std.array.all (fun s => std.is_string s && std.string.length s > 0) arr
  )
in

let AtLeast = fun min =>
  std.contract.from_predicate (fun n =>
    std.is_number n && (n % 1 == 0) && n >= min
  )
in

let MantleShadowDeploy = {
  schema | std.contract.Equal "kiln2.mantle-shadow-deploy.v1",
  deploy_backend | std.contract.Equal "mantle",
  nix_invocations_allowed | std.contract.Equal 0,
  store_prefix | std.contract.Equal "/mantle/store",
  onixos_module | std.contract.Equal "onix/kiln2-shadow",
  service_id | std.contract.Equal "kiln2-shadow",
  package | std.contract.Equal "kiln2",
  binary_target | std.contract.Equal "x86_64-unknown-linux-musl",
  adopt_script | std.contract.Equal "scripts/mantle_adopt_kiln2.nu",
  deploy_command | NonEmptyString,
  rollback_command | NonEmptyString,
  shadow_cluster_id | ShadowClusterId,
  shadow_namespace | ShadowNamespace,
  shadow_readonly | std.contract.Equal true,
  read_only_shadow | std.contract.Equal true,
  max_requests | std.contract.Equal 0,
  write_credentials_attached | std.contract.Equal false,
  required_soak_hours | AtLeast 72,
  required_physical_hosts | AtLeast 2,
  rollback_generation_retention | std.contract.Equal true,
  service_defaults | {
    bind_addr | NonEmptyString,
    aspen_endpoint | NonEmptyString,
    lattice_endpoint | NonEmptyString,
    generation | AtLeast 1,
    shadow_readonly | std.contract.Equal true,
    max_requests | std.contract.Equal 0,
    mode | std.contract.Equal "longrun",
    restart | std.contract.Equal "always",
  },
  non_claims | NonEmptyStringArray,
}
in

{
  schema = "kiln2.mantle-shadow-deploy.v1",
  deploy_backend = "mantle",
  nix_invocations_allowed = 0,
  store_prefix = "/mantle/store",
  onixos_module = "onix/kiln2-shadow",
  service_id = "kiln2-shadow",
  package = "kiln2",
  binary_target = "x86_64-unknown-linux-musl",
  adopt_script = "scripts/mantle_adopt_kiln2.nu",
  deploy_command = "onix deploy <host>",
  rollback_command = "onix activate --rollback",
  shadow_cluster_id = "shadow-onix-prod",
  shadow_namespace = "shadow/onix-prod",
  shadow_readonly = true,
  read_only_shadow = true,
  max_requests = 0,
  write_credentials_attached = false,
  required_soak_hours = 72,
  required_physical_hosts = 2,
  rollback_generation_retention = true,
  service_defaults = {
    bind_addr = "127.0.0.1:8096",
    aspen_endpoint = "https://aspen.onix.internal:8443",
    lattice_endpoint = "https://lattice.onix.internal:8443",
    generation = 1,
    shadow_readonly = true,
    max_requests = 0,
    mode = "longrun",
    restart = "always",
  },
  non_claims = [
    "declarative Mantle shadow manifest evaluation does not prove live physical-host activation or 72-hour soak completion",
    "read-only shadow deployment with zero write credentials does not authorize production single-writer cutover or legacy kiln decommission",
    "local user-store adoption via mantle adopt does not substitute for multi-host signed /mantle/store distribution across at least two physical hosts",
  ],
} | MantleShadowDeploy
