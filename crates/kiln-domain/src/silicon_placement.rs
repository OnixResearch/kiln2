//! Pure `#![no_std]` silicon-aware multi-host placement & priority preemption kernel.
use crate::{def_fns, dto, serde_enum};
use alloc::{string::String, vec::Vec};
use core::cmp::Reverse;
pub const MIN_VRAM_HEADROOM_BYTES: u64 = 512 * 1024 * 1024;
serde_enum! {
    pub enum WorkloadPriority { InteractiveAgent, Inference, Build, BackgroundSweep }
    pub enum PlacementDenialReason { NoHostsAvailable, InvalidRequest, ZeroHostCapacity, InsufficientVramHeadroom, InsufficientRam, PreemptionNotPermitted }
}
dto! {
    pub struct ActiveAllocation { pub allocation_id: String, pub view_id: String, pub priority: WorkloadPriority, pub vram_bytes: u64, pub ram_bytes: u64 }
    pub struct HostSiliconSnapshot { pub host_id: String, pub view_id: String, pub total_vram_bytes: u64, pub free_vram_bytes: u64, pub total_ram_bytes: u64, pub free_ram_bytes: u64, pub active_allocations: Vec<ActiveAllocation> }
    pub struct PlacementRequest { pub workload_id: String, pub priority: WorkloadPriority, pub required_vram_bytes: u64, pub required_ram_bytes: u64 }
}
def_fns! {
    #[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)] #[serde(rename_all = "snake_case")]
    pub enum PlacementDecision { Admit { host_id: String, view_id: String, preempt_allocation_ids: Vec<String> }, Deny(PlacementDenialReason) }
    impl WorkloadPriority {
        #[must_use] pub const fn rank(self) -> u8 { match self { Self::BackgroundSweep => 0, Self::Build => 1, Self::Inference => 2, Self::InteractiveAgent => 3 } }
        #[must_use] pub const fn can_preempt(self, incumbent: Self) -> bool { match (self, incumbent) { (Self::InteractiveAgent | Self::Inference, Self::BackgroundSweep) => true, (Self::InteractiveAgent | Self::Inference, Self::InteractiveAgent | Self::Inference | Self::Build) | (Self::Build | Self::BackgroundSweep, Self::InteractiveAgent | Self::Inference | Self::Build | Self::BackgroundSweep) => false } }
    }
    fn vram_fits(free_vram: u64, req_vram: u64) -> bool { req_vram == 0 || req_vram.checked_add(MIN_VRAM_HEADROOM_BYTES).is_some_and(|n| free_vram >= n) }
    fn rank_pair(vram: u64, ram: u64, req_vram: u64) -> (u64, u64) { if req_vram > 0 { (vram, ram) } else { (ram, vram) } }
    fn try_preempt(host: &HostSiliconSnapshot, req: &PlacementRequest) -> Option<(u64, u64, Vec<String>)> {
        let (mut cur_v, mut cur_r) = (host.free_vram_bytes.min(host.total_vram_bytes), host.free_ram_bytes.min(host.total_ram_bytes));
        let mut victims: Vec<(&ActiveAllocation, u64)> = host.active_allocations.iter().filter(|a| req.priority.can_preempt(a.priority)).map(|a| (a, if a.view_id == host.view_id { a.vram_bytes } else { 0 })).filter(|(a, vg)| (req.required_vram_bytes > 0 && *vg > 0) || (req.required_ram_bytes > 0 && a.ram_bytes > 0)).collect();
        victims.sort_by_key(|(a, vg)| { let (p, s) = rank_pair(*vg, a.ram_bytes, req.required_vram_bytes); (a.priority.rank(), Reverse(p), Reverse(s), a.allocation_id.as_str()) });
        let mut chosen = Vec::new();
        for (alloc, vg) in victims { cur_v = cur_v.saturating_add(vg).min(host.total_vram_bytes); cur_r = cur_r.saturating_add(alloc.ram_bytes).min(host.total_ram_bytes); chosen.push(alloc.allocation_id.clone()); if vram_fits(cur_v, req.required_vram_bytes) && cur_r >= req.required_ram_bytes { return Some((cur_v, cur_r, chosen)); } }
        None
    }
    #[must_use]
    pub fn plan_fleet_placement(hosts: &[HostSiliconSnapshot], req: &PlacementRequest) -> PlacementDecision {
        if hosts.is_empty() { return PlacementDecision::Deny(PlacementDenialReason::NoHostsAvailable); }
        if req.workload_id.trim().is_empty() || (req.required_vram_bytes == 0 && req.required_ram_bytes == 0) { return PlacementDecision::Deny(PlacementDenialReason::InvalidRequest); }
        let (mut any_cap, mut any_vram_ok, mut blocked_by_priority, mut best_direct, mut best_preempt) = (false, false, false, None, None);
        for host in hosts {
            if host.host_id.trim().is_empty() || host.view_id.trim().is_empty() || host.total_ram_bytes == 0 || (req.required_vram_bytes > 0 && host.total_vram_bytes == 0) { continue; }
            any_cap = true; let (fv, fr) = (host.free_vram_bytes.min(host.total_vram_bytes), host.free_ram_bytes.min(host.total_ram_bytes));
            let v_ok = vram_fits(fv, req.required_vram_bytes); any_vram_ok |= v_ok;
            if v_ok && fr >= req.required_ram_bytes { let (p, s) = rank_pair(fv, fr, req.required_vram_bytes); let key = (Reverse(p), Reverse(s), host.host_id.as_str(), host.view_id.as_str()); if best_direct.as_ref().is_none_or(|(bk, _)| key < *bk) { best_direct = Some((key, host)); } }
            else if let Some((pv, pr, ids)) = try_preempt(host, req) { let (p, s) = rank_pair(pv, pr, req.required_vram_bytes); let key = (ids.len(), Reverse(p), Reverse(s), host.host_id.as_str(), host.view_id.as_str()); if best_preempt.as_ref().is_none_or(|(bk, _, _)| key < *bk) { best_preempt = Some((key, host, ids)); } }
            else { let max_v = host.active_allocations.iter().filter(|a| a.view_id == host.view_id).fold(fv, |acc, a| acc.saturating_add(a.vram_bytes)).min(host.total_vram_bytes); let max_r = host.active_allocations.iter().fold(fr, |acc, a| acc.saturating_add(a.ram_bytes)).min(host.total_ram_bytes); if vram_fits(max_v, req.required_vram_bytes) && max_r >= req.required_ram_bytes { blocked_by_priority = true; } }
        }
        if let Some((_, h)) = best_direct { return PlacementDecision::Admit { host_id: h.host_id.clone(), view_id: h.view_id.clone(), preempt_allocation_ids: Vec::new() }; }
        if let Some((_, h, ids)) = best_preempt { return PlacementDecision::Admit { host_id: h.host_id.clone(), view_id: h.view_id.clone(), preempt_allocation_ids: ids }; }
        PlacementDecision::Deny(if !any_cap { PlacementDenialReason::ZeroHostCapacity } else if blocked_by_priority { PlacementDenialReason::PreemptionNotPermitted } else if req.required_vram_bytes > 0 && !any_vram_ok { PlacementDenialReason::InsufficientVramHeadroom } else { PlacementDenialReason::InsufficientRam })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec};

    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    fn mk_alloc(
        id: &str,
        view_id: &str,
        priority: WorkloadPriority,
        vram_bytes: u64,
        ram_bytes: u64,
    ) -> ActiveAllocation {
        ActiveAllocation {
            allocation_id: id.to_string(),
            view_id: view_id.to_string(),
            priority,
            vram_bytes,
            ram_bytes,
        }
    }

    fn mk_host(
        host_id: &str,
        view_id: &str,
        total_vram_bytes: u64,
        free_vram_bytes: u64,
        host_ram_total: u64,
        host_ram_free: u64,
        active_allocations: Vec<ActiveAllocation>,
    ) -> HostSiliconSnapshot {
        HostSiliconSnapshot {
            host_id: host_id.to_string(),
            view_id: view_id.to_string(),
            total_vram_bytes,
            free_vram_bytes,
            total_ram_bytes: host_ram_total,
            free_ram_bytes: host_ram_free,
            active_allocations,
        }
    }

    fn mk_req(
        workload_id: &str,
        priority: WorkloadPriority,
        required_vram_bytes: u64,
        req_host_ram: u64,
    ) -> PlacementRequest {
        PlacementRequest {
            workload_id: workload_id.to_string(),
            priority,
            required_vram_bytes,
            required_ram_bytes: req_host_ram,
        }
    }

    #[test]
    fn multi_host_selection_prefers_highest_headroom_deterministically() {
        let hosts = vec![
            mk_host(
                "britton-desktop",
                "view:amd-gpu-0",
                32 * GIB,
                16 * GIB,
                64 * GIB,
                12 * GIB,
                vec![],
            ),
            mk_host(
                "aspen3",
                "view:amd-gpu-0",
                64 * GIB,
                48 * GIB,
                128 * GIB,
                44 * GIB,
                vec![],
            ),
        ];
        let req = mk_req("llm-triage", WorkloadPriority::Inference, 12 * GIB, 8 * GIB);
        let decision = plan_fleet_placement(&hosts, &req);
        assert_eq!(
            decision,
            PlacementDecision::Admit {
                host_id: "aspen3".to_string(),
                view_id: "view:amd-gpu-0".to_string(),
                preempt_allocation_ids: vec![],
            }
        );

        let mut reversed = hosts;
        reversed.reverse();
        assert_eq!(plan_fleet_placement(&reversed, &req), decision);
    }

    #[test]
    fn tie_break_is_deterministic_by_host_id() {
        let hosts = vec![
            mk_host(
                "host-b",
                "view:amd-gpu-0",
                32 * GIB,
                24 * GIB,
                64 * GIB,
                32 * GIB,
                vec![],
            ),
            mk_host(
                "host-a",
                "view:amd-gpu-0",
                32 * GIB,
                24 * GIB,
                64 * GIB,
                32 * GIB,
                vec![],
            ),
        ];
        let req = mk_req(
            "agent-session",
            WorkloadPriority::InteractiveAgent,
            8 * GIB,
            4 * GIB,
        );
        assert_eq!(
            plan_fleet_placement(&hosts, &req),
            PlacementDecision::Admit {
                host_id: "host-a".to_string(),
                view_id: "view:amd-gpu-0".to_string(),
                preempt_allocation_ids: vec![],
            }
        );
    }

    #[test]
    fn vram_headroom_floor_is_strictly_enforced() {
        assert_eq!(MIN_VRAM_HEADROOM_BYTES, 512 * MIB);
        let hosts = vec![mk_host(
            "britton-desktop",
            "view:amd-gpu-0",
            32 * GIB,
            16 * GIB,
            64 * GIB,
            32 * GIB,
            vec![],
        )];

        let exact_fit = mk_req(
            "exact-fit",
            WorkloadPriority::Inference,
            16 * GIB - MIN_VRAM_HEADROOM_BYTES,
            4 * GIB,
        );
        assert_eq!(
            plan_fleet_placement(&hosts, &exact_fit),
            PlacementDecision::Admit {
                host_id: "britton-desktop".to_string(),
                view_id: "view:amd-gpu-0".to_string(),
                preempt_allocation_ids: vec![],
            }
        );

        let one_byte_over = mk_req(
            "oom-edge",
            WorkloadPriority::Inference,
            16 * GIB - MIN_VRAM_HEADROOM_BYTES + 1,
            4 * GIB,
        );
        assert_eq!(
            plan_fleet_placement(&hosts, &one_byte_over),
            PlacementDecision::Deny(PlacementDenialReason::InsufficientVramHeadroom)
        );
    }

    #[test]
    fn interactive_and_inference_preempt_background_sweep_deterministically() {
        let hosts = vec![mk_host(
            "aspen3",
            "view:amd-gpu-0",
            64 * GIB,
            4 * GIB,
            128 * GIB,
            40 * GIB,
            vec![
                mk_alloc(
                    "sweep-small",
                    "view:amd-gpu-0",
                    WorkloadPriority::BackgroundSweep,
                    4 * GIB,
                    2 * GIB,
                ),
                mk_alloc(
                    "sweep-large",
                    "view:amd-gpu-0",
                    WorkloadPriority::BackgroundSweep,
                    16 * GIB,
                    4 * GIB,
                ),
                mk_alloc(
                    "active-build",
                    "view:amd-gpu-0",
                    WorkloadPriority::Build,
                    24 * GIB,
                    8 * GIB,
                ),
            ],
        )];

        let req = mk_req(
            "interactive-copilot",
            WorkloadPriority::InteractiveAgent,
            16 * GIB,
            8 * GIB,
        );
        assert_eq!(
            plan_fleet_placement(&hosts, &req),
            PlacementDecision::Admit {
                host_id: "aspen3".to_string(),
                view_id: "view:amd-gpu-0".to_string(),
                preempt_allocation_ids: vec!["sweep-large".to_string()],
            }
        );

        let req_both = mk_req(
            "inference-big",
            WorkloadPriority::Inference,
            22 * GIB,
            8 * GIB,
        );
        assert_eq!(
            plan_fleet_placement(&hosts, &req_both),
            PlacementDecision::Admit {
                host_id: "aspen3".to_string(),
                view_id: "view:amd-gpu-0".to_string(),
                preempt_allocation_ids: vec!["sweep-large".to_string(), "sweep-small".to_string()],
            }
        );
    }

    #[test]
    fn negative_deny_equal_or_higher_priority_never_preempted() {
        let hosts = vec![mk_host(
            "britton-desktop",
            "view:amd-gpu-0",
            32 * GIB,
            4 * GIB,
            64 * GIB,
            32 * GIB,
            vec![
                mk_alloc(
                    "inf-existing",
                    "view:amd-gpu-0",
                    WorkloadPriority::Inference,
                    16 * GIB,
                    4 * GIB,
                ),
                mk_alloc(
                    "agent-existing",
                    "view:amd-gpu-0",
                    WorkloadPriority::InteractiveAgent,
                    8 * GIB,
                    4 * GIB,
                ),
            ],
        )];

        let eq_req = mk_req("inf-new", WorkloadPriority::Inference, 12 * GIB, 4 * GIB);
        assert_eq!(
            plan_fleet_placement(&hosts, &eq_req),
            PlacementDecision::Deny(PlacementDenialReason::PreemptionNotPermitted)
        );

        let hi_req = mk_req(
            "agent-new",
            WorkloadPriority::InteractiveAgent,
            12 * GIB,
            4 * GIB,
        );
        assert_eq!(
            plan_fleet_placement(&hosts, &hi_req),
            PlacementDecision::Deny(PlacementDenialReason::PreemptionNotPermitted)
        );

        let sweep_host = vec![mk_host(
            "aspen3",
            "view:amd-gpu-0",
            32 * GIB,
            4 * GIB,
            64 * GIB,
            32 * GIB,
            vec![mk_alloc(
                "sweep-1",
                "view:amd-gpu-0",
                WorkloadPriority::BackgroundSweep,
                16 * GIB,
                4 * GIB,
            )],
        )];
        let build_req = mk_req("rust-build", WorkloadPriority::Build, 12 * GIB, 4 * GIB);
        assert_eq!(
            plan_fleet_placement(&sweep_host, &build_req),
            PlacementDecision::Deny(PlacementDenialReason::PreemptionNotPermitted)
        );

        let bg_req = mk_req("bg-2", WorkloadPriority::BackgroundSweep, 12 * GIB, 4 * GIB);
        assert_eq!(
            plan_fleet_placement(&sweep_host, &bg_req),
            PlacementDecision::Deny(PlacementDenialReason::PreemptionNotPermitted)
        );
    }

    #[test]
    fn negative_deny_zero_capacity_and_invalid_requests_fail_closed() {
        let req = mk_req("llm", WorkloadPriority::Inference, 4 * GIB, 4 * GIB);

        assert_eq!(
            plan_fleet_placement(&[], &req),
            PlacementDecision::Deny(PlacementDenialReason::NoHostsAvailable)
        );

        let zero_vram = vec![mk_host(
            "cpu-only",
            "view:host-cpu-ram",
            0,
            0,
            64 * GIB,
            32 * GIB,
            vec![],
        )];
        assert_eq!(
            plan_fleet_placement(&zero_vram, &req),
            PlacementDecision::Deny(PlacementDenialReason::ZeroHostCapacity)
        );

        let zero_host_ram = vec![mk_host(
            "broken-host",
            "view:amd-gpu-0",
            32 * GIB,
            32 * GIB,
            0,
            0,
            vec![],
        )];
        assert_eq!(
            plan_fleet_placement(&zero_host_ram, &req),
            PlacementDecision::Deny(PlacementDenialReason::ZeroHostCapacity)
        );

        let zero_req = mk_req("noop", WorkloadPriority::Build, 0, 0);
        let valid_host = vec![mk_host(
            "aspen3",
            "view:amd-gpu-0",
            64 * GIB,
            48 * GIB,
            128 * GIB,
            64 * GIB,
            vec![],
        )];
        assert_eq!(
            plan_fleet_placement(&valid_host, &zero_req),
            PlacementDecision::Deny(PlacementDenialReason::InvalidRequest)
        );

        let ram_heavy = mk_req("cargo-build", WorkloadPriority::Build, 4 * GIB, 96 * GIB);
        assert_eq!(
            plan_fleet_placement(&valid_host, &ram_heavy),
            PlacementDecision::Deny(PlacementDenialReason::InsufficientRam)
        );
    }

    #[test]
    fn cpu_ram_only_workload_bypasses_vram_headroom_and_checks_ram() {
        let hosts = vec![
            mk_host(
                "britton-desktop",
                "view:host-cpu-ram",
                0,
                0,
                64 * GIB,
                12 * GIB,
                vec![],
            ),
            mk_host(
                "aspen3",
                "view:host-cpu-ram",
                0,
                0,
                128 * GIB,
                48 * GIB,
                vec![],
            ),
        ];
        let req = mk_req("workspace-build", WorkloadPriority::Build, 0, 32 * GIB);
        assert_eq!(
            plan_fleet_placement(&hosts, &req),
            PlacementDecision::Admit {
                host_id: "aspen3".to_string(),
                view_id: "view:host-cpu-ram".to_string(),
                preempt_allocation_ids: vec![],
            }
        );
    }
}
