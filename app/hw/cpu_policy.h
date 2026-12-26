// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>

namespace turbo::hw {
enum class CpuClass : std::uint8_t { SmallNonSmt, StandardSmt, HybridPE, MultiCcdOrX3D };
constexpr const char* CpuClassName(CpuClass c) noexcept {
    switch(c) {
    case CpuClass::SmallNonSmt: return "Non-SMT";
    case CpuClass::StandardSmt: return "SMT";
    case CpuClass::HybridPE: return "Hybrid P/E";
    case CpuClass::MultiCcdOrX3D: return "Multi-LLC / X3D";
    }
    return "Unknown";
}
struct CpuTopology {
    std::uint32_t physical=0,logical=0,p_cores=0,e_cores=0,l3_domains=0,numa_nodes=0,l3_kb=0,first_domain_cores=0;
    std::uint16_t preferred_group=0;
    std::uint64_t p_mask=0,e_mask=0,first_domain_mask=0;
    bool amd_x3d=false;
};
inline constexpr std::size_t kWorkerScratchFootprint=1024, kTeamCacheLimit=65536;
inline constexpr std::uint32_t kMaxPolicyWorkers=24;
struct CpuPolicy {
    CpuClass cpu_class=CpuClass::SmallNonSmt;
    std::uint32_t worker_cap=1,performance_workers=1,efficiency_workers=0,spin_pauses=0,cache_tier_bytes=49152;
    std::uint16_t preferred_group=0;
    std::uint64_t preferred_mask=0;
};
constexpr CpuPolicy ClassifyCpu(const CpuTopology& t) noexcept {
    CpuPolicy p{};
    if (!t.physical || t.logical<t.physical || t.e_cores>t.physical ||
        (t.p_cores && t.p_cores!=t.physical-t.e_cores)) return p;
    const auto pf=t.physical-t.e_cores;
    if (!pf) return p;
    p.preferred_group=t.preferred_group; p.preferred_mask=t.p_mask;
    p.cache_tier_bytes=t.l3_kb>=4096 ? 65536u:49152u;
    // One coordinator also executes. Even a 1P+1E topology cannot supply both
    // a P and an E worker and still reserve one physical execution slot.
    const auto available=t.physical>1u?t.physical-1u:1u;
    const auto max_workers=std::min({kMaxPolicyWorkers,(p.cache_tier_bytes-32768u)/1024u,available});
    const auto reserve_main=[](std::uint32_t n) constexpr {return n>1 ? n-1u : 1u;};
    if(t.e_cores) {
        p.cpu_class=CpuClass::HybridPE;
        const auto p_limit=max_workers>1u?max_workers-1u:1u;
        p.performance_workers=std::min(reserve_main(pf),p_limit);
        p.efficiency_workers=std::min({t.e_cores,p.performance_workers+1u,max_workers-p.performance_workers});
        p.worker_cap=p.performance_workers+p.efficiency_workers; p.spin_pauses=2;
    } else {
        const bool domain=t.l3_domains>1||t.numa_nodes>1||t.amd_x3d;
        p.cpu_class=domain?CpuClass::MultiCcdOrX3D:(t.logical>t.physical?CpuClass::StandardSmt:CpuClass::SmallNonSmt);
        const bool local_known=t.first_domain_cores && t.first_domain_cores<=t.physical &&
            t.first_domain_cores<=static_cast<unsigned>(std::popcount(t.first_domain_mask)) &&
            (!t.p_mask || (t.first_domain_mask&t.p_mask)==t.first_domain_mask);
        // Knowing that the system spans domains is not evidence that the whole
        // P mask is one CCD. Avoid a cross-domain preference when its boundary
        // could not be established. A known single LLC on X3D needs no split.
        const bool may_span=t.l3_domains>1 || t.numa_nodes>1 || (t.amd_x3d && !t.l3_domains);
        if(domain && may_span && !local_known){p.preferred_mask=0;return p;}
        const auto local=(domain&&local_known)?t.first_domain_cores:t.physical;
        p.worker_cap=std::min(reserve_main(local),max_workers); p.performance_workers=p.worker_cap;
        p.spin_pauses=t.physical<2 ? 0u : (t.logical>t.physical ? 1u : 2u);
        if(domain && local_known)p.preferred_mask=t.first_domain_mask;
    }
    return p;
}
// A preference may only narrow masks already granted to this process and thread.
constexpr std::uint64_t PreferredAffinitySubset(std::uint64_t current_thread,
    std::uint64_t current_process,std::uint64_t requested) noexcept {
    return current_thread&current_process&requested;
}
struct CpuObservation {
    CpuTopology topology{};
    std::uint32_t l1d_kb=0,l2_kb=0;
    bool topology_reported=false,has_pclmul=false,has_smt=false;
};
constexpr bool HasObservedCpuTopology(const CpuObservation& o) noexcept {
    const auto& t=o.topology;
    return o.topology_reported && t.physical && t.logical>=t.physical && t.p_cores &&
           t.e_cores<t.physical && t.p_cores==t.physical-t.e_cores;
}
// A CPU calibration key is not a program-image identity or permission to enable anything.
struct StartupCpuIdentity {
    CpuObservation observation{};
    CpuPolicy policy{};
    std::uint64_t signature=0;
    constexpr bool Ready() const noexcept {return signature!=0 && HasObservedCpuTopology(observation);}
};
CpuObservation ObserveLocalCpu() noexcept;
// One bounded local OS topology survey plus CPUID. No files, RAM test, GPU or process image query.
StartupCpuIdentity ReadStartupCpuIdentity() noexcept;
// Compatibility reader. A caller needing both fields should keep one StartupCpuIdentity.
// Zero means the topology could not be established; no file/benchmark is used.
std::uint64_t CpuHardwareSignature() noexcept;
// Explicit caller-owned work only; neither helper is run by hardware detection.
enum class ScopeResult : std::uint8_t { NotApplied, AppliedRestored, RestoreFailed };
ScopeResult RunOwnThreadWithPreference(const CpuPolicy&,void (*work)(void*) noexcept,void* context) noexcept;
ScopeResult RunOwnProcessWithoutEcoQos(void (*work)(void*) noexcept,void* context) noexcept;
// Session-scoped dynamic EcoQoS toggle (GetProcAddress, fail-safe on older Windows).
enum class EcoQosOwner : std::uint32_t {
    Threadpool   = 1u << 0,
    LptScheduler = 1u << 1,
};
bool SetEcoQosDisableRequest(EcoQosOwner owner, bool want_disabled) noexcept;
bool DisableProcessEcoQosDynamic() noexcept;
bool RestoreProcessEcoQosDynamic() noexcept;
} // namespace turbo::hw
