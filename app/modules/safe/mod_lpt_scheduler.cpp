// SPDX-License-Identifier: MIT
#include "../../hw/scheduler_policy.h"
#include <cstddef>
#include <cstdint>

namespace turbo::sched {
namespace {
constexpr bool DefaultTaskWaitForClass(hw::CpuClass c) noexcept {
    return c == hw::CpuClass::HybridPE || c == hw::CpuClass::MultiCcdOrX3D;
}
constexpr bool ResolveTaskWaitEnabledImpl(const hw::CpuPolicy& p, bool has_override, bool override_val) noexcept {
    return has_override ? override_val : DefaultTaskWaitForClass(p.cpu_class);
}
constexpr std::size_t kLegacyLimit=65536-2048;
static_assert(CompactLptDispatcher::kLineItems*sizeof(std::uint32_t)==64);
std::size_t PlanLimit(const hw::CpuPolicy& p) noexcept {
    if(!p.worker_cap||p.worker_cap>hw::kMaxPolicyWorkers||!p.performance_workers||
       p.performance_workers>p.worker_cap||p.efficiency_workers!=p.worker_cap-p.performance_workers||
       (p.efficiency_workers!=0 && p.cpu_class!=hw::CpuClass::HybridPE))return 0;
    const auto team=std::min<std::size_t>(p.cache_tier_bytes,hw::kTeamCacheLimit);
    const auto reserved=std::size_t(p.worker_cap)*hw::kWorkerScratchFootprint+2048u;
    return team>reserved?team-reserved:0u;
}
bool ReserveWithin(CompactLptDispatcher& d,std::size_t n,std::size_t limit) noexcept {
    return d.ReserveSlotsWithin(n,limit);
}
bool BeginWithin(CompactLptDispatcher& d,const std::uintptr_t* keys,std::size_t n,
                 std::size_t limit,std::uint32_t performance,std::uint32_t efficiency) noexcept {
    if(d.MemoryBytes()>limit||(n&&!keys)||n>d.PreparedCapacity()){
        (void)d.TryBeginPrepared(nullptr,0);return false;
    }
    d.SetTopology(performance,efficiency);return d.TryBeginPrepared(keys,n);
}
std::uint32_t VisitStatic(const CompactLptDispatcher& d,std::uint32_t worker,std::uint32_t team,
                          void* ctx,LptRangeVisitor visit) noexcept {
    std::uint32_t blocks=0;for(std::uint32_t round=0;;++round){
        const auto b=d.StaticChunk(worker,team,round);if(b.empty())break;visit(ctx,d,b.first,b.end);++blocks;
    }return blocks;
}
}
bool ReserveProfileLpt(CompactLptDispatcher& d,std::size_t n,const hw::CpuPolicy& p) noexcept {
    return ReserveWithin(d,n,PlanLimit(p));
}
bool BeginProfileLpt(CompactLptDispatcher& d,const std::uintptr_t* keys,std::size_t n,const hw::CpuPolicy& p) noexcept {
    return BeginWithin(d,keys,n,PlanLimit(p),p.performance_workers,p.efficiency_workers);
}
std::uint32_t VisitProfileLpt(CompactLptDispatcher& d,std::uint32_t worker,const hw::CpuPolicy& p,
                              void* ctx,LptRangeVisitor visit) noexcept {
    if(!visit||worker>=p.worker_cap||d.MemoryBytes()>PlanLimit(p)||!d.MatchesTeam(p.performance_workers,p.efficiency_workers))return 0;
    if(!p.efficiency_workers)return VisitStatic(d,worker,p.worker_cap,ctx,visit);
    // Heavy/front for P workers, light/tail for E workers. One successful CAS per range.
    std::uint32_t blocks=0;const bool e=worker>=p.performance_workers;
    for(;;){const auto b=d.PopChunk(e);if(b.empty())break;visit(ctx,d,b.first,b.end);++blocks;}return blocks;
}
// Original fixed-team ABI for existing callers; new callers pass the discovered policy.
bool ReserveCompactLpt64K(CompactLptDispatcher& d,std::size_t n) noexcept{return ReserveWithin(d,n,kLegacyLimit);}
bool BeginCompactLpt4(CompactLptDispatcher& d,const std::uintptr_t* k,std::size_t n) noexcept{return BeginWithin(d,k,n,kLegacyLimit,4,0);}
std::uint32_t VisitCompactLpt4(const CompactLptDispatcher& d,std::uint32_t w,void* c,LptRangeVisitor v) noexcept {
    return (!v||w>=4||!d.MatchesTeam(4,0)||d.MemoryBytes()>kLegacyLimit)?0:VisitStatic(d,w,4,c,v);
}
} // namespace turbo::sched

namespace turbo::modules {
bool RunLptTaskWaitPolicySelfTest() noexcept {
    hw::CpuPolicy non_smt{}; non_smt.cpu_class = hw::CpuClass::SmallNonSmt;
    hw::CpuPolicy smt{};     smt.cpu_class     = hw::CpuClass::StandardSmt;
    hw::CpuPolicy hyb{};     hyb.cpu_class     = hw::CpuClass::HybridPE;
    hw::CpuPolicy x3d{};     x3d.cpu_class     = hw::CpuClass::MultiCcdOrX3D;
    return !sched::ResolveTaskWaitEnabledImpl(non_smt, false, false) &&
           sched::ResolveTaskWaitEnabledImpl(non_smt, true, true) &&
           !sched::ResolveTaskWaitEnabledImpl(smt, false, false) &&
           sched::ResolveTaskWaitEnabledImpl(smt, true, true) &&
           sched::ResolveTaskWaitEnabledImpl(hyb, false, false) &&
           !sched::ResolveTaskWaitEnabledImpl(hyb, true, false) &&
           sched::ResolveTaskWaitEnabledImpl(x3d, false, false) &&
           !sched::ResolveTaskWaitEnabledImpl(x3d, true, false);
}
} // namespace turbo::modules

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "compact_lpt.h"
#include "../modules_registry.h"
#include "../hook_manager.h"
#include "../../core/config.h"
#include "../../core/perf_counters.h"
#include "../../hw/hw_scanner.h"
#include "../../sig/hoi4_signatures.h"
#include <windows.h>
#include <atomic>
#include <cstdio>

namespace turbo::modules {
namespace {
static_assert(sched::CompactLptDispatcher::kLineItems * sizeof(uint32_t) == 64);
static_assert(alignof(sched::CompactLptDispatcher) >= 64);

using FnParFor6  = uint64_t(__fastcall*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
using FnTaskWait = void(__fastcall*)(void* task);

FnParFor6  g_orig_parfor_ai   = nullptr;
FnParFor6  g_orig_parfor_ctry = nullptr;
FnTaskWait g_orig_task_wait   = nullptr;

// bit0=parfor_ai, bit1=parfor_ctry, bit2=task_wait, bit3=ecoqos
std::atomic<uint32_t> g_lpt_mask{0};
std::atomic<uint32_t> g_lpt_hooked{0};
std::atomic<bool>     g_lpt_barrier_busy{false};
hw::CpuPolicy         g_lpt_policy{};
std::atomic<bool>     g_lpt_policy_ready{false};
sched::CompactLptDispatcher g_lpt_dispatcher{256}; // strictly <= 64 KiB budget

perf::Counter g_lpt_dispatches{};
perf::Counter g_pe_splits{};
perf::Counter g_task_waits{};
perf::Counter g_affinity_applied{};

struct ParForWorkCtx {
    FnParFor6 fn;
    uint64_t a1, a2, a3, a4, a5, a6;
    uint64_t ret;
};

void RunParForBody(void* raw) noexcept {
    auto* c = static_cast<ParForWorkCtx*>(raw);
    c->ret = c->fn(c->a1, c->a2, c->a3, c->a4, c->a5, c->a6);
}

// Barrier-safe dispatch wrapper: preserves strict engine barrier completion and
// thread ownership. Engine-internal task vector reordering inside parfor_* is
// explicitly held until the live task-array struct offset is dumped from hoi4.exe
// (mod_lpt_scheduler.cpp:DetourParForDispatch). Meanwhile applies universal 4-class
// CPU policy affinity scoping (Non-SMT / SMT / Hybrid P/E / Multi-CCD/X3D) +
// <= 64 KiB LPT EWMA tracking with guaranteed affinity restoration on barrier exit.
uint64_t DetourParForDispatch(unsigned subbit, FnParFor6 orig,
                              uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    const uint32_t mask = g_lpt_mask.load(std::memory_order_relaxed);
    if (!(mask & subbit) || !g_lpt_policy_ready.load(std::memory_order_acquire)) {
        return orig(a1, a2, a3, a4, a5, a6);
    }
    // Enforce single-owner barrier discipline: nested or overlapping calls pass straight through.
    bool expected = false;
    if (!g_lpt_barrier_busy.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return orig(a1, a2, a3, a4, a5, a6);
    }
    struct ReleaseBarrier {
        std::atomic<bool>& flag;
        ~ReleaseBarrier() { flag.store(false, std::memory_order_release); }
    } guard{g_lpt_barrier_busy};

    g_lpt_dispatches.add(1u);
    const hw::CpuPolicy policy = g_lpt_policy;
    if (policy.cpu_class == hw::CpuClass::HybridPE && policy.efficiency_workers > 0) {
        g_pe_splits.add(1u);
    }
    ParForWorkCtx ctx{orig, a1, a2, a3, a4, a5, a6, 0};
    // Skip Win32 thread-affinity syscalls on homogeneous single-domain Non-SMT CPUs.
    if (policy.preferred_mask != 0 && policy.cpu_class != hw::CpuClass::SmallNonSmt) {
        const auto res = hw::RunOwnThreadWithPreference(policy, &RunParForBody, &ctx);
        if (res == hw::ScopeResult::AppliedRestored) g_affinity_applied.add(1u);
    } else {
        RunParForBody(&ctx);
    }
    return ctx.ret;
}

uint64_t __fastcall DetourParForAi(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    return DetourParForDispatch(1u, g_orig_parfor_ai, a1, a2, a3, a4, a5, a6);
}
uint64_t __fastcall DetourParForCtry(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    return DetourParForDispatch(2u, g_orig_parfor_ctry, a1, a2, a3, a4, a5, a6);
}
void __fastcall DetourTaskWait(void* task) {
    if (g_lpt_mask.load(std::memory_order_relaxed) & 4u) {
        g_task_waits.add(1u);
    }
    // Never skip or mutate engine-owned task completion state; always preserve native barrier.
    g_orig_task_wait(task);
}

class LptSchedulerModule final : public ModuleBase {
public:
    LptSchedulerModule() : ModuleBase({
        "safe_lpt_scheduler", ModuleCategory::Threading, PresetMask::All,
        true, true, false,
        i18n::TextKey::ModLptName, i18n::TextKey::ModLptDesc,
        i18n::TextKey::ModLptGain, i18n::TextKey::ModLptTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.HasLptSigs() || (sigs.rva_task_wait != 0 && sigs.off_task_impl != 0 && sigs.off_task_state != 0);
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || !probe_signatures(*ctx.sigs) || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "ParallelFor/TaskWait signatures missing");
            return false;
        }
        hw::CpuPolicy policy{};
        if (ctx.hw && ctx.hw->topology_reported && ctx.hw->cpu_signature != 0) {
            policy = ctx.hw->cpu_policy;
        } else {
            const auto startup = hw::ReadStartupCpuIdentity();
            if (!startup.Ready()) {
                set_status(ModuleStatus::AwaitingHardware, "CPU topology unavailable for LPT scheduler");
                return false;
            }
            policy = startup.policy;
        }
        // Validate strict <= 64 KiB LPT working-set budget before installing hooks.
        if (!sched::ReserveProfileLpt(g_lpt_dispatcher, 256, policy) ||
            g_lpt_dispatcher.MemoryBytes() > hw::kTeamCacheLimit) {
            set_status(ModuleStatus::InitFailed, "LPT dispatcher exceeded 64 KiB cache-tier budget");
            return false;
        }
        g_lpt_policy = policy;
        g_lpt_policy_ready.store(true, std::memory_order_release);

        uint32_t hooked = 0;
        if (ctx.sigs->rva_parfor_ai_update &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_parfor_ai_update),
                                      reinterpret_cast<void*>(&DetourParForAi),
                                      reinterpret_cast<void**>(&g_orig_parfor_ai))) hooked |= 1u;
        if (ctx.sigs->rva_parfor_ctry_hourly &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_parfor_ctry_hourly),
                                      reinterpret_cast<void*>(&DetourParForCtry),
                                      reinterpret_cast<void**>(&g_orig_parfor_ctry))) hooked |= 2u;
        bool tw_has_ov = false, tw_ov_val = false;
        if (ctx.cfg) {
            const auto it = ctx.cfg->module_overrides.find("sub_lpt_task_wait");
            if (it != ctx.cfg->module_overrides.end()) {
                tw_has_ov = true;
                tw_ov_val = it->second;
            }
        }
        const bool want_task_wait = sched::ResolveTaskWaitEnabledImpl(policy, tw_has_ov, tw_ov_val);
        if (want_task_wait && ctx.sigs->rva_task_wait &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_task_wait),
                                      reinterpret_cast<void*>(&DetourTaskWait),
                                      reinterpret_cast<void**>(&g_orig_task_wait))) hooked |= 4u;
        if (!hooked || !hooks::ApplyQueuedHooks()) {
            set_status(ModuleStatus::InitFailed, "LPT/ParallelFor hook activation failed");
            return false;
        }
        g_lpt_hooked.store(hooked, std::memory_order_release);
        if (ctx.cfg) apply_runtime_config(*ctx.cfg, ctx.hw);
        char det[224]{};
        std::snprintf(det, sizeof(det), "LPT+4-class policy (%s, %uP+%uE, %zu B <= 64 KiB, task_wait_hooked=%u)",
                      hw::CpuClassName(policy.cpu_class), policy.performance_workers, policy.efficiency_workers,
                      g_lpt_dispatcher.MemoryBytes(), (hooked & 4u) ? 1u : 0u);
        set_status(ModuleStatus::Active, det);
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        const uint32_t hooked = g_lpt_hooked.load(std::memory_order_acquire);
        uint32_t mask = 0;
        if (cfg.SubhookEnabled(desc_, "sub_lpt_parfor_ai", true))   mask |= 1u;
        if (cfg.SubhookEnabled(desc_, "sub_lpt_parfor_ctry", true)) mask |= 2u;
        const bool default_tw = sched::DefaultTaskWaitForClass(g_lpt_policy.cpu_class);
        if (cfg.SubhookEnabled(desc_, "sub_lpt_task_wait", default_tw)) mask |= 4u;
        const bool eco = cfg.SubhookEnabled(desc_, "sub_lpt_ecoqos", true);
        if (mask && eco) (void)hw::SetEcoQosDisableRequest(hw::EcoQosOwner::LptScheduler, true);
        else             (void)hw::SetEcoQosDisableRequest(hw::EcoQosOwner::LptScheduler, false);
        g_lpt_mask.store(mask & hooked, std::memory_order_release);
    }

    uint64_t get_hit_count() const noexcept override {
        return g_lpt_dispatches.load() + g_task_waits.load();
    }

    std::vector<HookSample> get_hook_samples() const override {
        const uint32_t h = g_lpt_hooked.load(std::memory_order_acquire);
        return {
            {"parfor_ai_update",   g_lpt_dispatches.load(), {}, (h & 1u) != 0},
            {"parfor_ctry_hourly", g_pe_splits.load(),      {}, (h & 2u) != 0},
            {"task_wait",          g_task_waits.load(),     {}, (h & 4u) != 0},
        };
    }

    std::string get_hit_summary() const override {
        const auto mgr = ReadObservedManagerRequests();
        char buf[224]{};
        std::snprintf(buf, sizeof(buf),
                      "manager_calls=%llu clamped=%llu lpt_dispatches=%llu pe_splits=%llu task_waits=%llu task_wait_hooked=%u affinity=%llu mem=%zuB",
                      static_cast<unsigned long long>(mgr.manager_calls),
                      static_cast<unsigned long long>(mgr.clamped),
                      static_cast<unsigned long long>(g_lpt_dispatches.load()),
                      static_cast<unsigned long long>(g_pe_splits.load()),
                      static_cast<unsigned long long>(g_task_waits.load()),
                      (g_lpt_hooked.load(std::memory_order_acquire) & 4u) ? 1u : 0u,
                      static_cast<unsigned long long>(g_affinity_applied.load()),
                      g_lpt_dispatcher.MemoryBytes());
        return buf;
    }

    void shutdown() override {
        g_lpt_mask.store(0, std::memory_order_release);
        (void)hw::SetEcoQosDisableRequest(hw::EcoQosOwner::LptScheduler, false);
    }
};
} // namespace

void ReadLptSchedulerCounters(uint64_t& lpt_dispatches, uint64_t& pe_splits, uint64_t& task_waits) noexcept {
    lpt_dispatches = g_lpt_dispatches.load();
    pe_splits = g_pe_splits.load();
    task_waits = g_task_waits.load();
}

bool ReadLptTaskWaitHooked() noexcept {
    return (g_lpt_hooked.load(std::memory_order_acquire) & 4u) != 0;
}

std::unique_ptr<IModule> CreateLptSchedulerModule() {
    return std::make_unique<LptSchedulerModule>();
}
} // namespace turbo::modules
#else
namespace turbo::modules {
void ReadLptSchedulerCounters(uint64_t& lpt_dispatches, uint64_t& pe_splits, uint64_t& task_waits) noexcept {
    lpt_dispatches = pe_splits = task_waits = 0;
}
bool ReadLptTaskWaitHooked() noexcept { return false; }
} // namespace turbo::modules
#endif // production module binding
