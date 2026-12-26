// SPDX-License-Identifier: MIT
#include "../../hw/scheduler_policy.h"
#include "../../hw/hw_scanner.h"
#include "../../core/module_interface.h"
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <thread>
#if defined(__i386__) || defined(__x86_64__) || defined(_M_IX86) || defined(_M_X64)
#include <emmintrin.h>
#endif

namespace turbo::modules {
// Diagnostic only: this is called after the startup request has been rejected.
// An unfinished survey has no image identity; it is not evidence of a mismatch.
ModuleStatus RejectedStartupHardwareStatus(const hw::HardwareProfile* profile) noexcept {
    return (!profile || profile->exe_sha256.empty()) ? ModuleStatus::AwaitingHardware
                                                     : ModuleStatus::UnavailableSigMismatch;
}
const char* RejectedStartupHardwareDetail(const hw::HardwareProfile* profile) noexcept {
    if(profile && !profile->exe_sha256.empty())return "Startup cap restricted to reviewed build";
    if(profile && profile->topology_reported && profile->cpu_signature)
        return "CPU identity ready; program image identity unavailable at startup; inactive until restart";
    return "No hardware profile identity at startup; remains inactive until restart";
}
} // namespace turbo::modules

namespace turbo::sched {
std::int32_t OwnedManagerTelemetry::Observe(const hw::StartupCpuIdentity& id,std::int32_t normal,std::int32_t low) {
    const auto cap=id.Ready()?hw::ClassifyCpu(id.observation.topology).worker_cap:0u;
    const auto applied=(cap && normal>0 && static_cast<std::uint32_t>(normal)>cap)
        ?static_cast<std::int32_t>(cap):normal;
    std::lock_guard lock(mutex_);
    if(stats_.coverage==ManagerCoverage::Unobserved){stats_.coverage=ManagerCoverage::ExplicitInputs;stats_.complete=true;}
    const auto increment=[&](std::uint64_t& n){
        if(n==(std::numeric_limits<std::uint64_t>::max)())stats_.complete=false;
        else ++n;
    };
    increment(stats_.manager_calls);if(applied!=normal)increment(stats_.clamped);
    stats_.last=ManagerRequest{normal,low,applied};
    return applied;
}
ManagerRequestStats OwnedManagerTelemetry::Snapshot() const {
    std::lock_guard lock(mutex_);return stats_;
}
std::string FormatManagerRequestStats(const ManagerRequestStats& s) {
    if(s.coverage==ManagerCoverage::Unobserved)
        return "threadpool scope=unobserved manager_calls=n/a clamped=n/a num_normal=n/a num_low=n/a applied_normal=n/a";
    char text[256]{};
    const auto calls=static_cast<unsigned long long>(s.manager_calls);
    const auto clamped=static_cast<unsigned long long>(s.clamped);
    const bool owned=s.coverage==ManagerCoverage::ExplicitInputs;
    const char* scope=owned?"explicit_inputs":"enabled_counter_windows";
    if(owned && s.last){
        std::snprintf(text,sizeof(text),"threadpool scope=%s manager_calls=%llu clamped=%llu num_normal=%d num_low=%d applied_normal=%d counts_complete=%u",
            scope,calls,clamped,static_cast<int>(s.last->num_normal),static_cast<int>(s.last->num_low),
            static_cast<int>(s.last->applied_normal),static_cast<unsigned>(s.complete));
    }else{
        std::snprintf(text,sizeof(text),"threadpool scope=%s manager_calls=%llu clamped=%llu num_normal=n/a num_low=n/a applied_normal=n/a counts_complete=%u",
            scope,calls,clamped,static_cast<unsigned>(s.complete));
    }
    return text;
}

// Caller owns epoch and history. Observe one-way publication; do not reuse an
// observed generation until all waiters have finished. No foreign state polling.
enum class BarrierSpinOutcome : uint8_t {
    AlreadyAwake = 0,
    HitDuringSpin = 1,
    AbortedTickEnded = 2,
    TimedOut = 3
};

constexpr uint32_t ComputeBarrierSpinMaxWorkers(uint32_t physical_cores, uint32_t logical_cores) noexcept {
    // Default OFF on <= 4-thread CPUs to protect main thread + DX11 driver and 1% Low FPS.
    if (physical_cores <= 4u || logical_cores <= 4u) return 0u;
    const uint32_t base = (physical_cores < logical_cores) ? physical_cores : logical_cores;
    return (base > 2u) ? (base - 2u) : 1u;
}

template<class ReadFlagFn, class ReadActiveFn, class ReadClockFn, class PauseFn>
inline BarrierSpinOutcome BarrierSpinLoop(ReadFlagFn&& is_awake,
                                          ReadActiveFn&& still_in_tick,
                                          ReadClockFn&& now_ticks,
                                          uint64_t budget_ticks,
                                          PauseFn&& pause_fn) noexcept {
    if (is_awake()) return BarrierSpinOutcome::AlreadyAwake;
    if (!still_in_tick()) return BarrierSpinOutcome::AbortedTickEnded;
    const uint64_t start = now_ticks();
    for (;;) {
        for (unsigned i = 0; i < 16u; ++i) {
            if (is_awake()) return BarrierSpinOutcome::HitDuringSpin;
            pause_fn();
        }
        if (is_awake()) return BarrierSpinOutcome::HitDuringSpin;
        if (!still_in_tick()) return BarrierSpinOutcome::AbortedTickEnded;
        const uint64_t now = now_ticks();
        if (now >= start && (now - start) >= budget_ticks) return BarrierSpinOutcome::TimedOut;
    }
}

WaitDecision WaitOnOwnedEpoch(const std::atomic<std::uint32_t>& epoch,std::uint32_t observed,
                              WaitHistory& h,const hw::CpuPolicy& policy) noexcept {
    const auto ready=[&]{return epoch.load(std::memory_order_acquire)!=observed;};
    if(ready())return WaitDecision::Ready;
#if defined(__i386__) || defined(__x86_64__) || defined(_M_IX86) || defined(_M_X64)
    const unsigned budget=std::min(8u,policy.spin_pauses);
#else
    (void)policy;const unsigned budget=0;
#endif
    if(h.cooldown)--h.cooldown;
    else if(budget){
        for(unsigned i=0;i<budget;++i){
#if defined(__i386__) || defined(__x86_64__) || defined(_M_IX86) || defined(_M_X64)
            _mm_pause();
#endif
            if(ready()){h.consecutive_misses=0;return WaitDecision::AfterPause;}
        }
        std::this_thread::yield();
        if(ready()){h.consecutive_misses=0;return WaitDecision::AfterYield;}
        if(++h.consecutive_misses>=3){h.consecutive_misses=0;h.cooldown=32;}
    }
    epoch.wait(observed,std::memory_order_acquire);return WaitDecision::Delegate;
}
// Compatibility spelling; 4 is not an eligibility check. Unknown topology blocks.
WaitDecision WaitOnOwnedEpoch4(const std::atomic<std::uint32_t>& epoch,std::uint32_t observed,
                               WaitHistory& h,unsigned physical,unsigned logical,unsigned ecores) noexcept {
    hw::CpuTopology t{};t.physical=physical;t.logical=logical;t.e_cores=ecores;
    return WaitOnOwnedEpoch(epoch,observed,h,hw::ClassifyCpu(t));
}
void PublishOwnedEpoch(std::atomic<std::uint32_t>& epoch,std::uint32_t next) noexcept {
    epoch.store(next,std::memory_order_release);epoch.notify_all();
}
} // namespace turbo::sched

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "../modules_registry.h"
#include "../hook_manager.h"
#include "../../core/config.h"
#include "../../sig/hoi4_signatures.h"
#include "../../core/perf_counters.h"
#include "adaptive_wait.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <windows.h>

namespace turbo::modules {

namespace {

// Only the already-declared cold manager call remains. The native engine owns
// completion and worker lifetime: do not peek at, spin on or write foreign state.
using FnTaskMgrInit = void*(__fastcall*)(void* mgr, void* name_str, int32_t num_normal, int32_t num_low);
using FnWorkerWait  = void(__fastcall*)(void* slot);
FnTaskMgrInit g_orig_task_init = nullptr;
FnWorkerWait  g_orig_worker_wait = nullptr;
std::atomic<int32_t>  g_normal_cap{0}; // zero means pass the request through
std::atomic<bool>     g_ecoqos_disabled{false};
std::atomic<bool>     g_barrier_spin_hooked{false};
std::atomic<bool>     g_barrier_spin_active{false};
std::atomic<bool>     g_spin_counting{false};
std::atomic<uint32_t> g_spin_max_workers{1u};
std::atomic<uint32_t> g_active_spinners{0u};
uint64_t              g_spin_qpc_budget{0u};
perf::Counter g_manager_calls{}, g_clamped{};
perf::Counter g_spin_hits{}, g_spin_timeouts{}, g_spin_already_awake{}, g_spin_aborts{};

inline uint64_t ReadQpcU64() noexcept {
    LARGE_INTEGER li{};
    return QueryPerformanceCounter(&li) ? static_cast<uint64_t>(li.QuadPart) : 0u;
}

void __fastcall DetourWorkerWait(void* slot) {
    if (!g_barrier_spin_active.load(std::memory_order_relaxed) || !slot ||
        !IsInHourlyTick() || !IsSpeed5Active()) [[likely]] {
        g_orig_worker_wait(slot);
        return;
    }
    const volatile uint8_t* state_ptr = reinterpret_cast<const volatile uint8_t*>(slot) + 0x98u;
    const bool counting = g_spin_counting.load(std::memory_order_relaxed);
    if (*state_ptr == 2u) {
        if (counting) g_spin_already_awake.add();
        g_orig_worker_wait(slot);
        return;
    }
    const uint32_t limit = g_spin_max_workers.load(std::memory_order_relaxed);
    if (limit == 0u) {
        g_orig_worker_wait(slot);
        return;
    }
    uint32_t cur = g_active_spinners.load(std::memory_order_relaxed);
    bool acquired = false;
    while (cur < limit) {
        if (g_active_spinners.compare_exchange_weak(cur, cur + 1u,
                                                    std::memory_order_acq_rel,
                                                    std::memory_order_relaxed)) {
            acquired = true;
            break;
        }
    }
    if (acquired) {
        const auto outcome = sched::BarrierSpinLoop(
            [state_ptr]() noexcept { return *state_ptr == 2u; },
            []() noexcept { return IsInHourlyTick() && IsSpeed5Active(); },
            []() noexcept { return ReadQpcU64(); },
            g_spin_qpc_budget,
            []() noexcept {
#if defined(__i386__) || defined(__x86_64__) || defined(_M_IX86) || defined(_M_X64)
                _mm_pause();
#endif
            });
        g_active_spinners.fetch_sub(1u, std::memory_order_release);
        if (counting) {
            if (outcome == sched::BarrierSpinOutcome::HitDuringSpin) g_spin_hits.add();
            else if (outcome == sched::BarrierSpinOutcome::AbortedTickEnded) g_spin_aborts.add();
            else if (outcome == sched::BarrierSpinOutcome::TimedOut) g_spin_timeouts.add();
        }
    }
    // Always finish in native WorkerWait: when *state_ptr == 2u it takes its
    // own fast path with ZERO _Cnd_wait syscall and ZERO deadlock risk!
    g_orig_worker_wait(slot);
}

constexpr int32_t LimitRequest(int32_t request, int32_t cap) noexcept {
    return cap > 0 && request > cap ? cap : request;
}
static_assert(LimitRequest(-1, 3) == -1 && LimitRequest(0, 3) == 0 &&
              LimitRequest(2, 3) == 2 && LimitRequest(5, 3) == 3 && LimitRequest(5, 0) == 5);
// The bounded source-only probe is valid for caller-owned synchronized
// predicates. This release intentionally does not apply it to game objects.
static_assert(sched::PauseBudget(1) == 0 && sched::PauseBudget(2) == 2 &&
              sched::PauseBudget(3) == 2 && sched::PauseBudget(4) == 2);

namespace {
using FnTimePeriod = UINT(WINAPI*)(UINT);
std::atomic<bool> g_timer_1ms_active{false};

void SetTimer1msActive(bool enable) noexcept {
    static FnTimePeriod s_begin = nullptr;
    static FnTimePeriod s_end   = nullptr;
    static std::atomic<bool> s_loaded{false};
    if (enable) {
        if (!s_loaded.load(std::memory_order_acquire)) {
            if (HMODULE wm = LoadLibraryW(L"winmm.dll")) {
                s_begin = reinterpret_cast<FnTimePeriod>(reinterpret_cast<void*>(GetProcAddress(wm, "timeBeginPeriod")));
                s_end   = reinterpret_cast<FnTimePeriod>(reinterpret_cast<void*>(GetProcAddress(wm, "timeEndPeriod")));
            }
            s_loaded.store(true, std::memory_order_release);
        }
        if (s_begin && !g_timer_1ms_active.exchange(true, std::memory_order_acq_rel)) {
            if (s_begin(1u) != 0u) {
                g_timer_1ms_active.store(false, std::memory_order_release);
            }
        }
    } else {
        if (g_timer_1ms_active.exchange(false, std::memory_order_acq_rel) && s_end) {
            (void)s_end(1u);
        }
    }
}
} // namespace

int32_t ProfileCap(const hw::HardwareProfile* hw) noexcept {
    // HardwareProfile{} has compatibility defaults, not observed CPU evidence.
    if(!hw||!hw->cpu_signature||!hw->topology_reported||!hw->physical_cores||!hw->logical_cores)return 0;
    const uint32_t cap = hw->tune.worker_threads ? std::min(hw->cpu_policy.worker_cap,hw->tune.worker_threads)
                                                 : hw->cpu_policy.worker_cap;
    return static_cast<int32_t>(cap);
}
void* __fastcall DetourTaskMgrInit(void* mgr, void* name_str, int32_t num_normal, int32_t num_low) {
    const int32_t cap = g_normal_cap.load(std::memory_order_relaxed);
    if (cap > 0) {
        const int32_t limited = LimitRequest(num_normal, cap);
        g_manager_calls.add();
        if (limited != num_normal) g_clamped.add();
        num_normal = limited;
    }
    return g_orig_task_init(mgr, name_str, num_normal, num_low);
}

class ThreadpoolModule final : public ModuleBase {
public:
    ThreadpoolModule() : ModuleBase({
        "safe_threadpool_affinity",
        ModuleCategory::Threading,
        PresetMask::All, // Proven EcoQoS + 4-CPU-class worker budget policy
        true,
        true,
        true, // already-created pools retain their original size
        i18n::TextKey::ModThreadpoolName,
        i18n::TextKey::ModThreadpoolDesc,
        i18n::TextKey::ModThreadpoolGain,
        i18n::TextKey::ModThreadpoolTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.rva_task_init_base != 0 && sigs.rva_task_init != 0;
    }

    bool init(const ModuleInitContext& ctx) override {
        g_normal_cap.store(0, std::memory_order_relaxed);
        if (!ctx.cfg || !ctx.cfg->ShouldModuleBeEnabled(desc_)) {
            set_status(ModuleStatus::DisabledByUser, "Experimental startup worker cap is opt-in");
            return false;
        }
        // Allow either the audited build hash OR any build when structural 0-RVA
        // probes match under explicit custom + allow_experimental with valid CPU topology.
        constexpr char kReviewedImage[] =
            "7c0be4eabf7dff4b9f0196850587325668f383180ae27a6d50623ce307683ecf";
        const bool reviewed_build = ctx.hw && ctx.hw->exe_sha256 == kReviewedImage;
        const bool allow_unreviewed = ctx.cfg->preset == PresetMode::Custom && ctx.cfg->allow_experimental;
        const bool cpu_ready = ctx.hw && ctx.hw->topology_reported && ctx.hw->cpu_signature != 0 &&
                               !ctx.hw->exe_sha256.empty();
        if (!reviewed_build && !(allow_unreviewed && cpu_ready)) {
            const auto reason=RejectedStartupHardwareStatus(ctx.hw);
            set_status(reason,RejectedStartupHardwareDetail(ctx.hw));
            return false;
        }
        if (!ctx.sigs || !ctx.hoi4_base || !probe_signatures(*ctx.sigs)) {
            set_status(ModuleStatus::UnavailableSigMismatch, "Manager-init probes missing");
            return false;
        }
        const int32_t cap = ProfileCap(ctx.hw);
        if (!cap) {
            set_status(ModuleStatus::DisabledByUser, "No usable local CPU worker budget");
            return false;
        }
        bool any = false;
        if (ctx.sigs->rva_task_init) {
            any = hooks::CreateAndQueueHook(
                reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_task_init),
                reinterpret_cast<void*>(&DetourTaskMgrInit),
                reinterpret_cast<void**>(&g_orig_task_init)) || any;
        }
        bool spin_hooked = false;
        if (ctx.sigs->rva_worker_wait) {
            LARGE_INTEGER freq{};
            if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) {
                g_spin_qpc_budget = (static_cast<uint64_t>(freq.QuadPart) * 12ULL) / 1000000ULL;
                if (g_spin_qpc_budget == 0u) g_spin_qpc_budget = 1u;
                spin_hooked = hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_worker_wait),
                    reinterpret_cast<void*>(&DetourWorkerWait),
                    reinterpret_cast<void**>(&g_orig_worker_wait));
                any = any || spin_hooked;
            }
        }
        if (!any || !hooks::ApplyQueuedHooks()) {
            set_status(ModuleStatus::InitFailed, "Manager-init setup failed; native worker request retained");
            return false;
        }
        g_normal_cap.store(cap, std::memory_order_relaxed);
        g_barrier_spin_hooked.store(spin_hooked, std::memory_order_release);
        if (ctx.hw) {
            g_spin_max_workers.store(
                sched::ComputeBarrierSpinMaxWorkers(ctx.hw->physical_cores, ctx.hw->logical_cores),
                std::memory_order_relaxed);
        }
        const bool eco_off = ctx.cfg->SubhookEnabled(desc_, "sub_lpt_ecoqos", true)
            ? hw::SetEcoQosDisableRequest(hw::EcoQosOwner::Threadpool, true)
            : (void(hw::SetEcoQosDisableRequest(hw::EcoQosOwner::Threadpool, false)), false);
        g_ecoqos_disabled.store(eco_off, std::memory_order_release);
        set_status(ModuleStatus::Active, eco_off
            ? "EcoQoS disabled + ParFor barrier spin-wait ready"
            : "Opt-in startup worker cap + ParFor barrier spin-wait ready");
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile* hw) override {
        const bool active = is_initialized() && cfg.ShouldModuleBeEnabled(desc_);
        g_normal_cap.store(active ? ProfileCap(hw) : 0, std::memory_order_relaxed);
        const uint32_t max_w = hw
            ? sched::ComputeBarrierSpinMaxWorkers(hw->physical_cores, hw->logical_cores)
            : 0u;
        g_spin_max_workers.store(max_w, std::memory_order_relaxed);
        const bool spin_preset_ok = (cfg.preset == PresetMode::Balanced ||
                                     cfg.preset == PresetMode::Turbo ||
                                     (cfg.preset == PresetMode::Custom && cfg.allow_experimental));
        const bool default_spin = (cfg.preset != PresetMode::Safe) && (max_w > 0u);
        const bool spin_on = active && spin_preset_ok && max_w > 0u &&
                             g_barrier_spin_hooked.load(std::memory_order_acquire) &&
                             cfg.SubhookEnabled(desc_, "sub_lpt_barrier_spin", default_spin);
        g_barrier_spin_active.store(spin_on, std::memory_order_release);
        g_spin_counting.store(cfg.bench_recording ? cfg.BenchDiagnostics() : perf::Enabled(), std::memory_order_relaxed);
        if (active && cfg.SubhookEnabled(desc_, "sub_lpt_ecoqos", true)) {
            g_ecoqos_disabled.store(hw::SetEcoQosDisableRequest(hw::EcoQosOwner::Threadpool, true),
                                    std::memory_order_release);
        } else {
            (void)hw::SetEcoQosDisableRequest(hw::EcoQosOwner::Threadpool, false);
            g_ecoqos_disabled.store(false, std::memory_order_release);
        }
        const bool want_1ms = active && (cfg.preset != PresetMode::VanillaBypass) &&
                              cfg.SubhookEnabled(desc_, "sub_threadpool_timer_1ms", true);
        SetTimer1msActive(want_1ms);
    }

    uint64_t get_hit_count() const noexcept override { return g_manager_calls.load() + g_spin_hits.load(); }

    std::string get_hit_summary() const override {
        char spin_buf[224]{};
        std::snprintf(spin_buf, sizeof(spin_buf),
                      " barrier_spin=%s spin_hits=%llu spin_to=%llu spin_awake=%llu spin_abort=%llu max_spin=%u timer=%s",
                      g_barrier_spin_active.load(std::memory_order_relaxed) ? "on" : "off",
                      static_cast<unsigned long long>(g_spin_hits.load()),
                      static_cast<unsigned long long>(g_spin_timeouts.load()),
                      static_cast<unsigned long long>(g_spin_already_awake.load()),
                      static_cast<unsigned long long>(g_spin_aborts.load()),
                      g_spin_max_workers.load(std::memory_order_relaxed),
                      g_timer_1ms_active.load(std::memory_order_relaxed) ? "1ms" : "native");
        return sched::FormatManagerRequestStats(ReadObservedManagerRequests()) +
               (g_ecoqos_disabled.load(std::memory_order_relaxed)
                   ? " ecoqos=disabled wait=hybrid affinity=OS"
                   : " ecoqos=native wait=native affinity=OS") +
               spin_buf;
    }

    void shutdown() override {
        g_normal_cap.store(0, std::memory_order_relaxed);
        g_barrier_spin_active.store(false, std::memory_order_release);
        SetTimer1msActive(false);
        (void)hw::SetEcoQosDisableRequest(hw::EcoQosOwner::Threadpool, false);
        g_ecoqos_disabled.store(false, std::memory_order_release);
    }
};

} // namespace

sched::ManagerRequestStats ReadObservedManagerRequests() noexcept {
    sched::ManagerRequestStats out{};
    // These are pre-existing, observation-window counters. They never recorded
    // raw arguments. Reading them must not open a window or invent a request.
    const auto clamped=g_clamped.load(),calls=g_manager_calls.load();
    if(calls || clamped){
        out.coverage=sched::ManagerCoverage::ExistingCounters;
        out.manager_calls=calls;out.clamped=clamped;
        // The two old metrics have no joint commit and their windows are opt-in.
        // Report the observed totals, never certify lifetime or an atomic pair.
        out.complete=false;
    }
    return out;
}

bool ReadThreadpoolEcoQosDisabled() noexcept {
    return g_ecoqos_disabled.load(std::memory_order_acquire);
}

void ReadThreadpoolBarrierSpinStats(ThreadpoolBarrierSpinStats& out) noexcept {
    out.hooked             = g_barrier_spin_hooked.load(std::memory_order_acquire);
    out.active             = g_barrier_spin_active.load(std::memory_order_acquire);
    out.max_spin_workers   = g_spin_max_workers.load(std::memory_order_relaxed);
    out.spin_hits          = g_spin_hits.load();
    out.spin_timeouts      = g_spin_timeouts.load();
    out.spin_already_awake = g_spin_already_awake.load();
    out.spin_aborts        = g_spin_aborts.load();
}

bool RunBarrierSpinPolicySelfTest() noexcept {
    if (sched::ComputeBarrierSpinMaxWorkers(0, 0) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(1, 1) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(2, 2) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(4, 4) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(4, 8) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(6, 6) != 4u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(6, 12) != 4u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(8, 16) != 6u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(12, 20) != 10u) return false;
    uint64_t clk = 0;
    unsigned polls = 0;
    unsigned pauses = 0;
    // AlreadyAwake
    auto o1 = sched::BarrierSpinLoop([]{ return true; }, []{ return true; }, [&]{ return clk; }, 100, [&]{ ++pauses; });
    if (o1 != sched::BarrierSpinOutcome::AlreadyAwake || pauses != 0) return false;
    // HitDuringSpin
    polls = 0; pauses = 0; clk = 0;
    auto o2 = sched::BarrierSpinLoop([&]{ return ++polls >= 5u; }, []{ return true; }, [&]{ return clk; }, 100, [&]{ ++pauses; });
    if (o2 != sched::BarrierSpinOutcome::HitDuringSpin || pauses == 0) return false;
    // AbortedTickEnded
    polls = 0; clk = 0;
    auto o3 = sched::BarrierSpinLoop([]{ return false; }, [&]{ return ++polls < 2u; }, [&]{ return clk; }, 100, []{});
    if (o3 != sched::BarrierSpinOutcome::AbortedTickEnded) return false;
    // TimedOut
    clk = 0;
    auto o4 = sched::BarrierSpinLoop([]{ return false; }, []{ return true; }, [&]{ clk += 50; return clk; }, 100, []{});
    if (o4 != sched::BarrierSpinOutcome::TimedOut) return false;
    return true;
}

std::unique_ptr<IModule> CreateThreadpoolModule() {
    return std::make_unique<ThreadpoolModule>();
}

} // namespace turbo::modules
#else
namespace turbo::modules {
sched::ManagerRequestStats ReadObservedManagerRequests() noexcept {return {};}
bool ReadThreadpoolEcoQosDisabled() noexcept {return false;}
bool RunBarrierSpinPolicySelfTest() noexcept {
    if (sched::ComputeBarrierSpinMaxWorkers(0, 0) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(1, 1) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(2, 2) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(4, 4) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(4, 8) != 0u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(6, 6) != 4u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(6, 12) != 4u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(8, 16) != 6u) return false;
    if (sched::ComputeBarrierSpinMaxWorkers(12, 20) != 10u) return false;
    uint64_t clk = 0;
    unsigned polls = 0;
    unsigned pauses = 0;
    auto o1 = sched::BarrierSpinLoop([]{ return true; }, []{ return true; }, [&]{ return clk; }, 100, [&]{ ++pauses; });
    if (o1 != sched::BarrierSpinOutcome::AlreadyAwake || pauses != 0) return false;
    auto o2 = sched::BarrierSpinLoop([&]{ return ++polls >= 5u; }, []{ return true; }, [&]{ return clk; }, 100, [&]{ ++pauses; });
    if (o2 != sched::BarrierSpinOutcome::HitDuringSpin || pauses == 0) return false;
    polls = 0;
    auto o3 = sched::BarrierSpinLoop([]{ return false; }, [&]{ return ++polls < 2u; }, [&]{ return clk; }, 100, []{});
    if (o3 != sched::BarrierSpinOutcome::AbortedTickEnded) return false;
    clk = 0;
    auto o4 = sched::BarrierSpinLoop([]{ return false; }, []{ return true; }, [&]{ clk += 50; return clk; }, 100, []{});
    if (o4 != sched::BarrierSpinOutcome::TimedOut) return false;
    return true;
}
}
#endif // production module binding
