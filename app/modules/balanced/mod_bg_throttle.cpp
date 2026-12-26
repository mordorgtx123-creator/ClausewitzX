#include "idle_frame_policy.h"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "../modules_registry.h"
#include "../hook_manager.h"
#include "../../core/config.h"
#include "../../sig/hoi4_signatures.h"
#include "../../core/perf_counters.h"
#include <windows.h>
#include <cstdio>
#endif

namespace turbo::modules {

namespace {

constexpr bool OtherForegroundProcess(uint32_t foreground_pid, uint32_t own_pid) noexcept {
    return foreground_pid && own_pid && foreground_pid != own_pid;
}
static_assert(!OtherForegroundProcess(0,1) && !OtherForegroundProcess(1,0) &&
              !OtherForegroundProcess(1,1) && OtherForegroundProcess(2,1));

template<class CheckForeground>
bool EligibleBackground(bool fast,bool overlay,bool has_manager,uint64_t now,uint64_t input,uint32_t grace,
                        CheckForeground&& is_background) noexcept {
    return has_manager && render_policy::Idle(fast,overlay,now,input,grace) && is_background();
}

// Single-writer worker rows, no emulated TLS/heap or blocking wait. Unknown or
// saturated owners always run the full UI update. No application pointers are read.
constexpr auto kRelaxed=std::memory_order_relaxed;
struct alignas(64) UiWorker {
    std::atomic<uint32_t> tid{0};
    std::atomic<uintptr_t> manager{0};
    std::atomic<uint64_t> input{0},generation{0},last_update{0},game_hour{0};
    void wake() noexcept {
        if (manager.load(kRelaxed)) manager.store(0,kRelaxed);
    }
    bool decide(bool eligible,uintptr_t mgr,uint64_t last_input,uint64_t gen,
                uint64_t now,uint32_t cap) noexcept {
        if (!eligible || !mgr || !last_input || !gen || !cap || !now || last_input>now) {
            wake(); return false;
        }
        const bool same=manager.load(kRelaxed)==mgr && input.load(kRelaxed)==last_input &&
                        generation.load(kRelaxed)==gen;
        if (same && render_policy::Within(now,last_update.load(kRelaxed),cap)) return true;
        // First real background update after any foreground, F8, input, owner,
        // configuration or non-monotonic-clock transition cannot be skipped.
        manager.store(mgr,kRelaxed); input.store(last_input,kRelaxed);
        generation.store(gen,kRelaxed); last_update.store(now,kRelaxed);
        return false;
    }
    // Interactive foreground frame-decoupling for heavy ScriptedGUI mods (TNO/MD/BlackICE):
    // skips redundant 60 Hz re-evaluation ONLY on identical (mgr, game_hour, input, gen)
    // after a brief input grace window and within cap_ms. Wakes INSTANTLY on any click,
    // mouse move, keypress, hour tick, screen/manager change, or stale-cap expiry.
    bool decide_frame_decouple(bool eligible,uintptr_t mgr,uint64_t hour,uint64_t last_input,
                               uint64_t gen,uint64_t now,uint32_t cap_ms,
                               uint32_t fg_input_grace_ms) noexcept {
        if (!eligible || !mgr || !last_input || !gen || !cap_ms || !now || last_input>now) {
            wake(); return false;
        }
        if ((now - last_input) < fg_input_grace_ms) {
            manager.store(mgr,kRelaxed); input.store(last_input,kRelaxed);
            generation.store(gen,kRelaxed); game_hour.store(hour,kRelaxed);
            last_update.store(now,kRelaxed);
            return false;
        }
        const bool same=manager.load(kRelaxed)==mgr && game_hour.load(kRelaxed)==hour &&
                        input.load(kRelaxed)==last_input && generation.load(kRelaxed)==gen;
        if (same && render_policy::Within(now,last_update.load(kRelaxed),cap_ms)) return true;
        manager.store(mgr,kRelaxed); input.store(last_input,kRelaxed);
        generation.store(gen,kRelaxed); game_hour.store(hour,kRelaxed);
        last_update.store(now,kRelaxed);
        return false;
    }
};
static_assert(std::atomic<uint32_t>::is_always_lock_free && std::atomic<uint64_t>::is_always_lock_free &&
              std::atomic<uintptr_t>::is_always_lock_free);
template<std::size_t N> struct UiWorkers {
    static_assert(N && (N&(N-1))==0);
    std::array<UiWorker,N> slots{};
    UiWorker* find(uint32_t tid,bool admit) noexcept {
        if (!tid) return nullptr;
        std::size_t i=(tid^(tid>>2u)^(tid>>11u))&(N-1);
        for(std::size_t n=0;n<N;++n,i=(i+1)&(N-1)){
            auto& row=slots[i]; auto seen=row.tid.load(kRelaxed);
            if(seen==tid) return &row;
            if(!seen){
                if(!admit) return nullptr;
                if(row.tid.compare_exchange_strong(seen,tid,kRelaxed)||seen==tid) return &row;
            }
        }
        return nullptr;
    }
};
static_assert(sizeof(UiWorkers<16>) <= 1024);

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
using FnScriptedWinMgrUpd = void(__fastcall*)(void* mgr);
FnScriptedWinMgrUpd g_orig_sgui_upd = nullptr;
std::atomic<bool>     g_bg_active{false};
std::atomic<uint32_t> g_stale_cap_ms{250};
std::atomic<uint32_t> g_dynamic_stale_cap_ms{0}; // 0 = use config g_stale_cap_ms
std::atomic<uint32_t> g_idle_grace_ms{350};
std::atomic<uint64_t> g_generation{1};
constexpr uint32_t    kFgInputGraceMs = 64u;
constinit UiWorkers<16> g_workers{};
std::atomic<uint64_t> g_sgui_total_calls{0}, g_sgui_total_skips{0};
perf::Counter g_sgui_calls, g_sgui_checked_runs, g_sgui_skips;
struct SampledUi { uint64_t runs,skips; uint64_t checks() const noexcept { return runs+skips; } };
SampledUi SampledChecks() noexcept { return {g_sgui_checked_runs.load(),g_sgui_skips.load()}; }

uint32_t EffectiveStaleCapMs() noexcept {
    const uint32_t dyn = g_dynamic_stale_cap_ms.load(kRelaxed);
    return dyn ? dyn : g_stale_cap_ms.load(kRelaxed);
}

bool GameIsInBackground() noexcept {
    const HWND foreground = GetForegroundWindow();
    DWORD pid = 0;
    if (!foreground || !GetWindowThreadProcessId(foreground, &pid)) return false;
    return OtherForegroundProcess(pid, GetCurrentProcessId());
}

void __fastcall DetourScriptedWinMgrUpd(void* mgr) {
    if (!g_bg_active.load(std::memory_order_relaxed)) {
        g_orig_sgui_upd(mgr);
        return;
    }
    g_sgui_calls.add();
    g_sgui_total_calls.fetch_add(1u, kRelaxed);
    const auto now=GetTickCount64();
    const auto input=GetLastUserInputMs();
    const uint32_t cap_ms=EffectiveStaleCapMs();
    const auto gen=g_generation.load(std::memory_order_acquire);
    const bool in_bg=GameIsInBackground();
    if (in_bg) {
        const bool eligible=render_policy::Idle(IsSpeed5Active(),IsOverlayVisibleSignal(),now,input,
                                                g_idle_grace_ms.load(kRelaxed)) && mgr!=nullptr;
        auto* w=g_workers.find(static_cast<uint32_t>(GetCurrentThreadId()),eligible);
        if (!eligible) {
            if (w) w->wake();
            g_sgui_checked_runs.add();
            g_orig_sgui_upd(mgr);
            return;
        }
        if (w && w->decide(true,reinterpret_cast<uintptr_t>(mgr),input,gen,now,cap_ms)) {
            g_sgui_skips.add();
            g_sgui_total_skips.fetch_add(1u, kRelaxed);
            return;
        }
        g_sgui_checked_runs.add();
        g_orig_sgui_upd(mgr);
        return;
    }
    // Interactive foreground frame-decoupling (safe for TNO/MD/BlackICE mega-mods):
    // wakes instantaneously on any user input, hour tick, screen change, or F8 overlay.
    const bool fg_eligible=mgr!=nullptr && !IsOverlayVisibleSignal() && !IsInMainMenu() && input!=0;
    auto* w=g_workers.find(static_cast<uint32_t>(GetCurrentThreadId()),fg_eligible);
    if (!fg_eligible) {
        if (w) w->wake();
        g_sgui_checked_runs.add();
        g_orig_sgui_upd(mgr);
        return;
    }
    const uint64_t hour=GetHourlyTickCount();
    if (w && w->decide_frame_decouple(true,reinterpret_cast<uintptr_t>(mgr),hour,input,gen,now,
                                      cap_ms,kFgInputGraceMs)) {
        g_sgui_skips.add();
        g_sgui_total_skips.fetch_add(1u, kRelaxed);
        return;
    }
    g_sgui_checked_runs.add();
    g_orig_sgui_upd(mgr);
}

class BgThrottleModule final : public ModuleBase {
public:
    BgThrottleModule() : ModuleBase({
        "balanced_bg_checks_throttle",
        ModuleCategory::Simulation,
        PresetMask::Balanced | PresetMask::Turbo,
        false, // solo only
        true,  // existing ScriptedWindowManager observer; no weather simulation skips
        false,
        i18n::TextKey::ModBgThrottleName,
        i18n::TextKey::ModBgThrottleDesc,
        i18n::TextKey::ModBgThrottleGain,
        i18n::TextKey::ModBgThrottleTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.rva_scripted_win_mgr_upd != 0;
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || ctx.sigs->rva_scripted_win_mgr_upd == 0 || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "ScriptedGUI signature missing");
            return false;
        }
        EnsureUserInputTimestampInitialized();
        if (ctx.sigs->rva_scripted_win_mgr_upd) {
            void* tgt = reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_scripted_win_mgr_upd);
            if (!hooks::CreateAndQueueHook(tgt, reinterpret_cast<void*>(&DetourScriptedWinMgrUpd),
                                           reinterpret_cast<void**>(&g_orig_sgui_upd))) {
                set_status(ModuleStatus::InitFailed, "ScriptedWindowManager hook failed");
                return false;
            }
            if (!hooks::ApplyQueuedHooks()) {
                set_status(ModuleStatus::InitFailed, "ScriptedWindowManager hook activation failed");
                return false;
            }
        }
        if (ctx.cfg) apply_runtime_config(*ctx.cfg, ctx.hw);
        else g_bg_active.store(true, std::memory_order_release);
        set_status(ModuleStatus::Active, "ScriptedGUI frame-decoupling (wake on input/hour/screen; weather unchanged)");
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        const bool on = cfg.ShouldModuleBeEnabled(desc_);
        g_stale_cap_ms.store(cfg.scripted_gui_stale_ms, std::memory_order_relaxed);
        g_idle_grace_ms.store(cfg.speed5_idle_timeout_ms, std::memory_order_relaxed);
        g_generation.fetch_add(1, std::memory_order_release); // only on explicit config changes
        g_bg_active.store(on, std::memory_order_release);
    }

    uint64_t get_hit_count() const noexcept override { return g_sgui_calls.load(); }

    ModuleRates get_rate_counts() const noexcept override {
        const auto n=SampledChecks(); return {0,0,n.skips,n.checks()};
    }

    std::vector<HookSample> get_hook_samples() const override {
        if (!g_orig_sgui_upd) return {};
        const auto n=SampledChecks();
        return {{"ScriptedGUI",g_sgui_calls.load(),{0,0,n.skips,n.checks()}}};
    }

    std::string get_hit_summary() const override {
        const auto n=SampledChecks();
        char buf[192]{};
        std::snprintf(buf, sizeof(buf), "gui_calls=%llu checks=%llu skips=%llu stale_ms=%u weather=unchanged",
            static_cast<unsigned long long>(g_sgui_total_calls.load(kRelaxed)),
            static_cast<unsigned long long>(n.checks()),
            static_cast<unsigned long long>(g_sgui_total_skips.load(kRelaxed)),
            EffectiveStaleCapMs());
        return buf;
    }

    void shutdown() override {
        g_bg_active.store(false, std::memory_order_release);
    }
};

#endif
} // namespace

bool RunSoloBackgroundCadenceSelfTest() noexcept {
    UiWorkers<2> pool{};
    if (pool.find(0,true) || pool.find(1,false)) return false;
    auto* w=pool.find(1,true); auto* other=pool.find(2,true);
    if (!w || !other || w==other || pool.find(3,true) || pool.find(2,false)!=other) return false;
    constexpr uint32_t cap=200;
    unsigned queries=0;
    auto background=[&queries]() noexcept { ++queries; return true; };
    if (EligibleBackground(true,true,true,1000,400,350,background) ||
        EligibleBackground(true,false,false,1000,400,350,background) ||
        EligibleBackground(true,false,true,1000,900,350,background) || queries) return false;
    if (EligibleBackground(true,false,true,1000,400,350,[]() noexcept { return false; }) ||
        !EligibleBackground(true,false,true,1000,400,350,background) || queries!=1) return false;
    if (OtherForegroundProcess(0,7) || OtherForegroundProcess(7,7) || !OtherForegroundProcess(8,7)) return false;
    if (w->decide(true,9,400,1,1000,cap) || !w->decide(true,9,400,1,1010,cap) ||
        w->decide(true,9,400,1,1200,cap) || other->decide(true,9,400,1,1201,cap)) return false;
    if (w->decide(false,9,400,1,1202,cap) || w->decide(true,9,400,1,1203,cap)) return false;
    if (w->decide(true,9,600,1,1204,cap) || !w->decide(true,9,600,1,1205,cap)) return false;
    if (w->decide(true,10,600,1,1206,cap) || w->decide(true,10,600,2,1207,cap) ||
        w->decide(true,10,600,2,1199,cap) || w->decide(true,10,1200,2,1199,cap) ||
        w->decide(true,0,600,2,1210,cap) || w->decide(true,10,600,2,1211,0)) return false;
    return !w->decide(true,10,600,2,1212,cap) && w->decide(true,10,600,2,1213,cap);
}

bool RunScriptedGuiFrameDecouplingSelfTest() noexcept {
    UiWorkers<2> pool{};
    auto* w = pool.find(1, true);
    if (!w) return false;
    constexpr uint32_t cap = 250u, grace = 64u;
    // Within input grace window -> never skip, always update immediately
    if (w->decide_frame_decouple(true, 100, 10, 1000, 1, 1020, cap, grace)) return false;
    if (w->decide_frame_decouple(true, 100, 10, 1000, 1, 1063, cap, grace)) return false;
    // Past grace window: identical (mgr, hour, input) already refreshed at 1063 -> skips immediately!
    if (!w->decide_frame_decouple(true, 100, 10, 1000, 1, 1064, cap, grace)) return false;
    if (!w->decide_frame_decouple(true, 100, 10, 1000, 1, 1080, cap, grace)) return false;
    if (!w->decide_frame_decouple(true, 100, 10, 1000, 1, 1300, cap, grace)) return false;
    // Stale cap reached (1313 - 1063 == 250) -> periodic refresh
    if (w->decide_frame_decouple(true, 100, 10, 1000, 1, 1313, cap, grace)) return false;
    // Identical state after refresh -> skips again
    if (!w->decide_frame_decouple(true, 100, 10, 1000, 1, 1330, cap, grace)) return false;
    // Game hour advances -> INSTANT wake
    if (w->decide_frame_decouple(true, 100, 11, 1000, 1, 1340, cap, grace)) return false;
    if (!w->decide_frame_decouple(true, 100, 11, 1000, 1, 1350, cap, grace)) return false;
    // User click/move/key -> INSTANT wake at 1360 (inside grace), then skips at 1430 (already refreshed for 1355)
    if (w->decide_frame_decouple(true, 100, 11, 1355, 1, 1360, cap, grace)) return false;
    if (!w->decide_frame_decouple(true, 100, 11, 1355, 1, 1430, cap, grace)) return false;
    if (!w->decide_frame_decouple(true, 100, 11, 1355, 1, 1445, cap, grace)) return false;
    // Screen/manager pointer change -> INSTANT wake
    if (w->decide_frame_decouple(true, 200, 11, 1355, 1, 1450, cap, grace)) return false;
    if (!w->decide_frame_decouple(true, 200, 11, 1355, 1, 1460, cap, grace)) return false;
    // Overlay / ineligible / null mgr / non-monotonic clock -> fail open (wake)
    if (w->decide_frame_decouple(false, 200, 11, 1355, 1, 1470, cap, grace)) return false;
    if (w->decide_frame_decouple(true, 200, 11, 1355, 1, 1475, cap, grace)) return false;
    if (w->decide_frame_decouple(true, 0, 11, 1355, 1, 1480, cap, grace)) return false;
    if (w->decide_frame_decouple(true, 200, 11, 1600, 1, 1500, cap, grace)) return false;
    return true;
}

#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
void SetDynamicScriptedGuiStaleMs(uint32_t) noexcept {}
void ReadScriptedGuiCounters(uint64_t& calls, uint64_t& skips) noexcept { calls = 0; skips = 0; }
uint64_t RunSoloBackgroundCadenceWorkload(uint32_t n) noexcept {
    UiWorkers<4> pool{}; uint64_t updates=0,skips=0;
    for(uint32_t i=0;i<n;++i){
        auto* w=pool.find((i&3u)+1u,true);
        const uint64_t now=1000ull+i, stamp=1u+i/181u;
        const bool eligible=i%181u>=5u;
        if(w->decide(eligible,1u+((i/800u)&1u),stamp,1,now,40)) ++skips;
        else ++updates;
    }
    return (updates<<32u)|skips;
}
#else
void SetDynamicScriptedGuiStaleMs(uint32_t stale_ms) noexcept {
    if (stale_ms == 0u) {
        g_dynamic_stale_cap_ms.store(0u, kRelaxed);
        return;
    }
    const uint32_t clamped = stale_ms < 50u ? 50u : (stale_ms > 500u ? 500u : stale_ms);
    g_dynamic_stale_cap_ms.store(clamped, kRelaxed);
}

void ReadScriptedGuiCounters(uint64_t& calls, uint64_t& skips) noexcept {
    calls = g_sgui_total_calls.load(kRelaxed);
    skips = g_sgui_total_skips.load(kRelaxed);
}

std::unique_ptr<IModule> CreateBgThrottleModule() {
    return std::make_unique<BgThrottleModule>();
}

#endif
} // namespace turbo::modules
