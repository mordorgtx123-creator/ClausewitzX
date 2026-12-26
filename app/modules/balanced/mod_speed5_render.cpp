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

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
using FnIdlerRender      = void(__fastcall*)(void* idler);
using FnGMapUpdate       = void(__fastcall*)(void* gmap, void* camera, float dt, void* idler, uint8_t flag);
using FnEntityAnimUpdate = void(__fastcall*)(void* gmap, float dt);

FnIdlerRender      g_orig_ingame_render   = nullptr;
FnIdlerRender      g_orig_frontend_render = nullptr;
FnGMapUpdate       g_orig_gmap_update     = nullptr;
FnEntityAnimUpdate g_orig_anim_update     = nullptr;

std::atomic<bool>     g_render_mod_active{false};
std::atomic<uint32_t> g_idle_timeout_ms{350};
std::atomic<uint32_t> g_idle_interval_ms{125};
std::atomic<uint64_t> g_last_fe_render_ms{0};
#endif

// Stored state belongs to one OS worker. The table is preallocated; MinGW's
// emulated C++ TLS may allocate/lock on first use, including on a map update.
// Once full, other workers always draw. These tags are compared, never read.
constexpr auto kRelaxed = std::memory_order_relaxed;
struct InputStamp {
    uint64_t window_ms{};
    uint32_t session_ms{};
    constexpr bool valid() const noexcept { return window_ms != 0 && session_ms != 0; }
};

struct alignas(64) RenderWorker {
    std::atomic<uint32_t> owner{0};
    std::atomic<uint64_t> generation{0}, last_draw{0};
    std::atomic<uintptr_t> view{0}, map{0}, camera{0};
    std::atomic<float> map_debt{0.0f}, anim_debt{0.0f};
    std::atomic<bool> planned{false};
    std::atomic<uint64_t> window_input{0}, dropped{0}, drawn{0};
    std::atomic<uint32_t> session_input{0};
    // Access only from the registered owner. Not part of the cross-thread HUD snapshot.
    bool drawing{}, interrupted{};

    void disarm() noexcept {
        planned.store(false,kRelaxed);
        window_input.store(0,kRelaxed); session_input.store(0,kRelaxed);
    }
    bool same_input(InputStamp s) const noexcept {
        return s.valid() && window_input.load(kRelaxed)==s.window_ms &&
               session_input.load(kRelaxed)==s.session_ms;
    }
    bool accept_input(InputStamp s) noexcept {
        if (same_input(s)) return true;
        disarm(); // observed input, F8, failed sample or another change; only a real draw rearms
        return false;
    }
    void note_final_draw() noexcept { drawn.store(drawn.load(kRelaxed)+1,kRelaxed); }
    void note_final_drop() noexcept {
        // Only this worker writes its slot. Actual lifetime drops are independent
        // of optional [HITS]/CSV/F8 sampling and are never reset by reconfiguration.
        dropped.store(dropped.load(kRelaxed)+1,kRelaxed);
    }

    void reset() noexcept {
        if (drawing) interrupted=true;
        last_draw.store(0, kRelaxed);
        view.store(0, kRelaxed); map.store(0, kRelaxed); camera.store(0, kRelaxed);
        map_debt.store(0, kRelaxed); anim_debt.store(0, kRelaxed);
        disarm();
    }
    void sync(uint64_t gen) noexcept {
        if (generation.load(kRelaxed) != gen) { reset(); generation.store(gen, kRelaxed); }
    }
    bool observe_map(uintptr_t m, uintptr_t c) noexcept {
        if (m && c && map.load(kRelaxed) == m && camera.load(kRelaxed) == c) return true;
        map.store(m, kRelaxed); camera.store(c, kRelaxed);
        map_debt.store(0, kRelaxed); anim_debt.store(0, kRelaxed); planned.store(false, kRelaxed);
        return false;
    }
    void drew(uintptr_t v, uint64_t now, InputStamp s) noexcept {
        if (!v || view.load(kRelaxed) != v) { reset(); view.store(v, kRelaxed); }
        last_draw.store(now, kRelaxed);
        window_input.store(s.window_ms,kRelaxed); session_input.store(s.session_ms,kRelaxed);
    }
    bool within_view(uintptr_t v, uint64_t now, uint32_t interval) const noexcept {
        return v && v == view.load(kRelaxed) && render_policy::Within(now,last_draw.load(kRelaxed),interval);
    }
    bool may_skip(uintptr_t v, InputStamp s, uint64_t now, uint32_t interval) const noexcept {
        return !drawing && within_view(v,now,interval) && same_input(s);
    }
    template<class Draw>
    void forward_draw(uintptr_t v,uint64_t now,InputStamp stamp,Draw&& original) {
        note_final_draw(); // one decision per forwarded call, including nested calls
        if (drawing) { interrupted=true; original(); return; }
        drawing=true; interrupted=false;
        struct ClearOnExit { bool& flag; ~ClearOnExit() { flag=false; } } guard{drawing};
        disarm(); // an unfinished or failed draw is not a recent completed frame
        original();
        if (!interrupted) drew(v,now,stamp);
    }

    static void defer(std::atomic<float>& cell, float dt) noexcept {
        auto debt = cell.load(kRelaxed);
        render_policy::FrameState::defer(debt, dt); cell.store(debt, kRelaxed);
    }
    static float take(std::atomic<float>& cell, float dt) noexcept {
        auto debt = cell.load(kRelaxed);
        const float total = render_policy::FrameState::take(debt, dt);
        cell.store(debt, kRelaxed); return total;
    }
};
static_assert(std::atomic<float>::is_always_lock_free && std::atomic<bool>::is_always_lock_free &&
              std::atomic<uintptr_t>::is_always_lock_free && std::atomic<uint32_t>::is_always_lock_free &&
              std::atomic<uint64_t>::is_always_lock_free);

template<std::size_t N> struct RenderWorkers {
    static_assert(N && (N & (N-1)) == 0);
    std::array<RenderWorker,N> slots{};
    void final_counts(uint64_t& draws,uint64_t& drops) const noexcept {
        draws=drops=0;
        for (const auto& worker : slots) {
            draws+=worker.drawn.load(kRelaxed);
            drops+=worker.dropped.load(kRelaxed);
        }
    }
    uint64_t total_drops() const noexcept {
        uint64_t sum=0;
        for (const auto& worker : slots) sum+=worker.dropped.load(kRelaxed);
        return sum;
    }
    RenderWorker* find(uint32_t tid, bool admit = true) noexcept {
        if (!tid) return nullptr;
        std::size_t i = ((tid >> 2u) ^ (tid >> 11u) ^ tid) & (N-1);
        for (std::size_t n=0; n<N; ++n, i=(i+1)&(N-1)) {
            auto& row = slots[i];
            auto owner = row.owner.load(kRelaxed);
            if (owner == tid) return &row;
            if (owner == 0) {
                if (!admit) return nullptr;
                // One claim per worker; no RMW on an established worker's path.
                if (row.owner.compare_exchange_strong(owner,tid,kRelaxed) || owner == tid)
                    return &row;
            }
        }
        return nullptr;
    }
};
// No observed final decisions is unknown render coverage, not an observed 0% skip rate.
constexpr bool HasFinalCoverage(uint64_t draws,uint64_t drops,bool lost) noexcept {
    return !lost && (draws!=0 || drops!=0) && draws<=UINT64_MAX-drops;
}
static_assert(!HasFinalCoverage(0,0,false) && HasFinalCoverage(1,0,false) &&
              HasFinalCoverage(0,1,false) && !HasFinalCoverage(1,3,true) &&
              !HasFinalCoverage(UINT64_MAX,1,false));
constexpr bool SessionIdle(uint32_t now, uint32_t last, uint32_t grace) noexcept {
    const uint32_t elapsed = now - last; // LASTINPUTINFO.dwTime is a 32-bit uptime tick
    return last != 0 && grace != 0 && elapsed < 0x80000000u && elapsed >= grace;
}
static_assert(!SessionIdle(1000,999,350) && !SessionIdle(1000,1001,350) &&
              !SessionIdle(1000,0,350) && SessionIdle(1000,650,350) &&
              SessionIdle(20,0xfffffff0u,32));

template<class ReadSession>
InputStamp ObserveIdle(bool fast,bool overlay,uint64_t now,uint64_t window,uint32_t grace,
                       ReadSession&& read_session) noexcept {
    if (!render_policy::Idle(fast,overlay,now,window,grace)) return {};
    const uint32_t session=read_session();
    return SessionIdle(static_cast<uint32_t>(now),session,grace) ? InputStamp{window,session} : InputStamp{};
}
static_assert(sizeof(RenderWorkers<16>) <= 2048);
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
constinit RenderWorkers<16> g_workers{};
std::atomic<RenderWorker*> g_last_skipped_worker{nullptr}; // HUD snapshot only
std::atomic<uint64_t> g_generation{1}; // changes only during reconfiguration
perf::Counter g_front_calls, g_map_calls, g_anim_calls;
struct Final3d { uint64_t draws{}, drops{}; uint64_t total() const noexcept { return draws+drops; } };
Final3d FinalDecisions() noexcept {Final3d out;g_workers.final_counts(out.draws,out.drops);return out;}
void PublishSkipped(RenderWorker* w) noexcept {
    // HUD advisory only. Repeated same-owner frames need not dirty the shared cache line.
    if(g_last_skipped_worker.load(kRelaxed)!=w) g_last_skipped_worker.store(w,kRelaxed);
}
std::atomic<bool> g_missing_final_owner{false};

RenderWorker* Frame(bool admit = true) noexcept {
    auto* f = g_workers.find(static_cast<uint32_t>(GetCurrentThreadId()), admit);
    if (f) f->sync(g_generation.load(std::memory_order_acquire));
    return f;
}

InputStamp IdleInputAt(uint64_t now) noexcept {
    return ObserveIdle(IsSpeed5Active(),IsOverlayVisibleSignal(),now,GetLastUserInputMs(),
                       g_idle_timeout_ms.load(kRelaxed),[]() noexcept -> uint32_t {
        // Timestamp only, no input contents. Unknown/F8/recent input is never eligible.
        LASTINPUTINFO input{sizeof(LASTINPUTINFO),0};
        return GetLastInputInfo(&input) ? input.dwTime : 0u;
    });
}
void __fastcall DetourFrontEndRender(void* idler) {
    g_last_fe_render_ms.store(GetTickCount64(), kRelaxed);
    if (g_render_mod_active.load(kRelaxed)) {
        g_front_calls.add();
        g_last_skipped_worker.store(nullptr,kRelaxed);
        if (auto* f = Frame(false)) f->reset();
    }
    g_orig_frontend_render(idler);
}

void __fastcall DetourGraphicalMapUpdate(void* gmap, void* camera, float dt, void* idler, uint8_t flag) {
    // Never defer an update in anticipation of a later draw: input/F8 can
    // change before that draw, and the original update cannot then be replayed.
    if (g_render_mod_active.load(kRelaxed)) g_map_calls.add();
    g_orig_gmap_update(gmap, camera, dt, idler, flag);
}

void __fastcall DetourEntityAnimUpdate(void* gmap, float dt) {
    if (g_render_mod_active.load(kRelaxed)) g_anim_calls.add();
    g_orig_anim_update(gmap, dt); // keep original dt and ordering, including when input wakes the view
}

void __fastcall DetourInGameRender(void* idler) {
    if (!g_render_mod_active.load(kRelaxed)) {
        g_orig_ingame_render(idler);
        return;
    }
    auto* f = Frame();
    const auto now = GetTickCount64();
    const auto stamp = f ? IdleInputAt(now) : InputStamp{};
    const auto view = reinterpret_cast<uintptr_t>(idler);
    // One final decision, one OS idle sample; never sleep, defer an update,
    // or inherit a stale skip plan from an earlier map/animation callback.
    const bool skip = f && f->may_skip(view,stamp,now,g_idle_interval_ms.load(kRelaxed));
    if (skip) {
        f->note_final_drop();                 // always-on, owner-local
        PublishSkipped(f);
        return;
    }
    PublishSkipped(nullptr);
    if (f) {
        f->forward_draw(view,now,stamp,[idler]{g_orig_ingame_render(idler);});
    } else {
        if (!g_missing_final_owner.load(kRelaxed)) g_missing_final_owner.store(true,kRelaxed);
        g_orig_ingame_render(idler);
    }
}

// Preserve the application's own VSync setting; never modify its present-state byte.

class Speed5RenderModule final : public ModuleBase {
public:
    Speed5RenderModule() : ModuleBase({
        "balanced_speed5_render_decouple",
        ModuleCategory::Render,
        PresetMask::None, // A/B opt-in only: cadence is not proof of selected game speed 5
        false, // solo only (skips visual frames)
        true,  // verified anchors from donor hoi4_frame_gov.cpp + live 1.20.2.0.25c1
        false,
        i18n::TextKey::ModSpeed5RenderName,
        i18n::TextKey::ModSpeed5RenderDesc,
        i18n::TextKey::ModSpeed5RenderGain,
        i18n::TextKey::ModSpeed5RenderTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.rva_ingame_idler_rndr != 0;
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || ctx.sigs->rva_ingame_idler_rndr == 0 || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "Missing in-game render cadence source");
            return false;
        }
        EnsureUserInputTimestampInitialized();
        bool any = false;
        if (ctx.sigs->rva_ingame_idler_rndr) {
            any = hooks::CreateAndQueueHook(
                reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_ingame_idler_rndr),
                reinterpret_cast<void*>(&DetourInGameRender),
                reinterpret_cast<void**>(&g_orig_ingame_render)) || any;
        }
        if (!any) {
            set_status(ModuleStatus::InitFailed, "No in-game render cadence; optional work disabled");
            return false;
        }
        if (ctx.sigs->rva_gmap_update) {
            any = hooks::CreateAndQueueHook(
                reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_gmap_update),
                reinterpret_cast<void*>(&DetourGraphicalMapUpdate),
                reinterpret_cast<void**>(&g_orig_gmap_update)) || any;
        }
        if (ctx.sigs->rva_entity_anim_update) {
            any = hooks::CreateAndQueueHook(
                reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_entity_anim_update),
                reinterpret_cast<void*>(&DetourEntityAnimUpdate),
                reinterpret_cast<void**>(&g_orig_anim_update)) || any;
        }
        if (!any) {
            set_status(ModuleStatus::InitFailed, "Failed to hook render targets");
            return false;
        }
        if (!hooks::ApplyQueuedHooks()) {
            g_render_mod_active.store(false, std::memory_order_release);
            set_status(ModuleStatus::InitFailed, "Render activation failed");
            return false;
        }
        g_render_mod_active.store(true, std::memory_order_release);
        set_status(ModuleStatus::Active, "Opt-in idle 3D cadence; speed inferred from ticks; VSync unchanged");
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        g_idle_timeout_ms.store(cfg.speed5_idle_timeout_ms, std::memory_order_relaxed);
        g_idle_interval_ms.store(cfg.speed5_idle_3d_interval_ms, std::memory_order_relaxed);
        g_generation.fetch_add(1, std::memory_order_release); // cold configuration boundary
        g_last_skipped_worker.store(nullptr,kRelaxed);
        g_render_mod_active.store(cfg.ShouldModuleBeEnabled(desc_), std::memory_order_release);
    }

    uint64_t get_hit_count() const noexcept override {
        return g_front_calls.load()+g_map_calls.load()+g_anim_calls.load()+
               FinalDecisions().total();
    }

    ModuleRates get_rate_counts() const noexcept override {
        const auto n=FinalDecisions(); return {0,0,n.drops,n.total()};
    }

    std::vector<HookSample> get_hook_samples() const override {
        std::vector<HookSample> sample;
        sample.reserve(4);
        if (g_orig_ingame_render) {
            const auto n=FinalDecisions(); sample.push_back({"InGameRender [final lifetime]",n.total(),{0,0,n.drops,n.total()}});
        }
        if (g_orig_frontend_render) sample.push_back({"FrontEndRender", g_front_calls.load(), {}});
        if (g_orig_gmap_update) sample.push_back({"GraphicalMapUpdate", g_map_calls.load(),{}});
        if (g_orig_anim_update) sample.push_back({"EntityAnimUpdate", g_anim_calls.load(),{}});
        return sample;
    }

    std::string get_hit_summary() const override {
        char buf[256]{};
        const auto n=FinalDecisions();
        std::snprintf(buf, sizeof(buf),
            "final3d_scope=module_lifetime draws=%llu drops=%llu final_coverage=%s map_and_anim=original vsync=unchanged",
            static_cast<unsigned long long>(n.draws),static_cast<unsigned long long>(n.drops),
            HasFinalCoverage(n.draws,n.drops,g_missing_final_owner.load(kRelaxed)) ? "complete" :
            (n.draws || n.drops || g_missing_final_owner.load(kRelaxed)) ? "incomplete" : "unobserved");
        return buf;
    }

    void shutdown() override {
        g_render_mod_active.store(false, std::memory_order_release);
        g_last_skipped_worker.store(nullptr,kRelaxed);
        g_generation.fetch_add(1, std::memory_order_release); // cold shutdown
    }
};

#endif
} // namespace

// CPU-only regression of the same state and admission used by live render decisions.
bool RunSoloRenderCadenceSelfTest() noexcept {
    unsigned queries=0;
    auto read=[&queries]() noexcept -> uint32_t { ++queries; return 100; };
    if (ObserveIdle(true,true,1000,400,350,read).valid() ||
        ObserveIdle(false,false,1000,400,350,read).valid() ||
        ObserveIdle(true,false,1000,900,350,read).valid() || queries) return false;
    const auto armed=ObserveIdle(true,false,1000,400,350,read);
    if (!armed.valid() || armed.window_ms!=400 || armed.session_ms!=100 || queries!=1 ||
        ObserveIdle(true,false,1000,400,350,[]() noexcept { return 0u; }).valid()) return false;
    RenderWorkers<2> workers{};
    if (workers.find(0) || workers.find(1,false)) return false;
    auto* a=workers.find(1); auto* b=workers.find(2);
    if (!a || !b || a==b || workers.find(3) || workers.find(1,false)!=a) return false;
    constexpr InputStamp old{400,401}, app_change{700,401}, os_change{400,701};
    // A render is not eligible until it returns. A nested call, a reset or an
    // exception leaves the slot disarmed, instead of skipping unfinished work.
    RenderWorker reentrant; unsigned forwards=0; bool accepted_inside=false;
    reentrant.drew(7,900,old);
    reentrant.forward_draw(8,1000,old,[&]{
        ++forwards;
        accepted_inside=reentrant.may_skip(7,old,1000,125) || reentrant.may_skip(8,old,1000,125);
        reentrant.forward_draw(7,1001,old,[&]{++forwards;});
    });
    if (accepted_inside || forwards!=2 || reentrant.drawn.load(kRelaxed)!=2 ||
        reentrant.may_skip(8,old,1002,125) || reentrant.may_skip(7,old,1002,125)) return false;
    reentrant.forward_draw(8,1003,old,[]{});
    if (!reentrant.may_skip(8,old,1004,125)) return false;
    reentrant.forward_draw(8,1005,old,[&]{reentrant.reset();});
    if (reentrant.may_skip(8,old,1006,125)) return false;
    try { reentrant.forward_draw(8,1007,old,[]{throw 1;}); return false; }
    catch (int) {}
    if (reentrant.drawing || reentrant.may_skip(8,old,1008,125)) return false;
    a->sync(1); b->sync(1); a->drew(11,1000,old);
    if (!a->may_skip(11,old,1005,125) || b->may_skip(11,old,1005,125) ||
        a->may_skip(12,old,1005,125) || a->may_skip(0,old,1005,125) ||
        a->may_skip(11,{},1005,125) || a->may_skip(11,old,1125,125)) return false;
    if (a->observe_map(7,8) || !a->observe_map(7,8)) return false;
    RenderWorker::defer(a->map_debt,0.0625f); a->planned.store(true,kRelaxed);
    if (a->observe_map(7,9) || a->planned.load(kRelaxed) ||
        RenderWorker::take(a->map_debt,0.03125f)!=0.03125f || workers.total_drops()!=0) return false;
    // A changed input is a barrier even if its idle grace has already elapsed.
    if (a->may_skip(11,app_change,1080,250) || a->accept_input(os_change)) return false;
    if (a->may_skip(11,old,1081,250)) return false;
    a->drew(11,1082,os_change);
    if (!a->may_skip(11,os_change,1083,125)) return false;
    a->planned.store(true,kRelaxed);
    if (a->accept_input({}) || a->planned.load(kRelaxed) || a->may_skip(11,os_change,1084,125)) return false;
    a->drew(12,1090,old);
    if (a->may_skip(11,old,1091,125) || !a->may_skip(12,old,1091,125)) return false;
    a->note_final_drop(); b->note_final_drop(); b->note_final_drop();
    a->note_final_draw(); b->note_final_draw(); b->note_final_draw(); b->note_final_draw();
    a->sync(2); b->reset(); // original updates and generation resets are not frame decisions
    uint64_t draws=0,drops=0; workers.final_counts(draws,drops);
    if (draws!=4 || drops!=3 || draws+drops!=7 || drops!=workers.total_drops()) return false;
    return workers.total_drops()==3 && !a->may_skip(12,old,1092,125) && !a->observe_map(7,9) &&
           !SessionIdle(1000,1001,350) && !SessionIdle(1000,0,350) && SessionIdle(20,0xfffffff0u,32);
}

#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
// Deterministic test workload; no OS queries and no timing in production.
uint64_t RunSoloRenderCadenceWorkload(uint32_t n) noexcept {
    RenderWorkers<4> pool{}; uint64_t draws=0;
    for (uint32_t i=0;i<n;++i) {
        auto* w=pool.find((i&3u)+1u);
        const uint64_t now=1000ull+i;
        const uint32_t epoch=1u+i/251u;
        const InputStamp s=(i%251u<5u)?InputStamp{}:InputStamp{epoch,epoch};
        const uintptr_t view=1u+((i/800u)&1u);
        if (w->may_skip(view,s,now,32)) w->note_final_drop();
        else w->forward_draw(view,now,s,[&]{++draws;});
    }
    return (draws<<32u)|pool.total_drops();
}
#else

// Read-only menu signal, independent of the optional speed-5 frame throttle.
bool InstallMainMenuObserver(uintptr_t base, const sig::Hoi4Signatures& sigs) {
    if (!base || !sigs.rva_frontend_idler_rndr) return false;
    return hooks::CreateAndQueueHook(reinterpret_cast<void*>(base + sigs.rva_frontend_idler_rndr),
                                     reinterpret_cast<void*>(&DetourFrontEndRender),
                                     reinterpret_cast<void**>(&g_orig_frontend_render)) &&
           hooks::ApplyQueuedHooks();
}

bool IsInMainMenu() noexcept {
    const uint64_t fe = g_last_fe_render_ms.load(std::memory_order_relaxed);
    if (fe == 0) return false;
    const uint64_t now = GetTickCount64();
    return (now >= fe) && ((now - fe) < 600ULL);
}

bool IsIdle3dSkipActive() noexcept {
    if (!g_render_mod_active.load(kRelaxed)) return false;
    auto* f=g_last_skipped_worker.load(kRelaxed);
    if (!f) return false;
    const auto now=GetTickCount64();
    // The HUD reports the last final decision, it does not run another session-wide input query.
    // F8/window input invalidates its indication immediately. The next actual draw independently
    // samples session input too, even if a particular input was not a window message.
    return !IsOverlayVisibleSignal() && IsSpeed5Active() &&
           render_policy::Within(now,f->last_draw.load(kRelaxed),g_idle_interval_ms.load(kRelaxed)) &&
           f->window_input.load(kRelaxed)==GetLastUserInputMs() && g_last_skipped_worker.load(kRelaxed)==f;
}

uint64_t GetDropped3dFramesCount() noexcept {
    return g_workers.total_drops();
}
// Cross-TU diagnostic: same snapshot supplies CSV numerator and denominator.
// False when there was no denominator or a worker could not provide complete coverage.
bool ReadFinal3dFrameCounts(uint64_t& draws,uint64_t& drops) noexcept {
    g_workers.final_counts(draws,drops);
    return HasFinalCoverage(draws,drops,g_missing_final_owner.load(kRelaxed));
}

std::unique_ptr<IModule> CreateSpeed5RenderModule() {
    return std::make_unique<Speed5RenderModule>();
}

#endif
} // namespace turbo::modules
