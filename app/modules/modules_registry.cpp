#include "modules_registry.h"
#include "../core/perf_counters.h"
#include <windows.h>
#include <atomic>

namespace turbo::modules {

// Factory declarations
std::unique_ptr<IModule> CreateMimallocModule();
std::unique_ptr<IModule> CreateThreadpoolModule();
std::unique_ptr<IModule> CreateLptSchedulerModule();
std::unique_ptr<IModule> CreateScriptsModModule();
std::unique_ptr<IModule> CreateSimMathModule();
std::unique_ptr<IModule> CreateSaveZlibModule();
std::unique_ptr<IModule> CreateSpeed5RenderModule();
std::unique_ptr<IModule> CreateBgThrottleModule();
std::unique_ptr<IModule> CreateTriggerCacheModule();
std::unique_ptr<IModule> CreateMinorAiHibernationModule();
std::unique_ptr<IModule> CreateAiDivisionCapModule();
std::unique_ptr<IModule> CreateAirWingConsolidationModule();
std::unique_ptr<IModule> CreateTelemetryModule();

void UpdateTelemetryMetrics(double hour_ms, double day_ms, bool is_midnight) noexcept;

namespace {
std::atomic<uint64_t> g_last_input_ms{0};
std::atomic<uint64_t> g_last_tick_ms{0};
std::atomic<uint64_t> g_hourly_tick_count{0};
std::atomic<uint64_t> g_trigger_epoch{1};
std::atomic<bool>     g_speed5_active{false};
std::atomic<bool>     g_overlay_visible_sig{false};
std::atomic<int>      g_fast_streak{0};
std::atomic<uint32_t> g_bg_weather_stride{1};
}

void RegisterAllModules(ModuleRegistry& registry) {
    // Safe (MP / Ironman)
    registry.Register(CreateMimallocModule());
    registry.Register(CreateThreadpoolModule());
    registry.Register(CreateLptSchedulerModule());
    registry.Register(CreateScriptsModModule());
    registry.Register(CreateSimMathModule());
    registry.Register(CreateSaveZlibModule());
    // Balanced (Solo)
    registry.Register(CreateSpeed5RenderModule());
    registry.Register(CreateBgThrottleModule());
    // Turbo / Solo opt-in candidates (TriggerCache & MinorAI require custom + allow_experimental;
    // DivisionCap & AirWingConsolidation remain UnverifiedPending).
    registry.Register(CreateTriggerCacheModule());
    registry.Register(CreateMinorAiHibernationModule());
    registry.Register(CreateAiDivisionCapModule());
    registry.Register(CreateAirWingConsolidationModule());
    // Telemetry
    registry.Register(CreateTelemetryModule());
}

void NotifyUserInput() noexcept {
    g_last_input_ms.store(GetTickCount64(), std::memory_order_relaxed);
}

uint64_t GetLastUserInputMs() noexcept {
    return g_last_input_ms.load(std::memory_order_relaxed);
}

void EnsureUserInputTimestampInitialized() noexcept {
    uint64_t expected = 0;
    if (g_last_input_ms.load(std::memory_order_relaxed) == 0) {
        g_last_input_ms.compare_exchange_strong(expected, GetTickCount64(), std::memory_order_relaxed);
    }
}

void NotifyHourlyTickTiming(double hour_ms, double day_ms, bool is_midnight) noexcept {
    EnsureUserInputTimestampInitialized();
    // NotifyHourlyTickTiming is called by the single registered tick owner.
    g_hourly_tick_count.store(g_hourly_tick_count.load(std::memory_order_relaxed)+1,std::memory_order_relaxed);

    const uint64_t now = GetTickCount64();
    const uint64_t prev = g_last_tick_ms.exchange(now, std::memory_order_relaxed);
    const auto streak=NextFastStreak(g_fast_streak.load(std::memory_order_relaxed),prev,now);
    g_fast_streak.store(streak,std::memory_order_relaxed);
    g_speed5_active.store(streak>=3,std::memory_order_relaxed);
    UpdateTelemetryMetrics(hour_ms, day_ms, is_midnight);
}

uint64_t GetHourlyTickCount() noexcept {
    return g_hourly_tick_count.load(std::memory_order_relaxed);
}

bool IsSpeed5Active() noexcept {
    const uint64_t last = g_last_tick_ms.load(std::memory_order_relaxed);
    if (last == 0 || (GetTickCount64() - last) >= 170ULL) return false;
    return g_speed5_active.load(std::memory_order_relaxed);
}

void SetOverlayVisibleSignal(bool visible) noexcept {
    g_overlay_visible_sig.store(visible, std::memory_order_relaxed);
    if (!visible) perf::SetSource(perf::Source::Live,false);
}

bool IsOverlayVisibleSignal() noexcept {
    return g_overlay_visible_sig.load(std::memory_order_relaxed);
}

void SetBgWeatherThrottleStride(uint32_t stride) noexcept {
    g_bg_weather_stride.store(stride >= 1 ? stride : 1u, std::memory_order_relaxed);
}

uint32_t GetBgWeatherThrottleStride() noexcept {
    return g_bg_weather_stride.load(std::memory_order_relaxed);
}

uint64_t GetTriggerEpoch() noexcept {
    return g_trigger_epoch.load(std::memory_order_relaxed);
}

void BumpTriggerEpoch() noexcept {
    // The existing timer is the single writer; readers only load.
    g_trigger_epoch.store(g_trigger_epoch.load(std::memory_order_relaxed)+1,std::memory_order_relaxed);
}

} // namespace turbo::modules
