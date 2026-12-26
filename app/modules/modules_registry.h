#pragma once
#include "../core/module_interface.h"
#include <cstdint>

namespace turbo::modules {

// Registers 13 descriptors; experimental modules stay OFF outside custom + allow_experimental + override.
void RegisterAllModules(ModuleRegistry& registry);

// Shared live runtime signals between UI/WndProc, Speed-5 Render Decouple, Minor AI, Trigger Cache & Telemetry.
void NotifyUserInput() noexcept;
uint64_t GetLastUserInputMs() noexcept;
void EnsureUserInputTimestampInitialized() noexcept;

constexpr int NextFastStreak(int streak,uint64_t prev,uint64_t now) noexcept {
    if(!prev || now<prev || now-prev>=170)return 0;
    return streak<8 ? streak+1 : 8;
}
void NotifyHourlyTickTiming(double hour_ms, double day_ms, bool is_midnight) noexcept;
uint64_t GetHourlyTickCount() noexcept;
bool IsTelemetryHourlyHooked() noexcept;
bool IsInHourlyTick() noexcept;
bool IsSpeed5Active() noexcept;
bool InstallMainMenuObserver(uintptr_t base, const sig::Hoi4Signatures& sigs);
bool IsInMainMenu() noexcept;
void NotifyPresentFrame(double frame_ms) noexcept;
bool IsIdle3dSkipActive() noexcept;
uint64_t GetDropped3dFramesCount() noexcept;
void SetOverlayVisibleSignal(bool visible) noexcept;
bool IsOverlayVisibleSignal() noexcept;

// Weather throttle & Mod-Aware Auto-Tuner coordination.
void SetBgWeatherThrottleStride(uint32_t stride) noexcept;
uint32_t GetBgWeatherThrottleStride() noexcept;
void SetDynamicScriptedGuiStaleMs(uint32_t stale_ms) noexcept;
void ReadScriptedGuiCounters(uint64_t& calls, uint64_t& skips) noexcept;

uint64_t GetTriggerEpoch() noexcept;
void BumpTriggerEpoch() noexcept;

struct LiveTelemetrySnapshot {
    double last_hour_ms = 0.0;
    double last_day_ms = 0.0;
    double max_midnight_spike_ms = 0.0;
    double run_max_hour_ms = 0.0;
    double last_outside_hour_ms = 0.0;
    double paused_or_stall_ms = 0.0;
    double dropped_3d_per_s = 0.0;
    bool bypass_needs_restart = false;
    bool waiting_for_tick=false, tick_thread_mismatch=false;
    double avg_fps = 0.0;
    double one_pct_low_fps = 0.0;
    uint64_t dropped_3d_frames = 0;
    bool   recording = false;
    bool   idle_3d_skip = false;
    bool   in_main_menu = false;
    double wall_hour_ms_avg=0.0; // elapsed wall time per simulated hour in the last complete day
    bool   day_render_covered=false;
};

using TelemetryDumpFn = void (*)(const char* reason);
using TelemetryTotalsFn = ModuleRates (*)() noexcept;
void BindTelemetryCallbacks(TelemetryDumpFn dump, TelemetryTotalsFn totals) noexcept;
void DumpTelemetryNow(const char* reason);
bool TelemetryCsvActive() noexcept;
void SetBypassNeedsRestart(bool v) noexcept;
LiveTelemetrySnapshot GetTelemetrySnapshot() noexcept;
void SetTelemetryRecording(bool enabled, const char* preset_name = nullptr);

struct LiveScriptHookStats {
    uint64_t hits[3]{};
    uint64_t misses[3]{};
    uint64_t bypasses[3]{};
    uint64_t mod_invalidations{};
    uint32_t hooked_mask{};
    uint32_t canary_tripped_mask{}; // bit0=modifier, bit2=varmap
    uint32_t dynamic_mod_cap{};
    uint8_t  using_aesni{};
};

struct LiveTriggerCacheStats {
    uint64_t hits{};
    uint64_t misses{};
    uint64_t bypass_canary{};
    uint64_t bypass_tooltip{};
    uint64_t bypass_recursion{};
    uint64_t bypass_epoch{};
    uint64_t bypass_null{};
    uint64_t bypass_other{};
    uint64_t flattened_trees{};
    uint64_t multi_level_flattened{};
    uint64_t flat_evals{};
    uint64_t pgo_reorders{};
    uint64_t jit_stubs{};
    uint64_t jit_bytes{};
    uint64_t jit_code_bytes{};
    uint64_t jit_evals{};
    uint64_t jit_evals_and{};
    uint64_t jit_evals_or{};
    uint64_t jit_evals_nor{};
    uint64_t direct_orig_bypasses{};
    uint64_t pool_bytes{};
    uint64_t hot_plans{};
    uint64_t inlined_leaf_types{};
    uint64_t inlined_leaf_evals{};
    uint64_t virtual_leaf_evals{};
    uint64_t rej_cold{};
    uint64_t rej_no_inline{};
    uint64_t rej_too_big{};
    uint64_t rej_callv3{};
    uint64_t rej_slot_coll{};
    uint64_t rej_arena_full{};
    uint32_t canary_tripped_mask{}; // bit0..3 ops/sv, bit4 flat_pgo, bit5 jit, bit6+ inline_leaf
};

struct SaveAsyncAndNegCacheStats {
    uint64_t async_save_files{};
    uint64_t async_save_bytes{};
    uint64_t async_save_chunks{};
    uint64_t async_save_barriers{};
    uint64_t async_save_errors{};
    uint64_t vfs_neg_hits{};
    uint64_t vfs_neg_misses{};
    uint64_t vfs_neg_invalidations{};
    uint64_t w32_neg_hits{};
    uint64_t w32_neg_misses{};
    uint64_t w32_neg_invalidations{};
    bool     async_write_hooked{};
    bool     vfs_neg_hooked{};
    bool     w32_neg_hooked{};
    bool     dir_snap_active{};
    bool     dir_snap_canary_tripped{};
    bool     dir_snap_boot_phase{};
    bool     dir_snap_released{};
    uint64_t dir_snap_indexed_entries{};
    double   dir_snap_build_ms{};
    uint64_t dir_snap_cfw_blocked{};
    uint64_t dir_snap_gfae_blocked{};
    uint64_t dir_snap_gfae_pos_hits{};
    uint64_t dir_snap_passthrough{};
    bool     boot_read_buf_active{};
    uint64_t boot_read_buf_files{};
    uint64_t boot_read_buf_bytes{};
};

void NotifyDirSnapshotSimStarted() noexcept;
void SealBootBumpArena() noexcept;
void ReadDirectorySnapshotDigests(uint64_t& env_lo, uint64_t& env_hi,
                                  uint64_t& map_lo, uint64_t& map_hi,
                                  bool& ready) noexcept;

struct BootCacheStats {
    bool     checksum_hooked{};
    bool     checksum_hit{};
    double   checksum_elapsed_ms{};
    double   checksum_saved_ms{};
    char     checksum_hex[33]{};
    bool     naval_hooked{};
    char     naval_mode[24]{}; // "orig" | "native_cache" | "cache" | "off"
    double   naval_elapsed_ms{};
    double   naval_saved_ms{};
};
void ReadBootCacheStats(BootCacheStats& out) noexcept;

struct RenderAccelStats {
    uint32_t hooked_mask{};
    bool     active{};
    uint64_t gmap_calls{};
    uint64_t gmap_fast_skips{};
    uint64_t anim_calls{};
    uint64_t anim_culled{};
    uint64_t audio_calls{};
    uint64_t audio_culled{};
    bool     r2d_hooked{};
    bool     r2d_active{};
    bool     r2d_tripped{};
    uint64_t r2d_calls{};
    uint64_t r2d_evals{};
    uint64_t r2d_culled{};
};
void ReadRenderAccelStats(RenderAccelStats& out) noexcept;

struct SupplyHourlyFastStats {
    bool     hooked{};
    bool     canary_tripped{};
    uint64_t calls{};
    uint64_t stage11_skips{};
    double   avg_ms_h{};
};
void ReadSupplyHourlyFastStats(SupplyHourlyFastStats& out) noexcept;

struct SupplyDeepStageStats {
    uint32_t hooked_mask{};   // bit0=S10, bit1=S18, bit2=S19, bit3=S20
    uint32_t tripped_mask{};
    uint64_t skips[4]{};
    double   avg_ms_h[4]{};
    double   s11_avg_ms_h{};
};
void ReadSupplyDeepStageStats(SupplyDeepStageStats& out) noexcept;

struct EngineDebloatStats {
    bool     active{};
    bool     telemetry_hooked{};
    bool     log_flush_hooked{};
    uint64_t telemetry_suppressed{};
    uint64_t log_handles_buffered{};
    uint64_t log_flushes_coalesced{};
};
void ReadEngineDebloatStats(EngineDebloatStats& out) noexcept;

struct DailyFastStats {
    bool     hooked{};
    uint64_t days{};
    uint64_t worker_calls{};
    uint64_t range_items{};
    double   avg_ms_day{};
};
void ReadDailyFastStats(DailyFastStats& out) noexcept;

struct StockpileFastStats {
    uint32_t hooked_mask{}; // bit0=mask, bit1=type, bit2=matching
    bool     mask_tripped{};
    bool     type_tripped{};
    bool     match_tripped{};
    uint64_t mask_calls{};
    uint64_t mask_zero_skips{};
    uint64_t type_calls{};
    uint64_t type_zero_skips{};
    uint64_t match_calls{};
    uint64_t match_fast_skips{};
};
void ReadStockpileFastStats(StockpileFastStats& out) noexcept;

struct ParForS2LptStats {
    bool     hooked{};
    bool     tripped{};
    uint64_t calls{};
    uint64_t reordered{};
};
void ReadParForS2LptStats(ParForS2LptStats& out) noexcept;

struct AiCadenceStats {
    bool     active{};
    bool     resolved{};
    uint64_t full_runs{};
    uint64_t minor_coalesced{};
    uint64_t v4_coalesced{};
    uint64_t v6_coalesced{};
    uint64_t pre_coalesced{};
    uint64_t wakeups{};
    bool     canary_tripped{};
};
void ReadAiCadenceStats(AiCadenceStats& out) noexcept;

struct ThreadpoolBarrierSpinStats {
    bool     hooked{};
    bool     active{};
    uint32_t max_spin_workers{};
    uint64_t spin_hits{};
    uint64_t spin_timeouts{};
    uint64_t spin_already_awake{};
    uint64_t spin_aborts{};
};
void ReadThreadpoolBarrierSpinStats(ThreadpoolBarrierSpinStats& out) noexcept;

struct MimallocBootBumpStats {
    bool     enabled{};
    bool     active{};
    uint32_t chunks_committed{};
    uint32_t chunks_decommitted{};
    uint64_t bb_allocs{};
    uint64_t bb_frees{};
};
void ReadMimallocBootBumpStats(MimallocBootBumpStats& out) noexcept;

// Per-module live diagnostic counters for [HITS] logging
void ReadMimallocCounters(uint64_t& allocs, uint64_t& frees, uint64_t& reallocs,
                          uint64_t& sizes, uint64_t& sys_fallbacks) noexcept;
const char* ReadMimallocLargePagesState() noexcept;
void ReadLptSchedulerCounters(uint64_t& lpt_dispatches, uint64_t& pe_splits, uint64_t& task_waits) noexcept;
bool ReadLptTaskWaitHooked() noexcept;
bool ReadThreadpoolEcoQosDisabled() noexcept;
void ReadLiveScriptHookCounters(uint64_t (&out)[3][3], uint32_t& hooked_mask) noexcept;
void ReadLiveScriptHookStats(LiveScriptHookStats& out) noexcept;
void ReadLiveTriggerCacheCounters(uint64_t& hits, uint64_t& misses, uint64_t& bypasses, uint64_t& flattened_trees) noexcept;
void ReadLiveTriggerCacheStats(LiveTriggerCacheStats& out) noexcept;
void ReadSaveAsyncAndNegCacheStats(SaveAsyncAndNegCacheStats& out) noexcept;
void ReadSimMathCounters(uint64_t (&hits)[4], uint64_t (&bypasses)[4], uint32_t& hooked_mask) noexcept;
void ReadTradeCallerCounters(uint64_t& calls, uint64_t& early_skips, uint64_t& inline_evals,
                             bool& hooked, bool& canary_tripped) noexcept;
struct TradeOuterStats {
    double build_ms{}, worker_ms{}; // inclusive worker sum, not wall time
    uint64_t ranges{};
    uint64_t countries{};
    uint64_t fast_iters{};
    uint64_t skipped_zero_exporters{};
    uint64_t dirty_delegates{};
    double   active_exporters_avg{};
    bool     hooked{};
    bool     canary_tripped{};
};
void ReadTradeOuterCounters(uint64_t& countries, uint64_t& fast_iters, uint64_t& dirty_delegates,
                            bool& hooked, bool& canary_tripped) noexcept;
void ReadTradeOuterStats(TradeOuterStats& out) noexcept;
void ReadAiHourlyCounters(uint64_t& calls, uint64_t& reordered, uint64_t& skipped_inactive,
                          bool& hooked, bool& canary_tripped) noexcept;
struct CtryAiFastStats {
    uint64_t mod_calls{};
    uint64_t mod_empty_skips{};
    uint64_t mod_hoisted_fast{};
    uint64_t mod_delegates{};
    uint64_t ai_task_calls{};
    uint64_t ai_task_empty_skips{};
    uint64_t ai_tasks_run{};
    uint64_t ai_thunk_devirt{};
    uint64_t ai_pred_calls{};
    uint64_t ai_pred_empty_skips{};
    uint64_t ai_pred_folded{};
    uint64_t ai_pred_filtered{};
    uint64_t ai_pred_tasks_run{};
    uint32_t hooked_mask{};
    bool     canary_tripped{};
};
void ReadCtryAiFastCounters(CtryAiFastStats& out) noexcept;
struct WarLiveStats {
    uint64_t pathfind_calls{};
    uint64_t pathfind_hits{};
    uint64_t pathfind_blocked_bitset{};
    uint64_t supply_calls{};
    uint64_t supply_dirty_marks{};
    uint64_t merkle_clean_skips{};
    uint32_t hooked_mask{};
    bool     pathfind_tripped{};
    bool     supply_tripped{};
};
void ReadWarLiveCounters(WarLiveStats& out) noexcept;
void ReadWeatherFastCounters(uint64_t& hits, uint64_t& bypasses, bool& hooked, bool& canary_tripped) noexcept;
void ReadMinorAiCounters(uint64_t& skips, uint64_t& checks, uint64_t& bypasses) noexcept;

// Offline-testable helpers exported from modules
bool RunZStreamBridgeSelfTest();
bool RunVarMapAndModFastPathSelfTest();
bool RunSoloRenderCadenceSelfTest() noexcept;
bool RunScriptedGuiFrameDecouplingSelfTest() noexcept;
bool RunScriptsSubhooksSelfTest();
bool RunModifierO1SelfTest();
bool RunTriggerLiveCacheSelfTest();
bool RunTriggerFlatPgoJitSelfTest();
bool RunTriggerCompactArenaAndInlineJitSelfTest();
bool RunAsyncSaveAndVfsNegCacheSelfTest();
bool RunDirectorySnapshotSelfTest();
bool RunTradeOuterAndAiHourlySelfTest();
bool RunCtryAiAndWarLiveSelfTest();
bool RunAiCadenceAndS2LptSelfTest();
bool RunSupplyHourlyAndDailySelfTest();
bool RunEngineDebloatSelfTest();
bool RunWeatherFastSelfTest();
bool RunMimallocLargePagesClassifySelfTest() noexcept;
bool RunBootBumpArenaSelfTest() noexcept;
bool RunBarrierSpinPolicySelfTest() noexcept;
bool RunStockpileFastSelfTest() noexcept;
bool RunTradeBitmatrixSelfTest() noexcept;
bool RunLptTaskWaitPolicySelfTest() noexcept;
bool RunVfsAdaptiveBufferSelfTest() noexcept;
uint64_t BenchSaveChunkQueue256K(uint32_t runs, int level);
#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
bool RunMimallocMixedHeapSelfTest();
bool RunSimMathBundleSelfTest();
#endif

} // namespace turbo::modules
