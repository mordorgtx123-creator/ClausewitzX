#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "config.h"
#include "updater.h"
#include "auto_repair.h"
#include "phase_profiler.h"
#include "auto_tuner.h"
#include "xray_diag.h"
#include "../modules/render/mod_dx11_state_cache.h"
#include "../modules/render/mod_render_accel.h"
#include "../hw/cpu_policy.h"
#include "../hw/scheduler_policy.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include "process_lifetime.h"
#include <filesystem>
#include <mutex>
#include <numeric>
#include <string_view>
#include "crash_guard.h"
#include "i18n.h"
#include "logger.h"
#include "perf_counters.h"
#include "module_interface.h"
#include "storage.h"
#include "../hw/hw_scanner.h"
#include "../modules/hook_manager.h"
#include "../modules/modules_registry.h"
#include "../modules/telemetry/mod_telemetry.h"
#include "../sig/hoi4_signatures.h"
#include "../sig/pe_view.h"
#include "../ui/dx11_hook.h"
#include "../ui/ui_overlay.h"
#include <atomic>
#include <cstdio>
#include <map>
#include <string>
#include <thread>
#include <vector>

namespace turbo::modules {
void ReadSaveHostCounters(std::uint64_t (&)[11],unsigned&) noexcept;
bool ReadNativeScriptCounters(std::uint64_t (&)[3][3],std::uint64_t&) noexcept;
bool ReadFinal3dFrameCounts(std::uint64_t&,std::uint64_t&) noexcept;
}

namespace {

turbo::RuntimeConfig g_cfg;
turbo::RuntimeConfig g_recorded_workload;bool g_recorded_workload_valid=false; // cold owner-thread snapshot only
turbo::ModuleRegistry g_registry;
turbo::CrashGuard g_crash_guard;
turbo::ProcessLifetime<turbo::hw::HardwareScanner> scanner_storage;
auto& g_hw_scanner = scanner_storage.get();
turbo::sig::PeView g_pe;
turbo::sig::Hoi4Signatures g_sigs;

std::atomic<bool> g_initialized{false};
std::atomic<bool> g_shutting_down{false};
turbo::ProcessLifetime<std::thread> timer_storage;
auto& g_stabilize_thread = timer_storage.get();
bool g_render_hooks_attempted = false;
uintptr_t g_hoi4_base = 0;
bool g_baseline_dirty = false; // a baseline must start before any optimization was even attempted


std::atomic<turbo::PresetMode> g_diag_preset{turbo::PresetMode::VanillaBypass};
std::atomic<const char*> g_only_active{nullptr}; // stable descriptor strings, never config storage
std::atomic<std::uint64_t> g_diag_gen{0};
std::atomic<bool> g_guard_pending{false};
turbo::GuardSaveIntent g_guard_save;
std::mutex g_guard_publish_mu, g_guard_io_mu;
std::atomic<std::uint64_t> g_guard_io_epoch{0};
std::filesystem::path GuardPath(){return std::filesystem::path(turbo::storage::GetRootDir())/"regression_guard.json";}

// Cold owner/shutdown write; never fsync on the measured day callback.
// A day overlapping this I/O is not used to diagnose a module.
bool SaveGuardCold(bool reset=false){
    std::lock_guard serial(g_guard_io_mu);
    if(g_cfg.startup_protection_unavailable)return false; // preserve unreadable historic state
    g_guard_io_epoch.fetch_add(1,std::memory_order_acq_rel);
    struct End {~End(){g_guard_io_epoch.fetch_add(1,std::memory_order_release);}} end;
    if(reset)turbo::WaitForEarlierGuardPublications(g_guard_publish_mu);
    auto& guard=turbo::health::GlobalGuard();return reset?guard.ResetAndSave(GuardPath()):guard.Save(GuardPath());
}
bool DrainGuardSave(bool force=false){
    const auto now=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    return g_guard_save.Drain(force,now,[]{const bool ok=SaveGuardCold();
        if(!ok){turbo::log::Warn("Guard state could not be saved");}return ok;});
}

// Only explicitly matched workload cohorts are attributable. A whole-preset
// slowdown is never blamed on one module. Accept five complete, contiguous warmed
// days; a baseline is written before comparing two NON-overlapping candidate windows.
// Tags: guard_<cohort>_base and guard_<cohort>_<single active verified module>.
void ObserveGuardDay(std::uint64_t day,const char* preset,const char* label,double active,double raw,double hour_mean,
                     std::uint64_t drops,std::uint64_t decisions,bool render_complete,const double* hourly_24){
    using namespace turbo;
    if(g_shutting_down.load(std::memory_order_acquire)||!hourly_24||!std::all_of(hourly_24,hourly_24+24,[](double x){return std::isfinite(x)&&x>=0.0;}))return;
    // This producer carries only a free-form case label. No validated build/save/protocol
    // identity is supplied, so do not attribute an automatic regression from it.
    if(!HasComparableWorkloadProof({},{},{}))return;
    if(!preset||!label||!day||!std::isfinite(raw)||!std::isfinite(active)||!std::isfinite(hour_mean)||
       raw<=0||active<=0||active>raw||hour_mean<=0)return;
    const auto cpu_epoch=tune::Global().RunEpoch(),io_epoch=g_guard_io_epoch.load(std::memory_order_acquire);
    const auto generation=g_diag_gen.load(std::memory_order_acquire);
    if((generation&1u)||std::string_view(preset)!=RuntimeConfig::PresetToString(g_diag_preset.load(std::memory_order_acquire)))return;
    std::string_view tag=label;if(!tag.starts_with("guard_"))return;
    tag.remove_prefix(6);const auto split=tag.find('_');if(split==0||split>48||split==tag.npos)return;
    const std::string cohort(tag.substr(0,split)),id(tag.substr(split+1));
    if(!std::all_of(cohort.begin(),cohort.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='z')||c=='-';}))return;
    const char* only=g_only_active.load(std::memory_order_acquire);
    const bool base=std::string_view(preset)=="vanilla_bypass"&&id=="base"&&!only;
    if(!base&&(std::string_view(preset)!="custom"||!only||id!=only))return;
    auto& guard=health::GlobalGuard();
    // Only completed windows have a range to compare. Match it below, under Guard's state lock.
    struct Window{std::mutex mutex;std::string label;std::uint64_t day=0,gen=0,tuner=0,io=0;unsigned n=0;
        std::array<double,5> active{},raw{};std::array<double,120> hours{};std::uint64_t drops=0,checks=0;bool complete=true;};
    static Window win;std::unique_lock lock(win.mutex);
    if(generation!=g_diag_gen.load(std::memory_order_acquire))return;
    const bool continuous=win.label==label&&win.day+1==day&&win.gen==generation&&day>1;
    const bool clean=continuous&&win.tuner==cpu_epoch&&(cpu_epoch&1u)==0&&win.io==io_epoch&&(io_epoch&1u)==0;
    win.label=label;win.day=day;win.gen=generation;win.tuner=cpu_epoch;win.io=io_epoch;
    if(!clean){win.n=0;win.drops=win.checks=0;win.complete=true;return;} // a start/stop between callbacks also invalidates this day

    if(!base){
        const auto slot=GuardCandidateSlot(cohort,guard.BaselineScope(),day,win.n);
        if(slot==0||slot>=5){win.n=0;win.drops=win.checks=0;win.complete=true;}
        if(slot>=5)return;
    }
    const auto n=win.n++;win.raw[n]=raw;win.active[n]=active;std::copy_n(hourly_24,24,win.hours.begin()+24*n);
    win.drops+=drops;win.checks+=decisions;win.complete=win.complete&&render_complete&&drops<=decisions;
    if(win.n<win.raw.size())return;
    const health::Metrics m{std::accumulate(win.active.begin(),win.active.end(),0.0)/win.n,health::WindowP95(win.raw),health::WindowP95(win.hours)};
    // The final-frame source defines skips as actual drops. The two values
    // agree by construction; this is not an independent second observation.
    const health::FrameEvidence fe{win.complete&&win.checks>0,win.checks?100.0*win.drops/win.checks:0.0,win.drops};
    win.n=0;win.drops=win.checks=0;win.complete=true;lock.unlock();
    std::lock_guard commit(g_guard_publish_mu); // no persistence while holding this lock
    if(g_shutting_down.load(std::memory_order_acquire)||cpu_epoch!=tune::Global().RunEpoch()||
       io_epoch!=g_guard_io_epoch.load(std::memory_order_acquire)||generation!=g_diag_gen.load(std::memory_order_acquire))return;
    const auto window_scope=day>=5?GuardWindowScope(cohort,day-4,day):std::string{};
    if(window_scope.empty()||(!base&&guard.BaselineScope()!=window_scope))return;
    if(base){if(guard.SetBaseline("vanilla_bypass",true,5,m,window_scope))g_guard_save.Request();}
    else{
        const bool changed=guard.ObserveNext(id,5,true,m,fe,window_scope);
        if(changed)g_guard_pending.store(true,std::memory_order_release);
        g_guard_save.Request();
    }
}

const char* StatusName(turbo::ModuleStatus st) {
    switch (st) {
        case turbo::ModuleStatus::Active:                 return "Active";
        case turbo::ModuleStatus::DisabledByUser:         return "DisabledByPreset/User";
        case turbo::ModuleStatus::UnavailableSigMismatch: return "UnavailableSigMismatch";
        case turbo::ModuleStatus::UnverifiedPending:      return "UnverifiedPending";
        case turbo::ModuleStatus::DisabledByCrashGuard:   return "DisabledByCrashGuard";
        case turbo::ModuleStatus::AwaitingHardware:     return "AwaitingHardware";
        case turbo::ModuleStatus::InitFailed:             return "InitFailed";
    }
    return "Unknown";
}

void LogProbeReport() {
    const auto rep = turbo::sig::BuildProbeReport(g_sigs);
    char line[224]{};
    std::snprintf(line, sizeof(line),
                  "0-RVA core probes: %u/%u | extended: %u/%u | optional: %u/%u | solve=%.2f ms (cache=%d)",
                  g_sigs.resolved_count, g_sigs.total_probes,
                  g_sigs.ext_resolved_count, g_sigs.ext_total_probes,
                  g_sigs.opt_resolved_count, g_sigs.opt_total_probes,
                  g_sigs.solve_ms, g_sigs.from_cache);
    turbo::log::Info(line);
    for (const auto& e : rep) {
        const char* tier = e.core28 ? "CORE" : (e.optional ? "OPT " : "EXT ");
        std::snprintf(line, sizeof(line), "[PROBE][%s] %-26s %s 0x%08X",
                      tier, e.name, e.value ? "FOUND" : "MISS ", e.value);
        turbo::log::Info(line);
    }
}

void LogModuleStatusTable(const char* phase) {
    char line[256]{};
    std::snprintf(line, sizeof(line), "=== Module Status (%s, preset=%s) ===",
                  phase, turbo::RuntimeConfig::PresetToString(g_cfg.preset));
    turbo::log::Info(line);
    for (const auto& m : g_registry.Modules()) {
        const auto& d = m->descriptor();
        std::snprintf(line, sizeof(line), "[MOD] %-32s %-22s init=%d verified=%d detail=%s",
                      d.id, StatusName(m->get_status()),
                      m->is_initialized() ? 1 : 0, d.verified ? 1 : 0,
                      m->get_diagnostic_detail().c_str());
        turbo::log::Info(line);
    }
}

turbo::ModuleRates ReadModuleRates() noexcept {
    turbo::ModuleRates out{};
    // Registry membership is immutable after startup. Do not query mutable
    // status strings on the simulator thread.
    for(const auto& m:g_registry.Modules()) {
        const auto v=m->get_rate_counts();
        out.cache_hits+=v.cache_hits; out.cache_checks+=v.cache_checks;
        out.skips+=v.skips; out.skip_checks+=v.skip_checks;
    }
    return out;
}

void LogHitCounters(const char* reason) {
    char line[768]{};
    const auto snap=turbo::modules::GetTelemetrySnapshot();
    std::snprintf(line,sizeof(line),"[HITS] begin reason=%s scope=enabled_windows_cumulative counters_complete=%d tick_complete=%d",
                  reason,turbo::modules::TelemetryCounterCoverageComplete()?1:0,
                  turbo::modules::TelemetryTickCoverageComplete()?1:0);
    turbo::log::Info(line);
    for(const auto& m:g_registry.Modules()){
        // No mutable enum/string/status reads from the simulation thread.
        const auto rates=m->get_rate_counts();
        std::snprintf(line,sizeof(line),"[HITS] %s cache_hits=%llu cache_checks=%llu skips=%llu skip_checks=%llu",
          m->descriptor().id,static_cast<unsigned long long>(rates.cache_hits),static_cast<unsigned long long>(rates.cache_checks),
          static_cast<unsigned long long>(rates.skips),static_cast<unsigned long long>(rates.skip_checks));
        turbo::log::Info(line);
    }
    std::uint64_t draws=0,drops=0;const bool covered=turbo::modules::ReadFinal3dFrameCounts(draws,drops);
    std::snprintf(line,sizeof(line),"[HITS] skip_schema=render_final_v1 scope=lifetime draws=%llu skip_count=%llu skip_checks=%llu dropped_3d_frames=%llu render_counts_complete=%u",
          static_cast<unsigned long long>(draws),static_cast<unsigned long long>(drops),static_cast<unsigned long long>(draws+drops),
          static_cast<unsigned long long>(drops),unsigned(covered));
    turbo::log::Info(line);
    const char* const labels[]={"adler32","crc32","deflateInit2","deflate","deflateReset","deflateEnd","inflateInit2","inflate","inflateReset","inflateEnd","set_buffer"};
    std::uint64_t calls[11]{};unsigned mask=0;turbo::modules::ReadSaveHostCounters(calls,mask);
    for(unsigned i=0;i<11;++i){
        if(mask&(1u<<i))std::snprintf(line,sizeof(line),"[HITS] save/%s observed_calls=%llu",labels[i],static_cast<unsigned long long>(calls[i]));
        else std::snprintf(line,sizeof(line),"[HITS] save/%s observed_calls=n/a (unobserved)",labels[i]);
        turbo::log::Info(line);
    }
    {
        turbo::modules::ThreadpoolBarrierSpinStats bs{};
        turbo::modules::ReadThreadpoolBarrierSpinStats(bs);
        char spin_buf[192]{};
        std::snprintf(spin_buf,sizeof(spin_buf),
            " barrier_spin=%s spin_hits=%llu spin_to=%llu spin_awake=%llu spin_abort=%llu max_spin=%u",
            bs.active?"on":"off",
            static_cast<unsigned long long>(bs.spin_hits),
            static_cast<unsigned long long>(bs.spin_timeouts),
            static_cast<unsigned long long>(bs.spin_already_awake),
            static_cast<unsigned long long>(bs.spin_aborts),
            bs.max_spin_workers);
        turbo::log::Info(std::string("[HITS] ")+turbo::sched::FormatManagerRequestStats(turbo::modules::ReadObservedManagerRequests())+
            (turbo::modules::ReadThreadpoolEcoQosDisabled()?" ecoqos=disabled":" ecoqos=native")+spin_buf);
    }
    {
        uint64_t lpt_disp=0, pe_splits=0, task_waits=0;
        turbo::modules::ReadLptSchedulerCounters(lpt_disp, pe_splits, task_waits);
        std::snprintf(line,sizeof(line),"[HITS] lpt lpt_dispatches=%llu pe_splits=%llu task_waits=%llu task_wait_hooked=%u",
            static_cast<unsigned long long>(lpt_disp),static_cast<unsigned long long>(pe_splits),
            static_cast<unsigned long long>(task_waits),turbo::modules::ReadLptTaskWaitHooked()?1u:0u);
        turbo::log::Info(line);
    }
    {
        uint64_t ma=0, mf=0, mr=0, ms=0, mfb=0;
        turbo::modules::ReadMimallocCounters(ma, mf, mr, ms, mfb);
        turbo::modules::MimallocBootBumpStats bb{};
        turbo::modules::ReadMimallocBootBumpStats(bb);
        std::snprintf(line,sizeof(line),"[HITS] mimalloc alloc=%llu free=%llu realloc=%llu size=%llu sys_fallback=%llu large_pages=%s boot_bump=%s bb_allocs=%llu bb_frees=%llu bb_chunks=%u bb_decommit=%u",
            static_cast<unsigned long long>(ma),static_cast<unsigned long long>(mf),
            static_cast<unsigned long long>(mr),static_cast<unsigned long long>(ms),
            static_cast<unsigned long long>(mfb),turbo::modules::ReadMimallocLargePagesState(),
            bb.enabled?"on":"off",
            static_cast<unsigned long long>(bb.bb_allocs),
            static_cast<unsigned long long>(bb.bb_frees),
            bb.chunks_committed,bb.chunks_decommitted);
        turbo::log::Info(line);
    }
    {
        turbo::modules::LiveScriptHookStats ls{};
        turbo::modules::ReadLiveScriptHookStats(ls);
        if(ls.hooked_mask&1u)std::snprintf(line,sizeof(line),"[HITS] live_script/modifier o1_hits=%llu misses=%llu invalidations=%llu bypasses=%llu canary_tripped=%u dynamic_cap=%u aesni=%u",
            static_cast<unsigned long long>(ls.hits[0]),static_cast<unsigned long long>(ls.misses[0]),
            static_cast<unsigned long long>(ls.mod_invalidations),
            static_cast<unsigned long long>(ls.bypasses[0]),(ls.canary_tripped_mask&1u)?1u:0u,
            ls.dynamic_mod_cap,static_cast<unsigned>(ls.using_aesni));
        else std::snprintf(line,sizeof(line),"[HITS] live_script/modifier unobserved");
        turbo::log::Info(line);
        if(ls.hooked_mask&2u)std::snprintf(line,sizeof(line),"[HITS] live_script/loc_hash loc_hits=%llu loc_misses=%llu loc_bypasses=%llu canary_tripped=0",
            static_cast<unsigned long long>(ls.hits[1]),static_cast<unsigned long long>(ls.misses[1]),
            static_cast<unsigned long long>(ls.bypasses[1]));
        else std::snprintf(line,sizeof(line),"[HITS] live_script/loc_hash unobserved");
        turbo::log::Info(line);
        if(ls.hooked_mask&4u)std::snprintf(line,sizeof(line),"[HITS] live_script/varmap var_hits=%llu var_misses=%llu var_bypasses=%llu canary_tripped=%u",
            static_cast<unsigned long long>(ls.hits[2]),static_cast<unsigned long long>(ls.misses[2]),
            static_cast<unsigned long long>(ls.bypasses[2]),(ls.canary_tripped_mask&4u)?1u:0u);
        else std::snprintf(line,sizeof(line),"[HITS] live_script/varmap unobserved");
        turbo::log::Info(line);
    }
    {
        turbo::modules::LiveTriggerCacheStats ts{};
        turbo::modules::ReadLiveTriggerCacheStats(ts);
        const uint64_t tl = ts.inlined_leaf_evals + ts.virtual_leaf_evals;
        const double inl_pct = tl ? (100.0 * static_cast<double>(ts.inlined_leaf_evals) / static_cast<double>(tl)) : 0.0;
        const double avg_stub = ts.jit_stubs ? (static_cast<double>(ts.jit_code_bytes) / static_cast<double>(ts.jit_stubs)) : 0.0;
        std::snprintf(line,sizeof(line),"[HITS] trigger_cache pool_bytes=%llu hot_plans=%llu jit_stubs=%llu jit_bytes=%llu jit_code_bytes=%llu avg_stub_bytes=%.1f inlined_leaf_types=%llu inl_share=%.2f%% inlined_leaf_evals=%llu virtual_leaf_evals=%llu flat_evals=%llu jit_evals=%llu direct_orig=%llu rej_cold=%llu rej_no_inline=%llu rej_too_big=%llu rej_callv3=%llu rej_slot_coll=%llu rej_arena_full=%llu flattened_trees=%llu multi_lvl=%llu pgo_reorders=%llu hits=%llu misses=%llu bypass_canary=%llu bypass_tooltip=%llu bypass_recursion=%llu bypass_epoch=%llu bypass_null=%llu bypass_other=%llu canary_tripped=0x%X",
            static_cast<unsigned long long>(ts.pool_bytes),static_cast<unsigned long long>(ts.hot_plans),
            static_cast<unsigned long long>(ts.jit_stubs),static_cast<unsigned long long>(ts.jit_bytes),
            static_cast<unsigned long long>(ts.jit_code_bytes),avg_stub,
            static_cast<unsigned long long>(ts.inlined_leaf_types),inl_pct,
            static_cast<unsigned long long>(ts.inlined_leaf_evals),static_cast<unsigned long long>(ts.virtual_leaf_evals),
            static_cast<unsigned long long>(ts.flat_evals),static_cast<unsigned long long>(ts.jit_evals),
            static_cast<unsigned long long>(ts.direct_orig_bypasses),
            static_cast<unsigned long long>(ts.rej_cold),static_cast<unsigned long long>(ts.rej_no_inline),
            static_cast<unsigned long long>(ts.rej_too_big),static_cast<unsigned long long>(ts.rej_callv3),
            static_cast<unsigned long long>(ts.rej_slot_coll),static_cast<unsigned long long>(ts.rej_arena_full),
            static_cast<unsigned long long>(ts.flattened_trees),static_cast<unsigned long long>(ts.multi_level_flattened),
            static_cast<unsigned long long>(ts.pgo_reorders),static_cast<unsigned long long>(ts.hits),
            static_cast<unsigned long long>(ts.misses),static_cast<unsigned long long>(ts.bypass_canary),
            static_cast<unsigned long long>(ts.bypass_tooltip),static_cast<unsigned long long>(ts.bypass_recursion),
            static_cast<unsigned long long>(ts.bypass_epoch),static_cast<unsigned long long>(ts.bypass_null),
            static_cast<unsigned long long>(ts.bypass_other),ts.canary_tripped_mask);
        turbo::log::Info(line);
    }
    {
        turbo::modules::SaveAsyncAndNegCacheStats ss{};
        turbo::modules::ReadSaveAsyncAndNegCacheStats(ss);
        std::snprintf(line,sizeof(line),"[HITS] save/async_vfs async_hook=%u vfs_neg_hook=%u w32_neg_hook=%u files=%llu bytes=%llu chunks=%llu barriers=%llu errors=%llu vfs_neg_hits=%llu vfs_neg_misses=%llu vfs_neg_invalidations=%llu w32_neg_hits=%llu w32_neg_misses=%llu w32_neg_inv=%llu",
            ss.async_write_hooked?1u:0u,ss.vfs_neg_hooked?1u:0u,ss.w32_neg_hooked?1u:0u,
            static_cast<unsigned long long>(ss.async_save_files),static_cast<unsigned long long>(ss.async_save_bytes),
            static_cast<unsigned long long>(ss.async_save_chunks),static_cast<unsigned long long>(ss.async_save_barriers),
            static_cast<unsigned long long>(ss.async_save_errors),static_cast<unsigned long long>(ss.vfs_neg_hits),
            static_cast<unsigned long long>(ss.vfs_neg_misses),static_cast<unsigned long long>(ss.vfs_neg_invalidations),
            static_cast<unsigned long long>(ss.w32_neg_hits),static_cast<unsigned long long>(ss.w32_neg_misses),
            static_cast<unsigned long long>(ss.w32_neg_invalidations));
        turbo::log::Info(line);
        std::snprintf(line,sizeof(line),"[HITS] save/dir_snapshot active=%u boot_phase=%u released=%u dir_snap_indexed_entries=%llu dir_snap_build_ms=%.2f dir_snap_cfw_blocked=%llu dir_snap_gfae_blocked=%llu dir_snap_gfae_pos_hits=%llu dir_snap_passthrough=%llu canary_tripped=%u",
            ss.dir_snap_active?1u:0u,
            ss.dir_snap_boot_phase?1u:0u,
            ss.dir_snap_released?1u:0u,
            static_cast<unsigned long long>(ss.dir_snap_indexed_entries),
            ss.dir_snap_build_ms,
            static_cast<unsigned long long>(ss.dir_snap_cfw_blocked),
            static_cast<unsigned long long>(ss.dir_snap_gfae_blocked),
            static_cast<unsigned long long>(ss.dir_snap_gfae_pos_hits),
            static_cast<unsigned long long>(ss.dir_snap_passthrough),
            ss.dir_snap_canary_tripped?1u:0u);
        turbo::log::Info(line);
        std::snprintf(line,sizeof(line),"[HITS] save/boot_read_buf active=%u files=%llu mb=%.2f",
            ss.boot_read_buf_active?1u:0u,
            static_cast<unsigned long long>(ss.boot_read_buf_files),
            static_cast<double>(ss.boot_read_buf_bytes)/(1024.0*1024.0));
        turbo::log::Info(line);
        turbo::modules::BootCacheStats bc{};
        turbo::modules::ReadBootCacheStats(bc);
        std::snprintf(line,sizeof(line),"[HITS] boot_cache csum_hook=%u csum_hit=%u csum_ms=%.2f csum_saved=%.2f csum=%s naval_hook=%u naval_mode=%s naval_ms=%.2f naval_saved=%.2f",
            bc.checksum_hooked?1u:0u,bc.checksum_hit?1u:0u,bc.checksum_elapsed_ms,bc.checksum_saved_ms,
            bc.checksum_hex[0]?bc.checksum_hex:"n/a",
            bc.naval_hooked?1u:0u,bc.naval_mode[0]?bc.naval_mode:"off",bc.naval_elapsed_ms,bc.naval_saved_ms);
        turbo::log::Info(line);
    }
    {
        uint64_t sh[4]{}, sb[4]{}; uint32_t smask=0;
        turbo::modules::ReadSimMathCounters(sh, sb, smask);
        const char* const sk[]={"supply_filter","csr_path","trade_index","monthly_delta"};
        for(unsigned i=0;i<4;++i){
            if(smask&(1u<<i))std::snprintf(line,sizeof(line),"[HITS] sim_math/%s hits=%llu bypasses=%llu",
                sk[i],static_cast<unsigned long long>(sh[i]),static_cast<unsigned long long>(sb[i]));
            else std::snprintf(line,sizeof(line),"[HITS] sim_math/%s unobserved",sk[i]);
            turbo::log::Info(line);
        }
        uint64_t tc_c=0, tc_e=0, tc_i=0; bool tc_hook=false, tc_trip=false;
        turbo::modules::ReadTradeCallerCounters(tc_c, tc_e, tc_i, tc_hook, tc_trip);
        if(tc_hook)std::snprintf(line,sizeof(line),"[HITS] sim_math/trade_caller calls=%llu early_skips=%llu inline_evals=%llu canary_tripped=%u",
            static_cast<unsigned long long>(tc_c),static_cast<unsigned long long>(tc_e),
            static_cast<unsigned long long>(tc_i),tc_trip?1u:0u);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/trade_caller unobserved");
        turbo::log::Info(line);
        turbo::modules::TradeOuterStats to{};
        turbo::modules::ReadTradeOuterStats(to);
        if(to.hooked)std::snprintf(line,sizeof(line),"[HITS] sim_math/trade_outer countries=%llu fast_iters=%llu skipped_zero_exporters=%llu active_exporters_avg=%.1f dirty_delegates=%llu canary_tripped=%u ranges=%llu build_ms=%.3f inclusive_worker_ms=%.3f",
            static_cast<unsigned long long>(to.countries),static_cast<unsigned long long>(to.fast_iters),
            static_cast<unsigned long long>(to.skipped_zero_exporters),to.active_exporters_avg,
            static_cast<unsigned long long>(to.dirty_delegates),to.canary_tripped?1u:0u,
            static_cast<unsigned long long>(to.ranges),to.build_ms,to.worker_ms);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/trade_outer unobserved");
        turbo::log::Info(line);
        turbo::modules::CtryAiFastStats cai{};
        turbo::modules::ReadCtryAiFastCounters(cai);
        if(cai.hooked_mask)std::snprintf(line,sizeof(line),"[HITS] sim_math/ctry_ai_fast mask=0x%X mod_calls=%llu mod_empty_skips=%llu mod_hoisted_fast=%llu mod_delegates=%llu ai_task_calls=%llu ai_task_empty_skips=%llu ai_tasks_run=%llu ai_thunk_devirt=%llu ai_pred_calls=%llu ai_pred_empty=%llu ai_pred_folded=%llu ai_pred_filtered=%llu ai_pred_run=%llu canary_tripped=%u",
            cai.hooked_mask,
            static_cast<unsigned long long>(cai.mod_calls),static_cast<unsigned long long>(cai.mod_empty_skips),
            static_cast<unsigned long long>(cai.mod_hoisted_fast),static_cast<unsigned long long>(cai.mod_delegates),
            static_cast<unsigned long long>(cai.ai_task_calls),static_cast<unsigned long long>(cai.ai_task_empty_skips),
            static_cast<unsigned long long>(cai.ai_tasks_run),static_cast<unsigned long long>(cai.ai_thunk_devirt),
            static_cast<unsigned long long>(cai.ai_pred_calls),static_cast<unsigned long long>(cai.ai_pred_empty_skips),
            static_cast<unsigned long long>(cai.ai_pred_folded),static_cast<unsigned long long>(cai.ai_pred_filtered),
            static_cast<unsigned long long>(cai.ai_pred_tasks_run),
            cai.canary_tripped?1u:0u);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/ctry_ai_fast unobserved");
        turbo::log::Info(line);
        turbo::modules::WarLiveStats wl{};
        turbo::modules::ReadWarLiveCounters(wl);
        if(wl.hooked_mask)std::snprintf(line,sizeof(line),"[HITS] sim_math/war_live mask=0x%X pf_calls=%llu pf_hits=%llu pf_blocked_bitset=%llu pf_tripped=%u sup_calls=%llu sup_dirty_marks=%llu merkle_clean_skips=%llu sup_tripped=%u",
            wl.hooked_mask,
            static_cast<unsigned long long>(wl.pathfind_calls),static_cast<unsigned long long>(wl.pathfind_hits),
            static_cast<unsigned long long>(wl.pathfind_blocked_bitset),wl.pathfind_tripped?1u:0u,
            static_cast<unsigned long long>(wl.supply_calls),static_cast<unsigned long long>(wl.supply_dirty_marks),
            static_cast<unsigned long long>(wl.merkle_clean_skips),wl.supply_tripped?1u:0u);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/war_live unobserved");
        turbo::log::Info(line);
        turbo::modules::SupplyHourlyFastStats shf{};
        turbo::modules::ReadSupplyHourlyFastStats(shf);
        if(shf.hooked)std::snprintf(line,sizeof(line),"[HITS] sim_math/supply_hourly hooked=%u calls=%llu s11_skips=%llu avg_ms_h=%.3f canary_tripped=%u",
            shf.hooked?1u:0u,
            static_cast<unsigned long long>(shf.calls),
            static_cast<unsigned long long>(shf.stage11_skips),
            shf.avg_ms_h,shf.canary_tripped?1u:0u);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/supply_hourly unobserved");
        turbo::log::Info(line);
        turbo::modules::SupplyDeepStageStats sds{};
        turbo::modules::ReadSupplyDeepStageStats(sds);
        if(sds.hooked_mask) {
            using turbo::modules::SupplyDurationLabel;
            using turbo::modules::SupplyDurationObserved;
            const auto s10=SupplyDurationLabel(sds.avg_ms_h[0]);
            const auto s11=SupplyDurationLabel(sds.s11_avg_ms_h);
            const auto s18=SupplyDurationLabel(sds.avg_ms_h[1]);
            const auto s19=SupplyDurationLabel(sds.avg_ms_h[2]);
            const auto s20=SupplyDurationLabel(sds.avg_ms_h[3]);
            unsigned timed=0;
            for(unsigned i=0;i<4;++i)if(SupplyDurationObserved(sds.avg_ms_h[i]))timed|=1u<<i;
            std::snprintf(line,sizeof(line),"[HITS] sim_math/supply_stages mask=0x%X trip=0x%X s10_sk=%llu(%s) s11(%s) s18_sk=%llu(%s) s19_sk=%llu(%s) s20_sk=%llu(%s) positive_duration_mask=0x%X s11_timed=%u basis=inclusive_worker_ms_per_hourly_call",
                sds.hooked_mask,sds.tripped_mask,
                static_cast<unsigned long long>(sds.skips[0]),s10.data(),s11.data(),
                static_cast<unsigned long long>(sds.skips[1]),s18.data(),
                static_cast<unsigned long long>(sds.skips[2]),s19.data(),
                static_cast<unsigned long long>(sds.skips[3]),s20.data(),timed,
                SupplyDurationObserved(sds.s11_avg_ms_h)?1u:0u);
        }
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/supply_stages unobserved");
        turbo::log::Info(line);
        turbo::modules::EngineDebloatStats ed{};
        turbo::modules::ReadEngineDebloatStats(ed);
        std::snprintf(line,sizeof(line),"[HITS] engine_debloat active=%u telemetry_hook=%u log_flush_hook=%u telemetry_suppressed=%llu log_handles_buffered=%llu log_flushes_coalesced=%llu",
            ed.active?1u:0u,ed.telemetry_hooked?1u:0u,ed.log_flush_hooked?1u:0u,
            static_cast<unsigned long long>(ed.telemetry_suppressed),
            static_cast<unsigned long long>(ed.log_handles_buffered),
            static_cast<unsigned long long>(ed.log_flushes_coalesced));
        turbo::log::Info(line);
        turbo::modules::DailyFastStats df{};
        turbo::modules::ReadDailyFastStats(df);
        if(df.hooked)std::snprintf(line,sizeof(line),"[HITS] sim_math/daily_fast hooked=1 mode=native days=%llu worker_calls=%llu range_items=%llu avg_ms_day=%.3f",
            static_cast<unsigned long long>(df.days),
            static_cast<unsigned long long>(df.worker_calls),
            static_cast<unsigned long long>(df.range_items),df.avg_ms_day);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/daily_fast unobserved");
        turbo::log::Info(line);
        turbo::modules::StockpileFastStats sp{};
        turbo::modules::ReadStockpileFastStats(sp);
        if(sp.hooked_mask)std::snprintf(line,sizeof(line),"[HITS] sim_math/stockpile_fast mask=0x%X m_calls=%llu m_zskip=%llu t_calls=%llu t_zskip=%llu mt_calls=%llu mt_skip=%llu trip=%u/%u/%u",
            sp.hooked_mask,
            static_cast<unsigned long long>(sp.mask_calls),
            static_cast<unsigned long long>(sp.mask_zero_skips),
            static_cast<unsigned long long>(sp.type_calls),
            static_cast<unsigned long long>(sp.type_zero_skips),
            static_cast<unsigned long long>(sp.match_calls),
            static_cast<unsigned long long>(sp.match_fast_skips),
            sp.mask_tripped?1u:0u,sp.type_tripped?1u:0u,sp.match_tripped?1u:0u);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/stockpile_fast unobserved");
        turbo::log::Info(line);
        uint64_t ai_c=0, ai_r=0, ai_s=0; bool ai_hook=false, ai_trip=false;
        turbo::modules::ReadAiHourlyCounters(ai_c, ai_r, ai_s, ai_hook, ai_trip);
        if(ai_hook)std::snprintf(line,sizeof(line),"[HITS] sim_math/ai_hourly calls=%llu reordered=%llu skipped_inactive=%llu canary_tripped=%u",
            static_cast<unsigned long long>(ai_c),static_cast<unsigned long long>(ai_r),
            static_cast<unsigned long long>(ai_s),ai_trip?1u:0u);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/ai_hourly unobserved");
        turbo::log::Info(line);
        turbo::modules::ParForS2LptStats s2{};
        turbo::modules::ReadParForS2LptStats(s2);
        std::snprintf(line,sizeof(line),"[HITS] sim_math/parfor_s2_lpt hooked=%u calls=%llu reordered=%llu tripped=%u",
            s2.hooked?1u:0u,static_cast<unsigned long long>(s2.calls),
            static_cast<unsigned long long>(s2.reordered),s2.tripped?1u:0u);
        turbo::log::Info(line);
        turbo::modules::AiCadenceStats aic{};
        turbo::modules::ReadAiCadenceStats(aic);
        std::snprintf(line,sizeof(line),"[HITS] ai_cadence active=%u resolved=%u full_runs=%llu minor_coalesced=%llu v4_coalesced=%llu v6_coalesced=%llu pre_coalesced=%llu wakeups=%llu canary_tripped=%u",
            aic.active?1u:0u,aic.resolved?1u:0u,
            static_cast<unsigned long long>(aic.full_runs),
            static_cast<unsigned long long>(aic.minor_coalesced),
            static_cast<unsigned long long>(aic.v4_coalesced),
            static_cast<unsigned long long>(aic.v6_coalesced),
            static_cast<unsigned long long>(aic.pre_coalesced),
            static_cast<unsigned long long>(aic.wakeups),
            aic.canary_tripped?1u:0u);
        turbo::log::Info(line);
        uint64_t wh=0, wb=0; bool whook=false, wtrip=false;
        turbo::modules::ReadWeatherFastCounters(wh, wb, whook, wtrip);
        if(whook)std::snprintf(line,sizeof(line),"[HITS] sim_math/weather_fast hits=%llu bypasses=%llu canary_tripped=%u",
            static_cast<unsigned long long>(wh),static_cast<unsigned long long>(wb),wtrip?1u:0u);
        else std::snprintf(line,sizeof(line),"[HITS] sim_math/weather_fast unobserved");
        turbo::log::Info(line);
    }
    {
        uint64_t ms=0, mc=0, mb=0;
        turbo::modules::ReadMinorAiCounters(ms, mc, mb);
        std::snprintf(line,sizeof(line),"[HITS] minor_ai skips=%llu checks=%llu bypasses=%llu",
            static_cast<unsigned long long>(ms),static_cast<unsigned long long>(mc),
            static_cast<unsigned long long>(mb));
        turbo::log::Info(line);
    }
    {
        std::snprintf(line,sizeof(line),"[HITS] telemetry subphase_prof_hooks=%u/23 mask=0x%X",
            static_cast<unsigned>(turbo::modules::TelemetrySubphaseHookCount()),
            static_cast<unsigned>(turbo::modules::TelemetrySubphaseHooksMask()));
        turbo::log::Info(line);
    }
    {
        turbo::modules::Dx11StateCacheStats dx{};
        turbo::modules::ReadDx11StateCacheStats(dx);
        uint64_t tot_draws = 0, def_draws = 0, tot_sc = 0, tot_skp = 0, tot_trm = 0;
        for (size_t i = 0; i < 4u; ++i) { tot_draws += dx.total_draws[i]; def_draws += dx.def_draws[i]; }
        for (size_t i = 0; i < static_cast<size_t>(turbo::modules::Dx11Setter::COUNT); ++i) {
            tot_sc += dx.setter_total[i];
            tot_skp += dx.setter_skipped[i];
            tot_trm += dx.setter_trimmed[i];
        }
        const double f_div = dx.frames ? static_cast<double>(dx.frames) : 1.0;
        const double sk_pct = tot_sc ? (100.0 * static_cast<double>(tot_skp) / static_cast<double>(tot_sc)) : 0.0;
        std::snprintf(line,sizeof(line),"[HITS] dx11_state_cache active=%u installed=%u def_ctx=%u frames=%llu draws_per_f=%.1f def_draws_per_f=%.1f state_total=%llu state_skipped=%llu state_trimmed=%llu skip_pct=%.2f%% smart_vsync=%u sync=%u->%u vsync_skips=%llu",
            dx.active?1u:0u,dx.installed?1u:0u,dx.deferred_contexts,
            static_cast<unsigned long long>(dx.frames),
            static_cast<double>(tot_draws)/f_div,
            static_cast<double>(def_draws)/f_div,
            static_cast<unsigned long long>(tot_sc),
            static_cast<unsigned long long>(tot_skp),
            static_cast<unsigned long long>(tot_trm),sk_pct,
            dx.smart_vsync_active?1u:0u,dx.orig_sync_interval,dx.last_sync_interval,
            static_cast<unsigned long long>(dx.vsync_skips));
        turbo::log::Info(line);
        turbo::modules::RenderAccelStats ra{};
        turbo::modules::ReadRenderAccelStats(ra);
        std::snprintf(line,sizeof(line),"[HITS] render_accel mask=0x%X active=%u gmap_calls=%llu gmap_fast_skips=%llu anim_calls=%llu anim_culled=%llu audio_calls=%llu audio_culled=%llu",
            ra.hooked_mask,ra.active?1u:0u,
            static_cast<unsigned long long>(ra.gmap_calls),
            static_cast<unsigned long long>(ra.gmap_fast_skips),
            static_cast<unsigned long long>(ra.anim_calls),
            static_cast<unsigned long long>(ra.anim_culled),
            static_cast<unsigned long long>(ra.audio_calls),
            static_cast<unsigned long long>(ra.audio_culled));
        turbo::log::Info(line);
        std::snprintf(line,sizeof(line),"[HITS] render_2d_cull hooked=%u active=%u tripped=%u calls=%llu evals=%llu culled=%llu",
            ra.r2d_hooked?1u:0u,ra.r2d_active?1u:0u,ra.r2d_tripped?1u:0u,
            static_cast<unsigned long long>(ra.r2d_calls),
            static_cast<unsigned long long>(ra.r2d_evals),
            static_cast<unsigned long long>(ra.r2d_culled));
        turbo::log::Info(line);
    }
    std::uint64_t owned[3][3]{},batches=0;
    const bool complete=turbo::modules::ReadNativeScriptCounters(owned,batches);
    const char* const kernels[]={"modifier","loc_hash","varmap"};
    for(unsigned i=0;i<3;++i){
        if(!batches)std::snprintf(line,sizeof(line),"[HITS] native_script/%s source=owned_cpu_batch scope=completed_batches host=unobserved batches=0 hits=n/a misses=n/a bypasses=n/a",kernels[i]);
        else std::snprintf(line,sizeof(line),"[HITS] native_script/%s source=owned_cpu_batch scope=completed_batches host=unobserved batches=%llu hits=%llu misses=%llu bypasses=%llu complete=%u",kernels[i],
            static_cast<unsigned long long>(batches),static_cast<unsigned long long>(owned[i][0]),static_cast<unsigned long long>(owned[i][1]),
            static_cast<unsigned long long>(owned[i][2]),unsigned(complete));
        turbo::log::Info(line);
    }
    turbo::log::Info(turbo::profile::Global().Format(turbo::profile::PhaseProfiler::PhaseCount));
    std::snprintf(line,sizeof(line),"[PERF SUMMARY] reason=%s preset=%s profile=%s last_hour_ms=%.3f last_day_ms=%.3f outside_hour_ms=%.3f paused_or_stall_ms=%.3f days_per_sec=%.4f months_per_min_30d=%.4f fps=%.2f dropped_3d_per_s=%.2f bypass_needs_restart=%d tick_complete=%d",
          reason,turbo::RuntimeConfig::PresetToString(g_diag_preset.load(std::memory_order_acquire)),
          turbo::tune::CampaignProfileName(turbo::tune::GlobalModTuner().Snapshot().profile),
          snap.last_hour_ms,snap.last_day_ms,snap.last_outside_hour_ms,
          snap.paused_or_stall_ms,snap.last_day_ms>0.0?1000.0/snap.last_day_ms:0.0,
          snap.last_day_ms>0.0?2000.0/snap.last_day_ms:0.0,snap.avg_fps,snap.dropped_3d_per_s,
          snap.bypass_needs_restart?1:0,turbo::modules::TelemetryTickCoverageComplete()?1:0);
    turbo::log::Info(line);
    turbo::log::Flush();
}

void SyncModulesAndCrashGuard(const char* phase) {
    g_diag_gen.fetch_add(1,std::memory_order_acq_rel); // invalidate in-flight comparison windows
    g_only_active.store(nullptr,std::memory_order_release);
    g_diag_preset.store(g_cfg.preset,std::memory_order_release);
    const char* single=nullptr;unsigned active_optimizations=0;
    const bool safe_fallback = g_crash_guard.IsSafeFallbackActive();
    if (g_cfg.startup_protection_unavailable || safe_fallback ||
        (g_cfg.preset==turbo::PresetMode::VanillaBypass && g_baseline_dirty)) {
        g_cfg.bench_recording=false;
    }
    turbo::modules::SetBypassNeedsRestart(g_baseline_dirty);
    auto hw_snap = g_hw_scanner.GetSnapshot();
    turbo::hw::BindMeasuredImage(hw_snap,g_pe.Identity().sha256_hex);
    turbo::modules::SetDx11StateCacheEnabled(!safe_fallback && g_cfg.Dx11StateCacheEnabled());
    turbo::modules::SetDx11SmartVsyncEnabled(!safe_fallback && g_cfg.Dx11SmartVsyncEnabled());
    turbo::modules::SetDx11StateCacheCounting(g_cfg.BenchDiagnostics() || g_cfg.XrayDiagEnabled());
    const bool want_r2d_cull = !safe_fallback && !g_cfg.startup_protection_unavailable &&
        (g_cfg.preset != turbo::PresetMode::VanillaBypass) &&
        (g_cfg.module_overrides.count("sub_render_2d_cull") == 0u || g_cfg.module_overrides.at("sub_render_2d_cull"));
    // Only startup or an explicit reapply may install hooks after a guard reset.
    if (!safe_fallback && !g_cfg.startup_protection_unavailable && !g_render_hooks_attempted) {
        g_render_hooks_attempted = true;
        turbo::modules::InitRenderAccelHooks(g_hoi4_base, g_pe, g_sigs, g_cfg.RenderAccelEnabled());
        if (!turbo::modules::InstallMainMenuObserver(g_hoi4_base, g_sigs))
            turbo::log::Warn("Main menu observer unavailable; use Insert or F8.");
    }
    turbo::modules::SetRenderAccelEnabled(!safe_fallback && g_cfg.RenderAccelEnabled());
    turbo::modules::SetRender2dCullEnabled(want_r2d_cull);

    turbo::ModuleInitContext ictx{};
    ictx.hoi4_base = g_hoi4_base;
    ictx.sigs = &g_sigs;
    ictx.hw = &hw_snap;
    ictx.cfg = &g_cfg;

    std::vector<std::string> active_ids;
    std::map<std::string, std::string> inactive_reasons;

    for (auto& m : g_registry.Modules()) {
        const auto& d = m->descriptor();
        if (!d.verified) {
            m->set_status(turbo::ModuleStatus::UnverifiedPending, m->get_diagnostic_detail());
            inactive_reasons[d.id] = "UnverifiedPending";
            continue;
        }
        if (m->get_status()==turbo::ModuleStatus::UnavailableSigMismatch||m->get_status()==turbo::ModuleStatus::AwaitingHardware||m->get_status()==turbo::ModuleStatus::InitFailed) {
            inactive_reasons[d.id]=StatusName(m->get_status());
            continue;
        }

        const bool is_telemetry = (d.category == turbo::ModuleCategory::Telemetry);
        if (safe_fallback && !is_telemetry) {
            if (m->is_initialized()) {
                auto off_cfg=g_cfg; off_cfg.preset=turbo::PresetMode::VanillaBypass;
                m->apply_runtime_config(off_cfg,&hw_snap);
            }
            m->set_status(turbo::ModuleStatus::DisabledByCrashGuard, "Safe Fallback active");
            inactive_reasons[d.id] = "DisabledByCrashGuard (Safe Fallback)";
            continue;
        }
        const auto health=turbo::health::GlobalGuard().Get(d.id);
        if (turbo::OptimizerBlocked(d,g_crash_guard.IsQuarantined(d.id),health.status!=turbo::health::GuardStatus::Normal)) {
            if (m->is_initialized()) {
                turbo::RuntimeConfig off_cfg = g_cfg;
                off_cfg.preset = turbo::PresetMode::VanillaBypass;
                m->apply_runtime_config(off_cfg, &hw_snap);
            }
            const auto key=health.status==turbo::health::GuardStatus::Regressed?turbo::i18n::TextKey::GuardRegressed:turbo::i18n::TextKey::GuardQuarantined;
            const std::string why=std::string(turbo::i18n::Tr(key))+(health.reason.empty()?std::string():": "+health.reason);
            m->set_status(turbo::ModuleStatus::DisabledByCrashGuard,why);inactive_reasons[d.id]=why;
            continue;
        }

        // Always keep Telemetry hook installed if sig matched (0 overhead when bench_recording=false)
        const bool want_init = is_telemetry ? true : g_cfg.ShouldModuleBeEnabled(d);
        const bool want_enabled = g_cfg.ShouldModuleBeEnabled(d);

        if (want_init && !m->is_initialized()) {
            if (!d.requires_restart || phase == std::string("init")) {
                if (!is_telemetry) {
                    g_baseline_dirty=true; // partial initialization may also have installed work
                    turbo::modules::SetBypassNeedsRestart(true);
                }
                if (m->init(ictx)) {
                    m->set_initialized(true);
                } else {
                    const auto effective=turbo::RejectedModuleStatus(m->get_status());
                    if(effective!=m->get_status())m->set_status(effective,m->get_diagnostic_detail());
                    inactive_reasons[d.id] = std::string(StatusName(effective)) + ": " + m->get_diagnostic_detail();
                    continue;
                }
            } else {
                m->set_status(turbo::ModuleStatus::DisabledByUser, "Restart required to activate");
                inactive_reasons[d.id] = "RestartRequired";
                continue;
            }
        }

        if (m->is_initialized()) {
            m->apply_runtime_config(g_cfg, &hw_snap);
            if (is_telemetry) {
                m->set_status(turbo::ModuleStatus::Active,
                              want_enabled ? "Recording CSV benchmark" : "Hourly timer ready; CSV OFF");
                if (want_enabled) active_ids.emplace_back(d.id);
                else inactive_reasons[d.id] = "TelemetryIdle";
            } else if (want_enabled) {
                ++active_optimizations;single=d.id;
                m->set_status(turbo::ModuleStatus::Active, "Active");
                active_ids.emplace_back(d.id);
            } else {
                const char* msg = d.requires_restart
                    ? "Bypassed at runtime (restart for pure vanilla)"
                    : "Disabled by preset/user";
                m->set_status(turbo::ModuleStatus::DisabledByUser, msg);
                inactive_reasons[d.id] = (g_cfg.preset == turbo::PresetMode::VanillaBypass)
                    ? "DisabledByVanillaBypass"
                    : "DisabledByPreset";
            }
        } else {
            m->set_status(turbo::ModuleStatus::DisabledByUser, "Disabled by preset/user");
            inactive_reasons[d.id] = (g_cfg.preset == turbo::PresetMode::VanillaBypass)
                ? "DisabledByVanillaBypass"
                : "DisabledByPreset";
        }
    }

    g_only_active.store(active_optimizations==1?single:nullptr,std::memory_order_release);
    g_diag_gen.fetch_add(1,std::memory_order_release);
    g_recorded_workload_valid=g_cfg.bench_recording;if(g_recorded_workload_valid)g_recorded_workload=g_cfg;
    if(!g_crash_guard.UpdateActiveModules(active_ids, inactive_reasons, g_cfg.last_changed_module))turbo::log::Warn("Crash Guard: module status was NOT persisted.");
    LogModuleStatusTable(phase);
    turbo::log::Flush();
}

void ApplyCurrentConfigToModules() {
    // End the old measurement before applying changed settings; ordinary UI changes
    // (language, HUD, hotkey) are not a change of benchmark workload.
    const bool incompatible=g_recorded_workload_valid&&g_cfg.bench_recording&&!turbo::SameBenchmarkWorkload(g_recorded_workload,g_cfg);
    if(incompatible){turbo::modules::InvalidateRecordingForConfigChange();g_cfg.bench_recording=false;}
    SyncModulesAndCrashGuard("reconfig");
    if(incompatible)turbo::modules::SetTelemetryRecording(false,nullptr);
}

turbo::HealthResetOutcome ResetHealth(){
    if(!SaveGuardCold(true))return turbo::ResetOutcome(false,false); // leave the second store alone
    const bool ok=g_crash_guard.ResetSafeFallback();g_guard_pending.store(true,std::memory_order_release);
    return turbo::ResetOutcome(true,ok);
}
void PollGuard(){
    using namespace turbo;
    if(g_shutting_down.load(std::memory_order_acquire))return;
    if(!g_guard_pending.load(std::memory_order_acquire)||
       !g_guard_pending.exchange(false,std::memory_order_acq_rel)){DrainGuardSave();return;}
    // A maintenance tick is DEFENSIVE ONLY: no init/probes/registration; a
    // reset leaves stopped modules bypassed until an explicit config action.
    g_diag_gen.fetch_add(1,std::memory_order_acq_rel);
    struct Finish {~Finish(){g_diag_gen.fetch_add(1,std::memory_order_release);}} finish;
    g_only_active.store(nullptr,std::memory_order_release);
    const auto hw=g_hw_scanner.GetSnapshot();const bool fallback=g_crash_guard.IsSafeFallbackActive();
    auto off=g_cfg;off.preset=PresetMode::VanillaBypass;off.bench_recording=false;off.module_overrides.clear();
    std::vector<std::string> active;std::map<std::string,std::string> inactive;
    const char* only=nullptr;unsigned count=0;bool end_recording=false;
    for(auto& m:g_registry.Modules()){
        const auto& d=m->descriptor();
        const auto h=health::GlobalGuard().Get(d.id);
        const bool blocked=h.status!=health::GuardStatus::Normal||fallback||g_crash_guard.IsQuarantined(d.id);
        const auto action=GuardOnlyAction(d,m->get_status(),m->is_initialized(),blocked);
        if(action==GuardMaintenance::DisableRunning){
            // Invalidate the captured mode without waiting for a file flush, then
            // apply the protective disable immediately. Only completed old rows survive.
            if(!end_recording&&g_cfg.bench_recording){modules::InvalidateRecordingForConfigChange();g_cfg.bench_recording=false;g_recorded_workload_valid=false;end_recording=true;}
            m->apply_runtime_config(off,&hw);
        }
        if(action==GuardMaintenance::DisableRunning||action==GuardMaintenance::MarkBlocked){
            const auto key=h.status==health::GuardStatus::Regressed?i18n::TextKey::GuardRegressed:i18n::TextKey::GuardQuarantined;
            m->set_status(ModuleStatus::DisabledByCrashGuard,std::string(i18n::Tr(key))+(h.reason.empty()?"":": "+h.reason));
        }else if(action==GuardMaintenance::ClearLabel){m->set_status(ModuleStatus::DisabledByUser,"Guard reset; reapply preset to enable");}
        if(m->get_status()==ModuleStatus::Active&&(d.category!=ModuleCategory::Telemetry||g_cfg.bench_recording)){
            active.emplace_back(d.id);if(d.category!=ModuleCategory::Telemetry){++count;only=d.id;}
        }else inactive[d.id]=StatusName(m->get_status());
    }
    g_only_active.store(count==1?only:nullptr,std::memory_order_release);
    if(end_recording)modules::SetTelemetryRecording(false,nullptr);
    if(!g_crash_guard.UpdateActiveModules(active,inactive,g_cfg.last_changed_module))turbo::log::Warn("Crash Guard: module status was NOT persisted.");
    log::Info("[GUARD] Applied protective state on owner thread; no modules activated.");
    DrainGuardSave();
}

void InitCoreInternal() {
    // Detours and worker callbacks must remain mapped for the host lifetime.
    HMODULE pinned = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(&InitCoreInternal), &pinned)) return;
    bool expected = false;
    if (!g_initialized.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }

    turbo::xray::MarkProcessInitStart();
    turbo::storage::EnsureDirectories();
    turbo::log::Init(turbo::storage::GetCoreLogPath());
    turbo::log::Info("=== ClausewitzX initializing (outside Loader Lock) ===");

    if(!g_cfg.LoadFromDisk() && !turbo::storage::DefinitelyMissingW(turbo::storage::GetConfigPath())) {
        g_cfg.startup_protection_unavailable=true;
        g_cfg.preset=turbo::PresetMode::VanillaBypass; g_cfg.bench_recording=false;
        turbo::log::Warn("Existing config unreadable/invalid: optimization presets are OFF; original file preserved.");
    }
    g_baseline_dirty = g_cfg.preset!=turbo::PresetMode::VanillaBypass;
    turbo::i18n::SetLanguage(g_cfg.language);
    if(!g_cfg.last_repair_backup.empty())turbo::log::Warn(turbo::i18n::Tr(turbo::i18n::TextKey::ConfigRepaired));
    const auto startup_cpu=turbo::hw::ReadStartupCpuIdentity(); // synchronous CPU topology alone, before background RAM work
    const auto cpu_key=startup_cpu.Ready()?startup_cpu.signature:0;
    if(cpu_key){
        const auto& t=startup_cpu.observation.topology;char cpu[220]{};
        std::snprintf(cpu,sizeof(cpu),"[HW] startup CPU ready: physical=%u logical=%u P=%u E=%u L3=%uKiB class=%s workers=%u; CPU identity is not program verification",
            t.physical,t.logical,t.p_cores,t.e_cores,t.l3_kb,turbo::hw::CpuClassName(startup_cpu.policy.cpu_class),startup_cpu.policy.worker_cap);
        turbo::log::Info(cpu);
    }else turbo::log::Warn("[HW] startup CPU topology unavailable; no recommendation from this snapshot");
    auto& guard=turbo::health::GlobalGuard();
    const auto guard_path=GuardPath();
    const bool prior_guard_missing=turbo::storage::DefinitelyMissingW(guard_path.wstring());
    if(cpu_key){const auto key=std::to_string(cpu_key);
        if(!guard.Load(guard_path,key)){
            if(prior_guard_missing)guard.SetHardware(key);
            else g_cfg.startup_protection_unavailable=true;
        }
        if(guard.Stale())turbo::log::Warn("[GUARD] hardware changed: previous recommendations are stale");
    }else if(!prior_guard_missing)g_cfg.startup_protection_unavailable=true;
    if(g_cfg.startup_protection_unavailable){
        // Do NOT overwrite g_cfg.preset so saving language/update settings preserves user's preset.
        g_cfg.bench_recording=false;
        turbo::log::Warn("[GUARD] Startup protection/config unavailable; existing files and preset retained, no optimizer admission.");
    }
    turbo::log::Info("[GUARD] Live workload build/save/protocol not attested; timing comparisons are diagnostic only.");

    wchar_t exe_path[1024]{};
    GetModuleFileNameW(nullptr, exe_path, 1024);
    g_hoi4_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    g_pe.InitFromModule(g_hoi4_base, exe_path);

    if (g_cfg.XrayDiagEnabled()) {
        turbo::xray::InitEarlyBootIat(g_hoi4_base);
    }

    turbo::modules::RegisterAllModules(g_registry);
    turbo::modules::BindGuardDayObserver(&ObserveGuardDay);
    turbo::modules::BindTelemetryCallbacks(&LogHitCounters,&ReadModuleRates);

    std::vector<std::string> candidates;
    for (const auto& m : g_registry.Modules()) {
        if (g_cfg.ShouldModuleBeEnabled(m->descriptor())) {
            candidates.emplace_back(m->descriptor().id);
        }
    }

    const auto cg_state = g_crash_guard.BeginSession(
        g_pe.Identity().sha256_hex, candidates, g_cfg.last_changed_module);
    g_crash_guard.InstallExceptionFilter(g_cfg.enable_minidumps);

    if (!cg_state.safe_fallback_active && (g_cfg.Dx11StateCacheEnabled() || g_cfg.XrayDiagEnabled())) {
        turbo::modules::SetDx11StateCacheEnabled(g_cfg.Dx11StateCacheEnabled());
        turbo::modules::SetDx11StateCacheCounting((g_cfg.bench_recording ? g_cfg.BenchDiagnostics() : turbo::perf::Enabled()) || g_cfg.XrayDiagEnabled());
        turbo::modules::SetDx11SmartVsyncEnabled(g_cfg.Dx11SmartVsyncEnabled());
    }

    if (cg_state.safe_fallback_active) {
        turbo::log::Warn("Crash Guard SAFE FALLBACK active — heavy hooks skipped; diagnostic UI remains active.");
    } else if (g_crash_guard.HadCrashOnPreviousLaunch()) {
        turbo::log::Warn(std::string("Crash Guard previous exit: ") + cg_state.last_crash_reason);
    }

    // Start non-blocking background update check (does not delay game boot).
    turbo::updater::Initialize(exe_path, g_cfg.update_manifest_url,
                               g_cfg.skipped_update_version, g_cfg.auto_check_updates);

    // Start non-blocking background HW & mod scan immediately
    g_hw_scanner.StartAsyncWithCpu(startup_cpu,g_pe.Identity().file_version, g_pe.Identity().sha256_hex,
                            false, turbo::storage::GetHwProfilePath());

    // Resolve 0-RVA signatures (outside Loader Lock!)
    turbo::sig::ResolveHoi4Signatures(g_pe, turbo::storage::GetSigCachePath(), g_sigs);
    g_registry.ProbeAll(g_sigs);
    g_hw_scanner.SetSignatureStageDone();

    LogProbeReport();
    if (g_cfg.XrayDiagEnabled()) {
        turbo::xray::InitRuntimeHooks(g_hoi4_base, g_pe, g_sigs);
    }
    SyncModulesAndCrashGuard("init");

    // Bind & install DX11 Dear ImGui overlay
    turbo::ui::OverlayContext octx{};
    octx.config = &g_cfg;
    octx.registry = &g_registry;
    octx.crash_guard = &g_crash_guard;
    octx.scanner = &g_hw_scanner;
    octx.exe_version = g_pe.Identity().file_version;
    octx.exe_sha256 = g_pe.Identity().sha256_hex;
    octx.on_apply_config = &ApplyCurrentConfigToModules;
    octx.on_reset_health=&ResetHealth;octx.on_poll_health=&PollGuard;
    turbo::ui::SetCleanExitCallback([]() noexcept { g_crash_guard.MarkCleanExitIfNoException(); });
    turbo::ui::BindOverlayContext(octx);
    turbo::ui::InstallDx11Hook();

    if (!g_cfg.first_run_completed || cg_state.safe_fallback_active || g_crash_guard.HadCrashOnPreviousLaunch()) {
        turbo::ui::SetOverlayVisible(true);
    }

    // 45-second stabilization timer marks Crash Guard clean automatically
    const bool recovery_boot = cg_state.safe_fallback_active || g_cfg.startup_protection_unavailable ||
                               g_crash_guard.HadCrashOnPreviousLaunch();
    g_stabilize_thread = std::thread([recovery_boot]() {
        for (int i = 0; i < 450; ++i) {
            if (g_shutting_down.load(std::memory_order_acquire)) return;
            Sleep(100);
        }
        if(g_crash_guard.MarkStable()){
            turbo::log::Info("Crash Guard: 45s stability window passed - session marked clean.");
            if (!recovery_boot && !g_crash_guard.IsSafeFallbackActive() &&
                !g_shutting_down.load(std::memory_order_acquire))
                turbo::updater::MarkCurrentBootHealthy();
        }
        else turbo::log::Warn("Crash Guard: stability window elapsed; clean state was NOT saved.");
    });

    turbo::log::Flush();
}

void ShutdownCoreInternal() {
    if (!g_initialized.load(std::memory_order_acquire)) return;
    if (g_shutting_down.exchange(true, std::memory_order_acq_rel)) return;
    LogHitCounters("shutdown");
    turbo::xray::DumpReport("shutdown");
    turbo::modules::BindGuardDayObserver(nullptr);
    {std::lock_guard completed(g_guard_publish_mu);} // drain an already-entered publisher
    const bool guard_persisted=DrainGuardSave(true);
    turbo::tune::Global().Stop();
    turbo::updater::Shutdown();
    if (g_stabilize_thread.joinable()) g_stabilize_thread.join();
    g_hw_scanner.Wait();
    turbo::ui::ShutdownDx11Hook();
    turbo::modules::ShutdownRenderAccelHooks();
    g_registry.ShutdownAll();
    turbo::xray::Shutdown();
    turbo::hooks::Shutdown();
    const bool crash_persisted=g_crash_guard.MarkStable();
    g_crash_guard.UninstallExceptionFilter();
    if(guard_persisted&&crash_persisted)turbo::log::Info("=== ClausewitzX shutdown clean ===");
    else turbo::log::Warn("Shutdown completed; the latest protective state was NOT saved.");
    if(!turbo::log::Shutdown())OutputDebugStringW(L"ClausewitzX: final log write/flush not confirmed.\n");
    g_initialized.store(false, std::memory_order_release);
}

} // namespace

extern "C" {
__declspec(dllexport) void __cdecl ClausewitzX_Initialize() {
    InitCoreInternal();
}

__declspec(dllexport) void __cdecl ClausewitzX_Shutdown() {
    ShutdownCoreInternal();
}
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
    } else if (reason == DLL_PROCESS_DETACH) {
        // Do not acquire locks, flush files or wait for workers in DllMain.
        g_shutting_down.store(true, std::memory_order_release);
    }
    return TRUE;
}
