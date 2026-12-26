#pragma once
#include "i18n.h"
#include "module_interface.h"
#include <cstdint>
#include <atomic>
#include <charconv>
#include <limits>
#include <mutex>
#include <map>
#include <string>
#include <string_view>
#include <cstring>

namespace turbo {

// Cold, owner-thread reconciliation. This vocabulary intentionally contains no
// "activate" operation: a reset removes a label, never enables optional work.
enum class HealthResetOutcome { NoneSaved, GuardOnly, BothSaved };
constexpr HealthResetOutcome ResetOutcome(bool guard,bool crash) noexcept {
    return !guard?HealthResetOutcome::NoneSaved:(crash?HealthResetOutcome::BothSaved:HealthResetOutcome::GuardOnly);
}
constexpr ModuleStatus RejectedModuleStatus(ModuleStatus observed) noexcept {
    return observed==ModuleStatus::UnavailableSigMismatch||observed==ModuleStatus::UnverifiedPending||observed==ModuleStatus::AwaitingHardware?observed:ModuleStatus::InitFailed;
}
constexpr bool OptimizerBlocked(const ModuleDescriptor& d,bool crash,bool regression) noexcept {
    return d.category!=ModuleCategory::Telemetry && (crash || regression);
}
enum class GuardMaintenance { NoChange, DisableRunning, MarkBlocked, ClearLabel };
constexpr GuardMaintenance GuardOnlyAction(const ModuleDescriptor& d,ModuleStatus status,bool initialized,bool blocked) noexcept {
    if(!d.verified||d.category==ModuleCategory::Telemetry||status==ModuleStatus::UnavailableSigMismatch||
       status==ModuleStatus::InitFailed||status==ModuleStatus::AwaitingHardware||status==ModuleStatus::UnverifiedPending)return GuardMaintenance::NoChange;
    if(!blocked)return status==ModuleStatus::DisabledByCrashGuard?GuardMaintenance::ClearLabel:GuardMaintenance::NoChange;
    if(status==ModuleStatus::DisabledByCrashGuard)return GuardMaintenance::NoChange;
    return status==ModuleStatus::Active&&initialized?GuardMaintenance::DisableRunning:GuardMaintenance::MarkBlocked;
}

// A measurement only marks the state dirty. The owner takes a snapshot before
// Free-form labels and day IDs alone are not verified workload fingerprints.
inline bool HasComparableWorkloadProof(std::string_view build,std::string_view save,std::string_view protocol) noexcept {
    return !build.empty()&&!save.empty()&&!protocol.empty();
}
//
// persistence; a newer request made during the write remains pending.
inline std::string GuardWindowScope(std::string_view cohort,std::uint64_t first,std::uint64_t last){
    if(cohort.empty()||cohort.size()>48||!first||last<first||last-first!=4)return {};
    return std::string(cohort)+".d"+std::to_string(first)+"-"+std::to_string(last);
}
// Match the recorded range itself, not day mod 5. This avoids comparing different
// days, and finds the only persisted baseline even after I/O shifted its boundary.
inline unsigned GuardCandidateSlot(std::string_view cohort,std::string_view baseline,std::uint64_t day,unsigned gathered) noexcept {
    constexpr unsigned skip=5;if(cohort.empty()||!baseline.starts_with(cohort))return skip;
    baseline.remove_prefix(cohort.size());if(!baseline.starts_with(".d"))return skip;baseline.remove_prefix(2);
    const auto dash=baseline.find('-');if(dash==std::string_view::npos||!dash||dash+1>=baseline.size())return skip;
    std::uint64_t first=0,last=0;const char* start=baseline.data();const char* end=start+baseline.size();
    const auto a=std::from_chars(start,start+dash,first),b=std::from_chars(start+dash+1,end,last);
    if(a.ec!=std::errc{}||b.ec!=std::errc{}||a.ptr!=start+dash||b.ptr!=end||!first||last<first||last-first!=4||day<first||day>last)return skip;
    const auto slot=static_cast<unsigned>(day-first);return slot==0||slot==gathered?slot:skip;
}
// Reset has already published an odd I/O epoch. Cross the publisher lock so a
// pre-reset observation cannot commit after the clear. Never hold it during I/O.
inline void WaitForEarlierGuardPublications(std::mutex& publisher){std::lock_guard barrier(publisher);}
class GuardSaveIntent {
    std::atomic<bool> dirty_{false};
    std::mutex writer_;std::int64_t retry_at_=0;
public:
    void Request() noexcept {dirty_.store(true,std::memory_order_release);}
    bool Pending() const noexcept {return dirty_.load(std::memory_order_acquire);}
    bool Take() noexcept {return Pending()&&dirty_.exchange(false,std::memory_order_acq_rel);}
    template<class Save> bool Drain(bool force,std::int64_t now,Save save){
        if(!force&&!Pending())return true;
        std::lock_guard single(writer_); // force ALWAYS waits, even after another writer took dirty
        if(!Pending())return true;
        if(!force&&now<retry_at_)return false;
        if(!Take())return true;
        bool ok=false;try{ok=save();}catch(...){ok=false;}
        if(!ok){retry_at_=now>(std::numeric_limits<std::int64_t>::max)()-5000?(std::numeric_limits<std::int64_t>::max)():now+5000;Request();}
        else retry_at_=0;
        return ok;
    }
};

struct RuntimeConfig {
    i18n::Language language = i18n::Language::RU;
    bool first_run_completed = false;
    PresetMode preset = PresetMode::Turbo; // Default new config: Performance

    bool auto_show_main_menu = true;
    bool show_hud = false; // 0 idle ImGui draws by default; toggle in F8 anytime
    uint32_t toggle_hotkey = 0x2D; // VK_INSERT
    bool enable_minidumps = true;
    bool auto_check_updates = true;
    bool updater_relaunch = true;
    std::string update_manifest_url;
    std::string skipped_update_version;
    bool bench_recording = false;
    // CSV timings remain enabled in a lean run. Existing recordings retain diagnostics.
    bool BenchDiagnostics() const noexcept {
        if (!bench_recording) return false;
        const auto it = module_overrides.find("sub_bench_diagnostics");
        return it == module_overrides.end() || it->second;
    }
    bool allow_experimental = false; // Required in Custom for explicit experiments. Verification remains mandatory.
    bool enable_phase_profiler = false; // Opt-in deep 16-subphase [PROF] hooks (symmetric when enabled, 0 hooks when off)
    uint32_t phase_leaf_period = 128;   // 128 or 256 leaf sampling cadence
    std::string bench_case; // optional bounded ASCII A/B label, emitted in CSV

    // Solo Balanced/Turbo tunables
    uint32_t speed5_idle_timeout_ms = 350;
    uint32_t speed5_idle_3d_interval_ms = 125;
    uint32_t weather_stride_hours = 4;
    uint32_t scripted_gui_stale_ms = 250;
    uint32_t trigger_cache_ttl_hours = 1;
    uint32_t minor_ai_stride_hours = 12;

    // A/B overrides on normal presets; never override bypass, verification or Safe MP gate.
    std::map<std::string, bool> module_overrides;
    std::string last_changed_module;
    std::wstring last_repair_backup; // transient; never committed to JSON
    bool startup_protection_unavailable=false; // transient; no optimizer admission when protection is unreadable
    // Owner-thread state: copies retain the snapshot they were derived from.
    // These are not persisted configuration fields.
    mutable std::wstring loaded_path;
    mutable std::string loaded_bytes;
    mutable bool loaded_snapshot=false;

    // bits 1/2/4 represent only the owned modifier/lookup/variable inputs, not module descriptors.
    unsigned OwnedScriptExperimentMask() const;
    // Promoted proven subhook control: active across Safe/Balanced/Turbo/Custom
    // whenever parent module is enabled; respects explicit module_overrides[subkey].
    bool SubhookEnabled(const ModuleDescriptor& parent, const char* subkey,
                        bool default_when_parent_on = true) const noexcept;
    // Per-subhook bisect control: strictly requires Custom + allow_experimental + parent enabled
    // (unless require_parent_override==false, e.g. experimental subhooks on an already-safe module).
    bool ExperimentalSubhookEnabled(const ModuleDescriptor& parent, const char* subkey,
                                    bool default_when_parent_on = true) const noexcept;
    // Subhook mask for mod_scripts_mod: bit0=modifier, bit1=lochash, bit2=varmap.
    uint32_t ScriptsSubhookMask(const ModuleDescriptor& parent) const noexcept;
    // True when deep 23-subphase PhaseProfiler hooks are explicitly requested.
    bool DeepPhaseProfilerEnabled() const noexcept;
    // DX11 redundant immediate-context state-call filter: ON by default in Safe/Balanced/Turbo/Custom
    // (100% MP-Safe / Zero-OOS, 0 dropped 3D frames), strictly OFF in VanillaBypass.
    bool Dx11StateCacheEnabled() const noexcept;
    // Smart VSync (SyncInterval=0 in windowed/borderless or ALLOW_TEARING): opt-in only
    // via sub_dx11_smart_vsync (default OFF on all presets so CPU-bound PCs keep clean pacing).
    bool Dx11SmartVsyncEnabled() const noexcept;
    // Safe 3D render acceleration (gmap_sub_15 + offscreen entity/particle stride, 0 dropped frames):
    // ON by default in Balanced/Turbo, OFF in Safe/VanillaBypass.
    bool RenderAccelEnabled() const noexcept;
    // Changes gameplay. Requires Custom + allow_experimental + explicit opt-in.
    bool SmartAiCadenceEnabled() const noexcept;
    // Read-only X-Ray diagnostics (sub_xray_diag: true). 0 overhead when omitted/false.
    bool XrayDiagEnabled() const noexcept;
    bool CanOverride(const ModuleDescriptor& d) const noexcept {
        if(!d.verified || startup_protection_unavailable || d.category==ModuleCategory::Telemetry)return false;
        if(preset==PresetMode::Custom)return d.preset_mask!=PresetMask::None || allow_experimental;
        // Opt-in toggle for speed-5 idle rendering throttle on Balanced/Turbo
        // (remains OFF by default in all presets and strictly blocked on Safe/VanillaBypass).
        if(d.id && std::strcmp(d.id,"balanced_speed5_render_decouple")==0 &&
           (preset==PresetMode::Balanced || preset==PresetMode::Turbo))return true;
        return d.preset_mask!=PresetMask::None &&
            ((preset==PresetMode::Safe && d.mp_safe) || preset==PresetMode::Balanced || preset==PresetMode::Turbo);
    }
    bool ShouldModuleBeEnabled(const ModuleDescriptor& desc) const;
    static const char* PresetToString(PresetMode p);
    static PresetMode PresetFromString(const std::string& s);

    bool LoadFromDisk();
    bool SaveToDisk() const;
    bool LoadFromPath(const std::wstring& path);
    bool SaveToPath(const std::wstring& path) const;
};

// Cold only: language/recording controls do not change the measured workload; HUD visibility settings can.
inline bool SameBenchmarkWorkload(const RuntimeConfig& a,const RuntimeConfig& b){
    return a.preset==b.preset&&a.allow_experimental==b.allow_experimental&&
        a.enable_phase_profiler==b.enable_phase_profiler&&a.phase_leaf_period==b.phase_leaf_period&&
        a.bench_case==b.bench_case&&a.module_overrides==b.module_overrides&&
        a.auto_show_main_menu==b.auto_show_main_menu&&a.show_hud==b.show_hud&&
        a.speed5_idle_timeout_ms==b.speed5_idle_timeout_ms&&a.speed5_idle_3d_interval_ms==b.speed5_idle_3d_interval_ms&&
        a.weather_stride_hours==b.weather_stride_hours&&a.scripted_gui_stale_ms==b.scripted_gui_stale_ms&&
        a.trigger_cache_ttl_hours==b.trigger_cache_ttl_hours&&a.minor_ai_stride_hours==b.minor_ai_stride_hours;
}
} // namespace turbo
