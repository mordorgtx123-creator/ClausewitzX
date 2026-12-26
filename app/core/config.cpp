#include "config.h"
#include "json_mini.h"
#include "auto_repair.h"
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "storage.h"
#endif
#include <filesystem>
#include <algorithm>

namespace turbo {

const char* RuntimeConfig::PresetToString(PresetMode p) {
    switch (p) {
        case PresetMode::Safe:          return "safe";
        case PresetMode::Balanced:      return "balanced";
        case PresetMode::Turbo:         return "turbo";
        case PresetMode::Custom:        return "custom";
        case PresetMode::VanillaBypass: return "vanilla_bypass";
    }
    return "vanilla_bypass";
}

PresetMode RuntimeConfig::PresetFromString(const std::string& s) {
    if (s == "safe") return PresetMode::Safe;
    if (s == "balanced")       return PresetMode::Balanced;
    if (s == "turbo")          return PresetMode::Turbo;
    if (s == "custom")         return PresetMode::Custom;
    if (s == "vanilla_bypass") return PresetMode::VanillaBypass;
    return PresetMode::VanillaBypass; // unknown named preset cannot silently enable work
}

unsigned RuntimeConfig::OwnedScriptExperimentMask() const {
    if(startup_protection_unavailable || preset!=PresetMode::Custom || !allow_experimental)return 0;
    constexpr const char* keys[]={"native_script_modifier","native_script_loc_hash","native_script_varmap"};
    unsigned mask=0;
    for(unsigned i=0;i<3;++i){
        const auto it=module_overrides.find(keys[i]);
        if(it!=module_overrides.end() && it->second)mask|=1u<<i;
    }
    return mask;
}

bool RuntimeConfig::SubhookEnabled(const ModuleDescriptor& parent, const char* subkey,
                                   bool default_when_parent_on) const noexcept {
    if(startup_protection_unavailable || preset==PresetMode::VanillaBypass)return false;
    if(!ShouldModuleBeEnabled(parent))return false;
    if(!subkey || !subkey[0])return default_when_parent_on;
    const auto it=module_overrides.find(subkey);
    return it!=module_overrides.end() ? it->second : default_when_parent_on;
}

bool RuntimeConfig::ExperimentalSubhookEnabled(const ModuleDescriptor& parent, const char* subkey,
                                               bool default_when_parent_on) const noexcept {
    if(startup_protection_unavailable || preset!=PresetMode::Custom || !allow_experimental)return false;
    if(!ShouldModuleBeEnabled(parent))return false;
    if(!subkey || !subkey[0])return default_when_parent_on;
    const auto it=module_overrides.find(subkey);
    return it!=module_overrides.end() ? it->second : default_when_parent_on;
}

uint32_t RuntimeConfig::ScriptsSubhookMask(const ModuleDescriptor& parent) const noexcept {
    if(!ShouldModuleBeEnabled(parent) || preset!=PresetMode::Custom || !allow_experimental)return 0;
    uint32_t mask=0;
    if(ExperimentalSubhookEnabled(parent,"sub_scripts_modifier",true))mask|=1u;
    if(ExperimentalSubhookEnabled(parent,"sub_scripts_lochash",true))mask|=2u;
    if(ExperimentalSubhookEnabled(parent,"sub_scripts_varmap",true))mask|=4u;
    return mask;
}

bool RuntimeConfig::DeepPhaseProfilerEnabled() const noexcept {
    if(startup_protection_unavailable)return false;
    if(enable_phase_profiler)return true;
    const auto it=module_overrides.find("sub_telemetry_deep_prof");
    return it!=module_overrides.end() && it->second;
}

bool RuntimeConfig::Dx11StateCacheEnabled() const noexcept {
    if(startup_protection_unavailable || preset==PresetMode::VanillaBypass)return false;
    const auto it=module_overrides.find("sub_dx11_state_cache");
    return it!=module_overrides.end() ? it->second : true;
}

bool RuntimeConfig::Dx11SmartVsyncEnabled() const noexcept {
    if(startup_protection_unavailable || preset==PresetMode::VanillaBypass)return false;
    const auto it=module_overrides.find("sub_dx11_smart_vsync");
    if(it!=module_overrides.end())return it->second;
    return preset==PresetMode::Balanced || preset==PresetMode::Turbo;
}

bool RuntimeConfig::RenderAccelEnabled() const noexcept {
    if(startup_protection_unavailable || preset==PresetMode::VanillaBypass)return false;
    const auto it=module_overrides.find("sub_render_map_anim_fast");
    if(it!=module_overrides.end())return it->second;
    return preset==PresetMode::Balanced || preset==PresetMode::Turbo;
}

bool RuntimeConfig::SmartAiCadenceEnabled() const noexcept {
    if(startup_protection_unavailable || preset==PresetMode::VanillaBypass)return false;
    // Changing AI execution frequency is a gameplay experiment, even on speed 5.
    if(preset!=PresetMode::Custom || !allow_experimental)return false;
    const auto it=module_overrides.find("sub_turbo_smart_ai_cadence");
    return it!=module_overrides.end() && it->second;
}

bool RuntimeConfig::XrayDiagEnabled() const noexcept {
    if(startup_protection_unavailable)return false;
    const auto it=module_overrides.find("sub_xray_diag");
    return it!=module_overrides.end() && it->second;
}

bool RuntimeConfig::ShouldModuleBeEnabled(const ModuleDescriptor& desc) const {
    // Iron Invariant #2: unverified modules are NEVER enabled by default or presets.
    if (!desc.verified || startup_protection_unavailable) {
        return false;
    }

    if (desc.category == ModuleCategory::Telemetry) {
        return bench_recording;
    }

    if (!CanOverride(desc)) return false;
    // Custom is the explicitly opted-in Solo A/B mode; default only to MP-safe Safe entries.
    if(preset==PresetMode::Custom){
        const auto it=module_overrides.find(desc.id);
        return it!=module_overrides.end()?it->second:desc.mp_safe && (desc.preset_mask&PresetMask::Safe)!=0;
    }
    // A/B overrides never outrank the hard bypass, verification or MP gate.
    const auto it = module_overrides.find(desc.id);
    if (it != module_overrides.end()) return it->second;

    uint32_t bit = PresetMask::Safe;
    if (preset == PresetMode::Balanced) bit = PresetMask::Balanced;
    else if (preset == PresetMode::Turbo) bit = PresetMask::Turbo;
    return (desc.preset_mask & bit) != 0;
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
bool RuntimeConfig::LoadFromDisk() {
    return LoadFromPath(storage::GetConfigPath());
}

bool RuntimeConfig::SaveToDisk() const {
    return SaveToPath(storage::GetConfigPath());
}

#else
// Test binaries never discover or mutate the live configuration.
bool RuntimeConfig::LoadFromDisk() { return false; }
bool RuntimeConfig::SaveToDisk() const { return false; }
#endif

bool RuntimeConfig::LoadFromPath(const std::wstring& path) {
    last_repair_backup.clear();
    std::string raw;
    json::Value root;
    const auto repaired=health::RepairConfigSnapshot(path,raw,root,false);
    if(!repaired.ok())return false;
    last_repair_backup=repaired.backup.wstring();

    language = i18n::LanguageFromCode(root.GetString("language", "ru"));
    first_run_completed = root.GetBool("first_run_completed", false);
    preset = PresetFromString(root.GetString("preset", "turbo"));

    auto_show_main_menu = root.GetBool("auto_show_main_menu", true);
    show_hud = root.GetBool("show_hud", false);
    toggle_hotkey = static_cast<uint32_t>(std::clamp<int64_t>(root.GetInt("toggle_hotkey", 0x2D), 0x08, 0xFE));
    enable_minidumps = root.GetBool("enable_minidumps", true);
    auto_check_updates = root.GetBool("auto_check_updates", true);
    updater_relaunch = root.GetBool("updater_relaunch", true);
    update_manifest_url = root.GetString("update_manifest_url", "");
    skipped_update_version = root.GetString("skipped_update_version", "");
    bench_recording = root.GetBool("bench_recording", false);
    allow_experimental = root.GetBool("allow_experimental",false); // only a literal JSON true can opt in
    enable_phase_profiler = root.GetBool("enable_phase_profiler", false);
    {
        const auto p = root.GetInt("phase_leaf_period", 128);
        phase_leaf_period = (p == 256) ? 256u : 128u;
    }
    bench_case=root.GetString("bench_case","");
    if(bench_case.size()>96 || !std::all_of(bench_case.begin(),bench_case.end(),[](char c) {
        return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_';
    })) bench_case.clear();

    speed5_idle_timeout_ms = static_cast<uint32_t>(std::clamp<int64_t>(root.GetInt("speed5_idle_timeout_ms", 350), 50, 5000));
    speed5_idle_3d_interval_ms = static_cast<uint32_t>(std::clamp<int64_t>(root.GetInt("speed5_idle_3d_interval_ms", 125), 16, 2000));
    weather_stride_hours = static_cast<uint32_t>(std::clamp<int64_t>(root.GetInt("weather_stride_hours", 4), 1, 24));
    scripted_gui_stale_ms = static_cast<uint32_t>(std::clamp<int64_t>(root.GetInt("scripted_gui_stale_ms", 250), 16, 2000));
    trigger_cache_ttl_hours = static_cast<uint32_t>(std::clamp<int64_t>(root.GetInt("trigger_cache_ttl_hours", 1), 1, 24));
    minor_ai_stride_hours = static_cast<uint32_t>(std::clamp<int64_t>(root.GetInt("minor_ai_stride_hours", 12), 1, 48));
    last_changed_module = root.GetString("last_changed_module", "");

    module_overrides.clear();
    if (const auto* ov = root.Get("module_overrides"); ov && ov->IsObject()) {
        for (const auto& kv : ov->obj) {
            if (kv.second.IsBool()) {
                module_overrides[kv.first] = kv.second.b;
            }
        }
    }
    loaded_path=path;loaded_bytes=std::move(raw);loaded_snapshot=true;
    return true;
}

bool RuntimeConfig::SaveToPath(const std::wstring& path) const {
    json::Value root = json::Value::MakeObject();
    std::string existing;
    // Eliminate exists()+ReadRegular() TOCTOU: branch solely on whether this
    // config owns a loaded snapshot, and let WriteIfUnchanged / WriteNew
    // atomically enforce presence/absence under the Windows publication lease.
    const bool present = loaded_snapshot;
    if (present) {
        if (loaded_path != path || !health::detail::ReadRegular(path, existing) || existing != loaded_bytes)
            return false;
    }
    root.Set("language", json::Value::MakeString(i18n::LanguageCode(language)));
    root.Set("first_run_completed", json::Value::MakeBool(first_run_completed));
    root.Set("preset", json::Value::MakeString(PresetToString(preset)));

    root.Set("auto_show_main_menu", json::Value::MakeBool(auto_show_main_menu));
    root.Set("show_hud", json::Value::MakeBool(show_hud));
    root.Set("toggle_hotkey", json::Value::MakeInt(static_cast<int64_t>(toggle_hotkey)));
    root.Set("enable_minidumps", json::Value::MakeBool(enable_minidumps));
    root.Set("auto_check_updates", json::Value::MakeBool(auto_check_updates));
    root.Set("updater_relaunch", json::Value::MakeBool(updater_relaunch));
    root.Set("update_manifest_url", json::Value::MakeString(update_manifest_url));
    root.Set("skipped_update_version", json::Value::MakeString(skipped_update_version));
    root.Set("bench_recording", json::Value::MakeBool(bench_recording));
    root.Set("allow_experimental",json::Value::MakeBool(allow_experimental));
    root.Set("enable_phase_profiler", json::Value::MakeBool(enable_phase_profiler));
    root.Set("phase_leaf_period", json::Value::MakeInt(static_cast<int64_t>(phase_leaf_period == 256u ? 256u : 128u)));
    root.Set("bench_case", json::Value::MakeString(bench_case));

    root.Set("speed5_idle_timeout_ms", json::Value::MakeInt(speed5_idle_timeout_ms));
    root.Set("speed5_idle_3d_interval_ms", json::Value::MakeInt(speed5_idle_3d_interval_ms));
    root.Set("weather_stride_hours", json::Value::MakeInt(weather_stride_hours));
    root.Set("scripted_gui_stale_ms", json::Value::MakeInt(scripted_gui_stale_ms));
    root.Set("trigger_cache_ttl_hours", json::Value::MakeInt(trigger_cache_ttl_hours));
    root.Set("minor_ai_stride_hours", json::Value::MakeInt(minor_ai_stride_hours));
    root.Set("last_changed_module", json::Value::MakeString(last_changed_module));

    json::Value ov = json::Value::MakeObject();
    for (const auto& kv : module_overrides) {
        ov.Set(kv.first, json::Value::MakeBool(kv.second));
    }
    root.Set("module_overrides", std::move(ov));

    std::string merged;
    if(!health::detail::MergeObjectFields(present?std::string_view(existing):std::string_view("{}"),root,merged))return false;
    const bool saved=present?health::detail::WriteIfUnchanged(path,existing,merged):health::detail::WriteNew(path,merged);
    if(saved){loaded_path=path;loaded_bytes=std::move(merged);loaded_snapshot=true;}
    return saved;
}

} // namespace turbo
