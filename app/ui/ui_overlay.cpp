#include "ui_overlay.h"
#include "dx11_hook.h"
#include "tuning_panel.h"
#include "../core/auto_repair.h"
#include "../core/auto_tuner.h"
#include "../core/phase_profiler.h"
#include "../modules/render/mod_dx11_state_cache.h"
#include <string_view>
#include "../core/i18n.h"
#include "../core/storage.h"
#include "../core/updater.h"
#include "../modules/modules_registry.h"
#include "../modules/telemetry/mod_telemetry.h"
#include "../third_party/imgui/imgui.h"
#include <cstdio>
#include <chrono>
#include <cmath>
#include <atomic>
#include <array>
#include <algorithm>
#include <map>
#include <utility>
#include <vector>
#include "../core/perf_counters.h"

namespace turbo::ui {

namespace {

OverlayContext g_ctx{};
bool g_lang_selected = false;
bool g_prev_in_menu = false;
bool g_auto_shown_once = false;
bool g_config_save_failed=false;
std::atomic<unsigned> g_live_window_epoch{0};
void SaveConfig() { g_config_save_failed=!g_ctx.config->SaveToDisk(); }

bool CsvTimerReady() {
    if(!g_ctx.registry || !g_ctx.on_apply_config)return false;
    for(const auto& m:g_ctx.registry->Modules())
        if(m->descriptor().category==ModuleCategory::Telemetry && m->is_initialized() &&
           m->get_status()==ModuleStatus::Active)return true;
    return false;
}
bool ScanBusy() { return g_ctx.scanner && g_ctx.scanner->IsRunning(); }
void Rescan() {
    if(g_ctx.scanner && !ScanBusy() && !OverlayCpuTestActive() && !modules::TelemetryCsvActive())
        g_ctx.scanner->StartAsync(g_ctx.exe_version,g_ctx.exe_sha256,true,storage::GetHwProfilePath());
}

const char* UiText(const char* ru,const char* en) noexcept {
    return i18n::GetLanguage()==i18n::Language::RU ? ru : en;
}
const char* UiPresetLabel(PresetMode mode) noexcept {
    using i18n::TextKey;
    switch(mode) {
        case PresetMode::Safe:return i18n::Tr(TextKey::PresetSafeName);
        case PresetMode::Turbo:return i18n::Tr(TextKey::PresetTurboName);
        case PresetMode::VanillaBypass:return i18n::Tr(TextKey::PresetVanillaBypassName);
        case PresetMode::Balanced:return i18n::Tr(TextKey::PresetBalancedName);
        case PresetMode::Custom:return i18n::Tr(TextKey::PresetCustomName);
    }
    return UiText("Неизвестный режим","Unknown mode");
}
const char* UiCampaignProfileLabel(tune::CampaignProfile p) noexcept {
    switch(p) {
        case tune::CampaignProfile::Vanilla:return UiText("Обычная нагрузка","Normal workload");
        case tune::CampaignProfile::WarHeavy:return UiText("Нагрузка снабжения и маршрутов","Supply/pathfinding workload");
        case tune::CampaignProfile::GuiMod:return UiText("Нагрузка интерфейса","UI workload");
    }
    return UiText("Неизвестная нагрузка","Unknown workload");
}
std::string UiHookLabel(std::string_view name) {
    struct Row { std::string_view key; const char* ru; const char* en; };
    static constexpr Row rows[] = {
        {"ScriptedGUI","Скриптовый интерфейс","Scripted UI"},
        {"InGameRender [final lifetime]","Отрисовка игры (итоговые решения)","Game rendering (final decisions)"},
        {"FrontEndRender","Отрисовка меню","Menu rendering"},
        {"GraphicalMapUpdate","Обновление карты","Map update"},
        {"EntityAnimUpdate","Анимации объектов","Entity animation update"},
        {"parfor_ai_update","Параллельное обновление ИИ","Parallel AI update"},
        {"parfor_ctry_hourly","Параллельный расчёт стран","Parallel country updates"},
        {"task_wait","Ожидание задач","Task wait"},
        {"adler32","Контрольная сумма Adler-32","Adler-32 checksum"},
        {"crc32","Контрольная сумма CRC-32","CRC-32 checksum"},
        {"deflateInit2","Подготовка сжатия","Compression setup"},
        {"deflate","Сжатие данных","Data compression"},
        {"deflateReset","Сброс состояния сжатия","Compression reset"},
        {"deflateEnd","Завершение сжатия","Compression cleanup"},
        {"inflateInit2","Подготовка распаковки","Decompression setup"},
        {"inflate","Распаковка данных","Data decompression"},
        {"inflateReset","Сброс состояния распаковки","Decompression reset"},
        {"inflateEnd","Завершение распаковки","Decompression cleanup"},
        {"set_buffer","Настройка файлового буфера","File buffer setup"},
        {"vfs_buf_boosted","Ускоренные файловые буферы","Optimized file buffers"},
        {"vfs_open_boosted","Ускоренное открытие файлов","Optimized file opens"},
        {"modifier_get_value","Чтение модификаторов","Modifier lookup"},
        {"loc_find_by_hash","Поиск локализации","Localization lookup"},
        {"varmap_find","Поиск переменных","Variable lookup"},
        {"supply_visit_filter","Фильтр снабжения","Supply visit filter"},
        {"csr_path_cache","Кэш маршрутов","Route cache"},
        {"trade_offer_index","Индекс торговых предложений","Trade offer index"},
        {"monthly_delta_batch","Пакетный месячный расчёт","Monthly batch updates"},
        {"hourly_tick","Расчёт игрового часа","Hourly simulation tick"},
        {"monthly_tick","Месячный расчёт","Monthly simulation tick"},
        {"subphase_prof_hooks","Точки замера подфаз","Observed phase hooks"},
        {"country_ai_update","Обновление ИИ страны","Country AI update"},
    };
    for(const auto& row:rows)if(row.key==name)return UiText(row.ru,row.en);
    // Unknown diagnostic keys remain available instead of inventing meanings.
    return std::string(name);
}
// Zero is a sentinel before the first FPS/hour/day sample, not a measured zero.
struct UiNumber {
    char text[32]="-";
    UiNumber(double value,int precision,bool measured) {
        if(measured && std::isfinite(value))
            std::snprintf(text,sizeof(text),"%.*f",precision,value);
    }
};
const char* StatusText(ModuleStatus st) {
    switch (st) {
        case ModuleStatus::Active:                 return UiText("Активен","Active");
        case ModuleStatus::DisabledByUser:         return UiText("Выкл","Off");
        case ModuleStatus::UnavailableSigMismatch: return UiText("Недоступен","Unavailable");
        case ModuleStatus::UnverifiedPending:      return UiText("Кандидат","Candidate");
        case ModuleStatus::DisabledByCrashGuard:   return UiText("Отключён защитой","Disabled by guard");
        case ModuleStatus::InitFailed:             return UiText("Ошибка запуска","Init failed");
        case ModuleStatus::AwaitingHardware:       return UiText("Нет данных CPU или EXE, нужен перезапуск","CPU or image identity unavailable until restart");
        default:                                   return UiText("Неизвестно","Unknown");
    }
}

ImVec4 StatusColor(ModuleStatus st) {
    switch (st) {
        case ModuleStatus::Active:                 return ImVec4(0.30f, 0.85f, 0.40f, 1.0f);
        case ModuleStatus::AwaitingHardware:
        case ModuleStatus::UnavailableSigMismatch:
        case ModuleStatus::UnverifiedPending:      return ImVec4(0.95f, 0.78f, 0.25f, 1.0f);
        case ModuleStatus::DisabledByCrashGuard:
        case ModuleStatus::InitFailed:             return ImVec4(0.95f, 0.30f, 0.30f, 1.0f);
        default:                                   return ImVec4(0.70f, 0.70f, 0.70f, 1.0f);
    }
}

const char* CategoryLabel(ModuleCategory cat) {
    using i18n::TextKey;
    switch (cat) {
        case ModuleCategory::Memory:     return i18n::Tr(TextKey::CatMemory);
        case ModuleCategory::Threading:  return i18n::Tr(TextKey::CatThreading);
        case ModuleCategory::Scripts:    return i18n::Tr(TextKey::CatScripts);
        case ModuleCategory::Simulation: return i18n::Tr(TextKey::CatSimulation);
        case ModuleCategory::Render:     return i18n::Tr(TextKey::CatRender);
        case ModuleCategory::AI_Turbo:   return i18n::Tr(TextKey::CatAiTurbo);
        case ModuleCategory::Telemetry:  return i18n::Tr(TextKey::CatTelemetry);
    }
    return "";
}

const char* ModWeightLabel(hw::ModWeightClass w) {
    using i18n::TextKey;
    switch (w) {
        case hw::ModWeightClass::Vanilla:       return i18n::Tr(TextKey::HwModVanilla);
        case hw::ModWeightClass::LightMods:     return i18n::Tr(TextKey::HwModLight);
        case hw::ModWeightClass::HeavyOverhaul: return i18n::Tr(TextKey::HwModHeavy);
        default:                                return i18n::Tr(TextKey::HwModUnknown);
    }
}

void RenderHudWidget() {
    if (!g_ctx.config || !g_ctx.config->show_hud) return;
    const auto snap = modules::GetTelemetrySnapshot();
    ImGui::SetNextWindowPos(ImVec2(14.0f, 14.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowBgAlpha(0.55f);
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_AlwaysAutoResize |
                             ImGuiWindowFlags_NoFocusOnAppearing | ImGuiWindowFlags_NoInputs | ImGuiWindowFlags_NoSavedSettings;
    if (ImGui::Begin("##turbo_hud", nullptr, flags)) {
        ImGui::Text("%s: %s | %s: %s (%s: %s) | %s %s",
                    i18n::Tr(i18n::TextKey::HudPreset),UiPresetLabel(g_ctx.config->preset),
                    i18n::Tr(i18n::TextKey::HudFps),UiNumber(snap.avg_fps,0,snap.avg_fps>0).text,
                    i18n::Tr(i18n::TextKey::HudOnePctLow),UiNumber(snap.one_pct_low_fps,0,snap.one_pct_low_fps>0).text,
                    UiNumber(snap.wall_hour_ms_avg,1,snap.wall_hour_ms_avg>0).text,UiText("мс/игровой час (за сутки)","wall ms/game hour (last day)"));
        if(snap.last_day_ms>0.0) {
            ImGui::SameLine();ImGui::Text("| %.2f %s",snap.waiting_for_tick?0.0:1000.0/snap.last_day_ms,
                UiText("дней/с","days/s"));
        }
        if (snap.recording) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), "[%s]", i18n::Tr(i18n::TextKey::HudRec));
        }
        if (snap.idle_3d_skip) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(0.4f, 0.85f, 1.0f, 1.0f), "[%s]", i18n::Tr(i18n::TextKey::HudIdle3dSkip));
        }
    }
    ImGui::End();
}

void RenderLanguageScreen() {
    using i18n::TextKey;
    ImGui::SetNextWindowSize(ImVec2(460.0f, 220.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowPos(ImVec2(ImGui::GetIO().DisplaySize.x * 0.5f,
                                   ImGui::GetIO().DisplaySize.y * 0.5f),
                            ImGuiCond_FirstUseEver, ImVec2(0.5f, 0.5f));
    if (ImGui::Begin(i18n::Tr(TextKey::LangScreenTitle), nullptr, ImGuiWindowFlags_NoCollapse)) {
        ImGui::TextWrapped("%s", i18n::Tr(TextKey::LangScreenSubtitle));
        ImGui::Spacing();
        if (ImGui::Button(i18n::Tr(TextKey::LangOptionRu), ImVec2(200.0f, 44.0f))) {
            g_ctx.config->language = i18n::Language::RU;
            i18n::SetLanguage(i18n::Language::RU);
            SaveConfig();
            g_lang_selected = true;
        }
        ImGui::SameLine();
        if (ImGui::Button(i18n::Tr(TextKey::LangOptionEn), ImVec2(200.0f, 44.0f))) {
            g_ctx.config->language = i18n::Language::EN;
            i18n::SetLanguage(i18n::Language::EN);
            SaveConfig();
            g_lang_selected = true;
        }
    }
    ImGui::End();
}

void RenderCalibrationScreen() {
    using i18n::TextKey;
    ImGui::SetNextWindowSize(ImVec2(560.0f, 340.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowPos(ImVec2(ImGui::GetIO().DisplaySize.x * 0.5f,
                                   ImGui::GetIO().DisplaySize.y * 0.5f),
                            ImGuiCond_FirstUseEver, ImVec2(0.5f, 0.5f));
    if (ImGui::Begin(i18n::Tr(TextKey::CalibTitle), nullptr, ImGuiWindowFlags_NoCollapse)) {
        ImGui::TextWrapped("%s", i18n::Tr(TextKey::CalibSubtitle));
        ImGui::Spacing();
        const auto scan=g_ctx.scanner?g_ctx.scanner->GetProgress():hw::ScanProgress{hw::ScanStage::Idle,0,false};
        const auto st=scan.stage;
        const bool done=st==hw::ScanStage::Done;
        const bool unavailable=!g_ctx.scanner || (st==hw::ScanStage::Idle && !ScanBusy());
        if(!unavailable) ImGui::ProgressBar(static_cast<float>(std::clamp(scan.percent,0,100))/100.0f,ImVec2(-1,22));
        ImGui::Spacing();

        auto row = [&](hw::ScanStage need, TextKey key) {
            const bool done = static_cast<int>(st) > static_cast<int>(need) || st == hw::ScanStage::Done;
            ImGui::TextColored(done ? ImVec4(0.35f, 0.9f, 0.45f, 1.0f) : ImVec4(0.8f, 0.8f, 0.8f, 1.0f),
                               "%s %s", done ? "[OK]" : "[..]", i18n::Tr(key));
        };
        row(hw::ScanStage::Cpu,        TextKey::CalibStageCpu);
        row(hw::ScanStage::Topology,   TextKey::CalibStageTopology);
        row(hw::ScanStage::Caches,     TextKey::CalibStageCache);
        row(hw::ScanStage::Mods,       TextKey::CalibStageMods);
        row(hw::ScanStage::RamBench,   TextKey::CalibStageRamBench);
        row(hw::ScanStage::Signatures, TextKey::CalibStageSigs);

        ImGui::Spacing();
        if(unavailable) {
            ImGui::TextWrapped("%s",UiText("Профиль железа недоступен. Можно продолжить без измерений или повторить сканирование.",
                "Hardware scan unavailable. Continue without measurements or retry the scan."));
            if(g_ctx.scanner && !modules::TelemetryCsvActive() && !OverlayCpuTestActive()) {
                if(ImGui::Button(i18n::Tr(TextKey::BtnRescanHw)))Rescan();
            }
        }
        if(done || unavailable) {
            if(done) ImGui::TextColored(ImVec4(0.35f, 0.95f, 0.45f, 1.0f), "%s", i18n::Tr(TextKey::CalibDone));
            if (ImGui::Button(i18n::Tr(TextKey::BtnContinue), ImVec2(180.0f, 34.0f))) {
                g_ctx.config->first_run_completed = true;
                SaveConfig();
            }
        }
    }
    ImGui::End();
}

// One sampled query per module is shared by the table and banners. In
// particular, the global safe fallback is not an individual quarantine.
struct GuardMemo {health::GuardEntry entry; bool crash_quarantine{}; double last=-2;};
GuardMemo& SampleGuard(std::string_view id,bool blocked) {
    static std::map<std::string,GuardMemo,std::less<>> guards;
    id=id.substr(0,id.find('/'));
    auto it=guards.find(id);
    if(it==guards.end())it=guards.emplace(std::string(id),GuardMemo{}).first;
    auto& memo=it->second;const auto now=ImGui::GetTime();
    if(now<memo.last || now-memo.last>=.75) {
        memo.entry=health::GlobalGuard().Get(id);
        memo.crash_quarantine=blocked && g_ctx.crash_guard && g_ctx.crash_guard->IsQuarantined(it->first);
        memo.last=now;
    }
    return memo;
}
void RenderCrashGuardBanners() {
    if(!g_ctx.crash_guard || !g_ctx.registry)return;
    static bool retry_failed=false;
    for(const auto& m:g_ctx.registry->Modules()) {
        if(m->get_status()!=ModuleStatus::DisabledByCrashGuard)continue;
        const auto* id=m->descriptor().id;auto& memo=SampleGuard(id,true);
        if(!memo.crash_quarantine)continue;
        ImGui::PushID(id);
        ImGui::TextColored(ImVec4(.95f,.54f,.31f,1),"%s: %s",UiText("Карантин","Quarantined"),id);
        ImGui::SameLine();
        const bool rec=modules::TelemetryCsvActive();
        ImGui::BeginDisabled(!UiMayChangeBenchConditions(rec));
        if(ImGui::SmallButton(i18n::Tr(i18n::TextKey::BtnTryAgain)))
            UiRunOutsideRecording(rec || modules::TelemetryCsvActive(),[&]{
                retry_failed=!g_ctx.crash_guard->RetryQuarantinedModule(id); memo.last=-2;
                if(!retry_failed && g_ctx.on_apply_config)g_ctx.on_apply_config();
            });
        ImGui::EndDisabled();
        ImGui::PopID();
    }
    if(retry_failed)ImGui::TextWrapped("%s",UiText("Не удалось сохранить повторную попытку. Модуль не включён.",
                                                  "Retry could not be saved. The module was not enabled."));
}
void RenderModuleBadge(ModuleStatus st,std::string_view module_id,bool qualified=true) {
    const auto& memo=SampleGuard(module_id,st==ModuleStatus::DisabledByCrashGuard);
    const auto badge=UiBadgeFor(st,qualified,memo.entry.status,memo.crash_quarantine);
    ImVec4 color=StatusColor(st); const char* label=StatusText(st);
    switch(badge) {
        case UiGuardBadge::Normal: break;
        case UiGuardBadge::Candidate: label=UiText("Кандидат","Candidate");color=ImVec4(.95f,.78f,.25f,1);break;
        case UiGuardBadge::Protected: label=UiText("Отключён защитой","Disabled by guard");break;
        case UiGuardBadge::Quarantine: label=i18n::Tr(i18n::TextKey::GuardQuarantined);color=ImVec4(.99f,.52f,.34f,1);break;
        case UiGuardBadge::QuarantinePending: label=UiText("Карантин назначен","Quarantine pending");color=ImVec4(.99f,.52f,.34f,1);break;
        case UiGuardBadge::Regression: label=i18n::Tr(i18n::TextKey::GuardRegressed);color=ImVec4(.99f,.58f,.32f,1);break;
        case UiGuardBadge::RegressionPending: label=UiText("Откат назначен","Rollback requested");color=ImVec4(.99f,.58f,.32f,1);break;
    }
    ImGui::TextColored(color,"%s",label);
    if(!memo.entry.reason.empty() && (badge==UiGuardBadge::Regression || badge==UiGuardBadge::RegressionPending ||
        ((badge==UiGuardBadge::Quarantine || badge==UiGuardBadge::QuarantinePending) && memo.entry.status==health::GuardStatus::Quarantined))
        && ImGui::IsItemHovered())ImGui::SetTooltip("%s",memo.entry.reason.c_str());
}

struct PanelRow {
    std::string key, label, detail;
    ModuleStatus status=ModuleStatus::DisabledByUser;
    uint64_t total=0;
    ModuleRates rates{};
    double per_s=-1, hit_pct=-1, skip_pct=-1;
    bool child=false,observed=true;
};

void RenderLivePanel() {
    static std::vector<PanelRow> current;
    static double sampled=-1;
    static int last_frame=-1;
    const bool open=ImGui::CollapsingHeader(UiText("Статистика работы модулей","Module performance statistics"));
    // Dashboard is open whenever RenderLivePanel() runs; F8 close clears Live in SetOverlayVisibleSignal(false).
    perf::SetSource(perf::Source::Live,true);
    const int frame=ImGui::GetFrameCount();
    static unsigned epoch=0;
    const auto visible_epoch=g_live_window_epoch.load(std::memory_order_relaxed);
    if(epoch!=visible_epoch) { sampled=-1; epoch=visible_epoch; }
    if (!open || !g_ctx.registry) { sampled=-1; last_frame=-1; return; }
    if (frame!=last_frame+1) sampled=-1; // no rates across a closed/collapsed observation window
    last_frame=frame;

    const auto snap=modules::GetTelemetrySnapshot();
    const double dps=snap.last_day_ms>0 && !snap.waiting_for_tick ? 1000.0/snap.last_day_ms : 0.0;
    const bool bypass=g_ctx.config->preset==PresetMode::VanillaBypass;
    const char* bypass_text=!bypass ? "OFF" : snap.bypass_needs_restart ?
        UiText("нужен перезапуск","restart required") : UiText("чистый старт","clean start");
    ImGui::Text("%s: %s | %s: %s",UiText("Режим","Mode"),UiPresetLabel(g_ctx.config->preset),UiText("Без ускорений","Bypass"),bypass_text);
    const bool day_sample=snap.last_day_ms>0.0 && modules::TelemetryTickCoverageComplete();
    ImGui::Text("%s %s | %s %s | %s %s | %s %s",
        UiNumber(snap.wall_hour_ms_avg,2,snap.wall_hour_ms_avg>0).text,UiText("мс/игровой час (за сутки)","wall ms/game hour (last day)"),
        UiNumber(snap.last_day_ms,1,day_sample).text,UiText("мс/день","ms/day"),
        UiNumber(dps,2,day_sample).text,UiText("дней/с","days/s"),UiNumber(dps*2.0,2,day_sample).text,UiText("мес/мин (30 дней)","months/min (30 days)"));
    ImGui::TextDisabled("%s: %s ms | %s",UiText("Последний тик (только расчёт)","Last tick body only"),
        UiNumber(snap.last_hour_ms,2,snap.last_hour_ms>0 && modules::TelemetryTickCoverageComplete()).text,
        modules::IsSpeed5Active()?UiText("Темп тиков: быстрый; выбранная скорость неизвестна","Fast tick cadence; selected game speed unknown"):
                                  UiText("Быстрый темп не подтверждён; выбранная скорость неизвестна","Fast cadence not observed; selected game speed unknown"));
    const UiNumber drops(snap.dropped_3d_per_s,2,day_sample && snap.day_render_covered);
    const char* drop_text=drops.text; // unavailable coverage never means measured zero
    ImGui::Text("FPS %s | %s %s | %s %s",UiNumber(snap.avg_fps,1,snap.avg_fps>0).text,drop_text,
        UiText("пропусков 3D/с","3D drops/s"),UiNumber(snap.paused_or_stall_ms,1,day_sample).text,UiText("мс паузы/простоя","ms paused/stalled"));
    ImGui::TextDisabled("%s",UiText("Счётчики активны при открытой секции или записи CSV. Прочерк: данных нет.",
        "Counters run while this section or CSV is active. A dash means not measured."));
    if(snap.waiting_for_tick) ImGui::TextDisabled("%s",UiText("Более 2 с без завершённого часа.","No completed tick for more than 2 s."));
    if(snap.tick_thread_mismatch) ImGui::TextColored(ImVec4(1,.7f,.2f,1),"%s",
        UiText("Несколько потоков таймера: выборка неполная.","Multiple timer threads detected: samples are incomplete."));
    if(perf::Incomplete()) ImGui::TextColored(ImVec4(1,.7f,.2f,1),"%s",
        UiText("Лимит слотов: часть событий не посчитана.","Slot capacity exceeded: counts are partial."));
    if (ImGui::Button(UiText("Сохранить подробный отчёт в журнал","Save detailed performance report to log")))
        modules::DumpTelemetryNow("f8_button");
    ImGui::SameLine();
    {
        const bool rec_lock = modules::TelemetryCsvActive();
        ImGui::BeginDisabled(rec_lock || g_ctx.config->startup_protection_unavailable);
        if (ImGui::Checkbox(UiText("Подробные замеры (23 подфазы)","Detailed profiling (23 subphases)"), &g_ctx.config->enable_phase_profiler)) {
            SaveConfig();
            if (g_ctx.on_apply_config) g_ctx.on_apply_config();
        }
        ImGui::SameLine();
        bool use_256 = (g_ctx.config->phase_leaf_period == 256u);
        if (ImGui::Checkbox(UiText("Реже измерять (1/256)","Sample less often (1/256)"), &use_256)) {
            g_ctx.config->phase_leaf_period = use_256 ? 256u : 128u;
            SaveConfig();
            if (g_ctx.on_apply_config) g_ctx.on_apply_config();
        }
        ImGui::EndDisabled();
        ImGui::SameLine();
        ImGui::TextDisabled("(%u/23)", static_cast<unsigned>(modules::TelemetrySubphaseHookCount()));
    }

    const double now=ImGui::GetTime();
    if (sampled<0 || now-sampled>=1.0) {
        const double dt=sampled<0 ? 0.0 : now-sampled;
        std::map<std::string,std::pair<uint64_t,ModuleRates>> before;
        if (dt>0) for(const auto& row:current) if(row.observed) before.emplace(row.key,std::make_pair(row.total,row.rates));
        current.clear();
        auto add=[&](PanelRow p) {
            const auto it=before.find(p.key);
            if(p.observed && dt>0 && it!=before.end() && p.total>=it->second.first) {
                p.per_s=(p.total-it->second.first)/dt;
                const auto& a=it->second.second;
                if(p.rates.cache_checks>a.cache_checks && p.rates.cache_hits>=a.cache_hits &&
                   p.rates.cache_hits-a.cache_hits<=p.rates.cache_checks-a.cache_checks)
                    p.hit_pct=100.0*(p.rates.cache_hits-a.cache_hits)/(p.rates.cache_checks-a.cache_checks);
                if(p.rates.skip_checks>a.skip_checks && p.rates.skips>=a.skips &&
                   p.rates.skips-a.skips<=p.rates.skip_checks-a.skip_checks)
                    p.skip_pct=100.0*(p.rates.skips-a.skips)/(p.rates.skip_checks-a.skip_checks);
            }
            current.push_back(std::move(p));
        };
        for(const auto& m:g_ctx.registry->Modules()) {
            const std::string id=m->descriptor().id;
            const auto st=m->get_status();
            add({id,i18n::Tr(m->descriptor().name_key),id+"\n"+m->get_hit_summary(),st,m->get_hit_count(),m->get_rate_counts()});
            if(m->is_initialized()) for(const auto& hook:m->get_hook_samples()) {
                PanelRow child{id+"/"+hook.name,UiHookLabel(hook.name),hook.name,st,hook.calls,hook.rates};
                child.child=true; child.observed=hook.observed; add(std::move(child));
            }
        }
        sampled=now;
    }
    if (ImGui::BeginTable("##live_perf",6,ImGuiTableFlags_Borders|ImGuiTableFlags_RowBg|
                ImGuiTableFlags_Resizable|ImGuiTableFlags_ScrollY|ImGuiTableFlags_ScrollX|
                ImGuiTableFlags_SizingFixedFit,ImVec2(0,200))) {
        ImGui::TableSetupColumn(UiText("Модуль / операция","Module / operation"));
        ImGui::TableSetupColumn(UiText("Статус","Status"));
        ImGui::TableSetupColumn(UiText("Всего","Observed"));
        ImGui::TableSetupColumn(UiText("Вызовов/с","Calls/s")); ImGui::TableSetupColumn(UiText("Кэш, %","Cache hit %")); ImGui::TableSetupColumn(UiText("Пропуск, %","Skip %"));
        ImGui::TableSetupScrollFreeze(0,1); ImGui::TableHeadersRow();
        for(const auto& r:current) {
            ImGui::TableNextRow(); ImGui::TableNextColumn();
            ImGui::Text("%s%s",r.child?"  > ":"",r.label.c_str());
            if(!r.detail.empty() && ImGui::IsItemHovered()) ImGui::SetTooltip("%s",r.detail.c_str());
            ImGui::TableNextColumn(); RenderModuleBadge(r.status,r.key);
            ImGui::TableNextColumn();
            if(!r.observed) {
                ImGui::TextDisabled("%s",UiText("н/д (нет хука)","n/a (not hooked)"));
                if(ImGui::IsItemHovered()) ImGui::SetTooltip("%s",UiText(
                    "Сигнатура не найдена или субхук не подключён — это не измеренный ноль.",
                    "Signature missing or subhook not attached; this is not a measured zero."));
            }
            else if(r.status==ModuleStatus::Active && r.total==0 && r.per_s>=0)
                ImGui::TextColored(ImVec4(1,.7f,.1f,1),"0");
            else ImGui::Text("%llu",static_cast<unsigned long long>(r.total));
            for(double value:{r.per_s,r.hit_pct,r.skip_pct}) {
                ImGui::TableNextColumn();
                if(value<0) {
                    ImGui::TextDisabled("-");
                    if(ImGui::IsItemHovered()) ImGui::SetTooltip("%s",UiText(
                        "Нет знаменателя в окне 1 с (не означает 0%).",
                        "No eligible denominator in the 1 s window (does not mean 0%)."));
                } else ImGui::Text("%.1f",value);
            }
        }
        ImGui::EndTable();
    }

    // Compact top-phases PhaseProfiler summary (nested phases are explicitly non-additive).
    static std::vector<profile::Row> top_prof;
    static double prof_sampled = -2.0;
    if (now < prof_sampled || now - prof_sampled >= 1.0) {
        top_prof = profile::Global().Top(12);
        prof_sampled = now;
    }
    ImGui::Spacing();
    ImGui::Text("%s (1/%u):", UiText("Самые затратные этапы (вложенные времена не суммируются)","Most costly phases (nested times are not additive)"),
                profile::Global().LeafSamplePeriod());
    if (top_prof.empty()) {
        ImGui::TextDisabled("%s", UiText("н/д (ожидание первого завершённого игрового дня с активным [PROF])",
                                         "n/a (awaiting 1st completed game day with active [PROF])"));
    } else if (ImGui::BeginTable("##overlay_prof_top", 6, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                ImGuiTableFlags_ScrollX | ImGuiTableFlags_SizingFixedFit, ImVec2(0, 140))) {
        ImGui::TableSetupColumn(UiText("Фаза","Phase"));
        ImGui::TableSetupColumn(UiText("Режим","Mode"));
        ImGui::TableSetupColumn(UiText("мс/ч","ms/h"));
        ImGui::TableSetupColumn(UiText("мс/д","ms/d"));
        ImGui::TableSetupColumn("%day");
        ImGui::TableSetupColumn(UiText("Вызовы (семплы)","Calls (samples)"));
        ImGui::TableHeadersRow();
        for (const auto& pr : top_prof) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextUnformatted(UiPhaseDisplayName(pr.phase));
            if(pr.name && ImGui::IsItemHovered())ImGui::SetTooltip("%s",pr.name);
            ImGui::TableNextColumn();
            if (pr.sampled) ImGui::Text(UiText("выборка 1/%u","sampled 1/%u"), pr.sample_period);
            else ImGui::TextUnformatted(pr.phase == profile::Phase::HourlyExcludingMonthly ? UiText("раздельно","split") : UiText("включая вложенные","inclusive"));
            ImGui::TableNextColumn();
            if (pr.timing_known) ImGui::Text("%.3f", pr.ms_per_hour); else ImGui::TextDisabled("n/a");
            ImGui::TableNextColumn();
            if (pr.timing_known) ImGui::Text("%.3f", pr.ms_per_day); else ImGui::TextDisabled("n/a");
            ImGui::TableNextColumn();
            if (pr.timing_known) ImGui::Text("%.2f%%", pr.pct_day); else ImGui::TextDisabled("n/a");
            ImGui::TableNextColumn();
            ImGui::Text("%llu (%llu)", static_cast<unsigned long long>(pr.calls), static_cast<unsigned long long>(pr.samples));
        }
        ImGui::EndTable();
    }

    // Compact experimental candidates status matrix (UnavailableSigMismatch / Regressed / Active / Off).
    ImGui::Spacing();
    ImGui::TextUnformatted(UiText("Статус экспериментальных кандидатов (Custom + allow_experimental):",
                                  "Experimental candidates status (Custom + allow_experimental):"));
    if (ImGui::BeginTable("##exp_candidates", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                ImGuiTableFlags_ScrollX | ImGuiTableFlags_SizingFixedFit, ImVec2(0, 130))) {
        ImGui::TableSetupColumn("ID");
        ImGui::TableSetupColumn(UiText("Статус","Status"));
        ImGui::TableSetupColumn(UiText("Детали / блокер","Detail / blocker"));
        ImGui::TableHeadersRow();
        for (const auto& m : g_ctx.registry->Modules()) {
            const auto& d = m->descriptor();
            if (d.category == ModuleCategory::Telemetry) continue;
            if (d.preset_mask != PresetMask::None && d.verified) continue;
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); ImGui::TextUnformatted(i18n::Tr(d.name_key));
            if(ImGui::IsItemHovered()) ImGui::SetTooltip("%s",d.id);
            ImGui::TableNextColumn(); RenderModuleBadge(m->get_status(), d.id, d.verified);
            ImGui::TableNextColumn();
            const auto detail = m->get_diagnostic_detail();
            ImGui::TextUnformatted(detail.empty() ? UiText("н/д (не инициализирован)","n/a (not initialized)") : detail.c_str());
        }
        ImGui::EndTable();
    }
}

void RenderLiveSummaryCard() {
    if (!g_ctx.config) return;
    const auto snap = modules::GetTelemetrySnapshot();
    const auto mt = tune::GlobalModTuner().Snapshot();
    modules::SaveAsyncAndNegCacheStats ss{};
    modules::ReadSaveAsyncAndNegCacheStats(ss);
    modules::LiveTriggerCacheStats ts{};
    modules::ReadLiveTriggerCacheStats(ts);
    modules::TradeOuterStats to{};
    modules::ReadTradeOuterStats(to);
    modules::CtryAiFastStats cai{};
    modules::ReadCtryAiFastCounters(cai);
    modules::WarLiveStats wl{};
    modules::ReadWarLiveCounters(wl);
    modules::LiveScriptHookStats ls{};
    modules::ReadLiveScriptHookStats(ls);

    const char* lp = modules::ReadMimallocLargePagesState();
    const bool canary_ok = !ss.dir_snap_canary_tripped &&
                           ts.canary_tripped_mask == 0u &&
                           !to.canary_tripped &&
                           !cai.canary_tripped &&
                           !wl.pathfind_tripped &&
                           !wl.supply_tripped &&
                           ls.canary_tripped_mask == 0u;

    int regressed_cnt = 0;
    if (g_ctx.registry) {
        for (const auto& m : g_ctx.registry->Modules()) {
            if (health::GlobalGuard().Get(m->descriptor().id).status == health::GuardStatus::Regressed) {
                ++regressed_cnt;
            }
        }
    }
    const bool guard_stale = health::GlobalGuard().Stale();

    const uint64_t total_leaves = ts.inlined_leaf_evals + ts.virtual_leaf_evals;
    const double inl_pct = total_leaves
        ? (100.0 * static_cast<double>(ts.inlined_leaf_evals) / static_cast<double>(total_leaves))
        : 0.0;
    const uint64_t dir_blocked = ss.dir_snap_cfw_blocked + ss.dir_snap_gfae_blocked;
    const uint64_t ai_skips = cai.mod_empty_skips + cai.ai_task_empty_skips;
    const uint64_t war_skips = wl.pathfind_blocked_bitset + wl.merkle_clean_skips;
    const bool day_sample = snap.last_day_ms > 0.0 && modules::TelemetryTickCoverageComplete();

    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.11f, 0.14f, 0.18f, 0.90f));
    if (ImGui::BeginChild("##live_summary_card", ImVec2(0.0f, 110.0f), true)) {
        ImGui::Text(UiText("мс/ч игры: %s | мс/сутки: %s | FPS / 1%% Low: %s / %s | Профиль: %s","wall ms/h: %s | ms/day: %s | FPS / 1%% Low: %s / %s | Profile: %s"),
                    UiNumber(snap.wall_hour_ms_avg, 2, snap.wall_hour_ms_avg > 0).text,
                    UiNumber(snap.last_day_ms, 1, day_sample).text,
                    UiNumber(snap.avg_fps, 1, snap.avg_fps > 0).text,
                    UiNumber(snap.one_pct_low_fps, 1, snap.one_pct_low_fps > 0).text,
                    UiCampaignProfileLabel(mt.profile));
        ImGui::Text(UiText("Большие страницы: %s | Индекс файлов: %llu запросов отсечено (%llu файлов, %s)","Large pages: %s | File index: %llu queries avoided (%llu files, %s)"),
                    lp,
                    static_cast<unsigned long long>(dir_blocked),
                    static_cast<unsigned long long>(ss.dir_snap_indexed_entries),
                    ss.dir_snap_released ? UiText("освобождён","freed") : (ss.dir_snap_boot_phase ? UiText("запуск","boot") : UiText("простой","idle")));
        if (total_leaves > 0) {
            ImGui::Text(UiText("JIT-блоки: %llu (%.1f%% встроено) | Пропуски: торговля=%llu ИИ=%llu маршруты/снабж.=%llu","JIT: %llu blocks (%.1f%% inlined) | Skips: trade=%llu AI=%llu supply/path=%llu"),
                        static_cast<unsigned long long>(ts.jit_stubs), inl_pct,
                        static_cast<unsigned long long>(to.skipped_zero_exporters),
                        static_cast<unsigned long long>(ai_skips),
                        static_cast<unsigned long long>(war_skips));
        } else {
            ImGui::Text(UiText("JIT-блоки: %llu (встроено н/д) | Пропуски: торговля=%llu ИИ=%llu маршруты/снабж.=%llu","JIT: %llu blocks (inlined n/a) | Skips: trade=%llu AI=%llu supply/path=%llu"),
                        static_cast<unsigned long long>(ts.jit_stubs),
                        static_cast<unsigned long long>(to.skipped_zero_exporters),
                        static_cast<unsigned long long>(ai_skips),
                        static_cast<unsigned long long>(war_skips));
        }
        ImGui::TextUnformatted(UiText("Защита от замедления: ","Regression protection: "));
        ImGui::SameLine(0, 0);
        if (regressed_cnt > 0) {
            ImGui::TextColored(ImVec4(0.99f, 0.55f, 0.25f, 1.0f), UiText("%d откатов","%d rollbacks"), regressed_cnt);
        } else if (guard_stale) {
            ImGui::TextColored(ImVec4(0.95f, 0.80f, 0.25f, 1.0f), "%s",UiText("нужны замеры","stale"));
        } else {
            ImGui::TextColored(ImVec4(0.35f, 0.90f, 0.45f, 1.0f), "%s",UiText("нет отката","no rollback"));
        }
        ImGui::SameLine();
        ImGui::TextUnformatted(UiText("| Контроль корректности: ","| Correctness checks: "));
        ImGui::SameLine(0, 0);
        ImGui::TextColored(canary_ok ? ImVec4(0.35f, 0.90f, 0.45f, 1.0f) : ImVec4(0.98f, 0.30f, 0.30f, 1.0f),
                           "%s", canary_ok ? UiText("не срабатывала","not tripped") : UiText("сработала защита","tripped"));
        modules::Dx11StateCacheStats dx{};
        modules::ReadDx11StateCacheStats(dx);
        uint64_t dx_draws = 0, dx_tot = 0, dx_skp = 0;
        for (size_t i = 0; i < 4u; ++i) dx_draws += dx.total_draws[i];
        for (size_t i = 0; i < static_cast<size_t>(modules::Dx11Setter::COUNT); ++i) {
            dx_tot += dx.setter_total[i]; dx_skp += dx.setter_skipped[i];
        }
        const double dx_pct = dx_tot ? (100.0 * static_cast<double>(dx_skp) / static_cast<double>(dx_tot)) : 0.0;
        const double dx_dpf = dx.frames ? (static_cast<double>(dx_draws) / static_cast<double>(dx.frames)) : 0.0;
        ImGui::Text(UiText("Кэш DX11: %s | пропуск %.1f%% | выз. отрисовки %.0f/кадр | VSync: %s","DX11 cache: %s | skip %.1f%% | draws %.0f/frame | VSync: %s"),
                    dx.active ? UiText("ВКЛ","ON") : UiText("ВЫКЛ","OFF"), dx_pct, dx_dpf,
                    dx.smart_vsync_active ? UiText("оптим.","optimized") : UiText("штатная","standard"));
        modules::RenderAccelStats ra{};
        modules::ReadRenderAccelStats(ra);
        modules::BootCacheStats bc{};
        modules::ReadBootCacheStats(bc);
        modules::AiCadenceStats aic{};
        modules::ReadAiCadenceStats(aic);
        ImGui::Text(UiText("Графика: %s (карта:%llu анимации:%llu) | Кэш запуска: %s/%s | Частота ИИ: %s (%llu)","Graphics: %s (map:%llu animations:%llu) | Startup cache: %s/%s | AI cadence: %s (%llu)"),
                    ra.active ? UiText("ВКЛ","ON") : UiText("ВЫКЛ","OFF"),
                    static_cast<unsigned long long>(ra.gmap_fast_skips),
                    static_cast<unsigned long long>(ra.anim_culled),
                    bc.checksum_hit ? UiText("попадание","checksum hit") : (bc.checksum_hooked ? UiText("доступен","checksum available") : UiText("выкл.","checksum off")),
                    bc.naval_mode[0] ? bc.naval_mode : "off",
                    aic.active ? UiText("ВКЛ","ON") : UiText("ВЫКЛ","OFF"),
                    static_cast<unsigned long long>(aic.minor_coalesced));
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void RenderUpdatesAndCacheSection() {
    if (!g_ctx.config) return;
    static updater::CacheClearResult last_cache{};
    static bool cache_cleared_msg = false;

    const auto snap = updater::GetSnapshot();
    const bool has_banner = (snap.state == updater::UpdateState::Checking ||
                             snap.state == updater::UpdateState::UpdateAvailable ||
                             snap.state == updater::UpdateState::Downloading ||
                             snap.state == updater::UpdateState::Verifying ||
                             snap.state == updater::UpdateState::LaunchingUpdater);
    const ImGuiTreeNodeFlags flags = has_banner ? ImGuiTreeNodeFlags_DefaultOpen : 0;
    if (!ImGui::CollapsingHeader(UiText("Обновления и кэш###upd-section", "Updates & Cache###upd-section"), flags)) {
        return;
    }

    ImGui::Text("%s: v%s", UiText("Версия ClausewitzX", "ClausewitzX version"), snap.current_version.c_str());
    if (!snap.current_hoi4_version.empty()) {
        ImGui::SameLine();
        ImGui::TextDisabled("|  HOI4: %s", snap.current_hoi4_version.c_str());
    }

    const bool is_ru = (i18n::GetLanguage() == i18n::Language::RU);
    switch (snap.state) {
        case updater::UpdateState::Checking:
            ImGui::TextColored(ImVec4(0.85f, 0.85f, 0.45f, 1.0f), "%s",
                               UiText("Проверка обновлений, пожалуйста, подождите...",
                                      "Checking for updates, please wait..."));
            break;
        case updater::UpdateState::NotConfigured:
            ImGui::TextDisabled("%s", UiText("Адрес обновлений не задан (update_manifest_url в config.json).",
                                             "Update URL is not configured (update_manifest_url in config.json)."));
            break;
        case updater::UpdateState::UpToDate:
            ImGui::TextColored(ImVec4(0.35f, 0.90f, 0.45f, 1.0f), "%s",
                               UiText("Установлена последняя версия.", "You are on the latest version."));
            break;
        case updater::UpdateState::Skipped:
            ImGui::TextDisabled(UiText("Версия v%s пропущена.", "Version v%s is skipped."), snap.manifest.version.c_str());
            break;
        case updater::UpdateState::UpdateAvailable: {
            ImGui::TextColored(ImVec4(0.40f, 0.88f, 1.0f, 1.0f),
                               UiText("Доступна версия v%s", "Update available: v%s"),
                               snap.manifest.version.c_str());
            if (!snap.manifest.hoi4_version.empty()) {
                if (snap.hoi4_compat == updater::Hoi4Compat::Compatible) {
                    ImGui::TextColored(ImVec4(0.35f, 0.90f, 0.45f, 1.0f),
                                       UiText("Совместимо с HOI4 %s", "Compatible with HOI4 %s"),
                                       snap.manifest.hoi4_version.c_str());
                } else if (snap.hoi4_compat == updater::Hoi4Compat::Mismatch) {
                    ImGui::TextColored(ImVec4(1.0f, 0.72f, 0.25f, 1.0f),
                                       UiText("Внимание: обновление рассчитано на HOI4 %s (у вас %s).",
                                              "Warning: update targets HOI4 %s (you have %s)."),
                                       snap.manifest.hoi4_version.c_str(),
                                       snap.current_hoi4_version.empty() ? "?" : snap.current_hoi4_version.c_str());
                }
            }
            const std::string& notes = is_ru
                ? (!snap.manifest.notes_ru.empty() ? snap.manifest.notes_ru : snap.manifest.notes_en)
                : (!snap.manifest.notes_en.empty() ? snap.manifest.notes_en : snap.manifest.notes_ru);
            if (!notes.empty() && ImGui::TreeNode(UiText("Список изменений", "Changelog"))) {
                ImGui::TextWrapped("%s", notes.c_str());
                ImGui::TreePop();
            }
            if (ImGui::Checkbox(UiText("Перезапустить игру после обновления", "Relaunch game after update"),
                                &g_ctx.config->updater_relaunch)) {
                SaveConfig();
            }
            if (ImGui::Button(UiText("Обновить и закрыть игру", "Update and close game"))) {
                SaveConfig();
                updater::StartDownloadAndApplyAsync(g_ctx.config->updater_relaunch);
            }
            ImGui::SameLine();
            if (ImGui::Button(UiText("Пропустить версию", "Skip version"))) {
                g_ctx.config->skipped_update_version = snap.manifest.version;
                SaveConfig();
                updater::SkipCurrentVersion();
            }
            if (!snap.manifest.release_page_url.empty() || !snap.manifest.download_url.empty()) {
                ImGui::SameLine();
                if (ImGui::Button(UiText("Открыть в браузере", "Open in browser"))) {
                    updater::OpenReleasePageInBrowser();
                }
            }
            break;
        }
        case updater::UpdateState::Downloading: {
            const float frac = snap.total_bytes > 0
                ? static_cast<float>(snap.downloaded_bytes) / static_cast<float>(snap.total_bytes)
                : 0.0f;
            char prog[96]{};
            if (snap.total_bytes > 0) {
                std::snprintf(prog, sizeof(prog), "%.2f / %.2f MB",
                              static_cast<double>(snap.downloaded_bytes) / (1024.0 * 1024.0),
                              static_cast<double>(snap.total_bytes) / (1024.0 * 1024.0));
            } else {
                std::snprintf(prog, sizeof(prog), "%.2f MB",
                              static_cast<double>(snap.downloaded_bytes) / (1024.0 * 1024.0));
            }
            ImGui::TextUnformatted(UiText("Загрузка обновления...", "Downloading update..."));
            ImGui::ProgressBar(frac, ImVec2(-1.0f, 18.0f), prog);
            break;
        }
        case updater::UpdateState::Verifying:
            ImGui::TextUnformatted(UiText("Проверка контрольной суммы SHA-256...", "Verifying SHA-256 checksum..."));
            break;
        case updater::UpdateState::LaunchingUpdater:
            ImGui::TextColored(ImVec4(0.35f, 0.90f, 0.45f, 1.0f), "%s",
                               UiText("Запуск установщика обновления, игра закрывается...",
                                      "Launching updater, closing the game..."));
            break;
        case updater::UpdateState::Failed:
            ImGui::TextColored(ImVec4(1.0f, 0.55f, 0.30f, 1.0f), "%s",
                               is_ru ? snap.error_ru.c_str() : snap.error_en.c_str());
            if (!snap.manifest.release_page_url.empty()) {
                ImGui::SameLine();
                if (ImGui::SmallButton(UiText("Открыть в браузере", "Open in browser"))) {
                    updater::OpenReleasePageInBrowser();
                }
            }
            break;
        case updater::UpdateState::Idle:
            break;
    }

    const bool busy = (snap.state == updater::UpdateState::Checking ||
                       snap.state == updater::UpdateState::Downloading ||
                       snap.state == updater::UpdateState::Verifying ||
                       snap.state == updater::UpdateState::LaunchingUpdater);
    ImGui::BeginDisabled(busy);
    if (ImGui::Button(UiText("Проверить сейчас", "Check now"))) {
        g_ctx.config->skipped_update_version.clear();
        SaveConfig();
        updater::UpdateConfig(g_ctx.config->update_manifest_url, "");
        updater::StartCheckAsync(true);
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Checkbox(UiText("Проверять при запуске", "Check on startup"), &g_ctx.config->auto_check_updates)) {
        SaveConfig();
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(busy);
    if (ImGui::Button(UiText("Очистить кэш", "Clear cache"))) {
        last_cache = updater::ClearRuntimeCache();
        cache_cleared_msg = true;
    }
    ImGui::EndDisabled();
    if (cache_cleared_msg) {
        if (last_cache.ok) {
            ImGui::TextColored(ImVec4(0.35f, 0.90f, 0.45f, 1.0f),
                               UiText("Кэш очищен: %llu файлов (%.1f КБ). Изменение применится при следующем запуске.",
                                      "Cache cleared: %llu files (%.1f KB). Takes effect on next launch."),
                               static_cast<unsigned long long>(last_cache.files_removed),
                               static_cast<double>(last_cache.bytes_freed) / 1024.0);
        } else {
            ImGui::TextColored(ImVec4(1.0f, 0.65f, 0.25f, 1.0f), "%s",
                               UiText("Часть файлов кэша не удалось удалить (заняты).",
                                      "Some cache files could not be removed (in use)."));
        }
    }
}

void RenderMainDashboard() {
    using i18n::TextKey;
    ImGui::SetNextWindowSize(ImVec2(880.0f, 720.0f), ImGuiCond_FirstUseEver);
    if (!ImGui::Begin(i18n::Tr(TextKey::AppTitle), nullptr, ImGuiWindowFlags_NoCollapse)) {
        ImGui::End();
        return;
    }

    const auto* hint=g_ctx.config->toggle_hotkey==0x2d?i18n::Tr(TextKey::LabelHotkeyHint):
        UiText("F8: открыть/скрыть меню (Esc: закрыть)","F8: toggle menu (Esc: close)");
    ImGui::Text("%s  |  %s", i18n::Tr(TextKey::AppSubtitle),hint);
    ImGui::Separator();

    RenderCrashGuardBanners();
    if(g_config_save_failed) ImGui::TextColored(ImVec4(1,.6f,.2f,1),"%s",UiText(
        "Не удалось сохранить config.json. Изменения действуют только сейчас.",
        "Could not save config.json. Changes apply to this process only."));

    // Restart hint whenever switching away from vanilla_bypass or when a restart-required module awaits boot.
    {
        const auto snap_hdr = modules::GetTelemetrySnapshot();
        bool pending_restart = snap_hdr.bypass_needs_restart;
        if (!pending_restart && g_ctx.registry) {
            for (const auto& m : g_ctx.registry->Modules()) {
                const auto& d = m->descriptor();
                if (d.requires_restart && !m->is_initialized() && g_ctx.config->ShouldModuleBeEnabled(d)) {
                    pending_restart = true;
                    break;
                }
            }
        }
        if (pending_restart) {
            ImGui::TextColored(ImVec4(1.0f, 0.72f, 0.22f, 1.0f), "%s",
                               UiText("Перезапустите игру, чтобы применить изменения (mimalloc / индекс каталогов).",
                                      "Restart the game to apply changes (mimalloc / directory index)."));
        }
    }

    // Read one stable scanner snapshot only while the card is visible.
    if (ImGui::CollapsingHeader(i18n::Tr(TextKey::HwCardTitle), ImGuiTreeNodeFlags_DefaultOpen)) {
        if (!g_ctx.scanner) {
            ImGui::TextDisabled("%s",UiText("Нет данных сканирования.","Hardware profile unavailable."));
        } else {
            static hw::HardwareProfile hp;
            static hw::HardwareScanner* shown=nullptr;
            static bool seen_ready=false;
            static double last=-2;
            const double now=ImGui::GetTime();
            const bool ready=g_ctx.scanner->IsReady();
            if(shown!=g_ctx.scanner || ready!=seen_ready || now<last || now-last>=1) {
                hp=g_ctx.scanner->GetSnapshot(); shown=g_ctx.scanner; seen_ready=ready; last=now;
            }
            if(!hp.cpu_brand.empty() || hp.topology_reported) {
                ImGui::Text("%s  |  %s",hp.cpu_brand.empty()?UiText("н/д (модель CPU не определена)","n/a (CPU brand pending)"):hp.cpu_brand.c_str(),hp.topology_reported ? hw::CpuClassName(hp.cpu_policy.cpu_class) :
                    UiText("Топология неизвестна","Topology unavailable"));
                if(hp.topology_reported) {
                    ImGui::Text("%uC / %uT  |  %uP + %uE  |  L3: %llu KiB (%u %s)  |  NUMA: %u",
                        hp.physical_cores,hp.logical_cores,hp.p_cores,hp.e_cores,static_cast<unsigned long long>(hp.l3_kb),
                        hp.l3_domains,UiText("доменов","domains"),hp.numa_nodes);
                }
                ImGui::Text("SSE2%s%s%s%s  |  %s: %u",hp.has_sse42?" +SSE4.2":"",hp.has_pclmul?" +PCLMUL":"",
                    hp.has_avx2?" +AVX2":"",hp.has_fma?" +FMA":"",UiText("Рабочих потоков","Worker cap"),hp.cpu_policy.worker_cap);
            } else {
                ImGui::TextDisabled("%s",UiText("Сведения о процессоре пока недоступны.","CPU details not available yet."));
            }
            if(!ready) {
                if(!hp.exe_version.empty())ImGui::Text("%s: %s",i18n::Tr(TextKey::HwExeBuildLabel),hp.exe_version.c_str());
                ImGui::TextDisabled("%s",ScanBusy()?UiText("ОЗУ, видеокарта и моды: сканирование...","RAM, GPU and mods: scan in progress..."):
                    UiText("ОЗУ, видеокарта и моды: данных пока нет.","RAM, GPU and mods: no scan data yet."));
            } else {
                ImGui::Text("%s: %llu MiB  |  %s: %s (%llu MiB)",i18n::Tr(TextKey::HwRamLabel),
                    static_cast<unsigned long long>(hp.total_ram_mb),i18n::Tr(TextKey::HwGpuLabel),hp.gpu_name.c_str(),
                    static_cast<unsigned long long>(hp.vram_mb));
                ImGui::TextDisabled("%s: %s (%u)  |  %s: %s",i18n::Tr(TextKey::HwModsLabel),ModWeightLabel(hp.mod_weight),
                    hp.active_mod_count,i18n::Tr(TextKey::HwExeBuildLabel),g_ctx.exe_version.c_str());
            }
        }
    }

    RenderTuningPanel(g_ctx.on_reset_health,modules::TelemetryCsvActive(),ScanBusy());

    // Active summary
    const int active_cnt = g_ctx.registry ? static_cast<int>(g_ctx.registry->CountActive()) : 0;
    const int total_cnt  = g_ctx.registry ? static_cast<int>(g_ctx.registry->Modules().size()) : 0;
    ImGui::Separator();
    ImGui::Text(i18n::Tr(TextKey::StatusSummaryFormat), active_cnt, total_cnt);
    ImGui::Spacing();

    // Top three main preset buttons: compatibility, performance and bypass.
    struct PresetCard { PresetMode mode; TextKey name,desc; const char* short_ru; const char* short_en; };
    static constexpr std::array<PresetCard,3> main_cards{{
        {PresetMode::Safe,TextKey::PresetSafeName,TextKey::PresetSafeTradeoff,"Совместимый","Compatible"},
        {PresetMode::Turbo,TextKey::PresetTurboName,TextKey::PresetTurboDesc,"Скорость","Performance"},
        {PresetMode::VanillaBypass,TextKey::PresetVanillaBypassName,TextKey::PresetVanillaBypassTradeoff,"Без ускор.","Bypass"}
    }};
    static constexpr std::array<PresetCard,2> extra_cards{{
        {PresetMode::Balanced,TextKey::PresetBalancedName,TextKey::PresetBalancedDesc,"Баланс","Balanced"},
        {PresetMode::Custom,TextKey::PresetCustomName,TextKey::PresetCustomDesc,"Вручную","Custom"}
    }};
    ImGui::Text("%s:",i18n::Tr(TextKey::PresetsTitle));
    const auto& style=ImGui::GetStyle();
    const float available=std::max(1.0f,ImGui::GetContentRegionAvail().x),gap=style.ItemSpacing.x;
    const float main_w=std::max(1.0f,(available-gap*2.0f)/3.0f);
    auto apply_preset=[&](PresetMode next_mode){
        if(g_ctx.config->preset==next_mode) return;
        if(modules::TelemetryCsvActive())
            modules::SetTelemetryRecording(false,RuntimeConfig::PresetToString(g_ctx.config->preset));
        g_ctx.config->bench_recording=false;
        g_ctx.config->preset=next_mode;
        SaveConfig();
        if(g_ctx.on_apply_config)g_ctx.on_apply_config();
    };
    for(size_t i=0;i<main_cards.size();++i) {
        const auto& card=main_cards[i];
        if(i>0) ImGui::SameLine();
        const bool selected=g_ctx.config->preset==card.mode;
        ImGui::PushID(static_cast<int>(card.mode));
        if(selected) {
            const ImVec4 col = card.mode==PresetMode::VanillaBypass ? ImVec4(.55f,.35f,.15f,1)
                             : card.mode==PresetMode::Turbo         ? ImVec4(.16f,.52f,.32f,1)
                                                                    : ImVec4(.18f,.44f,.58f,1);
            ImGui::PushStyleColor(ImGuiCol_Button, col);
        }
        const char* full=i18n::Tr(card.name);
        const char* visible=(ImGui::CalcTextSize(full).x+2*style.FramePadding.x<=main_w)?full:UiText(card.short_ru,card.short_en);
        const bool clicked=ImGui::Button(visible,ImVec2(main_w,32.0f));
        if(selected) ImGui::PopStyleColor();
        if(ImGui::IsItemHovered() || ImGui::IsItemFocused()) {
            ImGui::BeginTooltip();
            ImGui::PushTextWrapPos(ImGui::GetFontSize()*32);
            ImGui::Text("%s: %s",full,i18n::Tr(card.desc));
            ImGui::PopTextWrapPos();ImGui::EndTooltip();
        }
        ImGui::PopID();
        if(clicked && !selected) apply_preset(card.mode);
    }
    // Secondary row: balanced, custom, optional 3D skipping and detailed profiling.
    for(size_t i=0;i<extra_cards.size();++i) {
        const auto& card=extra_cards[i];
        if(i>0) ImGui::SameLine();
        const bool selected=g_ctx.config->preset==card.mode;
        ImGui::PushID(100+static_cast<int>(card.mode));
        if(selected) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(.28f,.46f,.36f,1));
        const bool clicked=ImGui::SmallButton(UiText(card.short_ru,card.short_en));
        if(selected) ImGui::PopStyleColor();
        if(ImGui::IsItemHovered()) ImGui::SetTooltip("%s: %s", i18n::Tr(card.name), i18n::Tr(card.desc));
        ImGui::PopID();
        if(clicked && !selected) apply_preset(card.mode);
    }
    ImGui::SameLine();
    if (g_ctx.registry) {
        if (auto* potato_mod = g_ctx.registry->FindById("balanced_speed5_render_decouple")) {
            const auto& pd = potato_mod->descriptor();
            bool potato_on = g_ctx.config->ShouldModuleBeEnabled(pd);
            const bool can_potato = g_ctx.config->CanOverride(pd) && !modules::TelemetryCsvActive();
            if (!can_potato) ImGui::BeginDisabled();
            if (ImGui::Checkbox(UiText("Экономия GPU на скорости 5", "Speed-5 GPU throttle"), &potato_on) && can_potato) {
                g_ctx.config->module_overrides[pd.id] = potato_on;
                g_ctx.config->last_changed_module = pd.id;
                SaveConfig();
                if (g_ctx.on_apply_config) g_ctx.on_apply_config();
            }
            if (!can_potato) ImGui::EndDisabled();
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
                ImGui::SetTooltip("%s", UiText(
                    "Выключено по умолчанию. В простое на скорости 5 снижает частоту перерисовки карты (только одиночная игра).",
                    "Off by default. Lowers map redraw rate while idle on speed 5 (single-player only)."));
            }
        }
    }
    ImGui::SameLine();
    {
        const bool rec_lock = modules::TelemetryCsvActive();
        ImGui::BeginDisabled(rec_lock || g_ctx.config->startup_protection_unavailable);
        if (ImGui::Checkbox(UiText("Подробные замеры (23)","Detailed profiling (23)"), &g_ctx.config->enable_phase_profiler)) {
            SaveConfig();
            if (g_ctx.on_apply_config) g_ctx.on_apply_config();
        }
        ImGui::EndDisabled();
    }
    bool desc_shown = false;
    for(const auto& card:main_cards) if(card.mode==g_ctx.config->preset) {
        ImGui::TextWrapped("%s: %s",i18n::Tr(card.name),i18n::Tr(card.desc)); desc_shown=true; break;
    }
    if(!desc_shown) for(const auto& card:extra_cards) if(card.mode==g_ctx.config->preset) {
        ImGui::TextWrapped("%s: %s",i18n::Tr(card.name),i18n::Tr(card.desc)); break;
    }

    RenderLiveSummaryCard();

    ImGui::Spacing();
    if(g_ctx.config->preset==PresetMode::Custom && !g_ctx.config->startup_protection_unavailable){
        ImGui::BeginDisabled(g_ctx.config->bench_recording || modules::TelemetryCsvActive());
        if(ImGui::Checkbox(UiText("Разрешить проверенные экспериментальные модули","Allow verified experiments"),
                           &g_ctx.config->allow_experimental)){
            SaveConfig();
            if(g_ctx.on_apply_config)g_ctx.on_apply_config();
        }
        ImGui::EndDisabled();
    }
    // Module list grouped by ModuleCategory
    ImGui::BeginChild("##mod_list", ImVec2(0.0f, 235.0f), true);
    if (g_ctx.registry) {
        const ModuleCategory order[] = {
            ModuleCategory::Memory,
            ModuleCategory::Threading,
            ModuleCategory::Scripts,
            ModuleCategory::Simulation,
            ModuleCategory::Render,
            ModuleCategory::AI_Turbo,
            ModuleCategory::Telemetry
        };
        for (ModuleCategory cat : order) {
            bool has_any = false;
            for (const auto& m : g_ctx.registry->Modules()) {
                if (m->descriptor().category == cat) { has_any = true; break; }
            }
            if (!has_any) continue;
            if (ImGui::CollapsingHeader(CategoryLabel(cat), ImGuiTreeNodeFlags_DefaultOpen)) {
                for (const auto& m : g_ctx.registry->Modules()) {
                    const auto& d = m->descriptor();
                    if (d.category != cat) continue;
                    bool enabled = g_ctx.config->ShouldModuleBeEnabled(d);
                    const bool can_toggle = g_ctx.config->CanOverride(d);
                    if (!can_toggle) ImGui::BeginDisabled();
                    if (ImGui::Checkbox(i18n::Tr(d.name_key), &enabled) && can_toggle) {
                        g_ctx.config->module_overrides[d.id] = enabled;
                        g_ctx.config->last_changed_module = d.id;
                        // Never mix two module configurations into one recording.
                        if (modules::TelemetryCsvActive()) {
                            modules::SetTelemetryRecording(false,RuntimeConfig::PresetToString(g_ctx.config->preset));
                            g_ctx.config->bench_recording=false;
                        }
                        SaveConfig();
                        if(g_ctx.on_apply_config) g_ctx.on_apply_config();
                    }
                    if (!can_toggle) ImGui::EndDisabled();

                    ImGui::SameLine();
                    ImGui::TextColored(d.mp_safe ? ImVec4(0.35f, 0.85f, 0.45f, 1.0f) : ImVec4(0.95f, 0.65f, 0.25f, 1.0f),
                                       "[%s]", i18n::Tr(d.mp_safe ? TextKey::BadgeMpSafe : TextKey::BadgeSolo));
                    ImGui::SameLine();
                    ImGui::TextColored(d.verified ? ImVec4(0.45f, 0.85f, 0.95f, 1.0f) : ImVec4(0.95f, 0.78f, 0.25f, 1.0f),
                                       "[%s]", i18n::Tr(d.verified ? TextKey::BadgeVerified : TextKey::BadgeUnverified));
                    ImGui::SameLine();
                    RenderModuleBadge(m->get_status(),d.id,d.verified);
                    ImGui::Indent(24.0f);
                    ImGui::TextDisabled("%s: %s | %s: %s",
                                        i18n::Tr(TextKey::LabelGain), i18n::Tr(d.gain_key),
                                        i18n::Tr(TextKey::LabelTradeoff), i18n::Tr(d.tradeoff_key));
                    ImGui::Unindent(24.0f);
                }
            }
        }
    }
    ImGui::EndChild();

    // Solo tunables sliders (active in Balanced/Turbo/Custom)
    if (g_ctx.config->preset != PresetMode::Safe && g_ctx.config->preset != PresetMode::VanillaBypass) {
        int idle_ms = static_cast<int>(g_ctx.config->speed5_idle_timeout_ms);
        const bool rec=modules::TelemetryCsvActive();
        ImGui::BeginDisabled(!UiMayChangeBenchConditions(rec));
        if (ImGui::SliderInt(i18n::Tr(TextKey::LabelIdleTimeout), &idle_ms, 50, 5000,"%d",ImGuiSliderFlags_AlwaysClamp))
            UiRunOutsideRecording(rec || modules::TelemetryCsvActive(),[&]{
                g_ctx.config->speed5_idle_timeout_ms = static_cast<uint32_t>(std::clamp(idle_ms,50,5000));
            });
        ImGui::EndDisabled();
        ImGui::TextDisabled("%s",UiText("Настройка частоты погоды и ИИ недоступна в этом выпуске.",
                                           "Weather and AI cadence tuning is unavailable in this release."));
    }

    RenderLivePanel();

    RenderUpdatesAndCacheSection();

    // Fallback click-outside close when game screen detector isn't active
    if (!modules::IsInMainMenu() &&
        ImGui::IsMouseClicked(ImGuiMouseButton_Left) &&
        !ImGui::IsWindowHovered(ImGuiHoveredFlags_AnyWindow | ImGuiHoveredFlags_AllowWhenBlockedByActiveItem)) {
        SetOverlayVisible(false);
    }

    // Options row
    ImGui::BeginDisabled(!UiMayChangeBenchConditions(modules::TelemetryCsvActive()));
    ImGui::Checkbox(i18n::Tr(TextKey::LabelAutoShowMenu), &g_ctx.config->auto_show_main_menu);
    ImGui::SameLine();
    ImGui::Checkbox(i18n::Tr(TextKey::LabelShowHud), &g_ctx.config->show_hud);
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::Checkbox(i18n::Tr(TextKey::LabelEnableMinidumps), &g_ctx.config->enable_minidumps);
    if(ImGui::IsItemHovered())ImGui::SetTooltip("%s",UiText("Применяется при следующем запуске.","Takes effect on the next launch."));

    // Action bar
    ImGui::Separator();
    const bool editing_locked=modules::TelemetryCsvActive();
    if(editing_locked) ImGui::TextWrapped("%s",UiText("Остановите запись CSV, чтобы менять параметры замера или сбрасывать защиту.",
        "Stop CSV recording before changing benchmark conditions or resetting protection."));
    ImGui::BeginDisabled(!UiMayChangeBenchConditions(editing_locked));
    if (ImGui::Button(i18n::Tr(TextKey::BtnApply)))
        UiRunOutsideRecording(editing_locked || modules::TelemetryCsvActive(),[&]{
            SaveConfig();
            if(g_ctx.on_apply_config) g_ctx.on_apply_config();
        });
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(!g_ctx.scanner || ScanBusy() || OverlayCpuTestActive() || modules::TelemetryCsvActive());
    if(ImGui::Button(i18n::Tr(TextKey::BtnRescanHw)))Rescan();
    ImGui::EndDisabled();
    ImGui::SameLine();
    const auto stats=modules::GetTelemetrySnapshot();
    const bool rec = stats.recording;
    if (modules::GetTelemetryCsvWriteErrors())
        ImGui::TextColored(ImVec4(1,.7f,.2f,1),"%s",UiText(
            "Ошибка записи CSV. Проверьте свободное место и доступ к папке, затем начните новую запись.",
            "CSV write failed. Check free space and folder permissions, then start a new recording."));
    const bool dirty = g_ctx.config->preset==PresetMode::VanillaBypass && stats.bypass_needs_restart;
    const bool cpu_busy=OverlayCpuTestActive();
    const bool timer_ready=CsvTimerReady() && !g_ctx.config->startup_protection_unavailable, scanning=ScanBusy();
    const bool may_toggle=UiMayToggleRecording(rec,dirty,cpu_busy,timer_ready,scanning);
    if(!may_toggle) ImGui::BeginDisabled();
    if (ImGui::Button(i18n::Tr(rec ? TextKey::BtnStopBench : TextKey::BtnStartBench)) &&
        UiMayToggleRecording(rec,dirty,OverlayCpuTestActive(),timer_ready,ScanBusy())) {
        if(rec)modules::SetTelemetryRecording(false,RuntimeConfig::PresetToString(g_ctx.config->preset));
        g_ctx.config->bench_recording = !rec;
        SaveConfig();
        if (g_ctx.on_apply_config) g_ctx.on_apply_config();
    }
    if(!may_toggle) ImGui::EndDisabled();
    ImGui::SameLine();
    if(!rec && !timer_ready) ImGui::TextDisabled("%s",UiText("Таймер недоступен: запись CSV не начнётся.","Timer unavailable: CSV recording cannot start."));
    else if(!rec && scanning) ImGui::TextDisabled("%s",UiText("Дождитесь окончания сканирования железа.","Wait for the hardware scan before recording."));
    else if(!rec && cpu_busy) ImGui::TextDisabled("%s",UiText("Дождитесь окончания самотеста CPU, затем начните замер CSV.","Wait for the CPU self-test before starting a CSV benchmark."));
    if(dirty) {
        ImGui::TextWrapped("%s",UiText("Для контрольного замера в режиме «Без ускорений» сохраните режим и перезапустите игру.",
                                      "For a control benchmark in No acceleration mode, save the mode and restart."));
    }
    if (ImGui::Button(i18n::Tr(TextKey::BtnSwitchLang))) {
        const auto next = (g_ctx.config->language == i18n::Language::RU) ? i18n::Language::EN : i18n::Language::RU;
        g_ctx.config->language = next;
        i18n::SetLanguage(next);
        SaveConfig();
    }
    ImGui::SameLine();
    if (ImGui::Button(i18n::Tr(TextKey::BtnOpenLogs))) {
        storage::OpenLogsFolderInExplorer();
    }
    ImGui::SameLine();
    if (ImGui::Button(i18n::Tr(TextKey::BtnCollapse))) {
        SetOverlayVisible(false);
    }

    ImGui::End();
}

} // namespace

void InvalidateOverlayRateWindow() noexcept {
    // F8 can close and reopen without a single ImGui frame when the HUD is off.
    // The following live sample must be a fresh baseline, not a rate across that gap.
    g_live_window_epoch.fetch_add(1,std::memory_order_relaxed);
}

void BindOverlayContext(const OverlayContext& ctx) {
    InvalidateOverlayRateWindow();
    StartOverlayPanels();
    g_ctx = ctx;
    g_lang_selected=ctx.config && ctx.config->first_run_completed;
    g_prev_in_menu=false;g_auto_shown_once=false;g_config_save_failed=false;
}

uint32_t GetOverlayHotkey() noexcept {
    return g_ctx.config ? g_ctx.config->toggle_hotkey : 0x2Du; // F8 is always available as an additional hotkey.
}

bool ShouldRenderHud() noexcept {
    return g_ctx.config && g_ctx.config->show_hud;
}

void UpdateAutoShowState() {
    // This existing presentation-maintenance tick also runs with F8 and the HUD
    // both hidden. Consume only the core's already-decided protective rollback.
    if(g_ctx.on_poll_health) {
        using Clock=std::chrono::steady_clock;
        static Clock::time_point next{};
        const auto now=Clock::now();
        if(now>=next) { next=now+std::chrono::milliseconds(250);g_ctx.on_poll_health(); }
    }
    if (!g_ctx.config || !g_ctx.config->auto_show_main_menu) return;
    const bool in_menu = modules::IsInMainMenu();
    if (in_menu && !g_prev_in_menu && !g_auto_shown_once) {
        SetOverlayVisible(true);
        g_auto_shown_once = true;
    } else if (!in_menu && g_prev_in_menu && g_ctx.config->first_run_completed) {
        SetOverlayVisible(false);
    }
    g_prev_in_menu = in_menu;
}

void RenderOverlayUi(bool show_main_window) {
    RenderHudWidget();
    if (!show_main_window || !g_ctx.config) return;

    if (!g_ctx.config->first_run_completed) {
        if (!g_lang_selected) {
            RenderLanguageScreen();
        } else {
            RenderCalibrationScreen();
        }
        return;
    }
    RenderMainDashboard();
}

} // namespace turbo::ui
