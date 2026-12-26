// SPDX-License-Identifier: MIT
#include "tuning_panel.h"
#include "../core/process_lifetime.h"
#include "../core/auto_tuner.h"
#include "../core/config.h"
#include "../modules/modules_registry.h"
#include <optional>
#include "../core/phase_profiler.h"
#include "../core/i18n.h"
#include "../core/storage.h"
#include "../third_party/imgui/imgui.h"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

namespace turbo::ui {
const char* UiPhaseDisplayName(profile::Phase phase) noexcept {
    using P=profile::Phase;
    const auto label=[](const char* ru,const char* en) noexcept {
        return i18n::GetLanguage()==i18n::Language::RU?ru:en;
    };
    switch(phase) {
        case P::HourlyTick:return label("Расчёт игрового часа","Hourly tick");
        case P::Simulation:return label("Симуляция","Simulation");
        case P::Scripts:return label("Скрипты","Scripts");
        case P::Supply:return label("Снабжение","Supply");
        case P::AI:return label("Искусственный интеллект","AI");
        case P::Render:return label("Отрисовка","Rendering");
        case P::Save:return label("Сохранение","Saving");
        case P::Other:return label("Прочее","Other");
        case P::MonthlyInHour:return label("Месячный расчёт внутри часа","Monthly work within hour");
        case P::HourlyExcludingMonthly:return label("Час без измеренного месячного расчёта","Hour excluding observed monthly work");
        case P::ParForAiUpdate:return label("Параллельный расчёт ИИ","Parallel AI calculation");
        case P::ParForCtryHourly:return label("Параллельный расчёт стран","Parallel country updates");
        case P::CountryAiUpdate:return label("Обновление ИИ стран","Country AI update");
        case P::WeatherHourlyMath:return label("Расчёт погоды","Weather calculation");
        case P::MonthlyTick:return label("Месячный расчёт","Monthly tick");
        case P::TaskWait:return label("Ожидание рабочих задач","Task wait");
        case P::ScriptedWinMgrUpd:return label("Обновление скриптового интерфейса","Scripted UI update");
        case P::GMapUpdate:return label("Обновление карты","Map update");
        case P::EntityAnimUpdate:return label("Обновление анимаций","Animation update");
        case P::SupplyUpdate:return label("Пересчёт снабжения","Supply update");
        case P::CountryMonthlyUpd:return label("Месячное обновление стран","Monthly country update");
        case P::PeaceConfAi:return label("ИИ мирных конференций","Peace conference AI");
        case P::DailyTick:return label("Суточный расчёт","Daily tick");
        case P::AndTrigEval:return label("Условие И","AND trigger");
        case P::NorTrigEval:return label("Условие НИ","NOR trigger");
        case P::OrTrigEval:return label("Условие ИЛИ","OR trigger");
        case P::ScriptValEval:return label("Вычисление скриптовых значений","Script value evaluation");
        case P::ModifierGetValue:return label("Чтение модификаторов","Modifier lookup");
        case P::LocFindByHash:return label("Поиск локализации","Localization lookup");
        case P::VarMapFind:return label("Поиск переменных","Variable lookup");
        case P::ProvincePathfind:return label("Поиск пути между провинциями","Province pathfinding");
        case P::TradeOfferEval:return label("Проверка торговых предложений","Trade offer evaluation");
        case P::AiStrategyUpdate:return label("Обновление стратегии ИИ","AI strategy update");
        case P::Count:break;
    }
    return label("Неизвестная фаза","Unknown phase");
}
namespace {
const char* tr(const char* ru,const char* en) { return i18n::GetLanguage()==i18n::Language::RU?ru:en; }
struct Published { tune::Status value; bool checked{}, valid{}, latest_ok{}; };
// Only a visible panel requests samples; reading the filesystem never takes
// place on the rendering thread. A cold explicit shutdown joins the worker.
class StatusReader {
    std::mutex lock_;
    std::condition_variable cv_;
    std::thread worker_;
    bool stop_{},requested_{};
    Published last_{};
    void run() noexcept {
        for (;;) {
            {
                std::unique_lock lock(lock_);
                cv_.wait(lock,[this]{return stop_ || requested_;});
                if (stop_) return;
                requested_=false;
            }
            tune::Status value; bool ok=false;
            try { ok=tune::ReadStatus(std::filesystem::path(storage::GetRootDir())/L"autotune_status.json",value); }
            catch (...) { ok=false; }
            std::lock_guard lock(lock_);
            if (stop_) return;
            last_.checked=true; last_.latest_ok=ok;
            if(ok) {last_.value=std::move(value); last_.valid=true;}
        }
    }
public:
    ~StatusReader() { close(); }
    void begin() noexcept { std::lock_guard lock(lock_); stop_=false; requested_=false; last_={}; }
    void poll(Published& dst) {
        std::unique_lock lock(lock_,std::try_to_lock);
        if (!lock || stop_) return;
        dst=last_;
        if (!worker_.joinable()) { try { worker_=std::thread([this]{run();}); }
            catch (...) { dst.checked=true; dst.latest_ok=false; return; } }
        requested_=true; cv_.notify_one();
    }
    void close() noexcept {
        std::thread t;
        {std::lock_guard lock(lock_); stop_=true; requested_=false; t=std::move(worker_); cv_.notify_one();}
        if(t.joinable()) t.join();
    }
};
StatusReader& reader() {static ProcessLifetime<StatusReader> r;return r.get();}
bool active(std::string_view s) {return s=="running" || s=="warming" || s=="starting" || s=="preparing";}
bool done(std::string_view s) {return s=="completed" || s=="done" || s=="complete" || s=="finished";}
const char* state_label(const std::string& state) {
    if(active(state))return tr("В работе","Running");
    if(done(state))return tr("Завершено","Complete");
    if(state=="interrupted")return tr("Прервано","Interrupted");
    if(state=="incomplete")return tr("Неполные данные","Incomplete");
    if(state=="idle")return tr("Ожидание","Idle");
    if(state=="failed" || state=="error")return tr("Ошибка","Failed");
    if(state=="cancelled" || state=="canceled")return tr("Остановлено","Stopped");
    return state.c_str();
}
// Read the entire ISO-8601 timestamp written by .NET or the native tuner.
// Stray suffixes or impossible times must not manufacture a live ETA.
constexpr long long utc_seconds(std::string_view s) noexcept {
    if(s.size()<20 || s[4]!='-' || s[7]!='-' || s[10]!='T' || s[13]!=':' || s[16]!=':') return -1;
    auto read=[&](size_t i,size_t n) {
        if(i+n>s.size()) return -1;
        int v=0; for(size_t j=0;j<n;++j) {const auto c=s[i+j]; if(c<'0'||c>'9') return -1; v=v*10+c-'0';} return v;
    };
    const int yy=read(0,4),mm=read(5,2),dd=read(8,2),h=read(11,2),m=read(14,2),sec=read(17,2);
    using namespace std::chrono;
    const year_month_day date{year{yy},month{static_cast<unsigned>(mm)},day{static_cast<unsigned>(dd)}};
    if(yy<1970 || !date.ok() || h<0 || h>23 || m<0 || m>59 || sec<0 || sec>59)return -1;
    size_t i=19;
    if(s[i]=='.') {
        size_t start=++i; while(i<s.size() && s[i]>='0' && s[i]<='9') ++i;
        if(i==start || i-start>9 || i==s.size()) return -1;
    }
    int offset=0;
    if(s[i]=='Z'||s[i]=='z') { if(i+1!=s.size()) return -1; }
    else {
        if((s[i]!='+' && s[i]!='-') || s.size()-i!=6 || s[i+3]!=':')return -1;
        const int oh=read(i+1,2),om=read(i+4,2);
        if(oh<0||oh>23||om<0||om>59)return -1;
        offset=(oh*60+om)*60*(s[i]=='+'?1:-1);
    }
    return duration_cast<seconds>(sys_days{date}.time_since_epoch()).count()+h*3600+m*60+sec-offset;
}
static_assert(utc_seconds("1970-01-01T00:00:00Z")==0);
static_assert(utc_seconds("1970-01-01T03:30:00.1234567+03:30")==0);
static_assert(utc_seconds("1970-01-01T00:00:00-03:30")==12600);
static_assert(utc_seconds("2024-02-29T23:59:59Z")>=0 && utc_seconds("2023-02-29T12:00:00Z")==-1);
static_assert(utc_seconds("2025-01-01T01:02:03junkZ")==-1 && utc_seconds("2025-01-01T25:00:00Z")==-1);
static_assert(utc_seconds("2025-01-01T01:02:03.Z")==-1 && utc_seconds("2025-01-01T01:02:03+01:99")==-1);
void progress(const tune::Status& s,bool stale_file,bool cpu,bool external) {
    const unsigned stages=s.total_stages, days=s.target_days, day=std::min(s.day,days);
    const auto display=UiProgress(cpu,done(s.state),s.stage,stages,day,days);
    const auto step=display.step;
    char line[160]{};
    if(stages && days) std::snprintf(line,sizeof(line),"%s %u/%u  |  %s %u/%u",tr("Шаг","Stage"),step,stages,tr("День","Day"),day,days);
    else if(stages)std::snprintf(line,sizeof(line),"%s %u/%u",tr("Шаг","Stage"),step,stages);
    else if(days)std::snprintf(line,sizeof(line),"%s %u/%u",tr("День","Day"),day,days);
    else std::snprintf(line,sizeof(line),"%s",state_label(s.state));
    ImGui::ProgressBar(display.fraction,ImVec2(-1,17),line);
    const long long update=utc_seconds(s.updated_utc);
    const long long now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const long long age=update>=0 && now>=update?now-update:-1;
    // The archive watcher normally publishes every five seconds. ETA describes
    // simulated days remaining, not proof the producer is still running.
    const bool stale=stale_file || (external && active(s.state) && !UiFreshHeartbeat(age));
    if(active(s.state) && !stale && s.eta_seconds && age>=0 && age<static_cast<long long>(s.eta_seconds)) {
        const auto left=static_cast<unsigned long long>(s.eta_seconds-age);
        ImGui::Text("%s: %s  |  %s ~%02llu:%02llu",tr("Состояние","State"),state_label(s.state),tr("Осталось","Remaining"),left/60,left%60);
    } else ImGui::Text("%s: %s%s",tr("Состояние","State"),state_label(s.state),stale?tr(" (последние данные)"," (last known)"):"");
    if(!s.updated_utc.empty()) ImGui::TextDisabled("%s: %s",tr("Обновлено","Updated"),s.updated_utc.c_str());
    if(!s.current_case.empty()) ImGui::Text("%s: %s",tr("Сценарий","Case"),s.current_case.c_str());
    if(done(s.state) && cpu) {
        if(s.recommended_batch) ImGui::Text("%s: %u",tr("Измеренный порог пакета CPU","Measured CPU batch crossover"),s.recommended_batch);
        else ImGui::TextDisabled("%s",tr("Ускорение ядра CPU не подтверждено.","No CPU-kernel speedup was measured."));
        ImGui::TextDisabled("%s",tr("Самотест не определяет лучший игровой пресет.","The CPU test does not determine the best game preset."));
    } else if(done(s.state) && !s.best_preset.empty())
        ImGui::Text("%s: %s",tr("Рекомендация архива","Archive recommendation"),s.best_preset.c_str());
    if(!s.summary.empty()) ImGui::TextWrapped("%s",s.summary.c_str());
}
}
void StartOverlayPanels() noexcept { reader().begin(); }
void StopOverlayPanels() noexcept { reader().close(); }
bool OverlayCpuTestActive() noexcept { return tune::Global().Busy(); }
void RenderTuningPanel(HealthResetOutcome (*reset_health)(),bool recording,bool scanning) {
    if(!ImGui::CollapsingHeader(tr("Автонастройка и защита###tune-panel","Automatic tuning and protection###tune-panel"),ImGuiTreeNodeFlags_DefaultOpen)) return;
    static Published disk; static tune::Status local; static std::vector<profile::Row> phases;
    static double sampled=-2; static bool launch_rejected=false; static std::optional<HealthResetOutcome> reset_result;
    const double now=ImGui::GetTime();
    if(now<sampled || now-sampled>=.5) {
        local=tune::Global().Snapshot(); phases=profile::Global().Top(profile::PhaseProfiler::PhaseCount);
        // Keep the worker asynchronous and bounded to two requests per second.
        reader().poll(disk); sampled=now;
    }
    if(disk.valid) {
        const bool cpu_file=disk.value.current_case.starts_with("cpu_");
        ImGui::TextUnformatted(cpu_file ? tr("Отчёт самотеста CPU","CPU self-test report") :
            tr("Автоподбор по прогонам","Benchmark auto-tune"));
        progress(disk.value,!disk.latest_ok,cpu_file,true);
    } else ImGui::TextDisabled("%s",!disk.checked ? tr("Проверяю статус автоподбора...","Checking status...") :
        tr("Нет доступного отчёта autotune_status.json","No autotune_status.json report available"));
    if(local.state!="idle") {ImGui::TextUnformatted(tr("Самотест CPU","CPU self-test"));progress(local,false,true,false);}
    const bool running=OverlayCpuTestActive();
    ImGui::BeginDisabled(!UiMayStartCpuTest(running,recording,scanning));
    if(ImGui::Button(tr("Проверка процессора###cpu-self","CPU self-test###cpu-self"))) {
        // Keep the optional ABBA status file owned by the external experiment.
        launch_rejected=!tune::Global().Start({},6); sampled=-2;
    }
    ImGui::EndDisabled();
    if(recording)ImGui::TextDisabled("%s",tr("Во время записи CSV самотест CPU исказил бы замер.","CPU self-test is unavailable while recording a CSV benchmark."));
    else if(scanning)ImGui::TextDisabled("%s",tr("Дождитесь окончания сканирования железа.","Wait for the hardware scan to finish."));
    else if(launch_rejected)ImGui::TextDisabled("%s",tr("Самотест уже выполняется или не запустился.","Self-test busy or unavailable."));
    if(reset_health) {
        if(!recording && !scanning && !launch_rejected)ImGui::SameLine();
        ImGui::BeginDisabled(!UiMayChangeBenchConditions(recording));
        if(ImGui::Button(tr("Сбросить блокировки и откаты###health-reset","Reset protection blocks and rollbacks###health-reset")))
            ImGui::OpenPopup("##confirm-health");
        ImGui::EndDisabled();
        if(ImGui::BeginPopup("##confirm-health")) {
            ImGui::TextWrapped("%s",tr("Снять сохранённые решения о карантине и регрессиях?","Clear stored quarantine and regression decisions?"));
            ImGui::BeginDisabled(!UiMayChangeBenchConditions(recording));
            if(ImGui::Button(tr("Сбросить###yes-reset","Reset###yes-reset")) &&
               UiRunOutsideRecording(recording || modules::TelemetryCsvActive(),[&]{reset_result=reset_health();}))
                ImGui::CloseCurrentPopup();
            ImGui::EndDisabled();
            ImGui::SameLine(); if(ImGui::Button(tr("Отмена###no-reset","Cancel###no-reset"))) ImGui::CloseCurrentPopup();
            ImGui::EndPopup();
        }
        if(reset_result) {
            switch(*reset_result) {
                case HealthResetOutcome::NoneSaved: ImGui::TextWrapped("%s",tr("Сброс не сохранён. Предыдущие решения защиты оставлены.",
                    "Reset not saved. Previous protection decisions were kept."));break;
                case HealthResetOutcome::GuardOnly: ImGui::TextWrapped("%s",tr("Откаты сброшены и сохранены. Сброс карантина Crash Guard не сохранён.",
                    "Regression decisions were reset and saved. The Crash Guard quarantine reset was not saved."));break;
                case HealthResetOutcome::BothSaved: ImGui::TextWrapped("%s",tr("Откаты и карантин сброшены и сохранены.",
                    "Rollback and quarantine resets were both saved."));break;
            }
        }
    }
    ImGui::TextUnformatted(tr("Фазы симуляции","Simulation phases"));
    if(phases.empty()) {ImGui::TextDisabled("%s",tr("Измеренных фаз пока нет.","No phase measurements yet."));return;}
    ImGui::TextWrapped("%s",tr("Со старта или последнего сброса, не только текущего пресета. Вложенные фазы входят в часовой тик: проценты не складываются.",
                              "Since startup or last reset, not just this preset. Nested phases are part of the hourly tick: percentages are not additive."));
    if(!profile::Global().WorkerCapacityComplete()) ImGui::TextDisabled("%s",tr(
        "Лимит потоков профиля: часть измерений отсутствует.","Profiler worker capacity exceeded: some measurements are missing."));
    ImGui::TextWrapped("%s",tr("Выборка: время оценено по образцам. Без образцов показано н/д; ненаблюдаемые фазы не выводятся.",
                              "Sampled time is an estimate. Without samples timing is n/a; unobserved phases are omitted."));
    if(ImGui::BeginTable("##phase-rank",6,ImGuiTableFlags_RowBg|ImGuiTableFlags_BordersInnerH|ImGuiTableFlags_ScrollX|ImGuiTableFlags_SizingFixedFit)) {
        ImGui::TableSetupColumn(tr("Фаза","Phase"));ImGui::TableSetupColumn(tr("Метод","Method"));
        ImGui::TableSetupColumn(tr("мс/час","ms/hour"));ImGui::TableSetupColumn(tr("мс/день","ms/day"));
        ImGui::TableSetupColumn(tr("% дня","% of day"));ImGui::TableSetupColumn(tr("Вызовы / замеры","Calls / samples"));
        ImGui::TableHeadersRow();
        for(const auto& row:phases) {
            ImGui::TableNextRow();ImGui::TableNextColumn();ImGui::TextUnformatted(UiPhaseDisplayName(row.phase));
            if(row.name && ImGui::IsItemHovered())ImGui::SetTooltip("%s",row.name);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(row.sampled?tr("выборка","sampled"):(row.phase==profile::Phase::HourlyExcludingMonthly?tr("без месячного","minus monthly"):tr("включительно","inclusive")));
            ImGui::TableNextColumn();if(row.timing_known)ImGui::Text("%.3f",row.ms_per_hour);else ImGui::TextDisabled("%s",tr("н/д","n/a"));
            ImGui::TableNextColumn();if(row.timing_known)ImGui::Text("%.3f",row.ms_per_day);else ImGui::TextDisabled("%s",tr("н/д","n/a"));
            ImGui::TableNextColumn();if(row.timing_known)ImGui::Text("%.2f%%",row.pct_day);else ImGui::TextDisabled("%s",tr("н/д","n/a"));
            ImGui::TableNextColumn();ImGui::Text("%llu / %llu",static_cast<unsigned long long>(row.calls),static_cast<unsigned long long>(row.samples));
        }
        ImGui::EndTable();
    }
}
}
