// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <cstdint>
namespace turbo { enum class HealthResetOutcome; }
namespace turbo::profile { enum class Phase : std::uint8_t; }
namespace turbo::ui {
constexpr bool UiMayChangeBenchConditions(bool recording) noexcept { return !recording; }
template<class Action>
constexpr bool UiRunOutsideRecording(bool recording,Action action) {
    if(!UiMayChangeBenchConditions(recording))return false;
    action();return true;
}
constexpr bool UiMayStartCpuTest(bool cpu_busy, bool recording, bool scanning=false) noexcept {
    return !cpu_busy && !recording && !scanning;
}
constexpr bool UiMayToggleRecording(bool recording, bool dirty_baseline, bool cpu_busy,
                                    bool timer_ready=true, bool scanning=false) noexcept {
    // Invalid starting conditions must NEVER disable stopping an existing CSV.
    return recording || (timer_ready && !dirty_baseline && !cpu_busy && !scanning);
}
constexpr bool TestUiBenchmarkExclusion() noexcept {
    int applied=0;
    if(UiRunOutsideRecording(true,[&]{++applied;}) || applied!=0 ||
       !UiRunOutsideRecording(false,[&]{++applied;}) || applied!=1)return false;
    for(int busy=0;busy<2;++busy) for(int rec=0;rec<2;++rec) for(int scan=0;scan<2;++scan) {
        if(UiMayStartCpuTest(busy,rec,scan)!=(busy+rec+scan==0))return false;
        for(int dirty=0;dirty<2;++dirty) for(int ready=0;ready<2;++ready)
            if(UiMayToggleRecording(rec,dirty,busy,ready,scan)!=(rec || (ready && !dirty && !busy && !scan)))return false;
    }
    return true;
}
struct UiTuneProgress { unsigned step{}; float fraction{}; };
constexpr UiTuneProgress UiProgress(bool cpu, bool done, unsigned stage, unsigned stages, unsigned day, unsigned days) noexcept {
    stage=std::min(stage,stages);day=std::min(day,days);
    if(done)return {stages,1.0f};
    if(cpu) { // the native worker publishes a 1-based CURRENT kernel stage
        return {stage,stages && stage?static_cast<float>(stage-1)/stages:0.0f};
    }
    // Archive writer publishes the number of COMPLETED cases and a day of
    // the next missing case. Day 1 is the excluded warm-up, not a measured day.
    const float partial=days>1?(day?static_cast<float>(day-1)/(days-1):0.0f):static_cast<float>(day);
    if(!stages)return {0,partial};
    return {stage<stages?stage+1:stages,std::min(1.0f,(stage+partial)/stages)};
}
constexpr bool UiFreshHeartbeat(long long age) noexcept {return age>=0 && age<=90;}
constexpr bool TestUiTuneProgress() noexcept {
    const auto first=UiProgress(false,false,0,7,19,38),second=UiProgress(false,false,1,7,19,38);
    return first.step==1 && first.fraction>0.069f && first.fraction<0.070f &&
           second.step==2 && second.fraction>0.212f && second.fraction<0.213f &&
           UiProgress(false,false,0,7,1,38).fraction==0 && UiProgress(false,true,7,7,38,38).fraction==1 &&
           UiProgress(false,false,20,7,400,38).fraction==1 && UiProgress(false,false,0,0,0,0).fraction==0 &&
           UiProgress(true,false,1,4,0,0).fraction==0 && UiProgress(true,false,2,4,0,0).fraction==0.25f &&
           UiProgress(true,true,4,4,0,0).fraction==1 && !UiFreshHeartbeat(-1) && UiFreshHeartbeat(90) && !UiFreshHeartbeat(91);
}
static_assert(TestUiBenchmarkExclusion() && TestUiTuneProgress());
const char* UiPhaseDisplayName(profile::Phase phase) noexcept;
bool OverlayCpuTestActive() noexcept;
void RenderTuningPanel(HealthResetOutcome (*reset_health)(), bool recording, bool scanning);
void StartOverlayPanels() noexcept;
void StopOverlayPanels() noexcept;
}
