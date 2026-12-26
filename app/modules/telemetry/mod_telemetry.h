#pragma once
#include <cstdint>
#include <array>
#include <cmath>
#include <cstdio>

namespace turbo::modules {

// Cold observer. The optional pointer addresses exactly 24 hour samples and is
// borrowed only for this synchronous call; never retain it.
using GuardDayObserver=void(*)(uint64_t,const char*,const char*,double,double,double,uint64_t,uint64_t,bool,const double*);
void BindGuardDayObserver(GuardDayObserver) noexcept;
bool TelemetryTickCoverageComplete() noexcept;
// Bulk-counter coverage for the current/last recording, distinct from QPC coverage.
bool TelemetryCounterCoverageComplete() noexcept;
// Invalidate the pending/current row without doing disk I/O. Owner follows with the normal stop.
void InvalidateRecordingForConfigChange() noexcept;

// Cold UI diagnostic: failures in the latest CSV session (includes final flush).
unsigned GetTelemetryCsvWriteErrors() noexcept;
// Deep PhaseProfiler subphase hook diagnostics (bitmask over 16 subphases: 9 outer + 7 leaf).
uint32_t TelemetrySubphaseHooksMask() noexcept;
uint32_t TelemetrySubphaseHookCount() noexcept;

// A zero accumulated QPC duration is not an observed zero-cost stage.
// No sample count is presently available for every deep supply stage; use
// "n/a" until at least one positive finite duration exists. A mask marks
// positive timed stages, not complete coverage.
inline bool SupplyDurationObserved(double ms) noexcept {
    return std::isfinite(ms)&&ms>0.0;
}
inline std::array<char,40> SupplyDurationLabel(double ms) noexcept {
    std::array<char,40> out{};
    if(SupplyDurationObserved(ms)) {
        // Do not round a tiny but observed nonzero duration to misleading 0.000ms.
        if(ms<0.0005 || ms>=1000000.0)std::snprintf(out.data(),out.size(),"%.3gms",ms);
        else std::snprintf(out.data(),out.size(),"%.3fms",ms);
    } else std::snprintf(out.data(),out.size(),"n/a");
    return out;
}
struct TelemetryDayRow {
    uint64_t day = 0;
    double   hour_ms_avg = 0.0;
    double   day_ms = 0.0;
    double   midnight_spike_ms = 0.0;
    double   max_hour_ms_day = 0.0;
    double   outside_hour_ms = 0.0;
    double   paused_or_stall_ms = 0.0;
    bool     is_month_rollover = false;
    double   run_max_hour_ms = 0.0;
    uint64_t dropped_3d_frames = 0;
};

// Pure deterministic aggregator (unit-tested offline without hooking hoi4.exe).
// Fixes the old bug where midnight_spike_ms stayed stuck on a monotonic max.
struct TelemetryDayAggregator {
    uint32_t hour_in_day = 0;
    uint64_t day_index = 0;
    double   day_sim_ms = 0.0;
    double   day_max_hour_ms = 0.0;
    double   gap_ms_this_day = 0.0;
    double   run_max_hour_ms = 0.0;
    bool     saw_monthly_hook_this_day = false;
    uint64_t prev_dropped_3d = 0;

    void ResetRun(uint64_t current_dropped_3d) noexcept {
        hour_in_day = 0;
        day_index = 0;
        gap_ms_this_day = 0.0;
        day_sim_ms = 0.0;
        day_max_hour_ms = 0.0;
        run_max_hour_ms = 0.0;
        saw_monthly_hook_this_day = false;
        prev_dropped_3d = current_dropped_3d;
    }

    // Only the gap between completed work and the next tick is eligible.
    // A long-running tick is work, not a pause. Focus is sampled, not inferred.
    void NoteBetweenTicks(double gap_ms, bool both_background) noexcept {
        if (gap_ms > 2000.0 || (both_background && gap_ms > 250.0))
            gap_ms_this_day += gap_ms;
    }

    void NotifyMonthlyTick() noexcept {
        saw_monthly_hook_this_day = true;
    }

    // Returns true when 24 hours complete a day and fills out_row.
    bool OnHour(double hour_ms, double day_wall_ms, uint64_t cur_dropped_3d, TelemetryDayRow& out_row) noexcept {
        ++hour_in_day;
        day_sim_ms += hour_ms;
        if (hour_ms > day_max_hour_ms) day_max_hour_ms = hour_ms;
        if (hour_ms > run_max_hour_ms) run_max_hour_ms = hour_ms;

        if (hour_in_day < 24) return false;

        ++day_index;
        const bool is_month_roll=saw_monthly_hook_this_day; // F8 can start on ANY game date

        const double effective_day_ms = (day_wall_ms > day_sim_ms) ? day_wall_ms : day_sim_ms;
        const double outside_ms = (effective_day_ms > day_sim_ms) ? (effective_day_ms - day_sim_ms) : 0.0;

        out_row.paused_or_stall_ms = gap_ms_this_day < outside_ms ? gap_ms_this_day : outside_ms;
        gap_ms_this_day = 0.0;
        out_row.day = day_index;
        out_row.hour_ms_avg = day_sim_ms / 24.0;
        out_row.day_ms = effective_day_ms;
        out_row.midnight_spike_ms = day_max_hour_ms; // Legacy alias for this day's peak, not an observed midnight
        out_row.max_hour_ms_day = day_max_hour_ms;
        out_row.outside_hour_ms = outside_ms;
        out_row.is_month_rollover = is_month_roll;
        out_row.run_max_hour_ms = run_max_hour_ms;
        out_row.dropped_3d_frames = (cur_dropped_3d >= prev_dropped_3d) ? (cur_dropped_3d - prev_dropped_3d) : 0;

        prev_dropped_3d = cur_dropped_3d;
        hour_in_day = 0;
        day_sim_ms = 0.0;
        day_max_hour_ms = 0.0;
        saw_monthly_hook_this_day = false;
        return true;
    }
};

} // namespace turbo::modules
