#include "mod_telemetry.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <limits>
namespace turbo::modules {
namespace {
// Recording the actual QPC clock does not require the optional bulk counter source.
constexpr bool CsvCountersRequested(bool recording,bool diagnostics) noexcept {
    return recording && diagnostics;
}
constexpr bool CountersCovered(bool diagnostics,bool counters_intact,bool ticks_intact) noexcept {
    return diagnostics && counters_intact && ticks_intact;
}
struct SessionStep { bool close,open,new_epoch; };
constexpr SessionStep PlanSession(bool was,bool enabled,bool labels_changed) noexcept {
    // A pure Stop retains the last valid snapshot for the same preset's final log.
    // A new run or any label change must not borrow a previous run's diagnostics.
    return {was && (!enabled || labels_changed),enabled && (!was || labels_changed),
            labels_changed || (enabled && !was)};
}
// Producer-side fence only. A protective change never waits for a row, lock,
// device or disk. Closing the destination is a separate, ordinary cold stop.
struct RecordingFence {
    std::atomic<bool> cut{false};
    void invalidate() noexcept {cut.store(true,std::memory_order_seq_cst);}
    void on_open(bool was_recording) noexcept {
        if(!was_recording)cut.store(false,std::memory_order_seq_cst);
    }
    bool allows(bool rec,uint64_t row_epoch,uint64_t live_epoch) const noexcept {
        return rec && row_epoch==live_epoch && !cut.load(std::memory_order_seq_cst);
    }
};
static_assert(std::atomic<bool>::is_always_lock_free);
RecordingFence g_recording_fence;
enum ClockField : size_t { Hour,Day,DayPeak,RunPeak,Outside,Stall,DropRate,WallMean,RenderCovered,ClockFields };
using ClockValues=std::array<double,ClockFields>;
struct ClockPublication {
    std::atomic<uint64_t> seq{},epoch{};
    std::array<std::atomic<double>,ClockFields> value{};
    // Only the owning simulation thread publishes. The HUD/summary may read
    // concurrently; every successful read is one packet for the requested epoch.
    void publish(uint64_t e,const ClockValues& v) noexcept {
        const auto n=seq.load(std::memory_order_relaxed);
        seq.store(n+1,std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);
        epoch.store(e,std::memory_order_relaxed);
        for(size_t i=0;i<v.size();++i)value[i].store(v[i],std::memory_order_relaxed);
        seq.store(n+2,std::memory_order_release);
    }
    ClockValues read(uint64_t e) const noexcept {
        for(unsigned tries=0;tries<3;++tries) {
            const auto n=seq.load(std::memory_order_acquire);
            if(n&1u)continue;
            const auto key=epoch.load(std::memory_order_relaxed);
            ClockValues out{};
            if(key==e)for(size_t i=0;i<out.size();++i)out[i]=value[i].load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);
            if(n==seq.load(std::memory_order_relaxed))return out;
        }
        return {}; // never stall rendering on telemetry publication
    }
};
static_assert(std::atomic<double>::is_always_lock_free && std::atomic<uint64_t>::is_always_lock_free);

struct FpsSample { float avg{},low{}; };
static_assert(sizeof(FpsSample)==sizeof(uint64_t));
// One presentation owner publishes an immutable rolling estimate with the
// recording epoch and the simulator's day ticket of the contributing Present.
// The HUD may use the last estimate; a CSV day may not borrow another day's.
struct FpsPacket {
    uint64_t day{}; FpsSample value{};
    FpsSample for_day(uint64_t expected) const noexcept {
        return expected && day==expected ? value : FpsSample{};
    }
};
struct FpsPublication {
    std::atomic<uint64_t> seq{},epoch{},day{},pair{};
    void publish(uint64_t key,uint64_t ticket,FpsSample sample) noexcept {
        const auto n=seq.load(std::memory_order_relaxed);
        seq.store(n+1,std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);
        epoch.store(key,std::memory_order_relaxed);day.store(ticket,std::memory_order_relaxed);
        pair.store(std::bit_cast<uint64_t>(sample),std::memory_order_relaxed);
        seq.store(n+2,std::memory_order_release);
    }
    FpsPacket read(uint64_t key) const noexcept {
        for(unsigned tries=0;tries<3;++tries) {
            const auto n=seq.load(std::memory_order_acquire);
            if(n&1u)continue;
            const auto same=epoch.load(std::memory_order_relaxed)==key;
            const FpsPacket result{day.load(std::memory_order_relaxed),
                std::bit_cast<FpsSample>(pair.load(std::memory_order_relaxed))};
            std::atomic_thread_fence(std::memory_order_acquire);
            if(n==seq.load(std::memory_order_relaxed))return same?result:FpsPacket{};
        }
        return {}; // contention is missing data, never stale data or a render wait
    }
};
struct FrameMsWindow {
    uint64_t epoch{},published_day{};
    std::array<double,120> times{};
    unsigned count{},position{},cadence{};
    bool add(uint64_t key,double value,FpsSample& result,uint64_t day=0) noexcept {
        if(epoch!=key) { epoch=key; published_day=0; count=position=cadence=0; }
        if(!(value>0.0 && value<=5000.0)) return false; // also rejects NaN
        times[position]=value; position=(position+1u)%times.size();
        if(count<times.size()) ++count;
        if(count<10)return false;
        const bool due=(++cadence%16u)==1u;
        // A newly observed recording day may have just one new valid frame.
        // Refresh from it instead of attributing yesterday's cached pair to today.
        if(!due && (!day || published_day==day))return false;
        std::array<double,120> ordered{}; double total=0;
        for(unsigned i=0;i<count;++i) { ordered[i]=times[i]; total+=times[i]; }
        std::sort(ordered.begin(),ordered.begin()+count);
        const double mean=total/count, slow=ordered[(count*99u-1u)/100u]; // nearest rank p99
        result={static_cast<float>(mean>0.01 ? 1000.0/mean : 0.0),
                static_cast<float>(slow>0.01 ? 1000.0/slow : 0.0)};
        published_day=day;
        return true;
    }
};

// CSV FPS is a bounded intra-day rolling sample, never a lifetime or all-frame average.
struct DailyFrameMsWindow {
    FrameMsWindow elapsed;uint64_t epoch{},ticket{};
    bool add(uint64_t key,uint64_t day,double value,FpsSample& result) noexcept {
        if(!day)return false;
        if(epoch!=key||ticket!=day){epoch=key;ticket=day;elapsed={};return false;}
        return elapsed.add(key,value,result,day);
    }
};

// Fixed-size row prepared before opening or modifying its destination. to_chars
// never uses the host process LC_NUMERIC (which can use comma decimal separators).
struct CsvFields {
    char* at; char* end; bool ok=true, first=true;
    void raw(std::string_view v) noexcept {
        if(!ok || v.size()>static_cast<size_t>(end-at)) {ok=false;return;}
        for(char c:v) *at++=c;
    }
    void field() noexcept {if(first)first=false;else raw(",");}
    void digits(uint64_t n) noexcept {
        if(!ok)return;
        const auto v=std::to_chars(at,end,n); at=v.ptr; ok=v.ec==std::errc{};
    }
    void number(uint64_t n) noexcept {field();digits(n);}
    void decimal(double n,int digits) noexcept {
        field(); if(!ok || !std::isfinite(n)){ok=false;return;}
        const auto v=std::to_chars(at,end,n,std::chars_format::fixed,digits); at=v.ptr; ok=v.ec==std::errc{};
    }
    void label(std::string_view v) noexcept {
        field();
        for(char c:v) if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_')) {
            ok=false;return; // reject malformed input instead of creating another row/column
        }
        raw(v);
    }
};
// A true callback is tied to the same observation ticket as the completed day.
// A reporter admitted before a reset/day boundary must never mark the next day.
struct MonthWindow {
    std::atomic<uint64_t> state{}; uint64_t next{}; // single owner advances; producers only mark
    uint64_t ticket() const noexcept {return state.load(std::memory_order_acquire)&~uint64_t{1};}
    void mark(uint64_t id) noexcept {
        if(id && !(id&1))state.compare_exchange_strong(id,id|1u,std::memory_order_relaxed);
    }
    bool advance() noexcept {
        next=next>=UINT64_MAX-2?2:next+2;
        return (state.exchange(next,std::memory_order_acq_rel)&1u)!=0;
    }
};
enum class MonthEvidence {Unknown,NoCallback,Observed};
constexpr MonthEvidence ClassifyMonth(bool event,bool full_source_coverage,bool valid_window) noexcept {
    return !valid_window?MonthEvidence::Unknown:event?MonthEvidence::Observed:
        full_source_coverage?MonthEvidence::NoCallback:MonthEvidence::Unknown;
}
// End-to-end wall intervals (including time OUTSIDE the tick and pauses).
// One simulation owner supplies existing end-QPC values. Starting mid-run is
// unanchored: the first group of 24 callbacks cannot form 24 such intervals.
struct WallHourDeltas {
    std::array<uint64_t,24> ticks{};
    int64_t previous=-1,previous_hz{},start=-1,hz{};
    unsigned next{};
    bool clean=false;
    void note(unsigned index,int64_t end,int64_t frequency,bool qualified) noexcept {
        if(index==0) {
            clean=(next==ticks.size());
            next=0; start=previous; hz=frequency;
        }
        if(index>=ticks.size()){clean=false; previous=-1; next=0; return;}
        const bool ok=qualified && previous>=0 && end>=previous &&
                      frequency>0 && previous_hz==frequency && hz==frequency;
        if(!ok || index!=next) clean=false;
        ticks[index]=ok ? static_cast<uint64_t>(end)-static_cast<uint64_t>(previous) : 0;
        previous=(qualified && end>=0 && frequency>0) ? end : -1;
        previous_hz=frequency;
        next=index+1;
    }
    bool matches(double day_ms) const noexcept {
        if(!clean || next!=ticks.size() || hz<=0 || start<0 || previous<=start ||
           !(day_ms>0.0) || !std::isfinite(day_ms)) return false;
        // The intervals telescope to this same day's measured raw wall time.
        const double raw_ms=static_cast<double>(previous-start)*1000.0/static_cast<double>(hz);
        return std::abs(raw_ms-day_ms)<=0.001;
    }
};
struct CsvCounts {
    uint64_t hits,checks,module_skips,module_checks,decisions; bool complete,render_complete,tick_complete;
    bool dirty_bypass=false;
    bool month_source_coverage=false; // require explicit, full-window evidence; no guessed calendar
};
size_t FormatDayCsv(char* dst,size_t capacity,const TelemetryDayRow& r,std::string_view preset,
                    std::string_view case_tag,FpsSample fps,const CsvCounts& c,const WallHourDeltas* wall=nullptr) noexcept {
    CsvFields w{dst,dst+capacity};
    w.number(r.day); w.label(preset); w.decimal(r.hour_ms_avg,3); w.decimal(r.day_ms,3);
    // Historical midnight_spike_ms is an alias of the observed maximum hourly
    // duration, NOT an identified midnight. Keep its column for existing readers.
    w.decimal(r.midnight_spike_ms,3); w.decimal(r.max_hour_ms_day,3); w.decimal(r.outside_hour_ms,3);
    const auto month=ClassifyMonth(r.is_month_rollover,c.month_source_coverage,c.tick_complete);
    if(month==MonthEvidence::Observed)w.number(1);
    else if(month==MonthEvidence::NoCallback)w.number(0);
    else w.field();
    w.decimal(r.run_max_hour_ms,3); w.number(r.dropped_3d_frames);
    if(fps.avg==0)w.field();else w.decimal(fps.avg,1);
    if(fps.low==0)w.field();else w.decimal(fps.low,1);
    w.decimal(r.paused_or_stall_ms,3);
    w.number(c.hits); w.number(c.checks); w.number(r.dropped_3d_frames); w.number(c.decisions);
    w.number(c.complete?1:0); w.label(case_tag); w.number(c.module_skips); w.number(c.module_checks);
    w.number(c.render_complete?1:0); w.label("render_final_v1");
    w.label(month==MonthEvidence::Observed?"observed_callback_v1":
            month==MonthEvidence::NoCallback?"callback_window_no_event":"unobserved");
    w.number(c.tick_complete?1:0);w.label("day_recent120_v1");
    if(c.tick_complete && wall && wall->matches(r.day_ms)) {
        w.number(static_cast<uint64_t>(wall->hz));w.field();
        for(size_t i=0;i<wall->ticks.size();++i){if(i)w.raw(";");w.digits(wall->ticks[i]);}
    } else {w.field();w.field();} // missing, never 24 copies of a daily average
    w.number(c.dirty_bypass?1:0);
    w.raw("\r\n");
    return w.ok ? static_cast<size_t>(w.at-dst) : 0;
}
// The owner alone touches this state. Foreign threads never read the flags.
struct FlagScope {
    bool& flag; bool before;
    explicit FlagScope(bool& v) noexcept : flag(v),before(v){flag=true;}
    ~FlagScope(){flag=before;}
};
bool TicksToNs(uint64_t ticks,int64_t frequency,uint64_t& ns) noexcept {
    if(frequency<=0)return false;
    const auto value=static_cast<long double>(ticks)*1000000000.0L/frequency;
    if(!(value>=0 && value<18446744073709551616.0L))return false;
    ns=static_cast<uint64_t>(value);return true;
}
struct ClockSegments {
    bool in_hour{},original{},monthly{},observed{},valid{true};
    int64_t first_month{},last_month{}; uint64_t month_ticks{};
    bool can_measure_month() const noexcept {return in_hour && original && !monthly;}
    void clear_spans() noexcept {observed=false;valid=true;month_ticks=0;}
    void note_month(int64_t start,int64_t end) noexcept {
        if(start<0 || end<start || (observed && start<last_month)) {valid=false;return;}
        const auto dt=static_cast<uint64_t>(end)-static_cast<uint64_t>(start);
        if(dt>UINT64_MAX-month_ticks) {valid=false;return;}
        if(!observed)first_month=start;
        last_month=end; observed=true; month_ticks+=dt;
    }
    bool split(int64_t start,int64_t end,int64_t freq,uint64_t inclusive_ns,
               uint64_t& part_ns,uint64_t& remainder_ns) const noexcept {
        if(!observed || !valid || start<0 || end<start || first_month<start || last_month>end ||
           !TicksToNs(month_ticks,freq,part_ns) || part_ns>inclusive_ns) return false;
        remainder_ns=inclusive_ns-part_ns;return true;
    }
};
// Capture the same 24 genuine tick durations used for a recorded day. Never
// substitute its daily mean (or a percentile of such means) for individual hours.
struct DayHourSamples {
    std::array<double,24> values{}; unsigned next{}; bool clean{};
    void reset() noexcept {next=0;clean=true;}
    void note(unsigned index,double ms,bool qualified) noexcept {
        if(index==0)reset();
        if(index>=values.size()){clean=false;return;}
        if(index!=next || !qualified || ms<0.0 || !std::isfinite(ms)) clean=false; // zero clock ticks can be genuine
        values[index]=ms; next=index+1;
    }
    const double* complete() const noexcept {return clean && next==values.size()?values.data():nullptr;}
};
struct FinalFrameDay {
    uint64_t previous_draws{},previous_drops{};
    struct Sample {uint64_t drops{},decisions{};bool complete{};};
    Sample take(uint64_t drawn,uint64_t dropped,bool tracked) noexcept {
        const auto old_draws=previous_draws,old_drops=previous_drops;
        previous_draws=drawn; previous_drops=dropped;
        if(drawn<old_draws || dropped<old_drops) return {};
        const auto d=drawn-old_draws,s=dropped-old_drops;
        if(d>UINT64_MAX-s) return {s,0,false};
        return {s,d+s,tracked && (d!=0 || s!=0)};
    }
};
struct ProfileClock {
    uint64_t days{}; unsigned hours{};
    int64_t start{}; double tick_ms{};bool initialized{};
    bool on_hour(int64_t arrival,int64_t end,int64_t frequency,double sample_ms,double& wall_ms) noexcept {
        if(!initialized || end<start) {start=arrival;initialized=true;}
        tick_ms+=sample_ms>0.0?sample_ms:0.0;
        if(++hours<24) return false;
        wall_ms=frequency>0 && end>=start ?
            (static_cast<double>(end)-static_cast<double>(start))*1000.0/static_cast<double>(frequency) : 0.0;
        if(wall_ms<tick_ms) wall_ms=tick_ms;
        ++days;hours=0;tick_ms=0;start=end;
        return true;
    }
};
enum class Checkpoint {None,First,Thirty};
constexpr Checkpoint DueCheckpoint(bool global_day,uint64_t days,bool first_recorded_day,uint64_t recorded_day=0) noexcept {
    if((global_day && days!=0 && days%30==0)||(recorded_day&&recorded_day%30==0))return Checkpoint::Thirty;
    if((global_day && days==1) || first_recorded_day) return Checkpoint::First;
    return Checkpoint::None;
}
} // namespace
void InvalidateRecordingForConfigChange() noexcept {g_recording_fence.invalidate();}
bool RunTelemetryCheckpointPolicyTests() noexcept {
    for(unsigned bits=0;bits<4;++bits) {
        if(CsvCountersRequested((bits&1u)!=0,(bits&2u)!=0)!=(bits==3u))return false;
    }
    for(unsigned bits=0;bits<8;++bits) {
        if(CountersCovered((bits&1u)!=0,(bits&2u)!=0,(bits&4u)!=0)!=(bits==7u))return false;
    }
    // Switching diagnostics inside a recording must not pool counter windows.
    const auto diagnostics_switch=PlanSession(true,true,true);
    if(!diagnostics_switch.close || !diagnostics_switch.open || !diagnostics_switch.new_epoch)return false;
    const auto changed=PlanSession(true,true,true),same=PlanSession(true,true,false);
    if(!changed.close || !changed.open || same.close || same.open || !PlanSession(true,false,false).close ||
       !PlanSession(false,true,false).open || PlanSession(false,false,true).open ||
       !PlanSession(false,false,true).new_epoch || !changed.new_epoch || same.new_epoch ||
       PlanSession(true,false,false).new_epoch) return false;
    RecordingFence gate;gate.on_open(false);
    if(!gate.allows(true,4,4) || gate.allows(false,4,4))return false;
    TelemetryDayAggregator interrupted;interrupted.ResetRun(0);TelemetryDayRow mixed{};
    for(unsigned i=0;i<23;++i)if(interrupted.OnHour(1.,24.,0,mixed))return false;
    // Rollback cuts the in-flight window. A label rotation or a config reapply
    // inside the same recording cannot rearm it, even with 24 hours available.
    gate.invalidate();gate.on_open(true);
    if(!interrupted.OnHour(1.,24.,0,mixed) || gate.allows(true,4,4))return false;
    gate.on_open(false); // stopped -> new run: allow only this new epoch's rows
    if(gate.allows(true,4,5) || !gate.allows(true,5,5))return false;
    ClockPublication clock_view;ClockValues previous{3.,100.,8.,12.,28.,14.,2.},fresh{};
    clock_view.publish(10,previous);
    if(clock_view.read(10)!=previous || clock_view.read(11)!=ClockValues{})return false;
    fresh[Hour]=7.;fresh[RunPeak]=7.;clock_view.publish(11,fresh);
    if(clock_view.read(11)!=fresh || clock_view.read(10)!=ClockValues{})return false;
    FrameMsWindow fps; FpsSample value;
    for(unsigned i=0;i<9;++i) if(fps.add(1,10.0,value)) return false;
    if(fps.add(1,std::numeric_limits<double>::quiet_NaN(),value) ||
       fps.add(1,std::numeric_limits<double>::infinity(),value) || !fps.add(1,10.0,value) ||
       value.avg!=100.f || value.low!=100.f) return false;
    for(unsigned i=0;i<9;++i) if(fps.add(2,40.0,value)) return false;
    if(!fps.add(2,40.0,value) || value.avg!=25.f || value.low!=25.f) return false;
    FrameMsWindow capture;FpsPublication publication;
    const auto present=[&](uint64_t epoch,uint64_t day,double ms) {
        FpsSample out;
        if(!capture.add(epoch,ms,out,day))return false;
        publication.publish(epoch,day,out);return true;
    };
    for(unsigned i=0;i<9;++i)if(present(7,40,10.))return false;
    if(!present(7,40,10.) || publication.read(7).for_day(40).avg!=100.f)return false;
    // No new eligible Present: a populated rolling HUD is not a measured CSV day.
    if(present(7,41,std::numeric_limits<double>::quiet_NaN()) ||
       publication.read(7).value.avg!=100.f || publication.read(7).for_day(41).avg!=0.f ||
       publication.read(7).for_day(41).low!=0.f || publication.read(8).for_day(40).avg!=0.f)return false;
    // One new valid Present, even an identical interval before the next 16-frame
    // refresh, qualifies its own day only. A slower new frame changes the low.
    if(!present(7,42,10.) || publication.read(7).for_day(42).avg!=100.f ||
       publication.read(7).for_day(41).avg!=0.f || !present(7,43,20.) ||
       publication.read(7).for_day(43).low!=50.f || publication.read(7).for_day(42).avg!=0.f)return false;
    // A cross-day HUD history cannot become a daily CSV statistic.
    DailyFrameMsWindow daily;FpsPublication daily_pub;
    auto daily_present=[&](uint64_t epoch,uint64_t ticket,double ms){
        FpsSample v;if(!daily.add(epoch,ticket,ms,v))return false;
        daily_pub.publish(epoch,ticket,v);return true;
    };
    for(unsigned i=0;i<10;++i)if(daily_present(9,1,10.))return false;
    if(!daily_present(9,1,10.)||daily_pub.read(9).for_day(1).avg!=100.f)return false;
    for(unsigned i=0;i<10;++i)if(daily_present(9,2,100.))return false;
    if(daily_pub.read(9).for_day(2).avg!=0.f||!daily_present(9,2,100.)||
       daily_pub.read(9).for_day(2).avg!=10.f||daily_pub.read(9).for_day(2).low!=10.f)return false;
    if(daily_present(10,2,100.)||daily_pub.read(10).for_day(2).avg!=0.f)return false;
    TelemetryDayRow probe{};probe.day=3;probe.hour_ms_avg=1.25;probe.day_ms=38.5;probe.dropped_3d_frames=2;
    const CsvCounts stats{4,5,7,8,11,true,false,true};char line[400]{};
    const auto length=FormatDayCsv(line,sizeof(line),probe,"custom","cpu_1",{20.f,12.5f},stats);
    if(std::string_view(line,length)!="3,custom,1.250,38.500,0.000,0.000,0.000,,0.000,2,20.0,12.5,0.000,4,5,2,11,1,cpu_1,7,8,0,render_final_v1,unobserved,1,day_recent120_v1,,,0\r\n" ||
       FormatDayCsv(line,6,probe,"custom","",{},stats) ||
       FormatDayCsv(line,sizeof(line),probe,"custom","wrong,label",{},stats)) return false;
    probe.is_month_rollover=true;
    const auto unmeasured=FormatDayCsv(line,sizeof(line),probe,"custom","",{},stats);
    if(!unmeasured || std::string_view(line,unmeasured).find(",1,0.000,2,,,0.000,")==std::string_view::npos ||
       std::string_view(line,unmeasured).find("observed_callback_v1")==std::string_view::npos)return false;
    MonthWindow month;
    if(month.advance())return false;
    const auto prior=month.ticket();month.mark(prior);
    if(!month.advance())return false;
    month.mark(prior); // delayed event from the previous day cannot mark this day
    if(month.advance() || ClassifyMonth(true,true,false)!=MonthEvidence::Unknown)return false;
    TelemetryDayAggregator vanilla;vanilla.ResetRun(0);
    for(unsigned day=1;day<=32;++day){
        if(day==12)month.mark(month.ticket()); // actual externally supplied observation, not the row label
        if(month.advance())vanilla.NotifyMonthlyTick();
        TelemetryDayRow observed{};
        for(unsigned h=0;h<24;++h)if(vanilla.OnHour(day==31&&h==23?1779.:1.,2500.,0,observed)!=(h==23))return false;
        const auto n=FormatDayCsv(line,sizeof(line),observed,"vanilla_bypass","",{},stats);
        const auto str=std::string_view(line,n);
        if(!n || (str.find("observed_callback_v1")!=str.npos)!=(day==12) ||
           (str.find("render_final_v1,unobserved,1")!=str.npos)!=(day!=12))return false;
    }
    auto covered=stats;covered.month_source_coverage=true;TelemetryDayRow clear{};
    const auto no_event=FormatDayCsv(line,sizeof(line),clear,"custom","",{},covered);
    if(!no_event || std::string_view(line,no_event).find(",callback_window_no_event,")==std::string_view::npos ||
       std::string_view(line,no_event).find("0.000,0.000,0.000,0,0.000,")==std::string_view::npos)return false;
    covered.dirty_bypass=true;clear.is_month_rollover=true;
    const auto dirty=FormatDayCsv(line,sizeof(line),clear,"vanilla_bypass","",{},covered);
    if(!dirty || !std::string_view(line,dirty).ends_with("observed_callback_v1,1,day_recent120_v1,,,1\r\n"))return false;
    // The first row lacks a previous end timestamp. A later day with different
    // individual durations records the raw QPCs, including its long outside gap.
    WallHourDeltas witness{};int64_t end=0;
    for(unsigned i=0;i<24;++i){end+=11;witness.note(i,end,1000,true);}
    if(witness.matches(264.0))return false;
    for(unsigned i=0;i<24;++i){end+=i==23?360:20;witness.note(i,end,1000,true);}
    if(!witness.matches(820.0) || witness.matches(816.0) || witness.ticks[0]!=20 ||
       witness.ticks[23]!=360 || witness.hz!=1000)return false;
    probe.day_ms=820.0;
    auto witness_size=FormatDayCsv(line,sizeof(line),probe,"custom","",{},stats,&witness);
    if(!witness_size || !std::string_view(line,witness_size).ends_with(
        ",1000,20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;20;360,0\r\n"))return false;
    auto incomplete=stats;incomplete.tick_complete=false;
    witness_size=FormatDayCsv(line,sizeof(line),probe,"custom","",{},incomplete,&witness);
    if(!witness_size || !std::string_view(line,witness_size).ends_with("day_recent120_v1,,,0\r\n"))return false;
    // Bad frequency, backwards QPC, omitted index or incomplete source: no proof.
    for(unsigned mode=0;mode<4;++mode){
        for(unsigned i=0;i<24;++i){++end;if(mode==2 && i==12)continue;
            witness.note(i,end-(mode==1 && i==12?2:0),mode==0 && i==12?999:1000,mode!=3 || i!=12);}
        if(witness.matches(24.0))return false;
    }
    for(unsigned i=0;i<24;++i)witness.note(i,end,1000,true);
    if(witness.matches(0.0))return false;
    for(unsigned i=0;i<24;++i){end+=i?1:0;witness.note(i,end,1000,true);}
    if(!witness.matches(23.0) || witness.ticks[0]!=0)return false;
    probe.day_ms=std::numeric_limits<double>::quiet_NaN();
    if(FormatDayCsv(line,sizeof(line),probe,"custom","",{},stats)) return false;
    DayHourSamples hours; hours.reset();
    for(unsigned i=0;i<24;++i){
        hours.note(i,i<20?3.0:90.0,true);
        if((hours.complete()!=nullptr)!=(i==23))return false;
    }
    if(hours.complete()[19]!=3.0 || hours.complete()[20]!=90.0 || hours.complete()[23]!=90.0)return false;
    for(unsigned i=0;i<24;++i)if(i!=7)hours.note(i,2.0,true);
    if(hours.complete())return false;
    for(unsigned i=0;i<24;++i)hours.note(i,2.0,i!=12);
    if(hours.complete())return false;
    for(unsigned i=0;i<24;++i)hours.note(i,2.0,true);
    if(!hours.complete() || hours.complete()[23]!=2.0)return false;
    for(unsigned i=0;i<24;++i)hours.note(i,i==17?0.0:2.0,true);
    if(!hours.complete() || hours.complete()[17]!=0.0)return false;
    ClockSegments seg; uint64_t ns=0,child=0,rest=0;
    if(seg.can_measure_month() || TicksToNs(1,0,ns) || TicksToNs(UINT64_MAX,1,ns) ||
       !TicksToNs(100,1000000000,ns) || ns!=100) return false;
    {
        FlagScope hour(seg.in_hour);
        if(seg.can_measure_month())return false;
        FlagScope original(seg.original);
        if(!seg.can_measure_month() || seg.split(100,200,1000000000,100,child,rest))return false;
        {FlagScope real_month(seg.monthly); if(seg.can_measure_month())return false;}
        seg.note_month(110,120);seg.note_month(130,160);
    }
    if(seg.in_hour || seg.original || seg.monthly ||
       !seg.split(100,200,1000000000,100,child,rest) || child!=40 || rest!=60 || child+rest!=ns ||
       seg.split(111,200,1000000000,89,child,rest) || seg.split(100,158,1000000000,58,child,rest))return false;
    seg.note_month(159,180); // overlapping event must not be double counted
    if(seg.split(100,200,1000000000,100,child,rest))return false;
    seg.clear_spans();seg.note_month(120,119);
    if(seg.split(100,200,1000000000,100,child,rest))return false;
    FinalFrameDay frames{10,7};
    auto a=frames.take(22,7,true),b=frames.take(26,10,true),c=frames.take(26,10,true);
    auto invalid=frames.take(2,1,true),lost=frames.take(3,2,false);
    if(a.drops || a.decisions!=12 || !a.complete || b.drops!=3 || b.decisions!=7 || !b.complete ||
       c.decisions || c.complete || invalid.complete || lost.complete || lost.decisions!=2) return false;
    ProfileClock clock; double wall=0;
    for(int64_t i=0;i<24*61;++i) {
        const bool ended=clock.on_hour(i*10,i*10+4,1000,4.0,wall);
        if(ended!=((i+1)%24==0))return false;
        if(!ended) continue;
        if(wall!=(clock.days==1 ? 234.0 : 240.0))return false;
        auto due=DueCheckpoint(true,clock.days,false);
        if((due==Checkpoint::First)!=(clock.days==1) ||
           (due==Checkpoint::Thirty)!=(clock.days==30 || clock.days==60))return false;
    }
    return DueCheckpoint(false,30,false)==Checkpoint::None &&
           DueCheckpoint(false,17,true)==Checkpoint::First &&
           DueCheckpoint(true,30,true)==Checkpoint::Thirty &&
           DueCheckpoint(true,39,false,30)==Checkpoint::Thirty &&
           DueCheckpoint(true,31,false,31)==Checkpoint::None;
}
#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
uint32_t TelemetrySubphaseHooksMask() noexcept { return 0; }
uint32_t TelemetrySubphaseHookCount() noexcept { return 0; }
#endif
} // namespace turbo::modules

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "../modules_registry.h"
#include "../hook_manager.h"
#include "step0_diag.h"
#include "../../core/config.h"
#include "../../core/auto_tuner.h"
#include "../../core/perf_counters.h"
#include "../../core/phase_profiler.h"
#include "../../core/xray_diag.h"
#include "../../core/logger.h"
#include "../../core/storage.h"
#include "../../sig/hoi4_signatures.h"
#include <windows.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

namespace turbo::modules {
// Implemented in the render module; never installs or activates anything.
bool ReadFinal3dFrameCounts(uint64_t& draws,uint64_t& drops) noexcept;

namespace {

using FnHourlyTick  = void(__fastcall*)(void* game_state);
using FnMonthlyTick = void(__fastcall*)(void* game_state);

FnHourlyTick  g_orig_hourly  = nullptr;
FnMonthlyTick g_orig_monthly = nullptr;

// Subphase profiler trampolines (chained safely via hook_manager; 0 overhead when CaptureEpoch()==0).
// We use 100% ABI-preserving SSE2 x64 shadow-frame stubs instead of generic uint64_t FnGen6/FnGen8
// wrappers, which previously clobbered XMM0..XMM3 / float returns and dropped >6/>8 stack args,
// causing 0xC0000005 inside hoi4.exe during prof_16phases.
void* g_orig_prof_targets[24]{};

std::mutex g_subphase_mu;
uintptr_t g_prof_hoi4_base = 0;
sig::Hoi4Signatures g_prof_sigs{};
bool g_subphase_attempted = false;
std::atomic<uint32_t> g_subphase_mask{0}; // bit0=monthly .. bit22=ai_strategy_update

namespace {
constexpr size_t kShadowThreads = 128;
constexpr size_t kShadowDepth   = 32;

struct ProfShadowFrame {
    void* orig_ret = nullptr;
    uint32_t slot  = 0;
    profile::Phase phase{};
    uint64_t start_ns = 0;
    uint64_t epoch    = 0;
    uint64_t window   = 0;
    bool timed        = false;
    profile::PhaseProfiler::Observation obs{};
    ProfShadowFrame() = default;
    ProfShadowFrame(const ProfShadowFrame&) = delete;
    ProfShadowFrame& operator=(const ProfShadowFrame&) = delete;
};
struct alignas(64) ProfShadowSlot {
    std::atomic<uint32_t> tid{0};
    uint32_t depth = 0;
    ProfShadowFrame frames[kShadowDepth]{};
};
ProfShadowSlot g_prof_shadow[kShadowThreads]{};

ProfShadowSlot* ClaimShadowSlot() noexcept {
    const uint32_t tid = static_cast<uint32_t>(GetCurrentThreadId());
    if (!tid) return nullptr;
    size_t i = ((tid >> 2u) ^ (tid >> 11u) ^ tid) & (kShadowThreads - 1u);
    for (size_t n = 0; n < kShadowThreads; ++n, i = (i + 1u) & (kShadowThreads - 1u)) {
        uint32_t cur = g_prof_shadow[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_prof_shadow[i];
        if (cur == 0 && g_prof_shadow[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed))
            return &g_prof_shadow[i];
    }
    return nullptr;
}

uint64_t ReadProfNs() noexcept {
    static const int64_t freq = []() noexcept -> int64_t {
        LARGE_INTEGER f{};
        return QueryPerformanceFrequency(&f) && f.QuadPart > 0 ? f.QuadPart : 0;
    }();
    LARGE_INTEGER t{};
    if (freq <= 0 || !QueryPerformanceCounter(&t) || t.QuadPart < 0) return 0;
    uint64_t ns = 0;
    return TicksToNs(static_cast<uint64_t>(t.QuadPart), freq, ns) ? ns : 0;
}
} // namespace

extern "C" __attribute__((used, noinline)) uint32_t TurboProf_Enter(uint32_t phase_raw, void* orig_ret) noexcept {
    auto& prof = profile::Global();
    const uint64_t epoch = prof.CaptureEpoch();
    if (!epoch || phase_raw >= profile::PhaseProfiler::PhaseCount) return 0;
    const auto phase = static_cast<profile::Phase>(phase_raw);
    auto* sh = ClaimShadowSlot();
    if (!sh || sh->depth >= kShadowDepth) return 0;
    const uint32_t slot = prof.ClaimCurrentThread();
    if (slot >= profile::PhaseProfiler::MaxWorkers) return 0;
    auto& f = sh->frames[sh->depth++];
    f.orig_ret = orig_ret;
    f.slot     = slot;
    f.phase    = phase;
    f.epoch    = epoch;
    f.obs      = prof.BeginObservation(slot, phase);
    f.timed    = f.obs.ShouldTime();
    f.start_ns = f.timed ? ReadProfNs() : 0;
    return 1;
}

extern "C" __attribute__((used, noinline)) void* TurboProf_Leave() noexcept {
    auto* sh = ClaimShadowSlot();
    if (!sh || sh->depth == 0) return nullptr;
    auto& f = sh->frames[--sh->depth];
    void* ret = f.orig_ret;
    auto& prof = profile::Global();
    const bool valid = f.timed && f.start_ns > 0 && prof.Current(f.obs);
    uint64_t ns = 0;
    bool ok = false;
    if (valid) {
        const uint64_t end_ns = ReadProfNs();
        if (end_ns >= f.start_ns) {
            ns = end_ns - f.start_ns;
            ok = true;
        }
    }
    prof.Complete(f.obs, ns, ok);
    return ret;
}

#if defined(__x86_64__) && defined(__GNUC__)
// Pure SSE2 Windows x64 ABI-preserving shadow-frame profiler stubs:
// - Preserves RCX, RDX, R8, R9, XMM0..XMM3 and ALL stack args [rsp+0x28..] verbatim.
// - Never allocates, never uses YMM/ZMM/VEX/EVEX, never uses __emutls.
// - On return from orig_fn, preserves RAX, RDX, XMM0, XMM1 verbatim.
extern "C" void TurboProf_ExitThunk();
__asm__(
    ".text\n"
    ".globl TurboProf_ExitThunk\n"
    "TurboProf_ExitThunk:\n"
    "subq $0x60, %rsp\n"
    "movq %rax, 0x20(%rsp)\n"
    "movq %rdx, 0x28(%rsp)\n"
    "movdqu %xmm0, 0x30(%rsp)\n"
    "movdqu %xmm1, 0x40(%rsp)\n"
    "call TurboProf_Leave\n"
    "movq %rax, %r11\n"
    "movq 0x20(%rsp), %rax\n"
    "movq 0x28(%rsp), %rdx\n"
    "movdqu 0x30(%rsp), %xmm0\n"
    "movdqu 0x40(%rsp), %xmm1\n"
    "addq $0x60, %rsp\n"
    "jmp *%r11\n"
);

#endif

// Clean, GCC-safe ABI-preserving profiler stubs using explicit C++ linkage symbols.
extern "C" __attribute__((used, noinline)) void* TurboProf_GetTarget(uint32_t idx) noexcept {
    return (idx < 24u) ? g_orig_prof_targets[idx] : nullptr;
}

#if defined(__x86_64__) && defined(__GNUC__)
__asm__(
    ".text\n"
    ".globl TurboProf_CommonEntry\n"
    "TurboProf_CommonEntry:\n"
    // Called from per-phase stub with: %eax = index (1..15), %r10d = Phase enum
    // Stack on entry: [rsp] = caller's orig_ret (rsp % 16 == 8)
    "subq $0x98, %rsp\n"
    "movq %rcx, 0x20(%rsp)\n"
    "movq %rdx, 0x28(%rsp)\n"
    "movq %r8,  0x30(%rsp)\n"
    "movq %r9,  0x38(%rsp)\n"
    "movdqu %xmm0, 0x40(%rsp)\n"
    "movdqu %xmm1, 0x50(%rsp)\n"
    "movdqu %xmm2, 0x60(%rsp)\n"
    "movdqu %xmm3, 0x70(%rsp)\n"
    "movl %eax, 0x80(%rsp)\n"
    "movl %r10d, %ecx\n"
    "movq 0x98(%rsp), %rdx\n"
    "call TurboProf_Enter\n"
    "testl %eax, %eax\n"
    "jz 1f\n"
    "leaq TurboProf_ExitThunk(%rip), %r10\n"
    "movq %r10, 0x98(%rsp)\n"
    "1:\n"
    "movl 0x80(%rsp), %ecx\n"
    "call TurboProf_GetTarget\n"
    "movq %rax, %r11\n"
    "movq 0x20(%rsp), %rcx\n"
    "movq 0x28(%rsp), %rdx\n"
    "movq 0x30(%rsp), %r8\n"
    "movq 0x38(%rsp), %r9\n"
    "movdqu 0x40(%rsp), %xmm0\n"
    "movdqu 0x50(%rsp), %xmm1\n"
    "movdqu 0x60(%rsp), %xmm2\n"
    "movdqu 0x70(%rsp), %xmm3\n"
    "addq $0x98, %rsp\n"
    "jmp *%r11\n"
);

#define DEF_STUB(NAME, IDX, PHASE_NUM)                                               \
    extern "C" void NAME();                                                          \
    __asm__(                                                                         \
        ".text\n"                                                                    \
        ".globl " #NAME "\n"                                                         \
        #NAME ":\n"                                                                  \
        "movl $" #IDX ", %eax\n"                                                     \
        "movl $" #PHASE_NUM ", %r10d\n"                                              \
        "jmp TurboProf_CommonEntry\n"                                                \
    )

// Phase enum values verified against phase_profiler.h (23 subphases, indices 0..22).
static_assert(static_cast<uint32_t>(profile::Phase::ParForAiUpdate)    == 10);
static_assert(static_cast<uint32_t>(profile::Phase::ParForCtryHourly)  == 11);
static_assert(static_cast<uint32_t>(profile::Phase::CountryAiUpdate)   == 12);
static_assert(static_cast<uint32_t>(profile::Phase::WeatherHourlyMath) == 13);
static_assert(static_cast<uint32_t>(profile::Phase::TaskWait)          == 15);
static_assert(static_cast<uint32_t>(profile::Phase::ScriptedWinMgrUpd) == 16);
static_assert(static_cast<uint32_t>(profile::Phase::GMapUpdate)        == 17);
static_assert(static_cast<uint32_t>(profile::Phase::EntityAnimUpdate)  == 18);
static_assert(static_cast<uint32_t>(profile::Phase::SupplyUpdate)      == 19);
static_assert(static_cast<uint32_t>(profile::Phase::CountryMonthlyUpd) == 20);
static_assert(static_cast<uint32_t>(profile::Phase::PeaceConfAi)       == 21);
static_assert(static_cast<uint32_t>(profile::Phase::DailyTick)         == 22);
static_assert(static_cast<uint32_t>(profile::Phase::AndTrigEval)       == 23);
static_assert(static_cast<uint32_t>(profile::Phase::NorTrigEval)       == 24);
static_assert(static_cast<uint32_t>(profile::Phase::OrTrigEval)        == 25);
static_assert(static_cast<uint32_t>(profile::Phase::ScriptValEval)     == 26);
static_assert(static_cast<uint32_t>(profile::Phase::ModifierGetValue)  == 27);
static_assert(static_cast<uint32_t>(profile::Phase::LocFindByHash)     == 28);
static_assert(static_cast<uint32_t>(profile::Phase::VarMapFind)        == 29);
static_assert(static_cast<uint32_t>(profile::Phase::ProvincePathfind)  == 30);
static_assert(static_cast<uint32_t>(profile::Phase::TradeOfferEval)    == 31);
static_assert(static_cast<uint32_t>(profile::Phase::AiStrategyUpdate)  == 32);

DEF_STUB(ProfStub_ParForAi,    1,  10);
DEF_STUB(ProfStub_ParForCtry,  2,  11);
DEF_STUB(ProfStub_CountryAi,   3,  12);
DEF_STUB(ProfStub_Weather,     4,  13);
DEF_STUB(ProfStub_TaskWait,    5,  15);
DEF_STUB(ProfStub_Sgui,        6,  16);
DEF_STUB(ProfStub_GMap,        7,  17);
DEF_STUB(ProfStub_Anim,        8,  18);
DEF_STUB(ProfStub_AndTrig,     9,  23);
DEF_STUB(ProfStub_NorTrig,    10,  24);
DEF_STUB(ProfStub_OrTrig,     11,  25);
DEF_STUB(ProfStub_ScriptVal,  12,  26);
DEF_STUB(ProfStub_ModVal,     13,  27);
DEF_STUB(ProfStub_LocHash,    14,  28);
DEF_STUB(ProfStub_VarMap,     15,  29);
DEF_STUB(ProfStub_Supply,     16,  19);
DEF_STUB(ProfStub_CtryMonth,  17,  20);
DEF_STUB(ProfStub_PeaceAi,    18,  21);
DEF_STUB(ProfStub_DailyTick,  19,  22);
DEF_STUB(ProfStub_Pathfind,   20,  30);
DEF_STUB(ProfStub_TradeEval,  21,  31);
DEF_STUB(ProfStub_AiStrat,    22,  32);
#undef DEF_STUB
#endif

void EnsureSubphaseProfilerHooksInstalled() {
    std::lock_guard<std::mutex> lk(g_subphase_mu);
    if (g_subphase_attempted || !g_prof_hoi4_base) return;
    g_subphase_attempted = true;

#if defined(__x86_64__) && defined(__GNUC__)
    uint32_t mask = g_subphase_mask.load(std::memory_order_acquire);
    bool queued = false;
    auto attach = [&](uint32_t rva, unsigned bit, void* stub) {
        if (!rva) return;
        if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(g_prof_hoi4_base + rva), stub, &g_orig_prof_targets[bit])) {
            mask |= (1u << bit);
            queued = true;
        }
    };
    attach(g_prof_sigs.rva_parfor_ai_update,     1, reinterpret_cast<void*>(&ProfStub_ParForAi));
    attach(g_prof_sigs.rva_parfor_ctry_hourly,   2, reinterpret_cast<void*>(&ProfStub_ParForCtry));
    attach(g_prof_sigs.rva_country_ai_update,    3, reinterpret_cast<void*>(&ProfStub_CountryAi));
    attach(g_prof_sigs.rva_weather_hourly_math,  4, reinterpret_cast<void*>(&ProfStub_Weather));
    attach(g_prof_sigs.rva_task_wait,            5, reinterpret_cast<void*>(&ProfStub_TaskWait));
    attach(g_prof_sigs.rva_scripted_win_mgr_upd, 6, reinterpret_cast<void*>(&ProfStub_Sgui));
    attach(g_prof_sigs.rva_gmap_update,          7, reinterpret_cast<void*>(&ProfStub_GMap));
    attach(g_prof_sigs.rva_entity_anim_update,   8, reinterpret_cast<void*>(&ProfStub_Anim));
    attach(g_prof_sigs.rva_and_trig_eval,        9, reinterpret_cast<void*>(&ProfStub_AndTrig));
    attach(g_prof_sigs.rva_nor_trig_eval,       10, reinterpret_cast<void*>(&ProfStub_NorTrig));
    attach(g_prof_sigs.rva_or_trig_eval,        11, reinterpret_cast<void*>(&ProfStub_OrTrig));
    attach(g_prof_sigs.rva_script_val_eval,     12, reinterpret_cast<void*>(&ProfStub_ScriptVal));
    attach(g_prof_sigs.rva_modifier_get_value,  13, reinterpret_cast<void*>(&ProfStub_ModVal));
    attach(g_prof_sigs.rva_loc_find_by_hash,    14, reinterpret_cast<void*>(&ProfStub_LocHash));
    attach(g_prof_sigs.rva_varmap_find,         15, reinterpret_cast<void*>(&ProfStub_VarMap));
    attach(g_prof_sigs.rva_supply_update,       16, reinterpret_cast<void*>(&ProfStub_Supply));
    attach(g_prof_sigs.rva_country_monthly_upd, 17, reinterpret_cast<void*>(&ProfStub_CtryMonth));
    attach(g_prof_sigs.rva_peace_conf_ai,       18, reinterpret_cast<void*>(&ProfStub_PeaceAi));
    attach(g_prof_sigs.rva_daily_tick,          19, reinterpret_cast<void*>(&ProfStub_DailyTick));
    attach(g_prof_sigs.rva_province_pathfind,   20, reinterpret_cast<void*>(&ProfStub_Pathfind));
    attach(g_prof_sigs.rva_trade_offer_eval,    21, reinterpret_cast<void*>(&ProfStub_TradeEval));
    attach(g_prof_sigs.rva_ai_strategy_update,  22, reinterpret_cast<void*>(&ProfStub_AiStrat));

    if (queued && hooks::ApplyQueuedHooks()) {
        g_subphase_mask.store(mask, std::memory_order_release);
    }
#endif
}

std::mutex g_csv_mu;
HANDLE g_csv_file = INVALID_HANDLE_VALUE;
std::wstring g_csv_path;
uint64_t g_csv_rows_written = 0; // only under g_csv_mu
uint64_t g_csv_committed_bytes = 0; // position after the last complete row
bool g_csv_writes_blocked = false;  // stop retrying a failed destination until a new recording
std::atomic<uint64_t> g_published_rows{0};
std::atomic<uint64_t> g_record_epoch{1};
uint64_t g_tick_epoch=0; // only the registered simulator thread touches the aggregator
FinalFrameDay g_final_day;
DayHourSamples g_day_hours; // simulator owner only, aligned with g_agg.hour_in_day
WallHourDeltas g_wall_hours; // independent raw wall samples, same 24 callback boundaries
ProfileClock g_profile_clock; // periodic diagnostics independent of F8/CSV resets
ProfileClock g_capture_clock; uint64_t g_capture_epoch{}; // profile normalization covers active capture only
uint32_t g_profile_slot=UINT32_MAX; bool g_profile_claimed=false;
std::atomic<DWORD> g_tick_owner{0};
std::atomic<bool> g_tick_mismatch{false},g_tick_clock_uncertain{false};
ClockSegments g_tick_segments; // sole owner chosen by the existing simulator thread admission
bool TimingComplete() noexcept {
    return !g_tick_mismatch.load(std::memory_order_relaxed) && !g_tick_clock_uncertain.load(std::memory_order_relaxed);
}
std::atomic<ULONGLONG> g_last_completed_tick{0};
bool g_prev_foreground=true;
LARGE_INTEGER g_prev_hour_end{};
void* g_prev_game_state = nullptr; // tick-owner only: detects save/campaign reload
std::atomic<bool> g_month_timer_ready{false};
std::atomic<bool> g_dirty_bypass{false};
std::atomic<bool> g_mod_tuner_enabled{false};
std::atomic<uint32_t> g_mod_tuner_base_stale_ms{250};
uint64_t g_prev_tuner_sgui = 0, g_prev_tuner_pf = 0, g_prev_tuner_sup = 0; // tick-owner only
std::atomic<bool> g_tuner_baselines_dirty{true};
TelemetryDumpFn g_dump=nullptr; TelemetryTotalsFn g_totals=nullptr; // bound before init
ModuleRates g_prev_rates{};
std::atomic<unsigned> g_write_errors{0};
std::atomic<GuardDayObserver> g_guard_day{nullptr};
bool GameForeground() noexcept {
    DWORD pid=0;
    HWND fg=GetForegroundWindow();
    return fg && GetWindowThreadProcessId(fg,&pid) && pid==GetCurrentProcessId();
}
ModuleRates ReadRates() noexcept { return g_totals ? g_totals() : ModuleRates{}; }
uint64_t Delta(uint64_t a,uint64_t b) noexcept { return a>=b ? a-b : 0; }
std::string g_active_preset = "safe";
std::string g_bench_case;
std::atomic<bool> g_counter_diagnostics{true};
std::atomic<bool> g_rec{false};
MonthWindow g_month_window;
perf::Counter g_hourly_calls_total, g_monthly_calls_total;

TelemetryDayAggregator g_agg;
LARGE_INTEGER g_qpc_freq{};
LARGE_INTEGER g_day_start_qpc{};

ClockValues g_live_clock{}; // single writer, reset with g_agg
ClockPublication g_public_clock;
std::atomic<DWORD> g_frame_owner{0};
FrameMsWindow g_frame_window; // only the registered presentation thread writes it
FpsPublication g_public_fps;
DailyFrameMsWindow g_daily_frame_window;
FpsPublication g_daily_public_fps;
std::atomic<uint64_t> g_frame_day{0},g_published_drops{0}; // only the clock owner advances day tickets
void AdvanceFrameDay() noexcept {
    const auto ticket=g_frame_day.load(std::memory_order_relaxed);
    g_frame_day.store(ticket==UINT64_MAX ? 1 : ticket+1,std::memory_order_release);
}
void SetTelemetrySession(bool enabled,const char* preset_name,const std::string* bench_case,bool diagnostics=true);

std::wstring ToWideAscii(const std::string& s) {
    std::wstring w;
    w.reserve(s.size());
    for (char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-') {
            w.push_back(static_cast<wchar_t>(c));
        }
    }
    return w.empty() ? L"unknown" : w;
}

bool EnsureBenchCsvOpenLocked() {
    if (g_csv_file != INVALID_HANDLE_VALUE) return true;
    storage::EnsureDirectories();
    SYSTEMTIME st{};
    GetLocalTime(&st);
    const std::wstring wp = ToWideAscii(g_active_preset);
    wchar_t name[160]{};
    swprintf(name, 160, L"\\bench_%ls_%04u%02u%02u_%02u%02u%02u.csv",
             wp.c_str(), st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    const std::wstring base=storage::GetBenchDir()+name;
    // Rapid stop/start within the same second must never truncate an older run.
    for (unsigned suffix=0;suffix<100;++suffix) {
        g_csv_path = suffix ? base.substr(0,base.size()-4)+L"_"+std::to_wstring(suffix)+L".csv" : base;
        g_csv_file = CreateFileW(g_csv_path.c_str(),GENERIC_WRITE,FILE_SHARE_READ,nullptr,
                                 CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (g_csv_file!=INVALID_HANDLE_VALUE || GetLastError()!=ERROR_FILE_EXISTS) break;
    }
    if (g_csv_file == INVALID_HANDLE_VALUE) return false;
    static constexpr char kHdr[] =
        "day,preset,hour_ms,day_ms,midnight_spike_ms,max_hour_ms_day,outside_hour_ms,"
        "is_month_rollover,run_max_hour_ms,dropped_3d_frames,avg_fps,one_pct_low_fps,"
        "paused_or_stall_ms,cache_hits,cache_checks,skip_count,skip_checks,counters_complete,bench_case,"
        "module_skip_count,module_skip_checks,render_counts_complete,skip_schema,month_basis,tick_complete,fps_basis,wall_hour_qpc_hz,wall_hour_qpc_deltas,bypass_needs_restart\r\n";
    DWORD w = 0;
    if (!WriteFile(g_csv_file,kHdr,sizeof(kHdr)-1,&w,nullptr) || w!=sizeof(kHdr)-1) {
        CloseHandle(g_csv_file); g_csv_file=INVALID_HANDLE_VALUE;
        DeleteFileW(g_csv_path.c_str()); g_csv_path.clear(); return false;
    }
    g_csv_rows_written = 0;
    g_csv_committed_bytes = sizeof(kHdr)-1;
    return true;
}

void CloseBenchCsvLocked() {
    if (g_csv_file != INVALID_HANDLE_VALUE) {
        if (g_csv_rows_written > 0 && !FlushFileBuffers(g_csv_file)) {
            g_write_errors.fetch_add(1,std::memory_order_relaxed);
        }
        CloseHandle(g_csv_file);
        g_csv_file = INVALID_HANDLE_VALUE;
        if (g_csv_rows_written == 0 && !g_csv_path.empty()) {
            DeleteFileW(g_csv_path.c_str());
        }
        g_csv_path.clear();
        g_csv_rows_written = 0;
    }
}

void AppendCsvRow(const TelemetryDayRow& row, FpsSample fps,
                  uint64_t epoch, const ModuleRates& rates, uint64_t final_decisions, bool final_complete,const double* hourly_24) {
    std::unique_lock<std::mutex> lk(g_csv_mu);
    const auto still_valid=[epoch]() noexcept {
        return g_recording_fence.allows(g_rec.load(std::memory_order_relaxed),epoch,
                                        g_record_epoch.load(std::memory_order_relaxed));
    };
    if (!still_valid() || g_csv_writes_blocked) return;
    char line[1536]{}; // includes up to 24 decimal uint64 QPC intervals
    const bool tick_ok=TimingComplete();
    const CsvCounts counts{rates.cache_hits,rates.cache_checks,rates.skips,rates.skip_checks,final_decisions,
                           CountersCovered(g_counter_diagnostics.load(std::memory_order_acquire),!perf::Incomplete(),tick_ok), final_complete && tick_ok, tick_ok,
        g_dirty_bypass.load(std::memory_order_acquire),g_month_timer_ready.load(std::memory_order_acquire)};
    const auto n=FormatDayCsv(line,sizeof(line),row,g_active_preset,g_bench_case,fps,counts,&g_wall_hours);
    if (!n || !EnsureBenchCsvOpenLocked()) {
        g_write_errors.fetch_add(1,std::memory_order_relaxed);
        g_csv_writes_blocked=true;
        return;
    }
    // A row already measured and admitted before the cut may finish writing;
    // no day spanning the cut can be admitted, even if opening the file was slow.
    if(!still_valid())return;
    DWORD w=0;
    if (WriteFile(g_csv_file,line,static_cast<DWORD>(n),&w,nullptr) && w==static_cast<DWORD>(n)) {
        ++g_csv_rows_written;
        g_csv_committed_bytes+=static_cast<unsigned>(n);
        g_published_rows.store(g_csv_rows_written,std::memory_order_relaxed);
        const auto observer=g_guard_day.load(std::memory_order_acquire);
        // Stack-owned labels survive a concurrent stop/start. Unknown oversized
        // labels fail closed for attribution, not for writing the valid CSV.
        char preset[32]{}, bench_case[97]{};
        if(observer && counts.tick_complete && still_valid() && g_active_preset.size()<sizeof(preset) && g_bench_case.size()<sizeof(bench_case)) {
            std::memcpy(preset,g_active_preset.data(),g_active_preset.size());
            std::memcpy(bench_case,g_bench_case.data(),g_bench_case.size());
            const bool coverage=counts.render_complete; // observer and persisted row share the exact same flag
            std::array<double,24> local_hours{};
            if(hourly_24)std::copy_n(hourly_24,local_hours.size(),local_hours.begin());
            lk.unlock();
            try {observer(row.day,preset,bench_case,std::max(0.0,row.day_ms-row.paused_or_stall_ms),
                          row.day_ms,row.hour_ms_avg,row.dropped_3d_frames,final_decisions,coverage,
                          hourly_24?local_hours.data():nullptr);}
            catch(...) {log::Warn("Guard day observer failed; the complete CSV row was retained.");}
        }
        return; // Windows writeback caching; no periodic CSV durability flush.
    }
    g_write_errors.fetch_add(1,std::memory_order_relaxed);
    g_csv_writes_blocked=true;
    if (g_csv_rows_written==0) {
        CloseBenchCsvLocked(); // remove the incomplete first row and header immediately
    } else {
        // Preserve complete days; never append another record after a torn line.
        LARGE_INTEGER end{};
        end.QuadPart=static_cast<LONGLONG>(g_csv_committed_bytes);
        if (!SetFilePointerEx(g_csv_file,end,nullptr,FILE_BEGIN) || !SetEndOfFile(g_csv_file)) {
            g_write_errors.fetch_add(1,std::memory_order_relaxed);
        }
    }
}

void __fastcall DetourMonthlyTick(void* game_state) {
    g_monthly_calls_total.add();
    g_month_window.mark(g_month_window.ticket());
    auto& prof=profile::Global();
    if(!prof.CaptureEpoch()){g_orig_monthly(game_state);return;}
    const auto me=GetCurrentThreadId();
    const auto slot=prof.ClaimCurrentThread();
    if(me!=g_tick_owner.load(std::memory_order_relaxed) || !g_tick_segments.can_measure_month()){
        // Actual delivered call, but not part of this owner's disjoint hourly split.
        profile::ScopedPhase span(prof,slot,profile::Phase::MonthlyTick);
        g_orig_monthly(game_state);return;
    }
    FlagScope monthly(g_tick_segments.monthly);
    auto event=prof.BeginObservation(slot,profile::Phase::MonthlyTick);
    LARGE_INTEGER a{},b{};
    const bool started=event.ShouldTime() && QueryPerformanceCounter(&a)!=FALSE;
    g_orig_monthly(game_state);
    const bool ended=started && prof.Current(event) && QueryPerformanceCounter(&b)!=FALSE;
    uint64_t ns=0;
    const bool valid=ended && a.QuadPart>=0 && b.QuadPart>=a.QuadPart &&
        TicksToNs(static_cast<uint64_t>(b.QuadPart)-static_cast<uint64_t>(a.QuadPart),g_qpc_freq.QuadPart,ns);
    if(valid)g_tick_segments.note_month(a.QuadPart,b.QuadPart);
    else g_tick_segments.valid=false;
    prof.Complete(event,ns,valid);
}

std::atomic<bool> g_in_hourly_tick{false};
std::atomic<bool> g_hourly_hooked{false};
std::atomic<bool> g_first_hour_done{false};

struct HourlyTickGuard {
    HourlyTickGuard() noexcept { g_in_hourly_tick.store(true, std::memory_order_release); }
    ~HourlyTickGuard() noexcept { g_in_hourly_tick.store(false, std::memory_order_release); }
};

void __fastcall DetourHourlyTick(void* game_state) {
    DWORD owner=g_tick_owner.load(std::memory_order_relaxed);
    const DWORD me=GetCurrentThreadId();
    if (!owner && g_tick_owner.compare_exchange_strong(owner,me,std::memory_order_relaxed)) owner=me;
    if (owner!=me) {
        if(!g_tick_mismatch.load(std::memory_order_relaxed)) g_tick_mismatch.store(true,std::memory_order_relaxed);
        g_orig_hourly(game_state); return; // report incomplete, never race the owning aggregator
    }
    if(g_tick_segments.in_hour) {
        g_tick_clock_uncertain.store(true,std::memory_order_relaxed);
        g_orig_hourly(game_state);return; // preserve the call, never advance the shared 24-hour window twice
    }
    FlagScope hour_scope(g_tick_segments.in_hour);
    g_tick_segments.clear_spans();
    const auto epoch=g_record_epoch.load(std::memory_order_acquire);
    LARGE_INTEGER arrival{}, t0{}, t1{};
    const bool arrival_ok=QueryPerformanceCounter(&arrival)!=FALSE;
    const bool foreground=GameForeground();
    if (epoch!=g_tick_epoch) {
        uint64_t drops=0;
        (void)ReadFinal3dFrameCounts(g_final_day.previous_draws,drops);
        g_final_day.previous_drops=drops;
        g_agg.ResetRun(drops); g_day_hours.reset();g_wall_hours={};
        AdvanceFrameDay(); // do not attribute pre-first-tick frames to this run's first day
        g_day_start_qpc=arrival; g_prev_hour_end.QuadPart=0;
        g_prev_game_state=game_state;
        g_tick_epoch=epoch; g_prev_rates=g_counter_diagnostics.load(std::memory_order_acquire) ? ReadRates() : ModuleRates{};
        (void)g_month_window.advance(); // discard any event predating the new recording window
        g_live_clock={};
    } else if (game_state && g_prev_game_state && game_state != g_prev_game_state) {
        // Different campaign/save loaded without stopping CSV recording: never mix hours across saves.
        g_day_hours.reset();
        g_wall_hours = {};
        g_prev_hour_end.QuadPart = 0;
        g_day_start_qpc = arrival;
        AdvanceFrameDay();
        g_tuner_baselines_dirty.store(true, std::memory_order_release);
        g_prev_game_state = game_state;
    } else if (game_state && !g_prev_game_state) {
        g_prev_game_state = game_state;
    }
    if (g_prev_hour_end.QuadPart>0 && arrival.QuadPart>=g_prev_hour_end.QuadPart && g_qpc_freq.QuadPart>0) {
        const double gap=1000.0*static_cast<double>(arrival.QuadPart-g_prev_hour_end.QuadPart)/g_qpc_freq.QuadPart;
        g_agg.NoteBetweenTicks(gap,!g_prev_foreground && !foreground);
    }
    g_prev_foreground=foreground;

    auto& prof=profile::Global();
    auto capture=prof.CaptureEpoch();
    if(capture!=g_capture_epoch){
        if(capture){prof.Reset();capture=prof.CaptureEpoch();}
        g_capture_epoch=capture;g_capture_clock={};
    }
    if(capture && !g_profile_claimed){g_profile_slot=prof.ClaimWorker(me);g_profile_claimed=true;}
    BumpTriggerEpoch(); // authoritative hourly epoch boundary for script/trigger/sim caches
    if (!g_first_hour_done.load(std::memory_order_relaxed) &&
        !g_first_hour_done.exchange(true, std::memory_order_acq_rel)) {
        NotifyDirSnapshotSimStarted();
        SealBootBumpArena();
        xray::MarkFirstHourlyTick(static_cast<uint32_t>(me));
    }
    bool start_ok=false,end_ok=false;
    {
        FlagScope measured(g_tick_segments.original);
        HourlyTickGuard spin_guard;
        start_ok=QueryPerformanceCounter(&t0)!=FALSE; // only original work, not focus checks/counter snapshots
        g_orig_hourly(game_state);
        end_ok=QueryPerformanceCounter(&t1)!=FALSE;
    }
    uint64_t hour_ns=0;
    const bool valid_hour=arrival_ok && start_ok && end_ok && arrival.QuadPart>=g_prev_hour_end.QuadPart &&
        arrival.QuadPart>=0 && t0.QuadPart>=arrival.QuadPart && t1.QuadPart>=t0.QuadPart &&
        TicksToNs(static_cast<uint64_t>(t1.QuadPart)-static_cast<uint64_t>(t0.QuadPart),g_qpc_freq.QuadPart,hour_ns);
    if(!valid_hour)g_tick_clock_uncertain.store(true,std::memory_order_relaxed);
    g_last_completed_tick.store(GetTickCount64(),std::memory_order_relaxed);
    g_hourly_calls_total.add();
    g_prev_hour_end=t1;

    const double hour_ms=valid_hour ? static_cast<double>(hour_ns)/1.0e6 : 0.0;
    const bool qualified=TimingComplete();
    const bool profile_hour=capture && capture==prof.CaptureEpoch() && qualified && valid_hour;
    if(profile_hour){
        prof.RecordIfCurrent(g_profile_slot,profile::Phase::HourlyTick,hour_ns,capture);
        uint64_t child_ns=0,rest_ns=0;
        if(g_tick_segments.split(t0.QuadPart,t1.QuadPart,g_qpc_freq.QuadPart,hour_ns,child_ns,rest_ns)){
            // These are disjoint parts of THIS inclusive hour, not two extra additions to day wall time.
            prof.RecordIfCurrent(g_profile_slot,profile::Phase::MonthlyInHour,child_ns,capture);
            prof.RecordIfCurrent(g_profile_slot,profile::Phase::HourlyExcludingMonthly,rest_ns,capture);
        }
    }

    // Consume only the genuine event(s) from this ticket. There is deliberately
    // no synthetic month gate at 30/31 recording days or at a latency spike.
    if(g_agg.hour_in_day==23 && g_month_window.advance())g_agg.NotifyMonthlyTick();

    const double wall_ms = (g_qpc_freq.QuadPart > 0 && t1.QuadPart >= g_day_start_qpc.QuadPart)
        ? static_cast<double>(t1.QuadPart - g_day_start_qpc.QuadPart) * 1000.0 / static_cast<double>(g_qpc_freq.QuadPart)
        : hour_ms;

    TelemetryDayRow row{};
    double prof_wall=0.0;
    const bool prof_day_done=g_profile_clock.on_hour(arrival.QuadPart,t1.QuadPart,g_qpc_freq.QuadPart,hour_ms,prof_wall);
    double capture_wall=0.0;
    if(profile_hour && g_capture_clock.on_hour(arrival.QuadPart,t1.QuadPart,g_qpc_freq.QuadPart,hour_ms,capture_wall))
        prof.EndDay(capture_wall,24);
    uint64_t dropped=0, final_draws=0;
    FinalFrameDay::Sample frame_window{};
    bool render_complete=true;
    g_day_hours.note(g_agg.hour_in_day,hour_ms,valid_hour && qualified);
    g_wall_hours.note(g_agg.hour_in_day,t1.QuadPart,g_qpc_freq.QuadPart,valid_hour && qualified);
    if(g_agg.hour_in_day==23) render_complete=ReadFinal3dFrameCounts(final_draws,dropped);
    const bool day_done = g_agg.OnHour(hour_ms, wall_ms, dropped, row);
    FpsSample day_fps{};
    if (day_done) {
        if(g_rec.load(std::memory_order_relaxed))
            day_fps=g_daily_public_fps.read(epoch).for_day(g_frame_day.load(std::memory_order_relaxed));
        AdvanceFrameDay();
        frame_window=g_final_day.take(final_draws,dropped,render_complete);
        if(frame_window.drops!=row.dropped_3d_frames) frame_window.complete=false;
        g_published_drops.store(dropped,std::memory_order_relaxed);
        g_day_start_qpc = t1;
        g_live_clock[Stall]=row.paused_or_stall_ms;
        g_live_clock[WallMean]=(qualified && g_wall_hours.matches(row.day_ms))?row.day_ms/24.0:0.0;
        g_live_clock[RenderCovered]=(qualified && frame_window.complete)?1.0:0.0;
        g_live_clock[DropRate]=row.day_ms>0.0?1000.0*row.dropped_3d_frames/row.day_ms:0.0;
        g_live_clock[DayPeak]=row.max_hour_ms_day;
        g_live_clock[RunPeak]=row.run_max_hour_ms;
        g_live_clock[Outside]=row.outside_hour_ms;
    } else if(hour_ms>g_live_clock[RunPeak]) {
        g_live_clock[RunPeak]=hour_ms;
    }

    NotifyHourlyTickTiming(hour_ms, day_done ? row.day_ms : 0.0, day_done);
    if (day_done) {
        xray::OnCompletedDay(row.day, row.day_ms, row.hour_ms_avg);
    }

    if (day_done && g_mod_tuner_enabled.load(std::memory_order_relaxed)) {
        uint64_t sgui_c = 0, sgui_s = 0;
        ReadScriptedGuiCounters(sgui_c, sgui_s);
        WarLiveStats wl{};
        ReadWarLiveCounters(wl);
        SaveAsyncAndNegCacheStats ss{};
        ReadSaveAsyncAndNegCacheStats(ss);
        tune::ModTunerInput ti{};
        const bool need_sync = g_tuner_baselines_dirty.exchange(false, std::memory_order_acq_rel);
        if (need_sync) {
            g_prev_tuner_sgui = sgui_c;
            g_prev_tuner_pf   = wl.pathfind_calls;
            g_prev_tuner_sup  = wl.supply_calls;
        } else {
            ti.scripted_gui_calls_delta = Delta(sgui_c, g_prev_tuner_sgui);
            ti.pathfind_calls_delta     = Delta(wl.pathfind_calls, g_prev_tuner_pf);
            ti.supply_calls_delta       = Delta(wl.supply_calls, g_prev_tuner_sup);
            ti.dir_snap_indexed_entries = ss.dir_snap_indexed_entries;
            ti.base_scripted_gui_stale_ms = g_mod_tuner_base_stale_ms.load(std::memory_order_relaxed);
            g_prev_tuner_sgui = sgui_c;
            g_prev_tuner_pf   = wl.pathfind_calls;
            g_prev_tuner_sup  = wl.supply_calls;
            const auto mt = tune::GlobalModTuner().ObserveDay(ti);
            SetDynamicScriptedGuiStaleMs(mt.effective_scripted_gui_stale_ms);
        }
    }

    if (g_rec.load(std::memory_order_relaxed) && day_done) {
        ModuleRates diff{};
        if(g_counter_diagnostics.load(std::memory_order_acquire)) {
            const auto now=ReadRates();
            diff={Delta(now.cache_hits,g_prev_rates.cache_hits),Delta(now.cache_checks,g_prev_rates.cache_checks),
                  Delta(now.skips,g_prev_rates.skips),Delta(now.skip_checks,g_prev_rates.skip_checks)};
            g_prev_rates=now;
        }
        AppendCsvRow(row,day_fps,epoch,diff,frame_window.decisions,frame_window.complete,g_day_hours.complete());
    }
    // Outside the original timed work and the CSV mutex. Persist the first
    // usable result too: a short run should not need to reach a 30-day checkpoint.
    const bool recorded_day=day_done&&g_rec.load(std::memory_order_relaxed);
    const auto due=DueCheckpoint(prof_day_done,g_profile_clock.days,
        recorded_day&&row.day==1,recorded_day?row.day:0);
    if(due!=Checkpoint::None) DumpTelemetryNow(due==Checkpoint::Thirty ? "periodic_30d" : "first_complete_day");
    if(recorded_day && row.day==35) DumpTelemetryNow("post_month_35d");
    if(recorded_day && IsStep0DiagActive()){
        if(row.day==1) DumpStep0DiagReport("day1_boot");
        else if(row.day==33) DumpStep0DiagReport("day33_post_autosave");
    }
}

class TelemetryModule final : public ModuleBase {
public:
    TelemetryModule() : ModuleBase({
        "telemetry_benchmark_logger",
        ModuleCategory::Telemetry,
        PresetMask::None, // recording OFF by default -> 0 CSV overhead
        true,
        true,
        false,
        i18n::TextKey::ModTelemetryName,
        i18n::TextKey::ModTelemetryDesc,
        i18n::TextKey::ModTelemetryGain,
        i18n::TextKey::ModTelemetryTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.HasTelemetrySigs();
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || !ctx.sigs->HasTelemetrySigs() || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "CHourlyTick signature missing");
            return false;
        }
        QueryPerformanceFrequency(&g_qpc_freq);
        void* tgt = reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_hourly_tick);
        if (!hooks::CreateAndQueueHook(tgt, reinterpret_cast<void*>(&DetourHourlyTick),
                                       reinterpret_cast<void**>(&g_orig_hourly))) {
            set_status(ModuleStatus::InitFailed, "CHourlyTick hook failed");
            return false;
        }
        // Keep read-only measurement identical in the control and candidate.
        bool monthly=false;
        if (ctx.sigs->rva_monthly_tick) {
            monthly=hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_monthly_tick),
                                      reinterpret_cast<void*>(&DetourMonthlyTick),
                                      reinterpret_cast<void**>(&g_orig_monthly));
        }
        const bool want_step0 = ctx.cfg && ctx.cfg->preset==PresetMode::Custom &&
                                ctx.cfg->allow_experimental &&
                                ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_telemetry_step0_diag", false);
        if (want_step0) {
            (void)InitStep0Diag(ctx.hoi4_base, *ctx.sigs);
        }
        if (!hooks::ApplyQueuedHooks()) {
            set_status(ModuleStatus::InitFailed, "Telemetry activation failed");
            return false;
        }
        g_prof_hoi4_base = ctx.hoi4_base;
        g_prof_sigs = *ctx.sigs;
        g_hourly_hooked.store(true, std::memory_order_release);
        g_subphase_mask.store(monthly ? 1u : 0u, std::memory_order_release);
        g_month_timer_ready.store(monthly,std::memory_order_release);
        if (ctx.cfg && ctx.cfg->DeepPhaseProfilerEnabled()) {
            profile::Global().SetLeafSamplePeriod(ctx.cfg->phase_leaf_period);
            EnsureSubphaseProfilerHooksInstalled();
        }
        set_status(ModuleStatus::Active, "Telemetry hook ready");
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        profile::Global().SetLeafSamplePeriod(cfg.phase_leaf_period);
        const bool deep = cfg.DeepPhaseProfilerEnabled();
        if (deep) {
            EnsureSubphaseProfilerHooksInstalled();
        }
        profile::Global().SetCaptureSource(profile::CaptureSource::Explicit, deep);
        const bool tuner_on = !cfg.startup_protection_unavailable &&
                              (cfg.preset == PresetMode::Turbo || cfg.preset == PresetMode::Balanced);
        g_mod_tuner_base_stale_ms.store(cfg.scripted_gui_stale_ms, std::memory_order_relaxed);
        const bool prev_tuner = g_mod_tuner_enabled.exchange(tuner_on, std::memory_order_release);
        if (!tuner_on) {
            SetDynamicScriptedGuiStaleMs(0u);
            tune::GlobalModTuner().Reset();
            g_tuner_baselines_dirty.store(true, std::memory_order_release);
        } else if (!prev_tuner) {
            g_tuner_baselines_dirty.store(true, std::memory_order_release);
        }
        SetTelemetrySession(cfg.bench_recording,RuntimeConfig::PresetToString(cfg.preset),&cfg.bench_case,cfg.BenchDiagnostics());
    }

    std::vector<HookSample> get_hook_samples() const override {
        std::vector<HookSample> v{{"hourly_tick",g_hourly_calls_total.load()}};
        if(g_month_timer_ready.load(std::memory_order_acquire)) v.push_back({"monthly_tick",g_monthly_calls_total.load()});
        const uint32_t mask = g_subphase_mask.load(std::memory_order_acquire);
        v.push_back({"subphase_prof_hooks", static_cast<uint64_t>(std::popcount(mask)), {}, mask != 0});
        return v;
    }
    uint64_t get_hit_count() const noexcept override {
        return g_hourly_calls_total.load()+g_monthly_calls_total.load();
    }

    std::string get_hit_summary() const override {
        char buf[192]{};
        std::snprintf(buf, sizeof(buf), "hourly_ticks=%llu monthly_ticks=%llu rows_csv=%llu prof_hooks=%u/23",
                      static_cast<unsigned long long>(g_hourly_calls_total.load(std::memory_order_relaxed)),
                      static_cast<unsigned long long>(g_monthly_calls_total.load(std::memory_order_relaxed)),
                      static_cast<unsigned long long>(g_published_rows.load(std::memory_order_relaxed)),
                      static_cast<unsigned>(std::popcount(g_subphase_mask.load(std::memory_order_acquire))));
        if (g_write_errors.load(std::memory_order_relaxed)) return std::string(buf)+" csv_write_errors="+std::to_string(g_write_errors.load());
        return buf;
    }

    void shutdown() override {
        DumpStep0DiagReport("shutdown");
        ShutdownStep0Diag();
        profile::Global().SetCaptureSource(profile::CaptureSource::Recording, false);
        profile::Global().SetCaptureSource(profile::CaptureSource::Explicit, false);
        SetTelemetryRecording(false, nullptr);
    }
};

} // namespace

uint32_t TelemetrySubphaseHooksMask() noexcept { return g_subphase_mask.load(std::memory_order_acquire); }
uint32_t TelemetrySubphaseHookCount() noexcept { return static_cast<uint32_t>(std::popcount(g_subphase_mask.load(std::memory_order_acquire))); }
bool IsInHourlyTick() noexcept { return g_in_hourly_tick.load(std::memory_order_acquire); }

void NotifyPresentFrame(double frame_ms) noexcept {
    if (!(frame_ms>0.0 && frame_ms<=5000.0)) return;
    const DWORD me=GetCurrentThreadId();
    auto owner=g_frame_owner.load(std::memory_order_relaxed);
    if(!owner && g_frame_owner.compare_exchange_strong(owner,me,std::memory_order_relaxed)) owner=me;
    if(owner!=me) return;
    const auto epoch=g_record_epoch.load(std::memory_order_acquire);
    const auto day=g_rec.load(std::memory_order_relaxed) ? g_frame_day.load(std::memory_order_acquire) : 0;
    FpsSample out;
    if(g_frame_window.add(epoch,frame_ms,out,day))g_public_fps.publish(epoch,day,out);
    if(g_daily_frame_window.add(epoch,day,frame_ms,out))g_daily_public_fps.publish(epoch,day,out);
}

void UpdateTelemetryMetrics(double hour_ms,double day_ms,bool) noexcept {
    if(g_tick_owner.load(std::memory_order_relaxed)!=GetCurrentThreadId())return;
    g_live_clock[Hour]=hour_ms;
    if(day_ms>0.0)g_live_clock[Day]=day_ms;
    g_public_clock.publish(g_tick_epoch,g_live_clock);
}

bool TelemetryTickCoverageComplete() noexcept {return TimingComplete();}
bool TelemetryCounterCoverageComplete() noexcept {
    return CountersCovered(g_counter_diagnostics.load(std::memory_order_acquire),!perf::Incomplete(),TimingComplete());
}
unsigned GetTelemetryCsvWriteErrors() noexcept { return g_write_errors.load(std::memory_order_relaxed); }
bool TelemetryCsvActive() noexcept { return g_rec.load(std::memory_order_relaxed); }
void SetBypassNeedsRestart(bool v) noexcept { g_dirty_bypass.store(v,std::memory_order_release); }
void BindGuardDayObserver(GuardDayObserver fn) noexcept {
    g_guard_day.store(fn,std::memory_order_release);
}
void BindTelemetryCallbacks(TelemetryDumpFn dump, TelemetryTotalsFn totals) noexcept {
    g_dump=dump; g_totals=totals;
}
void DumpTelemetryNow(const char* reason) { if (g_dump) g_dump(reason); }

namespace {
void SetTelemetrySession(bool enabled,const char* preset_name,const std::string* bench_case,bool diagnostics) {
    bool stopped=false, started=false;
    {
        std::lock_guard<std::mutex> lk(g_csv_mu);
        const bool preset_changed=preset_name && preset_name[0] && g_active_preset!=preset_name;
        const bool case_changed=bench_case && g_bench_case!=*bench_case;
        const bool dirty=enabled && preset_name && !std::strcmp(preset_name,"vanilla_bypass") &&
                         g_dirty_bypass.load(std::memory_order_acquire);
        if (dirty) enabled=false;
        const bool was=g_rec.load(std::memory_order_relaxed);
        const bool diagnostics_changed=enabled && was && diagnostics!=g_counter_diagnostics.load(std::memory_order_relaxed);
        const auto step=PlanSession(was,enabled,preset_changed || case_changed || diagnostics_changed);
        if(step.close) {
            profile::Global().SetCaptureSource(profile::CaptureSource::Recording,false);
            g_rec.store(false,std::memory_order_release);
            CloseBenchCsvLocked();
            stopped=true;
        }
        if(preset_changed) g_active_preset=preset_name;
        if(case_changed) g_bench_case=*bench_case;
        if(step.open) {
            g_recording_fence.on_open(was); // a label-only rotation does not undo a protective cut
            g_published_rows.store(0,std::memory_order_relaxed);
            g_csv_writes_blocked=false;
            // Do not hide a disk/flush error from the old file during an automatic rotation.
            if(!step.close)g_write_errors.store(0,std::memory_order_relaxed);
            // Retain the last session's completeness on stop, including a
            // lean run. Other independent Manual/Live sources are untouched.
            g_counter_diagnostics.store(diagnostics,std::memory_order_release);
            started=true;
        }
        perf::SetSource(perf::Source::Csv,CsvCountersRequested(enabled,diagnostics));
        if(step.new_epoch)g_record_epoch.fetch_add(1,std::memory_order_release);
        if(step.open){
            profile::Global().SetCaptureSource(profile::CaptureSource::Recording,true);
            g_rec.store(true,std::memory_order_release);
        }
    }
    // Never call a log callback under g_csv_mu. HITS are process totals; the
    // phase rows are limited to complete days since the capture's first hour.
    if(stopped && started) DumpTelemetryNow("csv_rotate");
    else if(stopped) DumpTelemetryNow("csv_stop");
    else if(started) DumpTelemetryNow("csv_start");
}

} // namespace
void SetTelemetryRecording(bool enabled,const char* preset_name) {
    // UI stop/rotation retains the current case tag; config supplies it explicitly.
    SetTelemetrySession(enabled,preset_name,nullptr);
}

bool IsTelemetryHourlyHooked() noexcept {
    return g_hourly_hooked.load(std::memory_order_acquire);
}

LiveTelemetrySnapshot GetTelemetrySnapshot() noexcept {
    LiveTelemetrySnapshot s{};
    const auto last=g_last_completed_tick.load(std::memory_order_relaxed);
    s.waiting_for_tick=last && GetTickCount64()-last>2000;
    s.tick_thread_mismatch=g_tick_mismatch.load(std::memory_order_relaxed);
    const auto epoch=g_record_epoch.load(std::memory_order_acquire);
    const auto clock=g_public_clock.read(epoch);
    s.paused_or_stall_ms=clock[Stall];s.dropped_3d_per_s=clock[DropRate];
    const bool covered=TimingComplete();
    s.wall_hour_ms_avg=covered?clock[WallMean]:0.0;
    s.day_render_covered=covered && clock[RenderCovered]!=0.0;
    s.bypass_needs_restart=g_dirty_bypass.load(std::memory_order_relaxed);
    s.last_hour_ms=clock[Hour];s.last_day_ms=clock[Day];s.max_midnight_spike_ms=clock[DayPeak];
    s.run_max_hour_ms=clock[RunPeak];s.last_outside_hour_ms=clock[Outside];
    const auto fps=g_public_fps.read(epoch).value;
    s.avg_fps=fps.avg; s.one_pct_low_fps=fps.low;
    s.dropped_3d_frames = g_published_drops.load(std::memory_order_relaxed);
    s.recording = g_rec.load(std::memory_order_relaxed);
    s.idle_3d_skip = IsIdle3dSkipActive();
    s.in_main_menu = IsInMainMenu();
    return s;
}

std::unique_ptr<IModule> CreateTelemetryModule() {
    return std::make_unique<TelemetryModule>();
}

} // namespace turbo::modules
#endif // game-facing observers omitted from the pure unit target
