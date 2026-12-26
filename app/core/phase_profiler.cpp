// SPDX-License-Identifier: MIT
#include "phase_profiler.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <limits>
#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
#include <memory>
#include <thread>
#endif
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace turbo::profile {
namespace {
constexpr auto relaxed=std::memory_order_relaxed;
constexpr const char* names[]={"hourly_tick_inclusive","simulation","scripts","supply","ai","render","save","other_measured",
    "monthly_inside_hour","hourly_minus_observed_monthly","parfor_ai_update","parfor_ctry_hourly","country_ai_update",
    "weather_hourly_math","monthly_tick","task_wait","scripted_win_mgr_upd","gmap_update","entity_anim_update",
    "supply_update","country_monthly_upd","peace_conf_ai","daily_tick",
    "and_trig_eval","nor_trig_eval","or_trig_eval","script_val_eval","modifier_get_value","loc_find_by_hash","varmap_find",
    "province_pathfind","trade_offer_eval","ai_strategy_update"};
static_assert(sizeof(names)/sizeof(*names)==PhaseProfiler::PhaseCount);
constexpr uint64_t Add(uint64_t a,uint64_t b) noexcept {return b>UINT64_MAX-a?UINT64_MAX:a+b;}
bool Now(uint64_t& ns) noexcept {
#ifdef _WIN32
    static const uint64_t freq=[]() noexcept -> uint64_t {
        LARGE_INTEGER f{};return QueryPerformanceFrequency(&f)&&f.QuadPart>0?static_cast<uint64_t>(f.QuadPart):0;
    }();
    LARGE_INTEGER t{};
    if(!freq || !QueryPerformanceCounter(&t) || t.QuadPart<0)return false;
    const auto ticks=static_cast<uint64_t>(t.QuadPart);
    if(freq==10000000u && ticks<=UINT64_MAX/100){ns=ticks*100;return true;}
    const long double v=static_cast<long double>(ticks)*1000000000.0L/freq;
    if(v>=18446744073709551616.0L)return false;
    ns=static_cast<uint64_t>(v);return true;
#else
    using namespace std::chrono;
    const auto t=duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
    if(t<0)return false;
    ns=static_cast<uint64_t>(t);return true;
#endif
}
}
void PhaseProfiler::SetCaptureSource(CaptureSource source,bool enable) noexcept {
    const auto bit=static_cast<uint64_t>(source);
    if(bit!=1 && bit!=2)return;
    auto old=capture_.load(relaxed);
    for(;;){
        const auto mask=enable?((old&3u)|bit):((old&3u)&~bit);
        if(mask==(old&3u))return;
        const auto next=((old&~uint64_t{3})+4)|mask;
        if(capture_.compare_exchange_weak(old,next,std::memory_order_release,relaxed))return;
    }
}
bool PhaseProfiler::SetLeafSamplePeriod(unsigned period) noexcept {
    if(period!=128u && period!=256u)return false;
    leaf_period_.store(period,std::memory_order_release);
    return true;
}
uint32_t PhaseProfiler::ClaimCurrentThread() noexcept {
#ifdef _WIN32
    const uint64_t tid=static_cast<uint64_t>(GetCurrentThreadId());
    return ClaimWorker(tid?tid:1ULL);
#else
    static std::atomic<uint64_t> seq{1};
    static thread_local const uint64_t key=seq.fetch_add(1,relaxed);
    return ClaimWorker(key);
#endif
}
uint32_t PhaseProfiler::ClaimWorker(uint64_t key) noexcept {
    if (!key) return MaxWorkers;
    uint32_t i=static_cast<uint32_t>(key^(key>>17)^(key>>37))&(MaxWorkers-1);
    for (uint32_t n=0;n<MaxWorkers;++n,i=(i+1)&(MaxWorkers-1)) {
        auto& owner=workers_[i].key;
        auto found=owner.load(relaxed);
        if(found==key) return i;
        if(!found && (owner.compare_exchange_strong(found,key,relaxed)||found==key)) return i;
    }
    lost_worker_.store(true,relaxed);
    return MaxWorkers;
}

PhaseProfiler::Observation PhaseProfiler::BeginObservation(uint32_t s,Phase f) noexcept {
    const auto epoch=CaptureEpoch();
    const auto p=static_cast<std::size_t>(f);
    if(!epoch || s>=MaxWorkers || p>=PhaseCount || !workers_[s].key.load(relaxed))return {};
    const auto window=window_.load(std::memory_order_acquire);
    const unsigned period=leaf_period_.load(relaxed);
    const bool time=!IsSampledPhase(f) || (workers_[s].ordinal[p]++ & (period-1u))==0;
    return {epoch,window,s,f,time};
}
void PhaseProfiler::Complete(Observation& t,uint64_t ns,bool valid) noexcept {
    const auto epoch=t.epoch_;t.epoch_=0;
    if(!epoch || CaptureEpoch()!=epoch)return;
    Commit(t.slot_,static_cast<std::size_t>(t.phase_),ns,t.time_&&valid,t.window_,epoch,t.time_&&!valid);
}
void PhaseProfiler::Record(uint32_t slot,Phase phase,uint64_t ns) noexcept {
    const auto p=static_cast<std::size_t>(phase);
    if(slot>=MaxWorkers || p>=PhaseCount || IsSampledPhase(phase) || !workers_[slot].key.load(relaxed))return;
    Commit(slot,p,ns,true,window_.load(std::memory_order_acquire));
}
void PhaseProfiler::RecordIfCurrent(uint32_t slot,Phase phase,uint64_t ns,uint64_t epoch) noexcept {
    const auto p=static_cast<std::size_t>(phase);
    const auto window=window_.load(std::memory_order_acquire);
    if(!epoch || slot>=MaxWorkers || p>=PhaseCount || IsSampledPhase(phase) || !workers_[slot].key.load(relaxed) || CaptureEpoch()!=epoch)return;
    Commit(slot,p,ns,true,window,epoch);
}
void PhaseProfiler::Commit(uint32_t slot,std::size_t p,uint64_t ns,bool timed,uint64_t window,uint64_t epoch,bool failed_sample) noexcept {
    auto& w=workers_[slot];
    const auto before=w.sequence[p].load(relaxed);
    if(before>=UINT64_MAX-1)return;
    // Stale publications can finish after a cold reset. Their window tag keeps
    // them unobservable in the next report without making writers acquire a lock.
    w.sequence[p].store(before+1,relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    if((epoch && CaptureEpoch()!=epoch) || window_.load(std::memory_order_acquire)!=window){
        w.sequence[p].store(before,std::memory_order_release);return;
    }
    if(w.generation[p].load(relaxed)!=window){
        w.generation[p].store(window,relaxed);w.first_call[p].store(before>>1u,relaxed);
        w.ns[p].store(0,relaxed);w.samples[p].store(0,relaxed);w.failed[p].store(0,relaxed);
    }
    if(timed){
        w.ns[p].store(Add(w.ns[p].load(relaxed),ns),relaxed);
        w.samples[p].store(w.samples[p].load(relaxed)+1,relaxed);
    }
    if(failed_sample)w.failed[p].store(w.failed[p].load(relaxed)+1,relaxed);
    w.sequence[p].store(before+2,std::memory_order_release);
}
bool PhaseProfiler::Read(uint64_t window,Summary& sum) const noexcept {
    for(const auto& w:workers_){
        if(!w.key.load(relaxed))continue;
        for(std::size_t p=0;p<PhaseCount;++p){
            bool stable=false;uint64_t revision=0,calls=0,samples=0,ns=0,failed=0;
            for(unsigned tries=0;tries<8;++tries){
                const auto a=w.sequence[p].load(std::memory_order_acquire);
                if(a&1u)continue;
                revision=w.generation[p].load(relaxed);
                calls=(a>>1u)-w.first_call[p].load(relaxed);
                ns=w.ns[p].load(relaxed);samples=w.samples[p].load(relaxed);failed=w.failed[p].load(relaxed);
                std::atomic_thread_fence(std::memory_order_acquire);
                if(a==w.sequence[p].load(relaxed)){stable=true;break;}
            }
            if(!stable)return false;
            if(revision!=window || !calls)continue;
            auto& m=sum[p];
            m.calls=Add(m.calls,calls);m.samples=Add(m.samples,samples);m.ns=Add(m.ns,ns);
            const bool sampled=IsSampledPhase(static_cast<Phase>(p));
            if(!samples || failed || (!sampled && samples!=calls)){
                m.missing=Add(m.missing,!sampled?calls-samples:calls);continue;
            }
            // Estimate within each writer/phase, not from a pooled mean across
            // workers with different actual workloads. Never invent an empty stratum.
            m.estimate_ns+=static_cast<long double>(ns)*calls/samples;
        }
    }
    return true;
}
void PhaseProfiler::EndDay(double ms,uint32_t hours) {
    if(!std::isfinite(ms)||ms<=0||!hours||hours>24)return;
    std::lock_guard lock(cold_);
    clock_days_=Add(clock_days_,1);clock_hours_=Add(clock_hours_,hours);clock_wall_ms_+=ms;
    Summary result{};if(!Read(window_.load(std::memory_order_acquire),result))return;
    done_=result;days_=clock_days_;hours_=clock_hours_;wall_ms_=clock_wall_ms_;
}
void PhaseProfiler::Reset() {
    std::lock_guard lock(cold_);
    capture_.fetch_add(4,std::memory_order_acq_rel); // invalidate in-flight tokens; retain both source bits
    window_.fetch_add(1,std::memory_order_acq_rel); // data ownership, independent of source changes
    done_={};days_=hours_=clock_days_=clock_hours_=0;wall_ms_=clock_wall_ms_=0;
}
std::vector<Row> PhaseProfiler::Top(std::size_t n) const {return Rows(n,nullptr);}
std::vector<Row> PhaseProfiler::Rows(std::size_t n,uint64_t* deferred) const {
    Summary sum{};uint64_t days,hours;long double wall;
    {std::lock_guard lock(cold_);sum=done_;days=days_;hours=hours_;wall=wall_ms_;
     if(deferred)*deferred=clock_days_-days_;}
    std::vector<Row> rows;if(!days||!hours||!(wall>0)||!n)return rows;
    rows.reserve(PhaseCount);
    const unsigned period=leaf_period_.load(std::memory_order_acquire);
    for(std::size_t i=0;i<PhaseCount;++i){
        const auto& m=sum[i];if(!m.calls)continue;
        const auto ph=static_cast<Phase>(i);
        const bool sampled=IsSampledPhase(ph),known=m.missing==0;
        const auto ms=known?m.estimate_ns/1000000.0L:0.0L;
        rows.push_back({ph,names[i],static_cast<double>(ms/hours),static_cast<double>(ms/days),
            static_cast<double>(100*ms/wall),m.calls,static_cast<double>(ms),days,m.samples,sampled,known,
            sampled?period:1u,static_cast<double>(m.ns)/1.0e6,m.missing,IsNestedInHourly(ph)});
    }
    std::sort(rows.begin(),rows.end(),[](const Row& a,const Row& b){
        if(a.timing_known!=b.timing_known)return a.timing_known;
        return a.ms_per_day!=b.ms_per_day?a.ms_per_day>b.ms_per_day:a.phase<b.phase;
    });
    if(rows.size()>n)rows.resize(n);
    return rows;
}
std::string PhaseProfiler::Format(std::size_t n) const {
    uint64_t deferred=0;const auto rows=Rows(n,&deferred);
    std::string out="[PROF] scope=since_reset_per_worker_cumulative_snapshot; parallel worker time need not sum to wall time";
    if(!WorkerCapacityComplete())out+=" worker_capacity_partial";
    if(deferred)out+=" snapshot_deferred_days="+std::to_string(deferred);
    if(rows.empty())return out+" waiting_for_completed_measured_day";
    out+=" rows_not_additive nested_split=observed_monthly_hours_only";
    for(const auto& r:rows){
        char b[288]{};
        char kind_buf[48]{};
        if(r.sampled) std::snprintf(kind_buf,sizeof(kind_buf),"sampled_1_of_%u_inclusive",r.sample_period);
        else std::snprintf(kind_buf,sizeof(kind_buf),"%s",r.phase==Phase::HourlyExcludingMonthly?"measured_split":"inclusive");
        if(r.timing_known){
            std::snprintf(b,sizeof(b)," %s=%.3fms/h,%.3fms/d,%.2f%%day,%s,n=%llu,samples=%llu,measured_ms=%.3f",r.name,
                r.ms_per_hour,r.ms_per_day,r.pct_day,kind_buf,static_cast<unsigned long long>(r.calls),
                static_cast<unsigned long long>(r.samples),r.measured_ms);
        }else{
            std::snprintf(b,sizeof(b)," %s=n/a,%s,n=%llu,samples=%llu,missing_calls=%llu,measured_ms=%.3f",r.name,kind_buf,
                static_cast<unsigned long long>(r.calls),static_cast<unsigned long long>(r.samples),
                static_cast<unsigned long long>(r.missing_calls),r.measured_ms);
        }
        out+=b;
    }
    return out;
}
PhaseProfiler& Global() noexcept {static PhaseProfiler instance;return instance;}
ScopedPhase::ScopedPhase(PhaseProfiler& p,uint32_t s,Phase f,PhaseProfiler::ClockReader clock) noexcept
    :profiler_(p),event_(p.BeginObservation(s,f)),read_(clock?clock:Now){
    if(event_.ShouldTime())started_=read_(start_);
}
ScopedPhase::~ScopedPhase(){
    uint64_t end=0;
    const bool ok=started_ && profiler_.Current(event_) && read_(end) && end>=start_;
    profiler_.Complete(event_,ok?end-start_:0,ok);
}
#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
namespace {
thread_local uint64_t test_clock_calls{};
bool TestClock(uint64_t& t) noexcept {t=test_clock_calls++*1000u;return true;}
}
bool RunPhaseObservationTests(){
    auto owned=std::make_unique<PhaseProfiler>();auto& p=*owned;
    const auto a=p.ClaimWorker(10),b=p.ClaimWorker(11);
    if(a==b || b>=PhaseProfiler::MaxWorkers)return false;
    test_clock_calls=0;
    for(unsigned i=0;i<300;++i){ScopedPhase off(p,a,Phase::AndTrigEval,TestClock);}
    if(test_clock_calls || p.CaptureEpoch())return false;
    p.SetCaptureSource(CaptureSource::Recording,true);
    const auto recording=p.CaptureEpoch();p.SetCaptureSource(CaptureSource::Recording,true);
    if(!recording || p.CaptureEpoch()!=recording)return false;
    {ScopedPhase stopped(p,a,Phase::TaskWait,TestClock);p.SetCaptureSource(CaptureSource::Recording,false);}
    if(test_clock_calls!=1)return false; // no trailing clock call after capture stops
    p.SetCaptureSource(CaptureSource::Explicit,true);
    p.SetCaptureSource(CaptureSource::Recording,true);
    p.SetCaptureSource(CaptureSource::Recording,false);
    if(!p.CaptureEpoch() || p.CaptureEpoch()==recording)return false; // explicit source survives
    test_clock_calls=0;
    for(unsigned i=0;i<257;++i){ScopedPhase s(p,a,Phase::AndTrigEval,TestClock);}
    if(test_clock_calls!=6)return false; // ordinals 0,128,256 only
    for(unsigned i=0;i<7;++i){ScopedPhase direct(p,a,Phase::ParForAiUpdate,TestClock);}
    if(test_clock_calls!=20)return false;
    p.EndDay(80.,24);auto rows=p.Top(PhaseProfiler::PhaseCount);
    if(rows.size()!=2 || rows[0].phase!=Phase::AndTrigEval || rows[0].calls!=257 || rows[0].samples!=3 ||
       !rows[0].sampled || !rows[0].timing_known || std::abs(rows[0].total_ms-0.257)>1e-12 ||
       std::abs(rows[0].measured_ms-0.003)>1e-12 || rows[1].samples!=7 || rows[1].sampled)return false;
    auto crosses_reset=p.BeginObservation(b,Phase::Supply);
    p.Reset(); // cadence continues; this stratum has no timing support in the new window yet
    if(p.Current(crosses_reset))return false;
    p.Complete(crosses_reset,1000000000); // must not contaminate the next measurement window
    p.Record(a,Phase::AndTrigEval,8000000000); // direct API must not poison leaf sample strata
    p.RecordIfCurrent(a,Phase::AndTrigEval,8000000000,p.CaptureEpoch());
    {ScopedPhase one(p,a,Phase::AndTrigEval,TestClock);}
    {auto z=p.BeginObservation(b,Phase::GMapUpdate);p.Complete(z,0);p.Complete(z,999999);}
    p.EndDay(100,24);rows=p.Top(PhaseProfiler::PhaseCount);
    if(rows.size()!=2 || rows[0].phase!=Phase::GMapUpdate || rows[0].calls!=1 || !rows[0].timing_known ||
       rows[0].total_ms!=0 || rows[1].calls!=1 || rows[1].samples || rows[1].timing_known ||
       p.Format().find("and_trig_eval=n/a")==std::string::npos)return false;
    p.Reset();
    // Two simultaneous independent writers. A pooled mean would be wrong:
    // A=1 x 9 ms, B=128 x 1 ms; both contribute one actual timing sample.
    std::atomic<bool> go{false};
    auto writer=[&](uint32_t slot,unsigned n,uint64_t duration){
        while(!go.load(std::memory_order_acquire))std::this_thread::yield();
        for(unsigned j=0;j<n;++j){auto e=p.BeginObservation(slot,Phase::VarMapFind);p.Complete(e,duration);}
    };
    std::thread short_worker(writer,a,1u,9000000u),long_worker(writer,b,128u,1000000u);
    go.store(true,std::memory_order_release);short_worker.join();long_worker.join();
    // Nesting must reserve separate sample ordinals on entry, even if return order reverses.
    {auto outer=p.BeginObservation(a,Phase::NorTrigEval);auto inner=p.BeginObservation(a,Phase::NorTrigEval);
     if(!outer.ShouldTime() || inner.ShouldTime())return false;
     p.Complete(inner,800);p.Complete(outer,25);}
    {auto bad=p.BeginObservation(a,Phase::MonthlyTick);p.Complete(bad,0,false);}
    for(std::size_t i=PhaseProfiler::FirstLeaf;i<PhaseProfiler::PhaseCount;++i){
        auto ev=p.BeginObservation(b,static_cast<Phase>(i));
        p.Complete(ev,1000000u); // varmap: ordinal 128 is sampled on its own worker
    }
    for(std::size_t i=static_cast<std::size_t>(Phase::ParForAiUpdate);i<PhaseProfiler::FirstLeaf;++i){
        auto ev=p.BeginObservation(b,static_cast<Phase>(i));p.Complete(ev,5000);
    }
    auto stale=p.BeginObservation(a,Phase::Supply);
    p.SetCaptureSource(CaptureSource::Explicit,false);p.SetCaptureSource(CaptureSource::Recording,true);
    p.Complete(stale,1000000000);p.EndDay(500,24);rows=p.Top(PhaseProfiler::PhaseCount);
    if(rows.size()!=23 || rows.front().phase!=Phase::VarMapFind || rows.front().samples!=3 ||
       rows.front().calls!=130 || rows.front().total_ms!=138 || rows.front().measured_ms!=11 ||
       rows.back().phase!=Phase::MonthlyTick || rows.back().timing_known || rows.back().calls!=2 ||
       rows.back().samples!=1 || rows.back().missing_calls!=1)return false;
    const auto printed=p.Format();
    for(std::size_t i=static_cast<std::size_t>(Phase::ParForAiUpdate);i<PhaseProfiler::PhaseCount;++i)
        if(printed.find(names[i])==std::string::npos)return false;
    if(printed.find("sampled_1_of_128_inclusive")==std::string::npos ||
       printed.find("monthly_tick=n/a,inclusive,n=2,samples=1")==std::string::npos ||
       p.Top(1).size()!=1)return false;
    // Race a completed pre-reset observation against the owner's exact cut.
    // Whether it publishes before, during, or after Reset, only the one fresh
    // duration can appear in the report. One writer per independent slot.
    constexpr unsigned rounds=96;
    std::atomic<unsigned> command{0},ack{0};std::atomic<uint64_t> old_epoch{0};
    std::thread racing([&]{
        for(unsigned n=1;n<=rounds;++n){
            auto seen=command.load(std::memory_order_acquire);
            while(seen!=n){command.wait(seen,std::memory_order_acquire);seen=command.load(std::memory_order_acquire);}
            p.RecordIfCurrent(b,Phase::Supply,8000000000ull,old_epoch.load(std::memory_order_acquire));
            ack.store(n,std::memory_order_release);ack.notify_one();
        }
    });
    bool clean=true;
    for(unsigned n=1;n<=rounds;++n){
        old_epoch.store(p.CaptureEpoch(),std::memory_order_release);
        command.store(n,std::memory_order_release);command.notify_one();
        p.Reset();
        auto seen=ack.load(std::memory_order_acquire);
        while(seen!=n){ack.wait(seen,std::memory_order_acquire);seen=ack.load(std::memory_order_acquire);}
        p.RecordIfCurrent(a,Phase::Supply,1000000,p.CaptureEpoch());p.EndDay(50,24);
        const auto report=p.Top();
        if(report.size()!=1 || report.front().calls!=1 || report.front().total_ms!=1)clean=false;
    }
    racing.join();return clean;
}
#endif
} // namespace turbo::profile
