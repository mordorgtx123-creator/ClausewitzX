// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace turbo::profile {
enum class Phase : uint8_t { HourlyTick, Simulation, Scripts, Supply, AI, Render, Save, Other,
    MonthlyInHour, HourlyExcludingMonthly, ParForAiUpdate, ParForCtryHourly, CountryAiUpdate,
    WeatherHourlyMath, MonthlyTick, TaskWait, ScriptedWinMgrUpd, GMapUpdate, EntityAnimUpdate,
    SupplyUpdate, CountryMonthlyUpd, PeaceConfAi, DailyTick,
    AndTrigEval, NorTrigEval, OrTrigEval, ScriptValEval, ModifierGetValue, LocFindByHash, VarMapFind,
    ProvincePathfind, TradeOfferEval, AiStrategyUpdate, Count };
enum class CaptureSource : uint8_t {Recording=1, Explicit=2};
struct Row {
    Phase phase{}; const char* name{}; double ms_per_hour{},ms_per_day{},pct_day{}; uint64_t calls{};
    double total_ms{}; uint64_t completed_days{},samples{}; bool sampled{},timing_known{};
    unsigned sample_period{1}; double measured_ms{}; uint64_t missing_calls{};
    bool nested_in_hourly{false};
};
class PhaseProfiler {
public:
    static constexpr uint32_t MaxWorkers=128;
    static constexpr std::size_t PhaseCount=static_cast<std::size_t>(Phase::Count);
    static constexpr std::size_t FirstLeaf=static_cast<std::size_t>(Phase::AndTrigEval);
    static constexpr unsigned LeafPeriod=128;
    using ClockReader=bool(*)(uint64_t&) noexcept; // monotonic nanoseconds, false on clock failure
    void SetCaptureSource(CaptureSource,bool) noexcept;
    // Cold configuration: supports 128 or 256 (power of two); invalid values keep current period.
    bool SetLeafSamplePeriod(unsigned period) noexcept;
    unsigned LeafSamplePeriod() const noexcept { return leaf_period_.load(std::memory_order_relaxed); }
    static constexpr bool IsLeafPhase(Phase p) noexcept {
        return static_cast<std::size_t>(p)>=FirstLeaf && static_cast<std::size_t>(p)<PhaseCount;
    }
    static constexpr bool IsSampledPhase(Phase p) noexcept {
        return p==Phase::WeatherHourlyMath || p==Phase::TaskWait || IsLeafPhase(p);
    }
    static constexpr bool IsNestedInHourly(Phase p) noexcept {
        return p!=Phase::HourlyTick && p!=Phase::Render && p!=Phase::GMapUpdate &&
               p!=Phase::EntityAnimUpdate && p!=Phase::DailyTick && p!=Phase::PeaceConfAi;
    }
    uint64_t CaptureEpoch() const noexcept {
        auto s=capture_.load(std::memory_order_acquire);return (s&3u)?s:0;
    }
    uint32_t ClaimWorker(uint64_t stable_nonzero_key) noexcept;
    // Allocation-free thread-slot lookup (avoids MinGW __emutls on hot paths).
    uint32_t ClaimCurrentThread() noexcept;
    class Observation {
        friend class PhaseProfiler;
        uint64_t epoch_{},window_{}; uint32_t slot_{}; Phase phase_{}; bool time_{};
        Observation(uint64_t e,uint64_t w,uint32_t s,Phase p,bool t) noexcept:epoch_(e),window_(w),slot_(s),phase_(p),time_(t){}
    public:
        Observation()=default;
        Observation(const Observation&)=delete; Observation& operator=(const Observation&)=delete;
        Observation(Observation&& o) noexcept : epoch_(o.epoch_),window_(o.window_),slot_(o.slot_),phase_(o.phase_),time_(o.time_) { o.epoch_=0; }
        Observation& operator=(Observation&& o) noexcept {
            if(this!=&o){epoch_=o.epoch_;window_=o.window_;slot_=o.slot_;phase_=o.phase_;time_=o.time_;o.epoch_=0;}
            return *this;
        }
        bool ShouldTime() const noexcept {return epoch_ && time_;}
    };
    // Each slot has exactly one writer. Admission is per worker AND per phase;
    // nesting reserves different ordinals. Complete exactly once on that worker.
    Observation BeginObservation(uint32_t slot,Phase) noexcept;
    bool Current(const Observation& e) const noexcept {return e.epoch_ && e.epoch_==CaptureEpoch() &&
        e.window_==window_.load(std::memory_order_acquire);}
    void Complete(Observation&,uint64_t elapsed_ns,bool clock_valid=true) noexcept;
    // Already measured observations, including legitimate zero-duration calls.
    // Direct phases only. Leaf observations must use BeginObservation/Complete to preserve sampling cadence.
    // No clock read or source gate; the submitting owner supplies both.
    void Record(uint32_t slot,Phase phase,uint64_t elapsed_ns) noexcept;
    void RecordIfCurrent(uint32_t slot,Phase phase,uint64_t elapsed_ns,uint64_t capture_epoch) noexcept;
    void EndDay(double wall_ms,uint32_t hours=24);
    bool WorkerCapacityComplete() const noexcept {return !lost_worker_.load(std::memory_order_relaxed);}
    std::vector<Row> Top(std::size_t max_rows=8) const;
    std::string Format(std::size_t max_rows=PhaseCount) const;
    void Reset(); // next EndDay must cover only post-reset work
private:
    struct Window {uint64_t ns{},calls{},samples{},missing{};long double estimate_ns{};};
    using Summary=std::array<Window,PhaseCount>;
    struct alignas(64) Worker {
        std::atomic<uint64_t> key{0};
        std::array<std::atomic<uint64_t>,PhaseCount> ns{},sequence{},samples{},failed{},generation{},first_call{};
        std::array<unsigned,PhaseCount> ordinal{};
    };
    void Commit(uint32_t,std::size_t,uint64_t,bool,uint64_t window,uint64_t required_epoch=0,bool failed_sample=false) noexcept;
    bool Read(uint64_t window,Summary&) const noexcept;
    std::vector<Row> Rows(std::size_t,uint64_t* deferred_days) const;
    std::atomic<bool> lost_worker_{false}; std::atomic<uint64_t> capture_{0},window_{1};
    std::atomic<unsigned> leaf_period_{LeafPeriod};
    std::array<Worker,MaxWorkers> workers_{};
    mutable std::mutex cold_;
    Summary done_{};
    uint64_t days_{},hours_{},clock_days_{},clock_hours_{};
    long double wall_ms_{},clock_wall_ms_{};
};
static_assert(std::atomic<uint64_t>::is_always_lock_free);
static_assert((PhaseProfiler::LeafPeriod&(PhaseProfiler::LeafPeriod-1))==0);
PhaseProfiler& Global() noexcept;
class ScopedPhase {
public:
    ScopedPhase(PhaseProfiler&,uint32_t slot,Phase,PhaseProfiler::ClockReader clock=nullptr) noexcept;
    ~ScopedPhase();
    ScopedPhase(const ScopedPhase&)=delete; ScopedPhase& operator=(const ScopedPhase&)=delete;
private:
    PhaseProfiler& profiler_; PhaseProfiler::Observation event_; PhaseProfiler::ClockReader read_;
    uint64_t start_{};bool started_{};
};
bool RunPhaseObservationTests();
} // namespace turbo::profile
