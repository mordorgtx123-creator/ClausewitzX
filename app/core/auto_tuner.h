// SPDX-License-Identifier: MIT
#pragma once
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>

namespace turbo::tune {
constexpr bool EnoughPairedCpuSamples(unsigned n) noexcept{return n>=9;}

struct Status {
    std::string state{"idle"},current_case,best_preset,summary,updated_utc;
    unsigned stage{},total_stages{},day{},target_days{},eta_seconds{},recommended_batch{};
};
bool ReadStatus(const std::filesystem::path&,Status&);
bool WriteStatus(const std::filesystem::path&,const Status&);
class AutoTuner {
public:
    AutoTuner()=default;
    ~AutoTuner();
    AutoTuner(const AutoTuner&)=delete;
    AutoTuner& operator=(const AutoTuner&)=delete;
    // Start never runs a benchmark or performs file I/O on the calling thread.
    // The optional path is the only persistence destination. Empty = memory only.
    bool Start(const std::filesystem::path& explicit_status_path={},unsigned seconds=6);
    // A comparable span needs the same EVEN epoch at both boundaries. This
    // also detects an entire local CPU test that started and ended in between.
    std::uint64_t RunEpoch() const noexcept { return epoch_.load(std::memory_order_acquire); }
    bool Busy() const noexcept { return (RunEpoch()&1u)!=0; }
    Status Snapshot() const;
    void Cancel() noexcept;
    void Stop() noexcept; // join at shutdown, not from a render callback
private:
    void Run(std::filesystem::path,unsigned) noexcept;
    struct StatusFile;
    bool Publish(Status,StatusFile*);
    mutable std::mutex life_,data_;
    std::thread thread_;
    std::atomic<std::uint64_t> epoch_{0};
    std::atomic<bool> cancel_{false};
    Status status_;
};
AutoTuner& Global() noexcept;

// Mod-Aware Auto-Tuner: classifies the active campaign from live counters
// (Vanilla / War-Heavy / GUI-Mod) and computes adaptive runtime thresholds
// WITHOUT mutating RuntimeConfig or overwriting the user's preset.
enum class CampaignProfile : uint8_t {
    Vanilla = 0,
    WarHeavy = 1,
    GuiMod = 2
};
const char* CampaignProfileName(CampaignProfile p) noexcept;

struct ModTunerInput {
    uint64_t scripted_gui_calls_delta{};
    uint64_t pathfind_calls_delta{};
    uint64_t supply_calls_delta{};
    uint64_t dir_snap_indexed_entries{};
    uint32_t base_scripted_gui_stale_ms{250};
};

struct ModTunerState {
    CampaignProfile profile{CampaignProfile::Vanilla};
    uint32_t effective_scripted_gui_stale_ms{250};
    bool prioritize_war_live{false};
    uint32_t evaluations{0};
};

ModTunerState EvaluateCampaignProfile(const ModTunerInput& in) noexcept;

class ModAwareAutoTuner {
public:
    ModTunerState ObserveDay(const ModTunerInput& in) noexcept;
    ModTunerState Snapshot() const noexcept;
    void Reset() noexcept;
private:
    std::atomic<uint64_t> packed_{0}; // [0..1]=profile, [2]=war_prio, [8..23]=stale_ms, [24..55]=evals
};

ModAwareAutoTuner& GlobalModTuner() noexcept;
} // namespace turbo::tune
