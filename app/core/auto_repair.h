// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace turbo::json { struct Value; }
namespace turbo::health {
enum class RepairState { Unchanged, Created, Repaired, Error };
struct RepairResult {
    RepairState state{RepairState::Error};
    std::filesystem::path backup;
    std::string reason;
    bool ok() const noexcept { return state!=RepairState::Error; }
};
// Never discovers a path. Missing or unreadable files are not treated as corruption.
RepairResult RepairConfig(const std::filesystem::path& path,bool create_missing=false);
// Returns exactly the validated snapshot including the original BOM. On error
// the caller's output is untouched; no second, potentially different read is needed.
RepairResult RepairConfigSnapshot(const std::filesystem::path& path,std::string& verified_bytes,bool create_missing=false);
// Same validated version already decoded for RuntimeConfig startup; neither
// caller output changes on a reported error.
RepairResult RepairConfigSnapshot(const std::filesystem::path&,std::string& verified_bytes,turbo::json::Value& verified_object,bool create_missing=false);
struct Metrics { double active_day_avg_ms{},p95_ms{},hour_p95_ms{}; };
struct FrameEvidence { bool matched_render_window{}; double skip_pct{}; uint64_t dropped_3d_frames{}; };
// Exact linear sample quantile, not a percentile of day-level percentiles.
template<std::size_t N> double WindowP95(std::array<double,N> sample) noexcept {
    static_assert(N>0);
    for(double x:sample)if(!std::isfinite(x))return std::numeric_limits<double>::quiet_NaN();
    std::sort(sample.begin(),sample.end());
    constexpr std::size_t pieces=((N-1)%100)*95;
    constexpr std::size_t lo=((N-1)/100)*95+pieces/100;
    constexpr std::size_t rem=pieces%100;
    if constexpr(rem==0)return sample[lo];
    else return std::lerp(sample[lo],sample[lo+1],static_cast<double>(rem)/100.0);
}
enum class GuardStatus { Normal, Regressed, Quarantined };
struct GuardEntry { GuardStatus status{GuardStatus::Normal}; std::string reason; };
class RegressionGuard {
public:
    bool SetHardware(std::string signature);
    bool Stale() const;
    std::optional<Metrics> Baseline() const;
    std::string BaselineScope() const;
    bool SetBaseline(std::string_view preset,bool warmed,uint32_t days,Metrics,std::string_view scope={});
    // window_id identifies an independent, non-overlapping warmed window of one case.
    // True only when this observation newly changes the module to Regressed.
    bool Observe(std::string_view module,uint64_t window_id,uint32_t days,bool warmed,Metrics,FrameEvidence={},std::string_view scope={});
    // Caller has already completed and deduplicated a new window. Sequence is
    // persisted per module and never depends on civil time or clock adjustments.
    bool ObserveNext(std::string_view module,uint32_t days,bool warmed,Metrics,FrameEvidence={},std::string_view scope={});
    GuardEntry Get(std::string_view module) const;
    void Quarantine(std::string_view module,std::string reason);
    void ResetAll(); // preserves the valid reference; clears all quarantine/rollback decisions
    bool ResetAndSave(const std::filesystem::path&); // on I/O failure or conflicting new observations nothing is unquarantined
    bool Save(const std::filesystem::path&) const;
    bool Load(const std::filesystem::path&,std::string current_hardware);
private:
    std::string StateBytes(bool without_decisions,uint64_t& revision) const;
    bool ObserveImpl(std::string_view,std::optional<uint64_t>,uint32_t,bool,Metrics,FrameEvidence,std::string_view);
    struct Track { GuardEntry entry; uint64_t last_window{}; unsigned slow_avg{},slow_p95{}; };
    mutable std::mutex mutex_,files_;
    // Owned by files_. One guard may export to a new name but it cannot
    // overwrite an existing destination it never successfully loaded or saved.
    mutable std::filesystem::path persisted_path_;
    mutable std::string persisted_bytes_;
    uint64_t revision_{};
    std::string hardware_,baseline_scope_,previous_hardware_;
    bool stale_{};
    std::optional<Metrics> baseline_;
    std::map<std::string,Track,std::less<>> tracks_;
};
RegressionGuard& GlobalGuard() noexcept;
namespace detail {
bool ParseObject(const std::string&,turbo::json::Value&);
// Patches only the explicit delta. All other source bytes, including large numeric lexemes, survive.
bool MergeObjectFields(std::string_view original,const turbo::json::Value& known_updates,std::string& output);
bool ReadRegular(const std::filesystem::path&,std::string&); // bounded; no implicit root
bool WriteNew(const std::filesystem::path&,std::string_view); // fails rather than overwrite any existing file
bool WriteAtomic(const std::filesystem::path&,std::string_view);
// Stage and flush first; compare and publish under the process gate plus the
// shared Windows session writer lease. Arbitrary external editors do not join it.
bool WriteIfUnchanged(const std::filesystem::path&,std::string_view expected,std::string_view desired);
std::string UtcNow();
}
} // namespace turbo::health
