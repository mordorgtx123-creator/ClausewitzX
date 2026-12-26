// SPDX-License-Identifier: MIT
#pragma once
#include "cpu_policy.h"
#include "../modules/safe/adaptive_wait.h"
#include "../modules/safe/compact_lpt.h"
#include <atomic>
#include <mutex>
#include <optional>
#include <string>
namespace turbo::sched {
using LptRangeVisitor=void(*)(void*,const CompactLptDispatcher&,std::uint32_t,std::uint32_t) noexcept;
bool ReserveProfileLpt(CompactLptDispatcher&,std::size_t,const hw::CpuPolicy&) noexcept;
bool BeginProfileLpt(CompactLptDispatcher&,const std::uintptr_t*,std::size_t,const hw::CpuPolicy&) noexcept;
// Publish the same immutable policy to all worker IDs [0,worker_cap); join before a new epoch.
std::uint32_t VisitProfileLpt(CompactLptDispatcher&,std::uint32_t,const hw::CpuPolicy&,void*,LptRangeVisitor) noexcept;
WaitDecision WaitOnOwnedEpoch(const std::atomic<std::uint32_t>&,std::uint32_t,WaitHistory&,const hw::CpuPolicy&) noexcept;
void PublishOwnedEpoch(std::atomic<std::uint32_t>&,std::uint32_t) noexcept;

// Keep explicitly submitted samples separate from existing aggregate-only
// counters. An absent request is never represented by invented zero arguments.
enum class ManagerCoverage : std::uint8_t { Unobserved, ExistingCounters, ExplicitInputs };
struct ManagerRequest {
    std::int32_t num_normal=0,num_low=0,applied_normal=0;
};
struct ManagerRequestStats {
    std::uint64_t manager_calls=0,clamped=0;
    ManagerCoverage coverage=ManagerCoverage::Unobserved;
    bool complete=false; // within the labelled source/window, not lifetime host coverage
    std::optional<ManagerRequest> last{};
};
// For explicitly owned, infrequent manager requests; never used by a host callback.
// Serializes only these cold submissions so both signed arguments come from one call.
class OwnedManagerTelemetry {
public:
    std::int32_t Observe(const hw::StartupCpuIdentity&,std::int32_t normal,std::int32_t low);
    ManagerRequestStats Snapshot() const;
private:
    mutable std::mutex mutex_;
    ManagerRequestStats stats_;
};
std::string FormatManagerRequestStats(const ManagerRequestStats&);
} // namespace turbo::sched
namespace turbo::modules {
// Read-only view of the two counters already available in enabled observation windows.
// It cannot start a collector, install a callback or supply unknown raw arguments.
sched::ManagerRequestStats ReadObservedManagerRequests() noexcept;
}
