// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <span>

namespace turbo::perf_batch {

struct MonthlyDelta { std::int32_t amount; std::uint16_t country; };

// Contract: each event adds to a single independent i32 ledger, saturating
// after EVERY event. No reordering, cross-country reads, callbacks or RNG.
// A bad country fails before any balance is changed. Caller supplies disjoint
// input/output storage and owns the output exclusively during the operation.
[[nodiscard]] bool ApplyMonthlyDeltas(std::span<std::int32_t> balances,
                                     std::span<const MonthlyDelta> changes) noexcept;

struct alignas(64) MonthlyWorker { std::uint64_t hits{}, bypasses{}; }; // single owner
[[nodiscard]] bool ApplyMonthlyDeltasForWorker(std::span<std::int32_t> balances,
    std::span<const MonthlyDelta> changes, MonthlyWorker& worker) noexcept;
} // namespace turbo::perf_batch
