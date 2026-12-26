// SPDX-License-Identifier: MIT
#include "monthly_delta_batch.h"
#include <algorithm>
#include <limits>

namespace turbo::perf_batch {
namespace {
// Preserve signed saturation after every event. On GCC/Clang the checked
// add returns the actual i32 sum without signed overflow UB; the unusual
// overflow path chooses the bound using the addend's sign. Other C++20
// compilers keep the portable widened clamp.
inline std::int32_t WidenedSaturatingAdd(std::int32_t current,std::int32_t delta) noexcept {
    const auto sum=static_cast<std::int64_t>(current)+delta;
    return static_cast<std::int32_t>(std::clamp(sum,
        std::int64_t{std::numeric_limits<std::int32_t>::min()},
        std::int64_t{std::numeric_limits<std::int32_t>::max()}));
}
inline std::int32_t SaturatingAdd(std::int32_t current,std::int32_t delta) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    std::int32_t sum;
    if(!__builtin_add_overflow(current,delta,&sum)) [[likely]] return sum;
    return delta<0?std::numeric_limits<std::int32_t>::min():std::numeric_limits<std::int32_t>::max();
#else
    return WidenedSaturatingAdd(current,delta);
#endif
}
} // namespace

bool ApplyMonthlyDeltas(std::span<std::int32_t> balances,
                       std::span<const MonthlyDelta> changes) noexcept {
    // No event can exceed the full uint16 identifier domain. Otherwise the
    // validation pass is mandatory: an invalid last record changes nothing.
    if(balances.size()<=std::numeric_limits<std::uint16_t>::max()) {
        for(const auto& change:changes)
            if(change.country>=balances.size())return false;
    }
#if defined(__GNUC__) || defined(__clang__)
    // Calibrate after successful validation using real updates, exactly once.
    // When true saturation is common, the widened clamp avoids unpredictable
    // overflow branches. A brief observation only selects an equivalent
    // implementation; it cannot change a result even if the tail differs.
    if(changes.size()>=64) {
        constexpr std::size_t observe=16;
        unsigned overflows=0;
        for(const auto& change:changes.first(observe)) {
            auto& balance=balances[change.country]; std::int32_t sum;
            const bool saturated=__builtin_add_overflow(balance,change.amount,&sum);
            overflows+=saturated;
            balance=saturated?(change.amount<0?std::numeric_limits<std::int32_t>::min():
                std::numeric_limits<std::int32_t>::max()):sum;
        }
        changes=changes.subspan(observe);
        if(overflows>=2) {
            for(const auto& change:changes) {
                auto& balance=balances[change.country];
                balance=WidenedSaturatingAdd(balance,change.amount);
            }
            return true;
        }
    }
#endif
    for(const auto& change:changes) {
        auto& balance=balances[change.country];
        balance=SaturatingAdd(balance,change.amount);
    }
    return true;
}

bool ApplyMonthlyDeltasForWorker(std::span<std::int32_t> balances,
    std::span<const MonthlyDelta> changes, MonthlyWorker& worker) noexcept {
    if (changes.size() <= 1 || balances.empty()) {
        ++worker.bypasses;
        if (changes.empty()) return true;
        if (changes[0].country >= balances.size()) return false;
        auto& balance = balances[changes[0].country];
        balance=SaturatingAdd(balance,changes[0].amount);
        return true;
    }
    ++worker.hits;
    return ApplyMonthlyDeltas(balances, changes);
}
} // namespace turbo::perf_batch
