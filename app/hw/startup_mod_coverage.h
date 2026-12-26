// SPDX-License-Identifier: MIT
#pragma once
#include "hw_scanner.h"

namespace turbo::hw {

inline constexpr unsigned kModSurveyMaxDepth = 4;
constexpr bool CanSurveyModTree(unsigned depth, std::uint64_t elapsed_ms, std::uint64_t budget_ms) noexcept {
    return depth <= kModSurveyMaxDepth && elapsed_ms <= budget_ms;
}

// The counted bytes remain a lower bound when any eligible subtree was skipped.
// A lower bound can prove Heavy; it cannot establish Light or Vanilla.
constexpr ModWeightClass WeightFromModSurvey(std::uint32_t count, std::uint64_t bytes, bool complete) noexcept {
    constexpr std::uint64_t mib = 1024u * 1024u;
    if (count >= 10 || bytes >= 40u * mib) return ModWeightClass::HeavyOverhaul;
    if (!complete) return ModWeightClass::Unknown;
    return (count || bytes >= 5u * mib) ? ModWeightClass::LightMods : ModWeightClass::Vanilla;
}

constexpr std::uint64_t AddModScriptBytes(std::uint64_t total, std::uint64_t delta) noexcept {
    const auto top = (std::numeric_limits<std::uint64_t>::max)();
    return delta > top - total ? top : total + delta;
}

} // namespace turbo::hw
