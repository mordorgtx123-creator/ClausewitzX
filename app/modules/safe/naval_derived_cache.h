// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace turbo::modules::naval {
using Digest = std::array<std::uint8_t, 32>;
// Supply independent complete content IDs from the normal producer. The middle ID
// covers ordered, length-framed mods and DLC (identities AND effective contents).
// File names, sizes, timestamps or a digest taken from this cache are not proof.
struct Inputs {
    Digest build_content{}, ordered_layers_content{}, map_content{};
    bool operator==(const Inputs&) const noexcept = default;
};
struct Expected { Inputs inputs{}; Digest derived_payload{}; };
enum class Status { hit, stored, unchanged, miss, no_proof, cheap_native, too_large, invalid, io_error };
inline constexpr std::size_t kSlots = 4;
inline constexpr std::size_t kMaxPayload = 8u * 1024u * 1024u;
inline constexpr double kMinBuildMs = 1500.0;

// Only trusted, module-private cache bases. Keys never become filesystem paths.
// Output is caller-owned derived data, never native game state/checksum files.
Status Load(const std::wstring& private_base, const Expected* proof, std::vector<std::uint8_t>& out) noexcept;
Status Store(const std::wstring& private_base, const Expected* proof, double native_ms,
             std::span<const std::uint8_t> derived) noexcept;
bool SelfTest(const std::wstring& exclusive_fixture_dir) noexcept;
} // namespace turbo::modules::naval
