// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <optional>

namespace turbo::perf_batch {

// Membership only: it is not a priority queue and never chooses a route.
// One owner per instance. First visits preserve the caller's input order.
enum class Visit : std::uint8_t { first, duplicate, out_of_range };
struct VisitBatch { std::size_t first{}, invalid{}; };

class alignas(64) SupplyVisitFilter {
public:
    static constexpr std::size_t capacity = 16384;
    static constexpr std::size_t words = capacity / 64;
    static constexpr std::size_t sparse_limit = 16; // small passes avoid touching the 16 KiB tag array
    void NextPass() noexcept;
    [[nodiscard]] Visit Mark(std::uint32_t node) noexcept;
    [[nodiscard]] bool Contains(std::uint32_t node) const noexcept;
    // Valid IDs are marked even when other IDs in the batch are invalid.
    [[nodiscard]] VisitBatch Add(std::span<const std::uint32_t> nodes) noexcept;
private:
    std::array<std::uint64_t, words> bits_{};
    std::array<std::uint8_t, words> stamps_{};
    std::uint8_t generation_{1};
    // Unengaged for sparse-only users: no 16 KiB initialization/clear there.
    std::optional<std::array<std::uint8_t, capacity>> dense_tags_;
    std::uint8_t dense_epoch_{};
    bool fresh_{true}, dense_{};
};
static_assert(sizeof(SupplyVisitFilter) <= 19 * 1024);

} // namespace turbo::perf_batch
