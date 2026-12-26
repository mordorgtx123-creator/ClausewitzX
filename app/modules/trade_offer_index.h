// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace turbo::perf_batch {

struct TradeOffer { std::uint32_t units; std::uint16_t seller; std::uint8_t resource; };
struct alignas(64) TradeWorker { std::uint64_t hits{}, bypasses{}; }; // single owner
struct TradeAnswer {
    std::uint64_t units{};
    std::uint16_t count{};
    std::uint16_t first_seller{}; // Valid iff count != 0. No reserved seller ID.
    friend constexpr bool operator==(const TradeAnswer&, const TradeAnswer&) = default;
};

// Owned, stable snapshot. Rebuild whenever the source changes.
// Independent readers may share a built snapshot, but not during Build().
class TradeOfferIndex {
public:
    static constexpr std::size_t resources = 32;
    static constexpr std::size_t capacity = 1024;
    // On any invalid resource or excess size the old snapshot is cleared.
    [[nodiscard]] bool Build(std::span<const TradeOffer> offers) noexcept;
    // Excludes the buyer; keeps duplicate offers and accepts units == minimum.
    [[nodiscard]] TradeAnswer Query(std::uint32_t resource, std::uint16_t buyer,
                                    std::uint32_t minimum) const noexcept;
    [[nodiscard]] TradeAnswer QueryForWorker(std::uint32_t resource, std::uint16_t buyer,
        std::uint32_t minimum, TradeWorker& worker) const noexcept;
private:
    // Stable structure of arrays: 6 bytes per offer, exact unsigned SIMD queries.
    std::array<std::uint32_t, capacity> units_{};
    std::array<std::uint16_t, capacity> sellers_{};
    std::array<std::uint16_t, resources + 1> offsets_{};
};
static_assert(sizeof(TradeOfferIndex) <= 9 * 1024);

// Late-game / heavy-overhaul scale index (up to 4096 trade offers, <= 33 KiB).
class LargeTradeOfferIndex {
public:
    static constexpr std::size_t resources = 32;
    static constexpr std::size_t capacity = 4096;
    [[nodiscard]] bool Build(std::span<const TradeOffer> offers) noexcept;
    [[nodiscard]] TradeAnswer Query(std::uint32_t resource, std::uint16_t buyer,
                                    std::uint32_t minimum) const noexcept;
    [[nodiscard]] TradeAnswer QueryForWorker(std::uint32_t resource, std::uint16_t buyer,
        std::uint32_t minimum, TradeWorker& worker) const noexcept;
private:
    // Stable structure of arrays: 6 bytes per offer, exact unsigned SIMD queries.
    std::array<std::uint32_t, capacity> units_{};
    std::array<std::uint16_t, capacity> sellers_{};
    std::array<std::uint16_t, resources + 1> offsets_{};
};
static_assert(sizeof(LargeTradeOfferIndex) <= 34 * 1024);

} // namespace turbo::perf_batch
