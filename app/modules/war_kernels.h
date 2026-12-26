// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>
#include <span>

namespace turbo::war {

// Supports mega-mods up to 32,768 provinces (8 * 64 * 64 = 32,768 bits).
static constexpr uint32_t kMaxProvinces = 32768u;
static constexpr uint32_t kL1Words = 8u;
static constexpr uint32_t kL2Words = 512u;
static constexpr uint32_t kMaxTheaters = 64u;
static constexpr uint32_t kMerkleLeafWords = 64u;

// 1. 3-level hierarchical bitset: iterates strictly active provinces in O(active)
//    via runtime-dispatched BMI1 (TZCNT/BLSR) with SSE2 fallback.
struct alignas(64) HierarchicalBitset3Level {
    uint8_t l0 = 0u;
    uint32_t limit = kMaxProvinces;
    std::array<uint64_t, kL1Words> l1{};
    std::array<uint64_t, kL2Words> l2{};

    void Reset(uint32_t province_count = kMaxProvinces) noexcept;
    void Set(uint32_t prov_id) noexcept;
    void Clear(uint32_t prov_id) noexcept;
    bool Test(uint32_t prov_id) const noexcept;
    size_t ActiveCount() const noexcept;
    size_t ForEachActive(uint32_t* out_ids, size_t cap) const noexcept;
    size_t ForEachActiveSse2(uint32_t* out_ids, size_t cap) const noexcept;
};

// 2. 4-byte packed province AoSoA + BFS spatial renumbering per theater.
//    20,000 provinces * 4 bytes = 80,000 bytes (<= 80 KiB, fits inside L2 cache).
//    Bit layout (32 bits):
//      [0..7]   supply_level  (8 bits, mask 0x000000FF)
//      [8..13]  infra_level   (6 bits, mask 0x00003F00)
//      [14..19] theater_id    (6 bits, mask 0x000FC000)
//      [20..25] attrition     (6 bits, mask 0x03F00000)
//      [26..29] terrain_flags (4 bits, mask 0x3C000000)
//      [30]     coastal       (1 bit,  mask 0x40000000)
//      [31]     dirty         (1 bit,  mask 0x80000000)
struct PackedProvLayout {
    static constexpr uint32_t kMaskSupply    = 0x000000FFu;
    static constexpr uint32_t kMaskInfra     = 0x00003F00u;
    static constexpr uint32_t kMaskTheater   = 0x000FC000u;
    static constexpr uint32_t kMaskAttrition = 0x03F00000u;
    static constexpr uint32_t kMaskTerrain   = 0x3C000000u;
    static constexpr uint32_t kMaskCoastal   = 0x40000000u;
    static constexpr uint32_t kMaskDirty     = 0x80000000u;

    static constexpr uint32_t Pack(uint32_t supply,
                                   uint32_t infra,
                                   uint32_t theater,
                                   uint32_t attrition,
                                   uint32_t terrain,
                                   bool coastal,
                                   bool dirty) noexcept {
        return (supply & 0xFFu) |
               ((infra & 0x3Fu) << 8u) |
               ((theater & 0x3Fu) << 14u) |
               ((attrition & 0x3Fu) << 20u) |
               ((terrain & 0xFu) << 26u) |
               (coastal ? kMaskCoastal : 0u) |
               (dirty ? kMaskDirty : 0u);
    }
};

struct TheaterSpan {
    uint32_t start = 0u;
    uint32_t count = 0u;
};

struct PackedProvinceAoSoA {
    std::vector<uint32_t> cells;       // 4 bytes per province in BFS order
    std::vector<uint32_t> bfs_to_orig; // packed index -> original province ID
    std::vector<uint32_t> orig_to_bfs; // original province ID -> packed index
    std::array<TheaterSpan, kMaxTheaters> spans{};
    uint32_t province_count = 0u;
    uint32_t theater_count = 0u;

    // Builds owned, BFS-renumbered slices grouped by theater. Both adjacency
    // ranges may be empty (no edges); otherwise offsets have n+1 elements,
    // are monotone, cover every neighbor, and all IDs must be valid.
    // Input ranges are caller-owned and disjoint from this output object.
    // Invalid data clears the old snapshot; no silently truncated graph.
    [[nodiscard]] bool BuildBfsOrder(std::span<const uint32_t> raw_cells,
                       std::span<const uint8_t> theater_ids,
                       std::span<const uint32_t> adj_offsets={},
                       std::span<const uint32_t> adj_neighbors={}) noexcept;
    uint64_t TopologyRevision() const noexcept { return topology_revision_; }
    bool TopologyValid() const noexcept { return topology_valid_; }

    size_t HotBytes() const noexcept { return cells.size() * sizeof(uint32_t); }
    uint32_t SumField(uint32_t start, uint32_t count, uint32_t mask) const noexcept;
    uint32_t SumFieldSse2(uint32_t start, uint32_t count, uint32_t mask) const noexcept;
    // Single-pass fused sum of all 4 packed numeric fields (supply + infra + attrition + terrain).
    uint64_t SumPacked4Fields(uint32_t start, uint32_t count) const noexcept;
    uint32_t ExtractField(uint32_t packed_idx, uint32_t mask) const noexcept;
private:
    uint64_t topology_revision_{};
    bool topology_valid_{};
};

// 3. Exact owned-region comparison with Merkle roots as diagnostics.
//    Hash equality alone is never sufficient to admit a clean region.
struct TheaterMerkleHasher {
    std::array<uint64_t, kMaxTheaters> theater_roots{};
    std::array<uint64_t, kMaxTheaters> prev_roots{};
    uint32_t active_theaters = 0u;

    void Reset() noexcept;
    // Computes the Merkle root for a single theater slice of 4-byte packed cells.
    static uint64_t ComputeRoot(const uint32_t* theater_cells, uint32_t count, bool force_sse2 = false) noexcept;
    // A clean result certifies only these owned packed values/topology.
    // Reset when external dependencies change. Removed regions are dirty too.
    // An invalid source reports all bits dirty; check LastRefreshValid().
    uint32_t Refresh(const PackedProvinceAoSoA& aosoa, uint64_t& dirty_theater_mask, bool force_sse2 = false) noexcept;
    bool LastRefreshValid() const noexcept { return pending_valid_; }
    // Commits the bytes captured at Refresh, never data borrowed from a caller.
    void Commit() noexcept;
private:
    std::array<uint32_t,kMaxProvinces> committed_cells_{},pending_cells_{};
    std::array<TheaterSpan,kMaxTheaters> committed_spans_{},pending_spans_{};
    const PackedProvinceAoSoA* committed_owner_{},*pending_owner_{};
    uint64_t committed_revision_{},pending_revision_{},pending_dirty_{};
    uint32_t committed_active_{},pending_active_{};
    bool baseline_valid_{},pending_valid_{},committed_sse2_{},pending_sse2_{};
};

bool RunWarKernelsSelfTest();

} // namespace turbo::war
