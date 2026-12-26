// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

namespace turbo::perf_batch {
struct CsrPoint { std::int32_t x{}, y{}; };
struct CsrLink { std::uint32_t from{}, to{}, weight{}, move_mask{}; };
struct CsrDistance { std::uint64_t cost; bool cache_hit; };
struct CsrRoute { std::uint64_t cost; std::size_t required_nodes; bool written, cache_hit; };
class CsrPathCache {
public:
    CsrPathCache()=default;
    CsrPathCache(const CsrPathCache&)=delete; // copying heap vectors loses reserved search capacity
    CsrPathCache& operator=(const CsrPathCache&)=delete;
    CsrPathCache(CsrPathCache&&) noexcept=default;
    CsrPathCache& operator=(CsrPathCache&&) noexcept=default;
    static constexpr auto unreachable = std::numeric_limits<std::uint64_t>::max();
    // Copies a directed snapshot; invalid parameters clear the previous graph.
    // Allocate and rebuild off the hot path. One search owner per instance.
    bool Build(std::span<const CsrPoint>, std::span<const CsrLink>) noexcept;
    // Configure a new snapshot when weights, topology or permissions change.
    // Token changes invalidate all route slots in O(1); zero disables caching.
    CsrDistance Distance(std::uint32_t src, std::uint32_t dst, std::uint32_t move_class,
                         std::uint64_t region_epoch);
    // Returns a shortest province sequence in caller storage (endpoints included).
    // For a short buffer returns required_nodes and leaves the buffer unchanged.
    // Four bounded full-path slots; Distance separately keeps 256 cost-only slots.
    // Equal-cost ties need not follow any particular external game's convention.
    CsrRoute Route(std::uint32_t src,std::uint32_t dst,std::uint32_t move_class,
                   std::uint64_t region_epoch,std::span<std::uint32_t> output);
    std::uint64_t ReferenceDistance(std::uint32_t src, std::uint32_t dst, std::uint32_t move_class);
    bool UsesGeometry() const noexcept { return !points_.empty() && geometry_; }
private:
    struct Arc { std::uint32_t to, weight, mask; };
    struct Item { std::uint64_t key, distance; std::uint32_t node; };
    struct BucketNode { std::uint64_t key, distance; std::uint32_t node, next; };
    static_assert(sizeof(BucketNode)==24);
    static constexpr std::uint32_t kNoBucket=UINT32_MAX;
    static constexpr std::size_t kBucketSize=256;
    enum class QueueKind : std::uint8_t { heap, dial, radix };
    struct Side { std::vector<std::uint32_t> off; std::vector<Arc> arcs;
        std::vector<std::uint64_t> d; std::vector<Item> heap; std::vector<std::uint32_t> parent;
        std::vector<BucketNode> bucket_nodes; // reserved once, one insert per successful relaxation
        std::array<std::uint32_t,kBucketSize> bucket_heads{};
        std::uint64_t bucket_min{},radix_nonempty{};
        std::uint32_t bucket_count{};
        void ResetBuckets(std::uint64_t first_key) noexcept;
        template<QueueKind Q> void BucketPush(Item);
        template<QueueKind Q> Item BucketFront() noexcept;
        template<QueueKind Q> Item BucketPop() noexcept;
        // At most 65,536 vertices. One bit covers 64 distance entries. Large,
        // local queries clear only blocks written by the preceding search.
        std::array<std::uint64_t,16> changed{}; bool full_reset{true};
        void Mark(std::uint32_t v) noexcept { changed[v>>12U] |= std::uint64_t{1}<<((v>>6U)&63U); }
        void ResetPartial() noexcept;
    };
    struct Slot { std::uint64_t generation{}, cost{}; std::uint32_t src{},dst{},mode{}; };
    std::vector<CsrPoint> points_;
    std::array<Side,2> side_;
    std::array<Slot,256> cache_{};
    struct RouteSlot { Slot key{}; std::uint32_t count{}; };
    std::array<RouteSlot,4> routes_{};
    std::vector<std::uint32_t> route_nodes_, positions_;
    std::uint32_t meeting_{};
    std::uint64_t epoch_{}, generation_{1};
    bool geometry_{}, exhausted_{};
    QueueKind queue_kind_{QueueKind::heap};
    std::uint32_t heuristic_scale_{1}; // proven minimum edge-cost/Manhattan ratio
    bool SetEpoch(std::uint64_t) noexcept;
    std::uint32_t Reconstruct(std::uint32_t,std::uint32_t,std::span<std::uint32_t>) noexcept;
    template<bool WithParents> std::uint64_t Search(std::uint32_t, std::uint32_t, std::uint32_t);
    template<bool WithParents, bool PartialReset, QueueKind Q> std::uint64_t SearchImpl(std::uint32_t, std::uint32_t, std::uint32_t);
    static std::uint64_t Manhattan(CsrPoint, CsrPoint) noexcept;
    static bool Later(const Item&,const Item&) noexcept;
    static void Push(Side&, Item);
    static Item Pop(Side&);
    static void Push4(Side&, Item);
    static Item Pop4(Side&);
};
} // namespace turbo::perf_batch
