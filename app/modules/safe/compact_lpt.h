#pragma once
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <stdexcept>
#include <vector>

namespace turbo::sched {

// Source-only scheduler. Owner prepares between barriers; it must publish the
// job to its workers and join them before EndDispatch, changing topology or
// starting another job. This type does not discover or modify engine tasks.
class CompactLptDispatcher {
public:
    struct Range {
        uint32_t first = 0, end = 0; // half-open
        bool empty() const noexcept { return first == end; }
    };
    static constexpr uint32_t kLineItems = 16; // 16 uint32_t samples = 64 bytes

    explicit CompactLptDispatcher(size_t ewma_cap = 2048) {
        size_t p2 = 64;
        // Bound history independently of dispatch size; the latter can still
        // grow beyond vanilla workloads. Avoid overflow on oversized input.
        ewma_cap = std::clamp<size_t>(ewma_cap, 64, 65536);
        while (p2 < ewma_cap) p2 <<= 1;
        ewma_keys_.assign(p2, 0);
        ewma_vals_.assign(p2, 0);
        ewma_mask_ = p2 - 1;
    }

    size_t MemoryBytes() const noexcept {
        return sizeof(*this) + ewma_keys_.capacity() * sizeof(uintptr_t) +
               ewma_vals_.capacity() * sizeof(uint32_t) +
               items_.capacity() * sizeof(Item) + cycles_.capacity() * sizeof(CycleLine);
    }

    void SetTopology(uint32_t p, uint32_t e) noexcept {
        p_cores_ = std::max(1u, p);
        e_cores_ = e;
    }
    bool IsHeterogeneous() const noexcept { return e_cores_ != 0; }
    bool MatchesTeam(uint32_t performance,uint32_t efficiency) const noexcept {
        return performance==p_cores_ && efficiency==e_cores_;
    }

    // Only the owner calls this on the preparation path. No worker allocates.
    bool ReserveSlots(size_t n) {
        return ReserveSlotsWithin(n,(std::numeric_limits<size_t>::max)());
    }

    // Cold owner only. Test the actual retained capacities before publishing
    // either vector. A refusal (including bad_alloc on the second reserve)
    // preserves both the previous job and its original memory budget.
    bool ReserveSlotsWithin(size_t n,size_t limit) {
        const size_t current=MemoryBytes();
        if(n>UINT32_MAX || current>limit)return false;
        const size_t lines=LineCount(n),ic=items_.capacity(),cc=cycles_.capacity();
        const bool grow_i=n>ic,grow_c=lines>cc;
        if(!grow_i&&!grow_c)return true;
        auto fits=[&](size_t ni,size_t nc) noexcept {
            const size_t ei=ni>ic?ni-ic:0,ec=nc>cc?nc-cc:0,spare=limit-current;
            return ei<=spare/sizeof(Item) && ec<=(spare-ei*sizeof(Item))/sizeof(CycleLine);
        };
        if(!fits(n,lines))return false;
        try {
            std::vector<Item> next_i;
            std::vector<CycleLine> next_c;
            if(grow_i)next_i.reserve(n);
            if(!fits(next_i.capacity(),lines))return false;
            if(grow_c)next_c.reserve(lines);
            if(!fits(next_i.capacity(),next_c.capacity()))return false;
            // Do not touch the live vectors until all allocations/checks succeed.
            if(grow_i)next_i.insert(next_i.end(),items_.begin(),items_.end());
            if(grow_c)next_c.insert(next_c.end(),cycles_.begin(),cycles_.end());
            if(grow_i)items_.swap(next_i);
            if(grow_c)cycles_.swap(next_c);
            return true;
        } catch(const std::bad_alloc&) {return false;}
          catch(const std::length_error&) {return false;}
    }

    size_t PreparedCapacity() const noexcept {
        return std::min(items_.capacity(), cycles_.capacity() * size_t{kLineItems});
    }

    // No resize beyond capacity, even for an unforeseen range. The owner
    // should run its ordinary/reference scheduler if preparation is refused.
    bool TryBeginPrepared(const uintptr_t* keys, size_t n) {
        if (n > UINT32_MAX || (n && !keys) || n > PreparedCapacity()) {
            ResetEmpty();
            return false;
        }
        if (!n) {
            ResetEmpty();
            return true;
        }
        items_.resize(n);
        const size_t lines = LineCount(n);
        const size_t retained = std::min(lines, cycles_.size());
        cycles_.resize(lines); // new lines are value-initialized
        std::fill_n(cycles_.begin(), retained, CycleLine{});
        bool need_sort = false;
        if(!history_populated_) {
            // The first (or never-sampled) epoch has no costs: avoid a hash
            // and a random table access for every item. Preserve input order.
            for(size_t i=0;i<n;++i)items_[i]={keys[i],0,static_cast<uint32_t>(i)};
        } else {
            uint32_t last = UINT32_MAX;
            for (size_t i = 0; i < n; ++i) {
                const uint32_t cost = LookupCost(keys[i]);
                need_sort |= cost > last;
                items_[i] = Item{keys[i], cost, static_cast<uint32_t>(i)};
                last = cost;
            }
        }
        if (need_sort) {
            std::sort(items_.begin(), items_.end(), [](const Item& a, const Item& b) noexcept {
                return a.cost == b.cost ? a.orig_idx < b.orig_idx : a.cost > b.cost;
            });
        }
        n_ = static_cast<uint32_t>(n);
        const uint64_t workers = static_cast<uint64_t>(p_cores_) + e_cores_;
        // At least eight chunks/worker where possible; never split a line of
        // samples. Small dispatches intentionally use fewer than all workers.
        const uint64_t target = n / (workers * 8);
        chunk_ = target >= 64 ? 64 : target >= 32 ? 32 : kLineItems;
        packed_bounds_.store(static_cast<uint64_t>(n_) << 32, std::memory_order_release);
        return true;
    }

    // Compatibility entry point: only this convenience method can grow storage.
    bool BeginDispatch(const uintptr_t* keys, size_t n) {
        if ((n && !keys) || n > UINT32_MAX || (n > PreparedCapacity() && !ReserveSlots(n))) {
            ResetEmpty();
            return false;
        }
        return TryBeginPrepared(keys, n);
    }

    uint32_t ChunkSize() const noexcept { return chunk_; }

    // At most one successful CAS per range, not per item. P workers take the
    // heavy end; E workers the light end. Never mix with PopSlot or StaticChunk
    // in the same dispatch. Exhaustion and invalid jobs have an empty range.
    Range PopChunk(bool is_ecore) noexcept { return Claim(is_ecore, false); }

    // Compatibility/reference path; retains original single-item semantics.
    int64_t PopSlot(bool is_ecore) noexcept {
        const Range r = Claim(is_ecore, true);
        return r.empty() ? int64_t{-1} : static_cast<int64_t>(r.first);
    }

    // Zero atomic operations for homogeneous, known teams. After an external
    // job-start barrier, each of exactly 'workers' workers consumes round
    // 0,1,... until empty. Block-cyclic ranges spread the heavy front across
    // the team. This mode does not support stealing or overlapping epochs.
    Range StaticChunk(uint32_t worker, uint32_t workers, uint32_t round) const noexcept {
        if (!workers || worker >= workers || IsHeterogeneous()) return {};
        const uint64_t i = static_cast<uint64_t>(round) * workers + worker;
        // Short-circuit the out-of-range case before multiplying, even for
        // hostile worker/round values. No integer divide per chunk.
        if (i >= n_ || i * chunk_ >= n_) return {};
        const uint32_t first = static_cast<uint32_t>(i * chunk_);
        return {first, first + std::min(chunk_, n_ - first)};
    }

    uint32_t OriginalIndex(size_t slot) const noexcept {
        return slot < n_ ? items_[slot].orig_idx : 0u;
    }
    void RecordSlotCycles(size_t slot, uint64_t cycles) noexcept {
        if (slot < n_)
            cycles_[slot / kLineItems].v[slot % kLineItems] =
                static_cast<uint32_t>(std::min<uint64_t>(cycles, UINT32_MAX));
    }

    void EndDispatch() noexcept {
        bool populated=history_populated_;
        for (size_t s = 0; s < n_; ++s) {
            const auto key=items_[s].key;
            const auto sample=cycles_[s/kLineItems].v[s%kLineItems];
            if(key && sample){UpdateCost(key,sample);populated=true;}
        }
        history_populated_=populated;
    }

    uint32_t LookupCost(uintptr_t key) const noexcept {
        if (!key) return 0;
        size_t pos = HashKey(key) & ewma_mask_;
        for (size_t probe = 0; probe < 12; ++probe) {
            const uintptr_t k = ewma_keys_[pos];
            if (k == key) return ewma_vals_[pos];
            if (!k) return 0;
            pos = (pos + 1) & ewma_mask_;
        }
        return 0;
    }

private:
    struct Item { uintptr_t key; uint32_t cost, orig_idx; };
    struct alignas(64) CycleLine { uint32_t v[kLineItems]; };
    static_assert(sizeof(CycleLine) == 64 && alignof(CycleLine) == 64);

    static size_t LineCount(size_t n) noexcept {
        return n / kLineItems + (n % kLineItems != 0);
    }
    void ResetEmpty() noexcept {
        n_ = 0;
        chunk_ = kLineItems;
        packed_bounds_.store(0, std::memory_order_release);
    }
    Range Claim(bool is_ecore, bool single) noexcept {
        uint64_t cur = packed_bounds_.load(std::memory_order_acquire);
        const uint32_t width = single ? 1u : chunk_;
        const bool from_tail = is_ecore && IsHeterogeneous();
        for (;;) {
            const uint32_t head = static_cast<uint32_t>(cur);
            const uint32_t tail = static_cast<uint32_t>(cur >> 32);
            if (head >= tail) return {};
            Range out;
            uint32_t next_head = head, next_tail = tail;
            if (from_tail) {
                next_tail = std::max(head, (tail - 1u) & ~(width - 1u));
                out = {next_tail, tail};
            } else {
                next_head = head + std::min(tail - head, width - (head & (width - 1u)));
                out = {head, next_head};
            }
            const uint64_t next = (static_cast<uint64_t>(next_tail) << 32) | next_head;
            if (packed_bounds_.compare_exchange_weak(cur, next,
                                                     std::memory_order_acquire,
                                                     std::memory_order_acquire)) return out;
        }
    }
    static size_t HashKey(uintptr_t k) noexcept {
        uint64_t x = static_cast<uint64_t>(k);
        x ^= x >> 33;
        x *= 0xFF51AFD7ED558CCDULL;
        x ^= x >> 33;
        return static_cast<size_t>(x);
    }
    void UpdateCost(uintptr_t key, uint32_t sample) noexcept {
        size_t pos = HashKey(key) & ewma_mask_;
        const size_t first = pos;
        for (size_t probe = 0; probe < 12; ++probe) {
            const uintptr_t k = ewma_keys_[pos];
            if (k == key) {
                ewma_vals_[pos] = static_cast<uint32_t>(
                    (static_cast<uint64_t>(ewma_vals_[pos]) * 7u + sample) >> 3);
                return;
            }
            if (!k) {
                ewma_keys_[pos] = key;
                ewma_vals_[pos] = sample;
                return;
            }
            pos = (pos + 1) & ewma_mask_;
        }
        ewma_keys_[first] = key;
        ewma_vals_[first] = sample;
    }

    std::vector<uintptr_t> ewma_keys_;
    std::vector<uint32_t> ewma_vals_;
    size_t ewma_mask_ = 0;
    bool history_populated_=false; // owner only, between dispatches
    std::vector<Item> items_;
    std::vector<CycleLine> cycles_;
    uint32_t n_ = 0, chunk_ = kLineItems, p_cores_ = 4, e_cores_ = 0;
    alignas(64) std::atomic<uint64_t> packed_bounds_{0};
};
} // namespace turbo::sched
