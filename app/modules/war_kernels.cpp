// SPDX-License-Identifier: MIT
#include "war_kernels.h"
#include "../core/hw_bit_kernels.h"
#include "../core/hw_crypto_kernels.h"
#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>
#include <new>
#include <atomic>

namespace turbo::war {
namespace {
// Cold unique topology identity; even reusing the same object address after
// destruction cannot accidentally inherit a previous snapshot's generation.
uint64_t NextTopologyRevision() noexcept {
    static std::atomic<uint64_t> next{1};
    auto old=next.load(std::memory_order_relaxed);
    while(old!=UINT64_MAX) {
        if(next.compare_exchange_weak(old,old+1,std::memory_order_relaxed))return old;
    }
    return UINT64_MAX; // saturation permanently disables topology reuse
}
} // namespace

void HierarchicalBitset3Level::Reset(uint32_t province_count) noexcept {
    l0 = 0u;
    limit = std::min(province_count, kMaxProvinces);
    l1.fill(0u);
    l2.fill(0u);
}

void HierarchicalBitset3Level::Set(uint32_t prov_id) noexcept {
    if (prov_id >= limit) return;
    const uint32_t l2_idx = prov_id >> 6u;
    const uint32_t l1_idx = l2_idx >> 6u;
    l2[l2_idx] |= (1ULL << (prov_id & 63u));
    l1[l1_idx] |= (1ULL << (l2_idx & 63u));
    l0 |= static_cast<uint8_t>(1u << l1_idx);
}

void HierarchicalBitset3Level::Clear(uint32_t prov_id) noexcept {
    if (prov_id >= limit) return;
    const uint32_t l2_idx = prov_id >> 6u;
    const uint32_t l1_idx = l2_idx >> 6u;
    l2[l2_idx] &= ~(1ULL << (prov_id & 63u));
    if (l2[l2_idx] == 0u) {
        l1[l1_idx] &= ~(1ULL << (l2_idx & 63u));
        if (l1[l1_idx] == 0u) {
            l0 &= static_cast<uint8_t>(~(1u << l1_idx));
        }
    }
}

bool HierarchicalBitset3Level::Test(uint32_t prov_id) const noexcept {
    if (prov_id >= limit) return false;
    return (l2[prov_id >> 6u] & (1ULL << (prov_id & 63u))) != 0u;
}

size_t HierarchicalBitset3Level::ActiveCount() const noexcept {
    size_t total = 0;
    uint64_t m0 = l0;
    while (m0 != 0u) {
        const uint32_t b0 = bits::Ctz64_Dispatch(m0);
        m0 = bits::ClearLowestBit64_Dispatch(m0);
        uint64_t m1 = l1[b0];
        while (m1 != 0u) {
            const uint32_t b1 = bits::Ctz64_Dispatch(m1);
            m1 = bits::ClearLowestBit64_Dispatch(m1);
            const uint32_t l2_idx = (b0 << 6u) | b1;
            total += static_cast<size_t>(std::popcount(l2[l2_idx]));
        }
    }
    return total;
}

size_t HierarchicalBitset3Level::ForEachActive(uint32_t* out_ids, size_t cap) const noexcept {
    return bits::ScanBitset3Level_Dispatch(l0, l1.data(), l2.data(), limit, out_ids, cap);
}

size_t HierarchicalBitset3Level::ForEachActiveSse2(uint32_t* out_ids, size_t cap) const noexcept {
    return bits::ScanBitset3Level_Sse2(l0, l1.data(), l2.data(), limit, out_ids, cap);
}

bool PackedProvinceAoSoA::BuildBfsOrder(std::span<const uint32_t> raw_cells,
                                        std::span<const uint8_t> theater_ids,
                                        std::span<const uint32_t> adj_offsets,
                                        std::span<const uint32_t> adj_neighbors) noexcept {
    const auto clear=[&]() noexcept {
        cells.clear();bfs_to_orig.clear();orig_to_bfs.clear();
        spans.fill(TheaterSpan{});province_count=theater_count=0;topology_valid_=false;
    };
    clear();
    topology_revision_=NextTopologyRevision();
    if(raw_cells.size()>kMaxProvinces || theater_ids.size()!=raw_cells.size())return false;
    const auto n=static_cast<uint32_t>(raw_cells.size());
    if(adj_offsets.empty()) {
        if(!adj_neighbors.empty())return false;
    } else {
        if(adj_offsets.size()!=std::size_t(n)+1 || adj_offsets.front()!=0 ||
           adj_offsets.back()!=adj_neighbors.size())return false;
        for(std::size_t i=1;i<adj_offsets.size();++i)
            if(adj_offsets[i]<adj_offsets[i-1] || adj_offsets[i]>adj_neighbors.size())return false;
        for(const auto id:adj_neighbors)if(id>=n)return false;
    }
    std::array<uint32_t,kMaxTheaters+1> seed_offsets{};
    uint32_t max_t=0;
    for(const auto tid:theater_ids) {
        if(tid>=kMaxTheaters)return false;
        ++seed_offsets[std::size_t(tid)+1];
        max_t=std::max(max_t,uint32_t(tid)+1);
    }
    try {
        province_count=n;theater_count=max_t;
        cells.resize(n);bfs_to_orig.resize(n);orig_to_bfs.resize(n);
        // Stable counting partition makes seed enumeration O(vertices+theaters),
        // rather than scanning every province once for every theater.
        for(std::size_t i=1;i<seed_offsets.size();++i)seed_offsets[i]+=seed_offsets[i-1];
        auto next=seed_offsets;
        std::vector<uint32_t> seeds(n);
        for(uint32_t i=0;i<n;++i)seeds[next[theater_ids[i]]++]=i;
        std::vector<uint8_t> visited(n,0);
        std::vector<uint32_t> queue;queue.reserve(n);
        uint32_t write_pos=0;
        for(uint32_t tid=0;tid<theater_count;++tid) {
            const uint32_t start=write_pos;
            for(uint32_t seed_idx=seed_offsets[tid];seed_idx<seed_offsets[tid+1];++seed_idx) {
                const uint32_t seed=seeds[seed_idx];
                if(visited[seed])continue;
                queue.clear();visited[seed]=1;queue.push_back(seed);
                for(std::size_t head=0;head<queue.size();++head) {
                    const uint32_t u=queue[head];
                    bfs_to_orig[write_pos]=u;orig_to_bfs[u]=write_pos;
                    cells[write_pos++]=raw_cells[u];
                    if(adj_offsets.empty())continue;
                    for(uint32_t e=adj_offsets[u];e<adj_offsets[u+1];++e) {
                        const uint32_t v=adj_neighbors[e];
                        if(!visited[v] && theater_ids[v]==tid) {
                            visited[v]=1;queue.push_back(v);
                        }
                    }
                }
            }
            spans[tid]={start,write_pos-start};
        }
        if(write_pos!=n){clear();return false;}
        topology_valid_=true;
        return true;
    } catch(const std::bad_alloc&) {clear();return false;}
}

uint32_t PackedProvinceAoSoA::SumField(uint32_t start, uint32_t count, uint32_t mask) const noexcept {
    if (start >= cells.size()) return 0u;
    const size_t avail = std::min<size_t>(count, cells.size() - start);
    return bits::SumPackedFields_Dispatch(cells.data() + start, avail, mask);
}

uint32_t PackedProvinceAoSoA::SumFieldSse2(uint32_t start, uint32_t count, uint32_t mask) const noexcept {
    if (start >= cells.size()) return 0u;
    const size_t avail = std::min<size_t>(count, cells.size() - start);
    return bits::SumPackedFields_Sse2(cells.data() + start, avail, mask);
}

uint64_t PackedProvinceAoSoA::SumPacked4Fields(uint32_t start, uint32_t count) const noexcept {
    if (start >= cells.size()) return 0u;
    const size_t avail = std::min<size_t>(count, cells.size() - start);
    const uint32_t* p = cells.data() + start;
    uint32_t s0 = 0u, s1 = 0u, s2 = 0u, s3 = 0u;
    for (size_t i = 0; i < avail; ++i) {
        const uint32_t c = p[i];
        s0 += c & 0xFFu;
        s1 += (c >> 8u) & 0x3Fu;
        s2 += (c >> 20u) & 0x3Fu;
        s3 += (c >> 26u) & 0xFu;
    }
    return static_cast<uint64_t>(s0) + s1 + s2 + s3;
}

uint32_t PackedProvinceAoSoA::ExtractField(uint32_t packed_idx, uint32_t mask) const noexcept {
    if (packed_idx >= cells.size()) return 0u;
    return bits::Pext32_Dispatch(cells[packed_idx], mask);
}

void TheaterMerkleHasher::Reset() noexcept {
    theater_roots.fill(0u);
    prev_roots.fill(0u);
    active_theaters = 0u;
    committed_owner_=pending_owner_=nullptr;
    committed_revision_=pending_revision_=pending_dirty_=0;
    committed_active_=pending_active_=0;baseline_valid_=pending_valid_=committed_sse2_=pending_sse2_=false;
}

uint64_t TheaterMerkleHasher::ComputeRoot(const uint32_t* theater_cells, uint32_t count, bool force_sse2) noexcept {
    if(!theater_cells || !count || count>kMaxProvinces)return 0u;
    constexpr size_t kMaxLeaves = (kMaxProvinces + 127u) / 128u + 1u;
    uint64_t leaf_hashes[kMaxLeaves]{};
    uint64_t chunk_words[kMerkleLeafWords]{};
    size_t leaf_count = 0;

    uint32_t offset = 0u;
    while (offset < count && leaf_count < kMaxLeaves) {
        const uint32_t take = std::min<uint32_t>(count - offset, kMerkleLeafWords * 2u);
        const size_t bytes = static_cast<size_t>(take) * sizeof(uint32_t);
        const size_t nwords = (bytes + 7u) / 8u;
        std::memset(chunk_words, 0, nwords * sizeof(uint64_t));
        std::memcpy(chunk_words, theater_cells + offset, bytes);
        const uint64_t seed = 0x517CC1B727220A95ULL ^ static_cast<uint64_t>(offset);
        leaf_hashes[leaf_count++] = force_sse2
            ? crypto::HashU64Slice_Sse2(chunk_words, nwords, seed)
            : crypto::HashU64Slice_Dispatch(chunk_words, nwords, seed);
        offset += take;
    }

    const uint64_t root_seed = 0xA0761D6478BD642FULL ^ static_cast<uint64_t>(count);
    return force_sse2
        ? crypto::HashU64Slice_Sse2(leaf_hashes, leaf_count, root_seed)
        : crypto::HashU64Slice_Dispatch(leaf_hashes, leaf_count, root_seed);
}

uint32_t TheaterMerkleHasher::Refresh(const PackedProvinceAoSoA& aosoa, uint64_t& dirty_theater_mask, bool force_sse2) noexcept {
    dirty_theater_mask=0;pending_dirty_=0;pending_valid_=false;
    const auto reject=[&]() noexcept {
        // The caller cannot accidentally treat invalid input as a clean slice.
        theater_roots.fill(0);active_theaters=0;baseline_valid_=false;
        dirty_theater_mask=UINT64_MAX;return kMaxTheaters;
    };
    if(!aosoa.TopologyValid() || aosoa.cells.size()>kMaxProvinces || aosoa.cells.size()!=aosoa.province_count ||
       aosoa.theater_count>kMaxTheaters)return reject();
    std::size_t expected=0;
    for(uint32_t tid=0;tid<aosoa.theater_count;++tid) {
        const auto sp=aosoa.spans[tid];
        if(sp.start!=expected || sp.count>aosoa.cells.size()-expected)return reject();
        expected+=sp.count;
    }
    if(expected!=aosoa.cells.size())return reject();
    active_theaters=aosoa.theater_count;
    const auto revision=aosoa.TopologyRevision();
    if(!revision)return reject();
    const bool same_topology=baseline_valid_ && committed_owner_==&aosoa &&
        revision!=UINT64_MAX && revision==committed_revision_;
    for(uint32_t tid=0;tid<active_theaters;++tid) {
        const auto sp=aosoa.spans[tid];
        const bool same_span=same_topology && tid<committed_active_ &&
            sp.start==committed_spans_[tid].start && sp.count==committed_spans_[tid].count;
        const bool same=same_span && (!sp.count || std::memcmp(
            aosoa.cells.data()+sp.start,committed_cells_.data()+sp.start,
            std::size_t(sp.count)*sizeof(uint32_t))==0);
        const uint64_t bit=uint64_t{1}<<tid;
        if(!same) {
            dirty_theater_mask|=bit;pending_dirty_|=bit;
            if(sp.count)std::copy_n(aosoa.cells.data()+sp.start,sp.count,pending_cells_.data()+sp.start);
        }
        // Exact equality skips hashing as well. A different requested hash
        // backend may change the diagnostic root, not dirty-state semantics.
        theater_roots[tid]=same && force_sse2==committed_sse2_?prev_roots[tid]:
            ComputeRoot(sp.count?aosoa.cells.data()+sp.start:nullptr,sp.count,force_sse2);
    }
    for(uint32_t tid=active_theaters;tid<kMaxTheaters;++tid) {
        theater_roots[tid]=0;
        if(baseline_valid_ && tid<committed_active_)dirty_theater_mask|=uint64_t{1}<<tid;
    }
    pending_spans_=aosoa.spans;pending_owner_=&aosoa;pending_revision_=revision;
    pending_sse2_=force_sse2;pending_active_=active_theaters;pending_valid_=true;
    return static_cast<uint32_t>(std::popcount(dirty_theater_mask));
}

void TheaterMerkleHasher::Commit() noexcept {
    if(!pending_valid_){baseline_valid_=false;return;}
    for(uint32_t tid=0;tid<pending_active_;++tid) {
        if(!(pending_dirty_&(uint64_t{1}<<tid)))continue;
        const auto sp=pending_spans_[tid];
        if(sp.count)std::copy_n(pending_cells_.data()+sp.start,sp.count,committed_cells_.data()+sp.start);
    }
    prev_roots=theater_roots;committed_spans_=pending_spans_;
    committed_owner_=pending_owner_;committed_revision_=pending_revision_;
    committed_active_=pending_active_;committed_sse2_=pending_sse2_;baseline_valid_=true;
}

bool RunWarKernelsSelfTest() {
    // 1. Hierarchical 3-level bitset at full 32,768 mega-mod scale: BMI1 vs SSE2 exact parity.
    HierarchicalBitset3Level bs{};
    bs.Reset(kMaxProvinces);
    const uint32_t picks[] = {0u, 1u, 63u, 64u, 4095u, 4096u, 19999u, 20000u, 32766u, 32767u};
    for (uint32_t p : picks) bs.Set(p);
    bs.Clear(64u);
    if (bs.Test(64u) || !bs.Test(32767u) || bs.ActiveCount() != 9u) return false;

    uint32_t out_disp[32]{}, out_sse2[32]{};
    const size_t nd = bs.ForEachActive(out_disp, 32);
    const size_t ns = bs.ForEachActiveSse2(out_sse2, 32);
    if (nd != 9u || ns != 9u) return false;
    for (size_t i = 0; i < nd; ++i) {
        if (out_disp[i] != out_sse2[i]) return false;
    }

    // Also verify PEXT/PDEP scalar parity on representative bit masks.
    const uint32_t test_val = PackedProvLayout::Pack(173u, 41u, 5u, 12u, 9u, true, false);
    if (bits::Pext32_Dispatch(test_val, PackedProvLayout::kMaskSupply) != 173u) return false;
    if (bits::Pext32_Dispatch(test_val, PackedProvLayout::kMaskInfra) != 41u) return false;
    if (bits::Pext32_Dispatch(test_val, PackedProvLayout::kMaskTheater) != 5u) return false;
    if (bits::Pext32_Dispatch(test_val, PackedProvLayout::kMaskCoastal) != 1u) return false;
    if (bits::Pdep32_Dispatch(41u, PackedProvLayout::kMaskInfra) != (41u << 8u)) return false;

    // 2. 4-byte BFS-packed AoSoA: verify 20,000 * 4B == 80,000 B <= 80 KiB & BFS locality.
    constexpr uint32_t kN = 20000u;
    std::vector<uint32_t> raw(kN);
    std::vector<uint8_t> theaters(kN);
    std::vector<uint32_t> adj_off(kN + 1u, 0u);
    std::vector<uint32_t> adj_nb;
    adj_nb.reserve(kN * 2u);
    for (uint32_t i = 0; i < kN; ++i) {
        theaters[i] = static_cast<uint8_t>(i % 8u);
        raw[i] = PackedProvLayout::Pack(i & 0xFFu, i & 0x3Fu, theaters[i], (i * 3u) & 0x3Fu, i & 0xFu, (i & 1u) != 0u, false);
        adj_off[i] = static_cast<uint32_t>(adj_nb.size());
        if (i + 8u < kN) adj_nb.push_back(i + 8u);
        if (i >= 8u) adj_nb.push_back(i - 8u);
    }
    adj_off[kN] = static_cast<uint32_t>(adj_nb.size());

    PackedProvinceAoSoA aosoa;
    if(!aosoa.BuildBfsOrder(raw,theaters,adj_off,adj_nb))return false;
    if (aosoa.HotBytes() != 80000u || aosoa.theater_count != 8u) return false;
    if (aosoa.spans[0].count != 2500u || aosoa.spans[7].start + aosoa.spans[7].count != kN) return false;
    const uint32_t s_disp = aosoa.SumField(aosoa.spans[2].start, aosoa.spans[2].count, PackedProvLayout::kMaskSupply);
    const uint32_t s_sse2 = aosoa.SumFieldSse2(aosoa.spans[2].start, aosoa.spans[2].count, PackedProvLayout::kMaskSupply);
    if (s_disp != s_sse2 || s_disp == 0u) return false;
    // Verify BFS kept theater-0 contiguous.
    for (uint32_t k = 0; k < aosoa.spans[0].count; ++k) {
        if (theaters[aosoa.bfs_to_orig[aosoa.spans[0].start + k]] != 0u) return false;
    }

    // 3. Merkle theater dirty skip + SSE2 determinism.
    TheaterMerkleHasher mh_disp{}, mh_sse2{};
    mh_disp.Reset();
    mh_sse2.Reset();
    uint64_t dirty_mask = 0u, dirty_sse2 = 0u;
    if (mh_disp.Refresh(aosoa, dirty_mask, false) != 8u || dirty_mask != 0xFFULL) return false;
    if (mh_sse2.Refresh(aosoa, dirty_sse2, true) != 8u || dirty_sse2 != 0xFFULL) return false;
    mh_disp.Commit();
    mh_sse2.Commit();
    if (mh_disp.Refresh(aosoa, dirty_mask, false) != 0u || dirty_mask != 0u) return false;
    // Mutate exactly theaters 1 and 5.
    aosoa.cells[aosoa.spans[1].start + 10u] ^= 1u;
    aosoa.cells[aosoa.spans[5].start + 20u] ^= (1u << 8u);
    if (mh_disp.Refresh(aosoa, dirty_mask, false) != 2u || dirty_mask != ((1ULL << 1u) | (1ULL << 5u))) return false;
    if (mh_sse2.Refresh(aosoa, dirty_sse2, true) != 2u || dirty_sse2 != ((1ULL << 1u) | (1ULL << 5u))) return false;

    // Exact dirty evidence is independent of a diagnostic hash collision.
    // Commit must publish bytes captured at Refresh, even if the caller
    // changes the value before Commit. A rebuild also invalidates topology.
    std::array<uint32_t,2> tiny_raw{11,22};std::array<uint8_t,2> tiny_theaters{0,1};
    PackedProvinceAoSoA tiny;
    if(!tiny.BuildBfsOrder(tiny_raw,tiny_theaters))return false;
    mh_disp.Reset();
    if(mh_disp.Refresh(tiny,dirty_mask)!=2 || !mh_disp.LastRefreshValid())return false;
    mh_disp.Commit();
    tiny.cells[0]=12;
    // Simulate a diagnostic-hash collision: the old root is forced equal
    // to the new root, which must not hide the changed captured bytes.
    mh_disp.prev_roots[0]=TheaterMerkleHasher::ComputeRoot(tiny.cells.data(),1,false);
    if(mh_disp.Refresh(tiny,dirty_mask)!=1 || dirty_mask!=1)return false;
    tiny.cells[0]=13; // captured 12 is committed, not the caller's new value
    mh_disp.Commit();
    if(mh_disp.Refresh(tiny,dirty_mask)!=1 || dirty_mask!=1)return false;
    mh_disp.Commit();
    if(mh_disp.Refresh(tiny,dirty_mask,true)!=0)return false; // backend is diagnostic
    mh_disp.Commit();
    if(!tiny.BuildBfsOrder(std::span(tiny_raw).first(1),std::span(tiny_theaters).first(1)) ||
       mh_disp.Refresh(tiny,dirty_mask)!=2 || dirty_mask!=3)return false; // removed theater
    mh_disp.Commit();
    if(!tiny.BuildBfsOrder(tiny_raw,tiny_theaters) ||
       mh_disp.Refresh(tiny,dirty_mask)!=2 || dirty_mask!=3)return false; // reappeared
    mh_disp.Commit();
    tiny.spans[0].count=UINT32_MAX;
    if(mh_disp.Refresh(tiny,dirty_mask)!=kMaxTheaters || mh_disp.LastRefreshValid())return false;
    mh_disp.Commit();
    const std::array<uint32_t,3> bad_offsets{0,2,1};
    const std::array<uint32_t,1> neighbor{0};
    if(tiny.BuildBfsOrder(tiny_raw,tiny_theaters,bad_offsets,neighbor) ||
       !tiny.cells.empty() || tiny.province_count!=0 || tiny.TopologyValid())return false;
    if(mh_disp.Refresh(tiny,dirty_mask)!=kMaxTheaters || mh_disp.LastRefreshValid())return false;
    // A rejected graph is not the same state as an intentionally empty graph.
    if(!tiny.BuildBfsOrder({},{} ) || !tiny.TopologyValid() ||
       mh_disp.Refresh(tiny,dirty_mask)!=0 || !mh_disp.LastRefreshValid())return false;
    const std::array<uint32_t,3> offsets{0,1,1};const std::array<uint32_t,1> bad_neighbor{2};
    if(tiny.BuildBfsOrder(tiny_raw,tiny_theaters,offsets,bad_neighbor))return false;
    auto bad_theater=tiny_theaters;bad_theater[1]=64;
    if(tiny.BuildBfsOrder(tiny_raw,bad_theater))return false;
    if(!tiny.BuildBfsOrder(tiny_raw,tiny_theaters) ||
       mh_disp.Refresh(tiny,dirty_mask)!=2 || !mh_disp.LastRefreshValid())return false;

    // 4. Slice hash determinism & non-triviality.
    const uint64_t w[4] = {0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL, 1ULL, 2ULL};
    if (crypto::HashU64Slice_Sse2(w, 4, 7ULL) != crypto::HashU64Slice_Sse2(w, 4, 7ULL)) return false;
    if (crypto::HashU64Slice_Dispatch(w, 4, 7ULL) != crypto::HashU64Slice_Dispatch(w, 4, 7ULL)) return false;
    if (crypto::HashU64Slice_Dispatch(w, 4, 7ULL) == crypto::HashU64Slice_Dispatch(w, 4, 8ULL)) return false;
    return true;
}

} // namespace turbo::war
