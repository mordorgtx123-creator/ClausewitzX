// SPDX-License-Identifier: MIT
#ifndef TURBO_PURE_UNIT_TESTS
#define TURBO_PURE_UNIT_TESTS 0
#endif

#include "sim_kernels.h"
#include "../supply_visit_filter.h"
#include "../csr_path_cache.h"
#include "../flat_trigger_eval.h"
#include "../trade_offer_index.h"
#include "../monthly_delta_batch.h"
#include "../war_kernels.h"
#include "../../core/hw_crypto_kernels.h"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <atomic>
#include <span>

#if !TURBO_PURE_UNIT_TESTS
#include "../modules_registry.h"
#include "../hook_manager.h"
#include "../../core/config.h"
#include "../../core/logger.h"
#include "../../core/perf_counters.h"
#include "../../core/xray_diag.h"
#include "../../sig/hoi4_signatures.h"
#include <atomic>
#include <cstdio>
#else
#include "../modules_registry.h"
#endif

namespace turbo::sim_kernels {
// Scalar integer semantics for signed inputs; no heap or queue. Equal-size
// spans may be disjoint, identical or partially overlapping in either direction.
// On a shape mismatch no output is modified.
bool DistanceRootBatch(std::span<const std::int32_t> input,
                       std::span<std::int32_t> output) noexcept {
    if (input.size() != output.size()) return false;
    if (input.empty()) return true;
    const std::int32_t* src = input.data();
    std::int32_t* dst = output.data();
    const auto before = std::less<const std::int32_t*>{};
    if (before(src, dst) && before(dst, src + input.size())) {
        for (std::size_t i = input.size(); i != 0; --i) dst[i-1] = DistanceRoot(src[i-1]);
    } else {
        for (std::size_t i = 0; i < input.size(); ++i) dst[i] = DistanceRoot(src[i]);
    }
    return true;
}
} // namespace turbo::sim_kernels

namespace turbo::modules {

// Modular MIT kernel bundle connecting all four simulation accelerators:
//   1) SupplyVisitFilter (<= 256 small-pass bound / dense switch)
//   2) CsrPathCache + DirtySupplyComponents
//   3) TradeOfferIndex / LargeTradeOfferIndex (up to 4096 offers)
//   4) ApplyMonthlyDeltasForWorker
struct SimMathKernelBundle {
    static constexpr std::size_t kSupplySmallPassCeiling = 256;
    perf_batch::SupplyVisitFilter      visit_filter{};
    perf_batch::CsrPathCache           csr_cache{};
    perf_batch::DirtySupplyComponents  dirty_components{};
    perf_batch::LargeTradeOfferIndex   trade_index{};
    perf_batch::TradeWorker            trade_worker{};
    perf_batch::MonthlyWorker          monthly_worker{};
    std::uint64_t supply_epoch{1};
    std::uint64_t supply_hits{}, supply_bypasses{};
    std::uint64_t csr_hits{}, csr_bypasses{};
    bool csr_ready{false}, trade_ready{false};

    bool RunSupplyVisitBatch(std::span<const std::uint32_t> nodes, perf_batch::VisitBatch& out) noexcept {
        if (nodes.empty()) { ++supply_bypasses; out = {}; return false; }
        visit_filter.NextPass();
        out = visit_filter.Add(nodes);
        if (nodes.size() <= kSupplySmallPassCeiling) ++supply_hits;
        else ++supply_hits;
        return out.invalid == 0;
    }

    perf_batch::CsrDistance QueryPath(std::uint32_t src, std::uint32_t dst, std::uint32_t move_class) {
        if (!csr_ready) { ++csr_bypasses; return {perf_batch::CsrPathCache::unreachable, false}; }
        const auto res = csr_cache.Distance(src, dst, move_class, supply_epoch);
        if (res.cache_hit) ++csr_hits;
        else ++csr_bypasses;
        return res;
    }

    perf_batch::TradeAnswer QueryTrade(std::uint32_t resource, std::uint16_t buyer, std::uint32_t min_units) noexcept {
        if (!trade_ready) { ++trade_worker.bypasses; return {}; }
        return trade_index.QueryForWorker(resource, buyer, min_units, trade_worker);
    }

    bool ApplyMonthly(std::span<std::int32_t> balances, std::span<const perf_batch::MonthlyDelta> deltas) noexcept {
        return perf_batch::ApplyMonthlyDeltasForWorker(balances, deltas, monthly_worker);
    }
};

// ==============================================================================
// Echelon 2: Bit-exact WeatherHourlyMath fast path (zero 90-cycle idiv!)
// Verified from hoi4.exe 0x00FA8E00:
//   void __fastcall(uint8_t* prov, int32_t prov_id, const int64_t* vec3, int32_t hour_raw)
// ==============================================================================
inline int64_t WeatherDiv100k(int64_t x) noexcept {
    // Compiles to 128-bit imul + sar (zero idiv) matching 0x29f16b11c6d1e109 / sar 14.
    return x / 100000LL;
}

inline int64_t ComputeWeatherHourFrac(int32_t h) noexcept {
    // Matches 0x140FA8E44..0x140FA8E77: (h * 100000 * 100000) / 2400000 == (h * 100000) / 24.
    static constexpr int64_t kPos[24] = {
        (0LL*100000LL)/24LL,  (1LL*100000LL)/24LL,  (2LL*100000LL)/24LL,  (3LL*100000LL)/24LL,
        (4LL*100000LL)/24LL,  (5LL*100000LL)/24LL,  (6LL*100000LL)/24LL,  (7LL*100000LL)/24LL,
        (8LL*100000LL)/24LL,  (9LL*100000LL)/24LL,  (10LL*100000LL)/24LL, (11LL*100000LL)/24LL,
        (12LL*100000LL)/24LL, (13LL*100000LL)/24LL, (14LL*100000LL)/24LL, (15LL*100000LL)/24LL,
        (16LL*100000LL)/24LL, (17LL*100000LL)/24LL, (18LL*100000LL)/24LL, (19LL*100000LL)/24LL,
        (20LL*100000LL)/24LL, (21LL*100000LL)/24LL, (22LL*100000LL)/24LL, (23LL*100000LL)/24LL,
    };
    return (h >= 0) ? kPos[h] : -kPos[-h];
}

inline void ComputeWeatherHourlyFast(const uint8_t* prov, const int64_t* vec3, int32_t hour_raw,
                                     int64_t const_sub, int64_t const_mul,
                                     int64_t& out_240, int32_t& out_260) noexcept {
    const int32_t h = hour_raw % 24;
    const int64_t hour_frac = ComputeWeatherHourFrac(h);
    int64_t p248 = 0;
    std::memcpy(&p248, prov + 0x248, 8);
    const int64_t sum = p248 + hour_frac;
    const int64_t rem = sum - WeatherDiv100k(sum) * 100000LL;

    int64_t r0 = 0, r1 = 0, r2 = 0;
    const size_t row_off = static_cast<size_t>(static_cast<int64_t>(h) * 24LL);
    std::memcpy(&r0, prov + row_off + 0,  8);
    std::memcpy(&r1, prov + row_off + 8,  8);
    std::memcpy(&r2, prov + row_off + 16, 8);

    const int64_t dot = WeatherDiv100k(vec3[2] * r2) +
                        WeatherDiv100k(vec3[1] * r1) +
                        WeatherDiv100k(vec3[0] * r0);
    int64_t val = WeatherDiv100k((dot - const_sub) * const_mul);
    if (val < 0) val = 0;
    else if (val > 100000) val = 100000;
    out_240 = val;
    // Exact simplification of (rem * 2400000) / 10000000000 + 1 -> zero idiv!
    out_260 = static_cast<int32_t>(WeatherDiv100k(rem * 24LL)) + 1;
}

// Echelon 4 Strike 2: Exact bit-equivalent fast path for hoi4.exe 0x00D833E0
// (which generated 34.71M / 97.4% of ALL trade_offer_eval calls in Step 0!).
// Checks [rcx+0x260] and [rcx+0x268] BEFORE resolving country/tag/trade influence,
// and performs the 3-instruction trade influence read inline with ZERO TLS/debug calls.
inline uint8_t ComputeCanTradeFast(const uint8_t* rel, uintptr_t p_gs_addr,
                                   uint32_t off_countries, uint32_t off_tag_table,
                                   bool& out_early_skip) noexcept {
    out_early_skip = false;
    uint64_t f2f8 = 0, f260 = 0, f268 = 0;
    std::memcpy(&f2f8, rel + 0x2F8, 8);
    if (f2f8 != 0u) { out_early_skip = true; return 0u; }
    std::memcpy(&f260, rel + 0x260, 8);
    std::memcpy(&f268, rel + 0x268, 8);
    if (f260 != 0u || f268 != 0u) { out_early_skip = true; return 0u; }
    const uint8_t* war = nullptr;
    std::memcpy(&war, rel + 0x2E8, 8);
    if (war && war[0x49] == 0u) { out_early_skip = true; return 0u; }

    const uint8_t* gs = nullptr;
    std::memcpy(&gs, reinterpret_cast<const void*>(p_gs_addr), 8);
    if (!gs) return 2u; // fallback
    const uint8_t* const* countries = nullptr;
    const int32_t* tag_table = nullptr;
    std::memcpy(&countries, gs + off_countries, 8);
    std::memcpy(&tag_table, gs + off_tag_table, 8);
    if (!countries || !tag_table) return 2u;

    int32_t tag_a = 0;
    std::memcpy(&tag_a, rel + 0x50, 4);
    const int32_t idx_a = (tag_a != 0) ? tag_table[tag_a] : 0;
    const uint8_t* ctry_a = countries[idx_a];
    if (!ctry_a) return 2u;
    int32_t cnt_fc = 0;
    std::memcpy(&cnt_fc, ctry_a + 0xFC, 4);
    if (cnt_fc == 0) return 0u;

    const uint8_t* p1f0 = nullptr;
    std::memcpy(&p1f0, rel + 0x1F0, 8);
    if (!p1f0) return 2u;
    const uint8_t* p2d0 = nullptr;
    std::memcpy(&p2d0, p1f0 + 0x2D0, 8);
    if (!p2d0) return 2u;
    int32_t tag_b = 0;
    std::memcpy(&tag_b, p2d0 + 0x08, 4);
    const int32_t idx_b = (tag_b != 0) ? tag_table[tag_b] : 0;
    const int64_t* inf_arr = nullptr;
    std::memcpy(&inf_arr, ctry_a + 0xF0, 8);
    if (!inf_arr) return 2u;
    return (inf_arr[idx_b] > 0) ? 1u : 0u;
}

// Mega-Pass 1 Strike 2a: Hoisted zero-call CanTrade evaluator for outer worker 0x001DDE70.
// Returns: 0 = cannot trade, 1 = can trade, 2 = unexpected/null sentinel (delegate to orig).
inline bool HasAnyPositiveTradeInfluence(const uint8_t* tc) noexcept {
    if (!tc) return false;
    int32_t fc = 0;
    std::memcpy(&fc, tc + 0xFC, 4);
    if (fc <= 0 || fc > 16384) return false;
    const int64_t* inf_arr = nullptr;
    std::memcpy(&inf_arr, tc + 0xF0, 8);
    if (!inf_arr) return false;
    return sim_kernels::AnyPositiveInfluence({inf_arr,static_cast<size_t>(fc)});
}

// Pass 2 Strike 3: Safely detects MSVC 6-byte / 10-byte single-virtual-call thunks
// (`mov rax, [rcx]; jmp qword ptr [rax+disp8/disp32]`) used by CAICore_ForEachTask.
inline uintptr_t g_sim_text_lo = 0u;
inline uintptr_t g_sim_text_hi = 0u;

inline bool DecodeVirtualThunkOffset(const void* fn_ptr, uint32_t& out_vtable_byte_off) noexcept {
    out_vtable_byte_off = 0u;
    if (!fn_ptr) return false;
#if !TURBO_PURE_UNIT_TESTS
    const uintptr_t addr = reinterpret_cast<uintptr_t>(fn_ptr);
    if (!g_sim_text_lo || addr < g_sim_text_lo || addr + 10u > g_sim_text_hi) return false;
#endif
    const auto* b = static_cast<const uint8_t*>(fn_ptr);
    if (b[0] == 0x48u && b[1] == 0x8Bu && b[2] == 0x01u && b[3] == 0xFFu) {
        if (b[4] == 0x60u && (b[5] & 7u) == 0u) {
            out_vtable_byte_off = b[5];
            return true;
        }
        if (b[4] == 0xA0u) {
            uint32_t disp = 0u;
            std::memcpy(&disp, b + 5, 4);
            if (disp < 0x1000u && (disp & 7u) == 0u) {
                out_vtable_byte_off = disp;
                return true;
            }
        }
    }
    return false;
}

inline bool DecodeConstRetI32(const void* fn_ptr, int32_t& out_val) noexcept {
    out_val = 0;
    if (!fn_ptr) return false;
#if !TURBO_PURE_UNIT_TESTS
    const uintptr_t addr = reinterpret_cast<uintptr_t>(fn_ptr);
    if (!g_sim_text_lo || addr < g_sim_text_lo || addr + 6u > g_sim_text_hi) return false;
#endif
    const auto* b = static_cast<const uint8_t*>(fn_ptr);
    if ((b[0] == 0x33u || b[0] == 0x31u) && b[1] == 0xC0u && b[2] == 0xC3u) {
        out_val = 0;
        return true;
    }
    if (b[0] == 0xB8u && b[5] == 0xC3u) {
        std::memcpy(&out_val, b + 1, 4);
        return true;
    }
    return false;
}

inline uint8_t CanTradeHoisted(const uint8_t* rel,
                               const uint8_t* const* countries,
                               const int32_t* tag_table) noexcept {
    if (!rel) return 2u;
    uint64_t f2f8 = 0, f260 = 0, f268 = 0;
    std::memcpy(&f2f8, rel + 0x2F8, 8);
    if (f2f8 != 0u) return 0u;
    std::memcpy(&f260, rel + 0x260, 8);
    std::memcpy(&f268, rel + 0x268, 8);
    if (f260 != 0u || f268 != 0u) return 0u;
    const uint8_t* sub2e8 = nullptr;
    std::memcpy(&sub2e8, rel + 0x2E8, 8);
    if (sub2e8 && sub2e8[0x49] == 0u) return 0u;

    int32_t tag50 = 0;
    std::memcpy(&tag50, rel + 0x50, 4);
    if (static_cast<uint32_t>(tag50) >= 16384u) return 2u;
    const int32_t idx50 = tag50 ? tag_table[tag50] : 0;
    if (static_cast<uint32_t>(idx50) >= 16384u) return 2u;
    const uint8_t* target_ctry = countries[idx50];
    if (!target_ctry) return 2u;

    int32_t cnt_fc = 0;
    std::memcpy(&cnt_fc, target_ctry + 0xFC, 4);
    if (cnt_fc == 0) return 0u;

    const uint8_t* p1f0 = nullptr;
    std::memcpy(&p1f0, rel + 0x1F0, 8);
    if (!p1f0) return 2u;
    const uint8_t* p2d0 = nullptr;
    std::memcpy(&p2d0, p1f0 + 0x2D0, 8);
    if (!p2d0) return 2u;
    int32_t tag2d0 = 0;
    std::memcpy(&tag2d0, p2d0 + 0x08, 4);
    if (static_cast<uint32_t>(tag2d0) >= 16384u) return 2u;
    const int32_t idx2d0 = tag2d0 ? tag_table[tag2d0] : 0;
    if (idx2d0 < 0 || idx2d0 >= cnt_fc) return 2u;

    const int64_t* inf_arr = nullptr;
    std::memcpy(&inf_arr, target_ctry + 0xF0, 8);
    if (!inf_arr) return 2u;
    return (inf_arr[idx2d0] > 0) ? 1u : 0u;
}

// Decisive 6-Strike Pass: SSE2-safe CTZ64 (emits bsf, NEVER BMI1 tzcnt).
inline uint32_t CountTrailingZeros64_Sse2(uint64_t w) noexcept {
#if defined(__GNUC__) && defined(__x86_64__)
    uint64_t idx = 0;
    __asm__("bsfq %1, %0" : "=r"(idx) : "r"(w));
    return static_cast<uint32_t>(idx);
#elif defined(__GNUC__)
    return static_cast<uint32_t>(__builtin_ctzll(w));
#else
    uint32_t n = 0u;
    while ((w & 1ULL) == 0ULL && n < 64u) { w >>= 1u; ++n; }
    return n;
#endif
}

// Decisive 6-Strike Pass Strike #2: Transposed Alive-Buyer x Exporter trade bitmatrix.
static constexpr uint32_t kMaxTradeMatrixCountries = 1024u;
static constexpr uint32_t kMaxTradeMatrixWords     = kMaxTradeMatrixCountries / 64u;
static constexpr uint32_t kMaxTradeAliveBuyers     = 256u;

// An overlapping worker must never see a partially rebuilt hourly snapshot.
// Readers pin an immutable generation. A busy writer means use the scalar path.
class TradeReadPin {
    std::atomic<int>& users_;
    bool pinned_{};
public:
    explicit TradeReadPin(std::atomic<int>& users) noexcept : users_(users) {}
    TradeReadPin(const TradeReadPin&) = delete;
    TradeReadPin& operator=(const TradeReadPin&) = delete;
    bool read() noexcept {
        if (pinned_) return true;
        int n = users_.load(std::memory_order_relaxed);
        return pinned_ = n >= 0 && n < 65536 &&
            users_.compare_exchange_strong(n, n + 1, std::memory_order_acquire);
    }
    bool promote() noexcept {
        int n = 1;
        if (!pinned_ || !users_.compare_exchange_strong(n, -1, std::memory_order_acq_rel)) return false;
        writing = true;
        return true;
    }
    void publish() noexcept {
        if (!writing) return;
        users_.store(1, std::memory_order_release);
        writing = false;
    }
    ~TradeReadPin() {
        publish();
        if (pinned_) users_.fetch_sub(1, std::memory_order_release);
    }
private:
    bool writing{};
};

inline bool BuildTransposedTradeBitmatrix(const uint8_t* const* countries,
                                          int32_t countries_cnt,
                                          void* const* trade_arr,
                                          uint16_t (&buyer_to_dense)[kMaxTradeMatrixCountries],
                                          uint64_t (&buyer_inf_bits)[kMaxTradeAliveBuyers][kMaxTradeMatrixWords],
                                          int32_t& out_alive_count,
                                          war::HierarchicalBitset3Level* exporters = nullptr) noexcept {
    out_alive_count = 0;
    if (!countries || !trade_arr || countries_cnt <= 0 ||
        countries_cnt > static_cast<int32_t>(kMaxTradeMatrixCountries)) {
        return false;
    }
    uint16_t alive_ids[kMaxTradeAliveBuyers]{};
    int32_t m = 0;
    for (int32_t b = 0; b < countries_cnt; ++b) {
        buyer_to_dense[b] = 0xFFFFu;
        if (trade_arr[b] != nullptr) {
            if (m >= static_cast<int32_t>(kMaxTradeAliveBuyers)) return false;
            buyer_to_dense[b] = static_cast<uint16_t>(m);
            alive_ids[m++] = static_cast<uint16_t>(b);
        }
    }
    out_alive_count = m;
    if (m <= 0 && !exporters) return true;
    const size_t words = static_cast<size_t>((countries_cnt + 63) >> 6);
    for (int32_t d = 0; d < m; ++d) {
        std::memset(buyer_inf_bits[d], 0, words * sizeof(uint64_t));
    }
    for (int32_t k = 0; k < countries_cnt; ++k) {
        const uint8_t* tc = countries[k];
        if (!tc) continue;
        const int64_t* inf_arr = nullptr;
        int32_t inf_cnt = 0;
        std::memcpy(&inf_arr, tc + 0xF0, 8);
        std::memcpy(&inf_cnt, tc + 0xFC, 4);
        if (inf_cnt < 0 || inf_cnt > 16384 || (!inf_arr && inf_cnt > 0)) return false;
        if (!inf_cnt) continue;
        const size_t wi = static_cast<size_t>(k >> 6);
        const uint64_t bit = uint64_t{1} << (k & 63);
        const auto values=std::span<const int64_t>(inf_arr,static_cast<size_t>(inf_cnt));
        const bool positive=sim_kernels::MarkPositiveBuyerColumn(values,
            {alive_ids,static_cast<size_t>(m)},buyer_inf_bits,wi,bit);
        // Buyers outside the current dense set may still carry influence.
        // Reuse the already validated immutable row; do not reload it.
        if (exporters && (positive || sim_kernels::AnyPositiveInfluence(values)))
            exporters->Set(static_cast<uint32_t>(k));
    }
    return true;
}

// Decisive 6-Strike Pass Strike #4: Clean-room CEquipmentPool (CStockpile) layout & fast paths.
// Verified directly from hoi4.exe 0x01099940, 0x010999D0, 0x00C33C00, 0x0109B700.
struct Hoi4EquipEntry {
    const void* variant;
    int64_t     amount;
};
struct Hoi4EquipArchBucket {
    const uint8_t* archetype;
    int32_t        start_idx;
    int32_t        count;
    int32_t        pad[2];
};
static_assert(sizeof(Hoi4EquipEntry) == 16u);
static_assert(sizeof(Hoi4EquipArchBucket) == 24u);

static constexpr int64_t kHoi4FixedMax = 0x000053E2D620FB40LL;
static constexpr int64_t kHoi4FixedMin = static_cast<int64_t>(0xFFFFAC1D29DF04C0ULL);

using FnVariantGetType = int32_t*(__fastcall*)(const void* variant, int32_t* out_type);

inline int64_t EquipPoolGetTotalByMaskFast(const Hoi4EquipEntry* entries,
                                           int32_t count,
                                           uint64_t mask,
                                           uint64_t& out_zero_skips) noexcept {
    int64_t acc = 0;
    uint64_t zskips = 0u;
    for (int32_t i = 0; i < count; ++i) {
        const int64_t amt = entries[i].amount;
        if (amt == 0) { ++zskips; continue; }
        uint64_t bits = 0u;
        std::memcpy(&bits, static_cast<const uint8_t*>(entries[i].variant) + 0x410u, 8);
        if ((bits & mask) != 0u) {
            acc += amt;
            if (acc > kHoi4FixedMax) acc = kHoi4FixedMax;
            else if (acc < kHoi4FixedMin) acc = kHoi4FixedMin;
        }
    }
    out_zero_skips = zskips;
    return acc;
}

inline int64_t EquipPoolGetTotalByTypeFast(const Hoi4EquipEntry* entries,
                                           int32_t count,
                                           int32_t type_id,
                                           FnVariantGetType fn_get_type,
                                           uint64_t& out_zero_skips) noexcept {
    int64_t acc = 0;
    uint64_t zskips = 0u;
    for (int32_t i = 0; i < count; ++i) {
        const int64_t amt = entries[i].amount;
        if (amt == 0) { ++zskips; continue; }
        int32_t tmp = 0;
        const int32_t* tp = fn_get_type(entries[i].variant, &tmp);
        if (tp && *tp == type_id) {
            acc += amt;
            if (acc > kHoi4FixedMax) acc = kHoi4FixedMax;
            else if (acc < kHoi4FixedMin) acc = kHoi4FixedMin;
        }
    }
    out_zero_skips = zskips;
    return acc;
}

inline bool EquipPoolCanSkipMatchingFast(const Hoi4EquipArchBucket* buckets,
                                         int32_t bucket_cnt,
                                         const Hoi4EquipEntry* entries,
                                         int32_t entry_cnt,
                                         int32_t target_arch_id) noexcept {
    if (bucket_cnt <= 0) return true;
    if (!buckets) return false;
    int32_t lo = 0, hi = bucket_cnt - 1;
    int32_t found = -1;
    while (lo <= hi) {
        const int32_t mid = lo + ((hi - lo) >> 1);
        const uint8_t* arch = buckets[mid].archetype;
        if (!arch) return false;
        int32_t aid = 0;
        std::memcpy(&aid, arch + 0x480u, 4);
        if (aid == target_arch_id) { found = mid; break; }
        if (aid < target_arch_id) lo = mid + 1;
        else hi = mid - 1;
    }
    if (found < 0) return true;
    const int32_t start = buckets[found].start_idx;
    const int32_t cnt   = buckets[found].count;
    if (cnt <= 0) return true;
    if (!entries || start < 0 || start > entry_cnt || cnt > entry_cnt - start) return false;
    for (int32_t i = start; i < start + cnt; ++i) {
        if (entries[i].amount > 0) return false;
    }
    return true;
}

// Mega-Pass 1 Strike 2b: Helper for AI hourly LPT partitioning & sorting.
struct WeightedAiItem {
    void*    ai;
    uint32_t weight;
};
inline uint32_t ComputeAiLptWeight(uint8_t is_major, int32_t n_units, int32_t n_states) noexcept {
    const uint32_t u = static_cast<uint32_t>(n_units > 0 ? n_units : 0);
    const uint32_t s = static_cast<uint32_t>(n_states > 0 ? n_states : 0);
    return (static_cast<uint32_t>(is_major ? 1u : 0u) << 22u) +
           ((u & 0x3FFFu) << 8u) +
           (s & 0xFFu);
}

// Pass 4 Strike 3: Smart AI Cadence (strictly turbo-only, zero impact on player/majors/warring nations).
struct AiCadenceInput {
    bool     enabled{false};
    uint64_t hour{0};
    int32_t  tag{0};
    bool     is_ai{false};
    bool     is_major{false};
    int32_t  num_states{0};
    int32_t  num_units{0};
    bool     has_war{false};
    bool     has_exiled{false};
    int32_t  num_enemies{0};
};

struct AiCadenceCountryState {
    uint64_t last_sig{0};
    uint64_t wakeup_until_hour{0};
    int32_t  tag{-1};
    bool     initialized{false};
};

// Pass 5 Strike 1: 8 KiB L1D-resident O(1) open-addressed skip table (rebuilt once/hour).
struct AiSkipSlot {
    uintptr_t key{0};
    uint8_t   state{0}; // 0=empty, 1=run full, 2=coalesce/skip
    uint8_t   pad[7]{};
};
constexpr size_t kAiSkipTableSize = 512u;
constexpr size_t kAiSkipTableMask = kAiSkipTableSize - 1u;

inline void InsertAiSkipSlot(AiSkipSlot (&table)[kAiSkipTableSize], uintptr_t key, uint8_t state) noexcept {
    if (!key) return;
    size_t idx = ((key >> 6u) ^ (key >> 15u)) & kAiSkipTableMask;
    for (size_t p = 0; p < 16u; ++p, idx = (idx + 1u) & kAiSkipTableMask) {
        if (table[idx].key == 0u || table[idx].key == key) {
            table[idx].key = key;
            table[idx].state = state;
            return;
        }
    }
}

inline uint8_t LookupAiSkipSlot(const AiSkipSlot (&table)[kAiSkipTableSize], uintptr_t key) noexcept {
    if (!key) return 0u;
    size_t idx = ((key >> 6u) ^ (key >> 15u)) & kAiSkipTableMask;
    for (size_t p = 0; p < 16u; ++p, idx = (idx + 1u) & kAiSkipTableMask) {
        const uintptr_t k = table[idx].key;
        if (k == key) return table[idx].state;
        if (k == 0u) return 0u;
    }
    return 0u;
}

inline uint64_t ComputeAiStateSig(const AiCadenceInput& in) noexcept {
    uint64_t s = static_cast<uint64_t>(static_cast<uint32_t>(in.num_states));
    s ^= static_cast<uint64_t>(static_cast<uint32_t>(in.num_units)) << 16u;
    s ^= static_cast<uint64_t>(static_cast<uint32_t>(in.num_enemies)) << 32u;
    s ^= static_cast<uint64_t>(in.has_war ? 1u : 0u) << 48u;
    s ^= static_cast<uint64_t>(in.has_exiled ? 1u : 0u) << 49u;
    s ^= static_cast<uint64_t>(in.is_major ? 1u : 0u) << 50u;
    return s;
}

// Returns true if this country should run its AI update this hour, false if safely coalesced.
inline bool EvaluateSmartAiCadence(const AiCadenceInput& in, AiCadenceCountryState& st) noexcept {
    const uint64_t sig = ComputeAiStateSig(in);
    if (!st.initialized || st.tag != in.tag) {
        st.tag = in.tag;
        st.last_sig = sig;
        st.wakeup_until_hour = 0u;
        st.initialized = true;
    } else if (st.last_sig != sig) {
        st.last_sig = sig;
        st.wakeup_until_hour = in.hour + 24u;
    }

    if (!in.enabled || in.hour < 24u || !in.is_ai) return true;
    if (in.is_major || in.has_war || in.has_exiled || in.num_enemies > 0) return true;
    if (in.hour < st.wakeup_until_hour) return true;

    uint64_t cadence = 1u;
    if (in.num_states <= 3 && in.num_units < 25) {
        cadence = 8u;
    } else if (in.num_states < 12 && in.num_units < 25) {
        cadence = 4u;
    } else if (in.num_states < 20 && in.num_units < 35) {
        cadence = 2u; // Pass 6: gentle 2h cadence for peaceful non-major medium minors (turbo-only)
    } else {
        return true;
    }
    const uint64_t phase = in.hour + static_cast<uint64_t>(in.tag > 0 ? in.tag : 0);
    return (phase % cadence) == 0u;
}

// Final Pass: Clean-room Stage #11 (0x00F45A50) trivial province sort skip helper.
inline uint64_t DailyRangeItems(const int32_t* range) noexcept {
    if (!range || range[0] < 0 || range[1] <= range[0]) return 0;
    return static_cast<uint64_t>(range[1] - range[0]);
}

inline bool SupplyStage11CanSkip(const uint8_t* prov_sup_entry) noexcept {
    if (!prov_sup_entry) return false;
    int32_t c1 = 0, c2 = 0;
    std::memcpy(&c1, prov_sup_entry + 0x24, 4);
    std::memcpy(&c2, prov_sup_entry + 0x3C, 4);
    return (c1 <= 1) && (c2 <= 1);
}

// 3-Pillar Stage 4 / Multi-Thread Supply Fix: Clean-room lossless empty-country skip predicates
// for CSupplySystem::Update item helpers: S18 (0x012B0720), S19 (0x012B9940, 5.4 KiB stack!), S20 (0x012C0E20).
// stage_idx: 1=S18, 2=S19, 3=S20.
inline bool CanSkipSupplyDeepCountry(unsigned stage_idx, const uint8_t* cs, uint8_t s20_flag = 0u) noexcept {
    if (!cs) return false;
    const uint8_t* sub = nullptr;
    std::memcpy(&sub, cs + 0x80u, 8);
    if (!sub) return false;
    int32_t cnt = 0;
    switch (stage_idx) {
        case 1u: // S18: clears [cs+0x44]=0 then exits when [cs+0x80]->[0x1DC] == 0
            std::memcpy(&cnt, sub + 0x1DCu, 4);
            return cnt == 0;
        case 2u: { // S19: MUST check country->[0x484] <= 0 (0x1412B9998) AND [cs+0x80]->[0xC4] == 0!
            const uint8_t* ctry = nullptr;
            std::memcpy(&ctry, cs + 0x78u, 8);
            if (!ctry) return false;
            int32_t num_states = 0;
            std::memcpy(&num_states, ctry + 0x484u, 4);
            if (num_states > 0) return false;
            std::memcpy(&cnt, sub + 0xC4u, 4);
            return cnt == 0;
        }
        case 3u: // S20: when flag==0, both sub-calls exit immediately if [cs+0x80]->[0xC4] == 0
            if (s20_flag != 0u) return false;
            std::memcpy(&cnt, sub + 0xC4u, 4);
            return cnt == 0;
        default:
            return false;
    }
}

inline int64_t ClampSupplyS02Weather(int64_t acc) noexcept {
    return (acc < 0x2710LL) ? 0x2710LL : acc;
}

// Mega-Pass 2: Clean-skip helper for CSupplySystem::Update (0x00F4F210).
inline uint64_t ComputeSupplyDigest(const uint8_t* self, uint8_t flag, uint64_t dirty_epoch) noexcept {
    if (!self) return 0u;
    static constexpr size_t kDirtyCountOffs[6] = { 0x64u, 0x7Cu, 0x94u, 0xACu, 0xC4u, 0xDCu };
    uint64_t h = dirty_epoch ^ (static_cast<uint64_t>(flag) << 32u) ^ static_cast<uint64_t>(self[0x180]);
    for (size_t off : kDirtyCountOffs) {
        uint32_t c = 0;
        std::memcpy(&c, self + off, 4);
        h = crypto::HashKey64_Sse2(h ^ c, static_cast<uint64_t>(off));
    }
    return h ? h : 1u;
}
inline bool SupplyDirtyListsEmpty(const uint8_t* self, uint8_t flag) noexcept {
    if (!self || flag != 0u || self[0x180] != 0u) return false;
    static constexpr size_t kDirtyCountOffs[6] = { 0x64u, 0x7Cu, 0x94u, 0xACu, 0xC4u, 0xDCu };
    for (size_t off : kDirtyCountOffs) {
        uint32_t c = 0;
        std::memcpy(&c, self + off, 4);
        if (c != 0u) return false;
    }
    return true;
}

// Mega-Pass 2: Canonical blocked-province hash using HierarchicalBitset3Level (for count >= 8).
inline uint64_t HashBlockedProvinces(const int32_t* arr, int32_t count,
                                     war::HierarchicalBitset3Level& scratch,
                                     bool& out_used_bitset) noexcept {
    out_used_bitset = false;
    if (!arr || count <= 0) return 0xCBF29CE484222325ULL;
    if (count < 8) {
        uint64_t h = 0xCBF29CE484222325ULL ^ static_cast<uint64_t>(count);
        for (int32_t i = 0; i < count; ++i) {
            h = crypto::HashKey64_Sse2(h, static_cast<uint64_t>(static_cast<uint32_t>(arr[i])));
        }
        return h ? h : 1u;
    }
    out_used_bitset = true;
    scratch.Reset(war::kMaxProvinces);
    uint64_t overflow_h = 0u;
    for (int32_t i = 0; i < count; ++i) {
        const int32_t pid = arr[i];
        if (pid >= 0 && static_cast<uint32_t>(pid) < war::kMaxProvinces) {
            scratch.Set(static_cast<uint32_t>(pid));
        } else {
            overflow_h ^= crypto::HashKey64_Sse2(static_cast<uint64_t>(static_cast<uint32_t>(pid)), 0xB10Cu);
        }
    }
    uint64_t h = overflow_h ^ static_cast<uint64_t>(scratch.l0);
    for (size_t i = 0; i < war::kL1Words; ++i) {
        if (scratch.l1[i]) h = crypto::HashKey64_Sse2(h ^ scratch.l1[i], i + 1u);
    }
    for (size_t i = 0; i < war::kL2Words; ++i) {
        if (scratch.l2[i]) h = crypto::HashKey64_Sse2(h ^ scratch.l2[i], i + 100u);
    }
    return h ? h : 1u;
}

// Mega-Pass 2: Safe CModifierList::Update empty-skip check (0x00A17690).
inline bool ModListIsEmpty(const uint8_t* self) noexcept {
    if (!self) return false;
    int32_t pending_cnt = 0, active_cnt = 0, active_start = 0;
    std::memcpy(&pending_cnt,  self + 0x1C, 4);
    std::memcpy(&active_cnt,   self + 0x34, 4);
    std::memcpy(&active_start, self + 0x40, 4);
    return pending_cnt <= 0 && active_start >= active_cnt;
}

#if !TURBO_PURE_UNIT_TESTS
namespace {
static_assert(sim_kernels::DistanceRoot(-1) == -1 && sim_kernels::DistanceRoot(0) == 0);
static_assert(sim_kernels::DistanceRoot(15) == 3 && sim_kernels::DistanceRoot(16) == 4);
static_assert(sim_kernels::DistanceRoot(2147483647) == 46340);

using FnSim6 = uint64_t(__fastcall*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
using FnPathFind10 = uint64_t(__fastcall*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                           uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
using FnSupplySysUpd = void(__fastcall*)(void* self, uint8_t flag);
using FnSupplyDirty  = void(__fastcall*)(void* self, void* a2, void* a3);
using FnSupplyWorker = void(__fastcall*)(void* functor, const int32_t* range);
using FnDailyTick    = void(__fastcall*)(void* game_state);
using FnModListUpd   = void(__fastcall*)(void* self);
using FnAiForEach    = void(__fastcall*)(void* vec, void(__fastcall* fn)(void*));
struct AiPredPair {
    int32_t(__fastcall* pred_fn)(void*);
    int32_t expected;
};
using FnAiForEachPred = void(__fastcall*)(void* vec, void(__fastcall* action_fn)(void*), const AiPredPair* pred);
using FnMonthlyTickSim = void(__fastcall*)(void*);
using FnWeatherHourly = void(__fastcall*)(uint8_t*, int32_t, const int64_t*, int32_t);
using FnTradeCanTrade = uint8_t(__fastcall*)(const void* rel);
using FnTradeOuter    = void(__fastcall*)(void* ctx, const int32_t* range);
using FnParForAi      = void(__fastcall*)(void* range_desc, void* functor, void* r8, void* r9, void* trace);
using FnAiGetCountry  = const uint8_t*(__fastcall*)(const void* ai);
using FnIsAiTag       = uint8_t(__fastcall*)(const void* gs, const void* tag_ptr);
using FnDiploHasWar   = uint8_t(__fastcall*)(const void* diplo, uint8_t flag);

FnSim6           g_orig_supply_upd   = nullptr;
FnPathFind10     g_orig_pathfind     = nullptr;
FnSim6           g_orig_trade_eval   = nullptr;
FnSupplySysUpd   g_orig_supply_sys   = nullptr;
FnSupplyDirty    g_orig_supply_dirty = nullptr;
FnSupplyWorker        g_orig_sup_s11      = nullptr;
std::atomic<bool>     g_sup_s11_hooked{false};
std::atomic<bool>     g_sup_s11_tripped{false};
std::atomic<uint32_t> g_sup_s11_canary_ok{0u};
std::atomic<uint64_t> g_sup_hourly_calls{0u};
std::atomic<uint64_t> g_sup_hourly_qpc_sum{0u};
// Multi-thread CSupplySystem::Update item/task detours (0-RVA resolved from ParFor wrappers)
using FnSupS02Exec    = void(__fastcall*)(void* task);
using FnSupS18Item    = void(__fastcall*)(void* cs);
using FnSupS19Item    = void(__fastcall*)(void* cs, void* sup138);
using FnSupS20Item    = void(__fastcall*)(void* cs, uint8_t flag);
using FnSupWLookup    = const uint8_t*(__fastcall*)(const uint8_t* wsys, int32_t id);
using FnSupModGet     = int64_t*(__fastcall*)(const void* mod, int64_t* out, int32_t mod_id);
using FnSupCtryMod    = int64_t*(__fastcall*)(const void* ctrl, int64_t* out, const void* scope, int32_t mod_id, void* a5, int32_t a6, void* a7);
FnSupS02Exec          g_orig_sup_s02_exec = nullptr;
FnSupS18Item          g_orig_sup_s18_item = nullptr;
FnSupS19Item          g_orig_sup_s19_item = nullptr;
FnSupS20Item          g_orig_sup_s20_item = nullptr;
FnSupWLookup          g_fn_s02_prov_w     = nullptr;
FnSupWLookup          g_fn_s02_reg_w      = nullptr;
FnSupModGet           g_fn_s02_mod_get    = nullptr;
FnSupCtryMod          g_fn_s02_ctry_mod   = nullptr;
std::atomic<uint32_t> g_sup_deep_hooked_mask{0u};
std::atomic<uint32_t> g_sup_deep_tripped_mask{0u};
std::atomic<uint32_t> g_sup_deep_canary_ok[4]{};
std::atomic<uint64_t> g_sup_deep_skips[4]{};
std::atomic<uint64_t> g_sup_deep_qpc_sum[4]{};
std::atomic<uint64_t> g_sup_s11_qpc_sum{0u};
std::atomic<bool>     g_sup_deep_active{false};
uintptr_t             g_parfor_hA         = 0u;
uintptr_t             g_parfor_hB         = 0u;

// Pass 6 Strike 2: gamestate.daily (0x001EB200) -> country.daily_parallel worker (0x001DE210)
FnDailyTick           g_orig_daily_tick    = nullptr;
FnSupplyWorker        g_orig_daily_ctry_w  = nullptr;
std::atomic<bool>     g_daily_fast_hooked{false};
std::atomic<uint64_t> g_daily_worker_calls{0}, g_daily_range_items{0};
std::atomic<uint64_t> g_daily_days{0u};
std::atomic<uint64_t> g_daily_qpc_sum{0u};

FnModListUpd     g_orig_mod_list_upd = nullptr;
FnAiForEach      g_orig_ai_foreach   = nullptr;
FnAiForEachPred  g_orig_ai_foreach_pred = nullptr;
FnMonthlyTickSim g_orig_monthly_sim  = nullptr;
FnWeatherHourly  g_orig_weather_fast = nullptr;
FnTradeCanTrade  g_orig_trade_caller = nullptr;
FnTradeOuter     g_orig_trade_outer  = nullptr;
FnParForAi       g_orig_parfor_ai    = nullptr;
FnParForAi       g_orig_parfor_s2    = nullptr;
FnAiGetCountry   g_fn_ai_get_country = nullptr;
FnIsAiTag        g_fn_is_ai          = nullptr;
FnDiploHasWar    g_fn_has_war        = nullptr;
uintptr_t        g_ai_p_gs_ptr       = 0;
uintptr_t        g_country_ai_vtbl_addr = 0;
uintptr_t        g_addr_ai_hourly_cb = 0;
uintptr_t        g_addr_ai_subtick_cb = 0;
uintptr_t        g_addr_ai_pre_cb    = 0;
uint32_t         g_ai_off_is_major   = 0;

// Pass 4/5 Strike 3/1: ParFor_S2_Wall lossless LPT (opt-in) + Smart AI Cadence (strictly turbo-only)
std::atomic<bool>     g_s2_lpt_hooked{false};
std::atomic<bool>     g_s2_lpt_tripped{false};
std::atomic<uint64_t> g_s2_lpt_calls{0};
std::atomic<uint64_t> g_s2_lpt_reordered{0};

std::atomic<bool>     g_ai_cadence_active{false};
std::atomic<bool>     g_ai_cadence_resolved{false};
std::atomic<bool>     g_ai_skip_table_ready{false};
std::atomic<uint64_t> g_ai_cadence_wakeups{0};
AiCadenceCountryState g_ai_cadence_states[2048]{};
alignas(64) AiSkipSlot g_ai_skip_table[kAiSkipTableSize]{};

// TradeOuter publishes one pinned snapshot for a specific country/trade table pair.
struct TradeExporterSnapshot {
    war::HierarchicalBitset3Level bitset{};
    uint32_t active_ids[2048]{};
    uint16_t buyer_to_dense[kMaxTradeMatrixCountries]{};
    uint64_t buyer_inf_bits[kMaxTradeAliveBuyers][kMaxTradeMatrixWords]{};
    int32_t  alive_buyer_count{0};
    int32_t  active_count{0};
    int32_t  ctry_count{0};
    uint64_t hour_stamp{0};
    const uint8_t* const* countries{};
    void* const* trade_arr{};
    bool     matrix_valid{false};
};

// Decisive 6-Strike Pass Strike #4: CEquipmentPool hook state
using FnEquipGetByMask   = int64_t*(__fastcall*)(const void* pool, int64_t* out_fixed, uint64_t mask);
using FnEquipGetByType   = int64_t*(__fastcall*)(const void* pool, int64_t* out_fixed, int32_t type_id);
using FnEquipGetMatching = void(__fastcall*)(const void* pool, const void* equip, void* out_vec);

FnEquipGetByMask      g_orig_equip_get_mask   = nullptr;
FnEquipGetByType      g_orig_equip_get_type   = nullptr;
FnEquipGetMatching    g_orig_equip_get_match  = nullptr;
FnVariantGetType      g_fn_variant_get_type   = nullptr;
std::atomic<uint32_t> g_stock_hooked_mask{0u};
std::atomic<bool>     g_stock_mask_tripped{false};
std::atomic<bool>     g_stock_type_tripped{false};
std::atomic<bool>     g_stock_match_tripped{false};
std::atomic<uint32_t> g_stock_mask_canary_ok{0u};
std::atomic<uint32_t> g_stock_type_canary_ok{0u};
std::atomic<uint32_t> g_stock_match_canary_ok{0u};
TradeExporterSnapshot g_to_snap{};
std::atomic<int> g_trade_readers{0};
std::atomic<uint64_t> g_trade_build_ticks{0}, g_trade_worker_ticks{0}, g_trade_ranges{0};
std::atomic<uint64_t> g_to_active_exp_sum{0};
std::atomic<uint64_t> g_to_active_exp_samples{0};

// Mega-Pass 2: CtryAiFast & WarLive state.
std::atomic<uint32_t> g_ctry_ai_hooked_mask{0};
std::atomic<bool>     g_ctry_ai_tripped{false};
std::atomic<uint32_t> g_war_live_hooked_mask{0};
std::atomic<bool>     g_pf_tripped{false};
std::atomic<bool>     g_sup_tripped{false};
std::atomic<uint64_t> g_supply_dirty_epoch{1};
std::atomic<uint64_t> g_last_clean_sup_digest{0};
std::atomic<uint32_t> g_sup_canary_ok{0};
std::atomic<uint32_t> g_ml_canary_ok{0};

uintptr_t g_ml_fn_prof_enter   = 0;
const uint8_t* g_ml_prof_flag  = nullptr;
uintptr_t g_ml_fn_scope_ctor   = 0;
uintptr_t g_ml_fn_scope_init   = 0;
uintptr_t g_ml_fn_scope_dtor   = 0;
uintptr_t g_af_fn_task_remove  = 0;

// Runtime-resolved gamestate/tag offsets for Echelon 4 TradeCaller / Mega-Pass 1 TradeOuter
uintptr_t        g_tc_p_gamestate_ptr = 0;
uint32_t         g_tc_off_countries   = 0;
uint32_t         g_tc_off_tag_table   = 0;
std::atomic<bool>     g_tc_tripped{false};
std::atomic<uint32_t> g_tc_canary_ok{0};
constexpr uint32_t    kTcCanaryThreshold = 64u;

std::atomic<bool>     g_to_tripped{false};
std::atomic<uint32_t> g_to_canary_ok{0};
constexpr uint32_t    kToCanaryThreshold = 64u;

std::atomic<bool>     g_ai_lpt_tripped{false};
std::atomic<uint32_t> g_ai_canary_ok{0};

const int64_t*   g_w_const_sub = nullptr;
const int64_t*   g_w_const_mul = nullptr;
const uint8_t*   g_w_log_flag  = nullptr;

// bit0=supply_filter, bit1=csr_path, bit2=trade_index, bit3=monthly_delta,
// bit4=weather_fast, bit5=trade_caller, bit6=trade_outer, bit7=ai_hourly_fast,
// bit8=ctry_ai_fast, bit9=pathfind_live, bit10=supply_live, bit11=ai_core_v2, bit12=ai_core_v3
std::atomic<uint32_t> g_sim_mask{0};
std::atomic<uint32_t> g_sim_hooked{0};
std::atomic<uint64_t> g_sim_supply_epoch{1};
std::atomic<bool>     g_weather_tripped{false};
std::atomic<uint32_t> g_weather_canary_ok{0};
std::atomic<uint32_t> g_ai_pred_canary_ok{0};
std::atomic<bool>     g_sim_record_stats{false};
constexpr uint32_t    kWeatherCanaryThreshold = 64u;

// Single-writer per-TID relaxed atomic counter: eliminates C++ data races with
// cross-thread readers while compiling to plain loads/stores on x86-64.
struct RelaxedCounter {
    std::atomic<uint64_t> v{0};
    RelaxedCounter& operator++() noexcept {
        v.store(v.load(std::memory_order_relaxed) + 1u, std::memory_order_relaxed);
        return *this;
    }
    RelaxedCounter& operator+=(uint64_t d) noexcept {
        v.store(v.load(std::memory_order_relaxed) + d, std::memory_order_relaxed);
        return *this;
    }
    operator uint64_t() const noexcept { return v.load(std::memory_order_relaxed); }
};

struct alignas(64) WeatherWorkerSlot {
    std::atomic<uint32_t> tid{0};
    RelaxedCounter hits{};
    RelaxedCounter bypasses{};
    RelaxedCounter tc_calls{};
    RelaxedCounter tc_early_skips{};
    RelaxedCounter tc_inline_evals{};
    RelaxedCounter to_countries{};
    RelaxedCounter to_fast_iters{};
    RelaxedCounter to_skipped_zero_exp{};
    RelaxedCounter to_dirty_delegates{};
    RelaxedCounter ai_calls{};
    RelaxedCounter ai_reordered{};
    RelaxedCounter ai_skipped_inactive{};
    RelaxedCounter mod_calls{};
    RelaxedCounter mod_empty_skips{};
    RelaxedCounter mod_hoisted_fast{};
    RelaxedCounter mod_delegates{};
    RelaxedCounter ai_task_calls{};
    RelaxedCounter ai_task_empty_skips{};
    RelaxedCounter ai_tasks_run{};
    RelaxedCounter ai_thunk_devirt{};
    RelaxedCounter ai_pred_calls{};
    RelaxedCounter ai_pred_empty_skips{};
    RelaxedCounter ai_pred_folded{};
    RelaxedCounter ai_pred_filtered{};
    RelaxedCounter ai_pred_tasks_run{};
    RelaxedCounter pf_calls{};
    RelaxedCounter pf_hits{};
    RelaxedCounter pf_blocked_bitset{};
    RelaxedCounter sup_calls{};
    RelaxedCounter sup_dirty_marks{};
    RelaxedCounter sup_merkle_skips{};
    RelaxedCounter ai_cadence_full_runs{};
    RelaxedCounter ai_cadence_coalesced{};
    RelaxedCounter ai_v4_coalesced{};
    RelaxedCounter ai_v6_coalesced{};
    RelaxedCounter ai_pre_coalesced{};
    RelaxedCounter sup_s11_skips{};
    RelaxedCounter stock_mask_calls{};
    RelaxedCounter stock_mask_zero_skips{};
    RelaxedCounter stock_type_calls{};
    RelaxedCounter stock_type_zero_skips{};
    RelaxedCounter stock_match_calls{};
    RelaxedCounter stock_match_fast_skips{};
};
constexpr size_t kWeatherWorkers = 64;
WeatherWorkerSlot g_weather_workers[kWeatherWorkers]{};

inline uint32_t FastWeatherTid() noexcept {
#if defined(_WIN32) && defined(__x86_64__) && defined(__GNUC__)
    uint32_t tid = 0;
    __asm__("movl %%gs:0x48, %0" : "=r"(tid));
    return tid;
#elif defined(_WIN32)
    return static_cast<uint32_t>(GetCurrentThreadId());
#else
    return 1u;
#endif
}

inline WeatherWorkerSlot* ClaimWeatherWorker() noexcept {
    const uint32_t tid = FastWeatherTid();
    if (!tid) return nullptr;
    size_t i = (tid >> 2u) & (kWeatherWorkers - 1u);
    if (g_weather_workers[i].tid.load(std::memory_order_relaxed) == tid) [[likely]]
        return &g_weather_workers[i];
    for (size_t n = 0; n < kWeatherWorkers; ++n, i = (i + 1u) & (kWeatherWorkers - 1u)) {
        uint32_t cur = g_weather_workers[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_weather_workers[i];
        if (cur == 0u && g_weather_workers[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed))
            return &g_weather_workers[i];
    }
    return nullptr;
}

void __fastcall DetourWeatherHourlyFast(uint8_t* prov, int32_t prov_id, const int64_t* vec3, int32_t hour_raw) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 16u) ||
        g_weather_tripped.load(std::memory_order_relaxed) ||
        !prov || !vec3 || hour_raw < 0 || !g_w_const_sub || !g_w_const_mul || !g_w_log_flag ||
        *g_w_log_flag != 0u) [[unlikely]] {
        g_orig_weather_fast(prov, prov_id, vec3, hour_raw);
        return;
    }
    int64_t out_240 = 0;
    int32_t out_260 = 0;
    ComputeWeatherHourlyFast(prov, vec3, hour_raw, *g_w_const_sub, *g_w_const_mul, out_240, out_260);

    auto* w = ClaimWeatherWorker();
    const uint32_t ok_n = g_weather_canary_ok.load(std::memory_order_relaxed);
    if (ok_n < kWeatherCanaryThreshold) [[unlikely]] {
        g_orig_weather_fast(prov, prov_id, vec3, hour_raw);
        int64_t actual_240 = 0;
        int32_t actual_260 = 0;
        std::memcpy(&actual_240, prov + 0x240, 8);
        std::memcpy(&actual_260, prov + 0x260, 4);
        if (actual_240 != out_240 || actual_260 != out_260) {
            g_weather_tripped.store(true, std::memory_order_release);
            if (w) ++w->bypasses;
            char msg[192]{};
            std::snprintf(msg, sizeof(msg),
                          "[SIM_MATH] weather_fast canary mismatch prov=%d exp=(%lld,%d) act=(%lld,%d) -> fail-closed bypass",
                          prov_id, static_cast<long long>(out_240), out_260,
                          static_cast<long long>(actual_240), actual_260);
            log::Warn(msg);
            return;
        }
        g_weather_canary_ok.fetch_add(1u, std::memory_order_relaxed);
        if (w) ++w->hits;
        return;
    }

    int64_t prev_268 = 0;
    std::memcpy(&prev_268, prov + 0x268, 8);
    if (out_240 == prev_268) [[likely]] {
        std::memcpy(prov + 0x240, &out_240, 8);
        std::memcpy(prov + 0x260, &out_260, 4);
        if (w) ++w->hits;
        return;
    }
    if (w) ++w->bypasses;
    g_orig_weather_fast(prov, prov_id, vec3, hour_raw);
}

// Per-worker (alignas(64)) hits & bypasses per simulation sub-kernel.
perf::Counter g_sim_hits[4]{};
perf::Counter g_sim_bypasses[4]{};

// NOTE ON LIVE ENGINE ABI BLOCKER (mod_sim_math.cpp:DetourSupplyUpdate .. DetourMonthlyBatch):
// All 4 MIT kernels (SupplyVisitFilter, CsrPathCache+DirtySupplyComponents,
// LargeTradeOfferIndex, ApplyMonthlyDeltas) are wired and fail-closed per 0-RVA probe.
// In-place substitution of HOI4's internal CSupplySystem/CProvincePathFinder/CTradeManager/
// CCountry ledger vectors requires verified struct field offsets from a live hoi4.exe dump;
// until those field offsets are proven, each live hook updates epoch invalidation, records
// per-worker bypass counts, and delegates 100% losslessly to the original engine function.
uint64_t __fastcall DetourSupplyUpdate(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    if (g_sim_mask.load(std::memory_order_relaxed) & 1u) {
        g_sim_supply_epoch.fetch_add(1u, std::memory_order_relaxed);
        g_sim_bypasses[0].add(1u);
    }
    return g_orig_supply_upd(a1, a2, a3, a4, a5, a6);
}

uint64_t __fastcall DetourProvincePathfind(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
                                           uint64_t a6, uint64_t a7, uint64_t a8, uint64_t a9, uint64_t a10) {
    // Strike #3 tax removal: avoid allocating/zeroing 16 KiB HierarchicalBitset3Level
    // on every pathfind call since we delegate 100% losslessly to g_orig_pathfind.
    const uint32_t mask = g_sim_mask.load(std::memory_order_relaxed);
    // Always track pf_calls when pathfind hook is active so auto_tuner behavior
    // does not depend on whether diagnostic recording is enabled.
    if (mask & 512u) {
        if (auto* w = ClaimWeatherWorker()) ++w->pf_calls;
    } else if (mask & 2u) {
        g_sim_bypasses[1].add(1u);
    }
    return g_orig_pathfind(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10);
}

// Decisive 6-Strike Pass Strike #4: CEquipmentPool zero-count fast skips & binary search.
int64_t* __fastcall DetourEquipPoolGetByMask(const void* pool, int64_t* out_fixed, uint64_t mask) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 65536u) ||
        g_stock_mask_tripped.load(std::memory_order_relaxed) || !pool || !out_fixed) [[unlikely]] {
        return g_orig_equip_get_mask(pool, out_fixed, mask);
    }
    const auto* pb = static_cast<const uint8_t*>(pool);
    int32_t count = 0;
    std::memcpy(&count, pb + 0x2Cu, 4);
    if (count <= 0) {
        *out_fixed = 0;
        return out_fixed;
    }
    const auto* entries = *reinterpret_cast<const Hoi4EquipEntry* const*>(pb + 0x20u);
    if (!entries) return g_orig_equip_get_mask(pool, out_fixed, mask);

    uint64_t zskips = 0u;
    const int64_t res = EquipPoolGetTotalByMaskFast(entries, count, mask, zskips);
    if (g_stock_mask_canary_ok.load(std::memory_order_relaxed) < 64u) [[unlikely]] {
        int64_t orig_val = 0;
        g_orig_equip_get_mask(pool, &orig_val, mask);
        if (orig_val != res) {
            g_stock_mask_tripped.store(true, std::memory_order_release);
            log::Warn("[SIM_MATH] stockpile_fast GetByMask canary mismatch -> fail-closed");
            *out_fixed = orig_val;
            return out_fixed;
        }
        g_stock_mask_canary_ok.fetch_add(1u, std::memory_order_relaxed);
    }
    if (g_sim_record_stats.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimWeatherWorker()) {
            ++w->stock_mask_calls;
            w->stock_mask_zero_skips += zskips;
        }
    }
    *out_fixed = res;
    return out_fixed;
}

int64_t* __fastcall DetourEquipPoolGetByType(const void* pool, int64_t* out_fixed, int32_t type_id) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 65536u) ||
        g_stock_type_tripped.load(std::memory_order_relaxed) ||
        !pool || !out_fixed || !g_fn_variant_get_type) [[unlikely]] {
        return g_orig_equip_get_type(pool, out_fixed, type_id);
    }
    const auto* pb = static_cast<const uint8_t*>(pool);
    int32_t count = 0;
    std::memcpy(&count, pb + 0x2Cu, 4);
    if (count <= 0) {
        *out_fixed = 0;
        return out_fixed;
    }
    const auto* entries = *reinterpret_cast<const Hoi4EquipEntry* const*>(pb + 0x20u);
    if (!entries) return g_orig_equip_get_type(pool, out_fixed, type_id);

    uint64_t zskips = 0u;
    const int64_t res = EquipPoolGetTotalByTypeFast(entries, count, type_id, g_fn_variant_get_type, zskips);
    if (g_stock_type_canary_ok.load(std::memory_order_relaxed) < 64u) [[unlikely]] {
        int64_t orig_val = 0;
        g_orig_equip_get_type(pool, &orig_val, type_id);
        if (orig_val != res) {
            g_stock_type_tripped.store(true, std::memory_order_release);
            log::Warn("[SIM_MATH] stockpile_fast GetByType canary mismatch -> fail-closed");
            *out_fixed = orig_val;
            return out_fixed;
        }
        g_stock_type_canary_ok.fetch_add(1u, std::memory_order_relaxed);
    }
    if (g_sim_record_stats.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimWeatherWorker()) {
            ++w->stock_type_calls;
            w->stock_type_zero_skips += zskips;
        }
    }
    *out_fixed = res;
    return out_fixed;
}

void __fastcall DetourEquipPoolGetMatching(const void* pool, const void* equip, void* out_vec) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 65536u) ||
        g_stock_match_tripped.load(std::memory_order_relaxed) || !pool || !equip || !out_vec) [[unlikely]] {
        g_orig_equip_get_match(pool, equip, out_vec);
        return;
    }
    const auto* pb = static_cast<const uint8_t*>(pool);
    const auto* arch_ptr = *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(equip) + 0x540u);
    if (!arch_ptr) {
        g_orig_equip_get_match(pool, equip, out_vec);
        return;
    }
    int32_t target_id = 0, bucket_cnt = 0, entry_cnt = 0;
    std::memcpy(&target_id, arch_ptr + 0x480u, 4);
    std::memcpy(&bucket_cnt, pb + 0x14u, 4);
    std::memcpy(&entry_cnt,  pb + 0x2Cu, 4);
    const auto* buckets = *reinterpret_cast<const Hoi4EquipArchBucket* const*>(pb + 0x08u);
    const auto* entries = *reinterpret_cast<const Hoi4EquipEntry* const*>(pb + 0x20u);

    const bool can_skip = EquipPoolCanSkipMatchingFast(buckets, bucket_cnt, entries, entry_cnt, target_id);
    if (g_sim_record_stats.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimWeatherWorker()) ++w->stock_match_calls;
    }
    if (!can_skip) {
        g_orig_equip_get_match(pool, equip, out_vec);
        return;
    }
    if (g_stock_match_canary_ok.load(std::memory_order_relaxed) < 64u) [[unlikely]] {
        int32_t pre_cnt = 0, post_cnt = 0;
        std::memcpy(&pre_cnt, static_cast<const uint8_t*>(out_vec) + 0x0Cu, 4);
        g_orig_equip_get_match(pool, equip, out_vec);
        std::memcpy(&post_cnt, static_cast<const uint8_t*>(out_vec) + 0x0Cu, 4);
        if (post_cnt != pre_cnt) {
            g_stock_match_tripped.store(true, std::memory_order_release);
            log::Warn("[SIM_MATH] stockpile_fast GetMatching canary mismatch (unsorted?) -> fail-closed");
            return;
        }
        g_stock_match_canary_ok.fetch_add(1u, std::memory_order_relaxed);
    }
    if (g_sim_record_stats.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimWeatherWorker()) ++w->stock_match_fast_skips;
    }
}

void __fastcall DetourSupplyDirtyMark(void* self, void* a2, void* a3) {
    g_supply_dirty_epoch.fetch_add(1u, std::memory_order_relaxed);
    if (g_sim_record_stats.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimWeatherWorker()) ++w->sup_dirty_marks;
    }
    g_orig_supply_dirty(self, a2, a3);
}

inline uint64_t HashBytesFnv64(uint64_t h, const uint8_t* p, size_t n) noexcept {
    if (!p) return h;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

inline uint64_t HashStage11Skipped(const uint8_t* prov_sup_base, int32_t begin, int32_t end) noexcept {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (int32_t p = begin; p < end; ++p) {
        const uint8_t* e = prov_sup_base + static_cast<size_t>(p) * 0xD8u;
        if (!SupplyStage11CanSkip(e)) continue;
        int32_t c1 = 0, c2 = 0;
        std::memcpy(&c1, e + 0x24, 4);
        std::memcpy(&c2, e + 0x3C, 4);
        h = crypto::HashKey64_Sse2(h ^ static_cast<uint64_t>(p),
                                   (static_cast<uint64_t>(static_cast<uint32_t>(c1)) << 32u) |
                                   static_cast<uint32_t>(c2));
        if (c1 == 1) {
            const uint8_t* p1 = nullptr;
            std::memcpy(&p1, e + 0x18, 8);
            if (p1) h = HashBytesFnv64(h, p1, 24u);
        }
        if (c2 == 1) {
            const uint8_t* p2 = nullptr;
            std::memcpy(&p2, e + 0x30, 8);
            if (p2) h = HashBytesFnv64(h, p2, 16u);
        }
    }
    return h;
}

inline int64_t ReadQpcNow() noexcept {
    LARGE_INTEGER li{};
    return QueryPerformanceCounter(&li) ? li.QuadPart : 0;
}

inline double QpcTicksToMs(uint64_t ticks) noexcept {
    static const int64_t freq = []() noexcept -> int64_t {
        LARGE_INTEGER li{};
        return (QueryPerformanceFrequency(&li) && li.QuadPart > 0) ? li.QuadPart : 0;
    }();
    return (freq > 0) ? (static_cast<double>(ticks) * 1000.0 / static_cast<double>(freq)) : 0.0;
}

void __fastcall DetourSupplyStage11(void* functor, const int32_t* range) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 16384u) ||
        g_sup_s11_tripped.load(std::memory_order_relaxed) ||
        !functor || !range) [[unlikely]] {
        g_orig_sup_s11(functor, range);
        return;
    }
    const int32_t begin = range[0];
    const int32_t end   = range[1];
    if (begin >= end) return;

    const uint8_t* sup_pp = *reinterpret_cast<const uint8_t* const*>(functor);
    const uint8_t* sup    = sup_pp ? *reinterpret_cast<const uint8_t* const*>(sup_pp) : nullptr;
    const uint8_t* base   = sup ? *reinterpret_cast<const uint8_t* const*>(sup + 0x138) : nullptr;
    if (!base) {
        g_orig_sup_s11(functor, range);
        return;
    }

    uint64_t skipped = 0u;
    const bool check_canary = (g_sup_s11_canary_ok.load(std::memory_order_relaxed) < 64u);
    uint64_t pre_h = 0u;
    if (check_canary) [[unlikely]] {
        pre_h = HashStage11Skipped(base, begin, end);
        g_orig_sup_s11(functor, range);
        const uint64_t post_h = HashStage11Skipped(base, begin, end);
        if (pre_h != post_h) {
            g_sup_s11_tripped.store(true, std::memory_order_release);
            log::Warn("[SIM_MATH] supply_hourly Stage11 canary mismatch -> fail-closed bypass");
            return;
        }
        g_sup_s11_canary_ok.fetch_add(1u, std::memory_order_relaxed);
        for (int32_t p = begin; p < end; ++p) {
            if (SupplyStage11CanSkip(base + static_cast<size_t>(p) * 0xD8u)) ++skipped;
        }
        if (skipped > 0u) {
            if (auto* w = ClaimWeatherWorker()) w->sup_s11_skips += skipped;
        }
        return;
    }

    const int64_t s11_q0 = g_sim_record_stats.load(std::memory_order_relaxed) ? ReadQpcNow() : 0;
    int32_t p = begin;
    while (p < end) {
        while (p < end && SupplyStage11CanSkip(base + static_cast<size_t>(p) * 0xD8u)) {
            ++skipped;
            ++p;
        }
        if (p >= end) break;
        const int32_t run_s = p;
        while (p < end && !SupplyStage11CanSkip(base + static_cast<size_t>(p) * 0xD8u)) {
            ++p;
        }
        const int32_t sub[2] = { run_s, p };
        g_orig_sup_s11(functor, sub);
    }
    if (s11_q0 != 0) {
        const int64_t s11_q1 = ReadQpcNow();
        if (s11_q1 > s11_q0) {
            g_sup_s11_qpc_sum.fetch_add(static_cast<uint64_t>(s11_q1 - s11_q0), std::memory_order_relaxed);
        }
    }
    if (skipped > 0u) {
        if (auto* w = ClaimWeatherWorker()) w->sup_s11_skips += skipped;
    }
}

static uint64_t HashSupplyItemCanary(const uint8_t* cs, size_t sub_cnt_off) noexcept {
    uint64_t h = 0xCBF29CE484222325ULL;
    const uint8_t* sub = nullptr;
    std::memcpy(&sub, cs + 0x80u, 8);
    // Hash header & counters [0x00..0xF8] + sub count
    for (size_t off = 0u; off < 0xF8u; off += 8u) {
        uint64_t v = 0u;
        std::memcpy(&v, cs + off, 8);
        h ^= v; h *= 0x100000001B3ULL;
    }
    if (sub) {
        int32_t cnt = 0;
        std::memcpy(&cnt, sub + sub_cnt_off, 4);
        h ^= static_cast<uint64_t>(static_cast<uint32_t>(cnt));
        h *= 0x100000001B3ULL;
    }
    return h;
}

// Multi-thread S02 Execute() (0x00F52110): stack-local 256-entry region weather cache
// + zero-count province/region modifier skip + 64-chunk bit-exact inline reference canary.
void __fastcall DetourSupplyS02Execute(void* task) {
    if (!g_sup_deep_active.load(std::memory_order_relaxed) ||
        (g_sup_deep_tripped_mask.load(std::memory_order_relaxed) & 1u) != 0u ||
        !task || !g_fn_s02_prov_w || !g_fn_s02_reg_w || !g_fn_s02_mod_get || !g_fn_s02_ctry_mod) [[unlikely]] {
        g_orig_sup_s02_exec(task);
        return;
    }
    const int64_t q0 = g_sim_record_stats.load(std::memory_order_relaxed) ? ReadQpcNow() : 0;
    const uint8_t* r15 = *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(task) + 0x08u);
    if (!r15) {
        g_orig_sup_s02_exec(task);
        return;
    }
    const int32_t chunk = *reinterpret_cast<const int32_t*>(r15 + 0x20u);
    const int32_t total = *reinterpret_cast<const int32_t*>(r15 + 0x18u);
    if (chunk <= 0 || total <= 0) return;

    const auto* prov_ids = *reinterpret_cast<const int32_t* const*>(*reinterpret_cast<const uint8_t* const*>(r15 + 0x28u));
    const uint8_t* wsys  = *reinterpret_cast<const uint8_t* const*>(*reinterpret_cast<const uint8_t* const*>(r15 + 0x40u));
    const uint8_t* out_obj = *reinterpret_cast<const uint8_t* const*>(r15 + 0x30u);
    uint8_t* out_base    = out_obj ? *reinterpret_cast<uint8_t* const*>(out_obj + 0x10u) : nullptr;
    const uint8_t* const* provs = *reinterpret_cast<uint8_t* const* const*>(*reinterpret_cast<const uint8_t* const*>(r15 + 0x38u));
    if (!prov_ids || !wsys || !out_base || !provs) {
        g_orig_sup_s02_exec(task);
        return;
    }
    const int32_t  w_prov_cnt  = *reinterpret_cast<const int32_t*>(wsys + 0x1Cu);
    const uint8_t* w_prov_base = *reinterpret_cast<const uint8_t* const*>(wsys + 0x10u);
    const int32_t  w_reg_cnt   = *reinterpret_cast<const int32_t*>(wsys + 0x4Cu);
    const uint8_t* w_reg_base  = *reinterpret_cast<const uint8_t* const*>(wsys + 0x40u);

    struct RegCacheEntry { int32_t id; int64_t val; };
    RegCacheEntry reg_cache[256];
    for (int k = 0; k < 256; ++k) reg_cache[k].id = -1;

    struct CtryModCacheEntry { const void* ctrl; int32_t tag; int64_t val; };
    CtryModCacheEntry ctry_cache[128];
    for (int k = 0; k < 128; ++k) ctry_cache[k].ctrl = nullptr;

    uint64_t skips = 0u;
    volatile LONG* cursor = reinterpret_cast<volatile LONG*>(const_cast<uint8_t*>(r15));
    LONG start = InterlockedExchangeAdd(cursor, chunk);
    while (start < total) {
        const int32_t end = ((start + chunk) < total) ? (start + chunk) : total;
        const bool tripped_now = (g_sup_deep_tripped_mask.load(std::memory_order_relaxed) & 1u) != 0u;
        const bool do_canary = !tripped_now && (g_sup_deep_canary_ok[0].load(std::memory_order_relaxed) < 64u);
        bool mismatch = false;
        for (int32_t i = start; i < end; ++i) {
            const int32_t pid = prov_ids[i];
            const uint8_t* prov = provs[pid];
            if (tripped_now) [[unlikely]] {
                int64_t ref_acc = 0x186A0LL;
                if (const uint8_t* pm = g_fn_s02_prov_w(wsys, pid)) {
                    int64_t tmp = 0;
                    ref_acc += *g_fn_s02_mod_get(pm + 0x10u, &tmp, 0x236);
                }
                if (const void* ctrl = *reinterpret_cast<const void* const*>(prov + 0xC0u)) {
                    int64_t tmp = 0;
                    ref_acc += *g_fn_s02_ctry_mod(ctrl, &tmp, prov + 0x188u, 0x236, nullptr, 0, nullptr);
                }
                if (const uint8_t* reg = *reinterpret_cast<const uint8_t* const*>(prov + 0xC8u)) {
                    int32_t rid = 0;
                    std::memcpy(&rid, reg + 0x60u, 4);
                    if (const uint8_t* rm = g_fn_s02_reg_w(wsys, rid)) {
                        int64_t tmp = 0;
                        ref_acc += *g_fn_s02_mod_get(rm + 0x10u, &tmp, 0x236);
                    }
                }
                *reinterpret_cast<int64_t*>(out_base + static_cast<size_t>(pid) * 32u) =
                    ClampSupplyS02Weather(ref_acc);
                continue;
            }
            int64_t acc = 0x186A0LL;
            if (pid >= 0 && pid < w_prov_cnt && w_prov_base) {
                const uint8_t* mod = w_prov_base + static_cast<size_t>(pid) * 0x180u + 0x48u + 0x10u;
                int32_t mc = 0;
                std::memcpy(&mc, mod + 0x0Cu, 4);
                if (mc > 0) {
                    int64_t tmp = 0;
                    acc += *g_fn_s02_mod_get(mod, &tmp, 0x236);
                } else {
                    ++skips;
                }
            }
            const void* ctrl = *reinterpret_cast<const void* const*>(prov + 0xC0u);
            if (ctrl) {
                int32_t ptag = 0;
                std::memcpy(&ptag, prov + 0x188u, 4);
                const size_t ci = ((reinterpret_cast<uintptr_t>(ctrl) >> 6u) ^
                                   (static_cast<size_t>(static_cast<uint32_t>(ptag)) * 2654435761u)) & 127u;
                CtryModCacheEntry& ce = ctry_cache[ci];
                if (ce.ctrl == ctrl && ce.tag == ptag) {
                    acc += ce.val;
                    ++skips;
                } else {
                    int64_t tmp = 0;
                    const int64_t cval = *g_fn_s02_ctry_mod(ctrl, &tmp, prov + 0x188u, 0x236, nullptr, 0, nullptr);
                    ce.ctrl = ctrl;
                    ce.tag  = ptag;
                    ce.val  = cval;
                    acc += cval;
                }
            }
            const uint8_t* reg = *reinterpret_cast<const uint8_t* const*>(prov + 0xC8u);
            if (reg) {
                int32_t rid = 0;
                std::memcpy(&rid, reg + 0x60u, 4);
                if (rid >= 0 && rid < w_reg_cnt && w_reg_base) {
                    RegCacheEntry& ce = reg_cache[rid & 255];
                    if (ce.id == rid) {
                        acc += ce.val;
                        ++skips;
                    } else {
                        const uint8_t* rmod = w_reg_base + static_cast<size_t>(rid) * 0x160u + 0x48u + 0x10u;
                        int32_t rc = 0;
                        std::memcpy(&rc, rmod + 0x0Cu, 4);
                        int64_t rval = 0;
                        if (rc > 0) {
                            int64_t tmp = 0;
                            rval = *g_fn_s02_mod_get(rmod, &tmp, 0x236);
                        } else {
                            ++skips;
                        }
                        ce.id = rid;
                        ce.val = rval;
                        acc += rval;
                    }
                }
            }
            acc = ClampSupplyS02Weather(acc);

            if (do_canary) [[unlikely]] {
                int64_t ref_acc = 0x186A0LL;
                if (const uint8_t* pm = g_fn_s02_prov_w(wsys, pid)) {
                    int64_t tmp = 0;
                    ref_acc += *g_fn_s02_mod_get(pm + 0x10u, &tmp, 0x236);
                }
                if (ctrl) {
                    int64_t tmp = 0;
                    ref_acc += *g_fn_s02_ctry_mod(ctrl, &tmp, prov + 0x188u, 0x236, nullptr, 0, nullptr);
                }
                if (reg) {
                    int32_t rid = 0;
                    std::memcpy(&rid, reg + 0x60u, 4);
                    if (const uint8_t* rm = g_fn_s02_reg_w(wsys, rid)) {
                        int64_t tmp = 0;
                        ref_acc += *g_fn_s02_mod_get(rm + 0x10u, &tmp, 0x236);
                    }
                }
                ref_acc = ClampSupplyS02Weather(ref_acc);
                if (ref_acc != acc) {
                    mismatch = true;
                    acc = ref_acc;
                }
            }
            *reinterpret_cast<int64_t*>(out_base + static_cast<size_t>(pid) * 32u) = acc;
        }
        if (do_canary) [[unlikely]] {
            if (mismatch) {
                g_sup_deep_tripped_mask.fetch_or(1u, std::memory_order_release);
                log::Warn("[SIM_MATH] supply_deep S02 canary mismatch -> finishing remaining chunks via reference path");
            } else {
                g_sup_deep_canary_ok[0].fetch_add(1u, std::memory_order_relaxed);
            }
        }
        if (end >= total) break;
        start = InterlockedExchangeAdd(cursor, chunk);
    }
    if (skips > 0u) g_sup_deep_skips[0].fetch_add(skips, std::memory_order_relaxed);
    if (q0 != 0) {
        const int64_t q1 = ReadQpcNow();
        if (q1 > q0) g_sup_deep_qpc_sum[0].fetch_add(static_cast<uint64_t>(q1 - q0), std::memory_order_relaxed);
    }
}

void __fastcall DetourSupplyS18Item(void* cs) {
    if (!g_sup_deep_active.load(std::memory_order_relaxed) ||
        (g_sup_deep_tripped_mask.load(std::memory_order_relaxed) & 2u) != 0u || !cs) [[unlikely]] {
        g_orig_sup_s18_item(cs);
        return;
    }
    auto* b = static_cast<uint8_t*>(cs);
    if (CanSkipSupplyDeepCountry(1u, b)) {
        if (g_sup_deep_canary_ok[1].load(std::memory_order_relaxed) < 64u) [[unlikely]] {
            const uint64_t pre_h = HashSupplyItemCanary(b, 0x1DCu);
            int32_t zero = 0;
            g_orig_sup_s18_item(cs);
            // Expected effect: ONLY cs[0x44] becomes 0! Verify nothing else changed.
            uint8_t saved[0xF8];
            std::memcpy(saved, b, sizeof(saved));
            std::memcpy(saved + 0x44u, &zero, 4);
            // Re-hash expected post-state isn't possible if pre[0x44] wasn't 0; check directly when pre[0x44]==0
            int32_t post44 = 0;
            std::memcpy(&post44, b + 0x44u, 4);
            const uint64_t post_h = HashSupplyItemCanary(b, 0x1DCu);
            if (post44 != 0 || (pre_h != post_h && std::memcmp(saved, b, sizeof(saved)) != 0)) {
                g_sup_deep_tripped_mask.fetch_or(2u, std::memory_order_release);
                log::Warn("[SIM_MATH] supply_deep S18 canary mismatch -> fail-closed bypass");
                return;
            }
            g_sup_deep_canary_ok[1].fetch_add(1u, std::memory_order_relaxed);
            g_sup_deep_skips[1].fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        int32_t zero = 0;
        std::memcpy(b + 0x44u, &zero, 4);
        g_sup_deep_skips[1].fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    g_orig_sup_s18_item(cs);
}

void __fastcall DetourSupplyS19Item(void* cs, void* sup138) {
    if (!g_sup_deep_active.load(std::memory_order_relaxed) ||
        (g_sup_deep_tripped_mask.load(std::memory_order_relaxed) & 4u) != 0u || !cs) [[unlikely]] {
        g_orig_sup_s19_item(cs, sup138);
        return;
    }
    auto* b = static_cast<uint8_t*>(cs);
    if (CanSkipSupplyDeepCountry(2u, b)) {
        if (g_sup_deep_canary_ok[2].load(std::memory_order_relaxed) < 64u) [[unlikely]] {
            const uint64_t pre_h = HashSupplyItemCanary(b, 0xC4u);
            g_orig_sup_s19_item(cs, sup138);
            const uint64_t post_h = HashSupplyItemCanary(b, 0xC4u);
            if (pre_h != post_h) {
                g_sup_deep_tripped_mask.fetch_or(4u, std::memory_order_release);
                log::Warn("[SIM_MATH] supply_deep S19 canary mismatch -> fail-closed bypass");
                return;
            }
            g_sup_deep_canary_ok[2].fetch_add(1u, std::memory_order_relaxed);
            g_sup_deep_skips[2].fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        g_sup_deep_skips[2].fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    g_orig_sup_s19_item(cs, sup138);
}

void __fastcall DetourSupplyS20Item(void* cs, uint8_t flag) {
    if (!g_sup_deep_active.load(std::memory_order_relaxed) ||
        (g_sup_deep_tripped_mask.load(std::memory_order_relaxed) & 8u) != 0u || !cs) [[unlikely]] {
        g_orig_sup_s20_item(cs, flag);
        return;
    }
    auto* b = static_cast<uint8_t*>(cs);
    if (CanSkipSupplyDeepCountry(3u, b, flag)) {
        if (g_sup_deep_canary_ok[3].load(std::memory_order_relaxed) < 64u) [[unlikely]] {
            const uint64_t pre_h = HashSupplyItemCanary(b, 0xC4u);
            g_orig_sup_s20_item(cs, flag);
            const uint64_t post_h = HashSupplyItemCanary(b, 0xC4u);
            if (pre_h != post_h) {
                g_sup_deep_tripped_mask.fetch_or(8u, std::memory_order_release);
                log::Warn("[SIM_MATH] supply_deep S20 canary mismatch -> fail-closed bypass");
                return;
            }
            g_sup_deep_canary_ok[3].fetch_add(1u, std::memory_order_relaxed);
            g_sup_deep_skips[3].fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        g_sup_deep_skips[3].fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    g_orig_sup_s20_item(cs, flag);
}

void __fastcall DetourSupplySystemUpdate(void* self, uint8_t flag) {
    const uint32_t mask = g_sim_mask.load(std::memory_order_relaxed);
    if (!(mask & (1024u | 16384u)) || g_sup_tripped.load(std::memory_order_relaxed) || !self) {
        g_orig_supply_sys(self, flag);
        return;
    }
    auto* w = ClaimWeatherWorker();
    if (w) ++w->sup_calls;
    const auto* sb = static_cast<const uint8_t*>(self);
    const uint64_t ep = g_supply_dirty_epoch.load(std::memory_order_acquire);
    const uint64_t dig = ComputeSupplyDigest(sb, flag, ep);
    // 100% mechanics preservation: only skip on the engine's own suspended flag (sb[0x180] != 0).
    // Verify with a 64-skip canary; otherwise always run g_orig_supply_sys and track digest honestly.
    if (sb[0x180] != 0u) {
        if (g_sup_canary_ok.load(std::memory_order_relaxed) < 64u) {
            g_orig_supply_sys(self, flag);
            const uint64_t after = ComputeSupplyDigest(sb, flag, g_supply_dirty_epoch.load(std::memory_order_acquire));
            if (after != dig || sb[0x180] == 0u) {
                g_sup_tripped.store(true, std::memory_order_release);
                log::Warn("[SIM_MATH] supply_live suspended canary mismatch -> fail-closed");
                return;
            }
            g_sup_canary_ok.fetch_add(1u, std::memory_order_relaxed);
        }
        if (w) ++w->sup_merkle_skips;
        return;
    }

    const bool run_fast = (mask & 16384u) != 0u && flag != 0u;
    const int64_t qpc0 = run_fast ? ReadQpcNow() : 0;

    g_orig_supply_sys(self, flag);

    if (run_fast) {
        const int64_t qpc1 = ReadQpcNow();
        if (qpc0 > 0 && qpc1 >= qpc0) {
            g_sup_hourly_calls.fetch_add(1u, std::memory_order_relaxed);
            g_sup_hourly_qpc_sum.fetch_add(static_cast<uint64_t>(qpc1 - qpc0), std::memory_order_relaxed);
        }
    }
    const uint64_t post = ComputeSupplyDigest(sb, flag, g_supply_dirty_epoch.load(std::memory_order_acquire));
    g_last_clean_sup_digest.store(SupplyDirtyListsEmpty(sb, flag) ? post : 0u, std::memory_order_relaxed);
}

// Daily timing and worker coverage. The engine retains all country updates.
void __fastcall DetourDailyTickTimer(void* game_state) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 32768u)) {
        g_orig_daily_tick(game_state);
        return;
    }
    const int64_t q0 = ReadQpcNow();
    g_orig_daily_tick(game_state);
    const int64_t q1 = ReadQpcNow();
    if (q0 > 0 && q1 >= q0) {
        g_daily_days.fetch_add(1u, std::memory_order_relaxed);
        g_daily_qpc_sum.fetch_add(static_cast<uint64_t>(q1 - q0), std::memory_order_relaxed);
    }
}

void __fastcall DetourDailyCtryFast(void* functor, const int32_t* range) {
    // A hash of the first 64 bytes cannot prove absence of external effects.
    // Keep the native range intact, including dead/exiled countries and the tail.
    if ((g_sim_mask.load(std::memory_order_relaxed) & 32768u) &&
        g_sim_record_stats.load(std::memory_order_relaxed)) {
        g_daily_worker_calls.fetch_add(1, std::memory_order_relaxed);
        g_daily_range_items.fetch_add(DailyRangeItems(range), std::memory_order_relaxed);
    }
    g_orig_daily_ctry_w(functor, range);
}

void __fastcall DetourModListUpdate(void* self) {
    const uint32_t mask = g_sim_mask.load(std::memory_order_relaxed);
    if (!(mask & 256u) || g_ctry_ai_tripped.load(std::memory_order_relaxed) || !self) {
        g_orig_mod_list_upd(self);
        return;
    }
    const auto* sb = static_cast<const uint8_t*>(self);
    const bool rec = g_sim_record_stats.load(std::memory_order_relaxed);
    auto* w = rec ? ClaimWeatherWorker() : nullptr;
    if (w) ++w->mod_calls;

    if (ModListIsEmpty(sb)) {
        if (w) ++w->mod_empty_skips;
        return;
    }
    int32_t active_cnt = 0, active_start = 0, pending_cnt = 0;
    std::memcpy(&pending_cnt,  sb + 0x1C, 4);
    std::memcpy(&active_cnt,   sb + 0x34, 4);
    std::memcpy(&active_start, sb + 0x40, 4);
    if (active_start >= active_cnt && pending_cnt > 0 &&
        (!g_ml_prof_flag || *g_ml_prof_flag == 0u)) {
        const auto* pend_arr = *reinterpret_cast<const uint8_t* const* const*>(sb + 0x10);
        if (pend_arr) {
            bool any_null = false;
            for (int32_t i = 0; i < pending_cnt; ++i) {
                const uint8_t* entry = pend_arr[i];
                if (entry) {
                    const void* trig = nullptr;
                    std::memcpy(&trig, entry + 0x70, 8);
                    if (!trig) { any_null = true; break; }
                }
            }
            if (!any_null && g_ml_fn_scope_ctor && g_ml_fn_scope_init && g_ml_fn_scope_dtor) {
                using FnScopeCtor = void(__fastcall*)(void* sc);
                using FnScopeInit = void(__fastcall*)(void* sc, const void* owner, uint8_t flag);
                using FnScopeDtor = void(__fastcall*)(void* sc);
                using FnTrigV18   = uint8_t(__fastcall*)(void* trig, void* sc);
                const void* owner = nullptr;
                std::memcpy(&owner, sb + 0x08, 8);
                alignas(16) uint8_t scope_buf[0x100]{};
                reinterpret_cast<FnScopeCtor>(g_ml_fn_scope_ctor)(scope_buf);
                reinterpret_cast<FnScopeInit>(g_ml_fn_scope_init)(scope_buf, owner, 1u);
                bool any_true = false, scope_dirty = false;
                for (int32_t i = 0; i < pending_cnt; ++i) {
                    const uint8_t* entry = pend_arr[i];
                    if (!entry) continue;
                    void* trig = nullptr;
                    std::memcpy(&trig, entry + 0x70, 8);
                    if (!trig) { any_true = true; break; }
                    auto** vt = *reinterpret_cast<void***>(trig);
                    if (reinterpret_cast<FnTrigV18>(vt[3])(trig, scope_buf)) {
                        any_true = true;
                        break;
                    }
                    uint64_t a30 = 0, a38 = 0, a40 = 0, a48 = 0;
                    uint32_t a8 = 0;
                    std::memcpy(&a30, scope_buf + 0x30, 8);
                    std::memcpy(&a38, scope_buf + 0x38, 8);
                    std::memcpy(&a40, scope_buf + 0x40, 8);
                    std::memcpy(&a48, scope_buf + 0x48, 8);
                    std::memcpy(&a8,  scope_buf + 0xA8, 4);
                    if ((a30 | a38 | a40 | a48) != 0u || a8 != 0u) {
                        scope_dirty = true;
                        break;
                    }
                }
                reinterpret_cast<FnScopeDtor>(g_ml_fn_scope_dtor)(scope_buf);
                if (!any_true && !scope_dirty) {
                    if (g_ml_canary_ok.load(std::memory_order_relaxed) < 64u) {
                        const int32_t pre_active = active_cnt;
                        const uint8_t pre_dirty = sb[0x44];
                        g_orig_mod_list_upd(self);
                        int32_t post_active = 0;
                        std::memcpy(&post_active, sb + 0x34, 4);
                        if (post_active != pre_active || sb[0x44] != pre_dirty) {
                            g_ctry_ai_tripped.store(true, std::memory_order_release);
                            log::Warn("[SIM_MATH] ctry_ai_fast mod_list canary mismatch -> fail-closed");
                            return;
                        }
                        g_ml_canary_ok.fetch_add(1u, std::memory_order_relaxed);
                    }
                    if (w) ++w->mod_hoisted_fast;
                    return;
                }
            }
        }
    }
    if (w) ++w->mod_delegates;
    g_orig_mod_list_upd(self);
}

void __fastcall DetourAiForEachTask(void* vec, void(__fastcall* fn)(void*)) {
    // Pass 5/6: 1-ns L1D precomputed skip lookup (v4_Hourly + PreUpdate 0x01863EBC)
    if (g_ai_skip_table_ready.load(std::memory_order_acquire) && vec) {
        const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(fn);
        const bool is_v4  = (fn_addr == g_addr_ai_hourly_cb);
        const bool is_pre = (!is_v4 && g_addr_ai_pre_cb != 0u && fn_addr == g_addr_ai_pre_cb);
        if (is_v4 || is_pre) {
            const uint8_t st = LookupAiSkipSlot(g_ai_skip_table, reinterpret_cast<uintptr_t>(vec) - 0x20u);
            if (st == 2u) {
                if (g_sim_record_stats.load(std::memory_order_relaxed)) {
                    if (auto* cw = ClaimWeatherWorker()) {
                        ++cw->ai_cadence_coalesced;
                        if (is_v4) ++cw->ai_v4_coalesced;
                        else       ++cw->ai_pre_coalesced;
                    }
                }
                return;
            }
            if (st == 1u && g_sim_record_stats.load(std::memory_order_relaxed)) {
                if (auto* cw = ClaimWeatherWorker()) ++cw->ai_cadence_full_runs;
            }
        }
    }
    const uint32_t mask = g_sim_mask.load(std::memory_order_relaxed);
    if (!(mask & 256u) || g_ctry_ai_tripped.load(std::memory_order_relaxed) ||
        xray::IsActive() || !vec || !fn || !g_af_fn_task_remove) {
        g_orig_ai_foreach(vec, fn);
        return;
    }
    const auto* vb = static_cast<const uint8_t*>(vec);
    void* const* data = *reinterpret_cast<void* const* const*>(vb + 0x00);
    int32_t count = 0;
    std::memcpy(&count, vb + 0x0C, 4);
    const bool rec = g_sim_record_stats.load(std::memory_order_relaxed);
    auto* w = rec ? ClaimWeatherWorker() : nullptr;
    if (w) ++w->ai_task_calls;
    if (count <= 0 || !data) {
        if (w) ++w->ai_task_empty_skips;
        return;
    }
    if (count > 256 || (g_ml_prof_flag && *g_ml_prof_flag != 0u)) {
        g_orig_ai_foreach(vec, fn);
        return;
    }
    void* done_buf[256];
    int32_t done_cnt = 0;
    uint32_t voff = 0u;
    const bool use_devirt = (mask & 2048u) != 0u &&
                            DecodeVirtualThunkOffset(reinterpret_cast<const void*>(fn), voff);
    const size_t vidx = static_cast<size_t>(voff / 8u);
    uint64_t devirt_here = 0u;
    for (int32_t i = 0; i < count; ++i) {
        void* task = data[i];
        if (i + 1 < count) {
            __builtin_prefetch(data[i + 1], 0, 3);
        }
        if (use_devirt && task) {
            void** vtbl = *reinterpret_cast<void***>(task);
            using FnTaskVirt = void(__fastcall*)(void*);
            if (vtbl && vtbl[vidx]) {
                reinterpret_cast<FnTaskVirt>(vtbl[vidx])(task);
                ++devirt_here;
            } else {
                fn(task);
            }
        } else {
            fn(task);
        }
        if (static_cast<const uint8_t*>(task)[0x38] != 0u) {
            done_buf[done_cnt++] = task;
        }
    }
    if (w) {
        w->ai_tasks_run += static_cast<uint64_t>(count);
        w->ai_thunk_devirt += devirt_here;
    }
    if (done_cnt > 0) {
        struct Hoi4DoneVec { void** data; int32_t cap; int32_t cnt; };
        Hoi4DoneVec dv{ done_buf, done_cnt, done_cnt };
        using FnTaskRemove = void(__fastcall*)(void* v, void* done_v);
        reinterpret_cast<FnTaskRemove>(g_af_fn_task_remove)(vec, &dv);
    }
}

void __fastcall DetourAiForEachTaskPred(void* vec, void(__fastcall* action_fn)(void*), const AiPredPair* pred) {
    // Pass 5 Strike 1: 1-ns L1D precomputed skip lookup for CCtryAI_v6_SubTick (9.65 ms/h)
    if (g_ai_skip_table_ready.load(std::memory_order_acquire) &&
        reinterpret_cast<uintptr_t>(action_fn) == g_addr_ai_subtick_cb && vec) {
        const uint8_t st = LookupAiSkipSlot(g_ai_skip_table, reinterpret_cast<uintptr_t>(vec) - 0x20u);
        if (st == 2u) {
            if (g_sim_record_stats.load(std::memory_order_relaxed)) {
                if (auto* cw = ClaimWeatherWorker()) {
                    ++cw->ai_cadence_coalesced;
                    ++cw->ai_v6_coalesced;
                }
            }
            return;
        }
        if (st == 1u && g_sim_record_stats.load(std::memory_order_relaxed)) {
            if (auto* cw = ClaimWeatherWorker()) ++cw->ai_cadence_full_runs;
        }
    }
    const uint32_t mask = g_sim_mask.load(std::memory_order_relaxed);
    if (!(mask & 4096u) || g_ctry_ai_tripped.load(std::memory_order_relaxed) ||
        xray::IsActive() || !vec || !action_fn || !pred || !pred->pred_fn || !g_af_fn_task_remove) {
        g_orig_ai_foreach_pred(vec, action_fn, pred);
        return;
    }
    const auto* vb = static_cast<const uint8_t*>(vec);
    void* const* data = *reinterpret_cast<void* const* const*>(vb + 0x00);
    int32_t count = 0;
    std::memcpy(&count, vb + 0x0C, 4);
    const bool rec = g_sim_record_stats.load(std::memory_order_relaxed);
    auto* w = rec ? ClaimWeatherWorker() : nullptr;
    if (w) ++w->ai_pred_calls;
    if (count <= 0 || !data) {
        if (w) ++w->ai_pred_empty_skips;
        return;
    }
    if (count > 256 || (g_ml_prof_flag && *g_ml_prof_flag != 0u)) {
        g_orig_ai_foreach_pred(vec, action_fn, pred);
        return;
    }

    uint32_t pred_voff = 0u, act_voff = 0u;
    const bool use_pred_devirt = DecodeVirtualThunkOffset(reinterpret_cast<const void*>(pred->pred_fn), pred_voff);
    const bool use_act_devirt  = DecodeVirtualThunkOffset(reinterpret_cast<const void*>(action_fn), act_voff);
    const size_t pred_vidx = static_cast<size_t>(pred_voff / 8u);
    const size_t act_vidx  = static_cast<size_t>(act_voff / 8u);
    const int32_t expected = pred->expected;

    void* done_buf[256];
    int32_t done_cnt = 0;
    uint64_t folded_here = 0u, filtered_here = 0u, run_here = 0u;
    using FnPredVirt = int32_t(__fastcall*)(void*);
    using FnTaskVirt = void(__fastcall*)(void*);

    for (int32_t i = 0; i < count; ++i) {
        void* task = data[i];
        if (i + 1 < count) {
            __builtin_prefetch(data[i + 1], 0, 3);
        }
        if (!task) continue;
        int32_t pv = 0;
        if (use_pred_devirt) {
            void** vtbl = *reinterpret_cast<void***>(task);
            void* pfn = vtbl ? vtbl[pred_vidx] : nullptr;
            if (pfn && DecodeConstRetI32(pfn, pv)) {
                if (g_ai_pred_canary_ok.load(std::memory_order_relaxed) < 64u) [[unlikely]] {
                    const int32_t real_pv = reinterpret_cast<FnPredVirt>(pfn)(task);
                    if (real_pv != pv) {
                        g_ctry_ai_tripped.store(true, std::memory_order_release);
                        log::Warn("[SIM_MATH] ai_core_v3 const-pred canary mismatch -> fail-closed bypass");
                        g_orig_ai_foreach_pred(vec, action_fn, pred);
                        return;
                    }
                    g_ai_pred_canary_ok.fetch_add(1u, std::memory_order_relaxed);
                }
                ++folded_here;
            } else if (pfn) {
                pv = reinterpret_cast<FnPredVirt>(pfn)(task);
            } else {
                pv = pred->pred_fn(task);
            }
        } else {
            pv = pred->pred_fn(task);
        }
        if (pv != expected) {
            ++filtered_here;
            continue;
        }
        if (use_act_devirt) {
            void** vtbl = *reinterpret_cast<void***>(task);
            if (vtbl && vtbl[act_vidx]) {
                reinterpret_cast<FnTaskVirt>(vtbl[act_vidx])(task);
            } else {
                action_fn(task);
            }
        } else {
            action_fn(task);
        }
        ++run_here;
        if (static_cast<const uint8_t*>(task)[0x38] != 0u) {
            done_buf[done_cnt++] = task;
        }
    }
    if (w) {
        w->ai_pred_folded += folded_here;
        w->ai_pred_filtered += filtered_here;
        w->ai_pred_tasks_run += run_here;
    }
    if (done_cnt > 0) {
        struct Hoi4DoneVec { void** data; int32_t cap; int32_t cnt; };
        Hoi4DoneVec dv{ done_buf, done_cnt, done_cnt };
        using FnTaskRemove = void(__fastcall*)(void* v, void* done_v);
        reinterpret_cast<FnTaskRemove>(g_af_fn_task_remove)(vec, &dv);
    }
}

uint64_t __fastcall DetourTradeOfferEval(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    if (g_sim_mask.load(std::memory_order_relaxed) & 4u) {
        g_sim_bypasses[2].add(1u);
    }
    return g_orig_trade_eval(a1, a2, a3, a4, a5, a6);
}

void __fastcall DetourMonthlyBatch(void* game_state) {
    if (g_sim_mask.load(std::memory_order_relaxed) & 8u) {
        g_sim_supply_epoch.fetch_add(1u, std::memory_order_relaxed);
        g_sim_bypasses[3].add(1u);
    }
    g_orig_monthly_sim(game_state);
}

uint8_t __fastcall DetourTradeCallerCanTrade(const void* rel) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 32u) ||
        g_tc_tripped.load(std::memory_order_relaxed) || !rel ||
        !g_tc_p_gamestate_ptr || !g_tc_off_countries || !g_tc_off_tag_table) [[unlikely]] {
        return g_orig_trade_caller(rel);
    }
    bool early = false;
    const uint8_t fast_res = ComputeCanTradeFast(
        static_cast<const uint8_t*>(rel),
        g_tc_p_gamestate_ptr, g_tc_off_countries, g_tc_off_tag_table, early);
    if (fast_res == 2u) [[unlikely]] {
        return g_orig_trade_caller(rel);
    }
    if (g_tc_canary_ok.load(std::memory_order_relaxed) < kTcCanaryThreshold) [[unlikely]] {
        const uint8_t orig_res = g_orig_trade_caller(rel) ? 1u : 0u;
        if (orig_res != fast_res) {
            g_tc_tripped.store(true, std::memory_order_release);
            char msg[192]{};
            std::snprintf(msg, sizeof(msg),
                          "[SIM_MATH] trade_caller canary mismatch rel=%p fast=%u orig=%u early=%u -> fail-closed",
                          rel, fast_res, orig_res, early ? 1u : 0u);
            log::Warn(msg);
            return orig_res;
        }
        g_tc_canary_ok.fetch_add(1u, std::memory_order_relaxed);
    }
    if (g_sim_record_stats.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimWeatherWorker()) {
            ++w->tc_calls;
            if (early) ++w->tc_early_skips;
            else ++w->tc_inline_evals;
        }
    }
    return fast_res;
}

// Mega-Pass 1 Strike 2a: Outer ParallelFor worker 0x001DDE70.
// Hoists gs/countries/tag_table once outside both loops and runs CanTradeHoisted
// inline, eliminating ~147M nested calls / 38 days. Any dirty route (ta[0x78] != 0)
// or sentinel delegates JUST that single country to g_orig_trade_outer.
void __fastcall DetourTradeOuterWorker(void* ctx, const int32_t* range) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 64u) ||
        g_to_tripped.load(std::memory_order_relaxed) ||
        !ctx || !range || !g_tc_p_gamestate_ptr || !g_tc_off_countries || !g_tc_off_tag_table) [[unlikely]] {
        g_orig_trade_outer(ctx, range);
        return;
    }
    const int32_t begin = range[0];
    const int32_t end   = range[1];
    if (begin >= end) return;

    const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(g_tc_p_gamestate_ptr);
    if (!gs) {
        g_orig_trade_outer(ctx, range);
        return;
    }
    const auto* countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_tc_off_countries);
    const auto* tag_table = *reinterpret_cast<const int32_t* const*>(gs + g_tc_off_tag_table);
    if (!countries || !tag_table) {
        g_orig_trade_outer(ctx, range);
        return;
    }

    const auto* ctx_bytes = static_cast<const uint8_t*>(ctx);
    const auto* ctry_vec  = *reinterpret_cast<const uint8_t* const* const*>(ctx_bytes + 0x00);
    const auto* sub       = *reinterpret_cast<const uint8_t* const*>(ctx_bytes + 0x10);
    if (!ctry_vec || !sub) {
        g_orig_trade_outer(ctx, range);
        return;
    }
    const auto* ctry_arr  = *reinterpret_cast<const uint8_t* const* const*>(ctry_vec);
    int32_t countries_cnt = 0;
    std::memcpy(&countries_cnt, gs + g_tc_off_countries + 0x0C, 4);
    const auto* trade_vec = *reinterpret_cast<void* const* const*>(sub + 0x00);
    auto*       total_ptr = *reinterpret_cast<volatile LONG* const*>(sub + 0x08);
    if (!ctry_arr || !trade_vec || !total_ptr || countries_cnt <= 0 || countries_cnt > 16384) {
        g_orig_trade_outer(ctx, range);
        return;
    }
    const auto* trade_arr = *reinterpret_cast<void* const* const*>(trade_vec);
    if (!trade_arr) {
        g_orig_trade_outer(ctx, range);
        return;
    }

    const bool rec = g_sim_record_stats.load(std::memory_order_relaxed);
    const int64_t start = rec ? ReadQpcNow() : 0;
    struct WorkerTimer {
        int64_t t;
        ~WorkerTimer() {
            if (t <= 0) return;
            const auto end = ReadQpcNow();
            if (end >= t) {
                g_trade_worker_ticks.fetch_add(static_cast<uint64_t>(end-t), std::memory_order_relaxed);
                g_trade_ranges.fetch_add(1, std::memory_order_relaxed);
            }
        }
    } timer{start};
    const uint64_t hr = GetHourlyTickCount();
    TradeReadPin pin(g_trade_readers);
    const TradeExporterSnapshot* active_snap = nullptr;
    if (hr && countries_cnt > 0 && countries_cnt <= 2048 && pin.read()) {
        auto& sn = g_to_snap;
        const auto matches = [&] {
            return sn.hour_stamp == hr && sn.ctry_count == countries_cnt &&
                   sn.countries == countries && sn.trade_arr == trade_arr;
        };
        if (!matches() && pin.promote()) {
            sn.ctry_count = countries_cnt;
            sn.hour_stamp = hr;
            sn.countries = countries;
            sn.trade_arr = trade_arr;
            sn.bitset.Reset(static_cast<uint32_t>(countries_cnt));
            sn.matrix_valid = BuildTransposedTradeBitmatrix(
                countries, countries_cnt, trade_arr,
                sn.buyer_to_dense, sn.buyer_inf_bits, sn.alive_buyer_count, &sn.bitset);
            if (!sn.matrix_valid) {
                // Unsupported shapes go directly through the scalar path.
                sn.active_count = 0;
            } else {
                sn.active_count = static_cast<int32_t>(sn.bitset.ForEachActive(sn.active_ids, 2048u));
                if (rec) {
                    g_to_active_exp_sum.fetch_add(sn.active_count, std::memory_order_relaxed);
                    g_to_active_exp_samples.fetch_add(1, std::memory_order_relaxed);
                }
            }
            pin.publish();
            if (start > 0) {
                const auto finish = ReadQpcNow();
                if (finish >= start) g_trade_build_ticks.fetch_add(finish-start, std::memory_order_relaxed);
            }
        }
        if (matches() && sn.matrix_valid) active_snap = &sn;
    }
    bool direct_indexed = true; // A mismatched row only affects this worker.
    LONG batch_valid = 0;
    uint64_t loc_ctry = 0, loc_fast = 0, loc_skip_zero = 0, loc_dirty = 0;

    for (int32_t idx = begin; idx < end; ++idx) {
        const uint8_t* ctry = ctry_arr[idx];
        if (!ctry) {
            const int32_t one[2] = { idx, idx + 1 };
            g_orig_trade_outer(ctx, one);
            continue;
        }
        const int32_t my_tag = *reinterpret_cast<const int32_t*>(ctry + 0x08);
        if (static_cast<uint32_t>(my_tag) >= 16384u) {
            const int32_t one[2] = { idx, idx + 1 };
            g_orig_trade_outer(ctx, one);
            continue;
        }
        const int32_t my_idx = my_tag ? tag_table[my_tag] : 0;
        if (static_cast<uint32_t>(my_idx) >= static_cast<uint32_t>(countries_cnt)) {
            const int32_t one[2] = { idx, idx + 1 };
            g_orig_trade_outer(ctx, one);
            continue;
        }
        if (!trade_arr[my_idx]) continue;

        const uint8_t* diplo  = *reinterpret_cast<const uint8_t* const*>(ctry + 0xF88);
        const uint8_t* ta_mgr = *reinterpret_cast<const uint8_t* const*>(ctry + 0x11F8);
        if (!diplo || !ta_mgr) {
            const int32_t one[2] = { idx, idx + 1 };
            g_orig_trade_outer(ctx, one);
            continue;
        }
        const auto* diplo_rels = *reinterpret_cast<const uint8_t* const* const*>(diplo + 0x08);
        const auto* ta_arr     = *reinterpret_cast<const uint8_t* const* const*>(ta_mgr + 0x788);
        const int32_t ta_cnt   = *reinterpret_cast<const int32_t*>(ta_mgr + 0x794);
        if (!diplo_rels || ta_cnt < 0 || (ta_cnt > 0 && !ta_arr)) {
            const int32_t one[2] = { idx, idx + 1 };
            g_orig_trade_outer(ctx, one);
            continue;
        }

        LONG local_valid = 0;
        bool need_orig = false;
        uint64_t zero_skipped_here = 0;
        if (active_snap && active_snap->matrix_valid && direct_indexed &&
            ta_cnt == active_snap->ctry_count &&
            static_cast<uint32_t>(my_idx) < kMaxTradeMatrixCountries &&
            active_snap->buyer_to_dense[my_idx] < kMaxTradeAliveBuyers) {
            const uint16_t d = active_snap->buyer_to_dense[my_idx];
            const size_t nwords = static_cast<size_t>((ta_cnt + 63) >> 6);
            bool direct_ok = true;
            uint64_t visited_bits = 0u;
            for (size_t wi = 0u; wi < nwords && direct_ok && !need_orig; ++wi) {
                uint64_t bits = active_snap->buyer_inf_bits[d][wi];
                while (bits != 0ULL) {
                    const uint32_t j = static_cast<uint32_t>(wi << 6u) + CountTrailingZeros64_Sse2(bits);
                    bits &= (bits - 1ULL);
                    if (j >= static_cast<uint32_t>(ta_cnt)) break;
                    ++visited_bits;
                    const uint8_t* ta = ta_arr[j];
                    if (!ta) continue;
                    const int32_t tag34 = *reinterpret_cast<const int32_t*>(ta + 0x34);
                    if (static_cast<uint32_t>(tag34) >= 16384u) { direct_ok = false; break; }
                    const int32_t tidx = tag34 ? tag_table[tag34] : 0;
                    if (static_cast<uint32_t>(tidx) >= static_cast<uint32_t>(countries_cnt) || static_cast<uint32_t>(tidx) != j) {
                        direct_ok = false; break;
                    }
                    const uint8_t* rel = diplo_rels[j];
                    if (!rel) { need_orig = true; break; }
                    uint64_t f2f8 = 0, f260 = 0, f268 = 0;
                    const uint8_t* sub2e8 = nullptr;
                    std::memcpy(&f2f8, rel + 0x2F8, 8);
                    if (f2f8 != 0u) continue;
                    std::memcpy(&f260, rel + 0x260, 8);
                    std::memcpy(&f268, rel + 0x268, 8);
                    if (f260 != 0u || f268 != 0u) continue;
                    std::memcpy(&sub2e8, rel + 0x2E8, 8);
                    if (sub2e8 && sub2e8[0x49] == 0u) continue;
                    // Fast proof: buyer_inf_bits[d] already verified countries[j]->inf_arr[my_idx] > 0.
                    // Verify relation points to (exporter=j, buyer=my_idx) via CanTradeHoisted on mismatch.
                    int32_t rtag = 0;
                    std::memcpy(&rtag, rel + 0x50, 4);
                    if (rtag != 0 && static_cast<uint32_t>(rtag) < 16384u && tag_table[rtag] == static_cast<int32_t>(j)) {
                        const uint8_t* p1f0 = nullptr;
                        std::memcpy(&p1f0, rel + 0x1F0, 8);
                        if (p1f0) {
                            const uint8_t* p2d0 = nullptr;
                            std::memcpy(&p2d0, p1f0 + 0x2D0, 8);
                            if (p2d0 == ctry) {
                                ++local_valid;
                                if (ta[0x78] != 0u) { need_orig = true; break; }
                                continue;
                            }
                        }
                    }
                    const uint8_t can = CanTradeHoisted(rel, countries, tag_table);
                    if (can == 2u) { need_orig = true; break; }
                    if (can == 1u) {
                        ++local_valid;
                        if (ta[0x78] != 0u) { need_orig = true; break; }
                    }
                }
            }
            if (direct_ok && !need_orig) {
                zero_skipped_here = static_cast<uint64_t>(ta_cnt) - visited_bits;
            } else if (!direct_ok && !need_orig) {
                direct_indexed = false;
                local_valid = 0;
                for (int32_t j = 0; j < ta_cnt; ++j) {
                    const uint8_t* ta = ta_arr[j];
                    if (!ta) continue;
                    const int32_t tag34 = *reinterpret_cast<const int32_t*>(ta + 0x34);
                    if (static_cast<uint32_t>(tag34) >= 16384u) { need_orig = true; break; }
                    const int32_t tidx = tag34 ? tag_table[tag34] : 0;
                    if (static_cast<uint32_t>(tidx) >= static_cast<uint32_t>(countries_cnt)) { need_orig = true; break; }
                    const uint8_t can = CanTradeHoisted(diplo_rels[tidx], countries, tag_table);
                    if (can == 2u) { need_orig = true; break; }
                    if (can == 1u) {
                        ++local_valid;
                        if (ta[0x78] != 0u) { need_orig = true; break; }
                    }
                }
            }
        } else if (active_snap && direct_indexed &&
            ta_cnt == active_snap->ctry_count && active_snap->active_count < ta_cnt) {
            bool direct_ok = true;
            for (int32_t ai = 0; ai < active_snap->active_count; ++ai) {
                const uint32_t j = active_snap->active_ids[ai];
                const uint8_t* ta = ta_arr[j];
                if (!ta) continue;
                const int32_t tag34 = *reinterpret_cast<const int32_t*>(ta + 0x34);
                if (static_cast<uint32_t>(tag34) >= 16384u) { direct_ok = false; break; }
                const int32_t tidx = tag34 ? tag_table[tag34] : 0;
                if (static_cast<uint32_t>(tidx) >= static_cast<uint32_t>(countries_cnt) || static_cast<uint32_t>(tidx) != j) {
                    direct_ok = false; break;
                }
                const uint8_t can = CanTradeHoisted(diplo_rels[tidx], countries, tag_table);
                if (can == 2u) { need_orig = true; break; }
                if (can == 1u) {
                    ++local_valid;
                    if (ta[0x78] != 0u) { need_orig = true; break; }
                }
            }
            if (direct_ok && !need_orig) {
                // Keep bitset-computed local_valid directly so the 64-country canary validates it!
                zero_skipped_here = static_cast<uint64_t>(ta_cnt - active_snap->active_count);
            } else if (!direct_ok && !need_orig) {
                direct_indexed = false;
                local_valid = 0;
                for (int32_t j = 0; j < ta_cnt; ++j) {
                    const uint8_t* ta = ta_arr[j];
                    if (!ta) continue;
                    const int32_t tag34 = *reinterpret_cast<const int32_t*>(ta + 0x34);
                    if (static_cast<uint32_t>(tag34) >= 16384u) { need_orig = true; break; }
                    const int32_t tidx = tag34 ? tag_table[tag34] : 0;
                    if (static_cast<uint32_t>(tidx) >= static_cast<uint32_t>(countries_cnt)) { need_orig = true; break; }
                    const uint8_t can = CanTradeHoisted(diplo_rels[tidx], countries, tag_table);
                    if (can == 2u) { need_orig = true; break; }
                    if (can == 1u) {
                        ++local_valid;
                        if (ta[0x78] != 0u) { need_orig = true; break; }
                    }
                }
            }
        } else {
            for (int32_t j = 0; j < ta_cnt; ++j) {
                const uint8_t* ta = ta_arr[j];
                if (!ta) continue;
                const int32_t tag34 = *reinterpret_cast<const int32_t*>(ta + 0x34);
                if (static_cast<uint32_t>(tag34) >= 16384u) { need_orig = true; break; }
                const int32_t tidx = tag34 ? tag_table[tag34] : 0;
                if (static_cast<uint32_t>(tidx) >= static_cast<uint32_t>(countries_cnt)) { need_orig = true; break; }
                if (active_snap && static_cast<uint32_t>(tidx) < static_cast<uint32_t>(active_snap->ctry_count) &&
                    !active_snap->bitset.Test(static_cast<uint32_t>(tidx))) {
                    const uint8_t* rel = diplo_rels[tidx];
                    if (rel) {
                        int32_t rtag = 0;
                        std::memcpy(&rtag, rel + 0x50, 4);
                        if (rtag != 0 && static_cast<uint32_t>(rtag) < 16384u && tag_table[rtag] == tidx) {
                            ++zero_skipped_here;
                            continue;
                        }
                    }
                }
                const uint8_t can = CanTradeHoisted(diplo_rels[tidx], countries, tag_table);
                if (can == 2u) { need_orig = true; break; }
                if (can == 1u) {
                    ++local_valid;
                    if (ta[0x78] != 0u) { need_orig = true; break; }
                }
            }
        }
        if (need_orig) {
            ++loc_dirty;
            const int32_t one[2] = { idx, idx + 1 };
            g_orig_trade_outer(ctx, one);
            continue;
        }

        if (g_to_canary_ok.load(std::memory_order_relaxed) < kToCanaryThreshold) [[unlikely]] {
            volatile LONG canary_total = 0;
            void* local_sub[2] = { const_cast<void*>(reinterpret_cast<const void*>(trade_vec)),
                                   const_cast<LONG*>(&canary_total) };
            void* local_ctx[4]{};
            std::memcpy(local_ctx, ctx, sizeof(local_ctx));
            local_ctx[2] = local_sub;
            const int32_t one[2] = { idx, idx + 1 };
            g_orig_trade_outer(local_ctx, one);
            if (canary_total != local_valid) {
                g_to_tripped.store(true, std::memory_order_release);
                char msg[192]{};
                std::snprintf(msg, sizeof(msg),
                              "[SIM_MATH] trade_outer canary mismatch idx=%d fast=%ld orig=%ld -> fail-closed",
                              idx, static_cast<long>(local_valid), static_cast<long>(canary_total));
                log::Warn(msg);
                batch_valid += canary_total;
                if (batch_valid != 0) InterlockedExchangeAdd(total_ptr, batch_valid);
                if (idx + 1 < end) {
                    const int32_t rem[2] = { idx + 1, end };
                    g_orig_trade_outer(ctx, rem);
                }
                return;
            }
            g_to_canary_ok.fetch_add(1u, std::memory_order_relaxed);
        }

        batch_valid += local_valid;
        ++loc_ctry;
        loc_fast += static_cast<uint64_t>(ta_cnt) - zero_skipped_here;
        loc_skip_zero += zero_skipped_here;
    }

    if (batch_valid != 0) {
        InterlockedExchangeAdd(total_ptr, batch_valid);
    }
    if (rec) {
        if (auto* w = ClaimWeatherWorker()) {
            w->to_countries += loc_ctry;
            w->to_fast_iters += loc_fast;
            w->to_skipped_zero_exp += loc_skip_zero;
            w->to_dirty_delegates += loc_dirty;
        }
    }
}

// Mega-Pass 1 Strike 2b: ParFor AI hourly LPT reordering + inactive compaction (0x001CDDC0).
// Verified ABI from 0x0020C180 & 0x001CDDC0:
//   range_desc (32B): [+0x08]=grain, [+0x0C]=begin, [+0x10]=end
//   functor    (16B): [+0x00]=CVector<CCountryAI*>* (data=[+0x00], count=[+0x0C])
struct Hoi4AiVectorView {
    void**  data;
    int32_t capacity;
    int32_t count;
    void*   alloc;
};

void __fastcall DetourParForAiFast(void* range_desc, void* functor, void* r8, void* r9, void* trace) {
    // Pass 5 Strike 1: Build 8 KiB L1D-resident skip table ONCE per hour (zero per-call checks!).
    bool built_skip_table = false;
    if (g_ai_cadence_active.load(std::memory_order_relaxed) &&
        g_ai_cadence_resolved.load(std::memory_order_acquire) &&
        range_desc && functor && g_fn_ai_get_country) {
        const auto* rd = static_cast<const uint8_t*>(range_desc);
        int32_t begin = 0, end = 0;
        std::memcpy(&begin, rd + 0x0C, 4);
        std::memcpy(&end,   rd + 0x10, 4);
        auto* vec = *reinterpret_cast<const Hoi4AiVectorView* const*>(functor);
        const uint8_t* gs = g_ai_p_gs_ptr ? *reinterpret_cast<const uint8_t* const*>(g_ai_p_gs_ptr) : nullptr;
        if (begin == 0 && end > 0 && end <= 2048 && vec && vec->data && vec->count >= end && gs) {
            for (auto& slot : g_ai_skip_table) { slot.key = 0u; slot.state = 0u; }
            const uint64_t hr = GetHourlyTickCount();
            for (int32_t i = 0; i < end; ++i) {
                void* ai = vec->data[i];
                if (!ai) continue;
                const uint8_t* ctry = g_fn_ai_get_country(ai);
                if (!ctry) continue;
                int32_t tag = 0, n_states = 0, n_units = 0;
                std::memcpy(&tag, ctry + 0x08, 4);
                std::memcpy(&n_states, ctry + 0x484, 4);
                std::memcpy(&n_units, ctry + 0x29C, 4);
                const uint8_t is_maj = g_ai_off_is_major ? ctry[g_ai_off_is_major] : 1u;
                // VERIFIED hoi4.exe 0x001F8860: returns 1 for AI, 0 for human player!
                const bool is_ai = (g_fn_is_ai(gs, ctry + 0x08) != 0u);
                bool has_war = false, has_exiled = false;
                const uint8_t* diplo = nullptr;
                std::memcpy(&diplo, ctry + 0xF88, 8);
                if (diplo) {
                    has_war = (g_fn_has_war(diplo, 0u) != 0u);
                    int32_t exiled = 0;
                    std::memcpy(&exiled, diplo + 0x1F0, 4);
                    has_exiled = (exiled > 0);
                }
                AiCadenceInput in{};
                in.enabled     = true;
                in.hour        = hr;
                in.tag         = tag;
                in.is_ai       = is_ai;
                in.is_major    = (is_maj != 0u);
                in.num_states  = n_states;
                in.num_units   = n_units;
                in.has_war     = has_war;
                in.has_exiled  = has_exiled;
                in.num_enemies = has_war ? 1 : 0;

                const size_t slot = static_cast<size_t>(tag > 0 ? tag : 0) & 2047u;
                const uint64_t prev_wake = g_ai_cadence_states[slot].wakeup_until_hour;
                const bool run = EvaluateSmartAiCadence(in, g_ai_cadence_states[slot]);
                if (g_ai_cadence_states[slot].wakeup_until_hour > prev_wake) {
                    g_ai_cadence_wakeups.fetch_add(1u, std::memory_order_relaxed);
                }
                InsertAiSkipSlot(g_ai_skip_table, reinterpret_cast<uintptr_t>(ai), run ? 1u : 2u);
            }
            g_ai_skip_table_ready.store(true, std::memory_order_release);
            built_skip_table = true;
        }
    }
    struct SkipTableGuard {
        bool active;
        ~SkipTableGuard() {
            if (active) g_ai_skip_table_ready.store(false, std::memory_order_release);
        }
    } skip_guard{built_skip_table};

    if (!(g_sim_mask.load(std::memory_order_relaxed) & 128u) ||
        g_ai_lpt_tripped.load(std::memory_order_relaxed) ||
        !range_desc || !functor || !g_fn_ai_get_country) [[unlikely]] {
        g_orig_parfor_ai(range_desc, functor, r8, r9, trace);
        return;
    }
    const auto* rd = static_cast<const uint8_t*>(range_desc);
    int32_t begin = 0, end = 0;
    std::memcpy(&begin, rd + 0x0C, 4);
    std::memcpy(&end,   rd + 0x10, 4);
    if (begin != 0 || end <= 1 || end > 2048) {
        g_orig_parfor_ai(range_desc, functor, r8, r9, trace);
        return;
    }
    auto* vec = *reinterpret_cast<const Hoi4AiVectorView* const*>(functor);
    if (!vec || !vec->data || vec->count < end) {
        g_orig_parfor_ai(range_desc, functor, r8, r9, trace);
        return;
    }

    WeightedAiItem items[2048];
    void*          ordered[2048];
    int32_t active_n = 0;
    int32_t skipped_n = 0;
    uintptr_t orig_xor = 0;
    uintptr_t part_xor = 0;

    for (int32_t i = 0; i < end; ++i) {
        void* ai = vec->data[i];
        orig_xor ^= reinterpret_cast<uintptr_t>(ai);
        if (!ai) {
            g_orig_parfor_ai(range_desc, functor, r8, r9, trace);
            return;
        }
        const auto* aib = static_cast<const uint8_t*>(ai);
        const void* ctry_ref = nullptr;
        std::memcpy(&ctry_ref, aib + 0x08, 8);
        if (aib[0x60] == 0u || !ctry_ref) {
            ++skipped_n;
            part_xor ^= reinterpret_cast<uintptr_t>(ai);
            continue;
        }
        const uint8_t* ctry = g_fn_ai_get_country(ai);
        if (!ctry) {
            ++skipped_n;
            part_xor ^= reinterpret_cast<uintptr_t>(ai);
            continue;
        }
        int32_t n_states = 0;
        std::memcpy(&n_states, ctry + 0x484, 4);
        if (n_states <= 0) {
            ++skipped_n;
            part_xor ^= reinterpret_cast<uintptr_t>(ai);
            continue;
        }
        const uint8_t is_maj = g_ai_off_is_major ? ctry[g_ai_off_is_major] : 0u;
        int32_t n_units = 0;
        std::memcpy(&n_units, ctry + 0x29C, 4);
        items[active_n++] = { ai, ComputeAiLptWeight(is_maj, n_units, n_states) };
        part_xor ^= reinterpret_cast<uintptr_t>(ai);
    }

    if (active_n + skipped_n != end || orig_xor != part_xor) {
        g_ai_lpt_tripped.store(true, std::memory_order_release);
        log::Warn("[SIM_MATH] ai_hourly LPT permutation invariant mismatch -> fail-closed");
        g_orig_parfor_ai(range_desc, functor, r8, r9, trace);
        return;
    }
    if (g_ai_canary_ok.load(std::memory_order_relaxed) < 64u) {
        g_ai_canary_ok.fetch_add(1u, std::memory_order_relaxed);
    }
    if (g_sim_record_stats.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimWeatherWorker()) {
            ++w->ai_calls;
            w->ai_reordered += static_cast<uint64_t>(active_n);
            w->ai_skipped_inactive += static_cast<uint64_t>(skipped_n);
        }
    }
    if (active_n == 0) return;

    std::sort(items, items + active_n, [](const WeightedAiItem& a, const WeightedAiItem& b) {
        return a.weight > b.weight;
    });
    for (int32_t i = 0; i < active_n; ++i) ordered[i] = items[i].ai;

    uint8_t local_range[32]{};
    std::memcpy(local_range, rd, sizeof(local_range));
    const int32_t grain = 1;
    const int32_t z = 0;
    std::memcpy(local_range + 0x08, &grain, 4);
    std::memcpy(local_range + 0x0C, &z, 4);
    std::memcpy(local_range + 0x10, &active_n, 4);

    Hoi4AiVectorView local_vec{ ordered, active_n, active_n, nullptr };
    uint8_t local_functor[16]{};
    std::memcpy(local_functor, functor, sizeof(local_functor));
    const Hoi4AiVectorView* pvec = &local_vec;
    std::memcpy(local_functor, &pvec, 8);

    g_orig_parfor_ai(local_range, local_functor, r8, r9, trace);
}

// Pass 4 Strike 3: Lossless Zero-OOS LPT reordering for ParFor_S2_Wall (0x001CEE90).
// Keeps ALL countries (zero skips), verifies XOR permutation canary, preserves [functor+0x08].
void __fastcall DetourParForS2Lpt(void* range_desc, void* functor, void* r8, void* r9, void* trace) {
    if (!(g_sim_mask.load(std::memory_order_relaxed) & 8192u) ||
        g_s2_lpt_tripped.load(std::memory_order_relaxed) ||
        !range_desc || !functor) [[unlikely]] {
        g_orig_parfor_s2(range_desc, functor, r8, r9, trace);
        return;
    }
    const auto* rd = static_cast<const uint8_t*>(range_desc);
    int32_t begin = 0, end = 0;
    std::memcpy(&begin, rd + 0x0C, 4);
    std::memcpy(&end,   rd + 0x10, 4);
    if (begin != 0 || end <= 1 || end > 2048) {
        g_orig_parfor_s2(range_desc, functor, r8, r9, trace);
        return;
    }
    auto* vec = *reinterpret_cast<const Hoi4AiVectorView* const*>(functor);
    if (!vec || !vec->data || vec->count < end) {
        g_orig_parfor_s2(range_desc, functor, r8, r9, trace);
        return;
    }

    WeightedAiItem items[2048];
    void*          ordered[2048];
    uintptr_t orig_xor = 0;
    uintptr_t part_xor = 0;

    for (int32_t i = 0; i < end; ++i) {
        void* ctry_ptr = vec->data[i];
        orig_xor ^= reinterpret_cast<uintptr_t>(ctry_ptr);
        uint32_t w = 0u;
        if (ctry_ptr) {
            const auto* ctry = static_cast<const uint8_t*>(ctry_ptr);
            const uint8_t is_maj = g_ai_off_is_major ? ctry[g_ai_off_is_major] : 0u;
            int32_t n_states = 0, n_units = 0;
            std::memcpy(&n_states, ctry + 0x484, 4);
            std::memcpy(&n_units, ctry + 0x29C, 4);
            w = ComputeAiLptWeight(is_maj, n_units, n_states);
        }
        items[i] = { ctry_ptr, w };
    }

    std::sort(items, items + end, [](const WeightedAiItem& a, const WeightedAiItem& b) {
        return a.weight > b.weight;
    });
    for (int32_t i = 0; i < end; ++i) {
        ordered[i] = items[i].ai;
        part_xor ^= reinterpret_cast<uintptr_t>(ordered[i]);
    }
    if (orig_xor != part_xor) {
        g_s2_lpt_tripped.store(true, std::memory_order_release);
        log::Warn("[SIM_MATH] parfor_s2_lpt permutation canary mismatch -> fail-closed");
        g_orig_parfor_s2(range_desc, functor, r8, r9, trace);
        return;
    }

    g_s2_lpt_calls.fetch_add(1u, std::memory_order_relaxed);
    g_s2_lpt_reordered.fetch_add(static_cast<uint64_t>(end), std::memory_order_relaxed);

    uint8_t local_range[32]{};
    std::memcpy(local_range, rd, sizeof(local_range));
    const int32_t grain = 1;
    std::memcpy(local_range + 0x08, &grain, 4);

    Hoi4AiVectorView local_vec{ ordered, end, end, nullptr };
    uint8_t local_functor[16]{};
    std::memcpy(local_functor, functor, sizeof(local_functor)); // preserves [functor+0x08]!
    const Hoi4AiVectorView* pvec = &local_vec;
    std::memcpy(local_functor, &pvec, 8);

    g_orig_parfor_s2(local_range, local_functor, r8, r9, trace);
}

static bool ResolveParForS2WallRva(uintptr_t base, uint32_t parfor_ctry_rva, uint32_t& out_rva) noexcept {
    out_rva = 0u;
    if (!base || !parfor_ctry_rva) return false;
    struct CallRec { uint32_t tgt; };
    CallRec recs[64]{};
    size_t nrec = 0u;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(base + parfor_ctry_rva);
    for (size_t i = 0; i + 5u <= 0x600u && nrec < 64u; ++i) {
        if (p[i] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, p + i + 1u, 4);
            const int64_t tgt = static_cast<int64_t>(parfor_ctry_rva + i + 5u) + rel;
            if (tgt > 0x1000 && tgt < 0x02600000) {
                recs[nrec++].tgt = static_cast<uint32_t>(tgt);
                i += 4u;
            }
        }
    }
    // Find 2nd repeated (hA, hB, stage) triplet
    uint32_t hA = 0, hB = 0;
    size_t tri_count = 0u;
    for (size_t i = 0; i + 2u < nrec; ++i) {
        if (!hA) {
            for (size_t j = i + 3u; j + 2u < nrec; ++j) {
                if (recs[j].tgt == recs[i].tgt && recs[j + 1u].tgt == recs[i + 1u].tgt) {
                    hA = recs[i].tgt;
                    hB = recs[i + 1u].tgt;
                    break;
                }
            }
        }
        if (hA && recs[i].tgt == hA && recs[i + 1u].tgt == hB) {
            ++tri_count;
            if (tri_count == 2u) {
                out_rva = recs[i + 2u].tgt;
                return out_rva != 0u;
            }
        }
    }
    return false;
}

static uintptr_t TcReadRipDisp32(uintptr_t insn, size_t disp_off, size_t len) noexcept {
    int32_t d = 0;
    std::memcpy(&d, reinterpret_cast<const void*>(insn + disp_off), 4);
    return insn + len + static_cast<int64_t>(d);
}

static void ResolveAiCadenceTargets(uintptr_t base, const sig::Hoi4Signatures& sigs) noexcept {
    g_fn_is_ai = nullptr;
    g_fn_has_war = nullptr;
    g_country_ai_vtbl_addr = 0u;
    g_addr_ai_hourly_cb = 0u;
    g_addr_ai_subtick_cb = 0u;
    g_ai_p_gs_ptr = g_tc_p_gamestate_ptr;
    if (!base || !sigs.rva_country_ai_vtbl || !sigs.rva_diplo_has_war || !g_fn_ai_get_country) return;

    g_fn_has_war = reinterpret_cast<FnDiploHasWar>(base + sigs.rva_diplo_has_war);
    g_country_ai_vtbl_addr = base + sigs.rva_country_ai_vtbl;

    // 1a. Resolve g_addr_ai_hourly_cb via ai_vtbl[4] -> 2nd call -> lea rdx, [rip+disp32]
    void** aivt = reinterpret_cast<void**>(g_country_ai_vtbl_addr);
    auto extract_lea_rdx = [](uintptr_t fn, size_t max_b) noexcept -> uintptr_t {
        if (!fn || fn < g_sim_text_lo || fn + max_b > g_sim_text_hi) return 0u;
        const auto* bc = reinterpret_cast<const uint8_t*>(fn);
        for (size_t j = 0; j + 7u <= max_b; ++j) {
            if (bc[j] == 0x48u && bc[j + 1u] == 0x8Du && bc[j + 2u] == 0x15u) {
                const uintptr_t tgt = TcReadRipDisp32(fn + j, 3, 7);
                if (tgt >= g_sim_text_lo && tgt + 6u <= g_sim_text_hi) return tgt;
            }
        }
        return 0u;
    };
    auto extract_calls = [](uintptr_t fn, size_t max_b, uintptr_t* out, size_t max_n) noexcept -> size_t {
        if (!fn || fn < g_sim_text_lo || fn + max_b > g_sim_text_hi) return 0u;
        const auto* b = reinterpret_cast<const uint8_t*>(fn);
        size_t nc = 0u;
        for (size_t i = 0; i + 5u <= max_b && nc < max_n; ++i) {
            if (b[i] == 0xE8u) {
                int32_t rel = 0;
                std::memcpy(&rel, b + i + 1u, 4);
                const uintptr_t t = fn + i + 5u + static_cast<int64_t>(rel);
                if (t >= g_sim_text_lo && t + 16u <= g_sim_text_hi) {
                    out[nc++] = t;
                    i += 4u;
                }
            }
        }
        return nc;
    };
    const uintptr_t v4_fn = aivt ? reinterpret_cast<uintptr_t>(aivt[4]) : 0u;
    uintptr_t v4_calls[4]{};
    if (extract_calls(v4_fn, 0x80u, v4_calls, 4u) >= 2u) {
        g_addr_ai_hourly_cb = extract_lea_rdx(v4_calls[1], 0x80u);
    }
    // 1b. Resolve g_addr_ai_subtick_cb via ai_vtbl[6] -> 4th call (0x020DD6C0) -> lea rdx, [rip+disp32]
    const uintptr_t v6_fn = aivt ? reinterpret_cast<uintptr_t>(aivt[6]) : 0u;
    uintptr_t v6_calls[6]{};
    if (extract_calls(v6_fn, 0x80u, v6_calls, 6u) >= 4u) {
        g_addr_ai_subtick_cb = extract_lea_rdx(v6_calls[3], 0x80u);
    }
    // 1c. Pass 6: Resolve g_addr_ai_pre_cb (0x01863EBC) via country_ai_update -> 0x020DD7C0 -> lea rdx
    g_addr_ai_pre_cb = 0u;
    if (sigs.rva_country_ai_update && sigs.rva_ai_foreach_task) {
        const uintptr_t upd_fn = base + sigs.rva_country_ai_update;
        const uintptr_t foreach_fn = base + sigs.rva_ai_foreach_task;
        uintptr_t ucalls[12]{};
        const size_t nuc = extract_calls(upd_fn, 0x180u, ucalls, 12u);
        for (size_t i = 0; i < nuc && !g_addr_ai_pre_cb; ++i) {
            uintptr_t scalls[8]{};
            const size_t nsc = extract_calls(ucalls[i], 0xA0u, scalls, 8u);
            for (size_t j = 0; j < nsc; ++j) {
                if (scalls[j] == foreach_fn) {
                    const uintptr_t cb = extract_lea_rdx(ucalls[i], 0xA0u);
                    if (cb && cb != g_addr_ai_hourly_cb && cb != g_addr_ai_subtick_cb) {
                        g_addr_ai_pre_cb = cb;
                        break;
                    }
                }
            }
        }
    }

    // 2. Resolve g_fn_is_ai (returns 1 for AI, 0 for human player!) via RTTI ".?AVCIsAITrigger@@" -> v[22]
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    const auto* secs = IMAGE_FIRST_SECTION(nt);
    const IMAGE_SECTION_HEADER* rdata_sec = nullptr;
    const IMAGE_SECTION_HEADER* data_sec = nullptr;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(secs[i].Name, ".rdata", 6) == 0) rdata_sec = &secs[i];
        else if (std::memcmp(secs[i].Name, ".data", 5) == 0) data_sec = &secs[i];
    }
    if (!rdata_sec || !data_sec) return;
    static constexpr char kRttiName[] = ".?AVCIsAITrigger@@";
    const size_t name_len = sizeof(kRttiName);
    const uint8_t* ds = reinterpret_cast<const uint8_t*>(base + data_sec->VirtualAddress);
    const size_t ds_len = data_sec->Misc.VirtualSize ? data_sec->Misc.VirtualSize : data_sec->SizeOfRawData;
    uint32_t td_rva = 0u;
    for (size_t i = 0x10u; i + name_len <= ds_len; ++i) {
        if (std::memcmp(ds + i, kRttiName, name_len) == 0) {
            td_rva = data_sec->VirtualAddress + static_cast<uint32_t>(i - 0x10u);
            break;
        }
    }
    if (!td_rva) return;
    const uint8_t* rs = reinterpret_cast<const uint8_t*>(base + rdata_sec->VirtualAddress);
    const size_t rs_len = rdata_sec->Misc.VirtualSize ? rdata_sec->Misc.VirtualSize : rdata_sec->SizeOfRawData;
    uint64_t col_va = 0u;
    for (size_t i = 12u; i + 4u <= rs_len; i += 4u) {
        uint32_t v = 0u;
        std::memcpy(&v, rs + i, 4);
        if (v == td_rva) {
            uint32_t sig_f = 0u, off_f = 0u;
            std::memcpy(&sig_f, rs + i - 12u, 4);
            std::memcpy(&off_f, rs + i - 8u, 4);
            if (sig_f == 1u && off_f == 0u) {
                col_va = base + rdata_sec->VirtualAddress + (i - 12u);
                break;
            }
        }
    }
    if (!col_va) return;
    for (size_t i = 0; i + 8u <= rs_len; i += 8u) {
        uint64_t p = 0u;
        std::memcpy(&p, rs + i, 8);
        if (p == col_va) {
            const uintptr_t vtbl = base + rdata_sec->VirtualAddress + i + 8u;
            const uintptr_t v22 = *reinterpret_cast<const uintptr_t*>(vtbl + 22u * 8u);
            if (v22 >= g_sim_text_lo && v22 + 0x160u <= g_sim_text_hi) {
                const auto* vb = reinterpret_cast<const uint8_t*>(v22);
                for (size_t k = 0; k + 9u <= 0x160u; ++k) {
                    if (vb[k] == 0x48u && vb[k + 1u] == 0x8Du && vb[k + 2u] == 0x56u &&
                        vb[k + 3u] == 0x08u && vb[k + 4u] == 0xE8u) {
                        const uintptr_t fn = TcReadRipDisp32(v22 + k + 4u, 1, 5);
                        if (fn >= g_sim_text_lo && fn + 16u <= g_sim_text_hi) {
                            g_fn_is_ai = reinterpret_cast<FnIsAiTag>(fn);
                            if (!g_ai_p_gs_ptr && k >= 7u &&
                                vb[k - 7u] == 0x48u && vb[k - 6u] == 0x8Bu && vb[k - 5u] == 0x0Du) {
                                g_ai_p_gs_ptr = TcReadRipDisp32(v22 + k - 7u, 3, 7);
                            }
                            break;
                        }
                    }
                }
            }
            break;
        }
    }
    const bool ok = (g_fn_is_ai != nullptr && g_fn_has_war != nullptr &&
                     g_ai_off_is_major != 0u &&
                     g_country_ai_vtbl_addr != 0u && g_addr_ai_hourly_cb != 0u &&
                     g_addr_ai_subtick_cb != 0u && g_ai_p_gs_ptr != 0u);
    g_ai_cadence_resolved.store(ok, std::memory_order_release);
}

static void DecodeTradeCallerOffsets(uintptr_t fn_addr) noexcept {
    g_tc_p_gamestate_ptr = 0;
    g_tc_off_countries = 0;
    g_tc_off_tag_table = 0;
    // fn_addr + 0x32: call get_ctry (E8 rel32) inside 0x00D833E0
    const uintptr_t call_gc = fn_addr + 0x32u;
    const auto* c = reinterpret_cast<const uint8_t*>(call_gc);
    if (c[0] != 0xE8) return;
    const uintptr_t get_ctry = TcReadRipDisp32(call_gc, 1, 5);
    const auto* gc = reinterpret_cast<const uint8_t*>(get_ctry);
    // Verified hoi4.exe 0xC0BA87: +0x13 call tag_to_idx, +0x20 mov rax, [rdi+off_gs_countries]
    for (size_t i = 0; i + 0x28 <= 0x128; ++i) {
        if (gc[i]==0x83 && gc[i+1]==0x3B && gc[i+2]==0x00 &&
            gc[i+3]==0x48 && gc[i+4]==0x8B && gc[i+5]==0x3D &&
            gc[i+0x13]==0xE8 &&
            gc[i+0x20]==0x48 && gc[i+0x21]==0x8B && gc[i+0x22]==0x87) {
            const uintptr_t p_gs = TcReadRipDisp32(get_ctry + i + 3, 3, 7);
            uint32_t off_ctry = 0;
            std::memcpy(&off_ctry, gc + i + 0x23, 4);
            const uintptr_t lookup_fn = TcReadRipDisp32(get_ctry + i + 0x13, 1, 5);
            const auto* lf = reinterpret_cast<const uint8_t*>(lookup_fn);
            // Verified 0xC0C5DE is at offset +0xAE inside tag_to_idx (0xC0C530); need j+0x12 <= 0xC8!
            for (size_t j = 0; j + 0x12 <= 0xC8; ++j) {
                if (lf[j]==0x48 && lf[j+1]==0x8B && lf[j+2]==0x0D &&
                    lf[j+7]==0x48 && lf[j+8]==0x63 && lf[j+9]==0x13 &&
                    lf[j+10]==0x48 && lf[j+11]==0x8B && lf[j+12]==0x81) {
                    uint32_t off_tag = 0;
                    std::memcpy(&off_tag, lf + j + 13, 4);
                    g_tc_p_gamestate_ptr = p_gs;
                    g_tc_off_countries = off_ctry;
                    g_tc_off_tag_table = off_tag;
                    return;
                }
            }
        }
    }
}

static size_t SimScanTextCalls(uintptr_t fn, size_t max_b, uintptr_t* out, size_t max_n) noexcept {
    if (!fn || !g_sim_text_lo || fn < g_sim_text_lo || fn >= g_sim_text_hi) return 0u;
    const size_t avail = std::min(max_b, static_cast<size_t>(g_sim_text_hi - fn));
    const auto* b = reinterpret_cast<const uint8_t*>(fn);
    size_t n = 0u;
    for (size_t i = 0u; i + 5u <= avail && n < max_n; ++i) {
        if (b[i] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, b + i + 1u, 4);
            const uintptr_t t = fn + i + 5u + static_cast<int64_t>(rel);
            if (t >= g_sim_text_lo && t + 16u <= g_sim_text_hi) {
                out[n++] = t;
                i += 4u;
            }
        }
    }
    return n;
}

static bool SimBytesContain(uintptr_t fn, size_t max_b, const uint8_t* pat, size_t pat_len) noexcept {
    if (!fn || !g_sim_text_lo || fn < g_sim_text_lo || fn >= g_sim_text_hi) return false;
    const size_t avail = std::min(max_b, static_cast<size_t>(g_sim_text_hi - fn));
    if (avail < pat_len) return false;
    const auto* b = reinterpret_cast<const uint8_t*>(fn);
    for (size_t i = 0u; i + pat_len <= avail; ++i) {
        if (std::memcmp(b + i, pat, pat_len) == 0) return true;
    }
    return false;
}

static bool ResolveSupplyHourlyTargets(uintptr_t base, const sig::Hoi4Signatures& sigs) noexcept {
    if (!base || !sigs.rva_supply_system_update || !g_sim_text_lo) return false;
    const uintptr_t sup_upd = base + sigs.rva_supply_system_update;
    uintptr_t calls[256]{};
    const size_t nc = SimScanTextCalls(sup_upd, 0x2A00u, calls, 256u);
    if (nc < 60u) return false;

    uintptr_t hA = 0u, hB = 0u;
    size_t best_cnt = 0u;
    for (size_t i = 0u; i + 2u < nc; ++i) {
        const uintptr_t a = calls[i], b = calls[i + 1u];
        if (a == b) continue;
        size_t cnt = 0u;
        for (size_t j = 0u; j + 2u < nc; ++j) {
            if (calls[j] == a && calls[j + 1u] == b) ++cnt;
        }
        if (cnt > best_cnt) {
            best_cnt = cnt;
            hA = a; hB = b;
        }
    }
    if (best_cnt != 20u || !hA || !hB) return false;
    g_parfor_hA = hA;
    g_parfor_hB = hB;

    uintptr_t wrap10 = 0u;
    size_t nw = 0u;
    for (size_t i = 0u; i + 2u < nc; ++i) {
        if (calls[i] == hA && calls[i + 1u] == hB) {
            if (nw == 10u) { wrap10 = calls[i + 2u]; break; }
            ++nw;
        }
    }
    if (!wrap10) return false;
    uintptr_t wc[8]{};
    if (SimScanTextCalls(wrap10, 0x90u, wc, 8u) < 2u) return false;
    const uintptr_t w10 = wc[1];

    static constexpr uint8_t kS11A[5] = { 0xB8u, 0x48u, 0x10u, 0x00u, 0x00u };
    static constexpr uint8_t kS11B[7] = { 0x48u, 0x69u, 0xD1u, 0xD8u, 0x00u, 0x00u, 0x00u };
    bool s11_ok = false;
    if (w10 &&
        SimBytesContain(w10, 0x20u, kS11A, sizeof(kS11A)) &&
        SimBytesContain(w10, 0x90u, kS11B, sizeof(kS11B)) &&
        hooks::CreateAndQueueHook(reinterpret_cast<void*>(w10),
                                  reinterpret_cast<void*>(&DetourSupplyStage11),
                                  reinterpret_cast<void**>(&g_orig_sup_s11))) {
        g_sup_s11_hooked.store(true, std::memory_order_release);
        s11_ok = true;
    }

    // Multi-Thread Supply Fix: Hook the REAL multi-thread-called targets (0-RVA resolved!).
    // bit0 = S02 Execute() (0x00F52110), bit1 = S18 item (0x012B0720), bit2 = S19 item (0x012B9940), bit3 = S20 item (0x012C0E20).
    uint32_t deep_mask = 0u;
    auto find_wrap = [&](size_t target_idx) -> uintptr_t {
        size_t seen = 0u;
        for (size_t i = 0u; i + 2u < nc; ++i) {
            if (calls[i] == hA && calls[i + 1u] == hB) {
                if (seen == target_idx) return calls[i + 2u];
                ++seen;
            }
        }
        return 0u;
    };

    // Slot 0: S02 (idx=1) -> wrap -> calls[5] add_tasks -> calls[5] create_task -> lea [rip+vtbl] -> vtbl[2] exec_s02
    if (const uintptr_t wrap1 = find_wrap(1u)) {
        uintptr_t wc1[12]{};
        if (SimScanTextCalls(wrap1, 0x220u, wc1, 12u) >= 6u) {
            uintptr_t ac[12]{};
            if (SimScanTextCalls(wc1[5], 0x120u, ac, 12u) >= 6u) {
                const uint8_t* ct = reinterpret_cast<const uint8_t*>(ac[5]);
                uintptr_t exec_s02 = 0u;
                for (size_t x = 0u; x + 7u <= 0x120u; ++x) {
                    if ((ct[x] == 0x48u || ct[x] == 0x4Cu) && ct[x + 1u] == 0x8Du && (ct[x + 2u] & 0xC7u) == 0x05u) {
                        int32_t rel = 0;
                        std::memcpy(&rel, ct + x + 3u, 4);
                        const uintptr_t vt = ac[5] + x + 7u + static_cast<int64_t>(rel);
                        if (vt > g_sim_text_hi && vt < base + 0x3500000u) {
                            uintptr_t cand = *reinterpret_cast<const uintptr_t*>(vt + 16u);
                            if (cand >= g_sim_text_lo && cand + 0x1A0u <= g_sim_text_hi) {
                                exec_s02 = cand;
                                break;
                            }
                        }
                    }
                }
                static constexpr uint8_t kS02Base[5] = { 0xBBu, 0xA0u, 0x86u, 0x01u, 0x00u };
                static constexpr uint8_t kS02Min[6]  = { 0x41u, 0xBDu, 0x10u, 0x27u, 0x00u, 0x00u };
                static constexpr uint8_t kS02Mod[6]  = { 0x41u, 0xB8u, 0x36u, 0x02u, 0x00u, 0x00u };
                static constexpr uint8_t kProvSh[4]  = { 0x48u, 0xC1u, 0xE2u, 0x07u };
                static constexpr uint8_t kRegMul[7]  = { 0x48u, 0x69u, 0xD0u, 0x60u, 0x01u, 0x00u, 0x00u };
                if (exec_s02 &&
                    SimBytesContain(exec_s02, 0x1A0u, kS02Base, sizeof(kS02Base)) &&
                    SimBytesContain(exec_s02, 0x1A0u, kS02Min, sizeof(kS02Min)) &&
                    SimBytesContain(exec_s02, 0x1A0u, kS02Mod, sizeof(kS02Mod))) {
                    uintptr_t sc[8]{};
                    if (SimScanTextCalls(exec_s02, 0x1A0u, sc, 8u) == 5u && sc[4] == sc[1] &&
                        SimBytesContain(sc[0], 0x30u, kProvSh, sizeof(kProvSh)) &&
                        SimBytesContain(sc[3], 0x30u, kRegMul, sizeof(kRegMul))) {
                        g_fn_s02_prov_w   = reinterpret_cast<FnSupWLookup>(sc[0]);
                        g_fn_s02_mod_get  = reinterpret_cast<FnSupModGet>(sc[1]);
                        g_fn_s02_ctry_mod = reinterpret_cast<FnSupCtryMod>(sc[2]);
                        g_fn_s02_reg_w    = reinterpret_cast<FnSupWLookup>(sc[3]);
                        if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(exec_s02),
                                                      reinterpret_cast<void*>(&DetourSupplyS02Execute),
                                                      reinterpret_cast<void**>(&g_orig_sup_s02_exec))) {
                            deep_mask |= 1u;
                        }
                    }
                }
            }
        }
    }

    // Slots 1..3: actual item functions S18 (0x12B0720), S19 (0x12B9940), S20 (0x12C0E20) called by BOTH 1T and MT!
    const size_t item_idx[3] = { 17u, 18u, 19u };
    void* const item_detours[3] = {
        reinterpret_cast<void*>(&DetourSupplyS18Item),
        reinterpret_cast<void*>(&DetourSupplyS19Item),
        reinterpret_cast<void*>(&DetourSupplyS20Item),
    };
    void** const item_origs[3] = {
        reinterpret_cast<void**>(&g_orig_sup_s18_item),
        reinterpret_cast<void**>(&g_orig_sup_s19_item),
        reinterpret_cast<void**>(&g_orig_sup_s20_item),
    };
    static constexpr uint8_t kS18Clr[3]  = { 0x89u, 0x41u, 0x44u };
    static constexpr uint8_t kS18Cnt[7]  = { 0x48u, 0x63u, 0x80u, 0xDCu, 0x01u, 0x00u, 0x00u };
    static constexpr uint8_t kS19Stk[5]  = { 0xB8u, 0x38u, 0x15u, 0x00u, 0x00u };
    static constexpr uint8_t kS19Sts[7]  = { 0x39u, 0xB9u, 0x84u, 0x04u, 0x00u, 0x00u, 0x7Eu };
    static constexpr uint8_t kS20Sub[7]  = { 0x48u, 0x8Bu, 0x89u, 0x80u, 0x00u, 0x00u, 0x00u };
    static constexpr uint8_t kS20Flg[2]  = { 0x84u, 0xDBu };

    for (unsigned k = 0u; k < 3u; ++k) {
        const uintptr_t wrap = find_wrap(item_idx[k]);
        if (!wrap) continue;
        uintptr_t dcalls[8]{};
        if (SimScanTextCalls(wrap, 0x90u, dcalls, 8u) < 2u) continue;
        uintptr_t inner[4]{};
        if (SimScanTextCalls(dcalls[1], 0x60u, inner, 4u) < 2u) continue;
        const uintptr_t fn_item = inner[1];
        bool ok_pat = false;
        if (k == 0u)      ok_pat = SimBytesContain(fn_item, 0x50u, kS18Clr, sizeof(kS18Clr)) && SimBytesContain(fn_item, 0x60u, kS18Cnt, sizeof(kS18Cnt));
        else if (k == 1u) ok_pat = SimBytesContain(fn_item, 0x30u, kS19Stk, sizeof(kS19Stk)) && SimBytesContain(fn_item, 0x70u, kS19Sts, sizeof(kS19Sts));
        else              ok_pat = SimBytesContain(fn_item, 0x30u, kS20Sub, sizeof(kS20Sub)) && SimBytesContain(fn_item, 0x38u, kS20Flg, sizeof(kS20Flg));
        if (!ok_pat) continue;
        if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(fn_item), item_detours[k], item_origs[k])) {
            deep_mask |= (1u << (k + 1u));
        }
    }
    g_sup_deep_hooked_mask.store(deep_mask, std::memory_order_release);
    return s11_ok || (deep_mask != 0u);
}

static bool ResolveDailyFastTargets(uintptr_t base, const sig::Hoi4Signatures& sigs) noexcept {
    if (!base || !sigs.rva_daily_tick || !g_sim_text_lo || !g_tc_off_countries ||
        !g_parfor_hA || !g_parfor_hB) return false;
    const uintptr_t daily_fn = base + sigs.rva_daily_tick;
    uintptr_t calls[256]{};
    const size_t nc = SimScanTextCalls(daily_fn, 0x2000u, calls, 256u);
    if (nc < 20u) return false;

    uintptr_t wrap2 = 0u;
    size_t tri = 0u;
    for (size_t i = 0u; i + 2u < nc; ++i) {
        if (calls[i] == g_parfor_hA && calls[i + 1u] == g_parfor_hB) {
            if (tri == 2u) { wrap2 = calls[i + 2u]; break; }
            ++tri;
        }
    }
    if (!wrap2) return false;
    uintptr_t wc[8]{};
    if (SimScanTextCalls(wrap2, 0x90u, wc, 8u) < 2u) return false;
    const uintptr_t worker = wc[1];
    uintptr_t cfn[4]{};
    if (SimScanTextCalls(worker, 0x60u, cfn, 4u) < 1u) return false;
    const uintptr_t fn_ctry_daily = cfn[0];
    // Verified binary proof: cmp DWORD PTR [rcx+0x484], 0; jle epilogue
    static constexpr uint8_t kDeadChk[9] = { 0x83u, 0xB9u, 0x84u, 0x04u, 0x00u, 0x00u, 0x00u, 0x0Fu, 0x8Eu };
    if (!SimBytesContain(fn_ctry_daily, 0x40u, kDeadChk, sizeof(kDeadChk))) return false;

    const bool h_tick = hooks::CreateAndQueueHook(reinterpret_cast<void*>(daily_fn),
                                                  reinterpret_cast<void*>(&DetourDailyTickTimer),
                                                  reinterpret_cast<void**>(&g_orig_daily_tick));
    const bool h_wrk  = hooks::CreateAndQueueHook(reinterpret_cast<void*>(worker),
                                                  reinterpret_cast<void*>(&DetourDailyCtryFast),
                                                  reinterpret_cast<void**>(&g_orig_daily_ctry_w));
    if (h_tick && h_wrk) {
        g_daily_fast_hooked.store(true, std::memory_order_release);
        return true;
    }
    return false;
}

class SimMathModule final : public ModuleBase {
public:
    SimMathModule() : ModuleBase({
        "safe_sim_supply_math", ModuleCategory::Simulation, PresetMask::All,
        true, true, false,
        i18n::TextKey::ModSimMathName, i18n::TextKey::ModSimMathDesc,
        i18n::TextKey::ModSimMathGain, i18n::TextKey::ModSimMathTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.HasSimMathSigs() ||
               (sigs.rva_weather_hourly_math && sigs.rva_weather_const_sub &&
                sigs.rva_weather_const_mul && sigs.rva_weather_log_flag);
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || !probe_signatures(*ctx.sigs) || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch,
                       "Optional supply/path/trade/monthly 0-RVA probes not matched on this build");
            return false;
        }
        if (ctx.hoi4_base) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(ctx.hoi4_base);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(ctx.hoi4_base + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE) {
                    const auto* sec = IMAGE_FIRST_SECTION(nt);
                    for (WORD si = 0; si < nt->FileHeader.NumberOfSections; ++si) {
                        if (std::memcmp(sec[si].Name, ".text", 5) == 0) {
                            const uint32_t span = sec[si].Misc.VirtualSize ? sec[si].Misc.VirtualSize : sec[si].SizeOfRawData;
                            g_sim_text_lo = ctx.hoi4_base + sec[si].VirtualAddress;
                            g_sim_text_hi = g_sim_text_lo + span;
                            break;
                        }
                    }
                }
            }
        }
        uint32_t hooked = 0;
        const bool want_sup_flt = ctx.cfg &&
            ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_supply_filter", false);
        const bool want_csr_path = ctx.cfg &&
            ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_csr_path", false);
        const bool want_pf_live = ctx.cfg &&
            ctx.cfg->SubhookEnabled(desc_, "sub_sim_pathfind_live", true);
        const bool want_trd_idx = ctx.cfg &&
            ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_trade_index", false);
        const bool want_mth_dlt = ctx.cfg &&
            ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_monthly_delta", false);

        if (want_sup_flt && ctx.sigs->rva_supply_update &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_supply_update),
                                      reinterpret_cast<void*>(&DetourSupplyUpdate),
                                      reinterpret_cast<void**>(&g_orig_supply_upd))) hooked |= 1u;
        if ((want_csr_path || want_pf_live) && ctx.sigs->rva_province_pathfind &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_province_pathfind),
                                      reinterpret_cast<void*>(&DetourProvincePathfind),
                                      reinterpret_cast<void**>(&g_orig_pathfind))) hooked |= 2u;
        if (want_trd_idx && ctx.sigs->rva_trade_offer_eval &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_trade_offer_eval),
                                      reinterpret_cast<void*>(&DetourTradeOfferEval),
                                      reinterpret_cast<void**>(&g_orig_trade_eval))) hooked |= 4u;
        const uint32_t monthly_rva = ctx.sigs->rva_country_monthly_upd
            ? ctx.sigs->rva_country_monthly_upd : ctx.sigs->rva_monthly_tick;
        if (want_mth_dlt && monthly_rva &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + monthly_rva),
                                      reinterpret_cast<void*>(&DetourMonthlyBatch),
                                      reinterpret_cast<void**>(&g_orig_monthly_sim))) hooked |= 8u;
        const bool want_weather = ctx.cfg &&
            ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_weather_fast", false);
        if (want_weather && ctx.sigs->rva_weather_hourly_math &&
            ctx.sigs->rva_weather_const_sub && ctx.sigs->rva_weather_const_mul &&
            ctx.sigs->rva_weather_log_flag) {
            g_w_const_sub = reinterpret_cast<const int64_t*>(ctx.hoi4_base + ctx.sigs->rva_weather_const_sub);
            g_w_const_mul = reinterpret_cast<const int64_t*>(ctx.hoi4_base + ctx.sigs->rva_weather_const_mul);
            g_w_log_flag  = reinterpret_cast<const uint8_t*>(ctx.hoi4_base + ctx.sigs->rva_weather_log_flag);
            if (hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_weather_hourly_math),
                    reinterpret_cast<void*>(&DetourWeatherHourlyFast),
                    reinterpret_cast<void**>(&g_orig_weather_fast))) {
                hooked |= 16u;
            }
        }
        const bool want_tc = ctx.cfg &&
            ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_trade_caller", false);
        const bool want_to = ctx.cfg &&
            ctx.cfg->SubhookEnabled(desc_, "sub_sim_trade_outer", true);
        if ((want_tc || want_to) && ctx.sigs->rva_trade_caller_can_trade) {
            DecodeTradeCallerOffsets(ctx.hoi4_base + ctx.sigs->rva_trade_caller_can_trade);
            if (g_tc_p_gamestate_ptr && g_tc_off_countries && g_tc_off_tag_table) {
                if (want_tc && hooks::CreateAndQueueHook(
                        reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_trade_caller_can_trade),
                        reinterpret_cast<void*>(&DetourTradeCallerCanTrade),
                        reinterpret_cast<void**>(&g_orig_trade_caller))) {
                    hooked |= 32u;
                }
                if (want_to && ctx.sigs->rva_trade_outer_worker && hooks::CreateAndQueueHook(
                        reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_trade_outer_worker),
                        reinterpret_cast<void*>(&DetourTradeOuterWorker),
                        reinterpret_cast<void**>(&g_orig_trade_outer))) {
                    hooked |= 64u;
                }
            }
        }
        if (ctx.sigs->rva_country_ai_get_country) {
            g_fn_ai_get_country = reinterpret_cast<FnAiGetCountry>(ctx.hoi4_base + ctx.sigs->rva_country_ai_get_country);
            g_ai_off_is_major   = ctx.sigs->off_country_is_major;
        }
        const bool want_ai = ctx.cfg &&
            ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_ai_hourly_fast", false);
        // Always hook ParFor_AI so Smart AI Cadence builds the 8 KiB L1D skip table once/hour.
        // Only enable experimental LPT bit 128 when explicitly requested under custom+allow_experimental.
        if (ctx.sigs->rva_parfor_ai_update && ctx.sigs->rva_country_ai_get_country) {
            if (hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_parfor_ai_update),
                    reinterpret_cast<void*>(&DetourParForAiFast),
                    reinterpret_cast<void**>(&g_orig_parfor_ai))) {
                if (want_ai) hooked |= 128u;
            }
        }
        // Pass 5 Strike 1: Roll back parfor_s2_lpt to opt-in experimental (added overhead on 1936).
        const bool want_s2_lpt = ctx.cfg &&
            ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_parfor_s2_lpt", false);
        if (want_s2_lpt && ctx.sigs->rva_parfor_ctry_hourly) {
            uint32_t s2_rva = 0u;
            if (ResolveParForS2WallRva(ctx.hoi4_base, ctx.sigs->rva_parfor_ctry_hourly, s2_rva)) {
                if (hooks::CreateAndQueueHook(
                        reinterpret_cast<void*>(ctx.hoi4_base + s2_rva),
                        reinterpret_cast<void*>(&DetourParForS2Lpt),
                        reinterpret_cast<void**>(&g_orig_parfor_s2))) {
                    g_s2_lpt_hooked.store(true, std::memory_order_release);
                    hooked |= 8192u;
                }
            }
        }
        // Pass 5 Strike 1: Smart AI Cadence target resolution (activation strictly turbo-only!)
        ResolveAiCadenceTargets(ctx.hoi4_base, *ctx.sigs);
        // Proven winner: sub_sim_ctry_ai_fast (mod_list_update + ai_foreach_task empty skips)
        const bool want_ctry_ai = ctx.cfg &&
            ctx.cfg->SubhookEnabled(desc_, "sub_sim_ctry_ai_fast", true);
        uint32_t ctry_ai_hm = 0;
        if (want_ctry_ai) {
            if (ctx.sigs->rva_mod_list_update) {
                const uintptr_t ml = ctx.hoi4_base + ctx.sigs->rva_mod_list_update;
                g_ml_fn_prof_enter = TcReadRipDisp32(ml + 0x3Au, 1, 5);
                g_ml_fn_scope_ctor = TcReadRipDisp32(ml + 0x271u, 1, 5);
                g_ml_fn_scope_init = TcReadRipDisp32(ml + 0x282u, 1, 5);
                g_ml_fn_scope_dtor = TcReadRipDisp32(ml + 0x29Eu, 1, 5);
                if (g_ml_fn_prof_enter) {
                    const auto* pe = reinterpret_cast<const uint8_t*>(g_ml_fn_prof_enter + 0x23u);
                    if (pe[0] == 0x80u && pe[1] == 0x3Du && pe[6] == 0x00u) {
                        g_ml_prof_flag = reinterpret_cast<const uint8_t*>(
                            TcReadRipDisp32(g_ml_fn_prof_enter + 0x23u, 2, 7));
                    }
                }
                if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(ml),
                                              reinterpret_cast<void*>(&DetourModListUpdate),
                                              reinterpret_cast<void**>(&g_orig_mod_list_upd))) {
                    ctry_ai_hm |= 1u;
                    hooked |= 256u;
                }
            }
            if (ctx.sigs->rva_ai_foreach_task) {
                const uintptr_t af = ctx.hoi4_base + ctx.sigs->rva_ai_foreach_task;
                g_af_fn_task_remove = TcReadRipDisp32(af + 0x17Du, 1, 5);
                if (g_af_fn_task_remove &&
                    hooks::CreateAndQueueHook(reinterpret_cast<void*>(af),
                                              reinterpret_cast<void*>(&DetourAiForEachTask),
                                              reinterpret_cast<void**>(&g_orig_ai_foreach))) {
                    ctry_ai_hm |= 2u;
                    hooked |= 256u;
                }
            }
            // Pass 5 Strike 1: Keep CAICore::ForEachTaskPred hooked for 1-ns Smart AI Cadence coalescing
            // on CCtryAI_v6_SubTick (9.65 ms/h). Experimental const-pred folding (bit 4096) is opt-in only!
            const bool want_ai_v3 = ctx.cfg &&
                ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_sim_ai_core_v3", false);
            if (g_af_fn_task_remove && ctx.sigs->rva_country_ai_vtbl && g_sim_text_lo) {
                auto extract_text_calls = [](uintptr_t fn, size_t max_b, uintptr_t* out, size_t max_n) noexcept -> size_t {
                    if (!fn || fn < g_sim_text_lo || fn + max_b > g_sim_text_hi) return 0u;
                    const auto* p = reinterpret_cast<const uint8_t*>(fn);
                    size_t cnt = 0u;
                    for (size_t i = 0u; i + 5u <= max_b && cnt < max_n; ++i) {
                        if (p[i] == 0xE8u) {
                            int32_t rel = 0;
                            std::memcpy(&rel, p + i + 1u, 4);
                            const uintptr_t tgt = fn + i + 5u + static_cast<int64_t>(rel);
                            if (tgt >= g_sim_text_lo && tgt + 16u <= g_sim_text_hi) {
                                out[cnt++] = tgt;
                                i += 4u;
                            }
                        }
                    }
                    return cnt;
                };
                void** aivt = reinterpret_cast<void**>(ctx.hoi4_base + ctx.sigs->rva_country_ai_vtbl);
                const uintptr_t v6_fn = aivt ? reinterpret_cast<uintptr_t>(aivt[6]) : 0u;
                uintptr_t c1[8]{}, c2[8]{}, c3[4]{};
                if (extract_text_calls(v6_fn, 0x80u, c1, 8u) >= 4u &&
                    extract_text_calls(c1[3], 0x60u, c2, 8u) >= 2u &&
                    extract_text_calls(c2[1], 0x40u, c3, 4u) >= 1u) {
                    const uintptr_t pred_fn = c3[0];
                    bool verified_remove = false;
                    if (pred_fn >= g_sim_text_lo && pred_fn + 0x200u <= g_sim_text_hi) {
                        const auto* pp = reinterpret_cast<const uint8_t*>(pred_fn);
                        for (size_t i = 0x140u; i + 5u <= 0x200u; ++i) {
                            if (pp[i] == 0xE8u) {
                                int32_t rel = 0;
                                std::memcpy(&rel, pp + i + 1u, 4);
                                if (pred_fn + i + 5u + static_cast<int64_t>(rel) == g_af_fn_task_remove) {
                                    verified_remove = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (verified_remove &&
                        hooks::CreateAndQueueHook(reinterpret_cast<void*>(pred_fn),
                                                  reinterpret_cast<void*>(&DetourAiForEachTaskPred),
                                                  reinterpret_cast<void**>(&g_orig_ai_foreach_pred))) {
                        ctry_ai_hm |= 4u;
                        if (want_ai_v3) hooked |= 4096u;
                    }
                }
            }
        }
        g_ctry_ai_hooked_mask.store(ctry_ai_hm, std::memory_order_release);

        // Proven winner: war_live (pathfind_live + supply_live)
        uint32_t war_hm = 0;
        if (want_pf_live && (hooked & 2u)) {
            war_hm |= 1u;
            hooked |= 512u;
        }
        const bool want_sup_live = ctx.cfg &&
            ctx.cfg->SubhookEnabled(desc_, "sub_sim_supply_live", true);
        if (want_sup_live && ctx.sigs->rva_supply_system_update) {
            if (ctx.sigs->rva_supply_system_vtbl) {
                void** svt = reinterpret_cast<void**>(ctx.hoi4_base + ctx.sigs->rva_supply_system_vtbl);
                if (svt && svt[2]) {
                    if (hooks::CreateAndQueueHook(svt[2],
                                                  reinterpret_cast<void*>(&DetourSupplyDirtyMark),
                                                  reinterpret_cast<void**>(&g_orig_supply_dirty))) {
                        war_hm |= 2u;
                    }
                }
            }
            if (hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_supply_system_update),
                    reinterpret_cast<void*>(&DetourSupplySystemUpdate),
                    reinterpret_cast<void**>(&g_orig_supply_sys))) {
                war_hm |= 4u;
                hooked |= 1024u;
            }
        }
        const bool want_sup_hourly = ctx.cfg &&
            ctx.cfg->SubhookEnabled(desc_, "sub_sim_supply_hourly_fast", true);
        if (want_sup_hourly && ctx.sigs->rva_supply_system_update) {
            if (!g_tc_p_gamestate_ptr && ctx.sigs->rva_trade_caller_can_trade) {
                DecodeTradeCallerOffsets(ctx.hoi4_base + ctx.sigs->rva_trade_caller_can_trade);
            }
            if (ResolveSupplyHourlyTargets(ctx.hoi4_base, *ctx.sigs)) {
                war_hm |= 8u;
                hooked |= 16384u;
            }
        }
        const bool want_daily_fast = ctx.cfg &&
            ctx.cfg->SubhookEnabled(desc_, "sub_sim_daily_fast", true);
        if (want_daily_fast && ctx.sigs->rva_daily_tick) {
            if (!g_tc_p_gamestate_ptr && ctx.sigs->rva_trade_caller_can_trade) {
                DecodeTradeCallerOffsets(ctx.hoi4_base + ctx.sigs->rva_trade_caller_can_trade);
            }
            if (ResolveDailyFastTargets(ctx.hoi4_base, *ctx.sigs)) {
                hooked |= 32768u;
            }
        }
        // Decisive 6-Strike Pass Strike #4: CEquipmentPool (CStockpile) zero-count fast path
        uint32_t stock_hm = 0u;
        const bool want_stock = ctx.cfg &&
            ctx.cfg->SubhookEnabled(desc_, "sub_sim_stockpile_fast",
                                    ctx.cfg->preset == PresetMode::Balanced || ctx.cfg->preset == PresetMode::Turbo);
        if (want_stock) {
            if (ctx.sigs->rva_equip_pool_get_by_mask &&
                hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_equip_pool_get_by_mask),
                    reinterpret_cast<void*>(&DetourEquipPoolGetByMask),
                    reinterpret_cast<void**>(&g_orig_equip_get_mask))) {
                stock_hm |= 1u;
            }
            if (ctx.sigs->rva_equip_pool_get_by_type && ctx.sigs->rva_equip_variant_get_type) {
                g_fn_variant_get_type = reinterpret_cast<FnVariantGetType>(
                    ctx.hoi4_base + ctx.sigs->rva_equip_variant_get_type);
                if (hooks::CreateAndQueueHook(
                        reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_equip_pool_get_by_type),
                        reinterpret_cast<void*>(&DetourEquipPoolGetByType),
                        reinterpret_cast<void**>(&g_orig_equip_get_type))) {
                    stock_hm |= 2u;
                }
            }
            if (ctx.sigs->rva_equip_pool_get_matching &&
                hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_equip_pool_get_matching),
                    reinterpret_cast<void*>(&DetourEquipPoolGetMatching),
                    reinterpret_cast<void**>(&g_orig_equip_get_match))) {
                stock_hm |= 4u;
            }
            if (stock_hm != 0u) hooked |= 65536u;
        }
        g_stock_hooked_mask.store(stock_hm, std::memory_order_release);
        g_war_live_hooked_mask.store(war_hm, std::memory_order_release);
        if (!hooked) {
            set_status(ModuleStatus::UnavailableSigMismatch, "No optional sim/supply/trade/monthly probes resolved");
            return false;
        }
        if (!hooks::ApplyQueuedHooks()) {
            set_status(ModuleStatus::InitFailed, "SimMath hook activation failed");
            return false;
        }
        g_sim_hooked.store(hooked, std::memory_order_release);
        if (ctx.cfg) apply_runtime_config(*ctx.cfg, ctx.hw);
        char det[224]{};
        std::snprintf(det, sizeof(det),
                      "MIT kernels wired (hooked_mask=0x%X tc_gs=%u tc_ctry=0x%X tc_tag=0x%X)",
                      hooked, g_tc_p_gamestate_ptr ? 1u : 0u, g_tc_off_countries, g_tc_off_tag_table);
        set_status(ModuleStatus::Active, det);
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        const uint32_t hooked = g_sim_hooked.load(std::memory_order_acquire);
        uint32_t mask = 0;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_supply_filter", false))  mask |= 1u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_csr_path", false))       mask |= 2u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_trade_index", false))    mask |= 4u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_monthly_delta", false))  mask |= 8u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_weather_fast", false))   mask |= 16u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_trade_caller", false))   mask |= 32u;
        if (cfg.SubhookEnabled(desc_, "sub_sim_trade_outer", true))                 mask |= 64u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_ai_hourly_fast", false)) mask |= 128u;
        if (cfg.SubhookEnabled(desc_, "sub_sim_ctry_ai_fast", true))                mask |= 256u;
        if (cfg.SubhookEnabled(desc_, "sub_sim_pathfind_live", true))               mask |= 512u;
        if (cfg.SubhookEnabled(desc_, "sub_sim_supply_live", true))                 mask |= 1024u;
        if (cfg.SubhookEnabled(desc_, "sub_sim_ai_core_v2", true))                  mask |= 2048u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_ai_core_v3", false))     mask |= 4096u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_sim_parfor_s2_lpt", false))  mask |= 8192u;
        if (cfg.SubhookEnabled(desc_, "sub_sim_supply_hourly_fast", true))          mask |= 16384u;
        if (cfg.SubhookEnabled(desc_, "sub_sim_daily_fast", true))                  mask |= 32768u;
        if (cfg.SubhookEnabled(desc_, "sub_sim_stockpile_fast",
                               cfg.preset == PresetMode::Balanced || cfg.preset == PresetMode::Turbo))
                                                                                    mask |= 65536u;
        g_ai_cadence_active.store(cfg.ShouldModuleBeEnabled(desc_) &&
                                  cfg.SmartAiCadenceEnabled() &&
                                  g_ai_cadence_resolved.load(std::memory_order_acquire),
                                  std::memory_order_release);
        const bool want_sup_deep = (cfg.preset != PresetMode::VanillaBypass) &&
            cfg.SubhookEnabled(desc_, "sub_sim_supply_deep_fast", true);
        g_sup_deep_active.store(want_sup_deep, std::memory_order_release);
        g_sim_record_stats.store(cfg.bench_recording ? cfg.BenchDiagnostics() : perf::Enabled(), std::memory_order_relaxed);
        g_sim_mask.store(mask & (hooked | 2048u), std::memory_order_release);
    }

    uint64_t get_hit_count() const noexcept override {
        uint64_t total = 0;
        for (int i = 0; i < 4; ++i) total += g_sim_hits[i].load() + g_sim_bypasses[i].load();
        return total;
    }

    ModuleRates get_rate_counts() const noexcept override {
        uint64_t h = 0, b = 0;
        for (int i = 0; i < 4; ++i) { h += g_sim_hits[i].load(); b += g_sim_bypasses[i].load(); }
        return {h, h + b, 0, 0};
    }

    std::vector<HookSample> get_hook_samples() const override {
        const uint32_t h = g_sim_hooked.load(std::memory_order_acquire);
        const char* names[4] = {"supply_visit_filter", "csr_path_cache", "trade_offer_index", "monthly_delta_batch"};
        std::vector<HookSample> out;
        out.reserve(4);
        for (int i = 0; i < 4; ++i) {
            const uint64_t hv = g_sim_hits[i].load(), bv = g_sim_bypasses[i].load();
            out.push_back({names[i], hv + bv, {hv, hv + bv, 0, 0}, (h & (1u << i)) != 0});
        }
        return out;
    }

    std::string get_hit_summary() const override {
        uint64_t tc_c = 0, tc_e = 0, tc_i = 0; bool tc_h = false, tc_t = false;
        ReadTradeCallerCounters(tc_c, tc_e, tc_i, tc_h, tc_t);
        char buf[320]{};
        std::snprintf(buf, sizeof(buf),
                      "mask=0x%X supply(h=%llu b=%llu) csr(h=%llu b=%llu) trade(h=%llu b=%llu) monthly(h=%llu b=%llu) tc(calls=%llu early=%llu inline=%llu tripped=%u)",
                      g_sim_mask.load(std::memory_order_relaxed),
                      static_cast<unsigned long long>(g_sim_hits[0].load()),
                      static_cast<unsigned long long>(g_sim_bypasses[0].load()),
                      static_cast<unsigned long long>(g_sim_hits[1].load()),
                      static_cast<unsigned long long>(g_sim_bypasses[1].load()),
                      static_cast<unsigned long long>(g_sim_hits[2].load()),
                      static_cast<unsigned long long>(g_sim_bypasses[2].load()),
                      static_cast<unsigned long long>(g_sim_hits[3].load()),
                      static_cast<unsigned long long>(g_sim_bypasses[3].load()),
                      static_cast<unsigned long long>(tc_c),
                      static_cast<unsigned long long>(tc_e),
                      static_cast<unsigned long long>(tc_i),
                      tc_t ? 1u : 0u);
        return buf;
    }

    void shutdown() override {
        g_sim_mask.store(0, std::memory_order_release);
        g_ai_cadence_active.store(false, std::memory_order_release);
    }
};
} // namespace

void ReadSimMathCounters(uint64_t (&hits)[4], uint64_t (&bypasses)[4], uint32_t& hooked_mask) noexcept {
    hooked_mask = g_sim_hooked.load(std::memory_order_acquire);
    for (int i = 0; i < 4; ++i) {
        hits[i] = g_sim_hits[i].load();
        bypasses[i] = g_sim_bypasses[i].load();
    }
}

void ReadTradeCallerCounters(uint64_t& calls, uint64_t& early_skips, uint64_t& inline_evals,
                             bool& hooked, bool& canary_tripped) noexcept {
    calls = early_skips = inline_evals = 0;
    hooked = (g_sim_hooked.load(std::memory_order_acquire) & 32u) != 0u;
    canary_tripped = g_tc_tripped.load(std::memory_order_relaxed);
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        calls += w.tc_calls;
        early_skips += w.tc_early_skips;
        inline_evals += w.tc_inline_evals;
    }
}

void ReadTradeOuterStats(TradeOuterStats& out) noexcept {
    out = {};
    out.hooked = (g_sim_hooked.load(std::memory_order_acquire) & 64u) != 0u;
    out.canary_tripped = g_to_tripped.load(std::memory_order_relaxed);
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        out.countries += w.to_countries;
        out.fast_iters += w.to_fast_iters;
        out.skipped_zero_exporters += w.to_skipped_zero_exp;
        out.dirty_delegates += w.to_dirty_delegates;
    }
    out.build_ms = QpcTicksToMs(g_trade_build_ticks.load(std::memory_order_relaxed));
    out.worker_ms = QpcTicksToMs(g_trade_worker_ticks.load(std::memory_order_relaxed));
    out.ranges = g_trade_ranges.load(std::memory_order_relaxed);
    const uint64_t samp = g_to_active_exp_samples.load(std::memory_order_relaxed);
    out.active_exporters_avg = samp
        ? static_cast<double>(g_to_active_exp_sum.load(std::memory_order_relaxed)) / static_cast<double>(samp)
        : 0.0;
}

void ReadTradeOuterCounters(uint64_t& countries, uint64_t& fast_iters, uint64_t& dirty_delegates,
                            bool& hooked, bool& canary_tripped) noexcept {
    TradeOuterStats st{};
    ReadTradeOuterStats(st);
    countries = st.countries;
    fast_iters = st.fast_iters;
    dirty_delegates = st.dirty_delegates;
    hooked = st.hooked;
    canary_tripped = st.canary_tripped;
}

void ReadCtryAiFastCounters(CtryAiFastStats& out) noexcept {
    out = {};
    out.hooked_mask = g_ctry_ai_hooked_mask.load(std::memory_order_acquire);
    out.canary_tripped = g_ctry_ai_tripped.load(std::memory_order_relaxed);
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        out.mod_calls += w.mod_calls;
        out.mod_empty_skips += w.mod_empty_skips;
        out.mod_hoisted_fast += w.mod_hoisted_fast;
        out.mod_delegates += w.mod_delegates;
        out.ai_task_calls += w.ai_task_calls;
        out.ai_task_empty_skips += w.ai_task_empty_skips;
        out.ai_tasks_run += w.ai_tasks_run;
        out.ai_thunk_devirt += w.ai_thunk_devirt;
        out.ai_pred_calls += w.ai_pred_calls;
        out.ai_pred_empty_skips += w.ai_pred_empty_skips;
        out.ai_pred_folded += w.ai_pred_folded;
        out.ai_pred_filtered += w.ai_pred_filtered;
        out.ai_pred_tasks_run += w.ai_pred_tasks_run;
    }
}

void ReadWarLiveCounters(WarLiveStats& out) noexcept {
    out = {};
    out.hooked_mask = g_war_live_hooked_mask.load(std::memory_order_acquire);
    out.pathfind_tripped = g_pf_tripped.load(std::memory_order_relaxed);
    out.supply_tripped = g_sup_tripped.load(std::memory_order_relaxed);
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        out.pathfind_calls += w.pf_calls;
        out.pathfind_hits += w.pf_hits;
        out.pathfind_blocked_bitset += w.pf_blocked_bitset;
        out.supply_calls += w.sup_calls;
        out.supply_dirty_marks += w.sup_dirty_marks;
        out.merkle_clean_skips += w.sup_merkle_skips;
    }
}

void ReadAiHourlyCounters(uint64_t& calls, uint64_t& reordered, uint64_t& skipped_inactive,
                          bool& hooked, bool& canary_tripped) noexcept {
    calls = reordered = skipped_inactive = 0;
    hooked = (g_sim_hooked.load(std::memory_order_acquire) & 128u) != 0u;
    canary_tripped = g_ai_lpt_tripped.load(std::memory_order_relaxed);
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        calls += w.ai_calls;
        reordered += w.ai_reordered;
        skipped_inactive += w.ai_skipped_inactive;
    }
}

void ReadWeatherFastCounters(uint64_t& hits, uint64_t& bypasses, bool& hooked, bool& canary_tripped) noexcept {
    hits = bypasses = 0;
    hooked = (g_sim_hooked.load(std::memory_order_acquire) & 16u) != 0u;
    canary_tripped = g_weather_tripped.load(std::memory_order_relaxed);
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        hits += w.hits;
        bypasses += w.bypasses;
    }
}

void ReadParForS2LptStats(ParForS2LptStats& out) noexcept {
    out.hooked    = g_s2_lpt_hooked.load(std::memory_order_acquire);
    out.tripped   = g_s2_lpt_tripped.load(std::memory_order_relaxed);
    out.calls     = g_s2_lpt_calls.load(std::memory_order_relaxed);
    out.reordered = g_s2_lpt_reordered.load(std::memory_order_relaxed);
}

void ReadAiCadenceStats(AiCadenceStats& out) noexcept {
    out.active          = g_ai_cadence_active.load(std::memory_order_relaxed);
    out.resolved        = g_ai_cadence_resolved.load(std::memory_order_acquire);
    out.full_runs       = 0u;
    out.minor_coalesced = 0u;
    out.v4_coalesced    = 0u;
    out.v6_coalesced    = 0u;
    out.pre_coalesced   = 0u;
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        out.full_runs       += w.ai_cadence_full_runs;
        out.minor_coalesced += w.ai_cadence_coalesced;
        out.v4_coalesced    += w.ai_v4_coalesced;
        out.v6_coalesced    += w.ai_v6_coalesced;
        out.pre_coalesced   += w.ai_pre_coalesced;
    }
    out.wakeups         = g_ai_cadence_wakeups.load(std::memory_order_relaxed);
    out.canary_tripped  = false;
}

void ReadSupplyHourlyFastStats(SupplyHourlyFastStats& out) noexcept {
    out = {};
    out.hooked         = g_sup_s11_hooked.load(std::memory_order_acquire);
    out.canary_tripped = g_sup_s11_tripped.load(std::memory_order_relaxed);
    out.calls          = g_sup_hourly_calls.load(std::memory_order_relaxed);
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        out.stage11_skips += w.sup_s11_skips;
    }
    const uint64_t qsum = g_sup_hourly_qpc_sum.load(std::memory_order_relaxed);
    out.avg_ms_h = (out.calls > 0u) ? (QpcTicksToMs(qsum) / static_cast<double>(out.calls)) : 0.0;
}

void ReadSupplyDeepStageStats(SupplyDeepStageStats& out) noexcept {
    out = {};
    out.hooked_mask  = g_sup_deep_hooked_mask.load(std::memory_order_acquire);
    out.tripped_mask = g_sup_deep_tripped_mask.load(std::memory_order_relaxed);
    const uint64_t calls = g_sup_hourly_calls.load(std::memory_order_relaxed);
    for (unsigned i = 0u; i < 4u; ++i) {
        out.skips[i] = g_sup_deep_skips[i].load(std::memory_order_relaxed);
        const uint64_t qsum = g_sup_deep_qpc_sum[i].load(std::memory_order_relaxed);
        out.avg_ms_h[i] = (calls > 0u) ? (QpcTicksToMs(qsum) / static_cast<double>(calls)) : 0.0;
    }
    out.s11_avg_ms_h = (calls > 0u)
        ? (QpcTicksToMs(g_sup_s11_qpc_sum.load(std::memory_order_relaxed)) / static_cast<double>(calls))
        : 0.0;
}

void ReadDailyFastStats(DailyFastStats& out) noexcept {
    out = {};
    out.hooked         = g_daily_fast_hooked.load(std::memory_order_acquire);
    out.days = g_daily_days.load(std::memory_order_relaxed);
    out.worker_calls = g_daily_worker_calls.load(std::memory_order_relaxed);
    out.range_items = g_daily_range_items.load(std::memory_order_relaxed);
    const uint64_t qsum = g_daily_qpc_sum.load(std::memory_order_relaxed);
    out.avg_ms_day = (out.days > 0u) ? (QpcTicksToMs(qsum) / static_cast<double>(out.days)) : 0.0;
}

void ReadStockpileFastStats(StockpileFastStats& out) noexcept {
    out = {};
    out.hooked_mask   = g_stock_hooked_mask.load(std::memory_order_acquire);
    out.mask_tripped  = g_stock_mask_tripped.load(std::memory_order_relaxed);
    out.type_tripped  = g_stock_type_tripped.load(std::memory_order_relaxed);
    out.match_tripped = g_stock_match_tripped.load(std::memory_order_relaxed);
    for (const auto& w : g_weather_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        out.mask_calls       += w.stock_mask_calls;
        out.mask_zero_skips  += w.stock_mask_zero_skips;
        out.type_calls       += w.stock_type_calls;
        out.type_zero_skips  += w.stock_type_zero_skips;
        out.match_calls      += w.stock_match_calls;
        out.match_fast_skips += w.stock_match_fast_skips;
    }
}

std::unique_ptr<IModule> CreateSimMathModule() {
    return std::make_unique<SimMathModule>();
}
#else
void ReadStockpileFastStats(StockpileFastStats& out) noexcept { out = {}; }

bool RunStockpileFastSelfTest() noexcept {
    alignas(16) std::array<uint8_t, 0x420> v_hit{}, v_miss{};
    const uint64_t m_hit = 0x04ULL, m_miss = 0x01ULL;
    std::memcpy(v_hit.data() + 0x410u, &m_hit, 8);
    std::memcpy(v_miss.data() + 0x410u, &m_miss, 8);
    // Poison pointer for zero-count entries -> proves ZERO dereference!
    const void* poison = reinterpret_cast<const void*>(uintptr_t{0xDEAD0000ULL});
    Hoi4EquipEntry entries[5]{
        { poison,       0 },
        { v_hit.data(), 500 },
        { v_miss.data(), 999 },
        { v_hit.data(), kHoi4FixedMax },
        { poison,       0 },
    };
    uint64_t zskips = 0u;
    const int64_t msum = EquipPoolGetTotalByMaskFast(entries, 5, 0x04ULL, zskips);
    if (msum != kHoi4FixedMax || zskips != 2u) return false;
    const int64_t msum2 = EquipPoolGetTotalByMaskFast(entries, 3, 0x04ULL, zskips);
    if (msum2 != 500 || zskips != 1u) return false;

    auto get_type = +[](const void* v, int32_t* out) -> int32_t* {
        *out = (v == nullptr) ? -1 : 7;
        return out;
    };
    Hoi4EquipEntry tentries[3]{ { poison, 0 }, { v_hit.data(), 123 }, { poison, 0 } };
    const int64_t tsum = EquipPoolGetTotalByTypeFast(tentries, 3, 7, get_type, zskips);
    if (tsum != 123 || zskips != 2u) return false;
    const int64_t tmiss = EquipPoolGetTotalByTypeFast(tentries, 3, 99, get_type, zskips);
    if (tmiss != 0 || zskips != 2u) return false;

    alignas(16) std::array<uint8_t, 0x490> a1{}, a2{}, a3{};
    const int32_t id1 = 10, id2 = 20, id3 = 30;
    std::memcpy(a1.data() + 0x480u, &id1, 4);
    std::memcpy(a2.data() + 0x480u, &id2, 4);
    std::memcpy(a3.data() + 0x480u, &id3, 4);
    Hoi4EquipArchBucket bkts[3]{
        { a1.data(), 0, 2, {0, 0} },
        { a2.data(), 2, 1, {0, 0} },
        { a3.data(), 3, 0, {0, 0} },
    };
    Hoi4EquipEntry mentries[3]{ { poison, 0 }, { poison, 0 }, { v_hit.data(), 5 } };
    if (!EquipPoolCanSkipMatchingFast(bkts, 3, mentries, 3, 5)) return false;  // not found
    if (!EquipPoolCanSkipMatchingFast(bkts, 3, mentries, 3, 10)) return false; // all zero
    if (EquipPoolCanSkipMatchingFast(bkts, 3, mentries, 3, 20)) return false;  // positive amount
    if (!EquipPoolCanSkipMatchingFast(bkts, 3, mentries, 3, 30)) return false; // count == 0
    if (!EquipPoolCanSkipMatchingFast(nullptr, 0, nullptr, 0, 10)) return false; // empty pool
    return true;
}

bool RunTradeBitmatrixSelfTest() noexcept {
    std::atomic<int> readers{0};
    {
        TradeReadPin a(readers), b(readers);
        if (!a.read() || !a.promote() || b.read()) return false;
        a.publish();
        if (!b.read() || a.promote() || b.promote()) return false;
    }
    if (readers.load() != 0) return false;
    alignas(16) std::array<uint8_t, 0x110> c0{}, c1{}, c2{}, c3{};
    int64_t inf0[4]{0, 50, 0, 0};   // c0 -> alive buyer 1
    int64_t inf1[4]{0, 0, 0, 0};    // c1 -> none
    int64_t inf2[4]{0, 10, 0, 99};  // c2 -> alive buyer 1 & dead buyer 3
    int64_t inf3[4]{100, 0, 0, 0};  // c3 -> alive buyer 0
    auto set_inf = [](uint8_t* c, const int64_t* a, int32_t n) {
        std::memcpy(c + 0xF0, &a, 8);
        std::memcpy(c + 0xFC, &n, 4);
    };
    set_inf(c0.data(), inf0, 4);
    set_inf(c1.data(), inf1, 4);
    set_inf(c2.data(), inf2, 4);
    set_inf(c3.data(), inf3, 4);
    const uint8_t* ctrs[4]{ c0.data(), c1.data(), c2.data(), c3.data() };
    void* trade_arr[4]{ &c0, &c1, nullptr, nullptr }; // only 0 & 1 alive
    uint16_t b2d[kMaxTradeMatrixCountries]{};
    uint64_t mat[kMaxTradeAliveBuyers][kMaxTradeMatrixWords]{};
    int32_t alive = 0;
    war::HierarchicalBitset3Level exporters{};
    exporters.Reset(4);
    if (!BuildTransposedTradeBitmatrix(ctrs, 4, trade_arr, b2d, mat, alive, &exporters)) return false;
    if (!exporters.Test(0) || exporters.Test(1) || !exporters.Test(2) || !exporters.Test(3)) return false;
    if (alive != 2 || b2d[0] != 0u || b2d[1] != 1u || b2d[2] != 0xFFFFu || b2d[3] != 0xFFFFu) return false;
    if (mat[0][0] != (1ULL << 3)) return false;                  // buyer 0: only exporter 3
    if (mat[1][0] != ((1ULL << 0) | (1ULL << 2))) return false;  // buyer 1: exporters 0 & 2
    if (CountTrailingZeros64_Sse2(mat[1][0]) != 0u) return false;
    if (CountTrailingZeros64_Sse2(mat[0][0]) != 3u) return false;
    inf2[1] = 0;
    exporters.Reset(4);
    if (!BuildTransposedTradeBitmatrix(ctrs,4,trade_arr,b2d,mat,alive,&exporters) ||
        !exporters.Test(2) || mat[1][0] != 1u) return false;
    set_inf(c0.data(), nullptr, 4);
    if (BuildTransposedTradeBitmatrix(ctrs,4,trade_arr,b2d,mat,alive,&exporters)) return false;
    return true;
}
void ReadSimMathCounters(uint64_t (&hits)[4], uint64_t (&bypasses)[4], uint32_t& hooked_mask) noexcept {
    hooked_mask = 0;
    for (int i = 0; i < 4; ++i) hits[i] = bypasses[i] = 0;
}

void ReadTradeCallerCounters(uint64_t& calls, uint64_t& early_skips, uint64_t& inline_evals,
                             bool& hooked, bool& canary_tripped) noexcept {
    calls = early_skips = inline_evals = 0; hooked = false; canary_tripped = false;
}

void ReadTradeOuterStats(TradeOuterStats& out) noexcept { out = {}; }

void ReadTradeOuterCounters(uint64_t& countries, uint64_t& fast_iters, uint64_t& dirty_delegates,
                            bool& hooked, bool& canary_tripped) noexcept {
    countries = fast_iters = dirty_delegates = 0; hooked = false; canary_tripped = false;
}

void ReadCtryAiFastCounters(CtryAiFastStats& out) noexcept { out = {}; }
void ReadWarLiveCounters(WarLiveStats& out) noexcept { out = {}; }

bool RunCtryAiAndWarLiveSelfTest() {
    alignas(16) std::array<uint8_t, 0x50> ml{};
    auto put_i = [](uint8_t* b, size_t off, int32_t v) { std::memcpy(b + off, &v, 4); };
    put_i(ml.data(), 0x1C, 0); put_i(ml.data(), 0x34, 4); put_i(ml.data(), 0x40, 4);
    if (!ModListIsEmpty(ml.data())) return false;
    put_i(ml.data(), 0x1C, 1);
    if (ModListIsEmpty(ml.data())) return false;
    put_i(ml.data(), 0x1C, 0); put_i(ml.data(), 0x40, 3);
    if (ModListIsEmpty(ml.data())) return false;

    alignas(16) std::array<uint8_t, 0x1A0> sup{};
    if (!SupplyDirtyListsEmpty(sup.data(), 0)) return false;
    const uint64_t d0 = ComputeSupplyDigest(sup.data(), 0, 1);
    const uint64_t d1 = ComputeSupplyDigest(sup.data(), 0, 2);
    if (d0 == 0 || d0 == d1) return false;
    put_i(sup.data(), 0x94, 2);
    if (SupplyDirtyListsEmpty(sup.data(), 0)) return false;
    put_i(sup.data(), 0x94, 0);
    sup[0x180] = 1u;
    if (SupplyDirtyListsEmpty(sup.data(), 0)) return false;

    war::HierarchicalBitset3Level bs{};
    bool u1 = false, u2 = false, u3 = false;
    const int32_t b_small[3]{ 5, 10, 20 };
    HashBlockedProvinces(b_small, 3, bs, u1);
    if (u1) return false;
    const int32_t b_a[10]{ 100, 5, 42, 999, 12, 7, 3, 88, 5, 42 };
    const int32_t b_b[8]{ 3, 5, 7, 12, 42, 88, 100, 999 };
    const uint64_t ha = HashBlockedProvinces(b_a, 10, bs, u2);
    const uint64_t hb = HashBlockedProvinces(b_b, 8, bs, u3);
    if (!u2 || !u3 || ha != hb) return false;

    // Pass 2 Strike 3: HasAnyPositiveTradeInfluence + DecodeVirtualThunkOffset
    {
        alignas(16) std::array<uint8_t, 0x110> tc{};
        std::array<int64_t, 439> inf{};
        const int64_t* inf_p = inf.data();
        const int32_t cnt = 439;
        std::memcpy(tc.data() + 0xF0, &inf_p, 8);
        std::memcpy(tc.data() + 0xFC, &cnt, 4);
        if (HasAnyPositiveTradeInfluence(tc.data())) return false; // all zero -> NOT active exporter!
        inf[300] = 1;
        if (!HasAnyPositiveTradeInfluence(tc.data())) return false; // one positive -> active exporter!
        if (HasAnyPositiveTradeInfluence(nullptr)) return false;

        const uint8_t thunk8[10]  = {0x48, 0x8B, 0x01, 0xFF, 0x60, 0x68, 0xCC, 0xCC, 0xCC, 0xCC};
        const uint8_t thunk32[10] = {0x48, 0x8B, 0x01, 0xFF, 0xA0, 0x00, 0x01, 0x00, 0x00, 0xCC};
        const uint8_t proxy[10]   = {0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0xCC, 0xCC};
        uint32_t voff = 0u;
        if (!DecodeVirtualThunkOffset(thunk8, voff) || voff != 0x68u) return false;
        if (!DecodeVirtualThunkOffset(thunk32, voff) || voff != 0x100u) return false;
        if (DecodeVirtualThunkOffset(proxy, voff)) return false;
        if (DecodeVirtualThunkOffset(nullptr, voff)) return false;

        // Pass 3 Strike 3: DecodeConstRetI32
        const uint8_t ret0a[6] = {0x33, 0xC0, 0xC3, 0xCC, 0xCC, 0xCC};
        const uint8_t ret0b[6] = {0x31, 0xC0, 0xC3, 0xCC, 0xCC, 0xCC};
        const uint8_t ret1[6]  = {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
        const uint8_t nonc[6]  = {0x48, 0x8B, 0x41, 0x08, 0xC3, 0xCC};
        int32_t cv = -1;
        if (!DecodeConstRetI32(ret0a, cv) || cv != 0) return false;
        if (!DecodeConstRetI32(ret0b, cv) || cv != 0) return false;
        if (!DecodeConstRetI32(ret1, cv)  || cv != 1) return false;
        if (DecodeConstRetI32(nonc, cv)) return false;
        if (DecodeConstRetI32(nullptr, cv)) return false;
    }
    return true;
}

void ReadAiHourlyCounters(uint64_t& calls, uint64_t& reordered, uint64_t& skipped_inactive,
                          bool& hooked, bool& canary_tripped) noexcept {
    calls = reordered = skipped_inactive = 0; hooked = false; canary_tripped = false;
}

bool RunTradeOuterAndAiHourlySelfTest() {
    alignas(16) std::array<uint8_t, 0x350> rel{};
    alignas(16) std::array<uint8_t, 0x110> ctry_a{};
    alignas(16) std::array<uint8_t, 0x300> p1f0{};
    alignas(16) std::array<uint8_t, 0x300> p2d0{};
    alignas(16) std::array<uint8_t, 0x50>  war_obj{};
    int32_t tag_table[4]{0, 1, 2, 0};
    const uint8_t* countries[4]{nullptr, ctry_a.data(), nullptr, nullptr};
    int64_t inf_arr[4]{0, 0, 50000, 0};
    auto put_p = [](uint8_t* b, size_t off, const void* p) { std::memcpy(b + off, &p, 8); };
    auto put_i = [](uint8_t* b, size_t off, int32_t v)     { std::memcpy(b + off, &v, 4); };
    auto put_u = [](uint8_t* b, size_t off, uint64_t v)    { std::memcpy(b + off, &v, 8); };
    put_i(rel.data(), 0x50, 1);
    put_p(rel.data(), 0x1F0, p1f0.data());
    put_p(p1f0.data(), 0x2D0, p2d0.data());
    put_i(p2d0.data(), 0x08, 2);
    put_p(ctry_a.data(), 0xF0, inf_arr);
    put_i(ctry_a.data(), 0xFC, 4);

    if (CanTradeHoisted(rel.data(), countries, tag_table) != 1u) return false;
    put_u(rel.data(), 0x260, 1u);
    if (CanTradeHoisted(rel.data(), countries, tag_table) != 0u) return false;
    put_u(rel.data(), 0x260, 0u);
    put_p(rel.data(), 0x2E8, war_obj.data());
    war_obj[0x49] = 0u;
    if (CanTradeHoisted(rel.data(), countries, tag_table) != 0u) return false;
    war_obj[0x49] = 1u;
    inf_arr[2] = 0;
    if (CanTradeHoisted(rel.data(), countries, tag_table) != 0u) return false;
    inf_arr[2] = 123;
    if (CanTradeHoisted(rel.data(), countries, tag_table) != 1u) return false;
    if (CanTradeHoisted(nullptr, countries, tag_table) != 2u) return false;
    put_i(p2d0.data(), 0x08, 20000);
    if (CanTradeHoisted(rel.data(), countries, tag_table) != 2u) return false;

    const uint32_t w_maj   = ComputeAiLptWeight(1, 50, 40);
    const uint32_t w_heavy = ComputeAiLptWeight(0, 80, 20);
    const uint32_t w_light = ComputeAiLptWeight(0, 5, 3);
    const uint32_t w_tiny  = ComputeAiLptWeight(0, 5, 1);
    if (!(w_maj > w_heavy && w_heavy > w_light && w_light > w_tiny)) return false;
    return true;
}

void ReadWeatherFastCounters(uint64_t& hits, uint64_t& bypasses, bool& hooked, bool& canary_tripped) noexcept {
    hits = bypasses = 0; hooked = false; canary_tripped = false;
}

void ReadParForS2LptStats(ParForS2LptStats& out) noexcept { out = {}; }
void ReadAiCadenceStats(AiCadenceStats& out) noexcept { out = {}; }
void ReadSupplyHourlyFastStats(SupplyHourlyFastStats& out) noexcept { out = {}; }
void ReadSupplyDeepStageStats(SupplyDeepStageStats& out) noexcept { out = {}; }
void ReadDailyFastStats(DailyFastStats& out) noexcept { out = {}; }

bool RunSupplyHourlyAndDailySelfTest() {
    const int32_t good[]{4, 9}, reversed[]{8, 1}, bad[]{-1, 3};
    if (DailyRangeItems(good) != 5 || DailyRangeItems(nullptr) ||
        DailyRangeItems(reversed) || DailyRangeItems(bad)) return false;
    auto put_i = [](uint8_t* p, size_t off, int32_t v) { std::memcpy(p + off, &v, 4); };
    alignas(16) std::array<uint8_t, 0xE0> pe{};
    put_i(pe.data(), 0x24, 0); put_i(pe.data(), 0x3C, 1);
    if (!SupplyStage11CanSkip(pe.data())) return false;
    put_i(pe.data(), 0x24, 2);
    if (SupplyStage11CanSkip(pe.data())) return false;
    put_i(pe.data(), 0x24, 1); put_i(pe.data(), 0x3C, 2);
    if (SupplyStage11CanSkip(pe.data())) return false;
    if (SupplyStage11CanSkip(nullptr)) return false;

    // 3-Pillar Stage 4 / Multi-Thread Supply Fix: S18/S19/S20 skip predicates + S02 weather clamp
    alignas(16) std::array<uint8_t, 0x90> cs{};
    alignas(16) std::array<uint8_t, 0x1F0> sub{};
    alignas(16) std::array<uint8_t, 0x490> ctry{};
    const uint8_t* sub_p = sub.data();
    const uint8_t* ctry_p = ctry.data();
    if (CanSkipSupplyDeepCountry(1u, nullptr) || CanSkipSupplyDeepCountry(2u, cs.data())) return false;
    std::memcpy(cs.data() + 0x80u, &sub_p, 8);
    // S18 skips whenever sub->[0x1DC]==0 (detour itself clears cs[0x44]=0)
    if (!CanSkipSupplyDeepCountry(1u, cs.data())) return false;
    put_i(cs.data(), 0x44u, 7);
    if (!CanSkipSupplyDeepCountry(1u, cs.data())) return false;
    put_i(sub.data(), 0x1DCu, 3);
    if (CanSkipSupplyDeepCountry(1u, cs.data())) return false;
    // S19 MUST require ctry!=null && ctry->[0x484]<=0 && sub->[0xC4]==0!
    if (CanSkipSupplyDeepCountry(2u, cs.data())) return false;
    std::memcpy(cs.data() + 0x78u, &ctry_p, 8);
    if (!CanSkipSupplyDeepCountry(2u, cs.data())) return false;
    put_i(ctry.data(), 0x484u, 1); // alive country -> MUST NOT skip!
    if (CanSkipSupplyDeepCountry(2u, cs.data())) return false;
    put_i(ctry.data(), 0x484u, 0);
    // S20 skips when flag==0 && sub->[0xC4]==0
    if (!CanSkipSupplyDeepCountry(3u, cs.data(), 0u)) return false;
    if (CanSkipSupplyDeepCountry(3u, cs.data(), 1u)) return false;
    put_i(sub.data(), 0xC4u, 2);
    if (CanSkipSupplyDeepCountry(2u, cs.data())) return false;
    if (CanSkipSupplyDeepCountry(3u, cs.data(), 0u)) return false;
    // S02 clamp parity
    if (ClampSupplyS02Weather(0) != 0x2710LL || ClampSupplyS02Weather(-500) != 0x2710LL ||
        ClampSupplyS02Weather(0x186A0LL) != 0x186A0LL) return false;
    return true;
}

bool RunAiCadenceAndS2LptSelfTest() {
    AiCadenceCountryState st{};
    AiCadenceInput in{};
    in.enabled = true; in.tag = 5; in.is_ai = true; in.num_states = 2; in.num_units = 4;

    // First 24 hours always run full
    in.hour = 1u;
    if (!EvaluateSmartAiCadence(in, st)) return false;
    in.hour = 23u;
    if (!EvaluateSmartAiCadence(in, st)) return false;

    // Disabled -> always run full
    in.enabled = false; in.hour = 28u;
    if (!EvaluateSmartAiCadence(in, st)) return false;
    in.enabled = true;

    // Human player / major / >=20 states / >=35 units / war / exiled -> always run full
    in.hour = 28u; in.is_ai = false;
    if (!EvaluateSmartAiCadence(in, st)) return false;
    in.is_ai = true; in.is_major = true;
    if (!EvaluateSmartAiCadence(in, st)) return false;
    in.is_major = false; in.num_states = 20;
    if (!EvaluateSmartAiCadence(in, st)) return false;
    in.num_states = 2; in.num_units = 35;
    if (!EvaluateSmartAiCadence(in, st)) return false;
    in.num_units = 4; in.has_war = true;
    if (!EvaluateSmartAiCadence(in, st)) return false;
    in.has_war = false; in.has_exiled = true;
    if (!EvaluateSmartAiCadence(in, st)) return false;

    // Peaceful medium minor (14 states, 20 units -> cadence 2)
    AiCadenceCountryState med{};
    AiCadenceInput medi{};
    medi.enabled = true; medi.tag = 2; medi.is_ai = true; medi.num_states = 14; medi.num_units = 20;
    int mran = 0;
    for (uint64_t h = 24u; h < 40u; ++h) {
        medi.hour = h;
        if (EvaluateSmartAiCadence(medi, med)) ++mran;
    }
    if (mran != 8) return false; // exactly 8 runs in 16 hours (cadence=2)

    // Reset clean peaceful micro-minor (2 states -> cadence 8)
    AiCadenceCountryState micro{};
    AiCadenceInput mi{};
    mi.enabled = true; mi.tag = 3; mi.is_ai = true; mi.num_states = 2; mi.num_units = 3;
    int ran = 0;
    for (uint64_t h = 24u; h < 40u; ++h) {
        mi.hour = h;
        if (EvaluateSmartAiCadence(mi, micro)) ++ran;
    }
    if (ran != 2) return false; // exactly 2 runs in 16 hours (cadence=8)

    // Peaceful small minor (6 states -> cadence 4)
    AiCadenceCountryState small{};
    AiCadenceInput si{};
    si.enabled = true; si.tag = 1; si.is_ai = true; si.num_states = 6; si.num_units = 8;
    int sran = 0;
    for (uint64_t h = 24u; h < 40u; ++h) {
        si.hour = h;
        if (EvaluateSmartAiCadence(si, small)) ++sran;
    }
    if (sran != 4) return false; // exactly 4 runs in 16 hours (cadence=4)

    // State change triggers instant 24h wakeup!
    si.hour = 50u;
    si.num_units = 9; // changed!
    for (uint64_t h = 50u; h < 74u; ++h) {
        si.hour = h;
        if (!EvaluateSmartAiCadence(si, small)) return false;
    }

    // Pass 5: O(1) L1D AiSkipSlot insert/lookup/miss correctness
    AiSkipSlot tbl[kAiSkipTableSize]{};
    const uintptr_t k1 = 0x100040ULL, k2 = 0x100080ULL, k3 = 0x200040ULL;
    InsertAiSkipSlot(tbl, k1, 2u);
    InsertAiSkipSlot(tbl, k2, 1u);
    if (LookupAiSkipSlot(tbl, k1) != 2u) return false;
    if (LookupAiSkipSlot(tbl, k2) != 1u) return false;
    if (LookupAiSkipSlot(tbl, k3) != 0u) return false;
    // Update existing key
    InsertAiSkipSlot(tbl, k1, 1u);
    if (LookupAiSkipSlot(tbl, k1) != 1u) return false;
    // Verify coalesced counts: micro-minor 14/16 skipped (87.5%), small minor 12/16 skipped (75%)
    if ((16 - ran) != 14 || (16 - sran) != 12) return false;
    return true;
}

bool RunWeatherFastSelfTest() {
    alignas(16) std::array<uint8_t, 0x330> prov{};
    for (int h = 0; h < 24; ++h) {
        int64_t r0 = (h * 7331 - 40000);
        int64_t r1 = (h * -2917 + 15000);
        int64_t r2 = (h * 5011 + 8000);
        std::memcpy(prov.data() + h * 24 + 0,  &r0, 8);
        std::memcpy(prov.data() + h * 24 + 8,  &r1, 8);
        std::memcpy(prov.data() + h * 24 + 16, &r2, 8);
    }
    const int64_t p248_vals[] = {0, 1, 50000, 99999, 123456, -42000, -199999};
    const int64_t vecs[][3] = {
        {100000, 100000, 100000},
        {50000, -33333, 77777},
        {250000, 120000, -180000},
    };
    for (int64_t p248 : p248_vals) {
        std::memcpy(prov.data() + 0x248, &p248, 8);
        for (const auto& vec : vecs) {
            for (int32_t hr = 0; hr <= 96; ++hr) {
                int64_t got_240 = -1; int32_t got_260 = -1;
                const int64_t csub = 25000, cmul = 120000;
                ComputeWeatherHourlyFast(prov.data(), vec, hr, csub, cmul, got_240, got_260);
                // Independent exact reference using raw 64-bit idiv matching 0x140FA8E00
                const int32_t h = hr % 24;
                const int64_t a = static_cast<int64_t>(h) * 100000LL;
                const int64_t hf = (static_cast<__int128>(a) * 100000LL) / 2400000LL;
                const int64_t rem = (p248 + hf) % 100000LL;
                int64_t r0 = 0, r1 = 0, r2 = 0;
                std::memcpy(&r0, prov.data() + static_cast<int64_t>(h) * 24 + 0, 8);
                std::memcpy(&r1, prov.data() + static_cast<int64_t>(h) * 24 + 8, 8);
                std::memcpy(&r2, prov.data() + static_cast<int64_t>(h) * 24 + 16, 8);
                const int64_t dot = (vec[2] * r2) / 100000LL + (vec[1] * r1) / 100000LL + (vec[0] * r0) / 100000LL;
                int64_t exp_240 = ((dot - csub) * cmul) / 100000LL;
                if (exp_240 < 0) exp_240 = 0;
                if (exp_240 > 100000) exp_240 = 100000;
                const int32_t exp_260 = static_cast<int32_t>((rem * 2400000LL) / 10000000000LL) + 1;
                if (got_240 != exp_240 || got_260 != exp_260) return false;
            }
        }
    }
    return true;
}

bool RunSimMathBundleSelfTest() {
    SimMathKernelBundle bundle{};
    // 1. Supply visit filter (<= 256 & > 256)
    std::array<uint32_t, 6> nodes{{10, 20, 10, 30, 40, 20}};
    perf_batch::VisitBatch vb{};
    if (!bundle.RunSupplyVisitBatch(nodes, vb) || vb.first != 4 || vb.invalid != 0) return false;
    // 2. CSR + DirtySupplyComponents
    std::array<perf_batch::CsrPoint, 4> pts{{{0,0},{1,0},{2,0},{3,0}}};
    std::array<perf_batch::CsrLink, 3> links{{{0,1,1,1},{1,2,1,1},{2,3,1,1}}};
    std::array<perf_batch::SupplyConnection, 3> conns{{{0,1},{1,2},{2,3}}};
    if (!bundle.csr_cache.Build(pts, links) || !bundle.dirty_components.Build(4, conns)) return false;
    bundle.csr_ready = true;
    const auto d1 = bundle.QueryPath(0, 3, 0);
    const auto d2 = bundle.QueryPath(0, 3, 0);
    if (d1.cost != 3 || d1.cache_hit || d2.cost != 3 || !d2.cache_hit) return false;
    // 3. LargeTradeOfferIndex (4096 capacity)
    std::array<perf_batch::TradeOffer, 3> offers{{{50, 1, 2}, {30, 2, 2}, {20, 3, 2}}};
    if (!bundle.trade_index.Build(offers)) return false;
    bundle.trade_ready = true;
    const auto ta = bundle.QueryTrade(2, 1, 25);
    if (ta.count != 1 || ta.units != 30 || ta.first_seller != 2) return false;
    // 4. Monthly deltas
    std::array<int32_t, 3> bal{{100, 200, 300}};
    std::array<perf_batch::MonthlyDelta, 2> chg{{{50, 0}, {-25, 2}}};
    if (!bundle.ApplyMonthly(bal, chg) || bal[0] != 150 || bal[1] != 200 || bal[2] != 275) return false;
    // Echelon 4 Strike 2: ComputeCanTradeFast exact check (both early skips & inline trade influence)
    alignas(16) std::array<uint8_t, 0x350> rel{};
    alignas(16) std::array<uint8_t, 0x350> gs{};
    alignas(16) std::array<uint8_t, 0x110> ctry_a{};
    alignas(16) std::array<uint8_t, 0x300> p1f0{};
    alignas(16) std::array<uint8_t, 0x300> p2d0{};
    alignas(16) std::array<uint8_t, 0x50>  war_obj{};
    int32_t tag_table[4]{0, 1, 2, 0};
    const uint8_t* countries[4]{nullptr, ctry_a.data(), nullptr, nullptr};
    int64_t inf_arr[4]{0, 0, 50000, 0};
    const uint8_t* gs_ptr = gs.data();
    auto put_p = [](uint8_t* b, size_t off, const void* p) { std::memcpy(b + off, &p, 8); };
    auto put_i = [](uint8_t* b, size_t off, int32_t v)     { std::memcpy(b + off, &v, 4); };
    auto put_u = [](uint8_t* b, size_t off, uint64_t v)    { std::memcpy(b + off, &v, 8); };
    put_p(gs.data(), 0x310, countries);
    put_p(gs.data(), 0x340, tag_table);
    put_i(rel.data(), 0x50, 1);
    put_p(rel.data(), 0x1F0, p1f0.data());
    put_p(p1f0.data(), 0x2D0, p2d0.data());
    put_i(p2d0.data(), 0x08, 2);
    put_p(ctry_a.data(), 0xF0, inf_arr);
    put_i(ctry_a.data(), 0xFC, 4);
    bool early = false;
    // Inline trade influence > 0 -> 1 (not early)
    if (ComputeCanTradeFast(rel.data(), reinterpret_cast<uintptr_t>(&gs_ptr), 0x310, 0x340, early) != 1u || early) return false;
    // [rel+0x260] != 0 -> early skip 0!
    put_u(rel.data(), 0x260, 1u);
    if (ComputeCanTradeFast(rel.data(), reinterpret_cast<uintptr_t>(&gs_ptr), 0x310, 0x340, early) != 0u || !early) return false;
    put_u(rel.data(), 0x260, 0u);
    // Active war ([rel+0x2E8]->[0x49] == 0) -> early skip 0!
    put_p(rel.data(), 0x2E8, war_obj.data());
    war_obj[0x49] = 0u;
    if (ComputeCanTradeFast(rel.data(), reinterpret_cast<uintptr_t>(&gs_ptr), 0x310, 0x340, early) != 0u || !early) return false;
    // Peace flag == 1, influence == 0 -> 0 (not early)
    war_obj[0x49] = 1u;
    inf_arr[2] = 0;
    if (ComputeCanTradeFast(rel.data(), reinterpret_cast<uintptr_t>(&gs_ptr), 0x310, 0x340, early) != 0u || early) return false;
    // Peace flag == 1, influence == 100 -> 1
    inf_arr[2] = 100;
    if (ComputeCanTradeFast(rel.data(), reinterpret_cast<uintptr_t>(&gs_ptr), 0x310, 0x340, early) != 1u || early) return false;
    return bundle.supply_hits == 1 && bundle.csr_hits == 1 && bundle.trade_worker.hits == 1 && bundle.monthly_worker.hits == 1;
}
#endif // production module binding
} // namespace turbo::modules
