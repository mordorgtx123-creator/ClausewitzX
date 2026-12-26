// SPDX-License-Identifier: MIT
#include "trade_offer_index.h"
#include <bit>
#if (defined(__x86_64__) && defined(__SSE2__)) || defined(_M_X64)
#include <emmintrin.h>
#define TURBO_TRADE_SSE2 1
#endif

namespace turbo::perf_batch {
namespace {

template<std::size_t Capacity, std::size_t Offsets>
bool BuildIndex(std::span<const TradeOffer> offers,
    std::array<std::uint32_t, Capacity>& units,
    std::array<std::uint16_t, Capacity>& sellers,
    std::array<std::uint16_t, Offsets>& offsets) noexcept {
    offsets.fill(0);
    if (offers.size() > Capacity) return false;
    for (const auto& offer : offers) {
        if (offer.resource >= Offsets - 1) {
            offsets.fill(0);
            return false;
        }
        ++offsets[static_cast<std::size_t>(offer.resource) + 1];
    }
    for (std::size_t r = 1; r < Offsets; ++r)
        offsets[r] = static_cast<std::uint16_t>(offsets[r] + offsets[r - 1]);
    auto next = offsets;
    for (const auto& offer : offers) {
        const auto i = next[offer.resource]++;
        units[i] = offer.units;
        sellers[i] = offer.seller;
    }
    return true;
}

TradeAnswer QueryRange(const std::uint32_t* units, const std::uint16_t* sellers,
                       std::size_t begin, std::size_t end,
                       std::uint16_t buyer, std::uint32_t minimum) noexcept {
    TradeAnswer answer;
    auto i = begin;
#if defined(TURBO_TRADE_SSE2)
    // Use the baseline x64 integer ISA. The sign-bit mapping gives unsigned
    // comparisons over the *full* uint32 domain, including exactly UINT32_MAX.
    // Sum in uint64 lanes (not four narrowing uint32 accumulators); even
    // 4096 maximum-size offers are representable. Stable first seller is
    // selected from the first accepted vector lane, then from the scalar tail.
    if (end - i >= 8) {
        const auto zero = _mm_setzero_si128();
        const auto sign = _mm_set1_epi32(std::bit_cast<std::int32_t>(UINT32_C(0x80000000)));
        const auto threshold = _mm_xor_si128(_mm_set1_epi32(std::bit_cast<std::int32_t>(minimum)), sign);
        const auto excluded = _mm_set1_epi32(buyer);
        auto sums0 = zero, sums1 = zero, counts = zero;
        bool found = false;
        for (; end - i >= 4; i += 4) {
            const auto v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(units+i));
            const auto s = _mm_unpacklo_epi16(
                _mm_loadl_epi64(reinterpret_cast<const __m128i*>(sellers+i)), zero);
            const auto bad_units = _mm_cmpgt_epi32(threshold, _mm_xor_si128(v, sign));
            const auto bad_seller = _mm_cmpeq_epi32(s, excluded);
            const auto reject = _mm_or_si128(bad_units, bad_seller);
            const auto accepted = _mm_andnot_si128(reject, v);
            const auto mask = _mm_cmpeq_epi32(reject, zero);
            counts = _mm_sub_epi32(counts, mask);
            sums0 = _mm_add_epi64(sums0, _mm_unpacklo_epi32(accepted, zero));
            sums1 = _mm_add_epi64(sums1, _mm_unpackhi_epi32(accepted, zero));
            if (!found) {
                const auto bits = static_cast<unsigned>(_mm_movemask_ps(_mm_castsi128_ps(mask)));
                if (bits) {
                    answer.first_seller = sellers[i + std::countr_zero(bits)];
                    found = true;
                }
            }
        }
        const auto sums = _mm_add_epi64(sums0, sums1);
        answer.units = static_cast<std::uint64_t>(_mm_cvtsi128_si64(sums)) +
            static_cast<std::uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(sums, 8)));
        counts = _mm_add_epi32(counts, _mm_srli_si128(counts, 8));
        counts = _mm_add_epi32(counts, _mm_srli_si128(counts, 4));
        answer.count = static_cast<std::uint16_t>(_mm_cvtsi128_si32(counts));
    }
#endif
    for (; i < end; ++i) {
        const auto v = units[i];
        const auto seller = sellers[i];
        if (seller == buyer || v < minimum) continue;
        if (answer.count == 0) answer.first_seller = seller;
        ++answer.count;
        answer.units += v;
    }
    return answer;
}
template<std::size_t N>
TradeAnswer IndexedQuery(const std::uint32_t* units, const std::uint16_t* sellers,
                         const std::array<std::uint16_t,N>& offsets,
                         std::uint32_t resource, std::uint16_t buyer,
                         std::uint32_t minimum) noexcept {
    if (resource >= N-1) return {};
    return QueryRange(units, sellers, offsets[resource], offsets[resource+1], buyer, minimum);
}
template<std::size_t N>
TradeAnswer WorkerQuery(const std::uint32_t* units, const std::uint16_t* sellers,
                        const std::array<std::uint16_t,N>& offsets,
                        std::uint32_t resource, std::uint16_t buyer,
                        std::uint32_t minimum, TradeWorker& worker) noexcept {
    if (resource >= N-1) { ++worker.bypasses; return {}; }
    const auto begin = offsets[resource], end = offsets[resource+1];
    if (begin == end) { ++worker.bypasses; return {}; }
    if (begin+1 == end) {
        ++worker.bypasses;
        const auto seller = sellers[begin];
        const auto v = units[begin];
        if (seller == buyer || v < minimum) return {};
        return {v, 1, seller};
    }
    ++worker.hits;
    return QueryRange(units, sellers, begin, end, buyer, minimum);
}

} // namespace

bool TradeOfferIndex::Build(std::span<const TradeOffer> offers) noexcept {
    return BuildIndex(offers, units_, sellers_, offsets_);
}

TradeAnswer TradeOfferIndex::Query(std::uint32_t resource, std::uint16_t buyer,
                           std::uint32_t minimum) const noexcept {
    return IndexedQuery(units_.data(), sellers_.data(), offsets_, resource, buyer, minimum);
}

TradeAnswer TradeOfferIndex::QueryForWorker(std::uint32_t resource, std::uint16_t buyer,
    std::uint32_t minimum, TradeWorker& worker) const noexcept {
    return WorkerQuery(units_.data(), sellers_.data(), offsets_, resource, buyer, minimum, worker);
}

bool LargeTradeOfferIndex::Build(std::span<const TradeOffer> offers) noexcept {
    return BuildIndex(offers, units_, sellers_, offsets_);
}

TradeAnswer LargeTradeOfferIndex::Query(std::uint32_t resource, std::uint16_t buyer,
                           std::uint32_t minimum) const noexcept {
    return IndexedQuery(units_.data(), sellers_.data(), offsets_, resource, buyer, minimum);
}

TradeAnswer LargeTradeOfferIndex::QueryForWorker(std::uint32_t resource, std::uint16_t buyer,
    std::uint32_t minimum, TradeWorker& worker) const noexcept {
    return WorkerQuery(units_.data(), sellers_.data(), offsets_, resource, buyer, minimum, worker);
}

} // namespace turbo::perf_batch
#undef TURBO_TRADE_SSE2
