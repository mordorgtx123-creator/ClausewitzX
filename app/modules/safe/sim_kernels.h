// SPDX-License-Identifier: MIT
// Standalone kernels over caller-owned values, independent of any game binary.
#pragma once
#include <array>
#include <algorithm>
#include <cassert>
#include <cstddef>
#include <span>
#if (defined(__x86_64__) && defined(__SSE2__)) || defined(_M_X64)
#include <emmintrin.h>
#define TURBO_SIM_INFLUENCE_SSE2 1
#endif
#include <bit>
#include <cstdint>

namespace turbo::sim_kernels {

namespace detail {
consteval auto MakeDistanceSeeds() {
    std::array<std::uint16_t,256> out{};
    for(std::uint32_t m=0;m<out.size();++m) {
        // m<64: exact root. Otherwise floor(256 * sqrt(m+1/2)).
        const auto target=m<64?m:((2u*m+1u)<<15);
        std::uint32_t lo=0,hi=4096;
        while(lo<hi) {
            const auto v=(lo+hi+1u)>>1;
            if(v*v<=target)lo=v;else hi=v-1u;
        }
        out[m]=static_cast<std::uint16_t>(lo);
    }
    return out;
}
alignas(64) inline constexpr auto kDistanceSeeds=MakeDistanceSeeds();
static_assert(sizeof(kDistanceSeeds)==512);
} // namespace detail

// Exact signed semantics; no floating point or unbounded divisions. A single
// integer Newton step from the midpoint of the top-bit bucket suffices.
// Put S=2^s <= 4096, m=floor(n/S^2) in [64,255]. Rounding the Q8 midpoint
// gives |a-sqrt(n)| < S/24+1 and a >= 7*S. The Newton excess is therefore
// < (S/24+1)^2/(14*S) < 1: the integer b is the floor root or one greater.
constexpr std::int32_t DistanceRoot(std::int32_t d) noexcept {
    if(d<64)return d<0?d:static_cast<std::int32_t>(detail::kDistanceSeeds[static_cast<std::uint32_t>(d)]);
    const auto n=static_cast<std::uint32_t>(d);
    const auto s=(std::bit_width(n)-7u)>>1;
    const auto m=n>>(2u*s);
    const auto a=((std::uint32_t{detail::kDistanceSeeds[m]}<<s)+128u)>>8;
    const auto b=(a+n/a)>>1;
    // b <= 46341 for a signed 32-bit input, so its square fits uint32_t.
    return static_cast<std::int32_t>(b-static_cast<std::uint32_t>(b*b>n));
}

// Exact contiguous signed-int64 positivity scan. A zero high dword with
// nonzero low dword is positive even when the low signed dword is negative;
// a negative high dword is never positive. SSE2 has no signed cmpgt_epi64.
inline bool AnyPositiveInfluence(std::span<const std::int64_t> values) noexcept {
    std::size_t i=0;
#if defined(TURBO_SIM_INFLUENCE_SSE2)
    // Pack high and low dwords from four signed int64 values into two
    // ordinary SSE2 vectors. The shuffle is purely bitwise (no FP math).
    // This halves the high/low predicate and reduces the branch cadence.
    const auto zero=_mm_setzero_si128();
    auto four=[&](__m128i a,__m128i b) noexcept {
        const auto hi=_mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(a),_mm_castsi128_ps(b),_MM_SHUFFLE(3,1,3,1)));
        const auto lo=_mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(a),_mm_castsi128_ps(b),_MM_SHUFFLE(2,0,2,0)));
        return _mm_or_si128(_mm_cmpgt_epi32(hi,zero),
                           _mm_andnot_si128(_mm_cmpeq_epi32(lo,zero),_mm_cmpeq_epi32(hi,zero)));
    };
    // Early positive is common outside the dense buyer set; never load
    // four additional values just to discover an already positive prefix.
    for(;i<std::min<std::size_t>(values.size(),2);++i)if(values[i]>0)return true;
    for(;values.size()-i>=8;i+=8) {
        const auto* p=values.data()+i;
        const auto a=four(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p)),
                          _mm_loadu_si128(reinterpret_cast<const __m128i*>(p+2)));
        const auto b=four(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p+4)),
                          _mm_loadu_si128(reinterpret_cast<const __m128i*>(p+6)));
        if(_mm_movemask_ps(_mm_castsi128_ps(_mm_or_si128(a,b))))return true;
    }
    for(;values.size()-i>=4;i+=4) {
        const auto* p=values.data()+i;
        if(_mm_movemask_ps(_mm_castsi128_ps(four(
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(p)),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(p+2))))))return true;
    }
#endif
    for(;i<values.size();++i)if(values[i]>0)return true;
    return false;
}

// The calling snapshot builder enumerates buyer IDs in strictly increasing
// order. Only a prefix can be in a given exporter's influence array. Compute
// its length once, rather than rechecking the upper bound for every buyer.
// No row outside this proven prefix is read or written.
template<std::size_t Rows,std::size_t Words>
bool MarkPositiveBuyerColumn(std::span<const std::int64_t> values,
                             std::span<const std::uint16_t> sorted_buyers,
                             std::uint64_t (&matrix)[Rows][Words],
                             std::size_t word,std::uint64_t bit) noexcept {
    assert(word<Words && sorted_buyers.size()<=Rows);
    assert(std::is_sorted(sorted_buyers.begin(),sorted_buyers.end()));
    if(sorted_buyers.empty() || values.empty())return false;
    const auto eligible=sorted_buyers.back()<values.size()?sorted_buyers.size():
        static_cast<std::size_t>(std::lower_bound(sorted_buyers.begin(),sorted_buyers.end(),values.size())-sorted_buyers.begin());
    bool has_positive=false;
    for(std::size_t buyer=0;buyer<eligible;++buyer) {
        if(values[sorted_buyers[buyer]]>0) {
            matrix[buyer][word]|=bit;
            has_positive=true;
        }
    }
    return has_positive;
}

} // namespace turbo::sim_kernels
#undef TURBO_SIM_INFLUENCE_SSE2
