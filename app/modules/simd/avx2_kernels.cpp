// ISOLATED AVX2 TRANSLATION UNIT
// Compiled ONLY with local /arch:AVX2 (no /GL) on MSVC or -mavx2 -mbmi2 -fno-lto on GCC.
// NEVER called directly; always dispatched via runtime CPUID+XGETBV in simd_dispatch.cpp.
#include "simd_dispatch.h"
#include <immintrin.h>

namespace turbo::simd {

size_t FindMaskedPatternAvx2(const uint8_t* hay, size_t hay_len,
                             const uint8_t* pat, const uint8_t* mask, size_t pat_len) noexcept {
    if (!hay || !pat || pat_len == 0 || pat_len > hay_len) return static_cast<size_t>(-1);
    size_t anchor = 0;
    if (mask) {
        while (anchor < pat_len && mask[anchor] == 0) ++anchor;
        if (anchor >= pat_len) return 0;
    }

    const size_t limit = hay_len - pat_len;
    const __m256i v_anchor = _mm256_set1_epi8(static_cast<char>(pat[anchor]));

    size_t i = 0;
    for (; i + 32 <= limit + 1; i += 32) {
        const __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(hay + i + anchor));
        uint32_t bits = static_cast<uint32_t>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_anchor)));
        while (bits != 0) {
#if defined(_MSC_VER)
            unsigned long tz = 0;
            _BitScanForward(&tz, bits);
            const size_t cand = i + static_cast<size_t>(tz);
#else
            const size_t cand = i + static_cast<size_t>(__builtin_ctz(bits));
#endif
            if (cand <= limit) {
                bool ok = true;
                for (size_t j = 0; j < pat_len; ++j) {
                    if ((!mask || mask[j] != 0) && hay[cand + j] != pat[j]) {
                        ok = false;
                        break;
                    }
                }
                if (ok) return cand;
            }
            bits &= (bits - 1u);
        }
    }

    // Scalar tail
    for (; i <= limit; ++i) {
        if (hay[i + anchor] != pat[anchor]) continue;
        bool ok = true;
        for (size_t j = 0; j < pat_len; ++j) {
            if ((!mask || mask[j] != 0) && hay[i + j] != pat[j]) {
                ok = false;
                break;
            }
        }
        if (ok) return i;
    }
    return static_cast<size_t>(-1);
}

int64_t FindU64InArrayAvx2(const uint64_t* arr, size_t count, uint64_t needle) noexcept {
    if (!arr || count == 0) return -1;
    const __m256i key = _mm256_set1_epi64x(static_cast<long long>(needle));
    size_t i = 0;
    for (; i + 4 <= count; i += 4) {
        const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(arr + i));
        const __m256i eq = _mm256_cmpeq_epi64(v, key);
        const int mask = _mm256_movemask_pd(_mm256_castsi256_pd(eq));
        if (mask != 0) {
#if defined(_MSC_VER)
            unsigned long tz = 0;
            _BitScanForward(&tz, static_cast<unsigned long>(mask));
            return static_cast<int64_t>(i + static_cast<size_t>(tz));
#else
            return static_cast<int64_t>(i + static_cast<size_t>(__builtin_ctz(static_cast<unsigned>(mask))));
#endif
        }
    }
    for (; i < count; ++i) {
        if (arr[i] == needle) return static_cast<int64_t>(i);
    }
    return -1;
}

uint64_t SumMemoryStream64Avx2(const uint64_t* data, size_t count) noexcept {
    __m256i acc0 = _mm256_setzero_si256();
    __m256i acc1 = _mm256_setzero_si256();
    size_t i = 0;
    for (; i + 8 <= count; i += 8) {
        acc0 = _mm256_add_epi64(acc0, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i)));
        acc1 = _mm256_add_epi64(acc1, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i + 4)));
    }
    acc0 = _mm256_add_epi64(acc0, acc1);
    alignas(32) uint64_t lanes[4]{};
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), acc0);
    uint64_t total = (lanes[0] + lanes[1]) + (lanes[2] + lanes[3]);
    for (; i < count; ++i) total += data[i];
    return total;
}

} // namespace turbo::simd
