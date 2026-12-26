#include "simd_dispatch.h"
#include <atomic>
#include <cstring>

#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#include <emmintrin.h>
#endif

namespace turbo::simd {

namespace {

std::atomic<int> g_cached_avx2{-1};
std::atomic<bool> g_force_scalar{false};

uint64_t ReadXcr0() noexcept {
#if defined(_MSC_VER)
    return _xgetbv(0);
#else
    uint32_t eax = 0, edx = 0;
    __asm__ __volatile__("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return (static_cast<uint64_t>(edx) << 32) | eax;
#endif
}

void CpuidEx(int regs[4], int leaf, int subleaf) noexcept {
#if defined(_MSC_VER)
    __cpuidex(regs, leaf, subleaf);
#else
    unsigned int a = 0, b = 0, c = 0, d = 0;
    __cpuid_count(leaf, subleaf, a, b, c, d);
    regs[0] = static_cast<int>(a);
    regs[1] = static_cast<int>(b);
    regs[2] = static_cast<int>(c);
    regs[3] = static_cast<int>(d);
#endif
}

} // namespace

IsaCaps DetectIsaCaps() noexcept {
    IsaCaps caps{};
    int r[4]{};
    CpuidEx(r, 0, 0);
    const int max_leaf = r[0];
    if (max_leaf < 1) return caps;

    CpuidEx(r, 1, 0);
    caps.sse42 = (r[2] & (1 << 20)) != 0;
    const bool osxsave = (r[2] & (1 << 27)) != 0;
    const bool avx_hw  = (r[2] & (1 << 28)) != 0;
    const bool fma_hw  = (r[2] & (1 << 12)) != 0;

    bool os_avx = false;
    if (osxsave && avx_hw) {
        const uint64_t xcr0 = ReadXcr0();
        os_avx = (xcr0 & 0x6ULL) == 0x6ULL;
    }
    caps.avx = os_avx;
    caps.fma = os_avx && fma_hw;

    if (max_leaf >= 7) {
        CpuidEx(r, 7, 0);
        caps.avx2 = os_avx && ((r[1] & (1 << 5)) != 0);
        caps.bmi2 = (r[1] & (1 << 8)) != 0;
    }
    return caps;
}

bool IsAvx2Enabled() noexcept {
    if (g_force_scalar.load(std::memory_order_relaxed)) return false;
    int v = g_cached_avx2.load(std::memory_order_relaxed);
    if (v < 0) {
        const IsaCaps c = DetectIsaCaps();
        v = (c.avx2 && c.bmi2) ? 1 : 0;
        g_cached_avx2.store(v, std::memory_order_relaxed);
    }
    return v != 0;
}

void SetForceScalarForTests(bool force_scalar) noexcept {
    g_force_scalar.store(force_scalar, std::memory_order_relaxed);
}

size_t FindMaskedPatternScalar(const uint8_t* hay, size_t hay_len,
                               const uint8_t* pat, const uint8_t* mask, size_t pat_len) noexcept {
    if (!hay || !pat || pat_len == 0 || pat_len > hay_len) return static_cast<size_t>(-1);
    size_t anchor = 0;
    if (mask) {
        while (anchor < pat_len && mask[anchor] == 0) ++anchor;
        if (anchor >= pat_len) return 0; // All wildcards
    }
    const uint8_t anchor_byte = pat[anchor];
    const size_t limit = hay_len - pat_len;
    for (size_t i = 0; i <= limit; ++i) {
        if (hay[i + anchor] != anchor_byte) continue;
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

int64_t FindU64InArrayScalar(const uint64_t* arr, size_t count, uint64_t needle) noexcept {
    if (!arr || count == 0) return -1;
    // Baseline SSE2 (always available on x86-64)
    size_t i = 0;
    const __m128i key = _mm_set1_epi64x(static_cast<long long>(needle));
    for (; i + 2 <= count; i += 2) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const __m128i eq = _mm_cmpeq_epi32(v, key);
        const int m = _mm_movemask_epi8(eq);
        if ((m & 0x00FF) == 0x00FF) return static_cast<int64_t>(i);
        if ((m & 0xFF00) == 0xFF00) return static_cast<int64_t>(i + 1);
    }
    if (i < count && arr[i] == needle) return static_cast<int64_t>(i);
    return -1;
}

uint64_t BatchFnv1aHash64Scalar(const uint8_t* data, size_t len, uint64_t seed) noexcept {
    uint64_t h = seed;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t SumMemoryStream64Scalar(const uint64_t* data, size_t count) noexcept {
    uint64_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    size_t i = 0;
    for (; i + 4 <= count; i += 4) {
        s0 += data[i];
        s1 += data[i + 1];
        s2 += data[i + 2];
        s3 += data[i + 3];
    }
    uint64_t total = (s0 + s1) + (s2 + s3);
    for (; i < count; ++i) total += data[i];
    return total;
}

size_t FindMaskedPattern(const uint8_t* hay, size_t hay_len,
                         const uint8_t* pat, const uint8_t* mask, size_t pat_len) noexcept {
    if (IsAvx2Enabled()) {
        return FindMaskedPatternAvx2(hay, hay_len, pat, mask, pat_len);
    }
    return FindMaskedPatternScalar(hay, hay_len, pat, mask, pat_len);
}

int64_t FindU64InArray(const uint64_t* arr, size_t count, uint64_t needle) noexcept {
    if (IsAvx2Enabled()) {
        return FindU64InArrayAvx2(arr, count, needle);
    }
    return FindU64InArrayScalar(arr, count, needle);
}

uint64_t BatchFnv1aHash64(const uint8_t* data, size_t len, uint64_t seed) noexcept {
    return BatchFnv1aHash64Scalar(data, len, seed);
}

uint64_t SumMemoryStream64(const uint64_t* data, size_t count) noexcept {
    if (IsAvx2Enabled()) {
        return SumMemoryStream64Avx2(data, count);
    }
    return SumMemoryStream64Scalar(data, count);
}

} // namespace turbo::simd
