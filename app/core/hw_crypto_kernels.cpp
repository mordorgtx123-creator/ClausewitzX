// SPDX-License-Identifier: MIT
#include "hw_crypto_kernels.h"
#include "../modules/safe/mod_scripts_o1_inline.h"
#include <wmmintrin.h> // Legacy SSE-encoded AES-NI ONLY (compiled with -maes -mno-avx -mno-avx2 -mno-avx512f -fno-lto)
#include <atomic>
#include <cstdint>

namespace turbo::crypto {
namespace {

uint32_t DetectAesNiBit() noexcept {
#if defined(__x86_64__) || defined(_M_X64)
#if defined(_MSC_VER)
    int info[4]{};
    __cpuid(info, 1);
    return (static_cast<uint32_t>(info[2]) & (1u << 25)) ? 2u : 1u;
#else
    uint32_t eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : : );
    return (ecx & (1u << 25)) ? 2u : 1u;
#endif
#else
    return 1u;
#endif
}

std::atomic<uint32_t> g_aesni_state{0}; // 0=unknown, 1=no, 2=yes

struct AesNiHasher {
    static uint64_t Hash(uint64_t a, uint64_t b) noexcept {
        return HashKey64_AesNi(a, b);
    }
};

} // namespace

bool HasAesNiCpu() noexcept {
    uint32_t st = g_aesni_state.load(std::memory_order_relaxed);
    if (st == 0u) [[unlikely]] {
        st = DetectAesNiBit();
        g_aesni_state.store(st, std::memory_order_relaxed);
    }
    return st == 2u;
}

uint64_t HashKey64_AesNi(uint64_t a, uint64_t b) noexcept {
    __m128i x = _mm_set_epi64x(static_cast<long long>(a), static_cast<long long>(b));
    const __m128i k1 = _mm_set_epi64x(static_cast<long long>(0x9E3779B97F4A7C15ULL),
                                      static_cast<long long>(0xBF58476D1CE4E5B9ULL));
    const __m128i k2 = _mm_set_epi64x(static_cast<long long>(0x94D049BB133111EBULL),
                                      static_cast<long long>(0xD6E8FEB86659FD93ULL));
    x = _mm_aesenc_si128(x, k1);
    x = _mm_aesenc_si128(x, k2);
    return static_cast<uint64_t>(_mm_cvtsi128_si64(x));
}

uint64_t HashU64Slice_Sse2(const uint64_t* words, size_t count, uint64_t seed) noexcept {
    uint64_t h = seed ^ (static_cast<uint64_t>(count) * 0x9E3779B97F4A7C15ULL);
    for (size_t i = 0; i < count; ++i) {
        h = HashKey64_Sse2(h, words[i]);
    }
    return h;
}

uint64_t HashU64Slice_AesNi(const uint64_t* words, size_t count, uint64_t seed) noexcept {
    __m128i s = _mm_set_epi64x(static_cast<long long>(seed ^ static_cast<uint64_t>(count)),
                               static_cast<long long>(0x9E3779B97F4A7C15ULL));
    const __m128i k_fin = _mm_set_epi64x(static_cast<long long>(0x94D049BB133111EBULL),
                                         static_cast<long long>(0xD6E8FEB86659FD93ULL));
    size_t i = 0;
    for (; i + 1 < count; i += 2) {
        const __m128i lane = _mm_set_epi64x(static_cast<long long>(words[i + 1]),
                                            static_cast<long long>(words[i]));
        s = _mm_aesenc_si128(s, lane);
    }
    if (i < count) {
        const __m128i tail = _mm_set_epi64x(0, static_cast<long long>(words[i]));
        s = _mm_aesenc_si128(s, tail);
    }
    s = _mm_aesenc_si128(s, k_fin);
    s = _mm_aesenc_si128(s, s);
    return static_cast<uint64_t>(_mm_cvtsi128_si64(s));
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
int64_t* __fastcall DetourModifierGetValue_AesNi(const void* self, int64_t* out_val, uint32_t mod_id) {
    return modules::EvalModifierO1Detour<AesNiHasher>(self, out_val, mod_id);
}
#endif

} // namespace turbo::crypto
