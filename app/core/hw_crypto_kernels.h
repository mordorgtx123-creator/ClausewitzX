// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <cstdint>

namespace turbo::crypto {

// Runtime CPUID leaf 1 ECX bit 25 (AES-NI). Cached once on first call.
bool HasAesNiCpu() noexcept;

// Fast SplitMix64 multiply-shift fallback (baseline x86-64 SSE2, zero AES instructions).
constexpr uint64_t HashKey64_Sse2(uint64_t a, uint64_t b) noexcept {
    uint64_t x = a ^ (b * 0x9E3779B97F4A7C15ULL + 0xBF58476D1CE4E5B9ULL + (a << 6) + (a >> 2));
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

// Legacy SSE-encoded AESENC (66 0F 38 DC — ZERO VEX/EVEX/YMM/ZMM).
// Implemented strictly in hw_crypto_kernels.cpp (-maes -mno-avx -mno-avx2 -mno-avx512f -fno-lto).
// Caller MUST verify HasAesNiCpu() before calling!
uint64_t HashKey64_AesNi(uint64_t a, uint64_t b) noexcept;

// Safe runtime-dispatched hash (uses AES-NI when available, SSE2 SplitMix64 otherwise).
inline uint64_t HashKey64_Dispatch(uint64_t a, uint64_t b) noexcept {
    return HasAesNiCpu() ? HashKey64_AesNi(a, b) : HashKey64_Sse2(a, b);
}

// Slice Merkle hashers for theater/region dirty detection.
uint64_t HashU64Slice_Sse2(const uint64_t* words, size_t count, uint64_t seed) noexcept;
uint64_t HashU64Slice_AesNi(const uint64_t* words, size_t count, uint64_t seed) noexcept;
inline uint64_t HashU64Slice_Dispatch(const uint64_t* words, size_t count, uint64_t seed) noexcept {
    return HasAesNiCpu() ? HashU64Slice_AesNi(words, count, seed) : HashU64Slice_Sse2(words, count, seed);
}

// Zero-indirect-call AES-NI specialization of the modifier O(1) lookup detour.
// Implemented in hw_crypto_kernels.cpp; only bound when HasAesNiCpu() is true.
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
int64_t* __fastcall DetourModifierGetValue_AesNi(const void* self, int64_t* out_val, uint32_t mod_id);
#endif

} // namespace turbo::crypto
