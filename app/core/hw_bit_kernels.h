// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <cstdint>

namespace turbo::bits {

// Runtime CPUID leaf 7 subleaf 0:
//   EBX bit 3 = BMI1 (TZCNT, BLSR, ANDN)
//   EBX bit 8 = BMI2 (PEXT, PDEP)
bool HasBmi1Cpu() noexcept;
bool HasBmi2Cpu() noexcept;

// Baseline x86-64 SSE2 fallbacks (zero BMI/VEX/EVEX/YMM/ZMM).
inline uint32_t Ctz64_Sse2(uint64_t x) noexcept {
    if (x == 0u) return 64u;
    uint32_t n = 0u;
    if ((x & 0xFFFFFFFFULL) == 0u) { n += 32u; x >>= 32u; }
    if ((x & 0xFFFFULL) == 0u)     { n += 16u; x >>= 16u; }
    if ((x & 0xFFULL) == 0u)       { n += 8u;  x >>= 8u;  }
    if ((x & 0xFULL) == 0u)        { n += 4u;  x >>= 4u;  }
    if ((x & 0x3ULL) == 0u)        { n += 2u;  x >>= 2u;  }
    if ((x & 0x1ULL) == 0u)        { n += 1u; }
    return n;
}

constexpr uint64_t ClearLowestBit64_Sse2(uint64_t x) noexcept {
    return x & (x - 1u);
}

constexpr uint32_t Pext32_Sse2(uint32_t src, uint32_t mask) noexcept {
    uint32_t res = 0u;
    uint32_t bb = 1u;
    while (mask != 0u) {
        const uint32_t lsb = mask & (0u - mask);
        if (src & lsb) res |= bb;
        mask ^= lsb;
        bb <<= 1u;
    }
    return res;
}

constexpr uint32_t Pdep32_Sse2(uint32_t src, uint32_t mask) noexcept {
    uint32_t res = 0u;
    uint32_t bb = 1u;
    while (mask != 0u) {
        const uint32_t lsb = mask & (0u - mask);
        if (src & bb) res |= lsb;
        mask ^= lsb;
        bb <<= 1u;
    }
    return res;
}

inline size_t ScanBitset3Level_Sse2(uint8_t l0,
                                    const uint64_t* l1,
                                    const uint64_t* l2,
                                    uint32_t limit,
                                    uint32_t* out,
                                    size_t cap) noexcept {
    size_t count = 0;
    uint64_t m0 = l0;
    while (m0 != 0u) {
        const uint32_t b0 = Ctz64_Sse2(m0);
        m0 = ClearLowestBit64_Sse2(m0);
        uint64_t m1 = l1[b0];
        while (m1 != 0u) {
            const uint32_t b1 = Ctz64_Sse2(m1);
            m1 = ClearLowestBit64_Sse2(m1);
            const uint32_t l2_idx = (b0 << 6u) | b1;
            uint64_t m2 = l2[l2_idx];
            const uint32_t base = l2_idx << 6u;
            while (m2 != 0u) {
                const uint32_t b2 = Ctz64_Sse2(m2);
                m2 = ClearLowestBit64_Sse2(m2);
                const uint32_t idx = base | b2;
                if (idx < limit && count < cap) {
                    out[count++] = idx;
                }
            }
        }
    }
    return count;
}

// Isolated BMI1/BMI2 kernels (ONLY in hw_bit_kernels.cpp, compiled with -mbmi -mbmi2 -mno-avx -mno-avx2 -mno-avx512f -fno-lto).
// Caller MUST verify HasBmi1Cpu() / HasBmi2Cpu() before calling!
uint32_t Ctz64_Bmi1(uint64_t x) noexcept;
uint64_t ClearLowestBit64_Bmi1(uint64_t x) noexcept;
uint32_t Pext32_Bmi2(uint32_t src, uint32_t mask) noexcept;
uint32_t Pdep32_Bmi2(uint32_t src, uint32_t mask) noexcept;
size_t   ScanBitset3Level_Bmi1(uint8_t l0,
                               const uint64_t* l1,
                               const uint64_t* l2,
                               uint32_t limit,
                               uint32_t* out,
                               size_t cap) noexcept;
uint32_t SumPackedFields_Bmi2(const uint32_t* packed, size_t count, uint32_t mask) noexcept;

// Baseline fallback for SumPackedFields
inline uint32_t SumPackedFields_Sse2(const uint32_t* packed, size_t count, uint32_t mask) noexcept {
    uint32_t sum = 0u;
    for (size_t i = 0; i < count; ++i) {
        sum += Pext32_Sse2(packed[i], mask);
    }
    return sum;
}

// Safe runtime-dispatched wrappers
inline uint32_t Ctz64_Dispatch(uint64_t x) noexcept {
    return HasBmi1Cpu() ? Ctz64_Bmi1(x) : Ctz64_Sse2(x);
}
inline uint64_t ClearLowestBit64_Dispatch(uint64_t x) noexcept {
    return HasBmi1Cpu() ? ClearLowestBit64_Bmi1(x) : ClearLowestBit64_Sse2(x);
}
inline uint32_t Pext32_Dispatch(uint32_t src, uint32_t mask) noexcept {
    return HasBmi2Cpu() ? Pext32_Bmi2(src, mask) : Pext32_Sse2(src, mask);
}
inline uint32_t Pdep32_Dispatch(uint32_t src, uint32_t mask) noexcept {
    return HasBmi2Cpu() ? Pdep32_Bmi2(src, mask) : Pdep32_Sse2(src, mask);
}
inline size_t ScanBitset3Level_Dispatch(uint8_t l0,
                                        const uint64_t* l1,
                                        const uint64_t* l2,
                                        uint32_t limit,
                                        uint32_t* out,
                                        size_t cap) noexcept {
    return HasBmi1Cpu()
        ? ScanBitset3Level_Bmi1(l0, l1, l2, limit, out, cap)
        : ScanBitset3Level_Sse2(l0, l1, l2, limit, out, cap);
}
inline uint32_t SumPackedFields_Dispatch(const uint32_t* packed, size_t count, uint32_t mask) noexcept {
    return HasBmi2Cpu()
        ? SumPackedFields_Bmi2(packed, count, mask)
        : SumPackedFields_Sse2(packed, count, mask);
}

} // namespace turbo::bits