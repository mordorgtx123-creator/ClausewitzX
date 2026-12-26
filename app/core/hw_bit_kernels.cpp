// SPDX-License-Identifier: MIT
#include "hw_bit_kernels.h"
#include <immintrin.h> // Compiled strictly with -mbmi -mbmi2 -mno-avx -mno-avx2 -mno-avx512f -fno-lto
#include <atomic>
#include <cstdint>

namespace turbo::bits {
namespace {

void DetectBmiBits(uint32_t& out_bmi1, uint32_t& out_bmi2) noexcept {
    out_bmi1 = 1u;
    out_bmi2 = 1u;
#if defined(__x86_64__) || defined(_M_X64)
#if defined(_MSC_VER)
    int info[4]{};
    __cpuid(info, 0);
    if (info[0] < 7) return;
    __cpuidex(info, 7, 0);
    const uint32_t ebx = static_cast<uint32_t>(info[1]);
#else
    uint32_t max_leaf = 0, ebx0 = 0, ecx0 = 0, edx0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(max_leaf), "=b"(ebx0), "=c"(ecx0), "=d"(edx0) : "a"(0));
    if (max_leaf < 7u) return;
    uint32_t eax = 7u, ebx = 0u, ecx = 0u, edx = 0u;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx) : : );
#endif
    out_bmi1 = (ebx & (1u << 3)) ? 2u : 1u;
    out_bmi2 = (ebx & (1u << 8)) ? 2u : 1u;
#endif
}

std::atomic<uint32_t> g_bmi1_state{0}; // 0=unknown, 1=no, 2=yes
std::atomic<uint32_t> g_bmi2_state{0}; // 0=unknown, 1=no, 2=yes

void EnsureDetected() noexcept {
    uint32_t b1 = 0, b2 = 0;
    DetectBmiBits(b1, b2);
    g_bmi1_state.store(b1, std::memory_order_relaxed);
    g_bmi2_state.store(b2, std::memory_order_relaxed);
}

} // namespace

bool HasBmi1Cpu() noexcept {
    uint32_t st = g_bmi1_state.load(std::memory_order_relaxed);
    if (st == 0u) [[unlikely]] {
        EnsureDetected();
        st = g_bmi1_state.load(std::memory_order_relaxed);
    }
    return st == 2u;
}

bool HasBmi2Cpu() noexcept {
    uint32_t st = g_bmi2_state.load(std::memory_order_relaxed);
    if (st == 0u) [[unlikely]] {
        EnsureDetected();
        st = g_bmi2_state.load(std::memory_order_relaxed);
    }
    return st == 2u;
}

uint32_t Ctz64_Bmi1(uint64_t x) noexcept {
    return static_cast<uint32_t>(_tzcnt_u64(x));
}

uint64_t ClearLowestBit64_Bmi1(uint64_t x) noexcept {
    return _blsr_u64(x);
}

uint32_t Pext32_Bmi2(uint32_t src, uint32_t mask) noexcept {
    return _pext_u32(src, mask);
}

uint32_t Pdep32_Bmi2(uint32_t src, uint32_t mask) noexcept {
    return _pdep_u32(src, mask);
}

size_t ScanBitset3Level_Bmi1(uint8_t l0,
                             const uint64_t* l1,
                             const uint64_t* l2,
                             uint32_t limit,
                             uint32_t* out,
                             size_t cap) noexcept {
    size_t count = 0;
    uint64_t m0 = l0;
    while (m0 != 0u) {
        const uint32_t b0 = static_cast<uint32_t>(_tzcnt_u64(m0));
        m0 = _blsr_u64(m0);
        uint64_t m1 = l1[b0];
        while (m1 != 0u) {
            const uint32_t b1 = static_cast<uint32_t>(_tzcnt_u64(m1));
            m1 = _blsr_u64(m1);
            const uint32_t l2_idx = (b0 << 6u) | b1;
            uint64_t m2 = l2[l2_idx];
            const uint32_t base = l2_idx << 6u;
            while (m2 != 0u) {
                const uint32_t b2 = static_cast<uint32_t>(_tzcnt_u64(m2));
                m2 = _blsr_u64(m2);
                const uint32_t idx = base | b2;
                if (idx < limit && count < cap) {
                    out[count++] = idx;
                }
            }
        }
    }
    return count;
}

uint32_t SumPackedFields_Bmi2(const uint32_t* packed, size_t count, uint32_t mask) noexcept {
    uint32_t sum = 0u;
    for (size_t i = 0; i < count; ++i) {
        sum += _pext_u32(packed[i], mask);
    }
    return sum;
}

} // namespace turbo::bits