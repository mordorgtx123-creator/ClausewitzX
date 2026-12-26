#pragma once
#include <cstddef>
#include <cstdint>

namespace turbo::simd {

struct IsaCaps {
    bool sse42 = false;
    bool avx   = false;
    bool avx2  = false;
    bool fma   = false;
    bool bmi2  = false;
};

// Detects CPUID + OSXSAVE/XGETBV safely. Never assumes AVX2 is present.
IsaCaps DetectIsaCaps() noexcept;
bool IsAvx2Enabled() noexcept;
void SetForceScalarForTests(bool force_scalar) noexcept;

// Baseline scalar/SSE2 implementations (always safe on any x64 CPU)
size_t FindMaskedPatternScalar(const uint8_t* hay, size_t hay_len,
                               const uint8_t* pat, const uint8_t* mask, size_t pat_len) noexcept;
int64_t FindU64InArrayScalar(const uint64_t* arr, size_t count, uint64_t needle) noexcept;
uint64_t BatchFnv1aHash64Scalar(const uint8_t* data, size_t len, uint64_t seed) noexcept;
uint64_t SumMemoryStream64Scalar(const uint64_t* data, size_t count) noexcept;

// Isolated AVX2 implementations (compiled ONLY in avx2_kernels.cpp with local /arch:AVX2 or -mavx2 -fno-lto)
size_t FindMaskedPatternAvx2(const uint8_t* hay, size_t hay_len,
                             const uint8_t* pat, const uint8_t* mask, size_t pat_len) noexcept;
int64_t FindU64InArrayAvx2(const uint64_t* arr, size_t count, uint64_t needle) noexcept;
uint64_t SumMemoryStream64Avx2(const uint64_t* data, size_t count) noexcept;

// Runtime-dispatched public entry points
size_t FindMaskedPattern(const uint8_t* hay, size_t hay_len,
                         const uint8_t* pat, const uint8_t* mask, size_t pat_len) noexcept;
int64_t FindU64InArray(const uint64_t* arr, size_t count, uint64_t needle) noexcept;
uint64_t BatchFnv1aHash64(const uint8_t* data, size_t len, uint64_t seed = 14695981039346656037ULL) noexcept;
uint64_t SumMemoryStream64(const uint64_t* data, size_t count) noexcept;

} // namespace turbo::simd
