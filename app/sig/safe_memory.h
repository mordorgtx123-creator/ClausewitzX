#pragma once
#include <cstddef>
#include <cstdint>

namespace turbo::sig {

// Exception-safe memory copy (SEH on MSVC, VirtualQuery + VEH/setjmp on MinGW/GCC).
bool SafeReadMemory(const void* src, void* dst, size_t len) noexcept;

template <typename T>
inline bool SafeReadValue(uintptr_t addr, T& out) noexcept {
    return SafeReadMemory(reinterpret_cast<const void*>(addr), &out, sizeof(T));
}

bool IsReadableRange(uintptr_t addr, size_t len) noexcept;

} // namespace turbo::sig
