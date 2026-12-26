#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "safe_memory.h"
#include <csetjmp>
#include <cstring>

namespace turbo::sig {

bool IsReadableRange(uintptr_t addr, size_t len) noexcept {
    if (addr < 0x10000ULL) return false;
    if (len == 0) return true;
    uintptr_t cur = addr;
    const uintptr_t end = addr + len;
    if (end < cur) return false;

    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0) {
            return false;
        }
        if (mbi.State != MEM_COMMIT) return false;
        const DWORD p = mbi.Protect;
        if ((p & PAGE_GUARD) != 0 || (p & PAGE_NOACCESS) != 0) return false;
        constexpr DWORD kReadable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                    PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if ((p & kReadable) == 0) return false;
        const uintptr_t region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (region_end <= cur) return false;
        cur = region_end;
    }
    return true;
}

#if defined(_MSC_VER)

bool SafeReadMemory(const void* src, void* dst, size_t len) noexcept {
    if (!src || !dst) return false;
    if (len == 0) return true;
    if (reinterpret_cast<uintptr_t>(src) < 0x10000ULL) return false;
    __try {
        std::memcpy(dst, src, len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

#else

namespace {
thread_local jmp_buf g_tls_jmp;
thread_local volatile bool g_tls_in_safe_read = false;

LONG CALLBACK SafeReadVeh(EXCEPTION_POINTERS* ep) {
    if (g_tls_in_safe_read && ep && ep->ExceptionRecord &&
        (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_IN_PAGE_ERROR ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_GUARD_PAGE)) {
        g_tls_in_safe_read = false;
        longjmp(g_tls_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
} // namespace

bool SafeReadMemory(const void* src, void* dst, size_t len) noexcept {
    if (!src || !dst) return false;
    if (len == 0) return true;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(src);
    if (!IsReadableRange(addr, len)) return false;

    static PVOID s_veh = AddVectoredExceptionHandler(1, &SafeReadVeh);
    (void)s_veh;
    if (setjmp(g_tls_jmp) != 0) {
        return false;
    }
    g_tls_in_safe_read = true;
    std::memcpy(dst, src, len);
    g_tls_in_safe_read = false;
    return true;
}

#endif

} // namespace turbo::sig
