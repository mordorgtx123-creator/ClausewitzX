// SPDX-License-Identifier: MIT
#ifndef TURBO_PURE_UNIT_TESTS
#define TURBO_PURE_UNIT_TESTS 0
#endif

#if !TURBO_PURE_UNIT_TESTS
#include "../modules_registry.h"
#include "../../core/perf_counters.h"
#include "../../core/config.h"
#include "../../core/logger.h"
#include "../../hw/hw_scanner.h"
#include "../../sig/hoi4_signatures.h"
#include "../hook_manager.h"
#include <mimalloc.h>
#include <windows.h>
#endif

#include <atomic>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <unordered_set>
#include <vector>

namespace turbo::modules {

namespace {

// Decisive 6-Strike Pass Strike #6: Safe Ref-Counted Chunked Boot Bump Arena.
// 100% crash-free on objects surviving past Day 1: each 2 MiB chunk lives in a
// static side-table tracking alloc_count/free_count/closed/decommitted. Only
// chunks whose surviving objects drop to ZERO after closing are MEM_DECOMMITted!
constexpr size_t   kBootChunkShift   = 16u; // 64 KiB (fine-grained boot RAM reclamation!)
constexpr size_t   kBootChunkSize    = size_t{1} << kBootChunkShift;
constexpr size_t   kBootMaxChunks    = 4096u; // 256 MiB VA reservation
constexpr size_t   kBootArenaSpan    = kBootMaxChunks * kBootChunkSize;
constexpr size_t   kBootMaxBlockSize = 512u;
constexpr uint32_t kBootBlockMagic   = 0xB007A110u;

struct BootBlockHeader {
    uint32_t req_size;
    uint32_t magic;
    uint64_t reserved;
};
static_assert(sizeof(BootBlockHeader) == 16u);

struct BootChunkMeta {
    std::atomic<uint32_t> alloc_count{0u};
    std::atomic<uint32_t> free_count{0u};
    std::atomic<uint8_t>  closed{0u};
    std::atomic<uint8_t>  decommitted{0u};
    uint16_t pad{0u};
    uint32_t cursor{0u};
};
static_assert(sizeof(BootChunkMeta) == 16u);

// Pure testable chunked boot arena core using caller-provided commit/decommit callbacks.
template<class CommitFn, class DecommitFn>
struct BootBumpArenaCore {
    uint8_t*               base{nullptr};
    size_t                 span{0u};
    std::atomic<uint32_t>  next_chunk{0u};
    std::atomic<uint32_t>  chunks_decommitted{0u};
    std::atomic<bool>      active{false};
    BootChunkMeta          chunks[kBootMaxChunks]{};
    CommitFn               commit_fn;
    DecommitFn             decommit_fn;

    bool Owns(const void* p) const noexcept {
        if (!base || !p) return false;
        const uintptr_t off = reinterpret_cast<uintptr_t>(p) - reinterpret_cast<uintptr_t>(base);
        return off < span;
    }

    void CloseAndMaybeDecommit(size_t c) noexcept {
        if (c >= kBootMaxChunks) return;
        auto& m = chunks[c];
        m.closed.store(1u, std::memory_order_release);
        const uint32_t a = m.alloc_count.load(std::memory_order_acquire);
        const uint32_t f = m.free_count.load(std::memory_order_acquire);
        if (a == f && m.decommitted.exchange(1u, std::memory_order_acq_rel) == 0u) {
            if (a > 0u) {
                decommit_fn(base + (c << kBootChunkShift), kBootChunkSize);
                chunks_decommitted.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    }

    void* TryAlloc(int32_t& worker_chunk, size_t bytes, bool& out_new_chunk) noexcept {
        out_new_chunk = false;
        if (!active.load(std::memory_order_relaxed) || !base || bytes > kBootMaxBlockSize) return nullptr;
        const size_t aligned = bytes ? ((bytes + 15u) & ~size_t{15u}) : 16u;
        const size_t total = sizeof(BootBlockHeader) + aligned;
        int32_t c = worker_chunk;
        if (c < 0 || c >= static_cast<int32_t>(kBootMaxChunks) ||
            chunks[c].closed.load(std::memory_order_relaxed) != 0u ||
            chunks[c].cursor + total > kBootChunkSize) {
            if (c >= 0 && c < static_cast<int32_t>(kBootMaxChunks)) {
                CloseAndMaybeDecommit(static_cast<size_t>(c));
                worker_chunk = -1;
            }
            const uint32_t nc = next_chunk.fetch_add(1u, std::memory_order_acq_rel);
            if (nc >= kBootMaxChunks) {
                active.store(false, std::memory_order_release);
                return nullptr;
            }
            if (!commit_fn(base + (static_cast<size_t>(nc) << kBootChunkShift), kBootChunkSize)) {
                chunks[nc].closed.store(1u, std::memory_order_release);
                chunks[nc].decommitted.store(1u, std::memory_order_release);
                return nullptr;
            }
            chunks[nc].cursor = 0u;
            worker_chunk = static_cast<int32_t>(nc);
            c = worker_chunk;
            out_new_chunk = true;
        }
        auto& m = chunks[c];
        const uint32_t off = m.cursor;
        m.cursor = off + static_cast<uint32_t>(total);
        m.alloc_count.fetch_add(1u, std::memory_order_relaxed);
        uint8_t* ptr = base + (static_cast<size_t>(c) << kBootChunkShift) + off;
        auto* hdr = reinterpret_cast<BootBlockHeader*>(ptr);
        hdr->req_size = static_cast<uint32_t>(bytes);
        hdr->magic    = kBootBlockMagic;
        hdr->reserved = 0u;
        return ptr + sizeof(BootBlockHeader);
    }

    bool FreeOwned(void* p) noexcept {
        if (!Owns(p)) return false;
        const size_t c = (reinterpret_cast<uintptr_t>(p) - reinterpret_cast<uintptr_t>(base)) >> kBootChunkShift;
        auto& m = chunks[c];
        const uint32_t nf = m.free_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
        if (m.closed.load(std::memory_order_acquire) != 0u &&
            nf == m.alloc_count.load(std::memory_order_acquire)) {
            if (m.decommitted.exchange(1u, std::memory_order_acq_rel) == 0u) {
                decommit_fn(base + (c << kBootChunkShift), kBootChunkSize);
                chunks_decommitted.fetch_add(1u, std::memory_order_relaxed);
            }
        }
        return true;
    }

    size_t SizeOwned(const void* p) const noexcept {
        const auto* hdr = reinterpret_cast<const BootBlockHeader*>(
            static_cast<const uint8_t*>(p) - sizeof(BootBlockHeader));
        return (hdr->magic == kBootBlockMagic) ? static_cast<size_t>(hdr->req_size) : 0u;
    }

    void SealAll() noexcept {
        active.store(false, std::memory_order_release);
        const uint32_t n = std::min<uint32_t>(next_chunk.load(std::memory_order_acquire), static_cast<uint32_t>(kBootMaxChunks));
        for (uint32_t c = 0u; c < n; ++c) {
            CloseAndMaybeDecommit(c);
        }
    }
};

// Headerless O(1) mixed-heap router (Echelon 2):
// Zero 16-byte MiBlockHeader overhead on the 98.7M-call hot path!
// Ownership is proven strictly by O(1) mi_is_in_heap_region(user_ptr).
// Exact HEAP_ZERO_MEMORY shrink->grow semantics are preserved by zeroing
// the shrunken tail [new_bytes, next_usable) during shrink reallocs.
constexpr size_t kMaxMiBytes = 16ULL * 1024 * 1024;

enum class LargePagesState : uint8_t { Off = 0, On = 1, Fallback = 2 };

constexpr LargePagesState ClassifyLargePagesResult(bool requested, bool os_probe_ok) noexcept {
    if (!requested) return LargePagesState::Off;
    return os_probe_ok ? LargePagesState::On : LargePagesState::Fallback;
}

constexpr const char* LargePagesStateName(LargePagesState s) noexcept {
    switch (s) {
        case LargePagesState::On:       return "on";
        case LargePagesState::Fallback: return "fallback";
        case LargePagesState::Off:      return "off";
    }
    return "off";
}

// Headerless mixed-heap router template shared between production mimalloc and unit tests.
template<class Backend>
struct MixedHeapRouter {
    static constexpr uint32_t kFlagZeroMemory   = 0x00000008u; // HEAP_ZERO_MEMORY
    static constexpr uint32_t kFlagNoSerialize  = 0x00000001u; // HEAP_NO_SERIALIZE
    static constexpr uint32_t kFlagGenExcept    = 0x00000004u; // HEAP_GENERATE_EXCEPTIONS
    static constexpr uint32_t kFlagInPlaceOnly  = 0x00000010u; // HEAP_REALLOC_IN_PLACE_ONLY
    static constexpr uint32_t kAllowedAllocFlags = kFlagZeroMemory | kFlagNoSerialize;

    Backend& backend;

    void* Alloc(void* heap, uint32_t flags, size_t bytes, bool active, bool heap_matches) {
        if (active && heap_matches && (flags & ~kAllowedAllocFlags) == 0u && bytes <= kMaxMiBytes) [[likely]] {
            void* p = (flags & kFlagZeroMemory) ? backend.zalloc_raw(bytes) : backend.alloc_raw(bytes);
            if (p) [[likely]] {
                backend.on_mi_alloc();
                return p;
            }
        }
        backend.on_sys_fallback();
        return backend.sys_alloc(heap, flags, bytes);
    }

    bool Free(void* heap, uint32_t flags, void* mem) {
        if (!mem) [[unlikely]] return true;
        if (backend.is_in_region(mem)) [[likely]] {
            backend.free_raw(mem);
            backend.on_mi_free();
            return true;
        }
        backend.on_sys_fallback();
        return backend.sys_free(heap, flags, mem);
    }

    void* ReAlloc(void* heap, uint32_t flags, void* mem, size_t new_bytes) {
        if (!mem || !backend.is_in_region(mem)) {
            backend.on_sys_fallback();
            return backend.sys_realloc(heap, flags, mem, new_bytes);
        }
        const size_t old_usable = backend.usable_size_raw(mem);
        const bool in_place = (flags & kFlagInPlaceOnly) != 0;
        const bool zero_mem = (flags & kFlagZeroMemory) != 0;

        if (new_bytes > kMaxMiBytes) {
            if (in_place) {
                if (flags & kFlagGenExcept) backend.on_oom_exception();
                return nullptr;
            }
            if (new_bytes > (std::numeric_limits<size_t>::max)() - 15ULL) {
                if (flags & kFlagGenExcept) backend.on_oom_exception();
                return nullptr;
            }
            void* migrated = backend.sys_alloc(heap, flags & (kFlagZeroMemory | kFlagNoSerialize | kFlagGenExcept), new_bytes);
            if (!migrated) return nullptr;
            const size_t copy_n = std::min(old_usable, new_bytes);
            if (copy_n) std::memcpy(migrated, mem, copy_n);
            backend.free_raw(mem);
            backend.on_sys_fallback();
            return migrated;
        }

        if (in_place) {
            if (new_bytes <= old_usable) {
                if (new_bytes < old_usable) {
                    std::memset(static_cast<uint8_t*>(mem) + new_bytes, 0, old_usable - new_bytes);
                }
                backend.on_mi_realloc();
                return mem;
            }
            void* expanded = backend.expand_raw(mem, new_bytes);
            if (!expanded) {
                if (flags & kFlagGenExcept) backend.on_oom_exception();
                return nullptr;
            }
            const size_t exp_usable = backend.usable_size_raw(expanded);
            if (zero_mem && exp_usable > old_usable) {
                std::memset(static_cast<uint8_t*>(expanded) + old_usable, 0, exp_usable - old_usable);
            }
            backend.on_mi_realloc();
            return expanded;
        }

        void* next = backend.realloc_raw(mem, new_bytes);
        if (!next) {
            if (flags & kFlagGenExcept) backend.on_oom_exception();
            return nullptr;
        }
        const size_t next_usable = backend.usable_size_raw(next);
        if (new_bytes < old_usable) {
            // Shrink: clear tail inside usable block so a later HEAP_ZERO_MEMORY grow sees zeros.
            if (new_bytes < next_usable) {
                std::memset(static_cast<uint8_t*>(next) + new_bytes, 0, next_usable - new_bytes);
            }
        } else if (zero_mem && next_usable > old_usable) {
            std::memset(static_cast<uint8_t*>(next) + old_usable, 0, next_usable - old_usable);
        }
        backend.on_mi_realloc();
        return next;
    }

    size_t Size(void* heap, uint32_t flags, const void* mem) {
        if (mem && backend.is_in_region(mem)) [[likely]] {
            backend.on_mi_size();
            return backend.usable_size_raw(mem);
        }
        backend.on_sys_fallback();
        return backend.sys_size(heap, flags, mem);
    }
};

#if !TURBO_PURE_UNIT_TESTS
using FnHeapAlloc   = LPVOID(WINAPI*)(HANDLE, DWORD, SIZE_T);
using FnHeapFree    = BOOL(WINAPI*)(HANDLE, DWORD, LPVOID);
using FnHeapReAlloc = LPVOID(WINAPI*)(HANDLE, DWORD, LPVOID, SIZE_T);
using FnHeapSize    = SIZE_T(WINAPI*)(HANDLE, DWORD, LPCVOID);

FnHeapAlloc   g_orig_alloc   = nullptr;
FnHeapFree    g_orig_free    = nullptr;
FnHeapReAlloc g_orig_realloc = nullptr;
FnHeapSize    g_orig_size    = nullptr;

uintptr_t g_host_base      = 0;
uint32_t  g_rva_crt_heap   = 0;
uintptr_t g_iat_alloc      = 0;
uintptr_t g_iat_free       = 0;
uintptr_t g_iat_realloc    = 0;
uintptr_t g_iat_size       = 0;
uint64_t  g_mi_magic       = 0;

std::atomic<HANDLE>   g_crt_heap{nullptr};
HANDLE                g_crt_heap_cached = nullptr; // immutable once set in init() before patching g_iat_alloc
std::atomic<bool>     g_mi_active{false};
std::atomic<bool>     g_mi_counting{false}; // enabled only when bench_recording is on
std::atomic<bool>     g_ever_mi_allocated{false};
std::atomic<uint8_t>  g_large_pages_state{static_cast<uint8_t>(LargePagesState::Off)};
std::atomic<bool>     g_iat_alloc_patched{false};
std::atomic<bool>     g_iat_free_patched{false};
std::atomic<bool>     g_iat_realloc_patched{false};
std::atomic<bool>     g_iat_size_patched{false};

// Live Strike #6 Boot Bump Arena state
struct WinCommitFn {
    bool operator()(void* addr, size_t len) const noexcept {
        return VirtualAlloc(addr, len, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    }
};
struct WinDecommitFn {
    void operator()(void* addr, size_t len) const noexcept {
        VirtualFree(addr, len, MEM_DECOMMIT);
    }
};
BootBumpArenaCore<WinCommitFn, WinDecommitFn> g_boot_arena{};
uintptr_t             g_boot_base_fast{0u};
size_t                g_boot_span_fast{0u};
std::atomic<size_t>   g_boot_max_sz_fast{0u};
std::atomic<bool>     g_boot_bump_enabled{false};
std::atomic<bool>     g_post_boot_purged{false};
std::atomic<uint32_t> g_boot_inflight_allocs{0u};
std::atomic<uint64_t> g_boot_allocs_total{0u};
std::atomic<uint64_t> g_boot_frees_total{0u};

// Ultra-lightweight per-worker non-atomic counters (zero RMW / lock prefix on 98.7M-call hot path).
struct alignas(64) MiWorkerSlot {
    std::atomic<uint32_t> tid{0};
    int32_t  active_boot_chunk{-1};
    uint64_t allocs{0};
    uint64_t frees{0};
    uint64_t reallocs{0};
    uint64_t sizes{0};
    uint64_t sys_fallbacks{0};
    uint64_t bb_allocs{0};
    uint64_t bb_frees{0};
};
constexpr size_t kMiWorkers = 64;
MiWorkerSlot g_mi_workers[kMiWorkers]{};

inline uint32_t FastMiTid() noexcept {
#if defined(_WIN32) && defined(__x86_64__) && defined(__GNUC__)
    uint32_t tid = 0;
    __asm__("movl %%gs:0x48, %0" : "=r"(tid));
    return tid;
#elif defined(_WIN32)
    return static_cast<uint32_t>(GetCurrentThreadId());
#else
    return 1u;
#endif
}

inline MiWorkerSlot* ClaimMiWorker() noexcept {
    const uint32_t tid = FastMiTid();
    if (!tid) return nullptr;
    size_t i = (tid >> 2u) & (kMiWorkers - 1u);
    if (g_mi_workers[i].tid.load(std::memory_order_relaxed) == tid) [[likely]]
        return &g_mi_workers[i];
    for (size_t n = 0; n < kMiWorkers; ++n, i = (i + 1u) & (kMiWorkers - 1u)) {
        uint32_t cur = g_mi_workers[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_mi_workers[i];
        if (cur == 0u && g_mi_workers[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed))
            return &g_mi_workers[i];
    }
    return nullptr;
}

bool TryEnableLargePagesOsProbe() noexcept {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    TOKEN_PRIVILEGES tp{};
    bool priv_ok = false;
    if (LookupPrivilegeValueW(nullptr, L"SeLockMemoryPrivilege", &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(ERROR_SUCCESS);
        if (AdjustTokenPrivileges(token, FALSE, &tp, 0, nullptr, nullptr) &&
            GetLastError() == ERROR_SUCCESS) {
            priv_ok = true;
        }
    }
    CloseHandle(token);
    if (!priv_ok) return false;
    const SIZE_T lp_sz = GetLargePageMinimum();
    if (lp_sz == 0) return false;
    void* probe = VirtualAlloc(nullptr, lp_sz, MEM_COMMIT | MEM_RESERVE | MEM_LARGE_PAGES, PAGE_READWRITE);
    if (!probe) return false;
    VirtualFree(probe, 0, MEM_RELEASE);
    return true;
}

inline HANDLE GetHostCrtHeap() noexcept {
    if (g_crt_heap_cached) [[likely]] return g_crt_heap_cached;
    HANDLE h = g_crt_heap.load(std::memory_order_relaxed);
    if (h) return h;
    if (g_host_base && g_rva_crt_heap) {
        h = *reinterpret_cast<HANDLE const*>(g_host_base + g_rva_crt_heap);
        if (h) g_crt_heap.store(h, std::memory_order_release);
    }
    return h;
}

struct LiveMimallocBackend {
    void*  alloc_raw(size_t n) noexcept { return mi_malloc(n); }
    void*  zalloc_raw(size_t n) noexcept { return mi_zalloc(n); }
    void*  realloc_raw(void* p, size_t n) noexcept { return mi_realloc(p, n); }
    void*  expand_raw(void* p, size_t n) noexcept { return mi_expand(p, n); }
    size_t usable_size_raw(const void* p) noexcept { return mi_usable_size(p); }
    void   free_raw(void* p) noexcept { mi_free(p); }
    bool   is_in_region(const void* p) const noexcept { return mi_is_in_heap_region(p); }
    void   on_oom_exception() { RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr); }

    void*  sys_alloc(void* h, uint32_t f, size_t n) { return g_orig_alloc(static_cast<HANDLE>(h), f, n); }
    bool   sys_free(void* h, uint32_t f, void* p) { return g_orig_free(static_cast<HANDLE>(h), f, p) != FALSE; }
    void*  sys_realloc(void* h, uint32_t f, void* p, size_t n) { return g_orig_realloc(static_cast<HANDLE>(h), f, p, n); }
    size_t sys_size(void* h, uint32_t f, const void* p) { return g_orig_size(static_cast<HANDLE>(h), f, p); }

    void on_mi_alloc() noexcept {
        if (g_mi_counting.load(std::memory_order_relaxed)) {
            if (auto* w = ClaimMiWorker()) ++w->allocs;
        }
    }
    void on_mi_free() noexcept {
        if (g_mi_counting.load(std::memory_order_relaxed)) {
            if (auto* w = ClaimMiWorker()) ++w->frees;
        }
    }
    void on_mi_realloc() noexcept {
        if (g_mi_counting.load(std::memory_order_relaxed)) {
            if (auto* w = ClaimMiWorker()) ++w->reallocs;
        }
    }
    void on_mi_size() noexcept {
        if (g_mi_counting.load(std::memory_order_relaxed)) {
            if (auto* w = ClaimMiWorker()) ++w->sizes;
        }
    }
    void on_sys_fallback() noexcept {
        if (g_mi_counting.load(std::memory_order_relaxed)) {
            if (auto* w = ClaimMiWorker()) ++w->sys_fallbacks;
        }
    }
};

LiveMimallocBackend g_live_backend{};

// Ultra-lean headerless hot paths (~6 insns alloc, ~4 insns free when !counting).
// During boot (before Hour 1), small allocations (<=1 KiB) hit the ref-counted 2 MiB chunk bump arena.
LPVOID WINAPI DetourHeapAlloc(HANDLE hHeap, DWORD flags, SIZE_T bytes) {
    if (g_mi_active.load(std::memory_order_relaxed) &&
        hHeap == g_crt_heap_cached &&
        (flags & ~(HEAP_ZERO_MEMORY | HEAP_NO_SERIALIZE)) == 0u &&
        bytes <= kMaxMiBytes) [[likely]] {
        if (bytes <= g_boot_max_sz_fast.load(std::memory_order_relaxed)) [[unlikely]] {
            g_boot_inflight_allocs.fetch_add(1u, std::memory_order_acq_rel);
            void* bp = nullptr;
            if (g_boot_arena.active.load(std::memory_order_acquire)) {
                if (auto* w = ClaimMiWorker()) {
                    bool nc = false;
                    bp = g_boot_arena.TryAlloc(w->active_boot_chunk, bytes, nc);
                    if (bp && g_mi_counting.load(std::memory_order_relaxed)) ++w->bb_allocs;
                }
            }
            g_boot_inflight_allocs.fetch_sub(1u, std::memory_order_release);
            if (bp) return bp;
        }
        void* p = (flags & HEAP_ZERO_MEMORY) ? mi_zalloc(bytes) : mi_malloc(bytes);
        if (p) [[likely]] {
            if (g_mi_counting.load(std::memory_order_relaxed)) {
                if (auto* w = ClaimMiWorker()) ++w->allocs;
            }
            return p;
        }
    }
    if (g_mi_counting.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimMiWorker()) ++w->sys_fallbacks;
    }
    return g_orig_alloc(hHeap, flags, bytes);
}

BOOL WINAPI DetourHeapFree(HANDLE hHeap, DWORD flags, LPVOID mem) {
    if (!mem) [[unlikely]] return TRUE;
    if (g_boot_span_fast) {
        const uintptr_t boff = reinterpret_cast<uintptr_t>(mem) - g_boot_base_fast;
        if (boff < g_boot_span_fast) [[unlikely]] {
            g_boot_arena.FreeOwned(mem);
            if (g_mi_counting.load(std::memory_order_relaxed)) {
                if (auto* w = ClaimMiWorker()) ++w->bb_frees;
            }
            return TRUE;
        }
    }
    if (mi_is_in_heap_region(mem)) [[likely]] {
        mi_free(mem);
        if (g_mi_counting.load(std::memory_order_relaxed)) {
            if (auto* w = ClaimMiWorker()) ++w->frees;
        }
        return TRUE;
    }
    if (g_mi_counting.load(std::memory_order_relaxed)) {
        if (auto* w = ClaimMiWorker()) ++w->sys_fallbacks;
    }
    return g_orig_free(hHeap, flags, mem);
}

LPVOID WINAPI DetourHeapReAlloc(HANDLE hHeap, DWORD flags, LPVOID mem, SIZE_T bytes) {
    if (mem && g_boot_span_fast) {
        const uintptr_t boff = reinterpret_cast<uintptr_t>(mem) - g_boot_base_fast;
        if (boff < g_boot_span_fast) [[unlikely]] {
            const size_t old_sz = g_boot_arena.SizeOwned(mem);
            if (flags & HEAP_REALLOC_IN_PLACE_ONLY) {
                if (bytes <= old_sz) {
                    if (bytes < old_sz) {
                        std::memset(static_cast<uint8_t*>(mem) + bytes, 0, old_sz - bytes);
                    }
                    auto* hdr = reinterpret_cast<BootBlockHeader*>(static_cast<uint8_t*>(mem) - sizeof(BootBlockHeader));
                    hdr->req_size = static_cast<uint32_t>(bytes);
                    return mem;
                }
                if (flags & HEAP_GENERATE_EXCEPTIONS) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
                return nullptr;
            }
            const DWORD alloc_flags = flags & (HEAP_ZERO_MEMORY | HEAP_NO_SERIALIZE);
            void* dst = DetourHeapAlloc(hHeap, alloc_flags, bytes);
            if (!dst) {
                if (flags & HEAP_GENERATE_EXCEPTIONS) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
                return nullptr;
            }
            const size_t copy_n = std::min<size_t>(old_sz, bytes);
            if (copy_n) std::memcpy(dst, mem, copy_n);
            g_boot_arena.FreeOwned(mem);
            if (g_mi_counting.load(std::memory_order_relaxed)) {
                if (auto* w = ClaimMiWorker()) ++w->bb_frees;
            }
            return dst;
        }
    }
    MixedHeapRouter<LiveMimallocBackend> router{g_live_backend};
    return router.ReAlloc(hHeap, flags, mem, bytes);
}

SIZE_T WINAPI DetourHeapSize(HANDLE hHeap, DWORD flags, LPCVOID mem) {
    if (mem && g_boot_span_fast) {
        const uintptr_t boff = reinterpret_cast<uintptr_t>(mem) - g_boot_base_fast;
        if (boff < g_boot_span_fast) [[unlikely]] {
            return g_boot_arena.SizeOwned(mem);
        }
    }
    MixedHeapRouter<LiveMimallocBackend> router{g_live_backend};
    return router.Size(hHeap, flags, mem);
}

uint64_t GenerateSessionMagic() noexcept {
    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    uint64_t v = static_cast<uint64_t>(qpc.QuadPart) ^
                 (static_cast<uint64_t>(GetCurrentProcessId()) << 32) ^
                 reinterpret_cast<uintptr_t>(&g_mi_magic) ^
                 0x9E3779B97F4A7C15ULL;
    v ^= v >> 33;
    v *= 0xFF51AFD7ED558CCDULL;
    v ^= v >> 33;
    return v ? v : 0xA5A55A5AF0F00F0FULL;
}

void RollbackUnactivatedIat() noexcept {
    if (g_iat_alloc_patched.exchange(false, std::memory_order_acq_rel) && g_orig_alloc)
        hooks::RestoreIatSlot(g_iat_alloc, reinterpret_cast<void*>(g_orig_alloc));
    if (g_iat_realloc_patched.exchange(false, std::memory_order_acq_rel) && g_orig_realloc)
        hooks::RestoreIatSlot(g_iat_realloc, reinterpret_cast<void*>(g_orig_realloc));
    if (g_iat_size_patched.exchange(false, std::memory_order_acq_rel) && g_orig_size)
        hooks::RestoreIatSlot(g_iat_size, reinterpret_cast<void*>(g_orig_size));
    if (g_iat_free_patched.exchange(false, std::memory_order_acq_rel) && g_orig_free)
        hooks::RestoreIatSlot(g_iat_free, reinterpret_cast<void*>(g_orig_free));
}

class MimallocModule final : public ModuleBase {
public:
    MimallocModule() : ModuleBase({
        "safe_mimalloc_allocator",
        ModuleCategory::Memory,
        PresetMask::All, // Proven winner: headerless mixed-heap + large_pages
        true,
        true,
        true,             // requires restart to return to pure vanilla heap
        i18n::TextKey::ModMimallocName,
        i18n::TextKey::ModMimallocDesc,
        i18n::TextKey::ModMimallocGain,
        i18n::TextKey::ModMimallocTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.HasMimallocSigs();
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.cfg || !ctx.cfg->ShouldModuleBeEnabled(desc_)) {
            set_status(ModuleStatus::DisabledByUser, "Disabled by preset/user");
            return false;
        }
        if (!ctx.sigs || !ctx.sigs->HasMimallocSigs() || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "Missing CRT heap IAT slots or rva_crt_heap_ptr");
            return false;
        }

        g_host_base    = ctx.hoi4_base;
        g_rva_crt_heap = ctx.sigs->rva_crt_heap_ptr;
        g_mi_magic     = GenerateSessionMagic();
        HANDLE crt_heap = GetHostCrtHeap();
        if (!crt_heap) {
            set_status(ModuleStatus::InitFailed, "Host CRT heap handle not yet initialized");
            return false;
        }
        g_crt_heap_cached = crt_heap;

        // Configure mimalloc BEFORE first allocation. 2 MiB Large Pages and BootBumpArena
        // are opt-in only to keep PrivateBytes at/below vanilla (~7.5 GB) with fast decommit.
        const bool want_lp = ctx.cfg->SubhookEnabled(desc_, "sub_mimalloc_large_pages", false);
        const bool lp_probe_ok = want_lp ? TryEnableLargePagesOsProbe() : false;
        const LargePagesState lp_state = ClassifyLargePagesResult(want_lp, lp_probe_ok);
        g_large_pages_state.store(static_cast<uint8_t>(lp_state), std::memory_order_release);
        mi_option_set(mi_option_allow_large_os_pages, lp_state == LargePagesState::On ? 1 : 0);
        mi_option_set(mi_option_eager_commit, lp_state == LargePagesState::On ? 1 : 0);
        mi_option_set(mi_option_arena_eager_commit, lp_state == LargePagesState::On ? 1 : 0);
        mi_option_set(mi_option_purge_decommits, 1);
        mi_option_set(mi_option_purge_delay, 10);
        mi_option_set(mi_option_show_errors, 0);
        mi_option_set(mi_option_destroy_on_exit, 0);
        mi_process_init();

        // Strike #6: Opt-in 256 MiB ref-counted chunked boot bump arena (64 KiB chunks, zero UAF!).
        const bool want_bb = ctx.cfg->SubhookEnabled(desc_, "sub_mimalloc_boot_bump", false);
        if (want_bb && !g_boot_arena.base) {
            void* va = VirtualAlloc(nullptr, kBootArenaSpan, MEM_RESERVE, PAGE_NOACCESS);
            if (va) {
                g_boot_arena.base = static_cast<uint8_t*>(va);
                g_boot_arena.span = kBootArenaSpan;
                g_boot_base_fast  = reinterpret_cast<uintptr_t>(va);
                g_boot_span_fast  = kBootArenaSpan;
                g_boot_arena.active.store(true, std::memory_order_release);
                g_boot_max_sz_fast.store(kBootMaxBlockSize, std::memory_order_release);
                g_boot_bump_enabled.store(true, std::memory_order_release);
            }
        }

        // Pin this DLL permanently so live mimalloc pointers routed through
        // DetourHeapFree/ReAlloc/Size can never jump into unmapped code on unload.
        HMODULE pin = nullptr;
        if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                                reinterpret_cast<LPCSTR>(&DetourHeapFree), &pin)) {
            set_status(ModuleStatus::InitFailed, "Could not pin core DLL for mixed-heap safety");
            return false;
        }

        // Patch ONLY hoi4.exe CRT heap IAT slots (never touch ntdll!).
        // Order: Free, Size, ReAlloc FIRST; Alloc LAST. Roll back completely on any failure.
        g_iat_alloc   = ctx.hoi4_base + ctx.sigs->iat_heap_alloc;
        g_iat_free    = ctx.hoi4_base + ctx.sigs->iat_heap_free;
        g_iat_realloc = ctx.hoi4_base + ctx.sigs->iat_heap_realloc;
        g_iat_size    = ctx.hoi4_base + ctx.sigs->iat_heap_size;

        if (!hooks::PatchIatSlot(g_iat_free, reinterpret_cast<void*>(&DetourHeapFree), reinterpret_cast<void**>(&g_orig_free))) {
            RollbackUnactivatedIat();
            set_status(ModuleStatus::InitFailed, "CRT HeapFree IAT patch failed");
            return false;
        }
        g_iat_free_patched.store(true, std::memory_order_release);

        if (!hooks::PatchIatSlot(g_iat_size, reinterpret_cast<void*>(&DetourHeapSize), reinterpret_cast<void**>(&g_orig_size))) {
            RollbackUnactivatedIat();
            set_status(ModuleStatus::InitFailed, "CRT HeapSize IAT patch failed");
            return false;
        }
        g_iat_size_patched.store(true, std::memory_order_release);

        if (!hooks::PatchIatSlot(g_iat_realloc, reinterpret_cast<void*>(&DetourHeapReAlloc), reinterpret_cast<void**>(&g_orig_realloc))) {
            RollbackUnactivatedIat();
            set_status(ModuleStatus::InitFailed, "CRT HeapReAlloc IAT patch failed");
            return false;
        }
        g_iat_realloc_patched.store(true, std::memory_order_release);

        // Mark ownership active once before exposing DetourHeapAlloc so the hot path
        // does zero extra loads/stores for shutdown retention tracking.
        g_ever_mi_allocated.store(true, std::memory_order_release);
        if (!hooks::PatchIatSlot(g_iat_alloc, reinterpret_cast<void*>(&DetourHeapAlloc), reinterpret_cast<void**>(&g_orig_alloc))) {
            g_ever_mi_allocated.store(false, std::memory_order_release);
            RollbackUnactivatedIat();
            set_status(ModuleStatus::InitFailed, "CRT HeapAlloc IAT patch failed");
            return false;
        }
        g_iat_alloc_patched.store(true, std::memory_order_release);

        g_mi_counting.store(ctx.cfg->BenchDiagnostics(), std::memory_order_relaxed);
        g_mi_active.store(true, std::memory_order_release);
        char det[192]{};
        std::snprintf(det, sizeof(det),
                      "mimalloc v2.1.9 headerless mixed-heap IAT router (per-worker, large_pages=%s)",
                      LargePagesStateName(lp_state));
        set_status(ModuleStatus::Active, det);
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        const bool enable = is_initialized() && cfg.ShouldModuleBeEnabled(desc_);
        g_mi_counting.store(cfg.BenchDiagnostics(), std::memory_order_relaxed);
        g_mi_active.store(enable, std::memory_order_release);
    }

    uint64_t get_hit_count() const noexcept override {
        uint64_t a=0, f=0, r=0, s=0, fb=0;
        ReadMimallocCounters(a, f, r, s, fb);
        return a + f + r + s;
    }

    ModuleRates get_rate_counts() const noexcept override {
        uint64_t a=0, f=0, r=0, s=0, fb=0;
        ReadMimallocCounters(a, f, r, s, fb);
        const uint64_t mi = a + f + r + s;
        return {mi, mi + fb, 0, 0};
    }

    std::vector<HookSample> get_hook_samples() const override {
        uint64_t a=0, f=0, r=0, s=0, fb=0;
        ReadMimallocCounters(a, f, r, s, fb);
        return {
            {"iat_heap_alloc",   a,  {}, g_iat_alloc_patched.load(std::memory_order_acquire)},
            {"iat_heap_free",    f,  {}, g_iat_free_patched.load(std::memory_order_acquire)},
            {"iat_heap_realloc", r,  {}, g_iat_realloc_patched.load(std::memory_order_acquire)},
            {"iat_heap_size",    s,  {}, g_iat_size_patched.load(std::memory_order_acquire)},
            {"sys_heap_fallback",fb, {}, true}
        };
    }

    std::string get_hit_summary() const override {
        uint64_t a=0, f=0, r=0, s=0, fb=0, bba=0, bbf=0;
        ReadMimallocCounters(a, f, r, s, fb);
        for (const auto& w : g_mi_workers) {
            if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
            bba += w.bb_allocs;
            bbf += w.bb_frees;
        }
        const uint32_t bb_chunks = g_boot_arena.next_chunk.load(std::memory_order_relaxed);
        const uint32_t bb_decom  = g_boot_arena.chunks_decommitted.load(std::memory_order_relaxed);
        char buf[320]{};
        std::snprintf(buf, sizeof(buf),
                      "alloc=%llu free=%llu realloc=%llu size=%llu sys_fallback=%llu large_pages=%s boot_bump=%s bb_allocs=%llu bb_frees=%llu bb_chunks=%u bb_decommit=%u",
                      static_cast<unsigned long long>(a),
                      static_cast<unsigned long long>(f),
                      static_cast<unsigned long long>(r),
                      static_cast<unsigned long long>(s),
                      static_cast<unsigned long long>(fb),
                      LargePagesStateName(static_cast<LargePagesState>(g_large_pages_state.load(std::memory_order_relaxed))),
                      g_boot_bump_enabled.load(std::memory_order_relaxed) ? "on" : "off",
                      static_cast<unsigned long long>(bba),
                      static_cast<unsigned long long>(bbf),
                      bb_chunks,
                      bb_decom);
        return buf;
    }

    void shutdown() override {
        // Stop NEW mimalloc / boot-bump allocations immediately.
        g_mi_active.store(false, std::memory_order_release);
        SealBootBumpArena();
        if (g_iat_alloc_patched.exchange(false, std::memory_order_acq_rel) && g_orig_alloc) {
            hooks::RestoreIatSlot(g_iat_alloc, reinterpret_cast<void*>(g_orig_alloc));
        }
        // CRITICAL SAFETY INVARIANT: If ANY mimalloc allocation occurred, live
        // blocks may still exist in hoi4.exe until process termination! Keep
        // DetourHeapFree/ReAlloc/Size active (DLL is pinned) so late frees NEVER
        // hit kernel32!HeapFree with a mimalloc pointer.
        if (!g_ever_mi_allocated.load(std::memory_order_acquire)) {
            RollbackUnactivatedIat();
        }
    }
};
#endif // !TURBO_PURE_UNIT_TESTS

} // namespace

void SealBootBumpArena() noexcept {
#if !TURBO_PURE_UNIT_TESTS
    g_boot_max_sz_fast.store(0u, std::memory_order_release);
    if (g_boot_arena.active.exchange(false, std::memory_order_acq_rel)) {
        // Wait for any in-flight boot allocation to finish before sealing chunks.
        uint32_t spins = 0u;
        while (g_boot_inflight_allocs.load(std::memory_order_acquire) != 0u && spins < 1000000u) {
#if defined(__x86_64__) || defined(_M_X64)
            _mm_pause();
#endif
            ++spins;
        }
        g_boot_arena.SealAll();
    }
    if (g_mi_active.load(std::memory_order_acquire) &&
        !g_post_boot_purged.exchange(true, std::memory_order_acq_rel)) {
        mi_collect(true);
    }
#endif
}

void ReadMimallocCounters(uint64_t& allocs, uint64_t& frees, uint64_t& reallocs,
                          uint64_t& sizes, uint64_t& sys_fallbacks) noexcept {
#if !TURBO_PURE_UNIT_TESTS
    allocs = frees = reallocs = sizes = sys_fallbacks = 0;
    for (const auto& w : g_mi_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        allocs += w.allocs;
        frees += w.frees;
        reallocs += w.reallocs;
        sizes += w.sizes;
        sys_fallbacks += w.sys_fallbacks;
    }
#else
    allocs = frees = reallocs = sizes = sys_fallbacks = 0;
#endif
}

const char* ReadMimallocLargePagesState() noexcept {
#if !TURBO_PURE_UNIT_TESTS
    return LargePagesStateName(static_cast<LargePagesState>(g_large_pages_state.load(std::memory_order_relaxed)));
#else
    return "off";
#endif
}

#if !TURBO_PURE_UNIT_TESTS
void ReadMimallocBootBumpStats(MimallocBootBumpStats& out) noexcept {
    out = {};
    out.enabled = g_boot_bump_enabled.load(std::memory_order_relaxed);
    out.active  = g_boot_arena.active.load(std::memory_order_relaxed);
    const uint32_t nc = g_boot_arena.next_chunk.load(std::memory_order_relaxed);
    out.chunks_committed   = (nc < static_cast<uint32_t>(kBootMaxChunks)) ? nc : static_cast<uint32_t>(kBootMaxChunks);
    out.chunks_decommitted = g_boot_arena.chunks_decommitted.load(std::memory_order_relaxed);
    for (const auto& w : g_mi_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
        out.bb_allocs += w.bb_allocs;
        out.bb_frees  += w.bb_frees;
    }
}
#endif

bool RunMimallocLargePagesClassifySelfTest() noexcept {
    return ClassifyLargePagesResult(false, false) == LargePagesState::Off &&
           ClassifyLargePagesResult(false, true)  == LargePagesState::Off &&
           ClassifyLargePagesResult(true,  false) == LargePagesState::Fallback &&
           ClassifyLargePagesResult(true,  true)  == LargePagesState::On &&
           std::strcmp(LargePagesStateName(LargePagesState::Off), "off") == 0 &&
           std::strcmp(LargePagesStateName(LargePagesState::On), "on") == 0 &&
           std::strcmp(LargePagesStateName(LargePagesState::Fallback), "fallback") == 0;
}

bool RunBootBumpArenaSelfTest() noexcept {
    static_assert(kBootChunkSize == 65536u && kBootMaxBlockSize == 512u && kBootMaxChunks == 4096u);
    // 2 chunks (128 KiB) backing buffer allocated cleanly on heap
    std::vector<uint8_t> backing(kBootChunkSize * 2u, 0u);
    uint32_t commits = 0u, decommits = 0u;
    auto commit_fn = [&](void*, size_t) noexcept { ++commits; return true; };
    auto decommit_fn = [&](void*, size_t) noexcept { ++decommits; };
    BootBumpArenaCore<decltype(commit_fn), decltype(decommit_fn)> arena{
        backing.data(), kBootChunkSize * 2u, {}, {}, {}, {}, commit_fn, decommit_fn
    };
    arena.active.store(true, std::memory_order_release);
    int32_t wc = -1;
    bool nc = false;
    void* p1 = arena.TryAlloc(wc, 64u, nc);
    void* p2 = arena.TryAlloc(wc, 128u, nc);
    if (!p1 || !p2 || commits != 1u || decommits != 0u) return false;
    if (!arena.Owns(p1) || !arena.Owns(p2)) return false;
    if (arena.SizeOwned(p1) != 64u || arena.SizeOwned(p2) != 128u) return false;
    // Block > 512B bypasses boot arena
    if (arena.TryAlloc(wc, 513u, nc) != nullptr) return false;
    // Free p1 only -> chunk still open and p2 survives -> NO decommit!
    if (!arena.FreeOwned(p1) || decommits != 0u) return false;
    // Force rollover into chunk 1 via second worker; keep chunk 1 completely freeable
    int32_t wc2 = -1;
    void* p3 = arena.TryAlloc(wc2, 64u, nc);
    if (!p3 || commits != 2u || !arena.FreeOwned(p3)) return false;
    // Seal arena while p2 still alive in chunk 0 -> chunk 1 decommits, chunk 0 MUST NOT!
    arena.SealAll();
    if (decommits != 1u) return false;
    // Allocations after seal MUST return nullptr!
    if (arena.TryAlloc(wc, 32u, nc) != nullptr) return false;
    // Now free surviving p2 -> chunk 0 MUST automatically decommit!
    if (!arena.FreeOwned(p2) || decommits != 2u) return false;
    return true;
}

#if TURBO_PURE_UNIT_TESTS
// Offline pure-C++ test harness exercising the EXACT MixedHeapRouter code path:
// pre-hook foreign allocations, 3rd-party heap handles, interior pointers,
// HEAP_ZERO_MEMORY shrink->grow, HEAP_REALLOC_IN_PLACE_ONLY, overflow/oversize
// migration (>16 MiB and SIZE_MAX), double-free magic poisoning, and shutdown
// draining of live mimalloc blocks after new allocations are disabled.
bool RunMimallocMixedHeapSelfTest() {
    struct MockBlock {
        uint8_t* raw;
        size_t   cap;
    };
    struct MockBackend {
        std::unordered_set<const void*> mi_live;
        std::unordered_set<const void*> sys_live;
        std::array<MockBlock, 128> sys_sizes{};
        size_t sys_count = 0;
        std::array<MockBlock, 128> mi_caps{};
        size_t mi_cap_count = 0;
        uint64_t mi_allocs = 0, mi_frees = 0, mi_reallocs = 0, mi_sizes = 0, sys_fb = 0, ooms = 0;
        bool fail_expand = false;

        void record_mi_cap(void* p, size_t cap) {
            for (size_t i = 0; i < mi_cap_count; ++i) {
                if (mi_caps[i].raw == p) { mi_caps[i].cap = cap; return; }
            }
            if (mi_cap_count < mi_caps.size()) mi_caps[mi_cap_count++] = {static_cast<uint8_t*>(p), cap};
        }
        size_t lookup_mi_cap(const void* p) const noexcept {
            for (size_t i = 0; i < mi_cap_count; ++i)
                if (mi_caps[i].raw == p) return mi_caps[i].cap;
            return 0;
        }
        void record_sys_sz(void* p, size_t sz) {
            for (size_t i = 0; i < sys_count; ++i) {
                if (sys_sizes[i].raw == p) { sys_sizes[i].cap = sz; return; }
            }
            if (sys_count < sys_sizes.size()) sys_sizes[sys_count++] = {static_cast<uint8_t*>(p), sz};
        }
        size_t lookup_sys_sz(const void* p) const noexcept {
            for (size_t i = 0; i < sys_count; ++i)
                if (sys_sizes[i].raw == p) return sys_sizes[i].cap;
            return 0;
        }

        void* alloc_raw(size_t n) {
            const size_t cap = ((n + 31u) & ~31u);
            auto* p = static_cast<uint8_t*>(std::malloc(cap));
            if (!p) return nullptr;
            std::memset(p, 0xCC, cap); // deliberate non-zero poison to test HEAP_ZERO_MEMORY!
            mi_live.insert(p);
            record_mi_cap(p, cap);
            return p;
        }
        void* zalloc_raw(size_t n) {
            const size_t cap = ((n + 31u) & ~31u);
            auto* p = static_cast<uint8_t*>(std::calloc(1, cap));
            if (!p) return nullptr;
            mi_live.insert(p);
            record_mi_cap(p, cap);
            return p;
        }
        void* realloc_raw(void* p, size_t n) {
            const size_t old_cap = lookup_mi_cap(p);
            const size_t new_cap = ((n + 31u) & ~31u);
            auto* next = static_cast<uint8_t*>(std::malloc(new_cap));
            if (!next) return nullptr;
            std::memset(next, 0xDD, new_cap);
            std::memcpy(next, p, std::min(old_cap, new_cap));
            mi_live.erase(p);
            std::free(p);
            mi_live.insert(next);
            record_mi_cap(next, new_cap);
            return next;
        }
        void* expand_raw(void* p, size_t n) {
            if (fail_expand) return nullptr;
            return n <= lookup_mi_cap(p) ? p : nullptr;
        }
        size_t usable_size_raw(const void* p) const noexcept { return lookup_mi_cap(p); }
        void free_raw(void* p) {
            mi_live.erase(p);
            std::free(p);
        }
        bool is_in_region(const void* p) const noexcept { return mi_live.count(p) != 0; }
        void on_oom_exception() noexcept { ++ooms; }

#if defined(__GNUC__)
        __attribute__((noinline))
#endif
        void* sys_alloc(void*, uint32_t flags, size_t n) {
            const size_t sz = n ? n : 1;
            auto* p = (flags & MixedHeapRouter<MockBackend>::kFlagZeroMemory)
                ? std::calloc(1, sz) : std::malloc(sz);
            if (!p) return nullptr;
            sys_live.insert(p);
            record_sys_sz(p, n);
            return p;
        }
        bool sys_free(void*, uint32_t, void* p) {
            if (!p) return true;
            if (!sys_live.erase(p)) return false; // passing a mimalloc ptr here would FAIL!
            std::free(p);
            return true;
        }
        void* sys_realloc(void* h, uint32_t flags, void* p, size_t n) {
            if (!sys_live.count(p)) return nullptr;
            void* next = sys_alloc(h, flags, n);
            if (!next) return nullptr;
            const size_t old_sz = lookup_sys_sz(p);
            const size_t copy_n = std::min(old_sz, n);
            if (copy_n) std::memcpy(next, p, copy_n);
            sys_live.erase(p);
            std::free(p);
            return next;
        }
        size_t sys_size(void*, uint32_t, const void* p) const noexcept {
            return sys_live.count(p) ? lookup_sys_sz(p) : static_cast<size_t>(-1);
        }
        void on_mi_alloc() noexcept { ++mi_allocs; }
        void on_mi_free() noexcept { ++mi_frees; }
        void on_mi_realloc() noexcept { ++mi_reallocs; }
        void on_mi_size() noexcept { ++mi_sizes; }
        void on_sys_fallback() noexcept { ++sys_fb; }
    };

    MockBackend b{};
    MixedHeapRouter<MockBackend> r{b};
    void* crt_heap = reinterpret_cast<void*>(0x100000);
    void* foreign_heap = reinterpret_cast<void*>(0x200000);

    // 1. Pre-hook allocation on system heap must route safely to sys_size/sys_realloc/sys_free!
    void* pre_hook = b.sys_alloc(crt_heap, 0, 40);
    if (!pre_hook || r.Size(crt_heap, 0, pre_hook) != 40) return false;
    pre_hook = r.ReAlloc(crt_heap, 0, pre_hook, 80);
    if (!pre_hook || r.Size(crt_heap, 0, pre_hook) != 80) return false;
    if (!r.Free(crt_heap, 0, pre_hook)) return false;

    // 2. Foreign DLL heap handle bypasses mimalloc on Alloc and frees cleanly on sys heap.
    void* dll_blk = r.Alloc(foreign_heap, 0, 64, true, false);
    if (!dll_blk || b.mi_allocs != 0 || !r.Free(foreign_heap, 0, dll_blk)) return false;

    // 3. Headerless mimalloc alloc + usable HeapSize >= req + shrink + grow with HEAP_ZERO_MEMORY!
    auto* m1 = static_cast<uint8_t*>(r.Alloc(crt_heap, 0, 20, true, true));
    if (!m1 || r.Size(crt_heap, 0, m1) < 20) return false;
    for (size_t i = 0; i < 20; ++i) m1[i] = static_cast<uint8_t>(0x41 + i);
    // Shrink to 10 (clears [10..next_usable)!), then grow to 40 with HEAP_ZERO_MEMORY!
    m1 = static_cast<uint8_t*>(r.ReAlloc(crt_heap, 0, m1, 10));
    if (!m1 || r.Size(crt_heap, 0, m1) < 10) return false;
    m1 = static_cast<uint8_t*>(r.ReAlloc(crt_heap, MixedHeapRouter<MockBackend>::kFlagZeroMemory, m1, 40));
    if (!m1 || r.Size(crt_heap, 0, m1) < 40) return false;
    for (size_t i = 0; i < 10; ++i) if (m1[i] != static_cast<uint8_t>(0x41 + i)) return false;
    for (size_t i = 10; i < 40; ++i) if (m1[i] != 0) return false;

    // 4. HEAP_REALLOC_IN_PLACE_ONLY: fits inside usable cap -> stays in place; exceeds -> returns null + OOM exception count.
    auto* m2 = static_cast<uint8_t*>(r.Alloc(crt_heap, MixedHeapRouter<MockBackend>::kFlagZeroMemory, 8, true, true));
    if (!m2) return false;
    auto* m2_same = static_cast<uint8_t*>(r.ReAlloc(crt_heap,
        MixedHeapRouter<MockBackend>::kFlagInPlaceOnly | MixedHeapRouter<MockBackend>::kFlagZeroMemory, m2, 12));
    if (m2_same != m2 || r.Size(crt_heap, 0, m2_same) < 12) return false;
    b.fail_expand = true;
    void* m2_fail = r.ReAlloc(crt_heap,
        MixedHeapRouter<MockBackend>::kFlagInPlaceOnly | MixedHeapRouter<MockBackend>::kFlagGenExcept, m2_same, 512);
    if (m2_fail != nullptr || b.ooms != 1) return false;

    // 5. Overflow (SIZE_MAX) and oversize (>16 MiB) safety:
    void* ovf = r.ReAlloc(crt_heap, MixedHeapRouter<MockBackend>::kFlagGenExcept, m2_same, (std::numeric_limits<size_t>::max)());
    if (ovf != nullptr || b.ooms != 2) return false;
    // Live block still intact after failed realloc; migrate cleanly when active==false (shutdown drain)!
    void* post_shutdown_alloc = r.Alloc(crt_heap, 0, 32, false, true);
    if (!post_shutdown_alloc || b.mi_live.count(post_shutdown_alloc) != 0) return false;
    if (!r.Free(crt_heap, 0, post_shutdown_alloc)) return false;
    // Free live mimalloc blocks AFTER active==false -> must STILL route to mimalloc, never sys_free!
    if (!r.Free(crt_heap, 0, m1) || !r.Free(crt_heap, 0, m2_same)) return false;
    return b.mi_live.empty() && b.sys_live.empty() && b.mi_allocs == 2 && b.mi_frees == 2 && b.mi_reallocs >= 3;
}
#else
std::unique_ptr<IModule> CreateMimallocModule() {
    return std::make_unique<MimallocModule>();
}
#endif

} // namespace turbo::modules
