// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace turbo::perf {
namespace detail {
inline constexpr uint32_t kRows = 128, kMetrics = 64;
struct alignas(64) Row {
    std::atomic<uint32_t> owner{0};
    alignas(64) std::array<std::atomic<uint64_t>, kMetrics> value{};
};
static_assert(std::atomic<uint64_t>::is_always_lock_free);
static_assert((kRows & (kRows-1)) == 0);
inline constinit std::array<Row,kRows> rows{};
alignas(64) inline constinit std::atomic<uint32_t> allocated{0};
alignas(64) inline constinit std::atomic<unsigned> enabled{0};
inline constinit std::atomic<bool> incomplete{false};
inline constinit std::array<std::atomic<uint32_t>,kRows> rejected{};

inline uint32_t ThreadKey() noexcept {
#if defined(_WIN32) && defined(__x86_64__) && defined(__GNUC__)
    // Pure baseline x86-64: read TEB.ClientId.UniqueThread directly (1 instruction,
    // zero IAT call, zero YMM/ZMM, identical to GetCurrentThreadId()).
    uint32_t tid = 0;
    __asm__("movl %%gs:0x48, %0" : "=r"(tid));
    return tid;
#elif defined(_WIN32)
    // MinGW GCC emits allocating __emutls_get_address even for trivial
    // C++ thread_local objects. Use an allocation-free Win32 thread key.
    return static_cast<uint32_t>(GetCurrentThreadId());
#else
    static std::atomic<uint32_t> sequence{1};
    static thread_local const uint32_t key=sequence.fetch_add(1,std::memory_order_relaxed);
    return key;
#endif
}
inline Row* Current() noexcept {
    const uint32_t id=ThreadKey();
    uint32_t i=((id >> 2u) ^ (id >> 11u) ^ id) & (kRows - 1u);
    const uint32_t first=i;
    if (rows[first].owner.load(std::memory_order_relaxed)==id) [[likely]] return &rows[first];
    if (rejected[first].load(std::memory_order_relaxed)==id) return nullptr;
    for (uint32_t n=0; n<kRows; ++n, i=(i+1u)&(kRows-1u)) {
        auto& row=rows[i];
        uint32_t owner=row.owner.load(std::memory_order_relaxed);
        if (owner==id) return &row;
        // First observation of a new worker only. Windows never reuses a
        // live thread ID; reuse after exit simply continues an old total.
        if (owner==0 && row.owner.compare_exchange_strong(owner,id,std::memory_order_relaxed))
            return &row;
    }
    // Never share a hot slot and never block the game if capacity is reached.
    // Memoize rejected owners. Registered owners continue counting after
    // saturation, and rejection never evicts a live owner's data.
    rejected[first].store(id,std::memory_order_relaxed);
    if (!incomplete.load(std::memory_order_relaxed))
        incomplete.store(true,std::memory_order_relaxed);
    return nullptr;
}
}
enum class Source : unsigned { Manual=1, Csv=2, Live=4 };
inline bool Enabled() noexcept { return detail::enabled.load(std::memory_order_relaxed)!=0; }
inline void SetSource(Source source,bool on) noexcept {
    const auto bit=static_cast<unsigned>(source);
    if (((detail::enabled.load(std::memory_order_relaxed)&bit)!=0)==on) return;
    if (on) detail::enabled.fetch_or(bit,std::memory_order_relaxed);
    else detail::enabled.fetch_and(~bit,std::memory_order_relaxed);
}
inline void SetEnabled(bool v) noexcept { SetSource(Source::Manual,v); }
inline bool Incomplete() noexcept { return detail::incomplete.load(std::memory_order_relaxed); }
// Process-lifetime statistic; no reads on the hot path, no resets during a
// run. Take two snapshots for window/daily deltas. RMW is only used for cold
// construction/worker registration; every actual increment is load + store.
class Counter {
public:
    Counter() noexcept : id_(detail::allocated.fetch_add(1,std::memory_order_relaxed)) {
        if(id_>=detail::kMetrics) detail::incomplete.store(true,std::memory_order_relaxed);
    }
    Counter(const Counter&)=delete;
    Counter& operator=(const Counter&)=delete;
    void add(uint64_t delta=1) noexcept {
        if (!Enabled() || id_>=detail::kMetrics) return;
        auto* row=detail::Current();
        if (!row) return;
        auto& cell=row->value[id_];
        cell.store(cell.load(std::memory_order_relaxed)+delta,std::memory_order_relaxed);
    }
    uint64_t load(std::memory_order = std::memory_order_relaxed) const noexcept {
        if(id_>=detail::kMetrics) return 0;
        uint64_t sum=0;
        for(const auto& row:detail::rows) sum+=row.value[id_].load(std::memory_order_relaxed);
        return sum;
    }
private:
    uint32_t id_;
};
} // namespace turbo::perf
