// SPDX-License-Identifier: MIT
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace turbo::modules {

struct ModifierEntry {
    uint32_t id;
    uint32_t pad;
    int64_t  value;
};
static_assert(sizeof(ModifierEntry) == 16);

// Compact L1D-resident 2-way set-associative O(1) modifier index/rule cache.
// 256 sets * 2 ways * 32B = 16 KiB per worker; both ways live in ONE 64B cache line!
// Stores exact vector index + baked 1-byte clamp/DLC rule, reading data[pos].value LIVE
// so in-place value mutations within the same (self, data, count) are NEVER stale
// and hits make ZERO accesses to rva_mod_def_db_ptr or rva_dlc_mask_fn_ptr.
struct alignas(32) ModO1Slot {
    uintptr_t self{};   // 8B
    uintptr_t data{};   // 8B
    uint32_t  mod_id{}; // 4B
    int32_t   count{};  // 4B
    uint32_t  pos{};    // 4B (exact index when found, upper bracket when absent)
    uint8_t   found{};  // 1B (1=present at data[pos], 0=absent between pos-1 and pos)
    uint8_t   rule{};   // 1B (0=unclamped, 1=clamped [0, 100000], 2=dlc_disabled)
    uint8_t   valid{};  // 1B
    uint8_t   lru{};    // 1B (stored in way[0].lru: 0=way0 MRU, 1=way1 MRU)
};
static_assert(sizeof(ModO1Slot) == 32);

struct alignas(64) ModO1Set {
    ModO1Slot way[2]{};
};
static_assert(sizeof(ModO1Set) == 64);

constexpr size_t kModO1Sets    = 64; // Echelon 4: 64 * 64B = 4 KiB (1/8 of Haswell L1D, was 16 KiB!)
constexpr size_t kModO1Workers = 64;
constexpr size_t kModRuleLutCap = 32768; // 32 KiB LUT headroom for mega-mods (TNO/MD/BlackICE)
constexpr int32_t kMaxModCount = 65536;
static_assert(sizeof(ModO1Set) * kModO1Sets == 4096);

enum class ModO1Rule : uint8_t {
    Unclamped     = 0,
    Clamped0_100k = 1,
    DlcDisabled   = 2,
};

constexpr int64_t ApplyModO1Rule(uint8_t rule, int64_t raw_val) noexcept {
    if (rule == static_cast<uint8_t>(ModO1Rule::Unclamped)) return raw_val;
    if (rule == static_cast<uint8_t>(ModO1Rule::DlcDisabled)) return 0;
    return (raw_val < 0) ? 0 : (raw_val > 0x186A0 ? 0x186A0 : raw_val);
}

// Exact branchless binary lower_bound matching hoi4.exe 0x1405A68E0 (unsigned uint32_t id).
inline uint32_t BranchlessModifierLowerBound(const ModifierEntry* data, uint32_t count, uint32_t mod_id) noexcept {
    const ModifierEntry* p = data;
    uint32_t len = count;
    while (len > 0u) {
        const uint32_t odd = len & 1u;
        len >>= 1u;
        const uint32_t step = len + odd;
        const uint32_t adv = static_cast<uint32_t>(-static_cast<int32_t>(p[len].id < mod_id)) & step;
        p += adv;
    }
    return static_cast<uint32_t>(p - data);
}

inline bool IsPlausibleModPtr(const void* p) noexcept {
    const auto a = reinterpret_cast<uintptr_t>(p);
    return a >= 0x10000ULL && a <= 0x00007FFFFFFFFFFFULL;
}

inline uint32_t FastModTid() noexcept {
#if defined(_WIN32) && defined(__x86_64__) && defined(__GNUC__)
    uint32_t tid = 0;
    __asm__("movl %%gs:0x48, %0" : "=r"(tid));
    return tid;
#elif defined(_WIN32)
    extern "C" __declspec(dllimport) unsigned long __stdcall GetCurrentThreadId(void);
    return static_cast<uint32_t>(GetCurrentThreadId());
#else
    return 1u;
#endif
}

// Portable 2-way set-associative lookup helper (used identically by live detour & pure unit tests).
inline int FindModO1Way(ModO1Set& set, uintptr_t self_addr, uintptr_t data_addr,
                        int32_t count, uint32_t mod_id, int& out_stale_way) noexcept {
    out_stale_way = -1;
    for (int w = 0; w < 2; ++w) {
        const ModO1Slot& s = set.way[w];
        if (s.valid && s.self == self_addr && s.mod_id == mod_id) {
            if (s.data == data_addr && s.count == count) [[likely]] {
                return w;
            }
            out_stale_way = w;
        }
    }
    return -1;
}

inline int SelectModO1Victim(const ModO1Set& set, int stale_way) noexcept {
    if (stale_way >= 0) return stale_way;
    if (!set.way[0].valid) return 0;
    if (!set.way[1].valid) return 1;
    return static_cast<int>(1u - (set.way[0].lru & 1u));
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS

struct alignas(64) ModO1WorkerState {
    std::atomic<uint32_t> tid{0};
    uint64_t o1_hits{0};
    uint64_t mod_misses{0};
    uint64_t mod_invalidations{0};
    uint64_t mod_bypasses{0};
    bool     in_call{false};
    ModO1Set sets[kModO1Sets]{}; // 16 KiB exact L1D-resident 2-way set-associative cache
};

using FnModifierGetValueRaw = int64_t*(__fastcall*)(const void* self, int64_t* out_val, uint32_t mod_id);

extern std::atomic<uint32_t> g_mod_fast_state;   // 0=off/tripped, 1=canary, 2=full fast
extern std::atomic<uint32_t> g_mod_subhook_mask;
extern std::atomic<bool>     g_mod_record_stats; // true only when bench_recording is enabled
extern std::atomic<uint8_t>  g_mod_rule_lut[kModRuleLutCap]; // 0=unknown, 1+rule (shared tiny read-only LUT)
extern FnModifierGetValueRaw g_orig_mod_get_raw;
extern ModO1WorkerState      g_mod_o1_workers[kModO1Workers];

ModO1WorkerState* ClaimModO1WorkerSlow(uint32_t tid) noexcept;

inline ModO1WorkerState* ClaimModO1WorkerFast() noexcept {
    const uint32_t tid = FastModTid();
    if (!tid) [[unlikely]] return nullptr;
    const size_t i = (tid >> 2u) & (kModO1Workers - 1u);
    ModO1WorkerState* w = &g_mod_o1_workers[i];
    if (w->tid.load(std::memory_order_relaxed) == tid) [[likely]] {
        return w;
    }
    return ClaimModO1WorkerSlow(tid);
}

int64_t* ModifierO1MissSlow(ModO1WorkerState* w, size_t set_idx, int stale_way,
                            const void* self, int64_t* out_val,
                            const ModifierEntry* data, int32_t count,
                            uint32_t mod_id, uint32_t state) noexcept;
int64_t* ModifierO1CanaryZero(ModO1WorkerState* w, const void* self,
                              int64_t* out_val, uint32_t mod_id) noexcept;
int64_t* ModifierO1CanaryHit(ModO1WorkerState* w, const void* self,
                             int64_t* out_val, uint32_t mod_id, int64_t expected) noexcept;
int64_t* ModifierO1FallbackSlow(ModO1WorkerState* w, const void* self,
                                int64_t* out_val, uint32_t mod_id) noexcept;

template<class Hasher>
inline int64_t* EvalModifierO1Detour(const void* self, int64_t* out_val, uint32_t mod_id) noexcept {
    const uint32_t state = g_mod_fast_state.load(std::memory_order_relaxed);
    if (state == 0u || !self || !out_val) [[unlikely]] {
        return g_orig_mod_get_raw(self, out_val, mod_id);
    }

    const auto* base = static_cast<const uint8_t*>(self);
    const ModifierEntry* data = nullptr;
    int32_t count = 0;
    std::memcpy(&data, base, sizeof(data));
    std::memcpy(&count, base + 0x0C, sizeof(count));

    // Pre-hash, zero-worker-touch O(1) instant empty reject!
    if (count <= 0) {
        if (state == 2u) [[likely]] {
            *out_val = 0;
            if (g_mod_record_stats.load(std::memory_order_relaxed)) {
                if (auto* w = ClaimModO1WorkerFast()) ++w->o1_hits;
            }
            return out_val;
        }
        return ModifierO1CanaryZero(ClaimModO1WorkerFast(), self, out_val, mod_id);
    }

    if (count > kMaxModCount || !IsPlausibleModPtr(data)) [[unlikely]] {
        return ModifierO1FallbackSlow(ClaimModO1WorkerFast(), self, out_val, mod_id);
    }

    const uint32_t ucount = static_cast<uint32_t>(count);
    // Pre-hash, zero-worker-touch O(1) sorted range reject!
    if (mod_id < data[0].id || mod_id > data[ucount - 1u].id) {
        if (state == 2u) [[likely]] {
            *out_val = 0;
            if (g_mod_record_stats.load(std::memory_order_relaxed)) {
                if (auto* w = ClaimModO1WorkerFast()) ++w->o1_hits;
            }
            return out_val;
        }
        return ModifierO1CanaryZero(ClaimModO1WorkerFast(), self, out_val, mod_id);
    }

    // Echelon 4 Strike 4: Step 0 proved 36.67% of ALL 140.7M calls have count <= 4!
    // Unrolled linear scan + 1-byte global g_mod_rule_lut[mod_id]:
    // ZERO worker TLS, ZERO hash, ZERO cache lookup!
    if (ucount <= 4u) {
        uint32_t hit_idx = ucount;
        if (data[0].id == mod_id) hit_idx = 0u;
        else if (ucount > 1u && data[1].id == mod_id) hit_idx = 1u;
        else if (ucount > 2u && data[2].id == mod_id) hit_idx = 2u;
        else if (ucount > 3u && data[3].id == mod_id) hit_idx = 3u;
        if (hit_idx == ucount) {
            if (state == 2u) [[likely]] {
                *out_val = 0;
                if (g_mod_record_stats.load(std::memory_order_relaxed)) {
                    if (auto* w = ClaimModO1WorkerFast()) ++w->o1_hits;
                }
                return out_val;
            }
            return ModifierO1CanaryZero(ClaimModO1WorkerFast(), self, out_val, mod_id);
        }
        if (mod_id < kModRuleLutCap) {
            const uint8_t enc = g_mod_rule_lut[mod_id].load(std::memory_order_relaxed);
            if (enc != 0u) [[likely]] {
                const int64_t res = ApplyModO1Rule(static_cast<uint8_t>(enc - 1u), data[hit_idx].value);
                if (state == 2u) [[likely]] {
                    *out_val = res;
                    if (g_mod_record_stats.load(std::memory_order_relaxed)) {
                        if (auto* w = ClaimModO1WorkerFast()) ++w->o1_hits;
                    }
                    return out_val;
                }
                return ModifierO1CanaryHit(ClaimModO1WorkerFast(), self, out_val, mod_id, res);
            }
        }
    }

    // Inline TEB worker lookup (zero call on hot path!)
    ModO1WorkerState* const w = ClaimModO1WorkerFast();
    if (!w || w->in_call) [[unlikely]] {
        return g_orig_mod_get_raw(self, out_val, mod_id);
    }

    // 2-way set-associative L1D lookup (both ways in a single 64B cache line)
    const uintptr_t self_addr = reinterpret_cast<uintptr_t>(self);
    const uintptr_t data_addr = reinterpret_cast<uintptr_t>(data);
    const size_t set_idx = static_cast<size_t>(Hasher::Hash(self_addr, static_cast<uint64_t>(mod_id))) & (kModO1Sets - 1u);
    ModO1Set& set = w->sets[set_idx];

    int stale_way = -1;
    const int hit_way = FindModO1Way(set, self_addr, data_addr, count, mod_id, stale_way);
    if (hit_way >= 0) [[likely]] {
        const ModO1Slot& s = set.way[hit_way];
        if (s.found) {
            if (s.pos < ucount && data[s.pos].id == mod_id) [[likely]] {
                const int64_t res = ApplyModO1Rule(s.rule, data[s.pos].value);
                if (set.way[0].lru != static_cast<uint8_t>(hit_way)) {
                    set.way[0].lru = static_cast<uint8_t>(hit_way);
                }
                if (state == 2u) [[likely]] {
                    *out_val = res;
                    if (g_mod_record_stats.load(std::memory_order_relaxed)) ++w->o1_hits;
                    return out_val;
                }
                return ModifierO1CanaryHit(w, self, out_val, mod_id, res);
            }
        } else {
            if (s.pos < ucount && data[s.pos].id > mod_id &&
                (s.pos == 0u || data[s.pos - 1u].id < mod_id)) [[likely]] {
                if (set.way[0].lru != static_cast<uint8_t>(hit_way)) {
                    set.way[0].lru = static_cast<uint8_t>(hit_way);
                }
                if (state == 2u) [[likely]] {
                    *out_val = 0;
                    if (g_mod_record_stats.load(std::memory_order_relaxed)) ++w->o1_hits;
                    return out_val;
                }
                return ModifierO1CanaryZero(w, self, out_val, mod_id);
            }
        }
        stale_way = hit_way;
    }

    return ModifierO1MissSlow(w, set_idx, stale_way, self, out_val, data, count, mod_id, state);
}

#endif // !TURBO_PURE_UNIT_TESTS

} // namespace turbo::modules