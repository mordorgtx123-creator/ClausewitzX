#ifndef TURBO_PURE_UNIT_TESTS
#define TURBO_PURE_UNIT_TESTS 0
#endif
#if !TURBO_PURE_UNIT_TESTS
#include "../modules_registry.h"
#include "../../core/perf_counters.h"
#include "../hook_manager.h"
#include "../../core/config.h"
#include "../../core/logger.h"
#include "../../sig/hoi4_signatures.h"
#include "../../sig/safe_memory.h"
#include <windows.h>
#include <atomic>
#include <cstdio>
#else
#include "../modules_registry.h"
#endif
#include "../../core/hw_crypto_kernels.h"
#include "mod_scripts_o1_inline.h"
#include <vector>
#include <algorithm>
#include <array>
#include <limits>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>
#include <cstring>

namespace turbo::modules {
namespace {

struct StringViewArg {
    const char* ptr;
    uint64_t    len;
};

struct RobinHoodVarMap {
    uint64_t pad0;
    uint8_t* buckets;   // +0x08 (stride 0x30)
    uint32_t count;     // +0x10
    int32_t  mask;      // +0x14
    uint8_t  max_psl;   // +0x18
};

// ModifierEntry now lives in mod_scripts_o1_inline.h (shared with hw_crypto_kernels.cpp).

enum class VarMapLookupStatus : uint8_t { Found, NotFound, SuspiciousBypass };

constexpr uint32_t kInitialModIdCap     = 8192u;
constexpr uint32_t kHardModIdCap        = 65536u;
constexpr int32_t  kMaxModEntryCount    = 65536;
constexpr uint32_t kVarMapMaxMask       = (1u << 22) - 1u;
constexpr uint8_t  kVarMapMaxSafePsl    = 64u;
constexpr uint64_t kVarMapMaxKeyLen     = 1024u;
constexpr uint64_t kVarMapMaxHeapCap    = 16ULL * 1024 * 1024;

// L1D-hot learned 1-byte modifier evaluation rule (skips g_modifier_defs lookup + indirect DLC call).
enum class ModRule : uint8_t {
    Unknown = 0,
    Unclamped = 1,
    Clamped0_100k = 2,
    DlcDisabled = 3,
    DlcEnabledInRange = 4,
    AlwaysDelegate = 5
};

constexpr uint8_t LearnModRule(uint8_t cur, int64_t raw_val, int64_t actual) noexcept {
    if (cur == static_cast<uint8_t>(ModRule::AlwaysDelegate)) return cur;
    if (raw_val > 0 && actual == 0) return static_cast<uint8_t>(ModRule::DlcDisabled);
    if (actual == raw_val) {
        if (raw_val < 0 || raw_val > 0x186A0) return static_cast<uint8_t>(ModRule::Unclamped);
        if (raw_val > 0) return cur == static_cast<uint8_t>(ModRule::Unknown)
            ? static_cast<uint8_t>(ModRule::DlcEnabledInRange) : cur;
        return cur; // raw_val == 0 is ambiguous
    }
    if (raw_val > 0x186A0 && actual == 0x186A0) return static_cast<uint8_t>(ModRule::Clamped0_100k);
    if (raw_val < 0 && actual == 0) {
        return cur == static_cast<uint8_t>(ModRule::DlcEnabledInRange)
            ? static_cast<uint8_t>(ModRule::Clamped0_100k) : cur;
    }
    return static_cast<uint8_t>(ModRule::AlwaysDelegate);
}

constexpr bool TryApplyModRule(uint8_t rule, int64_t raw_val, int64_t& out) noexcept {
    switch (static_cast<ModRule>(rule)) {
        case ModRule::Unclamped:
            out = raw_val;
            return true;
        case ModRule::Clamped0_100k:
            out = (raw_val < 0) ? 0 : (raw_val > 0x186A0 ? 0x186A0 : raw_val);
            return true;
        case ModRule::DlcDisabled:
            out = 0;
            return true;
        case ModRule::DlcEnabledInRange:
            if (raw_val >= 0 && raw_val <= 0x186A0) {
                out = raw_val;
                return true;
            }
            return false;
        case ModRule::Unknown:
        case ModRule::AlwaysDelegate:
        default:
            return false;
    }
}

constexpr uint32_t ExpandDynamicModIdLimit(uint32_t cur_limit, uint32_t observed_id) noexcept {
    if (cur_limit < kInitialModIdCap) cur_limit = kInitialModIdCap;
    if (observed_id >= kHardModIdCap) return cur_limit;
    while (observed_id >= cur_limit && cur_limit < kHardModIdCap) {
        const uint32_t next = cur_limit << 1u;
        cur_limit = (next > kHardModIdCap || next < cur_limit) ? kHardModIdCap : next;
    }
    return cur_limit;
}

// Branchless binary lower_bound matching hoi4.exe 0x1405A68E0 (delegates to shared inline impl).
inline uint32_t FastModifierLowerBound(const ModifierEntry* data, uint32_t count, uint32_t mod_id) noexcept {
    return BranchlessModifierLowerBound(data, count, mod_id);
}

inline bool IsPlausibleUserPtr(const void* p) noexcept {
    const auto a = reinterpret_cast<uintptr_t>(p);
    return a >= 0x10000ULL && a <= 0x00007FFFFFFFFFFFULL;
}

inline uint32_t FastScriptTid() noexcept {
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

// Per-worker direct-mapped modifier epoch cache (dynamic cap up to 65536 IDs,
// self-validating against in-place entry mutations within an epoch).
struct alignas(64) WorkerModCache {
    static constexpr size_t kSlots = 512;
    struct Entry {
        uint64_t  epoch{};
        uintptr_t self{};
        uintptr_t data{};
        int64_t   raw_val{};
        int64_t   out_val{};
        uint32_t  mod_id{};
        int32_t   count{};
        uint32_t  entry_idx{};
        uint8_t   found{};
        uint8_t   valid{};
    };
    std::array<Entry, kSlots> slots{};
    bool in_call{};

    static size_t Index(uintptr_t self, uint32_t mod_id) noexcept {
        return ((self >> 4) * 31u + mod_id * 131u) & (kSlots - 1u);
    }
    bool Lookup(uint64_t epoch, uintptr_t self, const ModifierEntry* entries, int32_t count,
                uint32_t mod_id, int64_t& out) const noexcept {
        if (!epoch || !self || !entries || count <= 0 || mod_id >= kHardModIdCap) return false;
        const auto& e = slots[Index(self, mod_id)];
        if (!e.valid || e.epoch != epoch || e.self != self || e.mod_id != mod_id ||
            e.data != reinterpret_cast<uintptr_t>(entries) || e.count != count) {
            return false;
        }
        const uint32_t ucount = static_cast<uint32_t>(count);
        if (e.found) {
            if (e.entry_idx < ucount &&
                entries[e.entry_idx].id == mod_id &&
                entries[e.entry_idx].value == e.raw_val) {
                out = e.out_val;
                return true;
            }
            return false;
        }
        if (e.entry_idx < ucount &&
            entries[e.entry_idx].id > mod_id &&
            (e.entry_idx == 0 || entries[e.entry_idx - 1u].id < mod_id)) {
            out = 0;
            return true;
        }
        return false;
    }
    void StoreFound(uint64_t epoch, uintptr_t self, const ModifierEntry* entries, int32_t count,
                    uint32_t mod_id, uint32_t entry_idx, int64_t raw_val, int64_t out_val) noexcept {
        if (!epoch || !self || !entries || count <= 0 || mod_id >= kHardModIdCap) return;
        slots[Index(self, mod_id)] = {
            epoch, self, reinterpret_cast<uintptr_t>(entries), raw_val, out_val,
            mod_id, count, entry_idx, 1u, 1u
        };
    }
    void StoreNotFound(uint64_t epoch, uintptr_t self, const ModifierEntry* entries, int32_t count,
                       uint32_t mod_id, uint32_t bracket_idx) noexcept {
        if (!epoch || !self || !entries || count <= 0 || mod_id >= kHardModIdCap) return;
        slots[Index(self, mod_id)] = {
            epoch, self, reinterpret_cast<uintptr_t>(entries), 0, 0,
            mod_id, count, bracket_idx, 0u, 1u
        };
    }
};

// Lifetime- and collision-safe LocHash direct-mapped cache.
// Keyed by full (epoch, db_ptr, entries_base, entry_count, hash64): any epoch advance,
// table reallocation or resize automatically invalidates stale slots in O(1).
struct alignas(64) WorkerLocHashCache {
    static constexpr size_t kSlots = 256;
    struct Entry {
        uint64_t  epoch{};
        uintptr_t db{};
        uintptr_t table_base{};
        int32_t   table_count{};
        uint64_t  hash{};
        void*     result{};
        bool      valid{};
    };
    std::array<Entry, kSlots> slots{};
    bool in_call{};

    static size_t Index(uintptr_t db, uint64_t hash) noexcept {
        return static_cast<size_t>(crypto::HashKey64_Dispatch(static_cast<uint64_t>(db), hash) & (kSlots - 1u));
    }
    bool Lookup(uint64_t epoch, uintptr_t db, uintptr_t base, int32_t count, uint64_t hash, void*& out) const noexcept {
        if (!epoch || !db || !base || count < 16) return false;
        const auto& e = slots[Index(db, hash)];
        if (e.valid && e.epoch == epoch && e.db == db && e.table_base == base && e.table_count == count && e.hash == hash && e.result != nullptr) {
            out = e.result;
            return true;
        }
        return false;
    }
    void Store(uint64_t epoch, uintptr_t db, uintptr_t base, int32_t count, uint64_t hash, void* res) noexcept {
        if (!epoch || !db || !base || count < 16 || !res) return; // never cache null during startup load
        slots[Index(db, hash)] = {epoch, db, base, count, hash, res, true};
    }
};

enum class StrEqStatus : uint8_t { Match, NoMatch, Suspicious };

inline StrEqStatus StrEqChecked(const uint8_t* bucket, const char* key_ptr, uint64_t key_len) noexcept {
    // Verified layout from CVariableMap::Find (stride 0x30):
    //   +0x08: SSO buffer or char* heap ptr
    //   +0x18: uint64_t length
    //   +0x20: uint64_t capacity (> 0xF => heap pointer at +0x08)
    uint64_t blen = 0, bcap = 0;
    std::memcpy(&blen, bucket + 0x18, 8);
    std::memcpy(&bcap, bucket + 0x20, 8);
    if (blen > bcap || bcap > kVarMapMaxHeapCap) return StrEqStatus::Suspicious;
    if (blen != key_len) return StrEqStatus::NoMatch;
    if (key_len == 0) return StrEqStatus::Match;
    if (!key_ptr) return StrEqStatus::Suspicious;
    const char* bptr = reinterpret_cast<const char*>(bucket + 0x08);
    if (bcap > 15) {
        std::memcpy(&bptr, bucket + 0x08, sizeof(bptr));
        if (!IsPlausibleUserPtr(bptr)) return StrEqStatus::Suspicious;
    }
    if (key_len <= 8) {
        for (uint64_t i = 0; i < key_len; ++i) {
            if (bptr[i] != key_ptr[i]) return StrEqStatus::NoMatch;
        }
        return StrEqStatus::Match;
    }
    return std::memcmp(bptr, key_ptr, static_cast<size_t>(key_len)) == 0
        ? StrEqStatus::Match : StrEqStatus::NoMatch;
}

inline bool StrEqInline(const uint8_t* bucket, const char* key_ptr, uint64_t key_len) noexcept {
    return StrEqChecked(bucket, key_ptr, key_len) == StrEqStatus::Match;
}

uint8_t* FastVarMapLookupChecked(const RobinHoodVarMap* self, const char* key_ptr, uint64_t key_len,
                                 VarMapLookupStatus& status) noexcept {
    status = VarMapLookupStatus::SuspiciousBypass;
    if (!self || (!key_ptr && key_len != 0) || key_len > kVarMapMaxKeyLen) return nullptr;
    // Snapshot header fields once to defend against torn concurrent resizes.
    uint8_t* const buckets = self->buckets;
    const int32_t  raw_mask = self->mask;
    const uint8_t  max_psl  = self->max_psl;
    if (!IsPlausibleUserPtr(buckets) || (reinterpret_cast<uintptr_t>(buckets) & 7ULL) != 0) return nullptr;
    if (raw_mask < 0) return nullptr;
    const uint32_t umask = static_cast<uint32_t>(raw_mask);
    if (umask > kVarMapMaxMask || (umask & (umask + 1u)) != 0u) return nullptr;
    if (max_psl > kVarMapMaxSafePsl) return nullptr;

    uint32_t h = 0x811C9DC5u;
    for (uint64_t i = 0; i < key_len; ++i) {
        h ^= static_cast<uint8_t>(key_ptr[i]);
        h *= 0x01000193u;
    }
    const uint64_t idx = static_cast<uint64_t>(h) & static_cast<uint64_t>(umask);
    uint8_t* bucket = buckets + idx * 0x30ULL;
    if (max_psl == 0) {
        if (bucket[4] != 0) return nullptr;
        status = VarMapLookupStatus::NotFound;
        return buckets + (1ULL + static_cast<uint64_t>(umask)) * 0x30ULL;
    }
    for (unsigned psl = 1; psl <= max_psl; ++psl) {
        const uint8_t bpsl = bucket[4];
        if (bpsl < psl) break;
        const auto eq = StrEqChecked(bucket, key_ptr, key_len);
        if (eq == StrEqStatus::Suspicious) {
            status = VarMapLookupStatus::SuspiciousBypass;
            return nullptr;
        }
        if (eq == StrEqStatus::Match) {
            status = VarMapLookupStatus::Found;
            return bucket;
        }
        bucket += 0x30;
    }
    const uint64_t end_idx = static_cast<uint64_t>(max_psl) + 1ULL + static_cast<uint64_t>(umask);
    status = VarMapLookupStatus::NotFound;
    return buckets + end_idx * 0x30ULL;
}

uint8_t* FastVarMapLookupImpl(const RobinHoodVarMap* self, const char* key_ptr, uint64_t key_len, bool& found) noexcept {
    VarMapLookupStatus st = VarMapLookupStatus::SuspiciousBypass;
    uint8_t* p = FastVarMapLookupChecked(self, key_ptr, key_len, st);
    found = (st == VarMapLookupStatus::Found);
    return p;
}

#if !TURBO_PURE_UNIT_TESTS
// Verified MSVC x64 sret ABI from hoi4.exe 0x005A68B0 (crash_20261223_232852.dmp):
//   RCX = const CModifierCollection* { data @ +0x00, cap @ +0x08, count @ +0x0C }
//   RDX = int64_t* out_val (hidden sret CFixedPoint* return buffer)
//   R8D = uint32_t mod_id
//   RAX = out_val
using FnModifierGetValue = int64_t*(__fastcall*)(const void* self, int64_t* out_val, uint32_t mod_id);
using FnDlcMask          = uint32_t(__fastcall*)();
using FnLocFindByHash    = void*(__fastcall*)(void* db, uint64_t hash);
using FnVarMapFind       = void**(__fastcall*)(const RobinHoodVarMap* self, void** out_iter, const StringViewArg* key);

FnLocFindByHash    g_orig_loc_find = nullptr;
FnVarMapFind       g_orig_vm_find  = nullptr;

// Runtime-resolved modifier definition table & DLC mask function pointers (0 hardcoded RVAs)
uintptr_t          g_mod_def_db_ptr_addr  = 0;
uintptr_t          g_dlc_mask_fn_ptr_addr = 0;
std::atomic<uint32_t> g_cached_dlc_mask{0};
std::atomic<bool>     g_dlc_mask_cached{false};
std::atomic<bool>     g_mod_using_aesni{false};

std::atomic<uint32_t> g_subhook_mask{0};        // bit0=modifier, bit1=lochash, bit2=varmap
std::atomic<uint32_t> g_hooked_subhooks{0};     // installed subhooks mask
std::atomic<bool>     g_verify_parity{false};
std::atomic<bool>     g_mod_tripped{false};
std::atomic<bool>     g_varmap_tripped{false};
std::atomic<uint32_t> g_mod_canary_ok{0};
std::atomic<uint32_t> g_varmap_canary_ok{0};
std::atomic<uint32_t> g_mod_dynamic_limit{kInitialModIdCap};
constexpr uint32_t    kCanaryThreshold = 64u;

struct alignas(64) ScriptWorkerSlot {
    std::atomic<uint32_t> tid{0};
    uint64_t loc_hits{0}, loc_misses{0}, loc_bypasses{0};
    uint64_t vm_hits{0},  vm_misses{0},  vm_bypasses{0};
    WorkerLocHashCache loc_cache{};
};
constexpr size_t kScriptWorkers = 64;
ScriptWorkerSlot g_script_workers[kScriptWorkers]{};

ScriptWorkerSlot* ClaimScriptWorker() noexcept {
    const uint32_t tid = FastScriptTid();
    if (!tid) return nullptr;
    size_t i = (tid >> 2u) & (kScriptWorkers - 1u);
    if (g_script_workers[i].tid.load(std::memory_order_relaxed) == tid) [[likely]]
        return &g_script_workers[i];
    for (size_t n = 0; n < kScriptWorkers; ++n, i = (i + 1u) & (kScriptWorkers - 1u)) {
        uint32_t cur = g_script_workers[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_script_workers[i];
        if (cur == 0 && g_script_workers[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed))
            return &g_script_workers[i];
    }
    return nullptr;
}

inline void RecordModCanaryOk() noexcept {
    const uint32_t done = g_mod_canary_ok.fetch_add(1u, std::memory_order_relaxed) + 1u;
    if (done >= kCanaryThreshold &&
        !g_verify_parity.load(std::memory_order_relaxed) &&
        !g_mod_tripped.load(std::memory_order_relaxed)) {
        uint32_t expected = 1u;
        g_mod_fast_state.compare_exchange_strong(expected, 2u, std::memory_order_release);
    }
}

inline void TripModCanary(const char* msg) noexcept {
    g_mod_tripped.store(true, std::memory_order_release);
    g_mod_fast_state.store(0u, std::memory_order_release);
    log::Warn(msg);
}

inline void ExpandGlobalModCapIfNeeded(uint32_t mod_id) noexcept {
    uint32_t cur = g_mod_dynamic_limit.load(std::memory_order_relaxed);
    if (mod_id < cur || mod_id >= kHardModIdCap) return;
    const uint32_t target = ExpandDynamicModIdLimit(cur, mod_id);
    while (cur < target && !g_mod_dynamic_limit.compare_exchange_weak(cur, target, std::memory_order_relaxed)) {
        if (cur >= target) break;
    }
}

// Decode exact modifier evaluation rule directly from hoi4.exe's g_modifier_defs[mod_id] (stride 0x78):
//   +0x60: uint32_t flags (bit 0x10 => clamp [0, 0x186A0])
//   +0x68: uint32_t dlc_req_mask (checked once against cached dlc_mask_fn())
bool DecodeModRuleFromDefs(uint32_t mod_id, uint8_t& out_rule) noexcept {
    if (!g_mod_def_db_ptr_addr) return false;
    const auto* defs = *reinterpret_cast<const uint8_t* const*>(g_mod_def_db_ptr_addr);
    if (!IsPlausibleUserPtr(defs)) return false;
    const uint8_t* entry = defs + static_cast<int64_t>(mod_id) * 0x78LL;
    uint32_t dlc_req = 0;
    std::memcpy(&dlc_req, entry + 0x68, sizeof(dlc_req));
    if (dlc_req != 0u) {
        uint32_t dlc_mask = 0;
        if (g_dlc_mask_cached.load(std::memory_order_acquire)) {
            dlc_mask = g_cached_dlc_mask.load(std::memory_order_relaxed);
        } else {
            if (!g_dlc_mask_fn_ptr_addr) return false;
            FnDlcMask fn = *reinterpret_cast<FnDlcMask const*>(g_dlc_mask_fn_ptr_addr);
            if (!fn) {
                out_rule = static_cast<uint8_t>(ModO1Rule::DlcDisabled);
                return true;
            }
            dlc_mask = fn();
            g_cached_dlc_mask.store(dlc_mask, std::memory_order_relaxed);
            g_dlc_mask_cached.store(true, std::memory_order_release);
        }
        if ((dlc_req & dlc_mask) == 0u) {
            out_rule = static_cast<uint8_t>(ModO1Rule::DlcDisabled);
            return true;
        }
    }
    uint32_t flags = 0;
    std::memcpy(&flags, entry + 0x60, sizeof(flags));
    out_rule = ((flags & 0x10u) != 0u)
        ? static_cast<uint8_t>(ModO1Rule::Clamped0_100k)
        : static_cast<uint8_t>(ModO1Rule::Unclamped);
    return true;
}

struct Sse2Hasher {
    static uint64_t Hash(uint64_t a, uint64_t b) noexcept {
        return crypto::HashKey64_Sse2(a, b);
    }
};

int64_t* __fastcall DetourModifierGetValue_Sse2(const void* self, int64_t* out_val, uint32_t mod_id) {
    return EvalModifierO1Detour<Sse2Hasher>(self, out_val, mod_id);
}

void* __fastcall DetourLocFindByHash(void* db, uint64_t hash) {
    const uint32_t mask = g_subhook_mask.load(std::memory_order_relaxed);
    if (!(mask & 2u)) return g_orig_loc_find(db, hash);
    auto* w = ClaimScriptWorker();
    if (!w || !IsPlausibleUserPtr(db) || w->loc_cache.in_call) {
        if (w) ++w->loc_bypasses;
        return g_orig_loc_find(db, hash);
    }
    // Verified layout from ResolveLocFindByHashLocal pattern bytes:
    //   [rcx+0x20] = table_base (ptr), [rcx+0x2C] = entry_count (int32_t).
    uintptr_t table_base = 0;
    int32_t table_count = 0;
    const uintptr_t db_addr = reinterpret_cast<uintptr_t>(db);
    std::memcpy(&table_base, reinterpret_cast<const void*>(db_addr + 0x20), sizeof(table_base));
    std::memcpy(&table_count, reinterpret_cast<const void*>(db_addr + 0x2C), sizeof(table_count));
    if (!table_base || table_count < 16) {
        ++w->loc_bypasses;
        return g_orig_loc_find(db, hash);
    }
    const uint64_t epoch = GetTriggerEpoch();
    void* cached = nullptr;
    if (w->loc_cache.Lookup(epoch, db_addr, table_base, table_count, hash, cached)) {
        ++w->loc_hits;
        return cached;
    }
    w->loc_cache.in_call = true;
    void* res = g_orig_loc_find(db, hash);
    w->loc_cache.in_call = false;
    if (res && GetTriggerEpoch() == epoch) {
        w->loc_cache.Store(epoch, db_addr, table_base, table_count, hash, res);
    }
    ++w->loc_misses;
    return res;
}

void** __fastcall DetourVarMapFind(const RobinHoodVarMap* self, void** out_iter, const StringViewArg* key) {
    const uint32_t mask = g_subhook_mask.load(std::memory_order_relaxed);
    if (!(mask & 4u)) return g_orig_vm_find(self, out_iter, key);
    auto* w = ClaimScriptWorker();
    if (g_varmap_tripped.load(std::memory_order_relaxed) || !self || !out_iter || !key) {
        if (w) ++w->vm_bypasses;
        return g_orig_vm_find(self, out_iter, key);
    }
    // Self-proving live ABI parity canary: first 64 calls verify exact iterator
    // pointer equality against original before unlocking the direct fast path.
    const bool canary_check = g_verify_parity.load(std::memory_order_relaxed) ||
                              g_varmap_canary_ok.load(std::memory_order_relaxed) < kCanaryThreshold;
    if (canary_check) {
        void** ret = g_orig_vm_find(self, out_iter, key);
        void* orig_ptr = *out_iter;
        VarMapLookupStatus st = VarMapLookupStatus::SuspiciousBypass;
        uint8_t* fast_ptr = FastVarMapLookupChecked(self, key->ptr, key->len, st);
        if (st == VarMapLookupStatus::SuspiciousBypass) {
            if (w) ++w->vm_bypasses;
            return ret;
        }
        if (static_cast<void*>(fast_ptr) != orig_ptr) {
            g_varmap_tripped.store(true, std::memory_order_release);
            if (w) ++w->vm_bypasses;
            log::Warn("[SCRIPTS] VarMap ABI parity canary mismatch -> fail-closed bypass");
            return ret;
        }
        if (g_varmap_canary_ok.load(std::memory_order_relaxed) < kCanaryThreshold)
            g_varmap_canary_ok.fetch_add(1u, std::memory_order_relaxed);
        if (w) { if (st == VarMapLookupStatus::Found) ++w->vm_hits; else ++w->vm_misses; }
        return ret;
    }

    VarMapLookupStatus st = VarMapLookupStatus::SuspiciousBypass;
    uint8_t* res = FastVarMapLookupChecked(self, key->ptr, key->len, st);
    if (st == VarMapLookupStatus::SuspiciousBypass) {
        if (w) ++w->vm_bypasses;
        return g_orig_vm_find(self, out_iter, key);
    }
    *out_iter = res;
    if (w) { if (st == VarMapLookupStatus::Found) ++w->vm_hits; else ++w->vm_misses; }
    return out_iter;
}

class ScriptsModModule final : public ModuleBase {
public:
    ScriptsModModule() : ModuleBase({
        "safe_script_modifier_accel",
        ModuleCategory::Scripts,
        PresetMask::None, // Experimental opt-in ONLY: custom + allow_experimental + override
        true,
        true,
        false,
        i18n::TextKey::ModScriptsName,
        i18n::TextKey::ModScriptsDesc,
        i18n::TextKey::ModScriptsGain,
        i18n::TextKey::ModScriptsTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.rva_modifier_get_value != 0 || sigs.rva_loc_find_by_hash != 0 || sigs.rva_varmap_find != 0;
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || !probe_signatures(*ctx.sigs) || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "Modifier/LocHash/VarMap signatures missing");
            return false;
        }
        uint32_t hooked = 0;
        if (ctx.sigs->rva_modifier_get_value) {
            if (ctx.sigs->rva_mod_def_db_ptr)
                g_mod_def_db_ptr_addr = ctx.hoi4_base + ctx.sigs->rva_mod_def_db_ptr;
            if (ctx.sigs->rva_dlc_mask_fn_ptr)
                g_dlc_mask_fn_ptr_addr = ctx.hoi4_base + ctx.sigs->rva_dlc_mask_fn_ptr;
            const bool use_aes = crypto::HasAesNiCpu();
            g_mod_using_aesni.store(use_aes, std::memory_order_relaxed);
            void* detour = use_aes
                ? reinterpret_cast<void*>(&crypto::DetourModifierGetValue_AesNi)
                : reinterpret_cast<void*>(&DetourModifierGetValue_Sse2);
            if (hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_modifier_get_value),
                    detour,
                    reinterpret_cast<void**>(&g_orig_mod_get_raw))) {
                hooked |= 1u;
            }
        }
        if (ctx.sigs->rva_loc_find_by_hash) {
            if (hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_loc_find_by_hash),
                    reinterpret_cast<void*>(&DetourLocFindByHash),
                    reinterpret_cast<void**>(&g_orig_loc_find))) {
                hooked |= 2u;
            }
        }
        if (ctx.sigs->rva_varmap_find) {
            if (hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_varmap_find),
                    reinterpret_cast<void*>(&DetourVarMapFind),
                    reinterpret_cast<void**>(&g_orig_vm_find))) {
                hooked |= 4u;
            }
        }
        if (!hooked) {
            set_status(ModuleStatus::InitFailed, "No script subhooks could be queued");
            return false;
        }
        if (!hooks::ApplyQueuedHooks()) {
            set_status(ModuleStatus::InitFailed, "Script subhook activation failed");
            return false;
        }
        g_hooked_subhooks.store(hooked, std::memory_order_release);
        if (ctx.cfg) apply_runtime_config(*ctx.cfg, ctx.hw);
        set_status(ModuleStatus::Active, "Opt-in Modifier(dyn<=65536)/LocHash/VarMap subhooks with parity canary");
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        const uint32_t hooked = g_hooked_subhooks.load(std::memory_order_acquire);
        const uint32_t wanted = cfg.ScriptsSubhookMask(desc_) & hooked;
        const bool verify = cfg.ExperimentalSubhookEnabled(desc_, "sub_scripts_verify_parity", false);
        g_verify_parity.store(verify, std::memory_order_relaxed);
        g_mod_record_stats.store(cfg.bench_recording, std::memory_order_relaxed);
        g_mod_subhook_mask.store(wanted, std::memory_order_release);
        g_subhook_mask.store(wanted, std::memory_order_release);
        if ((wanted & 1u) && !g_mod_tripped.load(std::memory_order_relaxed)) {
            const uint32_t next_state = (verify || g_mod_canary_ok.load(std::memory_order_relaxed) < kCanaryThreshold) ? 1u : 2u;
            g_mod_fast_state.store(next_state, std::memory_order_release);
        } else {
            g_mod_fast_state.store(0u, std::memory_order_release);
        }
    }

    uint64_t get_hit_count() const noexcept override {
        LiveScriptHookStats st{};
        ReadLiveScriptHookStats(st);
        uint64_t total = 0;
        for (size_t i = 0; i < 3; ++i) total += st.hits[i] + st.misses[i] + st.bypasses[i];
        return total;
    }

    ModuleRates get_rate_counts() const noexcept override {
        LiveScriptHookStats st{};
        ReadLiveScriptHookStats(st);
        const uint64_t hits   = st.hits[0] + st.hits[1] + st.hits[2];
        const uint64_t misses = st.misses[0] + st.misses[1] + st.misses[2];
        return {hits, hits + misses, 0, 0};
    }

    std::vector<HookSample> get_hook_samples() const override {
        LiveScriptHookStats st{};
        ReadLiveScriptHookStats(st);
        auto mk = [](const char* name, bool obs, uint64_t hv, uint64_t mv, uint64_t bv) -> HookSample {
            return {name, hv + mv + bv, {hv, hv + mv, 0, 0}, obs};
        };
        return {
            mk("modifier_get_value", (st.hooked_mask & 1u) != 0, st.hits[0], st.misses[0], st.bypasses[0]),
            mk("loc_find_by_hash",   (st.hooked_mask & 2u) != 0, st.hits[1], st.misses[1], st.bypasses[1]),
            mk("varmap_find",        (st.hooked_mask & 4u) != 0, st.hits[2], st.misses[2], st.bypasses[2]),
        };
    }

    std::string get_hit_summary() const override {
        LiveScriptHookStats st{};
        ReadLiveScriptHookStats(st);
        char buf[320]{};
        std::snprintf(buf, sizeof(buf),
                      "mask=0x%X aesni=%u mod(o1_h=%llu m=%llu inv=%llu b=%llu%s) loc(h=%llu m=%llu b=%llu) vm(h=%llu m=%llu b=%llu%s)",
                      g_subhook_mask.load(std::memory_order_relaxed),
                      static_cast<unsigned>(st.using_aesni),
                      static_cast<unsigned long long>(st.hits[0]),
                      static_cast<unsigned long long>(st.misses[0]),
                      static_cast<unsigned long long>(st.mod_invalidations),
                      static_cast<unsigned long long>(st.bypasses[0]),
                      (st.canary_tripped_mask & 1u) ? " TRIPPED" : "",
                      static_cast<unsigned long long>(st.hits[1]),
                      static_cast<unsigned long long>(st.misses[1]),
                      static_cast<unsigned long long>(st.bypasses[1]),
                      static_cast<unsigned long long>(st.hits[2]),
                      static_cast<unsigned long long>(st.misses[2]),
                      static_cast<unsigned long long>(st.bypasses[2]),
                      (st.canary_tripped_mask & 4u) ? " TRIPPED" : "");
        return buf;
    }

    void shutdown() override {
        g_mod_fast_state.store(0u, std::memory_order_release);
        g_mod_subhook_mask.store(0, std::memory_order_release);
        g_subhook_mask.store(0, std::memory_order_release);
    }
};

#endif
} // namespace

#if !TURBO_PURE_UNIT_TESTS
std::atomic<uint32_t> g_mod_fast_state{0};
std::atomic<uint32_t> g_mod_subhook_mask{0};
std::atomic<bool>     g_mod_record_stats{false};
std::atomic<uint8_t>  g_mod_rule_lut[kModRuleLutCap]{};
FnModifierGetValueRaw g_orig_mod_get_raw = nullptr;
ModO1WorkerState      g_mod_o1_workers[kModO1Workers]{};

ModO1WorkerState* ClaimModO1WorkerSlow(uint32_t tid) noexcept {
    if (!tid) return nullptr;
    size_t i = (tid >> 2u) & (kModO1Workers - 1u);
    for (size_t n = 0; n < kModO1Workers; ++n, i = (i + 1u) & (kModO1Workers - 1u)) {
        uint32_t cur = g_mod_o1_workers[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_mod_o1_workers[i];
        if (cur == 0u && g_mod_o1_workers[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed))
            return &g_mod_o1_workers[i];
    }
    return nullptr;
}

int64_t* ModifierO1FallbackSlow(ModO1WorkerState* w, const void* self,
                                int64_t* out_val, uint32_t mod_id) noexcept {
    if (w) {
        if (g_mod_record_stats.load(std::memory_order_relaxed)) ++w->mod_bypasses;
        w->in_call = true;
        int64_t* ret = g_orig_mod_get_raw(self, out_val, mod_id);
        w->in_call = false;
        return ret;
    }
    return g_orig_mod_get_raw(self, out_val, mod_id);
}

int64_t* ModifierO1CanaryZero(ModO1WorkerState* w, const void* self,
                              int64_t* out_val, uint32_t mod_id) noexcept {
    if (!w) return g_orig_mod_get_raw(self, out_val, mod_id);
    w->in_call = true;
    int64_t* ret = g_orig_mod_get_raw(self, out_val, mod_id);
    w->in_call = false;
    if (*out_val != 0) {
        ++w->mod_bypasses;
        TripModCanary("[SCRIPTS] Modifier O(1) zero-reject canary mismatch -> fail-closed bypass");
        return ret;
    }
    RecordModCanaryOk();
    ++w->o1_hits;
    return ret;
}

int64_t* ModifierO1CanaryHit(ModO1WorkerState* w, const void* self,
                             int64_t* out_val, uint32_t mod_id, int64_t expected) noexcept {
    w->in_call = true;
    int64_t* ret = g_orig_mod_get_raw(self, out_val, mod_id);
    w->in_call = false;
    if (*out_val != expected) {
        ++w->mod_bypasses;
        TripModCanary("[SCRIPTS] Modifier O(1) value canary mismatch -> fail-closed bypass");
        return ret;
    }
    RecordModCanaryOk();
    ++w->o1_hits;
    return ret;
}

int64_t* ModifierO1MissSlow(ModO1WorkerState* w, size_t set_idx, int stale_way,
                            const void* self, int64_t* out_val,
                            const ModifierEntry* data, int32_t count,
                            uint32_t mod_id, uint32_t state) noexcept {
    const uint32_t ucount = static_cast<uint32_t>(count);
    const uint32_t pos = BranchlessModifierLowerBound(data, ucount, mod_id);
    const uintptr_t self_addr = reinterpret_cast<uintptr_t>(self);
    const uintptr_t data_addr = reinterpret_cast<uintptr_t>(data);
    const bool rec = g_mod_record_stats.load(std::memory_order_relaxed);
    ModO1Set& set = w->sets[set_idx];
    if (stale_way >= 0 && rec) ++w->mod_invalidations;
    const int victim = SelectModO1Victim(set, stale_way);

    auto store_slot = [&](uint8_t found, uint8_t rule) noexcept {
        const uint8_t prev_lru = set.way[0].lru;
        set.way[victim] = {self_addr, data_addr, mod_id, count, pos, found, rule, 1u, prev_lru};
        set.way[0].lru = static_cast<uint8_t>(victim);
    };

    if (pos == ucount || data[pos].id != mod_id) {
        if (pos < ucount) {
            store_slot(0u, 0u);
        }
        if (state == 1u) [[unlikely]] {
            w->in_call = true;
            int64_t* ret = g_orig_mod_get_raw(self, out_val, mod_id);
            w->in_call = false;
            if (*out_val != 0) {
                ++w->mod_bypasses;
                TripModCanary("[SCRIPTS] Modifier O(1) absence canary mismatch -> fail-closed bypass");
                return ret;
            }
            RecordModCanaryOk();
            if (rec) ++w->mod_misses;
            return ret;
        }
        *out_val = 0;
        if (rec) ++w->mod_misses;
        return out_val;
    }

    if (mod_id >= g_mod_dynamic_limit.load(std::memory_order_relaxed)) [[unlikely]] {
        ExpandGlobalModCapIfNeeded(mod_id);
    }

    uint8_t rule = 0u;
    if (DecodeModRuleFromDefs(mod_id, rule)) [[likely]] {
        if (mod_id < kModRuleLutCap) {
            g_mod_rule_lut[mod_id].store(static_cast<uint8_t>(rule + 1u), std::memory_order_relaxed);
        }
        const int64_t res = ApplyModO1Rule(rule, data[pos].value);
        if (state == 1u) [[unlikely]] {
            w->in_call = true;
            int64_t* ret = g_orig_mod_get_raw(self, out_val, mod_id);
            w->in_call = false;
            if (*out_val != res) {
                ++w->mod_bypasses;
                TripModCanary("[SCRIPTS] Modifier O(1) decoded-rule canary mismatch -> fail-closed bypass");
                return ret;
            }
            RecordModCanaryOk();
            store_slot(1u, rule);
            if (rec) ++w->mod_misses;
            return ret;
        }
        store_slot(1u, rule);
        *out_val = res;
        if (rec) ++w->mod_misses;
        return out_val;
    }

    // Fallback when g_modifier_defs is not yet ready
    w->in_call = true;
    int64_t* ret = g_orig_mod_get_raw(self, out_val, mod_id);
    w->in_call = false;
    if (rec) ++w->mod_bypasses;
    return ret;
}
#endif

void ReadLiveScriptHookStats(LiveScriptHookStats& out) noexcept {
#if !TURBO_PURE_UNIT_TESTS
    out = {};
    out.hooked_mask = g_hooked_subhooks.load(std::memory_order_acquire);
    out.canary_tripped_mask = (g_mod_tripped.load(std::memory_order_relaxed) ? 1u : 0u) |
                              (g_varmap_tripped.load(std::memory_order_relaxed) ? 4u : 0u);
    out.dynamic_mod_cap = g_mod_dynamic_limit.load(std::memory_order_relaxed);
    out.using_aesni = g_mod_using_aesni.load(std::memory_order_relaxed) ? 1u : 0u;
    for (const auto& w : g_mod_o1_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0) continue;
        out.hits[0] += w.o1_hits;
        out.misses[0] += w.mod_misses;
        out.bypasses[0] += w.mod_bypasses;
        out.mod_invalidations += w.mod_invalidations;
    }
    for (const auto& w : g_script_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0) continue;
        out.hits[1] += w.loc_hits; out.misses[1] += w.loc_misses; out.bypasses[1] += w.loc_bypasses;
        out.hits[2] += w.vm_hits;  out.misses[2] += w.vm_misses;  out.bypasses[2] += w.vm_bypasses;
    }
#else
    out = {};
#endif
}

bool RunModifierO1SelfTest() {
    // 1. Exhaustive BranchlessModifierLowerBound vs std::lower_bound for count = 0..65
    std::vector<ModifierEntry> arr;
    std::vector<uint32_t> ids;
    for (uint32_t n = 0; n <= 65u; ++n) {
        arr.resize(n);
        ids.resize(n);
        for (uint32_t i = 0; i < n; ++i) {
            arr[i] = {i * 3u + 5u, 0u, static_cast<int64_t>(i * 1000) - 5000};
            ids[i] = arr[i].id;
        }
        const uint32_t max_q = n ? (ids.back() + 4u) : 6u;
        for (uint32_t q = 0; q <= max_q; ++q) {
            const uint32_t got = BranchlessModifierLowerBound(arr.data(), n, q);
            const uint32_t exp = static_cast<uint32_t>(std::lower_bound(ids.begin(), ids.end(), q) - ids.begin());
            if (got != exp) return false;
        }
    }

    // 2. 2-way set-associative O(1) cache (64 sets * 2 ways * 32B == 4 KiB exact):
    //    conflicting pair survival, LRU victim selection, baked clamp/DLC rules, live value read,
    //    resize invalidation, and absence bracket.
    static_assert(sizeof(ModO1Set) == 64 && sizeof(ModO1Set) * kModO1Sets == 4096);
    std::array<ModifierEntry, 4> d1{{
        {10u, 0u, 1500}, {20u, 0u, 250000}, {30u, 0u, -500}, {40u, 0u, 900}
    }};
    std::array<ModO1Set, kModO1Sets> sets{};
    constexpr uintptr_t kSelf = 0x55550000ULL;
    const size_t set20 = static_cast<size_t>(crypto::HashKey64_Dispatch(kSelf, 20u)) & (kModO1Sets - 1u);
    auto& set = sets[set20];
    int stale = -1;
    // Insert two conflicting keys into the SAME set -> both MUST coexist without eviction!
    set.way[0] = {kSelf, reinterpret_cast<uintptr_t>(d1.data()), 20u, 4, 1u, 1u, static_cast<uint8_t>(ModO1Rule::Clamped0_100k), 1u, 0u};
    set.way[1] = {kSelf + 0x100, reinterpret_cast<uintptr_t>(d1.data()), 25u, 4, 2u, 0u, 0u, 1u, 0u};
    set.way[0].lru = 1u; // way 1 MRU, way 0 LRU

    if (FindModO1Way(set, kSelf, reinterpret_cast<uintptr_t>(d1.data()), 4, 20u, stale) != 0 || stale != -1) return false;
    if (FindModO1Way(set, kSelf + 0x100, reinterpret_cast<uintptr_t>(d1.data()), 4, 25u, stale) != 1 || stale != -1) return false;
    // Victim for a 3rd distinct key MUST be way 0 (LRU)!
    if (SelectModO1Victim(set, -1) != 0) return false;
    // Touch way 0 -> way 0 becomes MRU -> victim MUST flip to way 1!
    set.way[0].lru = 0u;
    if (SelectModO1Victim(set, -1) != 1) return false;
    // Resize invalidates matching (self, mod_id) and returns it as stale_way for direct overwrite!
    if (FindModO1Way(set, kSelf, reinterpret_cast<uintptr_t>(d1.data()), 5, 20u, stale) != -1 || stale != 0) return false;
    if (SelectModO1Victim(set, stale) != 0) return false;

    // Hit applies baked rule directly (0 DB reads) while reading live value!
    const auto& s20 = set.way[0];
    if (ApplyModO1Rule(s20.rule, d1[s20.pos].value) != 100000) return false;
    d1[1].value = 4200;
    if (ApplyModO1Rule(s20.rule, d1[s20.pos].value) != 4200) return false;
    d1[1].value = -999;
    if (ApplyModO1Rule(s20.rule, d1[s20.pos].value) != 0) return false;

    // Absence proof valid until entry inserted/changed inside bracket (pos-1, pos)
    const auto& s25 = set.way[1];
    if (!(s25.valid && !s25.found && d1[s25.pos].id > 25u && d1[s25.pos - 1u].id < 25u)) return false;
    d1[2].id = 25u;
    if (d1[s25.pos].id > 25u && d1[s25.pos - 1u].id < 25u) return false; // invalidated!

    // DLC-disabled & unclamped baked rules
    if (ApplyModO1Rule(static_cast<uint8_t>(ModO1Rule::DlcDisabled), 123456) != 0) return false;
    if (ApplyModO1Rule(static_cast<uint8_t>(ModO1Rule::Unclamped), -123456) != -123456) return false;
    return true;
}

void ReadLiveScriptHookCounters(uint64_t (&out)[3][3], uint32_t& hooked_mask) noexcept {
    LiveScriptHookStats st{};
    ReadLiveScriptHookStats(st);
    hooked_mask = st.hooked_mask;
    for (size_t i = 0; i < 3; ++i) {
        out[i][0] = st.hits[i];
        out[i][1] = st.misses[i];
        out[i][2] = st.bypasses[i];
    }
}

bool RunScriptsSubhooksSelfTest() {
    // 1. Modifier cache: dynamic cap expansion (8192 -> 16384 -> 32768 -> 65536),
    //    exact lower_bound, range-reject, and self-validating in-place mutation invalidation.
    if (ExpandDynamicModIdLimit(kInitialModIdCap, 8191) != 8192u) return false;
    if (ExpandDynamicModIdLimit(kInitialModIdCap, 8192) != 16384u) return false;
    if (ExpandDynamicModIdLimit(kInitialModIdCap, 32768) != 65536u) return false;
    if (ExpandDynamicModIdLimit(kInitialModIdCap, 70000) != kInitialModIdCap) return false;

    const ModifierEntry entries[4]{
        {10u, 0u, 1000},
        {50u, 0u, 5000},
        {32768u, 0u, 42000},
        {65535u, 0u, 99000},
    };
    if (FastModifierLowerBound(entries, 4, 5u) != 0u) return false;
    if (FastModifierLowerBound(entries, 4, 10u) != 0u) return false;
    if (FastModifierLowerBound(entries, 4, 25u) != 1u) return false;
    if (FastModifierLowerBound(entries, 4, 32768u) != 2u) return false;
    if (FastModifierLowerBound(entries, 4, 65535u) != 3u) return false;
    if (FastModifierLowerBound(entries, 4, 70000u) != 4u) return false;

    ModifierEntry mut_entries[4]{ entries[0], entries[1], entries[2], entries[3] };
    WorkerModCache mc{};
    int64_t v = 0;
    mc.StoreFound(1, 0x100000, mut_entries, 4, 32768u, 2u, 42000, 42000);
    mc.StoreNotFound(1, 0x100000, mut_entries, 4, 25u, 1u);
    if (!mc.Lookup(1, 0x100000, mut_entries, 4, 32768u, v) || v != 42000) return false;
    if (!mc.Lookup(1, 0x100000, mut_entries, 4, 25u, v) || v != 0) return false;
    if (mc.Lookup(2, 0x100000, mut_entries, 4, 32768u, v)) return false; // epoch invalidated
    if (mc.Lookup(0, 0x100000, mut_entries, 4, 32768u, v)) return false; // zero epoch rejected
    // In-place raw value mutation within the same epoch MUST auto-invalidate!
    mut_entries[2].value = 43000;
    if (mc.Lookup(1, 0x100000, mut_entries, 4, 32768u, v)) return false;
    // In-place ID insertion breaking NotFound bracket MUST auto-invalidate!
    mut_entries[1].id = 20u;
    if (mc.Lookup(1, 0x100000, mut_entries, 4, 25u, v)) return false;

    // 1b. Learned 1-byte modifier rule table: all 6 transitions & exact application!
    int64_t r_out = 0;
    uint8_t r = static_cast<uint8_t>(ModRule::Unknown);
    if (TryApplyModRule(r, 500, r_out)) return false;
    r = LearnModRule(r, 500, 0); // positive raw -> 0 => DlcDisabled
    if (r != static_cast<uint8_t>(ModRule::DlcDisabled) || !TryApplyModRule(r, 99999, r_out) || r_out != 0) return false;
    r = LearnModRule(static_cast<uint8_t>(ModRule::Unknown), 0, 0); // ambiguous
    if (r != static_cast<uint8_t>(ModRule::Unknown)) return false;
    r = LearnModRule(static_cast<uint8_t>(ModRule::Unknown), -2500, -2500); // Unclamped
    if (r != static_cast<uint8_t>(ModRule::Unclamped) || !TryApplyModRule(r, 250000, r_out) || r_out != 250000) return false;
    r = LearnModRule(static_cast<uint8_t>(ModRule::Unknown), 250000, 0x186A0); // Clamped0_100k
    if (r != static_cast<uint8_t>(ModRule::Clamped0_100k) ||
        !TryApplyModRule(r, -50, r_out) || r_out != 0 ||
        !TryApplyModRule(r, 5000, r_out) || r_out != 5000 ||
        !TryApplyModRule(r, 999999, r_out) || r_out != 0x186A0) return false;
    r = LearnModRule(static_cast<uint8_t>(ModRule::Unknown), 1500, 1500); // DlcEnabledInRange
    if (r != static_cast<uint8_t>(ModRule::DlcEnabledInRange) ||
        !TryApplyModRule(r, 5000, r_out) || r_out != 5000 ||
        TryApplyModRule(r, -10, r_out) || TryApplyModRule(r, 0x186A1, r_out)) return false;
    r = LearnModRule(r, -10, 0); // DlcEnabledInRange + neg->0 => Clamped0_100k
    if (r != static_cast<uint8_t>(ModRule::Clamped0_100k)) return false;
    r = LearnModRule(static_cast<uint8_t>(ModRule::Unknown), 1000, 777); // unexpected => AlwaysDelegate
    if (r != static_cast<uint8_t>(ModRule::AlwaysDelegate) || TryApplyModRule(r, 1000, r_out)) return false;
    if (LearnModRule(r, 500, 0) != static_cast<uint8_t>(ModRule::AlwaysDelegate)) return false;

    // 2. LocHash cache: epoch + table resize/realloc invalidates automatically; full 64-bit hash prevents collision; null never cached.
    WorkerLocHashCache lc{};
    int dummy1 = 1, dummy2 = 2;
    void* out_p = nullptr;
    lc.Store(1, 0x200000, 0x300000, 100, 0xABCDEF0123456789ULL, &dummy1);
    lc.Store(1, 0x200000, 0x300000, 100, 0x1111111111111111ULL, nullptr); // null never cached
    if (!lc.Lookup(1, 0x200000, 0x300000, 100, 0xABCDEF0123456789ULL, out_p) || out_p != &dummy1) return false;
    if (lc.Lookup(2, 0x200000, 0x300000, 100, 0xABCDEF0123456789ULL, out_p)) return false; // epoch changed
    if (lc.Lookup(1, 0x200000, 0x300000, 100, 0x1111111111111111ULL, out_p)) return false;
    // Same slot index but different hash -> miss (no collision!)
    if (lc.Lookup(1, 0x200000, 0x300000, 100, 0xABCDEF0123456789ULL ^ (1ULL << 40), out_p)) return false;
    // Table base or count changed -> automatic O(1) lifetime invalidation!
    if (lc.Lookup(1, 0x200000, 0x300010, 100, 0xABCDEF0123456789ULL, out_p)) return false;
    if (lc.Lookup(1, 0x200000, 0x300000, 101, 0xABCDEF0123456789ULL, out_p)) return false;
    // Small table (< 16) bypassed safely
    lc.Store(1, 0x200000, 0x300000, 8, 0x55ULL, &dummy2);
    if (lc.Lookup(1, 0x200000, 0x300000, 8, 0x55ULL, out_p)) return false;

    // 3. Hardened VarMap: non-power-of-2 mask, huge max_psl, overlong key, corrupt bcap/blen, null heap ptr -> SuspiciousBypass!
    //    Empty map with max_psl == 0 cleanly returns NotFound end iterator.
    constexpr size_t kCap = 8;
    constexpr uint8_t kMaxPsl = 2;
    std::vector<uint8_t> table((kCap + kMaxPsl + 1) * 0x30, 0);
    VarMapLookupStatus st = VarMapLookupStatus::Found;
    RobinHoodVarMap empty_psl{0, table.data(), 0, 7, 0};
    if (FastVarMapLookupChecked(&empty_psl, "abc", 3, st) != table.data() + kCap * 0x30 ||
        st != VarMapLookupStatus::NotFound) return false;
    RobinHoodVarMap bad_mask{0, table.data(), 1, 6 /* not pow2-1 */, kMaxPsl};
    if (FastVarMapLookupChecked(&bad_mask, "abc", 3, st) != nullptr || st != VarMapLookupStatus::SuspiciousBypass) return false;
    RobinHoodVarMap bad_psl{0, table.data(), 1, 7, 128 /* > 64 */};
    if (FastVarMapLookupChecked(&bad_psl, "abc", 3, st) != nullptr || st != VarMapLookupStatus::SuspiciousBypass) return false;
    RobinHoodVarMap good_hdr{0, table.data(), 1, 7, kMaxPsl};
    std::string huge_key(1025, 'k');
    if (FastVarMapLookupChecked(&good_hdr, huge_key.c_str(), huge_key.size(), st) != nullptr || st != VarMapLookupStatus::SuspiciousBypass) return false;
    // Corrupt bucket: blen > bcap triggers SuspiciousBypass instead of fake miss
    const char* kKey = "ger_var";
    uint32_t h = 0x811C9DC5u;
    for (size_t i = 0; i < 7; ++i) { h ^= static_cast<uint8_t>(kKey[i]); h *= 0x01000193u; }
    uint8_t* b = table.data() + (static_cast<size_t>(h) & (kCap - 1)) * 0x30;
    b[4] = 1;
    uint64_t bad_len = 50, bad_cap = 15;
    std::memcpy(b + 0x18, &bad_len, 8);
    std::memcpy(b + 0x20, &bad_cap, 8);
    if (FastVarMapLookupChecked(&good_hdr, kKey, 7, st) != nullptr || st != VarMapLookupStatus::SuspiciousBypass) return false;
    // Corrupt heap pointer (bcap=32, ptr=0x1234) -> SuspiciousBypass!
    uint64_t ok_len = 7, heap_cap = 32;
    uintptr_t bad_ptr = 0x1234;
    std::memcpy(b + 0x08, &bad_ptr, sizeof(bad_ptr));
    std::memcpy(b + 0x18, &ok_len, 8);
    std::memcpy(b + 0x20, &heap_cap, 8);
    if (FastVarMapLookupChecked(&good_hdr, kKey, 7, st) != nullptr || st != VarMapLookupStatus::SuspiciousBypass) return false;
    return true;
}

bool RunVarMapAndModFastPathSelfTest() {
    // Historical entry-point name is kept for compatibility. Modifier queries
    // have no replacement to test. This fixture exercises only a local VarMap.
    constexpr size_t kCap = 8;
    constexpr uint8_t kMaxPsl = 2;
    std::vector<uint8_t> table((kCap + kMaxPsl + 1) * 0x30, 0);
    const char* kKey = "ger_var";
    uint32_t h = 0x811C9DC5u;
    for (size_t i = 0; i < 7; ++i) { h ^= static_cast<uint8_t>(kKey[i]); h *= 0x01000193u; }
    const size_t slot = static_cast<size_t>(h) & (kCap - 1);
    uint8_t* b = table.data() + slot * 0x30;
    b[4] = 1; // psl = 1
    std::memcpy(b + 0x08, kKey, 7);
    uint64_t len = 7, cap = 15;
    std::memcpy(b + 0x18, &len, 8);
    std::memcpy(b + 0x20, &cap, 8);

    RobinHoodVarMap map{0, table.data(), 1, static_cast<int32_t>(kCap - 1), kMaxPsl};
    bool found = false;
    uint8_t* hit = FastVarMapLookupImpl(&map, kKey, 7, found);
    if (!found || hit != b) return false;

    uint8_t* miss = FastVarMapLookupImpl(&map, "sov_var", 7, found);
    const uint8_t* end_ptr = table.data() + (kCap + kMaxPsl) * 0x30;
    if(found || miss!=end_ptr || FastVarMapLookupImpl(nullptr,kKey,7,found))return false;
    // A falsely long probe chain must stop before even a matching sentinel.
    b[4]=255;b[0x08]='?';b[0x30+4]=255;
    std::memcpy(b+2*0x30,b,0x30);b[2*0x30+0x08]='g';
    if(FastVarMapLookupImpl(&map,kKey,7,found)!=end_ptr || found)return false;
    cap=16;std::memcpy(b+0x20,&cap,8);std::memset(b+8,0,8);
    return !StrEqInline(b,kKey,7) && !FastVarMapLookupImpl(&map,nullptr,7,found);
}



// Owned C++ inputs only. No host layouts, lookups or process-wide hot counters.
// Mutable keys are copied at insertion. A query borrows its inputs only for that call.
namespace {
enum class OwnedPath : unsigned { Modifier, LocHash, Variable };
enum class Outcome : unsigned { Hit, Miss, Bypass };
using Triple = std::array<std::uint64_t,3>;
using ScriptCounts = std::array<Triple,3>;

void AddCount(std::uint64_t& total,std::uint64_t n,bool& clipped) noexcept {
    const auto limit=(std::numeric_limits<std::uint64_t>::max)();
    if(n>limit-total){total=limit;clipped=true;}else total+=n;
}
struct alignas(64) OwnedWorkerCounts {
    ScriptCounts values{};
    bool clipped{};
    void note(OwnedPath path,Outcome what) noexcept {
        AddCount(values[static_cast<unsigned>(path)][static_cast<unsigned>(what)],1,clipped);
    }
};
static_assert(alignof(OwnedWorkerCounts)>=64);
void ExportCounts(const ScriptCounts& from,std::uint64_t (&to)[3][3]) noexcept {
    for(std::size_t p=0;p<from.size();++p)std::copy(from[p].begin(),from[p].end(),to[p]);
}
class CompletedScriptBatches {
    mutable std::mutex mutex_;
    ScriptCounts totals_{};
    std::uint64_t batches_{};
    bool clipped_{};
public:
    // Only the owner hands off a finished packet. No row is shared while a
    // worker is running; live host requests and uncompleted batches never enter.
    void publish(const OwnedWorkerCounts& batch) {
        std::lock_guard lock(mutex_);
        clipped_=clipped_||batch.clipped;
        for(std::size_t p=0;p<totals_.size();++p)
            for(std::size_t j=0;j<totals_[p].size();++j)
                AddCount(totals_[p][j],batch.values[p][j],clipped_);
        AddCount(batches_,1,clipped_);
    }
    bool read(std::uint64_t (&out)[3][3],std::uint64_t& batches) const noexcept {
        std::lock_guard lock(mutex_);
        ExportCounts(totals_,out);batches=batches_;return !clipped_;
    }
};
CompletedScriptBatches& PublishedScripts() {static CompletedScriptBatches s;return s;}
constexpr bool ModifierRangeMayContain(std::span<const uint32_t> sorted_ids,
                                       uint32_t id) noexcept {
    return !sorted_ids.empty() && id >= sorted_ids.front() && id <= sorted_ids.back();
}

constexpr uint32_t IndexHash(std::string_view key) noexcept {
    uint32_t h = 2166136261u;
    for (char c : key) h = (h ^ static_cast<uint8_t>(c)) * 16777619u;
    return h; // table index only, not a localization hash
}

inline bool SameKey(std::string_view a, std::string_view b) noexcept {
    return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
}

template<size_t N>
class NativeVariableIndex {
    static_assert(N>=2&&N<=4096&&(N&(N-1))==0);
    struct Slot {
        std::string key; // owns the character bytes; queries never allocate
        uint32_t hash{},value{};
        uint16_t distance{}; // distance + 1; zero means empty
    };
    static_assert(std::is_nothrow_move_assignable_v<Slot>&&std::is_nothrow_swappable_v<Slot>);
    struct Position {size_t at;uint16_t distance;bool found;};
    std::array<Slot,N> slots_{};
    // Bounds cover copied payload bytes, not string metadata or allocator overhead.
    static constexpr size_t kMaxKeyBytes=1024, kMaxStoredBytes=16*1024;
    size_t size_{},stored_bytes_{};

    Position seek(std::string_view key,uint32_t h) const noexcept {
        size_t at=h&(N-1);
        for(uint16_t d=1;d<=N;++d,at=(at+1)&(N-1)){
            const auto& item=slots_[at];
            if(item.distance<d)return {at,d,false};
            if(item.hash==h&&SameKey(item.key,key))return {at,d,true};
        }
        return {N,0,false};
    }
public:
    NativeVariableIndex()=default;
    NativeVariableIndex(const NativeVariableIndex&)=delete;
    NativeVariableIndex& operator=(const NativeVariableIndex&)=delete;
    bool put(std::string_view key,uint32_t value) noexcept {
        if(key.size()>kMaxKeyBytes)return false;
        const auto h=IndexHash(key);
        const auto pos=seek(key,h);
        if(pos.found){slots_[pos.at].value=value;return true;}
        if(size_==N||pos.at==N||key.size()>kMaxStoredBytes-stored_bytes_)return false;
        Slot incoming;
        // Get ownership before displacing anything, for a strong failure guarantee.
        try { if(!key.empty())incoming.key.assign(key.data(),key.size()); }
        catch(const std::bad_alloc&){return false;}
        catch(const std::length_error&){return false;}
        incoming.hash=h;incoming.value=value;incoming.distance=pos.distance;
        size_t at=pos.at;
        for(size_t n=0;n<N;++n,at=(at+1)&(N-1),++incoming.distance){
            auto& target=slots_[at];
            if(!target.distance){target=std::move(incoming);++size_;stored_bytes_+=key.size();return true;}
            if(target.distance<incoming.distance)std::swap(target,incoming);
        }
        return false; // unreachable for a non-full table with valid distances
    }
    bool find(std::string_view key,uint32_t& result) const noexcept {
        if(key.size()>kMaxKeyBytes)return false;
        const auto pos=seek(key,IndexHash(key));
        if(!pos.found)return false;
        result=slots_[pos.at].value;return true;
    }
};

// One instance per worker; no lock and no allocating thread_local. Cache only
// the supplied canonical hash result, never a guess at localization semantics.
// A different canonical function or meaning requires a fresh epoch or clear().
class alignas(64) NativeLocHashCache {
    static constexpr size_t kSlots = 256, kKeyBytes = 31;
    struct Slot {
        uint64_t epoch{};
        uint32_t value{};
        uint8_t length{};
        bool valid{},filling{},cancelled{}; // use existing padding; no growth per slot
        std::array<char, kKeyBytes> key{};
    };
    std::array<Slot, kSlots> slots_{};
    static size_t index(std::string_view k) noexcept {
        if (k.empty()) return 0;
        return (k.size() + 131u * static_cast<uint8_t>(k.front()) +
                17u * static_cast<uint8_t>(k[k.size()/2]) +
                5u * static_cast<uint8_t>(k.back())) & (kSlots - 1);
    }
public:
    template<class Canonical>
    uint32_t get(std::string_view key,uint64_t epoch,Canonical&& canonical,
                 OwnedWorkerCounts* stats=nullptr,bool enabled=true)
        noexcept(noexcept(static_cast<uint32_t>(canonical(key)))) {
        auto count=[&](Outcome what){if(stats)stats->note(OwnedPath::LocHash,what);};
        if(!enabled||key.size()>kKeyBytes){count(Outcome::Bypass);return static_cast<uint32_t>(canonical(key));}
        auto& slot=slots_[index(key)];
        if(slot.filling){count(Outcome::Bypass);return static_cast<uint32_t>(canonical(key));}
        if(slot.valid&&slot.epoch==epoch&&slot.length==key.size()&&
           (key.empty()||std::memcmp(slot.key.data(),key.data(),key.size())==0)){
            count(Outcome::Hit);return slot.value;
        }
        count(Outcome::Miss); // this cache lookup missed even if its canonical callback throws
        const auto len=key.size();
        std::array<char,kKeyBytes> owned;
        if(len)std::memcpy(owned.data(),key.data(),len);
        std::string_view stable(owned.data(),len);
        slot.filling=true;slot.cancelled=false;
        struct EndFill {
            Slot& slot;
            ~EndFill(){slot.filling=false;slot.cancelled=false;}
        } fill{slot};
        // The callback may invalidate the caller's original string, recursively
        // ask for a hash, clear this cache, or throw. Do not retain borrowed bytes
        // or publish a stale/partial result in any of those cases.
        const auto value=static_cast<uint32_t>(canonical(stable));
        if(!slot.cancelled){
            if(len)std::memcpy(slot.key.data(),owned.data(),len);
            slot.epoch=epoch;slot.length=static_cast<uint8_t>(len);slot.value=value;slot.valid=true;
        }
        return value;
    }
    void clear() noexcept {
        for(auto& slot:slots_){slot.valid=false;if(slot.filling)slot.cancelled=true;}
    }
};
static_assert(sizeof(NativeLocHashCache) == 12 * 1024);
static_assert(4 * sizeof(NativeLocHashCache) == 48 * 1024);
constexpr std::array<std::string_view, 8> kBenchNames{{
    "country", "faction", "supply", "economy", "army", "trade", "state", "railway"}};
using OwnedVariables=std::span<const std::pair<std::string_view,uint32_t>>;
using OwnedQueries=std::span<const std::pair<uint32_t,std::string_view>>;
// The direct rule is last entry wins, exactly like repeated successful put().
bool DirectVariable(OwnedVariables entries,std::string_view key,uint32_t& value) noexcept {
    for(auto i=entries.rbegin();i!=entries.rend();++i)
        if(SameKey(i->first,key)){value=i->second;return true;}
    return false;
}
uint64_t MixScriptQuery(uint64_t d,bool modifier,bool variable,uint32_t value,uint32_t hash) noexcept {
    // Diagnostic checksum, not a game localization or compatibility identifier.
    d=d*131u+static_cast<unsigned>(modifier);
    d=d*131u+static_cast<unsigned>(variable);
    d=d*131u+(variable?value:0u);
    return d*131u+hash;
}
// Separate instances prevent the all-direct baseline from constructing or clearing
// either accelerator. A disabled path should cost only its own reference work.
struct NoOwnedStorage {};
template<bool Loc,bool Var>
void OwnedQueriesRoute(bool sorted,std::span<const uint32_t> modifiers,OwnedVariables entries,
                       OwnedQueries queries,uint64_t epoch,uint64_t& digest,OwnedWorkerCounts& worker) {
    [[maybe_unused]] std::conditional_t<Var,NativeVariableIndex<64>,NoOwnedStorage> vars;
    [[maybe_unused]] std::conditional_t<Loc,NativeLocHashCache,NoOwnedStorage> cache{};
    bool indexed=Var;
    if constexpr(Var){
        for(const auto& [key,v]:entries)if(!vars.put(key,v)){indexed=false;break;}
    }
    for(const auto& [id,name]:queries){
        bool modifier;
        if(sorted){
            modifier=ModifierRangeMayContain(modifiers,id)&&std::binary_search(modifiers.begin(),modifiers.end(),id);
            worker.note(OwnedPath::Modifier,modifier?Outcome::Hit:Outcome::Miss); // a range hole is a miss
        }else{
            modifier=std::find(modifiers.begin(),modifiers.end(),id)!=modifiers.end();
            worker.note(OwnedPath::Modifier,Outcome::Bypass);
        }
        uint32_t value{};bool found;
        if constexpr(Var)found=indexed?vars.find(name,value):DirectVariable(entries,name,value);
        else found=DirectVariable(entries,name,value);
        worker.note(OwnedPath::Variable,indexed?(found?Outcome::Hit:Outcome::Miss):Outcome::Bypass);
        uint32_t hash;
        if constexpr(Loc)hash=cache.get(name,epoch,IndexHash,&worker);
        else {worker.note(OwnedPath::LocHash,Outcome::Bypass);hash=IndexHash(name);}
        digest=MixScriptQuery(digest,modifier,found,value,hash);
    }
}
bool RunOwnedBatch(unsigned mask,std::span<const uint32_t> modifiers,OwnedVariables entries,
                   OwnedQueries queries,uint64_t epoch,uint64_t& digest,uint64_t (&out)[3][3],
                   CompletedScriptBatches& completed) {
    OwnedWorkerCounts worker;
    digest=0;ExportCounts(worker.values,out);
    if(mask>7u)return false; // no implicit enable or silent acceptance of unknown switches
    digest=1;if(queries.empty())return true; // no observation, so do not mark a worker batch as completed
    const bool sorted=(mask&1u)!=0&&std::is_sorted(modifiers.begin(),modifiers.end());
    static constexpr decltype(&OwnedQueriesRoute<false,false>) routes[4]={
        &OwnedQueriesRoute<false,false>,&OwnedQueriesRoute<true,false>,
        &OwnedQueriesRoute<false,true>,&OwnedQueriesRoute<true,true>};
    routes[mask>>1](sorted,modifiers,entries,queries,epoch,digest,worker);
    ExportCounts(worker.values,out);completed.publish(worker);
    return true;
}
} // namespace

// Pure A/B: mask bits 1=modifier, 2=owned byte-hash cache, 4=variable index.
// The two spans of pairs and each string must be valid only for this call.
// The supplied byte hash is a diagnostic canonical function, not the game's hash.
// Counts: rows modifier/loc_hash/varmap; columns hits/misses/bypasses.
bool RunNativeScriptOwnedAB(unsigned mask,std::span<const uint32_t> modifiers,
        std::span<const std::pair<std::string_view,uint32_t>> entries,
        std::span<const std::pair<uint32_t,std::string_view>> queries,
        uint64_t epoch,uint64_t& digest,uint64_t (&counts)[3][3]) {
    return RunOwnedBatch(mask,modifiers,entries,queries,epoch,digest,counts,PublishedScripts());
}
bool ReadNativeScriptCounters(uint64_t (&out)[3][3],uint64_t& completed_worker_batches) noexcept {
    return PublishedScripts().read(out,completed_worker_batches);
}

bool RunNativeModifierRangeTests() {
    constexpr std::array<uint32_t, 4> ids{{7, 9, 15, 20}};
    constexpr std::array<uint32_t, 1> lone{{UINT32_MAX}};
    static_assert(!ModifierRangeMayContain({}, 0));
    static_assert(ModifierRangeMayContain(ids, 7) && ModifierRangeMayContain(ids, 20));
    static_assert(!ModifierRangeMayContain(ids, 6) && !ModifierRangeMayContain(ids, 21));
    // A hole inside the range deliberately falls through; it is not a hit.
    return ModifierRangeMayContain(ids, 10) && ModifierRangeMayContain(lone, UINT32_MAX) &&
           !ModifierRangeMayContain(lone, UINT32_MAX - 1u);
}

bool RunNativeVariableIndexTests() {
    NativeVariableIndex<8> map;
    // All eight distinct labels share the same initial bucket at this capacity.
    constexpr std::array<std::string_view,8> keys{{"a","i","q","y","!","1","9","A"}};
    uint32_t out = 987;
    if (map.find("a", out) || out != 987) return false;
    for (uint32_t i = 0; i < keys.size(); ++i)
        if (!map.put(keys[i], i * 7u)) return false;
    if (map.put(")", 80) || !map.put("q", 99)) return false;
    for (uint32_t i = 0; i < keys.size(); ++i)
        if (!map.find(keys[i], out) || out != (i == 2 ? 99u : i * 7u)) return false;
    if (map.find(")", out)) return false;
    // A home-0 key arriving behind a home-1 resident must displace that
    // resident and retain both values. Also update a key after displacement.
    NativeVariableIndex<8> mixed;
    if (!mixed.put("e",1) || !mixed.put("f",2) || !mixed.put("m",3) ||
        !mixed.find("e",out) || out!=1 || !mixed.find("m",out) || out!=3 ||
        !mixed.find("f",out) || out!=2 || !mixed.put("f",7) ||
        !mixed.find("f",out) || out!=7) return false;
    NativeVariableIndex<16> binary;
    constexpr std::string_view embedded("de\0x", 4);
    constexpr std::string_view longer = "a name much longer than a short-string optimization";
    if(!(binary.put({},0)&&binary.put(embedded,2)&&binary.put("de",3)&&binary.put(longer,4)&&
         binary.find({},out)&&out==0&&binary.find(embedded,out)&&out==2&&
         binary.find("de",out)&&out==3&&binary.find(longer,out)&&out==4))return false;
    NativeVariableIndex<8> owned;
    std::string source="caller-owned key long enough to exceed a small string buffer";
    const std::string expected=source;
    if(!owned.put(source,42))return false;
    std::fill(source.begin(),source.end(),'x');
    if(!owned.find(expected,out)||out!=42||owned.find(source,out))return false;
    {std::string temporary="temporary independent key long enough to allocate";
     if(!owned.put(temporary,81))return false;}
    return owned.find("temporary independent key long enough to allocate",out)&&out==81;
}

bool RunNativeLocHashTests() {
    NativeLocHashCache cache{};
    unsigned calls = 0;
    uint32_t salt = 0;
    const auto canonical = [&](std::string_view key) noexcept {
        ++calls;
        return key.empty() ? 0u : IndexHash(key) ^ salt;
    };
    if (cache.get({},1,canonical) != 0 || cache.get({},1,canonical) != 0 || calls != 1) return false;
    const auto a = cache.get("abcdef",1,canonical);
    if (cache.get("abcdef",1,canonical) != a || calls != 2) return false;
    // Same sampled bytes and length, different full key.
    if (cache.get("axcdef",1,canonical) != IndexHash("axcdef") ||
        cache.get("abcdef",1,canonical) != a || calls != 4) return false;
    salt = 123;
    if (cache.get("abcdef",2,canonical) != (a ^ salt) || calls != 5) return false;
    cache.clear();
    if (cache.get("abcdef",2,canonical) != (a ^ salt) || calls != 6) return false;
    constexpr std::string_view maxkey="1234567890123456789012345678901";
    constexpr std::string_view longkey="12345678901234567890123456789012";
    if (cache.get(maxkey,2,canonical) != (IndexHash(maxkey)^salt) ||
        cache.get(maxkey,2,canonical) != (IndexHash(maxkey)^salt) || calls != 7) return false;
    if (cache.get(longkey,2,canonical) != (IndexHash(longkey)^salt) ||
        cache.get(longkey,2,canonical) != (IndexHash(longkey)^salt) || calls != 9) return false;
    constexpr std::string_view binary("de\0xy",5);
    if(cache.get(binary,2,canonical)!=(IndexHash(binary)^salt) ||
       cache.get(binary,2,canonical)!=(IndexHash(binary)^salt) || calls!=10)return false;

    std::string source="mutable-short-key";const std::string original=source;
    const auto expected=IndexHash(original);
    const auto obtained=cache.get(source,4,[&](std::string_view k) {
        std::fill(source.begin(),source.end(),'x');return IndexHash(k);
    });
    unsigned invoked=0;
    auto counted=[&](std::string_view k){++invoked;return IndexHash(k);};
    if(obtained!=expected||cache.get(original,4,counted)!=expected||invoked!=0)return false;

    cache.clear();
    if(cache.get("alpha",6,[&](std::string_view key){cache.clear();return IndexHash(key);})!=IndexHash("alpha") ||
       cache.get("alpha",6,counted)!=IndexHash("alpha")||invoked!=1)return false;
    // A re-entrant lookup of this slot goes direct. It never replaces an outer fill.
    OwnedWorkerCounts nested{};
    const auto nested_result=cache.get("re-enter",8,[&](std::string_view key){
        return cache.get(key,8,IndexHash,&nested);
    },&nested);
    if(nested_result!=IndexHash("re-enter")||cache.get("re-enter",8,IndexHash,&nested)!=nested_result||
       nested.values[1]!=Triple{1,1,1})return false;
    // Preserve the prior cached value and release the fill guard when a miss throws.
    struct Failure {};
    cache.clear();(void)cache.get("abcdef",9,IndexHash);
    try {
        (void)cache.get("axcdef",9,[](std::string_view)->uint32_t {throw Failure{};});
        return false;
    } catch(const Failure&) {}
    invoked=0;
    return cache.get("abcdef",9,counted)==IndexHash("abcdef")&&invoked==0&&
           cache.get("axcdef",9,counted)==IndexHash("axcdef")&&invoked==1&&
           cache.get("axcdef",9,counted)==IndexHash("axcdef")&&invoked==1;
}

bool RunNativeScriptDiagnosticsTests() {
    using Entry=std::pair<std::string_view,uint32_t>;
    using Query=std::pair<uint32_t,std::string_view>;
    constexpr std::string_view binary("b\0z",3),long_key="01234567890123456789012345678901";
    constexpr std::array<uint32_t,3> ids{2,4,8};
    constexpr std::array<Entry,4> vars{{{"a",0},{binary,11},{"a",7},{"",9}}};
    constexpr std::array<Query,8> qs{{{2,"a"},{3,"a"},{4,binary},{5,binary},{8,long_key},{8,long_key},{99,""},{2,""}}};
    constexpr std::array<bool,8> record_mod{true,false,true,false,true,true,false,true};
    constexpr std::array<bool,8> record_var{true,true,true,true,false,false,true,true};
    constexpr std::array<uint32_t,8> record_value{7,7,11,11,0,0,9,9};
    uint64_t expected=1;for(size_t i=0;i<qs.size();++i)
        expected=MixScriptQuery(expected,record_mod[i],record_var[i],record_value[i],IndexHash(qs[i].second));
    CompletedScriptBatches local;
    uint64_t out[3][3]{},digest=0,batches=99;
    auto row=[&](unsigned p,Triple t){return std::equal(t.begin(),t.end(),out[p]);};
    for(unsigned mask=0;mask<8;++mask){
        if(!RunOwnedBatch(mask,ids,vars,qs,1,digest,out,local)||digest!=expected||
           !row(0,(mask&1u)?Triple{5,3,0}:Triple{0,0,8})||
           !row(1,(mask&2u)?Triple{3,3,2}:Triple{0,0,8})||
           !row(2,(mask&4u)?Triple{6,2,0}:Triple{0,0,8}))return false;
    }
    if(RunOwnedBatch(8,ids,vars,qs,1,digest,out,local)||digest!=0||!row(0,{})||
       !RunOwnedBatch(7,ids,vars,{},1,digest,out,local)||digest!=1||
       !local.read(out,batches)||batches!=8||!row(0,{20,12,32})||!row(1,{12,12,40})||!row(2,{24,8,32}))return false;

    // Unsorted IDs and over-capacity tables use the complete direct inputs, not a partial cache.
    std::array<std::string,65> names;std::array<Entry,65> too_many;
    for(uint32_t i=0;i<names.size();++i){names[i]=std::to_string(i);too_many[i]={names[i],i};}
    constexpr std::array<uint32_t,4> unsorted{7,2,8,2};
    const std::array<Query,3> qfull{{{2,names.back()},{3,names.front()},{8,"absent"}}};
    uint64_t direct=0,via=0;
    if(!RunOwnedBatch(0,unsorted,too_many,qfull,2,direct,out,local)||
       !RunOwnedBatch(7,unsorted,too_many,qfull,2,via,out,local)||
       !row(0,{0,0,3})||!row(2,{0,0,3})||via!=direct)return false;

    // The enabled index owns at most 1 KiB per key and 16 KiB of key data
    // altogether. At the exact limit an existing key can still be updated.
    {
        std::array<std::string,17> wide_names;std::array<Entry,17> wide;
        for(uint32_t i=0;i<wide.size();++i){
            wide_names[i].assign(1024,static_cast<char>('A'+i));wide[i]={wide_names[i],i};
        }
        const std::array<Query,2> ask{{{2,wide_names[0]},{8,wide_names[16]}}};
        const auto first16=OwnedVariables(wide).first(16);
        if(!RunOwnedBatch(0,ids,first16,ask,3,direct,out,local)||
           !RunOwnedBatch(4,ids,first16,ask,3,via,out,local)||!row(2,{1,1,0})||via!=direct)return false;
        if(!RunOwnedBatch(0,ids,wide,ask,3,direct,out,local)||
           !RunOwnedBatch(4,ids,wide,ask,3,via,out,local)||!row(2,{0,0,2})||via!=direct)return false;
        wide[16]={wide_names[0],100};
        const auto duplicate_expected=MixScriptQuery(MixScriptQuery(1,true,true,100,IndexHash(ask[0].second)),
                                                     true,false,0,IndexHash(ask[1].second));
        if(!RunOwnedBatch(4,ids,wide,ask,3,via,out,local)||!row(2,{1,1,0})||
           via!=duplicate_expected)return false;
        std::string too_long(1025,'X');
        const std::array<Entry,2> overflow{{{"short",7},{too_long,42}}};
        const std::array<Query,2> ask_long{{{3,"short"},{8,too_long}}};
        if(!RunOwnedBatch(0,ids,overflow,ask_long,4,direct,out,local)||
           !RunOwnedBatch(7,ids,overflow,ask_long,4,via,out,local)||!row(2,{0,0,2})||
           via!=direct)return false;
    }

    // A completed worker publishes one whole packet. There is no shared update inside a query.
    CompletedScriptBatches parallel;
    auto fill=[&](Outcome outcome){
        OwnedWorkerCounts worker;
        for(unsigned i=0;i<50;++i)worker.note(OwnedPath::Variable,outcome);
        parallel.publish(worker);
    };
    {std::jthread other(fill,Outcome::Hit);fill(Outcome::Miss);}
    if(!parallel.read(out,batches)||batches!=2||!row(2,{50,50,0}))return false;
    CompletedScriptBatches saturation;OwnedWorkerCounts full{},more{};
    full.values[0][0]=(std::numeric_limits<uint64_t>::max)();saturation.publish(full);
    more.note(OwnedPath::Modifier,Outcome::Hit);saturation.publish(more);
    return !saturation.read(out,batches)&&batches==2&&out[0][0]==(std::numeric_limits<uint64_t>::max)();
}

uint64_t BenchNativeScriptKernels(unsigned kind, uint32_t count, uint32_t seed) {
    if (kind > 2 || count == 0) return 0;
    uint64_t sum = 1;
    auto random = [&]() noexcept { seed = seed * 1664525u + 1013904223u; return seed; };
    if (kind == 0) {
        constexpr std::array<uint32_t,8> ids{{32,33,40,64,80,85,100,159}};
        for (uint32_t i=0; i<count; ++i) sum += ModifierRangeMayContain(ids, random() >> 24);
    } else if (kind == 1) {
        NativeVariableIndex<16> vars;
        for (uint32_t i=0; i<kBenchNames.size(); ++i)
            if (!vars.put(kBenchNames[i],i+1)) return 0;
        for (uint32_t i=0; i<count; ++i) {
            const auto r=random(); uint32_t value{};
            const auto key = ((r >> 20) & 7) ? kBenchNames[r >> 29] : std::string_view("not_present");
            if (vars.find(key,value)) sum += value;
        }
    } else {
        NativeLocHashCache cache{};
        for (uint32_t i=0; i<count; ++i)
            sum += cache.get(kBenchNames[random() >> 29], i/1024u, IndexHash);
    }
    return sum ? sum : 1;
}

#if !TURBO_PURE_UNIT_TESTS
std::unique_ptr<IModule> CreateScriptsModModule() {
    return std::make_unique<ScriptsModModule>();
}

#endif

} // namespace turbo::modules
