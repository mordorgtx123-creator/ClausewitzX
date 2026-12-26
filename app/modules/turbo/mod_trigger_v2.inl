// SPDX-License-Identifier: MIT
// Triggers 2.0 — Compact <= 1 MiB Pool Arena + Hotness Gate + Global Per-Type Canary +
//                Leaf-Inlining Strict W^X JIT (included from mod_trigger_cache.cpp).

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "../modules_registry.h"
#include "../hook_manager.h"
#include "../../core/config.h"
#include "../../core/hw_crypto_kernels.h"
#include "../../core/jit_arena.h"
#include "../../core/logger.h"
#include "../../core/perf_counters.h"
#include "../../sig/hoi4_signatures.h"
#include "../../sig/safe_memory.h"
#include <windows.h>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>
#else
#include "../modules_registry.h"
#include "../../core/hw_crypto_kernels.h"
#include "../../core/jit_arena.h"
#include <atomic>
#include <cctype>
#include <cstring>
#endif

namespace turbo::modules {
namespace {

enum class ScopeFpStatus : uint8_t { Ok, NullPtr, TooltipOrExtra, ComplexOrInvalid };

inline bool IsPlausibleScopePtr(const void* p) noexcept {
    const auto a = reinterpret_cast<uintptr_t>(p);
    return a >= 0x10000ULL && a <= 0x00007FFFFFFFFFFFULL && (a & 7ULL) == 0ULL;
}

inline uint64_t Mix64(uint64_t h, uint64_t v) noexcept {
    h ^= v + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
    return h;
}

inline bool MixLinkedScopeHeader(const void* link, uint64_t& h) noexcept {
    if (!IsPlausibleScopePtr(link)) return false;
    const auto* b = static_cast<const uint8_t*>(link);
    uint64_t a30 = 0, a38 = 0, a40 = 0, a48 = 0;
    uint32_t tv = 0, id = 0, ty = 0, salt = 0;
    std::memcpy(&a30, b + 0x30, 8);
    std::memcpy(&a38, b + 0x38, 8);
    std::memcpy(&a40, b + 0x40, 8);
    std::memcpy(&a48, b + 0x48, 8);
    std::memcpy(&tv, b + 0xA8, 4);
    if (a30 != 0 || a38 != 0 || a40 != 0 || a48 != 0 || tv != 0) return false;
    uintptr_t sent = 0;
    std::memcpy(&sent, b + 0x50, 8);
    for (size_t off = 0x58; off <= 0x98; off += 8) {
        uintptr_t p = 0;
        std::memcpy(&p, b + off, 8);
        if (p != sent) return false;
    }
    std::memcpy(&id, b + 0x08, 4);
    std::memcpy(&ty, b + 0x0C, 4);
    std::memcpy(&salt, b + 0x10, 4);
    uint8_t flag_ac = b[0xAC];
    h = Mix64(h, (static_cast<uint64_t>(ty) << 32) | id);
    h = Mix64(h, (static_cast<uint64_t>(flag_ac) << 32) | salt);
    return true;
}

inline uint64_t ComputeScopeFingerprint(const void* scope, ScopeFpStatus& status) noexcept {
    if (!scope) { status = ScopeFpStatus::NullPtr; return 0; }
    if (!IsPlausibleScopePtr(scope)) { status = ScopeFpStatus::ComplexOrInvalid; return 0; }
    const auto* b = static_cast<const uint8_t*>(scope);
    uint64_t aux30 = 0, aux38 = 0, aux40 = 0, aux48 = 0;
    uint32_t tv_cnt = 0;
    std::memcpy(&aux30, b + 0x30, 8);
    std::memcpy(&aux38, b + 0x38, 8);
    std::memcpy(&aux40, b + 0x40, 8);
    std::memcpy(&aux48, b + 0x48, 8);
    std::memcpy(&tv_cnt, b + 0xA8, 4);
    if (aux48 != 0) { status = ScopeFpStatus::TooltipOrExtra; return 0; }
    if (aux30 != 0 || aux38 != 0 || aux40 != 0 || tv_cnt != 0) { status = ScopeFpStatus::ComplexOrInvalid; return 0; }
    uintptr_t sent = 0;
    std::memcpy(&sent, b + 0x50, 8);
    for (size_t off = 0x58; off <= 0x98; off += 8) {
        uintptr_t p = 0;
        std::memcpy(&p, b + off, 8);
        if (p != sent) { status = ScopeFpStatus::ComplexOrInvalid; return 0; }
    }
    uint32_t obj_id = 0, scope_type = 0, salt = 0;
    std::memcpy(&obj_id, b + 0x08, 4);
    std::memcpy(&scope_type, b + 0x0C, 4);
    std::memcpy(&salt, b + 0x10, 4);
    const uint8_t flag_ac = b[0xAC];
    uint64_t h = 0xCBF29CE484222325ULL;
    h = Mix64(h, (static_cast<uint64_t>(scope_type) << 32) | obj_id);
    h = Mix64(h, (static_cast<uint64_t>(flag_ac) << 32) | salt);
    const void *p_root = nullptr, *p_prev = nullptr, *p_from = nullptr;
    std::memcpy(&p_root, b + 0x18, 8);
    std::memcpy(&p_prev, b + 0x20, 8);
    std::memcpy(&p_from, b + 0x28, 8);
    const auto mix_link = [&](const void* p, uint64_t tag) -> bool {
        if (p == scope) { h = Mix64(h, tag); return true; }
        if (!p) { h = Mix64(h, tag ^ 0xDEADULL); return true; }
        h = Mix64(h, tag ^ 0xBEEFULL);
        return MixLinkedScopeHeader(p, h);
    };
    if (!mix_link(p_root, 0x1111ULL) || !mix_link(p_prev, 0x2222ULL) || !mix_link(p_from, 0x3333ULL)) {
        status = ScopeFpStatus::ComplexOrInvalid;
        return 0;
    }
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33;
    status = ScopeFpStatus::Ok;
    return h ? h : 1ULL;
}

struct alignas(64) LiveTriggerMemo {
    static constexpr size_t kSlots = 256;
    struct Slot { uint64_t epoch{}; uint64_t scope_fp{}; uintptr_t trig{}; uint8_t kind{}; uint8_t val{}; uint8_t valid{}; uint8_t pad[5]{}; };
    static_assert(sizeof(Slot) == 32);
    std::array<Slot, kSlots> slots{};
    static size_t Index(uintptr_t trig, uint64_t fp, uint8_t kind) noexcept {
        const uint64_t x = (trig >> 4) ^ fp ^ (static_cast<uint64_t>(kind) * 0x9E3779B97F4A7C15ULL);
        return static_cast<size_t>((x ^ (x >> 8) ^ (x >> 16)) & (kSlots - 1u));
    }
    bool Lookup(uint64_t epoch, uintptr_t trig, uint64_t fp, uint8_t kind, uint8_t& out) const noexcept {
        if (!epoch || !trig || !fp) return false;
        const auto& s = slots[Index(trig, fp, kind)];
        if (s.valid && s.epoch == epoch && s.trig == trig && s.scope_fp == fp && s.kind == kind) { out = s.val; return true; }
        return false;
    }
    void Store(uint64_t epoch, uintptr_t trig, uint64_t fp, uint8_t kind, uint8_t val) noexcept {
        if (!epoch || !trig || !fp) return;
        slots[Index(trig, fp, kind)] = {epoch, fp, trig, kind, val, 1u, {}};
    }
};

struct alignas(64) LiveScriptValMemo {
    static constexpr size_t kSlots = 128;
    struct Slot { uint64_t epoch{}; uint64_t scope_fp{}; uintptr_t self{}; int64_t value{}; uint8_t valid{}; uint8_t pad[7]{}; };
    std::array<Slot, kSlots> slots{};
    static size_t Index(uintptr_t self, uint64_t fp) noexcept {
        const uint64_t x = (self >> 4) ^ fp;
        return static_cast<size_t>((x ^ (x >> 7) ^ (x >> 14)) & (kSlots - 1u));
    }
    bool Lookup(uint64_t epoch, uintptr_t self, uint64_t fp, int64_t& out) const noexcept {
        if (!epoch || !self || !fp) return false;
        const auto& s = slots[Index(self, fp)];
        if (s.valid && s.epoch == epoch && s.self == self && s.scope_fp == fp) { out = s.value; return true; }
        return false;
    }
    void Store(uint64_t epoch, uintptr_t self, uint64_t fp, int64_t val) noexcept {
        if (!epoch || !self || !fp) return;
        slots[Index(self, fp)] = {epoch, fp, self, val, 1u, {}};
    }
};

constexpr bool AllowTriggerCacheInWindow(uint64_t hourly_ticks, uint32_t in_country_ai) noexcept {
    return hourly_ticks >= 2u && in_country_ai > 0u;
}
constexpr bool IsBackToBackRepeat(uintptr_t prev_node, uint64_t prev_fp, uint8_t prev_kind,
                                  uintptr_t node, uint64_t fp, uint8_t kind) noexcept {
    return prev_node == node && prev_fp == fp && prev_kind == kind && node != 0 && fp != 0;
}

using FnTrigEval2 = uint8_t(__fastcall*)(void* trig, void* scope);
using FnTrigBool1 = uint8_t(__fastcall*)(void* trig);

constexpr size_t   kFlatMaxSteps        = 64;
constexpr size_t   kFlatMaxDepth        = 16;
constexpr size_t   kPgoMaxLeaves        = 16;
constexpr size_t   kFlatTableSlots      = 16384; // legacy unit-test constant
constexpr size_t   kCompactPoolMaxBytes = 1024u * 1024u;
constexpr size_t   kHotJitBuckets       = 2048u;  // 2-way * 2048 * 16B = 64 KiB (L2-resident!)
constexpr size_t   kHotJitTableSlots    = kHotJitBuckets * 2u;
constexpr size_t   kHotCountSlots       = 8192u;  // 8192 * 8B = 64 KiB tagged hotness filter
constexpr size_t   kLiveJitSoftCapBytes = 128u * 1024u; // 128 KiB L2-hot live JIT code cap (64+128=192 KiB < 256 KiB L2!)
constexpr size_t   kPgoWarmupPoolSlots  = 64u;    // temporary pre-JIT PGO warmup slots
constexpr size_t   kJitSlotTableSize    = 32768u;
constexpr size_t   kPgoScratchSlots     = 256u;
constexpr size_t   kRttiCacheSlots      = 512u;
constexpr uint16_t kHotPlanThreshold    = 256u; // Triggers 5.1+: fast immediate admission
constexpr uint16_t kHotCountColdEvict   = 16u;

// L2-Hot quality-first admission (128 KiB soft cap inside 4 MiB arena):
// - Hours 0..1: warm count only (0xFFFF sentinel)
// - Hour 2+: compile elite inline / multi-level recurring trees only (>=96 up to 64 KiB, >=192 up to 128 KiB)
// - Pure virtual-only trees are rejected so L2 holds only high-payoff inline stubs.
constexpr uint16_t EliteCompileThreshold(uint64_t hr, size_t used_bytes,
                                         bool has_inline = true, bool multi_lvl = false) noexcept {
    if (hr < 2u) return 0xFFFFu;
    if (!has_inline && !multi_lvl) return 0xFFFFu;
    return (used_bytes < (64u * 1024u)) ? 96u : 192u;
}
constexpr uint32_t kGlobalCanaryCount   = 64u;
constexpr uint8_t  kPerStubCanaryCount  = 8u;
constexpr uint8_t  kPgoWarmupCalls      = 32u;
constexpr uint8_t  kJitDirectPromote    = 1u;
constexpr uint32_t kJitBatchSealSize    = 32u;  // Pack each 4 KiB page promptly (~129 B/stub -> ~30 stubs/page)

enum class TrigRejectReason : uint8_t {
    None = 0,
    Cold = 1,
    NoInline = 2,
    TooBig = 3,
    CallV3OrV2 = 4,
    SlotColl = 5,
    ArenaFull = 6,
};

struct alignas(8) TaggedHotCountSlot {
    std::atomic<uint64_t> packed{0}; // bits[0..47]=tagged_root, bits[48..63]=count (0xFFFF=decided)
    static constexpr uint64_t kAddrMask = 0x0000FFFFFFFFFFFFULL;
    // Returns: 0=cold/updated, 1=reached threshold (claimed 0xFFFF), 2=already decided, 3=hot collision
    int ObserveTwoPhase(uint64_t tagged_root, uint16_t threshold, uint16_t cold_evict, bool allow_claim) noexcept {
        const uint64_t key = tagged_root & kAddrMask;
        uint64_t cur = packed.load(std::memory_order_relaxed);
        const uint64_t cur_key = cur & kAddrMask;
        const uint16_t cur_cnt = static_cast<uint16_t>(cur >> 48u);
        if (cur_key == key) {
            if (cur_cnt == 0xFFFFu) return 2;
            const uint16_t next_cnt = (cur_cnt < 0xFFFEu) ? static_cast<uint16_t>(cur_cnt + 1u) : 0xFFFEu;
            if (allow_claim && next_cnt >= threshold) {
                packed.store(key | (uint64_t{0xFFFFu} << 48u), std::memory_order_relaxed);
                return 1;
            }
            packed.store(key | (static_cast<uint64_t>(next_cnt) << 48u), std::memory_order_relaxed);
            return 0;
        }
        if (cur_cnt < cold_evict) {
            packed.store(key | (uint64_t{1u} << 48u), std::memory_order_relaxed);
            return 0;
        }
        return 3; // collision with active/warm entry
    }
    int Observe(uint64_t tagged_root, uint16_t threshold, uint16_t cold_evict) noexcept {
        return ObserveTwoPhase(tagged_root, threshold, cold_evict, true);
    }
    void UnclaimForRetry(uint64_t tagged_root, uint16_t restore_cnt) noexcept {
        const uint64_t key = tagged_root & kAddrMask;
        uint64_t expected = key | (uint64_t{0xFFFFu} << 48u);
        const uint16_t safe_cnt = (restore_cnt >= 0xFFFFu) ? 0xFFFEu : restore_cnt;
        packed.compare_exchange_strong(expected, key | (static_cast<uint64_t>(safe_cnt) << 48u),
                                       std::memory_order_relaxed);
    }
};
static_assert(sizeof(TaggedHotCountSlot) == 8);

constexpr uint16_t kPcTrue  = 0xFFFFu;
constexpr uint16_t kPcFalse = 0xFFFEu;

constexpr uint8_t kPfKindMask    = 0x03u;
constexpr uint8_t kPfMultiLevel  = 0x04u;
constexpr uint8_t kPfPgoEligible = 0x08u;
constexpr uint8_t kPfPgoDone     = 0x10u;
constexpr uint8_t kPfJitEligible = 0x20u;
constexpr uint8_t kPfJitStaged   = 0x40u;
constexpr uint8_t kPfHasInline   = 0x80u;

enum class FlatScopeMode : uint8_t {
    AlwaysValid  = 0, // v[14] == xor eax,eax; ret (mask 0)
    CountryPos8  = 1, // v[14] == mov eax,4; ret (mask 4): *(i32*)(scope+0x08) > 0
    StatePosA8   = 2, // v[14] == mov eax,2; ret (mask 2): *(i32*)(scope+0xA8) > 0
    CallV3       = 3, // unknown v[14] -> call v[3](node, scope)
};

// Exact 24-byte compact variable-length plan header.
struct alignas(8) CompactPlanHeader {
    void*     root{};         // +0x00 (8B)
    void**    children_ptr{}; // +0x08 (8B)
    uint16_t  jit_slot{};     // +0x10 (2B; 0=none)
    uint8_t   kind_flags{};   // +0x12 (1B)
    uint8_t   step_count{};   // +0x13 (1B)
    uint8_t   child_count{};  // +0x14 (1B)
    uint8_t   entry_pc{};     // +0x15 (1B)
    uint8_t   pgo_slot{};     // +0x16 (1B; 0=none)
    uint8_t   eval_calls{};   // +0x17 (1B; saturating 0..255)
    uint8_t   kind() const noexcept { return kind_flags & kPfKindMask; }
};
static_assert(sizeof(CompactPlanHeader) == 24);

// Exact 24-byte packed step immediately following CompactPlanHeader.
struct alignas(8) CompactStep {
    void*     node{};         // +0x00 (8B)
    uintptr_t fn_ptr{};       // +0x08 (8B; v[22] or global addr)
    uint16_t  yes_pc{};       // +0x10 (2B)
    uint16_t  no_pc{};        // +0x12 (2B)
    uint8_t   scope_mode{};   // +0x14 (1B)
    uint8_t   leaf_op{};      // +0x15 (1B; jit::InlineLeafOp)
    uint8_t   exp_and_op{};   // +0x16 (1B; bit0=expected, bits1..2=op, bit3=has_v2)
    uint8_t   byte_off{};     // +0x17 (1B)
};
static_assert(sizeof(CompactStep) == 24);

inline CompactStep* PlanSteps(CompactPlanHeader* h) noexcept {
    return reinterpret_cast<CompactStep*>(h + 1);
}
inline const CompactStep* PlanSteps(const CompactPlanHeader* h) noexcept {
    return reinterpret_cast<const CompactStep*>(h + 1);
}
inline size_t CompactPlanBytes(uint8_t step_count) noexcept {
    return sizeof(CompactPlanHeader) + static_cast<size_t>(step_count) * sizeof(CompactStep);
}

struct LeafMetaEntry {
    uintptr_t         vtbl{};
    jit::InlineLeafOp op{jit::InlineLeafOp::VirtualV22};
    uint8_t           scope_mode{static_cast<uint8_t>(FlatScopeMode::CallV3)};
    uint8_t           pure{};
    uint8_t           byte_off{};
    uint32_t          field_off{};
    uint32_t          aux_off{};
    uintptr_t         global_or_fn{};
};

struct PgoScratchEntry {
    uint32_t evals[kPgoMaxLeaves]{};
    uint32_t stops[kPgoMaxLeaves]{};
    uint8_t  tainted{};
    uint8_t  pad[3]{};
};

struct CompactFlatPool {
    uint8_t* base{nullptr};
    size_t   cap{kCompactPoolMaxBytes};
    size_t   used{0};
    uint32_t plans_allocated{0};

    bool EnsureAllocated(size_t bytes = kCompactPoolMaxBytes) noexcept {
        if (base) return true;
        if (bytes == 0 || bytes > kCompactPoolMaxBytes) bytes = kCompactPoolMaxBytes;
#if defined(_WIN32) && (!defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS)
        base = static_cast<uint8_t*>(VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
#else
        base = new (std::nothrow) uint8_t[bytes]{};
#endif
        if (!base) return false;
        cap = bytes;
        used = 0;
        plans_allocated = 0;
        return true;
    }

    void Release() noexcept {
        if (!base) return;
#if defined(_WIN32) && (!defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS)
        VirtualFree(base, 0, MEM_RELEASE);
#else
        delete[] base;
#endif
        base = nullptr;
        used = 0;
        plans_allocated = 0;
    }

    CompactPlanHeader* Alloc(uint8_t step_count) noexcept {
        if (!EnsureAllocated(cap)) return nullptr;
        const size_t aligned = (used + 7u) & ~size_t{7u};
        const size_t need = CompactPlanBytes(step_count);
        if (aligned + need > cap) return nullptr;
        auto* h = reinterpret_cast<CompactPlanHeader*>(base + aligned);
        std::memset(base + aligned, 0, need);
        used = aligned + need;
        ++plans_allocated;
        return h;
    }
};

struct FlatRuntimeEnv {
    uintptr_t vtbl_and{};
    uintptr_t vtbl_or{};
    uintptr_t vtbl_nor{};
    uintptr_t vtbl_scripted_trig{}; // CScriptedTrigger wrapper unfolding (#15, 1.87%)
    uintptr_t v2_false{};
    uintptr_t v3_std{};
    uintptr_t v14_zero{};
    uintptr_t v14_country{};
    uintptr_t v14_state{};
    const uint8_t* log_flag_ptr{};
    const uint8_t* trace_flag_ptr{};
    uintptr_t p_tag_remap_ptr{}; // address of global tag-remap DB pointer (0x1433efc08)
    jit::JitEnvAddrs jit_env{};
    bool(*lookup_leaf_meta)(uintptr_t vtbl, LeafMetaEntry& out, void* ctx) noexcept {};
    bool(*leaf_type_disabled)(jit::InlineLeafOp op) noexcept {};
    void* meta_ctx{};
};

inline bool IsPlausibleFlatPtr(const void* p) noexcept {
    const auto a = reinterpret_cast<uintptr_t>(p);
    return a >= 0x10000ULL && a <= 0x00007FFFFFFFFFFFULL;
}

// Reads static tag target from trigger node +0x170 if dynamic ptr at +0x178 is null.
// Matches hoi4.exe 0x140c0c510 + 0x140c0c033 + 0x140765470. Returns 0 if dynamic/invalid.
inline int32_t ResolveStaticTagTarget(const FlatRuntimeEnv& env, const void* node) noexcept {
    if (!env.p_tag_remap_ptr || !node) return 0;
    const auto* nb = static_cast<const uint8_t*>(node);
    int32_t raw_id = 0;
    uint64_t dyn_ptr = 0;
    std::memcpy(&raw_id, nb + 0x170, 4);
    std::memcpy(&dyn_ptr, nb + 0x178, 8);
    if (raw_id <= 0 || dyn_ptr != 0u) return 0;
    uintptr_t remap_db = 0;
    std::memcpy(&remap_db, reinterpret_cast<const void*>(env.p_tag_remap_ptr), 8);
    if (!IsPlausibleFlatPtr(reinterpret_cast<const void*>(remap_db))) return 0;
    int32_t cnt = 0;
    uintptr_t arr = 0;
    std::memcpy(&cnt, reinterpret_cast<const void*>(remap_db + 0x3C), 4);
    std::memcpy(&arr, reinterpret_cast<const void*>(remap_db + 0x30), 8);
    if (raw_id >= cnt || !IsPlausibleFlatPtr(reinterpret_cast<const void*>(arr))) return 0;
    int32_t resolved = 0;
    std::memcpy(&resolved, reinterpret_cast<const void*>(arr + static_cast<size_t>(raw_id) * 4u), 4);
    return (resolved > 0) ? resolved : 0;
}

inline int IdentifyCompositeOp(const FlatRuntimeEnv& env, uintptr_t vtbl) noexcept {
    if (vtbl == env.vtbl_and && env.vtbl_and) return 0;
    if (vtbl == env.vtbl_or  && env.vtbl_or)  return 1;
    if (vtbl == env.vtbl_nor && env.vtbl_nor) return 2;
    return -1;
}

inline bool CaseInsensitiveContains(const char* s, size_t len, const char* pat) noexcept {
    const size_t plen = std::strlen(pat);
    if (plen == 0 || plen > len) return false;
    for (size_t i = 0; i + plen <= len; ++i) {
        bool ok = true;
        for (size_t j = 0; j < plen; ++j) {
            if (std::tolower(static_cast<unsigned char>(s[i + j])) !=
                std::tolower(static_cast<unsigned char>(pat[j]))) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}
inline bool StartsWithCStr(const char* s, size_t len, const char* prefix) noexcept {
    const size_t plen = std::strlen(prefix);
    return len >= plen && std::memcmp(s, prefix, plen) == 0;
}

inline bool ClassifyTriggerTypeNamePure(const char* rtti_name, size_t len) noexcept {
    if (!rtti_name || len < 7) return false;
    static constexpr const char* kBlacklist[] = {
        "SetTemp", "AddToTemp", "SubtractFromTemp", "MultiplyTemp",
        "DivideTemp", "ClampTemp", "RoundTemp", "ClearTemp",
        "SaveEventTarget", "SaveGlobalEventTarget", "MetaTrigger",
        "CustomTriggerTooltip", "Print", "Log", "Random", "While", "ForEach",
        "Effect", "Hidden", "Tooltip", "Scripted"
    };
    for (const char* bad : kBlacklist) {
        if (CaseInsensitiveContains(rtti_name, len, bad)) return false;
    }
    const char* p = rtti_name;
    size_t n = len;
    if (StartsWithCStr(p, n, ".?AVC"))      { p += 5; n -= 5; }
    else if (StartsWithCStr(p, n, ".?AV"))  { p += 4; n -= 4; }
    else return false;
    static constexpr const char* kWhitelistPrefixes[] = {
        "Has", "Is", "Num", "Check", "Compare", "Tag", "Exists",
        "Owns", "Controls", "Date", "Difficulty", "GameRule", "Focus",
        "Idea", "Law", "Tech", "Always", "OriginalTag", "Country",
        "State", "Province", "All", "Any", "And", "Or", "Not", "Nor"
    };
    for (const char* pref : kWhitelistPrefixes) {
        if (StartsWithCStr(p, n, pref)) return true;
    }
    return false;
}

inline uint8_t DecodeV14ScopeModeBytes(const FlatRuntimeEnv& env, uintptr_t lv3, uintptr_t lv14) noexcept {
    if (!env.log_flag_ptr || !env.trace_flag_ptr || lv3 != env.v3_std) {
        return static_cast<uint8_t>(FlatScopeMode::CallV3);
    }
    if (lv14 == env.v14_zero && env.v14_zero) return static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
    if (lv14 == env.v14_country && env.v14_country) return static_cast<uint8_t>(FlatScopeMode::CountryPos8);
    if (lv14 == env.v14_state && env.v14_state) return static_cast<uint8_t>(FlatScopeMode::StatePosA8);
    return static_cast<uint8_t>(FlatScopeMode::CallV3);
}

struct ScratchBuildStep {
    CompactStep      cs{};
    jit::JitLeafSpec js{};
    bool             jit_ok{false};
};

bool BuildCompactPlan(const FlatRuntimeEnv& env,
                      CompactFlatPool& pool,
                      void* root,
                      uint8_t root_kind,
                      const uint8_t* child_order,
                      uint8_t order_len,
                      bool enable_inline_leaves,
                      CompactPlanHeader*& out_plan,
                      jit::JitLeafSpec* out_jit_specs,
                      uint8_t& out_jit_count,
                      bool require_useful = false) noexcept {
    out_plan = nullptr;
    out_jit_count = 0;
    if (!root || !IsPlausibleFlatPtr(root)) return false;
    void** root_children = nullptr;
    int32_t root_count = 0;
    std::memcpy(&root_children, static_cast<const uint8_t*>(root) + 0x08, 8);
    std::memcpy(&root_count, static_cast<const uint8_t*>(root) + 0x14, 4);
    if (root_count <= 0 || root_count > static_cast<int32_t>(kFlatMaxSteps)) return false;
    if (!IsPlausibleFlatPtr(root_children)) return false;

    ScratchBuildStep tmp[kFlatMaxSteps]{};
    uint8_t step_count = 0;
    uint8_t max_depth = 1;
    bool all_pure = true;
    bool all_jit_ok = (env.log_flag_ptr && env.trace_flag_ptr);
    bool has_nested = false;
    bool has_inline = false;
    uintptr_t ancestors[kFlatMaxDepth]{};

    auto emit_node = [&](auto&& self, void* node, int op, uint16_t t_pc, uint16_t f_pc,
                         unsigned depth, const uint8_t* custom_ord, uint8_t ord_n) -> uint16_t {
        if (depth > kFlatMaxDepth || !IsPlausibleFlatPtr(node)) return 0xFFFDu;
        const uintptr_t na = reinterpret_cast<uintptr_t>(node);
        for (unsigned d = 0; d < depth; ++d) {
            if (ancestors[d] == na) return 0xFFFDu;
        }
        ancestors[depth] = na;
        if (depth + 1u > max_depth) max_depth = static_cast<uint8_t>(depth + 1u);

        void** children = nullptr;
        int32_t count = 0;
        std::memcpy(&children, static_cast<const uint8_t*>(node) + 0x08, 8);
        std::memcpy(&count, static_cast<const uint8_t*>(node) + 0x14, 4);
        if (count < 0 || count > static_cast<int32_t>(kFlatMaxSteps)) return 0xFFFDu;
        if (count == 0) return (op == 1) ? f_pc : t_pc;
        if (!IsPlausibleFlatPtr(children)) return 0xFFFDu;

        uint16_t next_pc = (op == 1) ? f_pc : t_pc;
        for (int32_t rev = count - 1; rev >= 0; --rev) {
            const int32_t idx = (custom_ord && ord_n == static_cast<uint8_t>(count))
                ? static_cast<int32_t>(custom_ord[rev])
                : rev;
            if (idx < 0 || idx >= count) return 0xFFFDu;
            void* ch = children[idx];
            if (!IsPlausibleFlatPtr(ch)) return 0xFFFDu;
            uintptr_t cvtbl = 0;
            std::memcpy(&cvtbl, ch, 8);
            if (!IsPlausibleFlatPtr(reinterpret_cast<const void*>(cvtbl))) return 0xFFFDu;
            auto** cvt = reinterpret_cast<void**>(cvtbl);
            const uintptr_t cv2  = reinterpret_cast<uintptr_t>(cvt[2]);
            const uintptr_t cv3  = reinterpret_cast<uintptr_t>(cvt[3]);
            const uintptr_t cv14 = reinterpret_cast<uintptr_t>(cvt[14]);
            const uintptr_t cv22 = reinterpret_cast<uintptr_t>(cvt[22]);

            const uint16_t ct = (op == 0) ? next_pc : ((op == 1) ? t_pc : f_pc);
            const uint16_t cf = (op == 0) ? f_pc    : next_pc;

            const int sub_op = IdentifyCompositeOp(env, cvtbl);
            if (sub_op >= 0 && cv2 == env.v2_false && cv3 == env.v3_std &&
                cv14 == env.v14_zero && depth + 1u < kFlatMaxDepth) {
                has_nested = true;
                next_pc = self(self, ch, sub_op, ct, cf, depth + 1u, nullptr, 0u);
                if (next_pc == 0xFFFDu) return 0xFFFDu;
                continue;
            }
            // Triggers 4.0: unfold transparent CScriptedTrigger wrapper (expected==1, inner=AND/OR/NOR)
            if (env.vtbl_scripted_trig && cvtbl == env.vtbl_scripted_trig &&
                depth + 1u < kFlatMaxDepth && static_cast<const uint8_t*>(ch)[0x58] == 1u) {
                void* inner = nullptr;
                std::memcpy(&inner, static_cast<const uint8_t*>(ch) + 0x60, 8);
                if (IsPlausibleFlatPtr(inner)) {
                    uintptr_t ivtbl = 0;
                    std::memcpy(&ivtbl, inner, 8);
                    if (IsPlausibleFlatPtr(reinterpret_cast<const void*>(ivtbl))) {
                        auto** ivt = reinterpret_cast<void**>(ivtbl);
                        const int inner_op = IdentifyCompositeOp(env, ivtbl);
                        if (inner_op >= 0 &&
                            reinterpret_cast<uintptr_t>(ivt[2]) == env.v2_false &&
                            reinterpret_cast<uintptr_t>(ivt[3]) == env.v3_std &&
                            reinterpret_cast<uintptr_t>(ivt[14]) == env.v14_zero) {
                            has_nested = true;
                            next_pc = self(self, inner, inner_op, ct, cf, depth + 1u, nullptr, 0u);
                            if (next_pc == 0xFFFDu) return 0xFFFDu;
                            continue;
                        }
                    }
                }
            }

            if (step_count >= kFlatMaxSteps) return 0xFFFDu;
            const uint16_t si = step_count++;
            ScratchBuildStep& s = tmp[si];
            s.cs.node = ch;
            s.cs.fn_ptr = cv22;
            s.cs.yes_pc = ct;
            s.cs.no_pc = cf;

            uint8_t sm = DecodeV14ScopeModeBytes(env, cv3, cv14);
            const bool has_v2 = (cv2 != env.v2_false);
            LeafMetaEntry lm{};
            bool pure = false;
            if (env.lookup_leaf_meta && env.lookup_leaf_meta(cvtbl, lm, env.meta_ctx)) {
                pure = lm.pure != 0u;
                if (sm == static_cast<uint8_t>(FlatScopeMode::CallV3) &&
                    lm.scope_mode != static_cast<uint8_t>(FlatScopeMode::CallV3) &&
                    cv3 == env.v3_std) {
                    sm = lm.scope_mode;
                }
            }
            if (!pure) all_pure = false;

            jit::InlineLeafOp ilop = jit::InlineLeafOp::VirtualV22;
            if (enable_inline_leaves && !has_v2 && sm != static_cast<uint8_t>(FlatScopeMode::CallV3) &&
                jit::IsInlineLeafOp(lm.op) &&
                (!env.leaf_type_disabled || !env.leaf_type_disabled(lm.op))) {
                ilop = lm.op;
            }
            // For tag-parameterized leaves (COriginalTagTrigger / CTagTrigger / CHasWarWithTrigger),
            // verify the node holds a static tag ID at compile time; otherwise keep VirtualV22!
            int32_t static_tag = 0;
            if (ilop == jit::InlineLeafOp::OriginalTagEq ||
                ilop == jit::InlineLeafOp::TagIdEq ||
                ilop == jit::InlineLeafOp::HasWarWithTagEq ||
                ilop == jit::InlineLeafOp::StateScopeTagEq ||
                ilop == jit::InlineLeafOp::StateCoreOfStatic) {
                static_tag = ResolveStaticTagTarget(env, ch);
                if (static_tag <= 0) ilop = jit::InlineLeafOp::VirtualV22;
            }
            // Triggers 4.0: extract node-specific parameters for the 5 new inline leaf ops.
            uint32_t extra_field = lm.field_off;
            uint32_t extra_aux   = lm.aux_off;
            uint8_t  extra_byte  = lm.byte_off;
            uint8_t  extra_exp   = 0u;
            uintptr_t extra_node = 0u;
            uintptr_t extra_fn   = lm.global_or_fn;
            if (ilop == jit::InlineLeafOp::HasGovIdEq) {
                void* ideo_ptr = nullptr;
                std::memcpy(&ideo_ptr, static_cast<const uint8_t*>(ch) + 0x58, 8);
                if (IsPlausibleFlatPtr(ideo_ptr)) {
                    int32_t iid = 0;
                    std::memcpy(&iid, static_cast<const uint8_t*>(ideo_ptr) + 0x08, 4);
                    extra_aux = static_cast<uint32_t>(iid);
                } else {
                    ilop = jit::InlineLeafOp::VirtualV22;
                }
            } else if (ilop == jit::InlineLeafOp::CountryStaticFlag ||
                       ilop == jit::InlineLeafOp::GlobalStaticFlag) {
                uint64_t dyn_ptr = 0;
                int32_t date_op = 0, days_op = 0, val_op = 0, val_cmp = 0, flag_id = 0;
                std::memcpy(&dyn_ptr, static_cast<const uint8_t*>(ch) + 0x68, 8);
                std::memcpy(&flag_id, static_cast<const uint8_t*>(ch) + 0x78, 4);
                std::memcpy(&val_cmp, static_cast<const uint8_t*>(ch) + 0x7C, 4);
                std::memcpy(&val_op,  static_cast<const uint8_t*>(ch) + 0x80, 4);
                std::memcpy(&date_op, static_cast<const uint8_t*>(ch) + 0xA0, 4);
                std::memcpy(&days_op, static_cast<const uint8_t*>(ch) + 0xA8, 4);
                if (dyn_ptr == 0u && flag_id > 0 &&
                    date_op != 0x1D3 && date_op != 0x1D4 &&
                    days_op != 0x1D3 && days_op != 0x1D4) {
                    extra_aux   = static_cast<uint32_t>(flag_id);
                    extra_field = static_cast<uint32_t>(val_cmp);
                    extra_byte  = (val_op == 0x1D3) ? 1u : (val_op == 0x1D4 ? 2u : 0u);
                } else {
                    ilop = jit::InlineLeafOp::VirtualV22;
                }
            } else if (ilop == jit::InlineLeafOp::StateControlOrOwnStatic) {
                const uint8_t has_var = static_cast<const uint8_t*>(ch)[0x60];
                uint32_t st_flags = 0;
                std::memcpy(&st_flags, static_cast<const uint8_t*>(ch) + 0x24, 4);
                if (has_var == 0u && (st_flags & 0xFu) != 0u) {
                    extra_aux = 0u;
                    if (st_flags & 2u)      extra_byte = 2u;
                    else if (st_flags & 4u) extra_byte = 4u;
                    else if (st_flags & 1u) extra_byte = 1u;
                    else                    extra_byte = 8u;
                } else {
                    ilop = jit::InlineLeafOp::VirtualV22;
                }
            } else if (ilop == jit::InlineLeafOp::GameRuleConst) {
                if (env.jit_env.p_gamestate_ptr) {
                    uintptr_t gs_val = 0;
                    std::memcpy(&gs_val, reinterpret_cast<const void*>(env.jit_env.p_gamestate_ptr), 8);
                    uintptr_t rules_ptr = 0;
                    if (IsPlausibleFlatPtr(reinterpret_cast<const void*>(gs_val))) {
                        std::memcpy(&rules_ptr, reinterpret_cast<const void*>(gs_val + 0x440u), 8);
                    }
                    if (IsPlausibleFlatPtr(reinterpret_cast<const void*>(rules_ptr))) {
                        int32_t rcnt = 0;
                        uintptr_t rarr = 0;
                        std::memcpy(&rcnt, reinterpret_cast<const void*>(rules_ptr + 0x14u), 4);
                        std::memcpy(&rarr, reinterpret_cast<const void*>(rules_ptr + 0x08u), 8);
                        if (rcnt > 0 && IsPlausibleFlatPtr(reinterpret_cast<const void*>(rarr))) {
                            extra_node = rules_ptr;
                            extra_fn   = rarr;
                            extra_field = static_cast<uint32_t>(rcnt);
                            extra_exp  = reinterpret_cast<FnTrigEval2>(cv22)(ch, nullptr) ? 1u : 0u;
                        } else {
                            ilop = jit::InlineLeafOp::VirtualV22;
                        }
                    } else {
                        ilop = jit::InlineLeafOp::VirtualV22;
                    }
                } else {
                    ilop = jit::InlineLeafOp::VirtualV22;
                }
            }
            if (ilop != jit::InlineLeafOp::VirtualV22) has_inline = true;

            const uint8_t exp_bool = (ilop == jit::InlineLeafOp::GameRuleConst)
                ? extra_exp
                : ((ilop != jit::InlineLeafOp::VirtualV22 &&
                    ilop != jit::InlineLeafOp::GlobalBitMask &&
                    ilop != jit::InlineLeafOp::OriginalTagEq &&
                    ilop != jit::InlineLeafOp::TagIdEq &&
                    ilop != jit::InlineLeafOp::HasWarWithTagEq &&
                    ilop != jit::InlineLeafOp::HasGovIdEq &&
                    ilop != jit::InlineLeafOp::CountryStaticFlag &&
                    ilop != jit::InlineLeafOp::GlobalStaticFlag &&
                    ilop != jit::InlineLeafOp::StateControlOrOwnStatic)
                    ? (static_cast<const uint8_t*>(ch)[0x58] ? 1u : 0u)
                    : 0u);

            s.cs.scope_mode = sm;
            s.cs.leaf_op = static_cast<uint8_t>(ilop);
            s.cs.exp_and_op = static_cast<uint8_t>(
                (exp_bool & 1u) |
                ((static_cast<uint8_t>(op) & 3u) << 1u) |
                (has_v2 ? 8u : 0u));
            s.cs.byte_off = extra_byte;

            s.js.op = ilop;
            s.js.scope_mode = sm;
            s.js.expected_bool = exp_bool;
            s.js.byte_off = extra_byte;
            if (ilop == jit::InlineLeafOp::GlobalBitMask) {
                uint32_t mask_val = 0;
                std::memcpy(&mask_val, static_cast<const uint8_t*>(ch) + 0x58, 4);
                s.js.field_off = mask_val;
                s.js.fn_ptr = lm.global_or_fn;
            } else if (ilop == jit::InlineLeafOp::OriginalTagEq ||
                       ilop == jit::InlineLeafOp::TagIdEq ||
                       ilop == jit::InlineLeafOp::HasWarWithTagEq ||
                       ilop == jit::InlineLeafOp::StateScopeTagEq ||
                       ilop == jit::InlineLeafOp::StateCoreOfStatic) {
                s.js.field_off = lm.field_off;
                s.js.aux_off = static_cast<uint32_t>(static_tag);
                s.js.byte_off = lm.byte_off;
                s.js.fn_ptr = 0;
            } else if (ilop == jit::InlineLeafOp::HasGovIdEq ||
                       ilop == jit::InlineLeafOp::CountryStaticFlag ||
                       ilop == jit::InlineLeafOp::GlobalStaticFlag ||
                       ilop == jit::InlineLeafOp::StateControlOrOwnStatic) {
                s.js.field_off = extra_field;
                s.js.aux_off = extra_aux;
                s.js.byte_off = extra_byte;
                s.js.fn_ptr = 0;
            } else if (ilop == jit::InlineLeafOp::GameRuleConst) {
                s.js.node_ptr = extra_node;
                s.js.fn_ptr = extra_fn;
                s.js.field_off = extra_field;
                s.js.expected_bool = extra_exp;
            } else if (ilop == jit::InlineLeafOp::VirtualV22) {
                s.js.node_ptr = reinterpret_cast<uintptr_t>(ch);
                s.js.fn_ptr = cv22;
            } else {
                s.js.field_off = lm.field_off;
                s.js.aux_off = lm.aux_off;
                s.js.fn_ptr = lm.global_or_fn;
            }

            if (sm != static_cast<uint8_t>(FlatScopeMode::CallV3) && !has_v2) {
                s.jit_ok = true;
            } else {
                all_jit_ok = false;
            }
            next_pc = si;
        }
        return next_pc;
    };

    const uint16_t entry = emit_node(emit_node, root, static_cast<int>(root_kind),
                                     kPcTrue, kPcFalse, 0u, child_order, order_len);
    if (entry == 0xFFFDu || step_count == 0u) return false;

    // Never waste the 1 MiB compact pool on 1-level virtual-only plans!
    if (require_useful && !has_inline && !has_nested) return false;

    CompactPlanHeader* plan = pool.Alloc(step_count);
    if (!plan) return false;
    plan->root = root;
    plan->children_ptr = root_children;
    plan->jit_slot = 0u;
    uint8_t flags = static_cast<uint8_t>(root_kind & kPfKindMask);
    if (max_depth >= 2u) flags |= kPfMultiLevel;
    if (!has_nested && all_pure && root_count >= 2 && root_count <= static_cast<int32_t>(kPgoMaxLeaves)) {
        flags |= kPfPgoEligible;
    }
    if (child_order != nullptr) flags |= kPfPgoDone;
    if (!has_nested && all_jit_ok && root_count >= 1 && root_count <= static_cast<int32_t>(kPgoMaxLeaves)) {
        flags |= kPfJitEligible;
    }
    if (has_inline) flags |= kPfHasInline;
    plan->kind_flags = flags;
    plan->step_count = step_count;
    plan->child_count = static_cast<uint8_t>(root_count);
    plan->entry_pc = static_cast<uint8_t>(entry);

    CompactStep* dst = PlanSteps(plan);
    for (uint8_t i = 0; i < step_count; ++i) dst[i] = tmp[i].cs;

    if (out_jit_specs && (flags & kPfJitEligible)) {
        const uint8_t n = static_cast<uint8_t>(root_count);
        for (uint8_t i = 0; i < n; ++i) {
            out_jit_specs[i] = tmp[n - 1u - i].js;
        }
        // Static inline-first hoisting for pure 1-level chains: check zero-cost inline
        // leaves before any VirtualV22 indirect call to maximize short-circuit speed!
        if (!has_nested && all_pure && has_inline && child_order == nullptr && n >= 2u) {
            jit::JitLeafSpec reordered[kPgoMaxLeaves]{};
            uint8_t widx = 0;
            for (uint8_t i = 0; i < n; ++i) {
                if (jit::IsInlineLeafOp(out_jit_specs[i].op)) reordered[widx++] = out_jit_specs[i];
            }
            for (uint8_t i = 0; i < n; ++i) {
                if (!jit::IsInlineLeafOp(out_jit_specs[i].op)) reordered[widx++] = out_jit_specs[i];
            }
            for (uint8_t i = 0; i < n; ++i) out_jit_specs[i] = reordered[i];
        }
        out_jit_count = n;
    }
    out_plan = plan;
    return true;
}

inline uint8_t EvalCompactStepLeaf(const CompactStep& st, void* scope) noexcept {
    const uint8_t sm = st.scope_mode;
    if (sm == static_cast<uint8_t>(FlatScopeMode::AlwaysValid)) [[likely]] {
        return reinterpret_cast<FnTrigEval2>(st.fn_ptr)(st.node, scope);
    }
    if (sm == static_cast<uint8_t>(FlatScopeMode::CountryPos8)) {
        int32_t id = 0;
        std::memcpy(&id, static_cast<const uint8_t*>(scope) + 0x08, 4);
        if (id > 0) return reinterpret_cast<FnTrigEval2>(st.fn_ptr)(st.node, scope);
    } else if (sm == static_cast<uint8_t>(FlatScopeMode::StatePosA8)) {
        int32_t sid = 0;
        std::memcpy(&sid, static_cast<const uint8_t*>(scope) + 0xA8, 4);
        if (sid > 0) return reinterpret_cast<FnTrigEval2>(st.fn_ptr)(st.node, scope);
    }
    auto** vt = *reinterpret_cast<void***>(st.node);
    return reinterpret_cast<FnTrigEval2>(vt[3])(st.node, scope);
}

inline uint8_t EvalCompactPlan(const CompactPlanHeader* plan, void* scope,
                               PgoScratchEntry* pgo, uint32_t& out_virt_evals) noexcept {
    out_virt_evals = 0;
    const CompactStep* steps = PlanSteps(plan);
    uint16_t pc = plan->entry_pc;
    while (pc < kPcFalse) {
        const CompactStep& st = steps[pc];
        uint8_t res = EvalCompactStepLeaf(st, scope) ? 1u : 0u;
        ++out_virt_evals;
        if (st.exp_and_op & 8u) {
            const uint8_t pop = (st.exp_and_op >> 1u) & 3u;
            const bool would_stop = (pop == 0u) ? (res == 0u) : (res != 0u);
            auto** vt = *reinterpret_cast<void***>(st.node);
            if (would_stop && reinterpret_cast<FnTrigBool1>(vt[2])(st.node)) {
                res = (pop == 0u) ? 1u : 0u;
            }
        }
        const uint16_t next_pc = res ? st.yes_pc : st.no_pc;
        if (pgo && pc < kPgoMaxLeaves) [[unlikely]] {
            ++pgo->evals[pc];
            if (next_pc >= kPcFalse) ++pgo->stops[pc];
        }
        pc = next_pc;
    }
    return (pc == kPcTrue) ? 1u : 0u;
}

bool ComputePgoOrderCompact(const CompactPlanHeader* plan,
                            const PgoScratchEntry& pgo,
                            uint8_t (&out_order)[kPgoMaxLeaves],
                            uint8_t& out_len) noexcept {
    if (!(plan->kind_flags & kPfPgoEligible) || (plan->kind_flags & kPfPgoDone) || pgo.tainted) return false;
    const uint8_t n = plan->child_count;
    if (n < 2u || n > kPgoMaxLeaves || plan->step_count != n) return false;
    const CompactStep* steps = PlanSteps(plan);

    struct Item { uint8_t orig_idx; uint32_t score; bool is_inline; };
    Item items[kPgoMaxLeaves]{};
    bool any_data = false;
    for (uint8_t i = 0; i < n; ++i) {
        const uint8_t si = static_cast<uint8_t>(n - 1u - i);
        const uint32_t ev = pgo.evals[si];
        const uint32_t st = pgo.stops[si];
        const bool is_inl = jit::IsInlineLeafOp(static_cast<jit::InlineLeafOp>(steps[si].leaf_op));
        const uint32_t stop_pm = (ev >= 4u) ? ((st * 1000u) / ev) : 0u;
        if (ev >= 4u) any_data = true;
        const uint32_t score = is_inl ? (100u + stop_pm * 4u) : stop_pm;
        items[i] = {i, score, is_inl};
    }
    if (!any_data) return false;

    const uint32_t head_score = items[0].score;
    uint32_t best_score = head_score;
    for (uint8_t i = 1; i < n; ++i) {
        if (items[i].score > best_score) best_score = items[i].score;
    }
    if (best_score < head_score + 100u) return false;

    for (uint8_t i = 1; i < n; ++i) {
        const Item key = items[i];
        int j = static_cast<int>(i) - 1;
        while (j >= 0 && items[j].score < key.score) {
            items[j + 1] = items[j];
            --j;
        }
        items[j + 1] = key;
    }
    bool changed = false;
    for (uint8_t i = 0; i < n; ++i) {
        out_order[i] = items[i].orig_idx;
        if (items[i].orig_idx != i) changed = true;
    }
    if (!changed) return false;
    out_len = n;
    return true;
}

} // namespace

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
namespace {

using FnTrigEval      = uint8_t(__fastcall*)(void* trig, void* scope);
using FnScriptValEval = int64_t*(__fastcall*)(const void* self, int64_t* out_val, void* scope, void* a4);

FnTrigEval      g_orig_and_eval = nullptr;
FnTrigEval      g_orig_or_eval  = nullptr;
FnTrigEval      g_orig_nor_eval = nullptr;
FnScriptValEval g_orig_sv_eval  = nullptr;

// bit0=and, bit1=or, bit2=nor, bit3=script_val, bit4=flat, bit5=pgo, bit6=jit, bit7=leaf_inline
std::atomic<uint32_t> g_trig_mask{0};
std::atomic<uint32_t> g_trig_hooked{0};
std::atomic<bool>     g_trig_verify{false};
std::atomic<bool>     g_trig_bench_diag{false};
inline bool ShouldRecordTriggerStats() noexcept {
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
    return g_trig_bench_diag.load(std::memory_order_relaxed) || perf::Enabled();
#else
    return g_trig_bench_diag.load(std::memory_order_relaxed);
#endif
}
inline void IncStat(std::atomic<uint64_t>& c) noexcept {
    c.store(c.load(std::memory_order_relaxed) + 1u, std::memory_order_relaxed);
}
inline void AddStat(std::atomic<uint64_t>& c, uint64_t delta) noexcept {
    if (delta) c.store(c.load(std::memory_order_relaxed) + delta, std::memory_order_relaxed);
}

std::atomic<bool>     g_kind_tripped[6]{}; // 0=and,1=or,2=nor,3=script_val,4=flat_pgo,5=jit
std::atomic<uint32_t> g_kind_canary_ok[6]{};
std::atomic<bool>     g_leaf_disabled[jit::kInlineLeafOpCount]{};
std::atomic<uint32_t> g_leaf_types_seen_mask{0};

FlatRuntimeEnv                         g_flat_env{};
// Triggers 5.2: 2-way set-associative 64 KiB HotJit table (16B * 2 ways * 2048 buckets)
struct alignas(16) HotJitSlot {
    std::atomic<uintptr_t> root{0};
    jit::JitTriggerFn      fn{nullptr};
};
static_assert(sizeof(HotJitSlot) == 16);
struct alignas(32) HotJitBucket {
    HotJitSlot ways[2]{};
};
static_assert(sizeof(HotJitBucket) == 32);
std::atomic<uint32_t> g_sv_ttl_hours{1u};
HotJitBucket                           g_hot_jit[kHotJitBuckets]{};
// Parallel per-slot parity counter (keeps HotJitBucket at exact 32B cache line!).
std::atomic<uint8_t>                   g_hot_jit_canary_ok[kHotJitBuckets][2]{};
TaggedHotCountSlot                     g_hot_counts_v4[kHotCountSlots]{};
std::atomic<bool>                      g_jit_arena_full{false};
std::atomic<uint64_t>                  g_last_flush_hour{0};
std::atomic<uint64_t>                  g_flattened_trees_pub{0};
std::atomic<uint64_t>                  g_multi_lvl_pub{0};
std::atomic<uint64_t>                  g_jit_code_bytes_pub{0};
std::atomic<uint64_t>                  g_rej_slot_coll_pub{0};
std::atomic<uint64_t>                  g_rej_arena_full_pub{0};

struct PgoWarmupSlot {
    std::atomic<uint8_t>   state{0}; // 0=free, 1=warming, 2=building
    std::atomic<uint8_t>   busy{0};  // 1 while a thread reads/updates warmup arrays
    uint8_t                kind{0};
    uint8_t                step_count{0};
    uint8_t                calls{0};
    uint8_t                has_inline{0};
    uint8_t                multi_lvl{0};
    uint8_t                pad[1]{};
    std::atomic<uintptr_t> root{0};
    std::atomic<void**>    children_ptr{nullptr};
    std::atomic<uint32_t>  child_count{0};
    size_t                 hot_slot{0};
    uint32_t               evals[kPgoMaxLeaves]{};
    uint32_t               stops[kPgoMaxLeaves]{};
    jit::JitLeafSpec       specs[kPgoMaxLeaves]{};
    uintptr_t              orig_nodes[kPgoMaxLeaves]{};
    uintptr_t              orig_v22[kPgoMaxLeaves]{};
    uintptr_t              orig_v3[kPgoMaxLeaves]{};
};
PgoWarmupSlot                          g_pgo_warmup[kPgoWarmupPoolSlots]{};
std::atomic<uint8_t>                   g_pgo_active_count{0};
std::atomic<uint32_t>                  g_pgo_reorders_pub{0};
std::atomic<uint32_t>                  g_hot_plans_pub{0};

std::mutex            g_flat_build_mu;
std::mutex            g_jit_mu;
jit::StrictWxJitArena g_jit_arena;
std::atomic<uint32_t> g_jit_stubs_published{0};
std::atomic<uint32_t> g_jit_bytes_pub{0};
std::atomic<uint32_t> g_flat_warmup_evals_pub{0};

LeafMetaEntry g_leaf_meta_cache[kRttiCacheSlots]{};
uintptr_t     g_hoi4_base_trig = 0;

bool IsLeafOpDisabled(jit::InlineLeafOp op) noexcept {
    const auto i = static_cast<size_t>(op);
    return i >= jit::kInlineLeafOpCount || g_leaf_disabled[i].load(std::memory_order_relaxed);
}

uintptr_t ReadRipDisp32(uintptr_t insn_addr, size_t disp_off, size_t insn_len) noexcept {
    int32_t disp = 0;
    std::memcpy(&disp, reinterpret_cast<const void*>(insn_addr + disp_off), 4);
    return insn_addr + insn_len + static_cast<int64_t>(disp);
}

void DecodeGameStateOffsetsFromGetCountry(uintptr_t get_ctry) noexcept {
    if (g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_countries && g_flat_env.jit_env.off_gs_tag_table) return;
    if (!sig::IsReadableRange(get_ctry, 0x130)) return;
    const auto* gc = reinterpret_cast<const uint8_t*>(get_ctry);
    // Verified hoi4.exe 0xC0BA87:
    //   +0x00: 83 3B 00          cmp dword ptr [rbx], 0
    //   +0x03: 48 8B 3D disp32   mov rdi, [rip+p_gamestate_ptr]
    //   +0x13: E8 rel32          call tag_to_idx
    //   +0x20: 48 8B 87 disp32   mov rax, [rdi+off_gs_countries]
    for (size_t i = 0; i + 0x28 <= 0x128; ++i) {
        if (gc[i]==0x83 && gc[i+1]==0x3B && gc[i+2]==0x00 &&
            gc[i+3]==0x48 && gc[i+4]==0x8B && gc[i+5]==0x3D &&
            gc[i+0x13]==0xE8 &&
            gc[i+0x20]==0x48 && gc[i+0x21]==0x8B && gc[i+0x22]==0x87) {
            const uintptr_t p_gs = ReadRipDisp32(get_ctry + i + 3, 3, 7);
            uint32_t off_ctry = 0;
            std::memcpy(&off_ctry, gc + i + 0x23, 4);
            const uintptr_t lookup_fn = ReadRipDisp32(get_ctry + i + 0x13, 1, 5);
            if (sig::IsReadableRange(lookup_fn, 0xD0)) {
                const auto* lf = reinterpret_cast<const uint8_t*>(lookup_fn);
                // Verified 0xC0C5DE is at offset +0xAE inside tag_to_idx (0xC0C530); need j+0x12 <= 0xC8!
                for (size_t j = 0; j + 0x12 <= 0xC8; ++j) {
                    if (lf[j]==0x48 && lf[j+1]==0x8B && lf[j+2]==0x0D &&
                        lf[j+7]==0x48 && lf[j+8]==0x63 && lf[j+9]==0x13 &&
                        lf[j+10]==0x48 && lf[j+11]==0x8B && lf[j+12]==0x81) {
                        uint32_t off_tag = 0;
                        std::memcpy(&off_tag, lf + j + 13, 4);
                        g_flat_env.jit_env.p_gamestate_ptr = p_gs;
                        g_flat_env.jit_env.off_gs_countries = off_ctry;
                        g_flat_env.jit_env.off_gs_tag_table = off_tag;
                        return;
                    }
                }
            }
        }
    }
}

void TryDecodeGameStateOffsetsFromCountryLeaf(uintptr_t v22_addr, uintptr_t& out_get_country) noexcept {
    if (!sig::IsReadableRange(v22_addr, 0x30)) return;
    const auto* b = reinterpret_cast<const uint8_t*>(v22_addr);
    if (!(b[0]==0x40 && b[1]==0x53 && b[2]==0x48 && b[3]==0x83 && b[4]==0xEC && b[5]==0x20 &&
          b[9]==0x48 && b[10]==0x8D && b[11]==0x4A && b[12]==0x08 && b[13]==0xE8)) return;
    const uintptr_t get_ctry = ReadRipDisp32(v22_addr + 13, 1, 5);
    out_get_country = get_ctry;
    DecodeGameStateOffsetsFromGetCountry(get_ctry);
}

void ClassifyInlineLeafStructural(const char* name, size_t len, uintptr_t v22, LeafMetaEntry& out) noexcept {
    out.op = jit::InlineLeafOp::VirtualV22;
    if (!v22 || !sig::IsReadableRange(v22, 0x40)) return;
    const auto* b = reinterpret_cast<const uint8_t*>(v22);
    const char* s = name;
    size_t n = len;
    if (StartsWithCStr(s, n, ".?AVC"))     { s += 5; n -= 5; }
    else if (StartsWithCStr(s, n, ".?AV")) { s += 4; n -= 4; }
    else return;
    auto eq_name = [&](const char* target) -> bool {
        const size_t tn = std::strlen(target);
        return n == tn && std::memcmp(s, target, tn) == 0;
    };

    if (eq_name("AlwaysTrigger@@")) {
        if (b[0]==0x0F && b[1]==0xB6 && b[2]==0x41 && b[3]==0x58 && b[4]==0xC3) {
            out.op = jit::InlineLeafOp::ConstBool;
            out.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
        }
        return;
    }
    if (eq_name("HasDLCTrigger@@")) {
        if (b[0]==0x8B && b[1]==0x49 && b[2]==0x58 && b[10]==0xE9) {
            const uintptr_t cal = ReadRipDisp32(v22 + 10, 1, 5);
            if (sig::IsReadableRange(cal, 14)) {
                const auto* c = reinterpret_cast<const uint8_t*>(cal);
                if (c[0]==0x8B && c[1]==0x05 && c[6]==0x23 && c[7]==0xC1 && c[8]==0x3B && c[9]==0xC1) {
                    out.global_or_fn = ReadRipDisp32(cal, 2, 6);
                    out.op = jit::InlineLeafOp::GlobalBitMask;
                    out.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
                }
            }
        }
        return;
    }
    if (eq_name("IsDebugTrigger@@")) {
        if (b[0]==0x0F && b[1]==0xB6 && b[2]==0x41 && b[3]==0x58 && b[4]==0x38 && b[5]==0x05 &&
            b[10]==0x0F && b[11]==0x94 && b[12]==0xC0 && b[13]==0xC3) {
            out.global_or_fn = ReadRipDisp32(v22 + 4, 2, 6);
            out.op = jit::InlineLeafOp::GlobalByteEq;
            out.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
        }
        return;
    }
    if (eq_name("IsIronmanTrigger@@")) {
        if (b[0]==0x40 && b[1]==0x57 && b[6]==0x80 && b[7]==0x3D && b[12]==0x00 && sig::IsReadableRange(v22, 0x130)) {
            const uintptr_t ovr = ReadRipDisp32(v22 + 6, 2, 7);
            for (size_t i = 0xE0; i + 0x20 <= 0x128; ++i) {
                if (b[i]==0x48 && b[i+1]==0x8B && b[i+2]==0x05 &&
                    b[i+7]==0x0F && b[i+8]==0xB6 && b[i+9]==0x88 &&
                    b[i+14]==0x80 && b[i+15]==0xE1 && b[i+16]==0x01) {
                    const uintptr_t p_gs = ReadRipDisp32(v22 + i, 3, 7);
                    uint32_t off_ir = 0;
                    std::memcpy(&off_ir, b + i + 10, 4);
                    if (!g_flat_env.jit_env.p_gamestate_ptr) g_flat_env.jit_env.p_gamestate_ptr = p_gs;
                    out.global_or_fn = ovr;
                    out.aux_off = off_ir;
                    out.op = jit::InlineLeafOp::IronmanEq;
                    out.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
                    return;
                }
            }
        }
        return;
    }

    uintptr_t get_ctry = 0;
    if (eq_name("IsMajorTrigger@@")) {
        TryDecodeGameStateOffsetsFromCountryLeaf(v22, get_ctry);
        if (get_ctry && b[18]==0x0F && b[19]==0xB6 && b[20]==0x90 && b[25]==0x38 && b[26]==0x53 && b[27]==0x58) {
            std::memcpy(&out.field_off, b + 21, 4);
            out.op = jit::InlineLeafOp::CountryByteEq;
            out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
        }
        return;
    }
    if (eq_name("ExistsTrigger@@")) {
        TryDecodeGameStateOffsetsFromCountryLeaf(v22, get_ctry);
        if (get_ctry && b[18]==0x83 && b[19]==0xB8 && b[24]==0x00 && b[25]==0x0F && b[26]==0x9F && b[27]==0xC0) {
            std::memcpy(&out.field_off, b + 20, 4);
            out.op = jit::InlineLeafOp::CountryI32Gt0Eq;
            out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
        }
        return;
    }
    if (eq_name("HasCapitulatedTrigger@@")) {
        TryDecodeGameStateOffsetsFromCountryLeaf(v22, get_ctry);
        if (get_ctry && b[18]==0x48 && b[19]==0x8B && b[20]==0x90 && b[25]==0x0F && b[26]==0xB6 && b[27]==0x82) {
            uint32_t off_d = 0, off_f = 0;
            std::memcpy(&off_d, b + 21, 4);
            std::memcpy(&off_f, b + 28, 4);
            if (!g_flat_env.jit_env.off_country_diplo) g_flat_env.jit_env.off_country_diplo = off_d;
            if (g_flat_env.jit_env.off_country_diplo == off_d) {
                out.field_off = off_f;
                out.op = jit::InlineLeafOp::DiploByteEq;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
            }
        }
        return;
    }
    if (eq_name("IsGovernmentInExileTrigger@@") || eq_name("IsSubjectTrigger@@")) {
        TryDecodeGameStateOffsetsFromCountryLeaf(v22, get_ctry);
        if (get_ctry && b[18]==0x48 && b[19]==0x8B && b[20]==0x90 && b[25]==0x83 && b[26]==0xBA && b[31]==0x00 &&
            b[32]==0x0F && b[33]==0x9F && b[34]==0xC0) {
            uint32_t off_d = 0, off_f = 0;
            std::memcpy(&off_d, b + 21, 4);
            std::memcpy(&off_f, b + 27, 4);
            if (!g_flat_env.jit_env.off_country_diplo) g_flat_env.jit_env.off_country_diplo = off_d;
            if (g_flat_env.jit_env.off_country_diplo == off_d) {
                out.field_off = off_f;
                out.op = jit::InlineLeafOp::DiploI32Gt0Eq;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
            }
        }
        return;
    }
    if (eq_name("IsInFactionTrigger@@")) {
        TryDecodeGameStateOffsetsFromCountryLeaf(v22, get_ctry);
        if (get_ctry && b[18]==0x48 && b[19]==0x8B && b[20]==0x90 && b[25]==0x48 && b[26]==0x83 && b[27]==0xBA &&
            b[32]==0x00 && b[33]==0x0F && b[34]==0x95 && b[35]==0xC0) {
            uint32_t off_d = 0, off_f = 0;
            std::memcpy(&off_d, b + 21, 4);
            std::memcpy(&off_f, b + 28, 4);
            if (!g_flat_env.jit_env.off_country_diplo) g_flat_env.jit_env.off_country_diplo = off_d;
            if (g_flat_env.jit_env.off_country_diplo == off_d) {
                out.field_off = off_f;
                out.op = jit::InlineLeafOp::DiploPtrNzEq;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
            }
        }
        return;
    }
    if (eq_name("IsPuppetTrigger@@") && sig::IsReadableRange(v22, 0x50)) {
        if (b[0]==0x40 && b[1]==0x53 && b[6]==0x83 && b[7]==0x7A && b[8]==0x08 && b[9]==0x00 &&
            b[0x13]==0xE8 && b[0x18]==0x48 && b[0x19]==0x8B && b[0x1A]==0x90 &&
            b[0x1F]==0x48 && b[0x20]==0x8B && b[0x21]==0x92 &&
            b[0x2B]==0x48 && b[0x2C]==0x8B && b[0x2D]==0x52 &&
            b[0x38]==0x38 && b[0x39]==0x42) {
            uint32_t off_d = 0, off_a = 0;
            std::memcpy(&off_d, b + 0x1B, 4);
            std::memcpy(&off_a, b + 0x22, 4);
            if (!g_flat_env.jit_env.off_country_diplo) g_flat_env.jit_env.off_country_diplo = off_d;
            if (g_flat_env.jit_env.off_country_diplo == off_d && g_flat_env.jit_env.p_gamestate_ptr) {
                out.field_off = off_a;
                out.aux_off = b[0x2E];
                out.byte_off = b[0x3A];
                out.op = jit::InlineLeafOp::DiploPuppetEq;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
            }
        }
        return;
    }
    if (eq_name("HasWarTrigger@@")) {
        TryDecodeGameStateOffsetsFromCountryLeaf(v22, get_ctry);
        if (get_ctry && b[18]==0x33 && b[19]==0xD2 && b[20]==0x48 && b[21]==0x8B && b[22]==0x88 && b[27]==0xE8) {
            uint32_t off_d = 0;
            std::memcpy(&off_d, b + 23, 4);
            const uintptr_t war_fn = ReadRipDisp32(v22 + 27, 1, 5);
            if (!g_flat_env.jit_env.off_country_diplo) g_flat_env.jit_env.off_country_diplo = off_d;
            if (g_flat_env.jit_env.off_country_diplo == off_d && sig::IsReadableRange(war_fn, 0x30)) {
                const auto* w = reinterpret_cast<const uint8_t*>(war_fn);
                if (w[0x0F]==0x83 && w[0x10]==0xB9 && w[0x15]==0x00 &&
                    w[0x1E]==0x48 && w[0x1F]==0x8B && w[0x20]==0x59 &&
                    w[0x22]==0x48 && w[0x23]==0x63 && w[0x24]==0x41) {
                    uint32_t off_flag = 0;
                    std::memcpy(&off_flag, w + 0x11, 4);
                    out.field_off = off_flag;
                    out.aux_off = w[0x25];
                    out.global_or_fn = war_fn;
                    g_flat_env.jit_env.fn_diplo_has_war = war_fn;
                    out.op = jit::InlineLeafOp::DiploHasWarEq;
                    out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
                }
            }
        }
        return;
    }
    if (eq_name("IsCoastalTrigger@@") && sig::IsReadableRange(v22, 0x160)) {
        for (size_t i = 0xE0; i + 0x45 <= 0x158; ++i) {
            if (b[i]==0x48 && b[i+1]==0x63 && b[i+2]==0x86 && b[i+3]==0xA8 &&
                b[i+17]==0x48 && b[i+18]==0x8B && b[i+19]==0x15 &&
                b[i+24]==0x3B && b[i+25]==0x82 &&
                b[i+35]==0x48 && b[i+36]==0x8B && b[i+37]==0x82 &&
                b[i+55]==0x48 && b[i+56]==0x8B && b[i+57]==0x49 &&
                b[i+59]==0x38 && b[i+60]==0x81) {
                const uintptr_t p_gs = ReadRipDisp32(v22 + i + 17, 3, 7);
                uint32_t off_cnt = 0, off_ptr = 0, off_byte = 0;
                std::memcpy(&off_cnt, b + i + 26, 4);
                std::memcpy(&off_ptr, b + i + 38, 4);
                std::memcpy(&off_byte, b + i + 61, 4);
                if (!g_flat_env.jit_env.p_gamestate_ptr) g_flat_env.jit_env.p_gamestate_ptr = p_gs;
                g_flat_env.jit_env.off_gs_states_cnt = off_cnt;
                g_flat_env.jit_env.off_gs_states_ptr = off_ptr;
                out.aux_off = b[i + 58];
                out.field_off = off_byte;
                out.op = jit::InlineLeafOp::StateSubByteEq;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::StatePosA8);
                return;
            }
        }
        return;
    }

    // Echelon 4: REAL Step 0 top-20 leaves (COriginalTagTrigger 18.44%, CTagTrigger 3.82%, CHasWarWithTrigger 0.87%)
    auto decode_tag_remap_from_v23 = [&](uintptr_t vtbl_addr) noexcept {
        if (g_flat_env.p_tag_remap_ptr && g_flat_env.jit_env.off_country_num_states) return;
        if (!vtbl_addr || !sig::IsReadableRange(vtbl_addr, 24 * sizeof(uintptr_t))) return;
        const uintptr_t v23 = reinterpret_cast<uintptr_t>(reinterpret_cast<void**>(vtbl_addr)[23]);
        if (!sig::IsReadableRange(v23, 0x45)) return;
        const auto* v = reinterpret_cast<const uint8_t*>(v23);
        // Find 7-byte `48 8D 8F 70 01 00 00` immediately followed by `E8 rel32` (call 0x140c0c000 at v23+0x3D)
        for (size_t i = 0x20; i + 5 <= 0x44; ++i) {
            if (v[i] == 0xE8 && v[i-7] == 0x48 && v[i-6] == 0x8D && v[i-5] == 0x8F) {
                const uintptr_t fn_res = ReadRipDisp32(v23 + i, 1, 5);
                if (sig::IsReadableRange(fn_res, 0x70)) {
                    const auto* r = reinterpret_cast<const uint8_t*>(fn_res);
                    if (!g_flat_env.p_tag_remap_ptr) {
                        for (size_t j = 0x28; j + 7 <= 0x42; ++j) {
                            if (r[j] == 0x48 && r[j+1] == 0x8B && r[j+2] == 0x0D) {
                                const uintptr_t p_rm = ReadRipDisp32(fn_res + j, 3, 7);
                                if (sig::IsReadableRange(p_rm, 8)) {
                                    g_flat_env.p_tag_remap_ptr = p_rm;
                                    break;
                                }
                            }
                        }
                    }
                    if (!g_flat_env.jit_env.off_country_num_states) {
                        for (size_t j = 0x48; j + 9 <= 0x6F; ++j) {
                            if (r[j] == 0x83 && r[j+1] == 0xB8 && r[j+6] == 0x00 && r[j+7] == 0x0F && r[j+8] == 0x8F) {
                                uint32_t off_ns = 0;
                                std::memcpy(&off_ns, r + j + 2, 4);
                                g_flat_env.jit_env.off_country_num_states = off_ns;
                                break;
                            }
                        }
                    }
                }
                return;
            }
        }
    };

    if (eq_name("OriginalTagTrigger@@") && sig::IsReadableRange(v22, 0x40)) {
        // Verified 0x003FBC30: call get_ctry at +0x1C (E8), call get_orig_tag at +0x24 (E8)
        if (b[0x1C] == 0xE8 && b[0x24] == 0xE8) {
            DecodeGameStateOffsetsFromGetCountry(ReadRipDisp32(v22 + 0x1C, 1, 5));
            const uintptr_t fn_get_orig = ReadRipDisp32(v22 + 0x24, 1, 5);
            if (sig::IsReadableRange(fn_get_orig, 0x14)) {
                const auto* go = reinterpret_cast<const uint8_t*>(fn_get_orig);
                // 48 8D 91 disp32  (lea rdx, [rcx+0x130C])
                if (go[0] == 0x48 && go[1] == 0x8D && go[2] == 0x91 &&
                    go[7] == 0x83 && go[8] == 0x3A && go[9] == 0x00) {
                    uint32_t off_orig = 0;
                    std::memcpy(&off_orig, go + 3, 4);
                    decode_tag_remap_from_v23(out.vtbl);
                    if (g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_tag_table &&
                        g_flat_env.jit_env.off_gs_countries && g_flat_env.jit_env.off_country_num_states &&
                        g_flat_env.p_tag_remap_ptr) {
                        out.field_off = off_orig;
                        out.op = jit::InlineLeafOp::OriginalTagEq;
                        out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
                    }
                }
            }
        }
        return;
    }
    if (eq_name("TagTrigger@@") && sig::IsReadableRange(v22, 0x40)) {
        // Verified 0x003FD190: checks [scope+0x60], [scope+0x50], [scope+0x08] vs target_tag
        if (b[0x26] == 0x48 && b[0x27] == 0x8B && b[0x28] == 0x43 && b[0x29] == 0x60) {
            decode_tag_remap_from_v23(out.vtbl);
            if (g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_tag_table &&
                g_flat_env.jit_env.off_gs_countries && g_flat_env.jit_env.off_country_num_states &&
                g_flat_env.p_tag_remap_ptr) {
                out.op = jit::InlineLeafOp::TagIdEq;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
            }
        }
        return;
    }
    if (eq_name("HasWarWithTrigger@@") && sig::IsReadableRange(v22, 0x68)) {
        // Verified 0x003F87D0: call get_ctry at +0x25, [rcx+0x2E8] != 0 && *(u8*)(rax+0x49) == 0
        if (b[0x25] == 0xE8) {
            DecodeGameStateOffsetsFromGetCountry(ReadRipDisp32(v22 + 0x25, 1, 5));
        }
        if (b[0x2F] == 0x48 && b[0x30] == 0x8B && b[0x31] == 0x98 &&
            b[0x51] == 0x48 && b[0x52] == 0x8B && b[0x53] == 0x81 &&
            b[0x5D] == 0x80 && b[0x5E] == 0x78) {
            uint32_t off_d = 0, off_sub = 0;
            std::memcpy(&off_d, b + 0x32, 4);
            std::memcpy(&off_sub, b + 0x54, 4);
            decode_tag_remap_from_v23(out.vtbl);
            if (!g_flat_env.jit_env.off_country_diplo) g_flat_env.jit_env.off_country_diplo = off_d;
            if (g_flat_env.jit_env.off_country_diplo == off_d &&
                g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_tag_table &&
                g_flat_env.jit_env.off_gs_countries && g_flat_env.jit_env.off_country_num_states &&
                g_flat_env.p_tag_remap_ptr) {
                out.field_off = off_sub;
                out.byte_off = b[0x5F];
                out.op = jit::InlineLeafOp::HasWarWithTagEq;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
            }
        }
        return;
    }
    // Triggers 4.0: 5 newly verified real Top-15 leaves!
    if (eq_name("HasGameRuleTrigger@@") && sig::IsReadableRange(v22, 0x130)) {
        if (g_flat_env.jit_env.p_gamestate_ptr) {
            out.op = jit::InlineLeafOp::GameRuleConst;
            out.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
        }
        return;
    }
    if (eq_name("HasGovernmentTrigger@@") && sig::IsReadableRange(v22, 0x46)) {
        if (b[0x1D] == 0xE8) {
            DecodeGameStateOffsetsFromGetCountry(ReadRipDisp32(v22 + 0x1D, 1, 5));
        }
        if (b[0x2A] == 0x48 && b[0x2B] == 0x8B && b[0x2C] == 0x88 &&
            b[0x31] == 0x48 && b[0x32] == 0x8B && b[0x33] == 0x41 && b[0x34] == 0x18 &&
            g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_tag_table &&
            g_flat_env.jit_env.off_gs_countries) {
            out.op = jit::InlineLeafOp::HasGovIdEq;
            out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
        }
        return;
    }
    if (eq_name("CountryFlagTrigger@@") && sig::IsReadableRange(v22, 0x45)) {
        if (b[0x21] == 0xE8) {
            DecodeGameStateOffsetsFromGetCountry(ReadRipDisp32(v22 + 0x21, 1, 5));
        }
        if (b[0x2A] == 0x48 && b[0x2B] == 0x8B && b[0x2C] == 0x88 &&
            g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_tag_table &&
            g_flat_env.jit_env.off_gs_countries) {
            out.op = jit::InlineLeafOp::CountryStaticFlag;
            out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
        }
        return;
    }
    if (eq_name("GlobalFlagTrigger@@") && sig::IsReadableRange(v22, 0x130)) {
        if (g_flat_env.jit_env.p_gamestate_ptr) {
            out.op = jit::InlineLeafOp::GlobalStaticFlag;
            out.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
        }
        return;
    }
    if ((eq_name("ControlsStateTrigger@@") || eq_name("OwnsStateTrigger@@")) && sig::IsReadableRange(v22, 0x40)) {
        if ((!g_flat_env.jit_env.off_gs_states_ptr || !g_flat_env.jit_env.off_gs_states_cnt) &&
            out.vtbl && sig::IsReadableRange(out.vtbl, 24 * sizeof(uintptr_t))) {
            const uintptr_t v23 = reinterpret_cast<uintptr_t>(reinterpret_cast<void**>(out.vtbl)[23]);
            if (sig::IsReadableRange(v23, 0x150)) {
                const auto* vv = reinterpret_cast<const uint8_t*>(v23);
                for (size_t i = 0x120; i + 7 <= 0x14C; ++i) {
                    if (!g_flat_env.jit_env.off_gs_states_cnt &&
                        vv[i] == 0x3B && vv[i + 1] == 0x98) {
                        uint32_t off_cnt = 0;
                        std::memcpy(&off_cnt, vv + i + 2, 4);
                        if (off_cnt > 0 && off_cnt < 0x10000u) {
                            g_flat_env.jit_env.off_gs_states_cnt = off_cnt;
                        }
                    }
                    if (!g_flat_env.jit_env.off_gs_states_ptr &&
                        vv[i] == 0x48 && vv[i + 1] == 0x8B && vv[i + 2] == 0x80) {
                        uint32_t off_ptr = 0;
                        std::memcpy(&off_ptr, vv + i + 3, 4);
                        if (off_ptr > 0 && off_ptr < 0x10000u) {
                            g_flat_env.jit_env.off_gs_states_ptr = off_ptr;
                        }
                    }
                }
            }
        }
        if (b[0x1A] == 0x48 && b[0x1B] == 0x8D && b[0x1C] == 0x88 &&
            g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_tag_table &&
            g_flat_env.jit_env.off_gs_states_ptr && g_flat_env.jit_env.off_gs_states_cnt) {
            uint32_t off_st = 0;
            std::memcpy(&off_st, b + 0x1D, 4);
            if (off_st == 0xCCu || off_st == 0xC8u) {
                out.field_off = off_st;
                out.op = jit::InlineLeafOp::StateControlOrOwnStatic;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
            }
        }
        return;
    }
    // Comprehensive 3-Pillar Pass: 3 new hot inline leaves (CIsAI, CIsControlledBy/OwnedBy, CIsCoreOf)
    if (eq_name("IsAITrigger@@") && sig::IsReadableRange(v22, 0x170)) {
        for (size_t i = 0x100; i + 16 <= 0x168; ++i) {
            if (b[i] == 0x48 && b[i + 1] == 0x8D && b[i + 2] == 0x56 && b[i + 3] == 0x08 && b[i + 4] == 0xE8) {
                const uintptr_t fn_ai = ReadRipDisp32(v22 + i + 4, 1, 5);
                uintptr_t p_gs = 0, p_obs = 0;
                if (i >= 7 && b[i - 7] == 0x48 && b[i - 6] == 0x8B && b[i - 5] == 0x0D) {
                    p_gs = ReadRipDisp32(v22 + i - 7, 3, 7);
                }
                for (size_t j = i + 9; j + 6 <= i + 32 && j + 6 <= 0x170; ++j) {
                    if (b[j] == 0x38 && b[j + 1] == 0x05) {
                        p_obs = ReadRipDisp32(v22 + j, 2, 6);
                        break;
                    }
                }
                if (p_gs && !g_flat_env.jit_env.p_gamestate_ptr) g_flat_env.jit_env.p_gamestate_ptr = p_gs;
                if (fn_ai && g_flat_env.jit_env.p_gamestate_ptr) {
                    g_flat_env.jit_env.fn_is_ai = fn_ai;
                    if (p_obs) g_flat_env.jit_env.p_observer_flag = p_obs;
                    out.op = jit::InlineLeafOp::IsAiEq;
                    out.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
                }
                return;
            }
        }
        return;
    }
    if ((eq_name("IsControlledByTrigger@@") || eq_name("IsOwnedByTrigger@@")) && sig::IsReadableRange(v22, 0x160)) {
        if (g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_tag_table &&
            g_flat_env.jit_env.off_gs_states_ptr && g_flat_env.jit_env.off_gs_states_cnt) {
            for (size_t i = 0xE0; i + 0x3A <= 0x158; ++i) {
                if (b[i] == 0x48 && b[i + 1] == 0x63 && (b[i + 2] == 0x83 || b[i + 2] == 0x86) &&
                    b[i + 3] == 0xA8 && b[i + 4] == 0x00 && b[i + 5] == 0x00 && b[i + 6] == 0x00) {
                    for (size_t j = i + 0x20; j + 6 <= i + 0x38 && j + 6 <= 0x160; ++j) {
                        if (b[j] == 0x8B && b[j + 1] == 0x80) {
                            uint32_t off_st = 0;
                            std::memcpy(&off_st, b + j + 2, 4);
                            if (off_st == 0xCCu || off_st == 0xC8u) {
                                out.field_off = off_st;
                                out.op = jit::InlineLeafOp::StateScopeTagEq;
                                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::StatePosA8);
                                return;
                            }
                        }
                    }
                }
            }
        }
        return;
    }
    if (eq_name("IsCoreOfTrigger@@") && sig::IsReadableRange(v22, 0x190)) {
        if (g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.jit_env.off_gs_tag_table &&
            g_flat_env.jit_env.off_gs_states_ptr && g_flat_env.jit_env.off_gs_states_cnt) {
            bool has_a8 = false, has_bc = false, has_b0 = false;
            for (size_t i = 0xF0; i + 7 <= 0x188; ++i) {
                if (!has_a8 && b[i] == 0x48 && b[i + 1] == 0x63 && b[i + 2] == 0x86 &&
                    b[i + 3] == 0xA8 && b[i + 4] == 0x00 && b[i + 5] == 0x00 && b[i + 6] == 0x00) has_a8 = true;
                if (!has_bc && b[i] == 0x39 && b[i + 1] == 0xBD && b[i + 2] == 0xBC &&
                    b[i + 3] == 0x00 && b[i + 4] == 0x00 && b[i + 5] == 0x00) has_bc = true;
                if (!has_b0 && b[i] == 0x48 && b[i + 1] == 0x8B && b[i + 2] == 0x8D &&
                    b[i + 3] == 0xB0 && b[i + 4] == 0x00 && b[i + 5] == 0x00 && b[i + 6] == 0x00) has_b0 = true;
            }
            if (has_a8 && has_bc && has_b0) {
                out.field_off = 0xB0u;
                out.aux_off = 0xBCu;
                out.op = jit::InlineLeafOp::StateCoreOfStatic;
                out.scope_mode = static_cast<uint8_t>(FlatScopeMode::StatePosA8);
            }
        }
        return;
    }
}

bool LookupLeafMetaCached(uintptr_t vtbl, LeafMetaEntry& out, void*) noexcept {
    if (!IsPlausibleFlatPtr(reinterpret_cast<const void*>(vtbl))) return false;
    const size_t idx = static_cast<size_t>(crypto::HashKey64_Sse2(vtbl, 0x51A7u)) & (kRttiCacheSlots - 1u);
    if (g_leaf_meta_cache[idx].vtbl == vtbl) {
        out = g_leaf_meta_cache[idx];
        return true;
    }
    LeafMetaEntry entry{};
    entry.vtbl = vtbl;
    entry.scope_mode = static_cast<uint8_t>(FlatScopeMode::CallV3);

    auto** vt = reinterpret_cast<void**>(vtbl);
    const uintptr_t v14 = reinterpret_cast<uintptr_t>(vt[14]);
    const uintptr_t v22 = reinterpret_cast<uintptr_t>(vt[22]);
    if (sig::IsReadableRange(v14, 6)) {
        const auto* b14 = reinterpret_cast<const uint8_t*>(v14);
        if (b14[0]==0x33 && b14[1]==0xC0 && b14[2]==0xC3) {
            entry.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
            if (!g_flat_env.v14_zero) g_flat_env.v14_zero = v14;
        } else if (b14[0]==0xB8 && b14[1]==0x04 && b14[2]==0x00 && b14[3]==0x00 && b14[4]==0x00 && b14[5]==0xC3) {
            entry.scope_mode = static_cast<uint8_t>(FlatScopeMode::CountryPos8);
            if (!g_flat_env.v14_country) g_flat_env.v14_country = v14;
        } else if (b14[0]==0xB8 && b14[1]==0x02 && b14[2]==0x00 && b14[3]==0x00 && b14[4]==0x00 && b14[5]==0xC3) {
            entry.scope_mode = static_cast<uint8_t>(FlatScopeMode::StatePosA8);
            if (!g_flat_env.v14_state) g_flat_env.v14_state = v14;
        }
    }

    const uintptr_t col_slot = vtbl - 8u;
    if (g_hoi4_base_trig && sig::IsReadableRange(col_slot, 8)) {
        uintptr_t col_ptr = 0;
        std::memcpy(&col_ptr, reinterpret_cast<const void*>(col_slot), 8);
        if (IsPlausibleFlatPtr(reinterpret_cast<const void*>(col_ptr)) && sig::IsReadableRange(col_ptr, 24)) {
            uint32_t sig_val = 0, td_rva = 0;
            std::memcpy(&sig_val, reinterpret_cast<const void*>(col_ptr), 4);
            std::memcpy(&td_rva, reinterpret_cast<const void*>(col_ptr + 12), 4);
            if (sig_val == 1u && td_rva > 0u && td_rva < 0x10000000u) {
                const uintptr_t name_addr = g_hoi4_base_trig + td_rva + 0x10u;
                if (sig::IsReadableRange(name_addr, 64)) {
                    const char* nm = reinterpret_cast<const char*>(name_addr);
                    size_t len = 0;
                    while (len < 63 && nm[len] != '\0') ++len;
                    entry.pure = ClassifyTriggerTypeNamePure(nm, len) ? 1u : 0u;
                    if (!g_flat_env.vtbl_scripted_trig && len == 22 &&
                        std::memcmp(nm, ".?AVCScriptedTrigger@@", 22) == 0) {
                        g_flat_env.vtbl_scripted_trig = vtbl;
                    }
                    if (entry.pure) {
                        ClassifyInlineLeafStructural(nm, len, v22, entry);
                    }
                }
            }
        }
    }
    if (jit::IsInlineLeafOp(entry.op)) {
        g_leaf_types_seen_mask.fetch_or(1u << static_cast<unsigned>(entry.op), std::memory_order_relaxed);
    }
    // Don't poison cache with VirtualV22 before gamestate/tag_remap addresses are discovered
    if (jit::IsInlineLeafOp(entry.op) || (g_flat_env.jit_env.p_gamestate_ptr && g_flat_env.p_tag_remap_ptr)) {
        g_leaf_meta_cache[idx] = entry;
    }
    out = entry;
    return true;
}

void DecodeTriggerDebugFlags(FlatRuntimeEnv& env) noexcept {
    env.log_flag_ptr = nullptr;
    env.trace_flag_ptr = nullptr;
    if (!env.v3_std || !sig::IsReadableRange(env.v3_std, 0x90)) return;
    const auto* p = reinterpret_cast<const uint8_t*>(env.v3_std);
    for (size_t i = 0; i + 7 <= 0x90; ++i) {
        if (p[i]==0x80 && p[i+1]==0x3D && p[i+6]==0x00) {
            const uintptr_t addr = ReadRipDisp32(env.v3_std + i, 2, 7);
            if (sig::IsReadableRange(addr, 1)) {
                env.log_flag_ptr = reinterpret_cast<const uint8_t*>(addr);
                break;
            }
        }
    }
    for (size_t i = 0; i + 5 <= 0x50; ++i) {
        if (p[i] == 0xE8) {
            const uintptr_t callee = ReadRipDisp32(env.v3_std + i, 1, 5);
            if (sig::IsReadableRange(callee, 0x40)) {
                const auto* cp = reinterpret_cast<const uint8_t*>(callee);
                for (size_t j = 0; j + 7 <= 0x40; ++j) {
                    if (cp[j]==0x80 && cp[j+1]==0x3D && cp[j+6]==0x00) {
                        const uintptr_t addr = ReadRipDisp32(callee + j, 2, 7);
                        if (sig::IsReadableRange(addr, 1)) {
                            env.trace_flag_ptr = reinterpret_cast<const uint8_t*>(addr);
                            break;
                        }
                    }
                }
            }
            break;
        }
    }
}

inline bool TriggerDebugFlagsClear() noexcept {
    if (!g_flat_env.log_flag_ptr || !g_flat_env.trace_flag_ptr) return false;
    return (*g_flat_env.log_flag_ptr | *g_flat_env.trace_flag_ptr) == 0u;
}

inline uint32_t FastTrigTid() noexcept {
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

struct alignas(64) LiveTriggerWorkerSlot {
    std::atomic<uint32_t> tid{0};
    uint8_t  in_canary{0};
    uint8_t  sv_depth{0};
    uint8_t  pad[2]{};
    std::atomic<uint64_t> hits{0};
    std::atomic<uint64_t> misses{0};
    std::atomic<uint64_t> bypass_canary{0};
    std::atomic<uint64_t> bypass_tooltip{0};
    std::atomic<uint64_t> bypass_recursion{0};
    std::atomic<uint64_t> bypass_epoch{0};
    std::atomic<uint64_t> bypass_null{0};
    std::atomic<uint64_t> bypass_other{0};
    std::atomic<uint64_t> flattened_trees{0};
    std::atomic<uint64_t> multi_level_flattened{0};
    std::atomic<uint64_t> flat_evals{0};
    std::atomic<uint64_t> pgo_reorders{0};
    std::atomic<uint64_t> jit_evals{0};
    std::atomic<uint64_t> jit_evals_by_kind[3]{};
    std::atomic<uint64_t> direct_orig_bypasses{0};
    std::atomic<uint64_t> inlined_leaf_evals{0};
    std::atomic<uint64_t> virtual_leaf_evals{0};
    std::atomic<uint64_t> rej_cold{0};
    std::atomic<uint64_t> rej_no_inline{0};
    std::atomic<uint64_t> rej_too_big{0};
    std::atomic<uint64_t> rej_callv3{0};
    std::atomic<uint64_t> rej_slot_coll{0};
    std::atomic<uint64_t> rej_arena_full{0};
    LiveScriptValMemo sv_memo{};
};
constexpr size_t kLiveTrigWorkers = 64;
LiveTriggerWorkerSlot g_trig_workers[kLiveTrigWorkers]{};

inline LiveTriggerWorkerSlot* ClaimTriggerWorkerSlow(uint32_t tid) noexcept {
    size_t i = (tid >> 2u) & (kLiveTrigWorkers - 1u);
    for (size_t n = 0; n < kLiveTrigWorkers; ++n, i = (i + 1u) & (kLiveTrigWorkers - 1u)) {
        uint32_t cur = g_trig_workers[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_trig_workers[i];
        if (cur == 0 && g_trig_workers[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed)) {
            return &g_trig_workers[i];
        }
    }
    return nullptr;
}
inline LiveTriggerWorkerSlot* ClaimTriggerWorker() noexcept {
    const uint32_t tid = FastTrigTid();
    if (!tid) [[unlikely]] return nullptr;
    const size_t i = (tid >> 2u) & (kLiveTrigWorkers - 1u);
    if (g_trig_workers[i].tid.load(std::memory_order_relaxed) == tid) [[likely]] return &g_trig_workers[i];
    return ClaimTriggerWorkerSlow(tid);
}

inline size_t HotJitBucketIndex(void* root, uint8_t kind) noexcept {
    const uintptr_t a = reinterpret_cast<uintptr_t>(root);
    return static_cast<size_t>(((a >> 4u) ^ (a >> 17u) ^ (static_cast<uintptr_t>(kind) * 2654435761u))) & (kHotJitBuckets - 1u);
}
inline size_t HotCountIndex(void* root, uint8_t kind) noexcept {
    const uintptr_t a = reinterpret_cast<uintptr_t>(root);
    return static_cast<size_t>(((a >> 4u) ^ (a >> 13u) ^ (static_cast<uintptr_t>(kind) * 40503u))) & (kHotCountSlots - 1u);
}

struct PendingJitPublish {
    size_t    bucket_idx{};
    uintptr_t root{};
    uint8_t   kind{};
    uint8_t   has_inline{};
    uint8_t   multi_lvl{};
    uint8_t   pad{};
    uint32_t  stub_bytes{};
};
PendingJitPublish g_pending_pub[64]{};
uint32_t          g_pending_pub_count{0};
std::atomic<uint32_t> g_pending_pub_count_pub{0};

void PublishJitStubV4(void* cookie, jit::JitTriggerFn fn, void*) noexcept {
    const size_t pi = reinterpret_cast<size_t>(cookie);
    if (pi >= g_pending_pub_count) return;
    const auto& p = g_pending_pub[pi];
    auto& bkt = g_hot_jit[p.bucket_idx];
    for (size_t way = 0u; way < 2u; ++way) {
        const uintptr_t cur = bkt.ways[way].root.load(std::memory_order_relaxed);
        if (cur == 0u || cur == p.root) {
            g_hot_jit_canary_ok[p.bucket_idx][way].store(0u, std::memory_order_relaxed);
            bkt.ways[way].fn = fn;
            bkt.ways[way].root.store(p.root, std::memory_order_release);
            g_jit_stubs_published.fetch_add(1u, std::memory_order_relaxed);
            g_hot_plans_pub.fetch_add(1u, std::memory_order_relaxed);
            g_flattened_trees_pub.fetch_add(1u, std::memory_order_relaxed);
            if (p.multi_lvl) g_multi_lvl_pub.fetch_add(1u, std::memory_order_relaxed);
            g_jit_code_bytes_pub.fetch_add(p.stub_bytes, std::memory_order_relaxed);
            return;
        }
    }
    g_rej_slot_coll_pub.fetch_add(1u, std::memory_order_relaxed);
}

void FlushPendingJitPageLocked() noexcept {
    if (g_jit_arena.PendingCount() == 0u) return;
    g_jit_arena.SealStagingPage(&PublishJitStubV4, nullptr);
    g_pending_pub_count = 0u;
    g_pending_pub_count_pub.store(0u, std::memory_order_release);
    g_jit_bytes_pub.store(static_cast<uint32_t>(g_jit_arena.TotalBytes()), std::memory_order_relaxed);
    if (g_jit_arena.Exhausted() || g_jit_arena.TotalBytes() >= kLiveJitSoftCapBytes) {
        g_jit_arena_full.store(true, std::memory_order_release);
    }
}

bool StageAndPublishJitV4(size_t hot_slot, void* root, uint8_t kind, uint8_t has_inline,
                          uint8_t multi_lvl, const jit::JitLeafSpec* specs, uint8_t n,
                          bool* out_lock_busy = nullptr) noexcept {
    if (out_lock_busy) *out_lock_busy = false;
    if (g_kind_tripped[5].load(std::memory_order_relaxed) || !specs || n == 0u || n > kPgoMaxLeaves) return false;
    std::unique_lock<std::mutex> lk(g_jit_mu, std::try_to_lock);
    if (!lk.owns_lock()) {
        if (out_lock_busy) *out_lock_busy = true;
        return false; // Strictly non-blocking: never stall worker threads on JIT seal!
    }
    if (g_jit_arena.Exhausted() || g_jit_arena.TotalBytes() >= kLiveJitSoftCapBytes) {
        FlushPendingJitPageLocked();
        g_jit_arena_full.store(true, std::memory_order_release);
        return false;
    }
    if (g_pending_pub_count >= 64u) FlushPendingJitPageLocked();
    if (g_jit_arena.Exhausted() || g_jit_arena.TotalBytes() >= kLiveJitSoftCapBytes) {
        g_jit_arena_full.store(true, std::memory_order_release);
        return false;
    }
    size_t pi = g_pending_pub_count;
    size_t off = 0, stub_len = 0;
    if (!g_jit_arena.StageCompactStub(static_cast<jit::TriggerChainOp>(kind),
                                      specs, n, g_flat_env.jit_env,
                                      reinterpret_cast<void*>(pi), off, &stub_len)) {
        FlushPendingJitPageLocked();
        if (g_jit_arena.Exhausted() || g_jit_arena.TotalBytes() >= kLiveJitSoftCapBytes) {
            g_jit_arena_full.store(true, std::memory_order_release);
            return false;
        }
        pi = 0u;
        if (!g_jit_arena.StageCompactStub(static_cast<jit::TriggerChainOp>(kind),
                                          specs, n, g_flat_env.jit_env,
                                          reinterpret_cast<void*>(pi), off, &stub_len)) return false;
    }
    const uintptr_t tagged_root = reinterpret_cast<uintptr_t>(root) | static_cast<uintptr_t>(kind & 3u);
    g_pending_pub[pi] = {hot_slot, tagged_root, kind, has_inline, multi_lvl, 0u, static_cast<uint32_t>(stub_len)};
    g_pending_pub_count = static_cast<uint32_t>(pi + 1u);
    g_pending_pub_count_pub.store(g_pending_pub_count, std::memory_order_release);
    if (g_jit_arena.PendingCount() >= kJitBatchSealSize || g_jit_arena.StagingUsed() >= 3600u) {
        FlushPendingJitPageLocked();
    } else {
        g_jit_bytes_pub.store(static_cast<uint32_t>(g_jit_arena.TotalBytes()), std::memory_order_relaxed);
    }
    return true;
}

bool BuildV4JitCandidate(void* root, void* scope, uint8_t kind, bool use_inline,
                        jit::JitLeafSpec (&out_specs)[kPgoMaxLeaves],
                        uintptr_t (&out_nodes)[kPgoMaxLeaves],
                        uintptr_t (&out_v22)[kPgoMaxLeaves],
                        uintptr_t (&out_v3)[kPgoMaxLeaves],
                        uint8_t& out_count, bool& out_has_inline, bool& out_all_pure,
                        bool& out_multi_lvl, TrigRejectReason& out_rej) noexcept {
    out_count = 0;
    out_has_inline = false;
    out_all_pure = true;
    out_multi_lvl = false;
    out_rej = TrigRejectReason::None;

    void* flat_leaves[kPgoMaxLeaves]{};
    uint8_t flat_n = 0;
    uintptr_t ancestors[4]{};

    auto collect = [&](auto&& self, void* node, unsigned depth) -> bool {
        if (depth >= 4u) { out_rej = TrigRejectReason::TooBig; return false; }
        if (!IsPlausibleFlatPtr(node)) { out_rej = TrigRejectReason::CallV3OrV2; return false; }
        const uintptr_t na = reinterpret_cast<uintptr_t>(node);
        for (unsigned d = 0; d < depth; ++d) {
            if (ancestors[d] == na) { out_rej = TrigRejectReason::TooBig; return false; }
        }
        ancestors[depth] = na;
        void** children = nullptr;
        int32_t count = 0;
        std::memcpy(&children, static_cast<const uint8_t*>(node) + 0x08, 8);
        std::memcpy(&count, static_cast<const uint8_t*>(node) + 0x14, 4);
        if (count < 0 || count > static_cast<int32_t>(kPgoMaxLeaves)) { out_rej = TrigRejectReason::TooBig; return false; }
        if (count == 0) return true;
        if (!IsPlausibleFlatPtr(children)) { out_rej = TrigRejectReason::CallV3OrV2; return false; }

        for (int32_t i = 0; i < count; ++i) {
            void* ch = children[i];
            if (!IsPlausibleFlatPtr(ch)) return false;
            uintptr_t cvtbl = 0;
            std::memcpy(&cvtbl, ch, 8);
            if (!IsPlausibleFlatPtr(reinterpret_cast<const void*>(cvtbl))) return false;
            auto** cvt = reinterpret_cast<void**>(cvtbl);
            const uintptr_t cv2  = reinterpret_cast<uintptr_t>(cvt[2]);
            const uintptr_t cv3  = reinterpret_cast<uintptr_t>(cvt[3]);
            const uintptr_t cv14 = reinterpret_cast<uintptr_t>(cvt[14]);

            // Same-op flattening: AND inside AND, OR inside OR, OR inside NOR (De Morgan).
            // NEVER flatten NOR inside NOR: NOR(NOR(a), b) == AND(a, NOT(b)) != NOR(a, b)!
            const int sub_op = IdentifyCompositeOp(g_flat_env, cvtbl);
            const bool compat_sub = (kind == 2u)
                ? (sub_op == 1)
                : (sub_op == static_cast<int>(kind));
            if (compat_sub && cv2 == g_flat_env.v2_false && cv3 == g_flat_env.v3_std &&
                cv14 == g_flat_env.v14_zero && depth + 1u < 4u) {
                out_multi_lvl = true;
                if (!self(self, ch, depth + 1u)) return false;
                continue;
            }
            // Transparent CScriptedTrigger wrapper unfolding (exp==1, inner=compatible composite).
            if (g_flat_env.vtbl_scripted_trig && cvtbl == g_flat_env.vtbl_scripted_trig &&
                depth + 1u < 4u && static_cast<const uint8_t*>(ch)[0x58] == 1u) {
                void* inner = nullptr;
                std::memcpy(&inner, static_cast<const uint8_t*>(ch) + 0x60, 8);
                if (IsPlausibleFlatPtr(inner)) {
                    uintptr_t ivtbl = 0;
                    std::memcpy(&ivtbl, inner, 8);
                    if (IsPlausibleFlatPtr(reinterpret_cast<const void*>(ivtbl))) {
                        auto** ivt = reinterpret_cast<void**>(ivtbl);
                        const int inner_op = IdentifyCompositeOp(g_flat_env, ivtbl);
                        const bool compat_inner = (kind == 2u)
                            ? (inner_op == 1)
                            : (inner_op == static_cast<int>(kind));
                        if (compat_inner &&
                            reinterpret_cast<uintptr_t>(ivt[2]) == g_flat_env.v2_false &&
                            reinterpret_cast<uintptr_t>(ivt[3]) == g_flat_env.v3_std &&
                            reinterpret_cast<uintptr_t>(ivt[14]) == g_flat_env.v14_zero) {
                            out_multi_lvl = true;
                            if (!self(self, inner, depth + 1u)) return false;
                            continue;
                        }
                    }
                }
            }
            if (flat_n >= kPgoMaxLeaves) { out_rej = TrigRejectReason::TooBig; return false; }
            flat_leaves[flat_n++] = ch;
        }
        return true;
    };

    if (!collect(collect, root, 0u) || flat_n == 0u) {
        if (out_rej == TrigRejectReason::None) out_rej = TrigRejectReason::TooBig;
        return false;
    }

    uint8_t v3_cnt = 0u;
    for (uint8_t i = 0; i < flat_n; ++i) {
        void* ch = flat_leaves[i];
        uintptr_t cvtbl = 0;
        std::memcpy(&cvtbl, ch, 8);
        auto** cvt = reinterpret_cast<void**>(cvtbl);
        const uintptr_t cv2  = reinterpret_cast<uintptr_t>(cvt[2]);
        const uintptr_t cv3  = reinterpret_cast<uintptr_t>(cvt[3]);
        const uintptr_t cv14 = reinterpret_cast<uintptr_t>(cvt[14]);
        const uintptr_t cv22 = reinterpret_cast<uintptr_t>(cvt[22]);
        if (cv2 != g_flat_env.v2_false) { out_rej = TrigRejectReason::CallV3OrV2; return false; }
        uint8_t sm = DecodeV14ScopeModeBytes(g_flat_env, cv3, cv14);
        LeafMetaEntry lm{};
        bool pure = false;
        {
            std::lock_guard<std::mutex> mlk(g_flat_build_mu);
            if (LookupLeafMetaCached(cvtbl, lm, nullptr)) {
                pure = lm.pure != 0u;
                if (sm == static_cast<uint8_t>(FlatScopeMode::CallV3) &&
                    lm.scope_mode != static_cast<uint8_t>(FlatScopeMode::CallV3) &&
                    cv3 == g_flat_env.v3_std) {
                    sm = lm.scope_mode;
                }
            }
        }
        jit::InlineLeafOp ilop = jit::InlineLeafOp::VirtualV22;
        if (sm == static_cast<uint8_t>(FlatScopeMode::CallV3)) {
            if (++v3_cnt > 2u) { out_rej = TrigRejectReason::CallV3OrV2; return false; }
            // Allow at most 2 v[3] leaves alongside inline/multi-level leaves (avoids i-cache bloat).
            // Mark out_all_pure=false so PGO preserves exact short-circuit/side-effect order.
            jit::JitLeafSpec& js = out_specs[i];
            js = {};
            js.scope_mode = 0u;
            js.op = jit::InlineLeafOp::VirtualV3;
            js.node_ptr = reinterpret_cast<uintptr_t>(ch);
            js.fn_ptr = cv3;
            out_all_pure = false;
            out_nodes[i] = reinterpret_cast<uintptr_t>(ch);
            out_v22[i] = cv22;
            out_v3[i] = cv3;
            continue;
        }
        if (!pure) out_all_pure = false;

        if (use_inline && jit::IsInlineLeafOp(lm.op) && !IsLeafOpDisabled(lm.op)) {
            ilop = lm.op;
        }
        jit::JitLeafSpec& js = out_specs[i];
        js = {};
        js.scope_mode = sm;
        js.op = ilop;
        js.byte_off = lm.byte_off;
        if (ilop == jit::InlineLeafOp::OriginalTagEq ||
            ilop == jit::InlineLeafOp::TagIdEq ||
            ilop == jit::InlineLeafOp::HasWarWithTagEq ||
            ilop == jit::InlineLeafOp::StateScopeTagEq ||
            ilop == jit::InlineLeafOp::StateCoreOfStatic) {
            const int32_t stg = ResolveStaticTagTarget(g_flat_env, ch);
            if (stg > 0) {
                js.field_off = lm.field_off;
                js.aux_off = static_cast<uint32_t>(stg);
            } else {
                ilop = jit::InlineLeafOp::VirtualV22;
            }
        } else if (ilop == jit::InlineLeafOp::HasGovIdEq) {
            void* ip = nullptr;
            std::memcpy(&ip, static_cast<const uint8_t*>(ch) + 0x58, 8);
            if (IsPlausibleFlatPtr(ip)) {
                int32_t iid = 0;
                std::memcpy(&iid, static_cast<const uint8_t*>(ip) + 0x08, 4);
                js.aux_off = static_cast<uint32_t>(iid);
            } else {
                ilop = jit::InlineLeafOp::VirtualV22;
            }
        } else if (ilop == jit::InlineLeafOp::CountryStaticFlag ||
                   ilop == jit::InlineLeafOp::GlobalStaticFlag) {
            uint64_t dyn_ptr = 0;
            int32_t date_op = 0, days_op = 0, val_op = 0, val_cmp = 0, flag_id = 0;
            std::memcpy(&dyn_ptr, static_cast<const uint8_t*>(ch) + 0x68, 8);
            std::memcpy(&flag_id, static_cast<const uint8_t*>(ch) + 0x78, 4);
            std::memcpy(&val_cmp, static_cast<const uint8_t*>(ch) + 0x7C, 4);
            std::memcpy(&val_op,  static_cast<const uint8_t*>(ch) + 0x80, 4);
            std::memcpy(&date_op, static_cast<const uint8_t*>(ch) + 0xA0, 4);
            std::memcpy(&days_op, static_cast<const uint8_t*>(ch) + 0xA8, 4);
            if (dyn_ptr == 0u && flag_id > 0 &&
                date_op != 0x1D3 && date_op != 0x1D4 &&
                days_op != 0x1D3 && days_op != 0x1D4) {
                js.aux_off = static_cast<uint32_t>(flag_id);
                js.field_off = static_cast<uint32_t>(val_cmp);
                js.byte_off = (val_op == 0x1D3) ? 1u : (val_op == 0x1D4 ? 2u : 0u);
            } else {
                ilop = jit::InlineLeafOp::VirtualV22;
            }
        } else if (ilop == jit::InlineLeafOp::StateControlOrOwnStatic) {
            const auto* chb = static_cast<const uint8_t*>(ch);
            const uint8_t has_var = chb[0x60];
            uint32_t st_flags = 0;
            std::memcpy(&st_flags, chb + 0x24, 4);
            if (has_var == 0u && (st_flags & 0xFu) != 0u) {
                js.field_off = lm.field_off;
                js.aux_off = 0u;
                js.byte_off = (st_flags & 2u) ? 2u : ((st_flags & 4u) ? 4u : ((st_flags & 1u) ? 1u : 8u));
            } else if (has_var != 0u && chb[0x61] != 0u && scope &&
                       g_flat_env.jit_env.p_gamestate_ptr &&
                       g_flat_env.jit_env.off_gs_states_ptr &&
                       g_flat_env.jit_env.off_gs_states_cnt) {
                using FnGetState = void*(__fastcall*)(void* trig, void* sc);
                void* target_state = reinterpret_cast<FnGetState>(cvt[23])(ch, scope);
                int32_t resolved_sid = 0;
                if (IsPlausibleFlatPtr(target_state)) {
                    uintptr_t gs_val = 0, st_arr = 0;
                    int32_t st_cnt = 0;
                    std::memcpy(&gs_val, reinterpret_cast<const void*>(g_flat_env.jit_env.p_gamestate_ptr), 8);
                    if (IsPlausibleFlatPtr(reinterpret_cast<const void*>(gs_val))) {
                        std::memcpy(&st_cnt, reinterpret_cast<const void*>(gs_val + g_flat_env.jit_env.off_gs_states_cnt), 4);
                        std::memcpy(&st_arr, reinterpret_cast<const void*>(gs_val + g_flat_env.jit_env.off_gs_states_ptr), 8);
                        if (st_cnt > 1 && st_cnt <= 16384 && IsPlausibleFlatPtr(reinterpret_cast<const void*>(st_arr))) {
                            auto* const* sp = reinterpret_cast<void* const*>(st_arr);
                            for (int32_t si = 1; si < st_cnt; ++si) {
                                if (sp[si] == target_state) {
                                    resolved_sid = si;
                                    break;
                                }
                            }
                        }
                    }
                }
                if (resolved_sid > 0) {
                    js.field_off = lm.field_off;
                    js.aux_off = static_cast<uint32_t>(resolved_sid);
                    js.byte_off = 0u;
                } else {
                    ilop = jit::InlineLeafOp::VirtualV22;
                }
            } else {
                ilop = jit::InlineLeafOp::VirtualV22;
            }
        } else if (ilop == jit::InlineLeafOp::GameRuleConst) {
            ilop = jit::InlineLeafOp::VirtualV22;
            if (g_flat_env.jit_env.p_gamestate_ptr) {
                uintptr_t gs_val = 0, rules_ptr = 0;
                std::memcpy(&gs_val, reinterpret_cast<const void*>(g_flat_env.jit_env.p_gamestate_ptr), 8);
                if (IsPlausibleFlatPtr(reinterpret_cast<const void*>(gs_val))) {
                    std::memcpy(&rules_ptr, reinterpret_cast<const void*>(gs_val + 0x440u), 8);
                }
                if (IsPlausibleFlatPtr(reinterpret_cast<const void*>(rules_ptr))) {
                    int32_t rcnt = 0;
                    uintptr_t rarr = 0;
                    std::memcpy(&rcnt, reinterpret_cast<const void*>(rules_ptr + 0x14u), 4);
                    std::memcpy(&rarr, reinterpret_cast<const void*>(rules_ptr + 0x08u), 8);
                    if (rcnt > 0 && IsPlausibleFlatPtr(reinterpret_cast<const void*>(rarr))) {
                        js.node_ptr = rules_ptr;
                        js.fn_ptr = rarr;
                        js.field_off = static_cast<uint32_t>(rcnt);
                        js.expected_bool = reinterpret_cast<FnTrigEval2>(cv22)(ch, nullptr) ? 1u : 0u;
                        ilop = jit::InlineLeafOp::GameRuleConst;
                    }
                }
            }
        } else if (ilop == jit::InlineLeafOp::GlobalBitMask) {
            uint32_t mv = 0;
            std::memcpy(&mv, static_cast<const uint8_t*>(ch) + 0x58, 4);
            js.field_off = mv;
            js.fn_ptr = lm.global_or_fn;
        } else if (ilop != jit::InlineLeafOp::VirtualV22) {
            js.field_off = lm.field_off;
            js.aux_off = lm.aux_off;
            js.fn_ptr = lm.global_or_fn;
            js.expected_bool = static_cast<const uint8_t*>(ch)[0x58] ? 1u : 0u;
        }

        js.op = ilop;
        if (ilop == jit::InlineLeafOp::VirtualV22) {
            js.node_ptr = reinterpret_cast<uintptr_t>(ch);
            js.fn_ptr = cv22;
        } else {
            out_has_inline = true;
        }
        out_nodes[i] = reinterpret_cast<uintptr_t>(ch);
        out_v22[i] = cv22;
        out_v3[i] = cv3;
    }
    out_count = flat_n;
    // L2-Hot admission: require at least one inline leaf or multi-level flattening
    // so every stub inside the 128 KiB L2 cap delivers genuine inline savings.
    if (!out_has_inline && !out_multi_lvl) {
        out_rej = (v3_cnt > 0u) ? TrigRejectReason::CallV3OrV2 : TrigRejectReason::NoInline;
        return false;
    }
    return true;
}

inline bool ComputePreJitPgoOrder(const PgoWarmupSlot& ws, jit::JitLeafSpec (&out_specs)[kPgoMaxLeaves]) noexcept {
    const uint8_t n = ws.step_count;
    struct Item { uint8_t orig_idx; uint32_t score; };
    Item items[kPgoMaxLeaves]{};
    for (uint8_t i = 0; i < n; ++i) {
        const uint32_t ev = ws.evals[i];
        const uint32_t st = ws.stops[i];
        const bool is_inl = jit::IsInlineLeafOp(ws.specs[i].op);
        const uint32_t stop_pm = (ev > 0u) ? ((st * 1000u) / ev) : 0u;
        const uint32_t cost = is_inl ? 1u : 6u;
        const uint32_t bonus = is_inl ? 200u : 0u;
        items[i] = { i, (stop_pm + bonus) / cost };
    }
    for (uint8_t i = 1; i < n; ++i) {
        const Item key = items[i];
        int j = static_cast<int>(i) - 1;
        while (j >= 0 && items[j].score < key.score) {
            items[j + 1] = items[j];
            --j;
        }
        items[j + 1] = key;
    }
    bool changed = false;
    for (uint8_t i = 0; i < n; ++i) {
        out_specs[i] = ws.specs[items[i].orig_idx];
        if (items[i].orig_idx != i) changed = true;
    }
    return changed;
}

template<unsigned KindIdx>
uint8_t __fastcall DetourCompositeTrig(FnTrigEval orig, void* trig, void* scope) {
    const uint32_t mask = g_trig_mask.load(std::memory_order_relaxed);
    if (!(mask & (1u << KindIdx)) || g_kind_tripped[KindIdx].load(std::memory_order_relaxed) || !trig || !scope) [[unlikely]] {
        return orig(trig, scope);
    }

    int32_t child_count = 0;
    std::memcpy(&child_count, static_cast<const uint8_t*>(trig) + 0x14, 4);
    if (child_count <= 0) {
        if (ShouldRecordTriggerStats()) {
            if (auto* w = ClaimTriggerWorker()) IncStat(w->hits);
        }
        return (KindIdx == 1u) ? 0u : 1u;
    }

    if (!(mask & 16u) || g_kind_tripped[4].load(std::memory_order_relaxed)) [[unlikely]] {
        return orig(trig, scope);
    }

    // 1. 2-WAY SET-ASSOCIATIVE 64 KiB HOT JIT FAST PATH (2 ways in 1 cache line, ZERO interpreter!)
    const size_t hbucket = HotJitBucketIndex(trig, static_cast<uint8_t>(KindIdx));
    HotJitBucket& bkt = g_hot_jit[hbucket];
    const uintptr_t taddr = reinterpret_cast<uintptr_t>(trig);
    const uintptr_t tagged_root = taddr | static_cast<uintptr_t>(KindIdx & 3u);

    jit::JitTriggerFn matched_fn = nullptr;
    size_t matched_way = 0u;
    if (bkt.ways[0].root.load(std::memory_order_acquire) == tagged_root) [[likely]] {
        matched_fn = bkt.ways[0].fn;
        matched_way = 0u;
    } else if (bkt.ways[1].root.load(std::memory_order_acquire) == tagged_root) {
        matched_fn = bkt.ways[1].fn;
        matched_way = 1u;
    }

    if (matched_fn) [[likely]] {
        auto* w = ClaimTriggerWorker();
        if (!w || w->in_canary || !TriggerDebugFlagsClear() ||
            !(mask & 64u) || g_kind_tripped[5].load(std::memory_order_relaxed)) [[unlikely]] {
            return orig(trig, scope);
        }
        const uint32_t packed = matched_fn(trig, scope);
        if (packed & jit::kJitFallbackSentinel) [[unlikely]] {
            if (ShouldRecordTriggerStats()) IncStat(w->bypass_other);
            return orig(trig, scope);
        }
        const uint8_t jres = static_cast<uint8_t>(packed & 1u);
        auto& slot_canary = g_hot_jit_canary_ok[hbucket][matched_way];
        if (g_trig_verify.load(std::memory_order_relaxed) ||
            slot_canary.load(std::memory_order_relaxed) < kPerStubCanaryCount) [[unlikely]] {
            w->in_canary = 1u;
            const uint8_t ores = orig(trig, scope) ? 1u : 0u;
            w->in_canary = 0u;
            if (jres != ores) {
                g_kind_tripped[5].store(true, std::memory_order_release);
                if (ShouldRecordTriggerStats()) IncStat(w->bypass_canary);
                char msg[192]{};
                std::snprintf(msg, sizeof(msg),
                              "[TRIGGER] v5.2 L2-JIT canary mismatch kind=%u trig=%p jit=%u orig=%u -> fail-closed",
                              KindIdx, trig, jres, ores);
                log::Warn(msg);
                return ores;
            }
            const uint8_t prev_ok = slot_canary.load(std::memory_order_relaxed);
            if (prev_ok < kPerStubCanaryCount) {
                slot_canary.store(static_cast<uint8_t>(prev_ok + 1u), std::memory_order_relaxed);
            }
            g_kind_canary_ok[5].fetch_add(1u, std::memory_order_relaxed);
        }
        if (ShouldRecordTriggerStats()) {
            IncStat(w->jit_evals);
            if (KindIdx < 3u) IncStat(w->jit_evals_by_kind[KindIdx]);
            AddStat(w->inlined_leaf_evals, (packed >> 8u) & 0xFFu);
            AddStat(w->virtual_leaf_evals, (packed >> 16u) & 0xFFu);
        }
        return jres;
    }

    // 2. ZERO-INTERPRETER-TAX MISS PATH: once 96 KiB L2 arena is full -> instant tail-call!
    if (g_jit_arena_full.load(std::memory_order_relaxed)) [[likely]] {
        if (ShouldRecordTriggerStats()) {
            if (auto* w = ClaimTriggerWorker()) {
                IncStat(w->direct_orig_bypasses);
                IncStat(w->rej_arena_full);
            }
        }
        return orig(trig, scope);
    }

    void** children_ptr = nullptr;
    std::memcpy(&children_ptr, static_cast<const uint8_t*>(trig) + 0x08, 8);
    const uint64_t hr = GetHourlyTickCount();
    if (hr < 1u) [[unlikely]] return orig(trig, scope);
    const bool is_flush_hr = (hr == 1u || hr == 2u || hr == 3u || hr == 4u || hr == 6u ||
                              hr == 8u || hr == 12u || hr == 16u || hr == 24u || hr == 36u ||
                              hr == 48u || hr == 72u || hr == 96u || hr == 120u || hr == 168u ||
                              hr == 240u || hr == 360u || hr == 480u || hr == 600u || hr == 720u);
    if (is_flush_hr && g_pending_pub_count_pub.load(std::memory_order_relaxed) > 0u) {
        uint64_t prev_hr = g_last_flush_hour.load(std::memory_order_relaxed);
        if (hr != prev_hr) {
            std::unique_lock<std::mutex> lk(g_jit_mu, std::try_to_lock);
            if (lk.owns_lock() && g_last_flush_hour.compare_exchange_strong(prev_hr, hr, std::memory_order_relaxed)) {
                FlushPendingJitPageLocked();
            }
        }
    }

    if (g_pgo_active_count.load(std::memory_order_acquire) > 0u) {
        for (size_t wi = 0; wi < kPgoWarmupPoolSlots; ++wi) {
            auto& ws = g_pgo_warmup[wi];
            if (ws.state.load(std::memory_order_acquire) == 1u &&
                ws.root.load(std::memory_order_relaxed) == taddr &&
                ws.children_ptr.load(std::memory_order_relaxed) == children_ptr &&
                ws.child_count.load(std::memory_order_relaxed) == static_cast<uint32_t>(child_count)) {
                auto* w = ClaimTriggerWorker();
                if (!w || w->in_canary) return orig(trig, scope);
                if (ws.busy.exchange(1u, std::memory_order_acq_rel) != 0u) return orig(trig, scope);
                if (ws.state.load(std::memory_order_acquire) != 1u ||
                    ws.root.load(std::memory_order_relaxed) != taddr ||
                    ws.children_ptr.load(std::memory_order_relaxed) != children_ptr ||
                    ws.child_count.load(std::memory_order_relaxed) != static_cast<uint32_t>(child_count)) {
                    ws.busy.store(0u, std::memory_order_release);
                    return orig(trig, scope);
                }
                if (ws.calls < kPgoWarmupCalls) {
                    uint8_t final_res = (KindIdx == 1u) ? 0u : 1u;
                    for (uint8_t i = 0; i < ws.step_count; ++i) {
                        const uint8_t r = reinterpret_cast<FnTrigEval>(ws.orig_v3[i])(
                            reinterpret_cast<void*>(ws.orig_nodes[i]), scope) ? 1u : 0u;
                        ++ws.evals[i];
                        const bool stop = (KindIdx == 0u) ? (r == 0u) : (r != 0u);
                        if (stop) {
                            ++ws.stops[i];
                            final_res = (KindIdx == 1u) ? 1u : 0u;
                            break;
                        }
                    }
                    ++ws.calls;
                    g_flat_warmup_evals_pub.fetch_add(1u, std::memory_order_relaxed);
                    if (ws.calls >= kPgoWarmupCalls) {
                        uint8_t exp = 1u;
                        if (ws.state.compare_exchange_strong(exp, 2u, std::memory_order_acq_rel)) {
                            jit::JitLeafSpec final_specs[kPgoMaxLeaves]{};
                            const bool pgo_on = (mask & 32u) != 0u;
                            bool reordered = false;
                            if (pgo_on && ws.step_count >= 2u) {
                                reordered = ComputePreJitPgoOrder(ws, final_specs);
                            } else {
                                std::memcpy(final_specs, ws.specs, ws.step_count * sizeof(jit::JitLeafSpec));
                            }
                            bool lock_busy = false;
                            if (mask & 64u) {
                                (void)StageAndPublishJitV4(ws.hot_slot, trig, ws.kind, ws.has_inline, ws.multi_lvl,
                                                           final_specs, ws.step_count, &lock_busy);
                            }
                            if (lock_busy) {
                                // Keep trained candidate armed so next call retries publish instead of dropping it.
                                ws.state.store(1u, std::memory_order_release);
                            } else {
                                if (reordered) {
                                    g_pgo_reorders_pub.fetch_add(1u, std::memory_order_relaxed);
                                }
                                g_pgo_active_count.fetch_sub(1u, std::memory_order_release);
                                ws.root.store(0u, std::memory_order_relaxed);
                                ws.state.store(0u, std::memory_order_release);
                            }
                        }
                    }
                    ws.busy.store(0u, std::memory_order_release);
                    return final_res;
                }
                // Retry publish for a previously lock-busy trained slot.
                if (mask & 64u) {
                    jit::JitLeafSpec final_specs[kPgoMaxLeaves]{};
                    const bool pgo_on = (mask & 32u) != 0u;
                    bool reordered = false;
                    if (pgo_on && ws.step_count >= 2u) {
                        reordered = ComputePreJitPgoOrder(ws, final_specs);
                    } else {
                        std::memcpy(final_specs, ws.specs, ws.step_count * sizeof(jit::JitLeafSpec));
                    }
                    bool lock_busy = false;
                    (void)StageAndPublishJitV4(ws.hot_slot, trig, ws.kind, ws.has_inline, ws.multi_lvl,
                                               final_specs, ws.step_count, &lock_busy);
                    if (!lock_busy) {
                        if (reordered) g_pgo_reorders_pub.fetch_add(1u, std::memory_order_relaxed);
                        g_pgo_active_count.fetch_sub(1u, std::memory_order_release);
                        ws.root.store(0u, std::memory_order_relaxed);
                        ws.state.store(0u, std::memory_order_release);
                    }
                } else {
                    g_pgo_active_count.fetch_sub(1u, std::memory_order_release);
                    ws.root.store(0u, std::memory_order_relaxed);
                    ws.state.store(0u, std::memory_order_release);
                }
                ws.busy.store(0u, std::memory_order_release);
                return orig(trig, scope);
            }
        }
    }

    const size_t cbase = HotCountIndex(trig, static_cast<uint8_t>(KindIdx)) & ~size_t{1u};
    const size_t used_jit = g_jit_bytes_pub.load(std::memory_order_relaxed);
    const uint16_t elite_thresh = EliteCompileThreshold(hr, used_jit, true, false);
    size_t cslot = cbase;
    int obs = g_hot_counts_v4[cbase].ObserveTwoPhase(tagged_root, elite_thresh, kHotCountColdEvict, hr >= 2u);
    if (obs == 3) {
        cslot = cbase | 1u;
        obs = g_hot_counts_v4[cslot].ObserveTwoPhase(tagged_root, elite_thresh, kHotCountColdEvict, hr >= 2u);
    }
    if (obs != 1) [[likely]] {
        if (ShouldRecordTriggerStats()) {
            if (auto* w = ClaimTriggerWorker()) {
                IncStat(w->direct_orig_bypasses);
                if (obs == 0) IncStat(w->rej_cold);
                else if (obs == 3) IncStat(w->rej_slot_coll);
            }
        }
        return orig(trig, scope);
    }
    if (!TriggerDebugFlagsClear()) return orig(trig, scope);

    jit::JitLeafSpec cand_specs[kPgoMaxLeaves]{};
    uintptr_t cand_nodes[kPgoMaxLeaves]{};
    uintptr_t cand_v22[kPgoMaxLeaves]{};
    uintptr_t cand_v3[kPgoMaxLeaves]{};
    uint8_t cand_n = 0;
    bool has_inl = false, all_pure = true, multi_lvl = false;
    TrigRejectReason rej = TrigRejectReason::None;
    const bool use_inline = (mask & 128u) != 0u;
    if (!BuildV4JitCandidate(trig, scope, static_cast<uint8_t>(KindIdx), use_inline,
                            cand_specs, cand_nodes, cand_v22, cand_v3, cand_n, has_inl, all_pure, multi_lvl, rej)) {
        if (ShouldRecordTriggerStats()) {
            if (auto* w = ClaimTriggerWorker()) {
                IncStat(w->direct_orig_bypasses);
                if (rej == TrigRejectReason::NoInline) IncStat(w->rej_no_inline);
                else if (rej == TrigRejectReason::TooBig) IncStat(w->rej_too_big);
                else if (rej == TrigRejectReason::CallV3OrV2) IncStat(w->rej_callv3);
            }
        }
        return orig(trig, scope);
    }
    bool claimed_warmup = false;
    if (all_pure && cand_n >= 2u && (mask & 32u) != 0u) {
        for (size_t wi = 0; wi < kPgoWarmupPoolSlots; ++wi) {
            auto& ws = g_pgo_warmup[wi];
            if (ws.state.load(std::memory_order_acquire) != 0u) continue;
            if (ws.busy.exchange(1u, std::memory_order_acq_rel) != 0u) continue;
            uint8_t exp = 0u;
            if (!ws.state.compare_exchange_strong(exp, 2u, std::memory_order_acq_rel)) {
                ws.busy.store(0u, std::memory_order_release);
                continue;
            }
            ws.kind = static_cast<uint8_t>(KindIdx);
            ws.step_count = cand_n;
            ws.calls = 0u;
            ws.has_inline = has_inl ? 1u : 0u;
            ws.multi_lvl = multi_lvl ? 1u : 0u;
            ws.root.store(taddr, std::memory_order_relaxed);
            ws.children_ptr.store(children_ptr, std::memory_order_relaxed);
            ws.child_count.store(static_cast<uint32_t>(child_count), std::memory_order_relaxed);
            ws.hot_slot = hbucket;
            std::memset(ws.evals, 0, sizeof(ws.evals));
            std::memset(ws.stops, 0, sizeof(ws.stops));
            std::memcpy(ws.specs, cand_specs, sizeof(ws.specs));
            std::memcpy(ws.orig_nodes, cand_nodes, sizeof(ws.orig_nodes));
            std::memcpy(ws.orig_v22, cand_v22, sizeof(ws.orig_v22));
            std::memcpy(ws.orig_v3, cand_v3, sizeof(ws.orig_v3));
            g_pgo_active_count.fetch_add(1u, std::memory_order_release);
            ws.state.store(1u, std::memory_order_release);
            ws.busy.store(0u, std::memory_order_release);
            claimed_warmup = true;
            break;
        }
    }
    if (!claimed_warmup && (mask & 64u)) {
        // Static inline-first hoisting when warmup pool is full or tree isn't PGO-eligible
        if (all_pure && has_inl && cand_n >= 2u) {
            jit::JitLeafSpec reordered[kPgoMaxLeaves]{};
            uint8_t wi = 0u;
            for (uint8_t i = 0u; i < cand_n; ++i)
                if (jit::IsInlineLeafOp(cand_specs[i].op)) reordered[wi++] = cand_specs[i];
            for (uint8_t i = 0u; i < cand_n; ++i)
                if (!jit::IsInlineLeafOp(cand_specs[i].op)) reordered[wi++] = cand_specs[i];
            std::memcpy(cand_specs, reordered, cand_n * sizeof(jit::JitLeafSpec));
        }
        bool lock_busy = false;
        if (!StageAndPublishJitV4(hbucket, trig, static_cast<uint8_t>(KindIdx), has_inl ? 1u : 0u,
                                  multi_lvl ? 1u : 0u, cand_specs, cand_n, &lock_busy)) {
            if (lock_busy) {
                g_hot_counts_v4[cslot].UnclaimForRetry(tagged_root, elite_thresh);
            } else if (g_jit_arena_full.load(std::memory_order_relaxed)) {
                g_rej_arena_full_pub.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    }
    return orig(trig, scope);
}

uint8_t __fastcall DetourAndTrig(void* t, void* s) { return DetourCompositeTrig<0>(g_orig_and_eval, t, s); }
uint8_t __fastcall DetourOrTrig(void* t, void* s)  { return DetourCompositeTrig<1>(g_orig_or_eval,  t, s); }
uint8_t __fastcall DetourNorTrig(void* t, void* s) { return DetourCompositeTrig<2>(g_orig_nor_eval, t, s); }

int64_t* __fastcall DetourScriptValEval(const void* self, int64_t* out_val, void* scope, void* a4) {
    const uint32_t mask = g_trig_mask.load(std::memory_order_relaxed);
    if (!(mask & 8u)) return g_orig_sv_eval(self, out_val, scope, a4);
    auto* w = ClaimTriggerWorker();
    if (!w) return g_orig_sv_eval(self, out_val, scope, a4);
    if (g_kind_tripped[3].load(std::memory_order_relaxed) || !self || !out_val || !scope || a4 != nullptr ||
        *(static_cast<const uint8_t*>(self) + 0x9) != 0 || w->sv_depth > 0) {
        if (ShouldRecordTriggerStats()) IncStat(w->bypass_other);
        return g_orig_sv_eval(self, out_val, scope, a4);
    }
    const uint64_t raw_epoch = GetTriggerEpoch();
    const uint64_t ttl_h = g_sv_ttl_hours.load(std::memory_order_relaxed);
    const uint64_t epoch = (raw_epoch && ttl_h > 1u) ? (1u + (raw_epoch - 1u) / ttl_h) : raw_epoch;
    ScopeFpStatus fp_st = ScopeFpStatus::NullPtr;
    const uint64_t fp = ComputeScopeFingerprint(scope, fp_st);
    if (!epoch || fp_st != ScopeFpStatus::Ok) {
        if (ShouldRecordTriggerStats()) IncStat(w->bypass_epoch);
        return g_orig_sv_eval(self, out_val, scope, a4);
    }
    const uintptr_t sa = reinterpret_cast<uintptr_t>(self);
    int64_t cached = 0;
    if (w->sv_memo.Lookup(epoch, sa, fp, cached)) {
        if (g_trig_verify.load(std::memory_order_relaxed) ||
            g_kind_canary_ok[3].load(std::memory_order_relaxed) < kGlobalCanaryCount) {
            ++w->sv_depth;
            int64_t* ret = g_orig_sv_eval(self, out_val, scope, a4);
            --w->sv_depth;
            if (*out_val != cached) {
                g_kind_tripped[3].store(true, std::memory_order_release);
                IncStat(w->bypass_canary);
                return ret;
            }
            g_kind_canary_ok[3].fetch_add(1u, std::memory_order_relaxed);
            IncStat(w->hits);
            return ret;
        }
        *out_val = cached;
        if (ShouldRecordTriggerStats()) IncStat(w->hits);
        return out_val;
    }
    ++w->sv_depth;
    int64_t* ret = g_orig_sv_eval(self, out_val, scope, a4);
    --w->sv_depth;
    if (GetTriggerEpoch() == raw_epoch) w->sv_memo.Store(epoch, sa, fp, *out_val);
    if (ShouldRecordTriggerStats()) IncStat(w->misses);
    return ret;
}

class TriggerCacheModule final : public ModuleBase {
public:
    TriggerCacheModule() : ModuleBase({
        "turbo_trigger_epoch_cache", ModuleCategory::Scripts, PresetMask::Turbo,
        false, true, false,
        i18n::TextKey::ModTriggerCacheName, i18n::TextKey::ModTriggerCacheDesc,
        i18n::TextKey::ModTriggerCacheGain, i18n::TextKey::ModTriggerCacheTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.HasTriggerCacheSigs();
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || !probe_signatures(*ctx.sigs) || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "Trigger vtable/eval signatures missing");
            return false;
        }
        g_hoi4_base_trig = ctx.hoi4_base;
        g_flat_env = {};
        if (ctx.sigs->rva_and_trig_vtbl) g_flat_env.vtbl_and = ctx.hoi4_base + ctx.sigs->rva_and_trig_vtbl;
        if (ctx.sigs->rva_or_trig_vtbl)  g_flat_env.vtbl_or  = ctx.hoi4_base + ctx.sigs->rva_or_trig_vtbl;
        if (ctx.sigs->rva_nor_trig_vtbl) g_flat_env.vtbl_nor = ctx.hoi4_base + ctx.sigs->rva_nor_trig_vtbl;
        g_flat_env.lookup_leaf_meta = &LookupLeafMetaCached;
        g_flat_env.leaf_type_disabled = &IsLeafOpDisabled;

        if (g_flat_env.vtbl_and && sig::IsReadableRange(g_flat_env.vtbl_and, 24 * sizeof(uintptr_t))) {
            auto** vt = reinterpret_cast<void**>(g_flat_env.vtbl_and);
            const uintptr_t v2 = reinterpret_cast<uintptr_t>(vt[2]);
            const uintptr_t v3 = reinterpret_cast<uintptr_t>(vt[3]);
            const uintptr_t v14 = reinterpret_cast<uintptr_t>(vt[14]);
            if (sig::IsReadableRange(v2, 3)) {
                const auto* b2 = reinterpret_cast<const uint8_t*>(v2);
                if (b2[0]==0x32 && b2[1]==0xC0 && b2[2]==0xC3) g_flat_env.v2_false = v2;
            }
            if (sig::IsReadableRange(v14, 3)) {
                const auto* b14 = reinterpret_cast<const uint8_t*>(v14);
                if (b14[0]==0x33 && b14[1]==0xC0 && b14[2]==0xC3) g_flat_env.v14_zero = v14;
            }
            g_flat_env.v3_std = v3;
            g_flat_env.jit_env.fn_v3_std = v3;
            DecodeTriggerDebugFlags(g_flat_env);
        }
        if (ctx.sigs->rva_diplo_has_war) {
            g_flat_env.jit_env.fn_diplo_has_war = ctx.hoi4_base + ctx.sigs->rva_diplo_has_war;
        }
        if (ctx.sigs->off_country_diplo_mgr) {
            g_flat_env.jit_env.off_country_diplo = ctx.sigs->off_country_diplo_mgr;
        }

        uint32_t hooked = 0;
        if (ctx.sigs->rva_and_trig_eval &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_and_trig_eval),
                                      reinterpret_cast<void*>(&DetourAndTrig),
                                      reinterpret_cast<void**>(&g_orig_and_eval))) hooked |= 1u;
        if (ctx.sigs->rva_or_trig_eval &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_or_trig_eval),
                                      reinterpret_cast<void*>(&DetourOrTrig),
                                      reinterpret_cast<void**>(&g_orig_or_eval))) hooked |= 2u;
        if (ctx.sigs->rva_nor_trig_eval &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_nor_trig_eval),
                                      reinterpret_cast<void*>(&DetourNorTrig),
                                      reinterpret_cast<void**>(&g_orig_nor_eval))) hooked |= 4u;
        const bool want_sv = ctx.cfg && ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_trigger_script_val", false);
        if (want_sv && ctx.sigs->rva_script_val_eval &&
            hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_script_val_eval),
                                      reinterpret_cast<void*>(&DetourScriptValEval),
                                      reinterpret_cast<void**>(&g_orig_sv_eval))) hooked |= 8u;
        if (!hooked || !hooks::ApplyQueuedHooks()) {
            set_status(ModuleStatus::InitFailed, "Trigger v2 hook activation failed");
            return false;
        }
        g_trig_hooked.store(hooked, std::memory_order_release);
        if (ctx.cfg) apply_runtime_config(*ctx.cfg, ctx.hw);
        char det[224]{};
        std::snprintf(det, sizeof(det),
                      "Triggers 6.1 L2-Hot JIT(128KiB+64KiB-2Way)+TryLock (hooked=0x%X flags=%u hot_meta=%zuB)",
                      hooked,
                      (g_flat_env.log_flag_ptr && g_flat_env.trace_flag_ptr) ? 1u : 0u,
                      sizeof(g_hot_jit));
        set_status(ModuleStatus::Active, det);
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        const uint32_t hooked = g_trig_hooked.load(std::memory_order_acquire);
        uint32_t mask = 0;
        if (cfg.SubhookEnabled(desc_, "sub_trigger_and", true))          mask |= 1u;
        if (cfg.SubhookEnabled(desc_, "sub_trigger_or", true))           mask |= 2u;
        if (cfg.SubhookEnabled(desc_, "sub_trigger_nor", true))          mask |= 4u;
        if (cfg.ExperimentalSubhookEnabled(desc_, "sub_trigger_script_val", false))  mask |= 8u;
        if (cfg.SubhookEnabled(desc_, "sub_trigger_flat", true))         mask |= 16u;
        if (cfg.SubhookEnabled(desc_, "sub_trigger_pgo", true))          mask |= 32u;
        if (cfg.SubhookEnabled(desc_, "sub_trigger_jit", true))          mask |= 64u;
        if (cfg.SubhookEnabled(desc_, "sub_trigger_leaf_inline", true))  mask |= 128u;
        g_trig_verify.store(cfg.ExperimentalSubhookEnabled(desc_, "sub_trigger_verify_parity", false),
                            std::memory_order_relaxed);
        g_sv_ttl_hours.store((cfg.trigger_cache_ttl_hours >= 1u && cfg.trigger_cache_ttl_hours <= 24u)
                                 ? cfg.trigger_cache_ttl_hours : 1u,
                             std::memory_order_relaxed);
        g_trig_bench_diag.store(cfg.bench_recording && cfg.BenchDiagnostics(), std::memory_order_relaxed);
        g_trig_mask.store(mask & (hooked | 16u | 32u | 64u | 128u), std::memory_order_release);
    }

    uint64_t get_hit_count() const noexcept override {
        LiveTriggerCacheStats st{};
        ReadLiveTriggerCacheStats(st);
        return st.flat_evals + st.jit_evals + st.hits;
    }
    ModuleRates get_rate_counts() const noexcept override {
        LiveTriggerCacheStats st{};
        ReadLiveTriggerCacheStats(st);
        const uint64_t ok = st.flat_evals + st.jit_evals + st.hits;
        return {ok, ok + st.misses + st.bypass_other + st.bypass_canary, 0, 0};
    }
    std::vector<HookSample> get_hook_samples() const override {
        const uint32_t h = g_trig_hooked.load(std::memory_order_acquire);
        LiveTriggerCacheStats st{};
        ReadLiveTriggerCacheStats(st);
        return {
            {"and_trig_eval",      st.jit_evals_and, {}, (h & 1u) != 0},
            {"or_trig_eval",       st.jit_evals_or,  {}, (h & 2u) != 0},
            {"nor_trig_eval",      st.jit_evals_nor, {}, (h & 4u) != 0},
            {"script_val_eval",    st.hits + st.misses, {}, (h & 8u) != 0},
            {"pool_bytes",         st.pool_bytes, {}, true},
            {"hot_plans",          st.hot_plans, {}, true},
            {"inlined_leaf_evals", st.inlined_leaf_evals, {}, true},
            {"virtual_leaf_evals", st.virtual_leaf_evals, {}, true},
            {"pgo_reorders",       st.pgo_reorders, {}, true},
        };
    }
    std::string get_hit_summary() const override {
        LiveTriggerCacheStats st{};
        ReadLiveTriggerCacheStats(st);
        const uint64_t total_leaves = st.inlined_leaf_evals + st.virtual_leaf_evals;
        const double inl_pct = total_leaves
            ? (100.0 * static_cast<double>(st.inlined_leaf_evals) / static_cast<double>(total_leaves))
            : 0.0;
        char buf[512]{};
        std::snprintf(buf, sizeof(buf),
                      "mask=0x%X pool_bytes=%llu hot_plans=%llu jit_stubs=%llu jit_bytes=%llu inl_types=%llu inl_share=%.2f%% inl_evals=%llu virt_evals=%llu flat_evals=%llu jit_evals=%llu direct_orig=%llu pgo_reorders=%llu empty_hits=%llu tripped=0x%X",
                      g_trig_mask.load(std::memory_order_relaxed),
                      static_cast<unsigned long long>(st.pool_bytes),
                      static_cast<unsigned long long>(st.hot_plans),
                      static_cast<unsigned long long>(st.jit_stubs),
                      static_cast<unsigned long long>(st.jit_bytes),
                      static_cast<unsigned long long>(st.inlined_leaf_types),
                      inl_pct,
                      static_cast<unsigned long long>(st.inlined_leaf_evals),
                      static_cast<unsigned long long>(st.virtual_leaf_evals),
                      static_cast<unsigned long long>(st.flat_evals),
                      static_cast<unsigned long long>(st.jit_evals),
                      static_cast<unsigned long long>(st.direct_orig_bypasses),
                      static_cast<unsigned long long>(st.pgo_reorders),
                      static_cast<unsigned long long>(st.hits),
                      st.canary_tripped_mask);
        return buf;
    }
    void shutdown() override {
        g_trig_mask.store(0, std::memory_order_release);
    }
};
} // namespace

void ReadLiveTriggerCacheStats(LiveTriggerCacheStats& out) noexcept {
    out = {};
    for (const auto& w : g_trig_workers) {
        if (w.tid.load(std::memory_order_relaxed) == 0) continue;
        out.hits += w.hits.load(std::memory_order_relaxed);
        out.misses += w.misses.load(std::memory_order_relaxed);
        out.bypass_canary += w.bypass_canary.load(std::memory_order_relaxed);
        out.bypass_tooltip += w.bypass_tooltip.load(std::memory_order_relaxed);
        out.bypass_recursion += w.bypass_recursion.load(std::memory_order_relaxed);
        out.bypass_epoch += w.bypass_epoch.load(std::memory_order_relaxed);
        out.bypass_null += w.bypass_null.load(std::memory_order_relaxed);
        out.bypass_other += w.bypass_other.load(std::memory_order_relaxed);
        out.flattened_trees += w.flattened_trees.load(std::memory_order_relaxed);
        out.multi_level_flattened += w.multi_level_flattened.load(std::memory_order_relaxed);
        out.flat_evals += w.flat_evals.load(std::memory_order_relaxed);
        out.pgo_reorders += w.pgo_reorders.load(std::memory_order_relaxed);
        out.jit_evals += w.jit_evals.load(std::memory_order_relaxed);
        out.jit_evals_and += w.jit_evals_by_kind[0].load(std::memory_order_relaxed);
        out.jit_evals_or  += w.jit_evals_by_kind[1].load(std::memory_order_relaxed);
        out.jit_evals_nor += w.jit_evals_by_kind[2].load(std::memory_order_relaxed);
        out.direct_orig_bypasses += w.direct_orig_bypasses.load(std::memory_order_relaxed);
        out.inlined_leaf_evals += w.inlined_leaf_evals.load(std::memory_order_relaxed);
        out.virtual_leaf_evals += w.virtual_leaf_evals.load(std::memory_order_relaxed);
        out.rej_cold += w.rej_cold.load(std::memory_order_relaxed);
        out.rej_no_inline += w.rej_no_inline.load(std::memory_order_relaxed);
        out.rej_too_big += w.rej_too_big.load(std::memory_order_relaxed);
        out.rej_callv3 += w.rej_callv3.load(std::memory_order_relaxed);
        out.rej_slot_coll += w.rej_slot_coll.load(std::memory_order_relaxed);
        out.rej_arena_full += w.rej_arena_full.load(std::memory_order_relaxed);
    }
    out.rej_slot_coll += g_rej_slot_coll_pub.load(std::memory_order_relaxed);
    out.rej_arena_full += g_rej_arena_full_pub.load(std::memory_order_relaxed);
    out.pool_bytes = sizeof(g_hot_jit); // exact 65,536B 2-way hot metadata table (32B * 2048)
    out.hot_plans = g_hot_plans_pub.load(std::memory_order_relaxed);
    out.jit_stubs = g_jit_stubs_published.load(std::memory_order_relaxed);
    out.jit_bytes = g_jit_bytes_pub.load(std::memory_order_relaxed);
    out.jit_code_bytes = g_jit_code_bytes_pub.load(std::memory_order_relaxed);
    out.flattened_trees += g_flattened_trees_pub.load(std::memory_order_relaxed);
    out.multi_level_flattened += g_multi_lvl_pub.load(std::memory_order_relaxed);
    out.pgo_reorders += g_pgo_reorders_pub.load(std::memory_order_relaxed);
    out.flat_evals += g_flat_warmup_evals_pub.load(std::memory_order_relaxed);
    uint32_t lm = g_leaf_types_seen_mask.load(std::memory_order_relaxed);
    uint64_t lt = 0;
    while (lm) { lt += lm & 1u; lm >>= 1u; }
    out.inlined_leaf_types = lt;
    uint32_t tripped = 0;
    for (unsigned i = 0; i < 6; ++i) {
        if (g_kind_tripped[i].load(std::memory_order_relaxed)) tripped |= (1u << i);
    }
    out.canary_tripped_mask = tripped;
}

void ReadLiveTriggerCacheCounters(uint64_t& hits, uint64_t& misses, uint64_t& bypasses, uint64_t& flattened_trees) noexcept {
    LiveTriggerCacheStats st{};
    ReadLiveTriggerCacheStats(st);
    hits = st.flat_evals + st.jit_evals + st.hits;
    misses = st.misses;
    bypasses = st.bypass_canary + st.bypass_tooltip + st.bypass_recursion +
               st.bypass_epoch + st.bypass_null + st.bypass_other;
    flattened_trees = st.flattened_trees;
}

std::unique_ptr<IModule> CreateTriggerCacheModule() {
    return std::make_unique<TriggerCacheModule>();
}
#else
void ReadLiveTriggerCacheStats(LiveTriggerCacheStats& out) noexcept { out = {}; }
void ReadLiveTriggerCacheCounters(uint64_t& hits, uint64_t& misses, uint64_t& bypasses, uint64_t& flattened_trees) noexcept {
    hits = misses = bypasses = flattened_trees = 0;
}
#endif

bool RunTriggerLiveCacheSelfTest() {
    auto init_scope = [](std::array<uint8_t, 0xB0>& buf, uint32_t obj_id, uint32_t ty, uint32_t salt, uintptr_t sentinel) {
        buf.fill(0);
        const void* self = buf.data();
        std::memcpy(buf.data() + 0x08, &obj_id, 4);
        std::memcpy(buf.data() + 0x0C, &ty, 4);
        std::memcpy(buf.data() + 0x10, &salt, 4);
        std::memcpy(buf.data() + 0x18, &self, 8);
        std::memcpy(buf.data() + 0x20, &self, 8);
        std::memcpy(buf.data() + 0x28, &self, 8);
        for (size_t off = 0x50; off <= 0x98; off += 8) std::memcpy(buf.data() + off, &sentinel, 8);
        buf[0xAC] = 1u;
    };
    alignas(16) std::array<uint8_t, 0xB0> s1{}, s2{};
    ScopeFpStatus st = ScopeFpStatus::NullPtr;
    if (ComputeScopeFingerprint(nullptr, st) != 0 || st != ScopeFpStatus::NullPtr) return false;
    init_scope(s1, 42u, 1u, 0x5EA6BA9Eu, 0x12345678ULL);
    init_scope(s2, 42u, 1u, 0x5EA6BA9Eu, 0x12345678ULL);
    const uint64_t fp1 = ComputeScopeFingerprint(s1.data(), st);
    if (st != ScopeFpStatus::Ok || fp1 == 0) return false;
    if (ComputeScopeFingerprint(s2.data(), st) != fp1) return false;
    init_scope(s1, 43u, 1u, 0x5EA6BA9Eu, 0x12345678ULL);
    const uint64_t fp3 = ComputeScopeFingerprint(s1.data(), st);
    if (fp3 == fp1) return false;
    uint64_t extra = 0x9999ULL;
    std::memcpy(s1.data() + 0x48, &extra, 8);
    if (ComputeScopeFingerprint(s1.data(), st) != 0 || st != ScopeFpStatus::TooltipOrExtra) return false;
    LiveTriggerMemo memo{}; uint8_t out = 99;
    memo.Store(1, 0x500000, fp1, 1, 1);
    if (!memo.Lookup(1, 0x500000, fp1, 1, out) || out != 1) return false;
    if (memo.Lookup(2, 0x500000, fp1, 1, out)) return false;
    return AllowTriggerCacheInWindow(2, 1) && !AllowTriggerCacheInWindow(1, 1) &&
           IsBackToBackRepeat(0x500000, fp1, 1, 0x500000, fp1, 1);
}

bool RunTriggerFlatPgoJitSelfTest() {
    struct MockTrig { void** vtbl; void** children; uint32_t pad; int32_t count; uint8_t val; };
    static auto v2_false = +[](void*) __attribute__((fastcall)) -> uint8_t { return 0; };
    static auto v14_zero = +[](void*) __attribute__((fastcall)) -> uint32_t { return 0; };
    static auto leaf_v22 = +[](void* self, void*) __attribute__((fastcall)) -> uint8_t {
        return static_cast<MockTrig*>(self)->val;
    };
    static auto leaf_v3 = +[](void* self, void* scope) __attribute__((fastcall)) -> uint8_t {
        return leaf_v22(self, scope);
    };
    void* vtbl_and[24]{}; void* vtbl_or[24]{}; void* vtbl_nor[24]{}; void* vtbl_leaf[24]{};
    for (auto* vt : {vtbl_and, vtbl_or, vtbl_nor, vtbl_leaf}) {
        vt[2] = reinterpret_cast<void*>(v2_false);
        vt[3] = reinterpret_cast<void*>(leaf_v3);
        vt[14] = reinterpret_cast<void*>(v14_zero);
        vt[22] = reinterpret_cast<void*>(leaf_v22);
    }
    uint8_t log_flag = 0, trace_flag = 0;
    bool allow_pure = true;
    FlatRuntimeEnv env{};
    env.vtbl_and = reinterpret_cast<uintptr_t>(vtbl_and);
    env.vtbl_or  = reinterpret_cast<uintptr_t>(vtbl_or);
    env.vtbl_nor = reinterpret_cast<uintptr_t>(vtbl_nor);
    env.v2_false = reinterpret_cast<uintptr_t>(v2_false);
    env.v3_std   = reinterpret_cast<uintptr_t>(leaf_v3);
    env.v14_zero = reinterpret_cast<uintptr_t>(v14_zero);
    env.log_flag_ptr = &log_flag; env.trace_flag_ptr = &trace_flag;
    env.meta_ctx = &allow_pure;
    env.lookup_leaf_meta = +[](uintptr_t, LeafMetaEntry& out, void* ctx) noexcept -> bool {
        out = {};
        out.pure = *static_cast<bool*>(ctx) ? 1u : 0u;
        out.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid);
        return true;
    };

    if (!ClassifyTriggerTypeNamePure(".?AVCHasWarTrigger@@", 20)) return false;
    if (ClassifyTriggerTypeNamePure(".?AVCSetTempVariableTrigger@@", 29)) return false;

    CompactFlatPool pool{};
    MockTrig l0{vtbl_leaf, nullptr, 0, 0, 1};
    MockTrig l1{vtbl_leaf, nullptr, 0, 0, 0};
    MockTrig l2{vtbl_leaf, nullptr, 0, 0, 0};
    void* nor_ch[1]{&l2};
    MockTrig nor_node{vtbl_nor, nor_ch, 0, 1, 0};
    void* or_ch[2]{&l1, &nor_node};
    MockTrig or_node{vtbl_or, or_ch, 0, 2, 0};
    void* and_ch[2]{&l0, &or_node};
    MockTrig root_and{vtbl_and, and_ch, 0, 2, 0};

    CompactPlanHeader* nested = nullptr;
    uint8_t jn = 0;
    bool ok = BuildCompactPlan(env, pool, &root_and, 0u, nullptr, 0u, true, nested, nullptr, jn);
    if (!ok || !nested || !(nested->kind_flags & kPfMultiLevel) || nested->step_count != 3u) {
        pool.Release(); return false;
    }
    alignas(16) uint8_t scope[0xB0]{};
    uint32_t vc = 0;
    for (unsigned m = 0; m < 8u; ++m) {
        l0.val = (m & 1u) ? 1u : 0u; l1.val = (m & 2u) ? 1u : 0u; l2.val = (m & 4u) ? 1u : 0u;
        const uint8_t exp = (l0.val && (l1.val || !l2.val)) ? 1u : 0u;
        if (EvalCompactPlan(nested, scope, nullptr, vc) != exp) { pool.Release(); return false; }
    }
    l0.val = 1; l1.val = 0;
    void* pgo_ch[2]{&l0, &l1};
    MockTrig pgo_and{vtbl_and, pgo_ch, 0, 2, 0};
    CompactPlanHeader* pgo_plan = nullptr;
    if (!BuildCompactPlan(env, pool, &pgo_and, 0u, nullptr, 0u, true, pgo_plan, nullptr, jn)) {
        pool.Release(); return false;
    }
    PgoScratchEntry pgo{};
    for (uint32_t i = 0; i < 64u; ++i) {
        if (EvalCompactPlan(pgo_plan, scope, &pgo, vc) != 0u) { pool.Release(); return false; }
    }
    uint8_t ord[kPgoMaxLeaves]{}, ord_len = 0;
    if (!ComputePgoOrderCompact(pgo_plan, pgo, ord, ord_len) || ord[0] != 1u || ord[1] != 0u) {
        pool.Release(); return false;
    }
    CompactPlanHeader* reordered = nullptr;
    if (!BuildCompactPlan(env, pool, &pgo_and, 0u, ord, ord_len, true, reordered, nullptr, jn) ||
        !(reordered->kind_flags & kPfPgoDone)) {
        pool.Release(); return false;
    }
    pool.Release();
    return true;
}

bool RunTriggerCompactArenaAndInlineJitSelfTest() {
    static_assert(sizeof(CompactPlanHeader) == 24 && sizeof(CompactStep) == 24);
    CompactFlatPool pool{};
    if (!pool.EnsureAllocated(kCompactPoolMaxBytes) || pool.cap > 1024u * 1024u) {
        pool.Release(); return false;
    }
    for (int i = 0; i < 5000; ++i) {
        if (!pool.Alloc(3u)) { pool.Release(); return false; }
    }
    if (pool.used != 5000u * 96u || pool.plans_allocated != 5000u || pool.used > kCompactPoolMaxBytes) {
        pool.Release(); return false;
    }
    pool.Release();

#ifdef _WIN32
    alignas(16) uint8_t fake_gs[0x500]{};
    alignas(16) uint8_t fake_country[0x1500]{};
    alignas(16) uint8_t fake_diplo[0x400]{};
    alignas(16) uint8_t fake_puppet_a[0x40]{};
    alignas(16) uint8_t fake_puppet_b[0x40]{};
    alignas(16) uint8_t fake_state[0x40]{};
    alignas(16) uint8_t fake_state_sub[0x180]{};
    alignas(16) uint8_t scope[0xB0]{};

    int32_t tag_table[4]{0, 1, 0, 0};
    void* countries[4]{nullptr, fake_country, nullptr, nullptr};
    void* states[4]{nullptr, fake_state, nullptr, nullptr};
    void* p_gs = fake_gs;

    auto set_ptr = [](uint8_t* base, size_t off, const void* p) { std::memcpy(base + off, &p, 8); };
    auto set_i32 = [](uint8_t* base, size_t off, int32_t v)     { std::memcpy(base + off, &v, 4); };

    set_ptr(fake_gs, 0x340, tag_table);
    set_ptr(fake_gs, 0x310, countries);
    set_ptr(fake_gs, 0x2C8, states);
    set_i32(fake_gs, 0x2D4, 4);
    fake_gs[0xC0] = 1u;

    set_i32(scope, 0x08, 1);
    set_i32(scope, 0xA8, 1);

    fake_country[0x145A] = 1u;
    set_i32(fake_country, 0x484, 5);
    set_ptr(fake_country, 0xF88, fake_diplo);

    fake_diplo[0x328] = 0u;
    set_i32(fake_diplo, 0x1F0, 0);
    set_i32(fake_diplo, 0x188, 2);
    set_ptr(fake_diplo, 0x2D8, fake_state);
    set_ptr(fake_diplo, 0x3B8, fake_puppet_a);
    set_ptr(fake_puppet_a, 0x28, fake_puppet_b);
    fake_puppet_b[0x2E] = 1u;
    set_i32(fake_diplo, 0xA4, 0);
    set_i32(fake_diplo, 0x2C, 0);

    set_ptr(fake_state, 0x30, fake_state_sub);
    fake_state_sub[0x15D] = 1u;

    uint32_t dlc_bits = 0x5Au;
    uint8_t debug_flag = 0u;
    uint8_t ironman_ovr = 0u;

    jit::JitEnvAddrs env{};
    env.p_gamestate_ptr = reinterpret_cast<uintptr_t>(&p_gs);
    env.off_gs_tag_table = 0x340;
    env.off_gs_countries = 0x310;
    env.off_gs_states_ptr = 0x2C8;
    env.off_gs_states_cnt = 0x2D4;
    env.off_country_diplo = 0xF88;
    env.off_country_num_states = 0x484;
    env.fn_diplo_has_war = reinterpret_cast<uintptr_t>(+[](void*, int32_t) __attribute__((fastcall)) -> uint8_t { return 1u; });

    jit::JitLeafSpec specs[12]{};
    specs[0]  = {jit::InlineLeafOp::ConstBool, 0, 1, 0, 0, 0, 0, 0};
    specs[1]  = {jit::InlineLeafOp::GlobalBitMask, 0, 0, 0, 0x12u, 0, 0, reinterpret_cast<uintptr_t>(&dlc_bits)};
    specs[2]  = {jit::InlineLeafOp::GlobalByteEq, 0, 0, 0, 0, 0, 0, reinterpret_cast<uintptr_t>(&debug_flag)};
    specs[3]  = {jit::InlineLeafOp::IronmanEq, 0, 1, 0, 0, 0xC0u, 0, reinterpret_cast<uintptr_t>(&ironman_ovr)};
    specs[4]  = {jit::InlineLeafOp::CountryByteEq, 1, 1, 0, 0x145Au, 0, 0, 0};
    specs[5]  = {jit::InlineLeafOp::CountryI32Gt0Eq, 1, 1, 0, 0x484u, 0, 0, 0};
    specs[6]  = {jit::InlineLeafOp::DiploByteEq, 1, 0, 0, 0x328u, 0, 0, 0};
    specs[7]  = {jit::InlineLeafOp::DiploI32Gt0Eq, 1, 1, 0, 0x188u, 0, 0, 0};
    specs[8]  = {jit::InlineLeafOp::DiploPtrNzEq, 1, 1, 0, 0x2D8u, 0, 0, 0};
    specs[9]  = {jit::InlineLeafOp::DiploPuppetEq, 1, 1, 0x2Eu, 0x3B8u, 0x28u, 0, 0};
    specs[10] = {jit::InlineLeafOp::DiploHasWarEq, 1, 0, 0, 0xA4u, 0x2Cu, 0, env.fn_diplo_has_war};
    specs[11] = {jit::InlineLeafOp::StateSubByteEq, 2, 1, 0, 0x15Du, 0x30u, 0, 0};

    jit::StrictWxJitArena arena;
    std::vector<uint8_t> code;
    if (!jit::EmitLeafInliningChainStub(jit::TriggerChainOp::And, specs, 12, env, code)) return false;
    jit::JitTriggerFn fn = nullptr;
    size_t off = 0;
    if (!arena.StageStub(code.data(), code.size(), &fn, off)) return false;
    auto pub = +[](void* c, jit::JitTriggerFn f, void*) noexcept { *static_cast<jit::JitTriggerFn*>(c) = f; };
    if (arena.SealStagingPage(pub, nullptr) != 1u || !fn) return false;

    uint32_t r = fn(nullptr, scope);
    if ((r & 1u) != 1u || ((r >> 8u) & 0xFFu) != 12u || ((r >> 16u) & 0xFFu) != 0u) return false;
    fake_country[0x145A] = 0u;
    r = fn(nullptr, scope);
    if ((r & 1u) != 0u || ((r >> 8u) & 0xFFu) != 5u) return false;
    fake_country[0x145A] = 1u;
    set_i32(fake_diplo, 0x2C, 1);
    r = fn(nullptr, scope);
    if ((r & 1u) != 0u || ((r >> 8u) & 0xFFu) != 11u) return false;
    set_i32(fake_diplo, 0x2C, 0);
    set_i32(scope, 0x08, 0);
    r = fn(nullptr, scope);
    if ((r & jit::kJitFallbackSentinel) == 0u) return false;
    set_i32(scope, 0x08, 1);
    set_i32(scope, 0xA8, 0);
    r = fn(nullptr, scope);
    if ((r & jit::kJitFallbackSentinel) == 0u) return false;
    set_i32(scope, 0xA8, 1);
    fake_state_sub[0x15D] = 0u;
    r = fn(nullptr, scope);
    if ((r & 1u) != 0u || ((r >> 8u) & 0xFFu) != 12u) return false;
    fake_state_sub[0x15D] = 1u;

    // Echelon 4: verify OriginalTagEq, TagIdEq, HasWarWithTagEq JIT codegen + exact semantics
    alignas(16) uint8_t fake_ctry_t[0x1400]{};
    alignas(16) uint8_t fake_rel[0x300]{};
    alignas(16) uint8_t fake_war_obj[0x60]{};
    void* rel_arr[4]{nullptr, nullptr, fake_rel, nullptr};
    int32_t tag_table2[4]{0, 1, 2, 0};
    void* countries2[4]{nullptr, fake_country, fake_ctry_t, nullptr};
    set_ptr(fake_gs, 0x340, tag_table2);
    set_ptr(fake_gs, 0x310, countries2);
    set_i32(fake_country, 0x08, 1);
    set_i32(fake_country, 0x130C, 2); // orig_tag(country) = 2
    set_i32(fake_ctry_t, 0x08, 2);
    set_i32(fake_ctry_t, 0x130C, 0);  // orig_tag(ctry_t) falls back to +0x08 = 2
    set_i32(fake_ctry_t, 0x484, 5);   // target country exists!
    set_ptr(fake_diplo, 0x08, rel_arr);
    set_ptr(fake_rel, 0x2E8, fake_war_obj);
    fake_war_obj[0x49] = 0u; // at war!
    std::memset(scope + 0x50, 0, 16);
    std::memset(scope + 0x60, 0, 8);
    set_i32(scope, 0x08, 1);

    jit::JitLeafSpec specs_e4[3]{};
    specs_e4[0] = {jit::InlineLeafOp::OriginalTagEq,   1, 0, 0,     0x130Cu, 2u, 0, 0};
    specs_e4[1] = {jit::InlineLeafOp::TagIdEq,         1, 0, 0,     0u,      1u, 0, 0};
    specs_e4[2] = {jit::InlineLeafOp::HasWarWithTagEq, 1, 0, 0x49u, 0x2E8u,  2u, 0, 0};
    std::vector<uint8_t> code_e4;
    if (!jit::EmitLeafInliningChainStub(jit::TriggerChainOp::And, specs_e4, 3, env, code_e4)) return false;
    jit::JitTriggerFn fn_e4 = nullptr;
    if (!arena.StageStub(code_e4.data(), code_e4.size(), &fn_e4, off)) return false;
    if (arena.SealStagingPage(pub, nullptr) != 1u || !fn_e4) return false;
    // All 3 match -> 1, inlined=3, virt=0
    r = fn_e4(nullptr, scope);
    if ((r & 1u) != 1u || ((r >> 8u) & 0xFFu) != 3u || ((r >> 16u) & 0xFFu) != 0u) return false;
    // Change war peace flag to 1 (at peace) -> 0 at leaf 3
    fake_war_obj[0x49] = 1u;
    r = fn_e4(nullptr, scope);
    if ((r & 1u) != 0u || ((r >> 8u) & 0xFFu) != 3u) return false;
    fake_war_obj[0x49] = 0u;
    // Change target tag scope to non-zero [scope+0x60] -> TagIdEq returns fallback sentinel!
    set_ptr(scope, 0x60, fake_state);
    r = fn_e4(nullptr, scope);
    if ((r & jit::kJitFallbackSentinel) == 0u) return false;
    std::memset(scope + 0x60, 0, 8);
    // Change scope country orig_tag to 1 (mismatch vs 2) -> 0 at leaf 1
    set_i32(fake_country, 0x130C, 1);
    r = fn_e4(nullptr, scope);
    if ((r & 1u) != 0u || ((r >> 8u) & 0xFFu) != 1u) return false;
    set_i32(fake_country, 0x130C, 2);
    // Dynamic civil-war parity guard: target country num_states == 0 -> kJitFallbackSentinel!
    set_i32(fake_ctry_t, 0x484, 0);
    r = fn_e4(nullptr, scope);
    if ((r & jit::kJitFallbackSentinel) == 0u) return false;
    set_i32(fake_ctry_t, 0x484, 5);

    // L2-Hot Triggers 6.1: verify 4 MiB arena cap intact + tight L2-hot admission!
    static_assert(jit::StrictWxJitArena::kMaxPages == 1024u);
    static_assert(jit::StrictWxJitArena::kMaxBytes == 4194304u);
    if (EliteCompileThreshold(0u, 0u, true, false) != 0xFFFFu) return false;
    if (EliteCompileThreshold(1u, 0u, true, false) != 0xFFFFu) return false;
    if (EliteCompileThreshold(2u, 0u, true, false) != 96u) return false;
    if (EliteCompileThreshold(2u, 64u * 1024u, true, false) != 192u) return false;
    if (EliteCompileThreshold(2u, 0u, false, false) != 0xFFFFu) return false;
    if (EliteCompileThreshold(2u, 0u, false, true) != 96u) return false;
    {
        TaggedHotCountSlot slot{};
        const uint64_t rA = 0x11110000ULL;
        const uint64_t rB = 0x22220000ULL;
        // Phase 1 (hr < 48): counts accumulate cleanly without claiming 0xFFFF!
        for (int i = 0; i < 100; ++i) if (slot.ObserveTwoPhase(rA, 0xFFFFu, 16u, false) != 0) return false;
        // Phase 2 (hr >= 48): already at 100 >= 96 -> claims immediately!
        if (slot.ObserveTwoPhase(rA, 96u, 16u, true) != 1) return false;
        if (slot.ObserveTwoPhase(rA, 96u, 16u, true) != 2) return false;
        // UnclaimForRetry after non-blocking try_lock contention restores count so next hit retries!
        slot.UnclaimForRetry(rA, 96u);
        if (slot.ObserveTwoPhase(rA, 96u, 16u, true) != 1) return false;
        // Root B colliding with hot/decided A MUST report collision (3), never silently claim A's 0xFFFF!
        if (slot.Observe(rB, 96u, 16u) != 3) return false;
        // Stage 4: 2-way same-cache-line probe resolves hot collision on way 0 into way 1!
        TaggedHotCountSlot pair[2]{};
        auto obs2w = [&](uint64_t r, uint16_t th, bool allow) {
            int rc = pair[0].ObserveTwoPhase(r, th, 16u, allow);
            if (rc == 3) rc = pair[1].ObserveTwoPhase(r, th, 16u, allow);
            return rc;
        };
        for (int i = 0; i < 95; ++i) if (obs2w(rA, 96u, true) != 0) return false;
        if (obs2w(rA, 96u, true) != 1) return false;
        for (int i = 0; i < 95; ++i) if (obs2w(rB, 96u, true) != 0) return false;
        if (obs2w(rB, 96u, true) != 1) return false;
        const uint64_t rC = 0x33330000ULL;
        if (obs2w(rC, 96u, true) != 3) return false; // both ways hot -> clean collision 3
        // Cold entry (<16) IS cleanly evicted by new root
        TaggedHotCountSlot cold_slot{};
        if (cold_slot.Observe(rA, 96u, 16u) != 0) return false;
        if (cold_slot.Observe(rB, 96u, 16u) != 0) return false;
    }

    alignas(16) uint8_t fake_rules[0x40]{};
    alignas(16) uint8_t fake_rules_arr[0x40]{};
    alignas(16) uint8_t fake_pol[0x100]{};
    alignas(16) uint8_t fake_grp[0x40]{};
    alignas(16) uint8_t fake_ideo[0x40]{};
    alignas(16) uint8_t fake_flag_vec[0x30]{};
    alignas(16) uint8_t fake_flags[0x60]{};
    alignas(16) uint8_t fake_gflag_vec[0x30]{};
    alignas(16) uint8_t fake_gflags[0x60]{};
    alignas(16) uint8_t fake_st2[0x100]{};
    void* states2[4]{nullptr, fake_state, fake_st2, nullptr};
    set_ptr(fake_gs, 0x2C8, states2);
    set_i32(fake_gs, 0x2D4, 4);
    set_ptr(fake_gs, 0x440, fake_rules);
    set_i32(fake_rules, 0x14, 7);
    set_ptr(fake_rules, 0x08, fake_rules_arr);
    set_ptr(fake_country, 0xF90, fake_pol);
    set_ptr(fake_pol, 0xD0, fake_grp);
    set_ptr(fake_grp, 0x18, fake_ideo);
    set_i32(fake_ideo, 0x08, 42);
    // Country flag #77 val=3; global flag #88 val=10
    set_ptr(fake_country, 0x230, fake_flag_vec);
    set_i32(fake_flag_vec, 0x14, 2);
    set_ptr(fake_flag_vec, 0x08, fake_flags);
    set_i32(fake_flags + 0x30, 0x08, 77);
    const int16_t v3 = 3;
    std::memcpy(fake_flags + 0x30 + 0x28, &v3, 2);
    set_ptr(fake_gs, 0x258, fake_gflag_vec);
    set_i32(fake_gflag_vec, 0x14, 1);
    set_ptr(fake_gflag_vec, 0x08, fake_gflags);
    set_i32(fake_gflags, 0x08, 88);
    const int16_t v10 = 10;
    std::memcpy(fake_gflags + 0x28, &v10, 2);
    // State 2 controlled by tag 1 (0xCC), owned by tag 2 (0xC8)
    set_i32(fake_st2, 0xCC, 1);
    set_i32(fake_st2, 0xC8, 2);

    jit::JitLeafSpec specs_v4[5]{};
    specs_v4[0] = {jit::InlineLeafOp::GameRuleConst, 0, 1, 0, 7u, 0, reinterpret_cast<uintptr_t>(fake_rules), reinterpret_cast<uintptr_t>(fake_rules_arr)};
    specs_v4[1] = {jit::InlineLeafOp::HasGovIdEq,    1, 0, 0, 0, 42u, 0, 0};
    specs_v4[2] = {jit::InlineLeafOp::CountryStaticFlag, 1, 0, 0, 3u, 77u, 0, 0};
    specs_v4[3] = {jit::InlineLeafOp::GlobalStaticFlag,  0, 0, 1, 5u, 88u, 0, 0};
    specs_v4[4] = {jit::InlineLeafOp::StateControlOrOwnStatic, 1, 0, 0, 0xCCu, 2u, 0, 0};
    std::vector<uint8_t> code_v4;
    if (!jit::EmitLeafInliningChainStub(jit::TriggerChainOp::And, specs_v4, 5, env, code_v4)) return false;
    jit::JitTriggerFn fn_v4 = nullptr;
    if (!arena.StageStub(code_v4.data(), code_v4.size(), &fn_v4, off)) return false;
    if (arena.SealStagingPage(pub, nullptr) != 1u || !fn_v4) return false;
    r = fn_v4(nullptr, scope);
    if ((r & 1u) != 1u || ((r >> 8u) & 0xFFu) != 5u || ((r >> 16u) & 0xFFu) != 0u) return false;
    set_i32(fake_ideo, 0x08, 99);
    r = fn_v4(nullptr, scope);
    if ((r & 1u) != 0u || ((r >> 8u) & 0xFFu) != 2u) return false;
    set_i32(fake_ideo, 0x08, 42);
    set_i32(fake_st2, 0xCC, 2);
    r = fn_v4(nullptr, scope);
    if ((r & 1u) != 0u || ((r >> 8u) & 0xFFu) != 5u) return false;
    set_i32(fake_st2, 0xCC, 1);
    set_i32(fake_rules, 0x14, 8);
    r = fn_v4(nullptr, scope);
    if ((r & jit::kJitFallbackSentinel) == 0u) return false;
    set_i32(fake_rules, 0x14, 7);

    // Verify 4 MiB lazy-commit arena scales past the old 48-page cap (test 64 pages = 256 KiB committed)
    // and verify the 3 new inline leaf ops (IsAiEq, StateScopeTagEq, StateCoreOfStatic) via Page-0 helpers!
    {
        static uint8_t s_obs_flag = 0u;
        static auto s_mock_is_ai = +[](void*, const int32_t* tag_ptr) __attribute__((fastcall)) -> uint8_t {
            return (tag_ptr && *tag_ptr == 1) ? 1u : 0u;
        };
        jit::JitEnvAddrs env6 = env;
        env6.fn_is_ai = reinterpret_cast<uintptr_t>(s_mock_is_ai);
        env6.p_observer_flag = reinterpret_cast<uintptr_t>(&s_obs_flag);
        int32_t cores_arr[2]{3, 2};
        set_ptr(fake_st2, 0xB0, cores_arr);
        set_i32(fake_st2, 0xBC, 2);

        jit::StrictWxJitArena a6;
        jit::JitLeafSpec specs_p6[3]{};
        specs_p6[0] = {jit::InlineLeafOp::IsAiEq,            1, 1, 0, 0u,    0u, 0, 0};
        specs_p6[1] = {jit::InlineLeafOp::StateScopeTagEq,   2, 0, 0, 0xCCu, 1u, 0, 0};
        specs_p6[2] = {jit::InlineLeafOp::StateCoreOfStatic, 2, 0, 0, 0xB0u, 2u, 0, 0};
        jit::JitTriggerFn fn_p6 = nullptr;
        size_t o6 = 0;
        if (!a6.StageCompactStub(jit::TriggerChainOp::And, specs_p6, 3, env6, &fn_p6, o6)) return false;
        if (a6.HelpersBytes() >= jit::StrictWxJitArena::kPageSize) return false;
        if (a6.SealStagingPage(pub, nullptr) != 1u || !fn_p6) return false;
        set_i32(scope, 0xA8, 2); // point scope at fake_st2 (state id 2)
        uint32_t r6 = fn_p6(nullptr, scope);
        if ((r6 & 1u) != 1u || ((r6 >> 8u) & 0xFFu) != 3u) return false;
        // Change observer flag -> AI=1 even for non-AI tag, check core miss
        s_obs_flag = 1u;
        cores_arr[1] = 3;
        r6 = fn_p6(nullptr, scope);
        if ((r6 & 1u) != 0u || ((r6 >> 8u) & 0xFFu) != 3u) return false;
        s_obs_flag = 0u;
        // Change state controller -> fail at leaf 2
        set_i32(fake_st2, 0xCC, 2);
        r6 = fn_p6(nullptr, scope);
        if ((r6 & 1u) != 0u || ((r6 >> 8u) & 0xFFu) != 2u) return false;
        set_i32(fake_st2, 0xCC, 1);
        set_i32(scope, 0xA8, 1);

        // Verify mixed inline + VirtualV3 stub executes with exact parity and virt_so_far==1
        static uint8_t s_v3_ret = 1u;
        static auto s_mock_v3 = +[](void*, void*) __attribute__((fastcall)) -> uint8_t { return s_v3_ret; };
        jit::JitLeafSpec specs_v3[2]{};
        specs_v3[0] = {jit::InlineLeafOp::ConstBool, 0, 1, 0, 0, 0, 0, 0};
        specs_v3[1] = {jit::InlineLeafOp::VirtualV3, 0, 0, 0, 0, 0, 0xCAFEu, reinterpret_cast<uintptr_t>(s_mock_v3)};
        jit::JitTriggerFn fn_v3 = nullptr;
        size_t o_v3 = 0;
        if (!a6.StageCompactStub(jit::TriggerChainOp::And, specs_v3, 2, env6, &fn_v3, o_v3)) return false;
        if (a6.SealStagingPage(pub, nullptr) != 1u || !fn_v3) return false;
        s_v3_ret = 1u;
        uint32_t rv3 = fn_v3(nullptr, scope);
        if ((rv3 & 1u) != 1u || ((rv3 >> 8u) & 0xFFu) != 1u || ((rv3 >> 16u) & 0xFFu) != 1u) return false;
        s_v3_ret = 0u;
        rv3 = fn_v3(nullptr, scope);
        if ((rv3 & 1u) != 0u || ((rv3 >> 8u) & 0xFFu) != 1u || ((rv3 >> 16u) & 0xFFu) != 1u) return false;

        // Verify >48 pages commit cleanly inside 4 MiB arena
        std::vector<uint8_t> pad(1024, 0x90);
        pad.back() = 0xC3;
        for (size_t pg = 0; pg < 64u; ++pg) {
            size_t o = 0;
            if (!a6.StageStub(pad.data(), pad.size(), nullptr, o)) return false;
            if (a6.SealStagingPage(nullptr, nullptr) != 1u) return false;
        }
        if (a6.Exhausted() || a6.SealedPages() < 64u) return false;
    }

    // Verify CScriptedTrigger unfolding inside BuildCompactPlan
    struct MockTrig { void** vtbl; void** children; uint32_t pad; int32_t count; uint8_t val; };
    struct MockScr  { void** vtbl; uint8_t pad[0x50]; uint8_t exp; uint8_t pad2[7]; void* inner; };
    static auto v2_f = +[](void*) __attribute__((fastcall)) -> uint8_t { return 0; };
    static auto v14_z = +[](void*) __attribute__((fastcall)) -> uint32_t { return 0; };
    static auto lv22 = +[](void* self, void*) __attribute__((fastcall)) -> uint8_t { return static_cast<MockTrig*>(self)->val; };
    static auto lv3 = +[](void* self, void* sc) __attribute__((fastcall)) -> uint8_t { return lv22(self, sc); };
    void* vt_and[24]{}; void* vt_scr[24]{}; void* vt_lf[24]{};
    for (auto* vt : {vt_and, vt_scr, vt_lf}) {
        vt[2] = reinterpret_cast<void*>(v2_f);
        vt[3] = reinterpret_cast<void*>(lv3);
        vt[14] = reinterpret_cast<void*>(v14_z);
        vt[22] = reinterpret_cast<void*>(lv22);
    }
    uint8_t lf0 = 0, tf0 = 0;
    FlatRuntimeEnv fenv{};
    fenv.vtbl_and = reinterpret_cast<uintptr_t>(vt_and);
    fenv.vtbl_scripted_trig = reinterpret_cast<uintptr_t>(vt_scr);
    fenv.v2_false = reinterpret_cast<uintptr_t>(v2_f);
    fenv.v3_std = reinterpret_cast<uintptr_t>(lv3);
    fenv.v14_zero = reinterpret_cast<uintptr_t>(v14_z);
    fenv.log_flag_ptr = &lf0; fenv.trace_flag_ptr = &tf0;
    fenv.lookup_leaf_meta = +[](uintptr_t, LeafMetaEntry& out, void*) noexcept -> bool {
        out = {}; out.pure = 1u; out.scope_mode = static_cast<uint8_t>(FlatScopeMode::AlwaysValid); return true;
    };
    MockTrig sl0{vt_lf, nullptr, 0, 0, 1};
    MockTrig sl1{vt_lf, nullptr, 0, 0, 1};
    void* inner_ch[2]{&sl0, &sl1};
    MockTrig inner_and{vt_and, inner_ch, 0, 2, 0};
    MockScr scr_node{};
    scr_node.vtbl = vt_scr;
    scr_node.exp = 1u;
    scr_node.inner = &inner_and;
    void* root_ch[1]{&scr_node};
    MockTrig root_and{vt_and, root_ch, 0, 1, 0};
    CompactFlatPool pool2{};
    CompactPlanHeader* unfolded = nullptr;
    uint8_t jn2 = 0;
    const bool uok = BuildCompactPlan(fenv, pool2, &root_and, 0u, nullptr, 0u, true, unfolded, nullptr, jn2) &&
                     unfolded && (unfolded->kind_flags & kPfMultiLevel) && unfolded->step_count == 2u;
    uint32_t vc2 = 0;
    bool eval_ok = uok;
    if (eval_ok) {
        eval_ok = (EvalCompactPlan(unfolded, scope, nullptr, vc2) == 1u);
        sl1.val = 0u;
        eval_ok = eval_ok && (EvalCompactPlan(unfolded, scope, nullptr, vc2) == 0u);
    }
    pool2.Release();
    if (!eval_ok) return false;

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
    // Deterministic Pre-JIT PGO check: slow virtual at [0], fast-failing inline at [1]
    // MUST reorder inline leaf to index 0!
    {
        PgoWarmupSlot ws{};
        ws.step_count = 2u;
        ws.specs[0].op = jit::InlineLeafOp::VirtualV22;
        ws.specs[1].op = jit::InlineLeafOp::ConstBool;
        ws.evals[0] = 32u; ws.stops[0] = 0u;
        ws.evals[1] = 32u; ws.stops[1] = 30u;
        jit::JitLeafSpec ord_specs[kPgoMaxLeaves]{};
        if (!ComputePreJitPgoOrder(ws, ord_specs) ||
            ord_specs[0].op != jit::InlineLeafOp::ConstBool ||
            ord_specs[1].op != jit::InlineLeafOp::VirtualV22) {
            return false;
        }
    }
#endif
#endif
    return true;
}

} // namespace turbo::modules
