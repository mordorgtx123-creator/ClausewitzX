// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace turbo::jit {

// Strict W^X executable arena for hot flattened pure trigger chains (AND/OR/NOR).
// Triggers 5.0: contiguous 96 KiB (24 * 4 KiB) reservation — strictly inside
// Haswell 256 KiB L2 without thrashing 6 MiB L3!
//   - Page 0: shared micro-helpers reading dynamic JitEnvAddrs* (sealed PAGE_EXECUTE_READ).
//   - Pages 1..23 (92 KiB): ultra-compact hot stubs calling Page-0 helpers via 5B rel32.
// Invariant:
//   - Pages are committed PAGE_READWRITE (NEVER PAGE_EXECUTE_READWRITE).
//   - Stubs written to the staging page are NOT published to caller threads until
//     FlushInstructionCache() + VirtualProtect(PAGE_EXECUTE_READ) completes!
//   - Once sealed PAGE_EXECUTE_READ, a page is NEVER reverted to writable.
//   - Pinned until process exit (safe for concurrent unwinders on shutdown).

enum class TriggerChainOp : uint8_t {
    And = 0, // returns 1 if all children return non-zero (empty -> 1)
    Or  = 1, // returns 1 if any child returns non-zero (empty -> 0)
    Nor = 2, // returns 1 if all children return zero (empty -> 1)
};

// Verified pure leaf operations that can be emitted inline (2..20 x86-64 SSE2 insns)
// directly inside a W^X JIT stub, eliminating the virtual v[22] indirect call!
enum class InlineLeafOp : uint8_t {
    VirtualV22      = 0,  // fallback: call node->v[22](node, scope)
    ConstBool       = 1,  // CAlwaysTrigger: constant byte at node+0x58
    GlobalBitMask   = 2,  // CHasDLCTrigger: (*g_dlc_bits & mask) == mask
    GlobalByteEq    = 3,  // CIsDebugTrigger: (*g_debug_flag) == expected
    IronmanEq       = 4,  // CIsIronmanTrigger: (*g_ovr) ? 1 : (((*gs + off)&1) == expected)
    CountryByteEq   = 5,  // CIsMajorTrigger: *(u8*)(country + field_off) == expected
    CountryI32Gt0Eq = 6,  // CExistsTrigger: (*(i32*)(country + field_off) > 0) == expected
    DiploByteEq     = 7,  // CHasCapitulatedTrigger: *(u8*)(diplo + field_off) == expected
    DiploI32Gt0Eq   = 8,  // CIsGovernmentInExile/CIsSubject: (*(i32*)(diplo + field_off) > 0) == expected
    DiploPtrNzEq    = 9,  // CIsInFactionTrigger: (*(u64*)(diplo + field_off) != 0) == expected
    DiploPuppetEq   = 10, // CIsPuppetTrigger: diplo->[field_off]->[aux_off]->u8[byte_off] == expected
    DiploHasWarEq   = 11, // CHasWarTrigger: fast inline empty/flag check, fallback call fn_diplo_has_war
    StateSubByteEq  = 12, // CIsCoastalTrigger: state->[aux_off]->u8[field_off] == expected
    OriginalTagEq   = 13, // COriginalTagTrigger (18.44%!): orig_tag(scope) == orig_tag(static_target)
    TagIdEq         = 14, // CTagTrigger (3.82%): country_tag(scope) == static_target (plain country scope)
    HasWarWithTagEq = 15, // CHasWarWithTrigger (0.87%): diplo->[0x08][tag_idx(target)] != 0 && !byte[0x49]
    GameRuleConst   = 16, // CHasGameRuleTrigger (2.58%): baked result guarded by rules ptr/cnt/arr
    HasGovIdEq      = 17, // CHasGovernmentTrigger (1.20%): ctry->0xF90->0xD0->0x18->i32[0x08] == expected_id
    CountryStaticFlag = 18, // CCountryFlagTrigger (3.58%): linear scan ctry->0x230 flag_id + val cmp
    GlobalStaticFlag  = 19, // CGlobalFlagTrigger (0.78%): linear scan gs->0x258 flag_id + val cmp
    StateControlOrOwnStatic = 20, // CControlsState/COwnsState (2.30%/0.79%): gs->states[sid]->tag[0xCC/0xC8] == scope->tag
    IsAiEq            = 21, // CIsAITrigger (0x003F9030): fn_is_ai(gs, &scope->tag) || *g_observer_flag
    StateScopeTagEq   = 22, // CIsControlledBy/CIsOwnedBy (0x00483EA0/0x00484D50): state[sid]->[0xCC/0xC8] == static_tag
    StateCoreOfStatic = 23, // CIsCoreOfTrigger (0x004840A0): state[sid]->cores[0xB0..0xBC] contains static_tag
    VirtualV3         = 24, // fallback: call node->v[3](node, scope) with built-in scope check
    Count
};

constexpr size_t kInlineLeafOpCount = static_cast<size_t>(InlineLeafOp::Count);

constexpr bool IsInlineLeafOp(InlineLeafOp op) noexcept {
    return op != InlineLeafOp::VirtualV22 &&
           op != InlineLeafOp::VirtualV3 &&
           static_cast<size_t>(op) < kInlineLeafOpCount;
}

constexpr bool LeafOpNeedsCountry(InlineLeafOp op) noexcept {
    return (op >= InlineLeafOp::CountryByteEq && op <= InlineLeafOp::DiploHasWarEq) ||
           op == InlineLeafOp::OriginalTagEq ||
           op == InlineLeafOp::HasWarWithTagEq ||
           op == InlineLeafOp::HasGovIdEq ||
           op == InlineLeafOp::CountryStaticFlag;
}

constexpr bool LeafOpNeedsDiplo(InlineLeafOp op) noexcept {
    return (op >= InlineLeafOp::DiploByteEq && op <= InlineLeafOp::DiploHasWarEq) ||
           op == InlineLeafOp::HasWarWithTagEq;
}

constexpr bool LeafOpNeedsState(InlineLeafOp op) noexcept {
    return op == InlineLeafOp::StateSubByteEq;
}

constexpr bool LeafOpNeedsTagTable(InlineLeafOp op) noexcept {
    return op == InlineLeafOp::OriginalTagEq ||
           op == InlineLeafOp::TagIdEq ||
           op == InlineLeafOp::HasWarWithTagEq ||
           op == InlineLeafOp::StateControlOrOwnStatic ||
           op == InlineLeafOp::StateScopeTagEq ||
           op == InlineLeafOp::StateCoreOfStatic;
}

constexpr bool LeafOpNeedsGs(InlineLeafOp op) noexcept {
    return LeafOpNeedsCountry(op) ||
           LeafOpNeedsTagTable(op) ||
           LeafOpNeedsState(op) ||
           op == InlineLeafOp::GlobalStaticFlag ||
           op == InlineLeafOp::GameRuleConst ||
           op == InlineLeafOp::IronmanEq ||
           op == InlineLeafOp::IsAiEq;
}

struct JitEnvAddrs {
    uintptr_t p_gamestate_ptr{};   // address of CGameState* global
    uint32_t  off_gs_tag_table{};  // gs + off -> int32_t* tag_id_to_idx
    uint32_t  off_gs_countries{};  // gs + off -> void** countries
    uint32_t  off_gs_states_ptr{}; // gs + off -> void** states
    uint32_t  off_gs_states_cnt{}; // gs + off -> int32_t state_count
    uint32_t  off_country_diplo{}; // country + off -> CDiplo*
    uint32_t  off_country_num_states{}; // country + off -> int32_t num_states (0x484, civil-war guard!)
    uintptr_t fn_diplo_has_war{};  // fallback call for CHasWarTrigger non-empty war list
    uintptr_t fn_v3_std{};         // optional reference
    uintptr_t fn_is_ai{};          // CIsAITrigger: fn_is_ai(gs, &scope->tag)
    uintptr_t p_observer_flag{};   // CIsAITrigger: global byte flag treating non-AI as AI
};

struct JitHelperAddrs {
    uintptr_t h_load_gs_tag{};     // () -> R12=gs, R13=tag_table, AL=1 ok / 0 fallback
    uintptr_t h_resolve_country{}; // (RSI=scope, R12=gs, R13=tag_table) -> RBX=ctry, AL=1 ok / 0 fallback
    uintptr_t h_orig_tag_eq{};     // (ECX=off_orig, EDX=target_tag) -> EAX=0/1/2(fallback)
    uintptr_t h_tag_id_eq{};       // (EDX=target_tag) -> EAX=0/1/2(fallback)
    uintptr_t h_has_war_with{};    // (ECX=off_sub, EDX=target_tag, R8D=off_peace) -> EAX=0/1/2(fallback)
    uintptr_t h_flag_scan{};       // (RCX=vec_ptr, EDX=flag_id, R8D=val_cmp, R9D=op) -> EAX=0/1
    uintptr_t h_state_ctrl_own{};  // (ECX=off_tag, EDX=state_id, R8D=mode) -> EAX=0/1/2(fallback)
    uintptr_t h_has_gov_id{};      // (EDX=ideo_id, RBX=ctry) -> EAX=0/1
    uintptr_t h_diplo_has_war{};   // (ECX=off_flag, EDX=off_cnt, RDI=diplo) -> EAX=0/1
    uintptr_t h_state_sub_byte{};  // (ECX=off_byte, EDX=off_sub, RSI=scope, R12=gs) -> EAX=0/1
    uintptr_t h_is_ai_eq{};        // (ECX=expected_bool, RSI=scope, R12=gs) -> EAX=0/1/2(fallback)
    uintptr_t h_state_scope_tag{}; // (ECX=off_tag, EDX=target_tag, RSI=scope, R12=gs, R13=tag_table) -> EAX=0/1/2
    uintptr_t h_state_core_of{};   // (ECX=off_arr, EDX=target_tag, R8D=off_cnt, RSI=scope, R12=gs, R13=tag_table) -> EAX=0/1/2
    bool valid() const noexcept { return h_load_gs_tag != 0 && h_resolve_country != 0; }
};

struct JitLeafSpec {
    InlineLeafOp op{InlineLeafOp::VirtualV22};
    uint8_t      scope_mode{0};    // 0=AlwaysValid, 1=CountryPos8 (>0), 2=StatePosA8 (>0)
    uint8_t      expected_bool{0}; // 0 or 1
    uint8_t      byte_off{0};      // third offset for DiploPuppetEq (e.g. 0x2E)
    uint32_t     field_off{0};     // struct offset OR mask for GlobalBitMask
    uint32_t     aux_off{0};       // secondary offset (Ironman gs off, Puppet, HasWar, State sub)
    uintptr_t    node_ptr{0};      // trigger node pointer (for VirtualV22)
    uintptr_t    fn_ptr{0};        // v[22] fn OR global flag/mask address
};

struct TriggerLeafCall {
    uintptr_t node_ptr;
    uintptr_t v22_fn;
};

// Return value encoding (zero runtime overhead: baked as `mov eax, imm32` on each exit!):
//   bit  0     : boolean trigger result (0 or 1)
//   bits 8..15 : number of inlined leaves executed before exit
//   bits 16..23: number of virtual v[22] leaves executed before exit
//   bit  31    : 0x80000000u sentinel => invalid scope/null gs; caller falls back to orig(trig, scope)
static constexpr uint32_t kJitFallbackSentinel = 0x80000000u;
using JitTriggerFn = uint32_t(__fastcall*)(void* trig, void* scope);

struct PendingStub {
    size_t offset_in_page{};
    size_t size{};
    void*  plan_cookie{};
};

// Pure byte emitter: emits Windows x64 ABI compliant x86-64 SSE2 code (ZERO YMM/ZMM/VEX).
// When helpers.valid() and stub_va != 0, emits ultra-compact rel32 calls into Page-0 helpers.
bool EmitLeafInliningChainStub(TriggerChainOp op,
                               const JitLeafSpec* leaves,
                               size_t count,
                               const JitEnvAddrs& env,
                               std::vector<uint8_t>& out_bytes,
                               uintptr_t stub_va = 0,
                               const JitHelperAddrs* helpers = nullptr) noexcept;

// Backwards-compatible wrapper emitting pure VirtualV22 calls.
bool EmitTriggerChainStub(TriggerChainOp op,
                          const TriggerLeafCall* leaves,
                          size_t count,
                          std::vector<uint8_t>& out_bytes) noexcept;

class StrictWxJitArena {
public:
    static constexpr size_t kPageSize   = 4096;
    static constexpr size_t kMaxPages   = 1024; // 4 MiB VA reservation, strictly lazy 4 KiB on-demand commit!
    static constexpr size_t kMaxBytes   = kPageSize * kMaxPages;
    static constexpr size_t kAlignBytes = 16;

    StrictWxJitArena() = default;
    StrictWxJitArena(const StrictWxJitArena&) = delete;
    StrictWxJitArena& operator=(const StrictWxJitArena&) = delete;

    // Monotonically merges non-zero runtime addresses into internal stable slot read by Page-0 helpers.
    void MergeEnv(const JitEnvAddrs& env) noexcept;
    bool EnsureHelpers(const JitEnvAddrs& env) noexcept;

    // Triggers 5.0 compact path: emits stub with rel32 calls to Page-0 shared helpers and stages it.
    bool StageCompactStub(TriggerChainOp op,
                          const JitLeafSpec* leaves,
                          size_t count,
                          const JitEnvAddrs& env,
                          void* plan_cookie,
                          size_t& out_stub_offset,
                          size_t* out_stub_len = nullptr) noexcept;

    bool StageStub(const uint8_t* code, size_t len, void* plan_cookie, size_t& out_stub_offset) noexcept;

    using PublishFn = void(*)(void* plan_cookie, JitTriggerFn fn, void* ctx) noexcept;
    size_t SealStagingPage(PublishFn publish_fn, void* ctx) noexcept;

    size_t PendingCount() const noexcept { return pending_.size(); }
    size_t SealedPages() const noexcept  { return sealed_pages_; }
    size_t TotalStubs() const noexcept   { return total_stubs_; }
    size_t TotalBytes() const noexcept   { return sealed_pages_ * kPageSize + staging_used_; }
    size_t StagingUsed() const noexcept  { return staging_used_; }
    size_t HelpersBytes() const noexcept { return helpers_bytes_; }
    bool   Exhausted() const noexcept    { return sealed_pages_ >= kMaxPages; }

private:
    bool EnsureReserved() noexcept;
    bool EnsureStagingPage() noexcept;

    uint8_t*       base_{nullptr};
    size_t         next_page_{0};
    uint8_t*       staging_page_{nullptr};
    size_t         staging_used_{0};
    size_t         sealed_pages_{0};
    size_t         total_stubs_{0};
    size_t         helpers_bytes_{0};
    bool           helpers_ready_{false};
    JitEnvAddrs    env_copy_{};
    JitHelperAddrs helpers_{};
    std::vector<PendingStub> pending_{};
};

} // namespace turbo::jit
