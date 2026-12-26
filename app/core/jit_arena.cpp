// SPDX-License-Identifier: MIT
#include "jit_arena.h"
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace turbo::jit {
namespace {

inline void U8(std::vector<uint8_t>& b, uint8_t v) { b.push_back(v); }
inline void U32(std::vector<uint8_t>& b, uint32_t v) {
    const size_t pos = b.size();
    b.resize(pos + 4);
    std::memcpy(b.data() + pos, &v, 4);
}
inline void U64(std::vector<uint8_t>& b, uint64_t v) {
    const size_t pos = b.size();
    b.resize(pos + 8);
    std::memcpy(b.data() + pos, &v, 8);
}
inline void PatchRel32(std::vector<uint8_t>& b, size_t disp_pos, size_t target_pos) noexcept {
    const int64_t rel = static_cast<int64_t>(target_pos) - static_cast<int64_t>(disp_pos + 4);
    const int32_t rel32 = static_cast<int32_t>(rel);
    std::memcpy(b.data() + disp_pos, &rel32, 4);
}
inline size_t EmitRel32Branch(std::vector<uint8_t>& b, uint8_t op2) {
    U8(b, 0x0F); U8(b, op2);
    const size_t pos = b.size();
    U32(b, 0u);
    return pos;
}
inline size_t EmitJmpRel32(std::vector<uint8_t>& b) {
    U8(b, 0xE9);
    const size_t pos = b.size();
    U32(b, 0u);
    return pos;
}
inline void EmitCallAbsRel32(std::vector<uint8_t>& b, uintptr_t stub_va, uintptr_t target_va) {
    const uintptr_t next_ip = stub_va + b.size() + 5u;
    const int32_t disp = static_cast<int32_t>(static_cast<int64_t>(target_va) - static_cast<int64_t>(next_ip));
    U8(b, 0xE8);
    U32(b, static_cast<uint32_t>(disp));
}
inline void EmitMovRaxImm64(std::vector<uint8_t>& b, uint64_t imm) {
    U8(b, 0x48); U8(b, 0xB8); U64(b, imm);
}
inline void EmitMovRcxImm64(std::vector<uint8_t>& b, uint64_t imm) {
    U8(b, 0x48); U8(b, 0xB9); U64(b, imm);
}
inline void EmitMovEcxImm32(std::vector<uint8_t>& b, uint32_t imm) {
    if (imm == 0u) { U8(b, 0x31); U8(b, 0xC9); }
    else           { U8(b, 0xB9); U32(b, imm); }
}
inline void EmitMovEdxImm32(std::vector<uint8_t>& b, uint32_t imm) {
    if (imm == 0u) { U8(b, 0x31); U8(b, 0xD2); }
    else           { U8(b, 0xBA); U32(b, imm); }
}
inline void EmitMovR8dImm32(std::vector<uint8_t>& b, uint32_t imm) {
    if (imm == 0u) { U8(b, 0x45); U8(b, 0x31); U8(b, 0xC0); }
    else           { U8(b, 0x41); U8(b, 0xB8); U32(b, imm); }
}
inline void EmitMovR9dImm32(std::vector<uint8_t>& b, uint32_t imm) {
    if (imm == 0u) { U8(b, 0x45); U8(b, 0x31); U8(b, 0xC9); }
    else           { U8(b, 0x41); U8(b, 0xB9); U32(b, imm); }
}
inline void EmitEpilogue(std::vector<uint8_t>& b) {
    // add rsp, 0x20; pop r13; pop r12; pop rdi; pop rsi; pop rbx; ret
    U8(b, 0x48); U8(b, 0x83); U8(b, 0xC4); U8(b, 0x20);
    U8(b, 0x41); U8(b, 0x5D);
    U8(b, 0x41); U8(b, 0x5C);
    U8(b, 0x5F); U8(b, 0x5E); U8(b, 0x5B); U8(b, 0xC3);
}
inline void EmitCmpBoolExpectedAndTest(std::vector<uint8_t>& b, uint8_t expected) {
    U8(b, 0x3C); U8(b, expected ? 1u : 0u);
    U8(b, 0x0F); U8(b, 0x94); U8(b, 0xC0);
    U8(b, 0x84); U8(b, 0xC0);
}
inline uint32_t PackRet(uint8_t result, uint32_t inlined, uint32_t virt) noexcept {
    return static_cast<uint32_t>(result & 1u) |
           ((inlined & 0xFFu) << 8u) |
           ((virt & 0xFFu) << 16u);
}

// Helper for emitting offset-based reads from JitEnvAddrs* in R10.
constexpr uint32_t kEnvOffPGs       = static_cast<uint32_t>(offsetof(JitEnvAddrs, p_gamestate_ptr));
constexpr uint32_t kEnvOffTagTable  = static_cast<uint32_t>(offsetof(JitEnvAddrs, off_gs_tag_table));
constexpr uint32_t kEnvOffCountries = static_cast<uint32_t>(offsetof(JitEnvAddrs, off_gs_countries));
constexpr uint32_t kEnvOffStatesPtr = static_cast<uint32_t>(offsetof(JitEnvAddrs, off_gs_states_ptr));
constexpr uint32_t kEnvOffStatesCnt = static_cast<uint32_t>(offsetof(JitEnvAddrs, off_gs_states_cnt));
constexpr uint32_t kEnvOffNumStates = static_cast<uint32_t>(offsetof(JitEnvAddrs, off_country_num_states));
constexpr uint32_t kEnvOffFnHasWar  = static_cast<uint32_t>(offsetof(JitEnvAddrs, fn_diplo_has_war));
constexpr uint32_t kEnvOffFnIsAi    = static_cast<uint32_t>(offsetof(JitEnvAddrs, fn_is_ai));
constexpr uint32_t kEnvOffPObsFlag  = static_cast<uint32_t>(offsetof(JitEnvAddrs, p_observer_flag));

inline void EmitMovR10Env(std::vector<uint8_t>& b, const JitEnvAddrs* env_ptr) {
    U8(b, 0x49); U8(b, 0xBA); U64(b, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(env_ptr)));
}

void EmitPage0Helpers(uintptr_t page_va, const JitEnvAddrs* env_ptr,
                      std::vector<uint8_t>& out, JitHelperAddrs& addrs) {
    out.clear();
    out.reserve(1024);
    addrs = {};

    auto align16 = [&]() {
        while (out.size() & 15u) U8(out, 0xCC);
    };

    // 1. h_load_gs_tag: () -> R12=gs, R13=tag_table, AL=1 ok / 0 fail
    align16();
    addrs.h_load_gs_tag = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        // mov rax, [r10 + kEnvOffPGs]; test rax, rax; jz fail
        U8(out, 0x49); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffPGs));
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t j1 = EmitRel32Branch(out, 0x84);
        // mov r12, [rax]; test r12, r12; jz fail
        U8(out, 0x4C); U8(out, 0x8B); U8(out, 0x20);
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xE4);
        const size_t j2 = EmitRel32Branch(out, 0x84);
        // mov ecx, [r10 + kEnvOffTagTable]; test ecx, ecx; jz fail
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x4A); U8(out, static_cast<uint8_t>(kEnvOffTagTable));
        U8(out, 0x85); U8(out, 0xC9);
        const size_t j3 = EmitRel32Branch(out, 0x84);
        // mov r13, [r12 + rcx]; test r13, r13; jz fail
        U8(out, 0x4D); U8(out, 0x8B); U8(out, 0x2C); U8(out, 0x0C);
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xED);
        const size_t j4 = EmitRel32Branch(out, 0x84);
        U8(out, 0xB0); U8(out, 0x01); U8(out, 0xC3); // mov al, 1; ret
        const size_t fail = out.size();
        U8(out, 0x32); U8(out, 0xC0); U8(out, 0xC3); // xor al, al; ret
        PatchRel32(out, j1, fail);
        PatchRel32(out, j2, fail);
        PatchRel32(out, j3, fail);
        PatchRel32(out, j4, fail);
    }

    // 2. h_resolve_country: (RSI=scope, R12=gs, R13=tag_table) -> RBX=country, AL=1 ok / 0 fail
    align16();
    addrs.h_resolve_country = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        // movsxd rcx, [rsi+0x08]; movsxd rcx, [r13 + rcx*4]
        U8(out, 0x48); U8(out, 0x63); U8(out, 0x4E); U8(out, 0x08);
        U8(out, 0x49); U8(out, 0x63); U8(out, 0x4C); U8(out, 0x8D); U8(out, 0x00);
        // mov edx, [r10 + kEnvOffCountries]; test edx, edx; jz fail
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x52); U8(out, static_cast<uint8_t>(kEnvOffCountries));
        U8(out, 0x85); U8(out, 0xD2);
        const size_t j1 = EmitRel32Branch(out, 0x84);
        // mov rax, [r12 + rdx]; test rax, rax; jz fail
        U8(out, 0x49); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x14);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t j2 = EmitRel32Branch(out, 0x84);
        // mov rbx, [rax + rcx*8]; test rbx, rbx; jz fail
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x1C); U8(out, 0xC8);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xDB);
        const size_t j3 = EmitRel32Branch(out, 0x84);
        U8(out, 0xB0); U8(out, 0x01); U8(out, 0xC3);
        const size_t fail = out.size();
        U8(out, 0x32); U8(out, 0xC0); U8(out, 0xC3);
        PatchRel32(out, j1, fail);
        PatchRel32(out, j2, fail);
        PatchRel32(out, j3, fail);
    }

    // 3. h_orig_tag_eq: (ECX=off_orig, EDX=target_tag, RBX=ctry, R12=gs, R13=tag_table) -> EAX=0/1/2(fb)
    align16();
    addrs.h_orig_tag_eq = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        // r9d = off_orig
        U8(out, 0x41); U8(out, 0x89); U8(out, 0xC9);
        // r8d = off_countries; r11 = [r12+r8]; test r11,r11; jz fb
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffCountries));
        U8(out, 0x4F); U8(out, 0x8B); U8(out, 0x1C); U8(out, 0x04);
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xDB);
        const size_t jf1 = EmitRel32Branch(out, 0x84);
        // movsxd rax, edx; movsxd r8, [r13 + rax*4]; r8 = [r11 + r8*8]; test r8,r8; jz fb
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xC2);
        U8(out, 0x4D); U8(out, 0x63); U8(out, 0x44); U8(out, 0x85); U8(out, 0x00);
        U8(out, 0x4F); U8(out, 0x8B); U8(out, 0x04); U8(out, 0xC3);
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xC0);
        const size_t jf2 = EmitRel32Branch(out, 0x84);
        // num_states > 0 guard: eax = [r10 + kEnvOffNumStates]; cmp dword ptr [r8 + rax], 0; jle fb
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffNumStates));
        U8(out, 0x41); U8(out, 0x83); U8(out, 0x3C); U8(out, 0x00); U8(out, 0x00);
        const size_t jf3 = EmitRel32Branch(out, 0x8E);
        // orig_s in ecx: eax = [rbx+r9]; ecx = [rbx+8]; test eax,eax; cmovg ecx,eax
        U8(out, 0x42); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x0B);
        U8(out, 0x8B); U8(out, 0x4B); U8(out, 0x08);
        U8(out, 0x85); U8(out, 0xC0);
        U8(out, 0x0F); U8(out, 0x4F); U8(out, 0xC8);
        // orig_t in edx: eax = [r8+r9]; edx = [r8+8]; test eax,eax; cmovg edx,eax
        U8(out, 0x43); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x08);
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x50); U8(out, 0x08);
        U8(out, 0x85); U8(out, 0xC0);
        U8(out, 0x0F); U8(out, 0x4F); U8(out, 0xD0);
        // cmp ecx, edx; je ret1; test ecx,ecx; jz ret0; test edx,edx; jz ret0
        U8(out, 0x39); U8(out, 0xD1);
        const size_t j_t = EmitRel32Branch(out, 0x84);
        U8(out, 0x85); U8(out, 0xC9);
        const size_t j_f1 = EmitRel32Branch(out, 0x84);
        U8(out, 0x85); U8(out, 0xD2);
        const size_t j_f2 = EmitRel32Branch(out, 0x84);
        // tag_table[orig_s] == tag_table[orig_t]
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xC9);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xD2);
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x44); U8(out, 0x8D); U8(out, 0x00);
        U8(out, 0x41); U8(out, 0x39); U8(out, 0x44); U8(out, 0x95); U8(out, 0x00);
        U8(out, 0x0F); U8(out, 0x94); U8(out, 0xC0);
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rt = out.size();
        U8(out, 0xB8); U32(out, 1u); U8(out, 0xC3);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rfb = out.size();
        U8(out, 0xB8); U32(out, 2u); U8(out, 0xC3);
        PatchRel32(out, jf1, rfb);
        PatchRel32(out, jf2, rfb);
        PatchRel32(out, jf3, rfb);
        PatchRel32(out, j_t, rt);
        PatchRel32(out, j_f1, rf);
        PatchRel32(out, j_f2, rf);
    }

    // 4. h_tag_id_eq: (EDX=target_tag, RSI=scope, R12=gs, R13=tag_table) -> EAX=0/1/2(fb)
    align16();
    addrs.h_tag_id_eq = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        U8(out, 0x48); U8(out, 0x83); U8(out, 0x7E); U8(out, 0x60); U8(out, 0x00);
        const size_t jf1 = EmitRel32Branch(out, 0x85);
        U8(out, 0x48); U8(out, 0x83); U8(out, 0x7E); U8(out, 0x50); U8(out, 0x00);
        const size_t jf2 = EmitRel32Branch(out, 0x85);
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffCountries));
        U8(out, 0x4F); U8(out, 0x8B); U8(out, 0x1C); U8(out, 0x04);
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xDB);
        const size_t jf3 = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xC2);
        U8(out, 0x4D); U8(out, 0x63); U8(out, 0x44); U8(out, 0x85); U8(out, 0x00);
        U8(out, 0x4F); U8(out, 0x8B); U8(out, 0x04); U8(out, 0xC3);
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xC0);
        const size_t jf4 = EmitRel32Branch(out, 0x84);
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffNumStates));
        U8(out, 0x41); U8(out, 0x83); U8(out, 0x3C); U8(out, 0x00); U8(out, 0x00);
        const size_t jf5 = EmitRel32Branch(out, 0x8E);
        U8(out, 0x8B); U8(out, 0x46); U8(out, 0x08); // eax = [rsi+0x08]
        U8(out, 0x39); U8(out, 0xD0);                // cmp eax, edx
        const size_t j_t = EmitRel32Branch(out, 0x84);
        U8(out, 0x85); U8(out, 0xC0);
        const size_t j_f = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xC8);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xD2);
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x44); U8(out, 0x8D); U8(out, 0x00);
        U8(out, 0x41); U8(out, 0x39); U8(out, 0x44); U8(out, 0x95); U8(out, 0x00);
        U8(out, 0x0F); U8(out, 0x94); U8(out, 0xC0);
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rt = out.size();
        U8(out, 0xB8); U32(out, 1u); U8(out, 0xC3);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rfb = out.size();
        U8(out, 0xB8); U32(out, 2u); U8(out, 0xC3);
        PatchRel32(out, jf1, rfb);
        PatchRel32(out, jf2, rfb);
        PatchRel32(out, jf3, rfb);
        PatchRel32(out, jf4, rfb);
        PatchRel32(out, jf5, rfb);
        PatchRel32(out, j_t, rt);
        PatchRel32(out, j_f, rf);
    }

    // 5. h_has_war_with: (ECX=off_sub, EDX=target_tag, R8D=off_peace, RDI=diplo, R12=gs, R13=tag_table) -> EAX=0/1/2
    align16();
    addrs.h_has_war_with = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        // r9d = off_sub
        U8(out, 0x41); U8(out, 0x89); U8(out, 0xC9);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xC2);
        // rcx = tag_table[target_tag]
        U8(out, 0x49); U8(out, 0x63); U8(out, 0x4C); U8(out, 0x85); U8(out, 0x00);
        // r11 = gs->countries
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffCountries));
        U8(out, 0x4D); U8(out, 0x8B); U8(out, 0x1C); U8(out, 0x04);
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xDB);
        const size_t jf1 = EmitRel32Branch(out, 0x84);
        // rdx = countries[rcx]; test rdx,rdx; jz fb
        U8(out, 0x49); U8(out, 0x8B); U8(out, 0x14); U8(out, 0xCB);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xD2);
        const size_t jf2 = EmitRel32Branch(out, 0x84);
        // [rdx + off_num_states] > 0
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffNumStates));
        U8(out, 0x83); U8(out, 0x3C); U8(out, 0x02); U8(out, 0x00);
        const size_t jf3 = EmitRel32Branch(out, 0x8E);
        // rax = [rdi+0x08]; test rax,rax; jz ret0
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x47); U8(out, 0x08);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z1 = EmitRel32Branch(out, 0x84);
        // rax = [rax+rcx*8]; test rax,rax; jz ret0
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x04); U8(out, 0xC8);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z2 = EmitRel32Branch(out, 0x84);
        // rax = [rax+r9]; test rax,rax; jz ret0
        U8(out, 0x4A); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x08);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z3 = EmitRel32Branch(out, 0x84);
        // cmp byte ptr [rax+r8], 0; sete al; movzx eax, al; ret
        U8(out, 0x42); U8(out, 0x80); U8(out, 0x3C); U8(out, 0x00); U8(out, 0x00);
        U8(out, 0x0F); U8(out, 0x94); U8(out, 0xC0);
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rfb = out.size();
        U8(out, 0xB8); U32(out, 2u); U8(out, 0xC3);
        PatchRel32(out, jf1, rfb);
        PatchRel32(out, jf2, rfb);
        PatchRel32(out, jf3, rfb);
        PatchRel32(out, z1, rf);
        PatchRel32(out, z2, rf);
        PatchRel32(out, z3, rf);
    }

    // 6. h_flag_scan: (RCX=vec_ptr, EDX=flag_id, R8D=val_cmp, R9D=cmp_op 0==,1>,2<) -> EAX=0/1
    align16();
    addrs.h_flag_scan = page_va + out.size();
    {
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC9);
        const size_t z1 = EmitRel32Branch(out, 0x84);
        U8(out, 0x44); U8(out, 0x8B); U8(out, 0x51); U8(out, 0x14); // mov r10d, [rcx+0x14]
        U8(out, 0x45); U8(out, 0x85); U8(out, 0xD2);
        const size_t z2 = EmitRel32Branch(out, 0x8E);
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x41); U8(out, 0x08); // mov rax, [rcx+0x08]
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z3 = EmitRel32Branch(out, 0x84);
        const size_t loop = out.size();
        U8(out, 0x39); U8(out, 0x50); U8(out, 0x08); // cmp [rax+0x08], edx
        const size_t jf = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x83); U8(out, 0xC0); U8(out, 0x30); // add rax, 0x30
        U8(out, 0x41); U8(out, 0xFF); U8(out, 0xCA);                // dec r10d
        const size_t jl = EmitRel32Branch(out, 0x85);
        PatchRel32(out, jl, loop);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        const size_t found = out.size();
        U8(out, 0x0F); U8(out, 0xBF); U8(out, 0x48); U8(out, 0x28); // movsx ecx, word [rax+0x28]
        // Dispatch op (0==, 1>, 2<) BEFORE cmp ecx, r8d so flags aren't clobbered!
        U8(out, 0x41); U8(out, 0x83); U8(out, 0xF9); U8(out, 0x01); // cmp r9d, 1
        const size_t j_gt = out.size(); U8(out, 0x74); U8(out, 0x00); // je op_gt
        const size_t j_lt = out.size(); U8(out, 0x77); U8(out, 0x00); // ja op_lt
        // op_eq:
        U8(out, 0x44); U8(out, 0x39); U8(out, 0xC1);                // cmp ecx, r8d
        U8(out, 0x0F); U8(out, 0x94); U8(out, 0xC0);                // sete al
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0);                // movzx eax, al
        U8(out, 0xC3);                                              // ret
        // op_gt:
        const size_t op_gt = out.size();
        out[j_gt + 1] = static_cast<uint8_t>(op_gt - (j_gt + 2));
        U8(out, 0x44); U8(out, 0x39); U8(out, 0xC1);                // cmp ecx, r8d
        U8(out, 0x0F); U8(out, 0x9F); U8(out, 0xC0);                // setg al
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0);                // movzx eax, al
        U8(out, 0xC3);                                              // ret
        // op_lt:
        const size_t op_lt = out.size();
        out[j_lt + 1] = static_cast<uint8_t>(op_lt - (j_lt + 2));
        U8(out, 0x44); U8(out, 0x39); U8(out, 0xC1);                // cmp ecx, r8d
        U8(out, 0x0F); U8(out, 0x9C); U8(out, 0xC0);                // setl al
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0);                // movzx eax, al
        U8(out, 0xC3);                                              // ret
        PatchRel32(out, z1, rf);
        PatchRel32(out, z2, rf);
        PatchRel32(out, z3, rf);
        PatchRel32(out, jf, found);
    }

    // 7. h_state_ctrl_own: (ECX=off_tag, EDX=state_id, R8D=mode, RSI=scope, R12=gs, R13=tag_table) -> EAX=0/1/2
    align16();
    addrs.h_state_ctrl_own = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        // r9d = off_tag
        U8(out, 0x41); U8(out, 0x89); U8(out, 0xC9);
        std::vector<size_t> falses;
        // if mode == 0 -> edx already has static state_id
        U8(out, 0x45); U8(out, 0x85); U8(out, 0xC0);
        const size_t j_have_id0 = EmitRel32Branch(out, 0x84);
        // if mode == 1 -> THIS: edx = [rsi+0xA8]
        U8(out, 0x41); U8(out, 0x83); U8(out, 0xF8); U8(out, 0x01);
        const size_t j_not1 = EmitRel32Branch(out, 0x85);
        U8(out, 0x8B); U8(out, 0x96); U32(out, 0xA8u);
        const size_t j_have_id1 = EmitJmpRel32(out);
        const size_t chk_links = out.size();
        PatchRel32(out, j_not1, chk_links);
        // mode 2=ROOT(0x18), 4=FROM(0x28), else PREV(0x20)
        U8(out, 0x41); U8(out, 0x83); U8(out, 0xF8); U8(out, 0x02);
        const size_t j_n2 = EmitRel32Branch(out, 0x85);
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x46); U8(out, 0x18);
        const size_t j_ld1 = EmitJmpRel32(out);
        const size_t chk4 = out.size();
        PatchRel32(out, j_n2, chk4);
        U8(out, 0x41); U8(out, 0x83); U8(out, 0xF8); U8(out, 0x04);
        const size_t j_n4 = EmitRel32Branch(out, 0x85);
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x46); U8(out, 0x28);
        const size_t j_ld2 = EmitJmpRel32(out);
        const size_t prev_l = out.size();
        PatchRel32(out, j_n4, prev_l);
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x46); U8(out, 0x20);
        const size_t ld_id = out.size();
        PatchRel32(out, j_ld1, ld_id);
        PatchRel32(out, j_ld2, ld_id);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        falses.push_back(EmitRel32Branch(out, 0x84));
        U8(out, 0x8B); U8(out, 0x90); U32(out, 0xA8u);
        const size_t have_id = out.size();
        PatchRel32(out, j_have_id0, have_id);
        PatchRel32(out, j_have_id1, have_id);

        // Bounds check: 1 <= edx < [r12 + env.off_gs_states_cnt]
        U8(out, 0x83); U8(out, 0xFA); U8(out, 0x01);
        falses.push_back(EmitRel32Branch(out, 0x8C));
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffStatesCnt));
        U8(out, 0x41); U8(out, 0x3B); U8(out, 0x14); U8(out, 0x04);
        falses.push_back(EmitRel32Branch(out, 0x8D));
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffStatesPtr));
        U8(out, 0x49); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x04);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        falses.push_back(EmitRel32Branch(out, 0x84));
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xD2);
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x04); U8(out, 0xD0);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        falses.push_back(EmitRel32Branch(out, 0x84));
        // eax = state->[r9], edx = [rsi+0x08]
        U8(out, 0x42); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x08);
        U8(out, 0x8B); U8(out, 0x56); U8(out, 0x08);
        U8(out, 0x39); U8(out, 0xD0);
        const size_t j_t = EmitRel32Branch(out, 0x84);
        U8(out, 0x85); U8(out, 0xC0);
        falses.push_back(EmitRel32Branch(out, 0x84));
        U8(out, 0x85); U8(out, 0xD2);
        falses.push_back(EmitRel32Branch(out, 0x84));
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xC8);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xD2);
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x44); U8(out, 0x8D); U8(out, 0x00);
        U8(out, 0x41); U8(out, 0x39); U8(out, 0x44); U8(out, 0x95); U8(out, 0x00);
        U8(out, 0x0F); U8(out, 0x94); U8(out, 0xC0);
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rt = out.size();
        U8(out, 0xB8); U32(out, 1u); U8(out, 0xC3);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        for (size_t p : falses) PatchRel32(out, p, rf);
        PatchRel32(out, j_t, rt);
    }

    // 8. h_has_gov_id: (EDX=ideo_id, RBX=ctry) -> EAX=0/1
    align16();
    addrs.h_has_gov_id = page_va + out.size();
    {
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x83); U32(out, 0xF90u);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z1 = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x80); U32(out, 0xD0u);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z2 = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x40); U8(out, 0x18);
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z3 = EmitRel32Branch(out, 0x84);
        U8(out, 0x39); U8(out, 0x50); U8(out, 0x08); // cmp [rax+0x08], edx
        U8(out, 0x0F); U8(out, 0x94); U8(out, 0xC0);
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        PatchRel32(out, z1, rf);
        PatchRel32(out, z2, rf);
        PatchRel32(out, z3, rf);
    }

    // 9. h_diplo_has_war: (ECX=off_flag, EDX=off_cnt, RDI=diplo) -> EAX=0/1
    // Note: calls env_copy_.fn_diplo_has_war(rdi, 0) on slow path -> MUST align RSP (sub 0x28)!
    align16();
    addrs.h_diplo_has_war = page_va + out.size();
    {
        U8(out, 0x83); U8(out, 0x3C); U8(out, 0x0F); U8(out, 0x00); // cmp [rdi+rcx], 0
        const size_t j1 = EmitRel32Branch(out, 0x85);
        U8(out, 0x83); U8(out, 0x3C); U8(out, 0x17); U8(out, 0x00); // cmp [rdi+rdx], 0
        const size_t j0 = EmitRel32Branch(out, 0x84);
        EmitMovR10Env(out, env_ptr);
        U8(out, 0x49); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffFnHasWar));
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t j0b = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x83); U8(out, 0xEC); U8(out, 0x28); // sub rsp, 0x28 (align 16 + shadow)
        U8(out, 0x48); U8(out, 0x89); U8(out, 0xF9);                // mov rcx, rdi
        U8(out, 0x31); U8(out, 0xD2);                                // xor edx, edx
        U8(out, 0xFF); U8(out, 0xD0);                                // call rax
        U8(out, 0x48); U8(out, 0x83); U8(out, 0xC4); U8(out, 0x28); // add rsp, 0x28
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0); U8(out, 0xC3);
        const size_t r1 = out.size();
        U8(out, 0xB8); U32(out, 1u); U8(out, 0xC3);
        const size_t r0 = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        PatchRel32(out, j1, r1);
        PatchRel32(out, j0, r0);
        PatchRel32(out, j0b, r0);
    }

    // 10. h_state_sub_byte: (ECX=off_byte, EDX=off_sub, RSI=scope, R12=gs) -> EAX=0/1
    align16();
    addrs.h_state_sub_byte = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0x86); U32(out, 0xA8u); // movsxd rax, [rsi+0xA8]
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffStatesCnt));
        U8(out, 0x43); U8(out, 0x3B); U8(out, 0x04); U8(out, 0x04); // cmp eax, [r12+r8]
        const size_t z1 = EmitRel32Branch(out, 0x8D);
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x4A); U8(out, static_cast<uint8_t>(kEnvOffStatesPtr));
        U8(out, 0x4F); U8(out, 0x8B); U8(out, 0x0C); U8(out, 0x0C); // mov r9, [r12+r9]
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xC9);
        const size_t z2 = EmitRel32Branch(out, 0x84);
        U8(out, 0x49); U8(out, 0x8B); U8(out, 0x04); U8(out, 0xC1); // mov rax, [r9+rax*8]
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z3 = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x10); // mov rax, [rax+rdx]
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t z4 = EmitRel32Branch(out, 0x84);
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0x04); U8(out, 0x08); // movzx eax, [rax+rcx]
        U8(out, 0xC3);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        PatchRel32(out, z1, rf);
        PatchRel32(out, z2, rf);
        PatchRel32(out, z3, rf);
        PatchRel32(out, z4, rf);
    }

    // 11. h_is_ai_eq: (ECX=expected_bool, RSI=scope, R12=gs) -> EAX=0/1/2(fallback)
    align16();
    addrs.h_is_ai_eq = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        U8(out, 0x49); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffFnIsAi));
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t jfb = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x83); U8(out, 0xEC); U8(out, 0x28); // sub rsp, 0x28 (align16 + shadow)
        U8(out, 0x88); U8(out, 0x4C); U8(out, 0x24); U8(out, 0x20); // mov [rsp+0x20], cl
        U8(out, 0x4C); U8(out, 0x89); U8(out, 0xE1);                // mov rcx, r12 (gs)
        U8(out, 0x48); U8(out, 0x8D); U8(out, 0x56); U8(out, 0x08); // lea rdx, [rsi+0x08]
        U8(out, 0xFF); U8(out, 0xD0);                               // call rax
        U8(out, 0x84); U8(out, 0xC0);                               // test al, al
        const size_t j_ai1 = EmitRel32Branch(out, 0x85);
        EmitMovR10Env(out, env_ptr);
        U8(out, 0x4D); U8(out, 0x8B); U8(out, 0x5A); U8(out, static_cast<uint8_t>(kEnvOffPObsFlag));
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xDB);                // test r11, r11
        const size_t j_ai0 = EmitRel32Branch(out, 0x84);
        U8(out, 0x41); U8(out, 0x80); U8(out, 0x3B); U8(out, 0x00); // cmp byte ptr [r11], 0
        const size_t j_ai1b = EmitRel32Branch(out, 0x85);
        const size_t lbl0 = out.size();
        U8(out, 0x32); U8(out, 0xC0);                               // xor al, al
        const size_t j_cmp = EmitJmpRel32(out);
        const size_t lbl1 = out.size();
        U8(out, 0xB0); U8(out, 0x01);                               // mov al, 1
        const size_t lbl_cmp = out.size();
        U8(out, 0x3A); U8(out, 0x44); U8(out, 0x24); U8(out, 0x20); // cmp al, [rsp+0x20]
        U8(out, 0x0F); U8(out, 0x94); U8(out, 0xC0);                // sete al
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0);                // movzx eax, al
        U8(out, 0x48); U8(out, 0x83); U8(out, 0xC4); U8(out, 0x28); // add rsp, 0x28
        U8(out, 0xC3);
        const size_t fb = out.size();
        U8(out, 0xB8); U32(out, 2u); U8(out, 0xC3);
        PatchRel32(out, jfb, fb);
        PatchRel32(out, j_ai1, lbl1);
        PatchRel32(out, j_ai1b, lbl1);
        PatchRel32(out, j_ai0, lbl0);
        PatchRel32(out, j_cmp, lbl_cmp);
    }

    // 12. h_state_scope_tag: (ECX=off_tag, EDX=target_tag, RSI=scope, R12=gs, R13=tag_table) -> EAX=0/1/2
    align16();
    addrs.h_state_scope_tag = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        U8(out, 0x41); U8(out, 0x89); U8(out, 0xC9); // r9d = off_tag
        U8(out, 0x48); U8(out, 0x63); U8(out, 0x86); U32(out, 0xA8u); // movsxd rax, [rsi+0xA8]
        U8(out, 0x83); U8(out, 0xF8); U8(out, 0x01);
        const size_t jf1 = EmitRel32Branch(out, 0x8C);
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffStatesCnt));
        U8(out, 0x43); U8(out, 0x3B); U8(out, 0x04); U8(out, 0x04);
        const size_t jf2 = EmitRel32Branch(out, 0x8D);
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x42); U8(out, static_cast<uint8_t>(kEnvOffStatesPtr));
        U8(out, 0x4F); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x04);
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xC0);
        const size_t jf3 = EmitRel32Branch(out, 0x84);
        U8(out, 0x49); U8(out, 0x8B); U8(out, 0x04); U8(out, 0xC0); // rax = states[sid]
        U8(out, 0x48); U8(out, 0x85); U8(out, 0xC0);
        const size_t jf4 = EmitRel32Branch(out, 0x84);
        U8(out, 0x42); U8(out, 0x8B); U8(out, 0x04); U8(out, 0x08); // eax = [state + off_tag]
        U8(out, 0x39); U8(out, 0xD0);
        const size_t jt = EmitRel32Branch(out, 0x84);
        U8(out, 0x85); U8(out, 0xC0);
        const size_t z1 = EmitRel32Branch(out, 0x84);
        U8(out, 0x85); U8(out, 0xD2);
        const size_t z2 = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xC8);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xD2);
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x44); U8(out, 0x8D); U8(out, 0x00);
        U8(out, 0x41); U8(out, 0x39); U8(out, 0x44); U8(out, 0x95); U8(out, 0x00);
        U8(out, 0x0F); U8(out, 0x94); U8(out, 0xC0);
        U8(out, 0x0F); U8(out, 0xB6); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rt = out.size();
        U8(out, 0xB8); U32(out, 1u); U8(out, 0xC3);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rfb = out.size();
        U8(out, 0xB8); U32(out, 2u); U8(out, 0xC3);
        PatchRel32(out, jf1, rfb); PatchRel32(out, jf2, rfb);
        PatchRel32(out, jf3, rfb); PatchRel32(out, jf4, rfb);
        PatchRel32(out, jt, rt); PatchRel32(out, z1, rf); PatchRel32(out, z2, rf);
    }

    // 13. h_state_core_of: (ECX=off_arr, EDX=target_tag, R8D=off_cnt, RSI=scope, R12=gs, R13=tag_table) -> EAX=0/1/2
    align16();
    addrs.h_state_core_of = page_va + out.size();
    {
        EmitMovR10Env(out, env_ptr);
        U8(out, 0x41); U8(out, 0x89); U8(out, 0xC9); // r9d = off_arr
        U8(out, 0x85); U8(out, 0xD2);                // test edx, edx; jle fb
        const size_t jf0 = EmitRel32Branch(out, 0x8E);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0x86); U32(out, 0xA8u); // movsxd rax, [rsi+0xA8]
        U8(out, 0x83); U8(out, 0xF8); U8(out, 0x01);
        const size_t jf1 = EmitRel32Branch(out, 0x8C);
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x5A); U8(out, static_cast<uint8_t>(kEnvOffStatesCnt));
        U8(out, 0x43); U8(out, 0x3B); U8(out, 0x04); U8(out, 0x1C); // cmp eax, [r12+r11]
        const size_t jf2 = EmitRel32Branch(out, 0x8D);
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x5A); U8(out, static_cast<uint8_t>(kEnvOffStatesPtr));
        U8(out, 0x4F); U8(out, 0x8B); U8(out, 0x1C); U8(out, 0x1C); // mov r11, [r12+r11]
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xDB);
        const size_t jf3 = EmitRel32Branch(out, 0x84);
        U8(out, 0x4D); U8(out, 0x8B); U8(out, 0x1C); U8(out, 0xC3); // mov r11, [r11+rax*8]
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xDB);
        const size_t jf4 = EmitRel32Branch(out, 0x84);
        U8(out, 0x43); U8(out, 0x8B); U8(out, 0x0C); U8(out, 0x03); // mov ecx, [r11+r8] (count)
        U8(out, 0x85); U8(out, 0xC9);
        const size_t z1 = EmitRel32Branch(out, 0x8E);
        U8(out, 0x4F); U8(out, 0x8B); U8(out, 0x1C); U8(out, 0x0B); // mov r11, [r11+r9] (arr)
        U8(out, 0x4D); U8(out, 0x85); U8(out, 0xDB);
        const size_t z2 = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x63); U8(out, 0xC2);                // movsxd rax, edx
        U8(out, 0x45); U8(out, 0x8B); U8(out, 0x44); U8(out, 0x85); U8(out, 0x00); // r8d = tag_table[target_tag]
        const size_t loop = out.size();
        U8(out, 0x41); U8(out, 0x8B); U8(out, 0x03);                // mov eax, [r11]
        U8(out, 0x39); U8(out, 0xD0);                               // cmp eax, edx
        const size_t jt1 = EmitRel32Branch(out, 0x84);
        U8(out, 0x85); U8(out, 0xC0);                               // test eax, eax
        const size_t skip = EmitRel32Branch(out, 0x84);
        U8(out, 0x48); U8(out, 0x98);                               // cdqe
        U8(out, 0x45); U8(out, 0x39); U8(out, 0x44); U8(out, 0x85); U8(out, 0x00); // cmp [r13+rax*4], r8d
        const size_t jt2 = EmitRel32Branch(out, 0x84);
        const size_t next = out.size();
        PatchRel32(out, skip, next);
        U8(out, 0x49); U8(out, 0x83); U8(out, 0xC3); U8(out, 0x04); // add r11, 4
        U8(out, 0xFF); U8(out, 0xC9);                               // dec ecx
        const size_t jnz = EmitRel32Branch(out, 0x85);
        PatchRel32(out, jnz, loop);
        const size_t rf = out.size();
        U8(out, 0x31); U8(out, 0xC0); U8(out, 0xC3);
        const size_t rt = out.size();
        U8(out, 0xB8); U32(out, 1u); U8(out, 0xC3);
        const size_t rfb = out.size();
        U8(out, 0xB8); U32(out, 2u); U8(out, 0xC3);
        PatchRel32(out, jf0, rfb); PatchRel32(out, jf1, rfb); PatchRel32(out, jf2, rfb);
        PatchRel32(out, jf3, rfb); PatchRel32(out, jf4, rfb);
        PatchRel32(out, z1, rf); PatchRel32(out, z2, rf);
        PatchRel32(out, jt1, rt); PatchRel32(out, jt2, rt);
    }
}

} // namespace

bool EmitLeafInliningChainStub(TriggerChainOp op,
                               const JitLeafSpec* leaves,
                               size_t count,
                               const JitEnvAddrs& env,
                               std::vector<uint8_t>& out_bytes,
                               uintptr_t stub_va,
                               const JitHelperAddrs* helpers) noexcept {
    out_bytes.clear();
    if (count > 16u || (count > 0u && !leaves)) return false;

    const bool use_helpers = (helpers && helpers->valid() && stub_va != 0u);

    bool need_country_guard = false;
    bool need_country_ptr   = false;
    bool need_diplo_ptr     = false;
    bool need_state_guard   = false;
    bool need_state_ptr     = false;
    bool need_gs_regs       = false;

    for (size_t i = 0; i < count; ++i) {
        const auto& lf = leaves[i];
        if (lf.scope_mode == 1u) need_country_guard = true;
        if (lf.scope_mode == 2u) need_state_guard   = true;
        if (LeafOpNeedsCountry(lf.op)) { need_country_guard = true; need_country_ptr = true; }
        if (LeafOpNeedsDiplo(lf.op))   { need_diplo_ptr = true; }
        if (LeafOpNeedsState(lf.op))   { need_state_guard = true; need_state_ptr = true; }
        if (LeafOpNeedsGs(lf.op))      { need_gs_regs = true; }
        if (lf.op == InlineLeafOp::TagIdEq || lf.op == InlineLeafOp::StateControlOrOwnStatic) {
            need_country_guard = true;
        }
        if (lf.op == InlineLeafOp::StateScopeTagEq || lf.op == InlineLeafOp::StateCoreOfStatic) {
            need_state_guard = true;
        }

        switch (lf.op) {
            case InlineLeafOp::VirtualV22:
                if (!lf.node_ptr || !lf.fn_ptr) return false;
                break;
            case InlineLeafOp::ConstBool:
            case InlineLeafOp::HasGovIdEq:
            case InlineLeafOp::CountryStaticFlag:
                break;
            case InlineLeafOp::GlobalStaticFlag:
                if (!env.p_gamestate_ptr) return false;
                break;
            case InlineLeafOp::GameRuleConst:
                if (!env.p_gamestate_ptr || !lf.node_ptr || !lf.fn_ptr) return false;
                break;
            case InlineLeafOp::GlobalBitMask:
            case InlineLeafOp::GlobalByteEq:
                if (!lf.fn_ptr) return false;
                break;
            case InlineLeafOp::IronmanEq:
                if (!lf.fn_ptr || !env.p_gamestate_ptr) return false;
                break;
            case InlineLeafOp::DiploHasWarEq:
                if (!lf.fn_ptr && !env.fn_diplo_has_war) return false;
                break;
            case InlineLeafOp::OriginalTagEq:
            case InlineLeafOp::TagIdEq:
            case InlineLeafOp::HasWarWithTagEq:
                if (!env.p_gamestate_ptr || !env.off_gs_tag_table ||
                    !env.off_gs_countries || !env.off_country_num_states) return false;
                if (lf.op == InlineLeafOp::HasWarWithTagEq && !env.off_country_diplo) return false;
                break;
            case InlineLeafOp::StateControlOrOwnStatic:
                if (!env.p_gamestate_ptr || !env.off_gs_tag_table ||
                    !env.off_gs_states_ptr || !env.off_gs_states_cnt) return false;
                break;
            case InlineLeafOp::IsAiEq:
                if (!env.p_gamestate_ptr || !env.fn_is_ai) return false;
                break;
            case InlineLeafOp::StateScopeTagEq:
            case InlineLeafOp::StateCoreOfStatic:
                if (!env.p_gamestate_ptr || !env.off_gs_tag_table ||
                    !env.off_gs_states_ptr || !env.off_gs_states_cnt) return false;
                break;
            default:
                if (static_cast<size_t>(lf.op) >= kInlineLeafOpCount) return false;
                break;
        }
    }
    const bool need_tag_gs = [&]() {
        for (size_t i = 0; i < count; ++i) {
            if (LeafOpNeedsTagTable(leaves[i].op)) return true;
        }
        return false;
    }();
    if (need_country_ptr && (!env.p_gamestate_ptr || !env.off_gs_tag_table || !env.off_gs_countries)) return false;
    if (need_state_ptr && (!env.p_gamestate_ptr || !env.off_gs_states_ptr || !env.off_gs_states_cnt)) return false;
    if (need_diplo_ptr && !env.off_country_diplo) return false;
    if (need_tag_gs && (!env.p_gamestate_ptr || !env.off_gs_tag_table)) return false;

    try {
        out_bytes.reserve(64 + count * 32 + 64);

        // Windows x64 ABI prologue: entry RSP%16==8 -> 5 pushes -> 0 -> sub 0x20 -> 0 (32B shadow + aligned!)
        U8(out_bytes, 0x53); // push rbx
        U8(out_bytes, 0x56); // push rsi
        U8(out_bytes, 0x57); // push rdi
        U8(out_bytes, 0x41); U8(out_bytes, 0x54); // push r12
        U8(out_bytes, 0x41); U8(out_bytes, 0x55); // push r13
        U8(out_bytes, 0x48); U8(out_bytes, 0x83); U8(out_bytes, 0xEC); U8(out_bytes, 0x20);
        U8(out_bytes, 0x48); U8(out_bytes, 0x89); U8(out_bytes, 0xD6); // mov rsi, rdx

        std::vector<size_t> fallback_patches;

        // Up-front scope guards
        if (need_country_guard) {
            U8(out_bytes, 0x83); U8(out_bytes, 0x7E); U8(out_bytes, 0x08); U8(out_bytes, 0x00);
            fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x8E));
        }
        if (need_state_guard) {
            U8(out_bytes, 0x83); U8(out_bytes, 0xBE); U32(out_bytes, 0xA8u); U8(out_bytes, 0x00);
            fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x8E));
        }

        // Load R12=gs, R13=tag_table ONCE per stub!
        if (need_gs_regs) {
            if (use_helpers) {
                EmitCallAbsRel32(out_bytes, stub_va, helpers->h_load_gs_tag);
                U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
            } else {
                EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(env.p_gamestate_ptr));
                U8(out_bytes, 0x4C); U8(out_bytes, 0x8B); U8(out_bytes, 0x20); // mov r12, [rax]
                U8(out_bytes, 0x4D); U8(out_bytes, 0x85); U8(out_bytes, 0xE4);
                fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                if (env.off_gs_tag_table) {
                    U8(out_bytes, 0x4D); U8(out_bytes, 0x8B); U8(out_bytes, 0xAC); U8(out_bytes, 0x24);
                    U32(out_bytes, env.off_gs_tag_table);
                    if (need_country_ptr || need_tag_gs) {
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x85); U8(out_bytes, 0xED);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                    }
                }
            }
        }

        // Resolve CCountry* once into callee-saved RBX
        if (need_country_ptr) {
            if (use_helpers) {
                EmitCallAbsRel32(out_bytes, stub_va, helpers->h_resolve_country);
                U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
            } else {
                U8(out_bytes, 0x48); U8(out_bytes, 0x63); U8(out_bytes, 0x4E); U8(out_bytes, 0x08);
                U8(out_bytes, 0x49); U8(out_bytes, 0x63); U8(out_bytes, 0x4C); U8(out_bytes, 0x8D); U8(out_bytes, 0x00);
                U8(out_bytes, 0x49); U8(out_bytes, 0x8B); U8(out_bytes, 0x84); U8(out_bytes, 0x24);
                U32(out_bytes, env.off_gs_countries);
                U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x1C); U8(out_bytes, 0xC8);
                U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xDB);
                fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
            }
        }

        // Resolve CDiplo* once into callee-saved RDI
        if (need_diplo_ptr) {
            U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0xBB); U32(out_bytes, env.off_country_diplo);
            U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xFF);
            fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
        }

        const uint8_t jcc_opcode = (op == TriggerChainOp::And) ? 0x84 : 0x85;
        const uint8_t fallthrough_ret = (op != TriggerChainOp::Or) ? 1u : 0u;
        const uint8_t short_ret       = (op == TriggerChainOp::Or) ? 1u : 0u;

        struct ShortExit { size_t branch_pos; uint32_t inlined; uint32_t virt; };
        std::vector<ShortExit> short_exits;
        short_exits.reserve(count);

        uint32_t inlined_so_far = 0;
        uint32_t virt_so_far = 0;

        for (size_t i = 0; i < count; ++i) {
            const auto& lf = leaves[i];
            const uint8_t exp = lf.expected_bool ? 1u : 0u;

            if (IsInlineLeafOp(lf.op)) ++inlined_so_far;
            else ++virt_so_far;

            switch (lf.op) {
                case InlineLeafOp::VirtualV22:
                case InlineLeafOp::VirtualV3: {
                    EmitMovRcxImm64(out_bytes, static_cast<uint64_t>(lf.node_ptr));
                    U8(out_bytes, 0x48); U8(out_bytes, 0x89); U8(out_bytes, 0xF2);
                    EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(lf.fn_ptr));
                    U8(out_bytes, 0xFF); U8(out_bytes, 0xD0);
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::ConstBool: {
                    if (exp) { U8(out_bytes, 0xB0); U8(out_bytes, 0x01); }
                    else     { U8(out_bytes, 0x32); U8(out_bytes, 0xC0); }
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::GlobalBitMask: {
                    if (lf.field_off == 0u) {
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                    } else {
                        EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(lf.fn_ptr));
                        U8(out_bytes, 0x8B); U8(out_bytes, 0x08);
                        U8(out_bytes, 0x81); U8(out_bytes, 0xE1); U32(out_bytes, lf.field_off);
                        U8(out_bytes, 0x81); U8(out_bytes, 0xF9); U32(out_bytes, lf.field_off);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                    }
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::GlobalByteEq: {
                    EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(lf.fn_ptr));
                    U8(out_bytes, 0x0F); U8(out_bytes, 0xB6); U8(out_bytes, 0x00);
                    EmitCmpBoolExpectedAndTest(out_bytes, exp);
                    break;
                }
                case InlineLeafOp::IronmanEq: {
                    EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(lf.fn_ptr));
                    U8(out_bytes, 0x80); U8(out_bytes, 0x38); U8(out_bytes, 0x00);
                    const size_t j_ovr = out_bytes.size(); U8(out_bytes, 0x75); U8(out_bytes, 0x00);
                    // R12 already holds gs!
                    U8(out_bytes, 0x41); U8(out_bytes, 0x0F); U8(out_bytes, 0xB6); U8(out_bytes, 0x84);
                    U8(out_bytes, 0x24); U32(out_bytes, lf.aux_off);
                    U8(out_bytes, 0x24); U8(out_bytes, 0x01);
                    U8(out_bytes, 0x3C); U8(out_bytes, exp);
                    U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                    const size_t j_end = out_bytes.size(); U8(out_bytes, 0xEB); U8(out_bytes, 0x00);
                    const size_t ovr_lbl = out_bytes.size();
                    U8(out_bytes, 0xB0); U8(out_bytes, 0x01);
                    const size_t end_lbl = out_bytes.size();
                    out_bytes[j_ovr + 1] = static_cast<uint8_t>(ovr_lbl - (j_ovr + 2));
                    out_bytes[j_end + 1] = static_cast<uint8_t>(end_lbl - (j_end + 2));
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::CountryByteEq: {
                    U8(out_bytes, 0x80); U8(out_bytes, 0xBB); U32(out_bytes, lf.field_off); U8(out_bytes, exp);
                    U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::CountryI32Gt0Eq: {
                    U8(out_bytes, 0x83); U8(out_bytes, 0xBB); U32(out_bytes, lf.field_off); U8(out_bytes, 0x00);
                    U8(out_bytes, 0x0F); U8(out_bytes, 0x9F); U8(out_bytes, 0xC0);
                    EmitCmpBoolExpectedAndTest(out_bytes, exp);
                    break;
                }
                case InlineLeafOp::DiploByteEq: {
                    U8(out_bytes, 0x80); U8(out_bytes, 0xBF); U32(out_bytes, lf.field_off); U8(out_bytes, exp);
                    U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::DiploI32Gt0Eq: {
                    U8(out_bytes, 0x83); U8(out_bytes, 0xBF); U32(out_bytes, lf.field_off); U8(out_bytes, 0x00);
                    U8(out_bytes, 0x0F); U8(out_bytes, 0x9F); U8(out_bytes, 0xC0);
                    EmitCmpBoolExpectedAndTest(out_bytes, exp);
                    break;
                }
                case InlineLeafOp::DiploPtrNzEq: {
                    U8(out_bytes, 0x48); U8(out_bytes, 0x83); U8(out_bytes, 0xBF); U32(out_bytes, lf.field_off); U8(out_bytes, 0x00);
                    U8(out_bytes, 0x0F); U8(out_bytes, 0x95); U8(out_bytes, 0xC0);
                    EmitCmpBoolExpectedAndTest(out_bytes, exp);
                    break;
                }
                case InlineLeafOp::DiploPuppetEq: {
                    U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x87); U32(out_bytes, lf.field_off);
                    U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                    const size_t jz1 = out_bytes.size(); U8(out_bytes, 0x74); U8(out_bytes, 0x00);
                    U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x80); U32(out_bytes, lf.aux_off);
                    U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                    const size_t jz2 = out_bytes.size(); U8(out_bytes, 0x74); U8(out_bytes, 0x00);
                    U8(out_bytes, 0x0F); U8(out_bytes, 0xB6); U8(out_bytes, 0x80); U32(out_bytes, lf.byte_off);
                    const size_t jmp_cmp = out_bytes.size(); U8(out_bytes, 0xEB); U8(out_bytes, 0x00);
                    const size_t zero_lbl = out_bytes.size();
                    U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                    const size_t cmp_lbl = out_bytes.size();
                    out_bytes[jz1 + 1] = static_cast<uint8_t>(zero_lbl - (jz1 + 2));
                    out_bytes[jz2 + 1] = static_cast<uint8_t>(zero_lbl - (jz2 + 2));
                    out_bytes[jmp_cmp + 1] = static_cast<uint8_t>(cmp_lbl - (jmp_cmp + 2));
                    EmitCmpBoolExpectedAndTest(out_bytes, exp);
                    break;
                }
                case InlineLeafOp::DiploHasWarEq: {
                    if (use_helpers && helpers->h_diplo_has_war) {
                        EmitMovEcxImm32(out_bytes, lf.field_off);
                        EmitMovEdxImm32(out_bytes, lf.aux_off);
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_diplo_has_war);
                    } else {
                        const uintptr_t war_fn = lf.fn_ptr ? lf.fn_ptr : env.fn_diplo_has_war;
                        U8(out_bytes, 0x83); U8(out_bytes, 0xBF); U32(out_bytes, lf.field_off); U8(out_bytes, 0x00);
                        const size_t j_w1 = out_bytes.size(); U8(out_bytes, 0x75); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x83); U8(out_bytes, 0xBF); U32(out_bytes, lf.aux_off); U8(out_bytes, 0x00);
                        const size_t j_w0 = out_bytes.size(); U8(out_bytes, 0x74); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x89); U8(out_bytes, 0xF9);
                        U8(out_bytes, 0x33); U8(out_bytes, 0xD2);
                        EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(war_fn));
                        U8(out_bytes, 0xFF); U8(out_bytes, 0xD0);
                        const size_t j_c1 = out_bytes.size(); U8(out_bytes, 0xEB); U8(out_bytes, 0x00);
                        const size_t w1_lbl = out_bytes.size();
                        U8(out_bytes, 0xB0); U8(out_bytes, 0x01);
                        const size_t j_c2 = out_bytes.size(); U8(out_bytes, 0xEB); U8(out_bytes, 0x00);
                        const size_t w0_lbl = out_bytes.size();
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        const size_t cmp_lbl = out_bytes.size();
                        out_bytes[j_w1 + 1] = static_cast<uint8_t>(w1_lbl - (j_w1 + 2));
                        out_bytes[j_w0 + 1] = static_cast<uint8_t>(w0_lbl - (j_w0 + 2));
                        out_bytes[j_c1 + 1] = static_cast<uint8_t>(cmp_lbl - (j_c1 + 2));
                        out_bytes[j_c2 + 1] = static_cast<uint8_t>(cmp_lbl - (j_c2 + 2));
                    }
                    EmitCmpBoolExpectedAndTest(out_bytes, exp);
                    break;
                }
                case InlineLeafOp::StateSubByteEq: {
                    if (use_helpers && helpers->h_state_sub_byte) {
                        EmitMovEcxImm32(out_bytes, lf.field_off);
                        EmitMovEdxImm32(out_bytes, lf.aux_off);
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_state_sub_byte);
                    } else {
                        U8(out_bytes, 0x48); U8(out_bytes, 0x63); U8(out_bytes, 0x8E); U32(out_bytes, 0xA8u);
                        U8(out_bytes, 0x41); U8(out_bytes, 0x3B); U8(out_bytes, 0x8C); U8(out_bytes, 0x24); U32(out_bytes, env.off_gs_states_cnt);
                        const size_t jge = out_bytes.size(); U8(out_bytes, 0x7D); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x49); U8(out_bytes, 0x8B); U8(out_bytes, 0x84); U8(out_bytes, 0x24); U32(out_bytes, env.off_gs_states_ptr);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz2 = out_bytes.size(); U8(out_bytes, 0x74); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x04); U8(out_bytes, 0xC8);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz3 = out_bytes.size(); U8(out_bytes, 0x74); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x80); U32(out_bytes, lf.aux_off);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz4 = out_bytes.size(); U8(out_bytes, 0x74); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0xB6); U8(out_bytes, 0x80); U32(out_bytes, lf.field_off);
                        const size_t jmp_cmp = out_bytes.size(); U8(out_bytes, 0xEB); U8(out_bytes, 0x00);
                        const size_t zero_lbl = out_bytes.size();
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        const size_t cmp_lbl = out_bytes.size();
                        out_bytes[jge + 1] = static_cast<uint8_t>(zero_lbl - (jge + 2));
                        out_bytes[jz2 + 1] = static_cast<uint8_t>(zero_lbl - (jz2 + 2));
                        out_bytes[jz3 + 1] = static_cast<uint8_t>(zero_lbl - (jz3 + 2));
                        out_bytes[jz4 + 1] = static_cast<uint8_t>(zero_lbl - (jz4 + 2));
                        out_bytes[jmp_cmp + 1] = static_cast<uint8_t>(cmp_lbl - (jmp_cmp + 2));
                    }
                    EmitCmpBoolExpectedAndTest(out_bytes, exp);
                    break;
                }
                case InlineLeafOp::OriginalTagEq: {
                    const int32_t target_tag = static_cast<int32_t>(lf.aux_off);
                    if (target_tag <= 0) {
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                        break;
                    }
                    if (use_helpers && helpers->h_orig_tag_eq) {
                        EmitMovEcxImm32(out_bytes, lf.field_off);
                        EmitMovEdxImm32(out_bytes, static_cast<uint32_t>(target_tag));
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_orig_tag_eq);
                        U8(out_bytes, 0x3C); U8(out_bytes, 0x02); // cmp al, 2 (fallback)
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    } else {
                        U8(out_bytes, 0x8B); U8(out_bytes, 0x83); U32(out_bytes, lf.field_off);
                        U8(out_bytes, 0x8B); U8(out_bytes, 0x4B); U8(out_bytes, 0x08);
                        U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0x4F); U8(out_bytes, 0xC8);
                        U8(out_bytes, 0xB8); U32(out_bytes, static_cast<uint32_t>(target_tag));
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x63); U8(out_bytes, 0x44); U8(out_bytes, 0x85); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x8B); U8(out_bytes, 0x9C); U8(out_bytes, 0x24); U32(out_bytes, env.off_gs_countries);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x85); U8(out_bytes, 0xDB);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x4F); U8(out_bytes, 0x8B); U8(out_bytes, 0x04); U8(out_bytes, 0xC3);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x41); U8(out_bytes, 0x83); U8(out_bytes, 0xB8); U32(out_bytes, env.off_country_num_states); U8(out_bytes, 0x00);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x8E));
                        U8(out_bytes, 0x41); U8(out_bytes, 0x8B); U8(out_bytes, 0x80); U32(out_bytes, lf.field_off);
                        U8(out_bytes, 0x41); U8(out_bytes, 0x8B); U8(out_bytes, 0x50); U8(out_bytes, 0x08);
                        U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0x4F); U8(out_bytes, 0xD0);
                        U8(out_bytes, 0x39); U8(out_bytes, 0xD1);
                        const size_t je_true = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x85); U8(out_bytes, 0xC9);
                        const size_t jz_false1 = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x85); U8(out_bytes, 0xD2);
                        const size_t jz_false2 = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x63); U8(out_bytes, 0xC9);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x63); U8(out_bytes, 0xD2);
                        U8(out_bytes, 0x41); U8(out_bytes, 0x8B); U8(out_bytes, 0x44); U8(out_bytes, 0x8D); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x41); U8(out_bytes, 0x39); U8(out_bytes, 0x44); U8(out_bytes, 0x95); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                        const size_t jmp_done = EmitJmpRel32(out_bytes);
                        const size_t true_lbl = out_bytes.size();
                        U8(out_bytes, 0xB0); U8(out_bytes, 0x01);
                        const size_t jmp_done2 = EmitJmpRel32(out_bytes);
                        const size_t false_lbl = out_bytes.size();
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        const size_t done_lbl = out_bytes.size();
                        PatchRel32(out_bytes, je_true, true_lbl);
                        PatchRel32(out_bytes, jz_false1, false_lbl);
                        PatchRel32(out_bytes, jz_false2, false_lbl);
                        PatchRel32(out_bytes, jmp_done, done_lbl);
                        PatchRel32(out_bytes, jmp_done2, done_lbl);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    }
                    break;
                }
                case InlineLeafOp::IsAiEq: {
                    if (use_helpers && helpers->h_is_ai_eq) {
                        EmitMovEcxImm32(out_bytes, exp);
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_is_ai_eq);
                        U8(out_bytes, 0x3C); U8(out_bytes, 0x02);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    } else {
                        U8(out_bytes, 0x4C); U8(out_bytes, 0x89); U8(out_bytes, 0xE1); // mov rcx, r12
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8D); U8(out_bytes, 0x56); U8(out_bytes, 0x08); // lea rdx, [rsi+8]
                        EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(env.fn_is_ai));
                        U8(out_bytes, 0xFF); U8(out_bytes, 0xD0);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                        const size_t j_ai1 = EmitRel32Branch(out_bytes, 0x85);
                        if (env.p_observer_flag) {
                            EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(env.p_observer_flag));
                            U8(out_bytes, 0x80); U8(out_bytes, 0x38); U8(out_bytes, 0x00);
                            const size_t j_ai1b = EmitRel32Branch(out_bytes, 0x85);
                            U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                            const size_t j_d = EmitJmpRel32(out_bytes);
                            const size_t l1 = out_bytes.size();
                            PatchRel32(out_bytes, j_ai1, l1);
                            PatchRel32(out_bytes, j_ai1b, l1);
                            U8(out_bytes, 0xB0); U8(out_bytes, 0x01);
                            PatchRel32(out_bytes, j_d, out_bytes.size());
                        } else {
                            U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                            const size_t j_d = EmitJmpRel32(out_bytes);
                            PatchRel32(out_bytes, j_ai1, out_bytes.size());
                            U8(out_bytes, 0xB0); U8(out_bytes, 0x01);
                            PatchRel32(out_bytes, j_d, out_bytes.size());
                        }
                        EmitCmpBoolExpectedAndTest(out_bytes, exp);
                    }
                    break;
                }
                case InlineLeafOp::StateScopeTagEq: {
                    const int32_t target_tag = static_cast<int32_t>(lf.aux_off);
                    if (target_tag <= 0 || !use_helpers || !helpers->h_state_scope_tag) {
                        return false; // Compact Page-0 helper required for clean L2 stub density
                    }
                    EmitMovEcxImm32(out_bytes, lf.field_off);
                    EmitMovEdxImm32(out_bytes, static_cast<uint32_t>(target_tag));
                    EmitCallAbsRel32(out_bytes, stub_va, helpers->h_state_scope_tag);
                    U8(out_bytes, 0x3C); U8(out_bytes, 0x02);
                    fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::StateCoreOfStatic: {
                    const int32_t target_tag = static_cast<int32_t>(lf.aux_off);
                    if (target_tag <= 0 || !use_helpers || !helpers->h_state_core_of) {
                        return false; // Compact Page-0 helper required for clean L2 stub density
                    }
                    EmitMovEcxImm32(out_bytes, lf.field_off);
                    EmitMovEdxImm32(out_bytes, static_cast<uint32_t>(target_tag));
                    EmitMovR8dImm32(out_bytes, 0xBCu);
                    EmitCallAbsRel32(out_bytes, stub_va, helpers->h_state_core_of);
                    U8(out_bytes, 0x3C); U8(out_bytes, 0x02);
                    fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::TagIdEq: {
                    const int32_t target_tag = static_cast<int32_t>(lf.aux_off);
                    if (target_tag <= 0) {
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                        break;
                    }
                    if (use_helpers && helpers->h_tag_id_eq) {
                        EmitMovEdxImm32(out_bytes, static_cast<uint32_t>(target_tag));
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_tag_id_eq);
                        U8(out_bytes, 0x3C); U8(out_bytes, 0x02);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    } else {
                        U8(out_bytes, 0x48); U8(out_bytes, 0x83); U8(out_bytes, 0x7E); U8(out_bytes, 0x60); U8(out_bytes, 0x00);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x85));
                        U8(out_bytes, 0x48); U8(out_bytes, 0x83); U8(out_bytes, 0x7E); U8(out_bytes, 0x50); U8(out_bytes, 0x00);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x85));
                        U8(out_bytes, 0xB8); U32(out_bytes, static_cast<uint32_t>(target_tag));
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x63); U8(out_bytes, 0x44); U8(out_bytes, 0x85); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x8B); U8(out_bytes, 0x9C); U8(out_bytes, 0x24); U32(out_bytes, env.off_gs_countries);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x85); U8(out_bytes, 0xDB);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x4F); U8(out_bytes, 0x8B); U8(out_bytes, 0x04); U8(out_bytes, 0xC3);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x41); U8(out_bytes, 0x83); U8(out_bytes, 0xB8); U32(out_bytes, env.off_country_num_states); U8(out_bytes, 0x00);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x8E));
                        U8(out_bytes, 0x8B); U8(out_bytes, 0x46); U8(out_bytes, 0x08);
                        U8(out_bytes, 0x3D); U32(out_bytes, static_cast<uint32_t>(target_tag));
                        const size_t je_true = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz_false = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x63); U8(out_bytes, 0xC8);
                        U8(out_bytes, 0xBA); U32(out_bytes, static_cast<uint32_t>(target_tag));
                        U8(out_bytes, 0x41); U8(out_bytes, 0x8B); U8(out_bytes, 0x44); U8(out_bytes, 0x8D); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x41); U8(out_bytes, 0x39); U8(out_bytes, 0x44); U8(out_bytes, 0x95); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                        const size_t jmp_done = EmitJmpRel32(out_bytes);
                        const size_t true_lbl = out_bytes.size();
                        U8(out_bytes, 0xB0); U8(out_bytes, 0x01);
                        const size_t jmp_done2 = EmitJmpRel32(out_bytes);
                        const size_t false_lbl = out_bytes.size();
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        const size_t done_lbl = out_bytes.size();
                        PatchRel32(out_bytes, je_true, true_lbl);
                        PatchRel32(out_bytes, jz_false, false_lbl);
                        PatchRel32(out_bytes, jmp_done, done_lbl);
                        PatchRel32(out_bytes, jmp_done2, done_lbl);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    }
                    break;
                }
                case InlineLeafOp::HasWarWithTagEq: {
                    const int32_t target_tag = static_cast<int32_t>(lf.aux_off);
                    if (target_tag <= 0 || lf.field_off == 0u) {
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                        break;
                    }
                    if (use_helpers && helpers->h_has_war_with) {
                        EmitMovEcxImm32(out_bytes, lf.field_off);
                        EmitMovEdxImm32(out_bytes, static_cast<uint32_t>(target_tag));
                        EmitMovR8dImm32(out_bytes, lf.byte_off);
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_has_war_with);
                        U8(out_bytes, 0x3C); U8(out_bytes, 0x02);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    } else {
                        U8(out_bytes, 0xB8); U32(out_bytes, static_cast<uint32_t>(target_tag));
                        U8(out_bytes, 0x49); U8(out_bytes, 0x63); U8(out_bytes, 0x4C); U8(out_bytes, 0x85); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x8B); U8(out_bytes, 0x9C); U8(out_bytes, 0x24); U32(out_bytes, env.off_gs_countries);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x85); U8(out_bytes, 0xDB);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x8B); U8(out_bytes, 0x04); U8(out_bytes, 0xCB);
                        U8(out_bytes, 0x4D); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x41); U8(out_bytes, 0x83); U8(out_bytes, 0xB8); U32(out_bytes, env.off_country_num_states); U8(out_bytes, 0x00);
                        fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x8E));
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x47); U8(out_bytes, 0x08);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz1 = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x04); U8(out_bytes, 0xC8);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz2 = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x80); U32(out_bytes, lf.field_off);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz3 = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x80); U8(out_bytes, 0xB8); U32(out_bytes, lf.byte_off); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                        const size_t jmp_done = EmitJmpRel32(out_bytes);
                        const size_t false_lbl = out_bytes.size();
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        const size_t done_lbl = out_bytes.size();
                        PatchRel32(out_bytes, jz1, false_lbl);
                        PatchRel32(out_bytes, jz2, false_lbl);
                        PatchRel32(out_bytes, jz3, false_lbl);
                        PatchRel32(out_bytes, jmp_done, done_lbl);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    }
                    break;
                }
                case InlineLeafOp::GameRuleConst: {
                    // R12 already holds gs!
                    U8(out_bytes, 0x4D); U8(out_bytes, 0x8B); U8(out_bytes, 0x84); U8(out_bytes, 0x24); U32(out_bytes, 0x440u);
                    EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(lf.node_ptr));
                    U8(out_bytes, 0x49); U8(out_bytes, 0x39); U8(out_bytes, 0xC0);
                    fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x85));
                    U8(out_bytes, 0x41); U8(out_bytes, 0x81); U8(out_bytes, 0x78); U8(out_bytes, 0x14); U32(out_bytes, lf.field_off);
                    fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x85));
                    EmitMovRaxImm64(out_bytes, static_cast<uint64_t>(lf.fn_ptr));
                    U8(out_bytes, 0x49); U8(out_bytes, 0x39); U8(out_bytes, 0x40); U8(out_bytes, 0x08);
                    fallback_patches.push_back(EmitRel32Branch(out_bytes, 0x85));
                    if (exp) { U8(out_bytes, 0xB0); U8(out_bytes, 0x01); }
                    else     { U8(out_bytes, 0x32); U8(out_bytes, 0xC0); }
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::HasGovIdEq: {
                    if (use_helpers && helpers->h_has_gov_id) {
                        EmitMovEdxImm32(out_bytes, lf.aux_off);
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_has_gov_id);
                    } else {
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x83); U32(out_bytes, 0xF90u);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz1 = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x80); U32(out_bytes, 0xD0u);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz2 = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x40); U8(out_bytes, 0x18);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz3 = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x81); U8(out_bytes, 0x78); U8(out_bytes, 0x08); U32(out_bytes, lf.aux_off);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                        const size_t jmp_done = EmitJmpRel32(out_bytes);
                        const size_t false_lbl = out_bytes.size();
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        const size_t done_lbl = out_bytes.size();
                        PatchRel32(out_bytes, jz1, false_lbl);
                        PatchRel32(out_bytes, jz2, false_lbl);
                        PatchRel32(out_bytes, jz3, false_lbl);
                        PatchRel32(out_bytes, jmp_done, done_lbl);
                    }
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::CountryStaticFlag:
                case InlineLeafOp::GlobalStaticFlag: {
                    if (use_helpers && helpers->h_flag_scan) {
                        if (lf.op == InlineLeafOp::CountryStaticFlag) {
                            U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x8B); U32(out_bytes, 0x230u);
                        } else {
                            U8(out_bytes, 0x49); U8(out_bytes, 0x8B); U8(out_bytes, 0x8C); U8(out_bytes, 0x24); U32(out_bytes, 0x258u);
                        }
                        EmitMovEdxImm32(out_bytes, lf.aux_off);
                        EmitMovR8dImm32(out_bytes, lf.field_off);
                        EmitMovR9dImm32(out_bytes, lf.byte_off);
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_flag_scan);
                    } else {
                        if (lf.op == InlineLeafOp::CountryStaticFlag) {
                            U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x8B); U32(out_bytes, 0x230u);
                        } else {
                            U8(out_bytes, 0x49); U8(out_bytes, 0x8B); U8(out_bytes, 0x8C); U8(out_bytes, 0x24); U32(out_bytes, 0x258u);
                        }
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC9);
                        const size_t jz_vec = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x8B); U8(out_bytes, 0x51); U8(out_bytes, 0x14);
                        U8(out_bytes, 0x85); U8(out_bytes, 0xD2);
                        const size_t jle_cnt = EmitRel32Branch(out_bytes, 0x8E);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x41); U8(out_bytes, 0x08);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        const size_t jz_arr = EmitRel32Branch(out_bytes, 0x84);
                        const size_t loop_lbl = out_bytes.size();
                        U8(out_bytes, 0x81); U8(out_bytes, 0x78); U8(out_bytes, 0x08); U32(out_bytes, lf.aux_off);
                        const size_t je_found = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x83); U8(out_bytes, 0xC0); U8(out_bytes, 0x30);
                        U8(out_bytes, 0xFF); U8(out_bytes, 0xCA);
                        const size_t jnz_loop = EmitRel32Branch(out_bytes, 0x85);
                        PatchRel32(out_bytes, jnz_loop, loop_lbl);
                        const size_t false_lbl = out_bytes.size();
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        const size_t jmp_done = EmitJmpRel32(out_bytes);
                        const size_t found_lbl = out_bytes.size();
                        U8(out_bytes, 0x0F); U8(out_bytes, 0xBF); U8(out_bytes, 0x48); U8(out_bytes, 0x28);
                        U8(out_bytes, 0x81); U8(out_bytes, 0xF9); U32(out_bytes, lf.field_off);
                        U8(out_bytes, 0x0F);
                        U8(out_bytes, lf.byte_off == 1u ? 0x9F : (lf.byte_off == 2u ? 0x9C : 0x94));
                        U8(out_bytes, 0xC0);
                        const size_t done_lbl = out_bytes.size();
                        PatchRel32(out_bytes, jz_vec, false_lbl);
                        PatchRel32(out_bytes, jle_cnt, false_lbl);
                        PatchRel32(out_bytes, jz_arr, false_lbl);
                        PatchRel32(out_bytes, je_found, found_lbl);
                        PatchRel32(out_bytes, jmp_done, done_lbl);
                    }
                    U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    break;
                }
                case InlineLeafOp::StateControlOrOwnStatic: {
                    if (use_helpers && helpers->h_state_ctrl_own) {
                        EmitMovEcxImm32(out_bytes, lf.field_off);
                        EmitMovEdxImm32(out_bytes, lf.byte_off == 0u ? lf.aux_off : 0u);
                        EmitMovR8dImm32(out_bytes, lf.byte_off);
                        EmitCallAbsRel32(out_bytes, stub_va, helpers->h_state_ctrl_own);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    } else {
                        std::vector<size_t> false_patches;
                        if (lf.byte_off == 0u && lf.aux_off > 0u) {
                            U8(out_bytes, 0xB9); U32(out_bytes, lf.aux_off);
                        } else if (lf.byte_off == 1u) {
                            U8(out_bytes, 0x8B); U8(out_bytes, 0x8E); U32(out_bytes, 0xA8u);
                        } else {
                            const uint8_t link_off = (lf.byte_off == 2u) ? 0x18u : (lf.byte_off == 4u ? 0x28u : 0x20u);
                            U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x46); U8(out_bytes, link_off);
                            U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                            false_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                            U8(out_bytes, 0x8B); U8(out_bytes, 0x88); U32(out_bytes, 0xA8u);
                        }
                        U8(out_bytes, 0x83); U8(out_bytes, 0xF9); U8(out_bytes, 0x01);
                        false_patches.push_back(EmitRel32Branch(out_bytes, 0x8C));
                        U8(out_bytes, 0x41); U8(out_bytes, 0x3B); U8(out_bytes, 0x8C); U8(out_bytes, 0x24); U32(out_bytes, env.off_gs_states_cnt);
                        false_patches.push_back(EmitRel32Branch(out_bytes, 0x8D));
                        U8(out_bytes, 0x49); U8(out_bytes, 0x8B); U8(out_bytes, 0x84); U8(out_bytes, 0x24); U32(out_bytes, env.off_gs_states_ptr);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        false_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x48); U8(out_bytes, 0x63); U8(out_bytes, 0xC9);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x8B); U8(out_bytes, 0x04); U8(out_bytes, 0xC8);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        false_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x8B); U8(out_bytes, 0x80); U32(out_bytes, lf.field_off);
                        U8(out_bytes, 0x8B); U8(out_bytes, 0x56); U8(out_bytes, 0x08);
                        U8(out_bytes, 0x39); U8(out_bytes, 0xD0);
                        const size_t je_true = EmitRel32Branch(out_bytes, 0x84);
                        U8(out_bytes, 0x85); U8(out_bytes, 0xC0);
                        false_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x85); U8(out_bytes, 0xD2);
                        false_patches.push_back(EmitRel32Branch(out_bytes, 0x84));
                        U8(out_bytes, 0x48); U8(out_bytes, 0x63); U8(out_bytes, 0xC8);
                        U8(out_bytes, 0x48); U8(out_bytes, 0x63); U8(out_bytes, 0xD2);
                        U8(out_bytes, 0x41); U8(out_bytes, 0x8B); U8(out_bytes, 0x44); U8(out_bytes, 0x8D); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x41); U8(out_bytes, 0x39); U8(out_bytes, 0x44); U8(out_bytes, 0x95); U8(out_bytes, 0x00);
                        U8(out_bytes, 0x0F); U8(out_bytes, 0x94); U8(out_bytes, 0xC0);
                        const size_t jmp_done = EmitJmpRel32(out_bytes);
                        const size_t true_lbl = out_bytes.size();
                        U8(out_bytes, 0xB0); U8(out_bytes, 0x01);
                        const size_t jmp_done2 = EmitJmpRel32(out_bytes);
                        const size_t false_lbl = out_bytes.size();
                        U8(out_bytes, 0x32); U8(out_bytes, 0xC0);
                        const size_t done_lbl = out_bytes.size();
                        for (size_t fp : false_patches) PatchRel32(out_bytes, fp, false_lbl);
                        PatchRel32(out_bytes, je_true, true_lbl);
                        PatchRel32(out_bytes, jmp_done, done_lbl);
                        PatchRel32(out_bytes, jmp_done2, done_lbl);
                        U8(out_bytes, 0x84); U8(out_bytes, 0xC0);
                    }
                    break;
                }
                default:
                    return false;
            }

            short_exits.push_back({EmitRel32Branch(out_bytes, jcc_opcode), inlined_so_far, virt_so_far});
        }

        // Fallthrough return + SINGLE shared epilogue!
        U8(out_bytes, 0xB8); U32(out_bytes, PackRet(fallthrough_ret, inlined_so_far, virt_so_far));
        const size_t shared_epi = out_bytes.size();
        EmitEpilogue(out_bytes);

        // Compact short-circuit exits (mov eax, imm32; jmp rel32/rel8 -> shared_epi)
        for (size_t i = 0; i < short_exits.size(); ++i) {
            const size_t exit_lbl = out_bytes.size();
            PatchRel32(out_bytes, short_exits[i].branch_pos, exit_lbl);
            U8(out_bytes, 0xB8); U32(out_bytes, PackRet(short_ret, short_exits[i].inlined, short_exits[i].virt));
            const int64_t rel_epi = static_cast<int64_t>(shared_epi) - static_cast<int64_t>(out_bytes.size() + 2u);
            if (rel_epi >= -128 && rel_epi <= 127) {
                U8(out_bytes, 0xEB); U8(out_bytes, static_cast<uint8_t>(static_cast<int8_t>(rel_epi)));
            } else {
                PatchRel32(out_bytes, EmitJmpRel32(out_bytes), shared_epi);
            }
        }

        // Single fallback block (returns kJitFallbackSentinel = 0x80000000u)
        if (!fallback_patches.empty()) {
            const size_t fb_lbl = out_bytes.size();
            for (size_t p : fallback_patches) PatchRel32(out_bytes, p, fb_lbl);
            U8(out_bytes, 0xB8); U32(out_bytes, kJitFallbackSentinel);
            const int64_t rel_epi = static_cast<int64_t>(shared_epi) - static_cast<int64_t>(out_bytes.size() + 2u);
            if (rel_epi >= -128 && rel_epi <= 127) {
                U8(out_bytes, 0xEB); U8(out_bytes, static_cast<uint8_t>(static_cast<int8_t>(rel_epi)));
            } else {
                PatchRel32(out_bytes, EmitJmpRel32(out_bytes), shared_epi);
            }
        }
        return true;
    } catch (...) {
        out_bytes.clear();
        return false;
    }
}

bool EmitTriggerChainStub(TriggerChainOp op,
                          const TriggerLeafCall* leaves,
                          size_t count,
                          std::vector<uint8_t>& out_bytes) noexcept {
    if (count > 16u || (count > 0u && !leaves)) return false;
    JitLeafSpec specs[16]{};
    for (size_t i = 0; i < count; ++i) {
        specs[i].op = InlineLeafOp::VirtualV22;
        specs[i].node_ptr = leaves[i].node_ptr;
        specs[i].fn_ptr = leaves[i].v22_fn;
    }
    JitEnvAddrs env{};
    return EmitLeafInliningChainStub(op, specs, count, env, out_bytes);
}

void StrictWxJitArena::MergeEnv(const JitEnvAddrs& env) noexcept {
    if (env.p_gamestate_ptr)        env_copy_.p_gamestate_ptr        = env.p_gamestate_ptr;
    if (env.off_gs_tag_table)       env_copy_.off_gs_tag_table       = env.off_gs_tag_table;
    if (env.off_gs_countries)       env_copy_.off_gs_countries       = env.off_gs_countries;
    if (env.off_gs_states_ptr)      env_copy_.off_gs_states_ptr      = env.off_gs_states_ptr;
    if (env.off_gs_states_cnt)      env_copy_.off_gs_states_cnt      = env.off_gs_states_cnt;
    if (env.off_country_diplo)      env_copy_.off_country_diplo      = env.off_country_diplo;
    if (env.off_country_num_states) env_copy_.off_country_num_states = env.off_country_num_states;
    if (env.fn_diplo_has_war)       env_copy_.fn_diplo_has_war       = env.fn_diplo_has_war;
    if (env.fn_v3_std)              env_copy_.fn_v3_std              = env.fn_v3_std;
    if (env.fn_is_ai)               env_copy_.fn_is_ai               = env.fn_is_ai;
    if (env.p_observer_flag)        env_copy_.p_observer_flag        = env.p_observer_flag;
}

bool StrictWxJitArena::EnsureReserved() noexcept {
    if (base_) return true;
#ifdef _WIN32
    void* p = VirtualAlloc(nullptr, kMaxBytes, MEM_RESERVE, PAGE_NOACCESS);
    if (!p) return false;
    base_ = static_cast<uint8_t*>(p);
    next_page_ = 0;
    return true;
#else
    return false;
#endif
}

bool StrictWxJitArena::EnsureHelpers(const JitEnvAddrs& env) noexcept {
    MergeEnv(env);
    if (helpers_ready_) return true;
    if (next_page_ != 0 || !EnsureReserved()) return false;
#ifdef _WIN32
    void* p = VirtualAlloc(base_, kPageSize, MEM_COMMIT, PAGE_READWRITE);
    if (!p) return false;
    std::memset(p, 0xCC, kPageSize);
    std::vector<uint8_t> code;
    JitHelperAddrs h{};
    try {
        EmitPage0Helpers(reinterpret_cast<uintptr_t>(p), &env_copy_, code, h);
    } catch (...) {
        return false;
    }
    if (code.empty() || code.size() > kPageSize) return false;
    std::memcpy(p, code.data(), code.size());
    DWORD old_prot = 0;
    FlushInstructionCache(GetCurrentProcess(), p, kPageSize);
    if (!VirtualProtect(p, kPageSize, PAGE_EXECUTE_READ, &old_prot)) {
        return false;
    }
    helpers_ = h;
    helpers_bytes_ = code.size();
    helpers_ready_ = true;
    next_page_ = 1;
    sealed_pages_ = 1;
    return true;
#else
    return false;
#endif
}

bool StrictWxJitArena::EnsureStagingPage() noexcept {
    if (staging_page_) return true;
    if (sealed_pages_ >= kMaxPages || !EnsureReserved()) return false;
    if (next_page_ >= kMaxPages) return false;
#ifdef _WIN32
    uint8_t* addr = base_ + next_page_ * kPageSize;
    void* p = VirtualAlloc(addr, kPageSize, MEM_COMMIT, PAGE_READWRITE);
    if (!p) return false;
    std::memset(p, 0xCC, kPageSize);
    staging_page_ = static_cast<uint8_t*>(p);
    staging_used_ = 0;
    return true;
#else
    return false;
#endif
}

bool StrictWxJitArena::StageCompactStub(TriggerChainOp op,
                                        const JitLeafSpec* leaves,
                                        size_t count,
                                        const JitEnvAddrs& env,
                                        void* plan_cookie,
                                        size_t& out_stub_offset,
                                        size_t* out_stub_len) noexcept {
    if (!EnsureHelpers(env)) {
        // Graceful fallback without Page-0 helpers
        std::vector<uint8_t> code;
        if (!EmitLeafInliningChainStub(op, leaves, count, env_copy_, code)) return false;
        if (out_stub_len) *out_stub_len = code.size();
        return StageStub(code.data(), code.size(), plan_cookie, out_stub_offset);
    }
    if (!EnsureStagingPage()) return false;
    const size_t aligned = (staging_used_ + (kAlignBytes - 1u)) & ~(kAlignBytes - 1u);
    const uintptr_t stub_va = reinterpret_cast<uintptr_t>(staging_page_ + aligned);
    std::vector<uint8_t> code;
    if (!EmitLeafInliningChainStub(op, leaves, count, env_copy_, code, stub_va, &helpers_)) {
        return false;
    }
    if (aligned + code.size() > kPageSize) {
        return false;
    }
    std::memcpy(staging_page_ + aligned, code.data(), code.size());
    try {
        pending_.push_back({aligned, code.size(), plan_cookie});
    } catch (...) {
        std::memset(staging_page_ + aligned, 0xCC, code.size());
        return false;
    }
    out_stub_offset = aligned;
    if (out_stub_len) *out_stub_len = code.size();
    staging_used_ = aligned + code.size();
    return true;
}

bool StrictWxJitArena::StageStub(const uint8_t* code, size_t len, void* plan_cookie, size_t& out_stub_offset) noexcept {
    if (!code || len == 0 || len > kPageSize) return false;
    if (!EnsureStagingPage()) return false;
    const size_t aligned = (staging_used_ + (kAlignBytes - 1u)) & ~(kAlignBytes - 1u);
    if (aligned + len > kPageSize) return false;
    std::memcpy(staging_page_ + aligned, code, len);
    try {
        pending_.push_back({aligned, len, plan_cookie});
    } catch (...) {
        std::memset(staging_page_ + aligned, 0xCC, len);
        return false;
    }
    out_stub_offset = aligned;
    staging_used_ = aligned + len;
    return true;
}

size_t StrictWxJitArena::SealStagingPage(PublishFn publish_fn, void* ctx) noexcept {
    if (!staging_page_ || pending_.empty()) return 0;
#ifdef _WIN32
    uint8_t* const page = staging_page_;
    DWORD old_prot = 0;
    FlushInstructionCache(GetCurrentProcess(), page, kPageSize);
    if (!VirtualProtect(page, kPageSize, PAGE_EXECUTE_READ, &old_prot)) {
        pending_.clear();
        staging_page_ = nullptr;
        staging_used_ = 0;
        ++next_page_;
        return 0;
    }
    size_t published = 0;
    for (const auto& st : pending_) {
        if (publish_fn && st.plan_cookie) {
            auto fn = reinterpret_cast<JitTriggerFn>(page + st.offset_in_page);
            publish_fn(st.plan_cookie, fn, ctx);
        }
        ++published;
    }
    pending_.clear();
    total_stubs_ += published;
    staging_page_ = nullptr;
    staging_used_ = 0;
    ++next_page_;
    ++sealed_pages_;
    return published;
#else
    pending_.clear();
    return 0;
#endif
}

} // namespace turbo::jit
