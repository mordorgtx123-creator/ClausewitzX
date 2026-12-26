// SPDX-License-Identifier: MIT
#include "mod_dx11_state_cache.h"
#include <atomic>
#include <cmath>

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <d3d11.h>
#include <mutex>
#include "../../core/logger.h"
#endif

namespace turbo::modules {

namespace {

std::atomic<bool>     g_dx11_enabled{false};
std::atomic<bool>     g_dx11_counting{false};
std::atomic<bool>     g_dx11_smart_vsync{false};
std::atomic<bool>     g_dx11_installed{false};
std::atomic<bool>     g_in_overlay_draw{false};
std::atomic<bool>     g_foreign_dirty{false};
std::atomic<uint64_t> g_stats_seq{0};

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS

// Exact COM vtable indices verified against MinGW x86_64 d3d11.h (ID3D11DeviceContextVtbl).
enum VtblSlot : size_t {
    kSlotVSSetCB        = 7,
    kSlotPSSetSRV       = 8,
    kSlotPSSetShader    = 9,
    kSlotPSSetSamplers  = 10,
    kSlotVSSetShader    = 11,
    kSlotDrawIndexed    = 12,
    kSlotDraw           = 13,
    kSlotPSSetCB        = 16,
    kSlotIASetIL        = 17,
    kSlotIASetVB        = 18,
    kSlotIASetIB        = 19,
    kSlotDrawIdxInst    = 20,
    kSlotDrawInst       = 21,
    kSlotGSSetShader    = 23,
    kSlotIASetTopology     = 24,
    kSlotVSSetSRV          = 25,
    kSlotVSSetSamplers     = 26,
    kSlotOMSetRT           = 33,
    kSlotOMSetRTAndUAV     = 34,
    kSlotOMSetBlend        = 35,
    kSlotOMSetDS           = 36,
    kSlotRSSetState        = 43,
    kSlotRSSetViewports    = 44,
    kSlotRSSetScissorRects = 45,
    kSlotExecuteCmdList    = 58,
    kSlotClearState        = 110,
    kSlotFinishCmdList     = 114,
    // ID3D11DeviceContext1 (verified against MinGW x86_64 d3d11_1.h; only patched after QI succeeds)
    kSlotVSSetCB1          = 119,
    kSlotPSSetCB1          = 123,
};

using FnSetCB         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT, ID3D11Buffer* const*);
using FnSetCB1        = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT, ID3D11Buffer* const*, const UINT*, const UINT*);
using FnSetViewports  = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, const D3D11_VIEWPORT*);
using FnSetScissors   = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, const D3D11_RECT*);
using FnSetSRV        = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT, ID3D11ShaderResourceView* const*);
using FnSetSamplers   = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT, ID3D11SamplerState* const*);
using FnSetVS         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11VertexShader*, ID3D11ClassInstance* const*, UINT);
using FnSetPS         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11PixelShader*, ID3D11ClassInstance* const*, UINT);
using FnSetGS         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11GeometryShader*, ID3D11ClassInstance* const*, UINT);
using FnSetIL         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11InputLayout*);
using FnSetVB         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT, ID3D11Buffer* const*, const UINT*, const UINT*);
using FnSetIB         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11Buffer*, DXGI_FORMAT, UINT);
using FnSetTopo       = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, D3D11_PRIMITIVE_TOPOLOGY);
using FnSetRT         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, ID3D11RenderTargetView* const*, ID3D11DepthStencilView*);
using FnSetRTUAV      = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, ID3D11RenderTargetView* const*, ID3D11DepthStencilView*,
                                                 UINT, UINT, ID3D11UnorderedAccessView* const*, const UINT*);
using FnSetBlend      = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11BlendState*, const FLOAT[4], UINT);
using FnSetDS         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11DepthStencilState*, UINT);
using FnSetRS         = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11RasterizerState*);
using FnDrawIdx       = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT, INT);
using FnDraw          = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT);
using FnDrawIdxInst   = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT, UINT, INT, UINT);
using FnDrawInst      = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, UINT, UINT, UINT, UINT);
using FnExecCmdList   = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, ID3D11CommandList*, BOOL);
using FnClearState    = void(STDMETHODCALLTYPE*)(ID3D11DeviceContext*);
using FnFinishCmdList = HRESULT(STDMETHODCALLTYPE*)(ID3D11DeviceContext*, BOOL, ID3D11CommandList**);

struct Dx11VtblTable {
    FnSetCB         vs_cb = nullptr;
    FnSetCB1        vs_cb1 = nullptr;
    FnSetSRV        vs_srv = nullptr;
    FnSetSamplers   vs_smp = nullptr;
    FnSetSRV        ps_srv = nullptr;
    FnSetPS         ps = nullptr;
    FnSetSamplers   ps_smp = nullptr;
    FnSetVS         vs = nullptr;
    FnDrawIdx       draw_idx = nullptr;
    FnDraw          draw = nullptr;
    FnSetCB         ps_cb = nullptr;
    FnSetCB1        ps_cb1 = nullptr;
    FnSetIL         il = nullptr;
    FnSetVB         vb = nullptr;
    FnSetIB         ib = nullptr;
    FnDrawIdxInst   draw_ii = nullptr;
    FnDrawInst      draw_i = nullptr;
    FnSetGS         gs = nullptr;
    FnSetTopo       topo = nullptr;
    FnSetRT         om_rt = nullptr;
    FnSetRTUAV      om_rt_uav = nullptr;
    FnSetBlend      blend = nullptr;
    FnSetDS         ds = nullptr;
    FnSetRS         rs = nullptr;
    FnSetViewports  rs_vp = nullptr;
    FnSetScissors   rs_sci = nullptr;
    FnExecCmdList   exec_cl = nullptr;
    FnClearState    clear = nullptr;
    FnFinishCmdList finish_cl = nullptr;
};

struct VtblPatchRec {
    size_t slot = 0;
    void*  orig = nullptr;
};

constexpr size_t kMaxDefCtxs = 16u;
struct alignas(64) DeferredCtxSlot {
    std::atomic<ID3D11DeviceContext*> ctx{nullptr};
    std::atomic<uint32_t>             owner_tid{0};
    Dx11ShadowState                   shadow{};
};

Dx11VtblTable        g_imm_orig{};
Dx11VtblTable        g_def_orig{};
ID3D11DeviceContext* g_imm_ctx    = nullptr;
void**               g_imm_vtbl   = nullptr;
void**               g_def_vtbl   = nullptr;
std::atomic<uint32_t> g_render_tid{0u};
Dx11ShadowState      g_shadow{};
DeferredCtxSlot      g_def_slots[kMaxDefCtxs]{};
std::atomic<uint32_t> g_def_count{0};
std::mutex           g_def_reg_mu;

uint64_t             g_prev_frame_draws = 0u;
Dx11StateCacheStats  g_pub_stats{};
std::atomic<bool>    g_reset_req{false};

constexpr size_t kMaxVtblPatches = 36u;
VtblPatchRec g_imm_patches[kMaxVtblPatches]{};
size_t       g_imm_patch_count = 0u;
VtblPatchRec g_def_patches[kMaxVtblPatches]{};
size_t       g_def_patch_count = 0u;

template<bool IsDefVtbl>
inline const Dx11VtblTable& OrigTbl() noexcept {
    return IsDefVtbl ? g_def_orig : g_imm_orig;
}

inline uint32_t FastDx11Tid() noexcept {
#if defined(__x86_64__) && defined(__GNUC__)
    uint32_t tid = 0u;
    __asm__("movl %%gs:0x48, %0" : "=r"(tid));
    return tid;
#else
    return static_cast<uint32_t>(GetCurrentThreadId());
#endif
}

bool PatchVtblSlot(void** vtbl, size_t slot, void* detour, void** orig_out,
                   VtblPatchRec* recs, size_t& rec_count) noexcept {
    if (!vtbl || !detour || !orig_out) return false;
    void* cur = vtbl[slot];
    if (!cur || cur == detour) return false;
    *orig_out = cur;
    std::atomic_thread_fence(std::memory_order_release);
    DWORD old_prot = 0;
    if (!VirtualProtect(&vtbl[slot], sizeof(void*), PAGE_READWRITE, &old_prot)) {
        return false;
    }
    InterlockedExchangePointer(&vtbl[slot], detour);
    DWORD dummy = 0;
    VirtualProtect(&vtbl[slot], sizeof(void*), old_prot, &dummy);
    if (rec_count < kMaxVtblPatches) {
        recs[rec_count++] = {slot, cur};
    }
    return true;
}

void RestoreVtblRecs(void** vtbl, VtblPatchRec* recs, size_t& rec_count) noexcept {
    if (!vtbl) return;
    for (size_t i = rec_count; i > 0u; --i) {
        const auto& rec = recs[i - 1u];
        DWORD old_prot = 0;
        if (VirtualProtect(&vtbl[rec.slot], sizeof(void*), PAGE_READWRITE, &old_prot)) {
            InterlockedExchangePointer(&vtbl[rec.slot], rec.orig);
            DWORD dummy = 0;
            VirtualProtect(&vtbl[rec.slot], sizeof(void*), old_prot, &dummy);
        }
    }
    rec_count = 0u;
}

inline DeferredCtxSlot* FindDeferredSlot(ID3D11DeviceContext* ctx) noexcept {
    const uint32_t n = g_def_count.load(std::memory_order_acquire);
    for (uint32_t i = 0u; i < n; ++i) {
        if (g_def_slots[i].ctx.load(std::memory_order_acquire) == ctx) {
            return &g_def_slots[i];
        }
    }
    return nullptr;
}

inline DeferredCtxSlot* FindOrAutoRegisterDeferredSlot(ID3D11DeviceContext* ctx) noexcept {
    if (!ctx || ctx == g_imm_ctx) return nullptr;
    if (auto* existing = FindDeferredSlot(ctx)) return existing;
    for (uint32_t i = 0u; i < kMaxDefCtxs; ++i) {
        ID3D11DeviceContext* expected = nullptr;
        if (g_def_slots[i].ctx.compare_exchange_strong(expected, ctx, std::memory_order_acq_rel)) {
            g_def_slots[i].shadow.InvalidateAll();
            g_def_slots[i].shadow.ResetCounters();
            g_def_slots[i].owner_tid.store(FastDx11Tid(), std::memory_order_relaxed);
            uint32_t cur_n = g_def_count.load(std::memory_order_relaxed);
            while (cur_n <= i &&
                   !g_def_count.compare_exchange_weak(cur_n, i + 1u, std::memory_order_release,
                                                      std::memory_order_relaxed)) {}
            return &g_def_slots[i];
        }
        if (expected == ctx) return &g_def_slots[i];
    }
    return nullptr;
}

// Fast admission check for immediate context only (0 deferred-slot scans!).
// out_mode: 0 = bypass completely, 1 = count-only, 2 = filter (+ optional count).
inline Dx11ShadowState* ResolveCtxShadow(ID3D11DeviceContext* ctx, int& out_mode, bool& out_count) noexcept {
    out_mode = 0;
    out_count = false;
    if (ctx != g_imm_ctx) [[unlikely]] return nullptr;
    if (g_in_overlay_draw.load(std::memory_order_relaxed)) [[unlikely]] return nullptr;
    const bool en  = g_dx11_enabled.load(std::memory_order_relaxed);
    const bool cnt = g_dx11_counting.load(std::memory_order_relaxed);
    if (!en && !cnt) [[unlikely]] return nullptr;

    if (FastDx11Tid() != g_render_tid.load(std::memory_order_relaxed)) [[unlikely]] {
        g_foreign_dirty.store(true, std::memory_order_release);
        return nullptr;
    }
    if (g_foreign_dirty.load(std::memory_order_acquire)) [[unlikely]] {
        g_shadow.InvalidateAll();
        g_foreign_dirty.store(false, std::memory_order_relaxed);
    }
    out_count = cnt;
    out_mode = en ? 2 : 1;
    return &g_shadow;
}

inline void RecordDraw(ID3D11DeviceContext* ctx, Dx11DrawKind kind) noexcept {
    if (ctx != g_imm_ctx) [[unlikely]] return;
    if (g_in_overlay_draw.load(std::memory_order_relaxed)) [[unlikely]] return;
    if (!g_dx11_counting.load(std::memory_order_relaxed)) return;
    if (FastDx11Tid() == g_render_tid.load(std::memory_order_relaxed)) [[likely]] {
        ++g_shadow.draws[static_cast<size_t>(kind)];
    }
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_VSSetCB(ID3D11DeviceContext* ctx, UINT start, UINT num, ID3D11Buffer* const* bufs) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimCbRange(Dx11Setter::VSCB, sh->vs_cb, sh->vs_cb_first, sh->vs_cb_num, sh->vs_cb_valid,
                            start, num, reinterpret_cast<const void* const*>(bufs), nullptr, nullptr, os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().vs_cb(ctx, os, oc, bufs ? (bufs + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::VSCB)];
    OrigTbl<IsDefVtbl>().vs_cb(ctx, start, num, bufs);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_VSSetCB1(ID3D11DeviceContext* ctx, UINT start, UINT num,
                                        ID3D11Buffer* const* bufs, const UINT* first_c, const UINT* num_c) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimCbRange(Dx11Setter::VSCB1, sh->vs_cb, sh->vs_cb_first, sh->vs_cb_num, sh->vs_cb_valid,
                            start, num, reinterpret_cast<const void* const*>(bufs), first_c, num_c, os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().vs_cb1(ctx, os, oc, bufs ? (bufs + d) : nullptr,
                                    first_c ? (first_c + d) : nullptr,
                                    num_c ? (num_c + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::VSCB1)];
    OrigTbl<IsDefVtbl>().vs_cb1(ctx, start, num, bufs, first_c, num_c);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_PSSetCB(ID3D11DeviceContext* ctx, UINT start, UINT num, ID3D11Buffer* const* bufs) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimCbRange(Dx11Setter::PSCB, sh->ps_cb, sh->ps_cb_first, sh->ps_cb_num, sh->ps_cb_valid,
                            start, num, reinterpret_cast<const void* const*>(bufs), nullptr, nullptr, os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().ps_cb(ctx, os, oc, bufs ? (bufs + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::PSCB)];
    OrigTbl<IsDefVtbl>().ps_cb(ctx, start, num, bufs);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_PSSetCB1(ID3D11DeviceContext* ctx, UINT start, UINT num,
                                        ID3D11Buffer* const* bufs, const UINT* first_c, const UINT* num_c) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimCbRange(Dx11Setter::PSCB1, sh->ps_cb, sh->ps_cb_first, sh->ps_cb_num, sh->ps_cb_valid,
                            start, num, reinterpret_cast<const void* const*>(bufs), first_c, num_c, os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().ps_cb1(ctx, os, oc, bufs ? (bufs + d) : nullptr,
                                    first_c ? (first_c + d) : nullptr,
                                    num_c ? (num_c + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::PSCB1)];
    OrigTbl<IsDefVtbl>().ps_cb1(ctx, start, num, bufs, first_c, num_c);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_VSSetSRV(ID3D11DeviceContext* ctx, UINT start, UINT num, ID3D11ShaderResourceView* const* srvs) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimPtrRange(Dx11Setter::VSSRV, sh->vs_srv, sh->vs_srv_valid,
                             Dx11ShadowState::kSrvSlots, start, num,
                             reinterpret_cast<const void* const*>(srvs), os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().vs_srv(ctx, os, oc, srvs ? (srvs + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::VSSRV)];
    OrigTbl<IsDefVtbl>().vs_srv(ctx, start, num, srvs);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_VSSetSamplers(ID3D11DeviceContext* ctx, UINT start, UINT num, ID3D11SamplerState* const* smps) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimPtrRange(Dx11Setter::VSSMP, sh->vs_smp, sh->vs_smp_valid,
                             Dx11ShadowState::kSamplerSlots, start, num,
                             reinterpret_cast<const void* const*>(smps), os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().vs_smp(ctx, os, oc, smps ? (smps + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::VSSMP)];
    OrigTbl<IsDefVtbl>().vs_smp(ctx, start, num, smps);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_RSSetViewports(ID3D11DeviceContext* ctx, UINT num, const D3D11_VIEWPORT* vps) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipViewports(num, vps, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::RSVIEW)];
    }
    OrigTbl<IsDefVtbl>().rs_vp(ctx, num, vps);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_RSSetScissorRects(ID3D11DeviceContext* ctx, UINT num, const D3D11_RECT* rects) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipScissorRects(num, rects, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::RSSCI)];
    }
    OrigTbl<IsDefVtbl>().rs_sci(ctx, num, rects);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_PSSetSRV(ID3D11DeviceContext* ctx, UINT start, UINT num, ID3D11ShaderResourceView* const* srvs) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimPtrRange(Dx11Setter::PSSRV, sh->ps_srv, sh->ps_srv_valid,
                             Dx11ShadowState::kSrvSlots, start, num,
                             reinterpret_cast<const void* const*>(srvs), os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().ps_srv(ctx, os, oc, srvs ? (srvs + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::PSSRV)];
    OrigTbl<IsDefVtbl>().ps_srv(ctx, start, num, srvs);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_PSSetSamplers(ID3D11DeviceContext* ctx, UINT start, UINT num, ID3D11SamplerState* const* smps) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimPtrRange(Dx11Setter::PSSMP, sh->ps_smp, sh->ps_smp_valid,
                             Dx11ShadowState::kSamplerSlots, start, num,
                             reinterpret_cast<const void* const*>(smps), os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().ps_smp(ctx, os, oc, smps ? (smps + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::PSSMP)];
    OrigTbl<IsDefVtbl>().ps_smp(ctx, start, num, smps);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_VSSetShader(ID3D11DeviceContext* ctx, ID3D11VertexShader* vs,
                                           ID3D11ClassInstance* const* ci, UINT nci) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipShader(Dx11Setter::VS, vs, nci, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::VS)];
    }
    OrigTbl<IsDefVtbl>().vs(ctx, vs, ci, nci);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_PSSetShader(ID3D11DeviceContext* ctx, ID3D11PixelShader* ps,
                                           ID3D11ClassInstance* const* ci, UINT nci) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipShader(Dx11Setter::PS, ps, nci, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::PS)];
    }
    OrigTbl<IsDefVtbl>().ps(ctx, ps, ci, nci);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_GSSetShader(ID3D11DeviceContext* ctx, ID3D11GeometryShader* gs,
                                           ID3D11ClassInstance* const* ci, UINT nci) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipShader(Dx11Setter::GS, gs, nci, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::GS)];
    }
    OrigTbl<IsDefVtbl>().gs(ctx, gs, ci, nci);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_IASetIL(ID3D11DeviceContext* ctx, ID3D11InputLayout* il) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipInputLayout(il, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::IL)];
    }
    OrigTbl<IsDefVtbl>().il(ctx, il);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_IASetTopology(ID3D11DeviceContext* ctx, D3D11_PRIMITIVE_TOPOLOGY topo) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipTopology(static_cast<uint32_t>(topo), cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::TOPO)];
    }
    OrigTbl<IsDefVtbl>().topo(ctx, topo);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_IASetVB(ID3D11DeviceContext* ctx, UINT start, UINT num,
                                       ID3D11Buffer* const* bufs, const UINT* strides, const UINT* offsets) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        uint32_t os = start, oc = num;
        if (sh->TrimVertexBuffers(start, num,
                                  reinterpret_cast<const void* const*>(bufs),
                                  strides, offsets, os, oc, cnt)) {
            return;
        }
        const uint32_t d = os - start;
        OrigTbl<IsDefVtbl>().vb(ctx, os, oc,
                                bufs ? (bufs + d) : nullptr,
                                strides ? (strides + d) : nullptr,
                                offsets ? (offsets + d) : nullptr);
        return;
    }
    if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::VB)];
    OrigTbl<IsDefVtbl>().vb(ctx, start, num, bufs, strides, offsets);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_IASetIB(ID3D11DeviceContext* ctx, ID3D11Buffer* ib, DXGI_FORMAT fmt, UINT off) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipIndexBuffer(ib, static_cast<uint32_t>(fmt), off, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::IB)];
    }
    OrigTbl<IsDefVtbl>().ib(ctx, ib, fmt, off);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_OMSetBlend(ID3D11DeviceContext* ctx, ID3D11BlendState* bs,
                                          const FLOAT factor[4], UINT sample_mask) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipBlendState(bs, factor, sample_mask, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::BS)];
    }
    OrigTbl<IsDefVtbl>().blend(ctx, bs, factor, sample_mask);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_OMSetDS(ID3D11DeviceContext* ctx, ID3D11DepthStencilState* ds, UINT ref) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipDepthStencil(ds, ref, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::DS)];
    }
    OrigTbl<IsDefVtbl>().ds(ctx, ds, ref);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_RSSetState(ID3D11DeviceContext* ctx, ID3D11RasterizerState* rs) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipRasterizer(rs, cnt)) return;
    } else if (sh && mode == 1 && cnt) {
        ++sh->setter_total[static_cast<size_t>(Dx11Setter::RS)];
    }
    OrigTbl<IsDefVtbl>().rs(ctx, rs);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_OMSetRT(ID3D11DeviceContext* ctx, UINT num_views,
                                       ID3D11RenderTargetView* const* rtvs, ID3D11DepthStencilView* dsv) {
    int mode = 0; bool cnt = false;
    Dx11ShadowState* sh = ResolveCtxShadow(ctx, mode, cnt);
    if (sh && mode == 2) {
        if (sh->ShouldSkipRenderTargets(num_views, reinterpret_cast<const void* const*>(rtvs), dsv, cnt)) {
            return; // Identical RTV+DSV: skip bind AND preserve SRV shadow!
        }
    } else {
        if (ctx == g_imm_ctx) {
            if (FastDx11Tid() == g_render_tid.load(std::memory_order_relaxed)) g_shadow.OnRenderTargetsAndUavs();
            else g_foreign_dirty.store(true, std::memory_order_release);
        } else if (sh) {
            sh->OnRenderTargetsAndUavs();
        }
        if (sh && mode == 1 && cnt) ++sh->setter_total[static_cast<size_t>(Dx11Setter::OMRT)];
    }
    OrigTbl<IsDefVtbl>().om_rt(ctx, num_views, rtvs, dsv);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_OMSetRTAndUAV(ID3D11DeviceContext* ctx, UINT num_rtv,
                                             ID3D11RenderTargetView* const* rtvs, ID3D11DepthStencilView* dsv,
                                             UINT uav_start, UINT num_uav,
                                             ID3D11UnorderedAccessView* const* uavs, const UINT* init_counts) {
    if (ctx == g_imm_ctx) {
        if (FastDx11Tid() == g_render_tid.load(std::memory_order_relaxed)) g_shadow.OnRenderTargetsAndUavs();
        else g_foreign_dirty.store(true, std::memory_order_release);
    } else if (auto* slot = FindOrAutoRegisterDeferredSlot(ctx)) {
        slot->shadow.OnRenderTargetsAndUavs();
    }
    OrigTbl<IsDefVtbl>().om_rt_uav(ctx, num_rtv, rtvs, dsv, uav_start, num_uav, uavs, init_counts);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_ExecuteCmdList(ID3D11DeviceContext* ctx, ID3D11CommandList* cl, BOOL restore) {
    if (!restore) {
        if (ctx == g_imm_ctx) {
            if (FastDx11Tid() == g_render_tid.load(std::memory_order_relaxed)) g_shadow.InvalidateAll();
            else g_foreign_dirty.store(true, std::memory_order_release);
        } else if (auto* slot = FindOrAutoRegisterDeferredSlot(ctx)) {
            slot->shadow.InvalidateAll();
        }
    }
    OrigTbl<IsDefVtbl>().exec_cl(ctx, cl, restore);
    if (!restore) {
        if (ctx == g_imm_ctx) {
            if (FastDx11Tid() == g_render_tid.load(std::memory_order_relaxed)) g_shadow.InvalidateAll();
            else g_foreign_dirty.store(true, std::memory_order_release);
        } else if (auto* slot = FindOrAutoRegisterDeferredSlot(ctx)) {
            slot->shadow.InvalidateAll();
        }
    }
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_ClearState(ID3D11DeviceContext* ctx) {
    if (ctx == g_imm_ctx) {
        if (FastDx11Tid() == g_render_tid.load(std::memory_order_relaxed)) g_shadow.InvalidateAll();
        else g_foreign_dirty.store(true, std::memory_order_release);
    } else if (auto* slot = FindOrAutoRegisterDeferredSlot(ctx)) {
        slot->shadow.InvalidateAll();
    }
    OrigTbl<IsDefVtbl>().clear(ctx);
}

template<bool IsDefVtbl>
HRESULT STDMETHODCALLTYPE HookCtx_FinishCmdList(ID3D11DeviceContext* ctx, BOOL restore, ID3D11CommandList** ppcl) {
    const HRESULT hr = OrigTbl<IsDefVtbl>().finish_cl(ctx, restore, ppcl);
    if (!restore) {
        if (ctx == g_imm_ctx) {
            if (FastDx11Tid() == g_render_tid.load(std::memory_order_relaxed)) g_shadow.InvalidateAll();
            else g_foreign_dirty.store(true, std::memory_order_release);
        } else if (auto* slot = FindOrAutoRegisterDeferredSlot(ctx)) {
            slot->shadow.InvalidateAll();
        }
    }
    return hr;
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_DrawIndexed(ID3D11DeviceContext* ctx, UINT idx_cnt, UINT start_idx, INT base_vtx) {
    RecordDraw(ctx, Dx11DrawKind::DrawIndexed);
    OrigTbl<IsDefVtbl>().draw_idx(ctx, idx_cnt, start_idx, base_vtx);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_Draw(ID3D11DeviceContext* ctx, UINT vtx_cnt, UINT start_vtx) {
    RecordDraw(ctx, Dx11DrawKind::Draw);
    OrigTbl<IsDefVtbl>().draw(ctx, vtx_cnt, start_vtx);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_DrawIdxInst(ID3D11DeviceContext* ctx, UINT idx_per_inst, UINT inst_cnt,
                                           UINT start_idx, INT base_vtx, UINT start_inst) {
    RecordDraw(ctx, Dx11DrawKind::DrawIndexedInstanced);
    OrigTbl<IsDefVtbl>().draw_ii(ctx, idx_per_inst, inst_cnt, start_idx, base_vtx, start_inst);
}

template<bool IsDefVtbl>
void STDMETHODCALLTYPE HookCtx_DrawInst(ID3D11DeviceContext* ctx, UINT vtx_per_inst, UINT inst_cnt,
                                        UINT start_vtx, UINT start_inst) {
    RecordDraw(ctx, Dx11DrawKind::DrawInstanced);
    OrigTbl<IsDefVtbl>().draw_i(ctx, vtx_per_inst, inst_cnt, start_vtx, start_inst);
}

template<bool IsDefVtbl>
bool PatchFullContextVtbl(void** vtbl, Dx11VtblTable& orig, VtblPatchRec* recs, size_t& rec_count) noexcept {
    bool ok = true;
    ok = ok && PatchVtblSlot(vtbl, kSlotVSSetCB,        reinterpret_cast<void*>(&HookCtx_VSSetCB<IsDefVtbl>),       reinterpret_cast<void**>(&orig.vs_cb),     recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotPSSetSRV,       reinterpret_cast<void*>(&HookCtx_PSSetSRV<IsDefVtbl>),      reinterpret_cast<void**>(&orig.ps_srv),    recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotPSSetShader,    reinterpret_cast<void*>(&HookCtx_PSSetShader<IsDefVtbl>),   reinterpret_cast<void**>(&orig.ps),        recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotPSSetSamplers,  reinterpret_cast<void*>(&HookCtx_PSSetSamplers<IsDefVtbl>), reinterpret_cast<void**>(&orig.ps_smp),    recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotVSSetShader,    reinterpret_cast<void*>(&HookCtx_VSSetShader<IsDefVtbl>),   reinterpret_cast<void**>(&orig.vs),        recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotDrawIndexed,    reinterpret_cast<void*>(&HookCtx_DrawIndexed<IsDefVtbl>),   reinterpret_cast<void**>(&orig.draw_idx),  recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotDraw,           reinterpret_cast<void*>(&HookCtx_Draw<IsDefVtbl>),          reinterpret_cast<void**>(&orig.draw),      recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotPSSetCB,        reinterpret_cast<void*>(&HookCtx_PSSetCB<IsDefVtbl>),       reinterpret_cast<void**>(&orig.ps_cb),     recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotIASetIL,        reinterpret_cast<void*>(&HookCtx_IASetIL<IsDefVtbl>),       reinterpret_cast<void**>(&orig.il),        recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotIASetVB,        reinterpret_cast<void*>(&HookCtx_IASetVB<IsDefVtbl>),       reinterpret_cast<void**>(&orig.vb),        recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotIASetIB,        reinterpret_cast<void*>(&HookCtx_IASetIB<IsDefVtbl>),       reinterpret_cast<void**>(&orig.ib),        recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotDrawIdxInst,    reinterpret_cast<void*>(&HookCtx_DrawIdxInst<IsDefVtbl>),   reinterpret_cast<void**>(&orig.draw_ii),   recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotDrawInst,       reinterpret_cast<void*>(&HookCtx_DrawInst<IsDefVtbl>),      reinterpret_cast<void**>(&orig.draw_i),    recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotGSSetShader,    reinterpret_cast<void*>(&HookCtx_GSSetShader<IsDefVtbl>),   reinterpret_cast<void**>(&orig.gs),        recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotIASetTopology,     reinterpret_cast<void*>(&HookCtx_IASetTopology<IsDefVtbl>),    reinterpret_cast<void**>(&orig.topo),      recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotVSSetSRV,          reinterpret_cast<void*>(&HookCtx_VSSetSRV<IsDefVtbl>),         reinterpret_cast<void**>(&orig.vs_srv),    recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotVSSetSamplers,     reinterpret_cast<void*>(&HookCtx_VSSetSamplers<IsDefVtbl>),    reinterpret_cast<void**>(&orig.vs_smp),    recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotOMSetRT,           reinterpret_cast<void*>(&HookCtx_OMSetRT<IsDefVtbl>),          reinterpret_cast<void**>(&orig.om_rt),     recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotOMSetRTAndUAV,     reinterpret_cast<void*>(&HookCtx_OMSetRTAndUAV<IsDefVtbl>),    reinterpret_cast<void**>(&orig.om_rt_uav), recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotOMSetBlend,        reinterpret_cast<void*>(&HookCtx_OMSetBlend<IsDefVtbl>),       reinterpret_cast<void**>(&orig.blend),     recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotOMSetDS,           reinterpret_cast<void*>(&HookCtx_OMSetDS<IsDefVtbl>),          reinterpret_cast<void**>(&orig.ds),        recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotRSSetState,        reinterpret_cast<void*>(&HookCtx_RSSetState<IsDefVtbl>),       reinterpret_cast<void**>(&orig.rs),        recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotRSSetViewports,    reinterpret_cast<void*>(&HookCtx_RSSetViewports<IsDefVtbl>),   reinterpret_cast<void**>(&orig.rs_vp),     recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotRSSetScissorRects, reinterpret_cast<void*>(&HookCtx_RSSetScissorRects<IsDefVtbl>),reinterpret_cast<void**>(&orig.rs_sci),    recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotExecuteCmdList,    reinterpret_cast<void*>(&HookCtx_ExecuteCmdList<IsDefVtbl>),   reinterpret_cast<void**>(&orig.exec_cl),   recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotClearState,        reinterpret_cast<void*>(&HookCtx_ClearState<IsDefVtbl>),       reinterpret_cast<void**>(&orig.clear),     recs, rec_count);
    ok = ok && PatchVtblSlot(vtbl, kSlotFinishCmdList,     reinterpret_cast<void*>(&HookCtx_FinishCmdList<IsDefVtbl>),    reinterpret_cast<void**>(&orig.finish_cl), recs, rec_count);
    return ok;
}

bool PatchContext1Vtbl(ID3D11DeviceContext* ctx, void** vtbl, Dx11VtblTable& orig,
                       VtblPatchRec* recs, size_t& rec_count) noexcept {
    if (!ctx || !vtbl) return false;
    // IID_ID3D11DeviceContext1 = {bb2c6faa-b5fb-4082-8e6b-388b8cfa90e1}
    static const GUID kIIDCtx1 = {
        0xbb2c6faa, 0xb5fb, 0x4082, {0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1}
    };
    IUnknown* ctx1 = nullptr;
    if (FAILED(ctx->QueryInterface(kIIDCtx1, reinterpret_cast<void**>(&ctx1))) || !ctx1) {
        return false;
    }
    // Only patch ID3D11DeviceContext1 slots while holding ctx1 and only if it
    // shares the exact backing vtable with ctx (avoids OOB on wrapper contexts).
    void** vtbl1 = *reinterpret_cast<void***>(ctx1);
    bool ok = false;
    if (vtbl1 == vtbl && vtbl1[kSlotVSSetCB1] && vtbl1[kSlotPSSetCB1]) {
        const bool h1 = PatchVtblSlot(vtbl1, kSlotVSSetCB1, reinterpret_cast<void*>(&HookCtx_VSSetCB1<false>),
                                      reinterpret_cast<void**>(&orig.vs_cb1), recs, rec_count);
        const bool h2 = PatchVtblSlot(vtbl1, kSlotPSSetCB1, reinterpret_cast<void*>(&HookCtx_PSSetCB1<false>),
                                      reinterpret_cast<void**>(&orig.ps_cb1), recs, rec_count);
        ok = h1 && h2;
    }
    ctx1->Release();
    return ok;
}

#endif // !TURBO_PURE_UNIT_TESTS

} // namespace

void SetDx11StateCacheEnabled(bool enabled) noexcept {
    g_dx11_enabled.store(enabled, std::memory_order_release);
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
    g_foreign_dirty.store(true, std::memory_order_release);
#endif
}

void SetDx11StateCacheCounting(bool counting) noexcept {
    g_dx11_counting.store(counting, std::memory_order_release);
}

void SetDx11SmartVsyncEnabled(bool enabled) noexcept {
    g_dx11_smart_vsync.store(enabled, std::memory_order_release);
}

bool IsDx11StateCacheEnabled() noexcept {
    return g_dx11_enabled.load(std::memory_order_relaxed);
}

bool IsDx11StateCacheCounting() noexcept {
    return g_dx11_counting.load(std::memory_order_relaxed);
}

bool IsDx11SmartVsyncEnabled() noexcept {
    return g_dx11_smart_vsync.load(std::memory_order_relaxed);
}

void EnterDx11OverlayBypass() noexcept {
    g_in_overlay_draw.store(true, std::memory_order_relaxed);
}

void LeaveDx11OverlayBypass() noexcept {
    g_in_overlay_draw.store(false, std::memory_order_relaxed);
}

void ResetDx11StateCacheStats() noexcept {
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
    g_reset_req.store(true, std::memory_order_release);
#endif
}

void ReadDx11StateCacheStats(Dx11StateCacheStats& out) noexcept {
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
    for (unsigned tries = 0; tries < 4u; ++tries) {
        const uint64_t s0 = g_stats_seq.load(std::memory_order_acquire);
        if (s0 & 1ULL) continue;
        out = g_pub_stats;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (s0 == g_stats_seq.load(std::memory_order_relaxed)) {
            out.installed = g_dx11_installed.load(std::memory_order_relaxed);
            out.active    = g_dx11_enabled.load(std::memory_order_relaxed) && out.installed;
            out.smart_vsync_active = g_dx11_smart_vsync.load(std::memory_order_relaxed);
            return;
        }
    }
    out = {};
    out.installed = g_dx11_installed.load(std::memory_order_relaxed);
    out.active    = g_dx11_enabled.load(std::memory_order_relaxed) && out.installed;
    out.smart_vsync_active = g_dx11_smart_vsync.load(std::memory_order_relaxed);
#else
    out = {};
#endif
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS

void EnsureDx11StateCacheInstalled(ID3D11DeviceContext* imm_ctx) noexcept {
    if (!imm_ctx || g_dx11_installed.load(std::memory_order_acquire)) return;
    if (!g_dx11_enabled.load(std::memory_order_relaxed) &&
        !g_dx11_counting.load(std::memory_order_relaxed)) {
        return; // Pure vanilla_bypass leaves ID3D11DeviceContext vtable 100% untouched!
    }
    std::lock_guard<std::mutex> lk(g_def_reg_mu);
    if (g_dx11_installed.load(std::memory_order_relaxed)) return;
    void** vtbl = *reinterpret_cast<void***>(imm_ctx);
    if (!vtbl) return;

    g_imm_ctx    = imm_ctx;
    g_imm_vtbl   = vtbl;
    g_render_tid.store(FastDx11Tid(), std::memory_order_release);
    g_shadow.InvalidateAll();
    g_shadow.ResetCounters();
    g_prev_frame_draws = 0u;
    g_imm_patch_count = 0u;

    bool ctx1_ok = false;
    if (g_def_vtbl != nullptr && vtbl == g_def_vtbl) {
        g_imm_orig = g_def_orig;
    } else if (!PatchFullContextVtbl<false>(vtbl, g_imm_orig, g_imm_patches, g_imm_patch_count)) {
        RestoreVtblRecs(g_imm_vtbl, g_imm_patches, g_imm_patch_count);
        g_imm_ctx = nullptr;
        g_imm_vtbl = nullptr;
        log::Warn("[DX11] Failed to patch immediate context vtable; state cache disabled.");
        return;
    } else {
        ctx1_ok = PatchContext1Vtbl(imm_ctx, vtbl, g_imm_orig, g_imm_patches, g_imm_patch_count);
    }
    g_dx11_installed.store(true, std::memory_order_release);
    log::Info(ctx1_ok
        ? "[DX11] DX11 2.1 immediate-context state cache active (29 vtable slots incl. VSSRV/VSSMP/RS/CB1, 0 draw filtering)."
        : "[DX11] DX11 2.1 immediate-context state cache active (27 vtable slots incl. VSSRV/VSSMP/RS, 0 draw filtering).");
}

void RegisterDx11DeferredContext(ID3D11DeviceContext* def_ctx) noexcept {
    // Pass 4: Immediate-context-only state cache (deferred contexts had 0 draws/f in Pass 3).
    (void)def_ctx;
}

void OnDx11PresentFrame(double frame_ms, double present_ms, uint32_t orig_sync, uint32_t eff_sync) noexcept {
    if (!g_dx11_installed.load(std::memory_order_acquire)) return;
    const uint32_t ptid = FastDx11Tid();
    if (g_render_tid.load(std::memory_order_relaxed) != ptid) {
        g_render_tid.store(ptid, std::memory_order_release);
    }
    g_shadow.InvalidateAll(); // Strict full immediate shadow reset on every Present boundary!

    const uint32_t dc = g_def_count.load(std::memory_order_acquire);
    if (g_reset_req.exchange(false, std::memory_order_acq_rel)) {
        g_shadow.ResetCounters();
        for (uint32_t i = 0u; i < dc; ++i) g_def_slots[i].shadow.ResetCounters();
        g_prev_frame_draws = 0u;
        const uint64_t s = g_stats_seq.load(std::memory_order_relaxed);
        g_stats_seq.store(s + 1ULL, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);
        g_pub_stats = {};
        g_stats_seq.store(s + 2ULL, std::memory_order_release);
        return;
    }

    if (!g_dx11_counting.load(std::memory_order_relaxed)) return;

    uint64_t comb_draws[Dx11ShadowState::kDrawCount]{};
    uint64_t def_draws[Dx11ShadowState::kDrawCount]{};
    uint64_t comb_tot[Dx11ShadowState::kSetterCount]{};
    uint64_t comb_skp[Dx11ShadowState::kSetterCount]{};
    uint64_t comb_trm[Dx11ShadowState::kSetterCount]{};
    uint64_t def_tot[Dx11ShadowState::kSetterCount]{};
    uint64_t def_skp[Dx11ShadowState::kSetterCount]{};
    uint64_t def_trm[Dx11ShadowState::kSetterCount]{};

    for (size_t i = 0; i < Dx11ShadowState::kDrawCount; ++i) comb_draws[i] = g_shadow.draws[i];
    for (size_t i = 0; i < Dx11ShadowState::kSetterCount; ++i) {
        comb_tot[i] = g_shadow.setter_total[i];
        comb_skp[i] = g_shadow.setter_skipped[i];
        comb_trm[i] = g_shadow.setter_trimmed[i];
    }
    for (uint32_t d = 0u; d < dc; ++d) {
        const auto& ds = g_def_slots[d].shadow;
        for (size_t i = 0; i < Dx11ShadowState::kDrawCount; ++i) {
            def_draws[i]  += ds.draws[i];
            comb_draws[i] += ds.draws[i];
        }
        for (size_t i = 0; i < Dx11ShadowState::kSetterCount; ++i) {
            def_tot[i]  += ds.setter_total[i];
            def_skp[i]  += ds.setter_skipped[i];
            def_trm[i]  += ds.setter_trimmed[i];
            comb_tot[i] += ds.setter_total[i];
            comb_skp[i] += ds.setter_skipped[i];
            comb_trm[i] += ds.setter_trimmed[i];
        }
    }

    uint64_t total_draws = 0u;
    for (size_t i = 0; i < Dx11ShadowState::kDrawCount; ++i) total_draws += comb_draws[i];
    const uint64_t frame_draws = (total_draws >= g_prev_frame_draws) ? (total_draws - g_prev_frame_draws) : 0u;
    g_prev_frame_draws = total_draws;

    const uint64_t s = g_stats_seq.load(std::memory_order_relaxed);
    g_stats_seq.store(s + 1ULL, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    g_pub_stats.frames += 1u;
    g_pub_stats.last_frame_draws = frame_draws;
    for (size_t i = 0; i < Dx11ShadowState::kDrawCount; ++i) {
        g_pub_stats.total_draws[i] = comb_draws[i];
        g_pub_stats.def_draws[i]   = def_draws[i];
    }
    for (size_t i = 0; i < Dx11ShadowState::kSetterCount; ++i) {
        g_pub_stats.setter_total[i]       = comb_tot[i];
        g_pub_stats.setter_skipped[i]     = comb_skp[i];
        g_pub_stats.setter_trimmed[i]     = comb_trm[i];
        g_pub_stats.def_setter_total[i]   = def_tot[i];
        g_pub_stats.def_setter_skipped[i] = def_skp[i];
        g_pub_stats.def_setter_trimmed[i] = def_trm[i];
    }
    if (std::isfinite(frame_ms) && frame_ms > 0.0 && frame_ms <= 5000.0) {
        g_pub_stats.sum_frame_ms += frame_ms;
    }
    if (std::isfinite(present_ms) && present_ms >= 0.0 && present_ms <= 5000.0) {
        g_pub_stats.sum_present_ms += present_ms;
    }
    g_pub_stats.deferred_contexts  = dc;
    g_pub_stats.orig_sync_interval = orig_sync;
    g_pub_stats.last_sync_interval = eff_sync;
    if (orig_sync > 0u && eff_sync == 0u) {
        g_pub_stats.vsync_skips += 1u;
    }
    g_stats_seq.store(s + 2ULL, std::memory_order_release);
}

void ShutdownDx11StateCache() noexcept {
    g_dx11_enabled.store(false, std::memory_order_release);
    g_dx11_counting.store(false, std::memory_order_release);
    g_dx11_smart_vsync.store(false, std::memory_order_release);
    if (!g_dx11_installed.exchange(false, std::memory_order_acq_rel)) return;
    std::lock_guard<std::mutex> lk(g_def_reg_mu);
    RestoreVtblRecs(g_def_vtbl, g_def_patches, g_def_patch_count);
    RestoreVtblRecs(g_imm_vtbl, g_imm_patches, g_imm_patch_count);
    const uint32_t dc = g_def_count.exchange(0u, std::memory_order_acq_rel);
    for (uint32_t i = 0u; i < dc; ++i) {
        g_def_slots[i].ctx.store(nullptr, std::memory_order_relaxed);
    }
    g_def_vtbl = nullptr;
    g_imm_ctx = nullptr;
    g_imm_vtbl = nullptr;
}

#endif // !TURBO_PURE_UNIT_TESTS

bool RunDx11StateCacheSelfTest() noexcept {
    Dx11ShadowState st{};
    const void* p1 = reinterpret_cast<const void*>(0x1000);
    const void* p2 = reinterpret_cast<const void*>(0x2000);
    const void* p3 = reinterpret_cast<const void*>(0x3000);
    const void* p4 = reinterpret_cast<const void*>(0x4000);

    // 1. Shaders (VS/PS/GS) + NumClassInstances > 0 pass-through & invalidation
    if (st.ShouldSkipShader(Dx11Setter::VS, p1, 0)) return false;
    if (!st.ShouldSkipShader(Dx11Setter::VS, p1, 0)) return false;
    if (st.ShouldSkipShader(Dx11Setter::VS, p1, 1)) return false;
    if (st.ShouldSkipShader(Dx11Setter::VS, p1, 0)) return false;
    if (!st.ShouldSkipShader(Dx11Setter::VS, p1, 0)) return false;
    if (st.ShouldSkipShader(Dx11Setter::PS, p2, 0)) return false;
    if (!st.ShouldSkipShader(Dx11Setter::PS, p2, 0)) return false;
    if (st.ShouldSkipShader(Dx11Setter::GS, nullptr, 0)) return false;
    if (!st.ShouldSkipShader(Dx11Setter::GS, nullptr, 0)) return false;

    // 2. IL, Topology, RS, DS, IB
    if (st.ShouldSkipInputLayout(p1) || !st.ShouldSkipInputLayout(p1) || st.ShouldSkipInputLayout(p2)) return false;
    if (st.ShouldSkipTopology(4u) || !st.ShouldSkipTopology(4u) || st.ShouldSkipTopology(5u)) return false;
    if (st.ShouldSkipRasterizer(p1) || !st.ShouldSkipRasterizer(p1) || st.ShouldSkipRasterizer(p2)) return false;
    if (st.ShouldSkipDepthStencil(p1, 1u) || !st.ShouldSkipDepthStencil(p1, 1u) ||
        st.ShouldSkipDepthStencil(p1, 2u)) return false;
    if (st.ShouldSkipIndexBuffer(p1, 42u, 0u) || !st.ShouldSkipIndexBuffer(p1, 42u, 0u) ||
        st.ShouldSkipIndexBuffer(p1, 42u, 4u)) return false;

    // 3. BlendState (nullptr factor == {1,1,1,1}, bit-exact compare detects -0.0f)
    const float ones[4]{1.0f, 1.0f, 1.0f, 1.0f};
    const float zpos[4]{0.0f, 0.0f, 0.0f, 0.0f};
    const float zneg[4]{-0.0f, 0.0f, 0.0f, 0.0f};
    if (st.ShouldSkipBlendState(p1, nullptr, 0xFFFFFFFFu)) return false;
    if (!st.ShouldSkipBlendState(p1, ones, 0xFFFFFFFFu)) return false;
    if (st.ShouldSkipBlendState(p1, ones, 0x0Fu)) return false;
    if (st.ShouldSkipBlendState(p1, zpos, 0x0Fu)) return false;
    if (st.ShouldSkipBlendState(p1, zneg, 0x0Fu)) return false;

    // 4. Slot-level range trimming (CBs, SRVs, Samplers)
    const void* cbs4[4]{p1, p2, p3, p4};
    const void* cbs4_mid[4]{p1, p4, p3, p4};
    uint32_t os = 0u, oc = 0u;
    if (st.TrimPtrRange(Dx11Setter::VSCB, st.vs_cb, st.vs_cb_valid, Dx11ShadowState::kCbSlots, 0, 4, cbs4, os, oc) ||
        os != 0u || oc != 4u) return false;
    // Full skip
    if (!st.TrimPtrRange(Dx11Setter::VSCB, st.vs_cb, st.vs_cb_valid, Dx11ShadowState::kCbSlots, 0, 4, cbs4, os, oc) ||
        oc != 0u) return false;
    // Leading + trailing trim: only slot 1 changed!
    if (st.TrimPtrRange(Dx11Setter::VSCB, st.vs_cb, st.vs_cb_valid, Dx11ShadowState::kCbSlots, 0, 4, cbs4_mid, os, oc) ||
        os != 1u || oc != 1u) return false;
    if (st.setter_trimmed[static_cast<size_t>(Dx11Setter::VSCB)] != 1u) return false;
    // Repeat -> full skip
    if (!st.TrimPtrRange(Dx11Setter::VSCB, st.vs_cb, st.vs_cb_valid, Dx11ShadowState::kCbSlots, 0, 4, cbs4_mid, os, oc)) return false;

    // 5. OMSetRenderTargets dedup & SRV preservation
    const void* rtvs1[2]{p1, p2};
    const void* rtvs2[2]{p1, p3};
    if (st.ShouldSkipPtrRange(Dx11Setter::PSCB, st.ps_cb, st.ps_cb_valid, Dx11ShadowState::kCbSlots, 0, 1, &p1)) return false;
    if (st.ShouldSkipPtrRange(Dx11Setter::PSSRV, st.ps_srv, st.ps_srv_valid, Dx11ShadowState::kSrvSlots, 0, 2, cbs4)) return false;
    if (st.ShouldSkipRenderTargets(2, rtvs1, p4)) return false; // first bind -> passes through & invalidates SRVs
    if (st.ShouldSkipPtrRange(Dx11Setter::PSSRV, st.ps_srv, st.ps_srv_valid, Dx11ShadowState::kSrvSlots, 0, 2, cbs4)) return false;
    if (!st.ShouldSkipRenderTargets(2, rtvs1, p4)) return false; // identical RTV+DSV -> SKIPS!
    if (!st.ShouldSkipPtrRange(Dx11Setter::PSSRV, st.ps_srv, st.ps_srv_valid, Dx11ShadowState::kSrvSlots, 0, 2, cbs4)) return false; // SRVs preserved!
    if (st.ShouldSkipRenderTargets(2, rtvs2, p4)) return false; // changed RTV -> passes through & invalidates SRVs!
    if (st.ShouldSkipPtrRange(Dx11Setter::PSSRV, st.ps_srv, st.ps_srv_valid, Dx11ShadowState::kSrvSlots, 0, 2, cbs4)) return false;
    if (!st.ShouldSkipPtrRange(Dx11Setter::PSCB, st.ps_cb, st.ps_cb_valid, Dx11ShadowState::kCbSlots, 0, 1, &p1)) return false; // CBs always preserved
    // num_views == 0 unbind
    if (st.ShouldSkipRenderTargets(0, nullptr, nullptr)) return false;
    if (!st.ShouldSkipRenderTargets(0, nullptr, nullptr)) return false;
    // num_views > 8 -> fail-safe pass-through & invalidation
    if (st.ShouldSkipRenderTargets(9, nullptr, nullptr)) return false;
    if (st.ShouldSkipRenderTargets(0, nullptr, nullptr)) return false;
    // OMSetRenderTargetsAndUAVs invalidates RTV+SRV
    st.OnRenderTargetsAndUavs();
    if (st.ShouldSkipRenderTargets(0, nullptr, nullptr)) return false;

    // 6. Vertex buffers leading/trailing trimming
    const uint32_t s1[3]{32u, 16u, 24u}, o1[3]{0u, 8u, 0u};
    const uint32_t s2[3]{32u, 20u, 24u};
    const void* vb1[3]{p1, p2, p3};
    if (st.TrimVertexBuffers(0, 3, vb1, s1, o1, os, oc) || os != 0u || oc != 3u) return false;
    if (!st.TrimVertexBuffers(0, 3, vb1, s1, o1, os, oc)) return false;
    if (st.TrimVertexBuffers(0, 3, vb1, s2, o1, os, oc) || os != 1u || oc != 1u) return false;
    if (st.setter_trimmed[static_cast<size_t>(Dx11Setter::VB)] != 1u) return false;
    if (st.ShouldSkipVertexBuffers(0, 2, nullptr, nullptr, nullptr)) return false;

    // 7. Immediate vs Deferred shadow isolation (FinishCommandList(..., FALSE) only clears deferred!)
    Dx11ShadowState def_st{};
    if (def_st.ShouldSkipShader(Dx11Setter::VS, p3, 0)) return false;
    if (!st.ShouldSkipShader(Dx11Setter::VS, p1, 0)) return false;
    def_st.InvalidateAll();
    if (!st.ShouldSkipShader(Dx11Setter::VS, p1, 0)) return false; // immediate untouched!
    if (def_st.ShouldSkipShader(Dx11Setter::VS, p3, 0)) return false; // deferred cleared!

    // 8. DX11 2.1: VSSRV + OMSetRT invalidation, VSSMP, RSVIEW, RSSCI, and VSCB/VSCB1 cross-coherency
    const void* vsrv[2]{p1, p2};
    if (st.TrimPtrRange(Dx11Setter::VSSRV, st.vs_srv, st.vs_srv_valid, Dx11ShadowState::kSrvSlots, 0, 2, vsrv, os, oc) || oc != 2u) return false;
    if (!st.TrimPtrRange(Dx11Setter::VSSRV, st.vs_srv, st.vs_srv_valid, Dx11ShadowState::kSrvSlots, 0, 2, vsrv, os, oc)) return false;
    st.InvalidateSrvs();
    if (st.TrimPtrRange(Dx11Setter::VSSRV, st.vs_srv, st.vs_srv_valid, Dx11ShadowState::kSrvSlots, 0, 2, vsrv, os, oc)) return false;

    if (st.TrimPtrRange(Dx11Setter::VSSMP, st.vs_smp, st.vs_smp_valid, Dx11ShadowState::kSamplerSlots, 0, 2, vsrv, os, oc)) return false;
    if (!st.TrimPtrRange(Dx11Setter::VSSMP, st.vs_smp, st.vs_smp_valid, Dx11ShadowState::kSamplerSlots, 0, 2, vsrv, os, oc)) return false;

    const float vp1[6]{0.0f, 0.0f, 1920.0f, 1080.0f, 0.0f, 1.0f};
    const float vp2[6]{0.0f, 0.0f, 1280.0f, 720.0f, 0.0f, 1.0f};
    if (st.ShouldSkipViewports(1u, vp1) || !st.ShouldSkipViewports(1u, vp1) || st.ShouldSkipViewports(1u, vp2)) return false;
    if (st.ShouldSkipViewports(0u, nullptr) || !st.ShouldSkipViewports(0u, nullptr)) return false;
    if (st.ShouldSkipViewports(9u, nullptr)) return false;

    const int32_t rc1[4]{0, 0, 1920, 1080};
    const int32_t rc2[4]{10, 10, 500, 500};
    if (st.ShouldSkipScissorRects(1u, rc1) || !st.ShouldSkipScissorRects(1u, rc1) || st.ShouldSkipScissorRects(1u, rc2)) return false;

    const void* cb1_b[2]{p1, p2};
    const uint32_t fc1[2]{0u, 16u};
    const uint32_t nc1[2]{Dx11ShadowState::kFullCbConst, 32u};
    const uint32_t fc0[2]{0u, 0u};
    const uint32_t nc_full[2]{Dx11ShadowState::kFullCbConst, Dx11ShadowState::kFullCbConst};
    if (st.TrimCbRange(Dx11Setter::VSCB1, st.vs_cb, st.vs_cb_first, st.vs_cb_num, st.vs_cb_valid, 0, 2, cb1_b, fc1, nc1, os, oc)) return false;
    if (!st.TrimCbRange(Dx11Setter::VSCB1, st.vs_cb, st.vs_cb_first, st.vs_cb_num, st.vs_cb_valid, 0, 2, cb1_b, fc1, nc1, os, oc)) return false;
    // Slot 0 matches full VSCB (0, 4096), slot 1 differs (16, 32 vs 0, 4096) -> MUST trim to (1, 1)!
    if (st.TrimCbRange(Dx11Setter::VSCB, st.vs_cb, st.vs_cb_first, st.vs_cb_num, st.vs_cb_valid, 0, 2, cb1_b, nullptr, nullptr, os, oc) ||
        os != 1u || oc != 1u) return false;
    if (!st.TrimCbRange(Dx11Setter::VSCB1, st.vs_cb, st.vs_cb_first, st.vs_cb_num, st.vs_cb_valid, 0, 2, cb1_b, fc0, nc_full, os, oc)) return false;

    // 9. Full reset
    st.InvalidateAll();
    if (st.ShouldSkipShader(Dx11Setter::VS, p1, 0)) return false;
    if (st.ShouldSkipPtrRange(Dx11Setter::PSCB, st.ps_cb, st.ps_cb_valid, Dx11ShadowState::kCbSlots, 0, 1, &p1)) return false;

    uint64_t tot = 0, skp = 0, trm = 0;
    for (size_t i = 0; i < Dx11ShadowState::kSetterCount; ++i) {
        tot += st.setter_total[i];
        skp += st.setter_skipped[i];
        trm += st.setter_trimmed[i];
    }
    return tot >= 30u && skp >= 12u && trm >= 2u;
}

} // namespace turbo::modules
