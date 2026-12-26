// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <bit>
#if (defined(__x86_64__) && defined(__SSE2__)) || defined(_M_X64)
#include <emmintrin.h>
#define TURBO_DX11_PTR_SSE2 1
#endif

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
struct ID3D11DeviceContext;
#endif

namespace turbo::modules {

// ==============================================================================
// DX11 2.0 State-Call Filter & Range Trimmer (sub_dx11_state_cache)
// Supports BOTH immediate context AND deferred contexts (dual-vtable safe).
// 100% MP-Safe / Zero-OOS, 0 dropped 3D frames, ZERO AddRef/Release on hot path.
// All cached pointers are invalidated on Present(), ClearState(),
// FinishCommandList(..., FALSE), and ExecuteCommandList(..., FALSE).
// SRVs are invalidated only when OMSetRenderTargets actually changes RTV/DSV
// (or on OMSetRenderTargetsAndUnorderedAccessViews) matching D3D11 semantics.
// ==============================================================================
enum class Dx11Setter : uint8_t {
    VS = 0,
    PS = 1,
    GS = 2,
    IL = 3,
    TOPO = 4,
    BS = 5,
    DS = 6,
    RS = 7,
    VSCB = 8,
    PSCB = 9,
    PSSRV = 10,
    PSSMP = 11,
    VB = 12,
    IB = 13,
    OMRT = 14,
    VSSRV = 15,
    VSSMP = 16,
    VSCB1 = 17,
    PSCB1 = 18,
    RSVIEW = 19,
    RSSCI = 20,
    COUNT = 21
};

enum class Dx11DrawKind : uint8_t {
    DrawIndexed = 0,
    Draw = 1,
    DrawIndexedInstanced = 2,
    DrawInstanced = 3,
    COUNT = 4
};

inline constexpr const char* Dx11SetterName(Dx11Setter s) noexcept {
    switch (s) {
        case Dx11Setter::VS:    return "VS";
        case Dx11Setter::PS:    return "PS";
        case Dx11Setter::GS:    return "GS";
        case Dx11Setter::IL:    return "IL";
        case Dx11Setter::TOPO:  return "TOPO";
        case Dx11Setter::BS:    return "BS";
        case Dx11Setter::DS:    return "DS";
        case Dx11Setter::RS:    return "RS";
        case Dx11Setter::VSCB:  return "VSCB";
        case Dx11Setter::PSCB:  return "PSCB";
        case Dx11Setter::PSSRV: return "PSSRV";
        case Dx11Setter::PSSMP: return "PSSMP";
        case Dx11Setter::VB:    return "VB";
        case Dx11Setter::IB:    return "IB";
        case Dx11Setter::OMRT:   return "OMRT";
        case Dx11Setter::VSSRV:  return "VSSRV";
        case Dx11Setter::VSSMP:  return "VSSMP";
        case Dx11Setter::VSCB1:  return "VSCB1";
        case Dx11Setter::PSCB1:  return "PSCB1";
        case Dx11Setter::RSVIEW: return "RSVIEW";
        case Dx11Setter::RSSCI:  return "RSSCI";
        default:                 return "?";
    }
}

struct alignas(64) Dx11ShadowState {
    static constexpr uint32_t kCbSlots       = 14u;
    static constexpr uint32_t kSrvSlots      = 32u;
    static constexpr uint32_t kSamplerSlots  = 16u;
    static constexpr uint32_t kVbSlots       = 32u;
    static constexpr uint32_t kRtvSlots      = 8u;
    static constexpr uint32_t kViewportSlots = 8u;
    static constexpr uint32_t kScissorSlots  = 8u;
    static constexpr uint32_t kFullCbConst   = 4096u;
    static constexpr size_t   kSetterCount   = static_cast<size_t>(Dx11Setter::COUNT);
    static constexpr size_t   kDrawCount     = static_cast<size_t>(Dx11DrawKind::COUNT);

    // Validity bitmasks (0 = unknown/invalidated)
    uint16_t valid_single = 0u;
    uint8_t  rtv_valid    = 0u;
    uint8_t  rtv_count    = 0u;
    uint8_t  vp_valid     = 0u;
    uint8_t  vp_count     = 0u;
    uint8_t  sci_valid    = 0u;
    uint8_t  sci_count    = 0u;
    uint32_t vs_cb_valid  = 0u;
    uint32_t ps_cb_valid  = 0u;
    uint32_t ps_srv_valid = 0u;
    uint32_t ps_smp_valid = 0u;
    uint32_t vs_srv_valid = 0u;
    uint32_t vs_smp_valid = 0u;
    uint32_t vb_valid     = 0u;

    // Single-object state
    const void* vs = nullptr;
    const void* ps = nullptr;
    const void* gs = nullptr;
    const void* il = nullptr;
    const void* rs = nullptr;
    const void* bs = nullptr;
    const void* ds = nullptr;
    const void* ib = nullptr;
    const void* dsv = nullptr;
    const void* rtv[kRtvSlots]{};
    uint32_t topology     = 0u;
    float    blend_factor[4]{1.0f, 1.0f, 1.0f, 1.0f};
    uint32_t sample_mask  = 0xFFFFFFFFu;
    uint32_t stencil_ref  = 0u;
    uint32_t ib_format    = 0u;
    uint32_t ib_offset    = 0u;

    // Slot arrays (L1D resident)
    const void* vs_cb[kCbSlots]{};
    uint32_t    vs_cb_first[kCbSlots]{};
    uint32_t    vs_cb_num[kCbSlots]{};
    const void* ps_cb[kCbSlots]{};
    uint32_t    ps_cb_first[kCbSlots]{};
    uint32_t    ps_cb_num[kCbSlots]{};
    const void* ps_srv[kSrvSlots]{};
    const void* ps_smp[kSamplerSlots]{};
    const void* vs_srv[kSrvSlots]{};
    const void* vs_smp[kSamplerSlots]{};
    const void* vb_buf[kVbSlots]{};
    uint32_t    vb_stride[kVbSlots]{};
    uint32_t    vb_offset[kVbSlots]{};
    float       vp_data[kViewportSlots][6]{};
    int32_t     sci_data[kScissorSlots][4]{};

    // Single-owner thread non-atomic counters
    uint64_t setter_total[kSetterCount]{};
    uint64_t setter_skipped[kSetterCount]{};
    uint64_t setter_trimmed[kSetterCount]{};
    uint64_t draws[kDrawCount]{};

    void InvalidateAll() noexcept {
        valid_single = 0u;
        rtv_valid    = 0u;
        vp_valid     = 0u;
        sci_valid    = 0u;
        vs_cb_valid  = 0u;
        ps_cb_valid  = 0u;
        ps_srv_valid = 0u;
        ps_smp_valid = 0u;
        vs_srv_valid = 0u;
        vs_smp_valid = 0u;
        vb_valid     = 0u;
    }

    void InvalidateSrvs() noexcept {
        ps_srv_valid = 0u;
        vs_srv_valid = 0u;
    }

    void OnRenderTargetsAndUavs() noexcept {
        rtv_valid = 0u;
        InvalidateSrvs();
    }

    void ResetCounters() noexcept {
        std::memset(setter_total, 0, sizeof(setter_total));
        std::memset(setter_skipped, 0, sizeof(setter_skipped));
        std::memset(setter_trimmed, 0, sizeof(setter_trimmed));
        std::memset(draws, 0, sizeof(draws));
    }

    static constexpr uint32_t RangeMask(uint32_t start, uint32_t count) noexcept {
        if (start >= 32u || count == 0u) return 0u;
        if (count >= 32u-start) return 0xFFFFFFFFu << start;
        return ((1u << count) - 1u) << start;
    }

    void ClearOverlapBits(uint32_t& mask, uint32_t max_slots, uint32_t start, uint32_t count) noexcept {
        if (max_slots > 32u) max_slots = 32u;
        if (start >= max_slots || count == 0u) return;
        const uint32_t avail = max_slots - start;
        const uint32_t clamped = (count < avail) ? count : avail;
        mask &= ~RangeMask(start, clamped);
    }

    bool ShouldSkipRenderTargets(uint32_t num_views, const void* const* rtvs, const void* in_dsv,
                                 bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::OMRT);
        if (count_stats) ++setter_total[ki];
        if (num_views > kRtvSlots) {
            rtv_valid = 0u;
            InvalidateSrvs();
            return false;
        }
        const uint32_t eff_n = rtvs ? num_views : 0u;
        if (rtv_valid != 0u && rtv_count == static_cast<uint8_t>(eff_n) && dsv == in_dsv) {
            bool all_eq = true;
            for (uint32_t i = 0u; i < eff_n; ++i) {
                if (rtv[i] != rtvs[i]) {
                    all_eq = false;
                    break;
                }
            }
            if (all_eq) {
                if (count_stats) ++setter_skipped[ki];
                return true; // RTV+DSV unchanged -> skip bind AND preserve SRV shadow!
            }
        }
        rtv_count = static_cast<uint8_t>(eff_n);
        dsv = in_dsv;
        for (uint32_t i = 0u; i < eff_n; ++i) rtv[i] = rtvs[i];
        rtv_valid = 1u;
        InvalidateSrvs();
        return false;
    }

    bool ShouldSkipShader(Dx11Setter kind, const void* shader, uint32_t num_class_instances,
                          bool count_stats = true) noexcept {
        const size_t ki = static_cast<size_t>(kind);
        if (count_stats) ++setter_total[ki];
        const uint16_t bit = static_cast<uint16_t>(1u << ki);
        const void*& slot = (kind == Dx11Setter::VS) ? vs : (kind == Dx11Setter::PS ? ps : gs);
        if (num_class_instances > 0u) {
            valid_single = static_cast<uint16_t>(valid_single & ~bit);
            return false; // Always pass-through when dynamic linkage class instances are bound!
        }
        if ((valid_single & bit) != 0u && slot == shader) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        slot = shader;
        valid_single = static_cast<uint16_t>(valid_single | bit);
        return false;
    }

    bool ShouldSkipInputLayout(const void* layout, bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::IL);
        constexpr uint16_t bit = static_cast<uint16_t>(1u << ki);
        if (count_stats) ++setter_total[ki];
        if ((valid_single & bit) != 0u && il == layout) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        il = layout;
        valid_single = static_cast<uint16_t>(valid_single | bit);
        return false;
    }

    bool ShouldSkipTopology(uint32_t topo, bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::TOPO);
        constexpr uint16_t bit = static_cast<uint16_t>(1u << ki);
        if (count_stats) ++setter_total[ki];
        if ((valid_single & bit) != 0u && topology == topo) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        topology = topo;
        valid_single = static_cast<uint16_t>(valid_single | bit);
        return false;
    }

    bool ShouldSkipRasterizer(const void* state, bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::RS);
        constexpr uint16_t bit = static_cast<uint16_t>(1u << ki);
        if (count_stats) ++setter_total[ki];
        if ((valid_single & bit) != 0u && rs == state) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        rs = state;
        valid_single = static_cast<uint16_t>(valid_single | bit);
        return false;
    }

    bool ShouldSkipDepthStencil(const void* state, uint32_t ref, bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::DS);
        constexpr uint16_t bit = static_cast<uint16_t>(1u << ki);
        if (count_stats) ++setter_total[ki];
        if ((valid_single & bit) != 0u && ds == state && stencil_ref == ref) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        ds = state;
        stencil_ref = ref;
        valid_single = static_cast<uint16_t>(valid_single | bit);
        return false;
    }

    bool ShouldSkipBlendState(const void* state, const float* factor4, uint32_t mask,
                              bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::BS);
        constexpr uint16_t bit = static_cast<uint16_t>(1u << ki);
        if (count_stats) ++setter_total[ki];
        static constexpr float kDefaultFactor[4]{1.0f, 1.0f, 1.0f, 1.0f};
        const float* f = factor4 ? factor4 : kDefaultFactor;
        if ((valid_single & bit) != 0u && bs == state && sample_mask == mask &&
            std::memcmp(blend_factor, f, sizeof(blend_factor)) == 0) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        bs = state;
        sample_mask = mask;
        std::memcpy(blend_factor, f, sizeof(blend_factor));
        valid_single = static_cast<uint16_t>(valid_single | bit);
        return false;
    }

    bool ShouldSkipIndexBuffer(const void* buf, uint32_t fmt, uint32_t off,
                               bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::IB);
        constexpr uint16_t bit = static_cast<uint16_t>(1u << ki);
        if (count_stats) ++setter_total[ki];
        if ((valid_single & bit) != 0u && ib == buf && ib_format == fmt && ib_offset == off) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        ib = buf;
        ib_format = fmt;
        ib_offset = off;
        valid_single = static_cast<uint16_t>(valid_single | bit);
        return false;
    }

    // Cross-coherent constant-buffer trimmer shared by SetConstantBuffers (first=0, num=4096)
    // and ID3D11DeviceContext1::SetConstantBuffers1 (explicit first/num slices).
    bool TrimCbRange(Dx11Setter kind, const void** cb_arr, uint32_t* first_arr, uint32_t* num_arr,
                     uint32_t& valid_mask, uint32_t start, uint32_t count,
                     const void* const* incoming, const uint32_t* first_in, const uint32_t* num_in,
                     uint32_t& out_start, uint32_t& out_count, bool count_stats = true) noexcept {
        const size_t ki = static_cast<size_t>(kind);
        if (count_stats) ++setter_total[ki];
        if (count == 0u) {
            if (count_stats) ++setter_skipped[ki];
            out_start = start;
            out_count = 0u;
            return true;
        }
        if (start >= kCbSlots || count > kCbSlots - start) {
            ClearOverlapBits(valid_mask, kCbSlots, start, count);
            out_start = start;
            out_count = count;
            return false;
        }
        uint32_t lo = 0u;
        while (lo < count) {
            const uint32_t s = start + lo;
            const void* b = incoming ? incoming[lo] : nullptr;
            const uint32_t fc = first_in ? first_in[lo] : 0u;
            const uint32_t nc = num_in   ? num_in[lo]   : kFullCbConst;
            if ((valid_mask & (1u << s)) != 0u &&
                cb_arr[s] == b && first_arr[s] == fc && num_arr[s] == nc) {
                ++lo;
            } else {
                break;
            }
        }
        if (lo == count) {
            if (count_stats) ++setter_skipped[ki];
            out_start = start;
            out_count = 0u;
            return true;
        }
        uint32_t hi = count;
        while (hi > lo + 1u) {
            const uint32_t s = start + hi - 1u;
            const void* b = incoming ? incoming[hi - 1u] : nullptr;
            const uint32_t fc = first_in ? first_in[hi - 1u] : 0u;
            const uint32_t nc = num_in   ? num_in[hi - 1u]   : kFullCbConst;
            if ((valid_mask & (1u << s)) != 0u &&
                cb_arr[s] == b && first_arr[s] == fc && num_arr[s] == nc) {
                --hi;
            } else {
                break;
            }
        }
        for (uint32_t i = lo; i < hi; ++i) {
            const uint32_t s = start + i;
            cb_arr[s]    = incoming ? incoming[i] : nullptr;
            first_arr[s] = first_in ? first_in[i] : 0u;
            num_arr[s]   = num_in   ? num_in[i]   : kFullCbConst;
        }
        valid_mask |= RangeMask(start + lo, hi - lo);
        out_start = start + lo;
        out_count = hi - lo;
        if (out_count < count && count_stats) ++setter_trimmed[ki];
        return false;
    }

    bool ShouldSkipViewports(uint32_t count, const void* viewports_ptr, bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::RSVIEW);
        if (count_stats) ++setter_total[ki];
        if (count > kViewportSlots || (count > 0u && !viewports_ptr)) {
            vp_valid = 0u;
            return false;
        }
        const size_t bytes = static_cast<size_t>(count) * sizeof(vp_data[0]);
        if (vp_valid != 0u && vp_count == static_cast<uint8_t>(count) &&
            (bytes == 0u || std::memcmp(vp_data, viewports_ptr, bytes) == 0)) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        vp_count = static_cast<uint8_t>(count);
        if (bytes != 0u) std::memcpy(vp_data, viewports_ptr, bytes);
        vp_valid = 1u;
        return false;
    }

    bool ShouldSkipScissorRects(uint32_t count, const void* rects_ptr, bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::RSSCI);
        if (count_stats) ++setter_total[ki];
        if (count > kScissorSlots || (count > 0u && !rects_ptr)) {
            sci_valid = 0u;
            return false;
        }
        const size_t bytes = static_cast<size_t>(count) * sizeof(sci_data[0]);
        if (sci_valid != 0u && sci_count == static_cast<uint8_t>(count) &&
            (bytes == 0u || std::memcmp(sci_data, rects_ptr, bytes) == 0)) {
            if (count_stats) ++setter_skipped[ki];
            return true;
        }
        sci_count = static_cast<uint8_t>(count);
        if (bytes != 0u) std::memcpy(sci_data, rects_ptr, bytes);
        sci_valid = 1u;
        return false;
    }

#if defined(TURBO_DX11_PTR_SSE2)
    static uint32_t PtrEqualityMask(const void* const* current,
                                    const void* const* next,uint32_t n) noexcept {
        uint32_t equal=0,i=0;
        for(;n-i>=2u;i+=2u) {
            const auto a=_mm_loadu_si128(reinterpret_cast<const __m128i*>(current+i));
            const auto b=_mm_loadu_si128(reinterpret_cast<const __m128i*>(next+i));
            // SSE2 compares two 64-bit pointers as adjacent dword pairs.
            // Both dwords must match; no hash/sampling.
            const auto bits=static_cast<uint32_t>(_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(a,b))));
            const auto pairs=bits&(bits>>1);
            equal|=((pairs&1u)|((pairs>>1)&2u))<<i;
        }
        if(i<n && current[i]==next[i])equal|=1u<<i;
        return equal;
    }
#endif

    // Slot-level leading/trailing range trimmer for CBs, SRVs, and Samplers.
    // Returns true if the entire call is redundant (out_count == 0).
    bool TrimPtrRange(Dx11Setter kind, const void** slots_arr, uint32_t& valid_mask,
                      uint32_t max_slots, uint32_t start, uint32_t count,
                      const void* const* incoming, uint32_t& out_start, uint32_t& out_count,
                      bool count_stats = true) noexcept {
        const size_t ki = static_cast<size_t>(kind);
        if (ki >= kSetterCount || max_slots > 32u || !slots_arr) {
            valid_mask=0u; out_start=start; out_count=count; return false;
        }
        if (count_stats) ++setter_total[ki];
        if (count == 0u) {
            if (count_stats) ++setter_skipped[ki];
            out_start = start;
            out_count = 0u;
            return true;
        }
        if (start >= max_slots || count > max_slots - start) {
            ClearOverlapBits(valid_mask, max_slots, start, count);
            out_start = start;
            out_count = count;
            return false;
        }
        uint32_t lo=0u,hi=count;
#if defined(TURBO_DX11_PTR_SSE2)
        bool selected=false;
        // Admit the wide fast route only for known, non-null input and
        // stable endpoints. Mixed-invalid/small/unbind ranges stay on
        // the original scalar boundary scan, which wins for those cases.
        if(count>=24u && incoming) {
            const auto required=count==32u?UINT32_MAX:((1u<<count)-1u)<<start;
            if((valid_mask&required)==required &&
               slots_arr[start]==incoming[0] && slots_arr[start+count-1u]==incoming[count-1u]) {
                if(std::memcmp(slots_arr+start,incoming,static_cast<size_t>(count)*sizeof(void*))==0) {
                    if(count_stats)++setter_skipped[ki];
                    out_start=start;out_count=0u;return true;
                }
                const auto relative=count==32u?UINT32_MAX:(1u<<count)-1u;
                const auto dirty=relative&~PtrEqualityMask(slots_arr+start,incoming,count);
                if(dirty) {
                    lo=static_cast<uint32_t>(std::countr_zero(dirty));
                    hi=static_cast<uint32_t>(std::bit_width(dirty));
                    selected=true;
                }
            }
        }
        if(!selected)
#endif
        {
        while (lo < count) {
            const uint32_t s = start + lo;
            const void* val = incoming ? incoming[lo] : nullptr;
            if ((valid_mask & (1u << s)) != 0u && slots_arr[s] == val) {
                ++lo;
            } else {
                break;
            }
        }
        if (lo == count) {
            if (count_stats) ++setter_skipped[ki];
            out_start = start;
            out_count = 0u;
            return true;
        }
        while (hi > lo + 1u) {
            const uint32_t s = start + hi - 1u;
            const void* val = incoming ? incoming[hi - 1u] : nullptr;
            if ((valid_mask & (1u << s)) != 0u && slots_arr[s] == val) {
                --hi;
            } else {
                break;
            }
        }
        }
        for (uint32_t i = lo; i < hi; ++i) {
            slots_arr[start + i] = incoming ? incoming[i] : nullptr;
        }
        const auto changed=hi-lo; // proven in bounds by admission and lo/hi selection
        valid_mask |= changed==32u?UINT32_MAX:((1u<<changed)-1u)<<(start+lo);
        out_start = start + lo;
        out_count = hi - lo;
        if (out_count < count && count_stats) ++setter_trimmed[ki];
        return false;
    }

    bool ShouldSkipPtrRange(Dx11Setter kind, const void** slots_arr, uint32_t& valid_mask,
                            uint32_t max_slots, uint32_t start, uint32_t count,
                            const void* const* incoming, bool count_stats = true) noexcept {
        uint32_t os = 0u, oc = 0u;
        return TrimPtrRange(kind, slots_arr, valid_mask, max_slots, start, count,
                            incoming, os, oc, count_stats);
    }

    // Slot-level leading/trailing range trimmer for vertex buffers.
    // Returns true if the entire call is redundant (out_count == 0).
    bool TrimVertexBuffers(uint32_t start, uint32_t count,
                           const void* const* bufs, const uint32_t* strides,
                           const uint32_t* offsets, uint32_t& out_start, uint32_t& out_count,
                           bool count_stats = true) noexcept {
        constexpr size_t ki = static_cast<size_t>(Dx11Setter::VB);
        if (count_stats) ++setter_total[ki];
        if (count == 0u) {
            if (count_stats) ++setter_skipped[ki];
            out_start = start;
            out_count = 0u;
            return true;
        }
        if (start >= kVbSlots || count > kVbSlots - start) {
            ClearOverlapBits(vb_valid, kVbSlots, start, count);
            out_start = start;
            out_count = count;
            return false;
        }
        if (!bufs || !strides || !offsets) {
            vb_valid &= ~RangeMask(start, count);
            out_start = start;
            out_count = count;
            return false; // Pass through safely on null unbind arrays
        }
        uint32_t lo = 0u;
        while (lo < count) {
            const uint32_t s = start + lo;
            if ((vb_valid & (1u << s)) != 0u &&
                vb_buf[s] == bufs[lo] && vb_stride[s] == strides[lo] && vb_offset[s] == offsets[lo]) {
                ++lo;
            } else {
                break;
            }
        }
        if (lo == count) {
            if (count_stats) ++setter_skipped[ki];
            out_start = start;
            out_count = 0u;
            return true;
        }
        uint32_t hi = count;
        while (hi > lo + 1u) {
            const uint32_t s = start + hi - 1u;
            if ((vb_valid & (1u << s)) != 0u &&
                vb_buf[s] == bufs[hi - 1u] && vb_stride[s] == strides[hi - 1u] && vb_offset[s] == offsets[hi - 1u]) {
                --hi;
            } else {
                break;
            }
        }
        for (uint32_t i = lo; i < hi; ++i) {
            const uint32_t s = start + i;
            vb_buf[s]    = bufs[i];
            vb_stride[s] = strides[i];
            vb_offset[s] = offsets[i];
        }
        vb_valid |= RangeMask(start + lo, hi - lo);
        out_start = start + lo;
        out_count = hi - lo;
        if (out_count < count && count_stats) ++setter_trimmed[ki];
        return false;
    }

    bool ShouldSkipVertexBuffers(uint32_t start, uint32_t count,
                                 const void* const* bufs, const uint32_t* strides,
                                 const uint32_t* offsets, bool count_stats = true) noexcept {
        uint32_t os = 0u, oc = 0u;
        return TrimVertexBuffers(start, count, bufs, strides, offsets, os, oc, count_stats);
    }
};

struct Dx11StateCacheStats {
    uint64_t frames = 0;
    uint64_t last_frame_draws = 0;
    uint64_t total_draws[static_cast<size_t>(Dx11DrawKind::COUNT)]{};
    uint64_t def_draws[static_cast<size_t>(Dx11DrawKind::COUNT)]{};
    uint64_t setter_total[static_cast<size_t>(Dx11Setter::COUNT)]{};
    uint64_t setter_skipped[static_cast<size_t>(Dx11Setter::COUNT)]{};
    uint64_t setter_trimmed[static_cast<size_t>(Dx11Setter::COUNT)]{};
    uint64_t def_setter_total[static_cast<size_t>(Dx11Setter::COUNT)]{};
    uint64_t def_setter_skipped[static_cast<size_t>(Dx11Setter::COUNT)]{};
    uint64_t def_setter_trimmed[static_cast<size_t>(Dx11Setter::COUNT)]{};
    double   sum_frame_ms = 0.0;
    double   sum_present_ms = 0.0;
    uint32_t deferred_contexts = 0u;
    uint32_t orig_sync_interval = 0u;
    uint32_t last_sync_interval = 0u;
    uint64_t vsync_skips = 0u;
    bool     smart_vsync_active = false;
    bool     installed = false;
    bool     active = false;
};

void SetDx11StateCacheEnabled(bool enabled) noexcept;
void SetDx11StateCacheCounting(bool counting) noexcept;
void SetDx11SmartVsyncEnabled(bool enabled) noexcept;
bool IsDx11StateCacheEnabled() noexcept;
bool IsDx11StateCacheCounting() noexcept;
bool IsDx11SmartVsyncEnabled() noexcept;
void EnterDx11OverlayBypass() noexcept;
void LeaveDx11OverlayBypass() noexcept;

struct ScopedDx11OverlayBypass {
    ScopedDx11OverlayBypass() noexcept  { EnterDx11OverlayBypass(); }
    ~ScopedDx11OverlayBypass() noexcept { LeaveDx11OverlayBypass(); }
    ScopedDx11OverlayBypass(const ScopedDx11OverlayBypass&) = delete;
    ScopedDx11OverlayBypass& operator=(const ScopedDx11OverlayBypass&) = delete;
};

void ReadDx11StateCacheStats(Dx11StateCacheStats& out) noexcept;
void ResetDx11StateCacheStats() noexcept;

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
void EnsureDx11StateCacheInstalled(ID3D11DeviceContext* imm_ctx) noexcept;
void RegisterDx11DeferredContext(ID3D11DeviceContext* def_ctx) noexcept;
void OnDx11PresentFrame(double frame_ms, double present_ms, uint32_t orig_sync, uint32_t eff_sync) noexcept;
void ShutdownDx11StateCache() noexcept;
#endif

bool RunDx11StateCacheSelfTest() noexcept;

} // namespace turbo::modules

#undef TURBO_DX11_PTR_SSE2
