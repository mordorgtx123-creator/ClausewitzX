// SPDX-License-Identifier: MIT
// Pass 4 Strike 2: Render Acceleration — ZERO dropped 3D frames, ZERO visual artifacts.
// Clean-room MIT. ZERO hardcoded RVAs; all targets resolved dynamically from verified probes.
#include "mod_render_accel.h"
#include "../modules_registry.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "../hook_manager.h"
#include "../../core/logger.h"
#include "../../sig/hoi4_signatures.h"
#include "../../sig/pe_view.h"
#endif

namespace turbo::modules {

bool ShouldSkipGmapSub15(const RenderAccelPolicyInput& in) noexcept {
    if (!in.active || !in.speed5 || in.user_active) return false;
    if (in.elapsed_since_run_ms >= 75.0) return false;
    if (in.skipped_in_row >= 3u) return false;
    if (std::fabs(in.cam_x - in.last_cam_x) > 0.01f ||
        std::fabs(in.cam_y - in.last_cam_y) > 0.01f ||
        std::fabs(in.cam_zoom - in.last_cam_zoom) > 0.01f) {
        return false;
    }
    return true;
}

uint8_t ComputeEntityOffscreenFlag(bool active, bool speed5, bool idle_150ms,
                                   uint64_t frame_seq, uint8_t orig_flag) noexcept {
    // NEVER skip Pass 1 (on-screen frustum-culled entities)!
    // When idle on Speed 5, skip offscreen bone animation updates on 3 of 4 frames.
    if (!active || !speed5 || !idle_150ms || orig_flag == 0u) return orig_flag;
    return ((frame_seq & 3u) == 0u) ? orig_flag : 0u;
}

bool ShouldRunParticleUpdate(bool active, bool speed5, bool idle_150ms,
                             uint64_t frame_seq, float cam_height,
                             double accum_dt, double& out_clamped_dt) noexcept {
    if (!active || !speed5 || !idle_150ms) {
        // Preserve native dt untouched when inactive / outside idle Speed 5.
        out_clamped_dt = accum_dt;
        return true;
    }
    const uint64_t stride = (cam_height > 450.0f) ? 3u : 2u;
    if ((frame_seq % stride) != 0u) {
        out_clamped_dt = 0.0;
        return false;
    }
    out_clamped_dt = std::clamp(accum_dt, 0.0, 0.10);
    return true;
}

bool ShouldRunAudioUpdate(bool active, bool speed5, bool input_recent,
                          uint32_t& parity, double dt, double& acc_dt,
                          double& out_effective_dt) noexcept {
    if (!active || !speed5 || input_recent) {
        // Preserve native dt untouched when inactive / outside idle Speed 5.
        out_effective_dt = dt + acc_dt;
        acc_dt = 0.0;
        return true;
    }
    const double safe_dt = (dt > 0.0 && std::isfinite(dt)) ? dt : 0.0;
    if (safe_dt > 0.0 && safe_dt < 0.08 && (acc_dt + safe_dt) <= 0.10) {
        parity ^= 1u;
        if (parity == 1u) {
            acc_dt += safe_dt;
            out_effective_dt = 0.0;
            return false;
        }
    }
    out_effective_dt = std::min(0.10, safe_dt + acc_dt);
    acc_dt = 0.0;
    return true;
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
namespace {

using FnEntityMgrUpd  = void(__fastcall*)(void* mgr, double dt, void** cameras, int num_cameras, uint8_t update_offscreen);
using FnParticleUpd   = void(__fastcall*)(void* mgr, double dt, const float* cam_pos, const float* cam_dir);
using FnAudioUpd      = void(__fastcall*)(void* mgr, double dt, void* a3, int32_t a4, int32_t a5);
using FnRender2dTree  = void(__fastcall*)(void* gui, const float* root_pos, void* root_obj,
                                          const void* root_clip, void* list_bit0,
                                          void* list_bit2, void* list_bit1, float root_scale);
using FnGuiEvalNode   = uint8_t(__fastcall*)(void* obj, uint8_t mode,
                                             const uint64_t* p_vec178, const uint64_t* p_vec1d8,
                                             const uint64_t* p_vec40, uint8_t gui_cfg_flag,
                                             const void* parent_clip, float* pos_scale_inout,
                                             float* clip_out);
using FnGuiPushEntry  = void(__fastcall*)(void* list_vec, const void* p_obj_ptr);

FnEntityMgrUpd g_orig_entity_upd    = nullptr;
FnParticleUpd  g_orig_particle_upd  = nullptr;
FnAudioUpd     g_orig_audio_upd     = nullptr;
FnRender2dTree g_orig_render_2d     = nullptr;
FnGuiEvalNode  g_fn_gui_eval_node   = nullptr;
FnGuiPushEntry g_fn_gui_push_entry  = nullptr;
void* const*   g_p_gui_cfg_ptr      = nullptr;

std::atomic<bool>     g_ra_active{false};
std::atomic<uint32_t> g_ra_hooked_mask{0u};
std::atomic<uint64_t> g_ra_gmap_calls{0u};
std::atomic<uint64_t> g_ra_gmap_skips{0u};
std::atomic<uint64_t> g_ra_anim_calls{0u};
std::atomic<uint64_t> g_ra_anim_culled{0u};
std::atomic<uint64_t> g_ra_audio_calls{0u};
std::atomic<uint64_t> g_ra_audio_culled{0u};

std::atomic<bool>     g_r2d_hooked{false};
std::atomic<bool>     g_r2d_active{false};
std::atomic<bool>     g_r2d_tripped{false};
std::atomic<uint32_t> g_r2d_canary_ok{0u};
std::atomic<uint64_t> g_r2d_calls{0u};
std::atomic<uint64_t> g_r2d_evals{0u};
std::atomic<uint64_t> g_r2d_culled{0u};
constexpr uint32_t    kR2dCanaryThreshold = 64u;

// Render-thread local state (all 3 hooks run strictly on the main/render thread).
// Note: gmap_sub_15 (0x00BB2400) is intentionally NOT hooked/skipped because skipping
// it causes visible capital/city label jittering during camera movement/inertia.
uint64_t g_ent_frame_seq     = 0u;
uint64_t g_part_frame_seq    = 0u;
double   g_part_accum_dt     = 0.0;
uint32_t g_audio_parity      = 0u;
double   g_audio_accum_dt    = 0.0;

uint64_t NowTickMs() noexcept {
    return static_cast<uint64_t>(GetTickCount64());
}

void __fastcall DetourEntityMgrUpdate(void* mgr, double dt, void** cameras, int num_cameras, uint8_t update_offscreen) {
    g_ra_anim_calls.fetch_add(1u, std::memory_order_relaxed);
    const bool active = g_ra_active.load(std::memory_order_relaxed);
    const uint64_t now_ms = NowTickMs();
    const uint64_t last_in = GetLastUserInputMs();
    const bool idle_150ms = (last_in == 0u) || (now_ms >= last_in && (now_ms - last_in) >= 150u);
    const uint8_t eff_flag = ComputeEntityOffscreenFlag(
        active, IsSpeed5Active(), idle_150ms, g_ent_frame_seq++, update_offscreen);
    if (eff_flag == 0u && update_offscreen != 0u) {
        g_ra_anim_culled.fetch_add(1u, std::memory_order_relaxed);
    }
    g_orig_entity_upd(mgr, dt, cameras, num_cameras, eff_flag);
}

void __fastcall DetourParticleUpdate(void* mgr, double dt, const float* cam_pos, const float* cam_dir) {
    g_ra_anim_calls.fetch_add(1u, std::memory_order_relaxed);
    const bool active = g_ra_active.load(std::memory_order_relaxed);
    if (!active) {
        const double eff = dt + g_part_accum_dt;
        g_part_accum_dt = 0.0;
        g_orig_particle_upd(mgr, eff, cam_pos, cam_dir);
        return;
    }
    const uint64_t now_ms = NowTickMs();
    const uint64_t last_in = GetLastUserInputMs();
    const bool idle_150ms = (last_in == 0u) || (now_ms >= last_in && (now_ms - last_in) >= 150u);
    const float cam_h = (cam_pos && std::isfinite(cam_pos[1])) ? cam_pos[1] : 0.0f;
    g_part_accum_dt += (dt > 0.0 && std::isfinite(dt)) ? dt : 0.0;
    double run_dt = 0.0;
    if (!ShouldRunParticleUpdate(active, IsSpeed5Active(), idle_150ms, g_part_frame_seq++, cam_h,
                                 g_part_accum_dt, run_dt)) {
        g_ra_anim_culled.fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    g_part_accum_dt = 0.0;
    g_orig_particle_upd(mgr, run_dt, cam_pos, cam_dir);
}

void __fastcall DetourAudioUpdate(void* mgr, double dt, void* a3, int32_t a4, int32_t a5) {
    g_ra_audio_calls.fetch_add(1u, std::memory_order_relaxed);
    const bool active = g_ra_active.load(std::memory_order_relaxed);
    if (!active) {
        const double eff = dt + g_audio_accum_dt;
        g_audio_accum_dt = 0.0;
        g_orig_audio_upd(mgr, eff, a3, a4, a5);
        return;
    }
    const uint64_t now_ms = NowTickMs();
    const uint64_t last_in = GetLastUserInputMs();
    const bool input_recent = (last_in != 0u && now_ms >= last_in && (now_ms - last_in) < 150u);
    double eff_dt = 0.0;
    if (!ShouldRunAudioUpdate(active, IsSpeed5Active(), input_recent,
                              g_audio_parity, dt, g_audio_accum_dt, eff_dt)) {
        g_ra_audio_culled.fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    g_orig_audio_upd(mgr, eff_dt, a3, a4, a5);
}

// ==============================================================================
// Clean-room 2D UI tree culling (sub_render_2d_cull) replacing BFS + ParFor
// in Render2dTree (0x022AF360) with a zero-barrier stack-local DFS that skips
// hidden leaves proven side-effect-free in eval_node (0x02326790).
// ==============================================================================
struct R2dVecView {
    void* const* data;
    int32_t      cap;
    int32_t      cnt;
};

struct R2dDfsFrame {
    void* const* children;
    int32_t      idx;
    int32_t      count;
    float        pos_scale[3];
    float        clip[4];
    uint8_t      has_clip;
};

inline int32_t R2dGetCount(const void* list) noexcept {
    if (!list) return 0;
    return reinterpret_cast<const R2dVecView*>(list)->cnt;
}

inline void R2dSetCount(void* list, int32_t cnt) noexcept {
    if (!list) return;
    reinterpret_cast<R2dVecView*>(list)->cnt = cnt;
}

inline uint64_t R2dHashAppended(const void* list, int32_t start_cnt) noexcept {
    if (!list) return 0xCBF29CE484222325ULL;
    const auto* v = reinterpret_cast<const R2dVecView*>(list);
    uint64_t h = 0xCBF29CE484222325ULL;
    const int32_t end_cnt = v->cnt;
    for (int32_t i = start_cnt; i < end_cnt; ++i) {
        const uint64_t p = reinterpret_cast<uintptr_t>(v->data[i]);
        h ^= p;
        h *= 0x100000001B3ULL;
    }
    return h;
}

void RunRender2dDfsFallbackRecurse(void* obj, uint8_t mode,
                                   const uint64_t* p_v178, const uint64_t* p_v1d8,
                                   const uint64_t* p_v40, uint8_t gui_cfg_flag,
                                   const float* parent_clip, const float* parent_ps,
                                   void* list_bit0, void* list_bit2, void* list_bit1,
                                   uint64_t& evals, uint64_t& culled) noexcept {
    if (!obj) return;
    const auto* ob = reinterpret_cast<const uint8_t*>(obj);
    if (GuiObjectCanCullHiddenLeaf(ob)) {
        ++culled;
        return;
    }
    float ps[3] = { parent_ps[0], parent_ps[1], parent_ps[2] };
    float clip[4]{};
    const uint8_t fl = g_fn_gui_eval_node(obj, mode, p_v178, p_v1d8, p_v40,
                                          gui_cfg_flag, parent_clip, ps, clip);
    ++evals;
    if (list_bit0 && (fl & 1u)) g_fn_gui_push_entry(list_bit0, &obj);
    if (list_bit2 && (fl & 4u)) g_fn_gui_push_entry(list_bit2, &obj);
    if (list_bit1 && (fl & 2u)) g_fn_gui_push_entry(list_bit1, &obj);
    if (fl & 8u) {
        int32_t cc = 0;
        std::memcpy(&cc, ob + 0xDC, 4);
        if (cc > 0) {
            void* const* ch_arr = nullptr;
            std::memcpy(&ch_arr, ob + 0xD0, 8);
            const float* next_clip = (fl & 0x10u) ? clip : nullptr;
            if (ch_arr) {
                for (int32_t i = 0; i < cc; ++i) {
                    RunRender2dDfsFallbackRecurse(ch_arr[i], mode, p_v178, p_v1d8, p_v40,
                                                  gui_cfg_flag, next_clip, ps,
                                                  list_bit0, list_bit2, list_bit1, evals, culled);
                }
            }
        }
    }
}

void RunRender2dDfs(void* gui, const float* root_pos, void* root_obj,
                    const void* root_clip, void* list_bit0,
                    void* list_bit2, void* list_bit1, float root_scale,
                    uint64_t& out_evals, uint64_t& out_culled) noexcept {
    out_evals = 0u;
    out_culled = 0u;
    if (!gui || !root_pos || !root_obj || !g_p_gui_cfg_ptr || !*g_p_gui_cfg_ptr) return;

    const auto* gb = static_cast<const uint8_t*>(gui);
    uint64_t vec178 = 0, vec1d8 = 0, vec40 = 0;
    std::memcpy(&vec178, gb + 0x178, 8);
    std::memcpy(&vec1d8, gb + 0x1D8, 8);
    std::memcpy(&vec40,  gb + 0x40,  8);
    const uint8_t gui_cfg_flag = static_cast<const uint8_t*>(*g_p_gui_cfg_ptr)[0x11];
    const uint8_t mode = static_cast<uint8_t>((list_bit2 ? 2u : 0u) | (list_bit1 ? 1u : 0u));

    float root_ps[3] = { root_pos[0], root_pos[1], root_scale };
    float root_out_clip[4]{};
    const uint8_t rfl = g_fn_gui_eval_node(root_obj, mode, &vec178, &vec1d8, &vec40,
                                           gui_cfg_flag, root_clip, root_ps, root_out_clip);
    ++out_evals;
    if (list_bit0 && (rfl & 1u)) g_fn_gui_push_entry(list_bit0, &root_obj);
    if (list_bit2 && (rfl & 4u)) g_fn_gui_push_entry(list_bit2, &root_obj);
    if (list_bit1 && (rfl & 2u)) g_fn_gui_push_entry(list_bit1, &root_obj);
    if (!(rfl & 8u)) return;

    const auto* rb = static_cast<const uint8_t*>(root_obj);
    int32_t rcc = 0;
    std::memcpy(&rcc, rb + 0xDC, 4);
    if (rcc <= 0) return;
    void* const* rch = nullptr;
    std::memcpy(&rch, rb + 0xD0, 8);
    if (!rch) return;

    R2dDfsFrame stack[128];
    int32_t sp = 0;
    R2dDfsFrame& f0 = stack[sp++];
    f0.children = rch;
    f0.idx = 0;
    f0.count = rcc;
    f0.pos_scale[0] = root_ps[0];
    f0.pos_scale[1] = root_ps[1];
    f0.pos_scale[2] = root_ps[2];
    std::memcpy(f0.clip, root_out_clip, sizeof(f0.clip));
    f0.has_clip = (rfl & 0x10u) ? 1u : 0u;

    while (sp > 0) {
        R2dDfsFrame& f = stack[sp - 1];
        if (f.idx >= f.count) {
            --sp;
            continue;
        }
        void* ch = f.children[f.idx++];
        if (!ch) continue;
        const auto* cb = static_cast<const uint8_t*>(ch);
        if (GuiObjectCanCullHiddenLeaf(cb)) {
            ++out_culled;
            continue;
        }
        float cps[3] = { f.pos_scale[0], f.pos_scale[1], f.pos_scale[2] };
        float cclip[4]{};
        const float* pclip = f.has_clip ? f.clip : nullptr;
        const uint8_t cf = g_fn_gui_eval_node(ch, mode, &vec178, &vec1d8, &vec40,
                                              gui_cfg_flag, pclip, cps, cclip);
        ++out_evals;
        if (list_bit0 && (cf & 1u)) g_fn_gui_push_entry(list_bit0, &ch);
        if (list_bit2 && (cf & 4u)) g_fn_gui_push_entry(list_bit2, &ch);
        if (list_bit1 && (cf & 2u)) g_fn_gui_push_entry(list_bit1, &ch);
        if (cf & 8u) {
            int32_t cc = 0;
            std::memcpy(&cc, cb + 0xDC, 4);
            if (cc > 0) {
                void* const* next_ch = nullptr;
                std::memcpy(&next_ch, cb + 0xD0, 8);
                if (next_ch) {
                    if (sp < 128) {
                        R2dDfsFrame& nf = stack[sp++];
                        nf.children = next_ch;
                        nf.idx = 0;
                        nf.count = cc;
                        nf.pos_scale[0] = cps[0];
                        nf.pos_scale[1] = cps[1];
                        nf.pos_scale[2] = cps[2];
                        std::memcpy(nf.clip, cclip, sizeof(nf.clip));
                        nf.has_clip = (cf & 0x10u) ? 1u : 0u;
                    } else {
                        const float* next_clip = (cf & 0x10u) ? cclip : nullptr;
                        for (int32_t k = 0; k < cc; ++k) {
                            RunRender2dDfsFallbackRecurse(next_ch[k], mode, &vec178, &vec1d8, &vec40,
                                                          gui_cfg_flag, next_clip, cps,
                                                          list_bit0, list_bit2, list_bit1,
                                                          out_evals, out_culled);
                        }
                    }
                }
            }
        }
    }
}

void __fastcall DetourRender2dTree(void* gui, const float* root_pos, void* root_obj,
                                   const void* root_clip, void* list_bit0,
                                   void* list_bit2, void* list_bit1, float root_scale) {
    if (!g_r2d_active.load(std::memory_order_relaxed) ||
        g_r2d_tripped.load(std::memory_order_relaxed) ||
        !gui || !root_pos || !root_obj || !g_p_gui_cfg_ptr || !*g_p_gui_cfg_ptr) [[unlikely]] {
        g_orig_render_2d(gui, root_pos, root_obj, root_clip, list_bit0, list_bit2, list_bit1, root_scale);
        return;
    }

    uint64_t evals = 0u, culled = 0u;
    if (g_r2d_canary_ok.load(std::memory_order_relaxed) < kR2dCanaryThreshold) [[unlikely]] {
        const int32_t c0_init = R2dGetCount(list_bit0);
        const int32_t c2_init = R2dGetCount(list_bit2);
        const int32_t c1_init = R2dGetCount(list_bit1);

        RunRender2dDfs(gui, root_pos, root_obj, root_clip, list_bit0, list_bit2, list_bit1,
                       root_scale, evals, culled);

        const int32_t c0_dfs = R2dGetCount(list_bit0);
        const int32_t c2_dfs = R2dGetCount(list_bit2);
        const int32_t c1_dfs = R2dGetCount(list_bit1);
        const uint64_t h0_dfs = R2dHashAppended(list_bit0, c0_init);
        const uint64_t h2_dfs = R2dHashAppended(list_bit2, c2_init);
        const uint64_t h1_dfs = R2dHashAppended(list_bit1, c1_init);

        R2dSetCount(list_bit0, c0_init);
        R2dSetCount(list_bit2, c2_init);
        R2dSetCount(list_bit1, c1_init);

        g_orig_render_2d(gui, root_pos, root_obj, root_clip, list_bit0, list_bit2, list_bit1, root_scale);

        const bool ok =
            (R2dGetCount(list_bit0) == c0_dfs && R2dHashAppended(list_bit0, c0_init) == h0_dfs) &&
            (R2dGetCount(list_bit2) == c2_dfs && R2dHashAppended(list_bit2, c2_init) == h2_dfs) &&
            (R2dGetCount(list_bit1) == c1_dfs && R2dHashAppended(list_bit1, c1_init) == h1_dfs);
        if (!ok) {
            g_r2d_tripped.store(true, std::memory_order_release);
            char wmsg[256]{};
            std::snprintf(wmsg, sizeof(wmsg),
                          "[RENDER_2D_CULL] parity canary mismatch (c0:%d/%d c2:%d/%d c1:%d/%d) -> fail-closed",
                          c0_dfs - c0_init, R2dGetCount(list_bit0) - c0_init,
                          c2_dfs - c2_init, R2dGetCount(list_bit2) - c2_init,
                          c1_dfs - c1_init, R2dGetCount(list_bit1) - c1_init);
            log::Warn(wmsg);
            return;
        }
        g_r2d_canary_ok.fetch_add(1u, std::memory_order_relaxed);
    } else {
        RunRender2dDfs(gui, root_pos, root_obj, root_clip, list_bit0, list_bit2, list_bit1,
                       root_scale, evals, culled);
    }

    g_r2d_calls.fetch_add(1u, std::memory_order_relaxed);
    g_r2d_evals.fetch_add(evals, std::memory_order_relaxed);
    g_r2d_culled.fetch_add(culled, std::memory_order_relaxed);
}

bool ResolveEntityAnimChildren(uintptr_t base, uint32_t eanim_upd_rva,
                               uint32_t& out_entities_rva, uint32_t& out_particles_rva,
                               uint32_t& out_audio_rva) noexcept {
    out_entities_rva = 0u;
    out_particles_rva = 0u;
    out_audio_rva = 0u;
    if (!base || !eanim_upd_rva) return false;

    // 1. Find 2nd distinct < 0x02500000 callee inside entity_anim_update (0x300 B) -> entity_anim_sub2
    uint32_t first_callee = 0u, sub2_rva = 0u;
    const uint8_t* u = reinterpret_cast<const uint8_t*>(base + eanim_upd_rva);
    for (size_t i = 0; i + 5u <= 0x300u; ++i) {
        if (u[i] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, u + i + 1u, 4);
            const int64_t tgt = static_cast<int64_t>(eanim_upd_rva + i + 5u) + rel;
            if (tgt > 0x1000 && tgt < 0x02500000) {
                const uint32_t t = static_cast<uint32_t>(tgt);
                if (!first_callee) {
                    first_callee = t;
                } else if (t != first_callee) {
                    sub2_rva = t;
                    break;
                }
                i += 4u;
            }
        }
    }
    if (!sub2_rva) return false;

    // 2. Scan entity_anim_sub2 (0x360 B) for entities, particles & CAudioManager::Update (eanim_sub_05) callees
    const uint8_t* s = reinterpret_cast<const uint8_t*>(base + sub2_rva);
    static constexpr uint8_t kEntPre1[] = {0xC6, 0x44, 0x24, 0x20, 0x01};
    static constexpr uint8_t kEntPre2[] = {0x0F, 0x28, 0xCE, 0xE8};
    static constexpr uint8_t kPartPat[] = {0x4C, 0x8D, 0x4C, 0x24, 0x50, 0x4C, 0x8D, 0x44, 0x24, 0x30, 0x0F, 0x28, 0xCE, 0xE8};
    static constexpr uint8_t kAudPat[]  = {0x4C, 0x8B, 0x44, 0x24, 0x60, 0x0F, 0x28, 0xCF, 0xE8};

    for (size_t i = 0; i + 5u <= 0x360u; ++i) {
        if (!out_entities_rva && i + sizeof(kEntPre2) + 4u <= 0x360u &&
            std::memcmp(s + i, kEntPre2, sizeof(kEntPre2)) == 0) {
            const size_t back = (i >= 24u) ? (i - 24u) : 0u;
            bool has_pre1 = false;
            for (size_t k = back; k + sizeof(kEntPre1) <= i; ++k) {
                if (std::memcmp(s + k, kEntPre1, sizeof(kEntPre1)) == 0) { has_pre1 = true; break; }
            }
            if (has_pre1) {
                int32_t rel = 0;
                std::memcpy(&rel, s + i + sizeof(kEntPre2), 4);
                const int64_t tgt = static_cast<int64_t>(sub2_rva + i + sizeof(kEntPre2) + 4u) + rel;
                if (tgt > 0x1000 && tgt < 0x02600000) out_entities_rva = static_cast<uint32_t>(tgt);
            }
        }
        if (!out_particles_rva && i + sizeof(kPartPat) + 4u <= 0x360u &&
            std::memcmp(s + i, kPartPat, sizeof(kPartPat)) == 0) {
            int32_t rel = 0;
            std::memcpy(&rel, s + i + sizeof(kPartPat), 4);
            const int64_t tgt = static_cast<int64_t>(sub2_rva + i + sizeof(kPartPat) + 4u) + rel;
            if (tgt > 0x1000 && tgt < 0x02600000) out_particles_rva = static_cast<uint32_t>(tgt);
        }
        if (!out_audio_rva && i >= 0x150u && i <= 0x2A0u && i + sizeof(kAudPat) + 4u <= 0x360u &&
            std::memcmp(s + i, kAudPat, sizeof(kAudPat)) == 0) {
            int32_t rel = 0;
            std::memcpy(&rel, s + i + sizeof(kAudPat), 4);
            const int64_t tgt = static_cast<int64_t>(sub2_rva + i + sizeof(kAudPat) + 4u) + rel;
            if (tgt > 0x1000 && tgt < 0x02600000) out_audio_rva = static_cast<uint32_t>(tgt);
        }
    }
    return (out_entities_rva != 0u) || (out_particles_rva != 0u) || (out_audio_rva != 0u);
}

} // namespace

bool InitRenderAccelHooks(uintptr_t hoi4_base, const sig::PeView&,
                          const sig::Hoi4Signatures& sigs, bool enable_now) noexcept {
    if (!hoi4_base) return false;
    uint32_t mask = 0u;

    uint32_t r_gmap = 0u;
    // gmap_sub_15 intentionally left unhooked (prevents capital/city label jitter).
    uint32_t r_ent = 0u, r_part = 0u, r_aud = 0u;
    if (ResolveEntityAnimChildren(hoi4_base, sigs.rva_entity_anim_update, r_ent, r_part, r_aud)) {
        if (r_ent && hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + r_ent),
                                               reinterpret_cast<void*>(&DetourEntityMgrUpdate),
                                               reinterpret_cast<void**>(&g_orig_entity_upd))) {
            mask |= 2u;
        }
        if (r_part && hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + r_part),
                                                reinterpret_cast<void*>(&DetourParticleUpdate),
                                                reinterpret_cast<void**>(&g_orig_particle_upd))) {
            mask |= 4u;
        }
        if (r_aud && hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + r_aud),
                                               reinterpret_cast<void*>(&DetourAudioUpdate),
                                               reinterpret_cast<void**>(&g_orig_audio_upd))) {
            mask |= 8u;
        }
    }
    bool r2d_ok = false;
    if (sigs.rva_render_2d_tree && sigs.rva_gui_cfg_ptr &&
        sigs.rva_gui_eval_node && sigs.rva_gui_push_entry) {
        g_p_gui_cfg_ptr     = reinterpret_cast<void* const*>(hoi4_base + sigs.rva_gui_cfg_ptr);
        g_fn_gui_eval_node  = reinterpret_cast<FnGuiEvalNode>(hoi4_base + sigs.rva_gui_eval_node);
        g_fn_gui_push_entry = reinterpret_cast<FnGuiPushEntry>(hoi4_base + sigs.rva_gui_push_entry);
        if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + sigs.rva_render_2d_tree),
                                      reinterpret_cast<void*>(&DetourRender2dTree),
                                      reinterpret_cast<void**>(&g_orig_render_2d))) {
            r2d_ok = true;
        }
    }
    if ((mask != 0u || r2d_ok) && !hooks::ApplyQueuedHooks()) {
        log::Warn("[RENDER_ACCEL] ApplyQueuedHooks failed -> inactive");
        return false;
    }
    g_ra_hooked_mask.store(mask, std::memory_order_release);
    g_ra_active.store(enable_now && mask != 0u, std::memory_order_release);
    g_r2d_hooked.store(r2d_ok, std::memory_order_release);
    g_r2d_active.store(r2d_ok && enable_now, std::memory_order_release);
    char msg[288]{};
    std::snprintf(msg, sizeof(msg),
                  "[RENDER_ACCEL] hooked_mask=0x%X gmap_sub15=0x%08X entities=0x%08X particles=0x%08X audio=0x%08X r2d_cull=0x%08X(%u) active=%u",
                  mask, r_gmap, r_ent, r_part, r_aud, sigs.rva_render_2d_tree, r2d_ok ? 1u : 0u,
                  (enable_now && (mask != 0u || r2d_ok)) ? 1u : 0u);
    log::Info(msg);
    return mask != 0u || r2d_ok;
}

void SetRenderAccelEnabled(bool enabled) noexcept {
    g_ra_active.store(enabled && g_ra_hooked_mask.load(std::memory_order_acquire) != 0u,
                      std::memory_order_release);
}

void SetRender2dCullEnabled(bool enabled) noexcept {
    g_r2d_active.store(enabled && g_r2d_hooked.load(std::memory_order_acquire) &&
                       !g_r2d_tripped.load(std::memory_order_relaxed),
                       std::memory_order_release);
}

void ShutdownRenderAccelHooks() noexcept {
    g_ra_active.store(false, std::memory_order_release);
    g_r2d_active.store(false, std::memory_order_release);
}

void ReadRenderAccelStats(RenderAccelStats& out) noexcept {
    out.hooked_mask     = g_ra_hooked_mask.load(std::memory_order_acquire);
    out.active          = g_ra_active.load(std::memory_order_relaxed);
    out.gmap_calls      = g_ra_gmap_calls.load(std::memory_order_relaxed);
    out.gmap_fast_skips = g_ra_gmap_skips.load(std::memory_order_relaxed);
    out.anim_calls      = g_ra_anim_calls.load(std::memory_order_relaxed);
    out.anim_culled     = g_ra_anim_culled.load(std::memory_order_relaxed);
    out.audio_calls     = g_ra_audio_calls.load(std::memory_order_relaxed);
    out.audio_culled    = g_ra_audio_culled.load(std::memory_order_relaxed);
    out.r2d_hooked      = g_r2d_hooked.load(std::memory_order_acquire);
    out.r2d_active      = g_r2d_active.load(std::memory_order_relaxed);
    out.r2d_tripped     = g_r2d_tripped.load(std::memory_order_relaxed);
    out.r2d_calls       = g_r2d_calls.load(std::memory_order_relaxed);
    out.r2d_evals       = g_r2d_evals.load(std::memory_order_relaxed);
    out.r2d_culled      = g_r2d_culled.load(std::memory_order_relaxed);
}
#else
void ReadRenderAccelStats(RenderAccelStats& out) noexcept { out = {}; }
#endif

bool RunRenderAccelSelfTest() noexcept {
    // 1. gmap_sub_15 wall-clock decoupling policy (75 ms = ~13.3 Hz floor on Speed 5 idle)
    RenderAccelPolicyInput in{};
    in.active = true; in.speed5 = true; in.user_active = false;
    in.elapsed_since_run_ms = 20.0;
    in.cam_x = 100.0f; in.cam_y = 200.0f; in.cam_zoom = 50.0f;
    in.last_cam_x = 100.0f; in.last_cam_y = 200.0f; in.last_cam_zoom = 50.0f;
    in.skipped_in_row = 0u;
    if (!ShouldSkipGmapSub15(in)) return false;
    in.skipped_in_row = 2u;
    if (!ShouldSkipGmapSub15(in)) return false;
    in.skipped_in_row = 3u; // cap at 3 in a row
    if (ShouldSkipGmapSub15(in)) return false;
    in.skipped_in_row = 0u;
    in.user_active = true;  // instant wake on user input (0 ms)
    if (ShouldSkipGmapSub15(in)) return false;
    in.user_active = false;
    in.cam_x = 101.0f;      // instant wake on camera move (0 ms)
    if (ShouldSkipGmapSub15(in)) return false;
    in.cam_x = 100.0f;
    in.elapsed_since_run_ms = 75.0; // guaranteed ~13.3 Hz update at >= 75 ms
    if (ShouldSkipGmapSub15(in)) return false;
    in.elapsed_since_run_ms = 20.0;
    in.speed5 = false;      // never skip below Speed 5
    if (ShouldSkipGmapSub15(in)) return false;

    // 4. CAudioManager::Update coalescing (every 2nd frame on Speed 5 idle, dt <= 0.10)
    uint32_t aparity = 0u;
    double aacc = 0.0, aeff = 0.0;
    if (ShouldRunAudioUpdate(true, true, false, aparity, 0.03, aacc, aeff)) return false;
    if (!ShouldRunAudioUpdate(true, true, false, aparity, 0.03, aacc, aeff) || std::fabs(aeff - 0.06) > 1e-9) return false;
    if (!ShouldRunAudioUpdate(true, true, true, aparity, 0.02, aacc, aeff) || std::fabs(aeff - 0.02) > 1e-9) return false;
    if (!ShouldRunAudioUpdate(true, false, false, aparity, 0.02, aacc, aeff) || std::fabs(aeff - 0.02) > 1e-9) return false;
    aparity = 0u; aacc = 0.0;
    if (ShouldRunAudioUpdate(true, true, false, aparity, 0.04, aacc, aeff)) return false;
    if (!ShouldRunAudioUpdate(true, true, false, aparity, 0.07, aacc, aeff) || aeff > 0.100001) return false;

    // 2. Entity offscreen flag policy (never skips on-screen Pass 1)
    if (ComputeEntityOffscreenFlag(true, true, true, 0u, 1u) != 1u) return false;
    if (ComputeEntityOffscreenFlag(true, true, true, 1u, 1u) != 0u) return false;
    if (ComputeEntityOffscreenFlag(true, true, true, 2u, 1u) != 0u) return false;
    if (ComputeEntityOffscreenFlag(true, true, true, 3u, 1u) != 0u) return false;
    if (ComputeEntityOffscreenFlag(true, true, true, 4u, 1u) != 1u) return false;
    if (ComputeEntityOffscreenFlag(true, true, false, 1u, 1u) != 1u) return false;
    if (ComputeEntityOffscreenFlag(false, true, true, 1u, 1u) != 1u) return false;

    // 3. Particle stride + dt clamp <= 0.10
    double dt_out = 0.0;
    if (!ShouldRunParticleUpdate(true, true, true, 0u, 100.0f, 0.25, dt_out) || dt_out != 0.10) return false;
    if (ShouldRunParticleUpdate(true, true, true, 1u, 100.0f, 0.03, dt_out)) return false;
    if (!ShouldRunParticleUpdate(true, true, true, 2u, 100.0f, 0.06, dt_out) || std::fabs(dt_out - 0.06) > 1e-9) return false;
    // High altitude (> 450) -> stride 3
    if (ShouldRunParticleUpdate(true, true, true, 1u, 500.0f, 0.03, dt_out)) return false;
    if (ShouldRunParticleUpdate(true, true, true, 2u, 500.0f, 0.06, dt_out)) return false;
    if (!ShouldRunParticleUpdate(true, true, true, 3u, 500.0f, 0.09, dt_out) || std::fabs(dt_out - 0.09) > 1e-9) return false;
    // Active user input -> always runs immediately
    if (!ShouldRunParticleUpdate(true, true, false, 1u, 500.0f, 0.04, dt_out) || std::fabs(dt_out - 0.04) > 1e-9) return false;
    return true;
}

bool RunRender2dCullSelfTest() noexcept {
    // 1. Null object is culled
    if (!GuiObjectCanCullHiddenLeaf(nullptr)) return false;

    uint8_t obj[0x160]{};
    // Hidden + no child-eval flag + 0 children -> CULLED
    if (!GuiObjectCanCullHiddenLeaf(obj)) return false;
    // Hidden + child-eval flag == 1 + 0 children -> CULLED
    obj[0x138] = 1u;
    if (!GuiObjectCanCullHiddenLeaf(obj)) return false;
    // Hidden + child-eval flag == 1 + 2 children -> NOT culled (must recurse!)
    int32_t two = 2;
    std::memcpy(obj + 0xDC, &two, 4);
    if (GuiObjectCanCullHiddenLeaf(obj)) return false;
    // Visible + no children -> NOT culled
    obj[0x138] = 0u;
    int32_t zero = 0;
    std::memcpy(obj + 0xDC, &zero, 4);
    obj[0x154] = 1u;
    if (GuiObjectCanCullHiddenLeaf(obj)) return false;
    // Visible + child-eval flag == 0 + 3 children -> NOT culled
    int32_t three = 3;
    std::memcpy(obj + 0xDC, &three, 4);
    if (GuiObjectCanCullHiddenLeaf(obj)) return false;
    return true;
}

} // namespace turbo::modules
