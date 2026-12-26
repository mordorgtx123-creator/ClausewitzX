// SPDX-License-Identifier: MIT
// Pass 4 Strike 2: Render Acceleration (gmap_sub_15 intra-hour cache + entity/particle offscreen/stride).
// Strictly ZERO dropped 3D frames, 100% clean-room MIT, ZERO hardcoded RVAs.
#pragma once
#include <cstdint>

namespace turbo::sig {
class PeView;
struct Hoi4Signatures;
}
namespace turbo::modules {

struct RenderAccelPolicyInput {
    bool     active{false};
    bool     speed5{false};
    bool     user_active{false};     // input within last 200ms
    bool     idle_150ms{false};      // no input for >= 150ms
    double   elapsed_since_run_ms{0.0};
    float    cam_x{0.0f};
    float    cam_y{0.0f};
    float    cam_zoom{0.0f};
    float    last_cam_x{0.0f};
    float    last_cam_y{0.0f};
    float    last_cam_zoom{0.0f};
    uint32_t skipped_in_row{0};
};

// Pure decision helpers (unit-tested offline).
bool ShouldSkipGmapSub15(const RenderAccelPolicyInput& in) noexcept;
uint8_t ComputeEntityOffscreenFlag(bool active, bool speed5, bool idle_150ms,
                                   uint64_t frame_seq, uint8_t orig_flag) noexcept;
bool ShouldRunParticleUpdate(bool active, bool speed5, bool idle_150ms,
                             uint64_t frame_seq, float cam_height,
                             double accum_dt, double& out_clamped_dt) noexcept;
bool ShouldRunAudioUpdate(bool active, bool speed5, bool input_recent,
                          uint32_t& parity, double dt, double& acc_dt,
                          double& out_effective_dt) noexcept;

// Clean-room zero-side-effect hidden-leaf cull check proven from CGuiObject eval_node (0x02326790).
inline bool GuiObjectCanCullHiddenLeaf(const uint8_t* obj) noexcept {
    if (!obj) return true;
    if (obj[0x154] != 0u) return false;
    if (obj[0x138] == 0u) return true;
    int32_t child_cnt = 0;
    __builtin_memcpy(&child_cnt, obj + 0xDC, 4);
    return child_cnt == 0;
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
bool InitRenderAccelHooks(uintptr_t hoi4_base, const sig::PeView& pe,
                          const sig::Hoi4Signatures& sigs, bool enable_now) noexcept;
void SetRenderAccelEnabled(bool enabled) noexcept;
void SetRender2dCullEnabled(bool enabled) noexcept;
void ShutdownRenderAccelHooks() noexcept;
#endif

bool RunRenderAccelSelfTest() noexcept;
bool RunRender2dCullSelfTest() noexcept;

} // namespace turbo::modules
