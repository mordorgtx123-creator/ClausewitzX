// SPDX-License-Identifier: MIT
#pragma once
#include <cmath>
#include <cstdint>
#include <initializer_list>

namespace turbo::render_policy {

// Measures the cadence of completed simulation ticks, not the selected game speed.
// Only the time of a qualified observation is published to readers. A gap (even
// exactly 170 ms), a repeated/anomalous timestamp or the absence of fresh ticks
// revokes qualification. Three genuinely consecutive intervals are required.
struct FastCadence {
    static constexpr std::uint64_t interval_ms=170;
    static constexpr unsigned required=3;
    std::uint64_t previous{};
    unsigned streak{};
    constexpr std::uint64_t observe(std::uint64_t now) noexcept {
        const auto last=previous;
        previous=now;
        if(!last || now<=last || now-last>=interval_ms) streak=0;
        else if(streak<required) ++streak;
        return streak==required ? now : 0;
    }
    static constexpr bool fresh(std::uint64_t qualified_at,std::uint64_t now) noexcept {
        return qualified_at!=0 && now>=qualified_at && now-qualified_at<interval_ms;
    }
};
static_assert([] {
    FastCadence c;
    for(const std::uint64_t t : {1000u,1160u,1410u,1570u,1820u,1980u})
        if(c.observe(t)) return false;
    if(c.observe(2140) || c.observe(2300)!=2300) return false;
    if(!c.fresh(2300,2300) || !c.fresh(2300,2469) || c.fresh(2300,2470) || c.fresh(2300,2299)) return false;
    if(c.observe(2470) || c.observe(2630) || c.observe(2630) || c.observe(2629)) return false;
    return !c.observe(0) && !c.observe(100) && !c.observe(269) && !c.observe(438) && c.observe(607)==607;
}());

constexpr bool Idle(bool speed5, bool overlay, std::uint64_t now,
                    std::uint64_t last_input, std::uint32_t grace_ms) noexcept {
    return speed5 && !overlay && grace_ms != 0 && last_input != 0 &&
           now >= last_input && now - last_input >= grace_ms;
}

constexpr bool Within(std::uint64_t now, std::uint64_t previous, std::uint32_t interval_ms) noexcept {
    return interval_ms != 0 && previous != 0 && now >= previous && now - previous < interval_ms;
}

constexpr bool Skip3d(bool idle, std::uint64_t now, std::uint64_t last_draw, std::uint32_t interval_ms) noexcept {
    return idle && Within(now, last_draw, interval_ms);
}

// Presentation state is owned by a single callback thread. No shared float
// accumulators, unbounded catch-up or synchronization in the frame path.
struct FrameState {
    bool planned_skip{};
    float map_debt{}, anim_debt{};

    static bool can_defer(float dt) noexcept { return dt >= 0.0f && std::isfinite(dt); }
    static void defer(float& debt, float dt) noexcept {
        if (!can_defer(dt)) { debt = 0.0f; return; }
        const float room = 0.1f - debt;
        debt = dt >= room ? 0.1f : debt + dt;
    }
    static float take(float& debt, float dt) noexcept {
        const float was = debt;
        debt = 0.0f;
        return can_defer(dt) ? dt + was : dt;
    }
    void reset() noexcept { *this = {}; }
};

// Owner tags are used solely to avoid sharing a UI cadence between unrelated
// window managers. A changed owner, visible controls, input or clock anomaly
// always gets a real update; a zero tag never qualifies.
struct UiCadence {
    std::uintptr_t owner{};
    std::uint64_t last{};
    bool skip(std::uintptr_t current, bool idle, std::uint64_t now, std::uint32_t max_stale_ms) noexcept {
        if (current != 0 && current == owner && idle && Within(now, last, max_stale_ms))
            return true;
        owner = current;
        last = now;
        return false;
    }
};

} // namespace turbo::render_policy
