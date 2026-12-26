#pragma once
#include <cstdint>

namespace turbo::sched {

// A bounded probe, NOT a stand-alone wait. Caller owns the completion
// predicate, using its own synchronization, and on Delegate must execute its
// proven blocking/ordinary wait. This header does not know any target ABI.
// One history per worker (or thread_local), never shared by active waiters.
enum class WaitDecision : uint8_t { Ready, AfterPause, AfterYield, Delegate };
struct alignas(64) WaitHistory {
    uint8_t consecutive_misses = 0;
    uint8_t cooldown = 0;
};

constexpr unsigned PauseBudget(unsigned logical_threads) noexcept {
    return logical_threads < 2 ? 0u : logical_threads <= 4 ? 2u :
           logical_threads <= 8 ? 8u : 16u;
}

// Unknown/single-thread topology delegates immediately. At most one yield.
// After three unsuccessful pause+yield probes the next 32 non-ready probes go
// directly to the reference wait, then a short burst is tried again.
template<class Ready, class Pause, class Yield>
WaitDecision ProbeCompletion(WaitHistory& h, unsigned logical_threads,
                             Ready&& ready, Pause&& pause, Yield&& yield) {
    if (ready()) return WaitDecision::Ready;
    const unsigned budget = PauseBudget(logical_threads);
    if (!budget) return WaitDecision::Delegate;
    if (h.cooldown) {
        --h.cooldown;
        return WaitDecision::Delegate;
    }
    for (unsigned i = 0; i < budget; ++i) {
        pause();
        if (ready()) {
            h.consecutive_misses = 0;
            return WaitDecision::AfterPause;
        }
    }
    yield();
    if(ready()) {
        h.consecutive_misses=0;
        return WaitDecision::AfterYield;
    }
    if(h.consecutive_misses>=2) {
        h.consecutive_misses=0;
        h.cooldown=32;
    } else ++h.consecutive_misses;
    return WaitDecision::Delegate;
}

} // namespace turbo::sched
